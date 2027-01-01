//! gRPC-over-H3 (`h3-munio-grpc-v1`) and gRPC-over-H2 (`h2-grpc-v1`) transport bindings,
//! 5-byte gRPC message framing, canonical gRPC status mapping, and single-terminal stream guard.

use alloc::string::ToString;
use alloc::vec::Vec;

use crate::error::ProtoError;
use crate::limits::HARD_MAX_MESSAGE_BYTES;
use crate::wire::{ErrorDetail, RetryClass};

const fn is_valid_max_message_bytes(max_message_bytes: u32) -> bool {
    max_message_bytes != 0 && max_message_bytes <= HARD_MAX_MESSAGE_BYTES
}

/// Length of the standard gRPC message frame prefix (`1B compression flag + 4B BE length`).
pub const GRPC_FRAME_HEADER_BYTES: usize = 5;

/// Compression flag indicating an uncompressed gRPC message frame (the only admitted flag).
pub const GRPC_COMPRESSION_NONE: u8 = 0x00;

/// Explicitly negotiated agent transport bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportBinding {
    /// Primary gRPC-over-HTTP/3 QUIC TLS 1.3 binding (`h3-munio-grpc-v1`, ALPN `h3`).
    H3MunioGrpcV1,
    /// Interoperable gRPC-over-HTTP/2 TLS 1.3 binding (`h2-grpc-v1`, ALPN `h2`).
    H2GrpcV1,
}

impl TransportBinding {
    /// All registered transport bindings in preference order (`h3` preferred over `h2`).
    pub const ALL: [Self; 2] = [Self::H3MunioGrpcV1, Self::H2GrpcV1];

    /// Canonical wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H3MunioGrpcV1 => "h3-munio-grpc-v1",
            Self::H2GrpcV1 => "h2-grpc-v1",
        }
    }

    /// Required TLS ALPN protocol token for this binding.
    #[must_use]
    pub const fn alpn(self) -> &'static str {
        match self {
            Self::H3MunioGrpcV1 => "h3",
            Self::H2GrpcV1 => "h2",
        }
    }

    /// Parse a canonical wire binding identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "h3-munio-grpc-v1" => Some(Self::H3MunioGrpcV1),
            "h2-grpc-v1" => Some(Self::H2GrpcV1),
            _ => None,
        }
    }
}

/// Select the highest-priority transport binding supported by both `offered` and `admitted`.
///
/// Preference follows `admitted` order so authority policy governs whether `h3-munio-grpc-v1` or
/// `h2-grpc-v1` is selected when both are available.
///
/// # Errors
///
/// Returns [`ProtoError::ProtocolIncompatible`] when the intersection is empty.
pub fn select_transport_binding(
    offered: &[TransportBinding],
    admitted: &[TransportBinding],
) -> Result<TransportBinding, ProtoError> {
    for &policy_binding in admitted {
        if offered.contains(&policy_binding) {
            return Ok(policy_binding);
        }
    }
    Err(ProtoError::ProtocolIncompatible {
        reason: "no_compatible_transport_binding",
    })
}

/// Encode a single uncompressed 5-byte gRPC message frame (`[0x00][u32 BE len][payload]`).
///
/// # Errors
///
/// Returns [`ProtoError::LimitExceeded`] when `max_message_bytes` is `0` or exceeds
/// [`HARD_MAX_MESSAGE_BYTES`], or [`ProtoError::MessageTooLarge`] when
/// `payload.len() > max_message_bytes`.
pub fn encode_grpc_frame(payload: &[u8], max_message_bytes: u32) -> Result<Vec<u8>, ProtoError> {
    if !is_valid_max_message_bytes(max_message_bytes) {
        return Err(ProtoError::LimitExceeded {
            limit: "max_message_bytes",
        });
    }
    if payload.len() > max_message_bytes as usize {
        return Err(ProtoError::MessageTooLarge {
            actual: payload.len(),
            limit: max_message_bytes,
        });
    }
    // `payload.len() <= max_message_bytes as usize <= HARD_MAX_MESSAGE_BYTES` is enforced above.
    let len_u32 = u32::try_from(payload.len()).unwrap_or(max_message_bytes);
    let mut out = Vec::with_capacity(GRPC_FRAME_HEADER_BYTES + payload.len());
    out.push(GRPC_COMPRESSION_NONE);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parse a 5-byte gRPC frame header and return the declared payload length.
///
/// Compression is disabled on the wire; any non-zero flag fails closed with
/// [`ProtoError::CompressedFrameForbidden`].
///
/// # Errors
///
/// Returns [`ProtoError::LimitExceeded`] when `max_message_bytes` is `0` or exceeds
/// [`HARD_MAX_MESSAGE_BYTES`], [`ProtoError::InvalidFrame`] when `header.len() < 5`,
/// [`ProtoError::CompressedFrameForbidden`] when `header[0] != 0`, or
/// [`ProtoError::MessageTooLarge`] when the declared length exceeds `max_message_bytes`.
pub const fn parse_grpc_frame_header(
    header: &[u8],
    max_message_bytes: u32,
) -> Result<u32, ProtoError> {
    if !is_valid_max_message_bytes(max_message_bytes) {
        return Err(ProtoError::LimitExceeded {
            limit: "max_message_bytes",
        });
    }
    if header.len() < GRPC_FRAME_HEADER_BYTES {
        return Err(ProtoError::InvalidFrame {
            reason: "truncated_header",
        });
    }
    if header[0] != GRPC_COMPRESSION_NONE {
        return Err(ProtoError::CompressedFrameForbidden { flag: header[0] });
    }
    let declared = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    if declared > max_message_bytes {
        return Err(ProtoError::MessageTooLarge {
            actual: declared as usize,
            limit: max_message_bytes,
        });
    }
    Ok(declared)
}

/// Decode a single complete 5-byte-framed gRPC message, rejecting compression, truncation,
/// oversized lengths, and trailing bytes.
///
/// # Errors
///
/// Returns [`ProtoError::LimitExceeded`] when `max_message_bytes` is `0` or exceeds
/// [`HARD_MAX_MESSAGE_BYTES`], or [`ProtoError::InvalidFrame`],
/// [`ProtoError::CompressedFrameForbidden`], or [`ProtoError::MessageTooLarge`].
pub fn decode_grpc_frame(frame: &[u8], max_message_bytes: u32) -> Result<&[u8], ProtoError> {
    let declared = parse_grpc_frame_header(frame, max_message_bytes)?;
    let expected_total = GRPC_FRAME_HEADER_BYTES
        .checked_add(declared as usize)
        .ok_or(ProtoError::MessageTooLarge {
            actual: declared as usize,
            limit: max_message_bytes,
        })?;
    if frame.len() < expected_total {
        return Err(ProtoError::InvalidFrame {
            reason: "truncated_payload",
        });
    }
    if frame.len() > expected_total {
        return Err(ProtoError::InvalidFrame {
            reason: "trailing_bytes",
        });
    }
    frame
        .get(GRPC_FRAME_HEADER_BYTES..expected_total)
        .ok_or(ProtoError::InvalidFrame {
            reason: "truncated_payload",
        })
}

/// Bounded batch returned by [`GrpcFrameDecoder::push_and_drain_bounded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameDrainBatch {
    /// Complete message payloads extracted in wire order (at most `max_frames`).
    pub frames: Vec<Vec<u8>>,
    /// Exact number of bytes consumed from the `incoming` slice.
    ///
    /// When `frames.len() == max_frames` and `bytes_consumed < incoming.len()`, the caller can
    /// resume decoding by passing `&incoming[bytes_consumed..]` on the next call.
    pub bytes_consumed: usize,
}

/// Incremental, bounded decoder for streams of 5-byte gRPC message frames.
///
/// Validates every 5-byte frame header before buffering payload bytes, caps retained buffered
/// bytes to `max_message_bytes + 5`, scans coalesced frames in `O(n)` total time with zero
/// quadratic front-draining, and latches terminal framing or callback errors fail-closed so a
/// failed stream can never accidentally resume mid-frame.
#[derive(Debug, Clone)]
pub struct GrpcFrameDecoder {
    max_message_bytes: u32,
    buffer: Vec<u8>,
    poisoned: bool,
}

impl GrpcFrameDecoder {
    /// Construct a new bounded streaming frame decoder.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] when `max_message_bytes == 0` or exceeds
    /// [`HARD_MAX_MESSAGE_BYTES`].
    pub const fn new(max_message_bytes: u32) -> Result<Self, ProtoError> {
        if !is_valid_max_message_bytes(max_message_bytes) {
            return Err(ProtoError::LimitExceeded {
                limit: "max_message_bytes",
            });
        }
        Ok(Self {
            max_message_bytes,
            buffer: Vec::new(),
            poisoned: false,
        })
    }

    /// Number of currently buffered undecoded bytes (`<= max_message_bytes + 5`).
    #[must_use]
    pub const fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Whether a prior framing or callback error has permanently poisoned this decoder.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn poison(&mut self) {
        self.buffer.clear();
        self.poisoned = true;
    }

    /// Incrementally decode every complete frame contained in `incoming` (plus any previously
    /// buffered partial frame), invoking `on_frame` on each payload slice in order without
    /// allocating a `Vec<Vec<u8>>` or performing quadratic buffer drains.
    ///
    /// Complete frames residing entirely inside `incoming` are yielded zero-copy directly from
    /// `incoming`; only partial frames spanning chunk boundaries are retained in `self.buffer`,
    /// bounded strictly to `max_message_bytes + 5` bytes.
    ///
    /// # Terminal Error Contract
    ///
    /// Any framing error or error returned by `on_frame` clears the internal buffer and latches
    /// [`Self::is_poisoned`]. All subsequent calls to [`Self::decode_each`],
    /// [`Self::push_and_drain_bounded`], and [`Self::finish`] fail closed with
    /// `ProtoError::InvalidFrame { reason: "decoder_poisoned" }`.
    ///
    /// # Errors
    ///
    /// Fails closed on a poisoned decoder, compressed frames, oversized frames, or any error
    /// returned by `on_frame`.
    pub fn decode_each<F>(&mut self, incoming: &[u8], on_frame: F) -> Result<(), ProtoError>
    where
        F: FnMut(&[u8]) -> Result<(), ProtoError>,
    {
        if self.poisoned {
            return Err(ProtoError::InvalidFrame {
                reason: "decoder_poisoned",
            });
        }
        self.decode_stream(incoming, None, on_frame).map(|_| ())
    }

    /// Incrementally decode up to `max_frames` complete frames from `incoming` (plus any
    /// previously buffered partial frame), returning the extracted payloads and the exact number
    /// of bytes consumed from `incoming`.
    ///
    /// # Error Contract
    ///
    /// - If the decoder is already poisoned, fails immediately with
    ///   `ProtoError::InvalidFrame { reason: "decoder_poisoned" }`.
    /// - Argument validation (`max_frames == 0`) runs before inspecting `incoming` and does
    ///   **not** poison an unpoisoned decoder.
    /// - Framing errors (compressed or oversized headers) latch [`Self::is_poisoned`] permanently.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidFrame`] if poisoned, [`ProtoError::LimitExceeded`] when
    /// `max_frames == 0`, or fails closed on compressed or oversized frame headers before
    /// buffering payload bytes.
    pub fn push_and_drain_bounded(
        &mut self,
        incoming: &[u8],
        max_frames: usize,
    ) -> Result<FrameDrainBatch, ProtoError> {
        if self.poisoned {
            return Err(ProtoError::InvalidFrame {
                reason: "decoder_poisoned",
            });
        }
        if max_frames == 0 {
            return Err(ProtoError::LimitExceeded {
                limit: "max_frames",
            });
        }
        let mut frames = Vec::new();
        let bytes_consumed = self.decode_stream(incoming, Some(max_frames), |payload| {
            frames.push(payload.to_vec());
            Ok(())
        })?;
        Ok(FrameDrainBatch {
            frames,
            bytes_consumed,
        })
    }

    fn decode_stream<F>(
        &mut self,
        incoming: &[u8],
        max_frames: Option<usize>,
        mut on_frame: F,
    ) -> Result<usize, ProtoError>
    where
        F: FnMut(&[u8]) -> Result<(), ProtoError>,
    {
        let mut rem = incoming;
        let mut emitted = 0usize;

        if !self.buffer.is_empty() {
            let need_hdr = GRPC_FRAME_HEADER_BYTES.saturating_sub(self.buffer.len());
            let take_hdr = need_hdr.min(rem.len());
            let (hdr_part, after_hdr_part) = rem.split_at_checked(take_hdr).unwrap_or((rem, &[]));
            self.buffer.extend_from_slice(hdr_part);
            rem = after_hdr_part;
            if self.buffer.len() < GRPC_FRAME_HEADER_BYTES {
                return Ok(incoming.len().saturating_sub(rem.len()));
            }
            let declared = match parse_grpc_frame_header(&self.buffer, self.max_message_bytes) {
                Ok(d) => d,
                Err(err) => {
                    self.poison();
                    return Err(err);
                }
            };
            // `declared <= self.max_message_bytes <= HARD_MAX_MESSAGE_BYTES` (64 MiB), so
            // `GRPC_FRAME_HEADER_BYTES + declared` cannot overflow `usize`, and `self.buffer`
            // holds strictly fewer than `total` bytes until the payload completes.
            let total = GRPC_FRAME_HEADER_BYTES.saturating_add(declared as usize);
            let need_payload = total.saturating_sub(self.buffer.len());
            let Some((payload_part, tail)) = rem.split_at_checked(need_payload) else {
                self.buffer.extend_from_slice(rem);
                return Ok(incoming.len());
            };
            self.buffer.extend_from_slice(payload_part);
            rem = tail;
            let frame_payload = self
                .buffer
                .get(GRPC_FRAME_HEADER_BYTES..total)
                .unwrap_or(&[]);
            let res = on_frame(frame_payload);
            self.buffer.clear();
            if let Err(err) = res {
                self.poison();
                return Err(err);
            }
            emitted += 1;
        }

        while !rem.is_empty() {
            if let Some(limit) = max_frames
                && emitted >= limit
            {
                break;
            }
            let Some((_header, after_header)) = rem.split_at_checked(GRPC_FRAME_HEADER_BYTES)
            else {
                self.buffer.extend_from_slice(rem);
                rem = &[];
                break;
            };
            let declared = match parse_grpc_frame_header(rem, self.max_message_bytes) {
                Ok(d) => d,
                Err(err) => {
                    self.poison();
                    return Err(err);
                }
            };
            let Some((payload, tail)) = after_header.split_at_checked(declared as usize) else {
                self.buffer.extend_from_slice(rem);
                rem = &[];
                break;
            };
            if let Err(err) = on_frame(payload) {
                self.poison();
                return Err(err);
            }
            rem = tail;
            emitted += 1;
        }

        Ok(incoming.len().saturating_sub(rem.len()))
    }

    /// Verify that the decoder is not poisoned and no truncated partial frame remains buffered
    /// when the transport stream ends.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidFrame`] (`"decoder_poisoned"`) if a prior error poisoned the
    /// decoder, or [`ProtoError::InvalidFrame`] (`"trailing_partial_frame"`) when trailing
    /// unparsed bytes remain in the buffer.
    pub const fn finish(&self) -> Result<(), ProtoError> {
        if self.poisoned {
            return Err(ProtoError::InvalidFrame {
                reason: "decoder_poisoned",
            });
        }
        if self.buffer.is_empty() {
            Ok(())
        } else {
            Err(ProtoError::InvalidFrame {
                reason: "trailing_partial_frame",
            })
        }
    }
}

/// Canonical gRPC status codes (`0..=16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum GrpcStatusCode {
    /// `0` — Success.
    Ok = 0,
    /// `1` — Operation cancelled (`observation_canceled`, HTTP 409).
    Cancelled = 1,
    /// `2` — Unknown error (`outcome_unknown`, HTTP 500).
    Unknown = 2,
    /// `3` — Invalid argument (`usage`, HTTP 400).
    InvalidArgument = 3,
    /// `4` — Deadline exceeded (`outcome_unknown`, HTTP 503).
    DeadlineExceeded = 4,
    /// `5` — Resource not found (`not_found`, HTTP 404).
    NotFound = 5,
    /// `6` — Resource already exists (`conflict`, HTTP 409).
    AlreadyExists = 6,
    /// `7` — Permission denied (`authorization`, HTTP 403).
    PermissionDenied = 7,
    /// `8` — Resource exhausted (`quota`, HTTP 429).
    ResourceExhausted = 8,
    /// `9` — Failed precondition (`precondition_failed`, HTTP 412).
    FailedPrecondition = 9,
    /// `10` — Aborted (`conflict`, HTTP 409).
    Aborted = 10,
    /// `11` — Out of range (`unsupported`, HTTP 422).
    OutOfRange = 11,
    /// `12` — Unimplemented (`capability_unavailable`, HTTP 422).
    Unimplemented = 12,
    /// `13` — Internal error (`internal`, HTTP 500).
    Internal = 13,
    /// `14` — Service unavailable (`unavailable`, HTTP 503).
    Unavailable = 14,
    /// `15` — Data loss (`integrity`, HTTP 500).
    DataLoss = 15,
    /// `16` — Unauthenticated (`authentication`, HTTP 401).
    Unauthenticated = 16,
}

/// Outer error category mapping for a non-OK [`GrpcStatusCode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcStatusMapping {
    /// Canonical `ErrorDetail.code` outer category.
    pub error_code: &'static str,
    /// Equivalent HTTP status code.
    pub http_status: u16,
}

impl GrpcStatusCode {
    /// All 16 non-OK gRPC status codes in numeric order (`1..=16`).
    pub const ALL_NON_OK: [Self; 16] = [
        Self::Cancelled,
        Self::Unknown,
        Self::InvalidArgument,
        Self::DeadlineExceeded,
        Self::NotFound,
        Self::AlreadyExists,
        Self::PermissionDenied,
        Self::ResourceExhausted,
        Self::FailedPrecondition,
        Self::Aborted,
        Self::OutOfRange,
        Self::Unimplemented,
        Self::Internal,
        Self::Unavailable,
        Self::DataLoss,
        Self::Unauthenticated,
    ];

    /// Numeric gRPC status code (`0..=16`).
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Parse a numeric gRPC status code (`0..=16`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidStatusCode`] for any integer outside `0..=16`.
    pub const fn from_i32(raw: i32) -> Result<Self, ProtoError> {
        match raw {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Cancelled),
            2 => Ok(Self::Unknown),
            3 => Ok(Self::InvalidArgument),
            4 => Ok(Self::DeadlineExceeded),
            5 => Ok(Self::NotFound),
            6 => Ok(Self::AlreadyExists),
            7 => Ok(Self::PermissionDenied),
            8 => Ok(Self::ResourceExhausted),
            9 => Ok(Self::FailedPrecondition),
            10 => Ok(Self::Aborted),
            11 => Ok(Self::OutOfRange),
            12 => Ok(Self::Unimplemented),
            13 => Ok(Self::Internal),
            14 => Ok(Self::Unavailable),
            15 => Ok(Self::DataLoss),
            16 => Ok(Self::Unauthenticated),
            other => Err(ProtoError::InvalidStatusCode(other)),
        }
    }

    /// Canonical uppercase gRPC status name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Cancelled => "CANCELLED",
            Self::Unknown => "UNKNOWN",
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::DeadlineExceeded => "DEADLINE_EXCEEDED",
            Self::NotFound => "NOT_FOUND",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::ResourceExhausted => "RESOURCE_EXHAUSTED",
            Self::FailedPrecondition => "FAILED_PRECONDITION",
            Self::Aborted => "ABORTED",
            Self::OutOfRange => "OUT_OF_RANGE",
            Self::Unimplemented => "UNIMPLEMENTED",
            Self::Internal => "INTERNAL",
            Self::Unavailable => "UNAVAILABLE",
            Self::DataLoss => "DATA_LOSS",
            Self::Unauthenticated => "UNAUTHENTICATED",
        }
    }

    /// Normative outer `ErrorDetail.code` and HTTP status mapping for non-OK status codes.
    ///
    /// Returns `None` for [`Self::Ok`].
    #[must_use]
    pub const fn error_mapping(self) -> Option<GrpcStatusMapping> {
        match self {
            Self::Ok => None,
            Self::InvalidArgument => Some(GrpcStatusMapping {
                error_code: "usage",
                http_status: 400,
            }),
            Self::Unauthenticated => Some(GrpcStatusMapping {
                error_code: "authentication",
                http_status: 401,
            }),
            Self::PermissionDenied => Some(GrpcStatusMapping {
                error_code: "authorization",
                http_status: 403,
            }),
            Self::NotFound => Some(GrpcStatusMapping {
                error_code: "not_found",
                http_status: 404,
            }),
            Self::AlreadyExists | Self::Aborted => Some(GrpcStatusMapping {
                error_code: "conflict",
                http_status: 409,
            }),
            Self::FailedPrecondition => Some(GrpcStatusMapping {
                error_code: "precondition_failed",
                http_status: 412,
            }),
            Self::OutOfRange => Some(GrpcStatusMapping {
                error_code: "unsupported",
                http_status: 422,
            }),
            Self::Unimplemented => Some(GrpcStatusMapping {
                error_code: "capability_unavailable",
                http_status: 422,
            }),
            Self::ResourceExhausted => Some(GrpcStatusMapping {
                error_code: "quota",
                http_status: 429,
            }),
            Self::Internal => Some(GrpcStatusMapping {
                error_code: "internal",
                http_status: 500,
            }),
            Self::Unknown => Some(GrpcStatusMapping {
                error_code: "outcome_unknown",
                http_status: 500,
            }),
            Self::DataLoss => Some(GrpcStatusMapping {
                error_code: "integrity",
                http_status: 500,
            }),
            Self::Unavailable => Some(GrpcStatusMapping {
                error_code: "unavailable",
                http_status: 503,
            }),
            Self::DeadlineExceeded => Some(GrpcStatusMapping {
                error_code: "outcome_unknown",
                http_status: 503,
            }),
            Self::Cancelled => Some(GrpcStatusMapping {
                error_code: "observation_canceled",
                http_status: 409,
            }),
        }
    }
}

/// Whether a cancellation or timeout occurred after request submission so that target state
/// outcome is ambiguous until durably queried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutcomeAmbiguity {
    /// Failure occurred before submission or with a definite non-ambiguous target outcome.
    Definite,
    /// Failure occurred after submission; caller must query durable outcome before deciding
    /// whether to retry.
    PostSubmissionAmbiguous,
}

/// Validate error-precedence consistency between an enclosing gRPC status code and an inner
/// `ErrorDetail`.
///
/// Enforces that:
/// - `OK` never carries an error detail,
/// - `ErrorDetail.code` matches either the status's outer category or a permitted domain-specific
///   refinement (`crypto_profile_unavailable`, `protocol_incompatible`, `integrity`, `safety`,
///   `blocked`, `safety_unknown`, `independent_authorization_unavailable`) consistent with that
///   status category (never a contradictory category from a different status),
/// - `DEADLINE_EXCEEDED` always carries `RetryClass::QueryOutcome`, and
/// - `CANCELLED` carries `RetryClass::QueryOutcome` whenever `ambiguity` is
///   [`OutcomeAmbiguity::PostSubmissionAmbiguous`].
///
/// # Errors
///
/// Returns [`ProtoError::StatusCategoryMismatch`] when the gRPC status and `ErrorDetail`
/// contradict each other.
pub fn validate_error_precedence(
    status: GrpcStatusCode,
    detail: &ErrorDetail,
    ambiguity: OutcomeAmbiguity,
) -> Result<(), ProtoError> {
    let Some(mapping) = status.error_mapping() else {
        return Err(ProtoError::StatusCategoryMismatch {
            status: status.as_str(),
            detail_code: crate::error::bound_diagnostic_string(&detail.code),
        });
    };

    let code = detail.code.as_str();
    let category_ok = if code == mapping.error_code {
        true
    } else {
        match status {
            GrpcStatusCode::FailedPrecondition => matches!(
                code,
                "crypto_profile_unavailable"
                    | "protocol_incompatible"
                    | "safety"
                    | "blocked"
                    | "safety_unknown"
                    | "independent_authorization_unavailable"
            ),
            GrpcStatusCode::OutOfRange | GrpcStatusCode::Unimplemented => matches!(
                code,
                "crypto_profile_unavailable"
                    | "protocol_incompatible"
                    | "independent_authorization_unavailable"
            ),
            GrpcStatusCode::InvalidArgument => {
                matches!(code, "protocol_incompatible" | "integrity")
            }
            GrpcStatusCode::PermissionDenied => {
                matches!(code, "independent_authorization_unavailable")
            }
            _ => false,
        }
    };

    if !category_ok {
        return Err(ProtoError::StatusCategoryMismatch {
            status: status.as_str(),
            detail_code: crate::error::bound_diagnostic_string(&detail.code),
        });
    }

    let requires_query_outcome = matches!(status, GrpcStatusCode::DeadlineExceeded)
        || (matches!(status, GrpcStatusCode::Cancelled)
            && matches!(ambiguity, OutcomeAmbiguity::PostSubmissionAmbiguous));
    if requires_query_outcome && !matches!(detail.retry_class, RetryClass::QueryOutcome) {
        return Err(ProtoError::StatusCategoryMismatch {
            status: status.as_str(),
            detail_code: detail.retry_class.as_str().to_string(),
        });
    }

    Ok(())
}

/// State machine enforcing the single-terminal-outcome invariant on server streams (`WatchWork`).
///
/// A stream may emit zero or more success carriers, followed by at most one terminal outcome
/// (either an application `ErrorCarrier` followed by `OK` trailers, or non-`OK` trailers with
/// `Status`). Any subsequent item or second terminal outcome fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamTerminationState {
    terminal_emitted: bool,
    emitted_app_error: bool,
}

impl StreamTerminationState {
    /// Construct a fresh open stream state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            terminal_emitted: false,
            emitted_app_error: false,
        }
    }

    /// Record a normal success item on the stream.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::StreamAlreadyTerminated`] if a terminal outcome was already observed.
    pub const fn observe_success_item(&mut self) -> Result<(), ProtoError> {
        if self.terminal_emitted {
            return Err(ProtoError::StreamAlreadyTerminated);
        }
        Ok(())
    }

    /// Record an in-band application terminal `ErrorCarrier` on the stream.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::StreamAlreadyTerminated`] if a terminal outcome was already observed.
    pub const fn observe_app_error(&mut self) -> Result<(), ProtoError> {
        if self.terminal_emitted {
            return Err(ProtoError::StreamAlreadyTerminated);
        }
        self.terminal_emitted = true;
        self.emitted_app_error = true;
        Ok(())
    }

    /// Record the closing gRPC trailer status.
    ///
    /// An `OK` trailer is valid either after normal items or after a single in-band application
    /// `ErrorCarrier`. A non-`OK` trailer after an in-band application `ErrorCarrier` (or after
    /// another closing trailer) is a forbidden second terminal outcome.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::StreamAlreadyTerminated`] on duplicate or conflicting terminal
    /// outcomes.
    pub const fn observe_trailers(&mut self, status: GrpcStatusCode) -> Result<(), ProtoError> {
        match status {
            GrpcStatusCode::Ok => {
                if self.terminal_emitted && !self.emitted_app_error {
                    return Err(ProtoError::StreamAlreadyTerminated);
                }
                self.terminal_emitted = true;
                self.emitted_app_error = false;
                Ok(())
            }
            _ => {
                if self.terminal_emitted {
                    return Err(ProtoError::StreamAlreadyTerminated);
                }
                self.terminal_emitted = true;
                Ok(())
            }
        }
    }

    /// Whether the stream has reached a terminal outcome.
    #[must_use]
    pub const fn is_terminated(&self) -> bool {
        self.terminal_emitted
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(18)]
    fn kani_grpc_frame_rejects_compression_and_truncation() {
        let len: usize = kani::any();
        kani::assume(len <= 16);
        let max_bytes: u32 = kani::any();
        kani::assume(
            max_bytes <= 16
                || max_bytes == HARD_MAX_MESSAGE_BYTES
                || max_bytes == HARD_MAX_MESSAGE_BYTES + 1,
        );

        let mut buf = [0u8; 16];
        let mut idx = 0usize;
        while idx < len {
            buf[idx] = kani::any();
            idx += 1;
        }
        let slice = &buf[..len];

        let decoded = decode_grpc_frame(slice, max_bytes);
        if max_bytes == 0 || max_bytes > HARD_MAX_MESSAGE_BYTES {
            assert!(matches!(
                decoded,
                Err(ProtoError::LimitExceeded {
                    limit: "max_message_bytes"
                })
            ));
        } else if len < GRPC_FRAME_HEADER_BYTES {
            assert!(matches!(
                decoded,
                Err(ProtoError::InvalidFrame {
                    reason: "truncated_header"
                })
            ));
        } else if slice[0] != 0 {
            assert!(matches!(
                decoded,
                Err(ProtoError::CompressedFrameForbidden { .. })
            ));
        } else {
            let declared = u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]);
            if declared > max_bytes {
                assert!(matches!(decoded, Err(ProtoError::MessageTooLarge { .. })));
            } else if len == GRPC_FRAME_HEADER_BYTES + declared as usize {
                assert!(decoded.is_ok());
                if let Ok(payload) = decoded {
                    assert_eq!(payload.len(), declared as usize);
                    let expected = &slice[GRPC_FRAME_HEADER_BYTES..];
                    let mut i = 0usize;
                    while i < payload.len() {
                        assert_eq!(payload[i], expected[i]);
                        i += 1;
                    }
                }
            } else {
                assert!(matches!(decoded, Err(ProtoError::InvalidFrame { .. })));
            }
        }
        kani::cover!(decoded.is_ok(), "valid uncompressed frame accepted");
        kani::cover!(
            matches!(decoded, Err(ProtoError::CompressedFrameForbidden { .. })),
            "compressed frame rejected"
        );
        kani::cover!(
            matches!(
                decoded,
                Err(ProtoError::LimitExceeded {
                    limit: "max_message_bytes"
                })
            ),
            "invalid max_message_bytes rejected"
        );
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_grpc_stream_decoder_split_invariance() {
        let split: usize = kani::any();
        kani::assume(split <= 12);
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let frame_stream = [
            0x00, 0x00, 0x00, 0x00, 0x01, b0, // frame 1 (1 byte)
            0x00, 0x00, 0x00, 0x00, 0x01, b1, // frame 2 (1 byte)
        ];

        let mut dec = match GrpcFrameDecoder::new(8) {
            Ok(d) => d,
            Err(_) => return,
        };
        let mut seen = 0usize;
        let first = dec.decode_each(&frame_stream[..split], |p| {
            assert_eq!(p.len(), 1);
            if seen == 0 {
                assert_eq!(p[0], b0);
            } else {
                assert_eq!(p[0], b1);
            }
            seen += 1;
            Ok(())
        });
        assert!(first.is_ok());
        assert!(dec.buffered_len() <= 8 + GRPC_FRAME_HEADER_BYTES);
        let second = dec.decode_each(&frame_stream[split..], |p| {
            assert_eq!(p.len(), 1);
            if seen == 0 {
                assert_eq!(p[0], b0);
            } else {
                assert_eq!(p[0], b1);
            }
            seen += 1;
            Ok(())
        });
        assert!(second.is_ok());
        assert_eq!(seen, 2);
        assert!(dec.finish().is_ok());
        assert!(!dec.is_poisoned());
        kani::cover!(
            seen == 2 && split == 3,
            "mid-header split decodes two frames"
        );
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_grpc_stream_decoder_poison_latch() {
        let flag: u8 = kani::any();
        kani::assume(flag != 0);
        let payload_byte: u8 = kani::any();
        let good_frame = [0x00, 0x00, 0x00, 0x00, 0x01, payload_byte];
        let bad = [flag, 0x00, 0x00, 0x00, 0x01, 0xAA];

        let mut bad_dec = match GrpcFrameDecoder::new(8) {
            Ok(d) => d,
            Err(_) => return,
        };
        assert!(matches!(
            bad_dec.decode_each(&bad, |_| Ok(())),
            Err(ProtoError::CompressedFrameForbidden { flag: f }) if f == flag
        ));
        assert!(bad_dec.is_poisoned());
        assert_eq!(bad_dec.buffered_len(), 0);
        // Check `"decoder_poisoned"` without triggering a 16-byte `memcmp` loop under `unwind(4)`.
        let assert_poisoned = |res: Result<_, ProtoError>| {
            assert!(matches!(
                res,
                Err(ProtoError::InvalidFrame { reason })
                    if reason.len() == 16
                        && reason.as_bytes()[0] == b'd'
                        && reason.as_bytes()[7] == b'_'
                        && reason.as_bytes()[8] == b'p'
                        && reason.as_bytes()[15] == b'd'
            ));
        };
        assert_poisoned(bad_dec.decode_each(&good_frame, |_| Ok(())));
        assert_poisoned(bad_dec.finish());
        kani::cover!(
            bad_dec.is_poisoned(),
            "compressed frame poisons decoder permanently"
        );
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use super::*;

    fn sample_detail(code: &str, retry_class: RetryClass) -> ErrorDetail {
        ErrorDetail {
            code: code.to_string(),
            message_key: "msg.key".to_string(),
            details: BTreeMap::new(),
            correlation_id: "corr-1".to_string(),
            retry_class,
            retry_after_ms: None,
        }
    }

    #[test]
    fn transport_binding_parsing_alpn_and_policy_preference_selection() {
        assert_eq!(TransportBinding::ALL.len(), 2);
        assert_eq!(TransportBinding::H3MunioGrpcV1.as_str(), "h3-munio-grpc-v1");
        assert_eq!(TransportBinding::H3MunioGrpcV1.alpn(), "h3");
        assert_eq!(TransportBinding::H2GrpcV1.as_str(), "h2-grpc-v1");
        assert_eq!(TransportBinding::H2GrpcV1.alpn(), "h2");
        assert_eq!(
            TransportBinding::parse("h3-munio-grpc-v1"),
            Some(TransportBinding::H3MunioGrpcV1)
        );
        assert_eq!(
            TransportBinding::parse("h2-grpc-v1"),
            Some(TransportBinding::H2GrpcV1)
        );
        assert_eq!(TransportBinding::parse("h2c"), None);

        assert_eq!(
            select_transport_binding(
                &[TransportBinding::H2GrpcV1, TransportBinding::H3MunioGrpcV1],
                &[TransportBinding::H3MunioGrpcV1, TransportBinding::H2GrpcV1],
            ),
            Ok(TransportBinding::H3MunioGrpcV1)
        );
        assert_eq!(
            select_transport_binding(
                &[TransportBinding::H2GrpcV1],
                &[TransportBinding::H3MunioGrpcV1, TransportBinding::H2GrpcV1],
            ),
            Ok(TransportBinding::H2GrpcV1)
        );
        assert_eq!(
            select_transport_binding(
                &[TransportBinding::H2GrpcV1],
                &[TransportBinding::H3MunioGrpcV1],
            ),
            Err(ProtoError::ProtocolIncompatible {
                reason: "no_compatible_transport_binding"
            })
        );
    }

    #[test]
    fn grpc_frame_encode_decode_and_streaming_boundaries() {
        let frame = encode_grpc_frame(b"hello", 16).unwrap_or_default();
        assert_eq!(
            frame,
            [0x00, 0x00, 0x00, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o']
        );
        assert_eq!(decode_grpc_frame(&frame, 16), Ok(b"hello".as_slice()));
        assert_eq!(decode_grpc_frame(&frame, 5), Ok(b"hello".as_slice()));

        assert_eq!(
            encode_grpc_frame(b"hello", 4),
            Err(ProtoError::MessageTooLarge {
                actual: 5,
                limit: 4
            })
        );
        assert_eq!(
            decode_grpc_frame(&frame[..4], 16),
            Err(ProtoError::InvalidFrame {
                reason: "truncated_header"
            })
        );
        assert_eq!(
            decode_grpc_frame(&frame[..9], 16),
            Err(ProtoError::InvalidFrame {
                reason: "truncated_payload"
            })
        );
        let mut trailing = frame.clone();
        trailing.push(0x99);
        assert_eq!(
            decode_grpc_frame(&trailing, 16),
            Err(ProtoError::InvalidFrame {
                reason: "trailing_bytes"
            })
        );
        let mut compressed = frame.clone();
        compressed[0] = 0x01;
        assert_eq!(
            decode_grpc_frame(&compressed, 16),
            Err(ProtoError::CompressedFrameForbidden { flag: 1 })
        );
        assert_eq!(
            decode_grpc_frame(&frame, 4),
            Err(ProtoError::MessageTooLarge {
                actual: 5,
                limit: 4
            })
        );

        assert_eq!(
            GrpcFrameDecoder::new(0).err(),
            Some(ProtoError::LimitExceeded {
                limit: "max_message_bytes"
            })
        );
        assert!(GrpcFrameDecoder::new(HARD_MAX_MESSAGE_BYTES).is_ok());
        assert_eq!(
            GrpcFrameDecoder::new(HARD_MAX_MESSAGE_BYTES + 1).err(),
            Some(ProtoError::LimitExceeded {
                limit: "max_message_bytes"
            })
        );
        assert_eq!(
            GrpcFrameDecoder::new(u32::MAX).err(),
            Some(ProtoError::LimitExceeded {
                limit: "max_message_bytes"
            })
        );

        // Hard ceiling and zero limit enforced at all free framing entry points too.
        assert!(encode_grpc_frame(b"ok", HARD_MAX_MESSAGE_BYTES).is_ok());
        assert_eq!(
            parse_grpc_frame_header(&frame, HARD_MAX_MESSAGE_BYTES),
            Ok(5)
        );
        assert_eq!(
            decode_grpc_frame(&frame, HARD_MAX_MESSAGE_BYTES),
            Ok(b"hello".as_slice())
        );
        for bad_limit in [0, HARD_MAX_MESSAGE_BYTES + 1, u32::MAX] {
            let expected_err = ProtoError::LimitExceeded {
                limit: "max_message_bytes",
            };
            assert_eq!(
                encode_grpc_frame(b"ok", bad_limit),
                Err(expected_err.clone())
            );
            assert_eq!(
                parse_grpc_frame_header(&frame, bad_limit),
                Err(expected_err.clone())
            );
            assert_eq!(decode_grpc_frame(&frame, bad_limit), Err(expected_err));
        }

        let mut decoder = GrpcFrameDecoder::new(16).unwrap_or(GrpcFrameDecoder {
            max_message_bytes: 16,
            buffer: Vec::new(),
            poisoned: false,
        });
        // Argument validation error (max_frames == 0) does NOT poison an unpoisoned decoder.
        assert_eq!(
            decoder.push_and_drain_bounded(&frame, 0),
            Err(ProtoError::LimitExceeded {
                limit: "max_frames"
            })
        );
        assert!(!decoder.is_poisoned());
        assert_eq!(
            decoder.push_and_drain_bounded(&frame[..3], 4),
            Ok(FrameDrainBatch {
                frames: Vec::new(),
                bytes_consumed: 3,
            })
        );
        assert_eq!(decoder.buffered_len(), 3);
        assert_eq!(
            decoder.finish(),
            Err(ProtoError::InvalidFrame {
                reason: "trailing_partial_frame"
            })
        );
        let frame2 = encode_grpc_frame(b"ab", 16).unwrap_or_default();
        let mut rest = frame[3..].to_vec();
        rest.extend_from_slice(&frame2);
        let drained = decoder.push_and_drain_bounded(&rest, 8);
        assert_eq!(
            drained,
            Ok(FrameDrainBatch {
                frames: alloc::vec![b"hello".to_vec(), b"ab".to_vec()],
                bytes_consumed: rest.len(),
            })
        );
        assert_eq!(decoder.buffered_len(), 0);
        assert_eq!(decoder.finish(), Ok(()));

        // Unbuffered compressed header poisons the decoder permanently.
        assert_eq!(
            decoder.decode_each(&compressed, |_| Ok(())),
            Err(ProtoError::CompressedFrameForbidden { flag: 1 })
        );
        assert!(decoder.is_poisoned());
        assert_eq!(decoder.buffered_len(), 0);
        let poisoned_err = ProtoError::InvalidFrame {
            reason: "decoder_poisoned",
        };
        assert_eq!(
            decoder.decode_each(&frame, |_| Ok(())),
            Err(poisoned_err.clone())
        );
        assert_eq!(
            decoder.push_and_drain_bounded(&frame, 1),
            Err(poisoned_err.clone())
        );
        assert_eq!(
            decoder.push_and_drain_bounded(&frame, 0),
            Err(poisoned_err.clone())
        );
        assert_eq!(decoder.finish(), Err(poisoned_err.clone()));

        // Buffered compressed header split across chunks also poisons the decoder permanently.
        let mut split_bad = GrpcFrameDecoder::new(16).unwrap_or(GrpcFrameDecoder {
            max_message_bytes: 16,
            buffer: Vec::new(),
            poisoned: false,
        });
        assert_eq!(split_bad.decode_each(&compressed[..2], |_| Ok(())), Ok(()));
        assert_eq!(split_bad.buffered_len(), 2);
        assert_eq!(
            split_bad.decode_each(&compressed[2..], |_| Ok(())),
            Err(ProtoError::CompressedFrameForbidden { flag: 1 })
        );
        assert!(split_bad.is_poisoned());
        assert_eq!(split_bad.buffered_len(), 0);
        assert_eq!(
            split_bad.decode_each(&frame, |_| Ok(())),
            Err(poisoned_err.clone())
        );
        assert_eq!(
            split_bad.push_and_drain_bounded(&frame, 1),
            Err(poisoned_err.clone())
        );
        assert_eq!(split_bad.finish(), Err(poisoned_err.clone()));

        // Oversized header rejected immediately before buffering payload and poisons decoder.
        let mut decoder2 = GrpcFrameDecoder::new(8).unwrap_or(GrpcFrameDecoder {
            max_message_bytes: 8,
            buffer: Vec::new(),
            poisoned: false,
        });
        let oversized_hdr = [0x00, 0x00, 0x00, 0x00, 0x09, 0xAA, 0xBB];
        assert_eq!(
            decoder2.decode_each(&oversized_hdr, |_| Ok(())),
            Err(ProtoError::MessageTooLarge {
                actual: 9,
                limit: 8
            })
        );
        assert!(decoder2.is_poisoned());
        assert_eq!(decoder2.buffered_len(), 0);
        assert_eq!(decoder2.finish(), Err(poisoned_err.clone()));

        // Buffered callback failure also poisons the decoder permanently.
        let mut cb_buf_dec = GrpcFrameDecoder::new(16).unwrap_or(GrpcFrameDecoder {
            max_message_bytes: 16,
            buffer: Vec::new(),
            poisoned: false,
        });
        assert_eq!(cb_buf_dec.decode_each(&frame[..4], |_| Ok(())), Ok(()));
        assert_eq!(cb_buf_dec.buffered_len(), 4);
        assert_eq!(
            cb_buf_dec.decode_each(&frame[4..], |_| Err(ProtoError::StreamAlreadyTerminated)),
            Err(ProtoError::StreamAlreadyTerminated)
        );
        assert!(cb_buf_dec.is_poisoned());
        assert_eq!(cb_buf_dec.buffered_len(), 0);
        assert_eq!(
            cb_buf_dec.decode_each(&frame, |_| Ok(())),
            Err(poisoned_err.clone())
        );
        assert_eq!(
            cb_buf_dec.push_and_drain_bounded(&frame, 1),
            Err(poisoned_err.clone())
        );
        assert_eq!(cb_buf_dec.finish(), Err(poisoned_err));
    }

    #[test]
    fn streaming_decoder_is_partition_invariant_and_handles_large_coalesced_batches() {
        let payloads: [&[u8]; 4] = [b"alpha", b"", b"01234567", b"omega"];
        let mut stream = Vec::new();
        for p in payloads {
            stream.extend_from_slice(&encode_grpc_frame(p, 8).unwrap_or_default());
        }
        let expected: Vec<Vec<u8>> = payloads.iter().map(|p| p.to_vec()).collect();

        // Single-cut partition invariance across every byte offset (0..=stream.len()).
        for cut in 0..=stream.len() {
            let mut dec = GrpcFrameDecoder::new(8).unwrap_or(GrpcFrameDecoder {
                max_message_bytes: 8,
                buffer: Vec::new(),
                poisoned: false,
            });
            let mut got = Vec::new();
            assert_eq!(
                dec.decode_each(&stream[..cut], |p| {
                    got.push(p.to_vec());
                    Ok(())
                }),
                Ok(())
            );
            assert!(dec.buffered_len() <= 8 + GRPC_FRAME_HEADER_BYTES);
            assert_eq!(
                dec.decode_each(&stream[cut..], |p| {
                    got.push(p.to_vec());
                    Ok(())
                }),
                Ok(())
            );
            assert_eq!(dec.finish(), Ok(()));
            assert_eq!(got, expected);
        }

        // Two-cut partition invariance including mid-payload partial continuations.
        for cut1 in (0..stream.len()).step_by(3) {
            for cut2 in (cut1..=stream.len()).step_by(3) {
                let mut dec = GrpcFrameDecoder::new(8).unwrap_or(GrpcFrameDecoder {
                    max_message_bytes: 8,
                    buffer: Vec::new(),
                    poisoned: false,
                });
                let mut got = Vec::new();
                for chunk in [&stream[..cut1], &stream[cut1..cut2], &stream[cut2..]] {
                    assert_eq!(
                        dec.decode_each(chunk, |p| {
                            got.push(p.to_vec());
                            Ok(())
                        }),
                        Ok(())
                    );
                    assert!(dec.buffered_len() <= 8 + GRPC_FRAME_HEADER_BYTES);
                }
                assert_eq!(dec.finish(), Ok(()));
                assert_eq!(got, expected);
            }
        }

        // Bounded drain with max_frames = 1 resumes cleanly via bytes_consumed.
        let mut bounded_dec = GrpcFrameDecoder::new(8).unwrap_or(GrpcFrameDecoder {
            max_message_bytes: 8,
            buffer: Vec::new(),
            poisoned: false,
        });
        let mut cursor = 0usize;
        let mut bounded_got = Vec::new();
        while cursor < stream.len() {
            let batch = bounded_dec.push_and_drain_bounded(&stream[cursor..], 1);
            assert!(batch.is_ok());
            if let Ok(b) = batch {
                assert!(b.bytes_consumed > 0);
                assert!(b.frames.len() <= 1);
                bounded_got.extend(b.frames);
                cursor += b.bytes_consumed;
            }
        }
        assert_eq!(bounded_dec.finish(), Ok(()));
        assert_eq!(bounded_got, expected);

        // Large coalesced batch (> 2 * max_buf, 1200 frames) decodes in one pass without
        // rejecting valid coalesced frames or performing quadratic front-drains.
        let small_frame = encode_grpc_frame(b"xy", 8).unwrap_or_default();
        let mut many = Vec::with_capacity(small_frame.len() * 1200);
        for _ in 0..1200 {
            many.extend_from_slice(&small_frame);
        }
        let mut fast_dec = GrpcFrameDecoder::new(8).unwrap_or(GrpcFrameDecoder {
            max_message_bytes: 8,
            buffer: Vec::new(),
            poisoned: false,
        });
        let mut count = 0usize;
        assert_eq!(
            fast_dec.decode_each(&many, |p| {
                assert_eq!(p, b"xy");
                count += 1;
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(count, 1200);
        assert_eq!(fast_dec.buffered_len(), 0);
        assert_eq!(fast_dec.finish(), Ok(()));

        // Unbuffered callback error propagates cleanly, clears buffer, and poisons decoder.
        let mut err_dec = GrpcFrameDecoder::new(8).unwrap_or(GrpcFrameDecoder {
            max_message_bytes: 8,
            buffer: Vec::new(),
            poisoned: false,
        });
        assert_eq!(
            err_dec.decode_each(&stream, |_| Err(ProtoError::StreamAlreadyTerminated)),
            Err(ProtoError::StreamAlreadyTerminated)
        );
        assert!(err_dec.is_poisoned());
        assert_eq!(err_dec.buffered_len(), 0);
        assert_eq!(
            err_dec.decode_each(&stream, |_| Ok(())),
            Err(ProtoError::InvalidFrame {
                reason: "decoder_poisoned"
            })
        );
        assert_eq!(
            err_dec.finish(),
            Err(ProtoError::InvalidFrame {
                reason: "decoder_poisoned"
            })
        );
    }

    #[test]
    fn grpc_status_mapping_and_error_precedence_rules() {
        assert_eq!(GrpcStatusCode::from_i32(0), Ok(GrpcStatusCode::Ok));
        assert_eq!(GrpcStatusCode::Ok.as_i32(), 0);
        assert_eq!(GrpcStatusCode::Ok.as_str(), "OK");
        assert_eq!(GrpcStatusCode::Ok.error_mapping(), None);
        assert_eq!(
            GrpcStatusCode::from_i32(-1),
            Err(ProtoError::InvalidStatusCode(-1))
        );
        assert_eq!(
            GrpcStatusCode::from_i32(17),
            Err(ProtoError::InvalidStatusCode(17))
        );

        let expected = [
            (
                GrpcStatusCode::Cancelled,
                1,
                "CANCELLED",
                "observation_canceled",
                409,
            ),
            (
                GrpcStatusCode::Unknown,
                2,
                "UNKNOWN",
                "outcome_unknown",
                500,
            ),
            (
                GrpcStatusCode::InvalidArgument,
                3,
                "INVALID_ARGUMENT",
                "usage",
                400,
            ),
            (
                GrpcStatusCode::DeadlineExceeded,
                4,
                "DEADLINE_EXCEEDED",
                "outcome_unknown",
                503,
            ),
            (GrpcStatusCode::NotFound, 5, "NOT_FOUND", "not_found", 404),
            (
                GrpcStatusCode::AlreadyExists,
                6,
                "ALREADY_EXISTS",
                "conflict",
                409,
            ),
            (
                GrpcStatusCode::PermissionDenied,
                7,
                "PERMISSION_DENIED",
                "authorization",
                403,
            ),
            (
                GrpcStatusCode::ResourceExhausted,
                8,
                "RESOURCE_EXHAUSTED",
                "quota",
                429,
            ),
            (
                GrpcStatusCode::FailedPrecondition,
                9,
                "FAILED_PRECONDITION",
                "precondition_failed",
                412,
            ),
            (GrpcStatusCode::Aborted, 10, "ABORTED", "conflict", 409),
            (
                GrpcStatusCode::OutOfRange,
                11,
                "OUT_OF_RANGE",
                "unsupported",
                422,
            ),
            (
                GrpcStatusCode::Unimplemented,
                12,
                "UNIMPLEMENTED",
                "capability_unavailable",
                422,
            ),
            (GrpcStatusCode::Internal, 13, "INTERNAL", "internal", 500),
            (
                GrpcStatusCode::Unavailable,
                14,
                "UNAVAILABLE",
                "unavailable",
                503,
            ),
            (GrpcStatusCode::DataLoss, 15, "DATA_LOSS", "integrity", 500),
            (
                GrpcStatusCode::Unauthenticated,
                16,
                "UNAUTHENTICATED",
                "authentication",
                401,
            ),
        ];

        for (code, num, name, err_code, http) in expected {
            assert_eq!(GrpcStatusCode::from_i32(num), Ok(code));
            assert_eq!(code.as_i32(), num);
            assert_eq!(code.as_str(), name);
            let m = code.error_mapping();
            assert_eq!(
                m,
                Some(GrpcStatusMapping {
                    error_code: err_code,
                    http_status: http
                })
            );
            let retry = if code == GrpcStatusCode::DeadlineExceeded {
                RetryClass::QueryOutcome
            } else {
                RetryClass::Never
            };
            assert_eq!(
                validate_error_precedence(
                    code,
                    &sample_detail(err_code, retry),
                    OutcomeAmbiguity::Definite
                ),
                Ok(())
            );
        }

        // Post-submission ambiguous CANCELLED requires RetryClass::QueryOutcome; definite allows Never.
        assert_eq!(
            validate_error_precedence(
                GrpcStatusCode::Cancelled,
                &sample_detail("observation_canceled", RetryClass::Never),
                OutcomeAmbiguity::Definite,
            ),
            Ok(())
        );
        assert_eq!(
            validate_error_precedence(
                GrpcStatusCode::Cancelled,
                &sample_detail("observation_canceled", RetryClass::QueryOutcome),
                OutcomeAmbiguity::PostSubmissionAmbiguous,
            ),
            Ok(())
        );
        assert_eq!(
            validate_error_precedence(
                GrpcStatusCode::Cancelled,
                &sample_detail("observation_canceled", RetryClass::Never),
                OutcomeAmbiguity::PostSubmissionAmbiguous,
            ),
            Err(ProtoError::StatusCategoryMismatch {
                status: "CANCELLED",
                detail_code: "never".to_string(),
            })
        );

        // Permitted domain refinements.
        assert_eq!(
            validate_error_precedence(
                GrpcStatusCode::FailedPrecondition,
                &sample_detail("crypto_profile_unavailable", RetryClass::AfterOperator),
                OutcomeAmbiguity::Definite,
            ),
            Ok(())
        );
        assert_eq!(
            validate_error_precedence(
                GrpcStatusCode::FailedPrecondition,
                &sample_detail("safety_unknown", RetryClass::AfterOperator),
                OutcomeAmbiguity::Definite,
            ),
            Ok(())
        );
        assert_eq!(
            validate_error_precedence(
                GrpcStatusCode::OutOfRange,
                &sample_detail("protocol_incompatible", RetryClass::AfterOperator),
                OutcomeAmbiguity::Definite,
            ),
            Ok(())
        );
        assert_eq!(
            validate_error_precedence(
                GrpcStatusCode::InvalidArgument,
                &sample_detail("integrity", RetryClass::Never),
                OutcomeAmbiguity::Definite,
            ),
            Ok(())
        );
        assert_eq!(
            validate_error_precedence(
                GrpcStatusCode::PermissionDenied,
                &sample_detail(
                    "independent_authorization_unavailable",
                    RetryClass::AfterOperator
                ),
                OutcomeAmbiguity::Definite,
            ),
            Ok(())
        );

        // Contradictory categories and OK with error detail rejected.
        assert!(
            validate_error_precedence(
                GrpcStatusCode::Ok,
                &sample_detail("usage", RetryClass::Never),
                OutcomeAmbiguity::Definite,
            )
            .is_err()
        );
        assert!(
            validate_error_precedence(
                GrpcStatusCode::Unauthenticated,
                &sample_detail("not_found", RetryClass::Never),
                OutcomeAmbiguity::Definite,
            )
            .is_err()
        );
        assert!(
            validate_error_precedence(
                GrpcStatusCode::DeadlineExceeded,
                &sample_detail("outcome_unknown", RetryClass::Never),
                OutcomeAmbiguity::Definite,
            )
            .is_err()
        );
        assert!(
            validate_error_precedence(
                GrpcStatusCode::DeadlineExceeded,
                &sample_detail("outcome_unknown", RetryClass::Backoff),
                OutcomeAmbiguity::PostSubmissionAmbiguous,
            )
            .is_err()
        );
    }

    #[test]
    fn stream_termination_enforces_single_terminal_outcome() {
        // Path A: items -> app ErrorCarrier -> OK trailers (valid); second item/trailer rejected.
        let mut s = StreamTerminationState::new();
        assert!(!s.is_terminated());
        assert_eq!(s.observe_success_item(), Ok(()));
        assert_eq!(s.observe_app_error(), Ok(()));
        assert!(s.is_terminated());
        assert_eq!(
            s.observe_success_item(),
            Err(ProtoError::StreamAlreadyTerminated)
        );
        assert_eq!(
            s.observe_app_error(),
            Err(ProtoError::StreamAlreadyTerminated)
        );
        assert_eq!(
            s.observe_trailers(GrpcStatusCode::Unavailable),
            Err(ProtoError::StreamAlreadyTerminated)
        );
        assert_eq!(s.observe_trailers(GrpcStatusCode::Ok), Ok(()));
        assert_eq!(
            s.observe_trailers(GrpcStatusCode::Ok),
            Err(ProtoError::StreamAlreadyTerminated)
        );

        // Path B: items -> non-OK trailers directly (valid); anything after rejected.
        let mut s2 = StreamTerminationState::default();
        assert_eq!(s2.observe_success_item(), Ok(()));
        assert_eq!(s2.observe_trailers(GrpcStatusCode::Unavailable), Ok(()));
        assert!(s2.is_terminated());
        assert_eq!(
            s2.observe_trailers(GrpcStatusCode::Ok),
            Err(ProtoError::StreamAlreadyTerminated)
        );
        assert_eq!(
            s2.observe_trailers(GrpcStatusCode::Unavailable),
            Err(ProtoError::StreamAlreadyTerminated)
        );

        // Path C: normal completion with OK trailers -> second OK rejected.
        let mut s3 = StreamTerminationState::new();
        assert_eq!(s3.observe_trailers(GrpcStatusCode::Ok), Ok(()));
        assert_eq!(
            s3.observe_trailers(GrpcStatusCode::Ok),
            Err(ProtoError::StreamAlreadyTerminated)
        );
    }

    #[test]
    fn framing_exact_boundaries_and_data_loss_precedence() {
        // Exact max_message_bytes payload succeeds.
        let payload = [0xAAu8; 8];
        let encoded = encode_grpc_frame(&payload, 8);
        assert!(encoded.is_ok());
        // Exact 5-byte header succeeds.
        assert_eq!(parse_grpc_frame_header(&[0, 0, 0, 0, 8], 8), Ok(8));

        // Three coalesced frames exceeding 2 * (4 + 5) = 18 bytes still succeed cleanly.
        if let (Ok(mut dec), Ok(f1), Ok(f2), Ok(f3)) = (
            GrpcFrameDecoder::new(4),
            encode_grpc_frame(&[1u8; 4], 4),
            encode_grpc_frame(&[2u8; 4], 4),
            encode_grpc_frame(&[3u8; 4], 4),
        ) {
            let mut three_frames = Vec::new();
            three_frames.extend_from_slice(&f1);
            three_frames.extend_from_slice(&f2);
            three_frames.extend_from_slice(&f3);
            assert_eq!(three_frames.len(), 27);
            assert_eq!(
                dec.push_and_drain_bounded(&three_frames, 4),
                Ok(FrameDrainBatch {
                    frames: alloc::vec![
                        alloc::vec![1u8; 4],
                        alloc::vec![2u8; 4],
                        alloc::vec![3u8; 4]
                    ],
                    bytes_consumed: 27,
                })
            );
        }

        // Exact 5-byte empty gRPC frame is decoded immediately rather than buffered.
        if let Ok(mut empty_dec) = GrpcFrameDecoder::new(8) {
            assert_eq!(
                empty_dec.push_and_drain_bounded(&[0, 0, 0, 0, 0], 4),
                Ok(FrameDrainBatch {
                    frames: alloc::vec![Vec::new()],
                    bytes_consumed: 5,
                })
            );
            assert_eq!(empty_dec.finish(), Ok(()));
        }

        // Exact 5-byte header buffered in call 1, followed by payload + second frame in call 2
        // with max_frames=1: completes buffered frame and stops before decoding frame 2.
        if let (Ok(mut split_dec), Ok(f1), Ok(f2)) = (
            GrpcFrameDecoder::new(4),
            encode_grpc_frame(&[0x11, 0x22], 4),
            encode_grpc_frame(&[0x33, 0x44], 4),
        ) {
            // Call 1 buffers exact 5-byte header (payload length 2, not yet arrived).
            assert_eq!(
                split_dec.push_and_drain_bounded(&f1[..GRPC_FRAME_HEADER_BYTES], 1),
                Ok(FrameDrainBatch {
                    frames: Vec::new(),
                    bytes_consumed: GRPC_FRAME_HEADER_BYTES,
                })
            );
            let mut rest = Vec::new();
            rest.extend_from_slice(&f1[GRPC_FRAME_HEADER_BYTES..]);
            rest.extend_from_slice(&f2);
            // Call 2 with max_frames=1 must emit only f1 and leave f2 unconsumed.
            assert_eq!(
                split_dec.push_and_drain_bounded(&rest, 1),
                Ok(FrameDrainBatch {
                    frames: alloc::vec![alloc::vec![0x11, 0x22]],
                    bytes_consumed: 2,
                })
            );
            assert_eq!(
                split_dec.push_and_drain_bounded(&rest[2..], 1),
                Ok(FrameDrainBatch {
                    frames: alloc::vec![alloc::vec![0x33, 0x44]],
                    bytes_consumed: f2.len(),
                })
            );
            assert_eq!(split_dec.finish(), Ok(()));
        }

        // GrpcStatusCode::DataLoss pairs with integrity error detail.
        let integrity_detail = ErrorDetail {
            code: "integrity".to_string(),
            message_key: "err.integrity".to_string(),
            details: alloc::collections::BTreeMap::new(),
            correlation_id: "corr-dl".to_string(),
            retry_class: RetryClass::Never,
            retry_after_ms: None,
        };
        assert_eq!(
            validate_error_precedence(
                GrpcStatusCode::DataLoss,
                &integrity_detail,
                OutcomeAmbiguity::Definite,
            ),
            Ok(())
        );

        // Oversized multibyte detail.code is bounded at construction on both Ok and mismatch paths.
        let long_code = "€".repeat(80); // 240 UTF-8 bytes > MAX_DIAGNOSTIC_VALUE_BYTES (128).
        let long_detail = ErrorDetail {
            code: long_code.clone(),
            message_key: "err.long".to_string(),
            details: alloc::collections::BTreeMap::new(),
            correlation_id: "corr-long".to_string(),
            retry_class: RetryClass::Never,
            retry_after_ms: None,
        };
        for status in [GrpcStatusCode::Ok, GrpcStatusCode::PermissionDenied] {
            let err = validate_error_precedence(status, &long_detail, OutcomeAmbiguity::Definite);
            assert!(
                matches!(err, Err(ProtoError::StatusCategoryMismatch { .. })),
                "expected bounded StatusCategoryMismatch, got {err:?}"
            );
            if let Err(ProtoError::StatusCategoryMismatch {
                ref detail_code, ..
            }) = err
            {
                assert!(detail_code.len() <= crate::error::MAX_DIAGNOSTIC_VALUE_BYTES);
                assert!(detail_code.ends_with("..."));
                let dbg = alloc::format!("{err:?}");
                assert!(dbg.len() < long_code.len());
            }
        }
    }
}

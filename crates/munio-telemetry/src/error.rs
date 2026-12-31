//! Typed error taxonomy for telemetry configuration, encoding, cardinality, and export queues.

use std::fmt;

/// Error returned when validating telemetry configuration, records, metrics, OCSF bridges,
/// or export transport acknowledgements.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TelemetryError {
    /// Destination identifier is empty or fails canonical ASCII syntax validation.
    InvalidDestinationId,
    /// Two destinations in the same pipeline share an identifier.
    DuplicateDestinationId {
        /// Conflicting destination identifier.
        destination_id: String,
    },
    /// Pipeline exceeds the hard destination count ceiling.
    TooManyDestinations {
        /// Maximum permitted destinations per pipeline.
        max: usize,
    },
    /// Telemetry endpoint URL is malformed, exceeds byte bounds, or uses disallowed syntax.
    InvalidEndpointUrl {
        /// Static diagnostic reason describing the violation.
        reason: &'static str,
    },
    /// Telemetry endpoint URL uses a non-HTTPS scheme.
    InsecureEndpointScheme,
    /// Telemetry endpoint URL embeds credentials (`user:pass@host`) in its authority.
    EndpointContainsCredentials,
    /// Telemetry endpoint URL contains a query string (`?`) or fragment (`#`).
    EndpointContainsQueryOrFragment,
    /// Telemetry endpoint path does not match the selected protocol contract.
    EndpointPathMismatch {
        /// Accepted required path suffixes for the configured protocol.
        expected_suffixes: &'static [&'static str],
    },
    /// Selected protocol requires an opaque `TokenSecretRef` outside plans.
    MissingTokenSecretRef,
    /// Secret reference appears to contain raw inline secret material or invalid syntax.
    InvalidTokenSecretRef {
        /// Static diagnostic reason describing the violation.
        reason: &'static str,
    },
    /// Queue capacity is zero or exceeds the hard ceiling.
    InvalidQueueCapacity {
        /// Maximum permitted queue capacity per destination.
        max: usize,
    },
    /// Batch size is zero, exceeds the hard ceiling, or exceeds queue capacity.
    InvalidBatchSize {
        /// Maximum permitted batch size for this destination.
        max: usize,
    },
    /// Retry limit exceeds the hard ceiling.
    InvalidRetryLimit {
        /// Maximum permitted retry attempts per item.
        max: u8,
    },
    /// Trace sampling permille exceeds `1000`.
    InvalidSamplingRate {
        /// Caller-supplied permille value.
        permille: u16,
    },
    /// Protocol-specific configuration option was supplied for an incompatible protocol.
    ProtocolOptionMismatch {
        /// Static option name that does not apply to the configured protocol.
        option: &'static str,
    },
    /// Structured metadata key set exceeds the hard bound or contains an invalid key.
    InvalidStructuredMetadataKey {
        /// Static diagnostic reason describing the violation.
        reason: &'static str,
    },
    /// Caller attempted to supply an untrusted tenant-routing override attribute.
    UntrustedTenantOverrideAttribute {
        /// Rejected attribute key name.
        key: String,
    },
    /// Authenticated evidence tenant binding is invalid or does not match the expected tenant.
    EvidenceTenantMismatch {
        /// Static diagnostic reason describing the tenant mismatch.
        reason: &'static str,
    },
    /// Protected telemetry record had no configured destination matching its tenant and signal.
    NoRoutableDestination {
        /// Protected record class that could not be routed.
        record_class: &'static str,
        /// Signal family required by the record.
        signal: &'static str,
    },
    /// Protected telemetry record matched one or more destinations, but every matching
    /// destination rejected admission (for example because all queues were full of protected
    /// records or the record exceeded every destination's byte budget).
    ProtectedRecordNotAdmitted {
        /// Protected record class that was not admitted to any destination.
        record_class: &'static str,
        /// Number of matching destinations that rejected admission.
        rejected_destinations: usize,
    },
    /// Record or payload field is empty, exceeds bounds, or contains disallowed characters.
    InvalidField {
        /// Static field name that failed validation.
        field: &'static str,
        /// Static diagnostic reason describing the violation.
        reason: &'static str,
    },
    /// Attribute map exceeds the hard per-record attribute limit.
    TooManyAttributes {
        /// Maximum permitted attributes per record.
        max: usize,
    },
    /// Destination protocol does not support the requested telemetry signal or encoder.
    IncompatibleProtocol {
        /// Protocol configured on the destination.
        protocol: &'static str,
        /// Signal or encoder operation that was attempted.
        expected: &'static str,
    },
    /// Metric label key is on the high-cardinality / identity denylist.
    ForbiddenMetricLabelKey {
        /// Denied label key.
        key: String,
    },
    /// Metric label key is outside the closed low-cardinality allowlist.
    UnlistedMetricLabelKey {
        /// Unlisted label key.
        key: String,
    },
    /// Metric label count exceeds the per-sample bound.
    TooManyMetricLabels {
        /// Maximum permitted labels per metric sample.
        max: usize,
    },
    /// Distinct metric series count for a metric reached the configured hard ceiling.
    MetricCardinalityLimitExceeded {
        /// Canonical metric name that hit its series cap.
        metric: &'static str,
        /// Configured maximum series count.
        max_series: usize,
    },
    /// OCSF evidence projection could not fit within the supplied MCJ-1 response budget.
    OcsfBudgetExceeded {
        /// Minimum MCJ-1 node count required.
        required_nodes: usize,
        /// Minimum MCJ-1 string byte count required.
        required_string_bytes: usize,
    },
    /// Payload canonical serialization or cryptographic hashing failed.
    PayloadEncodingFailed {
        /// Static diagnostic reason describing the encoding error.
        reason: &'static str,
    },
    /// Destination identifier was not found in the pipeline.
    UnknownDestination {
        /// Requested destination identifier.
        destination_id: String,
    },
    /// Transport returned an inconsistent or out-of-bounds batch acknowledgement.
    InvalidTransportAck {
        /// Static diagnostic reason describing the acknowledgement violation.
        reason: &'static str,
    },
    /// Required local evidence storage has reached capacity; effectful work must block.
    LocalEvidenceStorageExhausted {
        /// Currently occupied bytes.
        used_bytes: u64,
        /// Total local evidence storage capacity in bytes.
        capacity_bytes: u64,
    },
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDestinationId => {
                write!(f, "invalid telemetry destination identifier")
            }
            Self::DuplicateDestinationId { destination_id } => {
                write!(
                    f,
                    "duplicate telemetry destination identifier: {destination_id:?}"
                )
            }
            Self::TooManyDestinations { max } => {
                write!(
                    f,
                    "telemetry pipeline exceeds maximum of {max} destinations"
                )
            }
            Self::InvalidEndpointUrl { reason } => {
                write!(f, "invalid telemetry endpoint URL: {reason}")
            }
            Self::InsecureEndpointScheme => {
                write!(f, "telemetry endpoint URL must use the https:// scheme")
            }
            Self::EndpointContainsCredentials => {
                write!(
                    f,
                    "telemetry endpoint URL must not embed credentials in authority"
                )
            }
            Self::EndpointContainsQueryOrFragment => {
                write!(
                    f,
                    "telemetry endpoint URL must not contain query parameters or fragments"
                )
            }
            Self::EndpointPathMismatch { expected_suffixes } => {
                write!(
                    f,
                    "telemetry endpoint path must end with one of {}",
                    expected_suffixes.join(", ")
                )
            }
            Self::MissingTokenSecretRef => {
                write!(
                    f,
                    "selected telemetry protocol requires an opaque token secret reference"
                )
            }
            Self::InvalidTokenSecretRef { reason } => {
                write!(f, "invalid telemetry token secret reference: {reason}")
            }
            Self::InvalidQueueCapacity { max } => {
                write!(f, "destination queue capacity must be within 1..={max}")
            }
            Self::InvalidBatchSize { max } => {
                write!(f, "destination batch size must be within 1..={max}")
            }
            Self::InvalidRetryLimit { max } => {
                write!(f, "destination retry limit must be within 0..={max}")
            }
            Self::InvalidSamplingRate { permille } => {
                write!(
                    f,
                    "trace sampling rate {permille} exceeds maximum of 1000 permille"
                )
            }
            Self::ProtocolOptionMismatch { option } => {
                write!(
                    f,
                    "protocol option {option} is not valid for the configured export protocol"
                )
            }
            Self::InvalidStructuredMetadataKey { reason } => {
                write!(f, "invalid Loki structured metadata key: {reason}")
            }
            Self::UntrustedTenantOverrideAttribute { key } => {
                write!(
                    f,
                    "untrusted tenant-routing attribute key rejected: {key:?}"
                )
            }
            Self::EvidenceTenantMismatch { reason } => {
                write!(f, "authenticated evidence tenant mismatch: {reason}")
            }
            Self::NoRoutableDestination {
                record_class,
                signal,
            } => {
                write!(
                    f,
                    "no configured telemetry destination matches protected {record_class} ({signal}) record"
                )
            }
            Self::ProtectedRecordNotAdmitted {
                record_class,
                rejected_destinations,
            } => {
                write!(
                    f,
                    "protected {record_class} record was not admitted by any of {rejected_destinations} matching destination(s)"
                )
            }
            Self::InvalidField { field, reason } => {
                write!(f, "invalid telemetry field {field}: {reason}")
            }
            Self::TooManyAttributes { max } => {
                write!(f, "telemetry record exceeds maximum of {max} attributes")
            }
            Self::IncompatibleProtocol { protocol, expected } => {
                write!(
                    f,
                    "telemetry protocol {protocol} does not support {expected}"
                )
            }
            Self::ForbiddenMetricLabelKey { key } => {
                write!(
                    f,
                    "high-cardinality or identity metric label key is forbidden: {key:?}"
                )
            }
            Self::UnlistedMetricLabelKey { key } => {
                write!(
                    f,
                    "metric label key is outside the low-cardinality allowlist: {key:?}"
                )
            }
            Self::TooManyMetricLabels { max } => {
                write!(f, "metric sample exceeds maximum of {max} labels")
            }
            Self::MetricCardinalityLimitExceeded { metric, max_series } => {
                write!(
                    f,
                    "metric {metric} reached maximum cardinality of {max_series} distinct series"
                )
            }
            Self::OcsfBudgetExceeded {
                required_nodes,
                required_string_bytes,
            } => {
                write!(
                    f,
                    "OCSF projection requires at least {required_nodes} nodes and {required_string_bytes} string bytes"
                )
            }
            Self::PayloadEncodingFailed { reason } => {
                write!(f, "telemetry payload encoding failed: {reason}")
            }
            Self::UnknownDestination { destination_id } => {
                write!(
                    f,
                    "unknown telemetry destination identifier: {destination_id:?}"
                )
            }
            Self::InvalidTransportAck { reason } => {
                write!(f, "invalid telemetry transport acknowledgement: {reason}")
            }
            Self::LocalEvidenceStorageExhausted {
                used_bytes,
                capacity_bytes,
            } => {
                write!(
                    f,
                    "local evidence storage exhausted ({used_bytes}/{capacity_bytes} bytes); effectful work blocked"
                )
            }
        }
    }
}

impl std::error::Error for TelemetryError {}

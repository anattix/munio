//! Telemetry destination configuration, endpoint security, and protocol contracts.
//!
//! Enforces strict separation between OTLP protocols (`OtlpGrpc`, `OtlpHttp`, Grafana
//! `Loki`/`Mimir`/`Tempo` native OTLP endpoints) and Splunk HTTP Event Collector (`SplunkHec`).
//! Tenant routing is derived exclusively from configuration-bound
//! [`DestinationConfig::tenant_id`], never from untrusted log or span attributes. Callers MUST
//! obtain the [`TenantId`] passed to [`DestinationConfig::new`] from an authenticated principal
//! or tenant session context.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use munio_contracts::tenancy::TenantId;

use crate::error::TelemetryError;
use crate::model::{is_reserved_system_attribute_key, is_untrusted_tenant_attribute_key};

/// Pinned OpenTelemetry Protocol (OTLP) specification version targeted by encoders.
pub const OTLP_SPEC_VERSION: &str = "1.12.0";

/// Maximum destinations admitted in a single [`crate::pipeline::TelemetryPipeline`].
pub const MAX_DESTINATIONS: usize = 32;

/// Maximum bounded queue depth per destination.
pub const MAX_QUEUE_CAPACITY: usize = 65_536;

/// Maximum items dispatched per transport batch.
pub const MAX_BATCH_SIZE: usize = 1_024;

/// Maximum retry attempts per item after transient failures or partial rejections.
pub const MAX_RETRY_ATTEMPTS: u8 = 16;

/// Maximum UTF-8 byte length of a destination identifier (aligned with
/// [`crate::metrics::MAX_LABEL_VALUE_BYTES`] so every valid destination ID exports cleanly as a
/// dashboard metric label).
pub const MAX_DESTINATION_ID_BYTES: usize = 64;

const _: () = {
    assert!(MAX_DESTINATION_ID_BYTES <= crate::metrics::MAX_LABEL_VALUE_BYTES);
};

/// Minimum per-destination queue byte budget (`4 KiB`).
pub const MIN_QUEUE_MAX_BYTES: usize = 4 * 1024;

/// Default per-destination queue byte budget (`16 MiB`).
pub const DEFAULT_QUEUE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Hard ceiling on per-destination queue byte budget (`64 MiB`).
pub const MAX_QUEUE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Default per-destination transport send timeout (`5_000 ms`).
pub const DEFAULT_SEND_TIMEOUT_MILLIS: u64 = 5_000;

/// Hard ceiling on per-destination transport send timeout (`300_000 ms` = 5 minutes).
pub const MAX_SEND_TIMEOUT_MILLIS: u64 = 300_000;

/// Minimum base exponential retry backoff delay (`1 ms`).
pub const MIN_RETRY_BACKOFF_BASE_MILLIS: u64 = 1;

/// Default base exponential retry backoff delay (`100 ms`).
pub const DEFAULT_RETRY_BACKOFF_BASE_MILLIS: u64 = 100;

/// Hard ceiling on per-item exponential retry backoff delay (`60_000 ms` = 60 seconds).
pub const MAX_RETRY_BACKOFF_MILLIS: u64 = 60_000;

/// Minimum configurable Splunk HEC HTTP request payload ceiling (`1 KiB`).
pub const MIN_SPLUNK_HEC_MAX_REQUEST_BYTES: usize = 1_024;

/// Default Splunk HEC HTTP request payload ceiling (`1 MiB`).
pub const DEFAULT_SPLUNK_HEC_MAX_REQUEST_BYTES: usize = 1_048_576;

/// Hard ceiling on Splunk HEC HTTP request payload size (`16 MiB`).
pub const MAX_SPLUNK_HEC_MAX_REQUEST_BYTES: usize = 16_777_216;

/// Maximum RFC 1123 hostname length in bytes.
const MAX_HOSTNAME_BYTES: usize = 253;

/// Maximum RFC 1123 DNS label length in bytes.
const MAX_HOSTNAME_LABEL_BYTES: usize = 63;

/// Maximum UTF-8 byte length of an endpoint URL.
pub const MAX_ENDPOINT_URL_BYTES: usize = 512;

/// Maximum UTF-8 byte length of an opaque token secret reference.
pub const MAX_SECRET_REF_BYTES: usize = 256;

/// Maximum Grafana Loki structured metadata keys per destination.
pub const MAX_STRUCTURED_METADATA_KEYS: usize = 32;

/// Maximum UTF-8 byte length of Splunk index/sourcetype names or structured metadata keys.
pub const MAX_OPTION_TOKEN_BYTES: usize = 64;

/// Allowed URI schemes for opaque [`TokenSecretRef`] handles outside plans.
const ALLOWED_SECRET_REF_SCHEMES: [&str; 3] = ["secretref://", "openbao://", "kms://"];

/// Telemetry signal family routed through a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignalKind {
    /// Structured logs, audit records, and signed evidence projections.
    Logs,
    /// Low-cardinality dashboard and operational metrics.
    Metrics,
    /// Distributed operational traces.
    Traces,
}

impl SignalKind {
    /// Canonical lowercase signal label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logs => "logs",
            Self::Metrics => "metrics",
            Self::Traces => "traces",
        }
    }
}

/// Export wire protocol bound to a telemetry destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExportProtocol {
    /// OTLP/gRPC over TLS carrying logs, metrics, and traces.
    OtlpGrpc,
    /// OTLP/HTTP over TLS carrying logs, metrics, and traces.
    OtlpHttp,
    /// Grafana Loki native OTLP HTTP logs endpoint (`/otlp/v1/logs`) with structured metadata.
    GrafanaLokiOtlp,
    /// Grafana Mimir native OTLP HTTP metrics endpoint (`/otlp/v1/metrics`).
    GrafanaMimirOtlp,
    /// Grafana Tempo native OTLP HTTP traces endpoint (`/v1/traces` direct or `/otlp/v1/traces`
    /// via gateway).
    GrafanaTempoOtlp,
    /// Splunk HTTP Event Collector (`/services/collector/event`), strictly distinct from OTLP.
    SplunkHec,
}

impl ExportProtocol {
    /// Canonical lowercase protocol identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OtlpGrpc => "otlp_grpc",
            Self::OtlpHttp => "otlp_http",
            Self::GrafanaLokiOtlp => "grafana_loki_otlp",
            Self::GrafanaMimirOtlp => "grafana_mimir_otlp",
            Self::GrafanaTempoOtlp => "grafana_tempo_otlp",
            Self::SplunkHec => "splunk_hec",
        }
    }

    /// Return `true` when this protocol uses OTLP framing.
    #[must_use]
    pub const fn is_otlp(self) -> bool {
        !matches!(self, Self::SplunkHec)
    }

    /// Return `true` when this protocol uses Splunk HEC framing (distinct from OTLP).
    #[must_use]
    pub const fn is_splunk_hec(self) -> bool {
        matches!(self, Self::SplunkHec)
    }

    /// Return `true` when this protocol requires an external [`TokenSecretRef`].
    #[must_use]
    pub const fn requires_token_secret_ref(self) -> bool {
        matches!(self, Self::SplunkHec)
    }

    /// Return `true` when this protocol uses Grafana multi-tenant `X-Scope-OrgID` header scoping.
    #[must_use]
    pub const fn uses_grafana_scope_header(self) -> bool {
        matches!(
            self,
            Self::GrafanaLokiOtlp | Self::GrafanaMimirOtlp | Self::GrafanaTempoOtlp
        )
    }

    /// Return `true` when this protocol accepts the given telemetry signal family.
    #[must_use]
    pub const fn supports_signal(self, signal: SignalKind) -> bool {
        match self {
            Self::OtlpGrpc | Self::OtlpHttp => true,
            Self::GrafanaLokiOtlp | Self::SplunkHec => matches!(signal, SignalKind::Logs),
            Self::GrafanaMimirOtlp => matches!(signal, SignalKind::Metrics),
            Self::GrafanaTempoOtlp => matches!(signal, SignalKind::Traces),
        }
    }

    /// Accepted mandatory endpoint path suffixes enforced by this protocol (empty when any
    /// normalized path is accepted).
    #[must_use]
    pub const fn required_path_suffixes(self) -> &'static [&'static str] {
        match self {
            Self::OtlpGrpc | Self::OtlpHttp => &[],
            Self::GrafanaLokiOtlp => &["/otlp/v1/logs"],
            Self::GrafanaMimirOtlp => &["/otlp/v1/metrics"],
            Self::GrafanaTempoOtlp => &["/v1/traces", "/otlp/v1/traces"],
            Self::SplunkHec => &["/services/collector/event"],
        }
    }
}

/// Validated canonical destination identifier (`[a-z0-9][a-z0-9._-]{0,63}`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DestinationId(String);

impl DestinationId {
    /// Parse and validate a destination identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidDestinationId`] if the identifier is empty, exceeds
    /// [`MAX_DESTINATION_ID_BYTES`], does not begin with lowercase ASCII alphanumeric, or
    /// contains disallowed characters.
    pub fn parse(raw: &str) -> Result<Self, TelemetryError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_DESTINATION_ID_BYTES {
            return Err(TelemetryError::InvalidDestinationId);
        }
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
            return Err(TelemetryError::InvalidDestinationId);
        }
        if !bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return Err(TelemetryError::InvalidDestinationId);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the canonical destination identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DestinationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Reliably identifiable inline token prefixes rejected inside [`TokenSecretRef`] path segments.
const FORBIDDEN_INLINE_TOKEN_PREFIXES: [&str; 12] = [
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "AKIA",
    "ASIA",
    "eyJ",
];

/// Opaque external token reference resolved out of band by the secret custody plane.
///
/// # Accepted Grammar and Validation Limits
///
/// Accepts strictly `<scheme>://<segment>/<segment>[/<segment>...]` up to
/// [`MAX_SECRET_REF_BYTES`] bytes where `<scheme>` is one of `secretref://`, `openbao://`, or
/// `kms://`, at least two `/`-separated non-empty segments are present, traversal segments
/// (`.` / `..`), colons, query/fragment delimiters, whitespace, and non-`[A-Za-z0-9._-]` bytes
/// are forbidden, and segments starting with reliably identifiable inline token prefixes
/// (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `glpat-`, `xoxb-`, `xoxp-`, `AKIA`,
/// `ASIA`, `eyJ`) are rejected.
///
/// Bare raw tokens without an admitted scheme are rejected, and [`fmt::Debug`] always redacts
/// the inner reference string. Because syntactic validation alone cannot distinguish an opaque
/// custody path segment from an arbitrary opaque identifier (such as a UUID) wrapped under an
/// admitted scheme, callers and custody resolvers remain responsible for binding references only
/// to secret custody paths.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TokenSecretRef(String);

impl fmt::Debug for TokenSecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenSecretRef([REDACTED])")
    }
}

impl TokenSecretRef {
    /// Parse and validate an opaque secret reference handle.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidTokenSecretRef`] when the reference is empty, exceeds
    /// [`MAX_SECRET_REF_BYTES`], lacks an admitted opaque reference scheme (`secretref://`,
    /// `openbao://`, or `kms://`), contains fewer than two path segments, contains disallowed
    /// characters, colons, query/fragment delimiters, or path traversal, or includes a segment
    /// matching a known inline token prefix.
    pub fn parse(raw: &str) -> Result<Self, TelemetryError> {
        if raw.is_empty() || raw.len() > MAX_SECRET_REF_BYTES {
            return Err(TelemetryError::InvalidTokenSecretRef {
                reason: "secret reference must be 1..=256 bytes",
            });
        }
        let Some(rest) = ALLOWED_SECRET_REF_SCHEMES
            .iter()
            .find_map(|prefix| raw.strip_prefix(prefix))
        else {
            return Err(TelemetryError::InvalidTokenSecretRef {
                reason: "secret reference must start with secretref://, openbao://, or kms://",
            });
        };
        if rest.contains(':') {
            return Err(TelemetryError::InvalidTokenSecretRef {
                reason: "secret reference path must not contain colon delimiters",
            });
        }
        let mut segment_count = 0usize;
        for segment in rest.split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(TelemetryError::InvalidTokenSecretRef {
                    reason: "secret reference path contains empty or traversal segments",
                });
            }
            if !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(TelemetryError::InvalidTokenSecretRef {
                    reason: "secret reference segment contains disallowed bytes",
                });
            }
            if FORBIDDEN_INLINE_TOKEN_PREFIXES
                .iter()
                .any(|prefix| segment.starts_with(prefix))
            {
                return Err(TelemetryError::InvalidTokenSecretRef {
                    reason: "secret reference segment matches a known inline token prefix",
                });
            }
            segment_count += 1;
        }
        if segment_count < 2 {
            return Err(TelemetryError::InvalidTokenSecretRef {
                reason: "secret reference must include provider/mount and secret path segments",
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the opaque secret reference string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TokenSecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated HTTPS telemetry collector endpoint URL.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointUrl(String);

impl EndpointUrl {
    /// Parse and validate an HTTPS collector URL against the required protocol path contract.
    ///
    /// Syntactically valid IPv4 and bracketed IPv6 literals—including loopback (`127.0.0.1`,
    /// `[::1]`), unspecified, and link-local addresses—are permitted so local/sidecar collectors
    /// can be targeted; any network-level egress filtering policy is enforced by the caller's
    /// transport implementation. Malformed IPv6 literals and malformed all-numeric dotted host
    /// literals are rejected fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InsecureEndpointScheme`] for non-`https://` URLs,
    /// [`TelemetryError::EndpointContainsQueryOrFragment`] for query strings or fragments,
    /// [`TelemetryError::EndpointContainsCredentials`] for embedded authority credentials,
    /// [`TelemetryError::EndpointPathMismatch`] when the path does not satisfy
    /// [`ExportProtocol::required_path_suffixes`], or [`TelemetryError::InvalidEndpointUrl`] for malformed
    /// RFC 1123 host/IP/port/path syntax or percent-encoded path segments.
    pub fn parse_for_protocol(raw: &str, protocol: ExportProtocol) -> Result<Self, TelemetryError> {
        if raw.is_empty() || raw.len() > MAX_ENDPOINT_URL_BYTES {
            return Err(TelemetryError::InvalidEndpointUrl {
                reason: "URL must be 1..=512 bytes",
            });
        }
        if !raw.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(TelemetryError::InvalidEndpointUrl {
                reason: "URL must contain only printable non-whitespace ASCII",
            });
        }
        let Some(after_scheme) = raw.strip_prefix("https://") else {
            return Err(TelemetryError::InsecureEndpointScheme);
        };
        if after_scheme.contains('?') || after_scheme.contains('#') {
            return Err(TelemetryError::EndpointContainsQueryOrFragment);
        }
        let (authority, path) = match after_scheme.find('/') {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, "/"),
        };
        if authority.is_empty() {
            return Err(TelemetryError::InvalidEndpointUrl {
                reason: "URL authority must be non-empty",
            });
        }
        if authority.contains('@') {
            return Err(TelemetryError::EndpointContainsCredentials);
        }
        validate_authority(authority)?;
        validate_path(path)?;

        let required_suffixes = protocol.required_path_suffixes();
        if !required_suffixes.is_empty()
            && !required_suffixes
                .iter()
                .any(|suffix| path.ends_with(suffix))
        {
            return Err(TelemetryError::EndpointPathMismatch {
                expected_suffixes: required_suffixes,
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated endpoint URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EndpointUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_authority(authority: &str) -> Result<(), TelemetryError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6_host, after_bracket)) = rest.split_once(']') else {
            return Err(TelemetryError::InvalidEndpointUrl {
                reason: "unclosed IPv6 literal bracket",
            });
        };
        if ipv6_host.parse::<Ipv6Addr>().is_err() {
            return Err(TelemetryError::InvalidEndpointUrl {
                reason: "invalid IPv6 host literal",
            });
        }
        if let Some(port_str) = after_bracket.strip_prefix(':') {
            return validate_port(port_str);
        }
        if !after_bracket.is_empty() {
            return Err(TelemetryError::InvalidEndpointUrl {
                reason: "unexpected trailing bytes after IPv6 host literal",
            });
        }
        return Ok(());
    }

    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty() || host.len() > MAX_HOSTNAME_BYTES {
        return Err(TelemetryError::InvalidEndpointUrl {
            reason: "invalid hostname syntax",
        });
    }
    let mut all_labels_numeric = true;
    for label in host.split('.') {
        if label.is_empty() || label.len() > MAX_HOSTNAME_LABEL_BYTES {
            return Err(TelemetryError::InvalidEndpointUrl {
                reason: "hostname label length violates RFC 1123 (1..=63 bytes)",
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(TelemetryError::InvalidEndpointUrl {
                reason: "hostname label must not start or end with '-'",
            });
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(TelemetryError::InvalidEndpointUrl {
                reason: "hostname contains disallowed bytes",
            });
        }
        if !label.bytes().all(|b| b.is_ascii_digit()) {
            all_labels_numeric = false;
        }
    }
    if all_labels_numeric && host.parse::<Ipv4Addr>().is_err() {
        return Err(TelemetryError::InvalidEndpointUrl {
            reason: "invalid IPv4 host literal",
        });
    }
    if let Some(port_str) = port_opt {
        validate_port(port_str)?;
    }
    Ok(())
}

fn validate_port(port_str: &str) -> Result<(), TelemetryError> {
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TelemetryError::InvalidEndpointUrl {
            reason: "port must be numeric",
        });
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| TelemetryError::InvalidEndpointUrl {
            reason: "port out of range",
        })?;
    if port == 0 {
        return Err(TelemetryError::InvalidEndpointUrl {
            reason: "port must be non-zero",
        });
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), TelemetryError> {
    if !path.starts_with('/') || path.contains('\\') || path.contains("//") {
        return Err(TelemetryError::InvalidEndpointUrl {
            reason: "path must be normalized without backslashes or empty segments",
        });
    }
    if path.contains('%') {
        return Err(TelemetryError::InvalidEndpointUrl {
            reason: "path must not contain percent-encoded sequences",
        });
    }
    for segment in path.split('/').skip(1) {
        if segment == "." || segment == ".." {
            return Err(TelemetryError::InvalidEndpointUrl {
                reason: "path must not contain traversal segments",
            });
        }
    }
    Ok(())
}

fn validate_option_token(raw: &str, field: &'static str) -> Result<String, TelemetryError> {
    if raw.is_empty() || raw.len() > MAX_OPTION_TOKEN_BYTES {
        return Err(TelemetryError::InvalidField {
            field,
            reason: "must be 1..=64 bytes",
        });
    }
    if !raw.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-' | b':')
    }) {
        return Err(TelemetryError::InvalidField {
            field,
            reason: "must contain only lowercase ASCII alphanumeric, '.', '_', '-', or ':'",
        });
    }
    Ok(raw.to_owned())
}

/// Optional protocol-specific settings validated against [`ExportProtocol`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProtocolOptions {
    /// Grafana Loki structured metadata attribute keys (valid only for `GrafanaLokiOtlp`).
    pub loki_structured_metadata_keys: BTreeSet<String>,
    /// Splunk HEC destination index (valid only for `SplunkHec`).
    pub splunk_index: Option<String>,
    /// Splunk HEC destination sourcetype (valid only for `SplunkHec`).
    pub splunk_sourcetype: Option<String>,
    /// Optional Splunk HEC HTTP request payload byte ceiling (valid only for `SplunkHec`,
    /// bounded within [`MIN_SPLUNK_HEC_MAX_REQUEST_BYTES`]..=[`MAX_SPLUNK_HEC_MAX_REQUEST_BYTES`],
    /// defaulting to [`DEFAULT_SPLUNK_HEC_MAX_REQUEST_BYTES`]).
    pub splunk_hec_max_request_bytes: Option<usize>,
}

/// Validated, immutable telemetry export destination bound to one configured tenant scope.
///
/// Callers MUST verify tenant authorization and principal identity before supplying `tenant_id`
/// to [`DestinationConfig::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationConfig {
    id: DestinationId,
    tenant_id: TenantId,
    protocol: ExportProtocol,
    endpoint: EndpointUrl,
    token_secret_ref: Option<TokenSecretRef>,
    queue_capacity: usize,
    queue_max_bytes: usize,
    max_batch_size: usize,
    max_retries: u8,
    retry_backoff_base_millis: u64,
    send_timeout_millis: u64,
    trace_sampling_permille: u16,
    loki_structured_metadata_keys: BTreeSet<String>,
    splunk_index: Option<String>,
    splunk_sourcetype: Option<String>,
    splunk_hec_max_request_bytes: usize,
}

impl DestinationConfig {
    /// Construct and validate a telemetry destination configuration.
    ///
    /// # Caller Authentication Precondition
    ///
    /// This constructor validates configuration syntax and bounds only; it does not authenticate
    /// the caller. Callers MUST derive `tenant_id` from an authenticated tenant/principal context.
    ///
    /// # Errors
    ///
    /// Fails closed on insecure/mismatched endpoints, missing Splunk HEC token secret references,
    /// invalid queue/batch/retry/sampling bounds, incompatible protocol options, or untrusted
    /// tenant-override keys in Loki structured metadata.
    #[expect(
        clippy::too_many_arguments,
        reason = "validated constructor enforces all coupled destination invariants atomically"
    )]
    pub fn new(
        id: DestinationId,
        tenant_id: TenantId,
        protocol: ExportProtocol,
        endpoint_url: &str,
        token_secret_ref: Option<TokenSecretRef>,
        queue_capacity: usize,
        max_batch_size: usize,
        max_retries: u8,
        trace_sampling_permille: u16,
        options: ProtocolOptions,
    ) -> Result<Self, TelemetryError> {
        let endpoint = EndpointUrl::parse_for_protocol(endpoint_url, protocol)?;
        if protocol.requires_token_secret_ref() && token_secret_ref.is_none() {
            return Err(TelemetryError::MissingTokenSecretRef);
        }
        if queue_capacity == 0 || queue_capacity > MAX_QUEUE_CAPACITY {
            return Err(TelemetryError::InvalidQueueCapacity {
                max: MAX_QUEUE_CAPACITY,
            });
        }
        let max_allowed_batch = queue_capacity.min(MAX_BATCH_SIZE);
        if max_batch_size == 0 || max_batch_size > max_allowed_batch {
            return Err(TelemetryError::InvalidBatchSize {
                max: max_allowed_batch,
            });
        }
        if max_retries > MAX_RETRY_ATTEMPTS {
            return Err(TelemetryError::InvalidRetryLimit {
                max: MAX_RETRY_ATTEMPTS,
            });
        }
        if trace_sampling_permille > 1_000 {
            return Err(TelemetryError::InvalidSamplingRate {
                permille: trace_sampling_permille,
            });
        }

        if !options.loki_structured_metadata_keys.is_empty()
            && protocol != ExportProtocol::GrafanaLokiOtlp
        {
            return Err(TelemetryError::ProtocolOptionMismatch {
                option: "loki_structured_metadata_keys",
            });
        }
        if options.loki_structured_metadata_keys.len() > MAX_STRUCTURED_METADATA_KEYS {
            return Err(TelemetryError::InvalidStructuredMetadataKey {
                reason: "exceeds maximum structured metadata key count",
            });
        }
        for key in &options.loki_structured_metadata_keys {
            if key.is_empty() || key.len() > MAX_OPTION_TOKEN_BYTES {
                return Err(TelemetryError::InvalidStructuredMetadataKey {
                    reason: "structured metadata key must be 1..=64 bytes",
                });
            }
            if !key.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            }) {
                return Err(TelemetryError::InvalidStructuredMetadataKey {
                    reason: "structured metadata key contains disallowed characters",
                });
            }
            if is_untrusted_tenant_attribute_key(key) {
                return Err(TelemetryError::UntrustedTenantOverrideAttribute { key: key.clone() });
            }
            if is_reserved_system_attribute_key(key) {
                return Err(TelemetryError::InvalidStructuredMetadataKey {
                    reason: "structured metadata key cannot reference a reserved system attribute",
                });
            }
        }

        if (options.splunk_index.is_some() || options.splunk_sourcetype.is_some())
            && protocol != ExportProtocol::SplunkHec
        {
            return Err(TelemetryError::ProtocolOptionMismatch {
                option: "splunk_index/splunk_sourcetype",
            });
        }
        if options.splunk_hec_max_request_bytes.is_some() && protocol != ExportProtocol::SplunkHec {
            return Err(TelemetryError::ProtocolOptionMismatch {
                option: "splunk_hec_max_request_bytes",
            });
        }
        let splunk_index = match options.splunk_index {
            Some(ref idx) => Some(validate_option_token(idx, "splunk_index")?),
            None => None,
        };
        let splunk_sourcetype = match options.splunk_sourcetype {
            Some(ref st) => Some(validate_option_token(st, "splunk_sourcetype")?),
            None => None,
        };
        let splunk_hec_max_request_bytes = match options.splunk_hec_max_request_bytes {
            Some(limit)
                if (MIN_SPLUNK_HEC_MAX_REQUEST_BYTES..=MAX_SPLUNK_HEC_MAX_REQUEST_BYTES)
                    .contains(&limit) =>
            {
                limit
            }
            Some(_) => {
                return Err(TelemetryError::InvalidField {
                    field: "splunk_hec_max_request_bytes",
                    reason: "Splunk HEC max request bytes must be within 1024..=16777216 bytes",
                });
            }
            None => DEFAULT_SPLUNK_HEC_MAX_REQUEST_BYTES,
        };

        Ok(Self {
            id,
            tenant_id,
            protocol,
            endpoint,
            token_secret_ref,
            queue_capacity,
            queue_max_bytes: DEFAULT_QUEUE_MAX_BYTES,
            max_batch_size,
            max_retries,
            retry_backoff_base_millis: DEFAULT_RETRY_BACKOFF_BASE_MILLIS,
            send_timeout_millis: DEFAULT_SEND_TIMEOUT_MILLIS,
            trace_sampling_permille,
            loki_structured_metadata_keys: options.loki_structured_metadata_keys,
            splunk_index,
            splunk_sourcetype,
            splunk_hec_max_request_bytes,
        })
    }

    /// Override the per-destination bounded queue byte budget (`MIN_QUEUE_MAX_BYTES..=MAX_QUEUE_MAX_BYTES`).
    ///
    /// # Memory Guarantee Scope
    ///
    /// Enforces a conservative ceiling over the destination's live queue footprint: full inline
    /// queue slot storage (`QueuedItem`) for queued and in-flight items, owned heap capacities
    /// (`String`, `Vec`, and conservative `BTreeMap` node upper bounds), and `VecDeque` spare slot
    /// capacity. Allocator metadata/fragmentation, external transport worker buffers, and
    /// transient per-flush serialization buffers are outside this queue ceiling. Dropping or
    /// replacing a pipeline requests cancellation on unfinished transport workers but cannot
    /// recover threads held inside a non-cooperative `ExportTransport` implementation.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if `queue_max_bytes` falls outside
    /// `[MIN_QUEUE_MAX_BYTES, MAX_QUEUE_MAX_BYTES]`.
    pub fn with_queue_max_bytes(mut self, queue_max_bytes: usize) -> Result<Self, TelemetryError> {
        if !(MIN_QUEUE_MAX_BYTES..=MAX_QUEUE_MAX_BYTES).contains(&queue_max_bytes) {
            return Err(TelemetryError::InvalidField {
                field: "queue_max_bytes",
                reason: "queue byte budget must be within 4096..=67108864 bytes",
            });
        }
        self.queue_max_bytes = queue_max_bytes;
        Ok(self)
    }

    /// Override the bounded per-destination transport send timeout (`1..=MAX_SEND_TIMEOUT_MILLIS`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if `send_timeout_millis` is zero or exceeds
    /// [`MAX_SEND_TIMEOUT_MILLIS`].
    pub fn with_send_timeout_millis(
        mut self,
        send_timeout_millis: u64,
    ) -> Result<Self, TelemetryError> {
        if send_timeout_millis == 0 || send_timeout_millis > MAX_SEND_TIMEOUT_MILLIS {
            return Err(TelemetryError::InvalidField {
                field: "send_timeout_millis",
                reason: "send timeout must be within 1..=300000 milliseconds",
            });
        }
        self.send_timeout_millis = send_timeout_millis;
        Ok(self)
    }

    /// Override the base exponential retry backoff delay
    /// (`MIN_RETRY_BACKOFF_BASE_MILLIS..=MAX_RETRY_BACKOFF_MILLIS`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if `retry_backoff_base_millis` falls outside
    /// `[MIN_RETRY_BACKOFF_BASE_MILLIS, MAX_RETRY_BACKOFF_MILLIS]`.
    pub fn with_retry_backoff_base_millis(
        mut self,
        retry_backoff_base_millis: u64,
    ) -> Result<Self, TelemetryError> {
        if !(MIN_RETRY_BACKOFF_BASE_MILLIS..=MAX_RETRY_BACKOFF_MILLIS)
            .contains(&retry_backoff_base_millis)
        {
            return Err(TelemetryError::InvalidField {
                field: "retry_backoff_base_millis",
                reason: "retry backoff base must be within 1..=60000 milliseconds",
            });
        }
        self.retry_backoff_base_millis = retry_backoff_base_millis;
        Ok(self)
    }

    /// Destination identifier.
    #[must_use]
    pub const fn id(&self) -> &DestinationId {
        &self.id
    }

    /// Configured tenant scope bound to this destination.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Configured export protocol.
    #[must_use]
    pub const fn protocol(&self) -> ExportProtocol {
        self.protocol
    }

    /// Validated HTTPS collector endpoint URL.
    #[must_use]
    pub const fn endpoint(&self) -> &EndpointUrl {
        &self.endpoint
    }

    /// Opaque external token reference, if configured.
    #[must_use]
    pub const fn token_secret_ref(&self) -> Option<&TokenSecretRef> {
        self.token_secret_ref.as_ref()
    }

    /// Maximum bounded queue depth (item count) for this destination.
    #[must_use]
    pub const fn queue_capacity(&self) -> usize {
        self.queue_capacity
    }

    /// Maximum bounded queue memory budget in bytes for this destination (covers inline queue
    /// slots for queued and in-flight items, owned heap capacities, and queue spare slot
    /// capacity; excludes allocator metadata and external transport/serialization buffers).
    #[must_use]
    pub const fn queue_max_bytes(&self) -> usize {
        self.queue_max_bytes
    }

    /// Maximum items dispatched per transport call.
    #[must_use]
    pub const fn max_batch_size(&self) -> usize {
        self.max_batch_size
    }

    /// Maximum retry attempts per item across all record classes on whole-batch transient
    /// transport outages, invalid acknowledgements, and indexed partial rejections.
    ///
    /// Retry exhaustion is bounded uniformly by `max_retries` so dead or misbehaving destinations
    /// cannot stall exporter queues indefinitely; protected record classes (`Audit`,
    /// `Authorization`, `ClinicalSafety`, `SignedEvidence`) remain distinct through mandatory
    /// sampling bypass (`sample_permille` never drops them) and queue-eviction protection
    /// (operational records are shed before protected records).
    #[must_use]
    pub const fn max_retries(&self) -> u8 {
        self.max_retries
    }

    /// Base exponential retry backoff delay in milliseconds.
    #[must_use]
    pub const fn retry_backoff_base_millis(&self) -> u64 {
        self.retry_backoff_base_millis
    }

    /// Base exponential retry backoff delay.
    #[must_use]
    pub const fn retry_backoff_base(&self) -> Duration {
        Duration::from_millis(self.retry_backoff_base_millis)
    }

    /// Bounded send timeout for isolated per-destination transport dispatch in milliseconds.
    #[must_use]
    pub const fn send_timeout_millis(&self) -> u64 {
        self.send_timeout_millis
    }

    /// Bounded send timeout for isolated per-destination transport dispatch.
    #[must_use]
    pub const fn send_timeout(&self) -> Duration {
        Duration::from_millis(self.send_timeout_millis)
    }

    /// Deterministic operational trace sampling rate (`0..=1000` permille).
    ///
    /// Applies exclusively to [`crate::model::RecordClass::OperationalTrace`]; protected classes
    /// (`Audit`, `Authorization`, `ClinicalSafety`, `SignedEvidence`) are never sampled.
    #[must_use]
    pub const fn trace_sampling_permille(&self) -> u16 {
        self.trace_sampling_permille
    }

    /// Validated Grafana Loki structured metadata attribute keys.
    #[must_use]
    pub const fn loki_structured_metadata_keys(&self) -> &BTreeSet<String> {
        &self.loki_structured_metadata_keys
    }

    /// Optional Splunk HEC index name.
    #[must_use]
    pub fn splunk_index(&self) -> Option<&str> {
        self.splunk_index.as_deref()
    }

    /// Optional Splunk HEC sourcetype name.
    #[must_use]
    pub fn splunk_sourcetype(&self) -> Option<&str> {
        self.splunk_sourcetype.as_deref()
    }

    /// Configured Splunk HEC HTTP request payload ceiling in bytes.
    #[must_use]
    pub const fn splunk_hec_max_request_bytes(&self) -> usize {
        self.splunk_hec_max_request_bytes
    }
}

//! Telemetry record classes, zero-sampling guards, tenant-routing attribute rejection,
//! process observations, and native-only API audit contracts.

use std::collections::BTreeMap;

use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT, MCJ1_MIN_SAFE_INT};
use munio_contracts::tenancy::TenantId;
use munio_crypto::digest::{DomainTag, try_sha256_domain};

use crate::config::SignalKind;
use crate::error::TelemetryError;

/// Domain separation prefix for deterministic operational trace sampling buckets.
const DOMAIN_TRACE_SAMPLING_V1: &[u8] = b"munio:telemetry:trace-sample:sha256:v1\0";

/// Maximum attributes permitted on a single [`TelemetryRecord`].
pub const MAX_RECORD_ATTRIBUTES: usize = 64;

/// Maximum UTF-8 byte length of an attribute key.
pub const MAX_ATTRIBUTE_KEY_BYTES: usize = 128;

/// Maximum UTF-8 byte length of a string attribute value.
pub const MAX_ATTRIBUTE_VALUE_BYTES: usize = 1_024;

/// Maximum UTF-8 byte length of an event or evidence record identifier.
pub const MAX_EVENT_ID_BYTES: usize = 128;

/// Maximum UTF-8 byte length of process names, executable paths, and operation tokens.
pub const MAX_OBSERVATION_FIELD_BYTES: usize = 256;

/// Maximum UTF-8 byte length of a low-cardinality trace span operation name.
pub const MAX_SPAN_NAME_BYTES: usize = 128;

/// Maximum JSON nesting depth permitted for a [`TelemetryRecord::body`] AFTER OTLP `AnyValue`
/// wrapping, preserving strict headroom below `MCJ1_MAX_DEPTH` (`64`) for the OTLP envelope.
pub const MAX_BODY_OTLP_DEPTH: usize = 48;

/// Maximum MCJ-1 value nodes permitted for a [`TelemetryRecord::body`] AFTER OTLP `AnyValue`
/// wrapping.
pub const MAX_BODY_OTLP_NODES: usize = 4_096;

/// Maximum cumulative UTF-8 string bytes permitted for a [`TelemetryRecord::body`] AFTER OTLP
/// `AnyValue` wrapping.
pub const MAX_BODY_OTLP_STRING_BYTES: usize = 65_536;

/// Untrusted tenant-routing attribute keys rejected on caller-supplied metadata so tenant
/// routing derives exclusively from exporter configuration.
pub const UNTRUSTED_TENANT_ATTRIBUTE_KEYS: [&str; 10] = [
    "account_id",
    "customer_id",
    "munio.tenant_id",
    "munio_tenant_id",
    "org_id",
    "scope_org_id",
    "tenant",
    "tenant_id",
    "x-scope-orgid",
    "x_scope_orgid",
];

/// Reserved non-`munio.*` system attribute keys that callers may not spoof in record attributes.
const RESERVED_NON_MUNIO_SYSTEM_KEYS: [&str; 1] = ["loki.structured_metadata"];

/// Library-stamped `munio.*` attribute keys permitted exclusively through internal crate builders
/// ([`TelemetryRecord::new_with_library_attributes`]).
const ALLOWED_LIBRARY_STAMPED_MUNIO_KEYS: [&str; 6] = [
    "munio.api_operation",
    "munio.api_transport",
    "munio.evidence_profile",
    "munio.ocsf_class_uid",
    "munio.ocsf_mapping_status",
    "munio.ocsf_version",
];

/// Return `true` when `key` matches a reserved system-stamped attribute key or the reserved
/// `munio.*` attribute namespace (ASCII case-insensitive).
#[must_use]
pub fn is_reserved_system_attribute_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.starts_with("munio.") || RESERVED_NON_MUNIO_SYSTEM_KEYS.contains(&lower.as_str())
}

/// Return `true` when `key` attempts to supply or spoof a tenant- or organization-routing
/// attribute.
///
/// Enforces two complementary checks (ASCII case-insensitive):
/// 1. Separator-stripped normalization (removing `.`, `_`, `-`, and `:`) catches compound aliases
///    (`tenant`, `orgid`, `scopeorg`, `organizationid`, `organisationid`, `grafanaorg`,
///    `accountid`, `customerid`).
/// 2. Separator-delimited segment matching (splitting on `.`, `_`, `-`, and `:`) catches
///    standalone organization-routing tokens (`org`, `organization`, `organisation`) without
///    rejecting unrelated words that merely contain the substring `org` (such as `storage.origin`
///    or `forge.build`).
#[must_use]
pub fn is_untrusted_tenant_attribute_key(key: &str) -> bool {
    let mut normalized = String::with_capacity(key.len());
    for byte in key.bytes() {
        if !matches!(byte, b'.' | b'_' | b'-' | b':') {
            normalized.push(char::from(byte.to_ascii_lowercase()));
        }
    }
    if normalized.contains("tenant")
        || normalized.contains("orgid")
        || normalized.contains("scopeorg")
        || normalized.contains("organizationid")
        || normalized.contains("organisationid")
        || normalized.contains("grafanaorg")
        || normalized.contains("accountid")
        || normalized.contains("customerid")
    {
        return true;
    }
    key.split(['.', '_', '-', ':']).any(|segment| {
        segment.eq_ignore_ascii_case("org")
            || segment.eq_ignore_ascii_case("organization")
            || segment.eq_ignore_ascii_case("organisation")
    })
}

/// Measured MCJ-1 budget footprint of a [`TelemetryRecord::body`] after OTLP `AnyValue` wrapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtlpBodyBudget {
    /// Post-wrapping JSON nesting depth (`<= MAX_BODY_OTLP_DEPTH`).
    pub depth: usize,
    /// Post-wrapping MCJ-1 value node count (`<= MAX_BODY_OTLP_NODES`).
    pub nodes: usize,
    /// Post-wrapping cumulative UTF-8 string bytes (`<= MAX_BODY_OTLP_STRING_BYTES`).
    pub string_bytes: usize,
}

/// Measure and enforce the post-OTLP-`AnyValue`-wrapping depth, node, and string-byte budget of
/// `value`.
///
/// # Errors
///
/// Returns [`TelemetryError::InvalidField`] if the wrapped OTLP representation would exceed
/// [`MAX_BODY_OTLP_DEPTH`], [`MAX_BODY_OTLP_NODES`], or [`MAX_BODY_OTLP_STRING_BYTES`].
pub fn measure_otlp_any_value_budget(value: &JsonValue) -> Result<OtlpBodyBudget, TelemetryError> {
    let mut nodes = 0usize;
    let mut string_bytes = 0usize;
    let depth = measure_otlp_any_value_recursive(value, 0, &mut nodes, &mut string_bytes)?;
    Ok(OtlpBodyBudget {
        depth,
        nodes,
        string_bytes,
    })
}

fn account_body_nodes(nodes: &mut usize, add: usize) -> Result<(), TelemetryError> {
    let next = nodes.checked_add(add).ok_or(TelemetryError::InvalidField {
        field: "body",
        reason: "record body exceeds post-OTLP-wrapping node budget",
    })?;
    if next > MAX_BODY_OTLP_NODES {
        return Err(TelemetryError::InvalidField {
            field: "body",
            reason: "record body exceeds post-OTLP-wrapping node budget",
        });
    }
    *nodes = next;
    Ok(())
}

fn account_body_strings(string_bytes: &mut usize, add: usize) -> Result<(), TelemetryError> {
    let next = string_bytes
        .checked_add(add)
        .ok_or(TelemetryError::InvalidField {
            field: "body",
            reason: "record body exceeds post-OTLP-wrapping string byte budget",
        })?;
    if next > MAX_BODY_OTLP_STRING_BYTES {
        return Err(TelemetryError::InvalidField {
            field: "body",
            reason: "record body exceeds post-OTLP-wrapping string byte budget",
        });
    }
    *string_bytes = next;
    Ok(())
}

const fn decimal_i64_len(n: i64) -> usize {
    let digits = match n.unsigned_abs().checked_ilog10() {
        Some(d) => (d as usize) + 1,
        None => 1,
    };
    if n < 0 { digits + 1 } else { digits }
}

fn measure_otlp_any_value_recursive(
    value: &JsonValue,
    current_depth: usize,
    nodes: &mut usize,
    string_bytes: &mut usize,
) -> Result<usize, TelemetryError> {
    match value {
        JsonValue::Null => {
            let depth = current_depth.saturating_add(1);
            if depth > MAX_BODY_OTLP_DEPTH {
                return Err(TelemetryError::InvalidField {
                    field: "body",
                    reason: "record body exceeds post-OTLP-wrapping nesting depth limit",
                });
            }
            account_body_nodes(nodes, 1)?;
            Ok(depth)
        }
        JsonValue::Bool(_) => {
            let depth = current_depth.saturating_add(2);
            if depth > MAX_BODY_OTLP_DEPTH {
                return Err(TelemetryError::InvalidField {
                    field: "body",
                    reason: "record body exceeds post-OTLP-wrapping nesting depth limit",
                });
            }
            // {"boolValue": true}
            account_body_nodes(nodes, 2)?;
            account_body_strings(string_bytes, "boolValue".len())?;
            Ok(depth)
        }
        JsonValue::Int(n) => {
            if !(MCJ1_MIN_SAFE_INT..=MCJ1_MAX_SAFE_INT).contains(n) {
                return Err(TelemetryError::InvalidField {
                    field: "body",
                    reason: "record body integer exceeds MCJ-1 safe range",
                });
            }
            let depth = current_depth.saturating_add(2);
            if depth > MAX_BODY_OTLP_DEPTH {
                return Err(TelemetryError::InvalidField {
                    field: "body",
                    reason: "record body exceeds post-OTLP-wrapping nesting depth limit",
                });
            }
            // {"intValue": "<decimal>"}
            account_body_nodes(nodes, 2)?;
            account_body_strings(string_bytes, "intValue".len() + decimal_i64_len(*n))?;
            Ok(depth)
        }
        JsonValue::String(s) => {
            let depth = current_depth.saturating_add(2);
            if depth > MAX_BODY_OTLP_DEPTH {
                return Err(TelemetryError::InvalidField {
                    field: "body",
                    reason: "record body exceeds post-OTLP-wrapping nesting depth limit",
                });
            }
            // {"stringValue": "..."}
            account_body_nodes(nodes, 2)?;
            account_body_strings(string_bytes, "stringValue".len().saturating_add(s.len()))?;
            Ok(depth)
        }
        JsonValue::Array(items) => {
            // {"arrayValue": {"values": [ item... ]}} -> +3 nesting levels for container
            let container_depth = current_depth.saturating_add(3);
            if container_depth > MAX_BODY_OTLP_DEPTH {
                return Err(TelemetryError::InvalidField {
                    field: "body",
                    reason: "record body exceeds post-OTLP-wrapping nesting depth limit",
                });
            }
            account_body_nodes(nodes, 3)?;
            account_body_strings(string_bytes, "arrayValue".len() + "values".len())?;
            let mut max_depth = container_depth;
            for item in items {
                let d =
                    measure_otlp_any_value_recursive(item, container_depth, nodes, string_bytes)?;
                max_depth = max_depth.max(d);
            }
            Ok(max_depth)
        }
        JsonValue::Object(entries) => {
            // {"kvlistValue": {"values": [ {"key": k, "value": v}... ]}}
            // Container adds 3 levels; each kv entry object adds 1 more level (total +4 before value).
            let container_depth = current_depth.saturating_add(3);
            if container_depth > MAX_BODY_OTLP_DEPTH {
                return Err(TelemetryError::InvalidField {
                    field: "body",
                    reason: "record body exceeds post-OTLP-wrapping nesting depth limit",
                });
            }
            account_body_nodes(nodes, 3)?;
            account_body_strings(string_bytes, "kvlistValue".len() + "values".len())?;
            let mut max_depth = container_depth;
            for (k, v) in entries {
                let entry_depth = container_depth.saturating_add(1);
                // kv object node + key string value node
                account_body_nodes(nodes, 2)?;
                account_body_strings(string_bytes, "key".len() + "value".len() + k.len())?;
                let d = measure_otlp_any_value_recursive(v, entry_depth, nodes, string_bytes)?;
                max_depth = max_depth.max(d);
            }
            Ok(max_depth)
        }
    }
}

/// Telemetry record classification enforcing sampling immunity and queue eviction priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordClass {
    /// Security or administrative audit record (sampling strictly forbidden).
    Audit,
    /// Authorization decision or quorum ceremony record (sampling strictly forbidden).
    Authorization,
    /// Clinical or patient-safety state record (sampling strictly forbidden).
    ClinicalSafety,
    /// Projected or native signed compliance/inventory/vulnerability evidence (sampling strictly forbidden).
    SignedEvidence,
    /// Non-protected operational log record.
    OperationalLog,
    /// Non-protected operational metric record.
    OperationalMetric,
    /// Non-protected operational trace span (the sole class eligible for sampling).
    OperationalTrace,
}

impl RecordClass {
    /// Canonical lowercase wire label for this record class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Authorization => "authorization",
            Self::ClinicalSafety => "clinical_safety",
            Self::SignedEvidence => "signed_evidence",
            Self::OperationalLog => "operational_log",
            Self::OperationalMetric => "operational_metric",
            Self::OperationalTrace => "operational_trace",
        }
    }

    /// Return `true` when trace sampling is strictly forbidden for this class.
    ///
    /// `Audit`, `Authorization`, `ClinicalSafety`, and `SignedEvidence` are never sampled.
    #[must_use]
    pub const fn is_sampling_forbidden(self) -> bool {
        matches!(
            self,
            Self::Audit | Self::Authorization | Self::ClinicalSafety | Self::SignedEvidence
        )
    }

    /// Return `true` when this class holds protected priority over operational items during
    /// bounded queue pressure.
    #[must_use]
    pub const fn is_protected(self) -> bool {
        self.is_sampling_forbidden()
    }

    /// Signal family associated with this record class.
    #[must_use]
    pub const fn signal_kind(self) -> SignalKind {
        match self {
            Self::Audit
            | Self::Authorization
            | Self::ClinicalSafety
            | Self::SignedEvidence
            | Self::OperationalLog => SignalKind::Logs,
            Self::OperationalMetric => SignalKind::Metrics,
            Self::OperationalTrace => SignalKind::Traces,
        }
    }
}

/// Outcome of evaluating deterministic sampling for a telemetry record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SamplingDecision {
    /// Record belongs to a protected class (`Audit`, `Authorization`, `ClinicalSafety`,
    /// `SignedEvidence`) and is unconditionally retained regardless of trace sampling rate.
    KeepProtected,
    /// Record is a non-trace operational record and bypasses trace sampling.
    KeepNonTrace,
    /// Operational trace fell within the configured permille sampling window and is retained.
    KeepSampled,
    /// Operational trace fell outside the configured permille sampling window and is dropped.
    DropSampled,
}

impl SamplingDecision {
    /// Return `true` when the record must be retained for export.
    #[must_use]
    pub const fn is_kept(self) -> bool {
        !matches!(self, Self::DropSampled)
    }
}

/// Pure deterministic sampling truth table over `(class, bucket_permille, sampling_permille)`.
///
/// Returns `None` when `sampling_permille > 1000` or `bucket_permille >= 1000`.
/// Protected classes (`Audit`, `Authorization`, `ClinicalSafety`, `SignedEvidence`) always
/// evaluate to `Some(SamplingDecision::KeepProtected)` for every valid sampling rate including `0`.
#[must_use]
pub const fn sampling_decision_for_bucket(
    class: RecordClass,
    bucket_permille: u16,
    sampling_permille: u16,
) -> Option<SamplingDecision> {
    if sampling_permille > 1_000 || bucket_permille >= 1_000 {
        return None;
    }
    match class {
        RecordClass::Audit
        | RecordClass::Authorization
        | RecordClass::ClinicalSafety
        | RecordClass::SignedEvidence => Some(SamplingDecision::KeepProtected),
        RecordClass::OperationalLog | RecordClass::OperationalMetric => {
            Some(SamplingDecision::KeepNonTrace)
        }
        RecordClass::OperationalTrace => {
            if bucket_permille < sampling_permille {
                Some(SamplingDecision::KeepSampled)
            } else {
                Some(SamplingDecision::DropSampled)
            }
        }
    }
}

/// Evaluate deterministic trace sampling for `class` and `sampling_key` at `sampling_permille`.
///
/// Protected record classes (`Audit`, `Authorization`, `ClinicalSafety`, `SignedEvidence`) are
/// never sampled and always return [`SamplingDecision::KeepProtected`].
///
/// # Errors
///
/// Returns [`TelemetryError::InvalidSamplingRate`] if `sampling_permille > 1000`, or
/// [`TelemetryError::PayloadEncodingFailed`] if deterministic digest derivation fails.
pub fn evaluate_sampling(
    class: RecordClass,
    sampling_key: &str,
    sampling_permille: u16,
) -> Result<SamplingDecision, TelemetryError> {
    if sampling_permille > 1_000 {
        return Err(TelemetryError::InvalidSamplingRate {
            permille: sampling_permille,
        });
    }
    if class.is_sampling_forbidden() {
        return Ok(SamplingDecision::KeepProtected);
    }
    if !matches!(class, RecordClass::OperationalTrace) {
        return Ok(SamplingDecision::KeepNonTrace);
    }
    let domain = DomainTag::new(DOMAIN_TRACE_SAMPLING_V1).map_err(|_| {
        TelemetryError::PayloadEncodingFailed {
            reason: "invalid trace sampling domain tag",
        }
    })?;
    let digest = try_sha256_domain(domain, sampling_key.as_bytes()).map_err(|_| {
        TelemetryError::PayloadEncodingFailed {
            reason: "failed to derive deterministic trace sampling bucket",
        }
    })?;
    let bytes = digest.as_bytes();
    let sample_u64 = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    // Unbiased 64-bit fixed-point projection into 0..1000: ((sample_u64 * 1000) >> 64).
    let bucket_permille = u16::try_from((u128::from(sample_u64) * 1_000) >> 64).map_err(|_| {
        TelemetryError::PayloadEncodingFailed {
            reason: "trace sampling bucket conversion overflow",
        }
    })?;
    sampling_decision_for_bucket(class, bucket_permille, sampling_permille).ok_or(
        TelemetryError::InvalidSamplingRate {
            permille: sampling_permille,
        },
    )
}

/// Typed scalar attribute value attached to a [`TelemetryRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeValue {
    /// Bounded UTF-8 string value.
    String(String),
    /// Signed 64-bit integer value.
    Int(i64),
    /// Boolean value.
    Bool(bool),
}

impl AttributeValue {
    /// Convert this attribute value into an OTLP JSON `AnyValue` object.
    #[must_use]
    pub fn to_otlp_any_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        match self {
            Self::String(s) => {
                obj.insert("stringValue".to_owned(), JsonValue::String(s.clone()));
            }
            Self::Int(n) => {
                obj.insert("intValue".to_owned(), JsonValue::String(n.to_string()));
            }
            Self::Bool(b) => {
                obj.insert("boolValue".to_owned(), JsonValue::Bool(*b));
            }
        }
        JsonValue::Object(obj)
    }

    /// Convert this attribute value into a plain canonical [`JsonValue`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        match self {
            Self::String(s) => JsonValue::String(s.clone()),
            Self::Int(n) => JsonValue::Int(*n),
            Self::Bool(b) => JsonValue::Bool(*b),
        }
    }
}

/// Validated telemetry log or trace record ready for tenant-scoped export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryRecord {
    event_id: String,
    record_class: RecordClass,
    timestamp_unix_nanos: u64,
    end_timestamp_unix_nanos: Option<u64>,
    span_name: Option<String>,
    severity_number: u8,
    severity_text: String,
    body: JsonValue,
    body_otlp_budget: OtlpBodyBudget,
    attributes: BTreeMap<String, AttributeValue>,
    trace_id: Option<String>,
    span_id: Option<String>,
    source_evidence_record_id: Option<String>,
    bound_tenant: Option<TenantId>,
}

impl TelemetryRecord {
    /// Construct and validate a telemetry record.
    ///
    /// Rejects untrusted tenant-override attribute keys, reserved `munio.*` and
    /// `loki.structured_metadata` system keys, integers outside the MCJ-1 safe range
    /// (`±(2^53 - 1)`), out-of-range OTel severities (must be `1..=24`), malformed trace/span
    /// hex IDs, missing trace/span IDs on [`RecordClass::OperationalTrace`], or bounded-size
    /// violations.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] when any structural, trace-ID, integer-range, or
    /// tenant-isolation invariant is violated.
    #[expect(
        clippy::too_many_arguments,
        reason = "validated constructor enforces all record invariants atomically"
    )]
    pub fn new(
        event_id: impl Into<String>,
        record_class: RecordClass,
        timestamp_unix_nanos: u64,
        severity_number: u8,
        severity_text: impl Into<String>,
        body: JsonValue,
        attributes: BTreeMap<String, AttributeValue>,
        trace_id: Option<String>,
        span_id: Option<String>,
        source_evidence_record_id: Option<String>,
    ) -> Result<Self, TelemetryError> {
        Self::new_internal(
            event_id,
            record_class,
            timestamp_unix_nanos,
            severity_number,
            severity_text,
            body,
            attributes,
            trace_id,
            span_id,
            source_evidence_record_id,
            None,
            false,
        )
    }

    /// Crate-internal constructor for authenticated evidence and native API audit bridges that
    /// stamp specific library-owned `munio.*` attributes while preserving every validation check,
    /// untrusted tenant-key rejection, and reserved non-library key protection.
    #[expect(
        clippy::too_many_arguments,
        reason = "validated constructor enforces all record invariants atomically"
    )]
    pub(crate) fn new_with_library_attributes(
        event_id: impl Into<String>,
        record_class: RecordClass,
        timestamp_unix_nanos: u64,
        severity_number: u8,
        severity_text: impl Into<String>,
        body: JsonValue,
        attributes: BTreeMap<String, AttributeValue>,
        trace_id: Option<String>,
        span_id: Option<String>,
        source_evidence_record_id: Option<String>,
        bound_tenant: Option<TenantId>,
    ) -> Result<Self, TelemetryError> {
        Self::new_internal(
            event_id,
            record_class,
            timestamp_unix_nanos,
            severity_number,
            severity_text,
            body,
            attributes,
            trace_id,
            span_id,
            source_evidence_record_id,
            bound_tenant,
            true,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "validated constructor enforces all record invariants atomically"
    )]
    fn new_internal(
        event_id: impl Into<String>,
        record_class: RecordClass,
        timestamp_unix_nanos: u64,
        severity_number: u8,
        severity_text: impl Into<String>,
        body: JsonValue,
        attributes: BTreeMap<String, AttributeValue>,
        trace_id: Option<String>,
        span_id: Option<String>,
        source_evidence_record_id: Option<String>,
        bound_tenant: Option<TenantId>,
        allow_library_stamped_munio_keys: bool,
    ) -> Result<Self, TelemetryError> {
        let event_id = event_id.into();
        validate_identifier_token(&event_id, "event_id", MAX_EVENT_ID_BYTES)?;
        if matches!(record_class, RecordClass::OperationalMetric) {
            return Err(TelemetryError::InvalidField {
                field: "record_class",
                reason: "metrics must be submitted as MetricSample values",
            });
        }
        if !(1..=24).contains(&severity_number) {
            return Err(TelemetryError::InvalidField {
                field: "severity_number",
                reason: "OTel severity_number must be within 1..=24",
            });
        }
        let severity_text = severity_text.into();
        if severity_text.is_empty()
            || severity_text.len() > 32
            || !severity_text.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(TelemetryError::InvalidField {
                field: "severity_text",
                reason: "must be 1..=32 printable ASCII bytes",
            });
        }
        let body_otlp_budget = measure_otlp_any_value_budget(&body)?;
        if attributes.len() > MAX_RECORD_ATTRIBUTES {
            return Err(TelemetryError::TooManyAttributes {
                max: MAX_RECORD_ATTRIBUTES,
            });
        }
        for (key, value) in &attributes {
            if key.is_empty() || key.len() > MAX_ATTRIBUTE_KEY_BYTES {
                return Err(TelemetryError::InvalidField {
                    field: "attributes",
                    reason: "attribute key must be 1..=128 bytes",
                });
            }
            if !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(TelemetryError::InvalidField {
                    field: "attributes",
                    reason: "attribute key contains disallowed characters",
                });
            }
            if is_untrusted_tenant_attribute_key(key) {
                return Err(TelemetryError::UntrustedTenantOverrideAttribute { key: key.clone() });
            }
            if is_reserved_system_attribute_key(key)
                && !(allow_library_stamped_munio_keys
                    && ALLOWED_LIBRARY_STAMPED_MUNIO_KEYS.contains(&key.as_str()))
            {
                return Err(TelemetryError::InvalidField {
                    field: "attributes",
                    reason: "reserved system attribute key cannot be supplied by caller",
                });
            }
            match value {
                AttributeValue::String(s) => {
                    if s.len() > MAX_ATTRIBUTE_VALUE_BYTES {
                        return Err(TelemetryError::InvalidField {
                            field: "attributes",
                            reason: "attribute string value exceeds 1024 bytes",
                        });
                    }
                    if s.chars().any(is_disallowed_printable_char) {
                        return Err(TelemetryError::InvalidField {
                            field: "attributes",
                            reason: "attribute string value must not contain control or invisible/bidi format characters",
                        });
                    }
                }
                AttributeValue::Int(n) => {
                    if !(MCJ1_MIN_SAFE_INT..=MCJ1_MAX_SAFE_INT).contains(n) {
                        return Err(TelemetryError::InvalidField {
                            field: "attributes",
                            reason: "attribute integer exceeds MCJ-1 safe range",
                        });
                    }
                }
                AttributeValue::Bool(_) => {}
            }
        }

        if let Some(ref tid) = trace_id {
            validate_nonzero_lower_hex(tid, 32, "trace_id")?;
        }
        if let Some(ref sid) = span_id {
            validate_nonzero_lower_hex(sid, 16, "span_id")?;
        }
        if matches!(record_class, RecordClass::OperationalTrace)
            && (trace_id.is_none() || span_id.is_none())
        {
            return Err(TelemetryError::InvalidField {
                field: "trace_id",
                reason: "operational trace records require both trace_id and span_id",
            });
        }
        if let Some(ref src_id) = source_evidence_record_id {
            validate_identifier_token(src_id, "source_evidence_record_id", MAX_EVENT_ID_BYTES)?;
        }

        Ok(Self {
            event_id,
            record_class,
            timestamp_unix_nanos,
            end_timestamp_unix_nanos: None,
            span_name: None,
            severity_number,
            severity_text,
            body,
            body_otlp_budget,
            attributes,
            trace_id,
            span_id,
            source_evidence_record_id,
            bound_tenant,
        })
    }

    /// Attach a stable low-cardinality operation name and measured end timestamp to an
    /// [`RecordClass::OperationalTrace`] record.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if the record is not an `OperationalTrace`,
    /// `operation_name` fails identifier validation (`1..=128` bytes), or
    /// `end_timestamp_unix_nanos < timestamp_unix_nanos`.
    pub fn with_trace_span_metadata(
        mut self,
        operation_name: impl Into<String>,
        end_timestamp_unix_nanos: u64,
    ) -> Result<Self, TelemetryError> {
        if self.record_class != RecordClass::OperationalTrace {
            return Err(TelemetryError::InvalidField {
                field: "span_name",
                reason: "trace span metadata applies only to operational_trace records",
            });
        }
        let operation_name = operation_name.into();
        validate_identifier_token(&operation_name, "span_name", MAX_SPAN_NAME_BYTES)?;
        if end_timestamp_unix_nanos < self.timestamp_unix_nanos {
            return Err(TelemetryError::InvalidField {
                field: "end_timestamp_unix_nanos",
                reason: "span end timestamp must be greater than or equal to start timestamp",
            });
        }
        self.span_name = Some(operation_name);
        self.end_timestamp_unix_nanos = Some(end_timestamp_unix_nanos);
        Ok(self)
    }

    /// Access-controlled drill-down event identifier.
    #[must_use]
    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    /// Record classification governing sampling immunity and eviction priority.
    #[must_use]
    pub const fn record_class(&self) -> RecordClass {
        self.record_class
    }

    /// Event (or span start) timestamp in Unix nanoseconds.
    #[must_use]
    pub const fn timestamp_unix_nanos(&self) -> u64 {
        self.timestamp_unix_nanos
    }

    /// Optional measured span end timestamp in Unix nanoseconds (`>= timestamp_unix_nanos`).
    #[must_use]
    pub const fn end_timestamp_unix_nanos(&self) -> Option<u64> {
        self.end_timestamp_unix_nanos
    }

    /// Optional stable low-cardinality trace span operation name.
    #[must_use]
    pub fn span_name(&self) -> Option<&str> {
        self.span_name.as_deref()
    }

    /// Post-OTLP-wrapping MCJ-1 budget measured for [`Self::body`].
    #[must_use]
    pub const fn body_otlp_budget(&self) -> OtlpBodyBudget {
        self.body_otlp_budget
    }

    /// Authenticated tenant binding carried from a cryptographically verified evidence record, if
    /// any. When present, [`crate::pipeline::TelemetryPipeline::enqueue_record`] requires the
    /// caller-supplied `tenant_id` to match this binding.
    #[must_use]
    pub const fn bound_tenant(&self) -> Option<&TenantId> {
        self.bound_tenant.as_ref()
    }

    /// Conservative upper bound on heap bytes owned by this record (string/vector capacities,
    /// `BTreeMap` internal node bounds, and optional bound tenant canonical buffer).
    #[must_use]
    pub(crate) fn owned_heap_bytes(&self) -> usize {
        let mut bytes = self
            .event_id
            .capacity()
            .saturating_add(self.severity_text.capacity())
            .saturating_add(estimate_json_value_heap_bytes(&self.body));
        if let Some(ref name) = self.span_name {
            bytes = bytes.saturating_add(name.capacity());
        }
        if let Some(ref tid) = self.trace_id {
            bytes = bytes.saturating_add(tid.capacity());
        }
        if let Some(ref sid) = self.span_id {
            bytes = bytes.saturating_add(sid.capacity());
        }
        if let Some(ref src) = self.source_evidence_record_id {
            bytes = bytes.saturating_add(src.capacity());
        }
        if let Some(ref tenant) = self.bound_tenant {
            bytes = bytes.saturating_add(tenant.as_str().len());
        }
        bytes = bytes.saturating_add(estimate_btree_map_heap_bytes(&self.attributes, |k, v| {
            let val_bytes = match v {
                AttributeValue::String(s) => s.capacity(),
                AttributeValue::Int(_) | AttributeValue::Bool(_) => 0,
            };
            k.capacity().saturating_add(val_bytes)
        }));
        bytes
    }

    /// Conservative upper-bound queue memory footprint in bytes for this record when held in a
    /// destination export queue.
    ///
    /// Accounts for the full inline queue slot (`QueuedItem<QueuedPayload>`) plus owned heap
    /// capacities (`String`, `Vec`, and conservative `BTreeMap` node bounds). Allocator internal
    /// fragmentation and external transport/serialization buffers are outside this bound.
    #[must_use]
    pub fn estimated_queue_bytes(&self) -> usize {
        crate::pipeline::queued_item_inline_bytes().saturating_add(self.owned_heap_bytes())
    }

    /// OTel severity number (`1..=24`).
    #[must_use]
    pub const fn severity_number(&self) -> u8 {
        self.severity_number
    }

    /// OTel severity text label.
    #[must_use]
    pub fn severity_text(&self) -> &str {
        &self.severity_text
    }

    /// Structured canonical JSON body.
    #[must_use]
    pub const fn body(&self) -> &JsonValue {
        &self.body
    }

    /// Validated attribute map (guaranteed free of untrusted tenant-routing override keys).
    #[must_use]
    pub const fn attributes(&self) -> &BTreeMap<String, AttributeValue> {
        &self.attributes
    }

    /// Optional 32-character lowercase hex W3C trace identifier.
    #[must_use]
    pub fn trace_id(&self) -> Option<&str> {
        self.trace_id.as_deref()
    }

    /// Optional 16-character lowercase hex W3C span identifier.
    #[must_use]
    pub fn span_id(&self) -> Option<&str> {
        self.span_id.as_deref()
    }

    /// Optional source-linked durable evidence record identifier.
    #[must_use]
    pub fn source_evidence_record_id(&self) -> Option<&str> {
        self.source_evidence_record_id.as_deref()
    }
}

/// Actual host process lifecycle fact eligible for OCSF `1007` projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessAction {
    /// Process launched (OCSF `1007` activity ID `1`: Launch).
    Start,
    /// Process terminated (OCSF `1007` activity ID `2`: Terminate).
    Stop,
}

impl ProcessAction {
    /// OCSF `1007` `activity_id` for this process lifecycle transition.
    #[must_use]
    pub const fn ocsf_activity_id(self) -> i64 {
        match self {
            Self::Start => 1,
            Self::Stop => 2,
        }
    }

    /// OCSF `1007` `activity_name` caption.
    #[must_use]
    pub const fn ocsf_activity_name(self) -> &'static str {
        match self {
            Self::Start => "Launch",
            Self::Stop => "Terminate",
        }
    }
}

/// Validated initiating actor for a host process observation (`OCSF 1.10.0` `Process Activity`
/// `1007` inherits required `actor` from `System Activity`).
///
/// Requires at least one initiating user field (`user_name` or `user_uid`) or initiating process
/// field (`process_pid` or `process_name`) so OCSF `1007` projections always include a truthful
/// `actor` without fabricating the observing agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessActor {
    user_name: Option<String>,
    user_uid: Option<String>,
    process_pid: Option<u32>,
    process_name: Option<String>,
}

impl ProcessActor {
    /// Construct and validate an initiating actor for a [`ProcessObservationRecord`].
    ///
    /// User-only actors (`user_name`/`user_uid` without process fields) and process-only actors
    /// with a non-zero `process_pid` are both admitted. Supplying `process_name` without
    /// `process_pid` is rejected so projected OCSF `1.10.0` `actor.process` objects always satisfy
    /// the upstream `Process` constraint (`at_least_one: ["pid", "uid", "cpid"]`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if all fields are `None`, if `process_pid` is
    /// `Some(0)`, if `process_name` is `Some(_)` while `process_pid` is `None`, or if any string
    /// field fails printable/length validation.
    pub fn new(
        user_name: Option<String>,
        user_uid: Option<String>,
        process_pid: Option<u32>,
        process_name: Option<String>,
    ) -> Result<Self, TelemetryError> {
        if user_name.is_none()
            && user_uid.is_none()
            && process_pid.is_none()
            && process_name.is_none()
        {
            return Err(TelemetryError::InvalidField {
                field: "actor",
                reason: "process actor must supply at least one initiating user or process field",
            });
        }
        if let Some(ref name) = user_name {
            validate_printable_field(name, "actor.user_name", MAX_OBSERVATION_FIELD_BYTES)?;
        }
        if let Some(ref uid) = user_uid {
            validate_printable_field(uid, "actor.user_uid", MAX_OBSERVATION_FIELD_BYTES)?;
        }
        if process_pid == Some(0) {
            return Err(TelemetryError::InvalidField {
                field: "actor.process_pid",
                reason: "initiating process identifier must be non-zero",
            });
        }
        if let Some(ref pname) = process_name {
            if process_pid.is_none() {
                return Err(TelemetryError::InvalidField {
                    field: "actor.process_pid",
                    reason: "initiating process name requires a non-zero process identifier",
                });
            }
            validate_printable_field(pname, "actor.process_name", MAX_OBSERVATION_FIELD_BYTES)?;
        }
        Ok(Self {
            user_name,
            user_uid,
            process_pid,
            process_name,
        })
    }

    /// Initiating user name, if observed.
    #[must_use]
    pub fn user_name(&self) -> Option<&str> {
        self.user_name.as_deref()
    }

    /// Initiating user identifier, if observed.
    #[must_use]
    pub fn user_uid(&self) -> Option<&str> {
        self.user_uid.as_deref()
    }

    /// Initiating process identifier, if observed.
    #[must_use]
    pub const fn process_pid(&self) -> Option<u32> {
        self.process_pid
    }

    /// Initiating process image name, if observed.
    #[must_use]
    pub fn process_name(&self) -> Option<&str> {
        self.process_name.as_deref()
    }
}

/// Validated actual process start/stop fact mapped to OCSF 1.10.0 class `1007`.
///
/// Represents exclusively observed host process lifecycle transitions — never whole deployment
/// success or execution receipt summaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessObservationRecord {
    event_id: String,
    observed_at_unix_millis: i64,
    action: ProcessAction,
    pid: u32,
    parent_pid: Option<u32>,
    process_name: String,
    executable_path: String,
    device_id: String,
    actor: ProcessActor,
    source_evidence_record_id: Option<String>,
}

impl ProcessObservationRecord {
    /// Construct and validate a process start/stop observation record.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if required identifiers, process names, paths,
    /// or bounded non-negative MCJ-1 safe Unix millisecond timestamps (`0..=MCJ1_MAX_SAFE_INT`)
    /// fail validation.
    #[expect(
        clippy::too_many_arguments,
        reason = "validated constructor enforces all process observation bounds atomically"
    )]
    pub fn new(
        event_id: impl Into<String>,
        observed_at_unix_millis: i64,
        action: ProcessAction,
        pid: u32,
        parent_pid: Option<u32>,
        process_name: impl Into<String>,
        executable_path: impl Into<String>,
        device_id: impl Into<String>,
        actor: ProcessActor,
        source_evidence_record_id: Option<String>,
    ) -> Result<Self, TelemetryError> {
        let event_id = event_id.into();
        validate_identifier_token(&event_id, "event_id", MAX_EVENT_ID_BYTES)?;
        if !(0..=MCJ1_MAX_SAFE_INT).contains(&observed_at_unix_millis) {
            return Err(TelemetryError::InvalidField {
                field: "observed_at_unix_millis",
                reason: "timestamp must be within non-negative MCJ-1 safe Unix milliseconds",
            });
        }
        if pid == 0 {
            return Err(TelemetryError::InvalidField {
                field: "pid",
                reason: "process identifier must be non-zero",
            });
        }
        let process_name = process_name.into();
        validate_printable_field(&process_name, "process_name", MAX_OBSERVATION_FIELD_BYTES)?;
        let executable_path = executable_path.into();
        validate_printable_field(
            &executable_path,
            "executable_path",
            MAX_OBSERVATION_FIELD_BYTES,
        )?;
        let device_id = device_id.into();
        validate_identifier_token(&device_id, "device_id", MAX_EVENT_ID_BYTES)?;
        if let Some(ref src_id) = source_evidence_record_id {
            validate_identifier_token(src_id, "source_evidence_record_id", MAX_EVENT_ID_BYTES)?;
        }
        Ok(Self {
            event_id,
            observed_at_unix_millis,
            action,
            pid,
            parent_pid,
            process_name,
            executable_path,
            device_id,
            actor,
            source_evidence_record_id,
        })
    }

    /// Event identifier.
    #[must_use]
    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    /// Observation timestamp in Unix milliseconds.
    #[must_use]
    pub const fn observed_at_unix_millis(&self) -> i64 {
        self.observed_at_unix_millis
    }

    /// Observed process lifecycle transition (`Start` or `Stop`).
    #[must_use]
    pub const fn action(&self) -> ProcessAction {
        self.action
    }

    /// Observed process identifier.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Optional parent process identifier.
    #[must_use]
    pub const fn parent_pid(&self) -> Option<u32> {
        self.parent_pid
    }

    /// Process image name.
    #[must_use]
    pub fn process_name(&self) -> &str {
        &self.process_name
    }

    /// Process executable path.
    #[must_use]
    pub fn executable_path(&self) -> &str {
        &self.executable_path
    }

    /// Originating device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Validated initiating actor (`OCSF 1.10.0` `System Activity` required `actor`).
    #[must_use]
    pub const fn actor(&self) -> &ProcessActor {
        &self.actor
    }

    /// Optional source-linked durable evidence record identifier.
    #[must_use]
    pub fn source_evidence_record_id(&self) -> Option<&str> {
        self.source_evidence_record_id.as_deref()
    }
}

/// Minimum valid HTTP status code (`100`).
pub const MIN_HTTP_STATUS_CODE: u16 = 100;

/// Maximum valid HTTP status code (`599`).
pub const MAX_HTTP_STATUS_CODE: u16 = 599;

/// Maximum canonical gRPC status code (`16`, `UNAUTHENTICATED`).
pub const MAX_GRPC_STATUS_CODE: u16 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ApiActivityStatusInner {
    Http(u16),
    Grpc(u16),
}

/// Validated, transport-tagged API status code for [`ApiActivityAuditRecord`].
///
/// Enforces exact protocol ranges (`100..=599` for HTTP and `0..=16` for gRPC, including
/// `0 = OK`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApiActivityStatus(ApiActivityStatusInner);

impl ApiActivityStatus {
    /// Construct a validated HTTP status code (`100..=599`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if `code` falls outside `100..=599`.
    pub const fn http(code: u16) -> Result<Self, TelemetryError> {
        if code < MIN_HTTP_STATUS_CODE || code > MAX_HTTP_STATUS_CODE {
            return Err(TelemetryError::InvalidField {
                field: "status_code",
                reason: "HTTP status code must be within 100..=599",
            });
        }
        Ok(Self(ApiActivityStatusInner::Http(code)))
    }

    /// Construct a validated canonical gRPC status code (`0..=16`, where `0` is `OK`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if `code` exceeds `16`.
    pub const fn grpc(code: u16) -> Result<Self, TelemetryError> {
        if code > MAX_GRPC_STATUS_CODE {
            return Err(TelemetryError::InvalidField {
                field: "status_code",
                reason: "gRPC status code must be within 0..=16",
            });
        }
        Ok(Self(ApiActivityStatusInner::Grpc(code)))
    }

    /// Numeric status code (`100..=599` for HTTP, `0..=16` for gRPC).
    #[must_use]
    pub const fn code(self) -> u16 {
        match self.0 {
            ApiActivityStatusInner::Http(code) | ApiActivityStatusInner::Grpc(code) => code,
        }
    }

    /// Canonical transport protocol identifier (`"http"` or `"grpc"`).
    #[must_use]
    pub const fn transport(self) -> &'static str {
        match self.0 {
            ApiActivityStatusInner::Http(_) => "http",
            ApiActivityStatusInner::Grpc(_) => "grpc",
        }
    }

    /// Return `true` when this status represents an HTTP status code.
    #[must_use]
    pub const fn is_http(self) -> bool {
        matches!(self.0, ApiActivityStatusInner::Http(_))
    }

    /// Return `true` when this status represents a gRPC status code.
    #[must_use]
    pub const fn is_grpc(self) -> bool {
        matches!(self.0, ApiActivityStatusInner::Grpc(_))
    }
}

/// Public API activity audit record kept strictly native-only until OCSF `6003` mapping is
/// formally ratified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiActivityAuditRecord {
    event_id: String,
    observed_at_unix_millis: i64,
    operation: String,
    outcome: String,
    actor_class: String,
    status: ApiActivityStatus,
}

impl ApiActivityAuditRecord {
    /// Construct and validate a native-only public API activity audit record.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if identifiers, tokens, or timestamps fail
    /// validation.
    pub fn new(
        event_id: impl Into<String>,
        observed_at_unix_millis: i64,
        operation: impl Into<String>,
        outcome: impl Into<String>,
        actor_class: impl Into<String>,
        status: ApiActivityStatus,
    ) -> Result<Self, TelemetryError> {
        let event_id = event_id.into();
        validate_identifier_token(&event_id, "event_id", MAX_EVENT_ID_BYTES)?;
        if observed_at_unix_millis < 0 {
            return Err(TelemetryError::InvalidField {
                field: "observed_at_unix_millis",
                reason: "timestamp must be non-negative Unix milliseconds",
            });
        }
        let operation = operation.into();
        validate_identifier_token(&operation, "operation", MAX_OBSERVATION_FIELD_BYTES)?;
        let outcome = outcome.into();
        validate_identifier_token(&outcome, "outcome", MAX_EVENT_ID_BYTES)?;
        let actor_class = actor_class.into();
        validate_identifier_token(&actor_class, "actor_class", MAX_EVENT_ID_BYTES)?;
        Ok(Self {
            event_id,
            observed_at_unix_millis,
            operation,
            outcome,
            actor_class,
            status,
        })
    }

    /// Access-controlled drill-down event identifier.
    #[must_use]
    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    /// Observation timestamp in Unix milliseconds.
    #[must_use]
    pub const fn observed_at_unix_millis(&self) -> i64 {
        self.observed_at_unix_millis
    }

    /// Canonical API operation identifier (e.g. `plan.create`, `tenant.get`).
    #[must_use]
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Stable outcome label (e.g. `allowed`, `denied`, `error`).
    #[must_use]
    pub fn outcome(&self) -> &str {
        &self.outcome
    }

    /// Low-cardinality actor class (e.g. `human_admin`, `service_workload`).
    #[must_use]
    pub fn actor_class(&self) -> &str {
        &self.actor_class
    }

    /// Validated transport-tagged status recorded for the API operation.
    #[must_use]
    pub const fn status(&self) -> ApiActivityStatus {
        self.status
    }

    /// Numeric transport status code recorded for the API operation.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        self.status.code()
    }

    /// Canonical transport protocol (`"http"` or `"grpc"`) for the API operation.
    #[must_use]
    pub const fn transport(&self) -> &'static str {
        self.status.transport()
    }
}

fn validate_identifier_token(
    raw: &str,
    field: &'static str,
    max_len: usize,
) -> Result<(), TelemetryError> {
    if raw.is_empty() || raw.len() > max_len {
        return Err(TelemetryError::InvalidField {
            field,
            reason: "identifier length out of bounds",
        });
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(TelemetryError::InvalidField {
            field,
            reason: "identifier contains disallowed bytes",
        });
    }
    Ok(())
}

/// Conservative upper bound on heap bytes owned by a `BTreeMap<K, V>` (Rust std `B = 6`
/// internal-node layout at minimum non-root occupancy `B - 1 = 5`) plus entry-owned heap
/// allocations computed by `entry_heap_bytes`.
pub(crate) fn estimate_btree_map_heap_bytes<K, V>(
    map: &BTreeMap<K, V>,
    mut entry_heap_bytes: impl FnMut(&K, &V) -> usize,
) -> usize {
    if map.is_empty() {
        return 0;
    }
    const MIN_ENTRIES_PER_NODE: usize = 5;
    const MAX_ENTRIES_PER_NODE: usize = 11;
    const MAX_EDGES_PER_NODE: usize = 12;

    let node_bytes = std::mem::size_of::<usize>()
        .saturating_mul(2)
        .saturating_add(
            std::mem::size_of::<K>()
                .saturating_add(std::mem::size_of::<V>())
                .saturating_mul(MAX_ENTRIES_PER_NODE),
        )
        .saturating_add(std::mem::size_of::<usize>().saturating_mul(MAX_EDGES_PER_NODE));
    let node_count = map.len().div_ceil(MIN_ENTRIES_PER_NODE);
    let mut total = node_count.saturating_mul(node_bytes);
    for (k, v) in map {
        total = total.saturating_add(entry_heap_bytes(k, v));
    }
    total
}

fn estimate_json_value_heap_bytes(value: &JsonValue) -> usize {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) => 0,
        JsonValue::String(s) => s.capacity(),
        JsonValue::Array(items) => {
            let mut total = items
                .capacity()
                .saturating_mul(std::mem::size_of::<JsonValue>());
            for item in items {
                total = total.saturating_add(estimate_json_value_heap_bytes(item));
            }
            total
        }
        JsonValue::Object(entries) => estimate_btree_map_heap_bytes(entries, |k, v| {
            k.capacity()
                .saturating_add(estimate_json_value_heap_bytes(v))
        }),
    }
}

/// Reject Unicode control (`Cc`), format (`Cf`), and line/paragraph separator (`Zl`/`Zp`)
/// characters in printable telemetry fields.
///
/// The explicit code-point table enumerates all 170 Unicode `18.0.0` General Category `Cf`
/// format characters (including `U+180E` Mongolian Vowel Separator, bidirectional controls,
/// zero-width joiners/spaces, Arabic/Syriac/Kaithi/Egyptian/Shorthand/Musical format controls,
/// and supplementary-plane Tag characters `U+E0001` and `U+E0020..=U+E007F`) alongside `Zl`/`Zp`
/// (`U+2028..=U+2029`), while `char::is_control` covers all `Cc` characters. Non-`Cf`
/// default-ignorable code points such as variation selectors (`Mn`) and printable international
/// scripts remain permitted.
fn is_disallowed_printable_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch as u32,
            0x00AD
                | 0x0600..=0x0605
                | 0x061C
                | 0x06DD
                | 0x070F
                | 0x0890..=0x0891
                | 0x08E2
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x2064
                | 0x2066..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
                | 0x110BD
                | 0x110CD
                | 0x13430..=0x1343F
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0001
                | 0xE0020..=0xE007F
        )
}

fn validate_printable_field(
    raw: &str,
    field: &'static str,
    max_len: usize,
) -> Result<(), TelemetryError> {
    if raw.is_empty() || raw.len() > max_len {
        return Err(TelemetryError::InvalidField {
            field,
            reason: "field length out of bounds",
        });
    }
    if raw.chars().any(is_disallowed_printable_char) {
        return Err(TelemetryError::InvalidField {
            field,
            reason: "field must not contain control or invisible/bidi format characters",
        });
    }
    Ok(())
}

fn validate_nonzero_lower_hex(
    raw: &str,
    expected_len: usize,
    field: &'static str,
) -> Result<(), TelemetryError> {
    if raw.len() != expected_len {
        return Err(TelemetryError::InvalidField {
            field,
            reason: "hex identifier has unexpected length",
        });
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(TelemetryError::InvalidField {
            field,
            reason: "hex identifier must be lowercase hexadecimal",
        });
    }
    if raw.bytes().all(|b| b == b'0') {
        return Err(TelemetryError::InvalidField {
            field,
            reason: "hex identifier must not be all zeros",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        AttributeValue, MAX_BODY_OTLP_DEPTH, MAX_BODY_OTLP_NODES, MAX_BODY_OTLP_STRING_BYTES,
        RecordClass, TelemetryError, TelemetryRecord, account_body_nodes, account_body_strings,
        decimal_i64_len, measure_otlp_any_value_recursive,
    };
    use munio_contracts::mcj1::JsonValue;
    use std::collections::BTreeMap;

    #[test]
    fn body_budget_accounting_and_decimal_len_boundaries_are_exact()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut nodes = 0;
        account_body_nodes(&mut nodes, MAX_BODY_OTLP_NODES)?;
        assert_eq!(nodes, MAX_BODY_OTLP_NODES);
        assert!(account_body_nodes(&mut nodes, 1).is_err());
        let mut over_nodes = MAX_BODY_OTLP_NODES;
        assert!(account_body_nodes(&mut over_nodes, 2).is_err());

        let mut strings = 0;
        account_body_strings(&mut strings, MAX_BODY_OTLP_STRING_BYTES)?;
        assert_eq!(strings, MAX_BODY_OTLP_STRING_BYTES);
        assert!(account_body_strings(&mut strings, 1).is_err());

        assert_eq!(decimal_i64_len(0), 1);
        assert_eq!(decimal_i64_len(1), 1);
        assert_eq!(decimal_i64_len(9), 1);
        assert_eq!(decimal_i64_len(10), 2);
        assert_eq!(decimal_i64_len(999), 3);
        assert_eq!(decimal_i64_len(-1), 2);
        assert_eq!(decimal_i64_len(-10), 3);
        assert_eq!(decimal_i64_len(i64::MAX), 19);
        assert_eq!(decimal_i64_len(i64::MIN), 20);
        Ok(())
    }

    #[test]
    fn otlp_any_value_budget_measurement_enforces_exact_depth_nodes_and_strings()
    -> Result<(), Box<dyn std::error::Error>> {
        let (mut n, mut s) = (0, 0);
        assert_eq!(
            measure_otlp_any_value_recursive(
                &JsonValue::Null,
                MAX_BODY_OTLP_DEPTH - 1,
                &mut n,
                &mut s
            )?,
            MAX_BODY_OTLP_DEPTH
        );
        assert!(
            measure_otlp_any_value_recursive(&JsonValue::Null, MAX_BODY_OTLP_DEPTH, &mut n, &mut s)
                .is_err()
        );

        let (mut n, mut s) = (0, 0);
        assert_eq!(
            measure_otlp_any_value_recursive(
                &JsonValue::Bool(true),
                MAX_BODY_OTLP_DEPTH - 2,
                &mut n,
                &mut s,
            )?,
            MAX_BODY_OTLP_DEPTH
        );
        assert!(
            measure_otlp_any_value_recursive(
                &JsonValue::Bool(true),
                MAX_BODY_OTLP_DEPTH - 1,
                &mut n,
                &mut s,
            )
            .is_err()
        );

        let (mut n, mut s) = (0, 0);
        assert_eq!(
            measure_otlp_any_value_recursive(
                &JsonValue::Int(12345),
                MAX_BODY_OTLP_DEPTH - 2,
                &mut n,
                &mut s,
            )?,
            MAX_BODY_OTLP_DEPTH
        );
        assert_eq!(s, "intValue".len() + 5);
        assert!(
            measure_otlp_any_value_recursive(
                &JsonValue::Int(12345),
                MAX_BODY_OTLP_DEPTH - 1,
                &mut n,
                &mut s,
            )
            .is_err()
        );

        let (mut n, mut s) = (0, 0);
        assert_eq!(
            measure_otlp_any_value_recursive(
                &JsonValue::String("hi".to_owned()),
                MAX_BODY_OTLP_DEPTH - 2,
                &mut n,
                &mut s,
            )?,
            MAX_BODY_OTLP_DEPTH
        );
        assert!(
            measure_otlp_any_value_recursive(
                &JsonValue::String("hi".to_owned()),
                MAX_BODY_OTLP_DEPTH - 1,
                &mut n,
                &mut s,
            )
            .is_err()
        );

        let (mut n, mut s) = (0, 0);
        assert_eq!(
            measure_otlp_any_value_recursive(
                &JsonValue::Array(Vec::new()),
                MAX_BODY_OTLP_DEPTH - 3,
                &mut n,
                &mut s,
            )?,
            MAX_BODY_OTLP_DEPTH
        );
        assert_eq!(s, "arrayValue".len() + "values".len());
        assert!(
            measure_otlp_any_value_recursive(
                &JsonValue::Array(Vec::new()),
                MAX_BODY_OTLP_DEPTH - 2,
                &mut n,
                &mut s,
            )
            .is_err()
        );
        assert!(
            measure_otlp_any_value_recursive(
                &JsonValue::Array(Vec::new()),
                MAX_BODY_OTLP_DEPTH - 1,
                &mut n,
                &mut s,
            )
            .is_err()
        );

        // Mixed-depth array verifies max_depth retains the deepest element.
        let (mut n, mut s) = (0, 0);
        let nested_array = JsonValue::Array(vec![
            JsonValue::Null,
            JsonValue::Array(vec![JsonValue::Bool(true)]),
            JsonValue::Null,
        ]);
        assert_eq!(
            measure_otlp_any_value_recursive(&nested_array, 0, &mut n, &mut s)?,
            8
        );

        // Object container and entry depth boundaries + exact string-byte accounting.
        let (mut n, mut s) = (0, 0);
        assert_eq!(
            measure_otlp_any_value_recursive(
                &JsonValue::Object(BTreeMap::new()),
                MAX_BODY_OTLP_DEPTH - 3,
                &mut n,
                &mut s,
            )?,
            MAX_BODY_OTLP_DEPTH
        );
        assert_eq!(s, "kvlistValue".len() + "values".len());
        assert!(
            measure_otlp_any_value_recursive(
                &JsonValue::Object(BTreeMap::new()),
                MAX_BODY_OTLP_DEPTH - 2,
                &mut n,
                &mut s,
            )
            .is_err()
        );

        let one_entry = JsonValue::Object(BTreeMap::from([("ab".to_owned(), JsonValue::Null)]));
        let (mut n, mut s) = (0, 0);
        assert_eq!(
            measure_otlp_any_value_recursive(&one_entry, MAX_BODY_OTLP_DEPTH - 5, &mut n, &mut s,)?,
            MAX_BODY_OTLP_DEPTH
        );
        assert_eq!(
            s,
            "kvlistValue".len() + "values".len() + "key".len() + "value".len() + "ab".len()
        );
        assert!(
            measure_otlp_any_value_recursive(&one_entry, MAX_BODY_OTLP_DEPTH - 3, &mut n, &mut s,)
                .is_err()
        );
        assert!(
            measure_otlp_any_value_recursive(&one_entry, MAX_BODY_OTLP_DEPTH - 2, &mut n, &mut s,)
                .is_err()
        );

        let mixed_obj = JsonValue::Object(BTreeMap::from([
            (
                "deep".to_owned(),
                JsonValue::Array(vec![JsonValue::Bool(true)]),
            ),
            ("shallow".to_owned(), JsonValue::Null),
        ]));
        let (mut n, mut s) = (0, 0);
        assert_eq!(
            measure_otlp_any_value_recursive(&mixed_obj, 0, &mut n, &mut s)?,
            9
        );
        Ok(())
    }

    #[test]
    fn trace_span_metadata_allows_equal_start_and_end_timestamps()
    -> Result<(), Box<dyn std::error::Error>> {
        let trace = TelemetryRecord::new(
            "trace-eq-ts",
            RecordClass::OperationalTrace,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::Null,
            BTreeMap::new(),
            Some("0123456789abcdef0123456789abcdef".to_owned()),
            Some("0123456789abcdef".to_owned()),
            None,
        )?
        .with_trace_span_metadata("op.zero_duration", 1_700_000_000_000_000_000)?;
        assert_eq!(
            trace.end_timestamp_unix_nanos(),
            Some(1_700_000_000_000_000_000)
        );
        Ok(())
    }

    #[test]
    fn library_attribute_constructor_allows_only_allowlisted_munio_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::AttributeValue;

        // Allowlisted library-stamped key succeeds.
        let ok = TelemetryRecord::new_with_library_attributes(
            "lib-allowlisted",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::Null,
            BTreeMap::from([("munio.ocsf_class_uid".to_owned(), AttributeValue::Int(1007))]),
            None,
            None,
            None,
            None,
        )?;
        assert_eq!(
            ok.attributes().get("munio.ocsf_class_uid"),
            Some(&AttributeValue::Int(1007))
        );
        assert!(ok.bound_tenant().is_none());

        let tenant =
            munio_contracts::tenancy::TenantId::parse("11111111-1111-4111-8111-111111111111")?;
        let unbound = TelemetryRecord::new_with_library_attributes(
            "lib-bound-tenant",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::Null,
            BTreeMap::new(),
            None,
            None,
            None,
            None,
        )?;
        let bound = TelemetryRecord::new_with_library_attributes(
            "lib-bound-tenant",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::Null,
            BTreeMap::new(),
            None,
            None,
            None,
            Some(tenant.clone()),
        )?;
        assert_eq!(bound.bound_tenant(), Some(&tenant));
        assert_eq!(
            bound.owned_heap_bytes(),
            unbound.owned_heap_bytes() + tenant.as_str().len()
        );

        // Non-allowlisted `munio.*` keys MUST still be rejected even via the internal constructor.
        for forbidden in [
            "munio.event_id",
            "munio.unknown",
            "loki.structured_metadata",
        ] {
            let err = TelemetryRecord::new_with_library_attributes(
                "lib-forbidden",
                RecordClass::Audit,
                1_700_000_000_000_000_000,
                9,
                "INFO",
                JsonValue::Null,
                BTreeMap::from([(forbidden.to_owned(), AttributeValue::String("x".to_owned()))]),
                None,
                None,
                None,
                None,
            );
            assert!(
                err.is_err(),
                "library constructor must reject non-allowlisted reserved key {forbidden}"
            );
        }
        Ok(())
    }

    #[test]
    fn telemetry_record_accepts_exact_upper_bounds_and_rejects_one_over()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{
            AttributeValue, MAX_ATTRIBUTE_KEY_BYTES, MAX_ATTRIBUTE_VALUE_BYTES,
            MAX_RECORD_ATTRIBUTES, TelemetryError,
        };

        // Exact 32-byte severity_text succeeds; 33 bytes fails.
        let sev_32 = "S".repeat(32);
        let rec_sev = TelemetryRecord::new(
            "bound-sev-32",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            sev_32.clone(),
            JsonValue::Null,
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        assert_eq!(rec_sev.severity_text(), sev_32);
        assert!(
            TelemetryRecord::new(
                "bound-sev-33",
                RecordClass::Audit,
                1_700_000_000_000_000_000,
                9,
                "S".repeat(33),
                JsonValue::Null,
                BTreeMap::new(),
                None,
                None,
                None,
            )
            .is_err()
        );

        // Exact MAX_RECORD_ATTRIBUTES entries with exact MAX_ATTRIBUTE_KEY_BYTES key and exact
        // MAX_ATTRIBUTE_VALUE_BYTES string value succeed.
        let max_key = "k".repeat(MAX_ATTRIBUTE_KEY_BYTES);
        let max_val = "v".repeat(MAX_ATTRIBUTE_VALUE_BYTES);
        let mut attrs = BTreeMap::new();
        attrs.insert(max_key.clone(), AttributeValue::String(max_val.clone()));
        for idx in 1..MAX_RECORD_ATTRIBUTES {
            attrs.insert(
                format!("attr_{idx:03}"),
                AttributeValue::Int(i64::try_from(idx)?),
            );
        }
        assert_eq!(attrs.len(), MAX_RECORD_ATTRIBUTES);
        let rec_max = TelemetryRecord::new(
            "bound-attrs-max",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::Null,
            attrs.clone(),
            None,
            None,
            None,
        )?;
        assert_eq!(rec_max.attributes().len(), MAX_RECORD_ATTRIBUTES);
        assert_eq!(
            rec_max.attributes().get(&max_key),
            Some(&AttributeValue::String(max_val))
        );

        // One over MAX_RECORD_ATTRIBUTES fails.
        attrs.insert("attr_overflow".to_owned(), AttributeValue::Bool(true));
        assert!(matches!(
            TelemetryRecord::new(
                "bound-attrs-over",
                RecordClass::Audit,
                1_700_000_000_000_000_000,
                9,
                "INFO",
                JsonValue::Null,
                attrs,
                None,
                None,
                None,
            ),
            Err(TelemetryError::TooManyAttributes {
                max: MAX_RECORD_ATTRIBUTES
            })
        ));

        // One over MAX_ATTRIBUTE_KEY_BYTES fails.
        assert!(
            TelemetryRecord::new(
                "bound-key-over",
                RecordClass::Audit,
                1_700_000_000_000_000_000,
                9,
                "INFO",
                JsonValue::Null,
                BTreeMap::from([(
                    "k".repeat(MAX_ATTRIBUTE_KEY_BYTES + 1),
                    AttributeValue::Bool(true),
                )]),
                None,
                None,
                None,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn printable_field_validation_enforces_complete_unicode_18_format_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        // Pin the toolchain Unicode version so any future upgrade forces review of the Cf table.
        assert_eq!(char::UNICODE_VERSION, (18, 0, 0));

        // Exhaustively verify all 21 Unicode 18.0.0 General Category Cf ranges plus Zl/Zp
        // boundaries and Cc controls, alongside immediate non-Cf neighbors.
        let disallowed_ranges: &[(u32, u32)] = &[
            (0x00AD, 0x00AD),
            (0x0600, 0x0605),
            (0x061C, 0x061C),
            (0x06DD, 0x06DD),
            (0x070F, 0x070F),
            (0x0890, 0x0891),
            (0x08E2, 0x08E2),
            (0x180E, 0x180E),
            (0x200B, 0x200F),
            (0x2028, 0x202E),
            (0x2060, 0x2064),
            (0x2066, 0x206F),
            (0xFEFF, 0xFEFF),
            (0xFFF9, 0xFFFB),
            (0x110BD, 0x110BD),
            (0x110CD, 0x110CD),
            (0x13430, 0x1343F),
            (0x1BCA0, 0x1BCA3),
            (0x1D173, 0x1D17A),
            (0xE0001, 0xE0001),
            (0xE0020, 0xE007F),
        ];
        for &(start, end) in disallowed_ranges {
            for cp in start..=end {
                let ch = char::from_u32(cp).ok_or("expected valid scalar in Cf/Zl/Zp table")?;
                assert!(
                    super::is_disallowed_printable_char(ch),
                    "expected U+{cp:04X} to be disallowed"
                );
            }
            if let Some(before) = start.checked_sub(1).and_then(char::from_u32)
                && !before.is_control()
                && !disallowed_ranges
                    .iter()
                    .any(|&(s, e)| (s..=e).contains(&(start - 1)))
            {
                assert!(
                    !super::is_disallowed_printable_char(before),
                    "expected neighbor U+{:04X} to remain allowed",
                    start - 1
                );
            }
            if let Some(after) = end.checked_add(1).and_then(char::from_u32)
                && !after.is_control()
                && !disallowed_ranges
                    .iter()
                    .any(|&(s, e)| (s..=e).contains(&(end + 1)))
            {
                assert!(
                    !super::is_disallowed_printable_char(after),
                    "expected neighbor U+{:04X} to remain allowed",
                    end + 1
                );
            }
        }
        // Cc controls remain rejected.
        for cp in [0x0000u32, 0x0009, 0x000A, 0x001F, 0x007F, 0x0085, 0x009F] {
            let ch = char::from_u32(cp).ok_or("expected valid Cc scalar")?;
            assert!(super::is_disallowed_printable_char(ch));
        }

        // End-to-end rejection across attribute values, actor fields, and process fields for
        // U+180E (Mongolian Vowel Separator) and supplementary-plane Tag U+E0041.
        for cp in [0x180Eu32, 0xE0041u32] {
            let ch = char::from_u32(cp).ok_or("expected valid Cf scalar")?;
            let poisoned = format!("ok{ch}tail");

            assert!(matches!(
                TelemetryRecord::new(
                    "cf-attr",
                    RecordClass::Audit,
                    1_700_000_000_000_000_000,
                    9,
                    "INFO",
                    JsonValue::Null,
                    BTreeMap::from([("note".to_owned(), AttributeValue::String(poisoned.clone()))]),
                    None,
                    None,
                    None,
                ),
                Err(TelemetryError::InvalidField {
                    field: "attributes",
                    ..
                })
            ));

            assert!(matches!(
                super::ProcessActor::new(Some(poisoned.clone()), None, None, None),
                Err(TelemetryError::InvalidField {
                    field: "actor.user_name",
                    ..
                })
            ));
            assert!(matches!(
                super::ProcessActor::new(None, Some(poisoned.clone()), None, None),
                Err(TelemetryError::InvalidField {
                    field: "actor.user_uid",
                    ..
                })
            ));
            assert!(matches!(
                super::ProcessActor::new(None, None, Some(42), Some(poisoned.clone())),
                Err(TelemetryError::InvalidField {
                    field: "actor.process_name",
                    ..
                })
            ));

            let valid_actor =
                super::ProcessActor::new(Some("ops".to_owned()), None, Some(42), None)?;
            assert!(matches!(
                super::ProcessObservationRecord::new(
                    "proc-cf-name",
                    1_700_000_000_000,
                    super::ProcessAction::Start,
                    100,
                    Some(1),
                    poisoned.clone(),
                    "/usr/bin/muniod",
                    "dev-1",
                    valid_actor.clone(),
                    None,
                ),
                Err(TelemetryError::InvalidField {
                    field: "process_name",
                    ..
                })
            ));
            assert!(matches!(
                super::ProcessObservationRecord::new(
                    "proc-cf-path",
                    1_700_000_000_000,
                    super::ProcessAction::Start,
                    100,
                    Some(1),
                    "muniod",
                    poisoned,
                    "dev-1",
                    valid_actor,
                    None,
                ),
                Err(TelemetryError::InvalidField {
                    field: "executable_path",
                    ..
                })
            ));
        }

        // Legitimate international printable text and non-Cf variation selectors remain accepted.
        let vs16 = char::from_u32(0xFE0F).ok_or("expected valid variation selector")?;
        let international = [
            "Événement sécurisé — Hôpital",
            "監査ログエントリ",
            "سجل التدقيق",
            "יומן ביקורת",
            "журнал аудита",
            "लेखा परीक्षा",
        ];
        for sample in international {
            let with_vs = format!("{sample} #{vs16}");
            let rec = TelemetryRecord::new(
                "intl-ok",
                RecordClass::Audit,
                1_700_000_000_000_000_000,
                9,
                "INFO",
                JsonValue::String(with_vs.clone()),
                BTreeMap::from([("label".to_owned(), AttributeValue::String(with_vs.clone()))]),
                None,
                None,
                None,
            )?;
            assert_eq!(
                rec.attributes().get("label"),
                Some(&AttributeValue::String(with_vs.clone()))
            );
            let actor = super::ProcessActor::new(
                Some(with_vs.clone()),
                Some("uid-1000".to_owned()),
                Some(7),
                Some(sample.to_owned()),
            )?;
            let proc_obs = super::ProcessObservationRecord::new(
                "proc-intl-ok",
                1_700_000_000_000,
                super::ProcessAction::Start,
                100,
                Some(1),
                sample,
                format!("/opt/{sample}/bin"),
                "dev-1",
                actor,
                None,
            )?;
            assert_eq!(proc_obs.process_name(), sample);
        }
        Ok(())
    }
}

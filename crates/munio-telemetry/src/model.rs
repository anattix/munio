//! Telemetry record classes, zero-sampling guards, tenant-routing attribute rejection,
//! process observations, and native-only API audit contracts.

use std::collections::BTreeMap;

use munio_contracts::mcj1::JsonValue;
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

/// Untrusted tenant-routing attribute keys rejected on caller-supplied metadata so tenant
/// routing derives exclusively from authenticated exporter configuration.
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

/// Return `true` when `key` attempts to supply or spoof a tenant-routing attribute.
#[must_use]
pub fn is_untrusted_tenant_attribute_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    UNTRUSTED_TENANT_ATTRIBUTE_KEYS.contains(&lower.as_str())
        || lower.starts_with("munio.tenant")
        || lower.starts_with("munio_tenant")
        || lower.starts_with("x-scope-org")
        || lower.starts_with("x_scope_org")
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
    let bucket_permille = u16::from_be_bytes([bytes[0], bytes[1]]) % 1_000;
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
    severity_number: u8,
    severity_text: String,
    body: JsonValue,
    attributes: BTreeMap<String, AttributeValue>,
    trace_id: Option<String>,
    span_id: Option<String>,
    source_evidence_record_id: Option<String>,
}

impl TelemetryRecord {
    /// Construct and validate a telemetry record.
    ///
    /// Rejects untrusted tenant-override attribute keys, out-of-range OTel severities
    /// (must be `1..=24`), malformed trace/span hex IDs, missing trace/span IDs on
    /// [`RecordClass::OperationalTrace`], or bounded-size violations.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] when any structural, trace-ID, or tenant-isolation invariant
    /// is violated.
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
            if let AttributeValue::String(s) = value {
                if s.len() > MAX_ATTRIBUTE_VALUE_BYTES {
                    return Err(TelemetryError::InvalidField {
                        field: "attributes",
                        reason: "attribute string value exceeds 1024 bytes",
                    });
                }
                if s.bytes().any(|b| b.is_ascii_control()) {
                    return Err(TelemetryError::InvalidField {
                        field: "attributes",
                        reason: "attribute string value must not contain ASCII control characters",
                    });
                }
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
            severity_number,
            severity_text,
            body,
            attributes,
            trace_id,
            span_id,
            source_evidence_record_id,
        })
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

    /// Event timestamp in Unix nanoseconds.
    #[must_use]
    pub const fn timestamp_unix_nanos(&self) -> u64 {
        self.timestamp_unix_nanos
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
    source_evidence_record_id: Option<String>,
}

impl ProcessObservationRecord {
    /// Construct and validate a process start/stop observation record.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if required identifiers, process names, paths,
    /// or non-negative timestamps fail validation.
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
        source_evidence_record_id: Option<String>,
    ) -> Result<Self, TelemetryError> {
        let event_id = event_id.into();
        validate_identifier_token(&event_id, "event_id", MAX_EVENT_ID_BYTES)?;
        if observed_at_unix_millis < 0 {
            return Err(TelemetryError::InvalidField {
                field: "observed_at_unix_millis",
                reason: "timestamp must be non-negative Unix milliseconds",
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

    /// Optional source-linked durable evidence record identifier.
    #[must_use]
    pub fn source_evidence_record_id(&self) -> Option<&str> {
        self.source_evidence_record_id.as_deref()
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
    status_code: u16,
}

impl ApiActivityAuditRecord {
    /// Construct and validate a native-only public API activity audit record.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if identifiers, tokens, timestamps, or HTTP/gRPC
    /// status codes fail validation.
    pub fn new(
        event_id: impl Into<String>,
        observed_at_unix_millis: i64,
        operation: impl Into<String>,
        outcome: impl Into<String>,
        actor_class: impl Into<String>,
        status_code: u16,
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
        if status_code == 0 {
            return Err(TelemetryError::InvalidField {
                field: "status_code",
                reason: "status_code must be non-zero",
            });
        }
        Ok(Self {
            event_id,
            observed_at_unix_millis,
            operation,
            outcome,
            actor_class,
            status_code,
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

    /// Transport status code recorded for the API operation.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        self.status_code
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
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(TelemetryError::InvalidField {
            field,
            reason: "field must not contain ASCII control characters",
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

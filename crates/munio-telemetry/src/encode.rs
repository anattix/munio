//! Pinned OTLP `1.12.0` encoders (binary Protobuf + gRPC framing for `OtlpGrpc`, canonical JSON
//! for OTLP/HTTP and Grafana OTLP), distinct Splunk HEC JSON encoder with fractional epoch
//! seconds, and OCSF `1.10.0` bridges.
//!
//! Tenant routing attributes (`munio.tenant_id` and Grafana `X-Scope-OrgID`) are stamped
//! exclusively from configuration-bound [`DestinationConfig::tenant_id`], never from untrusted
//! caller metadata. Every exported payload carries `munio.retention_proof =
//! "not_durable_compliance_retention"` so downstream collectors cannot misclassify telemetry
//! acknowledgement as durable compliance retention.
//!
//! OTLP `schemaUrl` is intentionally omitted because these encoders pin the OTLP transport
//! protocol version (`1.12.0`, stamped in `munio.otlp_version`) without claiming conformance to a
//! specific OpenTelemetry Semantic Conventions schema URL.

use std::collections::BTreeMap;

use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_NODES, MCJ1_MAX_STRING_BYTES};
use munio_contracts::tenancy::TenantId;
use munio_evidence::OCSF_SCHEMA_VERSION;
use munio_evidence::ocsf::{OcsfProjection, project_authenticated_to_ocsf};
use munio_evidence::verifier::AuthenticatedEvidence;

use crate::config::{DestinationConfig, ExportProtocol, OTLP_SPEC_VERSION, SignalKind};
use crate::error::TelemetryError;
use crate::metrics::{MetricKind, MetricSample};
use crate::model::{
    ApiActivityAuditRecord, AttributeValue, ProcessObservationRecord, RecordClass, TelemetryRecord,
};
use crate::otlp_proto::{
    GRPC_LOGS_EXPORT_PATH, GRPC_METRICS_EXPORT_PATH, GRPC_TRACES_EXPORT_PATH,
    encode_logs_grpc_frame, encode_metrics_grpc_frame, encode_traces_grpc_frame,
};

/// Resource/event attribute key stamping the configuration-bound tenant scope.
pub const TENANT_SCOPE_ATTRIBUTE_KEY: &str = "munio.tenant_id";

/// Resource/event attribute key declaring telemetry export is not durable compliance retention.
pub const RETENTION_PROOF_ATTRIBUTE_KEY: &str = "munio.retention_proof";

/// Canonical value for [`RETENTION_PROOF_ATTRIBUTE_KEY`].
pub const RETENTION_PROOF_ATTRIBUTE_VALUE: &str = "not_durable_compliance_retention";

/// Default low-cardinality OTLP trace span operation name used when a trace record does not
/// provide an explicit operation name via [`TelemetryRecord::with_trace_span_metadata`].
pub const DEFAULT_TRACE_SPAN_NAME: &str = "munio.operation";

/// HTTP header name used by Grafana Loki, Mimir, and Tempo for tenant routing.
pub const GRAFANA_SCOPE_HEADER: &str = "X-Scope-OrgID";

/// OCSF `1.10.0` class UID for actual host process start/stop observations (`Process Activity`).
pub const OCSF_PROCESS_ACTIVITY_CLASS_UID: u16 = 1007;

/// Proposed OCSF class UID for public API activity audit records (not yet ratified; remains
/// strictly native-only with `class_uid = None`).
pub const API_ACTIVITY_PROPOSED_OCSF_CLASS_UID: u16 = 6003;

/// OCSF category UID for System Activity (`1`).
const OCSF_CATEGORY_SYSTEM_ACTIVITY: i64 = 1;

/// OCSF severity UID for Informational (`1`).
const OCSF_SEVERITY_INFORMATIONAL: i64 = 1;

/// Register metadata for public API activity audit mapping status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiActivityOcsfRegisterEntry {
    /// Active OCSF class UID (`None` until formally ratified).
    pub class_uid: Option<u16>,
    /// Proposed future OCSF class UID (`6003`).
    pub proposed_class_uid: u16,
    /// Ratification status string (`"pending"`).
    pub status: &'static str,
}

/// Return the pinned OCSF mapping register status for public API activity audit records.
///
/// Active `class_uid` remains `None` so public API activity audit facts are exported strictly as
/// native signed records until a future versioned mapping is formally ratified.
#[must_use]
pub const fn api_activity_ocsf_register_entry() -> ApiActivityOcsfRegisterEntry {
    ApiActivityOcsfRegisterEntry {
        class_uid: None,
        proposed_class_uid: API_ACTIVITY_PROPOSED_OCSF_CLASS_UID,
        status: "pending",
    }
}

/// Serialized wire payload produced for a single destination batch.
///
/// Supports both binary OTLP/gRPC length-prefixed Protobuf frames (`content_type =
/// "application/grpc"`, [`Self::body_bytes`], [`Self::grpc_service_path`]) and UTF-8 canonical
/// JSON payloads (`content_type = "application/json"`, [`Self::body`] and [`Self::body_bytes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedPayload {
    protocol: ExportProtocol,
    signal: SignalKind,
    content_type: &'static str,
    grpc_service_path: Option<&'static str>,
    tenant_id: TenantId,
    item_count: usize,
    body_bytes: Vec<u8>,
    body_is_utf8_text: bool,
    structured_metadata_keys: Vec<String>,
    http_scope_header: Option<(&'static str, String)>,
}

impl EncodedPayload {
    /// Protocol used to frame this payload.
    #[must_use]
    pub const fn protocol(&self) -> ExportProtocol {
        self.protocol
    }

    /// Signal family carried in this payload.
    #[must_use]
    pub const fn signal(&self) -> SignalKind {
        self.signal
    }

    /// Wire media type (`application/grpc` for OTLP/gRPC binary Protobuf, `application/json` for
    /// OTLP/HTTP, Grafana OTLP, and Splunk HEC).
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        self.content_type
    }

    /// Canonical gRPC HTTP/2 `:path` service method when `protocol == ExportProtocol::OtlpGrpc`.
    #[must_use]
    pub const fn grpc_service_path(&self) -> Option<&'static str> {
        self.grpc_service_path
    }

    /// Configuration-bound tenant scope stamped into the payload and routing headers.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Number of logical records or metric samples encoded in this batch.
    #[must_use]
    pub const fn item_count(&self) -> usize {
        self.item_count
    }

    /// Raw serialized wire bytes (gRPC-framed Protobuf for `OtlpGrpc`, UTF-8 JSON for HTTP/HEC).
    #[must_use]
    pub fn body_bytes(&self) -> &[u8] {
        &self.body_bytes
    }

    /// UTF-8 JSON body for HTTP JSON and Splunk HEC payloads (`None` for binary `OtlpGrpc`).
    #[must_use]
    pub fn body(&self) -> Option<&str> {
        if !self.body_is_utf8_text {
            return None;
        }
        std::str::from_utf8(&self.body_bytes).ok()
    }

    /// Loki structured metadata keys attached when targeting `GrafanaLokiOtlp`.
    #[must_use]
    pub fn structured_metadata_keys(&self) -> &[String] {
        &self.structured_metadata_keys
    }

    /// Optional tenant HTTP routing header (for Grafana Loki/Mimir/Tempo).
    #[must_use]
    pub fn http_scope_header(&self) -> Option<(&'static str, &str)> {
        self.http_scope_header
            .as_ref()
            .map(|(k, v)| (*k, v.as_str()))
    }
}

/// Encode a batch of log, audit, authorization, clinical, or signed-evidence records as pinned
/// OTLP `1.12.0` wire data.
///
/// - `OtlpGrpc`: emits a gRPC length-prefixed binary Protobuf `ExportLogsServiceRequest`
///   (`content_type = "application/grpc"`, `grpc_service_path = Some(...)`).
/// - `OtlpHttp` and `GrafanaLokiOtlp`: emit canonical OTLP JSON (`resourceLogs`,
///   `content_type = "application/json"`). When targeting `GrafanaLokiOtlp`, configured
///   `loki_structured_metadata_keys` are retained as native OTLP `logRecord.attributes` (which
///   Grafana Loki ingests directly as structured metadata) and surfaced via
///   [`EncodedPayload::structured_metadata_keys`], without synthesizing any wrapper attribute.
///
/// Rejects `SplunkHec`, `GrafanaMimirOtlp`, and `GrafanaTempoOtlp`.
///
/// # Errors
///
/// Returns [`TelemetryError::IncompatibleProtocol`] for non-OTLP-log protocols,
/// [`TelemetryError::InvalidField`] on empty batches or non-log records,
/// [`TelemetryError::EvidenceTenantMismatch`] if any record carries an authenticated evidence
/// tenant binding that does not match `config.tenant_id()`, or
/// [`TelemetryError::PayloadEncodingFailed`] if serialization exceeds wire or MCJ-1 limits.
pub fn encode_otlp_logs_batch(
    config: &DestinationConfig,
    records: &[TelemetryRecord],
) -> Result<EncodedPayload, TelemetryError> {
    let refs: Vec<&TelemetryRecord> = records.iter().collect();
    encode_otlp_logs_refs(config, &refs)
}

fn validate_batch_evidence_tenant_binding(
    config: &DestinationConfig,
    records: &[&TelemetryRecord],
) -> Result<(), TelemetryError> {
    for &rec in records {
        if let Some(bound_tenant) = rec.bound_tenant()
            && bound_tenant != config.tenant_id()
        {
            return Err(TelemetryError::EvidenceTenantMismatch {
                reason: "record authenticated tenant binding does not match destination tenant_id",
            });
        }
    }
    Ok(())
}

pub(crate) fn encode_otlp_logs_refs(
    config: &DestinationConfig,
    records: &[&TelemetryRecord],
) -> Result<EncodedPayload, TelemetryError> {
    if !config.protocol().is_otlp() || !config.protocol().supports_signal(SignalKind::Logs) {
        return Err(TelemetryError::IncompatibleProtocol {
            protocol: config.protocol().as_str(),
            expected: "otlp_logs",
        });
    }
    if records.is_empty() {
        return Err(TelemetryError::InvalidField {
            field: "records",
            reason: "log batch must be non-empty",
        });
    }
    for &rec in records {
        if rec.record_class().signal_kind() != SignalKind::Logs {
            return Err(TelemetryError::InvalidField {
                field: "records",
                reason: "OTLP logs batch requires log-signal records",
            });
        }
    }
    validate_batch_evidence_tenant_binding(config, records)?;
    if config.protocol() == ExportProtocol::OtlpGrpc {
        let framed = encode_logs_grpc_frame(config, records)?;
        return Ok(EncodedPayload {
            protocol: ExportProtocol::OtlpGrpc,
            signal: SignalKind::Logs,
            content_type: "application/grpc",
            grpc_service_path: Some(GRPC_LOGS_EXPORT_PATH),
            tenant_id: config.tenant_id().clone(),
            item_count: records.len(),
            body_bytes: framed,
            body_is_utf8_text: false,
            structured_metadata_keys: Vec::new(),
            http_scope_header: None,
        });
    }

    let mut log_records = Vec::with_capacity(records.len());
    for &rec in records {
        let attrs = build_record_otlp_attributes(rec);
        let mut lr = BTreeMap::new();
        lr.insert(
            "timeUnixNano".to_owned(),
            JsonValue::String(rec.timestamp_unix_nanos().to_string()),
        );
        lr.insert(
            "severityNumber".to_owned(),
            JsonValue::Int(i64::from(rec.severity_number())),
        );
        lr.insert(
            "severityText".to_owned(),
            JsonValue::String(rec.severity_text().to_owned()),
        );
        lr.insert("body".to_owned(), json_to_otlp_any_value(rec.body()));
        lr.insert("attributes".to_owned(), JsonValue::Array(attrs));
        if let Some(tid) = rec.trace_id() {
            lr.insert("traceId".to_owned(), JsonValue::String(tid.to_owned()));
        }
        if let Some(sid) = rec.span_id() {
            lr.insert("spanId".to_owned(), JsonValue::String(sid.to_owned()));
        }
        log_records.push(JsonValue::Object(lr));
    }

    let mut scope_log = BTreeMap::new();
    scope_log.insert("scope".to_owned(), otlp_scope());
    scope_log.insert("logRecords".to_owned(), JsonValue::Array(log_records));

    let mut resource_log = BTreeMap::new();
    resource_log.insert("resource".to_owned(), otlp_resource(config));
    resource_log.insert(
        "scopeLogs".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(scope_log)]),
    );

    let mut root = BTreeMap::new();
    root.insert(
        "resourceLogs".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(resource_log)]),
    );
    let body = JsonValue::Object(root).to_canonical_string().map_err(|_| {
        TelemetryError::PayloadEncodingFailed {
            reason: "failed to serialize OTLP logs payload",
        }
    })?;

    Ok(EncodedPayload {
        protocol: config.protocol(),
        signal: SignalKind::Logs,
        content_type: "application/json",
        grpc_service_path: None,
        tenant_id: config.tenant_id().clone(),
        item_count: records.len(),
        body_bytes: body.into_bytes(),
        body_is_utf8_text: true,
        structured_metadata_keys: config
            .loki_structured_metadata_keys()
            .iter()
            .cloned()
            .collect(),
        http_scope_header: grafana_scope_header(config),
    })
}

/// Encode a batch of low-cardinality dashboard [`MetricSample`] values as pinned OTLP `1.12.0`
/// wire data.
///
/// - `OtlpGrpc`: emits a gRPC length-prefixed binary Protobuf `ExportMetricsServiceRequest`
///   (`content_type = "application/grpc"`, `grpc_service_path = Some(...)`).
/// - `OtlpHttp` and `GrafanaMimirOtlp`: emit canonical OTLP JSON (`resourceMetrics`,
///   `content_type = "application/json"`).
///
/// # Errors
///
/// Returns [`TelemetryError::IncompatibleProtocol`] for non-metric protocols,
/// [`TelemetryError::InvalidField`] on empty batches, or
/// [`TelemetryError::PayloadEncodingFailed`] if serialization exceeds wire or MCJ-1 limits.
pub fn encode_otlp_metrics_batch(
    config: &DestinationConfig,
    samples: &[MetricSample],
) -> Result<EncodedPayload, TelemetryError> {
    let refs: Vec<&MetricSample> = samples.iter().collect();
    encode_otlp_metrics_refs(config, &refs)
}

pub(crate) fn encode_otlp_metrics_refs(
    config: &DestinationConfig,
    samples: &[&MetricSample],
) -> Result<EncodedPayload, TelemetryError> {
    if !config.protocol().is_otlp() || !config.protocol().supports_signal(SignalKind::Metrics) {
        return Err(TelemetryError::IncompatibleProtocol {
            protocol: config.protocol().as_str(),
            expected: "otlp_metrics",
        });
    }
    if samples.is_empty() {
        return Err(TelemetryError::InvalidField {
            field: "samples",
            reason: "metric batch must be non-empty",
        });
    }
    if config.protocol() == ExportProtocol::OtlpGrpc {
        let framed = encode_metrics_grpc_frame(config, samples)?;
        return Ok(EncodedPayload {
            protocol: ExportProtocol::OtlpGrpc,
            signal: SignalKind::Metrics,
            content_type: "application/grpc",
            grpc_service_path: Some(GRPC_METRICS_EXPORT_PATH),
            tenant_id: config.tenant_id().clone(),
            item_count: samples.len(),
            body_bytes: framed,
            body_is_utf8_text: false,
            structured_metadata_keys: Vec::new(),
            http_scope_header: None,
        });
    }

    let mut metrics_arr = Vec::with_capacity(samples.len());
    for &sample in samples {
        let dp_attrs: Vec<JsonValue> = sample
            .labels()
            .iter()
            .map(|(k, v)| otlp_kv(k, otlp_string_value(v)))
            .collect();
        let mut dp = BTreeMap::new();
        dp.insert("attributes".to_owned(), JsonValue::Array(dp_attrs));
        if let Some(start_ts) = sample.start_timestamp_unix_nanos() {
            dp.insert(
                "startTimeUnixNano".to_owned(),
                JsonValue::String(start_ts.to_string()),
            );
        }
        dp.insert(
            "timeUnixNano".to_owned(),
            JsonValue::String(sample.timestamp_unix_nanos().to_string()),
        );
        dp.insert(
            "asInt".to_owned(),
            JsonValue::String(sample.value().to_string()),
        );

        let mut metric_obj = BTreeMap::new();
        metric_obj.insert(
            "name".to_owned(),
            JsonValue::String(sample.metric().metric_name().to_owned()),
        );
        metric_obj.insert(
            "unit".to_owned(),
            JsonValue::String(sample.metric().unit().to_owned()),
        );
        match sample.metric().kind() {
            MetricKind::Gauge => {
                let mut gauge = BTreeMap::new();
                gauge.insert(
                    "dataPoints".to_owned(),
                    JsonValue::Array(vec![JsonValue::Object(dp)]),
                );
                metric_obj.insert("gauge".to_owned(), JsonValue::Object(gauge));
            }
            MetricKind::Counter => {
                let mut sum = BTreeMap::new();
                sum.insert("aggregationTemporality".to_owned(), JsonValue::Int(2));
                sum.insert("isMonotonic".to_owned(), JsonValue::Bool(true));
                sum.insert(
                    "dataPoints".to_owned(),
                    JsonValue::Array(vec![JsonValue::Object(dp)]),
                );
                metric_obj.insert("sum".to_owned(), JsonValue::Object(sum));
            }
        }
        metrics_arr.push(JsonValue::Object(metric_obj));
    }

    let mut scope_metric = BTreeMap::new();
    scope_metric.insert("scope".to_owned(), otlp_scope());
    scope_metric.insert("metrics".to_owned(), JsonValue::Array(metrics_arr));

    let mut resource_metric = BTreeMap::new();
    resource_metric.insert("resource".to_owned(), otlp_resource(config));
    resource_metric.insert(
        "scopeMetrics".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(scope_metric)]),
    );

    let mut root = BTreeMap::new();
    root.insert(
        "resourceMetrics".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(resource_metric)]),
    );
    let body = JsonValue::Object(root).to_canonical_string().map_err(|_| {
        TelemetryError::PayloadEncodingFailed {
            reason: "failed to serialize OTLP metrics payload",
        }
    })?;

    Ok(EncodedPayload {
        protocol: config.protocol(),
        signal: SignalKind::Metrics,
        content_type: "application/json",
        grpc_service_path: None,
        tenant_id: config.tenant_id().clone(),
        item_count: samples.len(),
        body_bytes: body.into_bytes(),
        body_is_utf8_text: true,
        structured_metadata_keys: Vec::new(),
        http_scope_header: grafana_scope_header(config),
    })
}

/// Encode a batch of operational trace spans as pinned OTLP `1.12.0` wire data.
///
/// - `OtlpGrpc`: emits a gRPC length-prefixed binary Protobuf `ExportTraceServiceRequest`
///   (`content_type = "application/grpc"`, `grpc_service_path = Some(...)`).
/// - `OtlpHttp` and `GrafanaTempoOtlp`: emit canonical OTLP JSON (`resourceSpans`,
///   `content_type = "application/json"`).
///
/// Each span uses a stable low-cardinality operation name (`span_name` or
/// [`DEFAULT_TRACE_SPAN_NAME`], keeping per-event `event_id` in `munio.event_id`) and preserves
/// measured span duration (`endTimeUnixNano >= startTimeUnixNano`).
///
/// # Errors
///
/// Returns [`TelemetryError::IncompatibleProtocol`] for non-trace protocols,
/// [`TelemetryError::InvalidField`] on empty batches or non-trace records, or
/// [`TelemetryError::PayloadEncodingFailed`] if serialization exceeds wire or MCJ-1 limits.
pub fn encode_otlp_traces_batch(
    config: &DestinationConfig,
    records: &[TelemetryRecord],
) -> Result<EncodedPayload, TelemetryError> {
    let refs: Vec<&TelemetryRecord> = records.iter().collect();
    encode_otlp_traces_refs(config, &refs)
}

pub(crate) fn encode_otlp_traces_refs(
    config: &DestinationConfig,
    records: &[&TelemetryRecord],
) -> Result<EncodedPayload, TelemetryError> {
    if !config.protocol().is_otlp() || !config.protocol().supports_signal(SignalKind::Traces) {
        return Err(TelemetryError::IncompatibleProtocol {
            protocol: config.protocol().as_str(),
            expected: "otlp_traces",
        });
    }
    if records.is_empty() {
        return Err(TelemetryError::InvalidField {
            field: "records",
            reason: "trace batch must be non-empty",
        });
    }
    for &rec in records {
        if rec.record_class() != RecordClass::OperationalTrace {
            return Err(TelemetryError::InvalidField {
                field: "records",
                reason: "OTLP traces batch requires operational_trace records",
            });
        }
    }
    if config.protocol() == ExportProtocol::OtlpGrpc {
        let framed = encode_traces_grpc_frame(config, records)?;
        return Ok(EncodedPayload {
            protocol: ExportProtocol::OtlpGrpc,
            signal: SignalKind::Traces,
            content_type: "application/grpc",
            grpc_service_path: Some(GRPC_TRACES_EXPORT_PATH),
            tenant_id: config.tenant_id().clone(),
            item_count: records.len(),
            body_bytes: framed,
            body_is_utf8_text: false,
            structured_metadata_keys: Vec::new(),
            http_scope_header: None,
        });
    }

    let mut spans = Vec::with_capacity(records.len());
    for &rec in records {
        let (Some(trace_id), Some(span_id)) = (rec.trace_id(), rec.span_id()) else {
            return Err(TelemetryError::InvalidField {
                field: "trace_id",
                reason: "missing trace_id or span_id on trace record",
            });
        };
        let end_ts = rec
            .end_timestamp_unix_nanos()
            .unwrap_or(rec.timestamp_unix_nanos());
        let mut span = BTreeMap::new();
        span.insert("traceId".to_owned(), JsonValue::String(trace_id.to_owned()));
        span.insert("spanId".to_owned(), JsonValue::String(span_id.to_owned()));
        span.insert(
            "name".to_owned(),
            JsonValue::String(
                rec.span_name()
                    .unwrap_or(DEFAULT_TRACE_SPAN_NAME)
                    .to_owned(),
            ),
        );
        span.insert(
            "startTimeUnixNano".to_owned(),
            JsonValue::String(rec.timestamp_unix_nanos().to_string()),
        );
        span.insert(
            "endTimeUnixNano".to_owned(),
            JsonValue::String(end_ts.to_string()),
        );
        span.insert(
            "attributes".to_owned(),
            JsonValue::Array(build_record_otlp_attributes(rec)),
        );
        spans.push(JsonValue::Object(span));
    }

    let mut scope_span = BTreeMap::new();
    scope_span.insert("scope".to_owned(), otlp_scope());
    scope_span.insert("spans".to_owned(), JsonValue::Array(spans));

    let mut resource_span = BTreeMap::new();
    resource_span.insert("resource".to_owned(), otlp_resource(config));
    resource_span.insert(
        "scopeSpans".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(scope_span)]),
    );

    let mut root = BTreeMap::new();
    root.insert(
        "resourceSpans".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(resource_span)]),
    );
    let body = JsonValue::Object(root).to_canonical_string().map_err(|_| {
        TelemetryError::PayloadEncodingFailed {
            reason: "failed to serialize OTLP traces payload",
        }
    })?;

    Ok(EncodedPayload {
        protocol: config.protocol(),
        signal: SignalKind::Traces,
        content_type: "application/json",
        grpc_service_path: None,
        tenant_id: config.tenant_id().clone(),
        item_count: records.len(),
        body_bytes: body.into_bytes(),
        body_is_utf8_text: true,
        structured_metadata_keys: Vec::new(),
        http_scope_header: grafana_scope_header(config),
    })
}

/// Encode a batch of log/audit/evidence records as translated Splunk HTTP Event Collector (HEC)
/// JSON event objects (`application/json`) preserving fractional epoch seconds in `time`.
///
/// Strictly distinct from OTLP: rejects every OTLP protocol and never embeds `token_secret_ref`
/// or raw credential values inside the event payload.
///
/// # Errors
///
/// Returns [`TelemetryError::IncompatibleProtocol`] if `config.protocol()` is not `SplunkHec`,
/// [`TelemetryError::InvalidField`] on empty batches or non-log records,
/// [`TelemetryError::EvidenceTenantMismatch`] if any record carries an authenticated evidence
/// tenant binding that does not match `config.tenant_id()`, or
/// [`TelemetryError::PayloadEncodingFailed`] on serialization failure.
pub fn encode_splunk_hec_batch(
    config: &DestinationConfig,
    records: &[TelemetryRecord],
) -> Result<EncodedPayload, TelemetryError> {
    let refs: Vec<&TelemetryRecord> = records.iter().collect();
    encode_splunk_hec_refs(config, &refs)
}

pub(crate) fn encode_splunk_hec_refs(
    config: &DestinationConfig,
    records: &[&TelemetryRecord],
) -> Result<EncodedPayload, TelemetryError> {
    if !config.protocol().is_splunk_hec() {
        return Err(TelemetryError::IncompatibleProtocol {
            protocol: config.protocol().as_str(),
            expected: "splunk_hec",
        });
    }
    if records.is_empty() {
        return Err(TelemetryError::InvalidField {
            field: "records",
            reason: "Splunk HEC batch must be non-empty",
        });
    }
    validate_batch_evidence_tenant_binding(config, records)?;
    let tenant_str = config.tenant_id().to_string();
    let sourcetype_json = JsonValue::String(
        config
            .splunk_sourcetype()
            .unwrap_or("munio:telemetry")
            .to_owned(),
    )
    .to_canonical_string()
    .map_err(|_| TelemetryError::PayloadEncodingFailed {
        reason: "failed to serialize Splunk HEC sourcetype",
    })?;
    let index_json = match config.splunk_index() {
        Some(index) => Some(
            JsonValue::String(index.to_owned())
                .to_canonical_string()
                .map_err(|_| TelemetryError::PayloadEncodingFailed {
                    reason: "failed to serialize Splunk HEC index",
                })?,
        ),
        None => None,
    };

    let mut lines = Vec::with_capacity(records.len());
    let mut total_bytes = 0usize;
    let max_request_bytes = config.splunk_hec_max_request_bytes();
    for &rec in records {
        let line =
            encode_splunk_hec_line(rec, &tenant_str, &sourcetype_json, index_json.as_deref())?;
        let sep = usize::from(!lines.is_empty());
        total_bytes = total_bytes.saturating_add(sep).saturating_add(line.len());
        if total_bytes > max_request_bytes {
            return Err(TelemetryError::PayloadEncodingFailed {
                reason: "Splunk HEC payload exceeds configured max request bytes",
            });
        }
        lines.push(line);
    }

    Ok(EncodedPayload {
        protocol: ExportProtocol::SplunkHec,
        signal: SignalKind::Logs,
        content_type: "application/json",
        grpc_service_path: None,
        tenant_id: config.tenant_id().clone(),
        item_count: records.len(),
        body_bytes: lines.join("\n").into_bytes(),
        body_is_utf8_text: true,
        structured_metadata_keys: Vec::new(),
        http_scope_header: None,
    })
}

fn encode_splunk_hec_line(
    rec: &TelemetryRecord,
    tenant_str: &str,
    sourcetype_json: &str,
    index_json: Option<&str>,
) -> Result<String, TelemetryError> {
    if rec.record_class().signal_kind() != SignalKind::Logs {
        return Err(TelemetryError::InvalidField {
            field: "records",
            reason: "Splunk HEC batch requires log-signal records",
        });
    }
    let mut attrs_obj = BTreeMap::new();
    for (k, v) in rec.attributes() {
        attrs_obj.insert(k.clone(), v.to_json_value());
    }
    let mut event = BTreeMap::new();
    event.insert(
        "event_id".to_owned(),
        JsonValue::String(rec.event_id().to_owned()),
    );
    event.insert(
        "record_class".to_owned(),
        JsonValue::String(rec.record_class().as_str().to_owned()),
    );
    event.insert(
        "severity_number".to_owned(),
        JsonValue::Int(i64::from(rec.severity_number())),
    );
    event.insert(
        "severity_text".to_owned(),
        JsonValue::String(rec.severity_text().to_owned()),
    );
    event.insert(
        "munio_tenant_id".to_owned(),
        JsonValue::String(tenant_str.to_owned()),
    );
    event.insert(
        "munio_retention_proof".to_owned(),
        JsonValue::String(RETENTION_PROOF_ATTRIBUTE_VALUE.to_owned()),
    );
    event.insert("body".to_owned(), rec.body().clone());
    event.insert("attributes".to_owned(), JsonValue::Object(attrs_obj));
    if let Some(src_id) = rec.source_evidence_record_id() {
        event.insert(
            "source_evidence_record_id".to_owned(),
            JsonValue::String(src_id.to_owned()),
        );
    }

    let event_json = JsonValue::Object(event)
        .to_canonical_string()
        .map_err(|_| TelemetryError::PayloadEncodingFailed {
            reason: "failed to serialize Splunk HEC event body",
        })?;
    let time_literal = format_splunk_hec_time(rec.timestamp_unix_nanos());

    let mut line = String::with_capacity(event_json.len() + 96);
    line.push_str("{\"event\":");
    line.push_str(&event_json);
    if let Some(idx_json) = index_json {
        line.push_str(",\"index\":");
        line.push_str(idx_json);
    }
    line.push_str(",\"sourcetype\":");
    line.push_str(sourcetype_json);
    line.push_str(",\"time\":");
    line.push_str(&time_literal);
    line.push('}');
    Ok(line)
}

/// Measure the exact encoded UTF-8 byte length of a single Splunk HEC newline-delimited event
/// line so batch packing honors [`DestinationConfig::splunk_hec_max_request_bytes`] without drift.
pub(crate) fn estimate_splunk_hec_record_bytes(
    config: &DestinationConfig,
    rec: &TelemetryRecord,
) -> usize {
    let tenant_str = config.tenant_id().to_string();
    let Ok(sourcetype_json) = JsonValue::String(
        config
            .splunk_sourcetype()
            .unwrap_or("munio:telemetry")
            .to_owned(),
    )
    .to_canonical_string() else {
        return usize::MAX;
    };
    let index_json = match config.splunk_index() {
        Some(index) => match JsonValue::String(index.to_owned()).to_canonical_string() {
            Ok(s) => Some(s),
            Err(_) => return usize::MAX,
        },
        None => None,
    };
    encode_splunk_hec_line(rec, &tenant_str, &sourcetype_json, index_json.as_deref())
        .map_or(usize::MAX, |line| line.len())
}

/// Format Unix nanoseconds as a JSON numeric epoch-seconds literal preserving subsecond precision
/// for Splunk HEC (`<secs>` when subsecond nanos are zero, `<secs>.<trimmed_nanos>` otherwise).
fn format_splunk_hec_time(timestamp_unix_nanos: u64) -> String {
    let secs = timestamp_unix_nanos / 1_000_000_000;
    let nanos = timestamp_unix_nanos % 1_000_000_000;
    if nanos == 0 {
        return secs.to_string();
    }
    let frac_padded = format!("{nanos:09}");
    let frac = frac_padded.trim_end_matches('0');
    format!("{secs}.{frac}")
}

/// Conservative upper-bound MCJ-1 `(nodes, string_bytes)` cost of an OTLP JSON outer envelope
/// (`resourceLogs`/`resourceMetrics`/`resourceSpans`, `resource`, `scope`, and fixed keys).
pub(crate) const OTLP_JSON_ENVELOPE_OVERHEAD_NODES: usize = 64;
pub(crate) const OTLP_JSON_ENVELOPE_OVERHEAD_STRING_BYTES: usize = 2_048;

/// Target safety budget for packing one OTLP JSON batch strictly inside MCJ-1 limits.
pub(crate) const OTLP_JSON_BATCH_MAX_NODES: usize = MCJ1_MAX_NODES;
pub(crate) const OTLP_JSON_BATCH_MAX_STRING_BYTES: usize = MCJ1_MAX_STRING_BYTES;

/// Derived upper-bound fixed MCJ-1 string bytes for one OTLP JSON `LogRecord` (all object keys,
/// 20-digit `timeUnixNano`, optional 32-byte `traceId` + 16-byte `spanId`, and all three system
/// attributes including max `RecordClass` label length `18`, excluding variable `body`,
/// `event_id`, `severity_text`, `source_evidence_record_id`, and caller attributes added
/// explicitly below).
pub(crate) const OTLP_LOG_RECORD_FIXED_STRING_BYTES: usize = "timeUnixNano".len()
    + 20
    + "severityNumber".len()
    + "severityText".len()
    + "body".len()
    + "attributes".len()
    + "traceId".len()
    + 32
    + "spanId".len()
    + 16
    + ("key".len() + "munio.event_id".len() + "value".len() + "stringValue".len())
    + ("key".len() + "munio.record_class".len() + "value".len() + "stringValue".len() + 18)
    + ("key".len() + "munio.source_evidence_record_id".len() + "value".len() + "stringValue".len());

/// Derived upper-bound fixed MCJ-1 string bytes for one OTLP JSON `Metric` (`Sum` worst case
/// over `Gauge`, including 20-digit `startTimeUnixNano`, `timeUnixNano`, and `asInt`, excluding
/// variable `name`, `unit`, and metric labels added explicitly below).
pub(crate) const OTLP_METRIC_SAMPLE_FIXED_STRING_BYTES: usize = "name".len()
    + "unit".len()
    + "sum".len()
    + "aggregationTemporality".len()
    + "isMonotonic".len()
    + "dataPoints".len()
    + "attributes".len()
    + "startTimeUnixNano".len()
    + 20
    + "timeUnixNano".len()
    + 20
    + "asInt".len()
    + 20;

/// Derived upper-bound fixed MCJ-1 string bytes for one OTLP JSON `Span` (all object keys,
/// 32-byte `traceId`, 16-byte `spanId`, 20-digit `startTimeUnixNano` + `endTimeUnixNano`, and
/// all three system attributes including max `RecordClass` label length `18`, excluding variable
/// `name`, `event_id`, `source_evidence_record_id`, and caller attributes added explicitly below).
pub(crate) const OTLP_TRACE_RECORD_FIXED_STRING_BYTES: usize = "traceId".len()
    + 32
    + "spanId".len()
    + 16
    + "name".len()
    + "startTimeUnixNano".len()
    + 20
    + "endTimeUnixNano".len()
    + 20
    + "attributes".len()
    + ("key".len() + "munio.event_id".len() + "value".len() + "stringValue".len())
    + ("key".len() + "munio.record_class".len() + "value".len() + "stringValue".len() + 18)
    + ("key".len() + "munio.source_evidence_record_id".len() + "value".len() + "stringValue".len());

/// Estimate the exact upper-bound MCJ-1 `(nodes, string_bytes)` consumed by one log record inside
/// an OTLP/HTTP or Grafana Loki JSON batch.
pub(crate) fn estimate_otlp_log_record_mcj1_cost(rec: &TelemetryRecord) -> (usize, usize) {
    let body = rec.body_otlp_budget();
    // Base LogRecord object + timeUnixNano + severityNumber + severityText + attributes array
    // + optional traceId/spanId + 3 system attrs (event_id, record_class, optional source_evidence)
    let mut nodes = 24usize.saturating_add(body.nodes);
    let mut string_bytes = OTLP_LOG_RECORD_FIXED_STRING_BYTES
        .saturating_add(body.string_bytes)
        .saturating_add(rec.event_id().len())
        .saturating_add(rec.severity_text().len())
        .saturating_add(rec.source_evidence_record_id().map_or(0, str::len));

    for (k, v) in rec.attributes() {
        // Each otlp_kv is: kv object + key string + value object + scalar value = 4 nodes
        nodes = nodes.saturating_add(4);
        let val_str_bytes = match v {
            AttributeValue::String(s) => "stringValue".len().saturating_add(s.len()),
            AttributeValue::Int(_) => "intValue".len() + 20,
            AttributeValue::Bool(_) => "boolValue".len(),
        };
        string_bytes = string_bytes
            .saturating_add("key".len() + "value".len())
            .saturating_add(k.len())
            .saturating_add(val_str_bytes);
    }

    (nodes, string_bytes)
}

/// Estimate the upper-bound MCJ-1 `(nodes, string_bytes)` consumed by one metric sample inside an
/// OTLP/HTTP or Grafana Mimir JSON batch.
pub(crate) fn estimate_otlp_metric_sample_mcj1_cost(sample: &MetricSample) -> (usize, usize) {
    let mut nodes = 16usize;
    let mut string_bytes = OTLP_METRIC_SAMPLE_FIXED_STRING_BYTES
        .saturating_add(sample.metric().metric_name().len())
        .saturating_add(sample.metric().unit().len());
    for (k, v) in sample.labels() {
        nodes = nodes.saturating_add(4);
        string_bytes = string_bytes
            .saturating_add("key".len() + "value".len() + "stringValue".len())
            .saturating_add(k.len())
            .saturating_add(v.len());
    }
    (nodes, string_bytes)
}

/// Estimate the upper-bound MCJ-1 `(nodes, string_bytes)` consumed by one trace span inside an
/// OTLP/HTTP or Grafana Tempo JSON batch.
pub(crate) fn estimate_otlp_trace_record_mcj1_cost(rec: &TelemetryRecord) -> (usize, usize) {
    let mut nodes = 24usize;
    let mut string_bytes = OTLP_TRACE_RECORD_FIXED_STRING_BYTES
        .saturating_add(rec.event_id().len())
        .saturating_add(
            rec.span_name()
                .map_or(DEFAULT_TRACE_SPAN_NAME.len(), str::len),
        )
        .saturating_add(rec.source_evidence_record_id().map_or(0, str::len));
    for (k, v) in rec.attributes() {
        nodes = nodes.saturating_add(4);
        let val_str_bytes = match v {
            AttributeValue::String(s) => "stringValue".len().saturating_add(s.len()),
            AttributeValue::Int(_) => "intValue".len() + 20,
            AttributeValue::Bool(_) => "boolValue".len(),
        };
        string_bytes = string_bytes
            .saturating_add("key".len() + "value".len())
            .saturating_add(k.len())
            .saturating_add(val_str_bytes);
    }
    (nodes, string_bytes)
}

/// Project a cryptographically [`AuthenticatedEvidence`] record into pinned OCSF `1.10.0`
/// bounded to `(max_nodes, max_string_bytes)` under MCJ-1 accounting.
///
/// Only `AuthenticatedEvidence` is accepted so unauthenticated schema-only records can never be
/// exported through the authenticated evidence bridge.
///
/// # Errors
///
/// Returns [`TelemetryError::OcsfBudgetExceeded`] if even the minimal native-only projection
/// cannot fit within `(max_nodes, max_string_bytes)`.
pub fn project_authenticated_evidence_record(
    evidence: &AuthenticatedEvidence,
    max_nodes: usize,
    max_string_bytes: usize,
) -> Result<OcsfProjection, TelemetryError> {
    let mut projection = project_authenticated_to_ocsf(evidence);
    projection
        .fit_within_budget(max_nodes, max_string_bytes)
        .map_err(|err| TelemetryError::OcsfBudgetExceeded {
            required_nodes: err.required.nodes,
            required_string_bytes: err.required.string_bytes,
        })?;
    Ok(projection)
}

/// Convert a cryptographically [`AuthenticatedEvidence`] record into a protected
/// [`RecordClass::SignedEvidence`] [`TelemetryRecord`] carrying the OCSF `1.10.0` projection,
/// coverage/loss manifest, `source_evidence_record_id`, and an enforced tenant routing binding
/// matching `expected_tenant`.
///
/// # Errors
///
/// Returns [`TelemetryError::EvidenceTenantMismatch`] if the evidence record's tenant identifier
/// is not a canonical UUID or does not equal `expected_tenant`,
/// [`TelemetryError::OcsfBudgetExceeded`] when the supplied MCJ-1 budget is too small, or
/// [`TelemetryError::InvalidField`] if evidence identifiers fail telemetry token checks.
pub fn telemetry_record_from_authenticated_evidence(
    evidence: &AuthenticatedEvidence,
    expected_tenant: &TenantId,
    timestamp_unix_nanos: u64,
    max_nodes: usize,
    max_string_bytes: usize,
) -> Result<(TelemetryRecord, OcsfProjection), TelemetryError> {
    let evidence_tenant = TenantId::parse(evidence.evidence().tenant_id()).map_err(|_| {
        TelemetryError::EvidenceTenantMismatch {
            reason: "authenticated evidence tenant_id is not a canonical UUID",
        }
    })?;
    if &evidence_tenant != expected_tenant {
        return Err(TelemetryError::EvidenceTenantMismatch {
            reason: "authenticated evidence tenant_id does not match expected tenant",
        });
    }
    let projection = project_authenticated_evidence_record(evidence, max_nodes, max_string_bytes)?;
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "munio.evidence_profile".to_owned(),
        AttributeValue::String(evidence.evidence().profile().as_str().to_owned()),
    );
    attrs.insert(
        "munio.ocsf_version".to_owned(),
        AttributeValue::String(projection.ocsf_version.to_owned()),
    );
    if let Some(uid) = projection.manifest.class_uid {
        attrs.insert(
            "munio.ocsf_class_uid".to_owned(),
            AttributeValue::Int(i64::from(uid)),
        );
    }
    let record_id = evidence.evidence().record_id().to_owned();
    let record = TelemetryRecord::new_with_library_attributes(
        record_id.clone(),
        RecordClass::SignedEvidence,
        timestamp_unix_nanos,
        9,
        "INFO",
        projection.to_json_object(),
        attrs,
        None,
        None,
        Some(record_id),
        Some(evidence_tenant),
    )?;
    Ok((record, projection))
}

/// Extract the executable file basename for OCSF `process.file.name` supporting both POSIX (`/`)
/// and Windows (`\`) path separators, falling back to `fallback_name` if the path has no non-empty
/// leaf segment.
fn executable_basename<'a>(executable_path: &'a str, fallback_name: &'a str) -> &'a str {
    let trimmed = executable_path.trim_end_matches(['/', '\\']);
    let candidate = trimmed
        .rsplit_once(['/', '\\'])
        .map_or(trimmed, |(_, name)| name);
    if candidate.is_empty() {
        fallback_name
    } else {
        candidate
    }
}

/// Project an actual host process start/stop observation into pinned OCSF `1.10.0` class `1007`
/// (`Process Activity`).
///
/// Emits `unmapped.munio_scope = "process_fact_only"` to preserve the boundary that OCSF `1007`
/// describes observed process lifecycle facts and never whole deployment success.
#[must_use]
pub fn project_process_observation_to_ocsf(obs: &ProcessObservationRecord) -> JsonValue {
    let activity_id = obs.action().ocsf_activity_id();
    let type_uid = i64::from(OCSF_PROCESS_ACTIVITY_CLASS_UID) * 100 + activity_id;

    let mut file = BTreeMap::new();
    file.insert(
        "name".to_owned(),
        JsonValue::String(
            executable_basename(obs.executable_path(), obs.process_name()).to_owned(),
        ),
    );
    file.insert(
        "path".to_owned(),
        JsonValue::String(obs.executable_path().to_owned()),
    );
    file.insert("type_id".to_owned(), JsonValue::Int(1));

    let mut process = BTreeMap::new();
    process.insert("pid".to_owned(), JsonValue::Int(i64::from(obs.pid())));
    process.insert(
        "name".to_owned(),
        JsonValue::String(obs.process_name().to_owned()),
    );
    process.insert("file".to_owned(), JsonValue::Object(file));
    if let Some(ppid) = obs.parent_pid() {
        let mut parent = BTreeMap::new();
        parent.insert("pid".to_owned(), JsonValue::Int(i64::from(ppid)));
        process.insert("parent_process".to_owned(), JsonValue::Object(parent));
    }

    let mut device = BTreeMap::new();
    device.insert("type_id".to_owned(), JsonValue::Int(0));
    device.insert(
        "uid".to_owned(),
        JsonValue::String(obs.device_id().to_owned()),
    );

    let mut actor = BTreeMap::new();
    if obs.actor().user_name().is_some() || obs.actor().user_uid().is_some() {
        let mut user = BTreeMap::new();
        if let Some(name) = obs.actor().user_name() {
            user.insert("name".to_owned(), JsonValue::String(name.to_owned()));
        }
        if let Some(uid) = obs.actor().user_uid() {
            user.insert("uid".to_owned(), JsonValue::String(uid.to_owned()));
        }
        actor.insert("user".to_owned(), JsonValue::Object(user));
    }
    if obs.actor().process_pid().is_some() || obs.actor().process_name().is_some() {
        let mut actor_process = BTreeMap::new();
        if let Some(pid) = obs.actor().process_pid() {
            actor_process.insert("pid".to_owned(), JsonValue::Int(i64::from(pid)));
        }
        if let Some(name) = obs.actor().process_name() {
            actor_process.insert("name".to_owned(), JsonValue::String(name.to_owned()));
        }
        actor.insert("process".to_owned(), JsonValue::Object(actor_process));
    }

    let mut product = BTreeMap::new();
    product.insert("name".to_owned(), JsonValue::String("Munio".to_owned()));
    product.insert(
        "vendor_name".to_owned(),
        JsonValue::String("Anattix".to_owned()),
    );
    product.insert(
        "version".to_owned(),
        JsonValue::String(env!("CARGO_PKG_VERSION").to_owned()),
    );

    let mut metadata = BTreeMap::new();
    metadata.insert(
        "version".to_owned(),
        JsonValue::String(OCSF_SCHEMA_VERSION.to_owned()),
    );
    metadata.insert("product".to_owned(), JsonValue::Object(product));

    let mut unmapped = BTreeMap::new();
    unmapped.insert(
        "munio_event_id".to_owned(),
        JsonValue::String(obs.event_id().to_owned()),
    );
    unmapped.insert(
        "munio_scope".to_owned(),
        JsonValue::String("process_fact_only".to_owned()),
    );
    if let Some(src_id) = obs.source_evidence_record_id() {
        unmapped.insert(
            "munio_source_evidence_record_id".to_owned(),
            JsonValue::String(src_id.to_owned()),
        );
    }

    let mut event = BTreeMap::new();
    event.insert("activity_id".to_owned(), JsonValue::Int(activity_id));
    event.insert(
        "activity_name".to_owned(),
        JsonValue::String(obs.action().ocsf_activity_name().to_owned()),
    );
    event.insert(
        "category_uid".to_owned(),
        JsonValue::Int(OCSF_CATEGORY_SYSTEM_ACTIVITY),
    );
    event.insert(
        "class_uid".to_owned(),
        JsonValue::Int(i64::from(OCSF_PROCESS_ACTIVITY_CLASS_UID)),
    );
    event.insert("type_uid".to_owned(), JsonValue::Int(type_uid));
    event.insert(
        "severity_id".to_owned(),
        JsonValue::Int(OCSF_SEVERITY_INFORMATIONAL),
    );
    event.insert(
        "time".to_owned(),
        JsonValue::Int(obs.observed_at_unix_millis()),
    );
    event.insert("actor".to_owned(), JsonValue::Object(actor));
    event.insert("process".to_owned(), JsonValue::Object(process));
    event.insert("device".to_owned(), JsonValue::Object(device));
    event.insert("metadata".to_owned(), JsonValue::Object(metadata));
    event.insert("unmapped".to_owned(), JsonValue::Object(unmapped));
    JsonValue::Object(event)
}

/// Convert a public [`ApiActivityAuditRecord`] into a protected [`RecordClass::Audit`] native-only
/// [`TelemetryRecord`] recording `ocsf_class_uid = null`, `proposed_ocsf_class_uid = 6003`, and
/// `ocsf_mapping_status = "pending"`.
///
/// # Errors
///
/// Returns [`TelemetryError::InvalidField`] if the timestamp cannot be represented in Unix
/// nanoseconds.
pub fn encode_api_activity_native_record(
    rec: &ApiActivityAuditRecord,
) -> Result<TelemetryRecord, TelemetryError> {
    let entry = api_activity_ocsf_register_entry();
    let ts_millis =
        u64::try_from(rec.observed_at_unix_millis()).map_err(|_| TelemetryError::InvalidField {
            field: "observed_at_unix_millis",
            reason: "timestamp must be non-negative",
        })?;
    let ts_nanos = ts_millis
        .checked_mul(1_000_000)
        .ok_or(TelemetryError::InvalidField {
            field: "observed_at_unix_millis",
            reason: "timestamp overflows Unix nanoseconds",
        })?;

    let mut body = BTreeMap::new();
    body.insert(
        "event_id".to_owned(),
        JsonValue::String(rec.event_id().to_owned()),
    );
    body.insert(
        "operation".to_owned(),
        JsonValue::String(rec.operation().to_owned()),
    );
    body.insert(
        "outcome".to_owned(),
        JsonValue::String(rec.outcome().to_owned()),
    );
    body.insert(
        "actor_class".to_owned(),
        JsonValue::String(rec.actor_class().to_owned()),
    );
    body.insert(
        "status_transport".to_owned(),
        JsonValue::String(rec.transport().to_owned()),
    );
    body.insert(
        "status_code".to_owned(),
        JsonValue::Int(i64::from(rec.status_code())),
    );
    body.insert("ocsf_class_uid".to_owned(), JsonValue::Null);
    body.insert(
        "proposed_ocsf_class_uid".to_owned(),
        JsonValue::Int(i64::from(entry.proposed_class_uid)),
    );
    body.insert(
        "ocsf_mapping_status".to_owned(),
        JsonValue::String(entry.status.to_owned()),
    );

    let mut attrs = BTreeMap::new();
    attrs.insert(
        "munio.api_operation".to_owned(),
        AttributeValue::String(rec.operation().to_owned()),
    );
    attrs.insert(
        "munio.api_transport".to_owned(),
        AttributeValue::String(rec.transport().to_owned()),
    );
    attrs.insert(
        "munio.ocsf_mapping_status".to_owned(),
        AttributeValue::String(entry.status.to_owned()),
    );

    TelemetryRecord::new_with_library_attributes(
        rec.event_id(),
        RecordClass::Audit,
        ts_nanos,
        9,
        "INFO",
        JsonValue::Object(body),
        attrs,
        None,
        None,
        None,
        None,
    )
}

fn grafana_scope_header(config: &DestinationConfig) -> Option<(&'static str, String)> {
    config
        .protocol()
        .uses_grafana_scope_header()
        .then(|| (GRAFANA_SCOPE_HEADER, config.tenant_id().to_string()))
}

fn otlp_resource(config: &DestinationConfig) -> JsonValue {
    let attrs = vec![
        otlp_kv("service.name", otlp_string_value("munio")),
        otlp_kv(
            "service.version",
            otlp_string_value(env!("CARGO_PKG_VERSION")),
        ),
        otlp_kv("munio.otlp_version", otlp_string_value(OTLP_SPEC_VERSION)),
        otlp_kv(
            TENANT_SCOPE_ATTRIBUTE_KEY,
            otlp_string_value(&config.tenant_id().to_string()),
        ),
        otlp_kv(
            RETENTION_PROOF_ATTRIBUTE_KEY,
            otlp_string_value(RETENTION_PROOF_ATTRIBUTE_VALUE),
        ),
    ];
    let mut resource = BTreeMap::new();
    resource.insert("attributes".to_owned(), JsonValue::Array(attrs));
    JsonValue::Object(resource)
}

fn otlp_scope() -> JsonValue {
    let mut scope = BTreeMap::new();
    scope.insert(
        "name".to_owned(),
        JsonValue::String("munio-telemetry".to_owned()),
    );
    scope.insert(
        "version".to_owned(),
        JsonValue::String(env!("CARGO_PKG_VERSION").to_owned()),
    );
    JsonValue::Object(scope)
}

fn build_record_otlp_attributes(rec: &TelemetryRecord) -> Vec<JsonValue> {
    let mut attrs = Vec::with_capacity(rec.attributes().len() + 3);
    attrs.push(otlp_kv("munio.event_id", otlp_string_value(rec.event_id())));
    attrs.push(otlp_kv(
        "munio.record_class",
        otlp_string_value(rec.record_class().as_str()),
    ));
    if let Some(src_id) = rec.source_evidence_record_id() {
        attrs.push(otlp_kv(
            "munio.source_evidence_record_id",
            otlp_string_value(src_id),
        ));
    }
    for (k, v) in rec.attributes() {
        attrs.push(otlp_kv(k, v.to_otlp_any_value()));
    }
    attrs
}

fn otlp_kv(key: &str, value: JsonValue) -> JsonValue {
    let mut kv = BTreeMap::new();
    kv.insert("key".to_owned(), JsonValue::String(key.to_owned()));
    kv.insert("value".to_owned(), value);
    JsonValue::Object(kv)
}

fn otlp_string_value(value: &str) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "stringValue".to_owned(),
        JsonValue::String(value.to_owned()),
    );
    JsonValue::Object(obj)
}

fn otlp_array_value(values: Vec<JsonValue>) -> JsonValue {
    let mut arr_obj = BTreeMap::new();
    arr_obj.insert("values".to_owned(), JsonValue::Array(values));
    let mut obj = BTreeMap::new();
    obj.insert("arrayValue".to_owned(), JsonValue::Object(arr_obj));
    JsonValue::Object(obj)
}

fn otlp_kvlist_value(values: Vec<JsonValue>) -> JsonValue {
    let mut kvlist = BTreeMap::new();
    kvlist.insert("values".to_owned(), JsonValue::Array(values));
    let mut obj = BTreeMap::new();
    obj.insert("kvlistValue".to_owned(), JsonValue::Object(kvlist));
    JsonValue::Object(obj)
}

fn json_to_otlp_any_value(value: &JsonValue) -> JsonValue {
    let mut obj = BTreeMap::new();
    match value {
        JsonValue::Null => {}
        JsonValue::Bool(b) => {
            obj.insert("boolValue".to_owned(), JsonValue::Bool(*b));
        }
        JsonValue::Int(n) => {
            obj.insert("intValue".to_owned(), JsonValue::String(n.to_string()));
        }
        JsonValue::String(s) => {
            obj.insert("stringValue".to_owned(), JsonValue::String(s.clone()));
        }
        JsonValue::Array(items) => {
            let converted: Vec<JsonValue> = items.iter().map(json_to_otlp_any_value).collect();
            return otlp_array_value(converted);
        }
        JsonValue::Object(entries) => {
            let kvs: Vec<JsonValue> = entries
                .iter()
                .map(|(k, v)| otlp_kv(k, json_to_otlp_any_value(v)))
                .collect();
            return otlp_kvlist_value(kvs);
        }
    }
    JsonValue::Object(obj)
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_TRACE_SPAN_NAME, estimate_otlp_log_record_mcj1_cost,
        estimate_otlp_metric_sample_mcj1_cost, estimate_otlp_trace_record_mcj1_cost,
        estimate_splunk_hec_record_bytes,
    };
    use crate::config::{
        DestinationConfig, DestinationId, ExportProtocol, ProtocolOptions, TokenSecretRef,
    };
    use crate::metrics::{DashboardMetric, MetricSample};
    use crate::model::{AttributeValue, RecordClass, TelemetryRecord};
    use munio_contracts::mcj1::JsonValue;
    use munio_contracts::tenancy::TenantId;
    use std::collections::BTreeMap;

    #[test]
    fn mcj1_and_hec_cost_estimators_return_exact_budgets() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "k_str".to_owned(),
            AttributeValue::String("hello".to_owned()),
        );
        attrs.insert("k_int".to_owned(), AttributeValue::Int(42));
        attrs.insert("k_bool".to_owned(), AttributeValue::Bool(true));

        let log_rec = TelemetryRecord::new(
            "evt-cost-1",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("body".to_owned()),
            attrs.clone(),
            None,
            None,
            Some("ev-src-1".to_owned()),
        )?;

        let expected_attrs_str =
            ("key".len() + "value".len() + "k_str".len() + "stringValue".len() + "hello".len())
                + ("key".len() + "value".len() + "k_int".len() + "intValue".len() + 20)
                + ("key".len() + "value".len() + "k_bool".len() + "boolValue".len());
        let base_log_nodes = 24 + log_rec.body_otlp_budget().nodes + 3 * 4;
        let base_log_str = super::OTLP_LOG_RECORD_FIXED_STRING_BYTES
            + log_rec.body_otlp_budget().string_bytes
            + "evt-cost-1".len()
            + "INFO".len()
            + "ev-src-1".len()
            + expected_attrs_str;

        assert_eq!(
            estimate_otlp_log_record_mcj1_cost(&log_rec),
            (base_log_nodes, base_log_str)
        );
        const { assert!(super::OTLP_LOG_RECORD_FIXED_STRING_BYTES >= 271) };

        // Splunk HEC exact single-line byte measurement matches encoded payload length
        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
        let hec_cfg = DestinationConfig::new(
            DestinationId::parse("hec-cost")?,
            tenant,
            ExportProtocol::SplunkHec,
            "https://splunk.example.net/services/collector/event",
            Some(TokenSecretRef::parse("openbao://munio/telemetry/token")?),
            64,
            16,
            2,
            1_000,
            ProtocolOptions {
                splunk_index: Some("sec_idx".to_owned()),
                splunk_sourcetype: Some("munio:audit".to_owned()),
                ..ProtocolOptions::default()
            },
        )?;
        let encoded_hec = super::encode_splunk_hec_batch(&hec_cfg, std::slice::from_ref(&log_rec))?;
        assert_eq!(
            estimate_splunk_hec_record_bytes(&hec_cfg, &log_rec),
            encoded_hec.body_bytes().len()
        );

        assert_eq!(super::OTLP_LOG_RECORD_FIXED_STRING_BYTES, 271);
        assert_eq!(super::OTLP_METRIC_SAMPLE_FIXED_STRING_BYTES, 158);
        assert_eq!(super::OTLP_TRACE_RECORD_FIXED_STRING_BYTES, 285);

        // Metric sample cost
        let sample = MetricSample::new(
            DashboardMetric::ExportBacklogItems,
            1_700_000_000_000_000_000,
            7,
            BTreeMap::from([
                ("destination_id".to_owned(), "dest-a".to_owned()),
                ("protocol".to_owned(), "otlp_http".to_owned()),
            ]),
        )?;
        let expected_metric_str = super::OTLP_METRIC_SAMPLE_FIXED_STRING_BYTES
            + DashboardMetric::ExportBacklogItems.metric_name().len()
            + DashboardMetric::ExportBacklogItems.unit().len()
            + ("key".len()
                + "value".len()
                + "stringValue".len()
                + "destination_id".len()
                + "dest-a".len())
            + ("key".len()
                + "value".len()
                + "stringValue".len()
                + "protocol".len()
                + "otlp_http".len());
        assert_eq!(
            estimate_otlp_metric_sample_mcj1_cost(&sample),
            (16 + 2 * 4, expected_metric_str)
        );

        // Trace record cost
        let trace_rec = TelemetryRecord::new(
            "evt-trace-1",
            RecordClass::OperationalTrace,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::Null,
            attrs,
            Some("0123456789abcdef0123456789abcdef".to_owned()),
            Some("0123456789abcdef".to_owned()),
            None,
        )?;
        let expected_trace_str = super::OTLP_TRACE_RECORD_FIXED_STRING_BYTES
            + "evt-trace-1".len()
            + DEFAULT_TRACE_SPAN_NAME.len()
            + expected_attrs_str;
        assert_eq!(
            estimate_otlp_trace_record_mcj1_cost(&trace_rec),
            (24 + 3 * 4, expected_trace_str)
        );

        // Borrowed-slice encoders match owned-slice public encoders byte-for-byte across all signals.
        let otlp_cfg = DestinationConfig::new(
            DestinationId::parse("otlp-refs")?,
            TenantId::parse("11111111-2222-4333-8444-555555555555")?,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            64,
            16,
            2,
            1_000,
            ProtocolOptions::default(),
        )?;
        assert_eq!(
            super::encode_otlp_logs_refs(&otlp_cfg, &[&log_rec])?,
            super::encode_otlp_logs_batch(&otlp_cfg, std::slice::from_ref(&log_rec))?
        );
        assert_eq!(
            super::encode_otlp_metrics_refs(&otlp_cfg, &[&sample])?,
            super::encode_otlp_metrics_batch(&otlp_cfg, std::slice::from_ref(&sample))?
        );
        assert_eq!(
            super::encode_otlp_traces_refs(&otlp_cfg, &[&trace_rec])?,
            super::encode_otlp_traces_batch(&otlp_cfg, std::slice::from_ref(&trace_rec))?
        );
        assert_eq!(
            super::encode_splunk_hec_refs(&hec_cfg, &[&log_rec])?,
            encoded_hec
        );
        Ok(())
    }
}

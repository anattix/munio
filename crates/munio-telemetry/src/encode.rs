//! Pinned OTLP `1.12.0` encoders, distinct Splunk HEC NDJSON encoder, and OCSF `1.10.0` bridges.
//!
//! Tenant routing attributes (`munio.tenant_id` and Grafana `X-Scope-OrgID`) are stamped
//! exclusively from authenticated [`DestinationConfig::tenant_id`], never from untrusted caller
//! metadata. Every exported payload carries `munio.retention_proof =
//! "not_durable_compliance_retention"` so downstream collectors cannot misclassify telemetry
//! acknowledgement as durable compliance retention.

use std::collections::BTreeMap;

use munio_contracts::mcj1::JsonValue;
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

/// Resource/event attribute key stamping the authenticated tenant scope.
pub const TENANT_SCOPE_ATTRIBUTE_KEY: &str = "munio.tenant_id";

/// Resource/event attribute key declaring telemetry export is not durable compliance retention.
pub const RETENTION_PROOF_ATTRIBUTE_KEY: &str = "munio.retention_proof";

/// Canonical value for [`RETENTION_PROOF_ATTRIBUTE_KEY`].
pub const RETENTION_PROOF_ATTRIBUTE_VALUE: &str = "not_durable_compliance_retention";

/// Pinned OTLP schema URL emitted on OTLP payloads.
pub const OTLP_SCHEMA_URL: &str = "https://opentelemetry.io/schemas/1.12.0";

/// HTTP header name used by Grafana Loki, Mimir, and Tempo for authenticated tenant routing.
pub const GRAFANA_SCOPE_HEADER: &str = "X-Scope-OrgID";

/// OCSF `1.10.0` class UID for actual host process start/stop observations (`Process Activity`).
pub const OCSF_PROCESS_ACTIVITY_CLASS_UID: u16 = 1007;

/// Proposed OCSF class UID for public API activity audit records (not yet ratified; remains
/// strictly native-only with `class_uid = None`).
pub const API_ACTIVITY_PROPOSED_OCSF_CLASS_UID: u16 = 6003;

/// OCSF category UID for System Activity (`1007`).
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedPayload {
    protocol: ExportProtocol,
    signal: SignalKind,
    content_type: &'static str,
    tenant_id: TenantId,
    item_count: usize,
    body: String,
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

    /// Wire media type (`application/json` for OTLP JSON, `application/x-ndjson` for Splunk HEC).
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        self.content_type
    }

    /// Authenticated tenant scope stamped into the payload and routing headers.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Number of logical records or metric samples encoded in this batch.
    #[must_use]
    pub const fn item_count(&self) -> usize {
        self.item_count
    }

    /// Canonical wire payload body.
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    /// Loki structured metadata keys attached when targeting `GrafanaLokiOtlp`.
    #[must_use]
    pub fn structured_metadata_keys(&self) -> &[String] {
        &self.structured_metadata_keys
    }

    /// Optional authenticated tenant HTTP routing header (for Grafana Loki/Mimir/Tempo).
    #[must_use]
    pub fn http_scope_header(&self) -> Option<(&'static str, &str)> {
        self.http_scope_header
            .as_ref()
            .map(|(k, v)| (*k, v.as_str()))
    }
}

/// Encode a batch of log, audit, authorization, clinical, or signed-evidence records as pinned
/// OTLP `1.12.0` JSON (`resourceLogs`).
///
/// Supports `OtlpGrpc`, `OtlpHttp`, and `GrafanaLokiOtlp`; rejects `SplunkHec`,
/// `GrafanaMimirOtlp`, and `GrafanaTempoOtlp`.
///
/// # Errors
///
/// Returns [`TelemetryError::IncompatibleProtocol`] for non-OTLP-log protocols,
/// [`TelemetryError::InvalidField`] on empty batches or non-log records, or
/// [`TelemetryError::PayloadEncodingFailed`] if canonical MCJ-1 serialization fails.
pub fn encode_otlp_logs_batch(
    config: &DestinationConfig,
    records: &[TelemetryRecord],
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
    let mut log_records = Vec::with_capacity(records.len());
    for rec in records {
        if rec.record_class().signal_kind() != SignalKind::Logs {
            return Err(TelemetryError::InvalidField {
                field: "records",
                reason: "OTLP logs batch requires log-signal records",
            });
        }
        let mut attrs = build_record_otlp_attributes(rec);
        if config.protocol() == ExportProtocol::GrafanaLokiOtlp {
            let structured: Vec<JsonValue> = config
                .loki_structured_metadata_keys()
                .iter()
                .filter_map(|k| {
                    rec.attributes()
                        .get(k)
                        .map(|v| otlp_kv(k, v.to_otlp_any_value()))
                })
                .collect();
            if !structured.is_empty() {
                attrs.push(otlp_kv(
                    "loki.structured_metadata",
                    otlp_array_value(structured),
                ));
            }
        }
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
        "schemaUrl".to_owned(),
        JsonValue::String(OTLP_SCHEMA_URL.to_owned()),
    );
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
        tenant_id: config.tenant_id().clone(),
        item_count: records.len(),
        body,
        structured_metadata_keys: config
            .loki_structured_metadata_keys()
            .iter()
            .cloned()
            .collect(),
        http_scope_header: grafana_scope_header(config),
    })
}

/// Encode a batch of low-cardinality dashboard [`MetricSample`] values as pinned OTLP `1.12.0`
/// JSON (`resourceMetrics`).
///
/// Supports `OtlpGrpc`, `OtlpHttp`, and `GrafanaMimirOtlp`.
///
/// # Errors
///
/// Returns [`TelemetryError::IncompatibleProtocol`] for non-metric protocols,
/// [`TelemetryError::InvalidField`] on empty batches, or
/// [`TelemetryError::PayloadEncodingFailed`] if canonical serialization fails.
pub fn encode_otlp_metrics_batch(
    config: &DestinationConfig,
    samples: &[MetricSample],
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

    let mut metrics_arr = Vec::with_capacity(samples.len());
    for sample in samples {
        let dp_attrs: Vec<JsonValue> = sample
            .labels()
            .iter()
            .map(|(k, v)| otlp_kv(k, otlp_string_value(v)))
            .collect();
        let mut dp = BTreeMap::new();
        dp.insert("attributes".to_owned(), JsonValue::Array(dp_attrs));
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
        "schemaUrl".to_owned(),
        JsonValue::String(OTLP_SCHEMA_URL.to_owned()),
    );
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
        tenant_id: config.tenant_id().clone(),
        item_count: samples.len(),
        body,
        structured_metadata_keys: Vec::new(),
        http_scope_header: grafana_scope_header(config),
    })
}

/// Encode a batch of operational trace spans as pinned OTLP `1.12.0` JSON (`resourceSpans`).
///
/// Supports `OtlpGrpc`, `OtlpHttp`, and `GrafanaTempoOtlp`.
///
/// # Errors
///
/// Returns [`TelemetryError::IncompatibleProtocol`] for non-trace protocols,
/// [`TelemetryError::InvalidField`] on empty batches or non-trace records, or
/// [`TelemetryError::PayloadEncodingFailed`] if canonical serialization fails.
pub fn encode_otlp_traces_batch(
    config: &DestinationConfig,
    records: &[TelemetryRecord],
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
    let mut spans = Vec::with_capacity(records.len());
    for rec in records {
        if rec.record_class() != RecordClass::OperationalTrace {
            return Err(TelemetryError::InvalidField {
                field: "records",
                reason: "OTLP traces batch requires operational_trace records",
            });
        }
        let (Some(trace_id), Some(span_id)) = (rec.trace_id(), rec.span_id()) else {
            return Err(TelemetryError::InvalidField {
                field: "trace_id",
                reason: "missing trace_id or span_id on trace record",
            });
        };
        let mut span = BTreeMap::new();
        span.insert("traceId".to_owned(), JsonValue::String(trace_id.to_owned()));
        span.insert("spanId".to_owned(), JsonValue::String(span_id.to_owned()));
        span.insert(
            "name".to_owned(),
            JsonValue::String(rec.event_id().to_owned()),
        );
        span.insert(
            "startTimeUnixNano".to_owned(),
            JsonValue::String(rec.timestamp_unix_nanos().to_string()),
        );
        span.insert(
            "endTimeUnixNano".to_owned(),
            JsonValue::String(rec.timestamp_unix_nanos().to_string()),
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
        "schemaUrl".to_owned(),
        JsonValue::String(OTLP_SCHEMA_URL.to_owned()),
    );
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
        tenant_id: config.tenant_id().clone(),
        item_count: records.len(),
        body,
        structured_metadata_keys: Vec::new(),
        http_scope_header: grafana_scope_header(config),
    })
}

/// Encode a batch of log/audit/evidence records as translated Splunk HTTP Event Collector (HEC)
/// newline-delimited JSON (`application/x-ndjson`).
///
/// Strictly distinct from OTLP: rejects every OTLP protocol and never embeds `token_secret_ref`
/// or raw credential values inside the event payload.
///
/// # Errors
///
/// Returns [`TelemetryError::IncompatibleProtocol`] if `config.protocol()` is not `SplunkHec`,
/// [`TelemetryError::InvalidField`] on empty batches or non-log records, or
/// [`TelemetryError::PayloadEncodingFailed`] on serialization failure.
pub fn encode_splunk_hec_batch(
    config: &DestinationConfig,
    records: &[TelemetryRecord],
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
    let tenant_str = config.tenant_id().to_string();
    let mut lines = Vec::with_capacity(records.len());
    for rec in records {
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
            JsonValue::String(tenant_str.clone()),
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

        let mut envelope = BTreeMap::new();
        let time_secs =
            i64::try_from(rec.timestamp_unix_nanos() / 1_000_000_000).map_err(|_| {
                TelemetryError::PayloadEncodingFailed {
                    reason: "timestamp exceeds Splunk HEC integer range",
                }
            })?;
        envelope.insert("time".to_owned(), JsonValue::Int(time_secs));
        envelope.insert(
            "sourcetype".to_owned(),
            JsonValue::String(
                config
                    .splunk_sourcetype()
                    .unwrap_or("munio:telemetry")
                    .to_owned(),
            ),
        );
        if let Some(index) = config.splunk_index() {
            envelope.insert("index".to_owned(), JsonValue::String(index.to_owned()));
        }
        envelope.insert("event".to_owned(), JsonValue::Object(event));
        let line = JsonValue::Object(envelope)
            .to_canonical_string()
            .map_err(|_| TelemetryError::PayloadEncodingFailed {
                reason: "failed to serialize Splunk HEC event line",
            })?;
        lines.push(line);
    }

    Ok(EncodedPayload {
        protocol: ExportProtocol::SplunkHec,
        signal: SignalKind::Logs,
        content_type: "application/x-ndjson",
        tenant_id: config.tenant_id().clone(),
        item_count: records.len(),
        body: lines.join("\n"),
        structured_metadata_keys: Vec::new(),
        http_scope_header: None,
    })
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
/// [`RecordClass::SignedEvidence`] [`TelemetryRecord`] carrying the OCSF `1.10.0` projection
/// and coverage/loss manifest alongside its `source_evidence_record_id`.
///
/// # Errors
///
/// Returns [`TelemetryError::OcsfBudgetExceeded`] when the supplied MCJ-1 budget is too small,
/// or [`TelemetryError::InvalidField`] if evidence identifiers fail telemetry token checks.
pub fn telemetry_record_from_authenticated_evidence(
    evidence: &AuthenticatedEvidence,
    timestamp_unix_nanos: u64,
    max_nodes: usize,
    max_string_bytes: usize,
) -> Result<(TelemetryRecord, OcsfProjection), TelemetryError> {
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
    let record = TelemetryRecord::new(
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
    )?;
    Ok((record, projection))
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
        "path".to_owned(),
        JsonValue::String(obs.executable_path().to_owned()),
    );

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
    device.insert(
        "uid".to_owned(),
        JsonValue::String(obs.device_id().to_owned()),
    );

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
        "munio.ocsf_mapping_status".to_owned(),
        AttributeValue::String(entry.status.to_owned()),
    );

    TelemetryRecord::new(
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
            let mut kvlist = BTreeMap::new();
            kvlist.insert("values".to_owned(), JsonValue::Array(kvs));
            obj.insert("kvlistValue".to_owned(), JsonValue::Object(kvlist));
        }
    }
    JsonValue::Object(obj)
}

//! Pure-Rust OTLP `1.12.0` binary Protobuf wire encoder and gRPC Length-Prefixed-Message framer.
//!
//! Targets the pinned OpenTelemetry Proto `v1.12.0` schemas:
//! - `opentelemetry.proto.collector.logs.v1.ExportLogsServiceRequest`
//! - `opentelemetry.proto.collector.metrics.v1.ExportMetricsServiceRequest`
//! - `opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest`
//!
//! Every `OtlpGrpc` payload is framed as an uncompressed gRPC message
//! (`[0x00, big_endian_u32_length, protobuf_bytes]`) with `application/grpc` media type and the
//! canonical gRPC HTTP/2 `:path` service method.

use munio_contracts::mcj1::JsonValue;

use crate::config::{DestinationConfig, OTLP_SPEC_VERSION};
use crate::encode::{
    RETENTION_PROOF_ATTRIBUTE_KEY, RETENTION_PROOF_ATTRIBUTE_VALUE, TENANT_SCOPE_ATTRIBUTE_KEY,
};
use crate::error::TelemetryError;
use crate::metrics::{MetricKind, MetricSample};
use crate::model::{AttributeValue, TelemetryRecord};

/// Canonical gRPC method path for OTLP logs export.
pub(crate) const GRPC_LOGS_EXPORT_PATH: &str =
    "/opentelemetry.proto.collector.logs.v1.LogsService/Export";

/// Canonical gRPC method path for OTLP metrics export.
pub(crate) const GRPC_METRICS_EXPORT_PATH: &str =
    "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export";

/// Canonical gRPC method path for OTLP traces export.
pub(crate) const GRPC_TRACES_EXPORT_PATH: &str =
    "/opentelemetry.proto.collector.trace.v1.TraceService/Export";

/// Maximum uncompressed gRPC protobuf message payload size (`4 MiB`, matching standard gRPC default).
pub(crate) const MAX_GRPC_PROTOBUF_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Conservative upper-bound protobuf byte overhead of the outer OTLP/gRPC request envelope
/// (`Export*ServiceRequest`, `Resource*`, `Resource` attributes, and `InstrumentationScope`).
pub(crate) const OTLP_GRPC_ENVELOPE_OVERHEAD_BYTES: usize = 512;

/// Estimate a conservative upper-bound encoded protobuf byte size for one log record inside an
/// OTLP/gRPC `ExportLogsServiceRequest`.
pub(crate) fn estimate_grpc_log_record_bytes(rec: &TelemetryRecord) -> usize {
    let body = rec.body_otlp_budget();
    let body_bytes = body
        .string_bytes
        .saturating_add(body.nodes.saturating_mul(16));
    let mut bytes = 64usize
        .saturating_add(rec.severity_text().len())
        .saturating_add(body_bytes);
    bytes = bytes.saturating_add(estimate_grpc_record_attributes_bytes(rec));
    bytes
}

/// Estimate a conservative upper-bound encoded protobuf byte size for one metric sample inside an
/// OTLP/gRPC `ExportMetricsServiceRequest`.
pub(crate) fn estimate_grpc_metric_sample_bytes(sample: &MetricSample) -> usize {
    let mut bytes = 96usize
        .saturating_add(sample.metric().metric_name().len())
        .saturating_add(sample.metric().unit().len());
    for (k, v) in sample.labels() {
        bytes = bytes
            .saturating_add(24)
            .saturating_add(k.len())
            .saturating_add(v.len());
    }
    bytes
}

/// Estimate a conservative upper-bound encoded protobuf byte size for one trace span inside an
/// OTLP/gRPC `ExportTraceServiceRequest`.
pub(crate) fn estimate_grpc_trace_record_bytes(rec: &TelemetryRecord) -> usize {
    let span_name_len = rec.span_name().map_or("munio.operation".len(), str::len);
    let mut bytes = 80usize.saturating_add(span_name_len);
    bytes = bytes.saturating_add(estimate_grpc_record_attributes_bytes(rec));
    bytes
}

fn estimate_grpc_record_attributes_bytes(rec: &TelemetryRecord) -> usize {
    let mut bytes = 24usize
        .saturating_add("munio.event_id".len())
        .saturating_add(rec.event_id().len())
        .saturating_add(24)
        .saturating_add("munio.record_class".len())
        .saturating_add(rec.record_class().as_str().len());
    if let Some(src_id) = rec.source_evidence_record_id() {
        bytes = bytes
            .saturating_add(24)
            .saturating_add("munio.source_evidence_record_id".len())
            .saturating_add(src_id.len());
    }
    for (k, v) in rec.attributes() {
        let val_bytes = match v {
            AttributeValue::String(s) => s.len(),
            AttributeValue::Int(_) => 10,
            AttributeValue::Bool(_) => 1,
        };
        bytes = bytes
            .saturating_add(24)
            .saturating_add(k.len())
            .saturating_add(val_bytes);
    }
    bytes
}

const WIRE_VARINT: u32 = 0;
const WIRE_FIXED64: u32 = 1;
const WIRE_LEN: u32 = 2;

/// Encode a batch of log records as a gRPC-framed OTLP `ExportLogsServiceRequest`.
pub(crate) fn encode_logs_grpc_frame(
    config: &DestinationConfig,
    records: &[TelemetryRecord],
) -> Result<Vec<u8>, TelemetryError> {
    let mut scope_logs = Vec::new();
    encode_message_field(&mut scope_logs, 1, &encode_instrumentation_scope());
    for rec in records {
        let lr = encode_log_record(rec)?;
        encode_message_field(&mut scope_logs, 2, &lr);
    }

    let mut resource_logs = Vec::new();
    encode_message_field(&mut resource_logs, 1, &encode_resource(config));
    encode_message_field(&mut resource_logs, 2, &scope_logs);

    let mut req = Vec::new();
    encode_message_field(&mut req, 1, &resource_logs);
    frame_grpc_uncompressed(&req)
}

/// Encode a batch of metric samples as a gRPC-framed OTLP `ExportMetricsServiceRequest`.
pub(crate) fn encode_metrics_grpc_frame(
    config: &DestinationConfig,
    samples: &[MetricSample],
) -> Result<Vec<u8>, TelemetryError> {
    let mut scope_metrics = Vec::new();
    encode_message_field(&mut scope_metrics, 1, &encode_instrumentation_scope());
    for sample in samples {
        let metric = encode_metric(sample);
        encode_message_field(&mut scope_metrics, 2, &metric);
    }

    let mut resource_metrics = Vec::new();
    encode_message_field(&mut resource_metrics, 1, &encode_resource(config));
    encode_message_field(&mut resource_metrics, 2, &scope_metrics);

    let mut req = Vec::new();
    encode_message_field(&mut req, 1, &resource_metrics);
    frame_grpc_uncompressed(&req)
}

/// Encode a batch of trace spans as a gRPC-framed OTLP `ExportTraceServiceRequest`.
pub(crate) fn encode_traces_grpc_frame(
    config: &DestinationConfig,
    records: &[TelemetryRecord],
) -> Result<Vec<u8>, TelemetryError> {
    let mut scope_spans = Vec::new();
    encode_message_field(&mut scope_spans, 1, &encode_instrumentation_scope());
    for rec in records {
        let span = encode_span(rec)?;
        encode_message_field(&mut scope_spans, 2, &span);
    }

    let mut resource_spans = Vec::new();
    encode_message_field(&mut resource_spans, 1, &encode_resource(config));
    encode_message_field(&mut resource_spans, 2, &scope_spans);

    let mut req = Vec::new();
    encode_message_field(&mut req, 1, &resource_spans);
    frame_grpc_uncompressed(&req)
}

fn frame_grpc_uncompressed(proto_bytes: &[u8]) -> Result<Vec<u8>, TelemetryError> {
    if proto_bytes.len() > MAX_GRPC_PROTOBUF_MESSAGE_BYTES {
        return Err(TelemetryError::PayloadEncodingFailed {
            reason: "OTLP/gRPC protobuf message exceeds 4 MiB frame ceiling",
        });
    }
    let len_u32 =
        u32::try_from(proto_bytes.len()).map_err(|_| TelemetryError::PayloadEncodingFailed {
            reason: "OTLP/gRPC frame length exceeds u32",
        })?;
    let mut framed = Vec::with_capacity(5 + proto_bytes.len());
    framed.push(0u8); // Compressed-Flag = 0 (uncompressed)
    framed.extend_from_slice(&len_u32.to_be_bytes());
    framed.extend_from_slice(proto_bytes);
    Ok(framed)
}

fn encode_resource(config: &DestinationConfig) -> Vec<u8> {
    let mut out = Vec::new();
    let tenant_str = config.tenant_id().to_string();
    let pairs = [
        ("service.name", "munio"),
        ("service.version", env!("CARGO_PKG_VERSION")),
        ("munio.otlp_version", OTLP_SPEC_VERSION),
        (TENANT_SCOPE_ATTRIBUTE_KEY, tenant_str.as_str()),
        (
            RETENTION_PROOF_ATTRIBUTE_KEY,
            RETENTION_PROOF_ATTRIBUTE_VALUE,
        ),
    ];
    for (k, v) in pairs {
        let kv = encode_kv_string(k, v);
        encode_message_field(&mut out, 1, &kv);
    }
    out
}

fn encode_instrumentation_scope() -> Vec<u8> {
    let mut out = Vec::new();
    encode_string_field(&mut out, 1, "munio-telemetry");
    encode_string_field(&mut out, 2, env!("CARGO_PKG_VERSION"));
    out
}

fn encode_log_record(rec: &TelemetryRecord) -> Result<Vec<u8>, TelemetryError> {
    let mut out = Vec::new();
    // fixed64 time_unix_nano = 1
    encode_fixed64_field(&mut out, 1, rec.timestamp_unix_nanos());
    // SeverityNumber severity_number = 2
    encode_varint_field(&mut out, 2, u64::from(rec.severity_number()));
    // string severity_text = 3
    encode_string_field(&mut out, 3, rec.severity_text());
    // AnyValue body = 5
    let body = encode_json_any_value(rec.body());
    encode_message_field(&mut out, 5, &body);
    // repeated KeyValue attributes = 6
    encode_record_attributes(&mut out, 6, rec);
    // bytes trace_id = 9 (16 raw bytes)
    if let Some(tid) = rec.trace_id() {
        let raw = decode_lower_hex_bytes(tid)?;
        encode_bytes_field(&mut out, 9, &raw);
    }
    // bytes span_id = 10 (8 raw bytes)
    if let Some(sid) = rec.span_id() {
        let raw = decode_lower_hex_bytes(sid)?;
        encode_bytes_field(&mut out, 10, &raw);
    }
    Ok(out)
}

fn encode_metric(sample: &MetricSample) -> Vec<u8> {
    let mut dp = Vec::new();
    // repeated KeyValue attributes = 7
    for (k, v) in sample.labels() {
        let kv = encode_kv_string(k, v);
        encode_message_field(&mut dp, 7, &kv);
    }
    // fixed64 start_time_unix_nano = 2
    if let Some(start) = sample.start_timestamp_unix_nanos() {
        encode_fixed64_field(&mut dp, 2, start);
    }
    // fixed64 time_unix_nano = 3
    encode_fixed64_field(&mut dp, 3, sample.timestamp_unix_nanos());
    // sfixed64 as_int = 6
    encode_sfixed64_field(&mut dp, 6, sample.value());

    let mut out = Vec::new();
    // string name = 1
    encode_string_field(&mut out, 1, sample.metric().metric_name());
    // string unit = 3
    encode_string_field(&mut out, 3, sample.metric().unit());
    match sample.metric().kind() {
        MetricKind::Gauge => {
            let mut gauge = Vec::new();
            // repeated NumberDataPoint data_points = 1
            encode_message_field(&mut gauge, 1, &dp);
            // Gauge gauge = 5
            encode_message_field(&mut out, 5, &gauge);
        }
        MetricKind::Counter => {
            let mut sum = Vec::new();
            // repeated NumberDataPoint data_points = 1
            encode_message_field(&mut sum, 1, &dp);
            // AggregationTemporality aggregation_temporality = 2 (CUMULATIVE = 2)
            encode_varint_field(&mut sum, 2, 2);
            // bool is_monotonic = 3 (true = 1)
            encode_varint_field(&mut sum, 3, 1);
            // Sum sum = 7
            encode_message_field(&mut out, 7, &sum);
        }
    }
    out
}

fn encode_span(rec: &TelemetryRecord) -> Result<Vec<u8>, TelemetryError> {
    let (Some(tid), Some(sid)) = (rec.trace_id(), rec.span_id()) else {
        return Err(TelemetryError::InvalidField {
            field: "trace_id",
            reason: "missing trace_id or span_id on trace record",
        });
    };
    let trace_bytes = decode_lower_hex_bytes(tid)?;
    let span_bytes = decode_lower_hex_bytes(sid)?;

    let mut out = Vec::new();
    // bytes trace_id = 1
    encode_bytes_field(&mut out, 1, &trace_bytes);
    // bytes span_id = 2
    encode_bytes_field(&mut out, 2, &span_bytes);
    // string name = 5 (stable low-cardinality operation name)
    encode_string_field(&mut out, 5, rec.span_name().unwrap_or("munio.operation"));
    // fixed64 start_time_unix_nano = 7
    encode_fixed64_field(&mut out, 7, rec.timestamp_unix_nanos());
    // fixed64 end_time_unix_nano = 8
    encode_fixed64_field(
        &mut out,
        8,
        rec.end_timestamp_unix_nanos()
            .unwrap_or(rec.timestamp_unix_nanos()),
    );
    // repeated KeyValue attributes = 9
    encode_record_attributes(&mut out, 9, rec);
    Ok(out)
}

fn encode_record_attributes(out: &mut Vec<u8>, field_number: u32, rec: &TelemetryRecord) {
    encode_message_field(
        out,
        field_number,
        &encode_kv_string("munio.event_id", rec.event_id()),
    );
    encode_message_field(
        out,
        field_number,
        &encode_kv_string("munio.record_class", rec.record_class().as_str()),
    );
    if let Some(src_id) = rec.source_evidence_record_id() {
        encode_message_field(
            out,
            field_number,
            &encode_kv_string("munio.source_evidence_record_id", src_id),
        );
    }
    for (k, v) in rec.attributes() {
        let kv = encode_kv_attr(k, v);
        encode_message_field(out, field_number, &kv);
    }
}

fn encode_kv_string(key: &str, value: &str) -> Vec<u8> {
    let mut any = Vec::new();
    encode_string_field(&mut any, 1, value);
    encode_kv_raw(key, &any)
}

fn encode_kv_attr(key: &str, value: &AttributeValue) -> Vec<u8> {
    let mut any = Vec::new();
    match value {
        AttributeValue::String(s) => encode_string_field(&mut any, 1, s),
        AttributeValue::Bool(b) => encode_varint_field(&mut any, 2, u64::from(*b)),
        AttributeValue::Int(n) => encode_varint_field(&mut any, 3, n.cast_unsigned()),
    }
    encode_kv_raw(key, &any)
}

fn encode_kv_raw(key: &str, any_value_bytes: &[u8]) -> Vec<u8> {
    let mut kv = Vec::new();
    encode_string_field(&mut kv, 1, key);
    encode_message_field(&mut kv, 2, any_value_bytes);
    kv
}

fn encode_json_any_value(value: &JsonValue) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        JsonValue::Null => {}
        JsonValue::String(s) => encode_string_field(&mut out, 1, s),
        JsonValue::Bool(b) => encode_varint_field(&mut out, 2, u64::from(*b)),
        JsonValue::Int(n) => encode_varint_field(&mut out, 3, n.cast_unsigned()),
        JsonValue::Array(items) => {
            let mut arr = Vec::new();
            for item in items {
                let elem = encode_json_any_value(item);
                encode_message_field(&mut arr, 1, &elem);
            }
            encode_message_field(&mut out, 5, &arr);
        }
        JsonValue::Object(entries) => {
            let mut kvlist = Vec::new();
            for (k, v) in entries {
                let elem = encode_json_any_value(v);
                let kv = encode_kv_raw(k, &elem);
                encode_message_field(&mut kvlist, 1, &kv);
            }
            encode_message_field(&mut out, 6, &kvlist);
        }
    }
    out
}

fn decode_lower_hex_bytes(hex: &str) -> Result<Vec<u8>, TelemetryError> {
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err(TelemetryError::PayloadEncodingFailed {
            reason: "hex identifier has odd length",
        });
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_b, lo_b] in pairs {
        let hi = decode_hex_nibble(hi_b)?;
        let lo = decode_hex_nibble(lo_b)?;
        out.push((hi << 4) + lo);
    }
    Ok(out)
}

const fn decode_hex_nibble(byte: u8) -> Result<u8, TelemetryError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(TelemetryError::PayloadEncodingFailed {
            reason: "hex identifier contains non-lowercase-hex byte",
        }),
    }
}

fn encode_tag(out: &mut Vec<u8>, field_number: u32, wire_type: u32) {
    encode_varint(out, u64::from((field_number << 3) + wire_type));
}

fn encode_varint(out: &mut Vec<u8>, mut value: u64) {
    for _ in 0..10 {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte + 0x80);
    }
}

fn encode_varint_field(out: &mut Vec<u8>, field_number: u32, value: u64) {
    encode_tag(out, field_number, WIRE_VARINT);
    encode_varint(out, value);
}

fn encode_fixed64_field(out: &mut Vec<u8>, field_number: u32, value: u64) {
    encode_tag(out, field_number, WIRE_FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_sfixed64_field(out: &mut Vec<u8>, field_number: u32, value: i64) {
    encode_tag(out, field_number, WIRE_FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_bytes_field(out: &mut Vec<u8>, field_number: u32, bytes: &[u8]) {
    encode_tag(out, field_number, WIRE_LEN);
    encode_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn encode_string_field(out: &mut Vec<u8>, field_number: u32, value: &str) {
    encode_bytes_field(out, field_number, value.as_bytes());
}

fn encode_message_field(out: &mut Vec<u8>, field_number: u32, message_bytes: &[u8]) {
    encode_bytes_field(out, field_number, message_bytes);
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_GRPC_PROTOBUF_MESSAGE_BYTES, OTLP_GRPC_ENVELOPE_OVERHEAD_BYTES, decode_lower_hex_bytes,
        encode_log_record, encode_logs_grpc_frame, encode_metrics_grpc_frame, encode_span,
        encode_traces_grpc_frame, encode_varint, estimate_grpc_log_record_bytes,
        estimate_grpc_metric_sample_bytes, estimate_grpc_trace_record_bytes,
        frame_grpc_uncompressed,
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
    fn grpc_framing_and_hex_decoding_fail_closed_on_bounds_and_invalid_inputs()
    -> Result<(), Box<dyn std::error::Error>> {
        let exact = vec![0u8; MAX_GRPC_PROTOBUF_MESSAGE_BYTES];
        let framed_exact = frame_grpc_uncompressed(&exact)?;
        assert_eq!(framed_exact.len(), 5 + MAX_GRPC_PROTOBUF_MESSAGE_BYTES);

        let oversized = vec![0u8; MAX_GRPC_PROTOBUF_MESSAGE_BYTES + 1];
        assert!(frame_grpc_uncompressed(&oversized).is_err());

        assert!(decode_lower_hex_bytes("abc").is_err());
        assert!(decode_lower_hex_bytes("0G").is_err());
        assert!(decode_lower_hex_bytes("AA").is_err());
        assert_eq!(decode_lower_hex_bytes("0a1f")?, vec![0x0a, 0x1f]);
        assert_eq!(decode_lower_hex_bytes("a0f9")?, vec![0xa0, 0xf9]);

        let log_without_trace = TelemetryRecord::new(
            "log-no-trace",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::Null,
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        assert!(encode_span(&log_without_trace).is_err());

        let log_with_trace = TelemetryRecord::new(
            "log-with-trace",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::Array(vec![
                JsonValue::Null,
                JsonValue::Bool(true),
                JsonValue::Int(-42),
                JsonValue::String("s".to_owned()),
            ]),
            BTreeMap::new(),
            Some("0123456789abcdef0123456789abcdef".to_owned()),
            Some("0123456789abcdef".to_owned()),
            None,
        )?;
        let encoded = encode_log_record(&log_with_trace)?;
        assert!(!encoded.is_empty());

        let mut v = Vec::new();
        encode_varint(&mut v, 0);
        assert_eq!(v, vec![0x00]);
        v.clear();
        encode_varint(&mut v, 127);
        assert_eq!(v, vec![0x7f]);
        v.clear();
        encode_varint(&mut v, 128);
        assert_eq!(v, vec![0x80, 0x01]);
        v.clear();
        encode_varint(&mut v, u64::MAX);
        assert_eq!(
            v,
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]
        );
        Ok(())
    }

    #[test]
    fn grpc_protobuf_byte_estimators_conservatively_bound_actual_wire_sizes()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
        let dest = DestinationConfig::new(
            DestinationId::parse("grpc-est")?,
            tenant,
            ExportProtocol::OtlpGrpc,
            "https://collector.example.net",
            Some(TokenSecretRef::parse("openbao://munio/telemetry/grpc")?),
            64,
            16,
            2,
            1_000,
            ProtocolOptions::default(),
        )?;

        let mut attrs = BTreeMap::new();
        attrs.insert(
            "k_str".to_owned(),
            AttributeValue::String("hello".to_owned()),
        );
        attrs.insert("k_int".to_owned(), AttributeValue::Int(-1));
        attrs.insert("k_bool".to_owned(), AttributeValue::Bool(true));

        let mut body_obj = BTreeMap::new();
        body_obj.insert("nested".to_owned(), JsonValue::String("payload".to_owned()));
        body_obj.insert(
            "items".to_owned(),
            JsonValue::Array(vec![JsonValue::Int(-99), JsonValue::Bool(false)]),
        );
        let log = TelemetryRecord::new(
            "evt-grpc-1",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::Object(body_obj),
            attrs.clone(),
            Some("0123456789abcdef0123456789abcdef".to_owned()),
            Some("0123456789abcdef".to_owned()),
            Some("src-ev-1".to_owned()),
        )?;
        let expected_attrs_bytes = (24 + "munio.event_id".len() + "evt-grpc-1".len())
            + (24 + "munio.record_class".len() + RecordClass::Audit.as_str().len())
            + (24 + "munio.source_evidence_record_id".len() + "src-ev-1".len())
            + (24 + "k_str".len() + "hello".len())
            + (24 + "k_int".len() + 10)
            + (24 + "k_bool".len() + 1);
        let expected_log_est = 64
            + "INFO".len()
            + log.body_otlp_budget().string_bytes
            + log.body_otlp_budget().nodes * 16
            + expected_attrs_bytes;
        assert_eq!(estimate_grpc_log_record_bytes(&log), expected_log_est);
        let actual_log_proto = encode_logs_grpc_frame(&dest, std::slice::from_ref(&log))?.len() - 5;
        assert!(OTLP_GRPC_ENVELOPE_OVERHEAD_BYTES + expected_log_est >= actual_log_proto);

        let sample = MetricSample::new(
            DashboardMetric::ExportDropsTotal,
            1_700_000_000_000_000_000,
            5,
            BTreeMap::from([
                ("destination_id".to_owned(), "grpc-est".to_owned()),
                ("protocol".to_owned(), "otlp_grpc".to_owned()),
            ]),
        )?
        .with_start_timestamp(1_699_999_000_000_000_000)?;
        let expected_metric_est = 96
            + DashboardMetric::ExportDropsTotal.metric_name().len()
            + DashboardMetric::ExportDropsTotal.unit().len()
            + (24 + "destination_id".len() + "grpc-est".len())
            + (24 + "protocol".len() + "otlp_grpc".len());
        assert_eq!(
            estimate_grpc_metric_sample_bytes(&sample),
            expected_metric_est
        );
        let actual_metric_proto =
            encode_metrics_grpc_frame(&dest, std::slice::from_ref(&sample))?.len() - 5;
        assert!(OTLP_GRPC_ENVELOPE_OVERHEAD_BYTES + expected_metric_est >= actual_metric_proto);

        let trace = TelemetryRecord::new(
            "evt-grpc-trace",
            RecordClass::OperationalTrace,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::Null,
            attrs,
            Some("0123456789abcdef0123456789abcdef".to_owned()),
            Some("0123456789abcdef".to_owned()),
            None,
        )?
        .with_trace_span_metadata("plan.apply", 1_700_000_000_001_000_000)?;
        let expected_trace_attrs = (24 + "munio.event_id".len() + "evt-grpc-trace".len())
            + (24 + "munio.record_class".len() + RecordClass::OperationalTrace.as_str().len())
            + (24 + "k_str".len() + "hello".len())
            + (24 + "k_int".len() + 10)
            + (24 + "k_bool".len() + 1);
        let expected_trace_est = 80 + "plan.apply".len() + expected_trace_attrs;
        assert_eq!(estimate_grpc_trace_record_bytes(&trace), expected_trace_est);
        let actual_trace_proto =
            encode_traces_grpc_frame(&dest, std::slice::from_ref(&trace))?.len() - 5;
        assert!(OTLP_GRPC_ENVELOPE_OVERHEAD_BYTES + expected_trace_est >= actual_trace_proto);
        Ok(())
    }
}

//! Exhaustive contract, boundary, OTLP `1.12.0`, Splunk HEC, cardinality, queue-isolation,
//! and OCSF `1.10.0` bridge tests for `munio-telemetry`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use munio_contracts::mcj1::{
    self, JsonValue, MCJ1_MAX_SAFE_INT, MCJ1_MAX_STRING_BYTES, MCJ1_MIN_SAFE_INT,
};
use munio_contracts::tenancy::TenantId;
use munio_evidence::OCSF_SCHEMA_VERSION;
use munio_evidence::verifier::{
    EvidenceError, EvidenceSignatureVerifier, SignatureContext, SignatureEnvelope,
    verify_evidence_authenticated,
};
use munio_telemetry::config::{
    DEFAULT_QUEUE_MAX_BYTES, DEFAULT_RETRY_BACKOFF_BASE_MILLIS, DEFAULT_SEND_TIMEOUT_MILLIS,
    DEFAULT_SPLUNK_HEC_MAX_REQUEST_BYTES, DestinationConfig, DestinationId, EndpointUrl,
    ExportProtocol, MAX_BATCH_SIZE, MAX_DESTINATION_ID_BYTES, MAX_DESTINATIONS,
    MAX_ENDPOINT_URL_BYTES, MAX_OPTION_TOKEN_BYTES, MAX_QUEUE_CAPACITY, MAX_QUEUE_MAX_BYTES,
    MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_MILLIS, MAX_SECRET_REF_BYTES, MAX_SEND_TIMEOUT_MILLIS,
    MAX_SPLUNK_HEC_MAX_REQUEST_BYTES, MAX_STRUCTURED_METADATA_KEYS, MIN_QUEUE_MAX_BYTES,
    MIN_RETRY_BACKOFF_BASE_MILLIS, MIN_SPLUNK_HEC_MAX_REQUEST_BYTES, OTLP_SPEC_VERSION,
    ProtocolOptions, SignalKind, TokenSecretRef,
};
use munio_telemetry::encode::{
    API_ACTIVITY_PROPOSED_OCSF_CLASS_UID, DEFAULT_TRACE_SPAN_NAME, EncodedPayload,
    GRAFANA_SCOPE_HEADER, OCSF_PROCESS_ACTIVITY_CLASS_UID, RETENTION_PROOF_ATTRIBUTE_KEY,
    RETENTION_PROOF_ATTRIBUTE_VALUE, TENANT_SCOPE_ATTRIBUTE_KEY, api_activity_ocsf_register_entry,
    encode_api_activity_native_record, encode_otlp_logs_batch, encode_otlp_metrics_batch,
    encode_otlp_traces_batch, encode_splunk_hec_batch, project_authenticated_evidence_record,
    project_process_observation_to_ocsf, telemetry_record_from_authenticated_evidence,
};
use munio_telemetry::error::TelemetryError;
use munio_telemetry::metrics::{
    ALLOWED_METRIC_LABEL_KEYS, DashboardMetric, FORBIDDEN_METRIC_LABEL_KEYS, MAX_LABEL_KEY_BYTES,
    MAX_LABEL_VALUE_BYTES, MAX_LABELS_PER_SAMPLE, MAX_SERIES_PER_METRIC, MetricCardinalityTracker,
    MetricKind, MetricSample, is_allowed_metric_label_key, is_forbidden_metric_label_key_exact,
    validate_metric_label_key,
};
use munio_telemetry::model::{
    ApiActivityAuditRecord, ApiActivityStatus, AttributeValue, MAX_ATTRIBUTE_KEY_BYTES,
    MAX_ATTRIBUTE_VALUE_BYTES, MAX_BODY_OTLP_DEPTH, MAX_BODY_OTLP_NODES,
    MAX_BODY_OTLP_STRING_BYTES, MAX_EVENT_ID_BYTES, MAX_GRPC_STATUS_CODE, MAX_HTTP_STATUS_CODE,
    MAX_OBSERVATION_FIELD_BYTES, MAX_RECORD_ATTRIBUTES, MAX_SPAN_NAME_BYTES, MIN_HTTP_STATUS_CODE,
    ProcessAction, ProcessActor, ProcessObservationRecord, RecordClass, SamplingDecision,
    TelemetryRecord, UNTRUSTED_TENANT_ATTRIBUTE_KEYS, evaluate_sampling,
    is_reserved_system_attribute_key, is_untrusted_tenant_attribute_key,
    measure_otlp_any_value_budget, sampling_decision_for_bucket,
};
use munio_telemetry::pipeline::{
    CancellationToken, DestinationHealth, EnqueueOutcome, ExportTransport,
    INVALID_ACK_COLLECTOR_WARNING, LocalEvidenceStorageQuota, LocalEvidenceWorkGate,
    MAX_COLLECTOR_WARNING_BYTES, SendContext, TelemetryPipeline, TransportAck, TransportError,
    UNPRINTABLE_COLLECTOR_WARNING_MARKER, ValidatedAck, validate_otlp_partial_success_accounting,
    validate_partial_reject_accounting,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TENANT_A: &str = "11111111-2222-4333-8444-555555555555";
const TENANT_B: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const TRACE_ID_1: &str = "0123456789abcdef0123456789abcdef";
const SPAN_ID_1: &str = "0123456789abcdef";
const DIG_A: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DIG_B: &str = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

fn tenant_a() -> Result<TenantId, Box<dyn std::error::Error>> {
    Ok(TenantId::parse(TENANT_A)?)
}

fn tenant_b() -> Result<TenantId, Box<dyn std::error::Error>> {
    Ok(TenantId::parse(TENANT_B)?)
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture helper forwarding DestinationConfig::new parameters"
)]
fn make_dest(
    id: &str,
    tenant: &TenantId,
    protocol: ExportProtocol,
    url: &str,
    secret: Option<&str>,
    queue_cap: usize,
    batch_size: usize,
    max_retries: u8,
    sampling: u16,
    options: ProtocolOptions,
) -> Result<DestinationConfig, TelemetryError> {
    let token_ref = match secret {
        Some(raw) => Some(TokenSecretRef::parse(raw)?),
        None => None,
    };
    DestinationConfig::new(
        DestinationId::parse(id)?,
        tenant.clone(),
        protocol,
        url,
        token_ref,
        queue_cap,
        batch_size,
        max_retries,
        sampling,
        options,
    )
}

fn make_log(id: &str, class: RecordClass) -> Result<TelemetryRecord, TelemetryError> {
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "service.component".to_owned(),
        AttributeValue::String("planner".to_owned()),
    );
    attrs.insert("attempt".to_owned(), AttributeValue::Int(2));
    attrs.insert("enforced".to_owned(), AttributeValue::Bool(true));
    TelemetryRecord::new(
        id,
        class,
        1_700_000_005_000_000_000,
        9,
        "INFO",
        JsonValue::String(format!("message-{id}")),
        attrs,
        None,
        None,
        None,
    )
}

fn make_actor() -> Result<ProcessActor, TelemetryError> {
    ProcessActor::new(
        Some("root".to_owned()),
        Some("0".to_owned()),
        Some(1),
        Some("systemd".to_owned()),
    )
}

fn make_trace(id: &str, trace_id: &str, span_id: &str) -> Result<TelemetryRecord, TelemetryError> {
    TelemetryRecord::new(
        id,
        RecordClass::OperationalTrace,
        1_700_000_010_000_000_000,
        5,
        "DEBUG",
        JsonValue::String("span".to_owned()),
        BTreeMap::new(),
        Some(trace_id.to_owned()),
        Some(span_id.to_owned()),
        None,
    )
}

struct AcceptAllVerifier;

impl EvidenceSignatureVerifier for AcceptAllVerifier {
    fn verify_signature(
        &self,
        context: SignatureContext,
        signing_payload: &[u8],
        signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError> {
        if signing_payload.is_empty() || signature.digest.is_empty() {
            return Err(EvidenceError::SignatureVerificationFailed { context });
        }
        Ok(())
    }
}

struct ScriptedState {
    outcomes: BTreeMap<String, Vec<Result<TransportAck, TransportError>>>,
    sent: Vec<(String, EncodedPayload)>,
}

struct ScriptedTransport {
    state: Mutex<ScriptedState>,
}

impl ScriptedTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ScriptedState {
                outcomes: BTreeMap::new(),
                sent: Vec::new(),
            }),
        })
    }

    fn push(&self, dest_id: &str, outcome: Result<TransportAck, TransportError>) {
        if let Ok(mut guard) = self.state.lock() {
            guard
                .outcomes
                .entry(dest_id.to_owned())
                .or_default()
                .push(outcome);
        }
    }

    fn sent_snapshot(&self) -> Vec<(String, EncodedPayload)> {
        self.state
            .lock()
            .map(|guard| guard.sent.clone())
            .unwrap_or_default()
    }
}

impl ExportTransport for ScriptedTransport {
    fn send(
        &self,
        destination: &DestinationConfig,
        payload: &EncodedPayload,
        _context: &SendContext,
    ) -> Result<TransportAck, TransportError> {
        let Ok(mut guard) = self.state.lock() else {
            return Err(TransportError::Transient {
                code: "mutex_poisoned".to_owned(),
            });
        };
        guard
            .sent
            .push((destination.id().as_str().to_owned(), payload.clone()));
        if let Some(queue) = guard.outcomes.get_mut(destination.id().as_str())
            && !queue.is_empty()
        {
            return queue.remove(0);
        }
        Ok(TransportAck::FullAck {
            accepted_count: payload.item_count(),
        })
    }
}

#[test]
fn error_display_covers_all_variants() -> TestResult {
    let errors = [
        (
            TelemetryError::InvalidDestinationId,
            "destination identifier",
        ),
        (
            TelemetryError::DuplicateDestinationId {
                destination_id: "d1".to_owned(),
            },
            "d1",
        ),
        (TelemetryError::TooManyDestinations { max: 32 }, "32"),
        (
            TelemetryError::InvalidEndpointUrl { reason: "bad host" },
            "bad host",
        ),
        (TelemetryError::InsecureEndpointScheme, "https://"),
        (TelemetryError::EndpointContainsCredentials, "credentials"),
        (TelemetryError::EndpointContainsQueryOrFragment, "query"),
        (
            TelemetryError::EndpointPathMismatch {
                expected_suffixes: &["/otlp/v1/logs"],
            },
            "/otlp/v1/logs",
        ),
        (
            TelemetryError::EndpointPathMismatch {
                expected_suffixes: &["/v1/traces", "/otlp/v1/traces"],
            },
            "/v1/traces, /otlp/v1/traces",
        ),
        (
            TelemetryError::MissingTokenSecretRef,
            "token secret reference",
        ),
        (
            TelemetryError::InvalidTokenSecretRef {
                reason: "bad scheme",
            },
            "bad scheme",
        ),
        (
            TelemetryError::InvalidQueueCapacity { max: 65_536 },
            "65536",
        ),
        (TelemetryError::InvalidBatchSize { max: 16 }, "16"),
        (TelemetryError::InvalidRetryLimit { max: 16 }, "16"),
        (
            TelemetryError::InvalidSamplingRate { permille: 1001 },
            "1001",
        ),
        (
            TelemetryError::ProtocolOptionMismatch { option: "splunk" },
            "splunk",
        ),
        (
            TelemetryError::InvalidStructuredMetadataKey { reason: "bad key" },
            "bad key",
        ),
        (
            TelemetryError::UntrustedTenantOverrideAttribute {
                key: "tenant_id".to_owned(),
            },
            "tenant_id",
        ),
        (
            TelemetryError::ProtectedRecordNotAdmitted {
                record_class: "audit",
                rejected_destinations: 1,
            },
            "not admitted by any of 1 matching destination",
        ),
        (
            TelemetryError::InvalidField {
                field: "pid",
                reason: "zero",
            },
            "pid",
        ),
        (TelemetryError::TooManyAttributes { max: 64 }, "64"),
        (
            TelemetryError::IncompatibleProtocol {
                protocol: "splunk_hec",
                expected: "otlp_logs",
            },
            "splunk_hec",
        ),
        (
            TelemetryError::ForbiddenMetricLabelKey {
                key: "device_id".to_owned(),
            },
            "device_id",
        ),
        (
            TelemetryError::UnlistedMetricLabelKey {
                key: "custom".to_owned(),
            },
            "custom",
        ),
        (TelemetryError::TooManyMetricLabels { max: 8 }, "8"),
        (
            TelemetryError::MetricCardinalityLimitExceeded {
                metric: "munio.plan.latency_ms",
                max_series: 2,
            },
            "munio.plan.latency_ms",
        ),
        (
            TelemetryError::OcsfBudgetExceeded {
                required_nodes: 10,
                required_string_bytes: 200,
            },
            "200",
        ),
        (
            TelemetryError::PayloadEncodingFailed { reason: "overflow" },
            "overflow",
        ),
        (
            TelemetryError::UnknownDestination {
                destination_id: "missing".to_owned(),
            },
            "missing",
        ),
        (
            TelemetryError::InvalidTransportAck { reason: "mismatch" },
            "mismatch",
        ),
        (
            TelemetryError::LocalEvidenceStorageExhausted {
                used_bytes: 100,
                capacity_bytes: 100,
            },
            "100/100",
        ),
        (
            TelemetryError::EvidenceTenantMismatch {
                reason: "tenant mismatch",
            },
            "tenant mismatch",
        ),
        (
            TelemetryError::NoRoutableDestination {
                record_class: "audit",
                signal: "logs",
            },
            "audit",
        ),
    ];

    for (err, expected_substr) in errors {
        let rendered = err.to_string();
        assert!(
            rendered.contains(expected_substr),
            "display `{rendered}` missing `{expected_substr}`"
        );
    }

    // Control characters and Unicode bidi overrides in caller-supplied strings must be escaped.
    let bidi_rlo = char::from_u32(0x202E).unwrap_or('?');
    let hostile = format!("bad\r\nforged\x1b[31m{bidi_rlo}rtl");
    for err in [
        TelemetryError::DuplicateDestinationId {
            destination_id: hostile.clone(),
        },
        TelemetryError::UnknownDestination {
            destination_id: hostile.clone(),
        },
        TelemetryError::UntrustedTenantOverrideAttribute {
            key: hostile.clone(),
        },
        TelemetryError::ForbiddenMetricLabelKey {
            key: hostile.clone(),
        },
        TelemetryError::UnlistedMetricLabelKey { key: hostile },
    ] {
        let rendered = err.to_string();
        assert!(!rendered.contains('\n'), "unescaped LF in `{rendered}`");
        assert!(!rendered.contains('\r'), "unescaped CR in `{rendered}`");
        assert!(!rendered.contains('\x1b'), "unescaped ESC in `{rendered}`");
        assert!(
            !rendered.contains(bidi_rlo),
            "unescaped bidi override in `{rendered}`"
        );
        assert!(rendered.contains("\\r\\n"));
    }
    Ok(())
}

#[test]
fn protocol_matrix_and_signal_contracts_are_exact() {
    assert_eq!(OTLP_SPEC_VERSION, "1.12.0");
    assert_eq!(SignalKind::Logs.as_str(), "logs");
    assert_eq!(SignalKind::Metrics.as_str(), "metrics");
    assert_eq!(SignalKind::Traces.as_str(), "traces");

    type ProtocolCase<'a> = (
        ExportProtocol,
        &'a str,
        bool,
        bool,
        bool,
        bool,
        (bool, bool, bool),
        &'a [&'a str],
    );
    let cases: &[ProtocolCase<'_>] = &[
        (
            ExportProtocol::OtlpGrpc,
            "otlp_grpc",
            true,
            false,
            false,
            false,
            (true, true, true),
            &[],
        ),
        (
            ExportProtocol::OtlpHttp,
            "otlp_http",
            true,
            false,
            false,
            false,
            (true, true, true),
            &[],
        ),
        (
            ExportProtocol::GrafanaLokiOtlp,
            "grafana_loki_otlp",
            true,
            false,
            false,
            true,
            (true, false, false),
            &["/otlp/v1/logs"],
        ),
        (
            ExportProtocol::GrafanaMimirOtlp,
            "grafana_mimir_otlp",
            true,
            false,
            false,
            true,
            (false, true, false),
            &["/otlp/v1/metrics"],
        ),
        (
            ExportProtocol::GrafanaTempoOtlp,
            "grafana_tempo_otlp",
            true,
            false,
            false,
            true,
            (false, false, true),
            &["/v1/traces", "/otlp/v1/traces"],
        ),
        (
            ExportProtocol::SplunkHec,
            "splunk_hec",
            false,
            true,
            true,
            false,
            (true, false, false),
            &["/services/collector/event"],
        ),
    ];

    for &(proto, name, is_otlp, is_hec, needs_tok, grafana_hdr, (l, m, t), suffixes) in cases {
        assert_eq!(proto.as_str(), name);
        assert_eq!(proto.is_otlp(), is_otlp);
        assert_eq!(proto.is_splunk_hec(), is_hec);
        assert_eq!(proto.requires_token_secret_ref(), needs_tok);
        assert_eq!(proto.uses_grafana_scope_header(), grafana_hdr);
        assert_eq!(proto.supports_signal(SignalKind::Logs), l);
        assert_eq!(proto.supports_signal(SignalKind::Metrics), m);
        assert_eq!(proto.supports_signal(SignalKind::Traces), t);
        assert_eq!(proto.required_path_suffixes(), suffixes);
    }
}

#[test]
fn destination_id_secret_ref_and_endpoint_validation_boundaries() -> TestResult {
    // DestinationId
    let id_max = "a".repeat(MAX_DESTINATION_ID_BYTES);
    let parsed_id = DestinationId::parse(&id_max)?;
    assert_eq!(parsed_id.as_str(), id_max);
    assert_eq!(parsed_id.to_string(), id_max);
    assert_eq!(DestinationId::parse("0-valid._id")?.as_str(), "0-valid._id");
    for bad in [
        "",
        &"a".repeat(MAX_DESTINATION_ID_BYTES + 1),
        "Upper",
        "-leading-dash",
        ".leading-dot",
        "_leading-under",
        "bad/slash",
        "bad space",
    ] {
        assert_eq!(
            DestinationId::parse(bad),
            Err(TelemetryError::InvalidDestinationId),
            "expected invalid destination id for `{bad}`"
        );
    }

    // TokenSecretRef
    for valid in [
        "secretref://telemetry/splunk-prod",
        "openbao://kv/data/munio/hec-token",
        "kms://vault-1/key.2_a-b",
    ] {
        let tok = TokenSecretRef::parse(valid)?;
        assert_eq!(tok.as_str(), valid);
        assert_eq!(tok.to_string(), valid);
        assert_eq!(format!("{tok:?}"), "TokenSecretRef([REDACTED])");
        assert!(!format!("{tok:?}").contains(valid));
    }
    let max_ref = format!(
        "secretref://m/{}",
        "a".repeat(MAX_SECRET_REF_BYTES - "secretref://m/".len())
    );
    assert_eq!(TokenSecretRef::parse(&max_ref)?.as_str(), max_ref);
    let over_ref = format!("{max_ref}b");
    // Assemble synthetic inline-token test inputs dynamically so static credential scanners do
    // not flag literal token patterns while exercising the exact forbidden-prefix grammar.
    let synthetic_token_refs: Vec<String> = [
        ("secretref://mount/", "ghp", "_1234567890abcdef"),
        ("secretref://mount/", "gho", "_1234567890abcdef"),
        ("secretref://mount/", "ghu", "_1234567890abcdef"),
        ("secretref://mount/", "ghs", "_1234567890abcdef"),
        ("secretref://mount/", "ghr", "_1234567890abcdef"),
        ("secretref://mount/", "github_pat", "_1234567890abcdef"),
        ("openbao://kv/", "glpat", "-1234567890abcdef"),
        ("openbao://kv/", "xoxb", "-1234567890abcdef"),
        ("openbao://kv/", "xoxp", "-1234567890abcdef"),
        ("kms://vault/", "AKIA", "IOSFODNN7EXAMPLE"),
        ("kms://vault/", "ASIA", "IOSFODNN7EXAMPLE"),
        ("secretref://mount/", "eyJ", "hbGciOiJIUzI1NiJ9.payload.sig"),
    ]
    .into_iter()
    .map(|(scheme, prefix, suffix)| format!("{scheme}{prefix}{suffix}"))
    .collect();

    for (case_idx, invalid_ref) in [
        "",
        over_ref.as_str(),
        "Splunk 12345678-aaaa-bbbb-cccc-1234567890ab",
        "https://vault.example/secret",
        "secretref://",
        "secretref:///leading",
        "secretref://mount/trailing/",
        "secretref://mount/sub:colon",
        "secretref://mount//double",
        "secretref://mount/./dot",
        "secretref://mount/../escape",
        "secretref://only-one-segment",
        "secretref://mount/bad?query",
        "secretref://mount/bad#frag",
        "secretref://mount/user@host",
        "secretref://mount/back\\slash",
        "secretref://mount/bad$char",
        "secretref://mount/has space",
    ]
    .into_iter()
    .chain(synthetic_token_refs.iter().map(String::as_str))
    .enumerate()
    {
        assert!(
            matches!(
                TokenSecretRef::parse(invalid_ref),
                Err(TelemetryError::InvalidTokenSecretRef { .. })
            ),
            "expected InvalidTokenSecretRef for case #{case_idx}"
        );
    }

    // EndpointUrl
    let ep_grpc =
        EndpointUrl::parse_for_protocol("https://otel.example.net:4317", ExportProtocol::OtlpGrpc)?;
    assert_eq!(ep_grpc.as_str(), "https://otel.example.net:4317");
    assert_eq!(ep_grpc.to_string(), "https://otel.example.net:4317");
    assert!(
        EndpointUrl::parse_for_protocol(
            "https://[2001:db8::1]:4318/v1/logs",
            ExportProtocol::OtlpHttp,
        )
        .is_ok()
    );
    assert!(
        EndpointUrl::parse_for_protocol(
            "https://[::ffff:192.0.2.1]/otlp/v1/logs",
            ExportProtocol::GrafanaLokiOtlp,
        )
        .is_ok()
    );
    let max_url = format!(
        "https://a.example/{}",
        "x".repeat(MAX_ENDPOINT_URL_BYTES - "https://a.example/".len())
    );
    assert!(EndpointUrl::parse_for_protocol(&max_url, ExportProtocol::OtlpHttp).is_ok());
    let over_url = format!("{max_url}y");
    assert!(matches!(
        EndpointUrl::parse_for_protocol(&over_url, ExportProtocol::OtlpHttp),
        Err(TelemetryError::InvalidEndpointUrl { .. })
    ));
    assert!(matches!(
        EndpointUrl::parse_for_protocol("", ExportProtocol::OtlpHttp),
        Err(TelemetryError::InvalidEndpointUrl { .. })
    ));
    assert!(matches!(
        EndpointUrl::parse_for_protocol("https://bad host/v1", ExportProtocol::OtlpHttp),
        Err(TelemetryError::InvalidEndpointUrl { .. })
    ));
    assert_eq!(
        EndpointUrl::parse_for_protocol("http://otel.example.net:4318", ExportProtocol::OtlpHttp),
        Err(TelemetryError::InsecureEndpointScheme)
    );
    let userinfo_url = [
        "https://",
        "alice",
        ":",
        "sample",
        "@otel.example.net/v1/logs",
    ]
    .concat();
    assert_eq!(
        EndpointUrl::parse_for_protocol(&userinfo_url, ExportProtocol::OtlpHttp),
        Err(TelemetryError::EndpointContainsCredentials)
    );
    let query_url = ["https://otel.example.net/v1/logs?", "param", "=value"].concat();
    for query_or_frag in [query_url.as_str(), "https://otel.example.net/v1/logs#frag"] {
        assert_eq!(
            EndpointUrl::parse_for_protocol(query_or_frag, ExportProtocol::OtlpHttp),
            Err(TelemetryError::EndpointContainsQueryOrFragment)
        );
    }
    // RFC 1123 boundary checks: 63-byte label and 253-byte hostname succeed; 64-byte label,
    // leading/trailing hyphens, 254-byte hostname, and percent-encoded paths fail closed.
    let label63 = "a".repeat(63);
    let label64 = "a".repeat(64);
    assert!(
        EndpointUrl::parse_for_protocol(
            &format!("https://{label63}.example/v1/logs"),
            ExportProtocol::OtlpHttp,
        )
        .is_ok()
    );
    let host253 = format!("{}.{}.{}.{}", label63, label63, label63, "b".repeat(61));
    assert_eq!(host253.len(), 253);
    assert!(
        EndpointUrl::parse_for_protocol(
            &format!("https://{host253}/v1/logs"),
            ExportProtocol::OtlpHttp,
        )
        .is_ok()
    );
    let host254 = format!("{}.{}.{}.{}", label63, label63, label63, "b".repeat(62));
    assert_eq!(host254.len(), 254);
    for bad_authority_or_path in [
        "https:///v1/logs",
        "https://[2001:db8::1/v1/logs",
        "https://[]/v1/logs",
        "https://[gggg]/v1/logs",
        "https://[2001:db8::1]extra/v1/logs",
        "https://[2001:db8::1]:0/v1/logs",
        "https://[2001:db8::1]:abc/v1/logs",
        "https://[2001:db8::1]:99999/v1/logs",
        "https://.leading.example/v1/logs",
        "https://trailing.example./v1/logs",
        "https://double..dot.example/v1/logs",
        "https://-leading-dash.example/v1/logs",
        "https://trailing-dash-.example/v1/logs",
        "https://bad_host.example/v1/logs",
        "https://host.example:/v1/logs",
        "https://host.example:0/v1/logs",
        "https://host.example:+443/v1/logs",
        "https://host.example:70000/v1/logs",
        "https://host.example:notnum/v1/logs",
        "https://host.example/a\\b",
        "https://host.example/a//b",
        "https://host.example/a/./b",
        "https://host.example/a/../b",
        "https://host.example/v1/%2e%2e/logs",
        "https://host.example/v1/logs%20space",
        &format!("https://{label64}.example/v1/logs"),
        &format!("https://{host254}/v1/logs"),
    ] {
        assert!(
            matches!(
                EndpointUrl::parse_for_protocol(bad_authority_or_path, ExportProtocol::OtlpHttp),
                Err(TelemetryError::InvalidEndpointUrl { .. })
            ),
            "expected InvalidEndpointUrl for `{bad_authority_or_path}`"
        );
    }
    assert_eq!(
        EndpointUrl::parse_for_protocol(
            "https://loki.example.net/wrong",
            ExportProtocol::GrafanaLokiOtlp,
        ),
        Err(TelemetryError::EndpointPathMismatch {
            expected_suffixes: &["/otlp/v1/logs"],
        })
    );
    assert_eq!(
        EndpointUrl::parse_for_protocol(
            "https://splunk.example.net/otlp/v1/logs",
            ExportProtocol::SplunkHec,
        ),
        Err(TelemetryError::EndpointPathMismatch {
            expected_suffixes: &["/services/collector/event"],
        })
    );
    Ok(())
}

#[test]
fn destination_config_bounds_and_protocol_options_fail_closed() -> TestResult {
    let t = tenant_a()?;
    // Splunk HEC requires TokenSecretRef
    assert_eq!(
        make_dest(
            "splunk-no-tok",
            &t,
            ExportProtocol::SplunkHec,
            "https://splunk.example.net:8088/services/collector/event",
            None,
            16,
            4,
            2,
            0,
            ProtocolOptions::default(),
        ),
        Err(TelemetryError::MissingTokenSecretRef)
    );

    // Queue / batch / retry / sampling bounds
    assert_eq!(
        make_dest(
            "q0",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            0,
            1,
            0,
            0,
            ProtocolOptions::default(),
        ),
        Err(TelemetryError::InvalidQueueCapacity {
            max: MAX_QUEUE_CAPACITY
        })
    );
    assert_eq!(
        make_dest(
            "q-over",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            MAX_QUEUE_CAPACITY + 1,
            1,
            0,
            0,
            ProtocolOptions::default(),
        ),
        Err(TelemetryError::InvalidQueueCapacity {
            max: MAX_QUEUE_CAPACITY
        })
    );
    assert_eq!(
        make_dest(
            "b0",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            16,
            0,
            0,
            0,
            ProtocolOptions::default(),
        ),
        Err(TelemetryError::InvalidBatchSize { max: 16 })
    );
    assert_eq!(
        make_dest(
            "b-over-queue",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            8,
            9,
            0,
            0,
            ProtocolOptions::default(),
        ),
        Err(TelemetryError::InvalidBatchSize { max: 8 })
    );
    assert_eq!(
        make_dest(
            "b-over-max",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            MAX_QUEUE_CAPACITY,
            MAX_BATCH_SIZE + 1,
            0,
            0,
            ProtocolOptions::default(),
        ),
        Err(TelemetryError::InvalidBatchSize {
            max: MAX_BATCH_SIZE
        })
    );
    assert_eq!(
        make_dest(
            "r-over",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            16,
            4,
            MAX_RETRY_ATTEMPTS + 1,
            0,
            ProtocolOptions::default(),
        ),
        Err(TelemetryError::InvalidRetryLimit {
            max: MAX_RETRY_ATTEMPTS
        })
    );
    assert_eq!(
        make_dest(
            "s-over",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            16,
            4,
            MAX_RETRY_ATTEMPTS,
            1_001,
            ProtocolOptions::default(),
        ),
        Err(TelemetryError::InvalidSamplingRate { permille: 1_001 })
    );

    // Exact upper boundaries succeed
    let exact_max = make_dest(
        "exact-max",
        &t,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        Some("openbao://kv/munio/otel"),
        MAX_QUEUE_CAPACITY,
        MAX_BATCH_SIZE,
        MAX_RETRY_ATTEMPTS,
        1_000,
        ProtocolOptions::default(),
    )?;
    assert_eq!(exact_max.id().as_str(), "exact-max");
    assert_eq!(exact_max.tenant_id(), &t);
    assert_eq!(exact_max.protocol(), ExportProtocol::OtlpHttp);
    assert_eq!(
        exact_max.endpoint().as_str(),
        "https://otel.example.net/v1/logs"
    );
    assert_eq!(
        exact_max.token_secret_ref().map(TokenSecretRef::as_str),
        Some("openbao://kv/munio/otel")
    );
    assert_eq!(exact_max.queue_capacity(), MAX_QUEUE_CAPACITY);
    assert_eq!(exact_max.queue_max_bytes(), DEFAULT_QUEUE_MAX_BYTES);
    assert_eq!(exact_max.max_batch_size(), MAX_BATCH_SIZE);
    assert_eq!(exact_max.max_retries(), MAX_RETRY_ATTEMPTS);
    assert_eq!(exact_max.send_timeout_millis(), DEFAULT_SEND_TIMEOUT_MILLIS);
    assert_eq!(
        exact_max.send_timeout(),
        Duration::from_millis(DEFAULT_SEND_TIMEOUT_MILLIS)
    );
    assert_eq!(
        exact_max.retry_backoff_base_millis(),
        DEFAULT_RETRY_BACKOFF_BASE_MILLIS
    );
    assert_eq!(
        exact_max.retry_backoff_base(),
        Duration::from_millis(DEFAULT_RETRY_BACKOFF_BASE_MILLIS)
    );
    assert_eq!(exact_max.trace_sampling_permille(), 1_000);
    assert!(exact_max.loki_structured_metadata_keys().is_empty());
    assert_eq!(exact_max.splunk_index(), None);
    assert_eq!(exact_max.splunk_sourcetype(), None);

    // Queue byte budget, send timeout, and retry backoff base builder boundaries
    let tuned = exact_max
        .clone()
        .with_queue_max_bytes(MIN_QUEUE_MAX_BYTES)?
        .with_send_timeout_millis(1)?
        .with_retry_backoff_base_millis(MIN_RETRY_BACKOFF_BASE_MILLIS)?;
    assert_eq!(tuned.queue_max_bytes(), MIN_QUEUE_MAX_BYTES);
    assert_eq!(tuned.send_timeout_millis(), 1);
    assert_eq!(
        tuned.retry_backoff_base_millis(),
        MIN_RETRY_BACKOFF_BASE_MILLIS
    );
    let tuned_max = exact_max
        .clone()
        .with_queue_max_bytes(MAX_QUEUE_MAX_BYTES)?
        .with_send_timeout_millis(MAX_SEND_TIMEOUT_MILLIS)?
        .with_retry_backoff_base_millis(MAX_RETRY_BACKOFF_MILLIS)?;
    assert_eq!(tuned_max.queue_max_bytes(), MAX_QUEUE_MAX_BYTES);
    assert_eq!(tuned_max.send_timeout_millis(), MAX_SEND_TIMEOUT_MILLIS);
    assert_eq!(
        tuned_max.retry_backoff_base_millis(),
        MAX_RETRY_BACKOFF_MILLIS
    );
    assert!(
        exact_max
            .clone()
            .with_queue_max_bytes(MIN_QUEUE_MAX_BYTES - 1)
            .is_err()
    );
    assert!(
        exact_max
            .clone()
            .with_queue_max_bytes(MAX_QUEUE_MAX_BYTES + 1)
            .is_err()
    );
    assert!(exact_max.clone().with_send_timeout_millis(0).is_err());
    assert!(
        exact_max
            .clone()
            .with_send_timeout_millis(MAX_SEND_TIMEOUT_MILLIS + 1)
            .is_err()
    );
    assert!(exact_max.clone().with_retry_backoff_base_millis(0).is_err());
    assert!(
        exact_max
            .with_retry_backoff_base_millis(MAX_RETRY_BACKOFF_MILLIS + 1)
            .is_err()
    );

    // Protocol options mismatches & validation
    let mut loki_opts = ProtocolOptions::default();
    loki_opts
        .loki_structured_metadata_keys
        .insert("service.component".to_owned());
    assert_eq!(
        make_dest(
            "loki-on-otlp",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            8,
            4,
            1,
            0,
            loki_opts.clone(),
        ),
        Err(TelemetryError::ProtocolOptionMismatch {
            option: "loki_structured_metadata_keys"
        })
    );

    let mut too_many_loki = ProtocolOptions::default();
    for i in 0..=MAX_STRUCTURED_METADATA_KEYS {
        too_many_loki
            .loki_structured_metadata_keys
            .insert(format!("k{i}"));
    }
    assert!(matches!(
        make_dest(
            "loki-many",
            &t,
            ExportProtocol::GrafanaLokiOtlp,
            "https://loki.example.net/otlp/v1/logs",
            None,
            8,
            4,
            1,
            0,
            too_many_loki,
        ),
        Err(TelemetryError::InvalidStructuredMetadataKey { .. })
    ));

    for bad_loki_key in ["", &"k".repeat(MAX_OPTION_TOKEN_BYTES + 1), "BadUpper"] {
        let mut opts = ProtocolOptions::default();
        opts.loki_structured_metadata_keys
            .insert(bad_loki_key.to_owned());
        assert!(matches!(
            make_dest(
                "loki-bad-key",
                &t,
                ExportProtocol::GrafanaLokiOtlp,
                "https://loki.example.net/otlp/v1/logs",
                None,
                8,
                4,
                1,
                0,
                opts,
            ),
            Err(TelemetryError::InvalidStructuredMetadataKey { .. })
        ));
    }

    let mut loki_tenant_override = ProtocolOptions::default();
    loki_tenant_override
        .loki_structured_metadata_keys
        .insert("tenant_id".to_owned());
    assert_eq!(
        make_dest(
            "loki-tenant-spoof",
            &t,
            ExportProtocol::GrafanaLokiOtlp,
            "https://loki.example.net/otlp/v1/logs",
            None,
            8,
            4,
            1,
            0,
            loki_tenant_override,
        ),
        Err(TelemetryError::UntrustedTenantOverrideAttribute {
            key: "tenant_id".to_owned()
        })
    );

    // Reserved system attributes (including loki.structured_metadata) rejected in Loki options
    for reserved_key in [
        "loki.structured_metadata",
        "munio.event_id",
        "munio.retention_proof",
    ] {
        let mut reserved_opts = ProtocolOptions::default();
        reserved_opts
            .loki_structured_metadata_keys
            .insert(reserved_key.to_owned());
        assert!(matches!(
            make_dest(
                "loki-reserved-key",
                &t,
                ExportProtocol::GrafanaLokiOtlp,
                "https://loki.example.net/otlp/v1/logs",
                None,
                8,
                4,
                1,
                0,
                reserved_opts,
            ),
            Err(TelemetryError::InvalidStructuredMetadataKey { .. })
        ));
    }

    let splunk_opts_index = ProtocolOptions {
        splunk_index: Some("sec_audit".to_owned()),
        splunk_sourcetype: None,
        ..ProtocolOptions::default()
    };
    assert_eq!(
        make_dest(
            "splunk-on-otlp",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            8,
            4,
            1,
            0,
            splunk_opts_index,
        ),
        Err(TelemetryError::ProtocolOptionMismatch {
            option: "splunk_index/splunk_sourcetype"
        })
    );
    let splunk_opts_st_only = ProtocolOptions {
        splunk_index: None,
        splunk_sourcetype: Some("munio:audit".to_owned()),
        ..ProtocolOptions::default()
    };
    assert_eq!(
        make_dest(
            "splunk-st-on-otlp",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            8,
            4,
            1,
            0,
            splunk_opts_st_only,
        ),
        Err(TelemetryError::ProtocolOptionMismatch {
            option: "splunk_index/splunk_sourcetype"
        })
    );

    for bad_token in ["", &"s".repeat(MAX_OPTION_TOKEN_BYTES + 1), "UPPER"] {
        assert!(matches!(
            make_dest(
                "splunk-bad-idx",
                &t,
                ExportProtocol::SplunkHec,
                "https://splunk.example.net/services/collector/event",
                Some("secretref://kv/hec"),
                8,
                4,
                1,
                0,
                ProtocolOptions {
                    splunk_index: Some(bad_token.to_owned()),
                    ..ProtocolOptions::default()
                },
            ),
            Err(TelemetryError::InvalidField {
                field: "splunk_index",
                ..
            })
        ));
        assert!(matches!(
            make_dest(
                "splunk-bad-st",
                &t,
                ExportProtocol::SplunkHec,
                "https://splunk.example.net/services/collector/event",
                Some("secretref://kv/hec"),
                8,
                4,
                1,
                0,
                ProtocolOptions {
                    splunk_sourcetype: Some(bad_token.to_owned()),
                    ..ProtocolOptions::default()
                },
            ),
            Err(TelemetryError::InvalidField {
                field: "splunk_sourcetype",
                ..
            })
        ));
    }

    let max_opt = "a".repeat(MAX_OPTION_TOKEN_BYTES);
    let mut max_loki_opts = ProtocolOptions::default();
    for i in 0..MAX_STRUCTURED_METADATA_KEYS {
        max_loki_opts
            .loki_structured_metadata_keys
            .insert(format!("k_{i:02}"));
    }
    let loki_ok = make_dest(
        "loki-ok",
        &t,
        ExportProtocol::GrafanaLokiOtlp,
        "https://loki.example.net/otlp/v1/logs",
        None,
        8,
        4,
        1,
        0,
        max_loki_opts,
    )?;
    assert_eq!(
        loki_ok.loki_structured_metadata_keys().len(),
        MAX_STRUCTURED_METADATA_KEYS
    );
    let splunk_opts_max_bytes = ProtocolOptions {
        splunk_hec_max_request_bytes: Some(MIN_SPLUNK_HEC_MAX_REQUEST_BYTES),
        ..ProtocolOptions::default()
    };
    assert_eq!(
        make_dest(
            "splunk-max-on-otlp",
            &t,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            8,
            4,
            1,
            0,
            splunk_opts_max_bytes,
        ),
        Err(TelemetryError::ProtocolOptionMismatch {
            option: "splunk_hec_max_request_bytes"
        })
    );
    for bad_max_bytes in [
        MIN_SPLUNK_HEC_MAX_REQUEST_BYTES - 1,
        MAX_SPLUNK_HEC_MAX_REQUEST_BYTES + 1,
    ] {
        assert!(matches!(
            make_dest(
                "splunk-bad-max",
                &t,
                ExportProtocol::SplunkHec,
                "https://splunk.example.net/services/collector/event",
                Some("secretref://kv/hec"),
                8,
                4,
                1,
                0,
                ProtocolOptions {
                    splunk_hec_max_request_bytes: Some(bad_max_bytes),
                    ..ProtocolOptions::default()
                },
            ),
            Err(TelemetryError::InvalidField {
                field: "splunk_hec_max_request_bytes",
                ..
            })
        ));
    }

    let splunk_ok = make_dest(
        "splunk-ok",
        &t,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net/services/collector/event",
        Some("secretref://kv/hec"),
        8,
        4,
        1,
        0,
        ProtocolOptions {
            splunk_index: Some(max_opt.clone()),
            splunk_sourcetype: Some("munio:audit.v1".to_owned()),
            splunk_hec_max_request_bytes: Some(MAX_SPLUNK_HEC_MAX_REQUEST_BYTES),
            ..ProtocolOptions::default()
        },
    )?;
    assert_eq!(splunk_ok.splunk_index(), Some(max_opt.as_str()));
    assert_eq!(splunk_ok.splunk_sourcetype(), Some("munio:audit.v1"));
    assert_eq!(
        splunk_ok.splunk_hec_max_request_bytes(),
        MAX_SPLUNK_HEC_MAX_REQUEST_BYTES
    );
    let splunk_default_max = make_dest(
        "splunk-def-max",
        &t,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net/services/collector/event",
        Some("secretref://kv/hec"),
        8,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    assert_eq!(
        splunk_default_max.splunk_hec_max_request_bytes(),
        DEFAULT_SPLUNK_HEC_MAX_REQUEST_BYTES
    );
    let splunk_min_max = make_dest(
        "splunk-min-max",
        &t,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net/services/collector/event",
        Some("secretref://kv/hec"),
        8,
        4,
        1,
        0,
        ProtocolOptions {
            splunk_hec_max_request_bytes: Some(MIN_SPLUNK_HEC_MAX_REQUEST_BYTES),
            ..ProtocolOptions::default()
        },
    )?;
    assert_eq!(
        splunk_min_max.splunk_hec_max_request_bytes(),
        MIN_SPLUNK_HEC_MAX_REQUEST_BYTES
    );
    Ok(())
}

#[test]
fn model_sampling_untrusted_tenant_rejection_and_records() -> TestResult {
    // Untrusted tenant keys and separator-normalized aliases
    for key in UNTRUSTED_TENANT_ATTRIBUTE_KEYS {
        assert!(is_untrusted_tenant_attribute_key(key));
        assert!(is_untrusted_tenant_attribute_key(&key.to_ascii_uppercase()));
    }
    for alias_spoof in [
        "munio.tenant.override",
        "munio.tenant.id",
        "MUNIO_TENANT_EXTRA",
        "x-scope-org-custom",
        "x-scope-org-id",
        "x.scope.org.id",
        "X_SCOPE_ORG_ALT",
        "customer.id",
        "account-id",
        "org.id",
        "orgid",
        "custom.orgid",
        "scopeorg",
        "custom.scopeorg",
        "TENANT:ID",
        "organization_id",
        "organisation_id",
        "organizationid",
        "organisationid",
        "grafana_org",
        "grafana.org",
        "grafanaorg",
        "org.name",
        "service.organization",
        "service.organisation",
    ] {
        assert!(
            is_untrusted_tenant_attribute_key(alias_spoof),
            "expected untrusted tenant alias `{alias_spoof}` to be rejected"
        );
    }
    for allowed_key in [
        "service.component",
        "storage.origin",
        "forge.build",
        "reorganize.step",
    ] {
        assert!(
            !is_untrusted_tenant_attribute_key(allowed_key),
            "expected benign key `{allowed_key}` to be allowed"
        );
    }

    // All reserved system attribute keys are rejected case-insensitively on caller records
    for reserved in [
        "loki.structured_metadata",
        "munio.event_id",
        "munio.otlp_version",
        "munio.record_class",
        "munio.retention_proof",
        "munio.source_evidence_record_id",
    ] {
        assert!(is_reserved_system_attribute_key(reserved));
        assert!(is_reserved_system_attribute_key(
            &reserved.to_ascii_uppercase()
        ));
        assert!(matches!(
            TelemetryRecord::new(
                "evt-reserved",
                RecordClass::Audit,
                1,
                9,
                "INFO",
                JsonValue::Null,
                BTreeMap::from([(reserved.to_owned(), AttributeValue::String("x".to_owned()))]),
                None,
                None,
                None,
            ),
            Err(TelemetryError::InvalidField {
                field: "attributes",
                ..
            })
        ));
    }
    assert!(!is_reserved_system_attribute_key("service.component"));

    // RecordClass metadata
    let class_cases = [
        (RecordClass::Audit, "audit", true, SignalKind::Logs),
        (
            RecordClass::Authorization,
            "authorization",
            true,
            SignalKind::Logs,
        ),
        (
            RecordClass::ClinicalSafety,
            "clinical_safety",
            true,
            SignalKind::Logs,
        ),
        (
            RecordClass::SignedEvidence,
            "signed_evidence",
            true,
            SignalKind::Logs,
        ),
        (
            RecordClass::OperationalLog,
            "operational_log",
            false,
            SignalKind::Logs,
        ),
        (
            RecordClass::OperationalMetric,
            "operational_metric",
            false,
            SignalKind::Metrics,
        ),
        (
            RecordClass::OperationalTrace,
            "operational_trace",
            false,
            SignalKind::Traces,
        ),
    ];
    for (cls, label, protected, sig) in class_cases {
        assert_eq!(cls.as_str(), label);
        assert_eq!(cls.is_sampling_forbidden(), protected);
        assert_eq!(cls.is_protected(), protected);
        assert_eq!(cls.signal_kind(), sig);
    }

    // Sampling truth table & zero sampling of protected classes
    assert_eq!(
        sampling_decision_for_bucket(RecordClass::Audit, 0, 1_001),
        None
    );
    assert_eq!(
        sampling_decision_for_bucket(RecordClass::OperationalTrace, 1_000, 1_000),
        None
    );
    for protected in [
        RecordClass::Audit,
        RecordClass::Authorization,
        RecordClass::ClinicalSafety,
        RecordClass::SignedEvidence,
    ] {
        assert_eq!(
            sampling_decision_for_bucket(protected, 999, 0),
            Some(SamplingDecision::KeepProtected)
        );
        assert_eq!(
            evaluate_sampling(protected, "any-key", 0)?,
            SamplingDecision::KeepProtected
        );
        assert!(SamplingDecision::KeepProtected.is_kept());
    }
    assert_eq!(
        sampling_decision_for_bucket(RecordClass::OperationalLog, 999, 0),
        Some(SamplingDecision::KeepNonTrace)
    );
    assert_eq!(
        sampling_decision_for_bucket(RecordClass::OperationalMetric, 999, 0),
        Some(SamplingDecision::KeepNonTrace)
    );
    assert_eq!(
        evaluate_sampling(RecordClass::OperationalLog, "k", 0)?,
        SamplingDecision::KeepNonTrace
    );
    assert_eq!(
        sampling_decision_for_bucket(RecordClass::OperationalTrace, 499, 500),
        Some(SamplingDecision::KeepSampled)
    );
    assert_eq!(
        sampling_decision_for_bucket(RecordClass::OperationalTrace, 500, 500),
        Some(SamplingDecision::DropSampled)
    );
    assert!(SamplingDecision::KeepNonTrace.is_kept());
    assert!(SamplingDecision::KeepSampled.is_kept());
    assert!(!SamplingDecision::DropSampled.is_kept());
    assert_eq!(
        evaluate_sampling(RecordClass::OperationalTrace, "k", 1_001),
        Err(TelemetryError::InvalidSamplingRate { permille: 1_001 })
    );
    assert_eq!(
        evaluate_sampling(RecordClass::OperationalTrace, "trace-key", 0)?,
        SamplingDecision::DropSampled
    );
    assert_eq!(
        evaluate_sampling(RecordClass::OperationalTrace, "trace-key", 1_000)?,
        SamplingDecision::KeepSampled
    );
    // Deterministic 50% sampling across many keys yields both KeepSampled and DropSampled
    let mut kept = 0usize;
    let mut dropped = 0usize;
    for idx in 0..64 {
        let key = format!("trace-deterministic-{idx}");
        let d1 = evaluate_sampling(RecordClass::OperationalTrace, &key, 500)?;
        let d2 = evaluate_sampling(RecordClass::OperationalTrace, &key, 500)?;
        assert_eq!(d1, d2);
        match d1 {
            SamplingDecision::KeepSampled => kept += 1,
            SamplingDecision::DropSampled => dropped += 1,
            _ => return Err("unexpected sampling decision for OperationalTrace".into()),
        }
    }
    assert!(kept > 0 && dropped > 0);

    // TelemetryRecord validation boundaries
    let valid_rec = TelemetryRecord::new(
        "evt-01",
        RecordClass::SignedEvidence,
        1_700_000_000_000_000_000,
        24,
        "FATAL",
        JsonValue::Bool(true),
        BTreeMap::from([(
            "k_1".to_owned(),
            AttributeValue::String("a".repeat(MAX_ATTRIBUTE_VALUE_BYTES)),
        )]),
        Some(TRACE_ID_1.to_owned()),
        Some(SPAN_ID_1.to_owned()),
        Some("ev-src-1".to_owned()),
    )?;
    assert_eq!(valid_rec.event_id(), "evt-01");
    assert_eq!(valid_rec.record_class(), RecordClass::SignedEvidence);
    assert_eq!(valid_rec.timestamp_unix_nanos(), 1_700_000_000_000_000_000);
    assert_eq!(valid_rec.severity_number(), 24);
    assert_eq!(valid_rec.severity_text(), "FATAL");
    assert_eq!(valid_rec.body(), &JsonValue::Bool(true));
    assert_eq!(valid_rec.trace_id(), Some(TRACE_ID_1));
    assert_eq!(valid_rec.span_id(), Some(SPAN_ID_1));
    assert_eq!(valid_rec.source_evidence_record_id(), Some("ev-src-1"));

    // Rejections on TelemetryRecord
    assert!(matches!(
        TelemetryRecord::new(
            "",
            RecordClass::Audit,
            1,
            1,
            "TRACE",
            JsonValue::Null,
            BTreeMap::new(),
            None,
            None,
            None,
        ),
        Err(TelemetryError::InvalidField {
            field: "event_id",
            ..
        })
    ));
    assert!(matches!(
        TelemetryRecord::new(
            "a".repeat(MAX_EVENT_ID_BYTES + 1),
            RecordClass::Audit,
            1,
            1,
            "TRACE",
            JsonValue::Null,
            BTreeMap::new(),
            None,
            None,
            None,
        ),
        Err(TelemetryError::InvalidField {
            field: "event_id",
            ..
        })
    ));
    assert!(matches!(
        TelemetryRecord::new(
            "bad event",
            RecordClass::Audit,
            1,
            1,
            "TRACE",
            JsonValue::Null,
            BTreeMap::new(),
            None,
            None,
            None,
        ),
        Err(TelemetryError::InvalidField {
            field: "event_id",
            ..
        })
    ));
    assert!(matches!(
        TelemetryRecord::new(
            "e1",
            RecordClass::OperationalMetric,
            1,
            1,
            "INFO",
            JsonValue::Null,
            BTreeMap::new(),
            None,
            None,
            None,
        ),
        Err(TelemetryError::InvalidField {
            field: "record_class",
            ..
        })
    ));
    for bad_sev in [0u8, 25] {
        assert!(matches!(
            TelemetryRecord::new(
                "e1",
                RecordClass::Audit,
                1,
                bad_sev,
                "INFO",
                JsonValue::Null,
                BTreeMap::new(),
                None,
                None,
                None,
            ),
            Err(TelemetryError::InvalidField {
                field: "severity_number",
                ..
            })
        ));
    }
    for bad_sev_text in ["", &"I".repeat(33), "IN FO"] {
        assert!(matches!(
            TelemetryRecord::new(
                "e1",
                RecordClass::Audit,
                1,
                1,
                bad_sev_text,
                JsonValue::Null,
                BTreeMap::new(),
                None,
                None,
                None,
            ),
            Err(TelemetryError::InvalidField {
                field: "severity_text",
                ..
            })
        ));
    }
    let mut too_many_attrs = BTreeMap::new();
    for i in 0..=MAX_RECORD_ATTRIBUTES {
        too_many_attrs.insert(format!("k{i}"), AttributeValue::Int(i as i64));
    }
    assert_eq!(
        TelemetryRecord::new(
            "e1",
            RecordClass::Audit,
            1,
            9,
            "INFO",
            JsonValue::Null,
            too_many_attrs,
            None,
            None,
            None,
        ),
        Err(TelemetryError::TooManyAttributes {
            max: MAX_RECORD_ATTRIBUTES
        })
    );
    assert_eq!(
        TelemetryRecord::new(
            "e1",
            RecordClass::Audit,
            1,
            9,
            "INFO",
            JsonValue::Null,
            BTreeMap::from([(
                "X-Scope-OrgID".to_owned(),
                AttributeValue::String("spoof".to_owned()),
            )]),
            None,
            None,
            None,
        ),
        Err(TelemetryError::UntrustedTenantOverrideAttribute {
            key: "X-Scope-OrgID".to_owned()
        })
    );
    for (k, v) in [
        ("".to_owned(), AttributeValue::Bool(true)),
        (
            "a".repeat(MAX_ATTRIBUTE_KEY_BYTES + 1),
            AttributeValue::Bool(true),
        ),
        ("bad/key".to_owned(), AttributeValue::Bool(true)),
        (
            "ok".to_owned(),
            AttributeValue::String("x".repeat(MAX_ATTRIBUTE_VALUE_BYTES + 1)),
        ),
        (
            "ok".to_owned(),
            AttributeValue::String("line\nbreak".to_owned()),
        ),
    ] {
        assert!(matches!(
            TelemetryRecord::new(
                "e1",
                RecordClass::Audit,
                1,
                9,
                "INFO",
                JsonValue::Null,
                BTreeMap::from([(k, v)]),
                None,
                None,
                None,
            ),
            Err(TelemetryError::InvalidField {
                field: "attributes",
                ..
            })
        ));
    }
    // Trace/span ID validations
    for bad_tid in ["short", &"0".repeat(32), &"A".repeat(32)] {
        assert!(matches!(
            TelemetryRecord::new(
                "e1",
                RecordClass::Audit,
                1,
                9,
                "INFO",
                JsonValue::Null,
                BTreeMap::new(),
                Some(bad_tid.to_owned()),
                None,
                None,
            ),
            Err(TelemetryError::InvalidField {
                field: "trace_id",
                ..
            })
        ));
    }
    for bad_sid in ["short", &"0".repeat(16), &"F".repeat(16)] {
        assert!(matches!(
            TelemetryRecord::new(
                "e1",
                RecordClass::Audit,
                1,
                9,
                "INFO",
                JsonValue::Null,
                BTreeMap::new(),
                None,
                Some(bad_sid.to_owned()),
                None,
            ),
            Err(TelemetryError::InvalidField {
                field: "span_id",
                ..
            })
        ));
    }
    assert!(matches!(
        TelemetryRecord::new(
            "t1",
            RecordClass::OperationalTrace,
            1,
            9,
            "INFO",
            JsonValue::Null,
            BTreeMap::new(),
            Some(TRACE_ID_1.to_owned()),
            None,
            None,
        ),
        Err(TelemetryError::InvalidField {
            field: "trace_id",
            ..
        })
    ));
    assert!(matches!(
        TelemetryRecord::new(
            "t1",
            RecordClass::OperationalTrace,
            1,
            9,
            "INFO",
            JsonValue::Null,
            BTreeMap::new(),
            None,
            Some(SPAN_ID_1.to_owned()),
            None,
        ),
        Err(TelemetryError::InvalidField {
            field: "trace_id",
            ..
        })
    ));
    assert!(matches!(
        TelemetryRecord::new(
            "e1",
            RecordClass::Audit,
            1,
            9,
            "INFO",
            JsonValue::Null,
            BTreeMap::new(),
            None,
            None,
            Some("bad id".to_owned()),
        ),
        Err(TelemetryError::InvalidField {
            field: "source_evidence_record_id",
            ..
        })
    ));

    // ProcessActor & ProcessObservationRecord & ApiActivityAuditRecord validation
    assert!(ProcessActor::new(None, None, None, None).is_err());
    assert!(ProcessActor::new(Some("".to_owned()), None, None, None).is_err());
    assert!(ProcessActor::new(None, Some("bad\nuid".to_owned()), None, None).is_err());
    assert!(ProcessActor::new(None, None, Some(0), None).is_err());
    assert!(matches!(
        ProcessActor::new(None, None, None, Some("systemd".to_owned())),
        Err(TelemetryError::InvalidField {
            field: "actor.process_pid",
            ..
        })
    ));
    assert!(matches!(
        ProcessActor::new(
            Some("root".to_owned()),
            Some("0".to_owned()),
            None,
            Some("systemd".to_owned()),
        ),
        Err(TelemetryError::InvalidField {
            field: "actor.process_pid",
            ..
        })
    ));
    assert!(ProcessActor::new(None, None, Some(1), Some("".to_owned())).is_err());
    assert!(
        ProcessActor::new(
            None,
            None,
            Some(1),
            Some("x".repeat(MAX_OBSERVATION_FIELD_BYTES + 1))
        )
        .is_err()
    );
    let actor = make_actor()?;
    assert_eq!(actor.user_name(), Some("root"));
    assert_eq!(actor.user_uid(), Some("0"));
    assert_eq!(actor.process_pid(), Some(1));
    assert_eq!(actor.process_name(), Some("systemd"));

    // Boundary timestamps on ProcessObservationRecord: 0 and MCJ1_MAX_SAFE_INT succeed and
    // serialize canonically; -1, MCJ1_MAX_SAFE_INT + 1, and i64::MAX fail closed at construction.
    for valid_ts in [0_i64, MCJ1_MAX_SAFE_INT] {
        let ok_rec = ProcessObservationRecord::new(
            "proc-ts-ok",
            valid_ts,
            ProcessAction::Start,
            1,
            None,
            "a",
            "/a",
            "d",
            actor.clone(),
            None,
        )?;
        assert_eq!(ok_rec.observed_at_unix_millis(), valid_ts);
        let projected = project_process_observation_to_ocsf(&ok_rec);
        let canonical = projected.to_canonical_string()?;
        assert!(canonical.contains(&format!("\"time\":{valid_ts}")));
    }
    for bad_ts in [-1_i64, MCJ1_MAX_SAFE_INT + 1, i64::MAX] {
        assert!(matches!(
            ProcessObservationRecord::new(
                "proc-ts-bad",
                bad_ts,
                ProcessAction::Start,
                1,
                None,
                "a",
                "/a",
                "d",
                actor.clone(),
                None,
            ),
            Err(TelemetryError::InvalidField {
                field: "observed_at_unix_millis",
                ..
            })
        ));
    }

    assert_eq!(ProcessAction::Start.ocsf_activity_id(), 1);
    assert_eq!(ProcessAction::Start.ocsf_activity_name(), "Launch");
    assert_eq!(ProcessAction::Stop.ocsf_activity_id(), 2);
    assert_eq!(ProcessAction::Stop.ocsf_activity_name(), "Terminate");

    let proc_rec = ProcessObservationRecord::new(
        "proc-1",
        1_700_000_000_000,
        ProcessAction::Start,
        4242,
        Some(1),
        "muniod",
        "/usr/sbin/muniod",
        "dev-01",
        actor.clone(),
        Some("ev-proc-1".to_owned()),
    )?;
    assert_eq!(proc_rec.event_id(), "proc-1");
    assert_eq!(proc_rec.observed_at_unix_millis(), 1_700_000_000_000);
    assert_eq!(proc_rec.action(), ProcessAction::Start);
    assert_eq!(proc_rec.pid(), 4242);
    assert_eq!(proc_rec.parent_pid(), Some(1));
    assert_eq!(proc_rec.process_name(), "muniod");
    assert_eq!(proc_rec.executable_path(), "/usr/sbin/muniod");
    assert_eq!(proc_rec.device_id(), "dev-01");
    assert_eq!(proc_rec.actor(), &actor);
    assert_eq!(proc_rec.source_evidence_record_id(), Some("ev-proc-1"));

    assert!(
        ProcessObservationRecord::new(
            "p",
            -1,
            ProcessAction::Start,
            1,
            None,
            "a",
            "/a",
            "d",
            actor.clone(),
            None
        )
        .is_err()
    );
    assert!(
        ProcessObservationRecord::new(
            "p",
            0,
            ProcessAction::Start,
            0,
            None,
            "a",
            "/a",
            "d",
            actor.clone(),
            None
        )
        .is_err()
    );
    assert!(
        ProcessObservationRecord::new(
            "p",
            0,
            ProcessAction::Start,
            1,
            None,
            "",
            "/a",
            "d",
            actor.clone(),
            None
        )
        .is_err()
    );
    assert!(
        ProcessObservationRecord::new(
            "p",
            0,
            ProcessAction::Start,
            1,
            None,
            "a\0b",
            "/a",
            "d",
            actor.clone(),
            None
        )
        .is_err()
    );
    assert!(
        ProcessObservationRecord::new(
            "p",
            0,
            ProcessAction::Start,
            1,
            None,
            "a",
            "x".repeat(MAX_OBSERVATION_FIELD_BYTES + 1),
            "d",
            actor.clone(),
            None
        )
        .is_err()
    );
    assert!(
        ProcessObservationRecord::new(
            "p",
            0,
            ProcessAction::Start,
            1,
            None,
            "a",
            "/a",
            "bad dev",
            actor.clone(),
            None
        )
        .is_err()
    );
    assert!(
        ProcessObservationRecord::new(
            "p",
            0,
            ProcessAction::Start,
            1,
            None,
            "a",
            "/a",
            "d",
            actor,
            Some("bad src".to_owned())
        )
        .is_err()
    );

    let api_rec = ApiActivityAuditRecord::new(
        "api-1",
        1_700_000_000_500,
        "plan.create",
        "allowed",
        "human_admin",
        ApiActivityStatus::http(201)?,
    )?;
    assert_eq!(api_rec.event_id(), "api-1");
    assert_eq!(api_rec.observed_at_unix_millis(), 1_700_000_000_500);
    assert_eq!(api_rec.operation(), "plan.create");
    assert_eq!(api_rec.outcome(), "allowed");
    assert_eq!(api_rec.actor_class(), "human_admin");
    assert_eq!(api_rec.status_code(), 201);
    assert_eq!(api_rec.transport(), "http");
    assert!(api_rec.status().is_http());
    assert!(!api_rec.status().is_grpc());

    // Transport-tagged HTTP and gRPC status code boundaries (gRPC 0 = OK is valid!)
    assert_eq!(ApiActivityStatus::http(MIN_HTTP_STATUS_CODE)?.code(), 100);
    assert_eq!(ApiActivityStatus::http(MAX_HTTP_STATUS_CODE)?.code(), 599);
    assert!(ApiActivityStatus::http(MIN_HTTP_STATUS_CODE - 1).is_err());
    assert!(ApiActivityStatus::http(0).is_err());
    assert!(ApiActivityStatus::http(MAX_HTTP_STATUS_CODE + 1).is_err());

    let grpc_ok = ApiActivityStatus::grpc(0)?;
    assert_eq!(grpc_ok.code(), 0);
    assert_eq!(grpc_ok.transport(), "grpc");
    assert!(grpc_ok.is_grpc());
    assert!(!grpc_ok.is_http());
    assert_eq!(ApiActivityStatus::grpc(MAX_GRPC_STATUS_CODE)?.code(), 16);
    assert!(ApiActivityStatus::grpc(MAX_GRPC_STATUS_CODE + 1).is_err());

    let grpc_api_rec = ApiActivityAuditRecord::new(
        "api-grpc-0",
        1_700_000_000_500,
        "plan.stream",
        "allowed",
        "agent",
        grpc_ok,
    )?;
    assert_eq!(grpc_api_rec.status_code(), 0);
    assert_eq!(grpc_api_rec.transport(), "grpc");

    assert!(
        ApiActivityAuditRecord::new("a", -1, "op", "ok", "svc", ApiActivityStatus::http(200)?)
            .is_err()
    );
    assert!(
        ApiActivityAuditRecord::new("a", 0, "", "ok", "svc", ApiActivityStatus::http(200)?)
            .is_err()
    );
    assert!(
        ApiActivityAuditRecord::new("a", 0, "op", "", "svc", ApiActivityStatus::http(200)?)
            .is_err()
    );
    assert!(
        ApiActivityAuditRecord::new("a", 0, "op", "ok", "", ApiActivityStatus::http(200)?).is_err()
    );
    Ok(())
}

#[test]
fn metric_catalog_allowlist_denylist_and_cardinality_guard() -> TestResult {
    assert_eq!(MetricKind::Gauge.as_str(), "gauge");
    assert_eq!(MetricKind::Counter.as_str(), "counter");

    // All 19 metrics have unique canonical names, valid units, kinds, and permille flags
    let all_metrics = [
        (
            DashboardMetric::AgentContactAgeSeconds,
            "munio.agent.contact_age_seconds",
            "s",
            MetricKind::Gauge,
            false,
        ),
        (
            DashboardMetric::AgentLeaseAgeSeconds,
            "munio.agent.lease_age_seconds",
            "s",
            MetricKind::Gauge,
            false,
        ),
        (
            DashboardMetric::PlanLatencyMillis,
            "munio.plan.latency_ms",
            "ms",
            MetricKind::Gauge,
            false,
        ),
        (
            DashboardMetric::CapabilityRefusalsTotal,
            "munio.capability.refusals_total",
            "{item}",
            MetricKind::Counter,
            false,
        ),
        (
            DashboardMetric::AuthorizationDenialsTotal,
            "munio.authz.denials_total",
            "{item}",
            MetricKind::Counter,
            false,
        ),
        (
            DashboardMetric::FidelityMixTotal,
            "munio.execution.fidelity_mix_total",
            "{item}",
            MetricKind::Counter,
            false,
        ),
        (
            DashboardMetric::RingSampleHealthPermille,
            "munio.rollout.ring_sample_health_permille",
            "1",
            MetricKind::Gauge,
            true,
        ),
        (
            DashboardMetric::RingSoakHealthPermille,
            "munio.rollout.ring_soak_health_permille",
            "1",
            MetricKind::Gauge,
            true,
        ),
        (
            DashboardMetric::ClinicalStateStaleUnknownCount,
            "munio.clinical.stale_unknown_count",
            "{item}",
            MetricKind::Gauge,
            false,
        ),
        (
            DashboardMetric::TrustCheckpointAgeSeconds,
            "munio.trust.checkpoint_age_seconds",
            "s",
            MetricKind::Gauge,
            false,
        ),
        (
            DashboardMetric::ExportBacklogItems,
            "munio.telemetry.export_backlog_items",
            "{item}",
            MetricKind::Gauge,
            false,
        ),
        (
            DashboardMetric::ExportOldestAgeSeconds,
            "munio.telemetry.export_oldest_age_seconds",
            "s",
            MetricKind::Gauge,
            false,
        ),
        (
            DashboardMetric::ExportRetriesTotal,
            "munio.telemetry.export_retries_total",
            "{item}",
            MetricKind::Counter,
            false,
        ),
        (
            DashboardMetric::ExportDropsTotal,
            "munio.telemetry.export_drops_total",
            "{item}",
            MetricKind::Counter,
            false,
        ),
        (
            DashboardMetric::ExportProtectedDropsTotal,
            "munio.telemetry.export_protected_drops_total",
            "{item}",
            MetricKind::Counter,
            false,
        ),
        (
            DashboardMetric::ExportPartialRejectsTotal,
            "munio.telemetry.export_partial_rejects_total",
            "{item}",
            MetricKind::Counter,
            false,
        ),
        (
            DashboardMetric::ProjectionErrorsTotal,
            "munio.telemetry.projection_errors_total",
            "{item}",
            MetricKind::Counter,
            false,
        ),
        (
            DashboardMetric::TrustRotationFreshnessSeconds,
            "munio.trust.rotation_freshness_seconds",
            "s",
            MetricKind::Gauge,
            false,
        ),
        (
            DashboardMetric::BackupRestoreFreshnessSeconds,
            "munio.backup.restore_freshness_seconds",
            "s",
            MetricKind::Gauge,
            false,
        ),
    ];
    let mut seen_names = BTreeSet::new();
    for (metric, name, unit, kind, permille) in all_metrics {
        assert_eq!(metric.metric_name(), name);
        assert_eq!(metric.unit(), unit);
        assert_eq!(metric.kind(), kind);
        assert_eq!(metric.is_permille_ratio(), permille);
        assert!(seen_names.insert(name));
    }
    assert_eq!(seen_names.len(), 19);

    // Allowlist vs denylist disjointness & suffix/tenant guards
    for k in ALLOWED_METRIC_LABEL_KEYS {
        assert!(is_allowed_metric_label_key(k));
        assert!(!is_forbidden_metric_label_key_exact(k));
        validate_metric_label_key(k)?;
    }
    for k in FORBIDDEN_METRIC_LABEL_KEYS {
        assert!(is_forbidden_metric_label_key_exact(k));
        assert!(!is_allowed_metric_label_key(k));
        assert_eq!(
            validate_metric_label_key(k),
            Err(TelemetryError::ForbiddenMetricLabelKey { key: k.to_owned() })
        );
    }
    for suffix_or_tenant in [
        "custom_uid",
        "entity_uuid",
        "client_ip",
        "nic_mac",
        "munio.tenant_id",
        "DEVICE_ID",
    ] {
        assert_eq!(
            validate_metric_label_key(suffix_or_tenant),
            Err(TelemetryError::ForbiddenMetricLabelKey {
                key: suffix_or_tenant.to_owned()
            })
        );
    }
    assert_eq!(
        validate_metric_label_key("unlisted_dim"),
        Err(TelemetryError::UnlistedMetricLabelKey {
            key: "unlisted_dim".to_owned()
        })
    );
    // Upfront key length and charset bounds reject malformed keys before echoing them into errors
    let oversized_key = "k".repeat(MAX_LABEL_KEY_BYTES + 1);
    let bidi_rlo = char::from_u32(0x202E).unwrap_or('?');
    let bidi_key = format!("bad{bidi_rlo}key");
    for bad_key in [
        "",
        oversized_key.as_str(),
        "bad\nkey",
        bidi_key.as_str(),
        "bad/key",
        "bad space",
    ] {
        assert!(
            matches!(
                validate_metric_label_key(bad_key),
                Err(TelemetryError::InvalidField {
                    field: "label_key",
                    ..
                })
            ),
            "expected InvalidField(label_key) for `{bad_key:?}`"
        );
    }

    // MetricSample bounds
    assert!(matches!(
        MetricSample::new(DashboardMetric::PlanLatencyMillis, 1, -1, BTreeMap::new()),
        Err(TelemetryError::InvalidField { field: "value", .. })
    ));
    assert!(matches!(
        MetricSample::new(
            DashboardMetric::PlanLatencyMillis,
            1,
            MCJ1_MAX_SAFE_INT + 1,
            BTreeMap::new(),
        ),
        Err(TelemetryError::InvalidField { field: "value", .. })
    ));
    assert!(
        MetricSample::new(
            DashboardMetric::RingSampleHealthPermille,
            1,
            1_000,
            BTreeMap::new(),
        )
        .is_ok()
    );
    assert!(matches!(
        MetricSample::new(
            DashboardMetric::RingSampleHealthPermille,
            1,
            1_001,
            BTreeMap::new(),
        ),
        Err(TelemetryError::InvalidField { field: "value", .. })
    ));
    let mut too_many_labels = BTreeMap::new();
    for k in &ALLOWED_METRIC_LABEL_KEYS[..=MAX_LABELS_PER_SAMPLE] {
        too_many_labels.insert((*k).to_owned(), "ok".to_owned());
    }
    assert_eq!(
        MetricSample::new(DashboardMetric::PlanLatencyMillis, 1, 10, too_many_labels),
        Err(TelemetryError::TooManyMetricLabels {
            max: MAX_LABELS_PER_SAMPLE
        })
    );
    for bad_val in ["", &"v".repeat(MAX_LABEL_VALUE_BYTES + 1), "BadUpper"] {
        assert!(matches!(
            MetricSample::new(
                DashboardMetric::PlanLatencyMillis,
                1,
                10,
                BTreeMap::from([("outcome".to_owned(), bad_val.to_owned())]),
            ),
            Err(TelemetryError::InvalidField {
                field: "label_value",
                ..
            })
        ));
    }

    // MetricCardinalityTracker
    assert!(MetricCardinalityTracker::new(0).is_err());
    assert!(MetricCardinalityTracker::new(MAX_SERIES_PER_METRIC + 1).is_err());
    let mut tracker = MetricCardinalityTracker::new(2)?;
    assert_eq!(tracker.max_series_per_metric(), 2);
    assert_eq!(tracker.series_count(DashboardMetric::PlanLatencyMillis), 0);
    let s1 = MetricSample::new(
        DashboardMetric::PlanLatencyMillis,
        100,
        42,
        BTreeMap::from([("operating_mode".to_owned(), "server".to_owned())]),
    )?;
    assert_eq!(s1.metric(), DashboardMetric::PlanLatencyMillis);
    assert_eq!(s1.timestamp_unix_nanos(), 100);
    assert_eq!(s1.value(), 42);
    assert_eq!(s1.labels().len(), 1);
    let s2 = MetricSample::new(
        DashboardMetric::PlanLatencyMillis,
        101,
        43,
        BTreeMap::from([("operating_mode".to_owned(), "remote".to_owned())]),
    )?;
    let s3 = MetricSample::new(
        DashboardMetric::PlanLatencyMillis,
        102,
        44,
        BTreeMap::from([("operating_mode".to_owned(), "self".to_owned())]),
    )?;
    tracker.check_admit(&s1)?;
    assert_eq!(tracker.series_count(DashboardMetric::PlanLatencyMillis), 0);
    tracker.admit(&s1)?;
    tracker.admit(&s1)?; // Re-admission of existing series succeeds
    tracker.admit(&s2)?;
    assert_eq!(tracker.series_count(DashboardMetric::PlanLatencyMillis), 2);
    assert_eq!(
        tracker.check_admit(&s3),
        Err(TelemetryError::MetricCardinalityLimitExceeded {
            metric: "munio.plan.latency_ms",
            max_series: 2,
        })
    );
    assert_eq!(
        tracker.admit(&s3),
        Err(TelemetryError::MetricCardinalityLimitExceeded {
            metric: "munio.plan.latency_ms",
            max_series: 2,
        })
    );
    Ok(())
}

#[test]
fn otlp_and_splunk_hec_encoders_enforce_protocol_separation_and_tenant_scoping() -> TestResult {
    let t_a = tenant_a()?;
    let mut loki_opts = ProtocolOptions::default();
    loki_opts
        .loki_structured_metadata_keys
        .insert("service.component".to_owned());
    let loki = make_dest(
        "loki-a",
        &t_a,
        ExportProtocol::GrafanaLokiOtlp,
        "https://loki.example.net/otlp/v1/logs",
        None,
        16,
        8,
        2,
        0,
        loki_opts,
    )?;
    let mimir = make_dest(
        "mimir-a",
        &t_a,
        ExportProtocol::GrafanaMimirOtlp,
        "https://mimir.example.net/otlp/v1/metrics",
        None,
        16,
        8,
        2,
        0,
        ProtocolOptions::default(),
    )?;
    let tempo = make_dest(
        "tempo-a",
        &t_a,
        ExportProtocol::GrafanaTempoOtlp,
        "https://tempo.example.net/otlp/v1/traces",
        None,
        16,
        8,
        2,
        1_000,
        ProtocolOptions::default(),
    )?;
    let splunk = make_dest(
        "splunk-a",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net:8088/services/collector/event",
        Some("openbao://kv/data/munio/splunk-hec"),
        16,
        8,
        2,
        0,
        ProtocolOptions {
            splunk_index: Some("sec_idx".to_owned()),
            splunk_sourcetype: Some("munio:audit".to_owned()),
            ..ProtocolOptions::default()
        },
    )?;

    // Rich JSON body exercising Null, Bool, Int, String, Array, Object in json_to_otlp_any_value
    let mut nested = BTreeMap::new();
    nested.insert("n".to_owned(), JsonValue::Null);
    nested.insert("b".to_owned(), JsonValue::Bool(false));
    nested.insert("i".to_owned(), JsonValue::Int(7));
    nested.insert(
        "a".to_owned(),
        JsonValue::Array(vec![JsonValue::String("x".to_owned())]),
    );
    let rich_log = TelemetryRecord::new(
        "evt-rich",
        RecordClass::Audit,
        1_700_000_005_000_000_000,
        9,
        "INFO",
        JsonValue::Object(nested),
        BTreeMap::from([
            (
                "service.component".to_owned(),
                AttributeValue::String("policy".to_owned()),
            ),
            ("count".to_owned(), AttributeValue::Int(3)),
            ("strict".to_owned(), AttributeValue::Bool(true)),
        ]),
        Some(TRACE_ID_1.to_owned()),
        Some(SPAN_ID_1.to_owned()),
        Some("ev-src-42".to_owned()),
    )?;

    let loki_payload = encode_otlp_logs_batch(&loki, std::slice::from_ref(&rich_log))?;
    assert_eq!(loki_payload.protocol(), ExportProtocol::GrafanaLokiOtlp);
    assert_eq!(loki_payload.signal(), SignalKind::Logs);
    assert_eq!(loki_payload.content_type(), "application/json");
    assert_eq!(loki_payload.grpc_service_path(), None);
    assert_eq!(loki_payload.tenant_id(), &t_a);
    assert_eq!(loki_payload.item_count(), 1);
    assert_eq!(
        loki_payload.structured_metadata_keys(),
        &["service.component".to_owned()]
    );
    assert_eq!(
        loki_payload.http_scope_header(),
        Some((GRAFANA_SCOPE_HEADER, TENANT_A))
    );
    let loki_body = loki_payload.body().ok_or("expected UTF-8 Loki OTLP body")?;
    assert_eq!(loki_payload.body_bytes(), loki_body.as_bytes());
    assert!(!loki_body.contains("schemaUrl"));
    assert!(loki_body.contains(TENANT_SCOPE_ATTRIBUTE_KEY));
    assert!(loki_body.contains(TENANT_A));
    assert!(loki_body.contains(RETENTION_PROOF_ATTRIBUTE_KEY));
    assert!(loki_body.contains(RETENTION_PROOF_ATTRIBUTE_VALUE));
    // Grafana Loki ingests native OTLP logRecord.attributes as structured metadata directly;
    // never emit a synthetic `loki.structured_metadata` kvlistValue attribute.
    assert!(!loki_body.contains("loki.structured_metadata"));
    assert!(loki_body.contains("\"key\":\"service.component\""));
    assert!(loki_body.contains("munio.source_evidence_record_id"));
    assert!(loki_body.contains(TRACE_ID_1));
    assert!(loki_body.contains(SPAN_ID_1));
    let _parsed_loki = mcj1::parse(loki_body)?;

    // Metrics encoding (both Gauge and Counter with explicit startTimeUnixNano)
    let m_gauge = MetricSample::new(
        DashboardMetric::PlanLatencyMillis,
        1_700_000_000_000_000_000,
        25,
        BTreeMap::from([("outcome".to_owned(), "ok".to_owned())]),
    )?;
    assert!(
        m_gauge
            .clone()
            .with_start_timestamp(1_699_999_999_000_000_000)
            .is_err()
    );
    let m_counter = MetricSample::new(
        DashboardMetric::AuthorizationDenialsTotal,
        1_700_000_000_000_000_000,
        4,
        BTreeMap::from([(
            "authz_denial_class".to_owned(),
            "tenant_mismatch".to_owned(),
        )]),
    )?
    .with_start_timestamp(1_699_999_000_000_000_000)?;
    assert_eq!(
        m_counter.start_timestamp_unix_nanos(),
        Some(1_699_999_000_000_000_000)
    );
    assert!(
        MetricSample::new(
            DashboardMetric::AuthorizationDenialsTotal,
            100,
            1,
            BTreeMap::new(),
        )?
        .with_start_timestamp(101)
        .is_err()
    );
    let mimir_payload = encode_otlp_metrics_batch(&mimir, &[m_gauge, m_counter])?;
    assert_eq!(mimir_payload.signal(), SignalKind::Metrics);
    assert_eq!(mimir_payload.item_count(), 2);
    assert_eq!(
        mimir_payload.http_scope_header(),
        Some((GRAFANA_SCOPE_HEADER, TENANT_A))
    );
    let mimir_body = mimir_payload
        .body()
        .ok_or("expected UTF-8 Mimir OTLP body")?;
    assert!(!mimir_body.contains("schemaUrl"));
    assert!(mimir_body.contains("\"gauge\""));
    assert!(mimir_body.contains("\"isMonotonic\":true"));
    assert!(mimir_body.contains("\"startTimeUnixNano\":\"1699999000000000000\""));
    let _parsed_mimir = mcj1::parse(mimir_body)?;

    // Traces encoding with explicit low-cardinality span operation name and duration
    let trace_rec = make_trace("span-1", TRACE_ID_1, SPAN_ID_1)?
        .with_trace_span_metadata("policy.evaluate", 1_700_000_010_250_000_000)?;
    assert_eq!(trace_rec.span_name(), Some("policy.evaluate"));
    assert_eq!(
        trace_rec.end_timestamp_unix_nanos(),
        Some(1_700_000_010_250_000_000)
    );
    let tempo_payload = encode_otlp_traces_batch(&tempo, std::slice::from_ref(&trace_rec))?;
    assert_eq!(tempo_payload.signal(), SignalKind::Traces);
    assert_eq!(tempo_payload.item_count(), 1);
    assert_eq!(
        tempo_payload.http_scope_header(),
        Some((GRAFANA_SCOPE_HEADER, TENANT_A))
    );
    let tempo_body = tempo_payload
        .body()
        .ok_or("expected UTF-8 Tempo OTLP body")?;
    assert!(!tempo_body.contains("schemaUrl"));
    assert!(tempo_body.contains("\"resourceSpans\""));
    assert!(tempo_body.contains("\"name\":\"policy.evaluate\""));
    assert!(tempo_body.contains("\"startTimeUnixNano\":\"1700000010000000000\""));
    assert!(tempo_body.contains("\"endTimeUnixNano\":\"1700000010250000000\""));
    assert!(tempo_body.contains(TRACE_ID_1));
    let _parsed_tempo = mcj1::parse(tempo_body)?;

    // Default trace span name falls back to low-cardinality constant (not high-cardinality event_id)
    let default_trace = make_trace("unique-high-card-evt-99", TRACE_ID_1, SPAN_ID_1)?;
    let default_tempo = encode_otlp_traces_batch(&tempo, &[default_trace])?;
    let default_tempo_body = default_tempo
        .body()
        .ok_or("expected UTF-8 default trace body")?;
    assert!(default_tempo_body.contains(&format!("\"name\":\"{DEFAULT_TRACE_SPAN_NAME}\"")));

    // Splunk HEC encoding: strictly distinct application/json stream with numeric fractional time,
    // never embeds token_secret_ref
    let log2 = make_log("evt-2", RecordClass::OperationalLog)?;
    let hec_payload = encode_splunk_hec_batch(&splunk, &[rich_log.clone(), log2])?;
    assert_eq!(hec_payload.protocol(), ExportProtocol::SplunkHec);
    assert_eq!(hec_payload.content_type(), "application/json");
    assert_eq!(hec_payload.http_scope_header(), None);
    assert_eq!(hec_payload.item_count(), 2);
    let hec_body = hec_payload.body().ok_or("expected UTF-8 Splunk HEC body")?;
    assert!(!hec_body.contains("openbao://"));
    assert!(!hec_body.contains("resourceLogs"));
    let lines: Vec<&str> = hec_body.lines().collect();
    assert_eq!(lines.len(), 2);
    let line0 = mcj1::parse(lines[0])?;
    let JsonValue::Object(env0) = line0 else {
        return Err("expected Splunk HEC JSON object".into());
    };
    assert_eq!(env0.get("time"), Some(&JsonValue::Int(1_700_000_005)));
    assert_eq!(
        env0.get("index"),
        Some(&JsonValue::String("sec_idx".to_owned()))
    );
    assert_eq!(
        env0.get("sourcetype"),
        Some(&JsonValue::String("munio:audit".to_owned()))
    );
    let Some(JsonValue::Object(ev0)) = env0.get("event") else {
        return Err("missing Splunk event object".into());
    };
    assert_eq!(
        ev0.get("munio_tenant_id"),
        Some(&JsonValue::String(TENANT_A.to_owned()))
    );
    assert_eq!(
        ev0.get("munio_retention_proof"),
        Some(&JsonValue::String(
            RETENTION_PROOF_ATTRIBUTE_VALUE.to_owned()
        ))
    );
    assert_eq!(
        ev0.get("source_evidence_record_id"),
        Some(&JsonValue::String("ev-src-42".to_owned()))
    );

    // Sub-second timestamp formats as unquoted fractional epoch seconds with trimmed trailing zeros
    let frac_log = TelemetryRecord::new(
        "evt-frac",
        RecordClass::Audit,
        1_700_000_005_123_450_000,
        9,
        "INFO",
        JsonValue::String("subsecond".to_owned()),
        BTreeMap::new(),
        None,
        None,
        None,
    )?;
    let hec_frac = encode_splunk_hec_batch(&splunk, &[frac_log])?;
    let hec_frac_body = hec_frac.body().ok_or("expected UTF-8 Splunk HEC body")?;
    assert!(hec_frac_body.contains("\"time\":1700000005.12345}"));

    // Default sourcetype when Splunk options omitted
    let splunk_default = make_dest(
        "splunk-default",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net/services/collector/event",
        Some("secretref://kv/hec"),
        8,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let hec_default = encode_splunk_hec_batch(&splunk_default, std::slice::from_ref(&rich_log))?;
    assert!(
        hec_default
            .body()
            .ok_or("expected UTF-8 Splunk HEC body")?
            .contains("\"sourcetype\":\"munio:telemetry\"")
    );

    // Protocol & input mismatch rejections
    assert!(matches!(
        encode_otlp_logs_batch(&splunk, std::slice::from_ref(&rich_log)),
        Err(TelemetryError::IncompatibleProtocol { .. })
    ));
    assert!(matches!(
        encode_otlp_logs_batch(&mimir, std::slice::from_ref(&rich_log)),
        Err(TelemetryError::IncompatibleProtocol { .. })
    ));
    assert!(matches!(
        encode_otlp_logs_batch(&loki, &[]),
        Err(TelemetryError::InvalidField {
            field: "records",
            ..
        })
    ));
    assert!(matches!(
        encode_otlp_logs_batch(&loki, std::slice::from_ref(&trace_rec)),
        Err(TelemetryError::InvalidField {
            field: "records",
            ..
        })
    ));
    assert!(matches!(
        encode_otlp_metrics_batch(&loki, &[]),
        Err(TelemetryError::IncompatibleProtocol { .. })
    ));
    assert!(matches!(
        encode_otlp_metrics_batch(&splunk, &[]),
        Err(TelemetryError::IncompatibleProtocol { .. })
    ));
    assert!(matches!(
        encode_otlp_metrics_batch(&mimir, &[]),
        Err(TelemetryError::InvalidField {
            field: "samples",
            ..
        })
    ));
    assert!(matches!(
        encode_otlp_traces_batch(&loki, &[trace_rec]),
        Err(TelemetryError::IncompatibleProtocol { .. })
    ));
    assert!(matches!(
        encode_otlp_traces_batch(&splunk, &[]),
        Err(TelemetryError::IncompatibleProtocol { .. })
    ));
    assert!(matches!(
        encode_otlp_traces_batch(&tempo, &[]),
        Err(TelemetryError::InvalidField {
            field: "records",
            ..
        })
    ));
    assert!(matches!(
        encode_otlp_traces_batch(&tempo, std::slice::from_ref(&rich_log)),
        Err(TelemetryError::InvalidField {
            field: "records",
            ..
        })
    ));
    assert!(matches!(
        encode_splunk_hec_batch(&loki, &[rich_log]),
        Err(TelemetryError::IncompatibleProtocol { .. })
    ));
    assert!(matches!(
        encode_splunk_hec_batch(&splunk, &[]),
        Err(TelemetryError::InvalidField {
            field: "records",
            ..
        })
    ));
    assert!(matches!(
        encode_splunk_hec_batch(&splunk, &[make_trace("t", TRACE_ID_1, SPAN_ID_1)?]),
        Err(TelemetryError::InvalidField {
            field: "records",
            ..
        })
    ));
    Ok(())
}

#[test]
fn ocsf_bridges_authenticated_evidence_process_1007_and_native_api_activity() -> TestResult {
    let t_a = tenant_a()?;
    // 1. Authenticated compliance evidence -> OCSF 2003 + SignedEvidence TelemetryRecord
    let compliance_json = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-comp-1","tenant_id":"{TENANT_A}","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"compliance-assessment","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56.789Z"}},"policy_revision_digest":"{DIG_B}","check":{{"check_id":"CIS-1.1.1","pack_id":"cis-linux","pack_version":"1.0.0"}},"mappings":[{{"framework":"CIS","framework_version":"8.0","control_id":"1.1","mapping_version":"1.0","indicative":true}}],"result":{{"status":"fail","status_id":3}}}}"#
    );
    let comp_auth = verify_evidence_authenticated(compliance_json.as_bytes(), &AcceptAllVerifier)?;
    let proj = project_authenticated_evidence_record(&comp_auth, 10_000, 100_000)?;
    assert_eq!(proj.ocsf_version, OCSF_SCHEMA_VERSION);
    assert_eq!(proj.manifest.class_uid, Some(2003));
    assert!(matches!(
        project_authenticated_evidence_record(&comp_auth, 1, 1),
        Err(TelemetryError::OcsfBudgetExceeded { .. })
    ));

    let (ev_record, ev_proj) = telemetry_record_from_authenticated_evidence(
        &comp_auth,
        &t_a,
        1_700_000_000_000_000_000,
        10_000,
        100_000,
    )?;
    assert_eq!(ev_record.record_class(), RecordClass::SignedEvidence);
    assert_eq!(ev_record.event_id(), "rec-comp-1");
    assert_eq!(ev_record.source_evidence_record_id(), Some("rec-comp-1"));
    assert_eq!(ev_record.bound_tenant(), Some(&t_a));
    assert_eq!(
        ev_record.attributes().get("munio.ocsf_class_uid"),
        Some(&AttributeValue::Int(2003))
    );
    assert_eq!(ev_proj.manifest.class_uid, Some(2003));

    // Native-only authenticated execution-receipt has no OCSF class_uid
    let exec_json = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-exec-1","tenant_id":"{TENANT_A}","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"execution-receipt","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56Z"}},"plan_digest":"{DIG_B}","step_id":"op-1","recovery_class":"idempotent","outcome":"pass","result":{{"status":"pass","status_id":1}}}}"#
    );
    let exec_auth = verify_evidence_authenticated(exec_json.as_bytes(), &AcceptAllVerifier)?;
    let (exec_rec, exec_proj) = telemetry_record_from_authenticated_evidence(
        &exec_auth,
        &t_a,
        1_700_000_000_000_000_000,
        10_000,
        100_000,
    )?;
    assert_eq!(exec_proj.manifest.class_uid, None);
    assert!(!exec_rec.attributes().contains_key("munio.ocsf_class_uid"));

    // 2. Process observation -> OCSF 1007 (Launch and Terminate, including required actor)
    let proc_start = ProcessObservationRecord::new(
        "proc-start-1",
        1_700_000_000_123,
        ProcessAction::Start,
        2048,
        Some(1),
        "muniod",
        "/usr/sbin/muniod",
        "dev-01",
        make_actor()?,
        Some("ev-proc-1".to_owned()),
    )?;
    let ocsf_start = project_process_observation_to_ocsf(&proc_start);
    let _ = ocsf_start.to_canonical_string()?;
    let JsonValue::Object(m_start) = ocsf_start else {
        return Err("expected OCSF 1007 object".into());
    };
    let assert_ocsf_process_object_conforms = |proc_map: &BTreeMap<String, JsonValue>| {
        // Pinned OCSF 1.10.0 Process object constraint: at_least_one of ["pid", "uid", "cpid"].
        assert!(
            proc_map.contains_key("pid")
                || proc_map.contains_key("uid")
                || proc_map.contains_key("cpid"),
            "OCSF 1.10.0 Process object must include at least one of pid/uid/cpid: {proc_map:?}"
        );
        if let Some(pid_val) = proc_map.get("pid") {
            assert!(matches!(pid_val, JsonValue::Int(p) if *p > 0));
        }
        if let Some(JsonValue::Object(parent_map)) = proc_map.get("parent_process") {
            assert!(
                parent_map.contains_key("pid")
                    || parent_map.contains_key("uid")
                    || parent_map.contains_key("cpid"),
                "OCSF 1.10.0 parent_process must include at least one of pid/uid/cpid"
            );
        }
    };
    assert_eq!(m_start.get("category_uid"), Some(&JsonValue::Int(1)));
    assert_eq!(
        m_start.get("class_uid"),
        Some(&JsonValue::Int(i64::from(OCSF_PROCESS_ACTIVITY_CLASS_UID)))
    );
    assert_eq!(m_start.get("activity_id"), Some(&JsonValue::Int(1)));
    assert_eq!(m_start.get("type_uid"), Some(&JsonValue::Int(100_701)));
    assert_eq!(
        m_start.get("activity_name"),
        Some(&JsonValue::String("Launch".to_owned()))
    );
    assert_eq!(m_start.get("severity_id"), Some(&JsonValue::Int(1)));
    assert_eq!(
        m_start.get("time"),
        Some(&JsonValue::Int(1_700_000_000_123))
    );
    let Some(JsonValue::Object(proc_obj)) = m_start.get("process") else {
        return Err("missing required process object in OCSF 1007".into());
    };
    assert_ocsf_process_object_conforms(proc_obj);
    let Some(JsonValue::Object(proc_file)) = proc_obj.get("file") else {
        return Err("missing required process.file object in OCSF 1007".into());
    };
    assert_eq!(
        proc_file.get("name"),
        Some(&JsonValue::String("muniod".to_owned()))
    );
    assert_eq!(
        proc_file.get("path"),
        Some(&JsonValue::String("/usr/sbin/muniod".to_owned()))
    );
    assert_eq!(proc_file.get("type_id"), Some(&JsonValue::Int(1)));
    let Some(JsonValue::Object(device_obj)) = m_start.get("device") else {
        return Err("missing required device object in OCSF 1007".into());
    };
    assert_eq!(
        device_obj.get("uid"),
        Some(&JsonValue::String("dev-01".to_owned()))
    );
    assert_eq!(device_obj.get("type_id"), Some(&JsonValue::Int(0)));
    let Some(JsonValue::Object(actor_obj)) = m_start.get("actor") else {
        return Err("missing required actor object in OCSF 1007".into());
    };
    let Some(JsonValue::Object(actor_user)) = actor_obj.get("user") else {
        return Err("missing actor.user in OCSF 1007".into());
    };
    assert_eq!(
        actor_user.get("name"),
        Some(&JsonValue::String("root".to_owned()))
    );
    assert_eq!(
        actor_user.get("uid"),
        Some(&JsonValue::String("0".to_owned()))
    );
    let Some(JsonValue::Object(actor_proc)) = actor_obj.get("process") else {
        return Err("missing actor.process in OCSF 1007".into());
    };
    assert_ocsf_process_object_conforms(actor_proc);
    assert_eq!(actor_proc.get("pid"), Some(&JsonValue::Int(1)));
    assert_eq!(
        actor_proc.get("name"),
        Some(&JsonValue::String("systemd".to_owned()))
    );
    let Some(JsonValue::Object(unmapped)) = m_start.get("unmapped") else {
        return Err("missing unmapped in OCSF 1007".into());
    };
    assert_eq!(
        unmapped.get("munio_scope"),
        Some(&JsonValue::String("process_fact_only".to_owned()))
    );
    assert_eq!(
        unmapped.get("munio_source_evidence_record_id"),
        Some(&JsonValue::String("ev-proc-1".to_owned()))
    );

    let user_only_actor = ProcessActor::new(Some("ops".to_owned()), None, None, None)?;
    let proc_stop = ProcessObservationRecord::new(
        "proc-stop-1",
        1_700_000_000_999,
        ProcessAction::Stop,
        2048,
        None,
        "muniod",
        "/usr/sbin/muniod",
        "dev-01",
        user_only_actor,
        None,
    )?;
    let JsonValue::Object(m_stop) = project_process_observation_to_ocsf(&proc_stop) else {
        return Err("expected OCSF 1007 stop object".into());
    };
    assert_eq!(m_stop.get("activity_id"), Some(&JsonValue::Int(2)));
    assert_eq!(m_stop.get("type_uid"), Some(&JsonValue::Int(100_702)));
    assert_eq!(
        m_stop.get("activity_name"),
        Some(&JsonValue::String("Terminate".to_owned()))
    );
    let Some(JsonValue::Object(stop_actor)) = m_stop.get("actor") else {
        return Err("missing actor in stop OCSF 1007".into());
    };
    assert!(stop_actor.contains_key("user"));
    assert!(!stop_actor.contains_key("process"));

    let pid_only_actor = ProcessActor::new(None, None, Some(4242), None)?;
    let proc_pid_only = ProcessObservationRecord::new(
        "proc-pid-only-1",
        1_700_000_001_000,
        ProcessAction::Start,
        4243,
        None,
        "worker",
        "/usr/bin/worker",
        "dev-01",
        pid_only_actor,
        None,
    )?;
    let JsonValue::Object(m_pid_only) = project_process_observation_to_ocsf(&proc_pid_only) else {
        return Err("expected OCSF 1007 pid-only object".into());
    };
    let Some(JsonValue::Object(pid_only_actor_obj)) = m_pid_only.get("actor") else {
        return Err("missing actor in pid-only OCSF 1007".into());
    };
    assert!(!pid_only_actor_obj.contains_key("user"));
    let Some(JsonValue::Object(pid_only_proc)) = pid_only_actor_obj.get("process") else {
        return Err("missing actor.process in pid-only OCSF 1007".into());
    };
    assert_ocsf_process_object_conforms(pid_only_proc);
    assert_eq!(pid_only_proc.get("pid"), Some(&JsonValue::Int(4242)));
    assert!(!pid_only_proc.contains_key("name"));
    assert!(!stop_actor.contains_key("process"));

    // Verify Windows path, trailing separator, bare name, and root-only fallback for process.file.name
    for (exec_path, proc_name, expected_file_name) in [
        (r"C:\Program Files\Munio\muniod.exe", "muniod", "muniod.exe"),
        ("/usr/sbin/muniod/", "muniod", "muniod"),
        (r"C:\Munio\agent.exe\", "agent", "agent.exe"),
        ("worker", "worker-proc", "worker"),
        ("/", "fallback-proc", "fallback-proc"),
        (r"\", "win-fallback", "win-fallback"),
    ] {
        let obs = ProcessObservationRecord::new(
            "proc-path-case",
            1_700_000_001_500,
            ProcessAction::Start,
            999,
            None,
            proc_name,
            exec_path,
            "dev-win",
            make_actor()?,
            None,
        )?;
        let JsonValue::Object(obj) = project_process_observation_to_ocsf(&obs) else {
            return Err("expected OCSF 1007 object".into());
        };
        let Some(JsonValue::Object(p)) = obj.get("process") else {
            return Err("missing process object".into());
        };
        let Some(JsonValue::Object(f)) = p.get("file") else {
            return Err("missing process.file object".into());
        };
        assert_eq!(
            f.get("name"),
            Some(&JsonValue::String(expected_file_name.to_owned())),
            "unexpected process.file.name for path `{exec_path}`"
        );
        assert_eq!(f.get("type_id"), Some(&JsonValue::Int(1)));
        let Some(JsonValue::Object(d)) = obj.get("device") else {
            return Err("missing device object".into());
        };
        assert_eq!(d.get("type_id"), Some(&JsonValue::Int(0)));
    }

    // 3. Public API activity audit -> native-only (class_uid = None, proposed 6003 pending)
    let reg = api_activity_ocsf_register_entry();
    assert_eq!(reg.class_uid, None);
    assert_eq!(reg.proposed_class_uid, API_ACTIVITY_PROPOSED_OCSF_CLASS_UID);
    assert_eq!(reg.proposed_class_uid, 6003);
    assert_eq!(reg.status, "pending");

    let api_rec = ApiActivityAuditRecord::new(
        "api-evt-1",
        1_700_000_001_000,
        "tenant.list",
        "allowed",
        "human_admin",
        ApiActivityStatus::http(200)?,
    )?;
    let native_rec = encode_api_activity_native_record(&api_rec)?;
    assert_eq!(native_rec.record_class(), RecordClass::Audit);
    assert_eq!(native_rec.timestamp_unix_nanos(), 1_700_000_001_000_000_000);
    assert_eq!(
        native_rec.attributes().get("munio.api_transport"),
        Some(&AttributeValue::String("http".to_owned()))
    );
    let JsonValue::Object(api_body) = native_rec.body() else {
        return Err("expected object body for native API activity record".into());
    };
    assert_eq!(
        api_body.get("status_transport"),
        Some(&JsonValue::String("http".to_owned()))
    );
    assert_eq!(api_body.get("ocsf_class_uid"), Some(&JsonValue::Null));
    assert_eq!(
        api_body.get("proposed_ocsf_class_uid"),
        Some(&JsonValue::Int(6003))
    );
    assert_eq!(
        api_body.get("ocsf_mapping_status"),
        Some(&JsonValue::String("pending".to_owned()))
    );

    // gRPC status 0 (OK) encodes cleanly with explicit transport tag
    let grpc_rec = ApiActivityAuditRecord::new(
        "api-grpc-1",
        1_700_000_001_500,
        "agent.heartbeat",
        "allowed",
        "agent",
        ApiActivityStatus::grpc(0)?,
    )?;
    let grpc_native = encode_api_activity_native_record(&grpc_rec)?;
    assert_eq!(
        grpc_native.attributes().get("munio.api_transport"),
        Some(&AttributeValue::String("grpc".to_owned()))
    );
    let JsonValue::Object(grpc_body) = grpc_native.body() else {
        return Err("expected object body for native gRPC API activity record".into());
    };
    assert_eq!(grpc_body.get("status_code"), Some(&JsonValue::Int(0)));
    assert_eq!(
        grpc_body.get("status_transport"),
        Some(&JsonValue::String("grpc".to_owned()))
    );

    // Timestamp overflow to Unix nanos fails closed
    let overflow_api = ApiActivityAuditRecord::new(
        "api-ovf",
        i64::MAX,
        "op",
        "ok",
        "svc",
        ApiActivityStatus::http(200)?,
    )?;
    assert!(matches!(
        encode_api_activity_native_record(&overflow_api),
        Err(TelemetryError::InvalidField {
            field: "observed_at_unix_millis",
            ..
        })
    ));
    Ok(())
}

#[test]
fn transport_ack_validation_and_local_evidence_storage_gate_boundaries() -> TestResult {
    let full = TransportAck::FullAck { accepted_count: 3 };
    assert!(!full.is_durable_compliance_retention_proof());
    assert_eq!(
        full.validate_for_batch(3)?,
        ValidatedAck {
            accepted_count: 3,
            rejected_count: 0,
        }
    );
    assert!(full.validate_for_batch(0).is_err());
    assert!(full.validate_for_batch(2).is_err());

    let partial = TransportAck::PartialReject {
        accepted_count: 2,
        rejected_indices: vec![0, 3],
        reason_code: "schema_reject".to_owned(),
    };
    assert!(!partial.is_durable_compliance_retention_proof());
    assert_eq!(
        partial.validate_for_batch(4)?,
        ValidatedAck {
            accepted_count: 2,
            rejected_count: 2,
        }
    );
    assert_eq!(
        partial.validate_for_protocol(ExportProtocol::SplunkHec, 4)?,
        ValidatedAck {
            accepted_count: 2,
            rejected_count: 2,
        }
    );
    for otlp_proto in [
        ExportProtocol::OtlpGrpc,
        ExportProtocol::OtlpHttp,
        ExportProtocol::GrafanaLokiOtlp,
        ExportProtocol::GrafanaMimirOtlp,
        ExportProtocol::GrafanaTempoOtlp,
    ] {
        assert!(matches!(
            partial.validate_for_protocol(otlp_proto, 4),
            Err(TelemetryError::InvalidTransportAck { .. })
        ));
    }

    // OTLP 1.12.0 count-only OtlpPartialSuccess
    let otlp_ps = TransportAck::OtlpPartialSuccess {
        rejected_count: 2,
        error_message: Some("two records dropped by collector".to_owned()),
    };
    assert!(!otlp_ps.is_durable_compliance_retention_proof());
    assert_eq!(
        otlp_ps.validate_for_protocol(ExportProtocol::OtlpHttp, 5)?,
        ValidatedAck {
            accepted_count: 3,
            rejected_count: 2,
        }
    );
    assert!(matches!(
        otlp_ps.validate_for_protocol(ExportProtocol::SplunkHec, 5),
        Err(TelemetryError::InvalidTransportAck { .. })
    ));
    let otlp_warn_only = TransportAck::OtlpPartialSuccess {
        rejected_count: 0,
        error_message: Some("collector deprecation notice".to_owned()),
    };
    assert_eq!(
        otlp_warn_only.validate_for_protocol(ExportProtocol::GrafanaLokiOtlp, 3)?,
        ValidatedAck {
            accepted_count: 3,
            rejected_count: 0,
        }
    );
    // Per OTLP 1.12.0, an empty PartialSuccess (rejected_count == 0 and absent/whitespace
    // error_message) denotes full success and is accepted cleanly.
    for empty_msg in [None, Some("   ".to_owned())] {
        assert_eq!(
            TransportAck::OtlpPartialSuccess {
                rejected_count: 0,
                error_message: empty_msg,
            }
            .validate_for_protocol(ExportProtocol::OtlpGrpc, 3)?,
            ValidatedAck {
                accepted_count: 3,
                rejected_count: 0,
            }
        );
    }
    assert!(matches!(
        TransportAck::OtlpPartialSuccess {
            rejected_count: 0,
            error_message: None,
        }
        .validate_for_protocol(ExportProtocol::SplunkHec, 3),
        Err(TelemetryError::InvalidTransportAck { .. })
    ));
    assert!(matches!(
        TransportAck::OtlpPartialSuccess {
            rejected_count: 4,
            error_message: None,
        }
        .validate_for_batch(3),
        Err(TelemetryError::InvalidTransportAck { .. })
    ));
    assert!(validate_otlp_partial_success_accounting(0, 0).is_err());
    assert!(validate_otlp_partial_success_accounting(3, 4).is_err());
    assert_eq!(validate_otlp_partial_success_accounting(3, 0)?, 3);
    assert_eq!(validate_otlp_partial_success_accounting(3, 3)?, 0);

    // SendContext & CancellationToken contract
    let cancel = CancellationToken::default();
    assert!(!cancel.is_cancelled());
    let ctx = SendContext::new(Duration::from_secs(5), cancel.clone());
    assert_eq!(ctx.timeout(), Duration::from_secs(5));
    assert!(ctx.remaining() <= Duration::from_secs(5));
    assert!(!ctx.is_cancelled());
    assert!(!ctx.cancellation_token().is_cancelled());
    let _deadline = ctx.deadline();
    cancel.cancel();
    assert!(cancel.is_cancelled());
    assert!(ctx.is_cancelled());

    // Invalid PartialReject cases
    for bad in [
        TransportAck::PartialReject {
            accepted_count: 3,
            rejected_indices: vec![],
            reason_code: "empty".to_owned(),
        },
        TransportAck::PartialReject {
            accepted_count: 2,
            rejected_indices: vec![1],
            reason_code: "".to_owned(),
        },
        TransportAck::PartialReject {
            accepted_count: 2,
            rejected_indices: vec![1],
            reason_code: "r".repeat(65),
        },
        TransportAck::PartialReject {
            accepted_count: 2,
            rejected_indices: vec![1],
            reason_code: "bad reason".to_owned(),
        },
        TransportAck::PartialReject {
            accepted_count: 2,
            rejected_indices: vec![3],
            reason_code: "oob".to_owned(),
        },
        TransportAck::PartialReject {
            accepted_count: 1,
            rejected_indices: vec![1, 1],
            reason_code: "dup".to_owned(),
        },
        TransportAck::PartialReject {
            accepted_count: 1,
            rejected_indices: vec![2, 1],
            reason_code: "unsorted".to_owned(),
        },
        TransportAck::PartialReject {
            accepted_count: 1,
            rejected_indices: vec![0],
            reason_code: "sum_mismatch".to_owned(),
        },
    ] {
        assert!(matches!(
            bad.validate_for_batch(3),
            Err(TelemetryError::InvalidTransportAck { .. })
        ));
    }
    assert!(validate_partial_reject_accounting(0, 0, &[0]).is_err());
    assert!(validate_partial_reject_accounting(3, 3, &[]).is_err());
    assert!(validate_partial_reject_accounting(3, usize::MAX, &[0]).is_err());

    // LocalEvidenceStorageQuota fail-closed gate
    assert_eq!(
        LocalEvidenceStorageQuota::new(0, 0).evaluate_work_gate(0),
        LocalEvidenceWorkGate::BlockEffectfulWork {
            used_bytes: 0,
            capacity_bytes: 0,
        }
    );
    assert_eq!(
        LocalEvidenceStorageQuota::new(100, 100).evaluate_work_gate(0),
        LocalEvidenceWorkGate::BlockEffectfulWork {
            used_bytes: 100,
            capacity_bytes: 100,
        }
    );
    assert_eq!(
        LocalEvidenceStorageQuota::new(100, 90).require_capacity_for_effectful_work(10)?,
        0
    );
    assert_eq!(
        LocalEvidenceStorageQuota::new(100, 90).require_capacity_for_effectful_work(11),
        Err(TelemetryError::LocalEvidenceStorageExhausted {
            used_bytes: 90,
            capacity_bytes: 100,
        })
    );
    assert_eq!(
        LocalEvidenceStorageQuota::new(u64::MAX, 10).require_capacity_for_effectful_work(u64::MAX),
        Err(TelemetryError::LocalEvidenceStorageExhausted {
            used_bytes: 10,
            capacity_bytes: u64::MAX,
        })
    );
    Ok(())
}

#[test]
fn pipeline_isolation_eviction_retries_partial_rejects_and_degraded_health() -> TestResult {
    let t_a = tenant_a()?;
    let t_b = tenant_b()?;

    // Pipeline construction limits & duplicates
    let mut too_many = Vec::new();
    for i in 0..=MAX_DESTINATIONS {
        too_many.push(make_dest(
            &format!("dest-{i}"),
            &t_a,
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
            None,
            4,
            2,
            1,
            0,
            ProtocolOptions::default(),
        )?);
    }
    assert_eq!(
        TelemetryPipeline::with_default_cardinality_cap(too_many, 1_000_000_000).err(),
        Some(TelemetryError::TooManyDestinations {
            max: MAX_DESTINATIONS
        })
    );

    let dup_a = make_dest(
        "dup-id",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        4,
        2,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let dup_b = make_dest(
        "dup-id",
        &t_b,
        ExportProtocol::OtlpHttp,
        "https://otel2.example.net/v1/logs",
        None,
        4,
        2,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    assert_eq!(
        TelemetryPipeline::with_default_cardinality_cap(vec![dup_a, dup_b], 1_000_000_000).err(),
        Some(TelemetryError::DuplicateDestinationId {
            destination_id: "dup-id".to_owned()
        })
    );

    // Independent destinations for Tenant A (Loki, Mimir, Tempo, Splunk) + Tenant B (OTLP)
    let dest_loki = make_dest(
        "a-loki",
        &t_a,
        ExportProtocol::GrafanaLokiOtlp,
        "https://loki.example.net/otlp/v1/logs",
        None,
        2,
        2,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let dest_splunk = make_dest(
        "a-splunk",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net/services/collector/event",
        Some("secretref://kv/splunk"),
        2,
        2,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let dest_mimir = make_dest(
        "a-mimir",
        &t_a,
        ExportProtocol::GrafanaMimirOtlp,
        "https://mimir.example.net/otlp/v1/metrics",
        None,
        2,
        2,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let dest_tempo = make_dest(
        "a-tempo",
        &t_a,
        ExportProtocol::GrafanaTempoOtlp,
        "https://tempo.example.net/otlp/v1/traces",
        None,
        2,
        2,
        1,
        0, // 0 permille trace sampling drops operational traces
        ProtocolOptions::default(),
    )?;
    let dest_b = make_dest(
        "b-otlp",
        &t_b,
        ExportProtocol::OtlpHttp,
        "https://otel-b.example.net/v1/logs",
        None,
        4,
        4,
        1,
        1_000,
        ProtocolOptions::default(),
    )?;

    let mut pipeline = TelemetryPipeline::new(
        vec![dest_loki, dest_splunk, dest_mimir, dest_tempo, dest_b],
        1, // cardinality cap = 1 per metric per destination
        1_000_000_000,
    )?;
    assert_eq!(pipeline.destination_count(), 5);
    assert!(!pipeline.is_observability_degraded());

    // 1. Operational trace dropped by 0 permille on a-tempo, kept at 1000 permille on b-otlp
    let trace_a = make_trace("tr-a", TRACE_ID_1, SPAN_ID_1)?;
    let trace_outcomes_a = pipeline.enqueue_record(&t_a, &trace_a, 1_000_000_000)?;
    assert_eq!(
        trace_outcomes_a.get(&DestinationId::parse("a-tempo")?),
        Some(&EnqueueOutcome::DroppedBySampling)
    );
    assert_eq!(trace_outcomes_a.len(), 1);
    let trace_outcomes_b = pipeline.enqueue_record(&t_b, &trace_a, 1_000_000_000)?;
    assert_eq!(
        trace_outcomes_b.get(&DestinationId::parse("b-otlp")?),
        Some(&EnqueueOutcome::Enqueued)
    );

    // 2. Bounded queue eviction: protected Audit record evicts oldest OperationalLog;
    //    when queue is full of protected records, additional protected record drops fail-closed
    let op_log1 = make_log("op-1", RecordClass::OperationalLog)?;
    let op_log2 = make_log("op-2", RecordClass::OperationalLog)?;
    let audit1 = make_log("aud-1", RecordClass::Audit)?;
    let audit2 = make_log("aud-2", RecordClass::Authorization)?;
    let audit3 = make_log("aud-3", RecordClass::ClinicalSafety)?;

    let o1 = pipeline.enqueue_record(&t_a, &op_log1, 10_000_000_000)?;
    assert_eq!(
        o1.get(&DestinationId::parse("a-loki")?),
        Some(&EnqueueOutcome::Enqueued)
    );
    assert_eq!(
        o1.get(&DestinationId::parse("a-splunk")?),
        Some(&EnqueueOutcome::Enqueued)
    );
    let _ = pipeline.enqueue_record(&t_a, &op_log2, 11_000_000_000)?;
    // Queue full (2/2 operational): protected Audit evicts oldest operational item
    let o_evict = pipeline.enqueue_record(&t_a, &audit1, 12_000_000_000)?;
    assert_eq!(
        o_evict.get(&DestinationId::parse("a-loki")?),
        Some(&EnqueueOutcome::EnqueuedEvictedOperational)
    );
    assert!(pipeline.is_observability_degraded());
    // Fill second slot with protected record (evicting op_log2)
    let o_evict2 = pipeline.enqueue_record(&t_a, &audit2, 13_000_000_000)?;
    assert_eq!(
        o_evict2.get(&DestinationId::parse("a-loki")?),
        Some(&EnqueueOutcome::EnqueuedEvictedOperational)
    );
    // Queue now 2/2 protected: audit3 fails closed with typed ProtectedRecordNotAdmitted
    let Err(TelemetryError::ProtectedRecordNotAdmitted {
        record_class,
        rejected_destinations,
    }) = pipeline.enqueue_record(&t_a, &audit3, 14_000_000_000)
    else {
        return Err("expected ProtectedRecordNotAdmitted when all destinations are full of protected records".into());
    };
    assert_eq!(record_class, "clinical_safety");
    assert_eq!(rejected_destinations, 2);

    // 3. Metrics cardinality cap on a-mimir (cap = 1)
    let m1 = MetricSample::new(
        DashboardMetric::PlanLatencyMillis,
        15_000_000_000,
        12,
        BTreeMap::from([("outcome".to_owned(), "ok".to_owned())]),
    )?;
    let m2 = MetricSample::new(
        DashboardMetric::PlanLatencyMillis,
        16_000_000_000,
        24,
        BTreeMap::from([("outcome".to_owned(), "fail".to_owned())]),
    )?;
    let mo1 = pipeline.enqueue_metric(&t_a, &m1, 15_000_000_000);
    assert_eq!(
        mo1.get(&DestinationId::parse("a-mimir")?),
        Some(&EnqueueOutcome::Enqueued)
    );
    let mo2 = pipeline.enqueue_metric(&t_a, &m2, 16_000_000_000);
    assert_eq!(
        mo2.get(&DestinationId::parse("a-mimir")?),
        Some(&EnqueueOutcome::DroppedCardinalityCap)
    );

    // 4. Independent destination flush: a-loki hits OTLP count-only OtlpPartialSuccess
    //    (must NOT retry per OTLP 1.12.0; drops rejected_count directly & surfaces warning),
    //    a-splunk hits Splunk HEC indexed PartialReject on index 0, while a-mimir and b-otlp
    //    succeed cleanly!
    let scripted = ScriptedTransport::new();
    let transport: Arc<dyn ExportTransport> = scripted.clone();
    scripted.push(
        "a-loki",
        Ok(TransportAck::OtlpPartialSuccess {
            rejected_count: 1,
            error_message: Some("schema\nwarning\tbounded".to_owned()),
        }),
    );
    scripted.push(
        "a-splunk",
        Ok(TransportAck::PartialReject {
            accepted_count: 1,
            rejected_indices: vec![0],
            reason_code: "rate_limited".to_owned(),
        }),
    );

    let t0 = std::time::Instant::now();
    let reports = pipeline.flush_all_at(&transport, t0);
    assert_eq!(reports.len(), 5);
    let by_id: BTreeMap<&str, _> = reports
        .iter()
        .map(|r| (r.destination_id.as_str(), r))
        .collect();

    let loki_rep = by_id.get("a-loki").ok_or("missing a-loki report")?;
    assert_eq!(loki_rep.dispatched_count, 2);
    assert_eq!(loki_rep.accepted_count, 1);
    assert_eq!(loki_rep.retried_count, 0);
    assert_eq!(loki_rep.dropped_count, 1);
    assert_eq!(loki_rep.partial_rejected_count, 1);
    assert_eq!(
        loki_rep.collector_warning.as_deref(),
        Some("schema warning bounded")
    );
    assert!(!loki_rep.durable_compliance_retention_proved);
    assert!(loki_rep.degraded);

    let splunk_rep = by_id.get("a-splunk").ok_or("missing a-splunk report")?;
    assert_eq!(splunk_rep.dispatched_count, 2);
    assert_eq!(splunk_rep.accepted_count, 1);
    assert_eq!(splunk_rep.retried_count, 1);
    assert_eq!(splunk_rep.dropped_count, 0);
    assert_eq!(splunk_rep.partial_rejected_count, 1);
    assert!(splunk_rep.degraded);

    let mimir_id = DestinationId::parse("a-mimir")?;
    let mimir_rep = by_id.get("a-mimir").ok_or("missing a-mimir report")?;
    assert_eq!(mimir_rep.accepted_count, 1);
    // Prior cardinality-cap drop latches degraded until explicitly acknowledged.
    assert!(mimir_rep.degraded);
    pipeline.acknowledge_degraded_loss(&mimir_id)?;
    let mimir_health = pipeline
        .snapshot_health(19_000_000_000)
        .into_iter()
        .find(|h| h.destination_id == mimir_id)
        .ok_or("missing a-mimir health")?;
    assert!(!mimir_health.degraded);
    assert!(mimir_health.drops_total >= 1);

    let tempo_rep = by_id.get("a-tempo").ok_or("missing a-tempo report")?;
    assert_eq!(tempo_rep.dispatched_count, 0);
    assert!(!tempo_rep.degraded);

    let b_rep = by_id.get("b-otlp").ok_or("missing b-otlp report")?;
    assert_eq!(b_rep.dispatched_count, 1);
    assert_eq!(b_rep.accepted_count, 1);
    assert!(!b_rep.degraded);

    // 5. Protected Audit record on a-splunk honors exponential backoff and enforces bounded
    //    max_retries on PartialReject (dropping cleanly once max_retries = 1 is exhausted).
    let loki_id = DestinationId::parse("a-loki")?;
    let splunk_id = DestinationId::parse("a-splunk")?;
    let splunk_backoff = pipeline.flush_destination_at(&splunk_id, &transport, t0)?;
    assert_eq!(splunk_backoff.dispatched_count, 0);
    assert!(splunk_backoff.degraded);

    let t1 = t0 + Duration::from_millis(150);
    scripted.push(
        "a-splunk",
        Ok(TransportAck::PartialReject {
            accepted_count: 0,
            rejected_indices: vec![0],
            reason_code: "still_rejected".to_owned(),
        }),
    );
    let splunk_rep2 = pipeline.flush_destination_at(&splunk_id, &transport, t1)?;
    assert_eq!(splunk_rep2.dispatched_count, 1);
    assert_eq!(splunk_rep2.retried_count, 0);
    assert_eq!(splunk_rep2.dropped_count, 1);
    assert_eq!(splunk_rep2.partial_rejected_count, 1);

    // Permanent transport error drops batch cleanly without retries (including protected records)
    let perm_log = make_log("perm-1", RecordClass::Audit)?;
    let _ = pipeline.enqueue_record(&t_a, &perm_log, 18_000_000_000)?;
    let t2 = t1 + Duration::from_millis(250);
    scripted.push(
        "a-splunk",
        Err(TransportError::Permanent {
            code: "invalid_token".to_owned(),
        }),
    );
    let splunk_perm = pipeline.flush_destination_at(&splunk_id, &transport, t2)?;
    assert_eq!(splunk_perm.dispatched_count, 1);
    assert_eq!(splunk_perm.accepted_count, 0);
    assert_eq!(splunk_perm.dropped_count, 1);
    assert!(splunk_perm.degraded);

    // OTLP warning-only OtlpPartialSuccess (rejected_count == 0, non-empty warning over 256B)
    let long_warn = "w".repeat(MAX_COLLECTOR_WARNING_BYTES + 40);
    scripted.push(
        "a-loki",
        Ok(TransportAck::OtlpPartialSuccess {
            rejected_count: 0,
            error_message: Some(long_warn),
        }),
    );
    let loki_warn_rep = pipeline.flush_destination_at(&loki_id, &transport, t2)?;
    assert_eq!(loki_warn_rep.dispatched_count, 1);
    assert_eq!(loki_warn_rep.accepted_count, 1);
    assert_eq!(loki_warn_rep.dropped_count, 0);
    assert_eq!(loki_warn_rep.partial_rejected_count, 0);
    assert_eq!(
        loki_warn_rep.collector_warning.as_deref().map(str::len),
        Some(MAX_COLLECTOR_WARNING_BYTES)
    );
    assert!(loki_warn_rep.degraded);

    // Empty OtlpPartialSuccess succeeds cleanly, but prior drops keep degraded latched until
    // explicitly acknowledged by the operator/consumer.
    let clear_log = make_log("loki-clear", RecordClass::Audit)?;
    let _ = pipeline.enqueue_record(&t_a, &clear_log, 19_000_000_000)?;
    scripted.push(
        "a-loki",
        Ok(TransportAck::OtlpPartialSuccess {
            rejected_count: 0,
            error_message: None,
        }),
    );
    let loki_clear_rep = pipeline.flush_destination_at(&loki_id, &transport, t2)?;
    assert_eq!(loki_clear_rep.accepted_count, 1);
    assert!(loki_clear_rep.degraded);
    assert_eq!(loki_clear_rep.collector_warning, None);
    pipeline.acknowledge_degraded_loss(&loki_id)?;
    let loki_acked_health = pipeline
        .snapshot_health(19_500_000_000)
        .into_iter()
        .find(|h| h.destination_id == loki_id)
        .ok_or("missing a-loki health after acknowledge")?;
    assert!(!loki_acked_health.degraded);
    assert_eq!(loki_acked_health.drops_total, 4);
    assert_eq!(loki_acked_health.protected_drops_total, 2);
    assert_eq!(loki_acked_health.partial_rejects_total, 1);

    // 6. Unknown destination errors
    let missing_id = DestinationId::parse("does-not-exist")?;
    assert_eq!(
        pipeline.flush_destination(&missing_id, &transport),
        Err(TelemetryError::UnknownDestination {
            destination_id: "does-not-exist".to_owned()
        })
    );
    assert_eq!(
        pipeline.record_projection_error(&missing_id),
        Err(TelemetryError::UnknownDestination {
            destination_id: "does-not-exist".to_owned()
        })
    );
    pipeline.record_projection_error(&loki_id)?;

    // 7. Snapshot health & export dashboard metrics
    let health_list = pipeline.snapshot_health(20_000_000_000);
    let loki_health = health_list
        .iter()
        .find(|h| h.destination_id == loki_id)
        .ok_or("missing a-loki health")?;
    assert_eq!(loki_health.tenant_id, t_a);
    assert_eq!(loki_health.protocol, ExportProtocol::GrafanaLokiOtlp);
    assert_eq!(loki_health.backlog_len, 0);
    assert_eq!(loki_health.in_doubt_len, 0);
    assert_eq!(loki_health.queued_bytes, 0);
    assert_eq!(loki_health.oldest_queued_age_seconds, 0);
    assert_eq!(loki_health.retries_total, 0);
    assert_eq!(loki_health.drops_total, 4); // 2 evicted + 1 full + 1 OTLP partial-rejected
    assert_eq!(loki_health.protected_drops_total, 2); // 1 full + 1 OTLP partial-rejected
    assert_eq!(loki_health.partial_rejects_total, 1);
    assert_eq!(loki_health.projection_errors_total, 1);
    assert_eq!(loki_health.sent_items_total, 3);
    assert_eq!(loki_health.started_at_unix_nanos, 1_000_000_000);
    assert!(loki_health.degraded);

    let health_metrics = loki_health.to_dashboard_metrics(20_000_000_000)?;
    assert_eq!(health_metrics.len(), 7);
    assert_eq!(
        health_metrics[0].metric(),
        DashboardMetric::ExportBacklogItems
    );
    assert_eq!(health_metrics[0].start_timestamp_unix_nanos(), None);
    assert_eq!(
        health_metrics[1].metric(),
        DashboardMetric::ExportOldestAgeSeconds
    );
    assert_eq!(health_metrics[1].start_timestamp_unix_nanos(), None);
    assert_eq!(
        health_metrics[2].metric(),
        DashboardMetric::ExportRetriesTotal
    );
    assert_eq!(
        health_metrics[2].start_timestamp_unix_nanos(),
        Some(1_000_000_000)
    );
    assert_eq!(
        health_metrics[3].metric(),
        DashboardMetric::ExportDropsTotal
    );
    assert_eq!(
        health_metrics[3].start_timestamp_unix_nanos(),
        Some(1_000_000_000)
    );
    assert_eq!(
        health_metrics[4].metric(),
        DashboardMetric::ExportProtectedDropsTotal
    );
    assert_eq!(health_metrics[4].value(), 2);
    assert_eq!(
        health_metrics[4].start_timestamp_unix_nanos(),
        Some(1_000_000_000)
    );
    assert_eq!(
        health_metrics[5].metric(),
        DashboardMetric::ExportPartialRejectsTotal
    );
    assert_eq!(
        health_metrics[5].start_timestamp_unix_nanos(),
        Some(1_000_000_000)
    );
    assert_eq!(
        health_metrics[6].metric(),
        DashboardMetric::ProjectionErrorsTotal
    );
    assert_eq!(
        health_metrics[6].start_timestamp_unix_nanos(),
        Some(1_000_000_000)
    );
    Ok(())
}

#[test]
fn pipeline_transient_fifo_retry_malformed_ack_mixed_signals_and_encode_error() -> TestResult {
    let t_a = tenant_a()?;
    let dest = make_dest(
        "otlp-mix",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/all",
        None,
        8,
        2,
        1,
        1_000,
        ProtocolOptions::default(),
    )?;
    let dest_id = dest.id().clone();
    let mut pipeline = TelemetryPipeline::with_default_cardinality_cap(vec![dest], 1_000_000_000)?;

    // Enqueue 2 logs + 1 trace: flush stops at signal boundary (dispatches only the 2 logs)
    let log1 = make_log("fifo-1", RecordClass::Audit)?;
    let log2 = make_log("fifo-2", RecordClass::Audit)?;
    let trace1 = make_trace("tr-1", TRACE_ID_1, SPAN_ID_1)?;
    pipeline.enqueue_record(&t_a, &log1, 10_000_000_000)?;
    pipeline.enqueue_record(&t_a, &log2, 12_000_000_000)?;
    pipeline.enqueue_record(&t_a, &trace1, 15_000_000_000)?;

    // Check oldest queued age seconds (25s - 10s = 15s)
    let snap = pipeline.snapshot_health(25_000_000_000);
    assert_eq!(snap[0].backlog_len, 3);
    assert_eq!(snap[0].oldest_queued_age_seconds, 15);

    // First flush hits Transient error -> both logs re-queued in FIFO order (fifo-1 before fifo-2)
    let scripted = ScriptedTransport::new();
    let transport: Arc<dyn ExportTransport> = scripted.clone();
    let t0 = std::time::Instant::now();
    scripted.push(
        "otlp-mix",
        Err(TransportError::Transient {
            code: "timeout".to_owned(),
        }),
    );
    let r1 = pipeline.flush_destination_at(&dest_id, &transport, t0)?;
    assert_eq!(r1.dispatched_count, 2);
    assert_eq!(r1.retried_count, 2);
    assert_eq!(r1.dropped_count, 0);
    assert!(r1.degraded);

    // Second flush after backoff succeeds -> verify FIFO order preserved (fifo-1 before fifo-2)
    let t1 = t0 + Duration::from_millis(150);
    let r2 = pipeline.flush_destination_at(&dest_id, &transport, t1)?;
    assert_eq!(r2.accepted_count, 2);
    assert!(!r2.degraded);
    let sent = scripted.sent_snapshot();
    let body2 = sent
        .get(1)
        .and_then(|(_, p)| p.body())
        .ok_or("missing second OTLP payload")?;
    let pos1 = body2.find("fifo-1").ok_or("missing fifo-1")?;
    let pos2 = body2.find("fifo-2").ok_or("missing fifo-2")?;
    assert!(pos1 < pos2, "FIFO order violated on transient retry");

    // Third flush dispatches the operational trace and hits malformed FullAck -> retries with
    // explicit in_doubt_count + collector_warning, then hits protocol-mismatched PartialReject on
    // OTLP -> drops after exhausting max_retries = 1 while still surfacing delivery uncertainty.
    scripted.push("otlp-mix", Ok(TransportAck::FullAck { accepted_count: 99 }));
    let r3 = pipeline.flush_destination_at(&dest_id, &transport, t1)?;
    assert_eq!(r3.retried_count, 1);
    assert_eq!(r3.dropped_count, 0);
    assert_eq!(r3.in_doubt_count, 1);
    assert_eq!(
        r3.collector_warning.as_deref(),
        Some(INVALID_ACK_COLLECTOR_WARNING)
    );
    assert!(r3.degraded);

    let t2 = t1 + Duration::from_millis(150);
    scripted.push(
        "otlp-mix",
        Ok(TransportAck::PartialReject {
            accepted_count: 0,
            rejected_indices: vec![0],
            reason_code: "not_allowed_on_otlp".to_owned(),
        }),
    );
    let r4 = pipeline.flush_destination_at(&dest_id, &transport, t2)?;
    assert_eq!(r4.retried_count, 0);
    assert_eq!(r4.dropped_count, 1);
    assert_eq!(r4.in_doubt_count, 1);
    assert_eq!(
        r4.collector_warning.as_deref(),
        Some(INVALID_ACK_COLLECTOR_WARNING)
    );
    assert!(r4.degraded);

    // Deeply nested body is now rejected upfront at TelemetryRecord::new (fail-closed before queue)
    let mut deep_body = JsonValue::String("leaf".to_owned());
    for _ in 0..20 {
        deep_body = JsonValue::Array(vec![deep_body]);
    }
    assert!(matches!(
        measure_otlp_any_value_budget(&deep_body),
        Err(TelemetryError::InvalidField { field: "body", .. })
    ));
    assert!(matches!(
        TelemetryRecord::new(
            "bad-mcj1",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            deep_body,
            BTreeMap::new(),
            None,
            None,
            None,
        ),
        Err(TelemetryError::InvalidField { field: "body", .. })
    ));
    // Oversized body nodes and oversized body string bytes also fail closed upfront
    let wide_nodes = JsonValue::Array(vec![JsonValue::Null; MAX_BODY_OTLP_NODES + 1]);
    assert!(matches!(
        measure_otlp_any_value_budget(&wide_nodes),
        Err(TelemetryError::InvalidField { field: "body", .. })
    ));
    let huge_str = JsonValue::String("x".repeat(MAX_BODY_OTLP_STRING_BYTES + 1));
    assert!(matches!(
        measure_otlp_any_value_budget(&huge_str),
        Err(TelemetryError::InvalidField { field: "body", .. })
    ));
    let ok_budget = measure_otlp_any_value_budget(&JsonValue::String("ok".to_owned()))?;
    assert!(ok_budget.depth <= MAX_BODY_OTLP_DEPTH);

    // DestinationHealth::to_dashboard_metrics overflow guards
    let base_health = DestinationHealth {
        destination_id: dest_id,
        tenant_id: t_a,
        protocol: ExportProtocol::OtlpHttp,
        backlog_len: 0,
        in_doubt_len: 0,
        queued_bytes: 0,
        oldest_queued_age_seconds: 0,
        retries_total: 0,
        drops_total: 0,
        protected_drops_total: 0,
        partial_rejects_total: 0,
        projection_errors_total: 0,
        sent_items_total: 0,
        consecutive_failures: 0,
        started_at_unix_nanos: 0,
        degraded: false,
    };
    let mut h_backlog = base_health.clone();
    h_backlog.backlog_len = usize::MAX;
    assert!(h_backlog.to_dashboard_metrics(1).is_err());

    let mut h_age = base_health.clone();
    h_age.oldest_queued_age_seconds = u64::MAX;
    assert!(h_age.to_dashboard_metrics(1).is_err());

    let mut h_ret = base_health.clone();
    h_ret.retries_total = u64::MAX;
    assert!(h_ret.to_dashboard_metrics(1).is_err());

    let mut h_drop = base_health.clone();
    h_drop.drops_total = u64::MAX;
    assert!(h_drop.to_dashboard_metrics(1).is_err());

    let mut h_pdrop = base_health.clone();
    h_pdrop.protected_drops_total = u64::MAX;
    assert!(h_pdrop.to_dashboard_metrics(1).is_err());

    let mut h_part = base_health.clone();
    h_part.partial_rejects_total = u64::MAX;
    assert!(h_part.to_dashboard_metrics(1).is_err());

    let mut h_proj = base_health;
    h_proj.projection_errors_total = u64::MAX;
    assert!(h_proj.to_dashboard_metrics(1).is_err());
    Ok(())
}

#[test]
fn boundary_lengths_parent_pid_batch_cap_and_multi_partial_reject() -> TestResult {
    // 1. Exact max-length boundaries for identifier token and printable fields + parent_pid
    let max_id = "a".repeat(MAX_EVENT_ID_BYTES);
    let max_field = "p".repeat(MAX_OBSERVATION_FIELD_BYTES);
    let proc_with_parent = ProcessObservationRecord::new(
        max_id.clone(),
        1_700_000_000_000,
        ProcessAction::Start,
        512,
        Some(42),
        max_field.clone(),
        "/usr/bin/muniod",
        "dev-boundary-1",
        make_actor()?,
        None,
    )?;
    assert_eq!(proc_with_parent.parent_pid(), Some(42));
    assert_eq!(proc_with_parent.event_id(), max_id);
    assert_eq!(proc_with_parent.process_name(), max_field);

    let proc_without_parent = ProcessObservationRecord::new(
        "proc-no-parent",
        1_700_000_000_000,
        ProcessAction::Stop,
        513,
        None,
        "muniod",
        "/usr/bin/muniod",
        "dev-boundary-1",
        make_actor()?,
        None,
    )?;
    assert_eq!(proc_without_parent.parent_pid(), None);

    let api_rec = ApiActivityAuditRecord::new(
        max_id,
        1_700_000_000_000,
        "plan.create",
        "allowed",
        "human_admin",
        ApiActivityStatus::http(200)?,
    )?;
    assert_eq!(api_rec.event_id().len(), MAX_EVENT_ID_BYTES);

    // 2. Exact 64-byte PartialReject reason_code boundary
    let max_reason = "r".repeat(64);
    let ack = TransportAck::PartialReject {
        accepted_count: 1,
        rejected_indices: vec![0, 2],
        reason_code: max_reason,
    };
    let validated = ack.validate_for_batch(3)?;
    assert_eq!(
        validated,
        ValidatedAck {
            accepted_count: 1,
            rejected_count: 2,
        }
    );

    // 3. Batch-size cap when queue has more items than max_batch_size
    let t_a = tenant_a()?;
    let dest_cap = make_dest(
        "cap-2",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        8,
        2,
        2,
        0,
        ProtocolOptions::default(),
    )?;
    let cap_id = dest_cap.id().clone();
    let mut pipeline_cap =
        TelemetryPipeline::with_default_cardinality_cap(vec![dest_cap], 1_000_000_000)?;
    for i in 1..=3 {
        let rec = make_log(&format!("cap-log-{i}"), RecordClass::Audit)?;
        pipeline_cap.enqueue_record(&t_a, &rec, 1_000_000_000 * i)?;
    }
    let scripted = ScriptedTransport::new();
    let transport: Arc<dyn ExportTransport> = scripted.clone();
    let first = pipeline_cap.flush_destination(&cap_id, &transport)?;
    assert_eq!(first.dispatched_count, 2);
    assert_eq!(first.accepted_count, 2);
    let second = pipeline_cap.flush_destination(&cap_id, &transport)?;
    assert_eq!(second.dispatched_count, 1);
    assert_eq!(second.accepted_count, 1);

    // 4. Multi-index PartialReject on Splunk HEC exercises rejected_cursor increment beyond index 0
    let dest_multi = make_dest(
        "multi-rej",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net/services/collector/event",
        Some("secretref://kv/hec"),
        8,
        3,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let multi_id = dest_multi.id().clone();
    let mut pipeline_multi =
        TelemetryPipeline::with_default_cardinality_cap(vec![dest_multi], 1_000_000_000)?;
    for i in 1..=3 {
        let rec = make_log(&format!("multi-log-{i}"), RecordClass::Audit)?;
        pipeline_multi.enqueue_record(&t_a, &rec, 2_000_000_000 * i)?;
    }
    let t0 = std::time::Instant::now();
    scripted.push(
        "multi-rej",
        Ok(TransportAck::PartialReject {
            accepted_count: 1,
            rejected_indices: vec![0, 2],
            reason_code: "partial_throttle".to_owned(),
        }),
    );
    let r_multi = pipeline_multi.flush_destination_at(&multi_id, &transport, t0)?;
    assert_eq!(r_multi.dispatched_count, 3);
    assert_eq!(r_multi.accepted_count, 1);
    assert_eq!(r_multi.retried_count, 2);
    assert_eq!(r_multi.dropped_count, 0);
    assert_eq!(r_multi.partial_rejected_count, 2);
    // Next flush after backoff accepts the 2 re-queued items (multi-log-1 and multi-log-3 in FIFO order)
    let r_retry = pipeline_multi.flush_destination_at(
        &multi_id,
        &transport,
        t0 + Duration::from_millis(150),
    )?;
    assert_eq!(r_retry.dispatched_count, 2);
    assert_eq!(r_retry.accepted_count, 2);
    let sent = scripted.sent_snapshot();
    let body_retry = sent
        .last()
        .and_then(|(_, p)| p.body())
        .ok_or("missing retry payload")?;
    assert!(body_retry.contains("multi-log-1"));
    assert!(!body_retry.contains("multi-log-2"));
    assert!(body_retry.contains("multi-log-3"));
    Ok(())
}

// ============================================================================
// Independent Protobuf wire decoder & strict OTLP JSON schema validator
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProtoFieldValue {
    Varint(u64),
    Fixed64(u64),
    Bytes(Vec<u8>),
}

fn decode_proto_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *buf.get(*pos).ok_or_else(|| "truncated varint".to_owned())?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift >= 64 {
            return Err("varint overflow".to_owned());
        }
    }
}

fn decode_proto_fields(buf: &[u8]) -> Result<Vec<(u32, ProtoFieldValue)>, String> {
    let mut pos = 0usize;
    let mut fields = Vec::new();
    while pos < buf.len() {
        let tag = decode_proto_varint(buf, &mut pos)?;
        let field_num = u32::try_from(tag >> 3).map_err(|_| "field number overflow".to_owned())?;
        let wire_type = tag & 0x7;
        let val = match wire_type {
            0 => ProtoFieldValue::Varint(decode_proto_varint(buf, &mut pos)?),
            1 => {
                let slice = buf
                    .get(pos..pos.saturating_add(8))
                    .ok_or_else(|| "truncated fixed64".to_owned())?;
                pos += 8;
                let mut arr = [0u8; 8];
                arr.copy_from_slice(slice);
                ProtoFieldValue::Fixed64(u64::from_le_bytes(arr))
            }
            2 => {
                let len = usize::try_from(decode_proto_varint(buf, &mut pos)?)
                    .map_err(|_| "length overflow".to_owned())?;
                let slice = buf
                    .get(pos..pos.saturating_add(len))
                    .ok_or_else(|| "truncated length-delimited field".to_owned())?;
                pos += len;
                ProtoFieldValue::Bytes(slice.to_vec())
            }
            other => return Err(format!("unexpected wire type {other}")),
        };
        fields.push((field_num, val));
    }
    Ok(fields)
}

fn decode_grpc_frame(framed: &[u8]) -> Result<&[u8], String> {
    if framed.len() < 5 {
        return Err("gRPC frame shorter than 5-byte prefix".to_owned());
    }
    if framed.first().copied() != Some(0) {
        return Err("expected uncompressed gRPC flag byte 0x00".to_owned());
    }
    let len_slice = framed
        .get(1..5)
        .ok_or_else(|| "missing gRPC length prefix".to_owned())?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(len_slice);
    let declared_len = usize::try_from(u32::from_be_bytes(arr)).map_err(|_| "len".to_owned())?;
    let payload = framed
        .get(5..)
        .ok_or_else(|| "missing gRPC payload".to_owned())?;
    if payload.len() != declared_len {
        return Err(format!(
            "gRPC frame length mismatch: declared {declared_len}, actual {}",
            payload.len()
        ));
    }
    Ok(payload)
}

fn find_bytes_field(fields: &[(u32, ProtoFieldValue)], number: u32) -> Result<&[u8], String> {
    for (n, v) in fields {
        if *n == number
            && let ProtoFieldValue::Bytes(b) = v
        {
            return Ok(b.as_slice());
        }
    }
    Err(format!("missing bytes field #{number}"))
}

fn find_varint_field(fields: &[(u32, ProtoFieldValue)], number: u32) -> Result<u64, String> {
    for (n, v) in fields {
        if *n == number
            && let ProtoFieldValue::Varint(x) = v
        {
            return Ok(*x);
        }
    }
    Err(format!("missing varint field #{number}"))
}

fn find_fixed64_field(fields: &[(u32, ProtoFieldValue)], number: u32) -> Result<u64, String> {
    for (n, v) in fields {
        if *n == number
            && let ProtoFieldValue::Fixed64(x) = v
        {
            return Ok(*x);
        }
    }
    Err(format!("missing fixed64 field #{number}"))
}

fn decode_kv_map(
    fields: &[(u32, ProtoFieldValue)],
    attr_field: u32,
) -> Result<BTreeMap<String, Vec<(u32, ProtoFieldValue)>>, String> {
    let mut map = BTreeMap::new();
    for (n, v) in fields {
        if *n == attr_field
            && let ProtoFieldValue::Bytes(kv_bytes) = v
        {
            let kv_fields = decode_proto_fields(kv_bytes)?;
            let key = std::str::from_utf8(find_bytes_field(&kv_fields, 1)?)
                .map_err(|_| "non-UTF8 key".to_owned())?
                .to_owned();
            let val_bytes = find_bytes_field(&kv_fields, 2)?;
            map.insert(key, decode_proto_fields(val_bytes)?);
        }
    }
    Ok(map)
}

fn validate_otlp_any_value_json(val: &JsonValue) -> Result<(), String> {
    let JsonValue::Object(map) = val else {
        return Err("OTLP AnyValue must be a JSON object".to_owned());
    };
    if map.is_empty() {
        return Ok(());
    }
    if map.len() != 1 {
        return Err(format!(
            "OTLP AnyValue oneof must have 0 or 1 key, got {}",
            map.len()
        ));
    }
    let Some((key, inner)) = map.iter().next() else {
        return Err("missing AnyValue key".to_owned());
    };
    match key.as_str() {
        "stringValue" => match inner {
            JsonValue::String(_) => Ok(()),
            _ => Err("stringValue must be a JSON string".to_owned()),
        },
        "boolValue" => match inner {
            JsonValue::Bool(_) => Ok(()),
            _ => Err("boolValue must be a JSON bool".to_owned()),
        },
        "intValue" => match inner {
            JsonValue::String(s) if s.parse::<i64>().is_ok() => Ok(()),
            _ => Err("intValue must be a decimal i64 string".to_owned()),
        },
        "arrayValue" => {
            let JsonValue::Object(arr_obj) = inner else {
                return Err("arrayValue must be an object".to_owned());
            };
            let Some(JsonValue::Array(vals)) = arr_obj.get("values") else {
                return Err("arrayValue must contain values array".to_owned());
            };
            for item in vals {
                validate_otlp_any_value_json(item)?;
            }
            Ok(())
        }
        "kvlistValue" => {
            let JsonValue::Object(kv_obj) = inner else {
                return Err("kvlistValue must be an object".to_owned());
            };
            let Some(JsonValue::Array(vals)) = kv_obj.get("values") else {
                return Err("kvlistValue must contain values array".to_owned());
            };
            for entry in vals {
                validate_otlp_kv_json(entry)?;
            }
            Ok(())
        }
        other => Err(format!("unexpected OTLP AnyValue key `{other}`")),
    }
}

fn validate_otlp_kv_json(val: &JsonValue) -> Result<(), String> {
    let JsonValue::Object(map) = val else {
        return Err("OTLP KeyValue must be an object".to_owned());
    };
    if map.len() != 2 {
        return Err("OTLP KeyValue must have exactly key and value".to_owned());
    }
    if !matches!(map.get("key"), Some(JsonValue::String(_))) {
        return Err("OTLP KeyValue.key must be a string".to_owned());
    }
    let Some(v) = map.get("value") else {
        return Err("OTLP KeyValue missing value".to_owned());
    };
    validate_otlp_any_value_json(v)
}

#[test]
fn otlp_grpc_protobuf_wire_decoder_verifies_logs_metrics_and_traces() -> TestResult {
    let t_a = tenant_a()?;
    let grpc = make_dest(
        "grpc-a",
        &t_a,
        ExportProtocol::OtlpGrpc,
        "https://otel.example.net:4317",
        None,
        16,
        8,
        2,
        1_000,
        ProtocolOptions::default(),
    )?;

    // 1. OTLP/gRPC Logs
    let mut nested = BTreeMap::new();
    nested.insert("null_k".to_owned(), JsonValue::Null);
    nested.insert("bool_k".to_owned(), JsonValue::Bool(true));
    nested.insert("int_k".to_owned(), JsonValue::Int(-42));
    nested.insert(
        "arr_k".to_owned(),
        JsonValue::Array(vec![JsonValue::String("elem".to_owned())]),
    );
    let log = TelemetryRecord::new(
        "grpc-log-1",
        RecordClass::Audit,
        1_700_000_005_000_000_123,
        17,
        "ERROR",
        JsonValue::Object(nested),
        BTreeMap::from([
            (
                "service.component".to_owned(),
                AttributeValue::String("engine".to_owned()),
            ),
            ("retries".to_owned(), AttributeValue::Int(3)),
            ("enforced".to_owned(), AttributeValue::Bool(false)),
        ]),
        Some(TRACE_ID_1.to_owned()),
        Some(SPAN_ID_1.to_owned()),
        Some("ev-grpc-1".to_owned()),
    )?;
    let log_payload = encode_otlp_logs_batch(&grpc, &[log])?;
    assert_eq!(log_payload.content_type(), "application/grpc");
    assert_eq!(
        log_payload.grpc_service_path(),
        Some("/opentelemetry.proto.collector.logs.v1.LogsService/Export")
    );
    assert_eq!(log_payload.body(), None);
    let raw_logs = decode_grpc_frame(log_payload.body_bytes())?;
    let req_fields = decode_proto_fields(raw_logs)?;
    let rl_fields = decode_proto_fields(find_bytes_field(&req_fields, 1)?)?;
    let res_fields = decode_proto_fields(find_bytes_field(&rl_fields, 1)?)?;
    let res_attrs = decode_kv_map(&res_fields, 1)?;
    assert_eq!(
        find_bytes_field(
            res_attrs
                .get(TENANT_SCOPE_ATTRIBUTE_KEY)
                .ok_or("missing tenant")?,
            1,
        )?,
        TENANT_A.as_bytes()
    );
    assert_eq!(
        find_bytes_field(
            res_attrs
                .get(RETENTION_PROOF_ATTRIBUTE_KEY)
                .ok_or("missing retention proof")?,
            1,
        )?,
        RETENTION_PROOF_ATTRIBUTE_VALUE.as_bytes()
    );
    let sl_fields = decode_proto_fields(find_bytes_field(&rl_fields, 2)?)?;
    let scope_fields = decode_proto_fields(find_bytes_field(&sl_fields, 1)?)?;
    assert_eq!(find_bytes_field(&scope_fields, 1)?, b"munio-telemetry");
    let lr_fields = decode_proto_fields(find_bytes_field(&sl_fields, 2)?)?;
    assert_eq!(
        find_fixed64_field(&lr_fields, 1)?,
        1_700_000_005_000_000_123
    );
    assert_eq!(find_varint_field(&lr_fields, 2)?, 17);
    assert_eq!(find_bytes_field(&lr_fields, 3)?, b"ERROR");
    assert_eq!(find_bytes_field(&lr_fields, 9)?.len(), 16);
    assert_eq!(find_bytes_field(&lr_fields, 10)?.len(), 8);
    let lr_attrs = decode_kv_map(&lr_fields, 6)?;
    assert_eq!(
        find_bytes_field(lr_attrs.get("munio.event_id").ok_or("missing event_id")?, 1)?,
        b"grpc-log-1"
    );
    assert_eq!(
        find_bytes_field(
            lr_attrs
                .get("munio.source_evidence_record_id")
                .ok_or("missing src")?,
            1,
        )?,
        b"ev-grpc-1"
    );

    // 2. OTLP/gRPC Metrics (Gauge + Counter with start_time_unix_nano)
    let gauge = MetricSample::new(
        DashboardMetric::PlanLatencyMillis,
        1_700_000_001_000_000_000,
        19,
        BTreeMap::from([("outcome".to_owned(), "ok".to_owned())]),
    )?;
    let counter = MetricSample::new(
        DashboardMetric::ExportDropsTotal,
        1_700_000_002_000_000_000,
        7,
        BTreeMap::from([("protocol".to_owned(), "otlp_grpc".to_owned())]),
    )?
    .with_start_timestamp(1_700_000_000_000_000_000)?;
    let metrics_payload = encode_otlp_metrics_batch(&grpc, &[gauge, counter])?;
    assert_eq!(metrics_payload.content_type(), "application/grpc");
    assert_eq!(
        metrics_payload.grpc_service_path(),
        Some("/opentelemetry.proto.collector.metrics.v1.MetricsService/Export")
    );
    assert_eq!(metrics_payload.body(), None);
    let raw_metrics = decode_grpc_frame(metrics_payload.body_bytes())?;
    let m_req = decode_proto_fields(raw_metrics)?;
    let rm_fields = decode_proto_fields(find_bytes_field(&m_req, 1)?)?;
    let sm_fields = decode_proto_fields(find_bytes_field(&rm_fields, 2)?)?;
    let metric_msgs: Vec<&[u8]> = sm_fields
        .iter()
        .filter_map(|(n, v)| match (*n, v) {
            (2, ProtoFieldValue::Bytes(b)) => Some(b.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(metric_msgs.len(), 2);
    let m0 = decode_proto_fields(metric_msgs[0])?;
    assert_eq!(find_bytes_field(&m0, 1)?, b"munio.plan.latency_ms");
    let gauge_msg = decode_proto_fields(find_bytes_field(&m0, 5)?)?;
    let dp0 = decode_proto_fields(find_bytes_field(&gauge_msg, 1)?)?;
    assert_eq!(find_fixed64_field(&dp0, 3)?, 1_700_000_001_000_000_000);
    assert_eq!(find_fixed64_field(&dp0, 6)?, 19);
    let m1 = decode_proto_fields(metric_msgs[1])?;
    assert_eq!(
        find_bytes_field(&m1, 1)?,
        b"munio.telemetry.export_drops_total"
    );
    let sum_msg = decode_proto_fields(find_bytes_field(&m1, 7)?)?;
    assert_eq!(find_varint_field(&sum_msg, 2)?, 2); // AGGREGATION_TEMPORALITY_CUMULATIVE
    assert_eq!(find_varint_field(&sum_msg, 3)?, 1); // is_monotonic = true
    let dp1 = decode_proto_fields(find_bytes_field(&sum_msg, 1)?)?;
    assert_eq!(find_fixed64_field(&dp1, 2)?, 1_700_000_000_000_000_000);
    assert_eq!(find_fixed64_field(&dp1, 3)?, 1_700_000_002_000_000_000);
    assert_eq!(find_fixed64_field(&dp1, 6)?, 7);

    // 3. OTLP/gRPC Traces
    let trace = make_trace("grpc-span-1", TRACE_ID_1, SPAN_ID_1)?
        .with_trace_span_metadata("reconcile.apply", 1_700_000_010_500_000_000)?;
    let trace_payload = encode_otlp_traces_batch(&grpc, &[trace])?;
    assert_eq!(trace_payload.content_type(), "application/grpc");
    assert_eq!(
        trace_payload.grpc_service_path(),
        Some("/opentelemetry.proto.collector.trace.v1.TraceService/Export")
    );
    assert_eq!(trace_payload.body(), None);
    let raw_traces = decode_grpc_frame(trace_payload.body_bytes())?;
    let t_req = decode_proto_fields(raw_traces)?;
    let rs_fields = decode_proto_fields(find_bytes_field(&t_req, 1)?)?;
    let ss_fields = decode_proto_fields(find_bytes_field(&rs_fields, 2)?)?;
    let span_fields = decode_proto_fields(find_bytes_field(&ss_fields, 2)?)?;
    assert_eq!(find_bytes_field(&span_fields, 1)?.len(), 16);
    assert_eq!(find_bytes_field(&span_fields, 2)?.len(), 8);
    assert_eq!(find_bytes_field(&span_fields, 5)?, b"reconcile.apply");
    assert_eq!(
        find_fixed64_field(&span_fields, 7)?,
        1_700_000_010_000_000_000
    );
    assert_eq!(
        find_fixed64_field(&span_fields, 8)?,
        1_700_000_010_500_000_000
    );
    Ok(())
}

#[test]
fn otlp_json_recursive_schema_validator_verifies_loki_kvlist_and_all_signals() -> TestResult {
    let t_a = tenant_a()?;
    let mut loki_opts = ProtocolOptions::default();
    loki_opts
        .loki_structured_metadata_keys
        .insert("service.component".to_owned());
    let loki = make_dest(
        "schema-loki",
        &t_a,
        ExportProtocol::GrafanaLokiOtlp,
        "https://loki.example.net/otlp/v1/logs",
        None,
        8,
        4,
        1,
        0,
        loki_opts,
    )?;
    let log = make_log("schema-log-1", RecordClass::Audit)?;
    let payload = encode_otlp_logs_batch(&loki, &[log])?;
    let parsed = mcj1::parse(payload.body().ok_or("missing UTF-8 body")?)?;
    let JsonValue::Object(root) = parsed else {
        return Err("expected root object".into());
    };
    let Some(JsonValue::Array(rls)) = root.get("resourceLogs") else {
        return Err("missing resourceLogs".into());
    };
    let Some(JsonValue::Object(rl0)) = rls.first() else {
        return Err("missing resourceLogs[0]".into());
    };
    assert!(!rl0.contains_key("schemaUrl"));
    let Some(JsonValue::Array(sls)) = rl0.get("scopeLogs") else {
        return Err("missing scopeLogs".into());
    };
    let Some(JsonValue::Object(sl0)) = sls.first() else {
        return Err("missing scopeLogs[0]".into());
    };
    let Some(JsonValue::Array(lrs)) = sl0.get("logRecords") else {
        return Err("missing logRecords".into());
    };
    let Some(JsonValue::Object(lr0)) = lrs.first() else {
        return Err("missing logRecords[0]".into());
    };
    validate_otlp_any_value_json(lr0.get("body").ok_or("missing body")?)?;
    let Some(JsonValue::Array(attrs)) = lr0.get("attributes") else {
        return Err("missing attributes".into());
    };
    let mut found_native_service_component = false;
    for attr in attrs {
        validate_otlp_kv_json(attr)?;
        if let JsonValue::Object(kv) = attr {
            assert_ne!(
                kv.get("key"),
                Some(&JsonValue::String("loki.structured_metadata".to_owned())),
                "must not emit synthetic loki.structured_metadata attribute"
            );
            if kv.get("key") == Some(&JsonValue::String("service.component".to_owned())) {
                found_native_service_component = true;
            }
        }
    }
    assert!(
        found_native_service_component,
        "Loki structured metadata must be emitted as native OTLP logRecord attributes"
    );
    Ok(())
}

#[test]
fn budget_aware_batch_packing_handles_max_1024_audit_batch_without_mcj1_overflow() -> TestResult {
    let t_a = tenant_a()?;
    let dest = make_dest(
        "pack-1024",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        MAX_BATCH_SIZE,
        MAX_BATCH_SIZE,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let dest_id = dest.id().clone();
    let mut pipeline = TelemetryPipeline::with_default_cardinality_cap(vec![dest], 1_000_000_000)?;

    for idx in 0..MAX_BATCH_SIZE {
        let mut attrs = BTreeMap::new();
        for a in 0..20 {
            attrs.insert(
                format!("attr_{a:02}"),
                AttributeValue::String(format!("val-{idx:04}-{a:02}")),
            );
        }
        let rec = TelemetryRecord::new(
            format!("audit-max-{idx:04}"),
            RecordClass::Audit,
            1_700_000_000_000_000_000 + u64::try_from(idx).unwrap_or(0),
            9,
            "INFO",
            JsonValue::String("policy evaluation recorded".to_owned()),
            attrs,
            None,
            None,
            None,
        )?;
        let out = pipeline.enqueue_record(&t_a, &rec, 1_700_000_000_000_000_000)?;
        assert_eq!(out.get(&dest_id), Some(&EnqueueOutcome::Enqueued));
    }

    let scripted = ScriptedTransport::new();
    let transport: Arc<dyn ExportTransport> = scripted.clone();
    let mut total_accepted = 0usize;
    let mut batches = 0usize;
    loop {
        let rep = pipeline.flush_destination(&dest_id, &transport)?;
        if rep.dispatched_count == 0 {
            break;
        }
        assert_eq!(rep.dropped_count, 0);
        assert_eq!(rep.accepted_count, rep.dispatched_count);
        assert!(!rep.degraded);
        total_accepted += rep.accepted_count;
        batches += 1;
    }
    assert_eq!(total_accepted, MAX_BATCH_SIZE);
    assert!(
        batches >= 2,
        "1024x20-attr batch must split safely inside MCJ-1 budget"
    );

    let snap = pipeline.snapshot_health(1_700_000_010_000_000_000);
    assert_eq!(snap[0].projection_errors_total, 0);
    assert_eq!(snap[0].drops_total, 0);
    assert_eq!(
        snap[0].sent_items_total,
        u64::try_from(MAX_BATCH_SIZE).unwrap_or(0)
    );
    for (_, payload) in scripted.sent_snapshot() {
        let body = payload.body().ok_or("expected UTF-8 OTLP JSON")?;
        let _parsed = mcj1::parse(body)?;
    }
    Ok(())
}

#[test]
fn queue_byte_cap_and_atomic_eviction_protect_audit_records_under_memory_pressure() -> TestResult {
    let t_a = tenant_a()?;
    let dest = make_dest(
        "byte-cap",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        64,
        16,
        1,
        0,
        ProtocolOptions::default(),
    )?
    .with_queue_max_bytes(MIN_QUEUE_MAX_BYTES)?;
    let dest_id = dest.id().clone();
    let mut pipeline = TelemetryPipeline::with_default_cardinality_cap(vec![dest], 1_000_000_000)?;

    // Fill queue near 4 KiB byte cap with operational logs (~1.5 KiB each -> 2 fit, 3rd drops)
    let make_sized = |id: &str, class: RecordClass, body_len: usize| {
        TelemetryRecord::new(
            id,
            class,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("a".repeat(body_len)),
            BTreeMap::new(),
            None,
            None,
            None,
        )
    };
    let op1 = make_sized("op-b1", RecordClass::OperationalLog, 1_100)?;
    let op2 = make_sized("op-b2", RecordClass::OperationalLog, 1_100)?;
    let op3 = make_sized("op-b3", RecordClass::OperationalLog, 1_100)?;
    assert_eq!(
        pipeline.enqueue_record(&t_a, &op1, 1)?.get(&dest_id),
        Some(&EnqueueOutcome::Enqueued)
    );
    assert_eq!(
        pipeline.enqueue_record(&t_a, &op2, 2)?.get(&dest_id),
        Some(&EnqueueOutcome::Enqueued)
    );
    assert_eq!(
        pipeline.enqueue_record(&t_a, &op3, 3)?.get(&dest_id),
        Some(&EnqueueOutcome::DroppedQueueFull)
    );

    // Oversized protected Audit record exceeding total queue_max_bytes must NOT evict existing
    // items and returns typed ProtectedRecordNotAdmitted!
    let huge_audit = make_sized("aud-huge", RecordClass::Audit, MIN_QUEUE_MAX_BYTES + 256)?;
    let Err(TelemetryError::ProtectedRecordNotAdmitted {
        record_class,
        rejected_destinations,
    }) = pipeline.enqueue_record(&t_a, &huge_audit, 4)
    else {
        return Err("expected ProtectedRecordNotAdmitted for oversized audit record".into());
    };
    assert_eq!(record_class, "audit");
    assert_eq!(rejected_destinations, 1);
    let snap_after_huge = pipeline.snapshot_health(5);
    assert_eq!(snap_after_huge[0].backlog_len, 2);
    assert!(snap_after_huge[0].queued_bytes <= MIN_QUEUE_MAX_BYTES);

    // Protected Audit record requiring both operational items to be evicted succeeds atomically
    let big_audit = make_sized("aud-big", RecordClass::Audit, 2_600)?;
    assert_eq!(
        pipeline.enqueue_record(&t_a, &big_audit, 6)?.get(&dest_id),
        Some(&EnqueueOutcome::EnqueuedEvictedOperational)
    );
    let snap_after_evict = pipeline.snapshot_health(7);
    assert_eq!(snap_after_evict[0].backlog_len, 1);
    assert!(snap_after_evict[0].queued_bytes <= MIN_QUEUE_MAX_BYTES);
    assert!(snap_after_evict[0].queued_bytes >= 2_600);
    Ok(())
}

struct LatchState {
    fast_completed: bool,
    slow_saw_cancel: bool,
    slow_exited: bool,
}

struct ConcurrentIsolationTransport {
    state: Mutex<LatchState>,
    cvar: Condvar,
}

impl ExportTransport for ConcurrentIsolationTransport {
    fn send(
        &self,
        destination: &DestinationConfig,
        payload: &EncodedPayload,
        context: &SendContext,
    ) -> Result<TransportAck, TransportError> {
        if destination.id().as_str() == "fast-dest" {
            if let Ok(mut guard) = self.state.lock() {
                guard.fast_completed = true;
                self.cvar.notify_all();
            }
            return Ok(TransportAck::FullAck {
                accepted_count: payload.item_count(),
            });
        }
        // Slow destination blocks until pipeline explicit cancellation triggers (bounded so a
        // missing cancel call fails promptly instead of hanging).
        let Ok(mut guard) = self.state.lock() else {
            return Err(TransportError::Transient {
                code: "lock_poisoned".to_owned(),
            });
        };
        let safety_cap = std::time::Instant::now() + Duration::from_secs(1);
        while !context.cancellation_token().is_cancelled() && std::time::Instant::now() < safety_cap
        {
            match self.cvar.wait_timeout(guard, Duration::from_millis(5)) {
                Ok((g, _)) => guard = g,
                Err(_) => {
                    return Err(TransportError::Transient {
                        code: "lock_poisoned".to_owned(),
                    });
                }
            }
        }
        guard.slow_saw_cancel =
            context.cancellation_token().is_cancelled() && context.is_cancelled();
        guard.slow_exited = true;
        self.cvar.notify_all();
        Err(TransportError::Transient {
            code: "send_timeout".to_owned(),
        })
    }
}

#[test]
fn concurrent_flush_all_isolates_stalled_destination_and_enforces_send_timeout_cancellation()
-> TestResult {
    // Direct unit check on CancellationToken and SendContext deadline/remaining semantics.
    let token = munio_telemetry::pipeline::CancellationToken::default();
    assert!(!token.is_cancelled());
    let ctx = SendContext::new(Duration::from_secs(60), token.clone());
    assert!(!ctx.is_cancelled());
    assert!(ctx.remaining() > Duration::ZERO);
    assert_eq!(ctx.timeout(), Duration::from_secs(60));
    token.cancel();
    assert!(token.is_cancelled());
    assert!(ctx.is_cancelled());

    let t_a = tenant_a()?;
    let slow = make_dest(
        "slow-dest",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://slow.example.net/v1/logs",
        None,
        8,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?
    .with_send_timeout_millis(80)?;
    let fast = make_dest(
        "fast-dest",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://fast.example.net/v1/logs",
        None,
        8,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?
    .with_send_timeout_millis(1_000)?;
    let mut pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![slow, fast], 1_000_000_000)?;
    let rec = make_log("iso-1", RecordClass::Audit)?;
    pipeline.enqueue_record(&t_a, &rec, 1_700_000_000_000_000_000)?;

    let iso_transport = Arc::new(ConcurrentIsolationTransport {
        state: Mutex::new(LatchState {
            fast_completed: false,
            slow_saw_cancel: false,
            slow_exited: false,
        }),
        cvar: Condvar::new(),
    });
    let transport: Arc<dyn ExportTransport> = iso_transport.clone();
    let reports = pipeline.flush_all(&transport);
    assert_eq!(reports.len(), 2);
    let by_id: BTreeMap<&str, _> = reports
        .iter()
        .map(|r| (r.destination_id.as_str(), r))
        .collect();
    let fast_rep = by_id.get("fast-dest").ok_or("missing fast-dest report")?;
    let slow_rep = by_id.get("slow-dest").ok_or("missing slow-dest report")?;
    assert_eq!(fast_rep.accepted_count, 1);
    assert!(!fast_rep.degraded);
    assert_eq!(slow_rep.accepted_count, 0);
    assert_eq!(slow_rep.retried_count, 0);
    assert_eq!(slow_rep.in_doubt_count, 1);
    assert!(slow_rep.degraded);

    let guard = iso_transport.state.lock().map_err(|_| "lock poisoned")?;
    let (guard, _) = iso_transport
        .cvar
        .wait_timeout_while(guard, Duration::from_secs(2), |s| !s.slow_exited)
        .map_err(|_| "lock poisoned")?;
    assert!(guard.fast_completed);
    assert!(guard.slow_exited);
    assert!(guard.slow_saw_cancel);
    drop(guard);

    // Reap completed supervised worker: `slow_exited` fires inside `send()` right before the
    // worker closure publishes its outcome into the slot, so poll briefly until reaped.
    let slow_id = DestinationId::parse("slow-dest")?;
    let reap_deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut reaped = pipeline.flush_destination(&slow_id, &transport)?;
    while reaped.in_doubt_count == 1 && std::time::Instant::now() < reap_deadline {
        std::thread::yield_now();
        reaped = pipeline.flush_destination(&slow_id, &transport)?;
    }
    assert_eq!(reaped.dispatched_count, 0);
    assert_eq!(reaped.in_doubt_count, 0);
    assert_eq!(reaped.retried_count, 1);
    assert_eq!(reaped.dropped_count, 0);
    assert!(reaped.degraded);
    Ok(())
}

#[test]
fn trace_sampling_bucket_distribution_and_max_destination_id_metrics_are_sound() -> TestResult {
    let mut kept_500 = 0usize;
    let mut kept_100 = 0usize;
    for i in 0..2_000usize {
        let key = format!("trace-unbiased-{i:06}");
        if evaluate_sampling(RecordClass::OperationalTrace, &key, 500)?.is_kept() {
            kept_500 += 1;
        }
        if evaluate_sampling(RecordClass::OperationalTrace, &key, 100)?.is_kept() {
            kept_100 += 1;
        }
    }
    assert!(
        (850..=1_150).contains(&kept_500),
        "500 permille sample skewed: {kept_500}/2000"
    );
    assert!(
        (130..=270).contains(&kept_100),
        "100 permille sample skewed: {kept_100}/2000"
    );

    // 64-byte DestinationId exports cleanly via to_dashboard_metrics (aligned with MAX_LABEL_VALUE_BYTES)
    let id_64 = DestinationId::parse(&"d".repeat(MAX_DESTINATION_ID_BYTES))?;
    assert_eq!(id_64.as_str().len(), MAX_LABEL_VALUE_BYTES);
    let health = DestinationHealth {
        destination_id: id_64,
        tenant_id: tenant_a()?,
        protocol: ExportProtocol::OtlpGrpc,
        backlog_len: 1,
        in_doubt_len: 0,
        queued_bytes: 512,
        oldest_queued_age_seconds: 2,
        retries_total: 0,
        drops_total: 0,
        protected_drops_total: 0,
        partial_rejects_total: 0,
        projection_errors_total: 0,
        sent_items_total: 10,
        consecutive_failures: 0,
        started_at_unix_nanos: 1_000_000_000,
        degraded: false,
    };
    let samples = health.to_dashboard_metrics(1_700_000_000_000_000_000)?;
    assert_eq!(samples.len(), 7);

    // Trace span metadata validation rejections
    let non_trace = make_log("not-a-trace", RecordClass::Audit)?;
    assert!(
        non_trace
            .with_trace_span_metadata("op.name", 2_000_000_000_000_000_000)
            .is_err()
    );
    let trace_ok = make_trace("tr-meta", TRACE_ID_1, SPAN_ID_1)?;
    assert!(
        trace_ok
            .clone()
            .with_trace_span_metadata("", 1_700_000_010_000_000_000)
            .is_err()
    );
    assert!(
        trace_ok
            .clone()
            .with_trace_span_metadata(
                "a".repeat(MAX_SPAN_NAME_BYTES + 1),
                1_700_000_010_000_000_000
            )
            .is_err()
    );
    assert!(
        trace_ok
            .with_trace_span_metadata("op.ok", 1_700_000_009_999_999_999)
            .is_err()
    );
    Ok(())
}

#[test]
fn body_otlp_budget_loki_tempo_mcj1_cost_and_grpc_batch_shrink_work_end_to_end() -> TestResult {
    // 1. Exercise measure_otlp_any_value_recursive depth rejection across all JsonValue leaf types
    //    (Null, Bool, Int, String) and container types (Array, Object), plus node/string ceilings.
    let nest_array = |mut v: JsonValue, levels: usize| -> JsonValue {
        for _ in 0..levels {
            v = JsonValue::Array(vec![v]);
        }
        v
    };
    let nest_object = |mut v: JsonValue, levels: usize| -> JsonValue {
        for _ in 0..levels {
            let mut m = BTreeMap::new();
            m.insert("k".to_owned(), v);
            v = JsonValue::Object(m);
        }
        v
    };
    for leaf in [
        JsonValue::Null,
        JsonValue::Bool(true),
        JsonValue::Int(-123_456),
        JsonValue::String("deep".to_owned()),
    ] {
        // MAX_BODY_OTLP_DEPTH = 48: 16 array wraps = 48 -> +1/+2 exceeds 48.
        // 15 array wraps (45) + 1 object (container 48, entry 49) hits entry_depth > 48.
        let over_depth_obj = nest_object(leaf.clone(), 12);
        assert!(
            TelemetryRecord::new(
                "depth-obj",
                RecordClass::Audit,
                1_700_000_000_000_000_000,
                9,
                "INFO",
                over_depth_obj,
                BTreeMap::new(),
                None,
                None,
                None,
            )
            .is_err()
        );
        let over_depth_arr = nest_array(leaf, 16);
        assert!(
            TelemetryRecord::new(
                "depth-arr",
                RecordClass::Audit,
                1_700_000_000_000_000_000,
                9,
                "INFO",
                over_depth_arr,
                BTreeMap::new(),
                None,
                None,
                None,
            )
            .is_err()
        );
    }
    // Hit entry_depth > MAX_BODY_OTLP_DEPTH (15 arrays = 45, container = 48, entry = 49)
    // and container_depth > MAX_BODY_OTLP_DEPTH (16 arrays = 48, empty object container = 51).
    let entry_over = nest_array(nest_object(JsonValue::Null, 1), 15);
    assert!(
        TelemetryRecord::new(
            "depth-obj-entry",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            entry_over,
            BTreeMap::new(),
            None,
            None,
            None,
        )
        .is_err()
    );
    assert!(
        TelemetryRecord::new(
            "depth-obj-container",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            nest_array(JsonValue::Object(BTreeMap::new()), 16),
            BTreeMap::new(),
            None,
            None,
            None,
        )
        .is_err()
    );
    // Node budget rejection (> MAX_BODY_OTLP_NODES = 4096)
    let many_nulls = JsonValue::Array(vec![JsonValue::Null; 4_100]);
    assert!(
        TelemetryRecord::new(
            "nodes-over",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            many_nulls,
            BTreeMap::new(),
            None,
            None,
            None,
        )
        .is_err()
    );
    // String byte budget rejection (> MAX_BODY_OTLP_STRING_BYTES = 65536)
    let huge_str = JsonValue::String("a".repeat(65_600));
    assert!(
        TelemetryRecord::new(
            "str-over",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            huge_str,
            BTreeMap::new(),
            None,
            None,
            None,
        )
        .is_err()
    );

    // 2. Exercise GrafanaLokiOtlp structured metadata cost estimation & GrafanaTempoOtlp trace cost
    //    estimation with String, Int, and Bool attributes plus span metadata and source_evidence_record_id.
    let t_a = tenant_a()?;
    let loki_opts = ProtocolOptions {
        loki_structured_metadata_keys: std::collections::BTreeSet::from([
            "str_k".to_owned(),
            "int_k".to_owned(),
            "bool_k".to_owned(),
        ]),
        ..ProtocolOptions::default()
    };
    let loki = make_dest(
        "loki-meta",
        &t_a,
        ExportProtocol::GrafanaLokiOtlp,
        "https://loki.example.net/otlp/v1/logs",
        None,
        16,
        8,
        1,
        1_000,
        loki_opts,
    )?;
    let tempo = make_dest(
        "tempo-meta",
        &t_a,
        ExportProtocol::GrafanaTempoOtlp,
        "https://tempo.example.net/otlp/v1/traces",
        None,
        16,
        8,
        1,
        1_000,
        ProtocolOptions::default(),
    )?;
    let mut pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![loki, tempo], 1_000_000_000)?;

    let mut mixed_attrs = BTreeMap::new();
    mixed_attrs.insert("str_k".to_owned(), AttributeValue::String("v".to_owned()));
    mixed_attrs.insert("int_k".to_owned(), AttributeValue::Int(-7));
    mixed_attrs.insert("bool_k".to_owned(), AttributeValue::Bool(true));

    let log_rec = TelemetryRecord::new(
        "loki-rec-1",
        RecordClass::Audit,
        1_700_000_000_000_000_000,
        9,
        "INFO",
        JsonValue::Int(0),
        mixed_attrs.clone(),
        Some(TRACE_ID_1.to_owned()),
        Some(SPAN_ID_1.to_owned()),
        Some("ev-src-1".to_owned()),
    )?;
    assert!(log_rec.estimated_queue_bytes() > 128);

    let trace_rec = TelemetryRecord::new(
        "tempo-rec-1",
        RecordClass::OperationalTrace,
        1_700_000_000_000_000_000,
        9,
        "INFO",
        JsonValue::String("span".to_owned()),
        mixed_attrs,
        Some(TRACE_ID_1.to_owned()),
        Some(SPAN_ID_1.to_owned()),
        None,
    )?
    .with_trace_span_metadata("munio.dispatch", 1_700_000_005_000_000_000)?;
    assert!(trace_rec.estimated_queue_bytes() > 128);

    pipeline.enqueue_record(&t_a, &log_rec, 1_700_000_000_000_000_000)?;
    pipeline.enqueue_record(&t_a, &trace_rec, 1_700_000_000_000_000_000)?;

    struct SimpleFullAck;
    impl ExportTransport for SimpleFullAck {
        fn send(
            &self,
            _destination: &DestinationConfig,
            payload: &EncodedPayload,
            _context: &SendContext,
        ) -> Result<TransportAck, TransportError> {
            Ok(TransportAck::FullAck {
                accepted_count: payload.item_count(),
            })
        }
    }
    let transport_dyn: Arc<dyn ExportTransport> = Arc::new(SimpleFullAck);
    let reps = pipeline.flush_all(&transport_dyn);
    assert_eq!(reps.len(), 2);
    assert!(reps.iter().all(|r| r.accepted_count == 1 && !r.degraded));

    // 3. Exercise OTLP/gRPC batch auto-shrink when a valid batch exceeds 4 MiB protobuf frame cap
    //    so overflow items are deterministically re-queued at the front in FIFO order.
    let grpc = make_dest(
        "grpc-shrink",
        &t_a,
        ExportProtocol::OtlpGrpc,
        "https://grpc.example.net:4317",
        None,
        1_024,
        1_024,
        1,
        1_000,
        ProtocolOptions::default(),
    )?
    .with_queue_max_bytes(16 * 1024 * 1024)?;
    let mut grpc_pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![grpc], 1_000_000_000)?;
    // Each log has a 7,500-byte string body; 600 logs > 4.5 MiB > 4 MiB gRPC frame limit.
    let big_body = JsonValue::String("b".repeat(7_500));
    for idx in 0..600usize {
        let rec = TelemetryRecord::new(
            format!("grpc-big-{idx:04}"),
            RecordClass::Audit,
            1_700_000_000_000_000_000 + idx as u64,
            9,
            "INFO",
            big_body.clone(),
            BTreeMap::new(),
            Some(TRACE_ID_1.to_owned()),
            Some(SPAN_ID_1.to_owned()),
            None,
        )?;
        let out = grpc_pipeline.enqueue_record(&t_a, &rec, 1_700_000_000_000_000_000)?;
        assert_eq!(
            out.get(&DestinationId::parse("grpc-shrink")?),
            Some(&EnqueueOutcome::Enqueued)
        );
    }
    struct DynamicFullAck;
    impl ExportTransport for DynamicFullAck {
        fn send(
            &self,
            _destination: &DestinationConfig,
            payload: &EncodedPayload,
            _context: &SendContext,
        ) -> Result<TransportAck, TransportError> {
            assert_eq!(payload.content_type(), "application/grpc");
            assert!(payload.body_bytes().len() <= 4 * 1024 * 1024 + 5);
            Ok(TransportAck::FullAck {
                accepted_count: payload.item_count(),
            })
        }
    }
    let dyn_ack: Arc<dyn ExportTransport> = Arc::new(DynamicFullAck);
    let first_flush =
        grpc_pipeline.flush_destination(&DestinationId::parse("grpc-shrink")?, &dyn_ack)?;
    assert_eq!(first_flush.accepted_count, 544);
    assert_eq!(first_flush.dropped_count, 0);
    let second_flush =
        grpc_pipeline.flush_destination(&DestinationId::parse("grpc-shrink")?, &dyn_ack)?;
    assert_eq!(second_flush.accepted_count, 56);
    assert_eq!(second_flush.dropped_count, 0);
    assert_eq!(
        first_flush.accepted_count + second_flush.accepted_count,
        600
    );

    // 4. Exercise OTLP/gRPC metric encoding with start_timestamp_unix_nanos populated.
    let metric_with_start = MetricSample::new(
        DashboardMetric::ExportRetriesTotal,
        1_700_000_010_000_000_000,
        4,
        BTreeMap::from([("destination_id".to_owned(), "grpc-shrink".to_owned())]),
    )?
    .with_start_timestamp(1_700_000_000_000_000_000)?;
    let grpc_cfg = make_dest(
        "grpc-m",
        &t_a,
        ExportProtocol::OtlpGrpc,
        "https://grpc.example.net:4317",
        None,
        8,
        4,
        1,
        1_000,
        ProtocolOptions::default(),
    )?;
    let encoded_m = encode_otlp_metrics_batch(&grpc_cfg, &[metric_with_start])?;
    assert_eq!(encoded_m.content_type(), "application/grpc");
    assert!(!encoded_m.body_bytes().is_empty());
    Ok(())
}

#[test]
fn splunk_hec_request_ceiling_hol_bypass_and_timeout_reservation_work_end_to_end() -> TestResult {
    let t_a = tenant_a()?;

    // 1. Splunk HEC request byte ceiling splits multi-event batches and quarantines solo
    //    oversized records without losing valid siblings.
    let hec_dest = make_dest(
        "hec-ceiling",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net:8088/services/collector/event",
        Some("secretref://kv/hec"),
        16,
        8,
        1,
        0,
        ProtocolOptions {
            splunk_hec_max_request_bytes: Some(MIN_SPLUNK_HEC_MAX_REQUEST_BYTES),
            ..ProtocolOptions::default()
        },
    )?
    .with_retry_backoff_base_millis(5_000)?;
    let hec_id = hec_dest.id().clone();
    let mut hec_pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![hec_dest.clone()], 1_000_000_000)?;

    let med_body = JsonValue::String("m".repeat(120));
    for idx in 0..3 {
        let rec = TelemetryRecord::new(
            format!("hec-med-{idx}"),
            RecordClass::Audit,
            1_700_000_000_000_000_000 + idx,
            9,
            "INFO",
            med_body.clone(),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        hec_pipeline.enqueue_record(&t_a, &rec, 1_700_000_000_000_000_000)?;
    }

    let scripted = ScriptedTransport::new();
    let transport: Arc<dyn ExportTransport> = scripted.clone();
    let t0 = std::time::Instant::now();
    let r1 = hec_pipeline.flush_destination_at(&hec_id, &transport, t0)?;
    let r2 = hec_pipeline.flush_destination_at(&hec_id, &transport, t0)?;
    assert_eq!(r1.accepted_count + r2.accepted_count, 3);
    assert!(r1.accepted_count >= 1 && r2.accepted_count >= 1);
    for (_, payload) in scripted.sent_snapshot() {
        assert!(payload.body_bytes().len() <= MIN_SPLUNK_HEC_MAX_REQUEST_BYTES);
    }

    // Exact-fit 1-line Splunk HEC encoding verifies no phantom separator on the first line and
    // inclusive `<= max_request_bytes` boundary.
    let single_large = TelemetryRecord::new(
        "hec-exact-one",
        RecordClass::Audit,
        1_700_000_000_000_000_005,
        9,
        "INFO",
        JsonValue::String("q".repeat(900)),
        BTreeMap::new(),
        None,
        None,
        None,
    )?;
    let measure_dest = make_dest(
        "hec-measure",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net:8088/services/collector/event",
        Some("secretref://kv/hec"),
        16,
        8,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let exact_one_len =
        encode_splunk_hec_batch(&measure_dest, std::slice::from_ref(&single_large))?
            .body_bytes()
            .len();
    assert!(exact_one_len >= MIN_SPLUNK_HEC_MAX_REQUEST_BYTES);
    let exact_one_dest = make_dest(
        "hec-exact-one",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net:8088/services/collector/event",
        Some("secretref://kv/hec"),
        16,
        8,
        1,
        0,
        ProtocolOptions {
            splunk_hec_max_request_bytes: Some(exact_one_len),
            ..ProtocolOptions::default()
        },
    )?;
    let exact_one_encoded =
        encode_splunk_hec_batch(&exact_one_dest, std::slice::from_ref(&single_large))?;
    assert_eq!(exact_one_encoded.body_bytes().len(), exact_one_len);

    // Exact 3-line newline-separator boundary in pipeline packing: budget = 3 * line_len + 1
    // (1 byte short of the 2 newline separators needed for 3 lines) must split into 2 + 1.
    let mut three_recs = Vec::with_capacity(3);
    for idx in 0..3 {
        three_recs.push(TelemetryRecord::new(
            format!("hec-sep-{idx}"),
            RecordClass::Audit,
            1_700_000_000_000_000_020 + idx,
            9,
            "INFO",
            JsonValue::String("s".repeat(200)),
            BTreeMap::new(),
            None,
            None,
            None,
        )?);
    }
    let sep_line_len = encode_splunk_hec_batch(&measure_dest, &three_recs[0..1])?
        .body_bytes()
        .len();
    let sep_ceiling = sep_line_len * 3 + 1;
    assert!(sep_ceiling >= MIN_SPLUNK_HEC_MAX_REQUEST_BYTES);
    let sep_dest = make_dest(
        "hec-sep-bound",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net:8088/services/collector/event",
        Some("secretref://kv/hec"),
        16,
        8,
        1,
        0,
        ProtocolOptions {
            splunk_hec_max_request_bytes: Some(sep_ceiling),
            ..ProtocolOptions::default()
        },
    )?;
    let sep_id = sep_dest.id().clone();
    let mut sep_pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![sep_dest], 1_000_000_000)?;
    for rec in &three_recs {
        sep_pipeline.enqueue_record(&t_a, rec, 1_700_000_000_000_000_020)?;
    }
    let sep_scripted = ScriptedTransport::new();
    let sep_transport: Arc<dyn ExportTransport> = sep_scripted.clone();
    let sep_r1 = sep_pipeline.flush_destination_at(&sep_id, &sep_transport, t0)?;
    let sep_r2 = sep_pipeline.flush_destination_at(&sep_id, &sep_transport, t0)?;
    assert_eq!(sep_r1.accepted_count, 2);
    assert_eq!(sep_r2.accepted_count, 1);
    assert!(!sep_r1.degraded && !sep_r2.degraded);

    // Solo protected record exceeding splunk_hec_max_request_bytes fails encode_splunk_hec_batch
    // AND is rejected upfront at enqueue_record (never admitted into the queue) with
    // ProtectedRecordNotAdmitted, while valid siblings continue to enqueue and deliver cleanly.
    let oversized_hec = TelemetryRecord::new(
        "hec-oversized",
        RecordClass::Audit,
        1_700_000_000_000_000_010,
        9,
        "INFO",
        JsonValue::String("z".repeat(MIN_SPLUNK_HEC_MAX_REQUEST_BYTES)),
        BTreeMap::new(),
        None,
        None,
        None,
    )?;
    assert!(matches!(
        encode_splunk_hec_batch(&hec_dest, std::slice::from_ref(&oversized_hec)),
        Err(TelemetryError::PayloadEncodingFailed { .. })
    ));
    let valid_sibling = make_log("hec-sibling", RecordClass::Audit)?;
    assert!(matches!(
        hec_pipeline.enqueue_record(&t_a, &oversized_hec, 1_700_000_000_000_000_010),
        Err(TelemetryError::ProtectedRecordNotAdmitted {
            record_class: "audit",
            rejected_destinations: 1,
        })
    ));
    let h_after_oversized = hec_pipeline
        .snapshot_health(1_700_000_000_000_000_010)
        .into_iter()
        .find(|h| h.destination_id == hec_id)
        .ok_or("missing hec health")?;
    assert_eq!(h_after_oversized.backlog_len, 0);
    assert_eq!(h_after_oversized.drops_total, 1);
    assert_eq!(h_after_oversized.protected_drops_total, 1);
    assert!(h_after_oversized.degraded);

    hec_pipeline.enqueue_record(&t_a, &valid_sibling, 1_700_000_000_000_000_011)?;
    let r_iso_2 = hec_pipeline.flush_destination_at(&hec_id, &transport, t0)?;
    assert_eq!(r_iso_2.accepted_count, 1);
    assert!(r_iso_2.degraded);
    hec_pipeline.acknowledge_degraded_loss(&hec_id)?;
    assert!(!hec_pipeline.is_observability_degraded());

    // 2. End-to-end head-of-line backoff bypass on Splunk HEC:
    //    `hol-a` enters 5s backoff via PartialReject; freshly enqueued `hol-b` delivers
    //    immediately at t0 without waiting for `hol-a`'s backoff timer!
    let hol_a = make_log("hol-a", RecordClass::Audit)?;
    hec_pipeline.enqueue_record(&t_a, &hol_a, 1_700_000_001_000_000_000)?;
    scripted.push(
        "hec-ceiling",
        Ok(TransportAck::PartialReject {
            accepted_count: 0,
            rejected_indices: vec![0],
            reason_code: "rate_limited".to_owned(),
        }),
    );
    let r_hol_reject = hec_pipeline.flush_destination_at(&hec_id, &transport, t0)?;
    assert_eq!(r_hol_reject.retried_count, 1);

    let hol_b = make_log("hol-b", RecordClass::Audit)?;
    hec_pipeline.enqueue_record(&t_a, &hol_b, 1_700_000_002_000_000_000)?;
    let r_hol_bypass = hec_pipeline.flush_destination_at(&hec_id, &transport, t0)?;
    assert_eq!(r_hol_bypass.dispatched_count, 1);
    assert_eq!(r_hol_bypass.accepted_count, 1);
    // `hol-a` is still queued in retry backoff (`attempts == 1`), so destination remains degraded.
    assert!(r_hol_bypass.degraded);
    let last_body = scripted
        .sent_snapshot()
        .last()
        .and_then(|(_, p)| p.body().map(str::to_owned))
        .ok_or("missing hol-b body")?;
    assert!(last_body.contains("hol-b"));
    assert!(!last_body.contains("hol-a"));

    // After backoff expires, `hol-a` retries and succeeds.
    let r_hol_a =
        hec_pipeline.flush_destination_at(&hec_id, &transport, t0 + Duration::from_secs(6))?;
    assert_eq!(r_hol_a.accepted_count, 1);
    assert!(!r_hol_a.degraded);

    // 3. End-to-end timeout + refill + late Transient recovery enforces strict queue capacity.
    struct HoldTransientTransport {
        state: Mutex<(bool, bool)>, // (release, entered)
        cvar: Condvar,
    }
    impl ExportTransport for HoldTransientTransport {
        fn send(
            &self,
            _destination: &DestinationConfig,
            _payload: &EncodedPayload,
            _context: &SendContext,
        ) -> Result<TransportAck, TransportError> {
            let Ok(mut g) = self.state.lock() else {
                return Err(TransportError::Transient {
                    code: "poisoned".to_owned(),
                });
            };
            g.1 = true;
            self.cvar.notify_all();
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !g.0 && std::time::Instant::now() < deadline {
                match self.cvar.wait_timeout(g, Duration::from_millis(5)) {
                    Ok((next, _)) => g = next,
                    Err(_) => break,
                }
            }
            Err(TransportError::Transient {
                code: "late_transient".to_owned(),
            })
        }
    }

    let tight_dest = make_dest(
        "tight-res",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        2,
        1,
        2,
        0,
        ProtocolOptions::default(),
    )?
    .with_send_timeout_millis(30)?;
    let tight_id = tight_dest.id().clone();
    let mut tight_pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![tight_dest], 1_000_000_000)?;
    tight_pipeline.enqueue_record(&t_a, &make_log("r1", RecordClass::Audit)?, 1)?;
    tight_pipeline.enqueue_record(&t_a, &make_log("r2", RecordClass::OperationalLog)?, 2)?;

    let hold = Arc::new(HoldTransientTransport {
        state: Mutex::new((false, false)),
        cvar: Condvar::new(),
    });
    let hold_transport: Arc<dyn ExportTransport> = hold.clone();
    let rep_to = tight_pipeline.flush_destination(&tight_id, &hold_transport)?;
    assert_eq!(rep_to.in_doubt_count, 1);

    // While r1 is in-flight and r2 is queued (reserved == 2 == cap), operational r3 drops!
    let r3_out =
        tight_pipeline.enqueue_record(&t_a, &make_log("r3", RecordClass::OperationalLog)?, 3)?;
    assert_eq!(
        r3_out.get(&tight_id),
        Some(&EnqueueOutcome::DroppedQueueFull)
    );

    // Release late worker -> r1 returns to front cleanly; backlog_len == 2 <= cap!
    if let Ok(mut g) = hold.state.lock() {
        g.0 = true;
        hold.cvar.notify_all();
    }
    let reap_deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut reaped = tight_pipeline.flush_destination(&tight_id, &hold_transport)?;
    while reaped.in_doubt_count == 1 && std::time::Instant::now() < reap_deadline {
        std::thread::yield_now();
        reaped = tight_pipeline.flush_destination(&tight_id, &hold_transport)?;
    }
    assert_eq!(reaped.dispatched_count, 0);
    assert_eq!(reaped.in_doubt_count, 0);
    assert_eq!(reaped.retried_count, 1);
    let snap = tight_pipeline.snapshot_health(10);
    assert_eq!(snap[0].backlog_len, 2);
    assert_eq!(snap[0].in_doubt_len, 0);
    Ok(())
}

#[test]
fn public_record_rejects_all_munio_prefix_and_loki_reserved_keys_while_bridges_succeed()
-> TestResult {
    let forbidden_keys = [
        "munio.api_operation",
        "munio.api_transport",
        "munio.evidence_profile",
        "munio.ocsf_class_uid",
        "munio.ocsf_mapping_status",
        "munio.ocsf_version",
        "munio.custom_claim",
        "MuNiO.Event_Id",
        "MUNIO.RECORD_CLASS",
        "loki.structured_metadata",
        "LOKI.STRUCTURED_METADATA",
    ];
    for key in forbidden_keys {
        assert!(
            is_reserved_system_attribute_key(key),
            "key must be reserved: {key}"
        );
        let mut attrs = BTreeMap::new();
        attrs.insert(key.to_owned(), AttributeValue::String("spoofed".to_owned()));
        let err = TelemetryRecord::new(
            "evt-reserved-key",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("payload".to_owned()),
            attrs,
            None,
            None,
            None,
        );
        assert!(
            matches!(
                err,
                Err(TelemetryError::InvalidField {
                    field: "attributes",
                    ..
                })
            ),
            "public TelemetryRecord::new must reject reserved key {key}: {err:?}"
        );
    }

    // Tenant override keys under `munio.*` fail closed with UntrustedTenantOverrideAttribute.
    let mut tenant_override_attrs = BTreeMap::new();
    tenant_override_attrs.insert(
        "MUNIO.TENANT_ID".to_owned(),
        AttributeValue::String("spoofed".to_owned()),
    );
    assert!(matches!(
        TelemetryRecord::new(
            "evt-tenant-override",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("payload".to_owned()),
            tenant_override_attrs,
            None,
            None,
            None,
        ),
        Err(TelemetryError::UntrustedTenantOverrideAttribute { .. })
    ));

    // Non-prefix key containing "munio" as a substring remains allowed.
    let mut allowed_attrs = BTreeMap::new();
    allowed_attrs.insert(
        "vendor.munio_compatible".to_owned(),
        AttributeValue::String("yes".to_owned()),
    );
    let ok_rec = TelemetryRecord::new(
        "evt-non-prefix",
        RecordClass::OperationalLog,
        1_700_000_000_000_000_000,
        9,
        "INFO",
        JsonValue::String("ok".to_owned()),
        allowed_attrs,
        None,
        None,
        None,
    )?;
    assert_eq!(ok_rec.attributes().len(), 1);

    // DestinationConfig must reject `munio.*` keys in `loki_structured_metadata_keys`.
    let t_a = tenant_a()?;
    let mut bad_opts = ProtocolOptions::default();
    bad_opts
        .loki_structured_metadata_keys
        .insert("munio.evidence_profile".to_owned());
    let cfg_err = make_dest(
        "loki-bad-meta",
        &t_a,
        ExportProtocol::GrafanaLokiOtlp,
        "https://loki.example.net/otlp/v1/logs",
        None,
        4,
        2,
        1,
        0,
        bad_opts,
    );
    assert!(matches!(
        cfg_err,
        Err(TelemetryError::InvalidStructuredMetadataKey { .. })
    ));

    // Internal library bridges still succeed and stamp the 6 allowlisted `munio.*` keys.
    let api_record = ApiActivityAuditRecord::new(
        "api-evt-1",
        1_700_000_000_000,
        "policy.apply",
        "ok",
        "ops-admin",
        ApiActivityStatus::grpc(0)?,
    )?;
    let native_rec = encode_api_activity_native_record(&api_record)?;
    assert_eq!(
        native_rec.attributes().get("munio.api_operation"),
        Some(&AttributeValue::String("policy.apply".to_owned()))
    );
    assert_eq!(
        native_rec.attributes().get("munio.api_transport"),
        Some(&AttributeValue::String("grpc".to_owned()))
    );
    assert_eq!(
        native_rec.attributes().get("munio.ocsf_mapping_status"),
        Some(&AttributeValue::String("pending".to_owned()))
    );

    let t_a = tenant_a()?;
    let compliance_json = format!(
        r#"{{"schema_version":"0.2","record_id":"ev-bridge-1","tenant_id":"{TENANT_A}","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"compliance-assessment","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56.789Z"}},"policy_revision_digest":"{DIG_B}","check":{{"check_id":"CIS-1.1.1","pack_id":"cis-linux","pack_version":"1.0.0"}},"mappings":[{{"framework":"CIS","framework_version":"8.0","control_id":"1.1","mapping_version":"1.0","indicative":true}}],"result":{{"status":"fail","status_id":3}}}}"#
    );
    let auth = verify_evidence_authenticated(compliance_json.as_bytes(), &AcceptAllVerifier)?;
    let (bridge_rec, _proj) = telemetry_record_from_authenticated_evidence(
        &auth,
        &t_a,
        1_700_000_000_000_000_000,
        10_000,
        100_000,
    )?;
    assert!(
        bridge_rec
            .attributes()
            .contains_key("munio.evidence_profile")
    );
    assert!(bridge_rec.attributes().contains_key("munio.ocsf_class_uid"));
    assert!(bridge_rec.attributes().contains_key("munio.ocsf_version"));
    Ok(())
}

#[test]
fn telemetry_record_enforces_mcj1_safe_integer_bounds_on_attributes_and_nested_bodies() -> TestResult
{
    let t_a = tenant_a()?;
    let otlp_dest = make_dest(
        "safe-int-otlp",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        8,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let hec_dest = make_dest(
        "safe-int-hec",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net:8088/services/collector/event",
        Some("openbao://munio/splunk/token"),
        8,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;

    // Reject out-of-range integers in attributes.
    for bad_int in [
        MCJ1_MAX_SAFE_INT + 1,
        MCJ1_MIN_SAFE_INT - 1,
        1_i64 << 60,
        -(1_i64 << 60),
    ] {
        let mut attrs = BTreeMap::new();
        attrs.insert("counter".to_owned(), AttributeValue::Int(bad_int));
        let err = TelemetryRecord::new(
            "bad-attr-int",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("ok".to_owned()),
            attrs,
            None,
            None,
            None,
        );
        assert!(
            matches!(
                err,
                Err(TelemetryError::InvalidField {
                    field: "attributes",
                    ..
                })
            ),
            "expected attribute safe-int rejection for {bad_int}: {err:?}"
        );
    }

    // Reject out-of-range integers in scalar, array, and nested object bodies.
    let bad_bodies = [
        JsonValue::Int(MCJ1_MAX_SAFE_INT + 1),
        JsonValue::Int(MCJ1_MIN_SAFE_INT - 1),
        JsonValue::Array(vec![JsonValue::Int(1_i64 << 60)]),
        JsonValue::Object(BTreeMap::from([(
            "nested".to_owned(),
            JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([(
                "deep".to_owned(),
                JsonValue::Int(-(1_i64 << 60)),
            )]))]),
        )])),
    ];
    for body in bad_bodies {
        let err = TelemetryRecord::new(
            "bad-body-int",
            RecordClass::OperationalLog,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            body,
            BTreeMap::new(),
            None,
            None,
            None,
        );
        assert!(
            matches!(err, Err(TelemetryError::InvalidField { field: "body", .. })),
            "expected body safe-int rejection: {err:?}"
        );
    }

    // Admit exact MCJ-1 safe-integer endpoints on both Audit and OperationalLog and encode cleanly.
    let mut boundary_records = Vec::new();
    for (idx, class) in [RecordClass::Audit, RecordClass::OperationalLog]
        .into_iter()
        .enumerate()
    {
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "min_safe".to_owned(),
            AttributeValue::Int(MCJ1_MIN_SAFE_INT),
        );
        attrs.insert(
            "max_safe".to_owned(),
            AttributeValue::Int(MCJ1_MAX_SAFE_INT),
        );
        let body = JsonValue::Object(BTreeMap::from([
            ("min".to_owned(), JsonValue::Int(MCJ1_MIN_SAFE_INT)),
            ("max".to_owned(), JsonValue::Int(MCJ1_MAX_SAFE_INT)),
        ]));
        boundary_records.push(TelemetryRecord::new(
            format!("safe-boundary-{idx}"),
            class,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            body,
            attrs,
            None,
            None,
            None,
        )?);
    }
    let otlp_payload = encode_otlp_logs_batch(&otlp_dest, &boundary_records)?;
    assert_eq!(otlp_payload.item_count(), 2);
    let hec_payload = encode_splunk_hec_batch(&hec_dest, &boundary_records)?;
    assert_eq!(hec_payload.item_count(), 2);
    Ok(())
}

#[test]
fn live_flush_anchors_retry_backoff_to_worker_completion_not_flush_start() -> TestResult {
    struct SlowOutcomeTransport {
        delay: Duration,
        outcomes: Mutex<std::collections::VecDeque<Result<TransportAck, TransportError>>>,
    }
    impl ExportTransport for SlowOutcomeTransport {
        fn send(
            &self,
            _destination: &DestinationConfig,
            payload: &EncodedPayload,
            _context: &SendContext,
        ) -> Result<TransportAck, TransportError> {
            std::thread::sleep(self.delay);
            let Ok(mut q) = self.outcomes.lock() else {
                return Err(TransportError::Permanent {
                    code: "poisoned".to_owned(),
                });
            };
            q.pop_front().unwrap_or(Ok(TransportAck::FullAck {
                accepted_count: payload.item_count(),
            }))
        }
    }

    let t_a = tenant_a()?;
    let otlp_dest = make_dest(
        "live-backoff-otlp",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        4,
        1,
        2,
        0,
        ProtocolOptions::default(),
    )?
    .with_retry_backoff_base_millis(250)?
    .with_send_timeout_millis(3_000)?;
    let hec_dest = make_dest(
        "live-backoff-hec",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net:8088/services/collector/event",
        Some("openbao://munio/splunk/token"),
        4,
        1,
        2,
        0,
        ProtocolOptions::default(),
    )?
    .with_retry_backoff_base_millis(250)?
    .with_send_timeout_millis(3_000)?;
    let otlp_id = otlp_dest.id().clone();
    let hec_id = hec_dest.id().clone();

    let mut pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![otlp_dest, hec_dest], 1_000_000_000)?;
    pipeline.enqueue_record(&t_a, &make_log("slow-err-1", RecordClass::Audit)?, 1)?;

    // 1. Live `flush_destination` on Transient error exceeding backoff duration:
    //    worker takes 300ms > 250ms backoff base; backoff must start at completion, so an
    //    immediate second flush dispatches 0 items, and a flush after 280ms dispatches 1.
    let transient_transport: Arc<dyn ExportTransport> = Arc::new(SlowOutcomeTransport {
        delay: Duration::from_millis(300),
        outcomes: Mutex::new(std::collections::VecDeque::from([
            Err(TransportError::Transient {
                code: "slow_503".to_owned(),
            }),
            Ok(TransportAck::FullAck { accepted_count: 1 }),
        ])),
    });
    let r1 = pipeline.flush_destination(&otlp_id, &transient_transport)?;
    assert_eq!(r1.dispatched_count, 1);
    assert_eq!(r1.retried_count, 1);

    let r2 = pipeline.flush_destination(&otlp_id, &transient_transport)?;
    assert_eq!(r2.dispatched_count, 0);
    assert!(r2.degraded);

    std::thread::sleep(Duration::from_millis(280));
    let r3 = pipeline.flush_destination(&otlp_id, &transient_transport)?;
    assert_eq!(r3.dispatched_count, 1);
    assert_eq!(r3.accepted_count, 1);
    assert!(!r3.degraded);

    // 2. Live `flush_all` on Splunk HEC PartialReject exceeding backoff duration.
    let partial_transport: Arc<dyn ExportTransport> = Arc::new(SlowOutcomeTransport {
        delay: Duration::from_millis(300),
        outcomes: Mutex::new(std::collections::VecDeque::from([
            Ok(TransportAck::PartialReject {
                accepted_count: 0,
                rejected_indices: vec![0],
                reason_code: "slow_busy".to_owned(),
            }),
            Ok(TransportAck::FullAck { accepted_count: 1 }),
        ])),
    });
    let all_1 = pipeline.flush_all(&partial_transport);
    let hec_r1 = all_1
        .iter()
        .find(|r| r.destination_id == hec_id)
        .ok_or("missing hec report 1")?;
    assert_eq!(hec_r1.dispatched_count, 1);
    assert_eq!(hec_r1.retried_count, 1);

    let all_2 = pipeline.flush_all(&partial_transport);
    let hec_r2 = all_2
        .iter()
        .find(|r| r.destination_id == hec_id)
        .ok_or("missing hec report 2")?;
    assert_eq!(hec_r2.dispatched_count, 0);
    assert!(hec_r2.degraded);

    std::thread::sleep(Duration::from_millis(280));
    let all_3 = pipeline.flush_all(&partial_transport);
    let hec_r3 = all_3
        .iter()
        .find(|r| r.destination_id == hec_id)
        .ok_or("missing hec report 3")?;
    assert_eq!(hec_r3.dispatched_count, 1);
    assert_eq!(hec_r3.accepted_count, 1);
    assert!(!hec_r3.degraded);
    Ok(())
}

#[test]
fn quarantine_timeout_and_late_reap_conserve_dispatched_and_dropped_counts() -> TestResult {
    struct ReleaseAckTransport {
        state: Mutex<(bool, bool)>,
        cvar: Condvar,
        outcome: Result<TransportAck, TransportError>,
    }
    impl ExportTransport for ReleaseAckTransport {
        fn send(
            &self,
            _destination: &DestinationConfig,
            _payload: &EncodedPayload,
            _context: &SendContext,
        ) -> Result<TransportAck, TransportError> {
            let Ok(mut g) = self.state.lock() else {
                return Err(TransportError::Permanent {
                    code: "poisoned".to_owned(),
                });
            };
            g.1 = true;
            self.cvar.notify_all();
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !g.0 && std::time::Instant::now() < deadline {
                match self.cvar.wait_timeout(g, Duration::from_millis(5)) {
                    Ok((next, _)) => g = next,
                    Err(_) => break,
                }
            }
            self.outcome.clone()
        }
    }

    let t_a = tenant_a()?;
    for (name, late_outcome) in [
        (
            "reap-full-ack",
            Ok(TransportAck::FullAck { accepted_count: 1 }),
        ),
        (
            "reap-transient",
            Err(TransportError::Transient {
                code: "late_503".to_owned(),
            }),
        ),
    ] {
        let dest = make_dest(
            name,
            &t_a,
            ExportProtocol::SplunkHec,
            "https://splunk.example.net:8088/services/collector/event",
            Some("openbao://munio/splunk/token"),
            8,
            2,
            2,
            0,
            ProtocolOptions {
                splunk_hec_max_request_bytes: Some(MIN_SPLUNK_HEC_MAX_REQUEST_BYTES),
                ..ProtocolOptions::default()
            },
        )?
        .with_send_timeout_millis(30)?;
        let dest_id = dest.id().clone();
        let mut pipeline =
            TelemetryPipeline::with_default_cardinality_cap(vec![dest], 1_000_000_000)?;

        // Oversized record fails upfront at admission (drops_total == 1) without entering the
        // queue, while `valid` enters, dispatches, and times out (`in_doubt_count == 1`).
        let oversized = TelemetryRecord::new(
            "quarantine-rec",
            RecordClass::Audit,
            1_700_000_000_000_000_001,
            9,
            "INFO",
            JsonValue::String("x".repeat(MIN_SPLUNK_HEC_MAX_REQUEST_BYTES)),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        let valid = make_log("valid-rec", RecordClass::Audit)?;
        assert!(matches!(
            pipeline.enqueue_record(&t_a, &oversized, 1),
            Err(TelemetryError::ProtectedRecordNotAdmitted {
                record_class: "audit",
                rejected_destinations: 1,
            })
        ));
        pipeline.enqueue_record(&t_a, &valid, 2)?;

        let holder = Arc::new(ReleaseAckTransport {
            state: Mutex::new((false, false)),
            cvar: Condvar::new(),
            outcome: late_outcome.clone(),
        });
        let transport: Arc<dyn ExportTransport> = holder.clone();

        // Flush dispatches `valid` and times out (dispatched_count == 1, in_doubt_count == 1).
        let to_rep = pipeline.flush_destination(&dest_id, &transport)?;
        assert_eq!(to_rep.dispatched_count, 1);
        assert_eq!(to_rep.dropped_count, 0);
        assert_eq!(to_rep.in_doubt_count, 1);

        // Release worker and reap.
        if let Ok(mut g) = holder.state.lock() {
            g.0 = true;
            holder.cvar.notify_all();
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut reaped = pipeline.flush_destination(&dest_id, &transport)?;
        while reaped.in_doubt_count == 1 && std::time::Instant::now() < deadline {
            std::thread::yield_now();
            reaped = pipeline.flush_destination(&dest_id, &transport)?;
        }
        assert_eq!(reaped.in_doubt_count, 0);
        // Reaping a timed-out dispatch must never double-count dispatched or prior drops.
        assert_eq!(reaped.dispatched_count, 0);
        assert_eq!(reaped.dropped_count, 0);
        assert_eq!(to_rep.dispatched_count + reaped.dispatched_count, 1);
        let h_after = pipeline
            .snapshot_health(3)
            .into_iter()
            .find(|h| h.destination_id == dest_id)
            .ok_or("missing reap destination health")?;
        assert_eq!(h_after.drops_total, 1);
        assert_eq!(h_after.protected_drops_total, 1);
        if late_outcome.is_ok() {
            assert_eq!(reaped.accepted_count, 1);
            assert_eq!(reaped.retried_count, 0);
        } else {
            assert_eq!(reaped.accepted_count, 0);
            assert_eq!(reaped.retried_count, 1);
        }
    }
    Ok(())
}

#[test]
fn degraded_loss_latch_acknowledgement_and_warning_only_recovery_contract() -> TestResult {
    let t_a = tenant_a()?;
    let dest = make_dest(
        "warn-and-latch",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        4,
        2,
        2,
        0,
        ProtocolOptions::default(),
    )?
    .with_retry_backoff_base_millis(500)?;
    let dest_id = dest.id().clone();
    let mut pipeline = TelemetryPipeline::with_default_cardinality_cap(vec![dest], 1_000_000_000)?;
    let scripted = ScriptedTransport::new();
    let transport: Arc<dyn ExportTransport> = scripted.clone();
    let t0 = std::time::Instant::now();

    // Unknown destination acknowledgement fails cleanly.
    let unknown = DestinationId::parse("missing-dest")?;
    assert_eq!(
        pipeline.acknowledge_degraded_loss(&unknown),
        Err(TelemetryError::UnknownDestination {
            destination_id: "missing-dest".to_owned(),
        })
    );

    // OTLP 1.12.0 empty OtlpPartialSuccess (None or whitespace-only) validates as full success.
    assert_eq!(
        TransportAck::OtlpPartialSuccess {
            rejected_count: 0,
            error_message: None,
        }
        .validate_for_batch(3)?,
        ValidatedAck {
            accepted_count: 3,
            rejected_count: 0,
        }
    );
    assert_eq!(
        TransportAck::OtlpPartialSuccess {
            rejected_count: 0,
            error_message: Some(" \t\n ".to_owned()),
        }
        .validate_for_protocol(ExportProtocol::OtlpHttp, 3)?,
        ValidatedAck {
            accepted_count: 3,
            rejected_count: 0,
        }
    );

    // Warning-only OtlpPartialSuccess with ZERO loss sets degraded=true and clears automatically
    // on the next empty OtlpPartialSuccess without needing acknowledge_degraded_loss().
    pipeline.enqueue_record(&t_a, &make_log("warn-1", RecordClass::Audit)?, 1)?;
    scripted.push(
        "warn-and-latch",
        Ok(TransportAck::OtlpPartialSuccess {
            rejected_count: 0,
            error_message: Some("deprecation notice".to_owned()),
        }),
    );
    let r_warn = pipeline.flush_destination_at(&dest_id, &transport, t0)?;
    assert!(r_warn.degraded);
    assert_eq!(
        r_warn.collector_warning.as_deref(),
        Some("deprecation notice")
    );

    pipeline.enqueue_record(&t_a, &make_log("clear-1", RecordClass::Audit)?, 2)?;
    scripted.push(
        "warn-and-latch",
        Ok(TransportAck::OtlpPartialSuccess {
            rejected_count: 0,
            error_message: Some("   ".to_owned()),
        }),
    );
    let r_clear = pipeline.flush_destination_at(&dest_id, &transport, t0)?;
    assert!(!r_clear.degraded);
    assert_eq!(r_clear.collector_warning, None);

    // If loss AND an active transient failure coexist, acknowledging loss keeps degraded=true
    // until the retrying item succeeds cleanly.
    pipeline.record_projection_error(&dest_id)?;
    pipeline.enqueue_record(&t_a, &make_log("retry-1", RecordClass::Audit)?, 3)?;
    scripted.push(
        "warn-and-latch",
        Err(TransportError::Transient {
            code: "temp_503".to_owned(),
        }),
    );
    let r_fail = pipeline.flush_destination_at(&dest_id, &transport, t0)?;
    assert!(r_fail.degraded);
    assert_eq!(r_fail.retried_count, 1);

    // Acknowledge loss while consecutive_failures > 0 and item has attempts > 0 -> stays degraded!
    pipeline.acknowledge_degraded_loss(&dest_id)?;
    assert!(pipeline.is_observability_degraded());

    // Once the retry succeeds, degraded clears automatically because loss was already acknowledged.
    let r_recover =
        pipeline.flush_destination_at(&dest_id, &transport, t0 + Duration::from_secs(2))?;
    assert_eq!(r_recover.accepted_count, 1);
    assert!(!r_recover.degraded);
    assert!(!pipeline.is_observability_degraded());
    Ok(())
}

#[test]
fn otlp_log_batch_packing_respects_mcj1_string_budget_at_1024_item_worst_case_boundary()
-> TestResult {
    let t_a = tenant_a()?;
    let dest = make_dest(
        "otlp-1024-boundary",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        1_024,
        1_024,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let dest_id = dest.id().clone();
    let mut pipeline = TelemetryPipeline::with_default_cardinality_cap(vec![dest], 1_000_000_000)?;

    // Fill 1024 worst-case OperationalLog records with u64::MAX timestamp, trace_id, span_id,
    // source_evidence_record_id, and body sized so 1024 records exceed MCJ1_MAX_STRING_BYTES
    // specifically when fixed per-record metadata strings are accounted for accurately.
    let body_text = "b".repeat(740);
    for i in 0..1_024usize {
        let rec = TelemetryRecord::new(
            format!("boundary-evt-{i:04}"),
            RecordClass::OperationalLog,
            u64::MAX,
            9,
            "INFORMATIONAL",
            JsonValue::String(body_text.clone()),
            BTreeMap::new(),
            Some(TRACE_ID_1.to_owned()),
            Some(SPAN_ID_1.to_owned()),
            Some(format!("evidence-record-{i:04}-payload-id")),
        )?;
        let out = pipeline.enqueue_record(&t_a, &rec, 1_700_000_000_000_000_000 + i as u64)?;
        assert_eq!(out.get(&dest_id), Some(&EnqueueOutcome::Enqueued));
    }

    let scripted = ScriptedTransport::new();
    let transport: Arc<dyn ExportTransport> = scripted.clone();
    let t0 = std::time::Instant::now();

    let mut total_accepted = 0usize;
    let mut flushes = 0usize;
    while total_accepted < 1_024 && flushes < 8 {
        let rep = pipeline.flush_destination_at(&dest_id, &transport, t0)?;
        assert_eq!(rep.dropped_count, 0);
        assert_eq!(rep.retried_count, 0);
        assert!(!rep.degraded);
        assert!(rep.accepted_count > 0);
        assert!(
            rep.accepted_count < 1_024,
            "1024 worst-case records must split proactively before MCJ1_MAX_STRING_BYTES ({MCJ1_MAX_STRING_BYTES})"
        );
        total_accepted += rep.accepted_count;
        flushes += 1;
    }
    assert_eq!(total_accepted, 1_024);
    assert!(flushes >= 2);
    // Every dispatched payload must parse cleanly as canonical MCJ-1 JSON.
    let sent = scripted.sent_snapshot();
    assert_eq!(sent.len(), flushes);
    for (_, payload) in &sent {
        let body = payload.body().ok_or("expected JSON payload body")?;
        let parsed = mcj1::parse(body)?;
        assert!(matches!(parsed, JsonValue::Object(_)));
    }
    Ok(())
}

#[test]
fn endpoint_url_rejects_malformed_ipv4_and_ipv6_literals_and_accepts_valid_literals() -> TestResult
{
    let invalid_urls = [
        "https://999.0.0.1/v1/logs",
        "https://256.1.1.1:4318/v1/logs",
        "https://1.2.3.4.5/v1/logs",
        "https://01.2.3.4/v1/logs",
        "https://1.2.3/v1/logs",
        "https://[:::1]/v1/logs",
        "https://[1::2::3]/v1/logs",
        "https://[gggg::1]:4318/v1/logs",
        "https://[2001:db8::1%25eth0]/v1/logs",
    ];
    for raw in invalid_urls {
        let err = EndpointUrl::parse_for_protocol(raw, ExportProtocol::OtlpHttp);
        assert!(
            matches!(err, Err(TelemetryError::InvalidEndpointUrl { .. })),
            "malformed IP literal URL must be rejected: {raw} -> {err:?}"
        );
    }

    let valid_urls = [
        "https://192.0.2.10:4318/v1/logs",
        "https://127.0.0.1:4318/v1/logs",
        "https://[2001:db8::1]:4318/v1/logs",
        "https://[::1]:4318/v1/logs",
    ];
    for raw in valid_urls {
        let parsed = EndpointUrl::parse_for_protocol(raw, ExportProtocol::OtlpHttp)?;
        assert_eq!(parsed.as_str(), raw);
    }
    Ok(())
}

#[test]
fn authenticated_evidence_tenant_binding_prevents_cross_tenant_routing() -> TestResult {
    let t_a = tenant_a()?;
    let t_b = tenant_b()?;

    // 1. Non-UUID evidence tenant_id fails closed.
    let bad_tenant_json = format!(
        r#"{{"schema_version":"0.2","record_id":"ev-bad-tenant","tenant_id":"tenant-not-a-uuid","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"execution-receipt","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56Z"}},"plan_digest":"{DIG_B}","step_id":"op-1","recovery_class":"idempotent","outcome":"pass","result":{{"status":"pass","status_id":1}}}}"#
    );
    let bad_auth = verify_evidence_authenticated(bad_tenant_json.as_bytes(), &AcceptAllVerifier)?;
    assert_eq!(
        telemetry_record_from_authenticated_evidence(
            &bad_auth,
            &t_a,
            1_700_000_000_000_000_000,
            10_000,
            100_000,
        ),
        Err(TelemetryError::EvidenceTenantMismatch {
            reason: "authenticated evidence tenant_id is not a canonical UUID",
        })
    );

    // 2. Valid UUID evidence tenant_id that disagrees with expected_tenant fails closed.
    let tenant_a_json = format!(
        r#"{{"schema_version":"0.2","record_id":"ev-tenant-a","tenant_id":"{TENANT_A}","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"execution-receipt","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56Z"}},"plan_digest":"{DIG_B}","step_id":"op-1","recovery_class":"idempotent","outcome":"pass","result":{{"status":"pass","status_id":1}}}}"#
    );
    let auth_a = verify_evidence_authenticated(tenant_a_json.as_bytes(), &AcceptAllVerifier)?;
    assert_eq!(
        telemetry_record_from_authenticated_evidence(
            &auth_a,
            &t_b,
            1_700_000_000_000_000_000,
            10_000,
            100_000,
        ),
        Err(TelemetryError::EvidenceTenantMismatch {
            reason: "authenticated evidence tenant_id does not match expected tenant",
        })
    );

    // 3. Matching tenant succeeds and binds the record to TENANT_A; enqueueing under TENANT_B fails closed.
    let (bound_rec, _proj) = telemetry_record_from_authenticated_evidence(
        &auth_a,
        &t_a,
        1_700_000_000_000_000_000,
        10_000,
        100_000,
    )?;
    assert_eq!(bound_rec.bound_tenant(), Some(&t_a));

    let dest_a = make_dest(
        "bind-a",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel-a.example.net/v1/logs",
        None,
        16,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let dest_b = make_dest(
        "bind-b",
        &t_b,
        ExportProtocol::OtlpHttp,
        "https://otel-b.example.net/v1/logs",
        None,
        16,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let mut pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![dest_a, dest_b], 1_000_000_000)?;
    assert_eq!(
        pipeline.enqueue_record(&t_b, &bound_rec, 1),
        Err(TelemetryError::EvidenceTenantMismatch {
            reason: "record authenticated tenant binding does not match enqueue tenant_id",
        })
    );
    let ok_out = pipeline.enqueue_record(&t_a, &bound_rec, 2)?;
    assert_eq!(
        ok_out.get(&DestinationId::parse("bind-a")?),
        Some(&EnqueueOutcome::Enqueued)
    );
    assert!(!ok_out.contains_key(&DestinationId::parse("bind-b")?));
    Ok(())
}

#[test]
fn unroutable_protected_records_fail_closed_while_operational_records_return_empty() -> TestResult {
    let t_a = tenant_a()?;
    let t_b = tenant_b()?;

    // 1. Empty pipeline rejects all four protected classes and allows operational classes.
    let mut empty_pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![], 1_000_000_000)?;
    for (idx, class) in [
        RecordClass::Audit,
        RecordClass::Authorization,
        RecordClass::ClinicalSafety,
        RecordClass::SignedEvidence,
    ]
    .into_iter()
    .enumerate()
    {
        let rec = make_log(&format!("prot-empty-{idx}"), class)?;
        assert_eq!(
            empty_pipeline.enqueue_record(&t_a, &rec, 1),
            Err(TelemetryError::NoRoutableDestination {
                record_class: class.as_str(),
                signal: "logs",
            })
        );
    }
    let op_log = make_log("op-empty", RecordClass::OperationalLog)?;
    assert!(empty_pipeline.enqueue_record(&t_a, &op_log, 2)?.is_empty());
    let op_trace = make_trace("tr-empty", TRACE_ID_1, SPAN_ID_1)?;
    assert!(
        empty_pipeline
            .enqueue_record(&t_a, &op_trace, 3)?
            .is_empty()
    );

    // 2. Wrong-tenant and incompatible-signal pipelines reject protected records fail-closed.
    let mimir_a = make_dest(
        "mimir-only-a",
        &t_a,
        ExportProtocol::GrafanaMimirOtlp,
        "https://mimir.example.net/otlp/v1/metrics",
        None,
        16,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let loki_b = make_dest(
        "loki-only-b",
        &t_b,
        ExportProtocol::GrafanaLokiOtlp,
        "https://loki.example.net/otlp/v1/logs",
        None,
        16,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let mut scoped_pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![mimir_a, loki_b], 1_000_000_000)?;
    let audit_a = make_log("audit-unroutable-a", RecordClass::Audit)?;
    assert_eq!(
        scoped_pipeline.enqueue_record(&t_a, &audit_a, 4),
        Err(TelemetryError::NoRoutableDestination {
            record_class: "audit",
            signal: "logs",
        })
    );
    // Operational log for tenant A returns empty Ok without error.
    assert!(scoped_pipeline.enqueue_record(&t_a, &op_log, 5)?.is_empty());
    // Tenant B still routes protected records cleanly to its Loki destination.
    let audit_b = make_log("audit-routable-b", RecordClass::Audit)?;
    let out_b = scoped_pipeline.enqueue_record(&t_b, &audit_b, 6)?;
    assert_eq!(
        out_b.get(&DestinationId::parse("loki-only-b")?),
        Some(&EnqueueOutcome::Enqueued)
    );
    Ok(())
}

#[test]
fn grafana_tempo_accepts_both_standard_and_prefixed_otlp_trace_paths() -> TestResult {
    for valid in [
        "https://tempo.example.net/v1/traces",
        "https://tempo.example.net/otlp/v1/traces",
        "https://tempo.example.net:4318/tenant-gw/v1/traces",
        "https://tempo.example.net:4318/tenant-gw/otlp/v1/traces",
    ] {
        let parsed = EndpointUrl::parse_for_protocol(valid, ExportProtocol::GrafanaTempoOtlp)?;
        assert_eq!(parsed.as_str(), valid);
    }

    for invalid in [
        "https://tempo.example.net/",
        "https://tempo.example.net/v1/logs",
        "https://tempo.example.net/v1/metrics",
        "https://tempo.example.net/otlp/v1/logs",
        "https://tempo.example.net/otlp/v1/metrics",
        "https://tempo.example.net/services/collector/event",
        "https://tempo.example.net/v1/trace",
        "https://tempo.example.net/v1/traces/extra",
    ] {
        assert_eq!(
            EndpointUrl::parse_for_protocol(invalid, ExportProtocol::GrafanaTempoOtlp),
            Err(TelemetryError::EndpointPathMismatch {
                expected_suffixes: &["/v1/traces", "/otlp/v1/traces"],
            }),
            "expected Tempo path mismatch for `{invalid}`"
        );
    }
    Ok(())
}

#[test]
fn unprintable_and_non_ascii_otlp_collector_warnings_are_preserved_with_degraded_signal()
-> TestResult {
    let bidi_rlo = char::from_u32(0x202E).unwrap_or('?');
    let zwsp = char::from_u32(0x200B).unwrap_or('?');
    let c1_csi = char::from_u32(0x009B).unwrap_or('?');

    // Direct helper verification across every warning class with rejected_count == 0.
    let cases: [(&str, Option<&str>); 7] = [
        ("", None),
        ("   \t\r\n  ", None),
        ("日本語エラー", Some(UNPRINTABLE_COLLECTOR_WARNING_MARKER)),
        (
            &format!("{zwsp}{bidi_rlo}"),
            Some(UNPRINTABLE_COLLECTOR_WARNING_MARKER),
        ),
        (
            &format!("\x00\x1b{c1_csi}"),
            Some(UNPRINTABLE_COLLECTOR_WARNING_MARKER),
        ),
        (&format!("partial {bidi_rlo}ok\n日本語"), Some("partial ok")),
        ("collector throttled", Some("collector throttled")),
    ];

    assert_eq!(validate_otlp_partial_success_accounting(2, 0)?, 2);

    // End-to-end pipeline verification across all raw warning cases:
    // non-ASCII / control / bidi-only warnings preserve degraded=true with zero retry/drop.
    let t_a = tenant_a()?;
    let dest = make_dest(
        "otlp-warn-nonascii",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        8,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let dest_id = dest.id().clone();
    let mut pipeline = TelemetryPipeline::with_default_cardinality_cap(vec![dest], 1_000_000_000)?;
    let scripted = ScriptedTransport::new();
    let transport: Arc<dyn ExportTransport> = scripted.clone();

    for (idx, (raw_msg, expected_warning)) in cases.into_iter().enumerate() {
        let ev_id = format!("nonascii-warn-{idx}");
        pipeline.enqueue_record(&t_a, &make_log(&ev_id, RecordClass::Audit)?, idx as u64 + 1)?;
        scripted.push(
            "otlp-warn-nonascii",
            Ok(TransportAck::OtlpPartialSuccess {
                rejected_count: 0,
                error_message: Some(raw_msg.to_owned()),
            }),
        );
        let rep = pipeline.flush_destination(&dest_id, &transport)?;
        assert_eq!(rep.dispatched_count, 1);
        assert_eq!(rep.accepted_count, 1);
        assert_eq!(rep.retried_count, 0);
        assert_eq!(rep.dropped_count, 0);
        assert_eq!(rep.degraded, expected_warning.is_some());
        assert_eq!(rep.collector_warning.as_deref(), expected_warning);
    }
    Ok(())
}

#[test]
fn printable_field_validation_rejects_unicode_control_bidi_and_invisible_format_chars() -> TestResult
{
    let disallowed_codepoints: &[u32] = &[
        0x0000, // NUL (C0)
        0x000A, // LF (C0)
        0x001B, // ESC (C0)
        0x007F, // DEL
        0x0085, // NEL (C1)
        0x009B, // CSI (C1)
        0x00AD, // Soft hyphen
        0x061C, // Arabic Letter Mark
        0x200B, // Zero-width space
        0x200C, // ZWNJ
        0x200D, // ZWJ
        0x200E, // LRM
        0x200F, // RLM
        0x2028, // Line separator
        0x2029, // Paragraph separator
        0x202A, // LRE
        0x202B, // RLE
        0x202C, // PDF
        0x202D, // LRO
        0x202E, // RLO
        0x2066, // LRI
        0x2067, // RLI
        0x2068, // FSI
        0x2069, // PDI
        0xFEFF, // BOM / ZWNBSP
    ];

    for &cp in disallowed_codepoints {
        let ch = char::from_u32(cp).ok_or("valid unicode scalar")?;
        let hostile = format!("prefix{ch}suffix");
        // Severity text
        assert!(
            TelemetryRecord::new(
                "unicode-sev",
                RecordClass::Audit,
                1_700_000_000_000_000_000,
                9,
                hostile.clone(),
                JsonValue::Null,
                BTreeMap::new(),
                None,
                None,
                None,
            )
            .is_err(),
            "severity_text must reject U+{cp:04X}"
        );
        // Attribute string value
        assert!(
            TelemetryRecord::new(
                "unicode-attr",
                RecordClass::Audit,
                1_700_000_000_000_000_000,
                9,
                "INFO",
                JsonValue::Null,
                BTreeMap::from([(
                    "actor_name".to_owned(),
                    AttributeValue::String(hostile.clone())
                )]),
                None,
                None,
                None,
            )
            .is_err(),
            "attribute string must reject U+{cp:04X}"
        );
        // Metric label value
        assert!(
            MetricSample::new(
                DashboardMetric::ExportBacklogItems,
                1_700_000_000_000_000_000,
                1,
                BTreeMap::from([("destination_id".to_owned(), hostile.clone())]),
            )
            .is_err(),
            "metric label value must reject U+{cp:04X}"
        );
        // Process observation field
        assert!(
            ProcessObservationRecord::new(
                "unicode-proc",
                1_700_000_000_000,
                ProcessAction::Start,
                100,
                Some(1),
                hostile,
                "/usr/bin/muniod",
                "dev-01",
                make_actor()?,
                None,
            )
            .is_err(),
            "process_name must reject U+{cp:04X}"
        );
    }

    // Ordinary international UTF-8 text remains accepted across printable fields.
    let intl = "Serveur-Hôpital-東京-Ελλάδα";
    let ok_rec = TelemetryRecord::new(
        "unicode-intl-ok",
        RecordClass::Audit,
        1_700_000_000_000_000_000,
        9,
        "INFO",
        JsonValue::Null,
        BTreeMap::from([(
            "site_label".to_owned(),
            AttributeValue::String(intl.to_owned()),
        )]),
        None,
        None,
        None,
    )?;
    assert_eq!(
        ok_rec.attributes().get("site_label"),
        Some(&AttributeValue::String(intl.to_owned()))
    );
    Ok(())
}

#[test]
fn metric_cardinality_prepare_admit_rolls_back_on_drop_and_commits_infallibly() -> TestResult {
    let mut tracker = MetricCardinalityTracker::new(1)?;
    let s1 = MetricSample::new(
        DashboardMetric::ExportBacklogItems,
        1_700_000_000_000_000_000,
        1,
        BTreeMap::from([("destination_id".to_owned(), "d1".to_owned())]),
    )?;
    let s2 = MetricSample::new(
        DashboardMetric::ExportBacklogItems,
        1_700_000_000_000_000_000,
        2,
        BTreeMap::from([("destination_id".to_owned(), "d2".to_owned())]),
    )?;

    // Dropping a prepared reservation leaves the tracked series count unchanged.
    {
        let _uncommitted = tracker.prepare_admit(&s1)?;
    }
    assert_eq!(tracker.series_count(DashboardMetric::ExportBacklogItems), 0);

    // Committing registers the series infallibly.
    let reservation = tracker.prepare_admit(&s1)?;
    reservation.commit();
    assert_eq!(tracker.series_count(DashboardMetric::ExportBacklogItems), 1);

    // Re-admitting an already-tracked series succeeds without consuming extra capacity.
    let existing = tracker.prepare_admit(&s1)?;
    existing.commit();
    assert_eq!(tracker.series_count(DashboardMetric::ExportBacklogItems), 1);

    // A second distinct series fails closed at cap == 1.
    assert_eq!(
        tracker.prepare_admit(&s2).map(|_| ()),
        Err(TelemetryError::MetricCardinalityLimitExceeded {
            metric: DashboardMetric::ExportBacklogItems.metric_name(),
            max_series: 1,
        })
    );
    Ok(())
}

#[test]
fn full_queue_memory_bounding_and_fifo_preserving_operational_eviction() -> TestResult {
    let t_a = tenant_a()?;

    // 1. Over-capacity String / Vec and nested JsonValue heap bytes are reflected in estimates.
    let mut big_cap = String::with_capacity(4_096);
    big_cap.push_str("hi");
    let rec_overcap = TelemetryRecord::new(
        "mem-overcap",
        RecordClass::OperationalLog,
        1_700_000_000_000_000_000,
        9,
        "INFO",
        JsonValue::String(big_cap),
        BTreeMap::new(),
        None,
        None,
        None,
    )?;
    assert!(
        rec_overcap.estimated_queue_bytes() >= 4_096,
        "over-capacity String buffer must be charged in estimated_queue_bytes"
    );

    let nested_body = JsonValue::Object(BTreeMap::from([(
        "outer".to_owned(),
        JsonValue::Array(vec![
            JsonValue::String("alpha".to_owned()),
            JsonValue::Object(BTreeMap::from([(
                "inner".to_owned(),
                JsonValue::String("beta".to_owned()),
            )])),
        ]),
    )]));
    let rec_nested = TelemetryRecord::new(
        "mem-nested",
        RecordClass::Audit,
        1_700_000_000_000_000_000,
        9,
        "INFO",
        nested_body,
        BTreeMap::new(),
        None,
        None,
        None,
    )?;
    let rec_null = make_log("mem-null", RecordClass::Audit)?;
    assert!(rec_nested.estimated_queue_bytes() > rec_null.estimated_queue_bytes());

    // 2. FIFO order of surviving protected + operational items is preserved across eviction,
    //    and reported queued_bytes never exceeds queue_max_bytes and returns to 0 when drained.
    let dest = make_dest(
        "fifo-evict",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        3,
        1,
        1,
        0,
        ProtocolOptions::default(),
    )?
    .with_queue_max_bytes(MIN_QUEUE_MAX_BYTES)?;
    let dest_id = dest.id().clone();
    let mut pipeline = TelemetryPipeline::with_default_cardinality_cap(vec![dest], 1_000_000_000)?;

    // Queue order: [aud-1 (protected), op-1 (operational), aud-2 (protected)]
    // Enqueueing aud-3 must evict op-1 while preserving [aud-1, aud-2, aud-3] FIFO order.
    let aud1 = make_log("aud-fifo-1", RecordClass::Audit)?;
    let op1 = make_log("op-fifo-1", RecordClass::OperationalLog)?;
    let aud2 = make_log("aud-fifo-2", RecordClass::Audit)?;
    let aud3 = make_log("aud-fifo-3", RecordClass::Audit)?;
    assert_eq!(
        pipeline.enqueue_record(&t_a, &aud1, 1)?.get(&dest_id),
        Some(&EnqueueOutcome::Enqueued)
    );
    assert_eq!(
        pipeline.enqueue_record(&t_a, &op1, 2)?.get(&dest_id),
        Some(&EnqueueOutcome::Enqueued)
    );
    assert_eq!(
        pipeline.enqueue_record(&t_a, &aud2, 3)?.get(&dest_id),
        Some(&EnqueueOutcome::Enqueued)
    );
    assert_eq!(
        pipeline.enqueue_record(&t_a, &aud3, 4)?.get(&dest_id),
        Some(&EnqueueOutcome::EnqueuedEvictedOperational)
    );

    let snap_full = pipeline.snapshot_health(5);
    assert_eq!(snap_full[0].backlog_len, 3);
    assert!(snap_full[0].queued_bytes <= MIN_QUEUE_MAX_BYTES);

    let scripted = ScriptedTransport::new();
    let transport: Arc<dyn ExportTransport> = scripted.clone();
    let mut dispatched_ids = Vec::new();
    for _ in 0..3 {
        let rep = pipeline.flush_destination(&dest_id, &transport)?;
        assert_eq!(rep.dispatched_count, 1);
        assert_eq!(rep.accepted_count, 1);
    }
    let captured = scripted.sent_snapshot();
    assert_eq!(captured.len(), 3);
    for (_d, payload) in captured {
        let Some(text) = payload.body() else {
            return Err("expected UTF-8 JSON OTLP payload".into());
        };
        for candidate in ["aud-fifo-1", "aud-fifo-2", "aud-fifo-3"] {
            if text.contains(candidate) {
                dispatched_ids.push(candidate);
            }
        }
    }
    assert_eq!(
        dispatched_ids,
        vec!["aud-fifo-1", "aud-fifo-2", "aud-fifo-3"]
    );

    let snap_empty = pipeline.snapshot_health(10);
    assert_eq!(snap_empty[0].backlog_len, 0);
    assert_eq!(snap_empty[0].queued_bytes, 0);
    Ok(())
}

#[test]
fn direct_log_encoders_enforce_authenticated_evidence_tenant_binding() -> TestResult {
    let t_a = tenant_a()?;
    let t_b = tenant_b()?;

    let tenant_a_json = format!(
        r#"{{"schema_version":"0.2","record_id":"ev-direct-a","tenant_id":"{TENANT_A}","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"execution-receipt","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56Z"}},"plan_digest":"{DIG_B}","step_id":"op-1","recovery_class":"idempotent","outcome":"pass","result":{{"status":"pass","status_id":1}}}}"#
    );
    let auth_a = verify_evidence_authenticated(tenant_a_json.as_bytes(), &AcceptAllVerifier)?;
    let (bound_a, _) = telemetry_record_from_authenticated_evidence(
        &auth_a,
        &t_a,
        1_700_000_000_000_000_000,
        10_000,
        100_000,
    )?;
    let unbound_log = make_log("unbound-log-1", RecordClass::Audit)?;

    // Check all three OTLP log protocols (HTTP, Loki, gRPC) for matching, mismatching, and mixed batches.
    for (id_prefix, protocol, endpoint) in [
        (
            "http",
            ExportProtocol::OtlpHttp,
            "https://otel.example.net/v1/logs",
        ),
        (
            "loki",
            ExportProtocol::GrafanaLokiOtlp,
            "https://loki.example.net/otlp/v1/logs",
        ),
        (
            "grpc",
            ExportProtocol::OtlpGrpc,
            "https://otel.example.net:4317",
        ),
    ] {
        let dest_a = make_dest(
            &format!("{id_prefix}-a"),
            &t_a,
            protocol,
            endpoint,
            None,
            16,
            4,
            1,
            0,
            ProtocolOptions::default(),
        )?;
        let dest_b = make_dest(
            &format!("{id_prefix}-b"),
            &t_b,
            protocol,
            endpoint,
            None,
            16,
            4,
            1,
            0,
            ProtocolOptions::default(),
        )?;

        let ok_single = encode_otlp_logs_batch(&dest_a, std::slice::from_ref(&bound_a))?;
        assert_eq!(ok_single.tenant_id(), &t_a);
        assert_eq!(ok_single.item_count(), 1);

        let ok_mixed = encode_otlp_logs_batch(&dest_a, &[unbound_log.clone(), bound_a.clone()])?;
        assert_eq!(ok_mixed.tenant_id(), &t_a);
        assert_eq!(ok_mixed.item_count(), 2);

        assert_eq!(
            encode_otlp_logs_batch(&dest_b, std::slice::from_ref(&bound_a)),
            Err(TelemetryError::EvidenceTenantMismatch {
                reason: "record authenticated tenant binding does not match destination tenant_id",
            })
        );
        assert_eq!(
            encode_otlp_logs_batch(&dest_b, &[unbound_log.clone(), bound_a.clone()]),
            Err(TelemetryError::EvidenceTenantMismatch {
                reason: "record authenticated tenant binding does not match destination tenant_id",
            })
        );
    }

    // Check Splunk HEC for matching, mismatching, and mixed batches, plus redacted Debug on config.
    let hec_a = make_dest(
        "hec-a",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net:8088/services/collector/event",
        Some("openbao://kv/data/munio/hec-a"),
        16,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let hec_b = make_dest(
        "hec-b",
        &t_b,
        ExportProtocol::SplunkHec,
        "https://splunk.example.net:8088/services/collector/event",
        Some("openbao://kv/data/munio/hec-b"),
        16,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let hec_debug = format!("{hec_a:?}");
    assert!(hec_debug.contains("TokenSecretRef([REDACTED])"));
    assert!(!hec_debug.contains("openbao://kv/data/munio/hec-a"));

    let ok_hec_single = encode_splunk_hec_batch(&hec_a, std::slice::from_ref(&bound_a))?;
    assert_eq!(ok_hec_single.tenant_id(), &t_a);
    assert_eq!(ok_hec_single.item_count(), 1);

    let ok_hec_mixed = encode_splunk_hec_batch(&hec_a, &[unbound_log.clone(), bound_a.clone()])?;
    assert_eq!(ok_hec_mixed.tenant_id(), &t_a);
    assert_eq!(ok_hec_mixed.item_count(), 2);

    assert_eq!(
        encode_splunk_hec_batch(&hec_b, std::slice::from_ref(&bound_a)),
        Err(TelemetryError::EvidenceTenantMismatch {
            reason: "record authenticated tenant binding does not match destination tenant_id",
        })
    );
    assert_eq!(
        encode_splunk_hec_batch(&hec_b, &[unbound_log, bound_a]),
        Err(TelemetryError::EvidenceTenantMismatch {
            reason: "record authenticated tenant binding does not match destination tenant_id",
        })
    );
    Ok(())
}

#[test]
fn protected_record_partial_admission_returns_ok_while_total_rejection_returns_typed_error()
-> TestResult {
    let t_a = tenant_a()?;
    let d_full = make_dest(
        "prot-full",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel-1.example.net/v1/logs",
        None,
        1,
        1,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let d_room = make_dest(
        "prot-room",
        &t_a,
        ExportProtocol::GrafanaLokiOtlp,
        "https://loki-2.example.net/otlp/v1/logs",
        None,
        2,
        1,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let id_full = d_full.id().clone();
    let id_room = d_room.id().clone();

    let mut pipeline =
        TelemetryPipeline::with_default_cardinality_cap(vec![d_full, d_room], 1_000_000_000)?;

    // First protected audit record enters both destinations (prot-full is now 1/1, prot-room is 1/2).
    let first = pipeline.enqueue_record(&t_a, &make_log("p-aud-1", RecordClass::Audit)?, 1)?;
    assert_eq!(first.get(&id_full), Some(&EnqueueOutcome::Enqueued));
    assert_eq!(first.get(&id_room), Some(&EnqueueOutcome::Enqueued));

    // Second protected audit record: prot-full rejects (DroppedQueueFull), prot-room admits -> Ok!
    let partial = pipeline.enqueue_record(&t_a, &make_log("p-aud-2", RecordClass::Audit)?, 2)?;
    assert_eq!(
        partial.get(&id_full),
        Some(&EnqueueOutcome::DroppedQueueFull)
    );
    assert_eq!(partial.get(&id_room), Some(&EnqueueOutcome::Enqueued));

    // Third protected audit record: both destinations are full of protected records -> Err!
    let err = pipeline.enqueue_record(&t_a, &make_log("p-aud-3", RecordClass::Audit)?, 3);
    let Err(TelemetryError::ProtectedRecordNotAdmitted {
        record_class,
        rejected_destinations,
    }) = err
    else {
        return Err("expected ProtectedRecordNotAdmitted when every destination rejects".into());
    };
    assert_eq!(record_class, "audit");
    assert_eq!(rejected_destinations, 2);
    let health = pipeline.snapshot_health(4);
    assert_eq!(health.len(), 2);
    assert!(
        health
            .iter()
            .all(|h| h.degraded && h.protected_drops_total >= 1)
    );
    Ok(())
}

#[test]
fn splunk_hec_request_ceiling_enforced_at_admission_with_multi_destination_outcomes() -> TestResult
{
    let t_a = tenant_a()?;
    let hec_small = make_dest(
        "hec-1024",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk-small.example.net:8088/services/collector/event",
        Some("openbao://munio/splunk/small"),
        8,
        4,
        1,
        0,
        ProtocolOptions {
            splunk_hec_max_request_bytes: Some(MIN_SPLUNK_HEC_MAX_REQUEST_BYTES),
            ..ProtocolOptions::default()
        },
    )?;
    let hec_large = make_dest(
        "hec-4096",
        &t_a,
        ExportProtocol::SplunkHec,
        "https://splunk-large.example.net:8088/services/collector/event",
        Some("openbao://munio/splunk/large"),
        8,
        4,
        1,
        0,
        ProtocolOptions {
            splunk_hec_max_request_bytes: Some(4_096),
            ..ProtocolOptions::default()
        },
    )?;
    let otlp = make_dest(
        "otlp-peer",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        8,
        4,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let id_small = hec_small.id().clone();
    let id_large = hec_large.id().clone();
    let id_otlp = otlp.id().clone();

    // 1. Exact boundary check (`encoded_len == 1024` admitted vs `encoded_len == 1025` rejected)
    //    on a standalone 1024-byte Splunk HEC destination.
    let probe = TelemetryRecord::new(
        "hec-exact",
        RecordClass::Audit,
        1_700_000_000_000_000_000,
        9,
        "INFO",
        JsonValue::String(String::new()),
        BTreeMap::new(),
        None,
        None,
        None,
    )?;
    let base_len = encode_splunk_hec_batch(&hec_small, std::slice::from_ref(&probe))?
        .body_bytes()
        .len();
    assert!(base_len < MIN_SPLUNK_HEC_MAX_REQUEST_BYTES);
    let exact_pad = MIN_SPLUNK_HEC_MAX_REQUEST_BYTES - base_len;
    let exact_rec = TelemetryRecord::new(
        "hec-exact",
        RecordClass::Audit,
        1_700_000_000_000_000_000,
        9,
        "INFO",
        JsonValue::String("a".repeat(exact_pad)),
        BTreeMap::new(),
        None,
        None,
        None,
    )?;
    assert_eq!(
        encode_splunk_hec_batch(&hec_small, std::slice::from_ref(&exact_rec))?
            .body_bytes()
            .len(),
        MIN_SPLUNK_HEC_MAX_REQUEST_BYTES
    );
    let one_over_rec = TelemetryRecord::new(
        "hec-exact",
        RecordClass::Audit,
        1_700_000_000_000_000_000,
        9,
        "INFO",
        JsonValue::String("a".repeat(exact_pad + 1)),
        BTreeMap::new(),
        None,
        None,
        None,
    )?;

    let mut solo_hec =
        TelemetryPipeline::with_default_cardinality_cap(vec![hec_small.clone()], 1_000_000_000)?;
    let exact_outcomes = solo_hec.enqueue_record(&t_a, &exact_rec, 1)?;
    assert_eq!(
        exact_outcomes.get(&id_small),
        Some(&EnqueueOutcome::Enqueued)
    );
    assert!(matches!(
        solo_hec.enqueue_record(&t_a, &one_over_rec, 2),
        Err(TelemetryError::ProtectedRecordNotAdmitted {
            record_class: "audit",
            rejected_destinations: 1,
        })
    ));

    // Operational oversized record on solo 1024-byte HEC returns Ok with
    // DroppedExceedsDestinationRequestLimit and increments drops_total without
    // incrementing protected_drops_total.
    let op_over_rec = TelemetryRecord::new(
        "hec-op-over",
        RecordClass::OperationalLog,
        1_700_000_000_000_000_000,
        9,
        "INFO",
        JsonValue::String("b".repeat(MIN_SPLUNK_HEC_MAX_REQUEST_BYTES)),
        BTreeMap::new(),
        None,
        None,
        None,
    )?;
    let op_outcomes = solo_hec.enqueue_record(&t_a, &op_over_rec, 3)?;
    assert_eq!(
        op_outcomes.get(&id_small),
        Some(&EnqueueOutcome::DroppedExceedsDestinationRequestLimit)
    );
    let solo_health = solo_hec
        .snapshot_health(4)
        .into_iter()
        .find(|h| h.destination_id == id_small)
        .ok_or("missing solo hec health")?;
    assert_eq!(solo_health.backlog_len, 1);
    assert_eq!(solo_health.drops_total, 2);
    assert_eq!(solo_health.protected_drops_total, 1);
    assert!(solo_health.degraded);

    // 2. Multi-destination routing: protected record exceeding 1024-byte HEC ceiling still
    //    returns Ok(outcomes) preserving per-destination outcomes when sibling destinations admit.
    let mut multi = TelemetryPipeline::with_default_cardinality_cap(
        vec![hec_small, hec_large, otlp],
        1_000_000_000,
    )?;
    let multi_outcomes = multi.enqueue_record(&t_a, &one_over_rec, 10)?;
    assert_eq!(
        multi_outcomes.get(&id_small),
        Some(&EnqueueOutcome::DroppedExceedsDestinationRequestLimit)
    );
    assert_eq!(
        multi_outcomes.get(&id_large),
        Some(&EnqueueOutcome::Enqueued)
    );
    assert_eq!(
        multi_outcomes.get(&id_otlp),
        Some(&EnqueueOutcome::Enqueued)
    );
    let health_map: BTreeMap<_, _> = multi
        .snapshot_health(11)
        .into_iter()
        .map(|h| (h.destination_id.clone(), h))
        .collect();
    let h_small = health_map.get(&id_small).ok_or("missing hec-1024 health")?;
    assert_eq!(h_small.backlog_len, 0);
    assert_eq!(h_small.drops_total, 1);
    assert_eq!(h_small.protected_drops_total, 1);
    assert!(h_small.degraded);
    let h_large = health_map.get(&id_large).ok_or("missing hec-4096 health")?;
    assert_eq!(h_large.backlog_len, 1);
    assert_eq!(h_large.drops_total, 0);
    assert!(!h_large.degraded);
    let h_otlp = health_map.get(&id_otlp).ok_or("missing otlp-peer health")?;
    assert_eq!(h_otlp.backlog_len, 1);
    assert_eq!(h_otlp.drops_total, 0);
    assert!(!h_otlp.degraded);
    Ok(())
}

#[test]
fn invalid_acknowledgements_enforce_bounded_protected_retries_and_unblock_saturated_queue()
-> TestResult {
    struct AlwaysInvalidAckTransport;
    impl ExportTransport for AlwaysInvalidAckTransport {
        fn send(
            &self,
            _destination: &DestinationConfig,
            payload: &munio_telemetry::EncodedPayload,
            _context: &SendContext,
        ) -> Result<TransportAck, TransportError> {
            Ok(TransportAck::FullAck {
                accepted_count: payload.item_count() + 1,
            })
        }
    }

    let t_a = tenant_a()?;
    let dest = make_dest(
        "invalid-ack-sat",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        1,
        1,
        2,
        0,
        ProtocolOptions::default(),
    )?
    .with_retry_backoff_base_millis(100)?;
    let dest_id = dest.id().clone();
    let mut pipeline = TelemetryPipeline::with_default_cardinality_cap(vec![dest], 1_000_000_000)?;
    let transport: Arc<dyn ExportTransport> = Arc::new(AlwaysInvalidAckTransport);

    // Saturate the single-slot queue with protected record P1.
    let p1 = make_log("prot-ia-1", RecordClass::Audit)?;
    let p2 = make_log("prot-ia-2", RecordClass::Audit)?;
    let p3 = make_log("prot-ia-3", RecordClass::Audit)?;
    assert_eq!(
        pipeline.enqueue_record(&t_a, &p1, 1)?.get(&dest_id),
        Some(&EnqueueOutcome::Enqueued)
    );
    assert!(matches!(
        pipeline.enqueue_record(&t_a, &p2, 2),
        Err(TelemetryError::ProtectedRecordNotAdmitted {
            record_class: "audit",
            rejected_destinations: 1,
        })
    ));

    let t0 = std::time::Instant::now();
    // Attempt 1 (retry #1): invalid ack retries P1, exposes in_doubt_count == 1 and warning.
    let r1 = pipeline.flush_destination_at(&dest_id, &transport, t0)?;
    assert_eq!(r1.dispatched_count, 1);
    assert_eq!(r1.accepted_count, 0);
    assert_eq!(r1.retried_count, 1);
    assert_eq!(r1.dropped_count, 0);
    assert_eq!(r1.in_doubt_count, 1);
    assert_eq!(
        r1.collector_warning.as_deref(),
        Some(INVALID_ACK_COLLECTOR_WARNING)
    );
    assert!(r1.degraded);
    // Queue remains saturated while P1 is in retry backoff.
    assert!(matches!(
        pipeline.enqueue_record(&t_a, &p2, 3),
        Err(TelemetryError::ProtectedRecordNotAdmitted {
            record_class: "audit",
            rejected_destinations: 1,
        })
    ));

    // Attempt 2 (retry #2): after 100ms backoff, retries P1 a second time.
    let t1 = t0 + Duration::from_millis(150);
    let r2 = pipeline.flush_destination_at(&dest_id, &transport, t1)?;
    assert_eq!(r2.retried_count, 1);
    assert_eq!(r2.dropped_count, 0);
    assert_eq!(r2.in_doubt_count, 1);
    assert_eq!(
        r2.collector_warning.as_deref(),
        Some(INVALID_ACK_COLLECTOR_WARNING)
    );

    // Attempt 3 (max_retries == 2 exhausted): after 200ms backoff, drops P1 with uncertain
    // delivery markers, increments protected_drops_total, and frees the queue slot!
    let t2 = t1 + Duration::from_millis(250);
    let r3 = pipeline.flush_destination_at(&dest_id, &transport, t2)?;
    assert_eq!(r3.dispatched_count, 1);
    assert_eq!(r3.accepted_count, 0);
    assert_eq!(r3.retried_count, 0);
    assert_eq!(r3.dropped_count, 1);
    assert_eq!(r3.in_doubt_count, 1);
    assert_eq!(
        r3.collector_warning.as_deref(),
        Some(INVALID_ACK_COLLECTOR_WARNING)
    );
    assert!(r3.degraded);

    let health = pipeline
        .snapshot_health(4)
        .into_iter()
        .find(|h| h.destination_id == dest_id)
        .ok_or("missing invalid-ack destination health")?;
    assert_eq!(health.backlog_len, 0);
    assert_eq!(health.retries_total, 2);
    // 2 rejected P2 admissions + 1 dropped P1 after retry exhaustion = 3.
    assert_eq!(health.drops_total, 3);
    assert_eq!(health.protected_drops_total, 3);
    assert!(health.degraded);

    // Protected admission recovers immediately now that P1's bounded retries are exhausted.
    assert_eq!(
        pipeline.enqueue_record(&t_a, &p3, 5)?.get(&dest_id),
        Some(&EnqueueOutcome::Enqueued)
    );
    Ok(())
}

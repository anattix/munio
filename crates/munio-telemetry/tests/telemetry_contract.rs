//! Exhaustive contract, boundary, OTLP `1.12.0`, Splunk HEC, cardinality, queue-isolation,
//! and OCSF `1.10.0` bridge tests for `munio-telemetry`.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::mcj1::{self, JsonValue, MCJ1_MAX_SAFE_INT};
use munio_contracts::tenancy::TenantId;
use munio_evidence::OCSF_SCHEMA_VERSION;
use munio_evidence::verifier::{
    EvidenceError, EvidenceSignatureVerifier, SignatureContext, SignatureEnvelope,
    verify_evidence_authenticated,
};
use munio_telemetry::config::{
    DestinationConfig, DestinationId, EndpointUrl, ExportProtocol, MAX_BATCH_SIZE,
    MAX_DESTINATION_ID_BYTES, MAX_DESTINATIONS, MAX_ENDPOINT_URL_BYTES, MAX_OPTION_TOKEN_BYTES,
    MAX_QUEUE_CAPACITY, MAX_RETRY_ATTEMPTS, MAX_SECRET_REF_BYTES, MAX_STRUCTURED_METADATA_KEYS,
    OTLP_SPEC_VERSION, ProtocolOptions, SignalKind, TokenSecretRef,
};
use munio_telemetry::encode::{
    API_ACTIVITY_PROPOSED_OCSF_CLASS_UID, EncodedPayload, GRAFANA_SCOPE_HEADER,
    OCSF_PROCESS_ACTIVITY_CLASS_UID, OTLP_SCHEMA_URL, RETENTION_PROOF_ATTRIBUTE_KEY,
    RETENTION_PROOF_ATTRIBUTE_VALUE, TENANT_SCOPE_ATTRIBUTE_KEY, api_activity_ocsf_register_entry,
    encode_api_activity_native_record, encode_otlp_logs_batch, encode_otlp_metrics_batch,
    encode_otlp_traces_batch, encode_splunk_hec_batch, project_authenticated_evidence_record,
    project_process_observation_to_ocsf, telemetry_record_from_authenticated_evidence,
};
use munio_telemetry::error::TelemetryError;
use munio_telemetry::metrics::{
    ALLOWED_METRIC_LABEL_KEYS, DashboardMetric, FORBIDDEN_METRIC_LABEL_KEYS, MAX_LABEL_VALUE_BYTES,
    MAX_LABELS_PER_SAMPLE, MAX_SERIES_PER_METRIC, MetricCardinalityTracker, MetricKind,
    MetricSample, bytes_eq, is_allowed_metric_label_key, is_forbidden_metric_label_key_exact,
    validate_metric_label_key,
};
use munio_telemetry::model::{
    ApiActivityAuditRecord, AttributeValue, MAX_ATTRIBUTE_KEY_BYTES, MAX_ATTRIBUTE_VALUE_BYTES,
    MAX_EVENT_ID_BYTES, MAX_OBSERVATION_FIELD_BYTES, MAX_RECORD_ATTRIBUTES, ProcessAction,
    ProcessObservationRecord, RecordClass, SamplingDecision, TelemetryRecord,
    UNTRUSTED_TENANT_ATTRIBUTE_KEYS, evaluate_sampling, is_untrusted_tenant_attribute_key,
    sampling_decision_for_bucket,
};
use munio_telemetry::pipeline::{
    DestinationHealth, EnqueueOutcome, ExportTransport, LocalEvidenceStorageQuota,
    LocalEvidenceWorkGate, TelemetryPipeline, TransportAck, TransportError, ValidatedAck,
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

struct ScriptedTransport {
    outcomes: BTreeMap<String, Vec<Result<TransportAck, TransportError>>>,
    sent: Vec<(String, EncodedPayload)>,
}

impl ScriptedTransport {
    fn new() -> Self {
        Self {
            outcomes: BTreeMap::new(),
            sent: Vec::new(),
        }
    }

    fn push(&mut self, dest_id: &str, outcome: Result<TransportAck, TransportError>) {
        self.outcomes
            .entry(dest_id.to_owned())
            .or_default()
            .push(outcome);
    }
}

impl ExportTransport for ScriptedTransport {
    fn send(
        &mut self,
        destination: &DestinationConfig,
        payload: &EncodedPayload,
    ) -> Result<TransportAck, TransportError> {
        self.sent
            .push((destination.id().as_str().to_owned(), payload.clone()));
        if let Some(queue) = self.outcomes.get_mut(destination.id().as_str())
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
        (
            TelemetryError::EndpointPathMismatch {
                expected_suffix: "/otlp/v1/logs",
            },
            "/otlp/v1/logs",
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
    ];

    for (err, expected_substr) in errors {
        let rendered = err.to_string();
        assert!(
            rendered.contains(expected_substr),
            "display `{rendered}` missing `{expected_substr}`"
        );
    }
    Ok(())
}

#[test]
fn protocol_matrix_and_signal_contracts_are_exact() {
    assert_eq!(OTLP_SPEC_VERSION, "1.12.0");
    assert_eq!(SignalKind::Logs.as_str(), "logs");
    assert_eq!(SignalKind::Metrics.as_str(), "metrics");
    assert_eq!(SignalKind::Traces.as_str(), "traces");

    let cases = [
        (
            ExportProtocol::OtlpGrpc,
            "otlp_grpc",
            true,
            false,
            false,
            false,
            (true, true, true),
            None,
        ),
        (
            ExportProtocol::OtlpHttp,
            "otlp_http",
            true,
            false,
            false,
            false,
            (true, true, true),
            None,
        ),
        (
            ExportProtocol::GrafanaLokiOtlp,
            "grafana_loki_otlp",
            true,
            false,
            false,
            true,
            (true, false, false),
            Some("/otlp/v1/logs"),
        ),
        (
            ExportProtocol::GrafanaMimirOtlp,
            "grafana_mimir_otlp",
            true,
            false,
            false,
            true,
            (false, true, false),
            Some("/otlp/v1/metrics"),
        ),
        (
            ExportProtocol::GrafanaTempoOtlp,
            "grafana_tempo_otlp",
            true,
            false,
            false,
            true,
            (false, false, true),
            Some("/otlp/v1/traces"),
        ),
        (
            ExportProtocol::SplunkHec,
            "splunk_hec",
            false,
            true,
            true,
            false,
            (true, false, false),
            Some("/services/collector/event"),
        ),
    ];

    for (proto, name, is_otlp, is_hec, needs_tok, grafana_hdr, (l, m, t), suffix) in cases {
        assert_eq!(proto.as_str(), name);
        assert_eq!(proto.is_otlp(), is_otlp);
        assert_eq!(proto.is_splunk_hec(), is_hec);
        assert_eq!(proto.requires_token_secret_ref(), needs_tok);
        assert_eq!(proto.uses_grafana_scope_header(), grafana_hdr);
        assert_eq!(proto.supports_signal(SignalKind::Logs), l);
        assert_eq!(proto.supports_signal(SignalKind::Metrics), m);
        assert_eq!(proto.supports_signal(SignalKind::Traces), t);
        assert_eq!(proto.required_path_suffix(), suffix);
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
    }
    let max_ref = format!(
        "secretref://m/{}",
        "a".repeat(MAX_SECRET_REF_BYTES - "secretref://m/".len())
    );
    assert_eq!(TokenSecretRef::parse(&max_ref)?.as_str(), max_ref);
    let over_ref = format!("{max_ref}b");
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
    let query_url = ["https://otel.example.net/v1/logs?", "param", "=value"].concat();
    for cred_url in [
        userinfo_url.as_str(),
        query_url.as_str(),
        "https://otel.example.net/v1/logs#frag",
    ] {
        assert_eq!(
            EndpointUrl::parse_for_protocol(cred_url, ExportProtocol::OtlpHttp),
            Err(TelemetryError::EndpointContainsCredentials)
        );
    }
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
            expected_suffix: "/otlp/v1/logs",
        })
    );
    assert_eq!(
        EndpointUrl::parse_for_protocol(
            "https://splunk.example.net/otlp/v1/logs",
            ExportProtocol::SplunkHec,
        ),
        Err(TelemetryError::EndpointPathMismatch {
            expected_suffix: "/services/collector/event",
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
    assert_eq!(exact_max.max_batch_size(), MAX_BATCH_SIZE);
    assert_eq!(exact_max.max_retries(), MAX_RETRY_ATTEMPTS);
    assert_eq!(exact_max.trace_sampling_permille(), 1_000);
    assert!(exact_max.loki_structured_metadata_keys().is_empty());
    assert_eq!(exact_max.splunk_index(), None);
    assert_eq!(exact_max.splunk_sourcetype(), None);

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
            ..ProtocolOptions::default()
        },
    )?;
    assert_eq!(splunk_ok.splunk_index(), Some(max_opt.as_str()));
    assert_eq!(splunk_ok.splunk_sourcetype(), Some("munio:audit.v1"));
    Ok(())
}

#[test]
fn model_sampling_untrusted_tenant_rejection_and_records() -> TestResult {
    // Untrusted tenant keys
    for key in UNTRUSTED_TENANT_ATTRIBUTE_KEYS {
        assert!(is_untrusted_tenant_attribute_key(key));
        assert!(is_untrusted_tenant_attribute_key(&key.to_ascii_uppercase()));
    }
    for prefix_spoof in [
        "munio.tenant.override",
        "MUNIO_TENANT_EXTRA",
        "x-scope-org-custom",
        "X_SCOPE_ORG_ALT",
    ] {
        assert!(is_untrusted_tenant_attribute_key(prefix_spoof));
    }
    assert!(!is_untrusted_tenant_attribute_key("service.component"));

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

    // ProcessObservationRecord & ApiActivityAuditRecord validation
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
    assert_eq!(proc_rec.source_evidence_record_id(), Some("ev-proc-1"));

    assert!(
        ProcessObservationRecord::new("p", -1, ProcessAction::Start, 1, None, "a", "/a", "d", None)
            .is_err()
    );
    assert!(
        ProcessObservationRecord::new("p", 0, ProcessAction::Start, 0, None, "a", "/a", "d", None)
            .is_err()
    );
    assert!(
        ProcessObservationRecord::new("p", 0, ProcessAction::Start, 1, None, "", "/a", "d", None)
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
        201,
    )?;
    assert_eq!(api_rec.event_id(), "api-1");
    assert_eq!(api_rec.observed_at_unix_millis(), 1_700_000_000_500);
    assert_eq!(api_rec.operation(), "plan.create");
    assert_eq!(api_rec.outcome(), "allowed");
    assert_eq!(api_rec.actor_class(), "human_admin");
    assert_eq!(api_rec.status_code(), 201);

    assert!(ApiActivityAuditRecord::new("a", -1, "op", "ok", "svc", 200).is_err());
    assert!(ApiActivityAuditRecord::new("a", 0, "op", "ok", "svc", 0).is_err());
    assert!(ApiActivityAuditRecord::new("a", 0, "", "ok", "svc", 200).is_err());
    assert!(ApiActivityAuditRecord::new("a", 0, "op", "", "svc", 200).is_err());
    assert!(ApiActivityAuditRecord::new("a", 0, "op", "ok", "", 200).is_err());
    Ok(())
}

#[test]
fn metric_catalog_allowlist_denylist_and_cardinality_guard() -> TestResult {
    assert_eq!(MetricKind::Gauge.as_str(), "gauge");
    assert_eq!(MetricKind::Counter.as_str(), "counter");
    assert!(bytes_eq(b"abc", b"abc"));
    assert!(!bytes_eq(b"abc", b"ab"));
    assert!(!bytes_eq(b"abc", b"abd"));

    // All 18 metrics have unique canonical names, valid units, kinds, and permille flags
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
    assert_eq!(seen_names.len(), 18);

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
    tracker.admit(&s1)?;
    tracker.admit(&s1)?; // Re-admission of existing series succeeds
    tracker.admit(&s2)?;
    assert_eq!(tracker.series_count(DashboardMetric::PlanLatencyMillis), 2);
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
    assert!(loki_payload.body().contains(OTLP_SCHEMA_URL));
    assert!(loki_payload.body().contains(TENANT_SCOPE_ATTRIBUTE_KEY));
    assert!(loki_payload.body().contains(TENANT_A));
    assert!(loki_payload.body().contains(RETENTION_PROOF_ATTRIBUTE_KEY));
    assert!(
        loki_payload
            .body()
            .contains(RETENTION_PROOF_ATTRIBUTE_VALUE)
    );
    assert!(loki_payload.body().contains("loki.structured_metadata"));
    assert!(
        loki_payload
            .body()
            .contains("munio.source_evidence_record_id")
    );
    assert!(loki_payload.body().contains("kvlistValue"));
    assert!(loki_payload.body().contains(TRACE_ID_1));
    assert!(loki_payload.body().contains(SPAN_ID_1));
    let _parsed_loki = mcj1::parse(loki_payload.body())?;

    // Metrics encoding (both Gauge and Counter)
    let m_gauge = MetricSample::new(
        DashboardMetric::PlanLatencyMillis,
        1_700_000_000_000_000_000,
        25,
        BTreeMap::from([("outcome".to_owned(), "ok".to_owned())]),
    )?;
    let m_counter = MetricSample::new(
        DashboardMetric::AuthorizationDenialsTotal,
        1_700_000_000_000_000_000,
        4,
        BTreeMap::from([(
            "authz_denial_class".to_owned(),
            "tenant_mismatch".to_owned(),
        )]),
    )?;
    let mimir_payload = encode_otlp_metrics_batch(&mimir, &[m_gauge, m_counter])?;
    assert_eq!(mimir_payload.signal(), SignalKind::Metrics);
    assert_eq!(mimir_payload.item_count(), 2);
    assert_eq!(
        mimir_payload.http_scope_header(),
        Some((GRAFANA_SCOPE_HEADER, TENANT_A))
    );
    assert!(mimir_payload.body().contains("\"gauge\""));
    assert!(mimir_payload.body().contains("\"isMonotonic\":true"));
    let _parsed_mimir = mcj1::parse(mimir_payload.body())?;

    // Traces encoding
    let trace_rec = make_trace("span-1", TRACE_ID_1, SPAN_ID_1)?;
    let tempo_payload = encode_otlp_traces_batch(&tempo, std::slice::from_ref(&trace_rec))?;
    assert_eq!(tempo_payload.signal(), SignalKind::Traces);
    assert_eq!(tempo_payload.item_count(), 1);
    assert_eq!(
        tempo_payload.http_scope_header(),
        Some((GRAFANA_SCOPE_HEADER, TENANT_A))
    );
    assert!(tempo_payload.body().contains("\"resourceSpans\""));
    assert!(tempo_payload.body().contains(TRACE_ID_1));
    let _parsed_tempo = mcj1::parse(tempo_payload.body())?;

    // Splunk HEC encoding: strictly distinct NDJSON, never embeds token_secret_ref
    let log2 = make_log("evt-2", RecordClass::OperationalLog)?;
    let hec_payload = encode_splunk_hec_batch(&splunk, &[rich_log.clone(), log2])?;
    assert_eq!(hec_payload.protocol(), ExportProtocol::SplunkHec);
    assert_eq!(hec_payload.content_type(), "application/x-ndjson");
    assert_eq!(hec_payload.http_scope_header(), None);
    assert_eq!(hec_payload.item_count(), 2);
    assert!(!hec_payload.body().contains("openbao://"));
    assert!(!hec_payload.body().contains("resourceLogs"));
    let lines: Vec<&str> = hec_payload.body().lines().collect();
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
    // 1. Authenticated compliance evidence -> OCSF 2003 + SignedEvidence TelemetryRecord
    let compliance_json = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-comp-1","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"compliance-assessment","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56.789Z"}},"policy_revision_digest":"{DIG_B}","check":{{"check_id":"CIS-1.1.1","pack_id":"cis-linux","pack_version":"1.0.0"}},"mappings":[{{"framework":"CIS","framework_version":"8.0","control_id":"1.1","mapping_version":"1.0","indicative":true}}],"result":{{"status":"fail","status_id":3}}}}"#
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
        1_700_000_000_000_000_000,
        10_000,
        100_000,
    )?;
    assert_eq!(ev_record.record_class(), RecordClass::SignedEvidence);
    assert_eq!(ev_record.event_id(), "rec-comp-1");
    assert_eq!(ev_record.source_evidence_record_id(), Some("rec-comp-1"));
    assert_eq!(
        ev_record.attributes().get("munio.ocsf_class_uid"),
        Some(&AttributeValue::Int(2003))
    );
    assert_eq!(ev_proj.manifest.class_uid, Some(2003));

    // Native-only authenticated execution-receipt has no OCSF class_uid
    let exec_json = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-exec-1","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{DIG_A}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"execution-receipt","observation":{{"method":"agent","collected_at":"2026-12-01T12:34:56Z"}},"plan_digest":"{DIG_B}","step_id":"op-1","recovery_class":"idempotent","outcome":"pass","result":{{"status":"pass","status_id":1}}}}"#
    );
    let exec_auth = verify_evidence_authenticated(exec_json.as_bytes(), &AcceptAllVerifier)?;
    let (exec_rec, exec_proj) = telemetry_record_from_authenticated_evidence(
        &exec_auth,
        1_700_000_000_000_000_000,
        10_000,
        100_000,
    )?;
    assert_eq!(exec_proj.manifest.class_uid, None);
    assert!(!exec_rec.attributes().contains_key("munio.ocsf_class_uid"));

    // 2. Process observation -> OCSF 1007 (Launch and Terminate)
    let proc_start = ProcessObservationRecord::new(
        "proc-start-1",
        1_700_000_000_123,
        ProcessAction::Start,
        2048,
        Some(1),
        "muniod",
        "/usr/sbin/muniod",
        "dev-01",
        Some("ev-proc-1".to_owned()),
    )?;
    let ocsf_start = project_process_observation_to_ocsf(&proc_start);
    let JsonValue::Object(m_start) = ocsf_start else {
        return Err("expected OCSF 1007 object".into());
    };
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

    let proc_stop = ProcessObservationRecord::new(
        "proc-stop-1",
        1_700_000_000_999,
        ProcessAction::Stop,
        2048,
        None,
        "muniod",
        "/usr/sbin/muniod",
        "dev-01",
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
        200,
    )?;
    let native_rec = encode_api_activity_native_record(&api_rec)?;
    assert_eq!(native_rec.record_class(), RecordClass::Audit);
    assert_eq!(native_rec.timestamp_unix_nanos(), 1_700_000_001_000_000_000);
    let JsonValue::Object(api_body) = native_rec.body() else {
        return Err("expected object body for native API activity record".into());
    };
    assert_eq!(api_body.get("ocsf_class_uid"), Some(&JsonValue::Null));
    assert_eq!(
        api_body.get("proposed_ocsf_class_uid"),
        Some(&JsonValue::Int(6003))
    );
    assert_eq!(
        api_body.get("ocsf_mapping_status"),
        Some(&JsonValue::String("pending".to_owned()))
    );

    // Timestamp overflow to Unix nanos fails closed
    let overflow_api = ApiActivityAuditRecord::new("api-ovf", i64::MAX, "op", "ok", "svc", 200)?;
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
        TelemetryPipeline::with_default_cardinality_cap(too_many).err(),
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
        TelemetryPipeline::with_default_cardinality_cap(vec![dup_a, dup_b]).err(),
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
    // Queue now 2/2 protected: audit3 drops fail-closed
    let o_full = pipeline.enqueue_record(&t_a, &audit3, 14_000_000_000)?;
    assert_eq!(
        o_full.get(&DestinationId::parse("a-loki")?),
        Some(&EnqueueOutcome::DroppedQueueFull)
    );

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

    // 4. Independent destination flush: a-loki hits PartialReject on index 0,
    //    a-splunk hits Permanent error, while a-mimir and b-otlp succeed cleanly!
    let mut transport = ScriptedTransport::new();
    transport.push(
        "a-loki",
        Ok(TransportAck::PartialReject {
            accepted_count: 1,
            rejected_indices: vec![0],
            reason_code: "rate_limited".to_owned(),
        }),
    );
    transport.push(
        "a-splunk",
        Err(TransportError::Permanent {
            code: "invalid_token".to_owned(),
        }),
    );

    let reports = pipeline.flush_all(&mut transport);
    assert_eq!(reports.len(), 5);
    let by_id: BTreeMap<&str, _> = reports
        .iter()
        .map(|r| (r.destination_id.as_str(), r))
        .collect();

    let loki_rep = by_id.get("a-loki").ok_or("missing a-loki report")?;
    assert_eq!(loki_rep.dispatched_count, 2);
    assert_eq!(loki_rep.accepted_count, 1);
    assert_eq!(loki_rep.retried_count, 1);
    assert_eq!(loki_rep.dropped_count, 0);
    assert_eq!(loki_rep.partial_rejected_count, 1);
    assert!(!loki_rep.durable_compliance_retention_proved);
    assert!(loki_rep.degraded);

    let splunk_rep = by_id.get("a-splunk").ok_or("missing a-splunk report")?;
    assert_eq!(splunk_rep.dispatched_count, 2);
    assert_eq!(splunk_rep.accepted_count, 0);
    assert_eq!(splunk_rep.dropped_count, 2);
    assert!(splunk_rep.degraded);

    let mimir_rep = by_id.get("a-mimir").ok_or("missing a-mimir report")?;
    assert_eq!(mimir_rep.accepted_count, 1);
    assert!(!mimir_rep.degraded); // Clean full ack clears degraded state

    let tempo_rep = by_id.get("a-tempo").ok_or("missing a-tempo report")?;
    assert_eq!(tempo_rep.dispatched_count, 0);
    assert!(!tempo_rep.degraded);

    let b_rep = by_id.get("b-otlp").ok_or("missing b-otlp report")?;
    assert_eq!(b_rep.dispatched_count, 1);
    assert_eq!(b_rep.accepted_count, 1);
    assert!(!b_rep.degraded);

    // 5. PartialReject retry exhaustion on a-loki (max_retries = 1; item already used 1 retry)
    let loki_id = DestinationId::parse("a-loki")?;
    transport.push(
        "a-loki",
        Ok(TransportAck::PartialReject {
            accepted_count: 0,
            rejected_indices: vec![0],
            reason_code: "still_rejected".to_owned(),
        }),
    );
    let loki_rep2 = pipeline.flush_destination(&loki_id, &mut transport)?;
    assert_eq!(loki_rep2.dispatched_count, 1);
    assert_eq!(loki_rep2.retried_count, 0);
    assert_eq!(loki_rep2.dropped_count, 1);
    assert_eq!(loki_rep2.partial_rejected_count, 1);

    // 6. Unknown destination errors
    let missing_id = DestinationId::parse("does-not-exist")?;
    assert_eq!(
        pipeline.flush_destination(&missing_id, &mut transport),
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
    assert_eq!(loki_health.oldest_queued_age_seconds, 0);
    assert_eq!(loki_health.retries_total, 1);
    assert_eq!(loki_health.drops_total, 4); // 2 evicted + 1 full + 1 retry-exhausted
    assert_eq!(loki_health.partial_rejects_total, 2);
    assert_eq!(loki_health.projection_errors_total, 1);
    assert_eq!(loki_health.sent_items_total, 1);
    assert!(loki_health.degraded);

    let health_metrics = loki_health.to_dashboard_metrics(20_000_000_000)?;
    assert_eq!(health_metrics.len(), 6);
    assert_eq!(
        health_metrics[0].metric(),
        DashboardMetric::ExportBacklogItems
    );
    assert_eq!(
        health_metrics[1].metric(),
        DashboardMetric::ExportOldestAgeSeconds
    );
    assert_eq!(
        health_metrics[2].metric(),
        DashboardMetric::ExportRetriesTotal
    );
    assert_eq!(
        health_metrics[3].metric(),
        DashboardMetric::ExportDropsTotal
    );
    assert_eq!(
        health_metrics[4].metric(),
        DashboardMetric::ExportPartialRejectsTotal
    );
    assert_eq!(
        health_metrics[5].metric(),
        DashboardMetric::ProjectionErrorsTotal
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
    let mut pipeline = TelemetryPipeline::with_default_cardinality_cap(vec![dest])?;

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
    let mut transport = ScriptedTransport::new();
    transport.push(
        "otlp-mix",
        Err(TransportError::Transient {
            code: "timeout".to_owned(),
        }),
    );
    let r1 = pipeline.flush_destination(&dest_id, &mut transport)?;
    assert_eq!(r1.dispatched_count, 2);
    assert_eq!(r1.retried_count, 2);
    assert_eq!(r1.dropped_count, 0);
    assert!(r1.degraded);

    // Second flush succeeds -> verify FIFO order preserved (fifo-1 appears before fifo-2 in body)
    let r2 = pipeline.flush_destination(&dest_id, &mut transport)?;
    assert_eq!(r2.accepted_count, 2);
    assert!(!r2.degraded);
    let body2 = transport.sent[1].1.body();
    let pos1 = body2.find("fifo-1").ok_or("missing fifo-1")?;
    let pos2 = body2.find("fifo-2").ok_or("missing fifo-2")?;
    assert!(pos1 < pos2, "FIFO order violated on transient retry");

    // Third flush dispatches the trace and hits malformed FullAck (wrong count) -> retries,
    // then hits another malformed ack -> drops after exhausting max_retries = 1
    transport.push("otlp-mix", Ok(TransportAck::FullAck { accepted_count: 99 }));
    let r3 = pipeline.flush_destination(&dest_id, &mut transport)?;
    assert_eq!(r3.retried_count, 1);
    assert_eq!(r3.dropped_count, 0);
    assert!(r3.degraded);

    transport.push("otlp-mix", Ok(TransportAck::FullAck { accepted_count: 99 }));
    let r4 = pipeline.flush_destination(&dest_id, &mut transport)?;
    assert_eq!(r4.retried_count, 0);
    assert_eq!(r4.dropped_count, 1);
    assert!(r4.degraded);

    // Encode failure path during flush (MCJ-1 nesting depth exceeded in body) -> increments
    // projection_errors_total, drops batch, marks degraded without calling transport
    let mut deep_body = JsonValue::String("leaf".to_owned());
    for _ in 0..70 {
        deep_body = JsonValue::Array(vec![deep_body]);
    }
    let bad_body_rec = TelemetryRecord::new(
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
    )?;
    pipeline.enqueue_record(&t_a, &bad_body_rec, 30_000_000_000)?;
    let sent_before = transport.sent.len();
    let r5 = pipeline.flush_destination(&dest_id, &mut transport)?;
    assert_eq!(transport.sent.len(), sent_before);
    assert_eq!(r5.dispatched_count, 1);
    assert_eq!(r5.dropped_count, 1);
    assert!(r5.degraded);
    let snap_after = pipeline.snapshot_health(35_000_000_000);
    assert_eq!(snap_after[0].projection_errors_total, 1);
    assert_eq!(snap_after[0].consecutive_failures, 3);

    // DestinationHealth::to_dashboard_metrics overflow guards
    let base_health = DestinationHealth {
        destination_id: dest_id,
        tenant_id: t_a,
        protocol: ExportProtocol::OtlpHttp,
        backlog_len: 0,
        oldest_queued_age_seconds: 0,
        retries_total: 0,
        drops_total: 0,
        partial_rejects_total: 0,
        projection_errors_total: 0,
        sent_items_total: 0,
        consecutive_failures: 0,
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
        None,
    )?;
    assert_eq!(proc_without_parent.parent_pid(), None);

    let api_rec = ApiActivityAuditRecord::new(
        max_id,
        1_700_000_000_000,
        "plan.create",
        "allowed",
        "human_admin",
        200,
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
    let mut pipeline_cap = TelemetryPipeline::with_default_cardinality_cap(vec![dest_cap])?;
    for i in 1..=3 {
        let rec = make_log(&format!("cap-log-{i}"), RecordClass::Audit)?;
        pipeline_cap.enqueue_record(&t_a, &rec, 1_000_000_000 * i)?;
    }
    let mut transport = ScriptedTransport::new();
    let first = pipeline_cap.flush_destination(&cap_id, &mut transport)?;
    assert_eq!(first.dispatched_count, 2);
    assert_eq!(first.accepted_count, 2);
    let second = pipeline_cap.flush_destination(&cap_id, &mut transport)?;
    assert_eq!(second.dispatched_count, 1);
    assert_eq!(second.accepted_count, 1);

    // 4. Multi-index PartialReject exercises rejected_cursor increment beyond index 0
    let dest_multi = make_dest(
        "multi-rej",
        &t_a,
        ExportProtocol::OtlpHttp,
        "https://otel.example.net/v1/logs",
        None,
        8,
        3,
        1,
        0,
        ProtocolOptions::default(),
    )?;
    let multi_id = dest_multi.id().clone();
    let mut pipeline_multi = TelemetryPipeline::with_default_cardinality_cap(vec![dest_multi])?;
    for i in 1..=3 {
        let rec = make_log(&format!("multi-log-{i}"), RecordClass::Audit)?;
        pipeline_multi.enqueue_record(&t_a, &rec, 2_000_000_000 * i)?;
    }
    transport.push(
        "multi-rej",
        Ok(TransportAck::PartialReject {
            accepted_count: 1,
            rejected_indices: vec![0, 2],
            reason_code: "partial_throttle".to_owned(),
        }),
    );
    let r_multi = pipeline_multi.flush_destination(&multi_id, &mut transport)?;
    assert_eq!(r_multi.dispatched_count, 3);
    assert_eq!(r_multi.accepted_count, 1);
    assert_eq!(r_multi.retried_count, 2);
    assert_eq!(r_multi.dropped_count, 0);
    assert_eq!(r_multi.partial_rejected_count, 2);
    // Next flush accepts the 2 re-queued items (multi-log-1 and multi-log-3 in FIFO order)
    let r_retry = pipeline_multi.flush_destination(&multi_id, &mut transport)?;
    assert_eq!(r_retry.dispatched_count, 2);
    assert_eq!(r_retry.accepted_count, 2);
    let body_retry = transport
        .sent
        .last()
        .map(|(_, p)| p.body())
        .ok_or("missing retry payload")?;
    assert!(body_retry.contains("multi-log-1"));
    assert!(!body_retry.contains("multi-log-2"));
    assert!(body_retry.contains("multi-log-3"));
    Ok(())
}

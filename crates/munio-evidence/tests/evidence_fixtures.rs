//! Comprehensive verification suite covering canonical Evidence 0.2 schema validation,
//! authenticated outer signature verification, pinned signature policy enforcement, and
//! pinned OCSF 1.10.0 projections.

use std::collections::BTreeMap;
use std::sync::Mutex;

use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::digest::sha256;
use munio_evidence::OCSF_SCHEMA_VERSION;
use munio_evidence::base64::encode_standard;
use munio_evidence::ocsf::project_to_ocsf;
use munio_evidence::verifier::{
    AuthorityOrigin, AuthoritySource, DOMAIN_EVIDENCE_OUTER_SIGNING_V1, EvidenceError,
    EvidenceProfile, EvidenceSignatureVerifier, MAX_SIGNATURE_VALUE_BYTES, PinnedSignaturePolicy,
    PinnedSignerKey, SignatureContext, SignatureEnvelope, SignaturePolicyError,
    SignatureVerificationBackend, SignatureVerificationState, evidence_outer_signing_payload,
    reject_execution_authority_from_evidence, status_from_status_id,
    validate_evidence_schema_bytes, verify_evidence_authenticated,
};

const TEST_DIG_1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const TEST_DIG_2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const TEST_DIG_3: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

struct FixtureCase {
    name: &'static str,
    expect_accept: bool,
    expected_code: Option<&'static str>,
    payload: &'static str,
}

const FIXTURES: &[FixtureCase] = &[
    FixtureCase {
        name: "native_compliance_assessment",
        expect_accept: true,
        expected_code: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-comp\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"policy_revision_digest\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"check\":{\"check_id\":\"chk-fixture\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[{\"framework\":\"fixture-framework\",\"framework_version\":\"1\",\"control_id\":\"C-1\",\"mapping_version\":\"1\",\"indicative\":true}],\"result\":{\"status\":\"fail\",\"status_id\":3}}",
    },
    FixtureCase {
        name: "native_inventory_observation",
        expect_accept: true,
        expected_code: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        name: "native_vulnerability_finding",
        expect_accept: true,
        expected_code: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-vul\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"vulnerability-finding\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"vulnerability_aliases\":[\"CVE-0000-0000\"],\"advisory_source\":{\"format\":\"csaf\",\"document_id\":\"fixture-advisory\",\"revision\":\"1\"},\"result\":{\"status\":\"affected\"}}",
    },
    FixtureCase {
        name: "native_execution_receipt",
        expect_accept: true,
        expected_code: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-exe\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"execution-receipt\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"plan_digest\":\"sha256:7777777777777777777777777777777777777777777777777777777777777777\",\"step_id\":\"op-alpha\",\"lease_id\":\"lease-fixture\",\"campaign_epoch\":7,\"recovery_class\":\"tested_reversal\",\"outcome\":\"succeeded\",\"result\":{\"status\":\"succeeded\"}}",
    },
    FixtureCase {
        name: "native_attestation_appraisal",
        expect_accept: true,
        expected_code: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-att\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"self\",\"executed_via\":\"self-local\",\"origin\":\"native\",\"import_ref\":null},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"attestation-appraisal\",\"observation\":{\"method\":\"attestation\",\"collected_at\":\"2026-12-01T00:00:04Z\"},\"evidence_format\":\"fixture-eat\",\"verifier_policy\":\"policy-fixture\",\"appraised_at\":\"2026-12-01T00:00:05Z\",\"result\":{\"status\":\"pass\"}}",
    },
    FixtureCase {
        name: "native_unknown_optional_fields",
        expect_accept: true,
        expected_code: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-unknown\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\",\"x_rack\":\"B-12\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"x_probe_build\":\"unknown optional nested field\"},\"policy_revision_digest\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"check\":{\"check_id\":\"chk-fixture\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[{\"framework\":\"fixture-framework\",\"framework_version\":\"1\",\"control_id\":\"C-1\",\"mapping_version\":\"1\",\"indicative\":true}],\"result\":{\"status\":\"fail\",\"status_id\":3},\"x_site_note\":\"unknown optional top-level field\"}",
    },
    FixtureCase {
        name: "native_multi_field_inventory",
        expect_accept: true,
        expected_code: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-multi\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"},\"policy_revision_digest\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"check\":{\"check_id\":\"chk\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[]}",
    },
    FixtureCase {
        name: "imported_canonical_compliance_assessment",
        expect_accept: true,
        expected_code: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-imported-01\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-01\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"chk-fixture\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.2\",\"original_signature_check\":\"unverifiable\"}}",
    },
    FixtureCase {
        name: "reject_unversioned_payload",
        expect_accept: false,
        expected_code: Some("unsupported_version"),
        payload: "{\"tenant_id\":\"fixture\",\"asset\":{\"asset_id\":\"fixture\",\"aliases\":[]},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"ocsf_class_uid\":2003,\"status_id\":1},\"signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"}}",
    },
    FixtureCase {
        name: "reject_missing_v02_envelope_fields",
        expect_accept: false,
        expected_code: Some("schema_violation"),
        payload: "{\"tenant_id\":\"fixture\",\"asset\":{\"asset_id\":\"fixture\",\"aliases\":[]},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"ocsf_class_uid\":2003,\"status_id\":1},\"signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"schema_version\":\"0.2\"}",
    },
    FixtureCase {
        name: "reject_missing_profile",
        expect_accept: false,
        expected_code: Some("schema_violation"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        name: "reject_unknown_profile",
        expect_accept: false,
        expected_code: Some("schema_violation"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"telemetry-sample\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        name: "reject_profile_payload_mismatch",
        expect_accept: false,
        expected_code: Some("schema_violation"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        name: "reject_missing_observation",
        expect_accept: false,
        expected_code: Some("schema_violation"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-exe\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"execution-receipt\",\"plan_digest\":\"sha256:7777777777777777777777777777777777777777777777777777777777777777\",\"step_id\":\"op-alpha\",\"lease_id\":\"lease-fixture\",\"campaign_epoch\":7,\"recovery_class\":\"tested_reversal\",\"outcome\":\"succeeded\",\"result\":{\"status\":\"succeeded\"}}",
    },
    FixtureCase {
        name: "reject_status_id_mismatch",
        expect_accept: false,
        expected_code: Some("status_id_mismatch"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-comp\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"policy_revision_digest\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"check\":{\"check_id\":\"chk-fixture\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[{\"framework\":\"fixture-framework\",\"framework_version\":\"1\",\"control_id\":\"C-1\",\"mapping_version\":\"1\",\"indicative\":true}],\"result\":{\"status\":\"pass\",\"status_id\":3}}",
    },
    FixtureCase {
        name: "reject_unknown_critical_extension",
        expect_accept: false,
        expected_code: Some("unknown_critical_extension"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[\"munio.ext.unknown-critical\"],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        name: "reject_compliance_missing_status_id",
        expect_accept: false,
        expected_code: Some("schema_violation"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-comp\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"policy_revision_digest\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"check\":{\"check_id\":\"chk-fixture\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[{\"framework\":\"fixture-framework\",\"framework_version\":\"1\",\"control_id\":\"C-1\",\"mapping_version\":\"1\",\"indicative\":true}],\"result\":{\"status\":\"fail\"}}",
    },
    FixtureCase {
        name: "reject_unsupported_version_0_1",
        expect_accept: false,
        expected_code: Some("unsupported_version"),
        payload: "{\"schema_version\":\"0.1\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        name: "reject_unsupported_version_0_3",
        expect_accept: false,
        expected_code: Some("unsupported_version"),
        payload: "{\"schema_version\":\"0.3\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        name: "reject_unsupported_version_9_9",
        expect_accept: false,
        expected_code: Some("unsupported_version"),
        payload: "{\"schema_version\":\"9.9\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        name: "reject_unsupported_version_empty",
        expect_accept: false,
        expected_code: Some("unsupported_version"),
        payload: "{\"schema_version\":\"\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        name: "reject_legacy_source_object",
        expect_accept: false,
        expected_code: Some("schema_violation"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-imported-02\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-02\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"chk-fixture\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.2\",\"original_signature_check\":\"unverifiable\"},\"legacy_source\":{\"contract_version\":\"0.1\"}}",
    },
    FixtureCase {
        name: "reject_legacy_record_id_prefix",
        expect_accept: false,
        expected_code: Some("schema_violation"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
];

fn fixture_by_name(name: &str) -> Result<&'static FixtureCase, Box<dyn std::error::Error>> {
    FIXTURES
        .iter()
        .find(|f| f.name == name)
        .ok_or_else(|| format!("missing fixture `{name}`").into())
}

#[test]
fn canonical_evidence_fixtures_match_contract() -> Result<(), Box<dyn std::error::Error>> {
    for fx in FIXTURES {
        let res = validate_evidence_schema_bytes(fx.payload.as_bytes());
        if fx.expect_accept {
            let verified = res?;
            assert_eq!(verified.schema_version(), "0.2", "fixture {}", fx.name);
            assert_eq!(
                verified.signature_verification(),
                SignatureVerificationState::UnverifiedSchemaOnly,
                "fixture {}",
                fx.name
            );
            let expected_tenant = match verified.record() {
                JsonValue::Object(obj) => match obj.get("tenant_id") {
                    Some(JsonValue::String(s)) => s.as_str(),
                    _ => return Err(format!("fixture {} missing string tenant_id", fx.name).into()),
                },
                _ => return Err(format!("fixture {} record not object", fx.name).into()),
            };
            assert_eq!(verified.tenant_id(), expected_tenant, "fixture {}", fx.name);
            assert!(!verified.tenant_id().is_empty(), "fixture {}", fx.name);
            // Round-trip canonicalization preserves unknown optional fields byte-for-byte.
            let orig_canonical = mcj1::canonicalize(fx.payload)?;
            let roundtrip = verified.record().to_canonical_string()?;
            assert_eq!(
                roundtrip, orig_canonical,
                "fixture {} lost fields on round trip",
                fx.name
            );
            assert_eq!(
                verified
                    .into_unauthenticated_record()
                    .to_canonical_string()?,
                orig_canonical
            );
        } else {
            let err = match res {
                Ok(v) => {
                    return Err(format!("fixture {} unexpectedly accepted: {v:?}", fx.name).into());
                }
                Err(err) => err,
            };
            if let Some(expected_code) = fx.expected_code {
                assert_eq!(err.code(), expected_code, "fixture {}", fx.name);
            }
        }
    }
    Ok(())
}

#[test]
fn ocsf_1_10_0_projections_and_native_only_manifests() -> Result<(), Box<dyn std::error::Error>> {
    let cases: &[(&str, EvidenceProfile, Option<u16>)] = &[
        (
            "native_compliance_assessment",
            EvidenceProfile::ComplianceAssessment,
            Some(2003),
        ),
        (
            "native_inventory_observation",
            EvidenceProfile::InventoryObservation,
            Some(5001),
        ),
        (
            "native_vulnerability_finding",
            EvidenceProfile::VulnerabilityFinding,
            Some(2002),
        ),
        (
            "native_execution_receipt",
            EvidenceProfile::ExecutionReceipt,
            None,
        ),
        (
            "native_attestation_appraisal",
            EvidenceProfile::AttestationAppraisal,
            None,
        ),
    ];
    for &(name, expected_profile, expected_uid) in cases {
        let fx = fixture_by_name(name)?;
        let verified = validate_evidence_schema_bytes(fx.payload.as_bytes())?;
        assert_eq!(verified.profile(), expected_profile);
        assert_eq!(verified.profile().ocsf_class_uid(), expected_uid);
        let proj = project_to_ocsf(&verified);
        assert_eq!(proj.ocsf_version, OCSF_SCHEMA_VERSION);
        assert_eq!(verified.ocsf_class_uid(), expected_uid);
        assert_eq!(proj.manifest.class_uid, expected_uid);
        assert_eq!(proj.event.is_some(), expected_uid.is_some());
        if expected_uid.is_none() {
            assert!(proj.manifest.native_only_reason.is_some());
            assert!(proj.manifest.projected_fields.is_empty());
        } else {
            assert!(proj.manifest.native_only_reason.is_none());
            assert!(!proj.manifest.unprojected_native_fields.is_empty());
        }
    }
    assert_eq!(AuthorityOrigin::Native.as_str(), "native");
    assert_eq!(AuthorityOrigin::Imported.as_str(), "imported");
    assert_eq!(AuthoritySource::Server.as_str(), "server");
    assert_eq!(AuthoritySource::SelfMode.as_str(), "self");
    assert_eq!(
        SignatureVerificationState::UnverifiedSchemaOnly.as_str(),
        "unverified_schema_only"
    );
    assert_eq!(
        SignatureVerificationState::Authenticated.as_str(),
        "authenticated"
    );
    Ok(())
}

#[test]
fn evidence_error_codes_display_and_status_mapping_cover_all_variants()
-> Result<(), Box<dyn std::error::Error>> {
    let json_err = match mcj1::parse("{") {
        Err(e) => e,
        Ok(_) => return Err("expected JSON parse failure".into()),
    };
    let errors = [
        (EvidenceError::InvalidUtf8, "invalid_utf8"),
        (EvidenceError::InvalidJson(json_err), "invalid_json"),
        (EvidenceError::NotAnObject, "not_an_object"),
        (
            EvidenceError::UnsupportedVersion {
                found: Some("0.3".to_owned()),
            },
            "unsupported_version",
        ),
        (
            EvidenceError::UnsupportedVersion { found: None },
            "unsupported_version",
        ),
        (
            EvidenceError::SchemaViolation {
                field: "f",
                detail: "d",
            },
            "schema_violation",
        ),
        (
            EvidenceError::UnknownCriticalExtension {
                extension: "ext".to_owned(),
            },
            "unknown_critical_extension",
        ),
        (EvidenceError::ImportRefRequired, "import_ref_required"),
        (
            EvidenceError::ImportProvenanceRequired,
            "import_provenance_required",
        ),
        (
            EvidenceError::StatusIdMismatch {
                status: "pass".to_owned(),
                status_id: 3,
            },
            "status_id_mismatch",
        ),
        (
            EvidenceError::ExecutionOutcomeMismatch {
                status: "pass".to_owned(),
                outcome: "failed".to_owned(),
            },
            "execution_outcome_mismatch",
        ),
        (
            EvidenceError::ImportedExecutionAuthorityForbidden,
            "imported_execution_authority_forbidden",
        ),
        (
            EvidenceError::OriginalSignatureFailed,
            "original_signature_failed",
        ),
        (
            EvidenceError::SignatureVerificationFailed {
                context: SignatureContext::OuterRecord,
            },
            "signature_verification_failed",
        ),
    ];
    assert_eq!(SignatureContext::OuterRecord.as_str(), "outer_record");
    for (err, expected_code) in errors {
        assert_eq!(err.code(), expected_code);
        assert!(!format!("{err}").is_empty());
    }

    // Dynamic strings in EvidenceError Display are escaped and bounded.
    let hostile = format!("evil\x1b[31m\n{}", "z".repeat(200));
    for err in [
        EvidenceError::UnsupportedVersion {
            found: Some(hostile.clone()),
        },
        EvidenceError::UnknownCriticalExtension {
            extension: hostile.clone(),
        },
        EvidenceError::StatusIdMismatch {
            status: hostile.clone(),
            status_id: 3,
        },
        EvidenceError::ExecutionOutcomeMismatch {
            status: hostile.clone(),
            outcome: hostile,
        },
    ] {
        let rendered = format!("{err}");
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\n'));
        assert!(rendered.contains("[truncated]"));
    }

    assert_eq!(status_from_status_id(0), Some("unknown"));
    assert_eq!(status_from_status_id(1), Some("pass"));
    assert_eq!(status_from_status_id(2), Some("warning"));
    assert_eq!(status_from_status_id(3), Some("fail"));
    assert_eq!(status_from_status_id(99), Some("other"));
    assert_eq!(status_from_status_id(42), None);
    Ok(())
}

#[test]
fn dispatch_execution_boundary_and_imported_rules_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        validate_evidence_schema_bytes(b"\xff\xfe"),
        Err(EvidenceError::InvalidUtf8)
    );
    assert_eq!(
        validate_evidence_schema_bytes(b"[1,2,3]"),
        Err(EvidenceError::NotAnObject)
    );
    assert_eq!(
        validate_evidence_schema_bytes(b"{\"schema_version\":2}"),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );
    assert_eq!(
        validate_evidence_schema_bytes(b"{\"tenant_id\":\"t\"}"),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );

    assert_eq!(
        reject_execution_authority_from_evidence(b"\xff\xfe"),
        Err(EvidenceError::InvalidUtf8)
    );
    assert!(matches!(
        reject_execution_authority_from_evidence(b"{not-json"),
        Err(EvidenceError::InvalidJson(_))
    ));
    assert_eq!(
        reject_execution_authority_from_evidence(b"[]"),
        Err(EvidenceError::NotAnObject)
    );
    assert_eq!(
        reject_execution_authority_from_evidence(
            b"{\"schema_version\":\"0.2\",\"authority\":{\"origin\":\"imported\"}}"
        ),
        Err(EvidenceError::ImportedExecutionAuthorityForbidden)
    );
    assert!(matches!(
        reject_execution_authority_from_evidence(
            b"{\"schema_version\":\"0.2\",\"authority\":{\"origin\":\"native\"}}"
        ),
        Err(EvidenceError::SchemaViolation {
            field: "record_id",
            ..
        })
    ));

    // All five valid native 0.2 records pass the negative exclusion guard.
    for name in [
        "native_compliance_assessment",
        "native_inventory_observation",
        "native_vulnerability_finding",
        "native_execution_receipt",
        "native_attestation_appraisal",
    ] {
        let fx = fixture_by_name(name)?;
        assert_eq!(
            reject_execution_authority_from_evidence(fx.payload.as_bytes()),
            Ok(()),
            "valid native 0.2 fixture {name} should pass negative exclusion guard"
        );
    }

    // Valid imported 0.2 record is rejected at the execution boundary.
    let imported = fixture_by_name("imported_canonical_compliance_assessment")?;
    assert_eq!(
        reject_execution_authority_from_evidence(imported.payload.as_bytes()),
        Err(EvidenceError::ImportedExecutionAuthorityForbidden)
    );

    // Unsupported or missing schema versions fail closed at execution boundary.
    assert_eq!(
        reject_execution_authority_from_evidence(b"{\"authority\":{\"origin\":\"native\"}}"),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );
    assert_eq!(
        reject_execution_authority_from_evidence(
            b"{\"schema_version\":\"0.3\",\"authority\":{\"origin\":\"native\"}}"
        ),
        Err(EvidenceError::UnsupportedVersion {
            found: Some("0.3".to_owned()),
        })
    );
    assert_eq!(
        reject_execution_authority_from_evidence(
            b"{\"schema_version\":2,\"authority\":{\"origin\":\"native\"}}"
        ),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );
    assert_eq!(
        reject_execution_authority_from_evidence(
            fixture_by_name("reject_unversioned_payload")?
                .payload
                .as_bytes()
        ),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );

    // Imported 0.2 field mutations return exact errors.
    let parsed_imported = mcj1::parse(imported.payload)?;
    let mutate_imported = |mutator: fn(&mut BTreeMap<String, JsonValue>)| {
        let mut cloned = parsed_imported.clone();
        if let JsonValue::Object(ref mut m) = cloned {
            mutator(m);
        }
        let s = match cloned.to_canonical_string() {
            Ok(s) => s,
            Err(_) => return Err(EvidenceError::NotAnObject),
        };
        validate_evidence_schema_bytes(s.as_bytes()).map(|_| ())
    };

    assert_eq!(
        mutate_imported(|m| {
            if let Some(JsonValue::Object(a)) = m.get_mut("authority") {
                a.insert("import_ref".to_owned(), JsonValue::Null);
            }
        }),
        Err(EvidenceError::ImportRefRequired)
    );
    assert_eq!(
        mutate_imported(|m| {
            if let Some(JsonValue::Object(a)) = m.get_mut("authority") {
                a.insert("import_ref".to_owned(), JsonValue::String(String::new()));
            }
        }),
        Err(EvidenceError::ImportRefRequired)
    );
    assert_eq!(
        mutate_imported(|m| {
            m.remove("import_provenance");
        }),
        Err(EvidenceError::ImportProvenanceRequired)
    );
    assert_eq!(
        mutate_imported(|m| {
            if let Some(JsonValue::Object(p)) = m.get_mut("import_provenance") {
                p.insert(
                    "source_contract_version".to_owned(),
                    JsonValue::String("0.1".to_owned()),
                );
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "import_provenance.source_contract_version",
            detail: "must be \"0.2\"",
        })
    );
    assert_eq!(
        mutate_imported(|m| {
            if let Some(JsonValue::Object(p)) = m.get_mut("import_provenance") {
                p.insert(
                    "original_signature_check".to_owned(),
                    JsonValue::String("failed".to_owned()),
                );
            }
        }),
        Err(EvidenceError::OriginalSignatureFailed)
    );
    assert_eq!(
        mutate_imported(|m| {
            if let Some(JsonValue::Object(p)) = m.get_mut("import_provenance") {
                p.insert(
                    "original_signature_check".to_owned(),
                    JsonValue::String("verified".to_owned()),
                );
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "import_provenance.original_signature_check",
            detail: "cannot claim verified original signature without embedded original bytes",
        })
    );
    assert_eq!(
        mutate_imported(|m| {
            if let Some(JsonValue::Object(p)) = m.get_mut("import_provenance") {
                p.insert(
                    "original_signature_check".to_owned(),
                    JsonValue::String("maybe".to_owned()),
                );
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "import_provenance.original_signature_check",
            detail: "must be unverifiable or failed",
        })
    );

    // Native mutations covering authority, critical_extensions, status_id, mappings, execution outcome.
    let native_comp = fixture_by_name("native_compliance_assessment")?;
    let parsed_native = mcj1::parse(native_comp.payload)?;
    let mutate_native = |mutator: fn(&mut BTreeMap<String, JsonValue>)| {
        let mut cloned = parsed_native.clone();
        if let JsonValue::Object(ref mut m) = cloned {
            mutator(m);
        }
        let s = match cloned.to_canonical_string() {
            Ok(s) => s,
            Err(_) => return Err(EvidenceError::NotAnObject),
        };
        validate_evidence_schema_bytes(s.as_bytes()).map(|_| ())
    };

    assert_eq!(
        mutate_native(|m| {
            if let Some(JsonValue::Object(a)) = m.get_mut("authority") {
                a.insert("source".to_owned(), JsonValue::String("remote".to_owned()));
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "authority.source",
            detail: "must be \"server\" or \"self\"",
        })
    );
    assert_eq!(
        mutate_native(|m| {
            if let Some(JsonValue::Object(a)) = m.get_mut("authority") {
                a.insert("origin".to_owned(), JsonValue::String("unknown".to_owned()));
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "authority.origin",
            detail: "must be \"native\" or \"imported\"",
        })
    );
    assert_eq!(
        mutate_native(|m| {
            m.insert(
                "critical_extensions".to_owned(),
                JsonValue::Array(vec![JsonValue::Int(7)]),
            );
        }),
        Err(EvidenceError::SchemaViolation {
            field: "critical_extensions",
            detail: "each critical extension must be a string",
        })
    );
    assert_eq!(
        mutate_native(|m| {
            if let Some(JsonValue::Object(r)) = m.get_mut("result") {
                r.insert("status_id".to_owned(), JsonValue::String("1".to_owned()));
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "result.status_id",
            detail: "expected JSON integer",
        })
    );
    assert_eq!(
        mutate_native(|m| {
            if let Some(JsonValue::Object(r)) = m.get_mut("result") {
                r.insert("status_id".to_owned(), JsonValue::Int(77));
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "result.status_id",
            detail: "must be 0, 1, 2, 3, or 99",
        })
    );
    assert_eq!(
        mutate_native(|m| {
            m.insert("mappings".to_owned(), JsonValue::Int(1));
        }),
        Err(EvidenceError::SchemaViolation {
            field: "mappings",
            detail: "expected JSON array",
        })
    );
    assert_eq!(
        mutate_native(|m| {
            m.insert(
                "mappings".to_owned(),
                JsonValue::Array(vec![JsonValue::Int(1)]),
            );
        }),
        Err(EvidenceError::SchemaViolation {
            field: "mappings",
            detail: "each mapping entry must be a JSON object",
        })
    );

    let bad_receipt = format!(
        r#"{{"schema_version":"0.2","record_id":"r1","tenant_id":"t1","authority":{{"source":"server","executed_via":"server-connector","origin":"native"}},"critical_extensions":[],"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{TEST_DIG_1}"}},"subject":{{"kind":"asset","id":"a1"}},"profile":"execution-receipt","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"result":{{"status":"pass"}},"plan_digest":"{TEST_DIG_2}","step_id":"st1","recovery_class":"idempotent","outcome":"failed"}}"#
    );
    assert_eq!(
        validate_evidence_schema_bytes(bad_receipt.as_bytes()),
        Err(EvidenceError::ExecutionOutcomeMismatch {
            status: "pass".to_owned(),
            outcome: "failed".to_owned(),
        })
    );

    // Vulnerability alias non-string element rejected.
    let vuln = fixture_by_name("native_vulnerability_finding")?;
    let mut bad_vuln = mcj1::parse(vuln.payload)?;
    if let JsonValue::Object(ref mut m) = bad_vuln {
        m.insert(
            "vulnerability_aliases".to_owned(),
            JsonValue::Array(vec![JsonValue::Int(1)]),
        );
    }
    assert_eq!(
        validate_evidence_schema_bytes(bad_vuln.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "vulnerability_aliases",
            detail: "each vulnerability alias must be a string",
        })
    );

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedCall {
    context: SignatureContext,
    signing_payload: Vec<u8>,
    signature: SignatureEnvelope,
}

struct RecordingSignatureVerifier {
    accept_outer: bool,
    calls: Mutex<Vec<RecordedCall>>,
}

impl RecordingSignatureVerifier {
    fn new(accept_outer: bool) -> Self {
        Self {
            accept_outer,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn take_calls(&self) -> Vec<RecordedCall> {
        let mut guard = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    }
}

impl EvidenceSignatureVerifier for RecordingSignatureVerifier {
    fn verify_signature(
        &self,
        context: SignatureContext,
        signing_payload: &[u8],
        signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError> {
        let mut guard = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        guard.push(RecordedCall {
            context,
            signing_payload: signing_payload.to_vec(),
            signature: signature.clone(),
        });
        let ok = match context {
            SignatureContext::OuterRecord => self.accept_outer,
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(EvidenceError::SignatureVerificationFailed { context })
        }
    }
}

fn expected_v02_outer_signing_payload(
    raw_json: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut parsed = mcj1::parse(raw_json)?;
    if let JsonValue::Object(ref mut map) = parsed {
        let (alg, signer) = match map.get("signature") {
            Some(JsonValue::Object(sig)) => (
                sig.get("algorithm").cloned().ok_or("missing algorithm")?,
                sig.get("signer").cloned().ok_or("missing signer")?,
            ),
            _ => return Err("missing signature object".into()),
        };
        let mut bound_sig = BTreeMap::new();
        bound_sig.insert("algorithm".to_owned(), alg);
        bound_sig.insert("signer".to_owned(), signer);
        map.insert("signature".to_owned(), JsonValue::Object(bound_sig));
    }
    let canonical = parsed.to_canonical_string()?;
    let mut out = Vec::with_capacity(DOMAIN_EVIDENCE_OUTER_SIGNING_V1.len() + canonical.len());
    out.extend_from_slice(DOMAIN_EVIDENCE_OUTER_SIGNING_V1);
    out.extend_from_slice(canonical.as_bytes());
    Ok(out)
}

#[test]
fn authenticated_verification_checks_outer_signature_and_payload_binding()
-> Result<(), Box<dyn std::error::Error>> {
    let comp = fixture_by_name("native_compliance_assessment")?;
    let ext = fixture_by_name("native_unknown_optional_fields")?;
    let imported = fixture_by_name("imported_canonical_compliance_assessment")?;

    let ok_verifier = RecordingSignatureVerifier::new(true);
    let auth_native = verify_evidence_authenticated(comp.payload.as_bytes(), &ok_verifier)?;
    assert_eq!(
        auth_native.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );
    let calls = ok_verifier.take_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].context, SignatureContext::OuterRecord);
    assert!(
        calls[0]
            .signing_payload
            .starts_with(DOMAIN_EVIDENCE_OUTER_SIGNING_V1)
    );
    assert_eq!(
        calls[0].signing_payload,
        expected_v02_outer_signing_payload(comp.payload)?
    );
    assert_eq!(
        evidence_outer_signing_payload(&mcj1::parse(comp.payload)?)?,
        calls[0].signing_payload
    );
    assert_eq!(
        calls[0].signature,
        SignatureEnvelope {
            signer: "fixture-agent-01".to_owned(),
            algorithm: "fixture-alg".to_owned(),
            digest: "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                .to_owned(),
            value: None,
        }
    );

    // Mutating signature.signer or signature.algorithm changes the signed bytes.
    let mut tampered_signer = mcj1::parse(comp.payload)?;
    if let JsonValue::Object(ref mut m) = tampered_signer
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert(
            "signer".to_owned(),
            JsonValue::String("other-signer".to_owned()),
        );
    }
    let _ = verify_evidence_authenticated(
        tampered_signer.to_canonical_string()?.as_bytes(),
        &ok_verifier,
    )?;
    assert_ne!(
        ok_verifier.take_calls()[0].signing_payload,
        calls[0].signing_payload
    );

    let mut tampered_alg = mcj1::parse(comp.payload)?;
    if let JsonValue::Object(ref mut m) = tampered_alg
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert(
            "algorithm".to_owned(),
            JsonValue::String("other-alg".to_owned()),
        );
    }
    let _ = verify_evidence_authenticated(
        tampered_alg.to_canonical_string()?.as_bytes(),
        &ok_verifier,
    )?;
    assert_ne!(
        ok_verifier.take_calls()[0].signing_payload,
        calls[0].signing_payload
    );

    // Unknown optional fields remain covered under the outer signing payload.
    let _ = verify_evidence_authenticated(ext.payload.as_bytes(), &ok_verifier)?;
    let ext_calls = ok_verifier.take_calls();
    assert_eq!(ext_calls.len(), 1);
    assert_eq!(
        ext_calls[0].signing_payload,
        expected_v02_outer_signing_payload(ext.payload)?
    );
    let ext_payload_str = std::str::from_utf8(
        &ext_calls[0].signing_payload[DOMAIN_EVIDENCE_OUTER_SIGNING_V1.len()..],
    )?;
    assert!(ext_payload_str.contains("\"x_site_note\""));
    assert!(ext_payload_str.contains("\"x_rack\""));
    assert!(ext_payload_str.contains("\"signature\":{\"algorithm\":"));
    assert!(!ext_payload_str.contains("\"digest\""));

    // Imported 0.2 record verifies its outer signature once.
    let auth_imported = verify_evidence_authenticated(imported.payload.as_bytes(), &ok_verifier)?;
    assert_eq!(auth_imported.evidence().origin(), AuthorityOrigin::Imported);
    assert_eq!(
        auth_imported.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );
    let imp_calls = ok_verifier.take_calls();
    assert_eq!(imp_calls.len(), 1);
    assert_eq!(imp_calls[0].context, SignatureContext::OuterRecord);
    assert_eq!(
        imp_calls[0].signing_payload,
        expected_v02_outer_signing_payload(imported.payload)?
    );

    // Forged outer signature fails closed.
    let fail_verifier = RecordingSignatureVerifier::new(false);
    assert_eq!(
        verify_evidence_authenticated(comp.payload.as_bytes(), &fail_verifier),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );
    assert_eq!(fail_verifier.take_calls().len(), 1);

    // Error paths on evidence_outer_signing_payload.
    assert_eq!(
        evidence_outer_signing_payload(&JsonValue::Array(Vec::new())),
        Err(EvidenceError::NotAnObject)
    );
    assert_eq!(
        evidence_outer_signing_payload(&mcj1::parse(r#"{"tenant_id":"t1"}"#)?),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );
    assert_eq!(
        evidence_outer_signing_payload(&mcj1::parse(r#"{"schema_version":"0.3"}"#)?),
        Err(EvidenceError::UnsupportedVersion {
            found: Some("0.3".to_owned()),
        })
    );
    assert_eq!(
        evidence_outer_signing_payload(&mcj1::parse(r#"{"schema_version":2}"#)?),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );
    assert!(matches!(
        evidence_outer_signing_payload(&mcj1::parse(r#"{"schema_version":"0.2"}"#)?),
        Err(EvidenceError::SchemaViolation {
            field: "signature",
            ..
        })
    ));
    assert!(matches!(
        evidence_outer_signing_payload(&mcj1::parse(
            r#"{"schema_version":"0.2","signature":{"algorithm":"ml-dsa-65"}}"#
        )?),
        Err(EvidenceError::SchemaViolation {
            field: "signature.signer",
            ..
        })
    ));
    assert!(matches!(
        evidence_outer_signing_payload(&mcj1::parse(
            r#"{"schema_version":"0.2","signature":{"signer":"s1"}}"#
        )?),
        Err(EvidenceError::SchemaViolation {
            field: "signature.algorithm",
            ..
        })
    ));

    Ok(())
}

#[test]
fn strict_token_rfc3339_and_digest_validation_rejects_malformed_inputs()
-> Result<(), Box<dyn std::error::Error>> {
    let base_v02 = format!(
        r#"{{"schema_version":"0.2","record_id":"r1","tenant_id":"t1","authority":{{"source":"server","executed_via":"server-agent","origin":"native"}},"critical_extensions":[],"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{TEST_DIG_1}"}},"subject":{{"kind":"asset","id":"a1"}},"profile":"compliance-assessment","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"policy_revision_digest":"{TEST_DIG_2}","check":{{"check_id":"c1","pack_id":"pk","pack_version":"1.0"}},"mappings":[],"result":{{"status":"pass","status_id":1}}}}"#
    );
    let parsed_base = mcj1::parse(&base_v02)?;

    let check_mutation = |mutator: fn(&mut BTreeMap<String, JsonValue>),
                          expected_field: &str|
     -> Result<(), Box<dyn std::error::Error>> {
        let mut cloned = parsed_base.clone();
        if let JsonValue::Object(ref mut m) = cloned {
            mutator(m);
        }
        let encoded = cloned.to_canonical_string()?;
        let err = match validate_evidence_schema_bytes(encoded.as_bytes()) {
            Ok(other) => {
                return Err(
                    format!("expected failure on `{expected_field}`, got {other:?}").into(),
                );
            }
            Err(err) => err,
        };
        assert!(
            matches!(err, EvidenceError::SchemaViolation { field, .. } if field == expected_field),
            "expected SchemaViolation on `{expected_field}`, got {err:?}"
        );
        Ok(())
    };

    check_mutation(
        |m| {
            m.insert("record_id".to_owned(), JsonValue::String(String::new()));
        },
        "record_id",
    )?;
    check_mutation(
        |m| {
            m.insert("tenant_id".to_owned(), JsonValue::String("   ".to_owned()));
        },
        "tenant_id",
    )?;
    check_mutation(
        |m| {
            m.insert(
                "record_id".to_owned(),
                JsonValue::String("bad\x1b[31m".to_owned()),
            );
        },
        "record_id",
    )?;
    check_mutation(
        |m| {
            m.insert("record_id".to_owned(), JsonValue::String("a".repeat(300)));
        },
        "record_id",
    )?;
    check_mutation(
        |m| {
            if let Some(JsonValue::Object(obs)) = m.get_mut("observation") {
                obs.insert(
                    "collected_at".to_owned(),
                    JsonValue::String("not-a-timestamp".to_owned()),
                );
            }
        },
        "observation.collected_at",
    )?;
    check_mutation(
        |m| {
            if let Some(JsonValue::Object(obs)) = m.get_mut("observation") {
                obs.insert(
                    "collected_at".to_owned(),
                    JsonValue::String("2025-02-29T00:00:00Z".to_owned()),
                );
            }
        },
        "observation.collected_at",
    )?;
    check_mutation(
        |m| {
            if let Some(JsonValue::Object(obs)) = m.get_mut("observation") {
                obs.insert(
                    "collected_at".to_owned(),
                    JsonValue::String("2026-12-01t00:00:00Z".to_owned()),
                );
            }
        },
        "observation.collected_at",
    )?;

    for bad_dig in [
        "unprefixed-opaque-token",
        "md5:0123456789abcdef0123456789abcdef",
        "sha256:not-hex",
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "sha512:deadbeef",
        "sha3-512:0123456789abcdef",
    ] {
        let mut cloned = parsed_base.clone();
        if let JsonValue::Object(ref mut m) = cloned {
            m.insert(
                "policy_revision_digest".to_owned(),
                JsonValue::String(bad_dig.to_owned()),
            );
        }
        let encoded = cloned.to_canonical_string()?;
        assert!(matches!(
            validate_evidence_schema_bytes(encoded.as_bytes()),
            Err(EvidenceError::SchemaViolation {
                field: "policy_revision_digest",
                ..
            })
        ));
    }

    check_mutation(
        |m| {
            if let Some(JsonValue::Object(sig)) = m.get_mut("signature") {
                sig.insert(
                    "digest".to_owned(),
                    JsonValue::String("opaque-sig-digest".to_owned()),
                );
            }
        },
        "signature.digest",
    )?;

    for good_dig in [
        format!("sha512:{}", "a".repeat(128)),
        format!("sha3-512:{}", "f".repeat(128)),
    ] {
        let mut cloned = parsed_base.clone();
        if let JsonValue::Object(ref mut m) = cloned {
            m.insert(
                "policy_revision_digest".to_owned(),
                JsonValue::String(good_dig),
            );
        }
        let encoded = cloned.to_canonical_string()?;
        assert!(validate_evidence_schema_bytes(encoded.as_bytes()).is_ok());
    }

    Ok(())
}

#[test]
fn pq_inline_signature_value_closed_schema_and_trust_boundary_separation()
-> Result<(), Box<dyn std::error::Error>> {
    let mldsa65_raw = vec![0x5Au8; 3309];
    let mldsa87_raw = vec![0xA5u8; 4627];
    let mldsa65_b64 = encode_standard(&mldsa65_raw);
    let mldsa87_b64 = encode_standard(&mldsa87_raw);
    let mldsa65_dig = format!("sha256:{}", sha256(&mldsa65_raw).to_hex());
    let mldsa87_dig = format!("sha256:{}", sha256(&mldsa87_raw).to_hex());
    assert_eq!(mldsa65_b64.len(), 4412);
    assert_eq!(mldsa87_b64.len(), 6172);
    assert!(mldsa87_b64.len() <= MAX_SIGNATURE_VALUE_BYTES);

    let comp = fixture_by_name("native_compliance_assessment")?;
    let verifier = RecordingSignatureVerifier::new(true);

    for (alg, b64, dig) in [
        ("ml-dsa-65", &mldsa65_b64, &mldsa65_dig),
        ("ml-dsa-87", &mldsa87_b64, &mldsa87_dig),
    ] {
        let mut rec = mcj1::parse(comp.payload)?;
        if let JsonValue::Object(ref mut m) = rec
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert("algorithm".to_owned(), JsonValue::String(alg.to_owned()));
            sig.insert("digest".to_owned(), JsonValue::String(dig.clone()));
            sig.insert("value".to_owned(), JsonValue::String(b64.clone()));
        }
        let encoded = rec.to_canonical_string()?;
        let auth = verify_evidence_authenticated(encoded.as_bytes(), &verifier)?;
        let calls = verifier.take_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].signature.algorithm, alg);
        assert_eq!(calls[0].signature.digest, *dig);
        assert_eq!(calls[0].signature.value.as_deref(), Some(b64.as_str()));

        // AuthenticatedEvidence exposes full outer envelope separately and strips unbound
        // digest/value from authenticated_record().
        assert_eq!(auth.outer_signature().digest, *dig);
        assert_eq!(auth.outer_signature().value.as_deref(), Some(b64.as_str()));
        if let JsonValue::Object(map) = auth.authenticated_record() {
            let Some(JsonValue::Object(sig)) = map.get("signature") else {
                return Err("expected bound signature metadata on authenticated record".into());
            };
            assert_eq!(sig.len(), 2);
            assert_eq!(
                sig.get("signer"),
                Some(&JsonValue::String("fixture-agent-01".to_owned()))
            );
            assert_eq!(
                sig.get("algorithm"),
                Some(&JsonValue::String(alg.to_owned()))
            );
            assert!(!sig.contains_key("digest"));
            assert!(!sig.contains_key("value"));
        } else {
            return Err("expected JSON object for authenticated record".into());
        }
        let unauth = auth.into_unauthenticated_record();
        assert!(matches!(unauth, JsonValue::Object(_)));
    }

    // Unknown extra member in signature object is rejected.
    let mut rec_extra = mcj1::parse(comp.payload)?;
    if let JsonValue::Object(ref mut m) = rec_extra
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert(
            "x_unauthenticated_hint".to_owned(),
            JsonValue::String("spoofed".to_owned()),
        );
    }
    assert!(matches!(
        validate_evidence_schema_bytes(rec_extra.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "signature",
            ..
        })
    ));

    // Detached sha512 and sha3-512 digests without inline value remain accepted.
    let sha512_dig = format!("sha512:{}", "a".repeat(128));
    let sha3_512_dig = format!("sha3-512:{}", "b".repeat(128));
    for detached_dig in [&sha512_dig, &sha3_512_dig] {
        let mut rec = mcj1::parse(comp.payload)?;
        if let JsonValue::Object(ref mut m) = rec
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert("digest".to_owned(), JsonValue::String(detached_dig.clone()));
            sig.remove("value");
        }
        assert!(validate_evidence_schema_bytes(rec.to_canonical_string()?.as_bytes()).is_ok());
    }

    // Mismatched sha256 or non-sha256 digest paired with inline value is rejected.
    for bad_dig in [TEST_DIG_1, sha512_dig.as_str(), sha3_512_dig.as_str()] {
        let mut rec = mcj1::parse(comp.payload)?;
        if let JsonValue::Object(ref mut m) = rec
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert("digest".to_owned(), JsonValue::String(bad_dig.to_owned()));
            sig.insert("value".to_owned(), JsonValue::String(mldsa65_b64.clone()));
        }
        assert!(matches!(
            validate_evidence_schema_bytes(rec.to_canonical_string()?.as_bytes()),
            Err(EvidenceError::SchemaViolation {
                field: "signature.digest",
                ..
            })
        ));
    }

    // Empty, invalid Base64, oversize (>8192 bytes), and non-string signature.value rejected.
    let oversize_b64 = "A".repeat(MAX_SIGNATURE_VALUE_BYTES + 4);
    for bad_val in [
        JsonValue::String(String::new()),
        JsonValue::String("not*valid*base64".to_owned()),
        JsonValue::String(oversize_b64),
        JsonValue::Int(42),
    ] {
        let mut rec = mcj1::parse(comp.payload)?;
        if let JsonValue::Object(ref mut m) = rec
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert("value".to_owned(), bad_val);
        }
        assert!(matches!(
            validate_evidence_schema_bytes(rec.to_canonical_string()?.as_bytes()),
            Err(EvidenceError::SchemaViolation {
                field: "signature.value",
                ..
            })
        ));
    }

    Ok(())
}

#[test]
fn native_v02_rejects_import_provenance_and_non_null_import_ref()
-> Result<(), Box<dyn std::error::Error>> {
    let comp = fixture_by_name("native_compliance_assessment")?;

    for sig_check in ["unverifiable", "failed", "verified"] {
        let mut rec = mcj1::parse(comp.payload)?;
        let mut prov = BTreeMap::new();
        prov.insert(
            "imported_at".to_owned(),
            JsonValue::String("2026-12-01T01:00:00Z".to_owned()),
        );
        prov.insert(
            "importer".to_owned(),
            JsonValue::String("server-connector:evidence-import".to_owned()),
        );
        prov.insert(
            "source_contract_version".to_owned(),
            JsonValue::String("0.2".to_owned()),
        );
        prov.insert(
            "original_signature_check".to_owned(),
            JsonValue::String(sig_check.to_owned()),
        );
        if let JsonValue::Object(ref mut m) = rec {
            m.insert("import_provenance".to_owned(), JsonValue::Object(prov));
        }
        assert_eq!(
            validate_evidence_schema_bytes(rec.to_canonical_string()?.as_bytes()),
            Err(EvidenceError::SchemaViolation {
                field: "import_provenance",
                detail: "import_provenance is forbidden when authority.origin is native",
            })
        );
    }

    let mut rec_null_prov = mcj1::parse(comp.payload)?;
    if let JsonValue::Object(ref mut m) = rec_null_prov {
        m.insert("import_provenance".to_owned(), JsonValue::Null);
    }
    assert_eq!(
        validate_evidence_schema_bytes(rec_null_prov.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "import_provenance",
            detail: "import_provenance is forbidden when authority.origin is native",
        })
    );

    let mut rec_bad_ref = mcj1::parse(comp.payload)?;
    if let JsonValue::Object(ref mut m) = rec_bad_ref
        && let Some(JsonValue::Object(auth)) = m.get_mut("authority")
    {
        auth.insert(
            "import_ref".to_owned(),
            JsonValue::String("forged-import-ref".to_owned()),
        );
    }
    assert_eq!(
        validate_evidence_schema_bytes(rec_bad_ref.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "authority.import_ref",
            detail: "import_ref must be null or omitted when authority.origin is native",
        })
    );

    let mut rec_omitted_ref = mcj1::parse(comp.payload)?;
    if let JsonValue::Object(ref mut m) = rec_omitted_ref
        && let Some(JsonValue::Object(auth)) = m.get_mut("authority")
    {
        auth.remove("import_ref");
    }
    assert!(
        validate_evidence_schema_bytes(rec_omitted_ref.to_canonical_string()?.as_bytes()).is_ok()
    );

    Ok(())
}

/// Deterministic keyed SHA-256 test backend simulating asymmetric verification over
/// `(pinned.algorithm, pinned.public_key, signing_payload)`.
struct KeyedTestBackend {
    detached_signatures: BTreeMap<String, Vec<u8>>,
}

impl KeyedTestBackend {
    fn new() -> Self {
        Self {
            detached_signatures: BTreeMap::new(),
        }
    }

    fn sign(algorithm: &str, public_key: &[u8], signing_payload: &[u8]) -> Vec<u8> {
        let mut input =
            Vec::with_capacity(algorithm.len() + 1 + public_key.len() + 1 + signing_payload.len());
        input.extend_from_slice(algorithm.as_bytes());
        input.push(0x00);
        input.extend_from_slice(public_key);
        input.push(0x00);
        input.extend_from_slice(signing_payload);
        sha256(&input).as_bytes().to_vec()
    }

    fn insert_detached(&mut self, sig_bytes: Vec<u8>) -> String {
        let digest = format!("sha256:{}", sha256(&sig_bytes).to_hex());
        self.detached_signatures.insert(digest.clone(), sig_bytes);
        digest
    }
}

impl SignatureVerificationBackend for KeyedTestBackend {
    fn canonical_key_identity<'a>(
        &self,
        key: &'a PinnedSignerKey,
    ) -> Result<std::borrow::Cow<'a, [u8]>, SignaturePolicyError> {
        Ok(std::borrow::Cow::Borrowed(key.public_key()))
    }

    fn verify(
        &self,
        context: SignatureContext,
        signing_payload: &[u8],
        signature: &SignatureEnvelope,
        inline_signature_bytes: Option<&[u8]>,
        pinned: &PinnedSignerKey,
    ) -> Result<(), EvidenceError> {
        let provided = match inline_signature_bytes {
            Some(bytes) => bytes,
            None => self
                .detached_signatures
                .get(&signature.digest)
                .map(Vec::as_slice)
                .ok_or(EvidenceError::SignatureVerificationFailed { context })?,
        };
        let expected = Self::sign(pinned.algorithm(), pinned.public_key(), signing_payload);
        if provided == expected.as_slice() {
            Ok(())
        } else {
            Err(EvidenceError::SignatureVerificationFailed { context })
        }
    }
}

fn sign_outer_02_record(
    mut value: JsonValue,
    signer: &str,
    algorithm: &str,
    public_key: &[u8],
    inline: bool,
) -> Result<(JsonValue, Vec<u8>, String), Box<dyn std::error::Error>> {
    if let JsonValue::Object(ref mut obj) = value {
        let mut sig = BTreeMap::new();
        sig.insert("signer".to_owned(), JsonValue::String(signer.to_owned()));
        sig.insert(
            "algorithm".to_owned(),
            JsonValue::String(algorithm.to_owned()),
        );
        sig.insert(
            "digest".to_owned(),
            JsonValue::String(TEST_DIG_3.to_owned()),
        );
        obj.insert("signature".to_owned(), JsonValue::Object(sig));
    }
    let payload = evidence_outer_signing_payload(&value)?;
    let sig_bytes = KeyedTestBackend::sign(algorithm, public_key, &payload);
    let sig_digest = format!("sha256:{}", sha256(&sig_bytes).to_hex());
    if let JsonValue::Object(ref mut obj) = value
        && let Some(JsonValue::Object(sig)) = obj.get_mut("signature")
    {
        sig.insert("digest".to_owned(), JsonValue::String(sig_digest.clone()));
        if inline {
            sig.insert(
                "value".to_owned(),
                JsonValue::String(encode_standard(&sig_bytes)),
            );
        } else {
            sig.remove("value");
        }
    }
    Ok((value, sig_bytes, sig_digest))
}

#[test]
fn pinned_signature_policy_config_validation_and_error_display()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        PinnedSignerKey::new("", b"pk".to_vec()),
        Err(SignaturePolicyError::InvalidAlgorithm)
    );
    assert_eq!(
        PinnedSignerKey::new("bad alg", b"pk".to_vec()),
        Err(SignaturePolicyError::InvalidAlgorithm)
    );
    assert_eq!(
        PinnedSignerKey::new("ml-dsa-65", Vec::new()),
        Err(SignaturePolicyError::EmptyPublicKey)
    );
    let current_key = PinnedSignerKey::new("ml-dsa-65", b"current-key-02".to_vec())?;
    assert_eq!(current_key.algorithm(), "ml-dsa-65");
    assert_eq!(current_key.public_key(), b"current-key-02");

    let mut policy = PinnedSignaturePolicy::new(KeyedTestBackend::new());
    assert!(policy.lookup(SignatureContext::OuterRecord, "s1").is_none());

    assert_eq!(
        policy.register(SignatureContext::OuterRecord, "", current_key.clone()),
        Err(SignaturePolicyError::InvalidSigner)
    );
    assert_eq!(
        policy.register(
            SignatureContext::OuterRecord,
            "bad\nsigner",
            current_key.clone()
        ),
        Err(SignaturePolicyError::InvalidSigner)
    );

    policy.register(
        SignatureContext::OuterRecord,
        "current-signer",
        current_key.clone(),
    )?;
    assert_eq!(
        policy.lookup(SignatureContext::OuterRecord, "current-signer"),
        Some(&current_key)
    );
    assert_eq!(
        policy.register(
            SignatureContext::OuterRecord,
            "current-signer",
            PinnedSignerKey::new("ml-dsa-87", b"other-current-key".to_vec())?,
        ),
        Err(SignaturePolicyError::DuplicateBinding {
            context: SignatureContext::OuterRecord,
            signer: "current-signer".to_owned(),
        })
    );

    // Backend canonical_key_identity validation: empty or invalid canonical identities fail closed.
    struct StrictKeyBackend;
    impl SignatureVerificationBackend for StrictKeyBackend {
        fn canonical_key_identity<'a>(
            &self,
            key: &'a PinnedSignerKey,
        ) -> Result<std::borrow::Cow<'a, [u8]>, SignaturePolicyError> {
            match key.public_key() {
                [0x00, rest @ ..] => Ok(std::borrow::Cow::Borrowed(rest)),
                [0xFF, ..] => Err(SignaturePolicyError::InvalidPublicKey),
                _ => Ok(std::borrow::Cow::Borrowed(key.public_key())),
            }
        }

        fn verify(
            &self,
            context: SignatureContext,
            _signing_payload: &[u8],
            _signature: &SignatureEnvelope,
            _inline_signature_bytes: Option<&[u8]>,
            _pinned: &PinnedSignerKey,
        ) -> Result<(), EvidenceError> {
            Err(EvidenceError::SignatureVerificationFailed { context })
        }
    }

    let mut strict_policy = PinnedSignaturePolicy::new(StrictKeyBackend);
    assert_eq!(
        strict_policy.register(
            SignatureContext::OuterRecord,
            "empty-canonical",
            PinnedSignerKey::new("ml-dsa-65", vec![0x00])?,
        ),
        Err(SignaturePolicyError::EmptyPublicKey)
    );
    assert_eq!(
        strict_policy.register(
            SignatureContext::OuterRecord,
            "invalid-encoding",
            PinnedSignerKey::new("ml-dsa-65", vec![0xFF, 0x01])?,
        ),
        Err(SignaturePolicyError::InvalidPublicKey)
    );
    assert!(
        strict_policy
            .lookup(SignatureContext::OuterRecord, "invalid-encoding")
            .is_none()
    );

    // Display formatting on all SignaturePolicyError variants escapes hostile characters.
    let hostile = format!("\x1b[31m{}\n", "s".repeat(128));
    for err in [
        SignaturePolicyError::InvalidSigner,
        SignaturePolicyError::InvalidAlgorithm,
        SignaturePolicyError::EmptyPublicKey,
        SignaturePolicyError::InvalidPublicKey,
        SignaturePolicyError::DuplicateBinding {
            context: SignatureContext::OuterRecord,
            signer: hostile,
        },
    ] {
        let rendered = format!("{err}");
        assert!(!rendered.is_empty());
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\n'));
    }

    Ok(())
}

#[test]
fn pinned_signature_policy_verifies_inline_detached_and_rejects_tampering()
-> Result<(), Box<dyn std::error::Error>> {
    let comp = fixture_by_name("native_compliance_assessment")?;

    let signer_a_pk = b"pk-current-02-signer-a";
    let signer_b_pk = b"pk-current-02-signer-b";

    let (inline_val, _, _) = sign_outer_02_record(
        mcj1::parse(comp.payload)?,
        "signer-a",
        "ml-dsa-65",
        signer_a_pk,
        true,
    )?;
    let inline_bytes = inline_val.to_canonical_string()?;

    let (detached_val, detached_sig, _) = sign_outer_02_record(
        mcj1::parse(comp.payload)?,
        "signer-a",
        "ml-dsa-65",
        signer_a_pk,
        false,
    )?;
    let detached_bytes = detached_val.to_canonical_string()?;

    let mut backend = KeyedTestBackend::new();
    let _ = backend.insert_detached(detached_sig);

    let mut policy = PinnedSignaturePolicy::new(backend);
    policy.register(
        SignatureContext::OuterRecord,
        "signer-a",
        PinnedSignerKey::new("ml-dsa-65", signer_a_pk.to_vec())?,
    )?;
    policy.register(
        SignatureContext::OuterRecord,
        "signer-b",
        PinnedSignerKey::new("ml-dsa-65", signer_b_pk.to_vec())?,
    )?;

    // Valid inline and detached controls pass.
    let auth_inline = verify_evidence_authenticated(inline_bytes.as_bytes(), &policy)?;
    assert_eq!(
        auth_inline.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );
    let auth_detached = verify_evidence_authenticated(detached_bytes.as_bytes(), &policy)?;
    assert_eq!(
        auth_detached.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );

    // Relabelling signer or algorithm fails closed.
    for (field, replacement) in [
        ("signer", "signer-b"),
        ("signer", "unknown-signer"),
        ("algorithm", "ml-dsa-87"),
    ] {
        let mut mutated = inline_val.clone();
        if let JsonValue::Object(ref mut m) = mutated
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert(field.to_owned(), JsonValue::String(replacement.to_owned()));
        }
        assert_eq!(
            verify_evidence_authenticated(mutated.to_canonical_string()?.as_bytes(), &policy),
            Err(EvidenceError::SignatureVerificationFailed {
                context: SignatureContext::OuterRecord,
            })
        );
    }

    // Direct EvidenceSignatureVerifier negative checks: domain prefix, empty payload,
    // malformed digest, malformed Base64, digest mismatch, and missing detached signature.
    let mut tagged_payload = DOMAIN_EVIDENCE_OUTER_SIGNING_V1.to_vec();
    tagged_payload.extend_from_slice(b"{\"direct\":\"payload\"}");
    let valid_sig_bytes = KeyedTestBackend::sign("ml-dsa-65", signer_a_pk, &tagged_payload);
    let valid_digest = format!("sha256:{}", sha256(&valid_sig_bytes).to_hex());
    let valid_b64 = encode_standard(&valid_sig_bytes);

    assert!(
        policy
            .verify_signature(
                SignatureContext::OuterRecord,
                &tagged_payload,
                &SignatureEnvelope {
                    signer: "signer-a".to_owned(),
                    algorithm: "ml-dsa-65".to_owned(),
                    digest: valid_digest.clone(),
                    value: Some(valid_b64.clone()),
                },
            )
            .is_ok()
    );

    let untagged_sig = KeyedTestBackend::sign("ml-dsa-65", signer_a_pk, b"direct-payload");
    assert_eq!(
        policy.verify_signature(
            SignatureContext::OuterRecord,
            b"direct-payload",
            &SignatureEnvelope {
                signer: "signer-a".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: format!("sha256:{}", sha256(&untagged_sig).to_hex()),
                value: Some(encode_standard(&untagged_sig)),
            },
        ),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );

    let bare_prefix_sig =
        KeyedTestBackend::sign("ml-dsa-65", signer_a_pk, DOMAIN_EVIDENCE_OUTER_SIGNING_V1);
    assert_eq!(
        policy.verify_signature(
            SignatureContext::OuterRecord,
            DOMAIN_EVIDENCE_OUTER_SIGNING_V1,
            &SignatureEnvelope {
                signer: "signer-a".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: format!("sha256:{}", sha256(&bare_prefix_sig).to_hex()),
                value: Some(encode_standard(&bare_prefix_sig)),
            },
        ),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );

    for (payload, envelope) in [
        (
            b"".as_slice(),
            SignatureEnvelope {
                signer: "signer-a".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: valid_digest.clone(),
                value: Some(valid_b64.clone()),
            },
        ),
        (
            tagged_payload.as_slice(),
            SignatureEnvelope {
                signer: "signer-a".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: "not-a-digest".to_owned(),
                value: Some(valid_b64.clone()),
            },
        ),
        (
            tagged_payload.as_slice(),
            SignatureEnvelope {
                signer: "signer-a".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: valid_digest,
                value: Some("!!!not-base64!!!".to_owned()),
            },
        ),
        (
            tagged_payload.as_slice(),
            SignatureEnvelope {
                signer: "signer-a".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: TEST_DIG_1.to_owned(),
                value: Some(valid_b64),
            },
        ),
        (
            tagged_payload.as_slice(),
            SignatureEnvelope {
                signer: "signer-a".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: TEST_DIG_1.to_owned(),
                value: None,
            },
        ),
    ] {
        assert_eq!(
            policy.verify_signature(SignatureContext::OuterRecord, payload, &envelope),
            Err(EvidenceError::SignatureVerificationFailed {
                context: SignatureContext::OuterRecord,
            })
        );
    }

    Ok(())
}

#[test]
fn evidence_profile_as_str_and_parse_round_trip() {
    let cases = [
        (
            EvidenceProfile::ComplianceAssessment,
            "compliance-assessment",
        ),
        (
            EvidenceProfile::InventoryObservation,
            "inventory-observation",
        ),
        (
            EvidenceProfile::VulnerabilityFinding,
            "vulnerability-finding",
        ),
        (EvidenceProfile::ExecutionReceipt, "execution-receipt"),
        (
            EvidenceProfile::AttestationAppraisal,
            "attestation-appraisal",
        ),
    ];

    for (profile, wire) in cases {
        assert_eq!(profile.as_str(), wire);
        assert_eq!(EvidenceProfile::parse(wire), Some(profile));
    }
    assert_eq!(EvidenceProfile::parse(""), None);
    assert_eq!(EvidenceProfile::parse("unknown-profile"), None);
}

//! Comprehensive verification suite covering all 35 evidence compatibility fixtures,
//! lossless legacy 0.1 -> 0.2 adaptation, and pinned OCSF 1.10.0 projections.

use std::collections::BTreeMap;
use std::sync::Mutex;

use munio_contracts::mcj1::{self, JsonValue, Mcj1Error};
use munio_crypto::digest::sha256;
use munio_evidence::OCSF_SCHEMA_VERSION;
use munio_evidence::base64::encode_standard;
use munio_evidence::ocsf::project_to_ocsf;
use munio_evidence::verifier::{
    AuthorityOrigin, AuthoritySource, DOMAIN_EVIDENCE_OUTER_SIGNING_V1, DispatchBranch,
    EvidenceError, EvidenceProfile, EvidenceSignatureVerifier, LegacyImportContext,
    MAX_SIGNATURE_VALUE_BYTES, OriginalSignatureCheck, PinnedSignaturePolicy, PinnedSignerKey,
    SignatureContext, SignatureEnvelope, SignatureKeyNamespace, SignaturePolicyError,
    SignatureVerificationBackend, SignatureVerificationState, adapt_legacy_01_to_02,
    evidence_outer_signing_payload, legacy_signing_payload,
    reject_execution_authority_from_evidence, status_from_status_id,
    validate_evidence_schema_bytes, verify_evidence_authenticated,
};

const TEST_DIG_1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const TEST_DIG_2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const TEST_DIG_3: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const TEST_DIG_4: &str = "sha256:4444444444444444444444444444444444444444444444444444444444444444";

struct FixtureCase {
    id: &'static str,
    branch: &'static str,
    expect_accept: bool,
    violates: Option<&'static str>,
    payload: &'static str,
}

const FIXTURES: &[FixtureCase] = &[
    FixtureCase {
        id: "EF-01",
        branch: "0.1",
        expect_accept: true,
        violates: None,
        payload: "{\"tenant_id\":\"fixture\",\"asset\":{\"asset_id\":\"fixture\",\"aliases\":[]},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"ocsf_class_uid\":2003,\"status_id\":1},\"signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"}}",
    },
    FixtureCase {
        id: "EF-02",
        branch: "0.2",
        expect_accept: true,
        violates: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-fixture-01\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W119LCJwb2xpY3lfcmV2aXNpb25fZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJjaGVjayI6eyJjaGVja19pZCI6ImZpeHR1cmUiLCJwYWNrX2lkIjoiZml4dHVyZSIsInBhY2tfdmVyc2lvbiI6IjAuMSJ9LCJtYXBwaW5ncyI6W10sIm9ic2VydmF0aW9uIjp7Im1ldGhvZCI6ImFnZW50IiwiY29sbGVjdGVkX2F0IjoiMjAyNi0xMi0wMVQwMDowMDowMFoiLCJ2YWx1ZSI6ImZpeHR1cmUifSwicmVzdWx0Ijp7Im9jc2ZfY2xhc3NfdWlkIjoyMDAzLCJzdGF0dXNfaWQiOjF9LCJzaWduYXR1cmUiOnsic2lnbmVyIjoiZml4dHVyZSIsImFsZ29yaXRobSI6ImZpeHR1cmUiLCJkaWdlc3QiOiJzaGEyNTY6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiJ9fQ==\",\"original_sha256\":\"385cd558b839ef6f74b2e27332e5c414197bd9af3c01f540d8216aa412260766\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[]}}",
    },
    FixtureCase {
        id: "EF-03",
        branch: "0.1",
        expect_accept: true,
        violates: None,
        payload: "{\"tenant_id\":\"fixture\",\"asset\":{\"asset_id\":\"fixture\",\"aliases\":[{\"namespace\":\"hostname\",\"value\":\"ward-3-ws-07\"}]},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"ocsf_class_uid\":2003,\"status_id\":1},\"signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"x_site_note\":\"unknown optional 0.1 field kept in the original bytes\"}",
    },
    FixtureCase {
        id: "EF-04",
        branch: "0.2",
        expect_accept: true,
        violates: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:35e8669a3410720ad71edf4f1e836da71cff70f9c02ed599cbb8c0d8e1380a9d\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-fixture-02\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\",\"legacy_aliases\":[{\"namespace\":\"hostname\",\"value\":\"ward-3-ws-07\"}]},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:05:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W3sibmFtZXNwYWNlIjoiaG9zdG5hbWUiLCJ2YWx1ZSI6IndhcmQtMy13cy0wNyJ9XX0sInBvbGljeV9yZXZpc2lvbl9kaWdlc3QiOiJzaGEyNTY6MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMSIsImNoZWNrIjp7ImNoZWNrX2lkIjoiZml4dHVyZSIsInBhY2tfaWQiOiJmaXh0dXJlIiwicGFja192ZXJzaW9uIjoiMC4xIn0sIm1hcHBpbmdzIjpbXSwib2JzZXJ2YXRpb24iOnsibWV0aG9kIjoiYWdlbnQiLCJjb2xsZWN0ZWRfYXQiOiIyMDI2LTEyLTAxVDAwOjAwOjAwWiIsInZhbHVlIjoiZml4dHVyZSJ9LCJyZXN1bHQiOnsib2NzZl9jbGFzc191aWQiOjIwMDMsInN0YXR1c19pZCI6MX0sInNpZ25hdHVyZSI6eyJzaWduZXIiOiJmaXh0dXJlIiwiYWxnb3JpdGhtIjoiZml4dHVyZSIsImRpZ2VzdCI6InNoYTI1NjoyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyIn0sInhfc2l0ZV9ub3RlIjoidW5rbm93biBvcHRpb25hbCAwLjEgZmllbGQga2VwdCBpbiB0aGUgb3JpZ2luYWwgYnl0ZXMifQ==\",\"original_sha256\":\"3c7ea75961d866cdc2abe32e7fdf1379037e02d0a437e81d716761d1362b646f\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[\"x_site_note\"]}}",
    },
    FixtureCase {
        id: "EF-05",
        branch: "0.2",
        expect_accept: true,
        violates: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-comp\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"policy_revision_digest\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"check\":{\"check_id\":\"chk-fixture\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[{\"framework\":\"fixture-framework\",\"framework_version\":\"1\",\"control_id\":\"C-1\",\"mapping_version\":\"1\",\"indicative\":true}],\"result\":{\"status\":\"fail\",\"status_id\":3}}",
    },
    FixtureCase {
        id: "EF-06",
        branch: "0.2",
        expect_accept: true,
        violates: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        id: "EF-07",
        branch: "0.2",
        expect_accept: true,
        violates: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-vul\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"vulnerability-finding\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"vulnerability_aliases\":[\"CVE-0000-0000\"],\"advisory_source\":{\"format\":\"csaf\",\"document_id\":\"fixture-advisory\",\"revision\":\"1\"},\"result\":{\"status\":\"affected\"}}",
    },
    FixtureCase {
        id: "EF-08",
        branch: "0.2",
        expect_accept: true,
        violates: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-exe\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"execution-receipt\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"plan_digest\":\"sha256:7777777777777777777777777777777777777777777777777777777777777777\",\"step_id\":\"op-alpha\",\"lease_id\":\"lease-fixture\",\"campaign_epoch\":7,\"recovery_class\":\"tested_reversal\",\"outcome\":\"succeeded\",\"result\":{\"status\":\"succeeded\"}}",
    },
    FixtureCase {
        id: "EF-09",
        branch: "0.2",
        expect_accept: true,
        violates: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-att\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"attestation-appraisal\",\"observation\":{\"method\":\"attestation\",\"collected_at\":\"2026-12-01T00:00:04Z\"},\"evidence_format\":\"fixture-eat\",\"verifier_policy\":\"policy-fixture\",\"appraised_at\":\"2026-12-01T00:00:05Z\",\"result\":{\"status\":\"pass\"}}",
    },
    FixtureCase {
        id: "EF-10",
        branch: "0.2",
        expect_accept: true,
        violates: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-unknown\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\",\"x_rack\":\"B-12\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"x_probe_build\":\"unknown optional nested field\"},\"policy_revision_digest\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"check\":{\"check_id\":\"chk-fixture\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[{\"framework\":\"fixture-framework\",\"framework_version\":\"1\",\"control_id\":\"C-1\",\"mapping_version\":\"1\",\"indicative\":true}],\"result\":{\"status\":\"fail\",\"status_id\":3},\"x_site_note\":\"unknown optional top-level field\"}",
    },
    FixtureCase {
        id: "EF-11",
        branch: "0.2",
        expect_accept: true,
        violates: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-multi\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"},\"policy_revision_digest\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"check\":{\"check_id\":\"chk\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[]}",
    },
    FixtureCase {
        id: "EF-12",
        branch: "0.1",
        expect_accept: false,
        violates: Some("EC-05"),
        payload: "{\"tenant_id\":\"fixture\",\"asset\":{\"asset_id\":\"fixture\",\"aliases\":[]},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"ocsf_class_uid\":2003,\"status_id\":1},\"signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\"}}",
    },
    FixtureCase {
        id: "EF-13",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-03"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"native\",\"import_ref\":null},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W119LCJwb2xpY3lfcmV2aXNpb25fZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJjaGVjayI6eyJjaGVja19pZCI6ImZpeHR1cmUiLCJwYWNrX2lkIjoiZml4dHVyZSIsInBhY2tfdmVyc2lvbiI6IjAuMSJ9LCJtYXBwaW5ncyI6W10sIm9ic2VydmF0aW9uIjp7Im1ldGhvZCI6ImFnZW50IiwiY29sbGVjdGVkX2F0IjoiMjAyNi0xMi0wMVQwMDowMDowMFoiLCJ2YWx1ZSI6ImZpeHR1cmUifSwicmVzdWx0Ijp7Im9jc2ZfY2xhc3NfdWlkIjoyMDAzLCJzdGF0dXNfaWQiOjF9LCJzaWduYXR1cmUiOnsic2lnbmVyIjoiZml4dHVyZSIsImFsZ29yaXRobSI6ImZpeHR1cmUiLCJkaWdlc3QiOiJzaGEyNTY6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiJ9fQ==\",\"original_sha256\":\"385cd558b839ef6f74b2e27332e5c414197bd9af3c01f540d8216aa412260766\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[]}}",
    },
    FixtureCase {
        id: "EF-14",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-02"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":null},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W119LCJwb2xpY3lfcmV2aXNpb25fZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJjaGVjayI6eyJjaGVja19pZCI6ImZpeHR1cmUiLCJwYWNrX2lkIjoiZml4dHVyZSIsInBhY2tfdmVyc2lvbiI6IjAuMSJ9LCJtYXBwaW5ncyI6W10sIm9ic2VydmF0aW9uIjp7Im1ldGhvZCI6ImFnZW50IiwiY29sbGVjdGVkX2F0IjoiMjAyNi0xMi0wMVQwMDowMDowMFoiLCJ2YWx1ZSI6ImZpeHR1cmUifSwicmVzdWx0Ijp7Im9jc2ZfY2xhc3NfdWlkIjoyMDAzLCJzdGF0dXNfaWQiOjF9LCJzaWduYXR1cmUiOnsic2lnbmVyIjoiZml4dHVyZSIsImFsZ29yaXRobSI6ImZpeHR1cmUiLCJkaWdlc3QiOiJzaGEyNTY6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiJ9fQ==\",\"original_sha256\":\"385cd558b839ef6f74b2e27332e5c414197bd9af3c01f540d8216aa412260766\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[]}}",
    },
    FixtureCase {
        id: "EF-15",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-05"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-fixture-01\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W119LCJwb2xpY3lfcmV2aXNpb25fZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJjaGVjayI6eyJjaGVja19pZCI6ImZpeHR1cmUiLCJwYWNrX2lkIjoiZml4dHVyZSIsInBhY2tfdmVyc2lvbiI6IjAuMSJ9LCJtYXBwaW5ncyI6W10sIm9ic2VydmF0aW9uIjp7Im1ldGhvZCI6ImFnZW50IiwiY29sbGVjdGVkX2F0IjoiMjAyNi0xMi0wMVQwMDowMDowMFoiLCJ2YWx1ZSI6ImZpeHR1cmUifSwicmVzdWx0Ijp7Im9jc2ZfY2xhc3NfdWlkIjoyMDAzLCJzdGF0dXNfaWQiOjF9LCJzaWduYXR1cmUiOnsic2lnbmVyIjoiZml4dHVyZSIsImFsZ29yaXRobSI6ImZpeHR1cmUiLCJkaWdlc3QiOiJzaGEyNTY6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiJ9fQ==\",\"original_sha256\":\"385cd558b839ef6f74b2e27332e5c414197bd9af3c01f540d8216aa412260766\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[],\"original_authority\":{\"source\":\"server\",\"origin\":\"native\"}}}",
    },
    FixtureCase {
        id: "EF-16",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-05"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-fixture-01\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-11-30T00:00:00Z\",\"value\":\"fixture\",\"clock_uncertainty_ms\":5},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W119LCJwb2xpY3lfcmV2aXNpb25fZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJjaGVjayI6eyJjaGVja19pZCI6ImZpeHR1cmUiLCJwYWNrX2lkIjoiZml4dHVyZSIsInBhY2tfdmVyc2lvbiI6IjAuMSJ9LCJtYXBwaW5ncyI6W10sIm9ic2VydmF0aW9uIjp7Im1ldGhvZCI6ImFnZW50IiwiY29sbGVjdGVkX2F0IjoiMjAyNi0xMi0wMVQwMDowMDowMFoiLCJ2YWx1ZSI6ImZpeHR1cmUifSwicmVzdWx0Ijp7Im9jc2ZfY2xhc3NfdWlkIjoyMDAzLCJzdGF0dXNfaWQiOjF9LCJzaWduYXR1cmUiOnsic2lnbmVyIjoiZml4dHVyZSIsImFsZ29yaXRobSI6ImZpeHR1cmUiLCJkaWdlc3QiOiJzaGEyNTY6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiJ9fQ==\",\"original_sha256\":\"385cd558b839ef6f74b2e27332e5c414197bd9af3c01f540d8216aa412260766\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[]}}",
    },
    FixtureCase {
        id: "EF-17",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-04"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-fixture-01\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W119LCJwb2xpY3lfcmV2aXNpb25fZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJjaGVjayI6eyJjaGVja19pZCI6ImZpeHR1cmUiLCJwYWNrX2lkIjoiZml4dHVyZSIsInBhY2tfdmVyc2lvbiI6IjAuMSJ9LCJtYXBwaW5ncyI6W10sIm9ic2VydmF0aW9uIjp7Im1ldGhvZCI6ImFnZW50IiwiY29sbGVjdGVkX2F0IjoiMjAyNi0xMi0wMVQwMDowMDowMFoiLCJ2YWx1ZSI6ImZpeHR1cmUifSwicmVzdWx0Ijp7Im9jc2ZfY2xhc3NfdWlkIjoyMDAzLCJzdGF0dXNfaWQiOjF9LCJzaWduYXR1cmUiOnsic2lnbmVyIjoiZml4dHVyZSIsImFsZ29yaXRobSI6ImZpeHR1cmUiLCJkaWdlc3QiOiJzaGEyNTY6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiJ9fQ==\",\"original_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[]}}",
    },
    FixtureCase {
        id: "EF-18",
        branch: "authorization",
        expect_accept: false,
        violates: Some("EC-07"),
        payload: "{\"operation_id\":\"imported-fixture\",\"plan_canonical_b64\":\"e30=\",\"plan_digest\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"payload_mode\":\"clear\",\"sealed_payloads\":[],\"authorization_subject\":null,\"delivery_signature\":{},\"tenant_authorizations\":[],\"lease\":{},\"required_capabilities\":[],\"authority\":{\"origin\":\"imported\"},\"legacy_source\":{\"contract_version\":\"0.1\"}}",
    },
    FixtureCase {
        id: "EF-19",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-08"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-fixture-01\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"failed\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W119LCJwb2xpY3lfcmV2aXNpb25fZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJjaGVjayI6eyJjaGVja19pZCI6ImZpeHR1cmUiLCJwYWNrX2lkIjoiZml4dHVyZSIsInBhY2tfdmVyc2lvbiI6IjAuMSJ9LCJtYXBwaW5ncyI6W10sIm9ic2VydmF0aW9uIjp7Im1ldGhvZCI6ImFnZW50IiwiY29sbGVjdGVkX2F0IjoiMjAyNi0xMi0wMVQwMDowMDowMFoiLCJ2YWx1ZSI6ImZpeHR1cmUifSwicmVzdWx0Ijp7Im9jc2ZfY2xhc3NfdWlkIjoyMDAzLCJzdGF0dXNfaWQiOjF9LCJzaWduYXR1cmUiOnsic2lnbmVyIjoiZml4dHVyZSIsImFsZ29yaXRobSI6ImZpeHR1cmUiLCJkaWdlc3QiOiJzaGEyNTY6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiJ9fQ==\",\"original_sha256\":\"385cd558b839ef6f74b2e27332e5c414197bd9af3c01f540d8216aa412260766\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[]}}",
    },
    FixtureCase {
        id: "EF-20",
        branch: "0.2",
        expect_accept: false,
        violates: Some("schema"),
        payload: "{\"tenant_id\":\"fixture\",\"asset\":{\"asset_id\":\"fixture\",\"aliases\":[]},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"ocsf_class_uid\":2003,\"status_id\":1},\"signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"schema_version\":\"0.2\"}",
    },
    FixtureCase {
        id: "EF-21",
        branch: "0.2",
        expect_accept: false,
        violates: Some("schema"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        id: "EF-22",
        branch: "0.2",
        expect_accept: false,
        violates: Some("schema"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"telemetry-sample\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        id: "EF-23",
        branch: "0.2",
        expect_accept: false,
        violates: Some("schema"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        id: "EF-24",
        branch: "0.2",
        expect_accept: false,
        violates: Some("schema"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-exe\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"execution-receipt\",\"plan_digest\":\"sha256:7777777777777777777777777777777777777777777777777777777777777777\",\"step_id\":\"op-alpha\",\"lease_id\":\"lease-fixture\",\"campaign_epoch\":7,\"recovery_class\":\"tested_reversal\",\"outcome\":\"succeeded\",\"result\":{\"status\":\"succeeded\"}}",
    },
    FixtureCase {
        id: "EF-25",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-06"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-comp\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"policy_revision_digest\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"check\":{\"check_id\":\"chk-fixture\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[{\"framework\":\"fixture-framework\",\"framework_version\":\"1\",\"control_id\":\"C-1\",\"mapping_version\":\"1\",\"indicative\":true}],\"result\":{\"status\":\"pass\",\"status_id\":3}}",
    },
    FixtureCase {
        id: "EF-26",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-01"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[\"munio.ext.unknown-critical\"],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        id: "EF-27",
        branch: "0.2",
        expect_accept: false,
        violates: Some("schema"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"rec-fixture-comp\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"policy_revision_digest\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"check\":{\"check_id\":\"chk-fixture\",\"pack_id\":\"fixture-pack\",\"pack_version\":\"0.2.0\"},\"mappings\":[{\"framework\":\"fixture-framework\",\"framework_version\":\"1\",\"control_id\":\"C-1\",\"mapping_version\":\"1\",\"indicative\":true}],\"result\":{\"status\":\"fail\"}}",
    },
    FixtureCase {
        id: "EF-28",
        branch: "none",
        expect_accept: false,
        violates: Some("unsupported_version"),
        payload: "{\"schema_version\":\"0.1\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        id: "EF-29",
        branch: "none",
        expect_accept: false,
        violates: Some("unsupported_version"),
        payload: "{\"schema_version\":\"0.3\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        id: "EF-30",
        branch: "none",
        expect_accept: false,
        violates: Some("unsupported_version"),
        payload: "{\"schema_version\":\"9.9\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        id: "EF-31",
        branch: "none",
        expect_accept: false,
        violates: Some("unsupported_version"),
        payload: "{\"schema_version\":\"\",\"record_id\":\"rec-fixture-inv\",\"tenant_id\":\"tenant-fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-agent\",\"origin\":\"native\",\"import_ref\":null,\"recovery_generation\":3},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-agent-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:4444444444444444444444444444444444444444444444444444444444444444\"},\"subject\":{\"kind\":\"asset\",\"id\":\"asset-fixture-01\"},\"profile\":\"inventory-observation\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\"},\"inventory_schema_version\":\"0.2\",\"snapshot_digest\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"result\":{\"status\":\"collected\"}}",
    },
    FixtureCase {
        id: "EF-32",
        branch: "0.2",
        expect_accept: true,
        violates: None,
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-fixture-01\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W119LCJwb2xpY3lfcmV2aXNpb25fZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJjaGVjayI6eyJjaGVja19pZCI6ImZpeHR1cmUiLCJwYWNrX2lkIjoiZml4dHVyZSIsInBhY2tfdmVyc2lvbiI6IjAuMSJ9LCJtYXBwaW5ncyI6W10sIm9ic2VydmF0aW9uIjp7Im1ldGhvZCI6ImFnZW50IiwiY29sbGVjdGVkX2F0IjoiMjAyNi0xMi0wMVQwMDowMDowMFoiLCJ2YWx1ZSI6ImZpeHR1cmUifSwicmVzdWx0Ijp7Im9jc2ZfY2xhc3NfdWlkIjoyMDAzLCJzdGF0dXNfaWQiOjF9LCJzaWduYXR1cmUiOnsic2lnbmVyIjoiZml4dHVyZSIsImFsZ29yaXRobSI6ImZpeHR1cmUiLCJkaWdlc3QiOiJzaGEyNTY6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiJ9fQ==\",\"original_sha256\":\"385cd558b839ef6f74b2e27332e5c414197bd9af3c01f540d8216aa412260766\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[],\"x_import_tool_version\":\"future-optional-v1\"}}",
    },
    FixtureCase {
        id: "EF-33",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-05"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-fixture-01\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W119LCJwb2xpY3lfcmV2aXNpb25fZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJjaGVjayI6eyJjaGVja19pZCI6ImZpeHR1cmUiLCJwYWNrX2lkIjoiZml4dHVyZSIsInBhY2tfdmVyc2lvbiI6IjAuMSJ9LCJtYXBwaW5ncyI6W10sIm9ic2VydmF0aW9uIjp7Im1ldGhvZCI6ImFnZW50IiwiY29sbGVjdGVkX2F0IjoiMjAyNi0xMi0wMVQwMDowMDowMFoiLCJ2YWx1ZSI6ImZpeHR1cmUifSwicmVzdWx0Ijp7Im9jc2ZfY2xhc3NfdWlkIjoyMDAzLCJzdGF0dXNfaWQiOjF9LCJzaWduYXR1cmUiOnsic2lnbmVyIjoiZml4dHVyZSIsImFsZ29yaXRobSI6ImZpeHR1cmUiLCJkaWdlc3QiOiJzaGEyNTY6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiJ9fQ==\",\"original_sha256\":\"385cd558b839ef6f74b2e27332e5c414197bd9af3c01f540d8216aa412260766\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[],\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-11-30T00:00:00Z\",\"value\":\"fabricated\"}}}",
    },
    FixtureCase {
        id: "EF-34",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-05"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:35e8669a3410720ad71edf4f1e836da71cff70f9c02ed599cbb8c0d8e1380a9d\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-fixture-02\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\",\"legacy_aliases\":[{\"namespace\":\"hostname\",\"value\":\"ward-3-ws-07\"}],\"aliases\":[{\"issuer\":\"fabricated\",\"realm\":\"fabricated\",\"namespace\":\"hostname\",\"value\":\"ward-3-ws-07\",\"uniqueness_scope\":\"tenant\",\"authority_class\":\"authoritative\"}]},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:05:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W3sibmFtZXNwYWNlIjoiaG9zdG5hbWUiLCJ2YWx1ZSI6IndhcmQtMy13cy0wNyJ9XX0sInBvbGljeV9yZXZpc2lvbl9kaWdlc3QiOiJzaGEyNTY6MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMSIsImNoZWNrIjp7ImNoZWNrX2lkIjoiZml4dHVyZSIsInBhY2tfaWQiOiJmaXh0dXJlIiwicGFja192ZXJzaW9uIjoiMC4xIn0sIm1hcHBpbmdzIjpbXSwib2JzZXJ2YXRpb24iOnsibWV0aG9kIjoiYWdlbnQiLCJjb2xsZWN0ZWRfYXQiOiIyMDI2LTEyLTAxVDAwOjAwOjAwWiIsInZhbHVlIjoiZml4dHVyZSJ9LCJyZXN1bHQiOnsib2NzZl9jbGFzc191aWQiOjIwMDMsInN0YXR1c19pZCI6MX0sInNpZ25hdHVyZSI6eyJzaWduZXIiOiJmaXh0dXJlIiwiYWxnb3JpdGhtIjoiZml4dHVyZSIsImRpZ2VzdCI6InNoYTI1NjoyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyIn0sInhfc2l0ZV9ub3RlIjoidW5rbm93biBvcHRpb25hbCAwLjEgZmllbGQga2VwdCBpbiB0aGUgb3JpZ2luYWwgYnl0ZXMifQ==\",\"original_sha256\":\"3c7ea75961d866cdc2abe32e7fdf1379037e02d0a437e81d716761d1362b646f\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[\"x_site_note\"]}}",
    },
    FixtureCase {
        id: "EF-35",
        branch: "0.2",
        expect_accept: false,
        violates: Some("EC-05"),
        payload: "{\"schema_version\":\"0.2\",\"record_id\":\"legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9\",\"tenant_id\":\"fixture\",\"authority\":{\"source\":\"server\",\"executed_via\":\"server-connector\",\"origin\":\"imported\",\"import_ref\":\"import-receipt-fixture-01\"},\"critical_extensions\":[],\"signature\":{\"signer\":\"fixture-importer-01\",\"algorithm\":\"fixture-alg\",\"digest\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"subject\":{\"kind\":\"asset\",\"id\":\"fixture\"},\"profile\":\"compliance-assessment\",\"observation\":{\"method\":\"agent\",\"collected_at\":\"2026-12-01T00:00:00Z\",\"value\":\"fixture\"},\"result\":{\"status\":\"pass\",\"status_id\":1},\"policy_revision_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"check\":{\"check_id\":\"fixture\",\"pack_id\":\"fixture\",\"pack_version\":\"0.1\"},\"mappings\":[],\"import_provenance\":{\"imported_at\":\"2026-12-01T01:00:00Z\",\"importer\":\"server-connector:evidence-import\",\"source_contract_version\":\"0.1\",\"original_signature_check\":\"verified\"},\"legacy_source\":{\"contract_version\":\"0.1\",\"original_bytes_b64\":\"eyJ0ZW5hbnRfaWQiOiJmaXh0dXJlIiwiYXNzZXQiOnsiYXNzZXRfaWQiOiJmaXh0dXJlIiwiYWxpYXNlcyI6W119LCJwb2xpY3lfcmV2aXNpb25fZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJjaGVjayI6eyJjaGVja19pZCI6ImZpeHR1cmUiLCJwYWNrX2lkIjoiZml4dHVyZSIsInBhY2tfdmVyc2lvbiI6IjAuMSJ9LCJtYXBwaW5ncyI6W10sIm9ic2VydmF0aW9uIjp7Im1ldGhvZCI6ImFnZW50IiwiY29sbGVjdGVkX2F0IjoiMjAyNi0xMi0wMVQwMDowMDowMFoiLCJ2YWx1ZSI6ImZpeHR1cmUifSwicmVzdWx0Ijp7Im9jc2ZfY2xhc3NfdWlkIjoyMDAzLCJzdGF0dXNfaWQiOjF9LCJzaWduYXR1cmUiOnsic2lnbmVyIjoiZml4dHVyZSIsImFsZ29yaXRobSI6ImZpeHR1cmUiLCJkaWdlc3QiOiJzaGEyNTY6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiJ9fQ==\",\"original_sha256\":\"385cd558b839ef6f74b2e27332e5c414197bd9af3c01f540d8216aa412260766\",\"original_signature\":{\"signer\":\"fixture\",\"algorithm\":\"fixture\",\"digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"},\"unmapped_fields\":[],\"critical_extensions\":[\"munio.ext.legacy-unknown-critical\"]}}",
    },
];

#[test]
fn all_35_evidence_compatibility_fixtures_match_contract() -> Result<(), Box<dyn std::error::Error>>
{
    assert_eq!(FIXTURES.len(), 35);
    for fx in FIXTURES {
        if fx.branch == "authorization" {
            let err = reject_execution_authority_from_evidence(fx.payload.as_bytes());
            assert_eq!(
                err,
                Err(EvidenceError::ImportedExecutionAuthorityForbidden),
                "fixture {} must fail execution authority boundary",
                fx.id
            );
            continue;
        }
        let res = validate_evidence_schema_bytes(fx.payload.as_bytes());
        if fx.expect_accept {
            assert!(
                res.is_ok(),
                "fixture {} unexpectedly failed: {res:?}",
                fx.id
            );
            let verified = res?;
            match fx.branch {
                "0.1" => {
                    assert_eq!(
                        verified.branch(),
                        DispatchBranch::Legacy01,
                        "fixture {}",
                        fx.id
                    );
                    assert_eq!(verified.schema_version(), "0.1", "fixture {}", fx.id);
                }
                "0.2" => {
                    assert_eq!(
                        verified.branch(),
                        DispatchBranch::Current02,
                        "fixture {}",
                        fx.id
                    );
                    assert_eq!(verified.schema_version(), "0.2", "fixture {}", fx.id);
                }
                other => {
                    return Err(format!("unexpected branch {other} for {}", fx.id).into());
                }
            }
            let expected_tenant = match verified.record() {
                munio_contracts::mcj1::JsonValue::Object(obj) => match obj.get("tenant_id") {
                    Some(munio_contracts::mcj1::JsonValue::String(s)) => s.as_str(),
                    _ => return Err(format!("fixture {} missing string tenant_id", fx.id).into()),
                },
                _ => return Err(format!("fixture {} record not object", fx.id).into()),
            };
            assert_eq!(verified.tenant_id(), expected_tenant, "fixture {}", fx.id);
            assert!(!verified.tenant_id().is_empty(), "fixture {}", fx.id);
            // Round-trip canonicalization preserves unknown optional fields byte-for-byte.
            let orig_canonical = mcj1::canonicalize(fx.payload)?;
            let roundtrip = verified.record().to_canonical_string()?;
            assert_eq!(
                roundtrip, orig_canonical,
                "fixture {} lost fields on round trip",
                fx.id
            );
            assert_eq!(
                verified
                    .into_unauthenticated_record()
                    .to_canonical_string()?,
                orig_canonical
            );
        } else {
            assert!(res.is_err(), "fixture {} must be rejected", fx.id);
            if let Err(err) = res
                && fx.violates == Some("unsupported_version")
            {
                assert_eq!(err.code(), "unsupported_version", "fixture {}", fx.id);
            }
        }
    }
    Ok(())
}

#[test]
fn legacy_01_adapter_produces_verified_02_record_with_exact_lossless_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let ef01 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-01")
        .ok_or("missing EF-01")?;
    let ef03 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-03")
        .ok_or("missing EF-03")?;
    let ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-receipt-01".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "importer-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };
    let ok_orig = RecordingSignatureVerifier::new(true, true, true);
    for fx in [ef01, ef03] {
        let adapted = adapt_legacy_01_to_02(fx.payload.as_bytes(), &ctx, Some(&ok_orig))?;
        let encoded = adapted.to_canonical_string()?;
        let verified = validate_evidence_schema_bytes(encoded.as_bytes())?;
        assert_eq!(verified.branch(), DispatchBranch::Current02);
        assert_eq!(verified.origin(), AuthorityOrigin::Imported);
        assert_eq!(verified.profile(), EvidenceProfile::ComplianceAssessment);
        assert_eq!(
            verified.signature_verification(),
            SignatureVerificationState::UnverifiedSchemaOnly
        );
    }
    Ok(())
}

#[test]
fn ocsf_1_10_0_projections_and_native_only_manifests() -> Result<(), Box<dyn std::error::Error>> {
    let cases: &[(&str, Option<u16>)] = &[
        ("EF-05", Some(2003)),
        ("EF-06", Some(5001)),
        ("EF-07", Some(2002)),
        ("EF-08", None),
        ("EF-09", None),
    ];
    for &(fid, expected_uid) in cases {
        let fx = FIXTURES
            .iter()
            .find(|f| f.id == fid)
            .ok_or_else(|| format!("missing fixture {fid}"))?;
        let verified = validate_evidence_schema_bytes(fx.payload.as_bytes())?;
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
            EvidenceError::LegacySourceRequiresImportedOrigin,
            "legacy_source_requires_imported_origin",
        ),
        (
            EvidenceError::LegacySourceProfileMismatch {
                profile: "inventory-observation",
            },
            "legacy_source_profile_mismatch",
        ),
        (
            EvidenceError::LegacyDigestMismatch {
                expected: "a".to_owned(),
                actual: "b".to_owned(),
            },
            "legacy_digest_mismatch",
        ),
        (
            EvidenceError::LegacyOriginalInvalid { detail: "bad" },
            "legacy_original_invalid",
        ),
        (
            EvidenceError::LegacyFieldMismatch { field: "tenant_id" },
            "legacy_field_mismatch",
        ),
        (
            EvidenceError::ReservedLegacySourceMember {
                member: "check".to_owned(),
            },
            "reserved_legacy_source_member",
        ),
        (
            EvidenceError::LegacyAuthorityForbidden,
            "legacy_authority_forbidden",
        ),
        (EvidenceError::LegacyAliasPromoted, "legacy_alias_promoted"),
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
        (
            EvidenceError::SignatureVerificationFailed {
                context: SignatureContext::LegacyOuterRecord,
            },
            "signature_verification_failed",
        ),
        (
            EvidenceError::SignatureVerificationFailed {
                context: SignatureContext::EmbeddedLegacyOriginal,
            },
            "signature_verification_failed",
        ),
    ];
    assert_eq!(SignatureContext::OuterRecord.as_str(), "outer_record");
    assert_eq!(
        SignatureContext::LegacyOuterRecord.as_str(),
        "legacy_outer_record"
    );
    assert_eq!(
        SignatureContext::EmbeddedLegacyOriginal.as_str(),
        "embedded_legacy_original"
    );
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
        EvidenceError::LegacyDigestMismatch {
            expected: hostile.clone(),
            actual: hostile.clone(),
        },
        EvidenceError::ReservedLegacySourceMember {
            member: hostile.clone(),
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
fn dispatch_execution_boundary_and_adapter_edge_cases_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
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
    assert_eq!(
        reject_execution_authority_from_evidence(
            b"{\"schema_version\":\"0.2\",\"authority\":{\"origin\":\"native\"},\"legacy_source\":{}}"
        ),
        Err(EvidenceError::ImportedExecutionAuthorityForbidden)
    );
    // Partial objects claiming authority.origin == "native" MUST now fail full schema validation.
    assert!(matches!(
        reject_execution_authority_from_evidence(
            b"{\"schema_version\":\"0.2\",\"authority\":{\"origin\":\"native\"}}"
        ),
        Err(EvidenceError::SchemaViolation {
            field: "record_id",
            ..
        })
    ));
    // Complete valid native 0.2 records pass the negative exclusion guard (not an authorization grant).
    for native_id in ["EF-05", "EF-06", "EF-07", "EF-08", "EF-09"] {
        let fx = FIXTURES
            .iter()
            .find(|f| f.id == native_id)
            .ok_or("missing native fixture")?;
        assert_eq!(
            reject_execution_authority_from_evidence(fx.payload.as_bytes()),
            Ok(()),
            "valid native 0.2 fixture {native_id} should pass negative exclusion guard"
        );
    }
    // Missing schema_version, unsupported versions, missing authority, bogus authority.origin,
    // malformed native records, native import_provenance, and reserved legacy-sha256: record_id
    // without legacy_source MUST fail closed; imported 0.2 and direct legacy 0.1 records MUST be
    // rejected as imported.
    assert_eq!(
        reject_execution_authority_from_evidence(b"{\"authority\":{\"origin\":\"native\"}}"),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );
    assert_eq!(
        reject_execution_authority_from_evidence(
            b"{\"schema_version\":\"0.3\",\"authority\":{\"origin\":\"native\"}}"
        ),
        Err(EvidenceError::UnsupportedVersion {
            found: Some("0.3".to_owned())
        })
    );
    assert_eq!(
        reject_execution_authority_from_evidence(
            b"{\"schema_version\":2,\"authority\":{\"origin\":\"native\"}}"
        ),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );
    assert!(matches!(
        reject_execution_authority_from_evidence(b"{\"schema_version\":\"0.2\"}"),
        Err(EvidenceError::SchemaViolation {
            field: "record_id",
            ..
        })
    ));

    let ef05 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-05")
        .ok_or("missing EF-05")?;
    let mutate_native_guard = |mutator: fn(&mut BTreeMap<String, JsonValue>)| {
        let mut parsed = mcj1::parse(ef05.payload)?;
        if let JsonValue::Object(ref mut m) = parsed {
            mutator(m);
        }
        let encoded = parsed.to_canonical_string()?;
        Ok::<Result<(), EvidenceError>, Mcj1Error>(reject_execution_authority_from_evidence(
            encoded.as_bytes(),
        ))
    };
    assert!(matches!(
        mutate_native_guard(|m| {
            m.remove("authority");
        })?,
        Err(EvidenceError::SchemaViolation {
            field: "authority",
            ..
        })
    ));
    assert!(matches!(
        mutate_native_guard(|m| {
            if let Some(JsonValue::Object(auth)) = m.get_mut("authority") {
                auth.insert("origin".to_owned(), JsonValue::String("forged".to_owned()));
            }
        })?,
        Err(EvidenceError::SchemaViolation {
            field: "authority.origin",
            ..
        })
    ));
    assert!(matches!(
        mutate_native_guard(|m| {
            m.remove("check");
        })?,
        Err(EvidenceError::SchemaViolation { field: "check", .. })
    ));
    assert!(matches!(
        mutate_native_guard(|m| {
            let mut prov = BTreeMap::new();
            prov.insert(
                "imported_at".to_owned(),
                JsonValue::String("2026-12-01T01:00:00Z".to_owned()),
            );
            prov.insert("importer".to_owned(), JsonValue::String("imp".to_owned()));
            prov.insert(
                "source_contract_version".to_owned(),
                JsonValue::String("0.1".to_owned()),
            );
            prov.insert(
                "original_signature_check".to_owned(),
                JsonValue::String("unverifiable".to_owned()),
            );
            m.insert("import_provenance".to_owned(), JsonValue::Object(prov));
        })?,
        Err(EvidenceError::SchemaViolation {
            field: "import_provenance",
            ..
        })
    ));
    assert!(matches!(
        mutate_native_guard(|m| {
            m.insert(
                "record_id".to_owned(),
                JsonValue::String(
                    "legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9"
                        .to_owned(),
                ),
            );
        })?,
        Err(EvidenceError::SchemaViolation {
            field: "record_id",
            ..
        })
    ));
    for imported_id in ["EF-01", "EF-02", "EF-03", "EF-04", "EF-18"] {
        let fx = FIXTURES
            .iter()
            .find(|f| f.id == imported_id)
            .ok_or("missing imported or legacy fixture")?;
        assert_eq!(
            reject_execution_authority_from_evidence(fx.payload.as_bytes()),
            Err(EvidenceError::ImportedExecutionAuthorityForbidden),
            "imported or legacy fixture {imported_id} must be rejected at execution boundary"
        );
    }

    let mut ctx = LegacyImportContext {
        authority_source: AuthoritySource::SelfMode,
        executed_via: "self-local".to_owned(),
        import_ref: String::new(),
        imported_at: "2026-12-01T00:00:00Z".to_owned(),
        importer: "imp".to_owned(),
        import_signer: "s".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };
    assert_eq!(
        adapt_legacy_01_to_02(b"{}", &ctx, None),
        Err(EvidenceError::ImportRefRequired)
    );
    ctx.import_ref = "ref-1".to_owned();
    assert_eq!(OriginalSignatureCheck::Failed.as_str(), "failed");
    assert_eq!(
        adapt_legacy_01_to_02(b"[]", &ctx, None),
        Err(EvidenceError::NotAnObject)
    );
    assert_eq!(
        adapt_legacy_01_to_02(b"{\"schema_version\":\"0.2\"}", &ctx, None),
        Err(EvidenceError::UnsupportedVersion {
            found: Some("0.2".to_owned()),
        })
    );

    let legacy_raw = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1","aliases":[{{"namespace":"hn","value":"n1"}}]}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk1","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s1","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    let adapted = adapt_legacy_01_to_02(legacy_raw.as_bytes(), &ctx, None)?;
    let encoded = adapted.to_canonical_string()?;
    assert!(validate_evidence_schema_bytes(encoded.as_bytes()).is_ok());

    let mut with_benign = adapted.clone();
    if let JsonValue::Object(ref mut m) = with_benign {
        if let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source") {
            ls.insert(
                "critical_extensions".to_owned(),
                JsonValue::Array(Vec::new()),
            );
        }
        if let Some(JsonValue::Object(subj)) = m.get_mut("subject") {
            let mut other_alias = BTreeMap::new();
            other_alias.insert("namespace".to_owned(), JsonValue::String("dns".to_owned()));
            other_alias.insert(
                "value".to_owned(),
                JsonValue::String("other.local".to_owned()),
            );
            subj.insert(
                "aliases".to_owned(),
                JsonValue::Array(vec![JsonValue::Object(other_alias)]),
            );
        }
    }
    let benign_str = with_benign.to_canonical_string()?;
    assert!(validate_evidence_schema_bytes(benign_str.as_bytes()).is_ok());

    let mutate_and_verify = |mutator: fn(&mut BTreeMap<String, JsonValue>)| {
        let mut cloned = adapted.clone();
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
        mutate_and_verify(|m| {
            m.insert(
                "tenant_id".to_owned(),
                JsonValue::String("tampered".to_owned()),
            );
        }),
        Err(EvidenceError::LegacyFieldMismatch { field: "tenant_id" })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(subj)) = m.get_mut("subject") {
                subj.insert("id".to_owned(), JsonValue::String("other".to_owned()));
            }
        }),
        Err(EvidenceError::LegacyFieldMismatch { field: "subject" })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            m.insert(
                "policy_revision_digest".to_owned(),
                JsonValue::String(TEST_DIG_4.to_owned()),
            );
        }),
        Err(EvidenceError::LegacyFieldMismatch {
            field: "policy_revision_digest",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(chk)) = m.get_mut("check") {
                chk.insert("check_id".to_owned(), JsonValue::String("other".to_owned()));
            }
        }),
        Err(EvidenceError::LegacyFieldMismatch { field: "check" })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            let mut entry = BTreeMap::new();
            entry.insert("framework".to_owned(), JsonValue::String("CIS".to_owned()));
            entry.insert(
                "framework_version".to_owned(),
                JsonValue::String("8.0".to_owned()),
            );
            entry.insert("control_id".to_owned(), JsonValue::String("1.1".to_owned()));
            entry.insert(
                "mapping_version".to_owned(),
                JsonValue::String("1.0".to_owned()),
            );
            m.insert(
                "mappings".to_owned(),
                JsonValue::Array(vec![JsonValue::Object(entry)]),
            );
        }),
        Err(EvidenceError::LegacyFieldMismatch { field: "mappings" })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(res)) = m.get_mut("result") {
                res.insert("status".to_owned(), JsonValue::String("fail".to_owned()));
                res.insert("status_id".to_owned(), JsonValue::Int(3));
            }
        }),
        Err(EvidenceError::LegacyFieldMismatch {
            field: "result.status_id",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source")
                && let Some(JsonValue::Object(os)) = ls.get_mut("original_signature")
            {
                os.insert(
                    "digest".to_owned(),
                    JsonValue::String(TEST_DIG_4.to_owned()),
                );
            }
        }),
        Err(EvidenceError::LegacyFieldMismatch {
            field: "legacy_source.original_signature",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source") {
                ls.insert(
                    "original_bytes_b64".to_owned(),
                    JsonValue::String("!!!not-base64!!!".to_owned()),
                );
            }
        }),
        Err(EvidenceError::LegacyOriginalInvalid {
            detail: "invalid base64 encoding",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source") {
                ls.insert(
                    "contract_version".to_owned(),
                    JsonValue::String("0.2".to_owned()),
                );
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "legacy_source.contract_version",
            detail: "must be \"0.1\"",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source") {
                ls.insert("critical_extensions".to_owned(), JsonValue::Int(1));
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "legacy_source.critical_extensions",
            detail: "expected JSON array",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source") {
                ls.insert(
                    "critical_extensions".to_owned(),
                    JsonValue::Array(vec![JsonValue::Int(1)]),
                );
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "legacy_source.critical_extensions",
            detail: "each critical extension must be a string",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source") {
                let bad_bytes = b"\xff\xfe";
                ls.insert(
                    "original_bytes_b64".to_owned(),
                    JsonValue::String(encode_standard(bad_bytes)),
                );
                ls.insert(
                    "original_sha256".to_owned(),
                    JsonValue::String(sha256(bad_bytes).to_hex()),
                );
            }
        }),
        Err(EvidenceError::LegacyOriginalInvalid {
            detail: "decoded original bytes are not valid UTF-8",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source") {
                let bad_bytes = b"{not-json";
                ls.insert(
                    "original_bytes_b64".to_owned(),
                    JsonValue::String(encode_standard(bad_bytes)),
                );
                ls.insert(
                    "original_sha256".to_owned(),
                    JsonValue::String(sha256(bad_bytes).to_hex()),
                );
            }
        }),
        Err(EvidenceError::LegacyOriginalInvalid {
            detail: "decoded original bytes are not valid JSON",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source") {
                let bad_bytes = b"[]";
                ls.insert(
                    "original_bytes_b64".to_owned(),
                    JsonValue::String(encode_standard(bad_bytes)),
                );
                ls.insert(
                    "original_sha256".to_owned(),
                    JsonValue::String(sha256(bad_bytes).to_hex()),
                );
            }
        }),
        Err(EvidenceError::LegacyOriginalInvalid {
            detail: "decoded original bytes root must be a JSON object",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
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
        mutate_and_verify(|m| {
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
        mutate_and_verify(|m| {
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
        mutate_and_verify(|m| {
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
        mutate_and_verify(|m| {
            m.remove("import_provenance");
        }),
        Err(EvidenceError::ImportProvenanceRequired)
    );
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(p)) = m.get_mut("import_provenance") {
                p.insert(
                    "original_signature_check".to_owned(),
                    JsonValue::String("maybe".to_owned()),
                );
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "import_provenance.original_signature_check",
            detail: "must be verified, unverifiable, or failed",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            m.insert("legacy_source".to_owned(), JsonValue::Int(1));
        }),
        Err(EvidenceError::SchemaViolation {
            field: "legacy_source",
            detail: "expected JSON object",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
            m.insert("mappings".to_owned(), JsonValue::Int(1));
        }),
        Err(EvidenceError::SchemaViolation {
            field: "mappings",
            detail: "expected JSON array",
        })
    );
    assert_eq!(
        mutate_and_verify(|m| {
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

    let bad_01_uid = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1","aliases":"bad"}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk1","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s1","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    assert_eq!(
        validate_evidence_schema_bytes(bad_01_uid.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "asset.aliases",
            detail: "expected JSON array",
        })
    );
    let bad_01_alias_item = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1","aliases":[1]}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk1","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s1","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    assert_eq!(
        validate_evidence_schema_bytes(bad_01_alias_item.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "asset.aliases",
            detail: "each alias must be a JSON object",
        })
    );
    let bad_01_class = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1"}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk1","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":9999,"status_id":1}},"signature":{{"signer":"s1","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    assert_eq!(
        validate_evidence_schema_bytes(bad_01_class.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "result.ocsf_class_uid",
            detail: "legacy 0.1 compliance record requires ocsf_class_uid == 2003",
        })
    );
    let bad_01_status = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1"}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk1","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":77}},"signature":{{"signer":"s1","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    assert_eq!(
        validate_evidence_schema_bytes(bad_01_status.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "result.status_id",
            detail: "must be 0, 1, 2, 3, or 99",
        })
    );
    let bad_01_int = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1"}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk1","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":"2003","status_id":1}},"signature":{{"signer":"s1","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    assert_eq!(
        validate_evidence_schema_bytes(bad_01_int.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "result.ocsf_class_uid",
            detail: "expected JSON integer",
        })
    );

    // Explicit assertions for profile OCSF UIDs, dispatch branch labels, exact error variants,
    // unmapped legacy fields, and adapter edge cases.
    assert_eq!(
        EvidenceProfile::ComplianceAssessment.ocsf_class_uid(),
        Some(2003)
    );
    assert_eq!(
        EvidenceProfile::InventoryObservation.ocsf_class_uid(),
        Some(5001)
    );
    assert_eq!(
        EvidenceProfile::VulnerabilityFinding.ocsf_class_uid(),
        Some(2002)
    );
    assert_eq!(EvidenceProfile::ExecutionReceipt.ocsf_class_uid(), None);
    assert_eq!(EvidenceProfile::AttestationAppraisal.ocsf_class_uid(), None);
    assert_eq!(DispatchBranch::Current02.as_str(), "0.2");
    assert_eq!(DispatchBranch::Legacy01.as_str(), "0.1");

    assert_eq!(
        validate_evidence_schema_bytes(b"{\"schema_version\":\"0.3\"}"),
        Err(EvidenceError::UnsupportedVersion {
            found: Some("0.3".to_owned()),
        })
    );
    assert_eq!(
        adapt_legacy_01_to_02(b"{\"tenant_id\":\"t1\"}", &ctx, None),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );
    let legacy_with_sv = format!(
        r#"{{"schema_version":"0.2","tenant_id":"t1","asset":{{"asset_id":"a1"}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk1","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s1","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    assert_eq!(
        adapt_legacy_01_to_02(legacy_with_sv.as_bytes(), &ctx, None),
        Err(EvidenceError::UnsupportedVersion {
            found: Some("0.2".to_owned()),
        })
    );
    // Adapted record with non-empty legacy aliases preserves subject.legacy_aliases.
    if let JsonValue::Object(ref map) = adapted
        && let Some(JsonValue::Object(subj)) = map.get("subject")
    {
        assert!(subj.contains_key("legacy_aliases"));
    }
    // Adapted record with empty legacy aliases omits subject.legacy_aliases.
    let legacy_no_aliases = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1","aliases":[]}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk1","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s1","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}},"x_extra":"keep"}}"#
    );
    let verified_extra = validate_evidence_schema_bytes(legacy_no_aliases.as_bytes())?;
    assert_eq!(
        verified_extra.unmapped_legacy_fields(),
        &["x_extra".to_owned()]
    );
    let adapted_no_aliases = adapt_legacy_01_to_02(legacy_no_aliases.as_bytes(), &ctx, None)?;
    if let JsonValue::Object(ref map) = adapted_no_aliases
        && let Some(JsonValue::Object(subj)) = map.get("subject")
    {
        assert!(!subj.contains_key("legacy_aliases"));
    }

    // Empty import_ref, failed original_signature_check, and inconsistent source_contract_version
    // return their exact error variants.
    assert_eq!(
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(a)) = m.get_mut("authority") {
                a.insert("import_ref".to_owned(), JsonValue::String(String::new()));
            }
        }),
        Err(EvidenceError::ImportRefRequired)
    );
    assert_eq!(
        mutate_and_verify(|m| {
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
        mutate_and_verify(|m| {
            if let Some(JsonValue::Object(p)) = m.get_mut("import_provenance") {
                p.insert(
                    "source_contract_version".to_owned(),
                    JsonValue::String("0.2".to_owned()),
                );
            }
        }),
        Err(EvidenceError::SchemaViolation {
            field: "import_provenance.source_contract_version",
            detail: "must be \"0.1\" when legacy_source is present",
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
    accept_legacy_outer: bool,
    accept_embedded_legacy: bool,
    calls: Mutex<Vec<RecordedCall>>,
}

impl RecordingSignatureVerifier {
    fn new(accept_outer: bool, accept_legacy_outer: bool, accept_embedded_legacy: bool) -> Self {
        Self {
            accept_outer,
            accept_legacy_outer,
            accept_embedded_legacy,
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
            SignatureContext::LegacyOuterRecord => self.accept_legacy_outer,
            SignatureContext::EmbeddedLegacyOriginal => self.accept_embedded_legacy,
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(EvidenceError::SignatureVerificationFailed { context })
        }
    }
}

fn expected_legacy_signing_payload(raw_json: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut parsed = mcj1::parse(raw_json)?;
    if let JsonValue::Object(ref mut map) = parsed {
        map.remove("signature");
    }
    Ok(parsed.to_canonical_string()?.into_bytes())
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
    let mut out = Vec::with_capacity(
        munio_evidence::verifier::DOMAIN_EVIDENCE_OUTER_SIGNING_V1.len() + canonical.len(),
    );
    out.extend_from_slice(munio_evidence::verifier::DOMAIN_EVIDENCE_OUTER_SIGNING_V1);
    out.extend_from_slice(canonical.as_bytes());
    Ok(out)
}

#[test]
fn authenticated_verification_checks_outer_and_embedded_legacy_signatures()
-> Result<(), Box<dyn std::error::Error>> {
    let ef01 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-01")
        .ok_or("missing EF-01")?;
    let ef02 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-02")
        .ok_or("missing EF-02")?;
    let ef03 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-03")
        .ok_or("missing EF-03")?;
    let ef04 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-04")
        .ok_or("missing EF-04")?;
    let ef05 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-05")
        .ok_or("missing EF-05")?;
    let ef10 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-10")
        .ok_or("missing EF-10")?;

    // 1. Native record (EF-05) and extension-bearing native record (EF-10): domain-separated v0.2
    //    outer signing payload binding `signature.signer` + `signature.algorithm` while preserving
    //    `x_site_note`, `x_rack`, `x_probe_build` and excluding `signature.digest` / `signature.value`.
    let ok_all = RecordingSignatureVerifier::new(true, true, true);
    let auth_native = verify_evidence_authenticated(ef05.payload.as_bytes(), &ok_all)?;
    assert_eq!(
        auth_native.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );
    assert_eq!(
        auth_native.evidence().signature_verification().as_str(),
        "authenticated"
    );
    assert_eq!(auth_native.original_signature_status(), None);
    let calls = ok_all.take_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].context, SignatureContext::OuterRecord);
    assert!(
        calls[0]
            .signing_payload
            .starts_with(munio_evidence::verifier::DOMAIN_EVIDENCE_OUTER_SIGNING_V1)
    );
    assert_eq!(
        calls[0].signing_payload,
        expected_v02_outer_signing_payload(ef05.payload)?
    );
    assert_eq!(
        evidence_outer_signing_payload(&mcj1::parse(ef05.payload)?)?,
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

    // Mutating `signature.signer` or `signature.algorithm` MUST change the signed bytes.
    let mut tampered_signer = mcj1::parse(ef05.payload)?;
    if let JsonValue::Object(ref mut m) = tampered_signer
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert(
            "signer".to_owned(),
            JsonValue::String("other-signer".to_owned()),
        );
    }
    let tampered_signer_str = tampered_signer.to_canonical_string()?;
    let _ = verify_evidence_authenticated(tampered_signer_str.as_bytes(), &ok_all)?;
    let tamper_signer_calls = ok_all.take_calls();
    assert_ne!(
        tamper_signer_calls[0].signing_payload,
        calls[0].signing_payload
    );

    let mut tampered_alg = mcj1::parse(ef05.payload)?;
    if let JsonValue::Object(ref mut m) = tampered_alg
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert(
            "algorithm".to_owned(),
            JsonValue::String("other-alg".to_owned()),
        );
    }
    let tampered_alg_str = tampered_alg.to_canonical_string()?;
    let _ = verify_evidence_authenticated(tampered_alg_str.as_bytes(), &ok_all)?;
    let tamper_alg_calls = ok_all.take_calls();
    assert_ne!(
        tamper_alg_calls[0].signing_payload,
        calls[0].signing_payload
    );

    let _ = verify_evidence_authenticated(ef10.payload.as_bytes(), &ok_all)?;
    let ext_calls = ok_all.take_calls();
    assert_eq!(ext_calls.len(), 1);
    assert_eq!(
        ext_calls[0].signing_payload,
        expected_v02_outer_signing_payload(ef10.payload)?
    );
    assert_eq!(
        evidence_outer_signing_payload(&mcj1::parse(ef10.payload)?)?,
        ext_calls[0].signing_payload
    );
    let ext_payload_str = std::str::from_utf8(
        &ext_calls[0].signing_payload
            [munio_evidence::verifier::DOMAIN_EVIDENCE_OUTER_SIGNING_V1.len()..],
    )?;
    assert!(ext_payload_str.contains("\"x_site_note\""));
    assert!(ext_payload_str.contains("\"x_rack\""));
    assert!(ext_payload_str.contains("\"signature\":{\"algorithm\":"));
    assert!(!ext_payload_str.contains("\"digest\""));

    // 2. Direct legacy 0.1 record (EF-03): single LegacyOuterRecord call covering `x_site_note`
    //    using historical untagged canonical MCJ-1 bytes.
    let auth_leg = verify_evidence_authenticated(ef03.payload.as_bytes(), &ok_all)?;
    assert_eq!(auth_leg.evidence().branch(), DispatchBranch::Legacy01);
    assert_eq!(auth_leg.original_signature_status(), None);
    let leg_calls = ok_all.take_calls();
    assert_eq!(leg_calls.len(), 1);
    assert_eq!(leg_calls[0].context, SignatureContext::LegacyOuterRecord);
    assert_eq!(
        leg_calls[0].signing_payload,
        expected_legacy_signing_payload(ef03.payload)?
    );
    assert!(std::str::from_utf8(&leg_calls[0].signing_payload)?.contains("\"x_site_note\""));

    // 2b. Policy separation: verifier allowing current 0.2 OuterRecord while rejecting direct
    //     legacy 0.1 LegacyOuterRecord accepts EF-05 and rejects EF-03 fail-closed.
    let v02_only_policy = RecordingSignatureVerifier::new(true, false, false);
    assert!(verify_evidence_authenticated(ef05.payload.as_bytes(), &v02_only_policy).is_ok());
    let v02_calls = v02_only_policy.take_calls();
    assert_eq!(v02_calls.len(), 1);
    assert_eq!(v02_calls[0].context, SignatureContext::OuterRecord);

    assert_eq!(
        verify_evidence_authenticated(ef03.payload.as_bytes(), &v02_only_policy),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::LegacyOuterRecord,
        })
    );
    let rejected_leg_calls = v02_only_policy.take_calls();
    assert_eq!(rejected_leg_calls.len(), 1);
    assert_eq!(
        rejected_leg_calls[0].context,
        SignatureContext::LegacyOuterRecord
    );

    // 3. Forged outer signature rejected fail-closed on first call (never invokes embedded check).
    let fail_outer = RecordingSignatureVerifier::new(false, true, true);
    assert_eq!(
        verify_evidence_authenticated(ef02.payload.as_bytes(), &fail_outer),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );
    let fail_outer_calls = fail_outer.take_calls();
    assert_eq!(fail_outer_calls.len(), 1);
    assert_eq!(fail_outer_calls[0].context, SignatureContext::OuterRecord);

    // 4. Imported record claiming original_signature_check == "verified" (EF-04): verifies BOTH
    //    outer record AND decoded embedded legacy 0.1 bytes in order, covering embedded `x_site_note`.
    let auth_imported = verify_evidence_authenticated(ef04.payload.as_bytes(), &ok_all)?;
    assert_eq!(
        auth_imported.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );
    assert_eq!(
        auth_imported.original_signature_status(),
        Some(OriginalSignatureCheck::Verified)
    );
    let imp_calls = ok_all.take_calls();
    assert_eq!(imp_calls.len(), 2);
    assert_eq!(imp_calls[0].context, SignatureContext::OuterRecord);
    assert_eq!(
        imp_calls[0].signing_payload,
        expected_v02_outer_signing_payload(ef04.payload)?
    );
    assert_eq!(
        imp_calls[0].signature,
        SignatureEnvelope {
            signer: "fixture-importer-01".to_owned(),
            algorithm: "fixture-alg".to_owned(),
            digest: "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                .to_owned(),
            value: None,
        }
    );
    assert_eq!(
        imp_calls[1].context,
        SignatureContext::EmbeddedLegacyOriginal
    );
    assert_eq!(
        imp_calls[1].signing_payload,
        expected_legacy_signing_payload(ef03.payload)?
    );
    assert_eq!(
        imp_calls[1].signature,
        SignatureEnvelope {
            signer: "fixture".to_owned(),
            algorithm: "fixture".to_owned(),
            digest: "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                .to_owned(),
            value: None,
        }
    );

    let fail_legacy = RecordingSignatureVerifier::new(true, true, false);
    assert_eq!(
        verify_evidence_authenticated(ef02.payload.as_bytes(), &fail_legacy),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::EmbeddedLegacyOriginal,
        })
    );
    let fail_leg_calls = fail_legacy.take_calls();
    assert_eq!(fail_leg_calls.len(), 2);
    assert_eq!(fail_leg_calls[0].context, SignatureContext::OuterRecord);
    assert_eq!(
        fail_leg_calls[1].context,
        SignatureContext::EmbeddedLegacyOriginal
    );

    // 5. Imported record with `original_verifier = None` records `"unverifiable"`, only invokes
    //    outer signature verification, and never silently promotes embedded verification.
    let ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-ref-unverifiable".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "importer-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };
    let adapted_unverifiable = adapt_legacy_01_to_02(ef01.payload.as_bytes(), &ctx, None)?;
    assert_eq!(
        legacy_signing_payload(&mcj1::parse(ef01.payload)?)?,
        expected_legacy_signing_payload(ef01.payload)?
    );
    let encoded_unverifiable = adapted_unverifiable.to_canonical_string()?;
    let auth_unverifiable =
        verify_evidence_authenticated(encoded_unverifiable.as_bytes(), &fail_legacy)?;
    assert_eq!(
        auth_unverifiable.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );
    assert_eq!(
        auth_unverifiable.original_signature_status(),
        Some(OriginalSignatureCheck::Unverifiable)
    );
    let unv_calls = fail_legacy.take_calls();
    assert_eq!(unv_calls.len(), 1);
    assert_eq!(unv_calls[0].context, SignatureContext::OuterRecord);
    assert_eq!(
        unv_calls[0].signing_payload,
        expected_v02_outer_signing_payload(&encoded_unverifiable)?
    );

    Ok(())
}

#[test]
fn legacy_01_entry_path_parity_and_serialization_invariant_record_id()
-> Result<(), Box<dyn std::error::Error>> {
    // Same logical legacy 0.1 payload with different key ordering and whitespace produces
    // identical domain-separated canonical record_id and distinct raw_sha256.
    let compact = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1","aliases":[]}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    let reordered = format!(
        r#"{{ "signature": {{ "digest": "{TEST_DIG_2}", "algorithm": "ml-dsa-65", "signer": "s" }}, "result": {{ "status_id": 1, "ocsf_class_uid": 2003 }}, "observation": {{ "value": "ok", "collected_at": "2026-12-01T00:00:00Z", "method": "agent" }}, "mappings": [], "check": {{ "pack_version": "0.1", "pack_id": "pk", "check_id": "c1" }}, "policy_revision_digest": "{TEST_DIG_1}", "asset": {{ "aliases": [], "asset_id": "a1" }}, "tenant_id": "t1" }}"#
    );

    let v1 = validate_evidence_schema_bytes(compact.as_bytes())?;
    let v2 = validate_evidence_schema_bytes(reordered.as_bytes())?;
    assert_eq!(v1.record_id(), v2.record_id());
    assert!(v1.record_id().starts_with("legacy-sha256:"));
    assert_ne!(v1.raw_sha256(), v2.raw_sha256());
    assert_eq!(
        v1.raw_sha256(),
        Some(sha256(compact.as_bytes()).to_hex().as_str())
    );
    assert_eq!(
        v2.raw_sha256(),
        Some(sha256(reordered.as_bytes()).to_hex().as_str())
    );

    // All three legacy 0.1 entry paths reject explicit schema_version ("0.1", "0.2", non-string).
    let ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-ref-1".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "importer-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };
    let legacy_with_01 = format!(
        r#"{{"schema_version":"0.1","tenant_id":"t1","asset":{{"asset_id":"a1","aliases":[]}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    assert_eq!(
        validate_evidence_schema_bytes(legacy_with_01.as_bytes()),
        Err(EvidenceError::UnsupportedVersion {
            found: Some("0.1".to_owned()),
        })
    );
    let ok_orig = RecordingSignatureVerifier::new(true, true, true);
    assert_eq!(
        adapt_legacy_01_to_02(legacy_with_01.as_bytes(), &ctx, Some(&ok_orig)),
        Err(EvidenceError::UnsupportedVersion {
            found: Some("0.1".to_owned()),
        })
    );

    // Embedded legacy_source.original_bytes_b64 containing schema_version: "0.1" is also rejected.
    let adapted_ok = adapt_legacy_01_to_02(compact.as_bytes(), &ctx, Some(&ok_orig))?;
    let mut poisoned = adapted_ok;
    if let JsonValue::Object(ref mut m) = poisoned
        && let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source")
    {
        ls.insert(
            "original_bytes_b64".to_owned(),
            JsonValue::String(encode_standard(legacy_with_01.as_bytes())),
        );
        ls.insert(
            "original_sha256".to_owned(),
            JsonValue::String(sha256(legacy_with_01.as_bytes()).to_hex()),
        );
    }
    let poisoned_str = poisoned.to_canonical_string()?;
    assert_eq!(
        validate_evidence_schema_bytes(poisoned_str.as_bytes()),
        Err(EvidenceError::UnsupportedVersion {
            found: Some("0.1".to_owned()),
        })
    );

    Ok(())
}

#[test]
fn strict_token_rfc3339_digest_and_context_validation_rejects_malformed_inputs()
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

    // Empty / whitespace / control-character tokens.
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
    // Malformed RFC 3339 timestamps (including lowercase `t` outside canonical subset).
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
    // Strict algorithm-prefixed digest validation (rejects unprefixed, unknown alg, uppercase, wrong len).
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
    check_mutation(
        |m| {
            m.insert(
                "record_id".to_owned(),
                JsonValue::String("legacy-sha256:short".to_owned()),
            );
        },
        "record_id",
    )?;

    // Valid sha512 and sha3-512 prefixed digests are accepted.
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

    // Invalid LegacyImportContext timestamps / tokens fail closed before emitting.
    let valid_legacy = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1","aliases":[]}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    let bad_ts_ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "ref-1".to_owned(),
        imported_at: "yesterday".to_owned(),
        importer: "importer-1".to_owned(),
        import_signer: "s".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };
    assert!(matches!(
        adapt_legacy_01_to_02(valid_legacy.as_bytes(), &bad_ts_ctx, None),
        Err(EvidenceError::SchemaViolation {
            field: "import_provenance.imported_at",
            ..
        })
    ));
    Ok(())
}

#[test]
fn legacy_source_rejected_on_all_non_compliance_profiles_and_verified_claim_requires_legacy_source()
-> Result<(), Box<dyn std::error::Error>> {
    let ef02 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-02")
        .ok_or("missing EF-02")?;
    let ef02_val = mcj1::parse(ef02.payload)?;
    let (import_prov, legacy_src) = match ef02_val {
        JsonValue::Object(ref m) => (
            m.get("import_provenance")
                .cloned()
                .ok_or("missing import_provenance")?,
            m.get("legacy_source")
                .cloned()
                .ok_or("missing legacy_source")?,
        ),
        _ => return Err("EF-02 must be object".into()),
    };

    // 1. Attaching legacy_source to ANY non-compliance profile must fail with LegacySourceProfileMismatch.
    for (fid, expected_profile) in [
        ("EF-06", "inventory-observation"),
        ("EF-07", "vulnerability-finding"),
        ("EF-08", "execution-receipt"),
        ("EF-09", "attestation-appraisal"),
    ] {
        let fx = FIXTURES
            .iter()
            .find(|f| f.id == fid)
            .ok_or_else(|| format!("missing {fid}"))?;
        let mut parsed = mcj1::parse(fx.payload)?;
        if let JsonValue::Object(ref mut m) = parsed {
            if let Some(JsonValue::Object(auth)) = m.get_mut("authority") {
                auth.insert(
                    "origin".to_owned(),
                    JsonValue::String("imported".to_owned()),
                );
                auth.insert(
                    "import_ref".to_owned(),
                    JsonValue::String("import-ref-non-compliance".to_owned()),
                );
            }
            m.insert("import_provenance".to_owned(), import_prov.clone());
            m.insert("legacy_source".to_owned(), legacy_src.clone());
        }
        let encoded = parsed.to_canonical_string()?;
        assert_eq!(
            validate_evidence_schema_bytes(encoded.as_bytes()),
            Err(EvidenceError::LegacySourceProfileMismatch {
                profile: expected_profile,
            }),
            "fixture {fid} ({expected_profile}) must reject legacy_source"
        );
    }

    // 2. Imported v0.2 record WITHOUT legacy_source claiming original_signature_check == "verified"
    //    must fail closed (no embedded original bytes to authenticate).
    let ef06 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-06")
        .ok_or("missing EF-06")?;
    let mut imported_no_legacy_verified = mcj1::parse(ef06.payload)?;
    if let JsonValue::Object(ref mut m) = imported_no_legacy_verified {
        if let Some(JsonValue::Object(auth)) = m.get_mut("authority") {
            auth.insert(
                "origin".to_owned(),
                JsonValue::String("imported".to_owned()),
            );
            auth.insert(
                "import_ref".to_owned(),
                JsonValue::String("import-ref-v02".to_owned()),
            );
        }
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
            JsonValue::String("verified".to_owned()),
        );
        m.insert("import_provenance".to_owned(), JsonValue::Object(prov));
    }
    let encoded_verified = imported_no_legacy_verified.to_canonical_string()?;
    assert!(matches!(
        validate_evidence_schema_bytes(encoded_verified.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "import_provenance.original_signature_check",
            ..
        })
    ));

    // Changing original_signature_check to "unverifiable" when legacy_source is absent succeeds.
    if let JsonValue::Object(ref mut m) = imported_no_legacy_verified
        && let Some(JsonValue::Object(prov)) = m.get_mut("import_provenance")
    {
        prov.insert(
            "original_signature_check".to_owned(),
            JsonValue::String("unverifiable".to_owned()),
        );
    }
    let encoded_unv = imported_no_legacy_verified.to_canonical_string()?;
    assert!(validate_evidence_schema_bytes(encoded_unv.as_bytes()).is_ok());

    Ok(())
}

#[test]
fn pq_inline_signature_value_accepts_mldsa65_and_mldsa87_and_rejects_malformed()
-> Result<(), Box<dyn std::error::Error>> {
    // FIPS 204 ML-DSA-65 signature (3309 bytes -> 4412 Base64 chars) and ML-DSA-87 (4627 bytes -> 6172 chars).
    let mldsa65_raw = vec![0x5Au8; 3309];
    let mldsa87_raw = vec![0xA5u8; 4627];
    let mldsa65_b64 = encode_standard(&mldsa65_raw);
    let mldsa87_b64 = encode_standard(&mldsa87_raw);
    let mldsa65_dig = format!("sha256:{}", sha256(&mldsa65_raw).to_hex());
    let mldsa87_dig = format!("sha256:{}", sha256(&mldsa87_raw).to_hex());
    assert_eq!(mldsa65_b64.len(), 4412);
    assert_eq!(mldsa87_b64.len(), 6172);
    assert!(mldsa87_b64.len() <= MAX_SIGNATURE_VALUE_BYTES);

    let ef05 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-05")
        .ok_or("missing EF-05")?;
    let verifier = RecordingSignatureVerifier::new(true, true, true);

    for (alg, b64, dig) in [
        ("ml-dsa-65", &mldsa65_b64, &mldsa65_dig),
        ("ml-dsa-87", &mldsa87_b64, &mldsa87_dig),
    ] {
        let mut rec = mcj1::parse(ef05.payload)?;
        if let JsonValue::Object(ref mut m) = rec
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert("algorithm".to_owned(), JsonValue::String(alg.to_owned()));
            sig.insert("digest".to_owned(), JsonValue::String(dig.clone()));
            sig.insert("value".to_owned(), JsonValue::String(b64.clone()));
        }
        let encoded = rec.to_canonical_string()?;
        let _auth = verify_evidence_authenticated(encoded.as_bytes(), &verifier)?;
        let calls = verifier.take_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].signature.algorithm, alg);
        assert_eq!(calls[0].signature.digest, *dig);
        assert_eq!(calls[0].signature.value.as_deref(), Some(b64.as_str()));
    }

    // Legacy 0.1 adapter propagates optional inline import_signature_value and verifies both envelopes.
    let ef01 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-01")
        .ok_or("missing EF-01")?;
    let ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-ref-pq".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "importer-pq-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: mldsa65_dig,
        import_signature_value: Some(mldsa65_b64.clone()),
    };
    let adapted = adapt_legacy_01_to_02(ef01.payload.as_bytes(), &ctx, Some(&verifier))?;
    let _ = verifier.take_calls();
    let encoded = adapted.to_canonical_string()?;
    let _auth = verify_evidence_authenticated(encoded.as_bytes(), &verifier)?;
    let calls = verifier.take_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].signature.value.as_deref(),
        Some(mldsa65_b64.as_str())
    );
    assert_eq!(calls[1].signature.value, None);

    // Reject empty, invalid Base64, non-string, and oversize (>8192 bytes) signature.value.
    let oversize_b64 = "A".repeat(MAX_SIGNATURE_VALUE_BYTES + 4);
    for bad_val in [
        JsonValue::String(String::new()),
        JsonValue::String("not*valid*base64".to_owned()),
        JsonValue::String(oversize_b64),
        JsonValue::Int(42),
    ] {
        let mut rec = mcj1::parse(ef05.payload)?;
        if let JsonValue::Object(ref mut m) = rec
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert("value".to_owned(), bad_val);
        }
        let encoded = rec.to_canonical_string()?;
        assert!(matches!(
            validate_evidence_schema_bytes(encoded.as_bytes()),
            Err(EvidenceError::SchemaViolation {
                field: "signature.value",
                ..
            })
        ));
    }

    Ok(())
}

#[test]
fn legacy_record_id_binding_and_aliases_integrity_are_enforced()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Native / non-legacy records MUST NOT claim the reserved `legacy-sha256:` record_id namespace.
    let ef06 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-06")
        .ok_or("missing EF-06")?;
    let mut spoofed_native = mcj1::parse(ef06.payload)?;
    if let JsonValue::Object(ref mut m) = spoofed_native {
        m.insert(
            "record_id".to_owned(),
            JsonValue::String(
                "legacy-sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            ),
        );
    }
    let encoded_spoof = spoofed_native.to_canonical_string()?;
    assert!(matches!(
        validate_evidence_schema_bytes(encoded_spoof.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "record_id",
            ..
        })
    ));

    // 2. Imported legacy records MUST match the deterministic `legacy-sha256:<digest>` of embedded original.
    let ef01 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-01")
        .ok_or("missing EF-01")?;
    let ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-ref-bind".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "importer-bind-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };
    let ok_orig = RecordingSignatureVerifier::new(true, true, true);
    let adapted = adapt_legacy_01_to_02(ef01.payload.as_bytes(), &ctx, Some(&ok_orig))?;
    assert!(validate_evidence_schema_bytes(adapted.to_canonical_string()?.as_bytes()).is_ok());

    for bad_record_id in [
        "rec-forged-native-id",
        "legacy-sha256:0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        let mut forged = adapted.clone();
        if let JsonValue::Object(ref mut m) = forged {
            m.insert(
                "record_id".to_owned(),
                JsonValue::String(bad_record_id.to_owned()),
            );
        }
        let encoded = forged.to_canonical_string()?;
        assert_eq!(
            validate_evidence_schema_bytes(encoded.as_bytes()),
            Err(EvidenceError::LegacyFieldMismatch { field: "record_id" })
        );
    }

    // 3. `subject.legacy_aliases` MUST match embedded legacy `asset.aliases` when non-empty.
    let legacy_with_aliases = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1","aliases":[{{"namespace":"hostname","value":"ward-01.local"}}]}},"policy_revision_digest":"{TEST_DIG_1}","check":{{"check_id":"c1","pack_id":"pk1","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s1","algorithm":"ml-dsa-65","digest":"{TEST_DIG_2}"}}}}"#
    );
    let adapted_with_aliases =
        adapt_legacy_01_to_02(legacy_with_aliases.as_bytes(), &ctx, Some(&ok_orig))?;
    assert!(
        validate_evidence_schema_bytes(adapted_with_aliases.to_canonical_string()?.as_bytes())
            .is_ok()
    );

    // 3a. Omitting `subject.legacy_aliases` when original had aliases -> LegacyFieldMismatch.
    let mut omitted_aliases = adapted_with_aliases.clone();
    if let JsonValue::Object(ref mut m) = omitted_aliases
        && let Some(JsonValue::Object(subj)) = m.get_mut("subject")
    {
        subj.remove("legacy_aliases");
    }
    assert_eq!(
        validate_evidence_schema_bytes(omitted_aliases.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::LegacyFieldMismatch {
            field: "subject.legacy_aliases"
        })
    );

    // 3b. Modifying `subject.legacy_aliases` -> LegacyFieldMismatch.
    let mut mutated_aliases = adapted_with_aliases;
    if let JsonValue::Object(ref mut m) = mutated_aliases
        && let Some(JsonValue::Object(subj)) = m.get_mut("subject")
    {
        subj.insert(
            "legacy_aliases".to_owned(),
            JsonValue::Array(vec![JsonValue::String("forged-alias".to_owned())]),
        );
    }
    assert_eq!(
        validate_evidence_schema_bytes(mutated_aliases.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::LegacyFieldMismatch {
            field: "subject.legacy_aliases"
        })
    );

    // 4. Spurious `subject.legacy_aliases` when embedded legacy `asset.aliases` is absent/empty -> LegacyFieldMismatch.
    for spurious in [
        JsonValue::Array(vec![]),
        JsonValue::Array(vec![JsonValue::String("injected-alias".to_owned())]),
    ] {
        let mut with_spurious = adapted.clone();
        if let JsonValue::Object(ref mut m) = with_spurious
            && let Some(JsonValue::Object(subj)) = m.get_mut("subject")
        {
            subj.insert("legacy_aliases".to_owned(), spurious);
        }
        assert_eq!(
            validate_evidence_schema_bytes(with_spurious.to_canonical_string()?.as_bytes()),
            Err(EvidenceError::LegacyFieldMismatch {
                field: "subject.legacy_aliases"
            })
        );
    }

    Ok(())
}

#[test]
fn signature_envelope_closed_schema_inline_digest_binding_and_trust_boundary_separation()
-> Result<(), Box<dyn std::error::Error>> {
    let ef05 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-05")
        .ok_or("missing EF-05")?;
    let ef01 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-01")
        .ok_or("missing EF-01")?;
    let ef02 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-02")
        .ok_or("missing EF-02")?;

    // 1. Unknown extra members in `signature` are rejected on both v0.2 and legacy 0.1 records.
    for payload in [ef05.payload, ef01.payload] {
        let mut rec = mcj1::parse(payload)?;
        if let JsonValue::Object(ref mut m) = rec
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert(
                "x_unauthenticated_hint".to_owned(),
                JsonValue::String("spoofed".to_owned()),
            );
        }
        let encoded = rec.to_canonical_string()?;
        assert!(matches!(
            validate_evidence_schema_bytes(encoded.as_bytes()),
            Err(EvidenceError::SchemaViolation {
                field: "signature",
                ..
            })
        ));
    }

    // Unknown extra member in `legacy_source.original_signature` is rejected.
    let mut rec_orig_extra = mcj1::parse(ef02.payload)?;
    if let JsonValue::Object(ref mut m) = rec_orig_extra
        && let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source")
        && let Some(JsonValue::Object(orig_sig)) = ls.get_mut("original_signature")
    {
        orig_sig.insert(
            "x_extra".to_owned(),
            JsonValue::String("spoofed".to_owned()),
        );
    }
    assert!(matches!(
        validate_evidence_schema_bytes(rec_orig_extra.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "legacy_source.original_signature",
            ..
        })
    ));

    // 2. Inline `signature.value` requires `signature.digest` to be `sha256:` of decoded bytes.
    let inline_bytes = b"inline-pq-signature-bytes-01";
    let inline_b64 = encode_standard(inline_bytes);
    let matching_dig = format!("sha256:{}", sha256(inline_bytes).to_hex());
    let sha512_dig = format!("sha512:{}", "a".repeat(128));
    let sha3_512_dig = format!("sha3-512:{}", "b".repeat(128));

    // Detached sha512 / sha3-512 digests without inline `value` remain accepted.
    for detached_dig in [&sha512_dig, &sha3_512_dig] {
        let mut rec = mcj1::parse(ef05.payload)?;
        if let JsonValue::Object(ref mut m) = rec
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert("digest".to_owned(), JsonValue::String(detached_dig.clone()));
            sig.remove("value");
        }
        assert!(validate_evidence_schema_bytes(rec.to_canonical_string()?.as_bytes()).is_ok());
    }

    // Mismatched sha256 or non-sha256 digest paired with inline `value` is rejected on v0.2 and 0.1.
    for payload in [ef05.payload, ef01.payload] {
        for bad_dig in [TEST_DIG_1, sha512_dig.as_str(), sha3_512_dig.as_str()] {
            let mut rec = mcj1::parse(payload)?;
            if let JsonValue::Object(ref mut m) = rec
                && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
            {
                sig.insert("digest".to_owned(), JsonValue::String(bad_dig.to_owned()));
                sig.insert("value".to_owned(), JsonValue::String(inline_b64.clone()));
            }
            assert!(matches!(
                validate_evidence_schema_bytes(rec.to_canonical_string()?.as_bytes()),
                Err(EvidenceError::SchemaViolation {
                    field: "signature.digest",
                    ..
                })
            ));
        }
    }

    // `adapt_legacy_01_to_02` rejects mismatched inline `import_digest` vs `import_signature_value`.
    let bad_ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-ref-mismatch".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "importer-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: Some(inline_b64.clone()),
    };
    assert!(matches!(
        adapt_legacy_01_to_02(ef01.payload.as_bytes(), &bad_ctx, None),
        Err(EvidenceError::SchemaViolation {
            field: "signature.digest",
            ..
        })
    ));

    // Embedded `legacy_source.original_signature` with mismatched inline digest is rejected.
    let mut rec_orig_mismatch = mcj1::parse(ef02.payload)?;
    if let JsonValue::Object(ref mut m) = rec_orig_mismatch
        && let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source")
        && let Some(JsonValue::Object(orig_sig)) = ls.get_mut("original_signature")
    {
        orig_sig.insert("value".to_owned(), JsonValue::String(inline_b64.clone()));
    }
    assert!(matches!(
        validate_evidence_schema_bytes(rec_orig_mismatch.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "legacy_source.original_signature.digest",
            ..
        })
    ));

    // 3. `AuthenticatedEvidence` strips unbound signature envelope fields from `authenticated_record()`.
    let verifier = RecordingSignatureVerifier::new(true, true, true);

    // 3a. Current 0.2 record: `authenticated_record().signature` keeps only `{algorithm, signer}`.
    let mut v02_inline = mcj1::parse(ef05.payload)?;
    if let JsonValue::Object(ref mut m) = v02_inline
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert("digest".to_owned(), JsonValue::String(matching_dig.clone()));
        sig.insert("value".to_owned(), JsonValue::String(inline_b64.clone()));
    }
    let auth_v02 =
        verify_evidence_authenticated(v02_inline.to_canonical_string()?.as_bytes(), &verifier)?;
    assert_eq!(auth_v02.outer_signature().digest, matching_dig);
    assert_eq!(
        auth_v02.outer_signature().value.as_deref(),
        Some(inline_b64.as_str())
    );
    if let JsonValue::Object(map) = auth_v02.authenticated_record() {
        let Some(JsonValue::Object(sig)) = map.get("signature") else {
            return Err("expected bound signature metadata on authenticated v0.2 record".into());
        };
        assert_eq!(sig.len(), 2);
        assert_eq!(
            sig.get("signer"),
            Some(&JsonValue::String("fixture-agent-01".to_owned()))
        );
        assert_eq!(
            sig.get("algorithm"),
            Some(&JsonValue::String("fixture-alg".to_owned()))
        );
        assert!(!sig.contains_key("digest"));
        assert!(!sig.contains_key("value"));
    } else {
        return Err("expected JSON object for authenticated v0.2 record".into());
    }

    // 3b. Legacy 0.1 record: `authenticated_record()` omits `"signature"` completely;
    //     `outer_signature()` retains full envelope.
    let mut v01_inline = mcj1::parse(ef01.payload)?;
    if let JsonValue::Object(ref mut m) = v01_inline
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert("digest".to_owned(), JsonValue::String(matching_dig.clone()));
        sig.insert("value".to_owned(), JsonValue::String(inline_b64.clone()));
    }
    let auth_v01 =
        verify_evidence_authenticated(v01_inline.to_canonical_string()?.as_bytes(), &verifier)?;
    assert_eq!(auth_v01.outer_signature().signer, "fixture");
    assert_eq!(auth_v01.outer_signature().algorithm, "fixture");
    assert_eq!(auth_v01.outer_signature().digest, matching_dig);
    assert_eq!(
        auth_v01.outer_signature().value.as_deref(),
        Some(inline_b64.as_str())
    );
    if let JsonValue::Object(map) = auth_v01.authenticated_record() {
        assert!(!map.contains_key("signature"));
    } else {
        return Err("expected JSON object for authenticated legacy 0.1 record".into());
    }

    Ok(())
}

#[test]
fn legacy_01_logical_record_id_is_stable_across_signature_representations()
-> Result<(), Box<dyn std::error::Error>> {
    let ef01 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-01")
        .ok_or("missing EF-01")?;

    // Variant A: original EF-01 detached signature.
    let v_a = validate_evidence_schema_bytes(ef01.payload.as_bytes())?;

    // Variant B: same legacy 0.1 content with different signer, inline signature.value + matching digest.
    let inline_bytes = b"alternate-legacy-signature-bytes";
    let inline_b64 = encode_standard(inline_bytes);
    let inline_dig = format!("sha256:{}", sha256(inline_bytes).to_hex());
    let mut rec_b = mcj1::parse(ef01.payload)?;
    if let JsonValue::Object(ref mut m) = rec_b
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert(
            "signer".to_owned(),
            JsonValue::String("alternate-signer".to_owned()),
        );
        sig.insert("digest".to_owned(), JsonValue::String(inline_dig));
        sig.insert("value".to_owned(), JsonValue::String(inline_b64));
    }
    let raw_b = rec_b.to_canonical_string()?;
    let v_b = validate_evidence_schema_bytes(raw_b.as_bytes())?;

    // Variant C: same legacy 0.1 content with extra whitespace and reordered top-level keys.
    let raw_c = format!("  {ef01_payload}  \n", ef01_payload = ef01.payload);
    let v_c = validate_evidence_schema_bytes(raw_c.as_bytes())?;

    assert_eq!(v_a.record_id(), v_b.record_id());
    assert_eq!(v_a.record_id(), v_c.record_id());
    assert_ne!(v_a.raw_sha256(), v_b.raw_sha256());
    assert_ne!(v_a.raw_sha256(), v_c.raw_sha256());

    // Adapting variants A and B yields the same logical `record_id` with distinct `original_sha256`.
    let ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-ref-stable".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "importer-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };
    let ok_orig = RecordingSignatureVerifier::new(true, true, true);
    let adapted_a = adapt_legacy_01_to_02(ef01.payload.as_bytes(), &ctx, Some(&ok_orig))?;
    let adapted_b = adapt_legacy_01_to_02(raw_b.as_bytes(), &ctx, Some(&ok_orig))?;
    let val_a = validate_evidence_schema_bytes(adapted_a.to_canonical_string()?.as_bytes())?;
    let val_b = validate_evidence_schema_bytes(adapted_b.to_canonical_string()?.as_bytes())?;
    assert_eq!(val_a.record_id(), v_a.record_id());
    assert_eq!(val_b.record_id(), v_a.record_id());

    // Mutating any content field changes the derived logical `legacy-sha256:` record_id.
    let mut rec_mutated = mcj1::parse(ef01.payload)?;
    if let JsonValue::Object(ref mut m) = rec_mutated
        && let Some(JsonValue::Object(obs)) = m.get_mut("observation")
    {
        obs.insert(
            "value".to_owned(),
            JsonValue::String("mutated-observation".to_owned()),
        );
    }
    let v_mut = validate_evidence_schema_bytes(rec_mutated.to_canonical_string()?.as_bytes())?;
    assert_ne!(v_mut.record_id(), v_a.record_id());

    Ok(())
}

#[test]
fn native_v02_rejects_import_provenance_and_non_null_import_ref()
-> Result<(), Box<dyn std::error::Error>> {
    let ef05 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-05")
        .ok_or("missing EF-05")?;

    // Native 0.2 records must never carry `import_provenance`, regardless of its fields or
    // `original_signature_check` value (including `"verified"`, `"unverifiable"`, `"failed"`, or `null`).
    for sig_check in ["verified", "unverifiable", "failed"] {
        let mut rec = mcj1::parse(ef05.payload)?;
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
        let bytes = rec.to_canonical_string()?;
        assert_eq!(
            validate_evidence_schema_bytes(bytes.as_bytes()),
            Err(EvidenceError::SchemaViolation {
                field: "import_provenance",
                detail: "import_provenance is forbidden when authority.origin is native",
            }),
            "native record with import_provenance ({sig_check}) must fail closed"
        );
    }

    let mut rec_null_prov = mcj1::parse(ef05.payload)?;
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

    // Native 0.2 records must also reject any non-null `authority.import_ref`, while allowing
    // `import_ref: null` or omitted `import_ref`.
    let mut rec_bad_ref = mcj1::parse(ef05.payload)?;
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

    let mut rec_omitted_ref = mcj1::parse(ef05.payload)?;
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

#[test]
fn legacy_source_enforces_unmapped_fields_consistency_and_closed_member_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let ef02 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-02")
        .ok_or("missing EF-02")?;
    let ef04 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-04")
        .ok_or("missing EF-04")?;

    // 1. Contradictory `legacy_source.unmapped_fields` (extra entry when original has none).
    let mut extra_unmapped = mcj1::parse(ef02.payload)?;
    if let JsonValue::Object(ref mut m) = extra_unmapped
        && let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source")
    {
        ls.insert(
            "unmapped_fields".to_owned(),
            JsonValue::Array(vec![JsonValue::String("x_fabricated".to_owned())]),
        );
    }
    assert_eq!(
        validate_evidence_schema_bytes(extra_unmapped.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::LegacyFieldMismatch {
            field: "legacy_source.unmapped_fields",
        })
    );

    // 2. Contradictory `legacy_source.unmapped_fields` (omitting `x_site_note` present in EF-04).
    let mut dropped_unmapped = mcj1::parse(ef04.payload)?;
    if let JsonValue::Object(ref mut m) = dropped_unmapped
        && let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source")
    {
        ls.insert("unmapped_fields".to_owned(), JsonValue::Array(vec![]));
    }
    assert_eq!(
        validate_evidence_schema_bytes(dropped_unmapped.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::LegacyFieldMismatch {
            field: "legacy_source.unmapped_fields",
        })
    );

    // 3. Missing `legacy_source.unmapped_fields` is rejected with SchemaViolation.
    let mut missing_unmapped = mcj1::parse(ef02.payload)?;
    if let JsonValue::Object(ref mut m) = missing_unmapped
        && let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source")
    {
        ls.remove("unmapped_fields");
    }
    assert_eq!(
        validate_evidence_schema_bytes(missing_unmapped.to_canonical_string()?.as_bytes()),
        Err(EvidenceError::SchemaViolation {
            field: "legacy_source.unmapped_fields",
            detail: "missing required array",
        })
    );

    // 4. Non-array or non-string element in `legacy_source.unmapped_fields` is rejected.
    for bad_val in [
        JsonValue::String("x_site_note".to_owned()),
        JsonValue::Array(vec![JsonValue::Int(42)]),
    ] {
        let mut bad_unmapped = mcj1::parse(ef02.payload)?;
        if let JsonValue::Object(ref mut m) = bad_unmapped
            && let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source")
        {
            ls.insert("unmapped_fields".to_owned(), bad_val);
        }
        assert_eq!(
            validate_evidence_schema_bytes(bad_unmapped.to_canonical_string()?.as_bytes()),
            Err(EvidenceError::SchemaViolation {
                field: "legacy_source.unmapped_fields",
                detail: "expected JSON array of strings",
            })
        );
    }

    // 5. Disallowed non-reserved, non-`x_` members (and bare `"x_"`) in `legacy_source` are rejected.
    for bad_key in ["rogue_member", "x_", "extra_metadata"] {
        let mut bad_member = mcj1::parse(ef02.payload)?;
        if let JsonValue::Object(ref mut m) = bad_member
            && let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source")
        {
            ls.insert(bad_key.to_owned(), JsonValue::Bool(true));
        }
        assert_eq!(
            validate_evidence_schema_bytes(bad_member.to_canonical_string()?.as_bytes()),
            Err(EvidenceError::SchemaViolation {
                field: "legacy_source",
                detail: "contains disallowed member (only documented fields and x_-prefixed extensions are permitted)",
            }),
            "key `{bad_key}` in legacy_source must be rejected"
        );
    }

    // 6. Valid `x_`-prefixed optional extension remains accepted.
    let mut ok_ext = mcj1::parse(ef02.payload)?;
    if let JsonValue::Object(ref mut m) = ok_ext
        && let Some(JsonValue::Object(ls)) = m.get_mut("legacy_source")
    {
        ls.insert(
            "x_adapter_build".to_owned(),
            JsonValue::String("build-1".to_owned()),
        );
    }
    assert!(validate_evidence_schema_bytes(ok_ext.to_canonical_string()?.as_bytes()).is_ok());

    Ok(())
}

#[test]
fn legacy_adapter_enforces_output_mcj1_budget_verifies_original_signature_and_supports_signing_helpers()
-> Result<(), Box<dyn std::error::Error>> {
    let ef01 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-01")
        .ok_or("missing EF-01")?;
    let ef05 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-05")
        .ok_or("missing EF-05")?;

    let ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-ref-budget".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "importer-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };

    // 1. Small round-trip control: validates as 0.1, adapts with verified original signature,
    //    produces canonical signing payload, populates signature value/digest, and authenticates.
    let accept_all = RecordingSignatureVerifier::new(true, true, true);
    let mut adapted_small =
        adapt_legacy_01_to_02(ef01.payload.as_bytes(), &ctx, Some(&accept_all))?;
    let adapt_calls = accept_all.take_calls();
    assert_eq!(adapt_calls.len(), 1);
    assert_eq!(
        adapt_calls[0].context,
        SignatureContext::EmbeddedLegacyOriginal
    );
    assert_eq!(
        adapt_calls[0].signing_payload,
        legacy_signing_payload(&mcj1::parse(ef01.payload)?)?
    );
    assert_eq!(
        adapt_calls[0].signing_payload,
        expected_legacy_signing_payload(ef01.payload)?
    );

    // Sign adapted envelope using `evidence_outer_signing_payload` with placeholder digest/no value,
    // then set consistent inline signature value and digest; payload bytes must stay invariant.
    let payload_before_sig = evidence_outer_signing_payload(&adapted_small)?;
    let sig_bytes = sha256(&payload_before_sig).as_bytes().to_vec();
    let sig_b64 = encode_standard(&sig_bytes);
    let sig_digest = format!("sha256:{}", sha256(&sig_bytes).to_hex());
    if let JsonValue::Object(ref mut m) = adapted_small
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert("digest".to_owned(), JsonValue::String(sig_digest));
        sig.insert("value".to_owned(), JsonValue::String(sig_b64));
    }
    let payload_after_sig = evidence_outer_signing_payload(&adapted_small)?;
    assert_eq!(payload_before_sig, payload_after_sig);
    let encoded_small = adapted_small.to_canonical_string()?;
    assert_eq!(
        payload_after_sig,
        expected_v02_outer_signing_payload(&encoded_small)?
    );
    let auth_small = verify_evidence_authenticated(encoded_small.as_bytes(), &accept_all)?;
    assert_eq!(
        auth_small.original_signature_status(),
        Some(OriginalSignatureCheck::Verified)
    );
    let verify_calls = accept_all.take_calls();
    assert_eq!(verify_calls.len(), 2);
    assert_eq!(verify_calls[0].signing_payload, payload_before_sig);

    // 2. Rejecting verifier fails closed with `SignatureVerificationFailed { EmbeddedLegacyOriginal }`.
    let reject_embedded = RecordingSignatureVerifier::new(true, true, false);
    assert_eq!(
        adapt_legacy_01_to_02(ef01.payload.as_bytes(), &ctx, Some(&reject_embedded)),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::EmbeddedLegacyOriginal,
        })
    );
    let rej_calls = reject_embedded.take_calls();
    assert_eq!(rej_calls.len(), 1);
    assert_eq!(
        rej_calls[0].context,
        SignatureContext::EmbeddedLegacyOriginal
    );

    // 3. Valid legacy 0.1 record whose adapted 0.2 envelope exceeds `MCJ1_MAX_STRING_BYTES`
    //    (both via >786 KiB Base64 expansion alone and via cumulative copied fields + envelope
    //    metadata when Base64 alone is < 1 MiB) is rejected fail-closed with `InvalidJson`.
    for note_len in [800_000usize, 785_600usize] {
        let mut big_legacy = mcj1::parse(ef01.payload)?;
        if let JsonValue::Object(ref mut m) = big_legacy {
            m.insert("x_note".to_owned(), JsonValue::String("a".repeat(note_len)));
        }
        let big_raw = big_legacy.to_canonical_string()?;
        assert!(
            validate_evidence_schema_bytes(big_raw.as_bytes()).is_ok(),
            "input legacy 0.1 record with note_len={note_len} must remain valid 0.1"
        );
        assert_eq!(
            adapt_legacy_01_to_02(big_raw.as_bytes(), &ctx, None),
            Err(EvidenceError::InvalidJson(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes",
            })),
            "oversized adapted 0.2 record (note_len={note_len}) must fail closed against MCJ-1 budget"
        );
    }

    // 4. Error paths on `evidence_outer_signing_payload` and `legacy_signing_payload`.
    assert_eq!(
        evidence_outer_signing_payload(&JsonValue::Array(Vec::new())),
        Err(EvidenceError::NotAnObject)
    );
    assert_eq!(
        evidence_outer_signing_payload(&mcj1::parse(ef01.payload)?),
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

    assert_eq!(
        legacy_signing_payload(&JsonValue::Bool(true)),
        Err(EvidenceError::NotAnObject)
    );
    assert_eq!(
        legacy_signing_payload(&mcj1::parse(ef05.payload)?),
        Err(EvidenceError::UnsupportedVersion {
            found: Some("0.2".to_owned()),
        })
    );
    assert_eq!(
        legacy_signing_payload(&mcj1::parse(r#"{"tenant_id":"t1"}"#)?),
        Err(EvidenceError::UnsupportedVersion { found: None })
    );

    Ok(())
}

#[test]
fn builtin_sha256_known_answer_pins_legacy_record_id_and_raw_digest()
-> Result<(), Box<dyn std::error::Error>> {
    const EF01_RECORD_ID: &str =
        "legacy-sha256:eed725601dbaccc7827fdb9e640939178ef94f1ab5040adc7bd9f2f436b687c9";
    const EF01_RAW_SHA256: &str =
        "385cd558b839ef6f74b2e27332e5c414197bd9af3c01f540d8216aa412260766";
    const EF03_RECORD_ID: &str =
        "legacy-sha256:35e8669a3410720ad71edf4f1e836da71cff70f9c02ed599cbb8c0d8e1380a9d";
    const EF03_RAW_SHA256: &str =
        "3c7ea75961d866cdc2abe32e7fdf1379037e02d0a437e81d716761d1362b646f";

    let ef01 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-01")
        .ok_or("missing EF-01")?;
    let ef03 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-03")
        .ok_or("missing EF-03")?;

    let v01 = validate_evidence_schema_bytes(ef01.payload.as_bytes())?;
    assert_eq!(v01.record_id(), EF01_RECORD_ID);
    assert_eq!(v01.raw_sha256(), Some(EF01_RAW_SHA256));

    let v03 = validate_evidence_schema_bytes(ef03.payload.as_bytes())?;
    assert_eq!(v03.record_id(), EF03_RECORD_ID);
    assert_eq!(v03.raw_sha256(), Some(EF03_RAW_SHA256));
    assert_ne!(v01.record_id(), v03.record_id());

    let ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-ref-kat".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "importer-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };
    let adapted = adapt_legacy_01_to_02(ef01.payload.as_bytes(), &ctx, None)?;
    let validated = validate_evidence_schema_bytes(adapted.to_canonical_string()?.as_bytes())?;
    assert_eq!(validated.record_id(), EF01_RECORD_ID);
    assert_eq!(validated.raw_sha256(), Some(EF01_RAW_SHA256));
    Ok(())
}

#[test]
fn adapt_and_authenticate_reconcile_embedded_legacy_original_context()
-> Result<(), Box<dyn std::error::Error>> {
    let ef01 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-01")
        .ok_or("missing EF-01")?;

    let ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-ref-ctx".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "importer-01".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };

    // Policy A: accepts 0.2 outer + embedded historical archive signatures, rejects direct 0.1.
    let embedded_only_policy = RecordingSignatureVerifier::new(true, false, true);
    assert_eq!(
        verify_evidence_authenticated(ef01.payload.as_bytes(), &embedded_only_policy),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::LegacyOuterRecord,
        })
    );
    let direct_calls = embedded_only_policy.take_calls();
    assert_eq!(direct_calls.len(), 1);
    assert_eq!(direct_calls[0].context, SignatureContext::LegacyOuterRecord);

    let mut adapted =
        adapt_legacy_01_to_02(ef01.payload.as_bytes(), &ctx, Some(&embedded_only_policy))?;
    let adapt_calls = embedded_only_policy.take_calls();
    assert_eq!(adapt_calls.len(), 1);
    assert_eq!(
        adapt_calls[0].context,
        SignatureContext::EmbeddedLegacyOriginal
    );

    let outer_payload = evidence_outer_signing_payload(&adapted)?;
    let sig_bytes = sha256(&outer_payload).as_bytes().to_vec();
    if let JsonValue::Object(ref mut m) = adapted
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert(
            "digest".to_owned(),
            JsonValue::String(format!("sha256:{}", sha256(&sig_bytes).to_hex())),
        );
        sig.insert(
            "value".to_owned(),
            JsonValue::String(encode_standard(&sig_bytes)),
        );
    }
    let encoded = adapted.to_canonical_string()?;

    let auth = verify_evidence_authenticated(encoded.as_bytes(), &embedded_only_policy)?;
    assert_eq!(
        auth.original_signature_status(),
        Some(OriginalSignatureCheck::Verified)
    );
    let auth_calls = embedded_only_policy.take_calls();
    assert_eq!(auth_calls.len(), 2);
    assert_eq!(auth_calls[0].context, SignatureContext::OuterRecord);
    assert_eq!(
        auth_calls[1].context,
        SignatureContext::EmbeddedLegacyOriginal
    );

    // Policy B: accepts 0.2 outer + direct 0.1, rejects embedded historical archive signatures.
    let reject_embedded_policy = RecordingSignatureVerifier::new(true, true, false);
    assert!(
        verify_evidence_authenticated(ef01.payload.as_bytes(), &reject_embedded_policy).is_ok()
    );
    let direct_ok_calls = reject_embedded_policy.take_calls();
    assert_eq!(direct_ok_calls.len(), 1);
    assert_eq!(
        direct_ok_calls[0].context,
        SignatureContext::LegacyOuterRecord
    );

    assert_eq!(
        adapt_legacy_01_to_02(ef01.payload.as_bytes(), &ctx, Some(&reject_embedded_policy)),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::EmbeddedLegacyOriginal,
        })
    );
    let adapt_rej_calls = reject_embedded_policy.take_calls();
    assert_eq!(adapt_rej_calls.len(), 1);
    assert_eq!(
        adapt_rej_calls[0].context,
        SignatureContext::EmbeddedLegacyOriginal
    );

    assert_eq!(
        verify_evidence_authenticated(encoded.as_bytes(), &reject_embedded_policy),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::EmbeddedLegacyOriginal,
        })
    );
    let auth_rej_calls = reject_embedded_policy.take_calls();
    assert_eq!(auth_rej_calls.len(), 2);
    assert_eq!(auth_rej_calls[0].context, SignatureContext::OuterRecord);
    assert_eq!(
        auth_rej_calls[1].context,
        SignatureContext::EmbeddedLegacyOriginal
    );

    Ok(())
}

/// Deterministic keyed SHA-256 test backend simulating asymmetric verification over
/// `(pinned.algorithm, pinned.public_key, signing_payload)`.
///
/// Supports both inline signature bytes and an optional detached signature lookup map keyed by
/// `signature.digest`, failing closed whenever verification bytes do not match.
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

fn sign_legacy_01_record(
    mut value: JsonValue,
    signer: &str,
    algorithm: &str,
    public_key: &[u8],
    inline: bool,
) -> Result<(JsonValue, Vec<u8>, String), Box<dyn std::error::Error>> {
    let payload = legacy_signing_payload(&value)?;
    let sig_bytes = KeyedTestBackend::sign(algorithm, public_key, &payload);
    let sig_digest = format!("sha256:{}", sha256(&sig_bytes).to_hex());
    if let JsonValue::Object(ref mut obj) = value {
        let mut sig = BTreeMap::new();
        sig.insert("signer".to_owned(), JsonValue::String(signer.to_owned()));
        sig.insert(
            "algorithm".to_owned(),
            JsonValue::String(algorithm.to_owned()),
        );
        sig.insert("digest".to_owned(), JsonValue::String(sig_digest.clone()));
        if inline {
            sig.insert(
                "value".to_owned(),
                JsonValue::String(encode_standard(&sig_bytes)),
            );
        }
        obj.insert("signature".to_owned(), JsonValue::Object(sig));
    }
    Ok((value, sig_bytes, sig_digest))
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
fn pinned_signature_policy_enforces_namespace_isolation_and_config_validation()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        SignatureContext::OuterRecord.key_namespace(),
        SignatureKeyNamespace::Current02
    );
    assert_eq!(
        SignatureContext::LegacyOuterRecord.key_namespace(),
        SignatureKeyNamespace::Historical01
    );
    assert_eq!(
        SignatureContext::EmbeddedLegacyOriginal.key_namespace(),
        SignatureKeyNamespace::Historical01
    );
    assert_eq!(SignatureKeyNamespace::Current02.as_str(), "current_02");
    assert_eq!(
        SignatureKeyNamespace::Historical01.as_str(),
        "historical_01"
    );

    // PinnedSignerKey validation.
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
    assert!(
        policy
            .lookup(SignatureContext::LegacyOuterRecord, "s1")
            .is_none()
    );

    // Invalid signer rejected.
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

    // Register current 0.2 key; duplicate rejected.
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

    // Cross-namespace key reuse rejected in both directions (Current02 -> Historical01).
    assert_eq!(
        policy.register(
            SignatureContext::LegacyOuterRecord,
            "legacy-clone",
            current_key.clone(),
        ),
        Err(SignaturePolicyError::CrossNamespaceKeyReuse {
            existing: SignatureKeyNamespace::Current02,
            attempted: SignatureKeyNamespace::Historical01,
        })
    );
    assert_eq!(
        policy.register(
            SignatureContext::EmbeddedLegacyOriginal,
            "legacy-clone",
            current_key.clone(),
        ),
        Err(SignaturePolicyError::CrossNamespaceKeyReuse {
            existing: SignatureKeyNamespace::Current02,
            attempted: SignatureKeyNamespace::Historical01,
        })
    );

    // Register historical 0.1 key; duplicate, same-context/cross-context alias, and
    // Historical01 -> Current02 reuse rejected while same-identity registration in the other
    // historical context succeeds.
    let historical_key = PinnedSignerKey::new("ed25519", b"historical-key-01".to_vec())?;
    policy.register(
        SignatureContext::LegacyOuterRecord,
        "legacy-signer",
        historical_key.clone(),
    )?;
    assert_eq!(
        policy.lookup(SignatureContext::LegacyOuterRecord, "legacy-signer"),
        Some(&historical_key)
    );
    assert!(
        policy
            .lookup(SignatureContext::EmbeddedLegacyOriginal, "legacy-signer")
            .is_none()
    );
    assert_eq!(
        policy.register(
            SignatureContext::LegacyOuterRecord,
            "legacy-signer",
            historical_key.clone(),
        ),
        Err(SignaturePolicyError::DuplicateBinding {
            context: SignatureContext::LegacyOuterRecord,
            signer: "legacy-signer".to_owned(),
        })
    );
    // Same-context alias (LegacyOuterRecord -> LegacyOuterRecord) rejected with same or different
    // algorithm.
    assert_eq!(
        policy.register(
            SignatureContext::LegacyOuterRecord,
            "legacy-alias",
            historical_key.clone(),
        ),
        Err(SignaturePolicyError::HistoricalKeyAlreadyBound {
            existing_context: SignatureContext::LegacyOuterRecord,
            existing_signer: "legacy-signer".to_owned(),
            attempted_context: SignatureContext::LegacyOuterRecord,
            attempted_signer: "legacy-alias".to_owned(),
        })
    );
    assert_eq!(
        policy.register(
            SignatureContext::LegacyOuterRecord,
            "legacy-alias-diff-alg",
            PinnedSignerKey::new("legacy-alt-alg", b"historical-key-01".to_vec())?,
        ),
        Err(SignaturePolicyError::HistoricalKeyAlreadyBound {
            existing_context: SignatureContext::LegacyOuterRecord,
            existing_signer: "legacy-signer".to_owned(),
            attempted_context: SignatureContext::LegacyOuterRecord,
            attempted_signer: "legacy-alias-diff-alg".to_owned(),
        })
    );
    // Cross-context alias (LegacyOuterRecord -> EmbeddedLegacyOriginal) rejected.
    assert_eq!(
        policy.register(
            SignatureContext::EmbeddedLegacyOriginal,
            "legacy-embed-alias",
            historical_key.clone(),
        ),
        Err(SignaturePolicyError::HistoricalKeyAlreadyBound {
            existing_context: SignatureContext::LegacyOuterRecord,
            existing_signer: "legacy-signer".to_owned(),
            attempted_context: SignatureContext::EmbeddedLegacyOriginal,
            attempted_signer: "legacy-embed-alias".to_owned(),
        })
    );
    assert!(
        policy
            .lookup(
                SignatureContext::EmbeddedLegacyOriginal,
                "legacy-embed-alias"
            )
            .is_none()
    );
    // Same signer identity registering the same key in EmbeddedLegacyOriginal succeeds.
    policy.register(
        SignatureContext::EmbeddedLegacyOriginal,
        "legacy-signer",
        historical_key.clone(),
    )?;
    assert_eq!(
        policy.lookup(SignatureContext::EmbeddedLegacyOriginal, "legacy-signer"),
        Some(&historical_key)
    );
    // Reverse registration order: EmbeddedLegacyOriginal first, then aliases in both contexts
    // rejected and same-signer LegacyOuterRecord registration succeeds.
    let historical_key_2 = PinnedSignerKey::new("ed25519", b"historical-key-02".to_vec())?;
    policy.register(
        SignatureContext::EmbeddedLegacyOriginal,
        "legacy-embed-first",
        historical_key_2.clone(),
    )?;
    assert_eq!(
        policy.register(
            SignatureContext::EmbeddedLegacyOriginal,
            "legacy-embed-second",
            historical_key_2.clone(),
        ),
        Err(SignaturePolicyError::HistoricalKeyAlreadyBound {
            existing_context: SignatureContext::EmbeddedLegacyOriginal,
            existing_signer: "legacy-embed-first".to_owned(),
            attempted_context: SignatureContext::EmbeddedLegacyOriginal,
            attempted_signer: "legacy-embed-second".to_owned(),
        })
    );
    assert_eq!(
        policy.register(
            SignatureContext::LegacyOuterRecord,
            "legacy-direct-alias",
            historical_key_2.clone(),
        ),
        Err(SignaturePolicyError::HistoricalKeyAlreadyBound {
            existing_context: SignatureContext::EmbeddedLegacyOriginal,
            existing_signer: "legacy-embed-first".to_owned(),
            attempted_context: SignatureContext::LegacyOuterRecord,
            attempted_signer: "legacy-direct-alias".to_owned(),
        })
    );
    policy.register(
        SignatureContext::LegacyOuterRecord,
        "legacy-embed-first",
        historical_key_2.clone(),
    )?;
    assert_eq!(
        policy.lookup(SignatureContext::LegacyOuterRecord, "legacy-embed-first"),
        Some(&historical_key_2)
    );
    assert_eq!(
        policy.register(
            SignatureContext::OuterRecord,
            "promoted-legacy",
            historical_key,
        ),
        Err(SignaturePolicyError::CrossNamespaceKeyReuse {
            existing: SignatureKeyNamespace::Historical01,
            attempted: SignatureKeyNamespace::Current02,
        })
    );

    // Backend canonical_key_identity normalization: alternate byte encodings of the same logical
    // key (prefix byte 0x00 vs 0x01) are rejected across namespaces and across historical signer
    // aliases, while empty or invalid canonical identities fail closed.
    struct PrefixNormalizingBackend;
    impl SignatureVerificationBackend for PrefixNormalizingBackend {
        fn canonical_key_identity<'a>(
            &self,
            key: &'a PinnedSignerKey,
        ) -> Result<std::borrow::Cow<'a, [u8]>, SignaturePolicyError> {
            match key.public_key() {
                [0x00 | 0x01, rest @ ..] => Ok(std::borrow::Cow::Borrowed(rest)),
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

    let mut norm_policy = PinnedSignaturePolicy::new(PrefixNormalizingBackend);
    // Backend returning empty canonical identity fails closed with EmptyPublicKey.
    assert_eq!(
        norm_policy.register(
            SignatureContext::OuterRecord,
            "empty-canonical",
            PinnedSignerKey::new("ml-dsa-65", vec![0x00])?,
        ),
        Err(SignaturePolicyError::EmptyPublicKey)
    );
    // Backend returning InvalidPublicKey fails closed without mutating policy state.
    assert_eq!(
        norm_policy.register(
            SignatureContext::OuterRecord,
            "invalid-encoding",
            PinnedSignerKey::new("ml-dsa-65", vec![0xFF, 0x01])?,
        ),
        Err(SignaturePolicyError::InvalidPublicKey)
    );
    assert!(
        norm_policy
            .lookup(SignatureContext::OuterRecord, "invalid-encoding")
            .is_none()
    );
    // Alternate encodings [0x00, ...] vs [0x01, ...] collide across Current02 <-> Historical01.
    norm_policy.register(
        SignatureContext::OuterRecord,
        "norm-current",
        PinnedSignerKey::new("ml-dsa-65", b"\x00shared-logical-key".to_vec())?,
    )?;
    assert_eq!(
        norm_policy.register(
            SignatureContext::LegacyOuterRecord,
            "norm-legacy-reuse",
            PinnedSignerKey::new("ed25519", b"\x01shared-logical-key".to_vec())?,
        ),
        Err(SignaturePolicyError::CrossNamespaceKeyReuse {
            existing: SignatureKeyNamespace::Current02,
            attempted: SignatureKeyNamespace::Historical01,
        })
    );
    // Alternate encodings collide across historical signer aliases and across Historical01 -> Current02.
    norm_policy.register(
        SignatureContext::LegacyOuterRecord,
        "norm-hist-owner",
        PinnedSignerKey::new("ed25519", b"\x00hist-logical-key".to_vec())?,
    )?;
    assert_eq!(
        norm_policy.register(
            SignatureContext::LegacyOuterRecord,
            "norm-hist-same-context-alias",
            PinnedSignerKey::new("ed25519", b"\x01hist-logical-key".to_vec())?,
        ),
        Err(SignaturePolicyError::HistoricalKeyAlreadyBound {
            existing_context: SignatureContext::LegacyOuterRecord,
            existing_signer: "norm-hist-owner".to_owned(),
            attempted_context: SignatureContext::LegacyOuterRecord,
            attempted_signer: "norm-hist-same-context-alias".to_owned(),
        })
    );
    assert_eq!(
        norm_policy.register(
            SignatureContext::EmbeddedLegacyOriginal,
            "norm-hist-alias",
            PinnedSignerKey::new("ed25519", b"\x01hist-logical-key".to_vec())?,
        ),
        Err(SignaturePolicyError::HistoricalKeyAlreadyBound {
            existing_context: SignatureContext::LegacyOuterRecord,
            existing_signer: "norm-hist-owner".to_owned(),
            attempted_context: SignatureContext::EmbeddedLegacyOriginal,
            attempted_signer: "norm-hist-alias".to_owned(),
        })
    );
    // Same signer may register alternate encoding in the second historical context.
    norm_policy.register(
        SignatureContext::EmbeddedLegacyOriginal,
        "norm-hist-owner",
        PinnedSignerKey::new("ed25519", b"\x01hist-logical-key".to_vec())?,
    )?;
    assert_eq!(
        norm_policy.register(
            SignatureContext::OuterRecord,
            "norm-promoted",
            PinnedSignerKey::new("ml-dsa-65", b"\x01hist-logical-key".to_vec())?,
        ),
        Err(SignaturePolicyError::CrossNamespaceKeyReuse {
            existing: SignatureKeyNamespace::Historical01,
            attempted: SignatureKeyNamespace::Current02,
        })
    );

    // Exercise Display on all SignaturePolicyError variants with hostile-input escaping.
    let hostile = format!("\x1b[31m{}\n", "s".repeat(128));
    for err in [
        SignaturePolicyError::InvalidSigner,
        SignaturePolicyError::InvalidAlgorithm,
        SignaturePolicyError::EmptyPublicKey,
        SignaturePolicyError::InvalidPublicKey,
        SignaturePolicyError::DuplicateBinding {
            context: SignatureContext::OuterRecord,
            signer: hostile.clone(),
        },
        SignaturePolicyError::CrossNamespaceKeyReuse {
            existing: SignatureKeyNamespace::Current02,
            attempted: SignatureKeyNamespace::Historical01,
        },
        SignaturePolicyError::HistoricalKeyAlreadyBound {
            existing_context: SignatureContext::LegacyOuterRecord,
            existing_signer: hostile.clone(),
            attempted_context: SignatureContext::EmbeddedLegacyOriginal,
            attempted_signer: hostile,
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
fn pinned_signature_policy_rejects_legacy_relabelling_and_cross_context_confusion()
-> Result<(), Box<dyn std::error::Error>> {
    let ef01 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-01")
        .ok_or("missing EF-01")?;
    let ef05 = FIXTURES
        .iter()
        .find(|f| f.id == "EF-05")
        .ok_or("missing EF-05")?;

    let current_pk = b"pk-current-02-outer";
    let legacy_a_pk = b"pk-legacy-01-signer-a";
    let legacy_b_pk = b"pk-legacy-01-signer-b";
    let legacy_c_pk = b"pk-legacy-01-signer-c";
    let legacy_direct_only_pk = b"pk-legacy-01-direct-only";
    let legacy_embed_only_pk = b"pk-legacy-01-embed-only";

    // Build validly signed inline fixtures for all three contexts.
    let (native_02_val, _, _) = sign_outer_02_record(
        mcj1::parse(ef05.payload)?,
        "current-outer",
        "ml-dsa-65",
        current_pk,
        true,
    )?;
    let native_02_bytes = native_02_val.to_canonical_string()?;

    let (legacy_01_val, _, _) = sign_legacy_01_record(
        mcj1::parse(ef01.payload)?,
        "legacy-a",
        "legacy-alg-a",
        legacy_a_pk,
        true,
    )?;
    let legacy_01_bytes = legacy_01_val.to_canonical_string()?;

    // Detached signature fixtures for both OuterRecord and LegacyOuterRecord.
    let (native_02_detached_val, native_detached_sig, _) = sign_outer_02_record(
        mcj1::parse(ef05.payload)?,
        "current-outer",
        "ml-dsa-65",
        current_pk,
        false,
    )?;
    let native_02_detached_bytes = native_02_detached_val.to_canonical_string()?;
    let (legacy_01_detached_val, legacy_detached_sig, _) = sign_legacy_01_record(
        mcj1::parse(ef01.payload)?,
        "legacy-a",
        "legacy-alg-a",
        legacy_a_pk,
        false,
    )?;
    let legacy_01_detached_bytes = legacy_01_detached_val.to_canonical_string()?;

    let mut backend = KeyedTestBackend::new();
    let _ = backend.insert_detached(native_detached_sig);
    let _ = backend.insert_detached(legacy_detached_sig);

    let mut policy = PinnedSignaturePolicy::new(backend);
    policy.register(
        SignatureContext::OuterRecord,
        "current-outer",
        PinnedSignerKey::new("ml-dsa-65", current_pk.to_vec())?,
    )?;
    for ctx in [
        SignatureContext::LegacyOuterRecord,
        SignatureContext::EmbeddedLegacyOriginal,
    ] {
        policy.register(
            ctx,
            "legacy-a",
            PinnedSignerKey::new("legacy-alg-a", legacy_a_pk.to_vec())?,
        )?;
        policy.register(
            ctx,
            "legacy-b",
            PinnedSignerKey::new("legacy-alg-b", legacy_b_pk.to_vec())?,
        )?;
        // Same algorithm as legacy-a, distinct key: proves signer relabelling fails key check.
        policy.register(
            ctx,
            "legacy-c",
            PinnedSignerKey::new("legacy-alg-a", legacy_c_pk.to_vec())?,
        )?;
    }
    policy.register(
        SignatureContext::LegacyOuterRecord,
        "legacy-direct-only",
        PinnedSignerKey::new("legacy-alg-a", legacy_direct_only_pk.to_vec())?,
    )?;
    policy.register(
        SignatureContext::EmbeddedLegacyOriginal,
        "legacy-embed-only",
        PinnedSignerKey::new("legacy-alg-a", legacy_embed_only_pk.to_vec())?,
    )?;

    // 1. Valid controls across all three contexts (inline and detached).
    let auth_native = verify_evidence_authenticated(native_02_bytes.as_bytes(), &policy)?;
    assert_eq!(
        auth_native.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );
    let auth_native_detached =
        verify_evidence_authenticated(native_02_detached_bytes.as_bytes(), &policy)?;
    assert_eq!(
        auth_native_detached.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );

    let auth_legacy = verify_evidence_authenticated(legacy_01_bytes.as_bytes(), &policy)?;
    assert_eq!(
        auth_legacy.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );
    let auth_legacy_detached =
        verify_evidence_authenticated(legacy_01_detached_bytes.as_bytes(), &policy)?;
    assert_eq!(
        auth_legacy_detached.evidence().signature_verification(),
        SignatureVerificationState::Authenticated
    );

    let import_ctx = LegacyImportContext {
        authority_source: AuthoritySource::Server,
        executed_via: "server-connector".to_owned(),
        import_ref: "import-ref-pinned-policy".to_owned(),
        imported_at: "2026-12-01T01:00:00Z".to_owned(),
        importer: "server-connector:evidence-import".to_owned(),
        import_signer: "current-outer".to_owned(),
        import_algorithm: "ml-dsa-65".to_owned(),
        import_digest: TEST_DIG_3.to_owned(),
        import_signature_value: None,
    };
    let adapted_unsigned =
        adapt_legacy_01_to_02(legacy_01_bytes.as_bytes(), &import_ctx, Some(&policy))?;
    let (adapted_signed, _, _) = sign_outer_02_record(
        adapted_unsigned,
        "current-outer",
        "ml-dsa-65",
        current_pk,
        true,
    )?;
    let adapted_signed_bytes = adapted_signed.to_canonical_string()?;
    let auth_adapted = verify_evidence_authenticated(adapted_signed_bytes.as_bytes(), &policy)?;
    assert_eq!(
        auth_adapted.original_signature_status(),
        Some(OriginalSignatureCheck::Verified)
    );

    // 2. Direct legacy 0.1 relabelling tests (note: legacy 0.1 wire signing payload omits
    //    "signature", so rejection is enforced by verifier-side signer/algorithm/key pinning).
    // 2a. Independent signature.signer relabelling to another registered signer sharing the same
    //     algorithm (fails key binding) and to an unknown signer.
    for relabelled_signer in ["legacy-c", "legacy-b", "unknown-legacy-signer"] {
        let mut mutated = legacy_01_val.clone();
        if let JsonValue::Object(ref mut m) = mutated
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert(
                "signer".to_owned(),
                JsonValue::String(relabelled_signer.to_owned()),
            );
        }
        let encoded = mutated.to_canonical_string()?;
        assert_eq!(
            verify_evidence_authenticated(encoded.as_bytes(), &policy),
            Err(EvidenceError::SignatureVerificationFailed {
                context: SignatureContext::LegacyOuterRecord,
            }),
            "relabelling legacy signature.signer to {relabelled_signer} must fail"
        );
        assert_eq!(
            adapt_legacy_01_to_02(encoded.as_bytes(), &import_ctx, Some(&policy)),
            Err(EvidenceError::SignatureVerificationFailed {
                context: SignatureContext::EmbeddedLegacyOriginal,
            }),
            "adapting legacy record with relabelled signature.signer={relabelled_signer} must fail"
        );
    }

    // 2b. Independent signature.algorithm relabelling (keeps valid signature and legacy-a signer,
    //     mutates only algorithm -> rejected by pinned algorithm mismatch).
    let mut legacy_relabelled_alg = legacy_01_val.clone();
    if let JsonValue::Object(ref mut m) = legacy_relabelled_alg
        && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
    {
        sig.insert(
            "algorithm".to_owned(),
            JsonValue::String("legacy-alg-b".to_owned()),
        );
    }
    let legacy_relabelled_alg_bytes = legacy_relabelled_alg.to_canonical_string()?;
    assert_eq!(
        verify_evidence_authenticated(legacy_relabelled_alg_bytes.as_bytes(), &policy),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::LegacyOuterRecord,
        })
    );
    assert_eq!(
        adapt_legacy_01_to_02(
            legacy_relabelled_alg_bytes.as_bytes(),
            &import_ctx,
            Some(&policy)
        ),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::EmbeddedLegacyOriginal,
        })
    );

    // 2c. Embedded legacy relabelling inside an outer-signed 0.2 imported record:
    //     even if the importing 0.2 authority signs the outer wrapper with a valid Current02 key,
    //     verify_evidence_authenticated MUST reject relabelled embedded legacy signer or algorithm
    //     when original_signature_check == "verified".
    for (field, replacement) in [("signer", "legacy-c"), ("algorithm", "legacy-alg-b")] {
        let mut mutated_orig = legacy_01_val.clone();
        if let JsonValue::Object(ref mut m) = mutated_orig
            && let Some(JsonValue::Object(sig)) = m.get_mut("signature")
        {
            sig.insert(field.to_owned(), JsonValue::String(replacement.to_owned()));
        }
        let mutated_orig_bytes = mutated_orig.to_canonical_string()?;
        // Adapt with None first (unverifiable), then forge original_signature_check = "verified"
        // and re-sign the 0.2 outer envelope with the valid current-outer key.
        let mut forged = adapt_legacy_01_to_02(mutated_orig_bytes.as_bytes(), &import_ctx, None)?;
        if let JsonValue::Object(ref mut m) = forged
            && let Some(JsonValue::Object(prov)) = m.get_mut("import_provenance")
        {
            prov.insert(
                "original_signature_check".to_owned(),
                JsonValue::String("verified".to_owned()),
            );
        }
        let (forged_signed, _, _) =
            sign_outer_02_record(forged, "current-outer", "ml-dsa-65", current_pk, true)?;
        let forged_bytes = forged_signed.to_canonical_string()?;
        assert_eq!(
            verify_evidence_authenticated(forged_bytes.as_bytes(), &policy),
            Err(EvidenceError::SignatureVerificationFailed {
                context: SignatureContext::EmbeddedLegacyOriginal,
            }),
            "embedded legacy relabelling of {field} to {replacement} must fail authentication"
        );
    }

    // 3. Cross-namespace and cross-context rejection in both directions.
    // 3a. Current02 signer/key used on a legacy 0.1 record (LegacyOuterRecord & EmbeddedLegacyOriginal).
    let (legacy_with_current_key, _, _) = sign_legacy_01_record(
        mcj1::parse(ef01.payload)?,
        "current-outer",
        "ml-dsa-65",
        current_pk,
        true,
    )?;
    let legacy_with_current_bytes = legacy_with_current_key.to_canonical_string()?;
    assert_eq!(
        verify_evidence_authenticated(legacy_with_current_bytes.as_bytes(), &policy),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::LegacyOuterRecord,
        })
    );
    assert_eq!(
        adapt_legacy_01_to_02(
            legacy_with_current_bytes.as_bytes(),
            &import_ctx,
            Some(&policy)
        ),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::EmbeddedLegacyOriginal,
        })
    );

    // 3b. Historical01 signer/key used on a 0.2 outer record (OuterRecord).
    let (native_with_historical_key, _, _) = sign_outer_02_record(
        mcj1::parse(ef05.payload)?,
        "legacy-a",
        "legacy-alg-a",
        legacy_a_pk,
        true,
    )?;
    let native_with_historical_bytes = native_with_historical_key.to_canonical_string()?;
    assert_eq!(
        verify_evidence_authenticated(native_with_historical_bytes.as_bytes(), &policy),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );

    // 3c. Cross-legacy-context isolation: LegacyOuterRecord-only signer rejected in
    //     EmbeddedLegacyOriginal, and EmbeddedLegacyOriginal-only signer rejected in
    //     LegacyOuterRecord.
    let (direct_only_record, _, _) = sign_legacy_01_record(
        mcj1::parse(ef01.payload)?,
        "legacy-direct-only",
        "legacy-alg-a",
        legacy_direct_only_pk,
        true,
    )?;
    let direct_only_bytes = direct_only_record.to_canonical_string()?;
    assert!(verify_evidence_authenticated(direct_only_bytes.as_bytes(), &policy).is_ok());
    assert_eq!(
        adapt_legacy_01_to_02(direct_only_bytes.as_bytes(), &import_ctx, Some(&policy)),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::EmbeddedLegacyOriginal,
        })
    );

    let (embed_only_record, _, _) = sign_legacy_01_record(
        mcj1::parse(ef01.payload)?,
        "legacy-embed-only",
        "legacy-alg-a",
        legacy_embed_only_pk,
        true,
    )?;
    let embed_only_bytes = embed_only_record.to_canonical_string()?;
    assert_eq!(
        verify_evidence_authenticated(embed_only_bytes.as_bytes(), &policy),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::LegacyOuterRecord,
        })
    );
    assert!(adapt_legacy_01_to_02(embed_only_bytes.as_bytes(), &import_ctx, Some(&policy)).is_ok());

    // 4. Direct EvidenceSignatureVerifier negative checks on PinnedSignaturePolicy:
    //    domain-prefix enforcement, empty payloads, bad digest format, bad Base64 value,
    //    digest/value mismatch, and missing detached artifact.
    let mut tagged_payload = DOMAIN_EVIDENCE_OUTER_SIGNING_V1.to_vec();
    tagged_payload.extend_from_slice(b"{\"direct\":\"payload\"}");
    let valid_sig_bytes = KeyedTestBackend::sign("ml-dsa-65", current_pk, &tagged_payload);
    let valid_digest = format!("sha256:{}", sha256(&valid_sig_bytes).to_hex());
    let valid_b64 = encode_standard(&valid_sig_bytes);
    assert!(
        policy
            .verify_signature(
                SignatureContext::OuterRecord,
                &tagged_payload,
                &SignatureEnvelope {
                    signer: "current-outer".to_owned(),
                    algorithm: "ml-dsa-65".to_owned(),
                    digest: valid_digest.clone(),
                    value: Some(valid_b64.clone()),
                },
            )
            .is_ok()
    );
    // OuterRecord rejects untagged payloads and bare domain prefix with empty body.
    let untagged_sig = KeyedTestBackend::sign("ml-dsa-65", current_pk, b"direct-payload");
    assert_eq!(
        policy.verify_signature(
            SignatureContext::OuterRecord,
            b"direct-payload",
            &SignatureEnvelope {
                signer: "current-outer".to_owned(),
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
        KeyedTestBackend::sign("ml-dsa-65", current_pk, DOMAIN_EVIDENCE_OUTER_SIGNING_V1);
    assert_eq!(
        policy.verify_signature(
            SignatureContext::OuterRecord,
            DOMAIN_EVIDENCE_OUTER_SIGNING_V1,
            &SignatureEnvelope {
                signer: "current-outer".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: format!("sha256:{}", sha256(&bare_prefix_sig).to_hex()),
                value: Some(encode_standard(&bare_prefix_sig)),
            },
        ),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );
    // Legacy contexts reject empty payloads and payloads carrying the 0.2 outer signing domain tag.
    let legacy_tagged_sig = KeyedTestBackend::sign("legacy-alg-a", legacy_a_pk, &tagged_payload);
    for legacy_ctx in [
        SignatureContext::LegacyOuterRecord,
        SignatureContext::EmbeddedLegacyOriginal,
    ] {
        assert_eq!(
            policy.verify_signature(
                legacy_ctx,
                b"",
                &SignatureEnvelope {
                    signer: "legacy-a".to_owned(),
                    algorithm: "legacy-alg-a".to_owned(),
                    digest: format!("sha256:{}", sha256(&legacy_tagged_sig).to_hex()),
                    value: Some(encode_standard(&legacy_tagged_sig)),
                },
            ),
            Err(EvidenceError::SignatureVerificationFailed {
                context: legacy_ctx,
            })
        );
        assert_eq!(
            policy.verify_signature(
                legacy_ctx,
                &tagged_payload,
                &SignatureEnvelope {
                    signer: "legacy-a".to_owned(),
                    algorithm: "legacy-alg-a".to_owned(),
                    digest: format!("sha256:{}", sha256(&legacy_tagged_sig).to_hex()),
                    value: Some(encode_standard(&legacy_tagged_sig)),
                },
            ),
            Err(EvidenceError::SignatureVerificationFailed {
                context: legacy_ctx,
            })
        );
    }
    assert_eq!(
        policy.verify_signature(
            SignatureContext::OuterRecord,
            b"",
            &SignatureEnvelope {
                signer: "current-outer".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: valid_digest.clone(),
                value: Some(valid_b64.clone()),
            },
        ),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );
    assert_eq!(
        policy.verify_signature(
            SignatureContext::OuterRecord,
            &tagged_payload,
            &SignatureEnvelope {
                signer: "current-outer".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: "not-a-digest".to_owned(),
                value: Some(valid_b64.clone()),
            },
        ),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );
    assert_eq!(
        policy.verify_signature(
            SignatureContext::OuterRecord,
            &tagged_payload,
            &SignatureEnvelope {
                signer: "current-outer".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: valid_digest,
                value: Some("!!!not-base64!!!".to_owned()),
            },
        ),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );
    assert_eq!(
        policy.verify_signature(
            SignatureContext::OuterRecord,
            &tagged_payload,
            &SignatureEnvelope {
                signer: "current-outer".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: TEST_DIG_1.to_owned(),
                value: Some(valid_b64),
            },
        ),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );
    assert_eq!(
        policy.verify_signature(
            SignatureContext::OuterRecord,
            &tagged_payload,
            &SignatureEnvelope {
                signer: "current-outer".to_owned(),
                algorithm: "ml-dsa-65".to_owned(),
                digest: TEST_DIG_1.to_owned(),
                value: None,
            },
        ),
        Err(EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })
    );

    Ok(())
}

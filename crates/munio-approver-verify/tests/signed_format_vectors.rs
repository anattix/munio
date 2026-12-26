//! Frozen known-answer test vectors for all signed and digest-bound canonical formats in
//! `munio-approver-verify`.
//!
//! Every canonical MCJ-1 JSON byte sequence, big-endian `u32` length-prefixed binary preimage, and
//! SHA-256 / SHA-512 digest below was derived independently of `munio-approver-verify` and
//! `munio-contracts` using standard RFC 8785 / MCJ-1 sorted compact JSON serialization, FIPS 180-4
//! SHA-256 / SHA-512, and `u32be(len) || payload` framing. Any unintended drift in field names,
//! domain-separation strings, sorting, optional-field encoding, or binary framing breaks these
//! vectors immediately.

use std::collections::BTreeMap;
use std::error::Error;

use munio_approver_verify::activation::{
    DeviceActivationAssertion, HARDWARE_ACTIVATION_DOMAIN, activation_signature_context,
    encode_activation_assertion_preimage,
};
use munio_approver_verify::enrollment::{
    ApprovalPolicy, ApprovalPolicyInput, ApproverEnrollment, ApproverSetSnapshot, ComponentCustody,
    EnrolledComponentKey, HardwareActivationPolicy, HardwareDeviceAttestationEvidence,
    HardwarePinPolicy, HardwarePresencePolicy, encode_approver_set_auth_subject,
    encode_enrollment_auth_subject,
};
use munio_approver_verify::plan::{compute_target_scope_digests, compute_window_digest};
use munio_approver_verify::subject::{
    ApproverAttestation, AttestationSubjectType, AuthorityScope, AuthorizationSubject,
    AuthorizationSubjectInput, ExecutionWindow, ImpactClass, QuorumSpec,
};
use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::plan::{
    ActionKind, CompiledPlan, PLAN_SCHEMA_VERSION, PlanAction, PlanSnapshot,
};
use munio_crypto::digest::try_sha512;
use munio_crypto::registry::{AssuranceLabel, CryptoProfile, SignatureDomain, SignatureSuite};

type TestResult = Result<(), Box<dyn Error>>;

const VECTOR_TENANT_ID: &str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";

const EXPECTED_HW_ATTESTATION_DIGEST_HEX: &str = "8816649192ec7dcfe79d5ee3808e17083a7585354c455b393ea1cba726644550203c07566063cb4294ad3a340ecfef38d8f1b2d8ab212e4d4e65a89d61e87b31";

const EXPECTED_ENROLLMENT_BINDING_JSON: &str = r#"{"components":[{"algorithm":"ed25519","certified_non_exportable":true,"custody":"hardware-token","enforced_pin_policy":"always","enforced_presence_policy":"always-per-signature","key_id":"alice-ed25519-01","public_key_hex":"1111111111111111111111111111111111111111111111111111111111111111"},{"algorithm":"ml-dsa-65","certified_non_exportable":false,"custody":"tenant-local-sealed-software","enforced_pin_policy":"not-applicable","enforced_presence_policy":"not-applicable","key_id":"alice-mldsa65-01","public_key_hex":"2222222222222222222222222222222222222222222222222222222222222222"}],"domain":"munio/auth01/enrollment/01","key_id":"approver-alice-01","principal_id":"principal:alice","schema_version":"0.1","suite_id":"mns2-ed25519-mldsa65-01"}"#;
const EXPECTED_ENROLLMENT_BINDING_DIGEST_HEX: &str = "a9351f086dba7e7f8c0682d2216b52276b5bac9d6b2c7d5ac321f070112158b8f3e546623b2d02d2281cc41f6b77866fbda4e93699250b152ac0deeca568d3bb";

const EXPECTED_ENROLLMENT_AUTH_JSON: &str = r#"{"device_attestations":[{"component_algorithm":"ed25519","component_key_id":"alice-ed25519-01","evidence_sha512":"sha512:8816649192ec7dcfe79d5ee3808e17083a7585354c455b393ea1cba726644550203c07566063cb4294ad3a340ecfef38d8f1b2d8ab212e4d4e65a89d61e87b31"}],"domain":"munio/auth01/enrollment-auth/01","enrollment_binding_digest":"sha512:a9351f086dba7e7f8c0682d2216b52276b5bac9d6b2c7d5ac321f070112158b8f3e546623b2d02d2281cc41f6b77866fbda4e93699250b152ac0deeca568d3bb","governance_root_epoch":7,"revoked":false,"schema_version":"0.1","tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab"}"#;
const EXPECTED_ENROLLMENT_AUTH_DIGEST_HEX: &str = "8fe2e1bfd0f7a44440bba04bc9db17f09c8d53fab61878abd7d4389f5a82f06c45ab88958adad4d0e0eb379be895bde8686d872d19ec6fc6af43181c3b0252e5";

const EXPECTED_SNAPSHOT_JSON: &str = r#"{"domain":"munio/auth01/approver-set/01","enrollments":[{"components":[{"algorithm":"ed25519","certified_non_exportable":true,"custody":"hardware-token","enforced_pin_policy":"always","enforced_presence_policy":"always-per-signature","key_id":"alice-ed25519-01","public_key_hex":"1111111111111111111111111111111111111111111111111111111111111111"},{"algorithm":"ml-dsa-65","certified_non_exportable":false,"custody":"tenant-local-sealed-software","enforced_pin_policy":"not-applicable","enforced_presence_policy":"not-applicable","key_id":"alice-mldsa65-01","public_key_hex":"2222222222222222222222222222222222222222222222222222222222222222"}],"key_id":"approver-alice-01","principal_id":"principal:alice","revoked":false,"suite_id":"mns2-ed25519-mldsa65-01"},{"components":[{"algorithm":"ed25519","certified_non_exportable":true,"custody":"hardware-token","enforced_pin_policy":"always","enforced_presence_policy":"always-per-signature","key_id":"bob-ed25519-01","public_key_hex":"3333333333333333333333333333333333333333333333333333333333333333"},{"algorithm":"ml-dsa-65","certified_non_exportable":false,"custody":"tenant-local-sealed-software","enforced_pin_policy":"not-applicable","enforced_presence_policy":"not-applicable","key_id":"bob-mldsa65-01","public_key_hex":"4444444444444444444444444444444444444444444444444444444444444444"}],"key_id":"approver-bob-01","principal_id":"principal:bob","revoked":true,"suite_id":"mns2-ed25519-mldsa65-01"}],"schema_version":"0.1","tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab"}"#;
const EXPECTED_SNAPSHOT_DIGEST_HEX: &str = "4c83311d8c4911ded2c056722c942fe90b78a731a109b704444571389454f01bf1e7daf0530f7b0d9ad409f06c4d98f2a89d8313f0f19d0bc70b4e08bc137411";

const EXPECTED_SET_AUTH_JSON: &str = r#"{"approver_set_digest":"sha512:4c83311d8c4911ded2c056722c942fe90b78a731a109b704444571389454f01bf1e7daf0530f7b0d9ad409f06c4d98f2a89d8313f0f19d0bc70b4e08bc137411","domain":"munio/auth01/approver-set-auth/01","governance_root_epoch":7,"schema_version":"0.1","tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab"}"#;
const EXPECTED_SET_AUTH_DIGEST_HEX: &str = "9bd762fb7cbb2c3a7179bee5e043724487d61c59f0285a8eca94d126a724f1406eb7fa60d639ecaeb659794dd0e2b0d7f0805cdf1e61e346db68f0e7ec59737f";

const EXPECTED_POLICY_JSON: &str = r#"{"activation_policy":{"allow_local_sealed_pq_software":true,"max_activation_age_secs":300,"require_certified_non_exportable":true,"require_per_signature_presence":true,"require_pin":true},"assurance_label":"reduced-diversity","domain":"munio/auth01/approval-policy/01","enforce_requester_separation":true,"max_validity_secs":3600,"min_key_set_epoch":5,"min_profile_epoch":4,"min_recovery_generation":1,"min_revocation_epoch":3,"min_trust_epoch":2,"profile":"hybrid-defense-in-depth","quorum":{"m":2,"n":3},"schema_version":"0.1","suite_id":"mns2-ed25519-mldsa65-01","tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab"}"#;
const EXPECTED_POLICY_SHA256_HEX: &str =
    "deca2d85410983921f427aad96f92a82360ea03a36a87b5f35da5b32a9bba80b";
const EXPECTED_POLICY_SHA512_HEX: &str = "84ec4fdaaa92e280050cf3f9c7bfd0f2857089fc12c9ccbf6cdf9a28c7841f2243ae89b279f0dba25dee6134cc62d394c999db0ceaf740cdc8b3f5410f0470ea";

const EXPECTED_SUBJECT_JSON: &str = r#"{"approval_policy_digest":"sha512:84ec4fdaaa92e280050cf3f9c7bfd0f2857089fc12c9ccbf6cdf9a28c7841f2243ae89b279f0dba25dee6134cc62d394c999db0ceaf740cdc8b3f5410f0470ea","approval_policy_revision":"sha256:deca2d85410983921f427aad96f92a82360ea03a36a87b5f35da5b32a9bba80b","approval_refs":["chg-2026-100","ticket-42"],"approver_set_digest":"sha512:4c83311d8c4911ded2c056722c942fe90b78a731a109b704444571389454f01bf1e7daf0530f7b0d9ad409f06c4d98f2a89d8313f0f19d0bc70b4e08bc137411","assurance_label":"reduced-diversity","authority":"tenant","ceremony_id":"ceremony-2026-001","content_digests":["sha256:0101010101010101010101010101010101010101010101010101010101010101","sha256:0202020202020202020202020202020202020202020202020202020202020202"],"domain":"tenant-authorization","expires_at":1760003600,"impact_class":"disruptive-change","issued_at":1760000000,"key_set_epoch":5,"logical_operation":"patch-campaign-promote","nonce_b64":"AQIDBAUGBwgJCgsMDQ4PEA","plan_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","profile_epoch":4,"profile_exception_ref":"sha512:66666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666","profile_selection_ref":null,"quorum":{"m":2,"n":3},"recovery_generation":1,"requester":"principal:requester","required_components":["ed25519","ml-dsa-65"],"revocation_epoch":3,"schema_version":"0.1","secure_plan_digest":"sha512:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","secure_scope_digest":"sha512:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","target_scope_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","trust_epoch":2,"window_digest":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}"#;
const EXPECTED_SUBJECT_DIGEST_HEX: &str = "3ac27a40334056b47211a02c49cb73395931c25f0dba3db29f06bad1ecbc9880f947b7fedc1fcb6495f72ba3fade39f10c50a17ba6840eee651c7a23b2fdb0ff";

const EXPECTED_ACTIVATION_JSON: &str = r#"{"challenge_nonce_hex":"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20","component_custodies":[{"algorithm":"ed25519","certified_non_exportable":true,"custody":"hardware-token","enforced_pin_policy":"always","enforced_presence_policy":"always-per-signature"},{"algorithm":"ml-dsa-65","certified_non_exportable":false,"custody":"tenant-local-sealed-software","enforced_pin_policy":"not-applicable","enforced_presence_policy":"not-applicable"}],"domain":"munio/auth01/hw-activation/01","hardware_component_algorithm":"ed25519","hardware_component_key_id":"alice-ed25519-01","issued_at_unix_secs":1760000010,"key_id":"approver-alice-01","per_signature_presence_verified":true,"pin_verified":true,"principal_id":"principal:alice","schema_version":"0.1","signature_domain":"tenant-authorization","subject_digest":"sha512:3ac27a40334056b47211a02c49cb73395931c25f0dba3db29f06bad1ecbc9880f947b7fedc1fcb6495f72ba3fade39f10c50a17ba6840eee651c7a23b2fdb0ff","suite_id":"mns2-ed25519-mldsa65-01"}"#;
const EXPECTED_ACTIVATION_PREIMAGE_LEN: usize = 1100;
const EXPECTED_ACTIVATION_PREIMAGE_SHA512_HEX: &str = "af3bb22276fdf9539618a9e71ab4946fd923bc91aec41ee1c7a8b543d503f5d9dfaf3bb670803bf192d10c433ba5cc15ffd616e3973c0060c08ce9a2c57a6d82";
const EXPECTED_ACTIVATION_EVIDENCE_DIGEST_HEX: &str = "e0c90d51ccf0affeb36cef19459631be7a69910d7b8013ebc1a605d3601dcbdff4a8cb372fdd765c9c570ecd9b335880e3f36407e623f7567de6c6b6483eaf4d";

const EXPECTED_ATTESTATION_JSON: &str = r#"{"activation_assertion_digest":"sha512:e0c90d51ccf0affeb36cef19459631be7a69910d7b8013ebc1a605d3601dcbdff4a8cb372fdd765c9c570ecd9b335880e3f36407e623f7567de6c6b6483eaf4d","attestation_domain":"munio/auth01/approver/01","enrollment_binding_digest":"sha512:a9351f086dba7e7f8c0682d2216b52276b5bac9d6b2c7d5ac321f070112158b8f3e546623b2d02d2281cc41f6b77866fbda4e93699250b152ac0deeca568d3bb","key_id":"approver-alice-01","signed_at_unix_secs":1760000015,"signer_principal_id":"principal:alice","subject_digest":"sha512:3ac27a40334056b47211a02c49cb73395931c25f0dba3db29f06bad1ecbc9880f947b7fedc1fcb6495f72ba3fade39f10c50a17ba6840eee651c7a23b2fdb0ff","subject_type":"AuthorizationSubject"}"#;
const EXPECTED_ATTESTATION_DIGEST_HEX: &str = "3ff889263a38eeb0a208eed7ba8fca6e0519af7bfeadf7d2e6f7b3415454d3e734cce8fe431c0f8100b7c20d3abf996272583b80feb85de378871522336ebdcf";

const EXPECTED_TARGET_SCOPE_SHA256_HEX: &str =
    "2cab945a0f4777abb8b57f524fae99f8570258d04762961b476fda8f5c98eb46";
const EXPECTED_TARGET_SCOPE_SHA512_HEX: &str = "ea5b7b911b19873f8e025bef7a662fa9895a6700bf46d662f6ccfa988d424eb3741fe404842026de036a6233ceab6d337d32a5b51b83790cde341a05706152f4";

const EXPECTED_WINDOW_NULL_SHA256_HEX: &str =
    "41dc0d24d2dfe03f9b2cac7c5f67ea87332e0fba0e4a22303af067855d9c32f3";
const EXPECTED_WINDOW_NO_ID_SHA256_HEX: &str =
    "2eca8cb344ef850a740a2173ee18399666cecf8c53f76ccb3a437fde96abbebd";
const EXPECTED_WINDOW_WITH_ID_SHA256_HEX: &str =
    "7864f97afedf24c98e38af540367a7a2f51e21f089b84596e942fab1e218d989";

fn sample_alice_enrollment() -> Result<ApproverEnrollment, Box<dyn Error>> {
    Ok(ApproverEnrollment::new(
        PrincipalId::parse("principal:alice")?,
        String::from("approver-alice-01"),
        SignatureSuite::Mns2Ed25519MlDsa65,
        vec![
            EnrolledComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("alice-ed25519-01"),
                public_key: vec![0x11; 32],
                custody: ComponentCustody::HardwareToken,
                certified_non_exportable: true,
                enforced_pin_policy: HardwarePinPolicy::Always,
                enforced_presence_policy: HardwarePresencePolicy::AlwaysPerSignature,
            },
            EnrolledComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("alice-mldsa65-01"),
                public_key: vec![0x22; 32],
                custody: ComponentCustody::TenantLocalSealedSoftware,
                certified_non_exportable: false,
                enforced_pin_policy: HardwarePinPolicy::NotApplicable,
                enforced_presence_policy: HardwarePresencePolicy::NotApplicable,
            },
        ],
        false,
    )?)
}

fn sample_bob_enrollment() -> Result<ApproverEnrollment, Box<dyn Error>> {
    Ok(ApproverEnrollment::new(
        PrincipalId::parse("principal:bob")?,
        String::from("approver-bob-01"),
        SignatureSuite::Mns2Ed25519MlDsa65,
        vec![
            EnrolledComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("bob-ed25519-01"),
                public_key: vec![0x33; 32],
                custody: ComponentCustody::HardwareToken,
                certified_non_exportable: true,
                enforced_pin_policy: HardwarePinPolicy::Always,
                enforced_presence_policy: HardwarePresencePolicy::AlwaysPerSignature,
            },
            EnrolledComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("bob-mldsa65-01"),
                public_key: vec![0x44; 32],
                custody: ComponentCustody::TenantLocalSealedSoftware,
                certified_non_exportable: false,
                enforced_pin_policy: HardwarePinPolicy::NotApplicable,
                enforced_presence_policy: HardwarePresencePolicy::NotApplicable,
            },
        ],
        true,
    )?)
}

fn sample_device_attestation() -> HardwareDeviceAttestationEvidence {
    HardwareDeviceAttestationEvidence {
        component_algorithm: String::from("ed25519"),
        component_key_id: String::from("alice-ed25519-01"),
        attestation_format: String::from("piv-x509"),
        attested_pin_policy: HardwarePinPolicy::Always,
        attested_presence_policy: HardwarePresencePolicy::AlwaysPerSignature,
        certificate_chain_der: vec![
            b"MUNIO-KAT-DEVICE-LEAF-CERT-DER".to_vec(),
            b"MUNIO-KAT-DEVICE-ROOT-CA-DER".to_vec(),
        ],
        attestation_statement: b"MUNIO-KAT-DEVICE-ATTESTATION-STATEMENT-V1".to_vec(),
    }
}

fn sample_policy(tenant_id: &TenantId) -> Result<ApprovalPolicy, Box<dyn Error>> {
    Ok(ApprovalPolicy::new(ApprovalPolicyInput {
        tenant_id: tenant_id.clone(),
        quorum: QuorumSpec::new(2, 3)?,
        enforce_requester_separation: true,
        profile: CryptoProfile::HybridDefenseInDepth,
        suite: SignatureSuite::Mns2Ed25519MlDsa65,
        assurance_label: AssuranceLabel::ReducedDiversity,
        activation_policy: HardwareActivationPolicy {
            require_pin: true,
            require_per_signature_presence: true,
            require_certified_non_exportable: true,
            allow_local_sealed_pq_software: true,
            max_activation_age_secs: 300,
        },
        max_validity_secs: 3600,
        min_recovery_generation: 1,
        min_trust_epoch: 2,
        min_revocation_epoch: 3,
        min_profile_epoch: 4,
        min_key_set_epoch: 5,
    })?)
}

fn sample_subject(
    tenant_id: &TenantId,
    snapshot_digest: Sha512Digest,
    policy: &ApprovalPolicy,
) -> Result<AuthorizationSubject, Box<dyn Error>> {
    Ok(AuthorizationSubject::new(AuthorizationSubjectInput {
        ceremony_id: String::from("ceremony-2026-001"),
        logical_operation: String::from("patch-campaign-promote"),
        nonce_b64: String::from("AQIDBAUGBwgJCgsMDQ4PEA"),
        tenant_id: tenant_id.clone(),
        authority: AuthorityScope::Tenant,
        signature_domain: SignatureDomain::TenantAuthorization,
        plan_digest: Sha256Digest::from_bytes([0xaa; 32]),
        secure_plan_digest: Sha512Digest::from_bytes([0xbb; 64]),
        target_scope_digest: Sha256Digest::from_bytes([0xcc; 32]),
        secure_scope_digest: Sha512Digest::from_bytes([0xdd; 64]),
        impact_class: ImpactClass::DisruptiveChange,
        content_digests: vec![
            Sha256Digest::from_bytes([0x01; 32]),
            Sha256Digest::from_bytes([0x02; 32]),
        ],
        window_digest: Sha256Digest::from_bytes([0xee; 32]),
        approval_refs: vec![String::from("chg-2026-100"), String::from("ticket-42")],
        approval_policy_revision: policy.policy_revision(),
        requester: PrincipalId::parse("principal:requester")?,
        issued_at: 1_760_000_000,
        expires_at: 1_760_003_600,
        recovery_generation: 1,
        trust_epoch: 2,
        revocation_epoch: 3,
        profile_epoch: 4,
        key_set_epoch: 5,
        required_components: vec![String::from("ed25519"), String::from("ml-dsa-65")],
        approver_set_digest: snapshot_digest,
        approval_policy_digest: policy.policy_digest(),
        quorum: QuorumSpec::new(2, 3)?,
        profile_exception_ref: Some(Sha512Digest::from_bytes([0x66; 64])),
        profile_selection_ref: None,
        assurance_label: AssuranceLabel::ReducedDiversity,
    })?)
}

fn append_lp_u32be(out: &mut Vec<u8>, payload: &[u8]) -> Result<(), Box<dyn Error>> {
    let len = u32::try_from(payload.len())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

#[test]
fn vector_device_attestation_and_enrollment_auth_subjects() -> TestResult {
    let tenant_id = TenantId::parse(VECTOR_TENANT_ID)?;
    let evidence = sample_device_attestation();
    let evidence_digest = evidence.evidence_digest()?;
    assert_eq!(evidence_digest.to_hex(), EXPECTED_HW_ATTESTATION_DIGEST_HEX);

    let alice = sample_alice_enrollment()?;
    assert_eq!(
        core::str::from_utf8(alice.binding_canonical_bytes())?,
        EXPECTED_ENROLLMENT_BINDING_JSON
    );
    assert_eq!(
        alice.binding_digest().to_hex(),
        EXPECTED_ENROLLMENT_BINDING_DIGEST_HEX
    );

    let auth_bytes = encode_enrollment_auth_subject(&tenant_id, 7, &alice, &[evidence])?;
    assert_eq!(
        core::str::from_utf8(&auth_bytes)?,
        EXPECTED_ENROLLMENT_AUTH_JSON
    );
    assert_eq!(
        try_sha512(&auth_bytes)?.to_hex(),
        EXPECTED_ENROLLMENT_AUTH_DIGEST_HEX
    );
    Ok(())
}

#[test]
fn vector_approver_set_snapshot_and_governance_auth_subject() -> TestResult {
    let tenant_id = TenantId::parse(VECTOR_TENANT_ID)?;
    let alice = sample_alice_enrollment()?;
    let bob = sample_bob_enrollment()?;

    // Supply reversed order to freeze canonical sorting by (principal_id, key_id).
    let (canonical_bytes, snapshot_digest) =
        ApproverSetSnapshot::canonical_snapshot_bytes(&tenant_id, vec![bob, alice])?;
    assert_eq!(
        core::str::from_utf8(&canonical_bytes)?,
        EXPECTED_SNAPSHOT_JSON
    );
    assert_eq!(snapshot_digest.to_hex(), EXPECTED_SNAPSHOT_DIGEST_HEX);

    let set_auth_bytes = encode_approver_set_auth_subject(&tenant_id, 7, snapshot_digest)?;
    assert_eq!(
        core::str::from_utf8(&set_auth_bytes)?,
        EXPECTED_SET_AUTH_JSON
    );
    assert_eq!(
        try_sha512(&set_auth_bytes)?.to_hex(),
        EXPECTED_SET_AUTH_DIGEST_HEX
    );
    Ok(())
}

#[test]
fn vector_approval_policy_and_authorization_subject() -> TestResult {
    let tenant_id = TenantId::parse(VECTOR_TENANT_ID)?;
    let policy = sample_policy(&tenant_id)?;
    assert_eq!(
        core::str::from_utf8(policy.canonical_bytes())?,
        EXPECTED_POLICY_JSON
    );
    assert_eq!(
        policy.policy_revision().to_hex(),
        EXPECTED_POLICY_SHA256_HEX
    );
    assert_eq!(policy.policy_digest().to_hex(), EXPECTED_POLICY_SHA512_HEX);

    let snapshot_digest = Sha512Digest::from_hex(EXPECTED_SNAPSHOT_DIGEST_HEX)?;
    let subject = sample_subject(&tenant_id, snapshot_digest, &policy)?;
    assert_eq!(
        core::str::from_utf8(subject.canonical_bytes())?,
        EXPECTED_SUBJECT_JSON
    );
    assert_eq!(
        subject.subject_digest().to_hex(),
        EXPECTED_SUBJECT_DIGEST_HEX
    );
    Ok(())
}

#[test]
fn vector_hardware_activation_preimage_context_and_attestation() -> TestResult {
    let alice = sample_alice_enrollment()?;
    let subject_digest = Sha512Digest::from_hex(EXPECTED_SUBJECT_DIGEST_HEX)?;
    let mut challenge_nonce = [0u8; 32];
    for (idx, slot) in challenge_nonce.iter_mut().enumerate() {
        *slot = u8::try_from(idx + 1)?;
    }

    let assertion = DeviceActivationAssertion {
        subject_digest,
        challenge_nonce,
        issued_at_unix_secs: 1_760_000_010,
        principal_id: alice.principal_id().clone(),
        key_id: String::from(alice.key_id()),
        domain: SignatureDomain::TenantAuthorization,
        suite: SignatureSuite::Mns2Ed25519MlDsa65,
        pin_verified: true,
        per_signature_presence_verified: true,
        hardware_component_algorithm: String::from("ed25519"),
        hardware_component_key_id: String::from("alice-ed25519-01"),
        component_custodies: alice
            .components()
            .iter()
            .map(EnrolledComponentKey::custody_record)
            .collect(),
        device_signature: vec![0xA5; 64],
    };

    let mut expected_preimage = Vec::with_capacity(EXPECTED_ACTIVATION_PREIMAGE_LEN);
    append_lp_u32be(
        &mut expected_preimage,
        HARDWARE_ACTIVATION_DOMAIN.as_bytes(),
    )?;
    append_lp_u32be(&mut expected_preimage, b"tenant-authorization")?;
    append_lp_u32be(&mut expected_preimage, b"mns2-ed25519-mldsa65-01")?;
    append_lp_u32be(&mut expected_preimage, b"ed25519")?;
    append_lp_u32be(&mut expected_preimage, EXPECTED_ACTIVATION_JSON.as_bytes())?;
    assert_eq!(expected_preimage.len(), EXPECTED_ACTIVATION_PREIMAGE_LEN);

    let preimage = encode_activation_assertion_preimage(&assertion)?;
    assert_eq!(preimage, expected_preimage);
    assert_eq!(
        try_sha512(&preimage)?.to_hex(),
        EXPECTED_ACTIVATION_PREIMAGE_SHA512_HEX
    );

    assert_eq!(
        activation_signature_context(SignatureDomain::TenantAuthorization, "ed25519")?,
        None
    );
    assert_eq!(
        activation_signature_context(SignatureDomain::TenantAuthorization, "ml-dsa-65")?,
        Some(b"munio/01/hw-activation/tenant-authorization".to_vec())
    );
    assert_eq!(
        activation_signature_context(SignatureDomain::TenantAuthorization, "slh-dsa-sha2-192s")?,
        Some(b"munio/01/hw-activation/tenant-authorization".to_vec())
    );

    let activation_digest = assertion.evidence_digest()?;
    assert_eq!(
        activation_digest.to_hex(),
        EXPECTED_ACTIVATION_EVIDENCE_DIGEST_HEX
    );

    let attestation = ApproverAttestation {
        subject_type: AttestationSubjectType::AuthorizationSubject,
        subject_digest,
        key_id: String::from(alice.key_id()),
        signer_principal_id: alice.principal_id().clone(),
        enrollment_binding_digest: alice.binding_digest(),
        activation_assertion_digest: activation_digest,
        signed_at_unix_secs: 1_760_000_015,
    };
    let attestation_bytes = attestation.to_canonical_bytes()?;
    assert_eq!(
        core::str::from_utf8(&attestation_bytes)?,
        EXPECTED_ATTESTATION_JSON
    );
    assert_eq!(
        try_sha512(&attestation_bytes)?.to_hex(),
        EXPECTED_ATTESTATION_DIGEST_HEX
    );
    let parsed = ApproverAttestation::from_canonical_bytes(&attestation_bytes)?;
    assert_eq!(parsed, attestation);
    Ok(())
}

#[test]
fn vector_plan_target_scope_and_execution_window_digests() -> TestResult {
    let tenant_id = TenantId::parse(VECTOR_TENANT_ID)?;

    // Unsorted and duplicated target inputs must produce the exact deduplicated sorted digests.
    let plan_no_window = CompiledPlan::from_snapshot(PlanSnapshot {
        schema_version: PLAN_SCHEMA_VERSION,
        tenant_id: tenant_id.clone(),
        plan_id: String::from("plan-kat-001"),
        actions: vec![
            PlanAction {
                action_id: String::from("act-1"),
                target: String::from("host:zeta"),
                kind: ActionKind::Converge,
                priority: 1,
                extra_fields: BTreeMap::new(),
            },
            PlanAction {
                action_id: String::from("act-2"),
                target: String::from("host:alpha"),
                kind: ActionKind::Observe,
                priority: 2,
                extra_fields: BTreeMap::new(),
            },
            PlanAction {
                action_id: String::from("act-3"),
                target: String::from("host:zeta"),
                kind: ActionKind::Verify,
                priority: 3,
                extra_fields: BTreeMap::new(),
            },
        ],
        extra_fields: BTreeMap::new(),
    })?;

    let (scope_sha256, scope_sha512) = compute_target_scope_digests(&plan_no_window)?;
    assert_eq!(scope_sha256.to_hex(), EXPECTED_TARGET_SCOPE_SHA256_HEX);
    assert_eq!(scope_sha512.to_hex(), EXPECTED_TARGET_SCOPE_SHA512_HEX);
    assert_eq!(
        compute_window_digest(&plan_no_window)?.to_hex(),
        EXPECTED_WINDOW_NULL_SHA256_HEX
    );

    let mut extra_no_id = BTreeMap::new();
    extra_no_id.insert(
        String::from("execution_window"),
        ExecutionWindow::new(1_760_000_100, 1_760_003_700, None)?.to_json_value()?,
    );
    let plan_window_no_id = CompiledPlan::from_snapshot(PlanSnapshot {
        schema_version: PLAN_SCHEMA_VERSION,
        tenant_id: tenant_id.clone(),
        plan_id: String::from("plan-kat-002"),
        actions: vec![PlanAction {
            action_id: String::from("act-1"),
            target: String::from("host:alpha"),
            kind: ActionKind::Observe,
            priority: 1,
            extra_fields: BTreeMap::new(),
        }],
        extra_fields: extra_no_id,
    })?;
    assert_eq!(
        compute_window_digest(&plan_window_no_id)?.to_hex(),
        EXPECTED_WINDOW_NO_ID_SHA256_HEX
    );

    let mut extra_with_id = BTreeMap::new();
    extra_with_id.insert(
        String::from("execution_window"),
        ExecutionWindow::new(
            1_760_000_100,
            1_760_003_700,
            Some(String::from("maint-2026-w52")),
        )?
        .to_json_value()?,
    );
    let plan_window_with_id = CompiledPlan::from_snapshot(PlanSnapshot {
        schema_version: PLAN_SCHEMA_VERSION,
        tenant_id,
        plan_id: String::from("plan-kat-003"),
        actions: vec![PlanAction {
            action_id: String::from("act-1"),
            target: String::from("host:alpha"),
            kind: ActionKind::Observe,
            priority: 1,
            extra_fields: BTreeMap::new(),
        }],
        extra_fields: extra_with_id,
    })?;
    assert_eq!(
        compute_window_digest(&plan_window_with_id)?.to_hex(),
        EXPECTED_WINDOW_WITH_ID_SHA256_HEX
    );
    Ok(())
}

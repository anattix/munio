//! Comprehensive integration test suite for `munio-host`:
//! - error taxonomy, exit codes, and non-oracle wire-error sanitization;
//! - closed-schema, shell-free `TypedHostCommand` parsing, path confinement, and octal mode rules;
//! - independent `WorkItem` re-verification (`WorkItemStepReverifier`, `bind_verified_work_item`,
//!   and defense-in-depth binding validation);
//! - full `HostAdapterServer` lifecycle including peer-ACL-first admission, full-lifecycle
//!   concurrency permits, policy `value_digest` integrity, monotonic deadline enforcement,
//!   backend output validation, audit logging, and end-to-end `HostIpcClient` vertical slice.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use munio_approver_verify::activation::{
    DeviceActivationAssertion, activation_signature_context, encode_activation_assertion_preimage,
};
use munio_approver_verify::enrollment::{
    ApprovalPolicy, ApprovalPolicyInput, ApproverEnrollment, ApproverSetSnapshot, ComponentCustody,
    DeviceAttestationVerifier, EnrolledComponentKey, HardwareActivationPolicy,
    HardwareDeviceAttestationEvidence, HardwarePinPolicy, HardwarePresencePolicy,
    SignedApproverEnrollment, VerifiedApproverEnrollment, encode_approver_set_auth_subject,
    encode_enrollment_auth_subject,
};
use munio_approver_verify::error::ApproverError;
use munio_approver_verify::plan::{
    ConservativeImpactClassifier, compute_target_scope_digests, compute_window_digest,
    extract_plan_content_digests,
};
use munio_approver_verify::subject::{
    ApproverAttestation, AttestationSubjectType, AuthorityScope, AuthorizationSubject,
    AuthorizationSubjectInput, ImpactClass, QuorumSpec,
};
use munio_approver_verify::verifier::{SignedApproval, TrustedEpochFloors, VerificationContext};
use munio_contracts::digest::{DomainTag, Sha256Digest, Sha512Digest};
use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_contracts::plan::{
    ActionKind, CompiledPlan, PLAN_SCHEMA_VERSION, PlanAction, PlanSnapshot,
};
use munio_crypto::digest::{try_sha256, try_sha512, try_sha512_domain, try_sha512_parts};
use munio_crypto::registry::{AssuranceLabel, CryptoProfile, SignatureDomain, SignatureSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, ComponentSignature, GovernanceTrustRoot, GovernanceTrustRootEntry,
    GovernanceTrustRootRegister, TrustedComponentKey, encode_signature_preimage, signature_context,
};
use munio_execution::aggregates::{ExecutionLease, MAX_EXECUTION_LEASE_DURATION_SECS};
use munio_execution::error::ExecutionError;
use munio_execution::host_ipc::{
    AuthorizedHostStepRequest, FixedHostIpcClock, HOST_IPC_PROTOCOL_VERSION, HostIpcAclPolicy,
    HostIpcAuthContext, HostIpcAuthorization, HostIpcClient, HostIpcClockProvider,
    HostIpcClockSample, HostIpcFrameReadError, HostIpcInboundFramePort, HostIpcLeaseBinding,
    HostIpcMonotonicClock, HostIpcReplayGuard, HostIpcServerAclPolicy, HostIpcTransport,
    HostStepOutcome, HostStepRequest, HostStepResponse, InMemoryHostIpcLeaseLookup, PeerIdentity,
    TypedHostAction, authorize_and_decode_request, compute_host_step_commitment, decode_frame,
    encode_frame, encode_host_ipc_authorization_subject, format_host_step_commitment_metadata,
};
use munio_execution::work_item::{
    HOST_STEP_COMMITMENT_KEY, QuorumAuthorizationBundle, SafetyGateVerdict, VerifiedWorkItem,
    WorkItem, WorkItemPayload, WorkItemVerificationContext, encode_delivery_binding_subject,
    verify_work_item,
};
use munio_host::{
    ApplyPolicySettingCommand, DEFAULT_IN_MEMORY_AUDIT_SINK_CAPACITY,
    DEFAULT_MAX_PEER_REJECTION_AUDITS_PER_WINDOW, DEFAULT_PEER_REJECTION_AUDIT_WINDOW_MICROS,
    DETAIL_CODE_AUDIT_RECORD_FAILED, DETAIL_CODE_BACKEND_EXECUTION_FAILED,
    DETAIL_CODE_DISPATCH_CANCELLED, DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED,
    DETAIL_CODE_EVIDENCE_HASH_FAILED, DETAIL_CODE_INVALID_BACKEND_OUTCOME,
    DETAIL_CODE_INVALID_COMMAND_PARAMS, DETAIL_CODE_REVERIFICATION_DENIED,
    DOMAIN_HOST_POLICY_VALUE_SHA512_TAG, DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG,
    DOMAIN_HOST_STEP_COMMITMENT_SHA512_TAG, FactScope, FileModeOctal, FileOperation,
    FileTargetPolicy, HostAdapterServer, HostAdapterServerConfig, HostAuditEvent, HostAuditSink,
    HostCommandPolicy, HostConnectionOutcome, HostError, HostEvidenceHasher, HostFilePath,
    HostIpcServerConnection, HostManagedRoot, HostPathKind, HostSecondaryFailureStats,
    HostStepBackend, HostStepExecutionContext, HostStepExecutionOutput, HostStepReverifier,
    InMemoryHostAuditSink, IndependentWorkItemVerifier, InspectFactsCommand, MAX_FACT_INCLUDE_KEYS,
    MAX_FILE_TARGET_POLICY_IDENTITIES, MAX_FILE_TARGET_POLICY_ROOTS, MAX_HOST_FILE_PATH_LEN,
    MAX_HOST_SERVER_CONCURRENCY, MAX_IN_MEMORY_AUDIT_SINK_CAPACITY, MAX_OWNER_GROUP_LEN,
    MAX_PACKAGE_TARGET_POLICY_ENTRIES, MAX_PACKAGE_TOKEN_LEN,
    MAX_PEER_REJECTION_AUDIT_WINDOW_MICROS, MAX_PEER_REJECTION_AUDITS_PER_WINDOW,
    MAX_POLICY_SETTING_KEY_LEN, MAX_POLICY_SETTING_POLICY_PREFIXES, MAX_POLICY_STRING_LEN,
    MAX_POLICY_VALUE_DEPTH, MAX_POLICY_VALUE_NODES, MAX_POSTCONDITION_SUBJECT_LEN,
    MAX_POSTCONDITION_VALUE_LEN, MAX_REBOOT_DELAY_SECS, MAX_REQUEST_DEADLINE_MICROS,
    MAX_SATURATION_REJECTION_WRITE_DEADLINE_MICROS, MAX_SERVICE_NAME_LEN,
    MAX_SERVICE_TARGET_POLICY_ENTRIES, ManageFileCommand, ManagePackageCommand,
    ManageServiceCommand, PackageManagerKind, PackageOperation, PackageTargetName,
    PackageTargetPolicy, PeerRejectionAuditPolicy, PolicyBackendKind, PolicySettingOperation,
    PolicySettingPolicy, PolicySettingPrefix, PostconditionCheckKind, RebootPolicy,
    ScheduleRebootCommand, ServiceDesiredState, ServiceManagerKind, ServiceTargetName,
    ServiceTargetPolicy, TypedHostCommand, VerifiedHostStep, VerifiedWorkItemBinding,
    VerifyPostconditionCommand, WIRE_ERROR_MALFORMED_FRAME, WIRE_ERROR_REQUEST_DENIED,
    WorkItemStepReverifier, action_matches_plan_kind, bind_verified_work_item,
    decode_wire_error_frame, encode_wire_error_frame, is_protected_package_name,
    is_protected_policy_setting_key, is_protected_service_name, sanitize_wire_error,
};
use munio_kernel::lease::{LeaseEpochState, LeaseWindow};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type SigningKeyTuple = (String, String, Vec<u8>);

const BASE_NOW_UNIX: u64 = 1_700_000_500;
const DEFAULT_TENANT_STR: &str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
const ALT_TENANT_STR: &str = "0193a8b2-7c4d-7e02-8a9b-fedcba987654";

fn tenant_a() -> Result<TenantId, Box<dyn std::error::Error>> {
    Ok(TenantId::parse(DEFAULT_TENANT_STR)?)
}

fn tenant_b() -> Result<TenantId, Box<dyn std::error::Error>> {
    Ok(TenantId::parse(ALT_TENANT_STR)?)
}

fn sha512_of(bytes: &[u8]) -> Result<Sha512Digest, Box<dyn std::error::Error>> {
    Ok(try_sha512(bytes)?)
}

fn sha512_hex(bytes: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    Ok(try_sha512(bytes)?.to_hex())
}

fn cap_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| String::from(*s)).collect()
}

fn params_from(entries: &[(&str, JsonValue)]) -> BTreeMap<String, JsonValue> {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert((*k).to_owned(), v.clone());
    }
    map
}

// ============================================================================
// Deterministic pure-Rust cryptographic verifier & SHA-512 hasher
// ============================================================================

struct TestVerifier;

impl TestVerifier {
    fn derive_pk(algorithm: &str, secret: &[u8]) -> Vec<u8> {
        try_sha512_parts(&[b"host-verify-pk", algorithm.as_bytes(), secret])
            .map(|d| d.as_bytes()[..32].to_vec())
            .unwrap_or_default()
    }

    fn compute_sig(
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Vec<u8> {
        let ctx_flag = [u8::from(context.is_some())];
        let ctx_bytes = context.unwrap_or(b"");
        try_sha512_parts(&[
            b"host-verify-sig",
            algorithm.as_bytes(),
            public_key,
            &ctx_flag,
            ctx_bytes,
            message,
        ])
        .map(|d| d.as_bytes()[..32].to_vec())
        .unwrap_or_default()
    }

    fn sign_envelope(
        domain: SignatureDomain,
        suite: SignatureSuite,
        canonical_subject: Vec<u8>,
        keys: &[SigningKeyTuple],
    ) -> Result<CoSignatureEnvelope, Box<dyn std::error::Error>> {
        let subject_sha256: Sha256Digest = try_sha256(&canonical_subject)?;
        let subject_sha512 = try_sha512(&canonical_subject)?;
        let mut components = Vec::new();
        for (alg, key_id, secret) in keys {
            let pk = Self::derive_pk(alg, secret);
            let ctx = signature_context(domain, alg)?;
            let preimage = encode_signature_preimage(domain, suite, alg, &canonical_subject)?;
            let signature = Self::compute_sig(alg, &pk, &preimage, ctx);
            components.push(ComponentSignature {
                algorithm: alg.clone(),
                key_id: key_id.clone(),
                signature,
            });
        }
        Ok(CoSignatureEnvelope {
            domain,
            suite,
            subject_sha256,
            subject_sha512,
            canonical_subject,
            components,
        })
    }
}

impl SignatureVerifier for TestVerifier {
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool {
        Self::compute_sig(algorithm, public_key, message, context) == signature
    }
}

fn make_keys(
    prefix: &str,
    suite: SignatureSuite,
) -> (Vec<TrustedComponentKey>, Vec<SigningKeyTuple>) {
    let mut trusted = Vec::new();
    let mut signing = Vec::new();
    for (idx, alg) in suite.component_algorithms().iter().enumerate() {
        let kid = format!("{prefix}-key-{idx}");
        let sk = format!("{prefix}-sk-{alg}-{idx}").into_bytes();
        let pk = TestVerifier::derive_pk(alg, &sk);
        trusted.push(TrustedComponentKey {
            algorithm: String::from(*alg),
            key_id: kid.clone(),
            public_key: pk,
        });
        signing.push((String::from(*alg), kid, sk));
    }
    (trusted, signing)
}

struct CryptoEvidenceHasher;

impl HostEvidenceHasher for CryptoEvidenceHasher {
    fn sha512_domain(
        &self,
        domain: DomainTag<'_>,
        canonical_bytes: &[u8],
    ) -> Result<Sha512Digest, HostError> {
        try_sha512_domain(domain, canonical_bytes)
            .map_err(|_| HostError::Transport("sha512_domain failed"))
    }
}

struct FailingEvidenceHasher;

impl HostEvidenceHasher for FailingEvidenceHasher {
    fn sha512_domain(
        &self,
        _domain: DomainTag<'_>,
        _canonical_bytes: &[u8],
    ) -> Result<Sha512Digest, HostError> {
        Err(HostError::Transport("injected hasher failure"))
    }
}

// ============================================================================
// Fixture builders for WorkItem, HostStepRequest, Server, and Connections
// ============================================================================

struct FixedMonoClock(u64);

impl HostIpcMonotonicClock for FixedMonoClock {
    fn now_monotonic_micros(&self) -> u64 {
        self.0
    }
}

struct SteppingMonoClock {
    samples: Vec<u64>,
    idx: Cell<usize>,
}

impl SteppingMonoClock {
    fn new(samples: Vec<u64>) -> Self {
        Self {
            samples,
            idx: Cell::new(0),
        }
    }
}

impl HostIpcMonotonicClock for SteppingMonoClock {
    fn now_monotonic_micros(&self) -> u64 {
        let cur = self.idx.get();
        let val = self
            .samples
            .get(cur)
            .or_else(|| self.samples.last())
            .copied()
            .unwrap_or(0);
        if cur + 1 < self.samples.len() {
            self.idx.set(cur + 1);
        }
        val
    }
}

struct FailingWallClock;

impl HostIpcClockProvider for FailingWallClock {
    fn sample_host_ipc_clock(&self) -> Result<HostIpcClockSample, ExecutionError> {
        Err(ExecutionError::AuthDenied("clock unavailable"))
    }
}

#[derive(Clone)]
struct TestWorkItemSpec {
    tenant_id: TenantId,
    operation_id: String,
    step_id: String,
    target_id: String,
    lease_id: String,
    executor_id: String,
    action_kind: ActionKind,
    lease_window: LeaseWindow,
    plan_window: Option<(u64, u64)>,
    step_commitment: Option<Sha512Digest>,
}

impl TestWorkItemSpec {
    fn observe_default() -> Result<Self, Box<dyn std::error::Error>> {
        let default_params =
            params_from(&[("scope", JsonValue::String(String::from("system-summary")))]);
        let default_commitment =
            compute_host_step_commitment(TypedHostAction::InspectFacts, &default_params)?;
        Ok(Self {
            tenant_id: tenant_a()?,
            operation_id: String::from("op-host-01"),
            step_id: String::from("step-host-01"),
            target_id: String::from("host-target-01"),
            lease_id: String::from("lease-host-01"),
            executor_id: String::from("worker-exec-01"),
            action_kind: ActionKind::Observe,
            lease_window: LeaseWindow {
                issued_at_unix: BASE_NOW_UNIX - 100,
                expires_at_unix: BASE_NOW_UNIX + 900,
                max_duration_secs: 1_800,
            },
            plan_window: None,
            step_commitment: Some(default_commitment),
        })
    }

    fn with_step_commitment(
        mut self,
        action: TypedHostAction,
        params: &BTreeMap<String, JsonValue>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        self.step_commitment = Some(compute_host_step_commitment(action, params)?);
        Ok(self)
    }
}

struct TestDeviceAttestationVerifier {
    expected_root_der: Vec<u8>,
}

impl TestDeviceAttestationVerifier {
    fn new() -> Self {
        Self {
            expected_root_der: b"TRUSTED-HOST-HSM-ROOT-CA-DER".to_vec(),
        }
    }

    fn make_statement(
        tenant_id: &TenantId,
        principal_id: &PrincipalId,
        component: &EnrolledComponentKey,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let d = try_sha512_parts(&[
            b"host-hw-attest-stmt",
            tenant_id.as_str().as_bytes(),
            principal_id.as_str().as_bytes(),
            component.algorithm.as_bytes(),
            component.key_id.as_bytes(),
            &component.public_key,
            component.custody.as_str().as_bytes(),
            &[u8::from(component.certified_non_exportable)],
            component.enforced_pin_policy.as_str().as_bytes(),
            component.enforced_presence_policy.as_str().as_bytes(),
        ])?;
        Ok(d.as_bytes().to_vec())
    }

    fn make_evidence(
        &self,
        tenant_id: &TenantId,
        principal_id: &PrincipalId,
        component: &EnrolledComponentKey,
    ) -> Result<HardwareDeviceAttestationEvidence, Box<dyn std::error::Error>> {
        Ok(HardwareDeviceAttestationEvidence {
            component_algorithm: component.algorithm.clone(),
            component_key_id: component.key_id.clone(),
            attestation_format: String::from("hsm-key-attestation"),
            attested_pin_policy: component.enforced_pin_policy,
            attested_presence_policy: component.enforced_presence_policy,
            certificate_chain_der: vec![
                b"LEAF-HOST-DEVICE-CERT-DER".to_vec(),
                self.expected_root_der.clone(),
            ],
            attestation_statement: Self::make_statement(tenant_id, principal_id, component)?,
        })
    }
}

impl DeviceAttestationVerifier for TestDeviceAttestationVerifier {
    fn verify_device_attestation(
        &self,
        tenant_id: &TenantId,
        principal_id: &PrincipalId,
        component: &EnrolledComponentKey,
        evidence: &HardwareDeviceAttestationEvidence,
    ) -> Result<(), ApproverError> {
        evidence.validate_structure()?;
        if evidence.certificate_chain_der.last() != Some(&self.expected_root_der) {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "untrusted device attestation root",
            ));
        }
        let expected_stmt = Self::make_statement(tenant_id, principal_id, component)
            .map_err(|_| ApproverError::CanonicalEncode("failed to derive statement"))?;
        if evidence.attestation_statement != expected_stmt {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "device attestation statement mismatch",
            ));
        }
        Ok(())
    }
}

struct QuorumFixture {
    trust_root: GovernanceTrustRoot,
    snapshot: ApproverSetSnapshot,
    policy: ApprovalPolicy,
    subject: AuthorizationSubject,
    approvals: Vec<SignedApproval>,
}

fn build_converge_quorum_fixture(
    tenant_id: &TenantId,
    operation_id: &str,
    plan: &CompiledPlan,
    plan_digest: Sha512Digest,
    impact: ImpactClass,
    now_unix: u64,
    suite: SignatureSuite,
) -> Result<QuorumFixture, Box<dyn std::error::Error>> {
    let gov_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (gov_trusted, gov_signing) = make_keys("gov-host", gov_suite);
    let reg =
        GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
            root_epoch: 1,
            governance_suite: gov_suite,
            trusted_keys: gov_trusted,
        }])?;
    let trust_root = reg.resolve_epoch(1).ok_or("missing trust root")?.clone();
    let dev = TestDeviceAttestationVerifier::new();

    let mut members = Vec::new();
    let mut member_keys = Vec::new();
    for (principal, key_id) in [
        ("alice@hospital.example", "key:alice"),
        ("bob@hospital.example", "key:bob"),
    ] {
        let principal_id = PrincipalId::parse(principal)?;
        let mut components = Vec::new();
        let mut signing_keys = Vec::new();
        let mut device_attestations = Vec::new();
        for (idx, alg) in suite.component_algorithms().iter().enumerate() {
            let comp_kid = format!("{key_id}:{alg}:{idx}");
            let sk = format!("sk:{principal}:{key_id}:{alg}").into_bytes();
            let pk = TestVerifier::derive_pk(alg, &sk);
            let custody = if suite.is_classical_component(alg) {
                ComponentCustody::HardwareToken
            } else {
                ComponentCustody::TenantHsm
            };
            let comp = EnrolledComponentKey {
                algorithm: String::from(*alg),
                key_id: comp_kid.clone(),
                public_key: pk,
                custody,
                certified_non_exportable: true,
                enforced_pin_policy: HardwarePinPolicy::Always,
                enforced_presence_policy: HardwarePresencePolicy::AlwaysPerSignature,
            };
            device_attestations.push(dev.make_evidence(tenant_id, &principal_id, &comp)?);
            components.push(comp);
            signing_keys.push((String::from(*alg), comp_kid, sk));
        }
        let enrollment =
            ApproverEnrollment::new(principal_id, String::from(key_id), suite, components, false)?;
        let auth_subject = encode_enrollment_auth_subject(
            tenant_id,
            trust_root.root_epoch(),
            &enrollment,
            &device_attestations,
        )?;
        let governance_envelope = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            trust_root.governance_suite(),
            auth_subject,
            &gov_signing,
        )?;
        let verified = VerifiedApproverEnrollment::verify(
            SignedApproverEnrollment {
                tenant_id: tenant_id.clone(),
                enrollment,
                device_attestations,
                governance_envelope,
            },
            &trust_root,
            0,
            None,
            &dev,
            &TestVerifier,
        )?;
        members.push(verified);
        member_keys.push(signing_keys);
    }

    let raw: Vec<ApproverEnrollment> = members.iter().map(|v| v.enrollment().clone()).collect();
    let (_, snap_digest) = ApproverSetSnapshot::canonical_snapshot_bytes(tenant_id, raw)?;
    let snap_subject =
        encode_approver_set_auth_subject(tenant_id, trust_root.root_epoch(), snap_digest)?;
    let snap_env = TestVerifier::sign_envelope(
        SignatureDomain::TrustRootUpdate,
        trust_root.governance_suite(),
        snap_subject,
        &gov_signing,
    )?;
    let snapshot = ApproverSetSnapshot::verify_signed(
        tenant_id.clone(),
        members.clone(),
        &snap_env,
        &trust_root,
        0,
        None,
        &TestVerifier,
    )?;

    let policy = ApprovalPolicy::new(ApprovalPolicyInput {
        tenant_id: tenant_id.clone(),
        quorum: QuorumSpec::new(2, 2)?,
        enforce_requester_separation: true,
        profile: CryptoProfile::HybridDefenseInDepth,
        suite,
        assurance_label: AssuranceLabel::FullDiversity,
        activation_policy: HardwareActivationPolicy {
            require_pin: true,
            require_per_signature_presence: true,
            require_certified_non_exportable: true,
            allow_local_sealed_pq_software: false,
            max_activation_age_secs: 60,
        },
        max_validity_secs: 3_600,
        min_recovery_generation: 0,
        min_trust_epoch: 1,
        min_revocation_epoch: 1,
        min_profile_epoch: 0,
        min_key_set_epoch: 1,
    })?;

    let quorum_issued_at = now_unix.saturating_sub(10);
    let (ts256, ts512) = compute_target_scope_digests(plan)?;
    let p = policy.fields();
    let subject = AuthorizationSubject::new(AuthorizationSubjectInput {
        ceremony_id: String::from("ceremony:host-001"),
        logical_operation: String::from(operation_id),
        nonce_b64: String::from("YWJjZGVmZ2hpamtsbW5vcA"),
        tenant_id: tenant_id.clone(),
        authority: AuthorityScope::Tenant,
        signature_domain: SignatureDomain::TenantAuthorization,
        plan_digest: try_sha256(plan.canonical_bytes())?,
        secure_plan_digest: plan_digest,
        target_scope_digest: ts256,
        secure_scope_digest: ts512,
        impact_class: impact,
        content_digests: extract_plan_content_digests(plan)?,
        window_digest: compute_window_digest(plan)?,
        approval_refs: vec![String::from("CHG-8700")],
        approval_policy_revision: policy.policy_revision(),
        requester: PrincipalId::parse("requester@hospital.example")?,
        issued_at: quorum_issued_at,
        expires_at: quorum_issued_at + 3_600,
        recovery_generation: 0,
        trust_epoch: 1,
        revocation_epoch: 1,
        profile_epoch: 0,
        key_set_epoch: 1,
        required_components: suite
            .component_algorithms()
            .iter()
            .map(|s| String::from(*s))
            .collect(),
        approver_set_digest: snapshot.snapshot_digest(),
        approval_policy_digest: policy.policy_digest(),
        quorum: p.quorum,
        profile_exception_ref: None,
        profile_selection_ref: None,
        assurance_label: p.assurance_label,
    })?;

    let mut approvals = Vec::new();
    for (idx, (member, keys)) in members.iter().zip(member_keys.iter()).enumerate() {
        let e = member.enrollment();
        let hw_comp = e
            .components()
            .iter()
            .find(|c| c.custody.is_hardware_backed())
            .ok_or("missing hw component")?;
        let mut nonce = [0u8; 32];
        let nh = try_sha512_parts(&[
            b"host-test-nonce",
            e.principal_id().as_str().as_bytes(),
            &(idx as u32).to_le_bytes(),
        ])?;
        nonce.copy_from_slice(&nh.as_bytes()[..32]);
        let mut assertion = DeviceActivationAssertion {
            subject_digest: subject.subject_digest(),
            challenge_nonce: nonce,
            issued_at_unix_secs: quorum_issued_at,
            principal_id: e.principal_id().clone(),
            key_id: String::from(e.key_id()),
            domain: SignatureDomain::TenantAuthorization,
            suite,
            pin_verified: true,
            per_signature_presence_verified: true,
            hardware_component_algorithm: hw_comp.algorithm.clone(),
            hardware_component_key_id: hw_comp.key_id.clone(),
            component_custodies: e
                .components()
                .iter()
                .map(EnrolledComponentKey::custody_record)
                .collect(),
            device_signature: Vec::new(),
        };
        let preimage = encode_activation_assertion_preimage(&assertion)?;
        let ctx =
            activation_signature_context(SignatureDomain::TenantAuthorization, &hw_comp.algorithm)?;
        assertion.device_signature = TestVerifier::compute_sig(
            &hw_comp.algorithm,
            &hw_comp.public_key,
            &preimage,
            ctx.as_deref(),
        );
        let att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: subject.subject_digest(),
            key_id: String::from(e.key_id()),
            signer_principal_id: e.principal_id().clone(),
            enrollment_binding_digest: e.binding_digest(),
            activation_assertion_digest: assertion.evidence_digest()?,
            signed_at_unix_secs: quorum_issued_at,
        };
        let envelope = TestVerifier::sign_envelope(
            SignatureDomain::TenantAuthorization,
            suite,
            att.to_canonical_bytes()?,
            keys,
        )?;
        approvals.push(SignedApproval {
            envelope,
            activation_assertion: assertion,
        });
    }

    Ok(QuorumFixture {
        trust_root,
        snapshot,
        policy,
        subject,
        approvals,
    })
}

fn build_verified_work_item(
    spec: &TestWorkItemSpec,
    verify_now_unix: u64,
) -> Result<(VerifiedWorkItem, Sha512Digest), Box<dyn std::error::Error>> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (trusted, signing) = make_keys("deliv", suite);
    let caps = cap_set(&["host.ipc"]);

    let mut extra_fields = BTreeMap::new();
    let pkg_digest = try_sha256(b"host-plan-content-1")?;
    extra_fields.insert(
        String::from("content_digests"),
        JsonValue::Array(vec![JsonValue::String(format!(
            "sha256:{}",
            pkg_digest.to_hex()
        ))]),
    );
    if let Some((start_unix, end_unix)) = spec.plan_window {
        let mut win = BTreeMap::new();
        win.insert(
            String::from("start_unix_secs"),
            JsonValue::Int(i64::try_from(start_unix)?),
        );
        win.insert(
            String::from("end_unix_secs"),
            JsonValue::Int(i64::try_from(end_unix)?),
        );
        extra_fields.insert(String::from("execution_window"), JsonValue::Object(win));
    }

    let mut action_extra_fields = BTreeMap::new();
    if let Some(commitment) = spec.step_commitment {
        action_extra_fields.insert(
            String::from(HOST_STEP_COMMITMENT_KEY),
            format_host_step_commitment_metadata(commitment),
        );
    }

    let plan = CompiledPlan::from_snapshot(PlanSnapshot {
        schema_version: PLAN_SCHEMA_VERSION,
        tenant_id: spec.tenant_id.clone(),
        plan_id: String::from("plan-host-01"),
        actions: vec![PlanAction {
            action_id: spec.step_id.clone(),
            target: spec.target_id.clone(),
            kind: spec.action_kind,
            priority: 1,
            extra_fields: action_extra_fields,
        }],
        extra_fields,
    })?;
    let plan_digest = try_sha512(plan.canonical_bytes())?;

    let impact = match spec.action_kind {
        ActionKind::Observe | ActionKind::Verify => ImpactClass::Observe,
        ActionKind::Converge => ImpactClass::DisruptiveChange,
        _ => return Err("unexpected ActionKind variant".into()),
    };

    let quorum_fixture = if impact.requires_tenant_quorum() {
        Some(build_converge_quorum_fixture(
            &spec.tenant_id,
            &spec.operation_id,
            &plan,
            plan_digest,
            impact,
            verify_now_unix,
            suite,
        )?)
    } else {
        None
    };

    let lease = ExecutionLease::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.executor_id.clone(),
        LeaseEpochState {
            campaign_epoch: 1,
            recovery_generation: 0,
            window: spec.lease_window,
        },
        300,
        false,
    )?;

    let canonical_subject = encode_delivery_binding_subject(
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        plan_digest,
        impact,
        &lease,
        &caps,
        None,
    )?;
    let delivery_envelope = TestVerifier::sign_envelope(
        SignatureDomain::Delivery,
        suite,
        canonical_subject,
        &signing,
    )?;

    let item = WorkItem {
        tenant_id: spec.tenant_id.clone(),
        operation_id: spec.operation_id.clone(),
        step_id: spec.step_id.clone(),
        target_id: spec.target_id.clone(),
        impact_class: impact,
        payload: WorkItemPayload::Clear {
            compiled_plan: plan,
        },
        lease,
        required_capabilities: caps.clone(),
        delivery_envelope,
    };

    let root_binding = quorum_fixture.as_ref().map(|qf| qf.trust_root.binding());
    let vctx = quorum_fixture.as_ref().map(|qf| VerificationContext {
        logical_operation: &spec.operation_id,
        expected_authority: AuthorityScope::Tenant,
        expected_domain: SignatureDomain::TenantAuthorization,
        expected_approver_set_digest: qf.snapshot.snapshot_digest(),
        expected_approval_policy_digest: qf.policy.policy_digest(),
        min_epochs: TrustedEpochFloors::from_policy(&qf.policy),
        now: verify_now_unix,
        impact_classifier: &ConservativeImpactClassifier,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: root_binding.as_ref(),
        verifier: &TestVerifier,
    });
    let quorum_bundle = match (quorum_fixture.as_ref(), vctx.as_ref()) {
        (Some(qf), Some(vc)) => Some(QuorumAuthorizationBundle {
            subject: &qf.subject,
            snapshot: &qf.snapshot,
            policy: &qf.policy,
            approvals: &qf.approvals,
            verification_ctx: vc,
        }),
        _ => None,
    };

    let ctx = WorkItemVerificationContext {
        local_executor_id: &spec.executor_id,
        available_capabilities: &caps,
        impact_classifier: &ConservativeImpactClassifier,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_delivery_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        delivery_trusted_keys: &trusted,
        signature_verifier: &TestVerifier,
        now_unix: verify_now_unix,
        clock_uncertainty_secs: 5,
        offline: false,
        offline_elapsed_secs: 0,
        external_horizon_unix: None,
        min_campaign_epoch: 1,
        min_recovery_generation: 0,
        max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        safety_verdict: SafetyGateVerdict::Allow,
        quorum_bundle,
    };
    let verified = verify_work_item(&item, &ctx)?;
    Ok((verified, plan_digest))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Test helper builds a signed HostStepRequest with explicit fields"
)]
fn make_signed_request(
    request_id: &str,
    tenant_id: &TenantId,
    operation_id: &str,
    step_id: &str,
    target_id: &str,
    adapter_host_id: &str,
    executor_id: &str,
    lease_id: &str,
    plan_digest: Sha512Digest,
    action: TypedHostAction,
    params: BTreeMap<String, JsonValue>,
    issued_at_unix: u64,
    expires_at_unix: u64,
    suite: SignatureSuite,
    signing_keys: &[SigningKeyTuple],
) -> Result<HostStepRequest, Box<dyn std::error::Error>> {
    let subject = encode_host_ipc_authorization_subject(
        request_id,
        tenant_id,
        operation_id,
        step_id,
        target_id,
        adapter_host_id,
        executor_id,
        lease_id,
        plan_digest,
        action,
        &params,
        issued_at_unix,
        expires_at_unix,
    )?;
    let envelope = TestVerifier::sign_envelope(
        SignatureDomain::HostIpcAuthorization,
        suite,
        subject,
        signing_keys,
    )?;
    Ok(HostStepRequest {
        request_id: request_id.to_owned(),
        tenant_id: tenant_id.clone(),
        operation_id: operation_id.to_owned(),
        step_id: step_id.to_owned(),
        target_id: target_id.to_owned(),
        adapter_host_id: adapter_host_id.to_owned(),
        executor_id: executor_id.to_owned(),
        lease_id: lease_id.to_owned(),
        plan_digest,
        action,
        params,
        authorization: HostIpcAuthorization {
            issued_at_unix,
            expires_at_unix,
            envelope,
        },
    })
}

fn authorize_request_helper(
    req: &HostStepRequest,
    peer: &PeerIdentity,
    lease_window: LeaseWindow,
    now_unix: u64,
    suite: SignatureSuite,
    trusted_keys: &[TrustedComponentKey],
) -> Result<AuthorizedHostStepRequest, Box<dyn std::error::Error>> {
    let acl =
        HostIpcAclPolicy::for_executor(req.executor_id.clone(), BTreeSet::from([peer.clone()]))?;
    let binding = HostIpcLeaseBinding::new(
        req.lease_id.clone(),
        req.tenant_id.clone(),
        req.operation_id.clone(),
        req.step_id.clone(),
        req.target_id.clone(),
        req.executor_id.clone(),
        lease_window,
    )?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(binding);
    let clock = FixedHostIpcClock::new(now_unix, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &req.target_id,
        local_adapter_host_id: &req.adapter_host_id,
        lease_lookup: &lease_lookup,
        clock_provider: &clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys,
        signature_verifier: &TestVerifier,
    };
    let mut replay = HostIpcReplayGuard::new();
    let frame = encode_frame(&req.to_json()?)?;
    Ok(authorize_and_decode_request(
        peer,
        &acl,
        &auth_ctx,
        &mut replay,
        &frame,
    )?)
}

struct MockServerConnection {
    peer_result: Result<PeerIdentity, HostError>,
    inbound: Vec<u8>,
    read_pos: usize,
    bytes_read: usize,
    observed_read_timeouts: Vec<Option<Duration>>,
    observed_write_timeouts: Vec<Duration>,
    written_frames: Vec<Vec<u8>>,
    fail_write: bool,
    closed: bool,
    close_calls: usize,
}

impl MockServerConnection {
    fn new(peer: PeerIdentity, inbound: Vec<u8>) -> Self {
        Self {
            peer_result: Ok(peer),
            inbound,
            read_pos: 0,
            bytes_read: 0,
            observed_read_timeouts: Vec::new(),
            observed_write_timeouts: Vec::new(),
            written_frames: Vec::new(),
            fail_write: false,
            closed: false,
            close_calls: 0,
        }
    }

    fn with_peer_error(err: HostError) -> Self {
        Self {
            peer_result: Err(err),
            inbound: Vec::new(),
            read_pos: 0,
            bytes_read: 0,
            observed_read_timeouts: Vec::new(),
            observed_write_timeouts: Vec::new(),
            written_frames: Vec::new(),
            fail_write: false,
            closed: false,
            close_calls: 0,
        }
    }
}

impl HostIpcInboundFramePort for MockServerConnection {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), HostIpcFrameReadError> {
        self.observed_read_timeouts.push(timeout);
        Ok(())
    }

    fn read_chunk(&mut self, dst: &mut [u8]) -> Result<usize, HostIpcFrameReadError> {
        if self.read_pos >= self.inbound.len() {
            return Ok(0);
        }
        let take = dst.len().min(self.inbound.len() - self.read_pos);
        dst[..take].copy_from_slice(&self.inbound[self.read_pos..self.read_pos + take]);
        self.read_pos += take;
        self.bytes_read += take;
        Ok(take)
    }
}

impl HostIpcServerConnection for MockServerConnection {
    fn client_peer_identity(&self) -> Result<PeerIdentity, HostError> {
        self.peer_result.clone()
    }

    fn write_response_frame(
        &mut self,
        frame: &[u8],
        write_timeout: Duration,
    ) -> Result<(), HostError> {
        self.observed_write_timeouts.push(write_timeout);
        if self.fail_write {
            return Err(HostError::Transport("injected write failure"));
        }
        self.written_frames.push(frame.to_vec());
        Ok(())
    }

    fn close_connection(&mut self) {
        self.closed = true;
        self.close_calls += 1;
    }
}

struct StubWorkItemVerifier {
    spec: TestWorkItemSpec,
    verify_now_unix: u64,
    fail: bool,
}

impl IndependentWorkItemVerifier for StubWorkItemVerifier {
    fn verify_work_item(
        &self,
        _request: &HostStepRequest,
    ) -> Result<VerifiedWorkItem, ExecutionError> {
        if self.fail {
            return Err(ExecutionError::AuthDenied(
                "independent verification failed",
            ));
        }
        let (verified, _) = build_verified_work_item(&self.spec, self.verify_now_unix)
            .map_err(|_| ExecutionError::Validation("failed to build fixture"))?;
        Ok(verified)
    }
}

struct FixedBindingReverifier {
    binding: RefCell<Option<VerifiedWorkItemBinding>>,
}

impl HostStepReverifier for FixedBindingReverifier {
    fn reverify(
        &self,
        _authorized: &AuthorizedHostStepRequest,
        _command: &TypedHostCommand,
    ) -> Result<VerifiedWorkItemBinding, HostError> {
        self.binding
            .borrow_mut()
            .take()
            .ok_or(HostError::ReverificationDenied(
                "fixed test binding already consumed",
            ))
    }
}

struct RecordingBackend<'a> {
    calls: usize,
    observed_active_connections: Option<usize>,
    observed_initial_remaining: Option<Duration>,
    observed_deadline_micros: Option<u64>,
    server_for_probe: Option<&'a HostAdapterServer>,
    result: Result<HostStepExecutionOutput, HostError>,
    last_peer: Option<PeerIdentity>,
    last_action: Option<TypedHostAction>,
    last_binding_action_kind: Option<ActionKind>,
    last_has_policy_decision: bool,
}

impl<'a> RecordingBackend<'a> {
    fn ok(
        outcome: HostStepOutcome,
        evidence_digest: Sha512Digest,
        detail_code: Option<&str>,
    ) -> Self {
        Self {
            calls: 0,
            observed_active_connections: None,
            observed_initial_remaining: None,
            observed_deadline_micros: None,
            server_for_probe: None,
            result: Ok(HostStepExecutionOutput {
                outcome,
                evidence_digest,
                detail_code: detail_code.map(str::to_owned),
            }),
            last_peer: None,
            last_action: None,
            last_binding_action_kind: None,
            last_has_policy_decision: false,
        }
    }

    fn err(error: HostError) -> Self {
        Self {
            calls: 0,
            observed_active_connections: None,
            observed_initial_remaining: None,
            observed_deadline_micros: None,
            server_for_probe: None,
            result: Err(error),
            last_peer: None,
            last_action: None,
            last_binding_action_kind: None,
            last_has_policy_decision: false,
        }
    }
}

impl HostStepBackend for RecordingBackend<'_> {
    fn execute_step(
        &mut self,
        step: &VerifiedHostStep,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError> {
        self.calls += 1;
        if let Some(srv) = self.server_for_probe {
            self.observed_active_connections = Some(srv.active_connections());
        }
        self.observed_initial_remaining = Some(ctx.initial_remaining());
        self.observed_deadline_micros = Some(ctx.deadline_monotonic_micros());
        self.last_peer = Some(step.peer_identity().clone());
        self.last_action = Some(step.command().action());
        self.last_binding_action_kind = Some(step.binding().action_kind());
        let _ = step.request();
        self.last_has_policy_decision = !step
            .authorized()
            .policy_decision()
            .assurance_label
            .as_str()
            .is_empty();
        self.result.clone()
    }
}

// ============================================================================
// 1. Error taxonomy, exit codes, Display, Error::source, and wire sanitization
// ============================================================================

#[test]
fn error_taxonomy_exit_codes_display_source_and_sanitization() -> TestResult {
    let cases = [
        (
            HostError::UnauthorizedPeer,
            MunioExitCode::AuthDenied,
            WIRE_ERROR_REQUEST_DENIED,
            false,
        ),
        (
            HostError::ConcurrencyLimitExceeded,
            MunioExitCode::Conflict,
            WIRE_ERROR_REQUEST_DENIED,
            false,
        ),
        (
            HostError::InvalidCommandParams("bad param"),
            MunioExitCode::ValidationError,
            WIRE_ERROR_MALFORMED_FRAME,
            false,
        ),
        (
            HostError::ReverificationDenied("bad binding"),
            MunioExitCode::AuthDenied,
            WIRE_ERROR_REQUEST_DENIED,
            false,
        ),
        (
            HostError::BackendFailure("os failed"),
            MunioExitCode::GeneralError,
            WIRE_ERROR_REQUEST_DENIED,
            false,
        ),
        (
            HostError::Transport("pipe closed"),
            MunioExitCode::GeneralError,
            WIRE_ERROR_REQUEST_DENIED,
            false,
        ),
        (
            HostError::InvalidServerConfig("zero cap"),
            MunioExitCode::ValidationError,
            WIRE_ERROR_REQUEST_DENIED,
            false,
        ),
        (
            HostError::from(ExecutionError::HostIpc("bad frame")),
            MunioExitCode::ValidationError,
            WIRE_ERROR_MALFORMED_FRAME,
            true,
        ),
        (
            HostError::from(ExecutionError::Validation("bad field")),
            MunioExitCode::ValidationError,
            WIRE_ERROR_MALFORMED_FRAME,
            true,
        ),
        (
            HostError::from(ExecutionError::AuthDenied("lease unknown")),
            MunioExitCode::AuthDenied,
            WIRE_ERROR_REQUEST_DENIED,
            true,
        ),
        (
            HostError::from(ExecutionError::Conflict("replay")),
            MunioExitCode::Conflict,
            WIRE_ERROR_REQUEST_DENIED,
            true,
        ),
    ];

    for (err, expected_exit, expected_wire, has_source) in cases {
        assert_eq!(err.exit_code(), expected_exit);
        assert_eq!(err.sanitize_for_wire(), expected_wire);
        assert_eq!(sanitize_wire_error(&err), expected_wire);
        assert_eq!(err.source().is_some(), has_source);
        assert!(!err.to_string().is_empty());
    }
    Ok(())
}

// ============================================================================
// 2. Closed-schema typed command parsing, enums, HostFilePath, FileModeOctal
// ============================================================================

#[test]
fn command_enums_roundtrip_and_reject_unknown() -> TestResult {
    for v in [
        FactScope::SystemSummary,
        FactScope::Hardware,
        FactScope::OperatingSystem,
        FactScope::InstalledPackages,
        FactScope::Services,
        FactScope::NetworkInterfaces,
        FactScope::SecurityPosture,
        FactScope::All,
    ] {
        assert_eq!(FactScope::parse(v.as_str()), Some(v));
    }
    assert_eq!(FactScope::parse("unknown"), None);

    for v in [
        PackageOperation::Install,
        PackageOperation::Upgrade,
        PackageOperation::Remove,
    ] {
        assert_eq!(PackageOperation::parse(v.as_str()), Some(v));
    }
    assert_eq!(PackageOperation::parse("verify"), None);
    assert_eq!(PackageOperation::parse("purge"), None);

    for v in [
        PackageManagerKind::Default,
        PackageManagerKind::Apt,
        PackageManagerKind::Dnf,
        PackageManagerKind::Rpm,
        PackageManagerKind::Apk,
        PackageManagerKind::Winget,
        PackageManagerKind::Msi,
        PackageManagerKind::Pkg,
        PackageManagerKind::Homebrew,
    ] {
        assert_eq!(PackageManagerKind::parse(v.as_str()), Some(v));
    }
    assert_eq!(PackageManagerKind::parse("shell"), None);

    for v in [
        ServiceDesiredState::Started,
        ServiceDesiredState::Stopped,
        ServiceDesiredState::Restarted,
        ServiceDesiredState::Reloaded,
        ServiceDesiredState::Enabled,
        ServiceDesiredState::Disabled,
    ] {
        assert_eq!(ServiceDesiredState::parse(v.as_str()), Some(v));
    }
    assert_eq!(ServiceDesiredState::parse("mask"), None);

    for v in [FileOperation::EnsurePresent, FileOperation::EnsureAbsent] {
        assert_eq!(FileOperation::parse(v.as_str()), Some(v));
    }
    assert_eq!(FileOperation::parse("verify-digest"), None);
    assert_eq!(FileOperation::parse("chmod"), None);

    for v in [
        PolicyBackendKind::Sysctl,
        PolicyBackendKind::Registry,
        PolicyBackendKind::Defaults,
        PolicyBackendKind::Pam,
        PolicyBackendKind::SystemdUnit,
        PolicyBackendKind::FirewallRule,
        PolicyBackendKind::AuditRule,
    ] {
        assert_eq!(PolicyBackendKind::parse(v.as_str()), Some(v));
    }
    assert_eq!(PolicyBackendKind::parse("bash"), None);

    for v in [PolicySettingOperation::Set, PolicySettingOperation::Delete] {
        assert_eq!(PolicySettingOperation::parse(v.as_str()), Some(v));
    }
    assert_eq!(PolicySettingOperation::parse("verify"), None);
    assert_eq!(PolicySettingOperation::parse("eval"), None);

    for v in [
        PostconditionCheckKind::PackageVersion,
        PostconditionCheckKind::ServiceState,
        PostconditionCheckKind::FileDigest,
        PostconditionCheckKind::PolicySetting,
        PostconditionCheckKind::BootGeneration,
        PostconditionCheckKind::FactAssertion,
    ] {
        assert_eq!(PostconditionCheckKind::parse(v.as_str()), Some(v));
    }
    assert_eq!(PostconditionCheckKind::parse("exec"), None);
    Ok(())
}

#[test]
fn file_mode_octal_enforces_no_special_bits_and_exact_octal_format() -> TestResult {
    let m0 = FileModeOctal::parse("0000")?;
    assert_eq!(m0.bits(), 0o0000);
    assert_eq!(m0.to_octal_string(), "0000");
    assert!(!m0.is_world_writable());

    let m644 = FileModeOctal::parse("0644")?;
    assert_eq!(m644.bits(), 0o0644);
    assert_eq!(m644.to_octal_string(), "0644");
    assert!(!m644.is_world_writable());

    let m755 = FileModeOctal::parse("0755")?;
    assert_eq!(m755.bits(), 0o0755);
    assert_eq!(m755.to_octal_string(), "0755");
    assert!(!m755.is_world_writable());

    // World-writable modes (o+w) are rejected by default parse() and require explicit exception opt-in.
    for ww in ["0777", "0666", "0642", "0772", "0002", "0006", "0007"] {
        assert!(
            matches!(
                FileModeOctal::parse(ww),
                Err(HostError::InvalidCommandParams(_))
            ),
            "world-writable mode '{ww}' must be rejected by default FileModeOctal::parse"
        );
        let parsed = FileModeOctal::parse_allowing_world_writable(ww)?;
        assert_eq!(parsed.to_octal_string(), ww);
        assert!(parsed.is_world_writable());
    }
    assert!(!FileModeOctal::parse_allowing_world_writable("0644")?.is_world_writable());

    for bad in [
        "", "644", "00644", "1777", "2755", "4755", "0800", "0080", "0008", "064/", "064a",
    ] {
        assert!(
            FileModeOctal::parse(bad).is_err(),
            "mode '{bad}' must be rejected by parse"
        );
        assert!(
            FileModeOctal::parse_allowing_world_writable(bad).is_err(),
            "mode '{bad}' must be rejected by parse_allowing_world_writable"
        );
    }
    Ok(())
}

#[test]
fn host_file_path_enforces_posix_and_windows_confinement() -> TestResult {
    let posix = HostFilePath::parse("/etc/munio/config.toml")?;
    assert_eq!(posix.as_str(), "/etc/munio/config.toml");
    assert_eq!(posix.to_string(), "/etc/munio/config.toml");
    assert_eq!(posix.kind(), HostPathKind::PosixAbsolute);

    let posix_space = HostFilePath::parse("/etc/munio/my file.conf")?;
    assert_eq!(posix_space.kind(), HostPathKind::PosixAbsolute);

    // POSIX paths legitimately permit '~' (no 8.3 short-name aliasing on POSIX).
    assert!(HostFilePath::parse("/etc/munio/backup~1.conf").is_ok());
    assert!(HostFilePath::parse("/etc/munio/~config").is_ok());

    let win = HostFilePath::parse(r"C:\ProgramData\Munio\config.toml")?;
    assert_eq!(win.as_str(), r"C:\ProgramData\Munio\config.toml");
    assert_eq!(win.kind(), HostPathKind::WindowsDriveAbsolute);

    // Non-reserved similar Windows names must be accepted.
    assert!(HostFilePath::parse(r"C:\Munio\COM0").is_ok());
    assert!(HostFilePath::parse(r"C:\Munio\LPT0").is_ok());
    assert!(HostFilePath::parse(r"C:\Munio\COM10").is_ok());
    assert!(HostFilePath::parse(r"C:\Munio\CONSOLE").is_ok());

    // Exact MAX_HOST_FILE_PATH_LEN boundary vs MAX + 1.
    let exact_max = format!("/{}", "a".repeat(MAX_HOST_FILE_PATH_LEN - 1));
    assert_eq!(exact_max.len(), MAX_HOST_FILE_PATH_LEN);
    assert!(HostFilePath::parse(&exact_max).is_ok());
    let over_max = format!("/{}", "a".repeat(MAX_HOST_FILE_PATH_LEN));
    assert!(HostFilePath::parse(&over_max).is_err());

    let rejected = [
        "",
        "/",
        "//server/share",
        r"\\server\share",
        "relative/path.conf",
        r"relative\path.conf",
        "/etc/munio/",
        "/etc//munio/a",
        "/etc/./a",
        "/etc/../a",
        r"/etc/munio\mixed",
        "/etc/munio/\x00bad",
        "/etc/munio/\x1fbad",
        "/etc/munio/\x7fbad",
        r"C:\",
        r"1:\bad-drive\a",
        r"C:/forward/slash",
        r"C:\ProgramData\Munio/mixed",
        r"C:\ProgramData\Munio\",
        r"C:\ProgramData\\Munio",
        r"C:\ProgramData\.\a",
        r"C:\ProgramData\..\a",
        r"C:\ProgramData\trailingdot.",
        r"C:\ProgramData\trailingspace ",
        r"C:\ProgramData\bad<name",
        r"C:\ProgramData\bad>name",
        r"C:\ProgramData\bad:name",
        r#"C:\ProgramData\bad"name"#,
        r"C:\ProgramData\bad|name",
        r"C:\ProgramData\bad?name",
        r"C:\ProgramData\bad*name",
        r"C:\ProgramData\CON",
        r"C:\ProgramData\con.txt",
        r"C:\ProgramData\PRN",
        r"C:\ProgramData\AUX",
        r"C:\ProgramData\NUL",
        r"C:\ProgramData\COM1",
        r"C:\ProgramData\com9.log",
        r"C:\ProgramData\LPT1",
        r"C:\ProgramData\lpt9",
        // Windows reserved Unicode superscript variants (COM¹/²/³, LPT¹/²/³),
        // space-padded pre-dot stems, and Win32 console aliases (CONIN$/CONOUT$).
        "C:\\ProgramData\\COM\u{00B9}",
        "C:\\ProgramData\\com\u{00B2}.txt",
        "C:\\ProgramData\\COM\u{00B3}",
        "C:\\ProgramData\\LPT\u{00B9}",
        "C:\\ProgramData\\lpt\u{00B2}.log",
        "C:\\ProgramData\\LPT\u{00B3}",
        r"C:\ProgramData\CON .txt",
        r"C:\ProgramData\nul   .cfg",
        r"C:\ProgramData\COM1 .log",
        r"C:\ProgramData\CONIN$",
        r"C:\ProgramData\conin$.txt",
        r"C:\ProgramData\CONOUT$",
        r"C:\ProgramData\conout$ .log",
        // Windows 8.3 short-name aliases (~) must be rejected to prevent policy bypass.
        r"C:\PROGRA~1\Munio\config.toml",
        r"C:\ProgramData\Munio\file~1.txt",
        r"C:\ProgramData\~temp\a",
    ];
    for bad in rejected {
        assert!(
            HostFilePath::parse(bad).is_err(),
            "path '{bad:?}' must be rejected"
        );
    }

    // Verify traversal/empty segments on Windows trigger the traversal error directly
    // (before trailing-dot rejection).
    for win_traversal in [
        r"C:\ProgramData\\Munio",
        r"C:\ProgramData\.\a",
        r"C:\ProgramData\..\a",
    ] {
        assert_eq!(
            HostFilePath::parse(win_traversal),
            Err(HostError::InvalidCommandParams(
                "host file path contains empty or traversal segments",
            )),
            "Windows path '{win_traversal}' must fail specifically as traversal/empty segment"
        );
    }
    assert_eq!(
        HostFilePath::parse(r"C:\ProgramData\trailingdot."),
        Err(HostError::InvalidCommandParams(
            "Windows host file path segment must not end with a dot or space",
        ))
    );
    assert_eq!(
        HostFilePath::parse(r"C:\PROGRA~1\Munio\config.toml"),
        Err(HostError::InvalidCommandParams(
            "Windows host file path contains forbidden characters or 8.3 short-name tilde",
        ))
    );
    Ok(())
}

#[test]
fn typed_host_command_parses_all_seven_actions_and_rejects_defects() -> TestResult {
    let digest = sha512_of(b"pinned-artifact-payload")?;
    let digest_hex = digest.to_hex();
    let file_policy = FileTargetPolicy::new(vec![HostManagedRoot::parse("/etc/munio")?])
        .with_allowed_owners(vec![String::from("root.adm_1-a")])
        .with_allowed_groups(vec!["u".repeat(MAX_OWNER_GROUP_LEN)]);
    let policy_setting_policy = PolicySettingPolicy::new(vec![
        PolicySettingPrefix::parse(PolicyBackendKind::Sysctl, "net.ipv4")?,
        PolicySettingPrefix::parse(PolicyBackendKind::Sysctl, "k.depth")?,
        PolicySettingPrefix::parse(PolicyBackendKind::Sysctl, "k.objdepth")?,
        PolicySettingPrefix::parse(PolicyBackendKind::Sysctl, "k.nodes")?,
        PolicySettingPrefix::parse(PolicyBackendKind::Registry, r"HKLM\Software\Munio")?,
        PolicySettingPrefix::parse(PolicyBackendKind::Defaults, "com.apple.screensaver")?,
        PolicySettingPrefix::parse(PolicyBackendKind::Defaults, "com.example")?,
        PolicySettingPrefix::parse(PolicyBackendKind::Pam, "myapp")?,
        PolicySettingPrefix::parse(PolicyBackendKind::SystemdUnit, "myapp@0.service")?,
        PolicySettingPrefix::parse(PolicyBackendKind::FirewallRule, "inet.filter")?,
        PolicySettingPrefix::parse(PolicyBackendKind::FirewallRule, "allow_https")?,
        PolicySettingPrefix::parse(PolicyBackendKind::AuditRule, "identity.passwd")?,
        PolicySettingPrefix::parse(PolicyBackendKind::AuditRule, "execve_root")?,
    ]);
    let service_policy = ServiceTargetPolicy::new(vec![
        ServiceTargetName::parse("myapp@main.service_1:a-b")?,
        ServiceTargetName::parse(&"s".repeat(MAX_SERVICE_NAME_LEN))?,
        ServiceTargetName::parse("myapp")?,
    ])
    .with_allowed_read_services(vec![ServiceTargetName::parse("svc.1_2-3@4")?]);
    let package_policy = PackageTargetPolicy::new(vec![
        PackageTargetName::parse("nginx.dev_1+2:3~4-5")?,
        PackageTargetName::parse(&"a".repeat(MAX_PACKAGE_TOKEN_LEN))?,
        PackageTargetName::parse("curl")?,
    ])
    .with_allowed_read_packages(vec![PackageTargetName::parse(
        &"p".repeat(MAX_PACKAGE_TOKEN_LEN),
    )?]);
    let command_policy = HostCommandPolicy {
        file: file_policy,
        policy_setting: policy_setting_policy,
        service: service_policy,
        package: package_policy,
        reboot: RebootPolicy::allow_up_to(MAX_REBOOT_DELAY_SECS)?,
    };
    let parse_cmd = |action: TypedHostAction, params: &BTreeMap<String, JsonValue>| {
        TypedHostCommand::parse(action, params, &command_policy)
    };

    // 1. InspectFacts
    let inspect_min = parse_cmd(
        TypedHostAction::InspectFacts,
        &params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
    )?;
    assert_eq!(inspect_min.action(), TypedHostAction::InspectFacts);
    assert_eq!(
        inspect_min,
        TypedHostCommand::InspectFacts(InspectFactsCommand {
            scope: FactScope::SystemSummary,
            include_keys: Vec::new(),
        })
    );

    let max_keys: Vec<JsonValue> = (0..MAX_FACT_INCLUDE_KEYS)
        .map(|i| JsonValue::String(format!("fact-key-{i}")))
        .collect();
    let inspect_full = parse_cmd(
        TypedHostAction::InspectFacts,
        &params_from(&[
            ("scope", JsonValue::String(String::from("all"))),
            ("include_keys", JsonValue::Array(max_keys.clone())),
        ]),
    )?;
    assert_eq!(inspect_full.action(), TypedHostAction::InspectFacts);

    // InspectFacts negative cases
    assert!(
        parse_cmd(
            TypedHostAction::InspectFacts,
            &params_from(&[
                ("scope", JsonValue::String(String::from("all"))),
                ("extra", JsonValue::Bool(true)),
            ]),
        )
        .is_err()
    );
    assert!(parse_cmd(TypedHostAction::InspectFacts, &BTreeMap::new()).is_err());
    assert!(
        parse_cmd(
            TypedHostAction::InspectFacts,
            &params_from(&[("scope", JsonValue::String(String::from("bad-scope")))]),
        )
        .is_err()
    );
    assert!(
        parse_cmd(
            TypedHostAction::InspectFacts,
            &params_from(&[
                ("scope", JsonValue::String(String::from("all"))),
                ("include_keys", JsonValue::String(String::from("not-array"))),
            ]),
        )
        .is_err()
    );
    let mut over_keys = max_keys;
    over_keys.push(JsonValue::String(String::from("fact-key-overflow")));
    assert!(
        parse_cmd(
            TypedHostAction::InspectFacts,
            &params_from(&[
                ("scope", JsonValue::String(String::from("all"))),
                ("include_keys", JsonValue::Array(over_keys)),
            ]),
        )
        .is_err()
    );
    assert!(
        parse_cmd(
            TypedHostAction::InspectFacts,
            &params_from(&[
                ("scope", JsonValue::String(String::from("all"))),
                ("include_keys", JsonValue::Array(vec![JsonValue::Int(1)])),
            ]),
        )
        .is_err()
    );
    assert!(
        parse_cmd(
            TypedHostAction::InspectFacts,
            &params_from(&[
                ("scope", JsonValue::String(String::from("all"))),
                (
                    "include_keys",
                    JsonValue::Array(vec![JsonValue::String(String::from("INVALID KEY!"))]),
                ),
            ]),
        )
        .is_err()
    );
    assert!(
        parse_cmd(
            TypedHostAction::InspectFacts,
            &params_from(&[
                ("scope", JsonValue::String(String::from("all"))),
                (
                    "include_keys",
                    JsonValue::Array(vec![
                        JsonValue::String(String::from("dup-key")),
                        JsonValue::String(String::from("dup-key")),
                    ]),
                ),
            ]),
        )
        .is_err()
    );

    // 2. ManagePackage
    let pkg_install = parse_cmd(
        TypedHostAction::ManagePackage,
        &params_from(&[
            (
                "package_name",
                JsonValue::String(String::from("nginx.dev_1+2:3~4-5")),
            ),
            (
                "version",
                JsonValue::String(String::from("3.2.1-1~deb12u1")),
            ),
            ("operation", JsonValue::String(String::from("install"))),
            ("artifact_sha512", JsonValue::String(digest_hex.clone())),
            ("manager", JsonValue::String(String::from("apt"))),
        ]),
    )?;
    assert_eq!(pkg_install.action(), TypedHostAction::ManagePackage);
    assert_eq!(
        pkg_install,
        TypedHostCommand::ManagePackage(ManagePackageCommand {
            package_name: String::from("nginx.dev_1+2:3~4-5"),
            version: String::from("3.2.1-1~deb12u1"),
            operation: PackageOperation::Install,
            artifact_sha512: Some(digest),
            manager: PackageManagerKind::Apt,
        })
    );

    // Default manager + Remove without digest + Verify with/without digest + exact MAX_PACKAGE_TOKEN_LEN
    let max_pkg_tok = "a".repeat(MAX_PACKAGE_TOKEN_LEN);
    let pkg_remove = parse_cmd(
        TypedHostAction::ManagePackage,
        &params_from(&[
            ("package_name", JsonValue::String(max_pkg_tok.clone())),
            ("version", JsonValue::String(max_pkg_tok)),
            ("operation", JsonValue::String(String::from("remove"))),
        ]),
    )?;
    assert_eq!(
        pkg_remove,
        TypedHostCommand::ManagePackage(ManagePackageCommand {
            package_name: "a".repeat(MAX_PACKAGE_TOKEN_LEN),
            version: "a".repeat(MAX_PACKAGE_TOKEN_LEN),
            operation: PackageOperation::Remove,
            artifact_sha512: None,
            manager: PackageManagerKind::Default,
        })
    );
    // Read-only package verification must use VerifyPostcondition(PackageVersion), not ManagePackage.
    assert!(
        parse_cmd(
            TypedHostAction::ManagePackage,
            &params_from(&[
                ("package_name", JsonValue::String(String::from("curl"))),
                ("version", JsonValue::String(String::from("8.0.0"))),
                ("operation", JsonValue::String(String::from("verify"))),
            ]),
        )
        .is_err()
    );
    assert!(
        parse_cmd(
            TypedHostAction::ManagePackage,
            &params_from(&[
                ("package_name", JsonValue::String(String::from("curl"))),
                ("version", JsonValue::String(String::from("8.0.0"))),
                ("operation", JsonValue::String(String::from("verify"))),
                ("artifact_sha512", JsonValue::String(digest_hex.clone())),
            ]),
        )
        .is_err()
    );

    // ManagePackage negative cases
    for bad_params in [
        params_from(&[
            ("package_name", JsonValue::String(String::from("-flag"))),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("remove"))),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::new())),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("remove"))),
        ]),
        params_from(&[
            (
                "package_name",
                JsonValue::String("a".repeat(MAX_PACKAGE_TOKEN_LEN + 1)),
            ),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("remove"))),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::from("curl;id"))),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("remove"))),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::from("curl"))),
            ("version", JsonValue::String(String::from("-1.0"))),
            ("operation", JsonValue::String(String::from("remove"))),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::from("curl"))),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("bad-op"))),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::from("curl"))),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("install"))),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::from("curl"))),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("upgrade"))),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::from("curl"))),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("remove"))),
            ("artifact_sha512", JsonValue::String(digest_hex.clone())),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::from("curl"))),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("install"))),
            (
                "artifact_sha512",
                JsonValue::String(String::from("not-a-digest")),
            ),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::from("curl"))),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("install"))),
            ("artifact_sha512", JsonValue::Int(42)),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::from("curl"))),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("remove"))),
            ("manager", JsonValue::String(String::from("unknown"))),
        ]),
        params_from(&[
            ("package_name", JsonValue::String(String::from("curl"))),
            ("version", JsonValue::String(String::from("1.0"))),
            ("operation", JsonValue::String(String::from("remove"))),
            ("manager", JsonValue::Int(1)),
        ]),
    ] {
        assert!(parse_cmd(TypedHostAction::ManagePackage, &bad_params).is_err());
    }

    // 3. ManageService
    let max_svc = "s".repeat(MAX_SERVICE_NAME_LEN);
    let svc_cmd = parse_cmd(
        TypedHostAction::ManageService,
        &params_from(&[
            (
                "service_name",
                JsonValue::String(String::from("myapp@main.service_1:a-b")),
            ),
            (
                "desired_state",
                JsonValue::String(String::from("restarted")),
            ),
        ]),
    )?;
    assert_eq!(svc_cmd.action(), TypedHostAction::ManageService);
    assert_eq!(
        svc_cmd,
        TypedHostCommand::ManageService(ManageServiceCommand {
            service_name: String::from("myapp@main.service_1:a-b"),
            desired_state: ServiceDesiredState::Restarted,
            manager: ServiceManagerKind::Default,
        })
    );
    for (mgr_str, expected_mgr) in [
        ("default", ServiceManagerKind::Default),
        ("systemd", ServiceManagerKind::Systemd),
        ("launchd", ServiceManagerKind::Launchd),
        ("windows-scm", ServiceManagerKind::WindowsScm),
        ("openrc", ServiceManagerKind::OpenRc),
    ] {
        assert_eq!(expected_mgr.as_str(), mgr_str);
        assert_eq!(ServiceManagerKind::parse(mgr_str), Some(expected_mgr));
        let parsed = parse_cmd(
            TypedHostAction::ManageService,
            &params_from(&[
                ("service_name", JsonValue::String(String::from("myapp"))),
                ("desired_state", JsonValue::String(String::from("started"))),
                ("manager", JsonValue::String(String::from(mgr_str))),
            ]),
        )?;
        assert_eq!(
            parsed,
            TypedHostCommand::ManageService(ManageServiceCommand {
                service_name: String::from("myapp"),
                desired_state: ServiceDesiredState::Started,
                manager: expected_mgr,
            })
        );
    }
    assert!(
        parse_cmd(
            TypedHostAction::ManageService,
            &params_from(&[
                ("service_name", JsonValue::String(String::from("myapp"))),
                ("desired_state", JsonValue::String(String::from("started"))),
                ("manager", JsonValue::String(String::from("invalid-mgr"))),
            ]),
        )
        .is_err()
    );
    assert!(
        parse_cmd(
            TypedHostAction::ManageService,
            &params_from(&[
                ("service_name", JsonValue::String(max_svc)),
                ("desired_state", JsonValue::String(String::from("started"))),
            ]),
        )
        .is_ok()
    );
    for bad_svc in [
        String::new(),
        String::from("-bad"),
        String::from("bad;cmd"),
        "s".repeat(MAX_SERVICE_NAME_LEN + 1),
    ] {
        assert!(
            parse_cmd(
                TypedHostAction::ManageService,
                &params_from(&[
                    ("service_name", JsonValue::String(bad_svc)),
                    ("desired_state", JsonValue::String(String::from("started"))),
                ]),
            )
            .is_err()
        );
    }
    assert!(
        parse_cmd(
            TypedHostAction::ManageService,
            &params_from(&[
                ("service_name", JsonValue::String(String::from("myapp"))),
                ("desired_state", JsonValue::String(String::from("invalid"))),
            ]),
        )
        .is_err()
    );

    // 4. ManageFile
    let max_owner = "u".repeat(MAX_OWNER_GROUP_LEN);
    let file_present = parse_cmd(
        TypedHostAction::ManageFile,
        &params_from(&[
            (
                "path",
                JsonValue::String(String::from("/etc/munio/agent.toml")),
            ),
            (
                "operation",
                JsonValue::String(String::from("ensure-present")),
            ),
            ("content_sha512", JsonValue::String(digest_hex.clone())),
            ("mode_octal", JsonValue::String(String::from("0640"))),
            ("owner_id", JsonValue::String(String::from("root.adm_1-a"))),
            ("group_id", JsonValue::String(max_owner.clone())),
        ]),
    )?;
    assert_eq!(file_present.action(), TypedHostAction::ManageFile);
    assert_eq!(
        file_present,
        TypedHostCommand::ManageFile(ManageFileCommand {
            path: HostFilePath::parse("/etc/munio/agent.toml")?,
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(digest),
            mode_octal: Some(FileModeOctal::parse("0640")?),
            owner_id: Some(String::from("root.adm_1-a")),
            group_id: Some(max_owner.clone()),
        })
    );
    // Read-only file digest checks must use VerifyPostcondition(FileDigest), not ManageFile.
    assert!(
        parse_cmd(
            TypedHostAction::ManageFile,
            &params_from(&[
                ("path", JsonValue::String(String::from("/etc/munio/a"))),
                (
                    "operation",
                    JsonValue::String(String::from("verify-digest"))
                ),
                ("content_sha512", JsonValue::String(digest_hex.clone())),
            ]),
        )
        .is_err()
    );
    assert!(
        parse_cmd(
            TypedHostAction::ManageFile,
            &params_from(&[
                ("path", JsonValue::String(String::from("/etc/munio/a"))),
                (
                    "operation",
                    JsonValue::String(String::from("ensure-absent"))
                ),
            ]),
        )
        .is_ok()
    );

    for bad_file in [
        // missing content_sha512 on ensure-present
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            (
                "operation",
                JsonValue::String(String::from("ensure-present")),
            ),
        ]),
        // read-only verify-digest is forbidden on mutating ManageFile
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            (
                "operation",
                JsonValue::String(String::from("verify-digest")),
            ),
            ("content_sha512", JsonValue::String(digest_hex.clone())),
        ]),
        // content_sha512 or metadata forbidden on ensure-absent (each field individually, using
        // otherwise policy-allowlisted owner_id / group_id so parse_manage_file itself must reject)
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            (
                "operation",
                JsonValue::String(String::from("ensure-absent")),
            ),
            ("content_sha512", JsonValue::String(digest_hex.clone())),
        ]),
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            (
                "operation",
                JsonValue::String(String::from("ensure-absent")),
            ),
            ("mode_octal", JsonValue::String(String::from("0644"))),
        ]),
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            (
                "operation",
                JsonValue::String(String::from("ensure-absent")),
            ),
            ("owner_id", JsonValue::String(String::from("root.adm_1-a"))),
        ]),
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            (
                "operation",
                JsonValue::String(String::from("ensure-absent")),
            ),
            ("group_id", JsonValue::String(max_owner)),
        ]),
        // bad owner_id / group_id / operation
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            (
                "operation",
                JsonValue::String(String::from("ensure-present")),
            ),
            ("content_sha512", JsonValue::String(digest_hex.clone())),
            ("owner_id", JsonValue::String(String::from("-bad"))),
        ]),
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            (
                "operation",
                JsonValue::String(String::from("ensure-present")),
            ),
            ("content_sha512", JsonValue::String(digest_hex.clone())),
            ("owner_id", JsonValue::String(String::new())),
        ]),
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            (
                "operation",
                JsonValue::String(String::from("ensure-present")),
            ),
            ("content_sha512", JsonValue::String(digest_hex.clone())),
            (
                "owner_id",
                JsonValue::String("u".repeat(MAX_OWNER_GROUP_LEN + 1)),
            ),
        ]),
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            (
                "operation",
                JsonValue::String(String::from("ensure-present")),
            ),
            ("content_sha512", JsonValue::String(digest_hex.clone())),
            ("group_id", JsonValue::String(String::from("bad:group"))),
        ]),
        params_from(&[
            ("path", JsonValue::String(String::from("/etc/munio/a"))),
            ("operation", JsonValue::String(String::from("bad-op"))),
        ]),
    ] {
        assert!(parse_cmd(TypedHostAction::ManageFile, &bad_file).is_err());
    }

    // 5. ApplyPolicySetting
    let desired = JsonValue::Object(params_from(&[
        ("enabled", JsonValue::Bool(true)),
        ("threshold", JsonValue::Int(42)),
        ("note", JsonValue::Null),
        (
            "tags",
            JsonValue::Array(vec![JsonValue::String("a".repeat(MAX_POLICY_STRING_LEN))]),
        ),
    ]));
    let policy_set = parse_cmd(
        TypedHostAction::ApplyPolicySetting,
        &params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.conf.all.rp_filter-1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("set"))),
            ("value_digest", JsonValue::String(digest_hex.clone())),
            ("desired_value", desired.clone()),
        ]),
    )?;
    assert_eq!(policy_set.action(), TypedHostAction::ApplyPolicySetting);
    assert_eq!(
        policy_set,
        TypedHostCommand::ApplyPolicySetting(ApplyPolicySettingCommand {
            setting_key: String::from("net.ipv4.conf.all.rp_filter-1"),
            backend_kind: PolicyBackendKind::Sysctl,
            operation: PolicySettingOperation::Set,
            value_digest: Some(digest),
            desired_value: Some(desired),
        })
    );
    // Exact MAX_POLICY_SETTING_KEY_LEN on Registry + Delete without value/digest,
    // plus valid non-protected keys across every PolicyBackendKind.
    let reg_max_key = format!(
        r"HKLM\Software\Munio\{}",
        "k".repeat(MAX_POLICY_SETTING_KEY_LEN - 20)
    );
    assert_eq!(reg_max_key.len(), MAX_POLICY_SETTING_KEY_LEN);
    assert!(
        parse_cmd(
            TypedHostAction::ApplyPolicySetting,
            &params_from(&[
                ("setting_key", JsonValue::String(reg_max_key)),
                ("backend_kind", JsonValue::String(String::from("registry"))),
                ("operation", JsonValue::String(String::from("delete"))),
            ]),
        )
        .is_ok()
    );
    for (backend_kind, valid_key) in [
        ("sysctl", "net.ipv4.tcp_syncookies"),
        (
            "registry",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Munio\Agent\HeartbeatSecs",
        ),
        ("defaults", "com.apple.screensaver:askForPassword"),
        ("pam", "myapp:pam_faillock.deny"),
        ("systemd-unit", "myapp@0.service:Restart"),
        ("firewall-rule", "inet.filter:allow_ssh"),
        ("firewall-rule", "allow_https"),
        ("audit-rule", "identity.passwd:watch_write"),
        ("audit-rule", "execve_root"),
    ] {
        assert!(
            parse_cmd(
                TypedHostAction::ApplyPolicySetting,
                &params_from(&[
                    ("setting_key", JsonValue::String(String::from(valid_key))),
                    (
                        "backend_kind",
                        JsonValue::String(String::from(backend_kind))
                    ),
                    ("operation", JsonValue::String(String::from("delete"))),
                ]),
            )
            .is_ok(),
            "backend '{backend_kind}' should accept valid allowlisted key '{valid_key}'"
        );
    }
    // Protected privilege/persistence keys are rejected even when syntactically well-formed.
    for (backend_kind, protected_key) in [
        ("sysctl", "kernel.unprivileged_bpf_disabled"),
        (
            "registry",
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1",
        ),
        ("pam", "sshd:pam_faillock.deny"),
        ("systemd-unit", "sshd@0.service:Restart"),
    ] {
        assert!(
            parse_cmd(
                TypedHostAction::ApplyPolicySetting,
                &params_from(&[
                    (
                        "setting_key",
                        JsonValue::String(String::from(protected_key))
                    ),
                    (
                        "backend_kind",
                        JsonValue::String(String::from(backend_kind))
                    ),
                    ("operation", JsonValue::String(String::from("delete"))),
                ]),
            )
            .is_err(),
            "backend '{backend_kind}' should reject protected key '{protected_key}'"
        );
    }

    // Exact MAX_POLICY_VALUE_DEPTH (depth 1..=8 valid, 9 invalid)
    let mut depth_ok = JsonValue::Int(1);
    for _ in 1..MAX_POLICY_VALUE_DEPTH {
        depth_ok = JsonValue::Array(vec![depth_ok]);
    }
    assert!(
        parse_cmd(
            TypedHostAction::ApplyPolicySetting,
            &params_from(&[
                ("setting_key", JsonValue::String(String::from("k.depth"))),
                ("backend_kind", JsonValue::String(String::from("sysctl"))),
                ("operation", JsonValue::String(String::from("set"))),
                ("value_digest", JsonValue::String(digest_hex.clone())),
                ("desired_value", depth_ok.clone()),
            ]),
        )
        .is_ok()
    );
    // Read-only policy verification must use VerifyPostcondition(PolicySetting), not ApplyPolicySetting.
    assert!(
        parse_cmd(
            TypedHostAction::ApplyPolicySetting,
            &params_from(&[
                ("setting_key", JsonValue::String(String::from("k.depth"))),
                ("backend_kind", JsonValue::String(String::from("sysctl"))),
                ("operation", JsonValue::String(String::from("verify"))),
                ("value_digest", JsonValue::String(digest_hex.clone())),
                ("desired_value", depth_ok.clone()),
            ]),
        )
        .is_err()
    );
    let depth_too_deep = JsonValue::Array(vec![depth_ok]);
    assert!(
        parse_cmd(
            TypedHostAction::ApplyPolicySetting,
            &params_from(&[
                ("setting_key", JsonValue::String(String::from("k.depth"))),
                ("backend_kind", JsonValue::String(String::from("sysctl"))),
                ("operation", JsonValue::String(String::from("set"))),
                ("value_digest", JsonValue::String(digest_hex.clone())),
                ("desired_value", depth_too_deep),
            ]),
        )
        .is_err()
    );

    // Exact MAX_POLICY_VALUE_DEPTH via nested JsonValue::Object (depth 8 valid, 9 invalid)
    let mut obj_depth_ok = JsonValue::Int(1);
    for _ in 1..MAX_POLICY_VALUE_DEPTH {
        obj_depth_ok = JsonValue::Object(params_from(&[("n", obj_depth_ok)]));
    }
    assert!(
        parse_cmd(
            TypedHostAction::ApplyPolicySetting,
            &params_from(&[
                ("setting_key", JsonValue::String(String::from("k.objdepth"))),
                ("backend_kind", JsonValue::String(String::from("sysctl"))),
                ("operation", JsonValue::String(String::from("set"))),
                ("value_digest", JsonValue::String(digest_hex.clone())),
                ("desired_value", obj_depth_ok.clone()),
            ]),
        )
        .is_ok()
    );
    let obj_depth_too_deep = JsonValue::Object(params_from(&[("n", obj_depth_ok)]));
    assert!(
        parse_cmd(
            TypedHostAction::ApplyPolicySetting,
            &params_from(&[
                ("setting_key", JsonValue::String(String::from("k.objdepth"))),
                ("backend_kind", JsonValue::String(String::from("sysctl"))),
                ("operation", JsonValue::String(String::from("set"))),
                ("value_digest", JsonValue::String(digest_hex.clone())),
                ("desired_value", obj_depth_too_deep),
            ]),
        )
        .is_err()
    );

    // Exact MAX_POLICY_VALUE_NODES (1 array + 63 ints = 64 valid, +1 = 65 invalid)
    let nodes_ok = JsonValue::Array(vec![JsonValue::Int(0); MAX_POLICY_VALUE_NODES - 1]);
    assert!(
        parse_cmd(
            TypedHostAction::ApplyPolicySetting,
            &params_from(&[
                ("setting_key", JsonValue::String(String::from("k.nodes"))),
                ("backend_kind", JsonValue::String(String::from("sysctl"))),
                ("operation", JsonValue::String(String::from("set"))),
                ("value_digest", JsonValue::String(digest_hex.clone())),
                ("desired_value", nodes_ok),
            ]),
        )
        .is_ok()
    );
    let nodes_over = JsonValue::Array(vec![JsonValue::Int(0); MAX_POLICY_VALUE_NODES]);
    assert!(
        parse_cmd(
            TypedHostAction::ApplyPolicySetting,
            &params_from(&[
                ("setting_key", JsonValue::String(String::from("k.nodes"))),
                ("backend_kind", JsonValue::String(String::from("sysctl"))),
                ("operation", JsonValue::String(String::from("set"))),
                ("value_digest", JsonValue::String(digest_hex.clone())),
                ("desired_value", nodes_over),
            ]),
        )
        .is_err()
    );

    // Policy string/key length & control-byte & set/delete mismatch rejections
    let long_key_ok = JsonValue::Object(params_from(&[(
        &"k".repeat(MAX_POLICY_STRING_LEN),
        JsonValue::String(String::from(" space ok")),
    )]));
    assert!(
        parse_cmd(
            TypedHostAction::ApplyPolicySetting,
            &params_from(&[
                (
                    "setting_key",
                    JsonValue::String(String::from("com.example:str")),
                ),
                ("backend_kind", JsonValue::String(String::from("defaults"))),
                ("operation", JsonValue::String(String::from("set"))),
                ("value_digest", JsonValue::String(digest_hex.clone())),
                ("desired_value", long_key_ok),
            ]),
        )
        .is_ok()
    );

    for bad_policy in [
        // bad setting_key
        params_from(&[
            ("setting_key", JsonValue::String(String::new())),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            ("setting_key", JsonValue::String(String::from("-bad"))),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            ("setting_key", JsonValue::String(String::from("bad;key"))),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(format!(
                    "net.{}",
                    "k".repeat(MAX_POLICY_SETTING_KEY_LEN - 3)
                )),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        // Backend-specific grammar rejections (traversal, empty segments, mixed separators, wrong hive)
        params_from(&[
            ("setting_key", JsonValue::String(String::from("single"))),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net..ipv4.ip_forward")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from(r"net.ipv4/conf\all")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            ("setting_key", JsonValue::String(String::from("net.ipv4."))),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from(r"BADHIVE\Software\Key")),
            ),
            ("backend_kind", JsonValue::String(String::from("registry"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from(r"HKLM\Software\..\Key")),
            ),
            ("backend_kind", JsonValue::String(String::from("registry"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from(r"HKLM\Software\\Key")),
            ),
            ("backend_kind", JsonValue::String(String::from("registry"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from(r"HKLM\Software/Key")),
            ),
            ("backend_kind", JsonValue::String(String::from("registry"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from(r"HKLM\OnlyOne")),
            ),
            ("backend_kind", JsonValue::String(String::from("registry"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            ("setting_key", JsonValue::String(String::from("single:key"))),
            ("backend_kind", JsonValue::String(String::from("defaults"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("com.apple.a:b:c")),
            ),
            ("backend_kind", JsonValue::String(String::from("defaults"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            ("setting_key", JsonValue::String(String::from("sshd"))),
            ("backend_kind", JsonValue::String(String::from("pam"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("sshd..service:Restart")),
            ),
            (
                "backend_kind",
                JsonValue::String(String::from("systemd-unit")),
            ),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            ("setting_key", JsonValue::String(String::from("a:b:c"))),
            (
                "backend_kind",
                JsonValue::String(String::from("firewall-rule")),
            ),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        // bad backend_kind / operation
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("bad"))),
            ("operation", JsonValue::String(String::from("delete"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("bad"))),
        ]),
        // set missing value_digest or desired_value
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("set"))),
            ("desired_value", JsonValue::Int(1)),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("set"))),
            ("value_digest", JsonValue::String(digest_hex.clone())),
        ]),
        // delete with value_digest or desired_value
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("delete"))),
            ("value_digest", JsonValue::String(digest_hex.clone())),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("delete"))),
            ("desired_value", JsonValue::Int(1)),
        ]),
        // oversized / control-byte value string or object key
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("set"))),
            ("value_digest", JsonValue::String(digest_hex.clone())),
            (
                "desired_value",
                JsonValue::String("x".repeat(MAX_POLICY_STRING_LEN + 1)),
            ),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("set"))),
            ("value_digest", JsonValue::String(digest_hex.clone())),
            ("desired_value", JsonValue::String(String::from("a\x1fb"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("set"))),
            ("value_digest", JsonValue::String(digest_hex.clone())),
            ("desired_value", JsonValue::String(String::from("a\x7fb"))),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("set"))),
            ("value_digest", JsonValue::String(digest_hex.clone())),
            (
                "desired_value",
                JsonValue::Object(params_from(&[("", JsonValue::Int(1))])),
            ),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("set"))),
            ("value_digest", JsonValue::String(digest_hex.clone())),
            (
                "desired_value",
                JsonValue::Object(params_from(&[(
                    &"k".repeat(MAX_POLICY_STRING_LEN + 1),
                    JsonValue::Int(1),
                )])),
            ),
        ]),
        params_from(&[
            (
                "setting_key",
                JsonValue::String(String::from("net.ipv4.k1")),
            ),
            ("backend_kind", JsonValue::String(String::from("sysctl"))),
            ("operation", JsonValue::String(String::from("set"))),
            ("value_digest", JsonValue::String(digest_hex.clone())),
            (
                "desired_value",
                JsonValue::Object(params_from(&[("k\x00", JsonValue::Int(1))])),
            ),
        ]),
    ] {
        assert!(parse_cmd(TypedHostAction::ApplyPolicySetting, &bad_policy).is_err());
    }

    // 6. ScheduleReboot
    let reboot_cmd = parse_cmd(
        TypedHostAction::ScheduleReboot,
        &params_from(&[
            (
                "checkpoint_id",
                JsonValue::String(String::from("chk-reboot-01")),
            ),
            (
                "delay_secs",
                JsonValue::Int(i64::try_from(MAX_REBOOT_DELAY_SECS)?),
            ),
            (
                "reason_code",
                JsonValue::String(String::from("kernel-patch")),
            ),
        ]),
    )?;
    assert_eq!(reboot_cmd.action(), TypedHostAction::ScheduleReboot);
    assert_eq!(
        reboot_cmd,
        TypedHostCommand::ScheduleReboot(ScheduleRebootCommand {
            checkpoint_id: String::from("chk-reboot-01"),
            delay_secs: MAX_REBOOT_DELAY_SECS,
            reason_code: String::from("kernel-patch"),
        })
    );
    assert!(
        parse_cmd(
            TypedHostAction::ScheduleReboot,
            &params_from(&[
                ("checkpoint_id", JsonValue::String(String::from("chk-0"))),
                ("delay_secs", JsonValue::Int(0)),
                ("reason_code", JsonValue::String(String::from("ok"))),
            ]),
        )
        .is_ok()
    );
    for bad_reboot in [
        params_from(&[
            ("checkpoint_id", JsonValue::String(String::from("BAD!"))),
            ("delay_secs", JsonValue::Int(0)),
            ("reason_code", JsonValue::String(String::from("ok"))),
        ]),
        params_from(&[
            ("checkpoint_id", JsonValue::String(String::from("chk-0"))),
            ("delay_secs", JsonValue::Int(-1)),
            ("reason_code", JsonValue::String(String::from("ok"))),
        ]),
        params_from(&[
            ("checkpoint_id", JsonValue::String(String::from("chk-0"))),
            ("delay_secs", JsonValue::String(String::from("0"))),
            ("reason_code", JsonValue::String(String::from("ok"))),
        ]),
        params_from(&[
            ("checkpoint_id", JsonValue::String(String::from("chk-0"))),
            (
                "delay_secs",
                JsonValue::Int(i64::try_from(MAX_REBOOT_DELAY_SECS + 1)?),
            ),
            ("reason_code", JsonValue::String(String::from("ok"))),
        ]),
        params_from(&[
            ("checkpoint_id", JsonValue::String(String::from("chk-0"))),
            ("delay_secs", JsonValue::Int(10)),
            (
                "reason_code",
                JsonValue::String(String::from("BAD REASON!")),
            ),
        ]),
    ] {
        assert!(parse_cmd(TypedHostAction::ScheduleReboot, &bad_reboot).is_err());
    }

    // 7. VerifyPostcondition
    let verify_file = parse_cmd(
        TypedHostAction::VerifyPostcondition,
        &params_from(&[
            ("check_kind", JsonValue::String(String::from("file-digest"))),
            (
                "subject_id",
                JsonValue::String(String::from("/etc/munio/a")),
            ),
            ("expected_digest", JsonValue::String(digest_hex.clone())),
        ]),
    )?;
    assert_eq!(verify_file.action(), TypedHostAction::VerifyPostcondition);
    assert_eq!(
        verify_file,
        TypedHostCommand::VerifyPostcondition(VerifyPostconditionCommand {
            check_kind: PostconditionCheckKind::FileDigest,
            subject_id: String::from("/etc/munio/a"),
            expected_digest: Some(digest),
            expected_value: None,
        })
    );
    // Non-file-digest with expected_value at MAX_POSTCONDITION_VALUE_LEN and check-kind-specific subjects
    assert!(
        parse_cmd(
            TypedHostAction::VerifyPostcondition,
            &params_from(&[
                (
                    "check_kind",
                    JsonValue::String(String::from("service-state")),
                ),
                ("subject_id", JsonValue::String(String::from("svc.1_2-3@4")),),
                (
                    "expected_value",
                    JsonValue::String("v".repeat(MAX_POSTCONDITION_VALUE_LEN)),
                ),
            ]),
        )
        .is_ok()
    );
    assert!(
        parse_cmd(
            TypedHostAction::VerifyPostcondition,
            &params_from(&[
                (
                    "check_kind",
                    JsonValue::String(String::from("package-version")),
                ),
                (
                    "subject_id",
                    JsonValue::String("p".repeat(MAX_PACKAGE_TOKEN_LEN)),
                ),
                ("expected_digest", JsonValue::String(digest_hex.clone())),
            ]),
        )
        .is_ok()
    );
    assert!(
        parse_cmd(
            TypedHostAction::VerifyPostcondition,
            &params_from(&[
                (
                    "check_kind",
                    JsonValue::String(String::from("fact-assertion")),
                ),
                (
                    "subject_id",
                    JsonValue::String("f".repeat(MAX_POSTCONDITION_SUBJECT_LEN)),
                ),
                ("expected_digest", JsonValue::String(digest_hex.clone())),
            ]),
        )
        .is_ok()
    );
    for (check_kind, valid_subject) in [
        ("policy-setting", "sysctl:net.ipv4.ip_forward"),
        ("policy-setting", r"registry:HKLM\Software\Munio\Mode"),
        (
            "policy-setting",
            "defaults:com.apple.screensaver:askForPassword",
        ),
        ("boot-generation", "gen-2026-12-16_01"),
        ("fact-assertion", "os.kernel.release"),
    ] {
        assert!(
            parse_cmd(
                TypedHostAction::VerifyPostcondition,
                &params_from(&[
                    ("check_kind", JsonValue::String(String::from(check_kind))),
                    ("subject_id", JsonValue::String(String::from(valid_subject))),
                    ("expected_value", JsonValue::String(String::from("ok"))),
                ]),
            )
            .is_ok(),
            "check_kind '{check_kind}' should accept subject '{valid_subject}'"
        );
    }

    for bad_verify in [
        params_from(&[
            ("check_kind", JsonValue::String(String::from("bad-kind"))),
            ("subject_id", JsonValue::String(String::from("sshd"))),
            ("expected_value", JsonValue::String(String::from("running"))),
        ]),
        // file-digest missing expected_digest
        params_from(&[
            ("check_kind", JsonValue::String(String::from("file-digest"))),
            (
                "subject_id",
                JsonValue::String(String::from("/etc/munio/a")),
            ),
            ("expected_value", JsonValue::String(String::from("ok"))),
        ]),
        // file-digest with traversal path
        params_from(&[
            ("check_kind", JsonValue::String(String::from("file-digest"))),
            (
                "subject_id",
                JsonValue::String(String::from("/etc/../shadow")),
            ),
            ("expected_digest", JsonValue::String(sha512_hex(b"x")?)),
        ]),
        // non-file-digest with invalid subject_id
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            ("subject_id", JsonValue::String(String::new())),
            ("expected_value", JsonValue::String(String::from("active"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            ("subject_id", JsonValue::String(String::from("-sshd"))),
            ("expected_value", JsonValue::String(String::from("active"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            ("subject_id", JsonValue::String(String::from("sshd;id"))),
            ("expected_value", JsonValue::String(String::from("active"))),
        ]),
        // Check-kind-specific subject_id grammar rejections (traversal, mixed separators, unknown backend)
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            ("subject_id", JsonValue::String(String::from(r"svc/1\2"))),
            ("expected_value", JsonValue::String(String::from("active"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            ("subject_id", JsonValue::String(String::from("svc..bad"))),
            ("expected_value", JsonValue::String(String::from("active"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("package-version")),
            ),
            ("subject_id", JsonValue::String(String::from("pkg..bad"))),
            ("expected_value", JsonValue::String(String::from("1.0"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("policy-setting")),
            ),
            (
                "subject_id",
                JsonValue::String(String::from("net.ipv4.ip_forward")),
            ),
            ("expected_value", JsonValue::String(String::from("1"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("policy-setting")),
            ),
            (
                "subject_id",
                JsonValue::String(String::from("unknown:net.ipv4.ip_forward")),
            ),
            ("expected_value", JsonValue::String(String::from("1"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("policy-setting")),
            ),
            (
                "subject_id",
                JsonValue::String(String::from("sysctl:net..ipv4")),
            ),
            ("expected_value", JsonValue::String(String::from("1"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("boot-generation")),
            ),
            ("subject_id", JsonValue::String(String::from("gen/1"))),
            ("expected_value", JsonValue::String(String::from("ok"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("fact-assertion")),
            ),
            ("subject_id", JsonValue::String(String::from("os..release"))),
            ("expected_value", JsonValue::String(String::from("ok"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("fact-assertion")),
            ),
            ("subject_id", JsonValue::String(String::from("os.release."))),
            ("expected_value", JsonValue::String(String::from("ok"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            (
                "subject_id",
                JsonValue::String("p".repeat(MAX_POSTCONDITION_SUBJECT_LEN + 1)),
            ),
            ("expected_value", JsonValue::String(String::from("active"))),
        ]),
        // non-file-digest missing both expected_digest and expected_value
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            ("subject_id", JsonValue::String(String::from("myapp"))),
        ]),
        // expected_value empty / oversized / control byte / wrong type
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            ("subject_id", JsonValue::String(String::from("myapp"))),
            ("expected_value", JsonValue::String(String::new())),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            ("subject_id", JsonValue::String(String::from("myapp"))),
            (
                "expected_value",
                JsonValue::String("v".repeat(MAX_POSTCONDITION_VALUE_LEN + 1)),
            ),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            ("subject_id", JsonValue::String(String::from("myapp"))),
            ("expected_value", JsonValue::String(String::from("bad\x01"))),
        ]),
        params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("service-state")),
            ),
            ("subject_id", JsonValue::String(String::from("myapp"))),
            ("expected_value", JsonValue::Int(1)),
        ]),
    ] {
        assert!(parse_cmd(TypedHostAction::VerifyPostcondition, &bad_verify).is_err());
    }

    Ok(())
}

// ============================================================================
// 3. Independent WorkItem re-verification & binding checks
// ============================================================================

#[test]
fn action_matches_plan_kind_is_a_strict_partition() -> TestResult {
    let actions = [
        TypedHostAction::InspectFacts,
        TypedHostAction::ManagePackage,
        TypedHostAction::ManageService,
        TypedHostAction::ManageFile,
        TypedHostAction::ApplyPolicySetting,
        TypedHostAction::ScheduleReboot,
        TypedHostAction::VerifyPostcondition,
    ];
    for action in actions {
        let obs = action_matches_plan_kind(ActionKind::Observe, action);
        let ver = action_matches_plan_kind(ActionKind::Verify, action);
        let conv = action_matches_plan_kind(ActionKind::Converge, action);
        assert_eq!(u8::from(obs) + u8::from(ver) + u8::from(conv), 1);
        assert_eq!(obs, action == TypedHostAction::InspectFacts);
        assert_eq!(ver, action == TypedHostAction::VerifyPostcondition);
        assert_eq!(conv, action.is_mutating());
    }
    Ok(())
}

#[test]
fn bind_verified_work_item_enforces_every_field_and_time_boundary() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc", suite);
    let peer = PeerIdentity::Unix {
        uid: 1000,
        gid: 1000,
    };

    let mut base_spec = TestWorkItemSpec::observe_default()?;
    base_spec.plan_window = Some((BASE_NOW_UNIX - 50, BASE_NOW_UNIX + 500));
    let (verified_base, plan_digest) = build_verified_work_item(&base_spec, BASE_NOW_UNIX)?;

    let req_params = params_from(&[("scope", JsonValue::String(String::from("system-summary")))]);
    let req = make_signed_request(
        "req-bind-01",
        &base_spec.tenant_id,
        &base_spec.operation_id,
        &base_spec.step_id,
        &base_spec.target_id,
        "adapter-01",
        &base_spec.executor_id,
        &base_spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        req_params.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let authorized = authorize_request_helper(
        &req,
        &peer,
        base_spec.lease_window,
        BASE_NOW_UNIX,
        suite,
        &ipc_trusted,
    )?;
    let cmd = TypedHostCommand::parse(
        TypedHostAction::InspectFacts,
        &req_params,
        &HostCommandPolicy::default(),
    )?;

    // Happy path + every VerifiedWorkItemBinding accessor
    let binding = bind_verified_work_item(
        &authorized,
        &cmd,
        &verified_base,
        HostIpcClockSample {
            now_unix: BASE_NOW_UNIX,
            clock_uncertainty_secs: 5,
        },
    )?;
    assert_eq!(binding.tenant_id(), &base_spec.tenant_id);
    assert_eq!(binding.operation_id(), base_spec.operation_id);
    assert_eq!(binding.step_id(), base_spec.step_id);
    assert_eq!(binding.target_id(), base_spec.target_id);
    assert_eq!(binding.plan_digest(), plan_digest);
    assert_eq!(binding.lease_id(), base_spec.lease_id);
    assert_eq!(binding.executor_id(), base_spec.executor_id);
    assert_eq!(binding.action_kind(), ActionKind::Observe);
    assert_eq!(binding.action(), TypedHostAction::InspectFacts);
    assert_eq!(
        binding.host_step_commitment(),
        compute_host_step_commitment(TypedHostAction::InspectFacts, &req_params)?
    );
    assert_eq!(binding.checked_at_unix(), BASE_NOW_UNIX);
    assert!(!binding.has_verified_quorum());

    // Converge work item with hardware quorum sets has_verified_quorum() == true
    let reboot_params = params_from(&[
        ("checkpoint_id", JsonValue::String(String::from("chk-q1"))),
        ("delay_secs", JsonValue::Int(0)),
        ("reason_code", JsonValue::String(String::from("patch"))),
    ]);
    let mut converge_spec = TestWorkItemSpec::observe_default()?;
    converge_spec.action_kind = ActionKind::Converge;
    converge_spec =
        converge_spec.with_step_commitment(TypedHostAction::ScheduleReboot, &reboot_params)?;
    let (verified_converge, converge_pd) = build_verified_work_item(&converge_spec, BASE_NOW_UNIX)?;
    let req_converge = make_signed_request(
        "req-bind-quorum",
        &converge_spec.tenant_id,
        &converge_spec.operation_id,
        &converge_spec.step_id,
        &converge_spec.target_id,
        "adapter-01",
        &converge_spec.executor_id,
        &converge_spec.lease_id,
        converge_pd,
        TypedHostAction::ScheduleReboot,
        reboot_params.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let auth_converge = authorize_request_helper(
        &req_converge,
        &peer,
        converge_spec.lease_window,
        BASE_NOW_UNIX,
        suite,
        &ipc_trusted,
    )?;
    let reboot_allowed_policy =
        HostCommandPolicy::default().with_reboot(RebootPolicy::allow_up_to(MAX_REBOOT_DELAY_SECS)?);
    let cmd_converge = TypedHostCommand::parse(
        TypedHostAction::ScheduleReboot,
        &reboot_params,
        &reboot_allowed_policy,
    )?;
    let quorum_binding = bind_verified_work_item(
        &auth_converge,
        &cmd_converge,
        &verified_converge,
        HostIpcClockSample {
            now_unix: BASE_NOW_UNIX,
            clock_uncertainty_secs: 5,
        },
    )?;
    assert!(quorum_binding.has_verified_quorum());
    assert_eq!(quorum_binding.action_kind(), ActionKind::Converge);
    assert_eq!(
        quorum_binding.host_step_commitment(),
        compute_host_step_commitment(TypedHostAction::ScheduleReboot, &reboot_params)?
    );

    // Mismatched command action
    let other_cmd = TypedHostCommand::parse(
        TypedHostAction::ScheduleReboot,
        &params_from(&[
            ("checkpoint_id", JsonValue::String(String::from("chk-1"))),
            ("delay_secs", JsonValue::Int(0)),
            ("reason_code", JsonValue::String(String::from("patch"))),
        ]),
        &reboot_allowed_policy,
    )?;
    assert!(matches!(
        bind_verified_work_item(
            &authorized,
            &other_cmd,
            &verified_base,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            },
        ),
        Err(HostError::ReverificationDenied(_))
    ));

    // Each individual identity/plan/lease/executor/action_kind mismatch on VerifiedWorkItem.
    // For each identity field mismatch (tenant/op/step/target), carry the verified item's exact
    // plan_digest on the authenticated request so ONLY that single identity field differs.
    let authorize_base_with_digest =
        |req_id: &str,
         pd: Sha512Digest|
         -> Result<AuthorizedHostStepRequest, Box<dyn std::error::Error>> {
            let r = make_signed_request(
                req_id,
                &base_spec.tenant_id,
                &base_spec.operation_id,
                &base_spec.step_id,
                &base_spec.target_id,
                "adapter-01",
                &base_spec.executor_id,
                &base_spec.lease_id,
                pd,
                TypedHostAction::InspectFacts,
                req_params.clone(),
                BASE_NOW_UNIX - 20,
                BASE_NOW_UNIX + 200,
                suite,
                &ipc_signing,
            )?;
            authorize_request_helper(
                &r,
                &peer,
                base_spec.lease_window,
                BASE_NOW_UNIX,
                suite,
                &ipc_trusted,
            )
        };

    let mut spec_tenant = TestWorkItemSpec::observe_default()?;
    spec_tenant.tenant_id = tenant_b()?;
    let (v_tenant, v_tenant_pd) = build_verified_work_item(&spec_tenant, BASE_NOW_UNIX)?;
    let auth_tenant_only = authorize_base_with_digest("req-mismatch-tenant", v_tenant_pd)?;
    assert!(
        bind_verified_work_item(
            &auth_tenant_only,
            &cmd,
            &v_tenant,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            }
        )
        .is_err()
    );

    let mut spec_op = TestWorkItemSpec::observe_default()?;
    spec_op.plan_window = base_spec.plan_window;
    spec_op.operation_id = String::from("op-other");
    let (v_op, v_op_pd) = build_verified_work_item(&spec_op, BASE_NOW_UNIX)?;
    assert_eq!(v_op_pd, plan_digest);
    assert!(
        bind_verified_work_item(
            &authorized,
            &cmd,
            &v_op,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            }
        )
        .is_err()
    );

    let mut spec_step = TestWorkItemSpec::observe_default()?;
    spec_step.step_id = String::from("step-other");
    let (verified_step, verified_step_digest) =
        build_verified_work_item(&spec_step, BASE_NOW_UNIX)?;
    let auth_step_only = authorize_base_with_digest("req-mismatch-step", verified_step_digest)?;
    assert!(
        bind_verified_work_item(
            &auth_step_only,
            &cmd,
            &verified_step,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            }
        )
        .is_err()
    );

    let mut spec_target = TestWorkItemSpec::observe_default()?;
    spec_target.target_id = String::from("target-other");
    let (v_target, v_target_pd) = build_verified_work_item(&spec_target, BASE_NOW_UNIX)?;
    let auth_target_only = authorize_base_with_digest("req-mismatch-target", v_target_pd)?;
    assert!(
        bind_verified_work_item(
            &auth_target_only,
            &cmd,
            &v_target,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            }
        )
        .is_err()
    );

    // Different plan_digest (same tenant/op/step/target, different plan_window -> different plan_digest)
    let spec_plan = TestWorkItemSpec::observe_default()?;
    let (v_plan, other_digest) = build_verified_work_item(&spec_plan, BASE_NOW_UNIX)?;
    assert_ne!(other_digest, plan_digest);
    assert!(
        bind_verified_work_item(
            &authorized,
            &cmd,
            &v_plan,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            }
        )
        .is_err()
    );

    // Different lease_id (same plan_digest as base_spec!)
    let mut spec_lease = TestWorkItemSpec::observe_default()?;
    spec_lease.plan_window = base_spec.plan_window;
    spec_lease.lease_id = String::from("lease-other");
    let (v_lease, lease_pd) = build_verified_work_item(&spec_lease, BASE_NOW_UNIX)?;
    assert_eq!(lease_pd, plan_digest);
    assert!(
        bind_verified_work_item(
            &authorized,
            &cmd,
            &v_lease,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            }
        )
        .is_err()
    );

    // Different executor_id (same plan_digest as base_spec!)
    let mut spec_exec = TestWorkItemSpec::observe_default()?;
    spec_exec.plan_window = base_spec.plan_window;
    spec_exec.executor_id = String::from("worker-other");
    let (v_exec, exec_pd) = build_verified_work_item(&spec_exec, BASE_NOW_UNIX)?;
    assert_eq!(exec_pd, plan_digest);
    assert!(
        bind_verified_work_item(
            &authorized,
            &cmd,
            &v_exec,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            }
        )
        .is_err()
    );

    // ActionKind mismatch: plan is Verify, request is InspectFacts (same plan_digest!)
    let mut spec_verify_kind = TestWorkItemSpec::observe_default()?;
    spec_verify_kind.action_kind = ActionKind::Verify;
    let (v_verify_kind, verify_pd) = build_verified_work_item(&spec_verify_kind, BASE_NOW_UNIX)?;
    let req_wrong_kind = make_signed_request(
        "req-bind-kind",
        &spec_verify_kind.tenant_id,
        &spec_verify_kind.operation_id,
        &spec_verify_kind.step_id,
        &spec_verify_kind.target_id,
        "adapter-01",
        &spec_verify_kind.executor_id,
        &spec_verify_kind.lease_id,
        verify_pd,
        TypedHostAction::InspectFacts,
        req_params.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let auth_wrong_kind = authorize_request_helper(
        &req_wrong_kind,
        &peer,
        spec_verify_kind.lease_window,
        BASE_NOW_UNIX,
        suite,
        &ipc_trusted,
    )?;
    assert!(
        bind_verified_work_item(
            &auth_wrong_kind,
            &cmd,
            &v_verify_kind,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            }
        )
        .is_err()
    );

    // Clock underflow & overflow
    assert!(
        bind_verified_work_item(
            &authorized,
            &cmd,
            &verified_base,
            HostIpcClockSample {
                now_unix: 2,
                clock_uncertainty_secs: 5,
            }
        )
        .is_err()
    );
    assert!(
        bind_verified_work_item(
            &authorized,
            &cmd,
            &verified_base,
            HostIpcClockSample {
                now_unix: u64::MAX,
                clock_uncertainty_secs: 1,
            }
        )
        .is_err()
    );

    // Exact boundary tests for auth_bounds, req.authorization, and lease.window:
    // Case A: auth_bounds tighter than req.authorization and lease (triggers auth_bounds failure)
    let mut tight_plan_spec = TestWorkItemSpec::observe_default()?;
    tight_plan_spec.plan_window = Some((BASE_NOW_UNIX - 10, BASE_NOW_UNIX + 10));
    let (v_tight_plan, tight_pd) = build_verified_work_item(&tight_plan_spec, BASE_NOW_UNIX)?;
    let req_wide = make_signed_request(
        "req-wide-01",
        &tight_plan_spec.tenant_id,
        &tight_plan_spec.operation_id,
        &tight_plan_spec.step_id,
        &tight_plan_spec.target_id,
        "adapter-01",
        &tight_plan_spec.executor_id,
        &tight_plan_spec.lease_id,
        tight_pd,
        TypedHostAction::InspectFacts,
        req_params.clone(),
        BASE_NOW_UNIX - 50,
        BASE_NOW_UNIX + 50,
        suite,
        &ipc_signing,
    )?;
    let auth_wide = authorize_request_helper(
        &req_wide,
        &peer,
        tight_plan_spec.lease_window,
        BASE_NOW_UNIX,
        suite,
        &ipc_trusted,
    )?;
    assert!(
        bind_verified_work_item(
            &auth_wide,
            &cmd,
            &v_tight_plan,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX + 10,
                clock_uncertainty_secs: 0,
            }
        )
        .is_err()
    );

    // Case B: req.authorization boundaries: issued = BASE - 20, expires = BASE + 200
    assert!(
        bind_verified_work_item(
            &authorized,
            &cmd,
            &verified_base,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX - 20,
                clock_uncertainty_secs: 0,
            }
        )
        .is_ok()
    );
    assert!(
        bind_verified_work_item(
            &authorized,
            &cmd,
            &verified_base,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX - 21,
                clock_uncertainty_secs: 0,
            }
        )
        .is_err()
    );
    assert!(
        bind_verified_work_item(
            &authorized,
            &cmd,
            &verified_base,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX + 199,
                clock_uncertainty_secs: 0,
            }
        )
        .is_ok()
    );
    assert!(
        bind_verified_work_item(
            &authorized,
            &cmd,
            &verified_base,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX + 200,
                clock_uncertainty_secs: 0,
            }
        )
        .is_err()
    );

    // Case C: lease.window boundaries tighter than req.authorization
    let mut tight_lease_spec = TestWorkItemSpec::observe_default()?;
    tight_lease_spec.lease_window = LeaseWindow {
        issued_at_unix: BASE_NOW_UNIX - 10,
        expires_at_unix: BASE_NOW_UNIX + 10,
        max_duration_secs: 1_800,
    };
    let (v_tight_lease, tl_pd) = build_verified_work_item(&tight_lease_spec, BASE_NOW_UNIX)?;
    let req_tl = make_signed_request(
        "req-tl-01",
        &tight_lease_spec.tenant_id,
        &tight_lease_spec.operation_id,
        &tight_lease_spec.step_id,
        &tight_lease_spec.target_id,
        "adapter-01",
        &tight_lease_spec.executor_id,
        &tight_lease_spec.lease_id,
        tl_pd,
        TypedHostAction::InspectFacts,
        req_params,
        BASE_NOW_UNIX - 100,
        BASE_NOW_UNIX + 100,
        suite,
        &ipc_signing,
    )?;
    let auth_tl = authorize_request_helper(
        &req_tl,
        &peer,
        tight_lease_spec.lease_window,
        BASE_NOW_UNIX,
        suite,
        &ipc_trusted,
    )?;
    assert!(
        bind_verified_work_item(
            &auth_tl,
            &cmd,
            &v_tight_lease,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX - 10,
                clock_uncertainty_secs: 0,
            }
        )
        .is_ok()
    );
    assert!(
        bind_verified_work_item(
            &auth_tl,
            &cmd,
            &v_tight_lease,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX - 11,
                clock_uncertainty_secs: 0,
            }
        )
        .is_err()
    );
    assert!(
        bind_verified_work_item(
            &auth_tl,
            &cmd,
            &v_tight_lease,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX + 9,
                clock_uncertainty_secs: 0,
            }
        )
        .is_ok()
    );
    assert!(
        bind_verified_work_item(
            &auth_tl,
            &cmd,
            &v_tight_lease,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX + 10,
                clock_uncertainty_secs: 0,
            }
        )
        .is_err()
    );

    // WorkItemStepReverifier error paths: verifier fails / clock fails
    let failing_verifier = StubWorkItemVerifier {
        spec: TestWorkItemSpec::observe_default()?,
        verify_now_unix: BASE_NOW_UNIX,
        fail: true,
    };
    let ok_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let rev_fail_v = WorkItemStepReverifier::new(&failing_verifier, &ok_clock);
    assert!(matches!(
        rev_fail_v.reverify(&authorized, &cmd),
        Err(HostError::ReverificationDenied(_))
    ));

    let ok_verifier = StubWorkItemVerifier {
        spec: base_spec,
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_fail_c = WorkItemStepReverifier::new(&ok_verifier, &FailingWallClock);
    assert!(matches!(
        rev_fail_c.reverify(&authorized, &cmd),
        Err(HostError::ReverificationDenied(_))
    ));
    Ok(())
}

// ============================================================================
// 4. Wire error frames & Server configuration validation
// ============================================================================

#[test]
fn wire_error_frame_codec_and_server_config_boundaries() -> TestResult {
    let f1 = encode_wire_error_frame(WIRE_ERROR_MALFORMED_FRAME)?;
    assert_eq!(decode_wire_error_frame(&f1)?, WIRE_ERROR_MALFORMED_FRAME);
    let f2 = encode_wire_error_frame(WIRE_ERROR_REQUEST_DENIED)?;
    assert_eq!(decode_wire_error_frame(&f2)?, WIRE_ERROR_REQUEST_DENIED);

    assert!(matches!(
        encode_wire_error_frame("arbitrary-oracle-detail"),
        Err(HostError::InvalidServerConfig(_))
    ));

    // decode_wire_error_frame rejects invalid schemas and non-sanitized messages
    assert!(decode_wire_error_frame(&[0, 0]).is_err());
    let non_obj = encode_frame(&JsonValue::Array(vec![JsonValue::Int(1)]))?;
    assert!(decode_wire_error_frame(&non_obj).is_err());
    let extra_field = encode_frame(&JsonValue::Object(params_from(&[
        ("version", JsonValue::Int(HOST_IPC_PROTOCOL_VERSION)),
        (
            "error",
            JsonValue::String(String::from(WIRE_ERROR_REQUEST_DENIED)),
        ),
        ("extra", JsonValue::Bool(true)),
    ])))?;
    assert!(decode_wire_error_frame(&extra_field).is_err());
    let missing_ver = encode_frame(&JsonValue::Object(params_from(&[
        ("v", JsonValue::Int(HOST_IPC_PROTOCOL_VERSION)),
        (
            "error",
            JsonValue::String(String::from(WIRE_ERROR_REQUEST_DENIED)),
        ),
    ])))?;
    assert!(decode_wire_error_frame(&missing_ver).is_err());
    let bad_ver = encode_frame(&JsonValue::Object(params_from(&[
        ("version", JsonValue::Int(HOST_IPC_PROTOCOL_VERSION + 1)),
        (
            "error",
            JsonValue::String(String::from(WIRE_ERROR_REQUEST_DENIED)),
        ),
    ])))?;
    assert!(decode_wire_error_frame(&bad_ver).is_err());
    let missing_err = encode_frame(&JsonValue::Object(params_from(&[
        ("version", JsonValue::Int(HOST_IPC_PROTOCOL_VERSION)),
        ("other", JsonValue::Int(0)),
    ])))?;
    assert!(decode_wire_error_frame(&missing_err).is_err());
    let unsanitized = encode_frame(&JsonValue::Object(params_from(&[
        ("version", JsonValue::Int(HOST_IPC_PROTOCOL_VERSION)),
        ("error", JsonValue::String(String::from("lease-not-found"))),
    ])))?;
    assert!(decode_wire_error_frame(&unsanitized).is_err());

    // Server config validation boundaries
    let peer = PeerIdentity::Unix {
        uid: 1000,
        gid: 1000,
    };
    let acl =
        HostIpcAclPolicy::for_executor(String::from("worker-exec-01"), BTreeSet::from([peer]))?;

    let valid_min = HostAdapterServerConfig {
        client_acl: acl.clone(),
        max_concurrent_connections: 1,
        request_deadline_micros: 1,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    };
    let srv_min = HostAdapterServer::new(valid_min.clone())?;
    assert_eq!(srv_min.config(), &valid_min);
    assert_eq!(srv_min.active_connections(), 0);
    assert_eq!(srv_min.max_concurrent_connections(), 1);

    let valid_max = HostAdapterServerConfig {
        client_acl: acl.clone(),
        max_concurrent_connections: MAX_HOST_SERVER_CONCURRENCY,
        request_deadline_micros: MAX_REQUEST_DEADLINE_MICROS,
        send_error_frame_on_post_acl_denial: false,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    };
    let srv_max = HostAdapterServer::new(valid_max)?;
    assert_eq!(
        srv_max.max_concurrent_connections(),
        MAX_HOST_SERVER_CONCURRENCY
    );

    for (cap, deadline) in [
        (0, 10),
        (MAX_HOST_SERVER_CONCURRENCY + 1, 10),
        (1, 0),
        (1, MAX_REQUEST_DEADLINE_MICROS + 1),
    ] {
        assert!(matches!(
            HostAdapterServer::new(HostAdapterServerConfig {
                client_acl: acl.clone(),
                max_concurrent_connections: cap,
                request_deadline_micros: deadline,
                send_error_frame_on_post_acl_denial: true,
                command_policy: HostCommandPolicy::default(),
                peer_rejection_audit: PeerRejectionAuditPolicy::default(),
            }),
            Err(HostError::InvalidServerConfig(_))
        ));
    }
    Ok(())
}

// ============================================================================
// 5. Full HostAdapterServer end-to-end tests + vertical slice with HostIpcClient
// ============================================================================

#[test]
fn server_vertical_slice_with_host_ipc_client_and_peer_acl_first() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-vs", suite);
    let client_peer = PeerIdentity::Unix {
        uid: 1001,
        gid: 1001,
    };
    let server_peer = PeerIdentity::Unix { uid: 0, gid: 0 };
    let rogue_peer = PeerIdentity::Unix {
        uid: 65534,
        gid: 65534,
    };

    let spec = TestWorkItemSpec::observe_default()?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let req_params = params_from(&[("scope", JsonValue::String(String::from("system-summary")))]);
    let req = make_signed_request(
        "req-vs-01",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        req_params,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;

    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([client_peer.clone()]),
        )?,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let reverifier = WorkItemStepReverifier::new(&verifier, &wall_clock);
    let mono_clock = FixedMonoClock(1_000);
    let evidence_digest = sha512_of(b"facts-evidence-01")?;

    // Coupled transport bridging real HostIpcClient -> HostAdapterServer!
    struct CoupledTransport<'a> {
        server: &'a HostAdapterServer,
        auth_ctx: &'a HostIpcAuthContext<'a>,
        replay_store: HostIpcReplayGuard,
        reverifier: &'a WorkItemStepReverifier<'a, StubWorkItemVerifier, FixedHostIpcClock>,
        backend: RecordingBackend<'a>,
        audit: InMemoryHostAuditSink,
        client_peer: PeerIdentity,
        server_peer: PeerIdentity,
        response_bytes: Vec<u8>,
        read_pos: usize,
        last_outcome: Option<HostConnectionOutcome>,
    }

    impl HostIpcInboundFramePort for CoupledTransport<'_> {
        fn set_read_timeout(
            &mut self,
            _timeout: Option<Duration>,
        ) -> Result<(), HostIpcFrameReadError> {
            Ok(())
        }
        fn read_chunk(&mut self, dst: &mut [u8]) -> Result<usize, HostIpcFrameReadError> {
            if self.read_pos >= self.response_bytes.len() {
                return Ok(0);
            }
            let take = dst.len().min(self.response_bytes.len() - self.read_pos);
            dst[..take].copy_from_slice(&self.response_bytes[self.read_pos..self.read_pos + take]);
            self.read_pos += take;
            Ok(take)
        }
    }

    impl HostIpcTransport for CoupledTransport<'_> {
        fn is_available(&self) -> bool {
            true
        }
        fn server_peer_identity(&self) -> Result<PeerIdentity, ExecutionError> {
            Ok(self.server_peer.clone())
        }
        fn client_peer_identity(&self) -> Result<PeerIdentity, ExecutionError> {
            Ok(self.client_peer.clone())
        }
        fn send_request_frame(
            &mut self,
            request_frame: &[u8],
            _write_timeout: Duration,
        ) -> Result<(), ExecutionError> {
            let mut conn =
                MockServerConnection::new(self.client_peer.clone(), request_frame.to_vec());
            let mono = FixedMonoClock(1_000);
            let outcome = self
                .server
                .handle_connection(
                    &mut conn,
                    &mono,
                    self.auth_ctx,
                    &mut self.replay_store,
                    self.reverifier,
                    &mut self.backend,
                    &CryptoEvidenceHasher,
                    &mut self.audit,
                )
                .map_err(|_| ExecutionError::HostIpc("server rejected connection"))?;
            self.last_outcome = Some(outcome);
            self.response_bytes = conn.written_frames.pop().unwrap_or_default();
            self.read_pos = 0;
            Ok(())
        }
    }

    let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, evidence_digest, Some("ok"));
    backend.server_for_probe = Some(&server);
    let transport = CoupledTransport {
        server: &server,
        auth_ctx: &auth_ctx,
        replay_store: HostIpcReplayGuard::new(),
        reverifier: &reverifier,
        backend,
        audit: InMemoryHostAuditSink::new(),
        client_peer: client_peer.clone(),
        server_peer: server_peer.clone(),
        response_bytes: Vec::new(),
        read_pos: 0,
        last_outcome: None,
    };

    let mut client = HostIpcClient::new(
        transport,
        HostIpcServerAclPolicy::for_adapter_host(
            String::from("adapter-01"),
            BTreeSet::from([server_peer]),
        )?,
    );
    let resp = client.dispatch(&req, &mono_clock, 1_000_000)?;
    assert_eq!(resp.request_id, "req-vs-01");
    assert_eq!(resp.outcome, HostStepOutcome::Applied);
    assert_eq!(resp.evidence_digest, evidence_digest);
    assert_eq!(resp.detail_code.as_deref(), Some("ok"));
    assert_eq!(server.active_connections(), 0);

    // Unauthorized peer is rejected strictly BEFORE permit acquisition, reading, or writing
    // even when all concurrency slots are already saturated!
    let _permit_first = server.connection_limiter().try_acquire()?;
    let _permit_second = server.connection_limiter().try_acquire()?;
    assert_eq!(server.active_connections(), 2);

    let mut rogue_conn =
        MockServerConnection::new(rogue_peer.clone(), encode_frame(&req.to_json()?)?);
    let mut rogue_replay = HostIpcReplayGuard::new();
    let mut rogue_backend = RecordingBackend::ok(HostStepOutcome::Applied, evidence_digest, None);
    let mut rogue_audit = InMemoryHostAuditSink::new();
    let rogue_err = server.handle_connection(
        &mut rogue_conn,
        &mono_clock,
        &auth_ctx,
        &mut rogue_replay,
        &reverifier,
        &mut rogue_backend,
        &CryptoEvidenceHasher,
        &mut rogue_audit,
    );
    assert_eq!(rogue_err, Err(HostError::UnauthorizedPeer));
    assert_eq!(rogue_conn.bytes_read, 0);
    assert!(rogue_conn.written_frames.is_empty());
    assert!(rogue_conn.closed);
    assert_eq!(rogue_conn.close_calls, 1);
    assert_eq!(rogue_backend.calls, 0);
    assert_eq!(
        rogue_audit.events(),
        &[HostAuditEvent::PeerRejected { peer: rogue_peer }]
    );

    // ACL-admitted peer while server permits are saturated -> ConcurrencyLimitExceeded + 0 bytes
    // read + write timeout capped at MAX_SATURATION_REJECTION_WRITE_DEADLINE_MICROS (100 ms),
    // independent of the much larger request_deadline_micros.
    let mut sat_conn =
        MockServerConnection::new(client_peer.clone(), encode_frame(&req.to_json()?)?);
    let mut sat_audit = InMemoryHostAuditSink::new();
    let sat_err = server.handle_connection(
        &mut sat_conn,
        &mono_clock,
        &auth_ctx,
        &mut rogue_replay,
        &reverifier,
        &mut rogue_backend,
        &CryptoEvidenceHasher,
        &mut sat_audit,
    );
    assert_eq!(sat_err, Err(HostError::ConcurrencyLimitExceeded));
    assert_eq!(sat_conn.bytes_read, 0);
    assert!(sat_conn.closed);
    assert_eq!(sat_conn.close_calls, 1);
    assert_eq!(sat_conn.written_frames.len(), 1);
    assert_eq!(
        sat_conn.observed_write_timeouts,
        vec![Duration::from_micros(
            MAX_SATURATION_REJECTION_WRITE_DEADLINE_MICROS
        )]
    );
    assert_eq!(
        decode_wire_error_frame(&sat_conn.written_frames[0])?,
        WIRE_ERROR_REQUEST_DENIED
    );
    assert_eq!(sat_audit.events().len(), 1);

    // When request_deadline_micros is already smaller than the saturation rejection ceiling,
    // the shorter configured deadline is preserved instead of being extended.
    let short_deadline_micros = 25_000;
    let short_server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([client_peer.clone()]),
        )?,
        max_concurrent_connections: 1,
        request_deadline_micros: short_deadline_micros,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let _short_permit = short_server.connection_limiter().try_acquire()?;
    let mut short_sat_conn =
        MockServerConnection::new(client_peer.clone(), encode_frame(&req.to_json()?)?);
    let mut short_sat_audit = InMemoryHostAuditSink::new();
    assert_eq!(
        short_server.handle_connection(
            &mut short_sat_conn,
            &mono_clock,
            &auth_ctx,
            &mut rogue_replay,
            &reverifier,
            &mut rogue_backend,
            &CryptoEvidenceHasher,
            &mut short_sat_audit,
        ),
        Err(HostError::ConcurrencyLimitExceeded)
    );
    assert_eq!(short_sat_conn.close_calls, 1);
    assert_eq!(
        short_sat_conn.observed_write_timeouts,
        vec![Duration::from_micros(short_deadline_micros)]
    );

    // Peer credential lookup failure -> closes connection, 0 bytes read/written
    let mut bad_peer_conn =
        MockServerConnection::with_peer_error(HostError::Transport("SO_PEERCRED failed"));
    let bad_peer_err = server.handle_connection(
        &mut bad_peer_conn,
        &mono_clock,
        &auth_ctx,
        &mut rogue_replay,
        &reverifier,
        &mut rogue_backend,
        &CryptoEvidenceHasher,
        &mut sat_audit,
    );
    assert_eq!(
        bad_peer_err,
        Err(HostError::Transport("SO_PEERCRED failed"))
    );
    assert!(bad_peer_conn.closed);
    assert_eq!(bad_peer_conn.close_calls, 1);
    assert_eq!(bad_peer_conn.bytes_read, 0);
    assert!(bad_peer_conn.written_frames.is_empty());
    Ok(())
}

#[test]
fn server_enforces_permits_deadlines_sanitization_digests_and_backend_outcomes() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-srv", suite);
    let client_peer = PeerIdentity::Unix {
        uid: 2000,
        gid: 2000,
    };

    let mut conv_spec = TestWorkItemSpec::observe_default()?;
    conv_spec.action_kind = ActionKind::Converge;

    let obs_all_params = params_from(&[("scope", JsonValue::String(String::from("all")))]);
    let obs_spec = TestWorkItemSpec::observe_default()?
        .with_step_commitment(TypedHostAction::InspectFacts, &obs_all_params)?;
    let (_, obs_plan_digest) = build_verified_work_item(&obs_spec, BASE_NOW_UNIX)?;

    let make_server = |send_err: bool| -> Result<HostAdapterServer, Box<dyn std::error::Error>> {
        Ok(HostAdapterServer::new(HostAdapterServerConfig {
            client_acl: HostIpcAclPolicy::for_executor(
                String::from("worker-exec-01"),
                BTreeSet::from([client_peer.clone()]),
            )?,
            max_concurrent_connections: 1,
            request_deadline_micros: 100,
            send_error_frame_on_post_acl_denial: send_err,
            command_policy: HostCommandPolicy::default()
                .with_policy_setting(PolicySettingPolicy::new(vec![PolicySettingPrefix::parse(
                    PolicyBackendKind::Sysctl,
                    "net.ipv4",
                )?]))
                .with_reboot(RebootPolicy::allow_up_to(MAX_REBOOT_DELAY_SECS)?),
            peer_rejection_audit: PeerRejectionAuditPolicy::default(),
        })?)
    };

    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        obs_spec.lease_id.clone(),
        obs_spec.tenant_id.clone(),
        obs_spec.operation_id.clone(),
        obs_spec.step_id.clone(),
        obs_spec.target_id.clone(),
        obs_spec.executor_id.clone(),
        obs_spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &obs_spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };

    let obs_verifier = StubWorkItemVerifier {
        spec: obs_spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let obs_rev = WorkItemStepReverifier::new(&obs_verifier, &wall_clock);

    let srv_with_err = make_server(true)?;
    let srv_no_err = make_server(false)?;
    let mono_ok = FixedMonoClock(1_000);
    let ev = sha512_of(b"ev")?;

    // A. Concurrency saturation with send_error_frame_on_post_acl_denial = false -> 0 bytes written
    {
        let _p = srv_no_err.connection_limiter().try_acquire()?;
        let mut conn = MockServerConnection::new(client_peer.clone(), Vec::new());
        let mut replay = HostIpcReplayGuard::new();
        let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit = InMemoryHostAuditSink::new();
        assert_eq!(
            srv_no_err.handle_connection(
                &mut conn,
                &mono_ok,
                &auth_ctx,
                &mut replay,
                &obs_rev,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit,
            ),
            Err(HostError::ConcurrencyLimitExceeded)
        );
        assert!(conn.written_frames.is_empty());
        assert!(conn.closed);
    }

    // B. Monotonic deadline overflow
    {
        let mut conn = MockServerConnection::new(client_peer.clone(), Vec::new());
        let mut replay = HostIpcReplayGuard::new();
        let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit = InMemoryHostAuditSink::new();
        let overflow_clock = FixedMonoClock(u64::MAX);
        assert!(matches!(
            srv_with_err.handle_connection(
                &mut conn,
                &overflow_clock,
                &auth_ctx,
                &mut replay,
                &obs_rev,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit,
            ),
            Err(HostError::Transport(_))
        ));
        assert!(conn.closed);
    }

    // C. Pre-auth failures collapse to uniform wire errors (malformed frame vs request denied)
    {
        let mut replay = HostIpcReplayGuard::new();
        let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit = InMemoryHostAuditSink::new();

        // Malformed frame -> WIRE_ERROR_MALFORMED_FRAME
        let mut bad_conn =
            MockServerConnection::new(client_peer.clone(), vec![0, 0, 0, 2, b'{', b'!']);
        assert!(matches!(
            srv_with_err.handle_connection(
                &mut bad_conn,
                &mono_ok,
                &auth_ctx,
                &mut replay,
                &obs_rev,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit,
            ),
            Err(HostError::Execution(ExecutionError::HostIpc(_)))
        ));
        assert_eq!(bad_conn.written_frames.len(), 1);
        assert_eq!(
            decode_wire_error_frame(&bad_conn.written_frames[0])?,
            WIRE_ERROR_MALFORMED_FRAME
        );
        assert!(bad_conn.closed);

        // Wrong target -> AuthDenied -> WIRE_ERROR_REQUEST_DENIED
        let bad_target_req = make_signed_request(
            "req-bad-target",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "wrong-target",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            obs_plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("scope", JsonValue::String(String::from("all")))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let mut denied_conn = MockServerConnection::new(
            client_peer.clone(),
            encode_frame(&bad_target_req.to_json()?)?,
        );
        assert!(matches!(
            srv_with_err.handle_connection(
                &mut denied_conn,
                &mono_ok,
                &auth_ctx,
                &mut replay,
                &obs_rev,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit,
            ),
            Err(HostError::Execution(ExecutionError::AuthDenied(_)))
        ));
        assert_eq!(
            decode_wire_error_frame(&denied_conn.written_frames[0])?,
            WIRE_ERROR_REQUEST_DENIED
        );

        // With send_error_frame_on_post_acl_denial = false -> 0 bytes written on pre-auth denial
        let mut silent_conn = MockServerConnection::new(
            client_peer.clone(),
            encode_frame(&bad_target_req.to_json()?)?,
        );
        assert!(
            srv_no_err
                .handle_connection(
                    &mut silent_conn,
                    &mono_ok,
                    &auth_ctx,
                    &mut replay,
                    &obs_rev,
                    &mut backend,
                    &CryptoEvidenceHasher,
                    &mut audit,
                )
                .is_err()
        );
        assert!(silent_conn.written_frames.is_empty());
        assert!(silent_conn.closed);
    }

    // D. Invalid command params -> correlated Refused response + verified canonical refusal digest
    {
        let bad_cmd_req = make_signed_request(
            "req-bad-params",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            obs_plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("scope", JsonValue::String(String::from("invalid-scope")))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let mut conn =
            MockServerConnection::new(client_peer.clone(), encode_frame(&bad_cmd_req.to_json()?)?);
        let mut replay = HostIpcReplayGuard::new();
        let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit = InMemoryHostAuditSink::new();
        let outcome = srv_with_err.handle_connection(
            &mut conn,
            &mono_ok,
            &auth_ctx,
            &mut replay,
            &obs_rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        let HostConnectionOutcome::RefusedOrFailed(resp) = outcome else {
            return Err("expected RefusedOrFailed".into());
        };
        assert_eq!(resp.outcome, HostStepOutcome::Refused);
        assert_eq!(
            resp.detail_code.as_deref(),
            Some(DETAIL_CODE_INVALID_COMMAND_PARAMS)
        );
        assert_eq!(backend.calls, 0);
        // Verify exact canonical domain-separated refusal evidence_digest (including all
        // correlation fields: adapter_host_id, executor_id, lease_id, plan_digest).
        let expected_ev_json = JsonValue::Object(params_from(&[
            ("version", JsonValue::Int(HOST_IPC_PROTOCOL_VERSION)),
            (
                "request_id",
                JsonValue::String(String::from("req-bad-params")),
            ),
            (
                "tenant_id",
                JsonValue::String(String::from(DEFAULT_TENANT_STR)),
            ),
            (
                "operation_id",
                JsonValue::String(String::from("op-host-01")),
            ),
            ("step_id", JsonValue::String(String::from("step-host-01"))),
            (
                "target_id",
                JsonValue::String(String::from("host-target-01")),
            ),
            (
                "adapter_host_id",
                JsonValue::String(String::from("adapter-01")),
            ),
            (
                "executor_id",
                JsonValue::String(String::from("worker-exec-01")),
            ),
            ("lease_id", JsonValue::String(String::from("lease-host-01"))),
            ("plan_digest", JsonValue::String(obs_plan_digest.to_hex())),
            ("action", JsonValue::String(String::from("inspect-facts"))),
            ("outcome", JsonValue::String(String::from("refused"))),
            (
                "detail_code",
                JsonValue::String(String::from(DETAIL_CODE_INVALID_COMMAND_PARAMS)),
            ),
        ]))
        .to_canonical_string()?;
        let expected_refusal_digest = try_sha512_domain(
            DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG,
            expected_ev_json.as_bytes(),
        )?;
        assert_eq!(resp.evidence_digest, expected_refusal_digest);
        // Domain-separated SHA-512 MUST differ from raw SHA-512 and from the policy-value domain
        // for identical canonical bytes, and is distinct from SHA-256 policy effective_value_digest.
        assert_ne!(
            expected_refusal_digest,
            sha512_of(expected_ev_json.as_bytes())?
        );
        assert_ne!(
            expected_refusal_digest,
            try_sha512_domain(
                DOMAIN_HOST_POLICY_VALUE_SHA512_TAG,
                expected_ev_json.as_bytes()
            )?
        );
        assert_eq!(
            try_sha256(expected_ev_json.as_bytes())?.as_bytes().len(),
            32
        );
        assert_eq!(expected_refusal_digest.as_bytes().len(), 64);

        let wire_resp = HostStepResponse::from_json(&decode_frame(&conn.written_frames[0])?)?;
        assert_eq!(wire_resp, resp);
        assert!(matches!(
            audit.events().last(),
            Some(HostAuditEvent::StepRefused {
                detail_code: DETAIL_CODE_INVALID_COMMAND_PARAMS,
                ..
            })
        ));
    }

    // E. Policy setting value_digest verification: matching domain-separated Set/Verify, Delete,
    //    mismatched Set, and raw un-domain-separated SHA-512 Set (must be refused).
    {
        let desired_val = JsonValue::Object(params_from(&[("ipv4_forward", JsonValue::Int(0))]));
        let canonical_val = desired_val.to_canonical_string()?;
        let good_digest = try_sha512_domain(
            DOMAIN_HOST_POLICY_VALUE_SHA512_TAG,
            canonical_val.as_bytes(),
        )?
        .to_hex();
        let raw_undomained_digest = sha512_hex(canonical_val.as_bytes())?;
        let wrong_domain_digest = try_sha512_domain(
            DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG,
            canonical_val.as_bytes(),
        )?
        .to_hex();
        let wrong_digest = sha512_hex(b"different-value")?;

        let mut replay = HostIpcReplayGuard::new();
        for (req_id, op, dig_opt, val_opt, expect_executed) in [
            (
                "req-pol-set-ok",
                "set",
                Some(good_digest.clone()),
                Some(desired_val.clone()),
                true,
            ),
            (
                "req-pol-ver-rejected",
                "verify",
                Some(good_digest),
                Some(desired_val.clone()),
                false,
            ),
            ("req-pol-del-ok", "delete", None, None, true),
            (
                "req-pol-raw-sha512",
                "set",
                Some(raw_undomained_digest),
                Some(desired_val.clone()),
                false,
            ),
            (
                "req-pol-wrong-domain",
                "set",
                Some(wrong_domain_digest),
                Some(desired_val.clone()),
                false,
            ),
            (
                "req-pol-bad-dig",
                "set",
                Some(wrong_digest),
                Some(desired_val),
                false,
            ),
        ] {
            let mut p = params_from(&[
                (
                    "setting_key",
                    JsonValue::String(String::from("net.ipv4.ip_forward")),
                ),
                ("backend_kind", JsonValue::String(String::from("sysctl"))),
                ("operation", JsonValue::String(String::from(op))),
            ]);
            if let Some(d) = dig_opt {
                p.insert(String::from("value_digest"), JsonValue::String(d));
            }
            if let Some(v) = val_opt {
                p.insert(String::from("desired_value"), v);
            }
            let iter_spec = conv_spec
                .clone()
                .with_step_commitment(TypedHostAction::ApplyPolicySetting, &p)?;
            let (_, iter_plan_digest) = build_verified_work_item(&iter_spec, BASE_NOW_UNIX)?;
            let iter_verifier = StubWorkItemVerifier {
                spec: iter_spec,
                verify_now_unix: BASE_NOW_UNIX,
                fail: false,
            };
            let iter_rev = WorkItemStepReverifier::new(&iter_verifier, &wall_clock);
            let pol_req = make_signed_request(
                req_id,
                &tenant_a()?,
                "op-host-01",
                "step-host-01",
                "host-target-01",
                "adapter-01",
                "worker-exec-01",
                "lease-host-01",
                iter_plan_digest,
                TypedHostAction::ApplyPolicySetting,
                p,
                BASE_NOW_UNIX - 20,
                BASE_NOW_UNIX + 200,
                suite,
                &ipc_signing,
            )?;
            let mut conn =
                MockServerConnection::new(client_peer.clone(), encode_frame(&pol_req.to_json()?)?);
            let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
            let mut audit = InMemoryHostAuditSink::new();
            let res = srv_with_err.handle_connection(
                &mut conn,
                &mono_ok,
                &auth_ctx,
                &mut replay,
                &iter_rev,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit,
            )?;
            if expect_executed {
                assert!(matches!(res, HostConnectionOutcome::Executed(_)));
                assert_eq!(backend.calls, 1);
            } else {
                assert!(matches!(
                    res,
                    HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
                        outcome: HostStepOutcome::Refused,
                        ..
                    })
                ));
                assert_eq!(backend.calls, 0);
            }
        }
    }

    // F. Independent re-verification denied -> Refused with DETAIL_CODE_REVERIFICATION_DENIED
    {
        let mut replay = HostIpcReplayGuard::new();
        let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit = InMemoryHostAuditSink::new();
        let obs_req = make_signed_request(
            "req-rev-deny",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            obs_plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("scope", JsonValue::String(String::from("all")))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let failing_v = StubWorkItemVerifier {
            spec: TestWorkItemSpec::observe_default()?,
            verify_now_unix: BASE_NOW_UNIX,
            fail: true,
        };
        let failing_rev = WorkItemStepReverifier::new(&failing_v, &wall_clock);
        let mut conn =
            MockServerConnection::new(client_peer.clone(), encode_frame(&obs_req.to_json()?)?);
        let res = srv_with_err.handle_connection(
            &mut conn,
            &mono_ok,
            &auth_ctx,
            &mut replay,
            &failing_rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        let HostConnectionOutcome::RefusedOrFailed(resp) = res else {
            return Err("expected refusal".into());
        };
        assert_eq!(resp.outcome, HostStepOutcome::Refused);
        assert_eq!(
            resp.detail_code.as_deref(),
            Some(DETAIL_CODE_REVERIFICATION_DENIED)
        );
        assert_eq!(backend.calls, 0);
    }

    // G. Pre-dispatch deadline expiry (clock passes deadline right after frame read) -> backend NEVER called
    {
        let obs_req = make_signed_request(
            "req-deadline-pre",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            obs_plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("scope", JsonValue::String(String::from("all")))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        // Sample 0 (deadline computation): 1000 -> deadline = 1100.
        // Samples 1..4 (header + payload reads in read_bounded_frame_port): 1010 (< 1100).
        // Sample 5 (reverification monotonic clock capture): 1020.
        // Sample 6 (pre-dispatch remaining_deadline check): 1100 (>= 1100 -> expired!).
        let stepping =
            SteppingMonoClock::new(vec![1_000, 1_010, 1_010, 1_010, 1_010, 1_020, 1_100]);
        let mut conn =
            MockServerConnection::new(client_peer.clone(), encode_frame(&obs_req.to_json()?)?);
        let mut replay = HostIpcReplayGuard::new();
        let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit = InMemoryHostAuditSink::new();
        let err = srv_with_err.handle_connection(
            &mut conn,
            &stepping,
            &auth_ctx,
            &mut replay,
            &obs_rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        );
        assert!(matches!(err, Err(HostError::Transport(_))));
        assert_eq!(backend.calls, 0);
        assert!(conn.closed);
    }

    // H. Backend invariants:
    //    1) Read-only InspectFacts returning RebootRequired -> Failed(DETAIL_CODE_INVALID_BACKEND_OUTCOME)
    //    2) Mutating ScheduleReboot returning RebootRequired -> Executed(RebootRequired)
    //    3) Non-canonical detail_code -> Failed(DETAIL_CODE_INVALID_BACKEND_OUTCOME)
    //    4) Backend Err(BackendFailure) -> Failed(DETAIL_CODE_BACKEND_EXECUTION_FAILED)
    //    5) Server permit observed == 1 inside backend.execute_step and 0 after return
    {
        let mut replay = HostIpcReplayGuard::new();
        let mut audit = InMemoryHostAuditSink::new();

        // H1: read-only + RebootRequired rejected
        let ro_req = make_signed_request(
            "req-ro-reboot",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            obs_plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("scope", JsonValue::String(String::from("all")))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let mut conn1 =
            MockServerConnection::new(client_peer.clone(), encode_frame(&ro_req.to_json()?)?);
        let mut b1 = RecordingBackend::ok(HostStepOutcome::RebootRequired, ev, None);
        b1.server_for_probe = Some(&srv_with_err);
        let res1 = srv_with_err.handle_connection(
            &mut conn1,
            &mono_ok,
            &auth_ctx,
            &mut replay,
            &obs_rev,
            &mut b1,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        assert_eq!(b1.observed_active_connections, Some(1));
        assert_eq!(
            b1.observed_initial_remaining,
            Some(Duration::from_micros(100))
        );
        assert_eq!(b1.observed_deadline_micros, Some(1_100));
        assert_eq!(srv_with_err.active_connections(), 0);
        // mono_ok returns 1_000 and request_deadline_micros is 100 -> deadline 1_100, remaining 100us
        assert!(
            conn1
                .observed_read_timeouts
                .contains(&Some(Duration::from_micros(100)))
        );
        assert_eq!(
            conn1.observed_write_timeouts,
            vec![Duration::from_micros(100)]
        );
        assert_eq!(b1.last_peer, Some(client_peer.clone()));
        assert_eq!(b1.last_action, Some(TypedHostAction::InspectFacts));
        assert_eq!(b1.last_binding_action_kind, Some(ActionKind::Observe));
        assert!(b1.last_has_policy_decision);
        assert!(matches!(
            res1,
            HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
                outcome: HostStepOutcome::Failed,
                detail_code: Some(ref code),
                ..
            }) if code == DETAIL_CODE_INVALID_BACKEND_OUTCOME
        ));

        // H2: mutating ScheduleReboot + RebootRequired accepted
        let h2_params = params_from(&[
            ("checkpoint_id", JsonValue::String(String::from("chk-1"))),
            ("delay_secs", JsonValue::Int(60)),
            (
                "reason_code",
                JsonValue::String(String::from("kernel-update")),
            ),
        ]);
        let h2_spec = conv_spec
            .clone()
            .with_step_commitment(TypedHostAction::ScheduleReboot, &h2_params)?;
        let (_, h2_plan_digest) = build_verified_work_item(&h2_spec, BASE_NOW_UNIX)?;
        let h2_verifier = StubWorkItemVerifier {
            spec: h2_spec,
            verify_now_unix: BASE_NOW_UNIX,
            fail: false,
        };
        let h2_rev = WorkItemStepReverifier::new(&h2_verifier, &wall_clock);
        let reb_req = make_signed_request(
            "req-mut-reboot",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            h2_plan_digest,
            TypedHostAction::ScheduleReboot,
            h2_params,
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let mut conn2 =
            MockServerConnection::new(client_peer.clone(), encode_frame(&reb_req.to_json()?)?);
        let mut b2 = RecordingBackend::ok(
            HostStepOutcome::RebootRequired,
            ev,
            Some("reboot-scheduled"),
        );
        let res2 = srv_with_err.handle_connection(
            &mut conn2,
            &mono_ok,
            &auth_ctx,
            &mut replay,
            &h2_rev,
            &mut b2,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        assert!(matches!(
            res2,
            HostConnectionOutcome::Executed(HostStepResponse {
                outcome: HostStepOutcome::RebootRequired,
                detail_code: Some(ref code),
                ..
            }) if code == "reboot-scheduled"
        ));

        // H3: non-canonical detail_code rejected
        let ro_req2 = make_signed_request(
            "req-bad-detail",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            obs_plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("scope", JsonValue::String(String::from("all")))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let mut conn3 =
            MockServerConnection::new(client_peer.clone(), encode_frame(&ro_req2.to_json()?)?);
        let mut b3 = RecordingBackend::ok(HostStepOutcome::Applied, ev, Some("INVALID CODE!"));
        let res3 = srv_with_err.handle_connection(
            &mut conn3,
            &mono_ok,
            &auth_ctx,
            &mut replay,
            &obs_rev,
            &mut b3,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        assert!(matches!(
            res3,
            HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
                outcome: HostStepOutcome::Failed,
                detail_code: Some(ref code),
                ..
            }) if code == DETAIL_CODE_INVALID_BACKEND_OUTCOME
        ));

        // H4: backend Err(BackendFailure) -> Failed(DETAIL_CODE_BACKEND_EXECUTION_FAILED)
        let ro_req3 = make_signed_request(
            "req-backend-err",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            obs_plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("scope", JsonValue::String(String::from("all")))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let mut conn4 =
            MockServerConnection::new(client_peer.clone(), encode_frame(&ro_req3.to_json()?)?);
        let mut b4 = RecordingBackend::err(HostError::BackendFailure("apt returned exit 100"));
        let res4 = srv_with_err.handle_connection(
            &mut conn4,
            &mono_ok,
            &auth_ctx,
            &mut replay,
            &obs_rev,
            &mut b4,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        assert!(matches!(
            res4,
            HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
                outcome: HostStepOutcome::Failed,
                detail_code: Some(ref code),
                ..
            }) if code == DETAIL_CODE_BACKEND_EXECUTION_FAILED
        ));

        // H5: Hasher failure during synthesized response records StepRefused BEFORE failing,
        //     emits ResponseDeliveryFailed, closes connection & returns Transport.
        let ro_req4 = make_signed_request(
            "req-hash-fail",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            obs_plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("scope", JsonValue::String(String::from("all")))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let mut conn5 =
            MockServerConnection::new(client_peer.clone(), encode_frame(&ro_req4.to_json()?)?);
        let mut b5 = RecordingBackend::err(HostError::BackendFailure("err"));
        let mut audit5 = InMemoryHostAuditSink::new();
        let err5 = srv_with_err.handle_connection(
            &mut conn5,
            &mono_ok,
            &auth_ctx,
            &mut replay,
            &obs_rev,
            &mut b5,
            &FailingEvidenceHasher,
            &mut audit5,
        );
        assert!(matches!(err5, Err(HostError::Transport(_))));
        assert!(conn5.closed);
        assert_eq!(audit5.events().len(), 3);
        assert!(matches!(
            &audit5.events()[0],
            HostAuditEvent::StepDispatchIntended {
                request_id,
                action: TypedHostAction::InspectFacts,
                ..
            } if request_id == "req-hash-fail"
        ));
        assert!(matches!(
            &audit5.events()[1],
            HostAuditEvent::StepRefused {
                request_id,
                action: TypedHostAction::InspectFacts,
                detail_code: DETAIL_CODE_BACKEND_EXECUTION_FAILED,
                ..
            } if request_id == "req-hash-fail"
        ));
        assert!(matches!(
            &audit5.events()[2],
            HostAuditEvent::ResponseDeliveryFailed {
                request_id,
                action: TypedHostAction::InspectFacts,
                ..
            } if request_id == "req-hash-fail"
        ));

        // H6: Response write failure records StepExecuted BEFORE write, emits
        //     ResponseDeliveryFailed, closes connection & returns Transport.
        let ro_req5 = make_signed_request(
            "req-write-fail",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            obs_plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("scope", JsonValue::String(String::from("all")))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let mut conn6 =
            MockServerConnection::new(client_peer.clone(), encode_frame(&ro_req5.to_json()?)?);
        conn6.fail_write = true;
        let mut b6 = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit6 = InMemoryHostAuditSink::new();
        let err6 = srv_with_err.handle_connection(
            &mut conn6,
            &mono_ok,
            &auth_ctx,
            &mut replay,
            &obs_rev,
            &mut b6,
            &CryptoEvidenceHasher,
            &mut audit6,
        );
        assert!(matches!(err6, Err(HostError::Transport(_))));
        assert!(conn6.closed);
        assert_eq!(audit6.events().len(), 3);
        assert!(matches!(
            &audit6.events()[0],
            HostAuditEvent::StepDispatchIntended {
                request_id,
                action: TypedHostAction::InspectFacts,
                ..
            } if request_id == "req-write-fail"
        ));
        assert!(matches!(
            &audit6.events()[1],
            HostAuditEvent::StepExecuted {
                request_id,
                action: TypedHostAction::InspectFacts,
                outcome: HostStepOutcome::Applied,
                evidence_digest,
                ..
            } if request_id == "req-write-fail" && *evidence_digest == ev
        ));
        assert!(matches!(
            &audit6.events()[2],
            HostAuditEvent::ResponseDeliveryFailed {
                request_id,
                action: TypedHostAction::InspectFacts,
                ..
            } if request_id == "req-write-fail"
        ));

        // H7: Deadline expires right before writing response frame (simulating backend overrun) ->
        //     StepExecuted is ALREADY recorded, ResponseDeliveryFailed is emitted, connection closed.
        let ro_req6 = make_signed_request(
            "req-write-deadline",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            obs_plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("scope", JsonValue::String(String::from("all")))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        // 0: deadline=1100; 1..4: read frame; 5: mint mono sample (1020);
        // 6: pre-audit dispatch check (1050 < 1100);
        // 7: post-audit dispatch check (1050 < 1100); 8: write check (1100 >= 1100!)
        let write_expiring = SteppingMonoClock::new(vec![
            1_000, 1_010, 1_010, 1_010, 1_010, 1_020, 1_050, 1_050, 1_100,
        ]);
        let mut conn7 =
            MockServerConnection::new(client_peer.clone(), encode_frame(&ro_req6.to_json()?)?);
        let mut b7 = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit7 = InMemoryHostAuditSink::new();
        let err7 = srv_with_err.handle_connection(
            &mut conn7,
            &write_expiring,
            &auth_ctx,
            &mut replay,
            &obs_rev,
            &mut b7,
            &CryptoEvidenceHasher,
            &mut audit7,
        );
        assert!(matches!(err7, Err(HostError::Transport(_))));
        assert!(conn7.closed);
        assert_eq!(audit7.events().len(), 3);
        assert!(matches!(
            &audit7.events()[0],
            HostAuditEvent::StepDispatchIntended {
                request_id,
                action: TypedHostAction::InspectFacts,
                ..
            } if request_id == "req-write-deadline"
        ));
        assert!(matches!(
            &audit7.events()[1],
            HostAuditEvent::StepExecuted {
                request_id,
                action: TypedHostAction::InspectFacts,
                outcome: HostStepOutcome::Applied,
                evidence_digest,
                ..
            } if request_id == "req-write-deadline" && *evidence_digest == ev
        ));
        assert!(matches!(
            &audit7.events()[2],
            HostAuditEvent::ResponseDeliveryFailed {
                request_id,
                action: TypedHostAction::InspectFacts,
                ..
            } if request_id == "req-write-deadline"
        ));

        // H8: Mutating ScheduleReboot step whose response write fails STILL persists StepExecuted
        //     (with RebootRequired + evidence_digest) and ResponseDeliveryFailed in the audit trail.
        let h8_params = params_from(&[
            ("checkpoint_id", JsonValue::String(String::from("chk-2"))),
            ("delay_secs", JsonValue::Int(30)),
            (
                "reason_code",
                JsonValue::String(String::from("security-patch")),
            ),
        ]);
        let h8_spec = conv_spec
            .clone()
            .with_step_commitment(TypedHostAction::ScheduleReboot, &h8_params)?;
        let (_, h8_plan_digest) = build_verified_work_item(&h8_spec, BASE_NOW_UNIX)?;
        let h8_verifier = StubWorkItemVerifier {
            spec: h8_spec,
            verify_now_unix: BASE_NOW_UNIX,
            fail: false,
        };
        let h8_rev = WorkItemStepReverifier::new(&h8_verifier, &wall_clock);
        let mut_fail_req = make_signed_request(
            "req-mut-write-fail",
            &tenant_a()?,
            "op-host-01",
            "step-host-01",
            "host-target-01",
            "adapter-01",
            "worker-exec-01",
            "lease-host-01",
            h8_plan_digest,
            TypedHostAction::ScheduleReboot,
            h8_params,
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let mut conn8 =
            MockServerConnection::new(client_peer, encode_frame(&mut_fail_req.to_json()?)?);
        conn8.fail_write = true;
        let mut b8 = RecordingBackend::ok(
            HostStepOutcome::RebootRequired,
            ev,
            Some("reboot-scheduled"),
        );
        let mut audit8 = InMemoryHostAuditSink::new();
        let err8 = srv_with_err.handle_connection(
            &mut conn8,
            &mono_ok,
            &auth_ctx,
            &mut replay,
            &h8_rev,
            &mut b8,
            &CryptoEvidenceHasher,
            &mut audit8,
        );
        assert!(matches!(err8, Err(HostError::Transport(_))));
        assert!(conn8.closed);
        assert_eq!(b8.calls, 1);
        assert_eq!(audit8.events().len(), 3);
        assert!(matches!(
            &audit8.events()[0],
            HostAuditEvent::StepDispatchIntended {
                request_id,
                action: TypedHostAction::ScheduleReboot,
                ..
            } if request_id == "req-mut-write-fail"
        ));
        assert!(matches!(
            &audit8.events()[1],
            HostAuditEvent::StepExecuted {
                request_id,
                action: TypedHostAction::ScheduleReboot,
                outcome: HostStepOutcome::RebootRequired,
                evidence_digest,
                ..
            } if request_id == "req-mut-write-fail" && *evidence_digest == ev
        ));
        assert!(matches!(
            &audit8.events()[2],
            HostAuditEvent::ResponseDeliveryFailed {
                request_id,
                action: TypedHostAction::ScheduleReboot,
                ..
            } if request_id == "req-mut-write-fail"
        ));
    }

    Ok(())
}

// ============================================================================
// 6. Defense-in-depth binding check inside reverify_and_mint_step (all 8 fields)
// ============================================================================

#[test]
fn server_rejects_mismatched_binding_from_custom_reverifier_for_every_field() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-did", suite);
    let peer = PeerIdentity::Unix {
        uid: 3000,
        gid: 3000,
    };

    let obs_params = params_from(&[("scope", JsonValue::String(String::from("all")))]);
    let hw_params = params_from(&[("scope", JsonValue::String(String::from("hardware")))]);
    let ver_params = params_from(&[
        (
            "check_kind",
            JsonValue::String(String::from("service-state")),
        ),
        ("subject_id", JsonValue::String(String::from("nginx"))),
        ("expected_value", JsonValue::String(String::from("active"))),
    ]);

    let base_spec = TestWorkItemSpec::observe_default()?
        .with_step_commitment(TypedHostAction::InspectFacts, &obs_params)?;
    let (_, base_pd) = build_verified_work_item(&base_spec, BASE_NOW_UNIX)?;

    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            base_spec.executor_id.clone(),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 1,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        base_spec.lease_id.clone(),
        base_spec.tenant_id.clone(),
        base_spec.operation_id.clone(),
        base_spec.step_id.clone(),
        base_spec.target_id.clone(),
        base_spec.executor_id.clone(),
        base_spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let target_id = base_spec.target_id.clone();
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };

    // Helper that mints a legitimate VerifiedWorkItemBinding for an alternate spec/action
    let mint_alt_binding = |alt_spec: &TestWorkItemSpec,
                            alt_action: TypedHostAction,
                            alt_params: BTreeMap<String, JsonValue>|
     -> Result<VerifiedWorkItemBinding, Box<dyn std::error::Error>> {
        let (v, pd) = build_verified_work_item(alt_spec, BASE_NOW_UNIX)?;
        let alt_req = make_signed_request(
            "req-alt-mint",
            &alt_spec.tenant_id,
            &alt_spec.operation_id,
            &alt_spec.step_id,
            &alt_spec.target_id,
            "adapter-01",
            &alt_spec.executor_id,
            &alt_spec.lease_id,
            pd,
            alt_action,
            alt_params.clone(),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let alt_auth = authorize_request_helper(
            &alt_req,
            &peer,
            alt_spec.lease_window,
            BASE_NOW_UNIX,
            suite,
            &ipc_trusted,
        )?;
        let alt_policy = HostCommandPolicy::default().with_service(
            ServiceTargetPolicy::default()
                .with_allowed_read_services(vec![ServiceTargetName::parse("nginx")?]),
        );
        let alt_cmd = TypedHostCommand::parse(alt_action, &alt_params, &alt_policy)?;
        Ok(bind_verified_work_item(
            &alt_auth,
            &alt_cmd,
            &v,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            },
        )?)
    };

    // 9 distinct single-field mismatches: tenant_id, operation_id, step_id, target_id,
    // plan_digest, lease_id, executor_id, action, and host_step_commitment.
    let mut s_tenant = base_spec.clone();
    s_tenant.tenant_id = tenant_b()?;
    let mut s_op = base_spec.clone();
    s_op.operation_id = String::from("op-other");
    let mut s_step = base_spec.clone();
    s_step.step_id = String::from("step-other");
    let mut s_target = base_spec.clone();
    s_target.target_id = String::from("target-other");
    let mut s_plan = base_spec.clone();
    s_plan.plan_window = Some((BASE_NOW_UNIX - 50, BASE_NOW_UNIX + 500));
    let mut s_lease = base_spec.clone();
    s_lease.lease_id = String::from("lease-other");
    let mut s_exec = base_spec.clone();
    s_exec.executor_id = String::from("worker-other");
    let mut s_action = base_spec
        .clone()
        .with_step_commitment(TypedHostAction::VerifyPostcondition, &ver_params)?;
    s_action.action_kind = ActionKind::Verify;
    let s_commitment = base_spec
        .clone()
        .with_step_commitment(TypedHostAction::InspectFacts, &hw_params)?;

    let mismatched_bindings = [
        (
            "tenant",
            mint_alt_binding(&s_tenant, TypedHostAction::InspectFacts, obs_params.clone())?,
        ),
        (
            "op",
            mint_alt_binding(&s_op, TypedHostAction::InspectFacts, obs_params.clone())?,
        ),
        (
            "step",
            mint_alt_binding(&s_step, TypedHostAction::InspectFacts, obs_params.clone())?,
        ),
        (
            "target",
            mint_alt_binding(&s_target, TypedHostAction::InspectFacts, obs_params.clone())?,
        ),
        (
            "plan",
            mint_alt_binding(&s_plan, TypedHostAction::InspectFacts, obs_params.clone())?,
        ),
        (
            "lease",
            mint_alt_binding(&s_lease, TypedHostAction::InspectFacts, obs_params.clone())?,
        ),
        (
            "exec",
            mint_alt_binding(&s_exec, TypedHostAction::InspectFacts, obs_params.clone())?,
        ),
        (
            "action",
            mint_alt_binding(&s_action, TypedHostAction::VerifyPostcondition, ver_params)?,
        ),
        (
            "commitment",
            mint_alt_binding(&s_commitment, TypedHostAction::InspectFacts, hw_params)?,
        ),
    ];

    let mono_ok = FixedMonoClock(1_000);
    let ev = sha512_of(b"never-reached")?;
    let mut replay = HostIpcReplayGuard::new();

    for (label, bad_binding) in mismatched_bindings {
        let req_plan_digest = if label == "plan" {
            base_pd
        } else {
            bad_binding.plan_digest()
        };
        let req = make_signed_request(
            &format!("req-did-{label}"),
            &base_spec.tenant_id,
            &base_spec.operation_id,
            &base_spec.step_id,
            &base_spec.target_id,
            "adapter-01",
            &base_spec.executor_id,
            &base_spec.lease_id,
            req_plan_digest,
            TypedHostAction::InspectFacts,
            obs_params.clone(),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let rev = FixedBindingReverifier {
            binding: RefCell::new(Some(bad_binding)),
        };
        let mut conn = MockServerConnection::new(peer.clone(), encode_frame(&req.to_json()?)?);
        let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit = InMemoryHostAuditSink::new();
        let res = server.handle_connection(
            &mut conn,
            &mono_ok,
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        assert!(
            matches!(
                res,
                HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
                    outcome: HostStepOutcome::Refused,
                    detail_code: Some(ref code),
                    ..
                }) if code == DETAIL_CODE_REVERIFICATION_DENIED
            ),
            "mismatch '{label}' must be refused"
        );
        assert_eq!(
            backend.calls, 0,
            "backend must not run on '{label}' mismatch"
        );
        assert_eq!(
            conn.close_calls, 1,
            "synthesized refusal on '{label}' must close connection exactly once"
        );
    }
    Ok(())
}

#[test]
fn refusal_evidence_digest_varies_independently_across_correlation_fields() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-corr", suite);
    let peer = PeerIdentity::Unix {
        uid: 3001,
        gid: 3001,
    };

    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::new(BTreeMap::from([
            (
                String::from("worker-exec-01"),
                BTreeSet::from([peer.clone()]),
            ),
            (
                String::from("worker-exec-02"),
                BTreeSet::from([peer.clone()]),
            ),
        ]))?,
        max_concurrent_connections: 1,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let base_spec = TestWorkItemSpec::observe_default()?;
    let (_, base_plan_digest) = build_verified_work_item(&base_spec, BASE_NOW_UNIX)?;
    let alt_plan_digest = Sha512Digest::from_bytes([0xAB; 64]);

    let run_refusal = |adapter_host_id: &str,
                       executor_id: &str,
                       lease_id: &str,
                       plan_digest: Sha512Digest|
     -> Result<Sha512Digest, Box<dyn std::error::Error>> {
        let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
            lease_id.to_owned(),
            base_spec.tenant_id.clone(),
            base_spec.operation_id.clone(),
            base_spec.step_id.clone(),
            base_spec.target_id.clone(),
            executor_id.to_owned(),
            base_spec.lease_window,
        )?);
        let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
        let auth_ctx = HostIpcAuthContext {
            local_target_id: &base_spec.target_id,
            local_adapter_host_id: adapter_host_id,
            lease_lookup: &lease_lookup,
            clock_provider: &wall_clock,
            trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            expected_suite: suite,
            profile_epoch: 0,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            trusted_keys: &ipc_trusted,
            signature_verifier: &TestVerifier,
        };
        // Trigger a deterministic pre-execution Refused response via unknown command param.
        let req = make_signed_request(
            "req-corr-fixed",
            &base_spec.tenant_id,
            &base_spec.operation_id,
            &base_spec.step_id,
            &base_spec.target_id,
            adapter_host_id,
            executor_id,
            lease_id,
            plan_digest,
            TypedHostAction::InspectFacts,
            params_from(&[("unknown_key", JsonValue::Bool(true))]),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let mut replay = HostIpcReplayGuard::new();
        let verifier = StubWorkItemVerifier {
            spec: base_spec.clone(),
            verify_now_unix: BASE_NOW_UNIX,
            fail: true,
        };
        let rev = WorkItemStepReverifier::new(&verifier, &wall_clock);
        let mut conn = MockServerConnection::new(peer.clone(), encode_frame(&req.to_json()?)?);
        let mut backend = RecordingBackend::ok(
            HostStepOutcome::Applied,
            Sha512Digest::from_bytes([0x11; 64]),
            None,
        );
        let mut audit = InMemoryHostAuditSink::new();
        let outcome = server.handle_connection(
            &mut conn,
            &FixedMonoClock(1_000),
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        let HostConnectionOutcome::RefusedOrFailed(resp) = outcome else {
            return Err("expected RefusedOrFailed".into());
        };
        assert_eq!(resp.outcome, HostStepOutcome::Refused);
        assert_eq!(
            resp.detail_code.as_deref(),
            Some(DETAIL_CODE_INVALID_COMMAND_PARAMS)
        );
        Ok(resp.evidence_digest)
    };

    let base_digest = run_refusal(
        "adapter-01",
        "worker-exec-01",
        "lease-host-01",
        base_plan_digest,
    )?;
    let diff_adapter = run_refusal(
        "adapter-02",
        "worker-exec-01",
        "lease-host-01",
        base_plan_digest,
    )?;
    let diff_executor = run_refusal(
        "adapter-01",
        "worker-exec-02",
        "lease-host-01",
        base_plan_digest,
    )?;
    let diff_lease = run_refusal(
        "adapter-01",
        "worker-exec-01",
        "lease-host-02",
        base_plan_digest,
    )?;
    let diff_plan = run_refusal(
        "adapter-01",
        "worker-exec-01",
        "lease-host-01",
        alt_plan_digest,
    )?;

    let unique: BTreeSet<Sha512Digest> = [
        base_digest,
        diff_adapter,
        diff_executor,
        diff_lease,
        diff_plan,
    ]
    .into_iter()
    .collect();
    assert_eq!(
        unique.len(),
        5,
        "every correlation field (adapter_host_id, executor_id, lease_id, plan_digest) must alter the refusal evidence digest"
    );
    Ok(())
}

#[test]
fn policy_setting_keys_and_postcondition_subjects_enforce_exact_boundaries()
-> Result<(), Box<dyn std::error::Error>> {
    let max_unit_name = format!(
        "{}.service",
        "u".repeat(MAX_SERVICE_NAME_LEN - ".service".len())
    );
    let policy_setting_policy = PolicySettingPolicy::new(vec![
        PolicySettingPrefix::parse(PolicyBackendKind::Registry, r"HKLM\Software\Vendor.App")?,
        PolicySettingPrefix::parse(PolicyBackendKind::SystemdUnit, &max_unit_name)?,
        PolicySettingPrefix::parse(PolicyBackendKind::Sysctl, "net.ipv4")?,
    ]);
    let apply_policy = |backend: &str, key: &str| {
        TypedHostCommand::parse(
            TypedHostAction::ApplyPolicySetting,
            &params_from(&[
                ("backend_kind", JsonValue::String(String::from(backend))),
                ("setting_key", JsonValue::String(String::from(key))),
                ("operation", JsonValue::String(String::from("delete"))),
            ]),
            &HostCommandPolicy::default().with_policy_setting(policy_setting_policy.clone()),
        )
    };

    // Registry interior single dot accepted; single-subkey, leading/trailing/double dots & empty segments rejected.
    assert!(apply_policy("registry", r"HKLM\Software\Vendor.App").is_ok());
    for bad_reg in [
        r"HKLM\Software",
        r"HKLM\Software\.hidden",
        r"HKLM\Software\Vendor..App",
        r"HKLM\Software\Vendor.",
        r"HKLM\Software.\Vendor",
        r"HKLM\Software\Vendor\",
        r"HKLM\Software\\Vendor",
    ] {
        assert!(
            matches!(
                apply_policy("registry", bad_reg),
                Err(HostError::InvalidCommandParams(msg))
                    if msg.contains("violates backend key grammar")
            ),
            "expected registry key {bad_reg:?} to fail backend key grammar"
        );
    }

    // Sysctl exact MAX_POLICY_SETTING_KEY_LEN accepted; empty and +1 overlong rejected.
    let exact_sysctl = format!("net.ipv4.{}", "a".repeat(MAX_POLICY_SETTING_KEY_LEN - 9));
    assert_eq!(exact_sysctl.len(), MAX_POLICY_SETTING_KEY_LEN);
    assert!(apply_policy("sysctl", &exact_sysctl).is_ok());
    let over_sysctl = format!("net.ipv4.{}", "a".repeat(MAX_POLICY_SETTING_KEY_LEN - 8));
    assert_eq!(over_sysctl.len(), MAX_POLICY_SETTING_KEY_LEN + 1);
    for bad_sysctl in ["", &over_sysctl] {
        assert!(
            matches!(
                apply_policy("sysctl", bad_sysctl),
                Err(HostError::InvalidCommandParams(msg))
                    if msg.contains("violates backend key grammar")
            ),
            "expected sysctl key len {} to fail backend key grammar",
            bad_sysctl.len()
        );
    }

    // SystemdUnit exact MAX_SERVICE_NAME_LEN boundary, empty unit, overlong unit, trailing/double dots, bad prefix.
    let exact_unit = format!("{max_unit_name}:Restart");
    assert!(apply_policy("systemd-unit", &exact_unit).is_ok());
    let over_unit_1 = format!(
        "{}.service:Restart",
        "u".repeat(MAX_SERVICE_NAME_LEN - ".service".len() + 1)
    );
    let over_unit_2 = format!(
        "{}.service:Restart",
        "u".repeat(MAX_SERVICE_NAME_LEN - ".service".len() + 2)
    );
    for bad_unit in [
        ":Restart",
        "-sshd.service:Restart",
        "sshd.service.:Restart",
        "sshd..service:Restart",
        &over_unit_1,
        &over_unit_2,
    ] {
        assert!(
            matches!(
                apply_policy("systemd-unit", bad_unit),
                Err(HostError::InvalidCommandParams(msg))
                    if msg.contains("violates backend key grammar")
            ),
            "expected systemd-unit key {bad_unit:?} to fail backend key grammar"
        );
    }

    // Defaults, PAM, and Firewall/Audit colon-separated scope:rule must validate BOTH sides.
    for (backend, bad_key) in [
        ("defaults", "com.example:../bad"),
        ("defaults", "single:theme"),
        ("pam", "sshd:../bad"),
        ("pam", "../bad:max_retries"),
        ("firewall-rule", "inet:../bad"),
        ("firewall-rule", "../bad:allow_ssh"),
        ("audit-rule", "kernel:../bad"),
        ("audit-rule", "../bad:execve"),
    ] {
        assert!(
            matches!(
                apply_policy(backend, bad_key),
                Err(HostError::InvalidCommandParams(msg))
                    if msg.contains("violates backend key grammar")
            ),
            "expected {backend} key {bad_key:?} to fail backend key grammar"
        );
    }

    // Postcondition subject_id exact empty / MAX_POSTCONDITION_SUBJECT_LEN / +1 boundaries.
    let verify_fact = |subject: String| {
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &params_from(&[
                (
                    "check_kind",
                    JsonValue::String(String::from("fact-assertion")),
                ),
                ("subject_id", JsonValue::String(subject)),
                ("expected_value", JsonValue::String(String::from("ok"))),
            ]),
            &HostCommandPolicy::default(),
        )
    };
    assert!(verify_fact("a".repeat(MAX_POSTCONDITION_SUBJECT_LEN)).is_ok());
    assert!(matches!(
        verify_fact(String::new()),
        Err(HostError::InvalidCommandParams(msg))
            if msg.contains("violates check-kind grammar")
    ));
    assert!(matches!(
        verify_fact("a".repeat(MAX_POSTCONDITION_SUBJECT_LEN + 1)),
        Err(HostError::InvalidCommandParams(msg))
            if msg.contains("violates check-kind grammar")
    ));
    Ok(())
}

struct SequenceWallClock {
    samples: RefCell<std::collections::VecDeque<Result<HostIpcClockSample, ExecutionError>>>,
}

impl SequenceWallClock {
    fn new(samples: Vec<Result<HostIpcClockSample, ExecutionError>>) -> Self {
        Self {
            samples: RefCell::new(samples.into()),
        }
    }
}

impl HostIpcClockProvider for SequenceWallClock {
    fn sample_host_ipc_clock(&self) -> Result<HostIpcClockSample, ExecutionError> {
        self.samples
            .borrow_mut()
            .pop_front()
            .unwrap_or(Err(ExecutionError::AuthDenied(
                "exhausted sequence test wall clock",
            )))
    }
}

#[test]
fn server_closes_connections_once_on_success_and_rechecks_custom_binding_freshness() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-fresh", suite);
    let peer = PeerIdentity::Unix {
        uid: 3100,
        gid: 3100,
    };
    let acl = HostIpcAclPolicy::for_executor(
        String::from("worker-exec-01"),
        BTreeSet::from([peer.clone()]),
    )?;
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: acl.clone(),
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;

    // Build a work item whose lease window is [BASE_NOW_UNIX - 10, BASE_NOW_UNIX + 40), strictly
    // tighter than the IPC request authorization window [BASE_NOW_UNIX - 50, BASE_NOW_UNIX + 200).
    let mut spec = TestWorkItemSpec::observe_default()?;
    spec.lease_window = LeaseWindow {
        issued_at_unix: BASE_NOW_UNIX - 10,
        expires_at_unix: BASE_NOW_UNIX + 40,
        max_duration_secs: 1_800,
    };
    let (verified_item, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;

    let lease_binding = HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?;
    let leases = InMemoryHostIpcLeaseLookup::single(lease_binding);

    let params = params_from(&[("scope", JsonValue::String(String::from("system-summary")))]);
    let cmd = TypedHostCommand::parse(
        TypedHostAction::InspectFacts,
        &params,
        &HostCommandPolicy::default(),
    )?;
    let mint_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 2);

    fn make_ctx<'a>(
        spec: &'a TestWorkItemSpec,
        leases: &'a InMemoryHostIpcLeaseLookup,
        clock: &'a dyn HostIpcClockProvider,
        trusted_keys: &'a [TrustedComponentKey],
        suite: SignatureSuite,
    ) -> HostIpcAuthContext<'a> {
        HostIpcAuthContext {
            local_target_id: &spec.target_id,
            local_adapter_host_id: "adapter-01",
            lease_lookup: leases,
            clock_provider: clock,
            trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            expected_suite: suite,
            profile_epoch: 0,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            trusted_keys,
            signature_verifier: &TestVerifier,
        }
    }

    let mint_binding_for = |req_id: &str| -> Result<
        (HostStepRequest, VerifiedWorkItemBinding),
        Box<dyn std::error::Error>,
    > {
        let req = make_signed_request(
            req_id,
            &spec.tenant_id,
            &spec.operation_id,
            &spec.step_id,
            &spec.target_id,
            "adapter-01",
            &spec.executor_id,
            &spec.lease_id,
            plan_digest,
            TypedHostAction::InspectFacts,
            params.clone(),
            BASE_NOW_UNIX - 50,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        let auth_ctx_mint = make_ctx(&spec, &leases, &mint_clock, &ipc_trusted, suite);
        let mut mint_replay = HostIpcReplayGuard::new();
        let frame = encode_frame(&req.to_json()?)?;
        let authorized =
            authorize_and_decode_request(&peer, &acl, &auth_ctx_mint, &mut mint_replay, &frame)?;
        let binding = bind_verified_work_item(
            &authorized,
            &cmd,
            &verified_item,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 2,
            },
        )?;
        assert_eq!(
            binding.effective_not_before_unix(),
            spec.lease_window.issued_at_unix
        );
        assert_eq!(
            binding.effective_expires_at_unix(),
            spec.lease_window.expires_at_unix
        );
        Ok((req, binding))
    };

    let mono_clock = FixedMonoClock(10_000);
    let ev = sha512_of(b"fresh-ev")?;
    let mut replay = HostIpcReplayGuard::new();

    // 1. Exact lower/upper active boundaries succeed and close connection EXACTLY ONCE.
    for (req_id, third_sample) in [
        (
            "req-exact-start",
            HostIpcClockSample {
                now_unix: spec.lease_window.issued_at_unix + 2,
                clock_uncertainty_secs: 2,
            },
        ),
        (
            "req-exact-end-minus-2",
            HostIpcClockSample {
                now_unix: spec.lease_window.expires_at_unix - 4,
                clock_uncertainty_secs: 2,
            },
        ),
    ] {
        let (req, binding) = mint_binding_for(req_id)?;
        let seq_clock = SequenceWallClock::new(vec![
            Ok(HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 2,
            }),
            Ok(HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 2,
            }),
            Ok(third_sample),
        ]);
        let auth_ctx = make_ctx(&spec, &leases, &seq_clock, &ipc_trusted, suite);
        let rev = FixedBindingReverifier {
            binding: RefCell::new(Some(binding)),
        };
        let mut conn = MockServerConnection::new(peer.clone(), encode_frame(&req.to_json()?)?);
        let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit = InMemoryHostAuditSink::new();
        let outcome = server.handle_connection(
            &mut conn,
            &mono_clock,
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        assert!(matches!(outcome, HostConnectionOutcome::Executed(_)));
        assert_eq!(backend.calls, 1);
        assert!(conn.closed);
        assert_eq!(
            conn.close_calls, 1,
            "successful execution for {req_id} must close connection exactly once"
        );
    }

    // 2. Stale/premature/failing/overflowing/underflowing fresh clock on a custom reverifier's
    // binding MUST be refused fail-closed with zero backend execution and exactly one close.
    for (req_id, third_sample) in [
        (
            "req-stale-subsecond-margin",
            Ok(HostIpcClockSample {
                now_unix: spec.lease_window.expires_at_unix - 3,
                clock_uncertainty_secs: 2,
            }),
        ),
        (
            "req-stale-exact-expiry",
            Ok(HostIpcClockSample {
                now_unix: spec.lease_window.expires_at_unix - 2,
                clock_uncertainty_secs: 2,
            }),
        ),
        (
            "req-premature-before-start",
            Ok(HostIpcClockSample {
                now_unix: spec.lease_window.issued_at_unix + 1,
                clock_uncertainty_secs: 2,
            }),
        ),
        (
            "req-clock-underflow",
            Ok(HostIpcClockSample {
                now_unix: 1,
                clock_uncertainty_secs: 5,
            }),
        ),
        (
            "req-clock-overflow",
            Ok(HostIpcClockSample {
                now_unix: u64::MAX - 1,
                clock_uncertainty_secs: 5,
            }),
        ),
        (
            "req-clock-error",
            Err(ExecutionError::AuthDenied("clock unavailable at mint")),
        ),
    ] {
        let (req, binding) = mint_binding_for(req_id)?;
        let seq_clock = SequenceWallClock::new(vec![
            Ok(HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 2,
            }),
            Ok(HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 2,
            }),
            third_sample,
        ]);
        let auth_ctx = make_ctx(&spec, &leases, &seq_clock, &ipc_trusted, suite);
        let rev = FixedBindingReverifier {
            binding: RefCell::new(Some(binding)),
        };
        let mut conn = MockServerConnection::new(peer.clone(), encode_frame(&req.to_json()?)?);
        let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit = InMemoryHostAuditSink::new();
        let outcome = server.handle_connection(
            &mut conn,
            &mono_clock,
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        assert!(
            matches!(
                outcome,
                HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
                    outcome: HostStepOutcome::Refused,
                    detail_code: Some(ref code),
                    ..
                }) if code == DETAIL_CODE_REVERIFICATION_DENIED
            ),
            "custom binding freshness guard must refuse {req_id}"
        );
        assert_eq!(backend.calls, 0);
        assert!(conn.closed);
        assert_eq!(
            conn.close_calls, 1,
            "refused {req_id} must close connection exactly once"
        );
    }

    Ok(())
}

// ============================================================================
// 7. Cryptographic host_step_commitment anti-substitution (action & params)
// ============================================================================

#[test]
fn host_step_commitment_prevents_action_and_parameter_substitution_end_to_end() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-commit", suite);
    let peer = PeerIdentity::Unix {
        uid: 3200,
        gid: 3200,
    };
    let acl = HostIpcAclPolicy::for_executor(
        String::from("worker-exec-01"),
        BTreeSet::from([peer.clone()]),
    )?;
    let commit_cmd_policy = HostCommandPolicy::default()
        .with_service(ServiceTargetPolicy::new(vec![
            ServiceTargetName::parse("nginx")?,
            ServiceTargetName::parse("redis")?,
        ]))
        .with_reboot(RebootPolicy::allow_up_to(MAX_REBOOT_DELAY_SECS)?);
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: acl,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: commit_cmd_policy.clone(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;

    // Approved Converge plan commits specifically to ManageService(nginx -> reloaded).
    let approved_params = params_from(&[
        ("service_name", JsonValue::String(String::from("nginx"))),
        ("desired_state", JsonValue::String(String::from("reloaded"))),
    ]);
    let approved_commitment =
        compute_host_step_commitment(TypedHostAction::ManageService, &approved_params)?;
    assert_eq!(
        format_host_step_commitment_metadata(approved_commitment),
        JsonValue::String(format!("sha512:{}", approved_commitment.to_hex()))
    );
    assert_eq!(HOST_STEP_COMMITMENT_KEY, "host_step_commitment");
    // Domain tag separation check against raw digest of same payload
    assert_ne!(
        approved_commitment,
        sha512_of(DOMAIN_HOST_STEP_COMMITMENT_SHA512_TAG.as_bytes())?
    );

    let mut approved_spec = TestWorkItemSpec::observe_default()?;
    approved_spec.action_kind = ActionKind::Converge;
    approved_spec =
        approved_spec.with_step_commitment(TypedHostAction::ManageService, &approved_params)?;
    let (verified_approved, approved_plan_digest) =
        build_verified_work_item(&approved_spec, BASE_NOW_UNIX)?;

    // Also build a Converge work item with NO host_step_commitment at all (must fail closed).
    let mut missing_spec = approved_spec.clone();
    missing_spec.step_commitment = None;
    let (verified_missing, missing_plan_digest) =
        build_verified_work_item(&missing_spec, BASE_NOW_UNIX)?;

    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        approved_spec.lease_id.clone(),
        approved_spec.tenant_id.clone(),
        approved_spec.operation_id.clone(),
        approved_spec.step_id.clone(),
        approved_spec.target_id.clone(),
        approved_spec.executor_id.clone(),
        approved_spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &approved_spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };

    // Case 1: Compromised worker substitutes another Converge action (ScheduleReboot) under the
    // exact same Converge WorkItem, lease, and plan_digest.
    let rogue_reboot_params = params_from(&[
        (
            "checkpoint_id",
            JsonValue::String(String::from("chk-rogue")),
        ),
        ("delay_secs", JsonValue::Int(0)),
        ("reason_code", JsonValue::String(String::from("hijack"))),
    ]);
    let rogue_action_req = make_signed_request(
        "req-sub-action",
        &approved_spec.tenant_id,
        &approved_spec.operation_id,
        &approved_spec.step_id,
        &approved_spec.target_id,
        "adapter-01",
        &approved_spec.executor_id,
        &approved_spec.lease_id,
        approved_plan_digest,
        TypedHostAction::ScheduleReboot,
        rogue_reboot_params.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;

    // Case 2: Compromised worker keeps the same action (ManageService) but substitutes parameters
    // (stopping a different service instead of reloading nginx).
    let rogue_service_params = params_from(&[
        ("service_name", JsonValue::String(String::from("redis"))),
        ("desired_state", JsonValue::String(String::from("stopped"))),
    ]);
    let rogue_params_req = make_signed_request(
        "req-sub-params",
        &approved_spec.tenant_id,
        &approved_spec.operation_id,
        &approved_spec.step_id,
        &approved_spec.target_id,
        "adapter-01",
        &approved_spec.executor_id,
        &approved_spec.lease_id,
        approved_plan_digest,
        TypedHostAction::ManageService,
        rogue_service_params.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;

    // Direct bind_verified_work_item checks: action substitution, parameter substitution, and
    // missing plan commitment all fail closed.
    let auth_action = authorize_request_helper(
        &rogue_action_req,
        &peer,
        approved_spec.lease_window,
        BASE_NOW_UNIX,
        suite,
        &ipc_trusted,
    )?;
    let cmd_reboot = TypedHostCommand::parse(
        TypedHostAction::ScheduleReboot,
        &rogue_reboot_params,
        &commit_cmd_policy,
    )?;
    assert!(matches!(
        bind_verified_work_item(
            &auth_action,
            &cmd_reboot,
            &verified_approved,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            },
        ),
        Err(HostError::ReverificationDenied(_))
    ));

    let auth_params = authorize_request_helper(
        &rogue_params_req,
        &peer,
        approved_spec.lease_window,
        BASE_NOW_UNIX,
        suite,
        &ipc_trusted,
    )?;
    let cmd_rogue_svc = TypedHostCommand::parse(
        TypedHostAction::ManageService,
        &rogue_service_params,
        &commit_cmd_policy,
    )?;
    assert!(matches!(
        bind_verified_work_item(
            &auth_params,
            &cmd_rogue_svc,
            &verified_approved,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            },
        ),
        Err(HostError::ReverificationDenied(_))
    ));

    let missing_req = make_signed_request(
        "req-missing-commit",
        &missing_spec.tenant_id,
        &missing_spec.operation_id,
        &missing_spec.step_id,
        &missing_spec.target_id,
        "adapter-01",
        &missing_spec.executor_id,
        &missing_spec.lease_id,
        missing_plan_digest,
        TypedHostAction::ManageService,
        approved_params.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let auth_missing = authorize_request_helper(
        &missing_req,
        &peer,
        missing_spec.lease_window,
        BASE_NOW_UNIX,
        suite,
        &ipc_trusted,
    )?;
    let cmd_approved = TypedHostCommand::parse(
        TypedHostAction::ManageService,
        &approved_params,
        &commit_cmd_policy,
    )?;
    assert!(matches!(
        bind_verified_work_item(
            &auth_missing,
            &cmd_approved,
            &verified_missing,
            HostIpcClockSample {
                now_unix: BASE_NOW_UNIX,
                clock_uncertainty_secs: 5,
            },
        ),
        Err(HostError::ReverificationDenied(_))
    ));

    // End-to-end through HostAdapterServer: substitutions and missing commitment are refused with
    // DETAIL_CODE_REVERIFICATION_DENIED and zero backend execution, while the exact committed
    // action + params executes cleanly.
    let approved_verifier = StubWorkItemVerifier {
        spec: approved_spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let approved_rev = WorkItemStepReverifier::new(&approved_verifier, &wall_clock);
    let missing_verifier = StubWorkItemVerifier {
        spec: missing_spec,
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let missing_rev = WorkItemStepReverifier::new(&missing_verifier, &wall_clock);

    let mono = FixedMonoClock(5_000);
    let ev = sha512_of(b"commit-ev")?;

    for (req, rev_ref) in [
        (&rogue_action_req, &approved_rev),
        (&rogue_params_req, &approved_rev),
        (&missing_req, &missing_rev),
    ] {
        let mut replay = HostIpcReplayGuard::new();
        let mut conn = MockServerConnection::new(peer.clone(), encode_frame(&req.to_json()?)?);
        let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
        let mut audit = InMemoryHostAuditSink::new();
        let outcome = server.handle_connection(
            &mut conn,
            &mono,
            &auth_ctx,
            &mut replay,
            rev_ref,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?;
        assert!(matches!(
            outcome,
            HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
                outcome: HostStepOutcome::Refused,
                detail_code: Some(ref code),
                ..
            }) if code == DETAIL_CODE_REVERIFICATION_DENIED
        ));
        assert_eq!(backend.calls, 0);
    }

    // Exact matching request succeeds end-to-end.
    let mut ok_replay = HostIpcReplayGuard::new();
    let ok_req = make_signed_request(
        "req-commit-exact-ok",
        &approved_spec.tenant_id,
        &approved_spec.operation_id,
        &approved_spec.step_id,
        &approved_spec.target_id,
        "adapter-01",
        &approved_spec.executor_id,
        &approved_spec.lease_id,
        approved_plan_digest,
        TypedHostAction::ManageService,
        approved_params,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut ok_conn = MockServerConnection::new(peer, encode_frame(&ok_req.to_json()?)?);
    let mut ok_backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, Some("reloaded"));
    let mut ok_audit = InMemoryHostAuditSink::new();
    let ok_outcome = server.handle_connection(
        &mut ok_conn,
        &mono,
        &auth_ctx,
        &mut ok_replay,
        &approved_rev,
        &mut ok_backend,
        &CryptoEvidenceHasher,
        &mut ok_audit,
    )?;
    assert!(matches!(ok_outcome, HostConnectionOutcome::Executed(_)));
    assert_eq!(ok_backend.calls, 1);
    Ok(())
}

// ============================================================================
// 8. FileTargetPolicy, HostManagedRoot, protected paths, and world-writable gates
// ============================================================================

#[test]
fn file_target_policy_enforces_managed_roots_protected_paths_and_world_writable_exceptions()
-> TestResult {
    // 1. HostManagedRoot rejects root-only paths, malformed paths, and every protected system root.
    for bad_root in [
        "/",
        r"C:\",
        "relative/dir",
        r"\\server\share\dir",
        "/proc",
        "/proc/sys",
        "/sys",
        "/sys/fs",
        "/dev",
        "/dev/shm",
        "/boot",
        "/boot/efi",
        "/System",
        "/system",
        "/System/Library",
        r"C:\Windows",
        r"c:\windows\System32",
        r"C:\System Volume Information",
        r"C:\$Recycle.Bin",
        r"C:\Recovery",
        r"C:\Boot",
        r"C:\ProgramData\Microsoft\Crypto",
        r"c:\programdata\microsoft\crypto\RSA",
        r"C:\PROGRA~1\Munio",
        r"C:\WINDOWS~1\System32",
    ] {
        assert!(
            matches!(
                HostManagedRoot::parse(bad_root),
                Err(HostError::InvalidServerConfig(_))
            ),
            "expected HostManagedRoot::parse({bad_root:?}) to fail"
        );
    }

    let posix_root = HostManagedRoot::parse("/etc/munio")?;
    assert_eq!(posix_root.as_str(), "/etc/munio");
    assert_eq!(posix_root.kind(), HostPathKind::PosixAbsolute);
    assert_eq!(posix_root.to_string(), "/etc/munio");
    let win_root = HostManagedRoot::parse(r"C:\ProgramData\Munio")?;
    assert_eq!(win_root.kind(), HostPathKind::WindowsDriveAbsolute);

    // 2. HostFilePath descendant and protected-path predicates.
    let child_posix = HostFilePath::parse("/etc/munio/agent.toml")?;
    let exact_posix = HostFilePath::parse("/etc/munio")?;
    let sibling_prefix = HostFilePath::parse("/etc/munio-evil/agent.toml")?;
    let child_win_lower = HostFilePath::parse(r"c:\programdata\munio\agent.toml")?;
    assert!(!child_posix.is_protected_system_path());
    assert!(child_posix.is_strict_descendant_of(&posix_root));
    assert!(!exact_posix.is_strict_descendant_of(&posix_root));
    assert!(exact_posix.is_same_or_descendant_of(&posix_root));
    assert!(!sibling_prefix.is_strict_descendant_of(&posix_root));
    assert!(!child_posix.is_strict_descendant_of(&win_root));
    assert!(child_win_lower.is_strict_descendant_of(&win_root));
    assert!(HostFilePath::parse("/proc/self/environ")?.is_protected_system_path());
    assert!(HostFilePath::parse(r"D:\WINDOWS\System32\cmd.exe")?.is_protected_system_path());
    assert!(!HostFilePath::parse("/etc/system-release")?.is_protected_system_path());
    assert!(!HostFilePath::parse("/boot-backup/a")?.is_protected_system_path());

    // 3. FileTargetPolicy::validate enforces max counts, deduplication (case-insensitive on
    //    Windows), and exception-root containment inside managed_mutation_roots.
    let mut too_many_managed = Vec::new();
    for i in 0..=MAX_FILE_TARGET_POLICY_ROOTS {
        too_many_managed.push(HostManagedRoot::parse(&format!("/var/lib/munio/r{i}"))?);
    }
    assert!(matches!(
        FileTargetPolicy::new(too_many_managed).validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    let dup_posix = FileTargetPolicy::new(vec![posix_root.clone(), posix_root.clone()]);
    assert!(matches!(
        dup_posix.validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    let dup_win = FileTargetPolicy::new(vec![
        win_root.clone(),
        HostManagedRoot::parse(r"c:\programdata\munio")?,
    ]);
    assert!(matches!(
        dup_win.validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    let orphan_exc = FileTargetPolicy {
        managed_mutation_roots: vec![posix_root.clone()],
        managed_read_roots: Vec::new(),
        world_writable_exception_roots: vec![HostManagedRoot::parse("/var/tmp/munio-drop")?],
        ..FileTargetPolicy::default()
    };
    assert!(matches!(
        orphan_exc.validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    let dup_exc = FileTargetPolicy {
        managed_mutation_roots: vec![posix_root.clone()],
        managed_read_roots: Vec::new(),
        world_writable_exception_roots: vec![
            HostManagedRoot::parse("/etc/munio/drop")?,
            HostManagedRoot::parse("/etc/munio/drop")?,
        ],
        ..FileTargetPolicy::default()
    };
    assert!(matches!(
        dup_exc.validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    // managed_read_roots enforces max count and case-insensitive Windows deduplication.
    let mut too_many_read = Vec::new();
    for i in 0..=MAX_FILE_TARGET_POLICY_ROOTS {
        too_many_read.push(HostManagedRoot::parse(&format!("/var/log/munio/r{i}"))?);
    }
    assert!(matches!(
        FileTargetPolicy::default()
            .with_managed_read_roots(too_many_read)
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    let read_root_posix = HostManagedRoot::parse("/var/log/munio")?;
    let read_root_win = HostManagedRoot::parse(r"D:\ReadOnlyMunio")?;
    assert!(matches!(
        FileTargetPolicy::default()
            .with_managed_read_roots(vec![read_root_posix.clone(), read_root_posix.clone()])
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        FileTargetPolicy::default()
            .with_managed_read_roots(vec![
                read_root_win.clone(),
                HostManagedRoot::parse(r"d:\readonlymunio")?,
            ])
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    // Exact MAX_FILE_TARGET_POLICY_ROOTS succeeds for managed, read, and exception root lists.
    let mut exact_managed = Vec::with_capacity(MAX_FILE_TARGET_POLICY_ROOTS);
    let mut exact_read = Vec::with_capacity(MAX_FILE_TARGET_POLICY_ROOTS);
    let mut exact_exc = Vec::with_capacity(MAX_FILE_TARGET_POLICY_ROOTS);
    for i in 0..MAX_FILE_TARGET_POLICY_ROOTS {
        exact_managed.push(HostManagedRoot::parse(&format!("/etc/munio/m{i}"))?);
        exact_read.push(HostManagedRoot::parse(&format!("/var/log/munio/r{i}"))?);
        exact_exc.push(HostManagedRoot::parse(&format!("/etc/munio/m{i}/drop"))?);
    }
    FileTargetPolicy {
        managed_mutation_roots: exact_managed,
        managed_read_roots: exact_read,
        world_writable_exception_roots: exact_exc,
        ..FileTargetPolicy::default()
    }
    .validate()?;

    let mut too_many_exc = Vec::new();
    for i in 0..=MAX_FILE_TARGET_POLICY_ROOTS {
        too_many_exc.push(HostManagedRoot::parse(&format!("/etc/munio/e{i}"))?);
    }
    assert!(matches!(
        FileTargetPolicy {
            managed_mutation_roots: vec![posix_root.clone()],
            managed_read_roots: Vec::new(),
            world_writable_exception_roots: too_many_exc,
            ..FileTargetPolicy::default()
        }
        .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    // HostAdapterServer::new also enforces FileTargetPolicy::validate at construction time.
    let peer = PeerIdentity::Unix {
        uid: 3300,
        gid: 3300,
    };
    let acl = HostIpcAclPolicy::for_executor(
        String::from("worker-exec-01"),
        BTreeSet::from([peer.clone()]),
    )?;
    assert!(matches!(
        HostAdapterServer::new(HostAdapterServerConfig {
            client_acl: acl.clone(),
            max_concurrent_connections: 1,
            request_deadline_micros: 1_000_000,
            send_error_frame_on_post_acl_denial: true,
            command_policy: HostCommandPolicy::default().with_file(orphan_exc),
            peer_rejection_audit: PeerRejectionAuditPolicy::default(),
        }),
        Err(HostError::InvalidServerConfig(_))
    ));

    // 4. Unified TypedHostCommand::parse rejects protected paths on ALL operations,
    //    enforces managed_mutation_roots on EnsurePresent/EnsureAbsent, enforces
    //    managed_mutation_roots OR managed_read_roots fail-closed on VerifyPostcondition(FileDigest),
    //    and gates world-writable modes on explicit world_writable_exception_roots.
    let content_sha = sha512_hex(b"managed-file-body")?;
    let empty_policy = FileTargetPolicy::default();
    let empty_policy_settings = PolicySettingPolicy::default();

    // Protected path refused on both ManageFile and VerifyPostcondition::FileDigest.
    for protected in ["/proc/sys/net/ipv4/ip_forward", r"C:\Windows\win.ini"] {
        let present_protected = params_from(&[
            ("path", JsonValue::String(String::from(protected))),
            (
                "operation",
                JsonValue::String(String::from("ensure-present")),
            ),
            ("content_sha512", JsonValue::String(content_sha.clone())),
        ]);
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::ManageFile,
                &present_protected,
                &HostCommandPolicy::default()
                    .with_file(empty_policy.clone())
                    .with_policy_setting(empty_policy_settings.clone())
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
        let post_params = params_from(&[
            ("check_kind", JsonValue::String(String::from("file-digest"))),
            ("subject_id", JsonValue::String(String::from(protected))),
            ("expected_digest", JsonValue::String(content_sha.clone())),
        ]);
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::VerifyPostcondition,
                &post_params,
                &HostCommandPolicy::default()
                    .with_file(empty_policy.clone())
                    .with_policy_setting(empty_policy_settings.clone())
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
    }

    // Default empty FileTargetPolicy fails closed on EnsurePresent, EnsureAbsent, AND FileDigest.
    let present_params = params_from(&[
        (
            "path",
            JsonValue::String(String::from("/etc/munio/agent.toml")),
        ),
        (
            "operation",
            JsonValue::String(String::from("ensure-present")),
        ),
        ("content_sha512", JsonValue::String(content_sha.clone())),
        ("mode_octal", JsonValue::String(String::from("0640"))),
    ]);
    let absent_params = params_from(&[
        (
            "path",
            JsonValue::String(String::from("/etc/munio/stale.toml")),
        ),
        (
            "operation",
            JsonValue::String(String::from("ensure-absent")),
        ),
    ]);
    let file_digest_managed_params = params_from(&[
        ("check_kind", JsonValue::String(String::from("file-digest"))),
        (
            "subject_id",
            JsonValue::String(String::from("/etc/munio/agent.toml")),
        ),
        ("expected_digest", JsonValue::String(content_sha.clone())),
    ]);
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &present_params,
            &HostCommandPolicy::default()
                .with_file(empty_policy.clone())
                .with_policy_setting(empty_policy_settings.clone())
        ),
        Err(HostError::InvalidCommandParams(_))
    ));
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &absent_params,
            &HostCommandPolicy::default()
                .with_file(empty_policy.clone())
                .with_policy_setting(empty_policy_settings.clone())
        ),
        Err(HostError::InvalidCommandParams(_))
    ));
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &file_digest_managed_params,
            &HostCommandPolicy::default()
                .with_file(empty_policy.clone())
                .with_policy_setting(empty_policy_settings.clone())
        ),
        Err(HostError::InvalidCommandParams(_))
    ));

    // Configured policy with managed mutation roots, read-only roots, and narrow world-writable exception root.
    let drop_root = HostManagedRoot::parse("/etc/munio/shared-drop")?;
    let active_policy = FileTargetPolicy {
        managed_mutation_roots: vec![posix_root, win_root],
        managed_read_roots: vec![read_root_posix, read_root_win],
        world_writable_exception_roots: vec![drop_root],
        ..FileTargetPolicy::default()
    };
    active_policy.validate()?;

    // VerifyPostcondition(FileDigest) succeeds inside managed_mutation_roots AND managed_read_roots,
    // and fails for exact roots, sibling prefixes, arbitrary paths, and Windows 8.3 short names.
    for allowed_digest_path in [
        "/etc/munio/agent.toml",
        r"c:\programdata\munio\agent.toml",
        "/var/log/munio/audit.log",
        r"d:\readonlymunio\check.bin",
    ] {
        let p = params_from(&[
            ("check_kind", JsonValue::String(String::from("file-digest"))),
            (
                "subject_id",
                JsonValue::String(String::from(allowed_digest_path)),
            ),
            ("expected_digest", JsonValue::String(content_sha.clone())),
        ]);
        assert!(
            TypedHostCommand::parse(
                TypedHostAction::VerifyPostcondition,
                &p,
                &HostCommandPolicy::default()
                    .with_file(active_policy.clone())
                    .with_policy_setting(empty_policy_settings.clone())
            )
            .is_ok(),
            "expected FileDigest under allowed root to succeed for {allowed_digest_path}"
        );
    }
    for denied_digest_path in [
        "/etc/munio",
        "/var/log/munio",
        "/var/log/munio-evil/audit.log",
        "/etc/shadow",
        r"C:\PROGRA~1\Munio\agent.toml",
    ] {
        let p = params_from(&[
            ("check_kind", JsonValue::String(String::from("file-digest"))),
            (
                "subject_id",
                JsonValue::String(String::from(denied_digest_path)),
            ),
            ("expected_digest", JsonValue::String(content_sha.clone())),
        ]);
        assert!(
            matches!(
                TypedHostCommand::parse(
                    TypedHostAction::VerifyPostcondition,
                    &p,
                    &HostCommandPolicy::default()
                        .with_file(active_policy.clone())
                        .with_policy_setting(empty_policy_settings.clone())
                ),
                Err(HostError::InvalidCommandParams(_))
            ),
            "expected FileDigest outside allowed roots to fail for {denied_digest_path}"
        );
    }

    // managed_read_roots MUST NOT authorize ManageFile mutations (EnsurePresent or EnsureAbsent).
    let read_root_mutate = params_from(&[
        (
            "path",
            JsonValue::String(String::from("/var/log/munio/audit.log")),
        ),
        (
            "operation",
            JsonValue::String(String::from("ensure-present")),
        ),
        ("content_sha512", JsonValue::String(content_sha.clone())),
    ]);
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &read_root_mutate,
            &HostCommandPolicy::default()
                .with_file(active_policy.clone())
                .with_policy_setting(empty_policy_settings.clone())
        ),
        Err(HostError::InvalidCommandParams(_))
    ));
    let read_root_absent = params_from(&[
        (
            "path",
            JsonValue::String(String::from("/var/log/munio/audit.log")),
        ),
        (
            "operation",
            JsonValue::String(String::from("ensure-absent")),
        ),
    ]);
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &read_root_absent,
            &HostCommandPolicy::default()
                .with_file(active_policy.clone())
                .with_policy_setting(empty_policy_settings.clone())
        ),
        Err(HostError::InvalidCommandParams(_))
    ));

    // Strict descendant under managed root succeeds; exact root and sibling prefix fail.
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &present_params,
            &HostCommandPolicy::default()
                .with_file(active_policy.clone())
                .with_policy_setting(empty_policy_settings.clone())
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &absent_params,
            &HostCommandPolicy::default()
                .with_file(active_policy.clone())
                .with_policy_setting(empty_policy_settings.clone())
        )
        .is_ok()
    );
    for out_of_root in ["/etc/munio", "/etc/munio-evil/a.conf", "/etc/shadow"] {
        let mut p = present_params.clone();
        p.insert(
            String::from("path"),
            JsonValue::String(String::from(out_of_root)),
        );
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::ManageFile,
                &p,
                &HostCommandPolicy::default()
                    .with_file(active_policy.clone())
                    .with_policy_setting(empty_policy_settings.clone())
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
    }
    // Windows case-insensitive strict descendant succeeds.
    let win_present = params_from(&[
        (
            "path",
            JsonValue::String(String::from(r"c:\programdata\munio\agent.toml")),
        ),
        (
            "operation",
            JsonValue::String(String::from("ensure-present")),
        ),
        ("content_sha512", JsonValue::String(content_sha.clone())),
    ]);
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &win_present,
            &HostCommandPolicy::default()
                .with_file(active_policy.clone())
                .with_policy_setting(empty_policy_settings.clone())
        )
        .is_ok()
    );

    // World-writable mode 0666 rejected outside exception root, admitted strictly inside exception root.
    let ww_outside = params_from(&[
        (
            "path",
            JsonValue::String(String::from("/etc/munio/agent.toml")),
        ),
        (
            "operation",
            JsonValue::String(String::from("ensure-present")),
        ),
        ("content_sha512", JsonValue::String(content_sha.clone())),
        ("mode_octal", JsonValue::String(String::from("0666"))),
    ]);
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &ww_outside,
            &HostCommandPolicy::default()
                .with_file(active_policy.clone())
                .with_policy_setting(empty_policy_settings.clone())
        ),
        Err(HostError::InvalidCommandParams(_))
    ));
    let ww_inside = params_from(&[
        (
            "path",
            JsonValue::String(String::from("/etc/munio/shared-drop/ticket.txt")),
        ),
        (
            "operation",
            JsonValue::String(String::from("ensure-present")),
        ),
        ("content_sha512", JsonValue::String(content_sha)),
        ("mode_octal", JsonValue::String(String::from("0666"))),
    ]);
    let parsed_ww = TypedHostCommand::parse(
        TypedHostAction::ManageFile,
        &ww_inside,
        &HostCommandPolicy::default()
            .with_file(active_policy.clone())
            .with_policy_setting(empty_policy_settings.clone()),
    )?;
    assert!(matches!(
        parsed_ww,
        TypedHostCommand::ManageFile(ManageFileCommand {
            mode_octal: Some(mode),
            ..
        }) if mode.is_world_writable() && mode.bits() == 0o666
    ));

    // Non-FileDigest postconditions (e.g. ServiceState with a non-path subject) are admitted when
    // allowlisted by ServiceTargetPolicy.
    let svc_post_params = params_from(&[
        (
            "check_kind",
            JsonValue::String(String::from("service-state")),
        ),
        ("subject_id", JsonValue::String(String::from("nginx"))),
        ("expected_value", JsonValue::String(String::from("running"))),
    ]);
    let svc_read_policy = HostCommandPolicy::default()
        .with_file(active_policy.clone())
        .with_policy_setting(empty_policy_settings.clone())
        .with_service(
            ServiceTargetPolicy::default()
                .with_allowed_read_services(vec![ServiceTargetName::parse("nginx")?]),
        );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &svc_post_params,
            &svc_read_policy,
        )
        .is_ok()
    );

    // 5. End-to-end through HostAdapterServer: out-of-policy mutation refused with
    //    DETAIL_CODE_INVALID_COMMAND_PARAMS; in-policy exception mutation executes cleanly.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-fpol", suite);
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: acl,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default().with_file(active_policy),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let mut base_conv = TestWorkItemSpec::observe_default()?;
    base_conv.action_kind = ActionKind::Converge;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        base_conv.lease_id.clone(),
        base_conv.tenant_id.clone(),
        base_conv.operation_id.clone(),
        base_conv.step_id.clone(),
        base_conv.target_id.clone(),
        base_conv.executor_id.clone(),
        base_conv.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &base_conv.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let mono = FixedMonoClock(2_000);
    let ev = sha512_of(b"fpol-ev")?;
    let mut replay = HostIpcReplayGuard::new();

    // Denied world-writable outside exception root:
    let spec_denied = base_conv
        .clone()
        .with_step_commitment(TypedHostAction::ManageFile, &ww_outside)?;
    let (_, pd_denied) = build_verified_work_item(&spec_denied, BASE_NOW_UNIX)?;
    let rev_denied_v = StubWorkItemVerifier {
        spec: spec_denied.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_denied = WorkItemStepReverifier::new(&rev_denied_v, &wall_clock);
    let req_denied = make_signed_request(
        "req-fpol-ww-deny",
        &spec_denied.tenant_id,
        &spec_denied.operation_id,
        &spec_denied.step_id,
        &spec_denied.target_id,
        "adapter-01",
        &spec_denied.executor_id,
        &spec_denied.lease_id,
        pd_denied,
        TypedHostAction::ManageFile,
        ww_outside,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn_denied =
        MockServerConnection::new(peer.clone(), encode_frame(&req_denied.to_json()?)?);
    let mut b_denied = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
    let mut a_denied = InMemoryHostAuditSink::new();
    let res_denied = server.handle_connection(
        &mut conn_denied,
        &mono,
        &auth_ctx,
        &mut replay,
        &rev_denied,
        &mut b_denied,
        &CryptoEvidenceHasher,
        &mut a_denied,
    )?;
    assert!(matches!(
        res_denied,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            outcome: HostStepOutcome::Refused,
            detail_code: Some(ref code),
            ..
        }) if code == DETAIL_CODE_INVALID_COMMAND_PARAMS
    ));
    assert_eq!(b_denied.calls, 0);

    // Allowed world-writable strictly inside exception root:
    let spec_ok = base_conv
        .clone()
        .with_step_commitment(TypedHostAction::ManageFile, &ww_inside)?;
    let (_, pd_ok) = build_verified_work_item(&spec_ok, BASE_NOW_UNIX)?;
    let rev_ok_v = StubWorkItemVerifier {
        spec: spec_ok.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_ok = WorkItemStepReverifier::new(&rev_ok_v, &wall_clock);
    let req_ok = make_signed_request(
        "req-fpol-ww-ok",
        &spec_ok.tenant_id,
        &spec_ok.operation_id,
        &spec_ok.step_id,
        &spec_ok.target_id,
        "adapter-01",
        &spec_ok.executor_id,
        &spec_ok.lease_id,
        pd_ok,
        TypedHostAction::ManageFile,
        ww_inside,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn_ok = MockServerConnection::new(peer, encode_frame(&req_ok.to_json()?)?);
    let mut b_ok = RecordingBackend::ok(HostStepOutcome::Applied, ev, Some("written"));
    let mut a_ok = InMemoryHostAuditSink::new();
    let res_ok = server.handle_connection(
        &mut conn_ok,
        &mono,
        &auth_ctx,
        &mut replay,
        &rev_ok,
        &mut b_ok,
        &CryptoEvidenceHasher,
        &mut a_ok,
    )?;
    assert!(matches!(res_ok, HostConnectionOutcome::Executed(_)));
    assert_eq!(b_ok.calls, 1);
    Ok(())
}

// ============================================================================
// 9. Cooperative HostStepExecutionContext deadline & cancellation semantics
// ============================================================================

#[test]
fn cooperative_execution_context_enforces_deadlines_cancellation_and_post_side_effect_audit()
-> TestResult {
    // 1. Direct HostStepExecutionContext unit semantics: budget, expiry, cancellation, Debug.
    let clock = SteppingMonoClock::new(vec![1_020, 1_050, 1_100, 1_100]);
    let cancelled = AtomicBool::new(false);
    let ctx = HostStepExecutionContext::new(&clock, 1_100, Duration::from_micros(100), &cancelled);
    assert_eq!(ctx.deadline_monotonic_micros(), 1_100);
    assert_eq!(ctx.initial_remaining(), Duration::from_micros(100));
    assert!(!ctx.is_cancelled());
    assert!(format!("{ctx:?}").contains("HostStepExecutionContext"));
    // Sample 0: 1_020 -> remaining 80us
    assert_eq!(ctx.remaining_budget(), Some(Duration::from_micros(80)));
    // Sample 1: 1_050 -> not expired, remaining 50us
    assert_eq!(ctx.check_deadline()?, Duration::from_micros(50));
    // Sample 2: 1_100 -> expired
    assert!(ctx.is_expired());
    // Sample 3: 1_100 -> check_deadline returns BackendFailure
    assert!(matches!(
        ctx.check_deadline(),
        Err(HostError::BackendFailure(_))
    ));
    // Cancellation fails closed even when monotonic clock is still well before deadline.
    let early_clock = FixedMonoClock(1_000);
    let cancel_flag = AtomicBool::new(false);
    let cancel_ctx = HostStepExecutionContext::new(
        &early_clock,
        2_000,
        Duration::from_micros(1_000),
        &cancel_flag,
    );
    assert!(!cancel_ctx.is_expired());
    assert_eq!(cancel_ctx.check_deadline()?, Duration::from_micros(1_000));
    cancel_ctx.cancel();
    assert!(cancel_ctx.is_cancelled());
    assert!(matches!(
        cancel_ctx.check_deadline(),
        Err(HostError::BackendFailure(_))
    ));

    // 2. End-to-end server test with a cooperative backend that checks ctx.check_deadline()
    //    mid-execution and aborts cleanly with BackendFailure when the clock crosses the deadline.
    struct CooperativeAbortBackend {
        calls: usize,
        saw_expiry: bool,
    }

    impl HostStepBackend for CooperativeAbortBackend {
        fn execute_step(
            &mut self,
            _step: &VerifiedHostStep,
            ctx: &HostStepExecutionContext<'_>,
        ) -> Result<HostStepExecutionOutput, HostError> {
            self.calls += 1;
            if let Err(err) = ctx.check_deadline() {
                self.saw_expiry = true;
                return Err(err);
            }
            Ok(HostStepExecutionOutput {
                outcome: HostStepOutcome::Applied,
                evidence_digest: Sha512Digest::from_bytes([0x55; 64]),
                detail_code: None,
            })
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-coop", suite);
    let peer = PeerIdentity::Unix {
        uid: 3400,
        gid: 3400,
    };
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 1,
        request_deadline_micros: 100,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let spec = TestWorkItemSpec::observe_default()?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev = WorkItemStepReverifier::new(&verifier, &wall_clock);

    let req = make_signed_request(
        "req-coop-abort",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;

    // Sample 0: deadline = 1_000 + 100 = 1_100
    // Samples 1..4: frame read (1_010)
    // Sample 5: mint mono sample (1_020)
    // Sample 6: pre-audit dispatch check (1_050)
    // Sample 7: post-audit dispatch check (1_050 -> initial_remaining = 50us)
    // Sample 8: inside backend ctx.check_deadline() (1_100 -> expired -> cooperative abort!)
    // Sample 9: write response frame remaining budget (1_090 -> response frame written cleanly)
    let coop_clock = SteppingMonoClock::new(vec![
        1_000, 1_010, 1_010, 1_010, 1_010, 1_020, 1_050, 1_050, 1_100, 1_090,
    ]);
    let mut conn = MockServerConnection::new(peer, encode_frame(&req.to_json()?)?);
    let mut replay = HostIpcReplayGuard::new();
    let mut backend = CooperativeAbortBackend {
        calls: 0,
        saw_expiry: false,
    };
    let mut audit = InMemoryHostAuditSink::new();
    let outcome = server.handle_connection(
        &mut conn,
        &coop_clock,
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend,
        &CryptoEvidenceHasher,
        &mut audit,
    )?;
    assert_eq!(backend.calls, 1);
    assert!(backend.saw_expiry);
    assert!(matches!(
        outcome,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            outcome: HostStepOutcome::Failed,
            detail_code: Some(ref code),
            ..
        }) if code == DETAIL_CODE_BACKEND_EXECUTION_FAILED
    ));
    Ok(())
}

struct BudgetCaptureBackend {
    calls: usize,
    captured_deadline_micros: Option<u64>,
    captured_initial_remaining: Option<Duration>,
    captured_remaining_budget: Option<Option<Duration>>,
    output: HostStepExecutionOutput,
}

impl HostStepBackend for BudgetCaptureBackend {
    fn execute_step(
        &mut self,
        _step: &VerifiedHostStep,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError> {
        self.calls += 1;
        self.captured_deadline_micros = Some(ctx.deadline_monotonic_micros());
        self.captured_initial_remaining = Some(ctx.initial_remaining());
        self.captured_remaining_budget = Some(ctx.remaining_budget());
        Ok(self.output.clone())
    }
}

#[test]
fn server_clamps_backend_execution_deadline_to_lease_and_auth_expiry() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-clamp", suite);
    let peer = PeerIdentity::Unix {
        uid: 3300,
        gid: 3300,
    };
    let acl = HostIpcAclPolicy::for_executor(
        String::from("worker-exec-01"),
        BTreeSet::from([peer.clone()]),
    )?;
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: acl,
        max_concurrent_connections: 2,
        request_deadline_micros: MAX_REQUEST_DEADLINE_MICROS,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let ev = sha512_of(b"clamp-ev")?;
    let mut replay = HostIpcReplayGuard::new();

    // Case 1: Lease expires 12s from now (uncertainty=2s, precision margin=1s -> conservative
    // remaining = 9s), far inside the 300s request deadline. Also simulate 250ms sampling delay
    // between mint-time monotonic read (1_020_000) and dispatch (1_270_000).
    let mut spec_lease = TestWorkItemSpec::observe_default()?;
    spec_lease.lease_window = LeaseWindow {
        issued_at_unix: BASE_NOW_UNIX - 10,
        expires_at_unix: BASE_NOW_UNIX + 12,
        max_duration_secs: 1_800,
    };
    let (_, plan_digest_lease) = build_verified_work_item(&spec_lease, BASE_NOW_UNIX)?;
    let lease_binding = HostIpcLeaseBinding::new(
        spec_lease.lease_id.clone(),
        spec_lease.tenant_id.clone(),
        spec_lease.operation_id.clone(),
        spec_lease.step_id.clone(),
        spec_lease.target_id.clone(),
        spec_lease.executor_id.clone(),
        spec_lease.lease_window,
    )?;
    let leases = InMemoryHostIpcLeaseLookup::single(lease_binding);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 2);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec_lease.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &leases,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier = StubWorkItemVerifier {
        spec: spec_lease.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev = WorkItemStepReverifier::new(&verifier, &wall_clock);
    let req_lease = make_signed_request(
        "req-clamp-lease",
        &spec_lease.tenant_id,
        &spec_lease.operation_id,
        &spec_lease.step_id,
        &spec_lease.target_id,
        "adapter-01",
        &spec_lease.executor_id,
        &spec_lease.lease_id,
        plan_digest_lease,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    // 0: request deadline = 1_000_000 + 300_000_000 = 301_000_000
    // 1..4: frame read (1_010_000)
    // 5: mono_at_wall_sample (1_020_000) -> clamped deadline = 1_020_000 + 9_000_000 = 10_020_000
    // 6: pre-audit remaining_deadline (1_270_000)
    // 7: post-audit remaining_deadline (1_270_000) -> initial_remaining = 8_750_000 us
    // 8: inside backend ctx.remaining_budget() (1_270_000) -> 8_750_000 us
    // 9: response write check (1_300_000)
    let delayed_mono = SteppingMonoClock::new(vec![
        1_000_000, 1_010_000, 1_010_000, 1_010_000, 1_010_000, 1_020_000, 1_270_000, 1_270_000,
        1_270_000, 1_300_000,
    ]);
    let mut conn = MockServerConnection::new(peer.clone(), encode_frame(&req_lease.to_json()?)?);
    let mut backend = BudgetCaptureBackend {
        calls: 0,
        captured_deadline_micros: None,
        captured_initial_remaining: None,
        captured_remaining_budget: None,
        output: HostStepExecutionOutput {
            outcome: HostStepOutcome::Applied,
            evidence_digest: ev,
            detail_code: None,
        },
    };
    let mut audit = InMemoryHostAuditSink::new();
    let outcome = server.handle_connection(
        &mut conn,
        &delayed_mono,
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend,
        &CryptoEvidenceHasher,
        &mut audit,
    )?;
    assert!(matches!(outcome, HostConnectionOutcome::Executed(_)));
    assert_eq!(backend.calls, 1);
    assert_eq!(backend.captured_deadline_micros, Some(10_020_000));
    assert_eq!(
        backend.captured_initial_remaining,
        Some(Duration::from_micros(8_750_000))
    );
    assert_eq!(
        backend.captured_remaining_budget,
        Some(Some(Duration::from_micros(8_750_000)))
    );

    // Case 2: Request authorization expires sooner (7s from now -> conservative remaining = 4s)
    // than both the lease (12s) and the 300s request deadline.
    let req_auth = make_signed_request(
        "req-clamp-auth",
        &spec_lease.tenant_id,
        &spec_lease.operation_id,
        &spec_lease.step_id,
        &spec_lease.target_id,
        "adapter-01",
        &spec_lease.executor_id,
        &spec_lease.lease_id,
        plan_digest_lease,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 7,
        suite,
        &ipc_signing,
    )?;
    let fixed_mono = FixedMonoClock(50_000);
    let mut conn2 = MockServerConnection::new(peer.clone(), encode_frame(&req_auth.to_json()?)?);
    let mut backend2 = BudgetCaptureBackend {
        calls: 0,
        captured_deadline_micros: None,
        captured_initial_remaining: None,
        captured_remaining_budget: None,
        output: HostStepExecutionOutput {
            outcome: HostStepOutcome::Applied,
            evidence_digest: ev,
            detail_code: None,
        },
    };
    let mut audit2 = InMemoryHostAuditSink::new();
    let outcome2 = server.handle_connection(
        &mut conn2,
        &fixed_mono,
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend2,
        &CryptoEvidenceHasher,
        &mut audit2,
    )?;
    assert!(matches!(outcome2, HostConnectionOutcome::Executed(_)));
    assert_eq!(backend2.calls, 1);
    assert_eq!(backend2.captured_deadline_micros, Some(4_050_000));
    assert_eq!(
        backend2.captured_initial_remaining,
        Some(Duration::from_secs(4))
    );
    assert_eq!(
        backend2.captured_remaining_budget,
        Some(Some(Duration::from_secs(4)))
    );

    // Case 3: Short server request_deadline_micros (2s) stays tighter than a 12s lease (9s).
    let tight_server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 2,
        request_deadline_micros: 2_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let req_tight = make_signed_request(
        "req-clamp-request-deadline",
        &spec_lease.tenant_id,
        &spec_lease.operation_id,
        &spec_lease.step_id,
        &spec_lease.target_id,
        "adapter-01",
        &spec_lease.executor_id,
        &spec_lease.lease_id,
        plan_digest_lease,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn3 = MockServerConnection::new(peer, encode_frame(&req_tight.to_json()?)?);
    let mut backend3 = BudgetCaptureBackend {
        calls: 0,
        captured_deadline_micros: None,
        captured_initial_remaining: None,
        captured_remaining_budget: None,
        output: HostStepExecutionOutput {
            outcome: HostStepOutcome::Applied,
            evidence_digest: ev,
            detail_code: None,
        },
    };
    let mut audit3 = InMemoryHostAuditSink::new();
    let outcome3 = tight_server.handle_connection(
        &mut conn3,
        &fixed_mono,
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend3,
        &CryptoEvidenceHasher,
        &mut audit3,
    )?;
    assert!(matches!(outcome3, HostConnectionOutcome::Executed(_)));
    assert_eq!(backend3.calls, 1);
    assert_eq!(backend3.captured_deadline_micros, Some(2_050_000));
    assert_eq!(
        backend3.captured_initial_remaining,
        Some(Duration::from_secs(2))
    );
    assert_eq!(
        backend3.captured_remaining_budget,
        Some(Some(Duration::from_secs(2)))
    );
    Ok(())
}

#[test]
fn invalid_backend_outcome_records_rejected_output_before_step_refused() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-invalid-out", suite);
    let peer = PeerIdentity::Unix {
        uid: 3301,
        gid: 3301,
    };
    let acl = HostIpcAclPolicy::for_executor(
        String::from("worker-exec-01"),
        BTreeSet::from([peer.clone()]),
    )?;
    let mut file_policy = FileTargetPolicy::default();
    file_policy
        .managed_mutation_roots
        .push(HostManagedRoot::parse("/etc/munio")?);
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: acl,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default().with_file(file_policy),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 2);
    let mono_clock = FixedMonoClock(10_000);
    let mut replay = HostIpcReplayGuard::new();

    // Case 1: Mutating ManageFile action where backend applied a change and returned a
    // non-canonical detail_code. Backend-reported outcome + evidence_digest MUST be audited in
    // StepBackendOutputRejected strictly BEFORE StepRefused, with zero StepExecuted.
    let content_digest = sha512_of(b"managed-file-bytes")?;
    let params_mut = params_from(&[
        (
            "path",
            JsonValue::String(String::from("/etc/munio/agent.toml")),
        ),
        (
            "operation",
            JsonValue::String(String::from("ensure-present")),
        ),
        (
            "content_sha512",
            JsonValue::String(content_digest.to_string()),
        ),
        ("mode_octal", JsonValue::String(String::from("0640"))),
    ]);
    let mut spec_mut = TestWorkItemSpec::observe_default()?;
    spec_mut.action_kind = ActionKind::Converge;
    spec_mut.operation_id = String::from("op-mut-invalid-out");
    let spec_mut = spec_mut.with_step_commitment(TypedHostAction::ManageFile, &params_mut)?;
    let (_, plan_digest_mut) = build_verified_work_item(&spec_mut, BASE_NOW_UNIX)?;
    let lease_mut = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec_mut.lease_id.clone(),
        spec_mut.tenant_id.clone(),
        spec_mut.operation_id.clone(),
        spec_mut.step_id.clone(),
        spec_mut.target_id.clone(),
        spec_mut.executor_id.clone(),
        spec_mut.lease_window,
    )?);
    let auth_ctx_mut = HostIpcAuthContext {
        local_target_id: &spec_mut.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_mut,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier_mut = StubWorkItemVerifier {
        spec: spec_mut.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_mut = WorkItemStepReverifier::new(&verifier_mut, &wall_clock);
    let req_mut = make_signed_request(
        "req-invalid-detail",
        &spec_mut.tenant_id,
        &spec_mut.operation_id,
        &spec_mut.step_id,
        &spec_mut.target_id,
        "adapter-01",
        &spec_mut.executor_id,
        &spec_mut.lease_id,
        plan_digest_mut,
        TypedHostAction::ManageFile,
        params_mut,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut_ev = sha512_of(b"backend-applied-evidence-before-bad-detail")?;
    let mut conn_mut = MockServerConnection::new(peer.clone(), encode_frame(&req_mut.to_json()?)?);
    let mut backend_mut =
        RecordingBackend::ok(HostStepOutcome::Applied, mut_ev, Some("BAD DETAIL!"));
    let mut audit_mut = InMemoryHostAuditSink::new();
    let outcome_mut = server.handle_connection(
        &mut conn_mut,
        &mono_clock,
        &auth_ctx_mut,
        &mut replay,
        &rev_mut,
        &mut backend_mut,
        &CryptoEvidenceHasher,
        &mut audit_mut,
    )?;
    assert!(matches!(
        outcome_mut,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            outcome: HostStepOutcome::Failed,
            detail_code: Some(ref code),
            ..
        }) if code == DETAIL_CODE_INVALID_BACKEND_OUTCOME
    ));
    assert_eq!(audit_mut.events().len(), 3);
    assert!(matches!(
        &audit_mut.events()[0],
        HostAuditEvent::StepDispatchIntended {
            request_id,
            action: TypedHostAction::ManageFile,
            ..
        } if request_id == "req-invalid-detail"
    ));
    assert!(matches!(
        &audit_mut.events()[1],
        HostAuditEvent::StepBackendOutputRejected {
            request_id,
            action: TypedHostAction::ManageFile,
            reported_outcome: HostStepOutcome::Applied,
            reported_evidence_digest,
            validation_error,
            ..
        } if request_id == "req-invalid-detail"
            && *reported_evidence_digest == mut_ev
            && !validation_error.is_empty()
    ));
    assert!(matches!(
        &audit_mut.events()[2],
        HostAuditEvent::StepRefused {
            request_id,
            action: TypedHostAction::ManageFile,
            detail_code,
            ..
        } if request_id == "req-invalid-detail"
            && *detail_code == DETAIL_CODE_INVALID_BACKEND_OUTCOME
    ));

    // Case 2: Read-only InspectFacts returning RebootRequired also preserves reported outcome and
    // evidence_digest in StepBackendOutputRejected strictly BEFORE StepRefused.
    let spec_ro = TestWorkItemSpec::observe_default()?;
    let (_, plan_digest_ro) = build_verified_work_item(&spec_ro, BASE_NOW_UNIX)?;
    let lease_ro = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec_ro.lease_id.clone(),
        spec_ro.tenant_id.clone(),
        spec_ro.operation_id.clone(),
        spec_ro.step_id.clone(),
        spec_ro.target_id.clone(),
        spec_ro.executor_id.clone(),
        spec_ro.lease_window,
    )?);
    let auth_ctx_ro = HostIpcAuthContext {
        local_target_id: &spec_ro.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_ro,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier_ro = StubWorkItemVerifier {
        spec: spec_ro.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_ro = WorkItemStepReverifier::new(&verifier_ro, &wall_clock);
    let req_ro = make_signed_request(
        "req-ro-reboot",
        &spec_ro.tenant_id,
        &spec_ro.operation_id,
        &spec_ro.step_id,
        &spec_ro.target_id,
        "adapter-01",
        &spec_ro.executor_id,
        &spec_ro.lease_id,
        plan_digest_ro,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let ro_ev = sha512_of(b"ro-reboot-reported-evidence")?;
    let mut conn_ro = MockServerConnection::new(peer, encode_frame(&req_ro.to_json()?)?);
    let mut backend_ro = RecordingBackend::ok(HostStepOutcome::RebootRequired, ro_ev, None);
    let mut audit_ro = InMemoryHostAuditSink::new();
    let outcome_ro = server.handle_connection(
        &mut conn_ro,
        &mono_clock,
        &auth_ctx_ro,
        &mut replay,
        &rev_ro,
        &mut backend_ro,
        &CryptoEvidenceHasher,
        &mut audit_ro,
    )?;
    assert!(matches!(
        outcome_ro,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            outcome: HostStepOutcome::Failed,
            detail_code: Some(ref code),
            ..
        }) if code == DETAIL_CODE_INVALID_BACKEND_OUTCOME
    ));
    assert_eq!(audit_ro.events().len(), 3);
    assert!(matches!(
        &audit_ro.events()[0],
        HostAuditEvent::StepDispatchIntended {
            request_id,
            action: TypedHostAction::InspectFacts,
            ..
        } if request_id == "req-ro-reboot"
    ));
    assert!(matches!(
        &audit_ro.events()[1],
        HostAuditEvent::StepBackendOutputRejected {
            request_id,
            action: TypedHostAction::InspectFacts,
            reported_outcome: HostStepOutcome::RebootRequired,
            reported_evidence_digest,
            ..
        } if request_id == "req-ro-reboot" && *reported_evidence_digest == ro_ev
    ));
    assert!(matches!(
        &audit_ro.events()[2],
        HostAuditEvent::StepRefused {
            request_id,
            detail_code,
            ..
        } if request_id == "req-ro-reboot" && *detail_code == DETAIL_CODE_INVALID_BACKEND_OUTCOME
    ));
    Ok(())
}

#[test]
fn file_target_policy_rejects_broad_system_roots_and_credential_stores() -> TestResult {
    for broad_root in [
        "/etc",
        "/ETC",
        "/usr",
        "/var",
        "/opt",
        "/home",
        "/root",
        "/tmp",
        "/run",
        "/srv",
        "/mnt",
        "/media",
        "/private",
        "/Library",
        "/Users",
        "/Applications",
        "/Volumes",
        "/private/etc",
        "/private/var",
        "/private/tmp",
        "/var/lib",
        "/var/log",
        "/var/tmp",
        "/var/run",
        "/var/cache",
        "/var/spool",
        "/usr/local",
        "/usr/share",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
        r"c:\programdata",
        r"C:\Users",
        r"C:\PerfLogs",
        r"C:\Documents and Settings",
    ] {
        assert!(
            matches!(
                HostManagedRoot::parse(broad_root),
                Err(HostError::InvalidServerConfig(_))
            ),
            "broad OS system root {broad_root:?} must be rejected"
        );
    }

    for protected_path in [
        "/bin",
        "/bin/sh",
        "/sbin",
        "/sbin/init",
        "/lib",
        "/lib32",
        "/lib64",
        "/usr/bin",
        "/usr/bin/sudo",
        "/usr/sbin",
        "/usr/lib",
        "/usr/lib32",
        "/usr/lib64",
        "/usr/libexec",
        "/etc/shadow",
        "/etc/shadow-",
        "/etc/gshadow",
        "/etc/gshadow-",
        "/etc/master.passwd",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/sudoers.d/99-admin",
        "/etc/sudoers.bak",
        "/etc/SUDOERS.D/wheel",
        "/etc/pam.d",
        "/etc/pam.d/sshd",
        "/etc/pam.conf",
        "/private/etc/shadow",
        "/private/etc/sudoers",
        "/private/etc/sudoers.d/wheel",
        "/private/etc/pam.d/sudo",
        r"C:\ProgramData\Microsoft\Protect\S-1-5-18",
        r"C:\ProgramData\Microsoft\Vault\Policy.vpol",
        r"C:\ProgramData\Microsoft\Credentials\cred",
    ] {
        assert!(
            HostFilePath::parse(protected_path)?.is_protected_system_path(),
            "protected path {protected_path:?} must be classified as protected"
        );
        assert!(
            matches!(
                HostManagedRoot::parse(protected_path),
                Err(HostError::InvalidServerConfig(_))
            ),
            "protected path {protected_path:?} must be rejected as a managed root"
        );
    }

    // Properly scoped subdirectories under OS trees validate cleanly in FileTargetPolicy::validate
    // while credential stores remain denied by validate_manage_file and validate_verify_postcondition.
    let policy = FileTargetPolicy {
        managed_mutation_roots: vec![
            HostManagedRoot::parse("/etc/munio")?,
            HostManagedRoot::parse("/var/lib/munio")?,
            HostManagedRoot::parse("/usr/local/munio")?,
            HostManagedRoot::parse("/private/etc/munio")?,
            HostManagedRoot::parse(r"C:\ProgramData\Munio")?,
            HostManagedRoot::parse(r"D:\Munio")?,
        ],
        managed_read_roots: vec![HostManagedRoot::parse("/var/log/munio")?],
        world_writable_exception_roots: vec![HostManagedRoot::parse("/var/lib/munio/drop")?],
        ..FileTargetPolicy::default()
    };
    policy.validate()?;

    let sample_digest = sha512_of(b"sample-managed-file")?;
    assert!(
        policy
            .validate_manage_file(&ManageFileCommand {
                path: HostFilePath::parse("/etc/munio/config.toml")?,
                operation: FileOperation::EnsurePresent,
                content_sha512: Some(sample_digest),
                mode_octal: None,
                owner_id: None,
                group_id: None,
            })
            .is_ok()
    );
    assert!(
        policy
            .validate_manage_file(&ManageFileCommand {
                path: HostFilePath::parse(r"D:\Munio\app.toml")?,
                operation: FileOperation::EnsurePresent,
                content_sha512: Some(sample_digest),
                mode_octal: None,
                owner_id: None,
                group_id: None,
            })
            .is_ok()
    );
    for cred in [
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/sudoers.d/99-admin",
        "/etc/pam.d/sshd",
        "/private/etc/shadow",
    ] {
        assert!(
            policy
                .validate_manage_file(&ManageFileCommand {
                    path: HostFilePath::parse(cred)?,
                    operation: FileOperation::EnsureAbsent,
                    content_sha512: None,
                    mode_octal: None,
                    owner_id: None,
                    group_id: None,
                })
                .is_err()
        );
        assert!(
            policy
                .validate_verify_postcondition(&VerifyPostconditionCommand {
                    check_kind: PostconditionCheckKind::FileDigest,
                    subject_id: String::from(cred),
                    expected_value: None,
                    expected_digest: Some(sample_digest),
                })
                .is_err()
        );
    }

    // Scoped subdirectories under /private, /var, /usr (other than broad OS sub-roots) and
    // non-system parents containing etc/lib/local subdirs are accepted as HostManagedRoot.
    for scoped_root in [
        "/private/custom-app",
        "/var/munio-app",
        "/usr/munio-app",
        "/opt/etc",
        "/opt/lib",
        "/opt/local",
    ] {
        assert!(
            HostManagedRoot::parse(scoped_root).is_ok(),
            "expected scoped root {scoped_root} to be accepted"
        );
    }

    // Non-file postcondition subject length boundary (exact max accepted, empty and max+1 rejected).
    let max_subject = "a".repeat(256);
    let oversized_subject = "a".repeat(257);
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &params_from(&[
                (
                    "check_kind",
                    JsonValue::String(String::from("fact-assertion"))
                ),
                ("subject_id", JsonValue::String(max_subject)),
                ("expected_value", JsonValue::String(String::from("ok"))),
            ]),
            &HostCommandPolicy::default()
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &params_from(&[
                (
                    "check_kind",
                    JsonValue::String(String::from("fact-assertion"))
                ),
                ("subject_id", JsonValue::String(oversized_subject)),
                ("expected_value", JsonValue::String(String::from("ok"))),
            ]),
            &HostCommandPolicy::default()
        )
        .is_err()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &params_from(&[
                (
                    "check_kind",
                    JsonValue::String(String::from("fact-assertion"))
                ),
                ("subject_id", JsonValue::String(String::new())),
                ("expected_value", JsonValue::String(String::from("ok"))),
            ]),
            &HostCommandPolicy::default()
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn managed_root_rejects_sensitive_system_subtrees_and_platform_aliases() -> TestResult {
    // Every protected category and platform alias must be classified as protected and rejected
    // as a HostManagedRoot (both directly and for nested descendants).
    let protected_categories: &[(&str, &[&str])] = &[
        (
            "posix-etc-sensitive-and-private-aliases",
            &[
                "/etc/ssh",
                "/etc/ssh/sshd_config",
                "/private/etc/ssh",
                "/private/etc/ssh/sshd_config",
                "/etc/cron.d",
                "/etc/cron.d/munio",
                "/etc/cron.daily",
                "/etc/crontab",
                "/private/etc/cron.d",
                "/etc/systemd",
                "/etc/systemd/system",
                "/private/etc/systemd",
                "/etc/init.d",
                "/etc/init.d/sshd",
                "/etc/rc.local",
                "/etc/rc3.d",
                "/etc/ld.so.conf",
                "/etc/ld.so.conf.d",
                "/etc/ld.so.preload",
                "/private/etc/ld.so.conf.d",
                "/etc/passwd",
                "/etc/group",
                "/etc/security",
                "/etc/polkit-1",
                "/etc/ssl",
                "/etc/pki",
                "/etc/ca-certificates",
                "/etc/profile.d",
                "/etc/modprobe.d",
                "/etc/sysctl.d",
                "/etc/udev",
                "/etc/dbus-1",
                "/etc/audit",
                "/etc/selinux",
                "/etc/apparmor.d",
                "/etc/apt",
                "/etc/dnf",
                "/etc/yum.repos.d",
            ],
        ),
        (
            "posix-root-and-credential-segments",
            &[
                "/root",
                "/root/.ssh",
                "/root/config",
                "/home/alice/.ssh",
                "/home/alice/.gnupg",
                "/Users/bob/.ssh",
                "/opt/app/.gnupg",
                "/var/root",
                "/private/var/root",
                "/var/db",
                "/private/var/db",
                "/private/var/db/dslocal",
            ],
        ),
        (
            "posix-usr-and-local-executables-libs",
            &[
                "/usr/include",
                "/usr/local/bin",
                "/usr/local/bin/helper",
                "/usr/local/sbin",
                "/usr/local/lib",
                "/usr/local/lib64",
                "/usr/local/libexec",
                "/usr/local/include",
                "/libx32",
            ],
        ),
        (
            "posix-var-spool-lib-and-run-subsystems",
            &[
                "/var/spool/cron",
                "/var/spool/cron/crontabs",
                "/var/spool/at",
                "/var/spool/anacron",
                "/var/spool/cups",
                "/private/var/spool/cron",
                "/var/lib/dpkg",
                "/var/lib/rpm",
                "/var/lib/systemd",
                "/var/lib/sudo",
                "/private/var/lib/systemd",
                "/run/systemd",
                "/run/dbus",
                "/var/run/systemd",
                "/private/var/run/dbus",
            ],
        ),
        (
            "macos-applications-and-library-subtrees",
            &[
                "/Applications",
                "/Applications/Utilities",
                "/Library/LaunchDaemons",
                "/Library/LaunchDaemons/com.example.plist",
                "/Library/LaunchAgents",
                "/Library/StartupItems",
                "/Library/PrivilegedHelperTools",
                "/Library/Extensions",
                "/Library/SystemExtensions",
                "/Library/Security",
                "/Library/Keychains",
                "/Library/DirectoryServices",
                "/Library/Preferences",
                "/Library/Application Support/com.apple.TCC",
            ],
        ),
        (
            "windows-executables-programdata-and-users",
            &[
                r"C:\Program Files",
                r"C:\Program Files\OpenSSH",
                r"C:\Program Files\Munio",
                r"C:\Program Files (x86)",
                r"C:\Program Files (x86)\Common Files",
                r"C:\Documents and Settings",
                r"C:\Documents and Settings\Administrator",
                r"C:\EFI",
                r"C:\MSOCache",
                r"C:\Config.Msi",
                r"C:\ProgramData\Microsoft",
                r"C:\ProgramData\Microsoft\Windows Defender",
                r"C:\ProgramData\ssh",
                r"C:\ProgramData\Package Cache",
                r"C:\Users\Administrator",
                r"C:\Users\Default",
                r"C:\Users\Default User",
                r"C:\Users\All Users",
                r"C:\Users\Public",
                r"C:\Users\alice\.ssh",
                r"C:\Users\alice\.gnupg",
                r"C:\Users\alice\AppData",
                r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            ],
        ),
    ];

    for (category, paths) in protected_categories {
        for path in *paths {
            assert!(
                HostFilePath::parse(path)?.is_protected_system_path(),
                "category {category}: {path:?} must be classified as protected"
            );
            assert!(
                matches!(
                    HostManagedRoot::parse(path),
                    Err(HostError::InvalidServerConfig(_))
                ),
                "category {category}: {path:?} must be rejected as HostManagedRoot"
            );
        }
    }

    // Platform alias broad roots must also be rejected without blocking scoped app roots under them.
    for broad_alias in [
        "/private/var/lib",
        "/private/var/log",
        "/private/var/tmp",
        "/private/var/run",
        "/private/var/cache",
        "/private/var/spool",
        "/usr/local/etc",
        "/usr/local/var",
        "/usr/local/share",
        "/Library/Application Support",
    ] {
        assert!(
            matches!(
                HostManagedRoot::parse(broad_alias),
                Err(HostError::InvalidServerConfig(_))
            ),
            "broad alias root {broad_alias:?} must be rejected"
        );
    }

    // Properly scoped application-owned roots remain accepted across Linux, macOS, and Windows.
    for allowed_root in [
        "/etc/munio",
        "/private/etc/munio",
        "/var/lib/munio",
        "/private/var/lib/munio",
        "/var/log/munio",
        "/private/var/log/munio",
        "/usr/local/munio",
        "/usr/local/etc/munio",
        "/Library/Application Support/Munio",
        r"C:\ProgramData\Munio",
        r"D:\Munio",
        r"C:\Users\alice\Documents\Munio",
    ] {
        assert!(
            HostManagedRoot::parse(allowed_root).is_ok(),
            "scoped application root {allowed_root:?} should be accepted"
        );
    }

    Ok(())
}

#[test]
fn server_runtime_cancellation_prevents_dispatch_and_propagates_to_in_flight_backend() -> TestResult
{
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-runtime-cancel", suite);
    let peer = PeerIdentity::Unix {
        uid: 3500,
        gid: 3500,
    };
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 2,
        request_deadline_micros: 1_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let spec = TestWorkItemSpec::observe_default()?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev = WorkItemStepReverifier::new(&verifier, &wall_clock);

    // Part 1: External caller cancels BEFORE backend dispatch -> backend is never invoked,
    // correlated StepRefused is recorded, and a correlated Failed response is returned.
    let pre_req = make_signed_request(
        "req-pre-cancel",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut pre_conn = MockServerConnection::new(peer.clone(), encode_frame(&pre_req.to_json()?)?);
    let mut pre_replay = HostIpcReplayGuard::new();
    let mut pre_backend = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x11; 64]),
        None,
    );
    let mut pre_audit = InMemoryHostAuditSink::new();
    let pre_cancel = AtomicBool::new(true);
    let pre_outcome = server.handle_connection_with_cancel(
        &mut pre_conn,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut pre_replay,
        &rev,
        &mut pre_backend,
        &CryptoEvidenceHasher,
        &mut pre_audit,
        &pre_cancel,
    )?;
    assert_eq!(pre_backend.calls, 0);
    assert!(pre_conn.closed);
    assert!(matches!(
        pre_outcome,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            ref request_id,
            outcome: HostStepOutcome::Refused,
            detail_code: Some(ref code),
            ..
        }) if request_id == "req-pre-cancel" && code == DETAIL_CODE_DISPATCH_CANCELLED
    ));
    assert!(matches!(
        pre_audit.events(),
        [HostAuditEvent::StepRefused {
            request_id,
            detail_code,
            ..
        }] if request_id == "req-pre-cancel"
            && *detail_code == DETAIL_CODE_DISPATCH_CANCELLED
    ));

    // Part 2: External caller thread cancels an in-flight backend execution via the shared
    // runtime AtomicBool; the backend observes cancellation originating outside itself.
    struct ExternallyCancelledBackend {
        entered_tx: mpsc::Sender<()>,
        proceed_rx: mpsc::Receiver<()>,
        calls: usize,
        observed_cancelled: bool,
    }

    impl HostStepBackend for ExternallyCancelledBackend {
        fn execute_step(
            &mut self,
            _step: &VerifiedHostStep,
            ctx: &HostStepExecutionContext<'_>,
        ) -> Result<HostStepExecutionOutput, HostError> {
            self.calls += 1;
            let _ = self.entered_tx.send(());
            let _ = self.proceed_rx.recv();
            self.observed_cancelled = ctx.is_cancelled();
            ctx.check_deadline()?;
            Ok(HostStepExecutionOutput {
                outcome: HostStepOutcome::Applied,
                evidence_digest: Sha512Digest::from_bytes([0x22; 64]),
                detail_code: None,
            })
        }
    }

    let in_flight_req = make_signed_request(
        "req-inflight-cancel",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let (entered_tx, entered_rx) = mpsc::channel();
    let (proceed_tx, proceed_rx) = mpsc::channel();
    let shared_cancel = Arc::new(AtomicBool::new(false));
    let caller_cancel = Arc::clone(&shared_cancel);

    let cancel_thread = std::thread::spawn(move || {
        let _ = entered_rx.recv();
        caller_cancel.store(true, Ordering::Release);
        let _ = proceed_tx.send(());
    });

    let mut conn = MockServerConnection::new(peer, encode_frame(&in_flight_req.to_json()?)?);
    let mut replay = HostIpcReplayGuard::new();
    let mut backend = ExternallyCancelledBackend {
        entered_tx,
        proceed_rx,
        calls: 0,
        observed_cancelled: false,
    };
    let mut audit = InMemoryHostAuditSink::new();
    let outcome = server.handle_connection_with_cancel(
        &mut conn,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend,
        &CryptoEvidenceHasher,
        &mut audit,
        &shared_cancel,
    )?;
    if cancel_thread.join().is_err() {
        return Err("external cancellation driver thread panicked".into());
    }

    assert_eq!(backend.calls, 1);
    assert!(backend.observed_cancelled);
    assert!(conn.closed);
    assert!(matches!(
        outcome,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            ref request_id,
            outcome: HostStepOutcome::Failed,
            detail_code: Some(ref code),
            ..
        }) if request_id == "req-inflight-cancel" && code == DETAIL_CODE_BACKEND_EXECUTION_FAILED
    ));
    assert!(matches!(
        audit.events(),
        [
            HostAuditEvent::StepDispatchIntended {
                request_id: intent_req_id,
                ..
            },
            HostAuditEvent::StepRefused {
                request_id,
                detail_code,
                ..
            }
        ] if intent_req_id == "req-inflight-cancel"
            && request_id == "req-inflight-cancel"
            && *detail_code == DETAIL_CODE_BACKEND_EXECUTION_FAILED
    ));

    Ok(())
}

#[test]
fn server_dispatch_deadline_expiry_records_correlated_step_refused_before_delivery() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-dispatch-expiry", suite);
    let peer = PeerIdentity::Unix {
        uid: 3600,
        gid: 3600,
    };
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 1,
        request_deadline_micros: 100,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let spec = TestWorkItemSpec::observe_default()?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev = WorkItemStepReverifier::new(&verifier, &wall_clock);

    // Part 1: Monotonic request deadline expires AFTER independent re-verification and BEFORE
    // backend dispatch. Server MUST record correlated StepRefused strictly BEFORE
    // ResponseDeliveryFailed, MUST NOT invoke backend, and MUST NOT extend the expired deadline
    // to write a wire frame.
    let expired_req = make_signed_request(
        "req-dispatch-mono-expired",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    // Sample 0: deadline = 1_000 + 100 = 1_100
    // Samples 1..4: frame read (1_010)
    // Sample 5: mint mono sample (1_050)
    // Sample 6: pre-dispatch remaining_deadline (1_100 -> expired!)
    // Sample 7: write_correlated_response remaining_deadline (1_100 -> still expired, no write!)
    let expired_clock =
        SteppingMonoClock::new(vec![1_000, 1_010, 1_010, 1_010, 1_010, 1_050, 1_100, 1_100]);
    let mut conn = MockServerConnection::new(peer.clone(), encode_frame(&expired_req.to_json()?)?);
    let mut replay = HostIpcReplayGuard::new();
    let mut backend = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x33; 64]),
        None,
    );
    let mut audit = InMemoryHostAuditSink::new();
    let err = server.handle_connection(
        &mut conn,
        &expired_clock,
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend,
        &CryptoEvidenceHasher,
        &mut audit,
    );
    assert!(matches!(err, Err(HostError::Transport(_))));
    assert_eq!(backend.calls, 0);
    assert!(conn.closed);
    assert!(
        conn.written_frames.is_empty(),
        "expired request deadline must not be extended to write a response frame"
    );
    assert_eq!(audit.events().len(), 2);
    assert!(matches!(
        &audit.events()[0],
        HostAuditEvent::StepRefused {
            request_id,
            tenant_id,
            action: TypedHostAction::InspectFacts,
            detail_code,
            ..
        } if request_id == "req-dispatch-mono-expired"
            && *tenant_id == spec.tenant_id
            && *detail_code == DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED
    ));
    assert!(matches!(
        &audit.events()[1],
        HostAuditEvent::ResponseDeliveryFailed {
            request_id,
            tenant_id,
            action: TypedHostAction::InspectFacts,
            ..
        } if request_id == "req-dispatch-mono-expired" && *tenant_id == spec.tenant_id
    ));

    // Part 2: Tightened wall-clock authorization/lease remainder expires before dispatch while
    // the enclosing monotonic request deadline still has remaining budget. Server MUST record
    // correlated StepRefused and deliver the correlated Refused response with SHA-512 evidence
    // digest within the remaining monotonic request deadline without invoking the backend.
    let clamped_server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 1,
        request_deadline_micros: 10_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let clamped_req = make_signed_request(
        "req-dispatch-wall-clamped",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        // With wall_clock = (BASE_NOW_UNIX, uncertainty=5), latest = BASE_NOW_UNIX + 5.
        // Setting expires_at = BASE_NOW_UNIX + 7 leaves raw remaining = 2s, conservative = 1s
        // (1_000_000 us) from mint mono sample 1_050 -> exec_deadline = 1_001_050, while
        // request deadline is 10_001_000.
        BASE_NOW_UNIX + 7,
        suite,
        &ipc_signing,
    )?;
    // Sample 0: request deadline = 1_000 + 10_000_000 = 10_001_000
    // Samples 1..4: frame read (1_010)
    // Sample 5: mint mono sample (1_050 -> exec_deadline = 1_001_050)
    // Sample 6: pre-dispatch remaining_deadline(exec_deadline) -> 1_001_050 (expired!)
    // Sample 7: write_correlated_response remaining_deadline(request_deadline) -> 1_001_050 (budget remains!)
    let clamped_clock = SteppingMonoClock::new(vec![
        1_000, 1_010, 1_010, 1_010, 1_010, 1_050, 1_001_050, 1_001_050,
    ]);
    let mut conn2 = MockServerConnection::new(peer, encode_frame(&clamped_req.to_json()?)?);
    let mut replay2 = HostIpcReplayGuard::new();
    let mut backend2 = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x44; 64]),
        None,
    );
    let mut audit2 = InMemoryHostAuditSink::new();
    let outcome2 = clamped_server.handle_connection(
        &mut conn2,
        &clamped_clock,
        &auth_ctx,
        &mut replay2,
        &rev,
        &mut backend2,
        &CryptoEvidenceHasher,
        &mut audit2,
    )?;
    assert_eq!(backend2.calls, 0);
    assert!(conn2.closed);
    assert_eq!(conn2.written_frames.len(), 1);
    assert!(matches!(
        outcome2,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            ref request_id,
            outcome: HostStepOutcome::Refused,
            detail_code: Some(ref code),
            ..
        }) if request_id == "req-dispatch-wall-clamped"
            && code == DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED
    ));
    assert!(matches!(
        audit2.events(),
        [HostAuditEvent::StepRefused {
            request_id,
            detail_code,
            ..
        }] if request_id == "req-dispatch-wall-clamped"
            && *detail_code == DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED
    ));

    Ok(())
}

#[test]
fn protected_paths_cover_extended_etc_and_posix_user_persistence_while_allowing_app_dirs()
-> TestResult {
    // Extended /etc and /private/etc privilege-escalation, persistence, container, and
    // network/kernel configuration subtrees MUST be protected and rejected as managed roots.
    for protected_etc in [
        "/etc/sudo.conf",
        "/etc/doas.conf",
        "/etc/doas.d/admin.conf",
        "/etc/logrotate.d/rsyslog",
        "/etc/logrotate.conf",
        "/etc/update-motd.d/00-header",
        "/etc/NetworkManager/dispatcher.d/99-hook",
        "/etc/xdg/autostart/agent.desktop",
        "/etc/X11/Xsession.d/99-hook",
        "/etc/kernel/postinst.d/hook",
        "/etc/initramfs-tools/hooks/custom",
        "/etc/dracut.conf",
        "/etc/dracut.conf.d/custom.conf",
        "/etc/default/grub",
        "/etc/docker/daemon.json",
        "/etc/containers/registries.conf",
        "/etc/exports",
        "/etc/fail2ban/jail.local",
        "/private/etc/sudo.conf",
        "/private/etc/doas.conf",
        "/private/etc/doas.d/local.conf",
        "/private/etc/logrotate.d/app",
        "/private/etc/docker/daemon.json",
        "/private/etc/exports",
    ] {
        let parsed = HostFilePath::parse(protected_etc)?;
        assert!(
            parsed.is_protected_system_path(),
            "expected {protected_etc} to be classified as protected"
        );
        assert!(
            matches!(
                HostManagedRoot::parse(protected_etc),
                Err(HostError::InvalidServerConfig(_))
            ),
            "expected HostManagedRoot::parse({protected_etc}) to fail"
        );
    }

    // POSIX user-home shell startup, autostart, systemd/fish user config, and macOS user
    // Library persistence/keychain subtrees under /home/<user> and /Users/<user> MUST be
    // protected and rejected as managed roots and target paths.
    for protected_user_path in [
        "/home/alice/.profile",
        "/home/alice/.bash_profile",
        "/home/alice/.bash_login",
        "/home/alice/.bash_logout",
        "/home/alice/.bashrc",
        "/home/alice/.zshrc",
        "/home/alice/.zprofile",
        "/home/alice/.zshenv",
        "/home/alice/.zlogin",
        "/home/alice/.zlogout",
        "/home/alice/.cshrc",
        "/home/alice/.tcshrc",
        "/home/alice/.kshrc",
        "/home/alice/.shinit",
        "/home/alice/.xinitrc",
        "/home/alice/.xprofile",
        "/home/alice/.xsession",
        "/home/alice/.xsessionrc",
        "/home/alice/.pam_environment",
        "/home/alice/.login",
        "/home/alice/.logout",
        "/home/alice/.config/autostart/evil.desktop",
        "/home/alice/.config/systemd/user/evil.service",
        "/home/alice/.config/environment.d/99-path.conf",
        "/home/alice/.config/fish/config.fish",
        "/home/alice/Library/LaunchAgents/com.example.agent.plist",
        "/Users/alice/.zshrc",
        "/Users/alice/.bash_profile",
        "/Users/alice/.config/autostart/evil.desktop",
        "/Users/alice/.config/fish/config.fish",
        "/Users/alice/Library/LaunchAgents/com.example.plist",
        "/Users/alice/Library/LaunchDaemons/com.example.plist",
        "/Users/alice/Library/Keychains/login.keychain-db",
        "/Users/alice/Library/StartupItems/MyItem",
    ] {
        let parsed = HostFilePath::parse(protected_user_path)?;
        assert!(
            parsed.is_protected_system_path(),
            "expected user persistence/credential path {protected_user_path} to be protected"
        );
        assert!(
            matches!(
                HostManagedRoot::parse(protected_user_path),
                Err(HostError::InvalidServerConfig(_))
            ),
            "expected HostManagedRoot::parse({protected_user_path}) to fail"
        );
    }

    // Two-segment user home paths and ordinary application-owned user subdirectories MUST remain
    // usable so least-privilege user app roots continue to work.
    for benign_user_path in [
        "/home/alice",
        "/Users/alice",
        "/home/alice/app-data",
        "/home/alice/.config/myapp",
        "/Users/alice/myapp",
        "/Users/alice/Library/Application Support/MyApp",
    ] {
        assert!(
            !HostFilePath::parse(benign_user_path)?.is_protected_system_path(),
            "expected ordinary user path {benign_user_path} not to be protected"
        );
        assert!(
            HostManagedRoot::parse(benign_user_path).is_ok(),
            "expected ordinary user app root {benign_user_path} to be admitted"
        );
    }

    // Even if an operator configures /home/alice or /Users/alice as a managed root, target-path
    // validation MUST still refuse protected shell rc / autostart / LaunchAgents descendants.
    let policy = FileTargetPolicy {
        managed_mutation_roots: vec![
            HostManagedRoot::parse("/home/alice")?,
            HostManagedRoot::parse("/Users/alice")?,
        ],
        managed_read_roots: vec![],
        world_writable_exception_roots: vec![],
        ..FileTargetPolicy::default()
    };
    policy.validate()?;
    let digest = sha512_of(b"user-app-payload")?;
    for denied_target in [
        "/home/alice/.bashrc",
        "/home/alice/.config/autostart/app.desktop",
        "/Users/alice/Library/LaunchAgents/com.example.plist",
        "/Users/alice/Library/Keychains/login.keychain-db",
    ] {
        let cmd = ManageFileCommand {
            path: HostFilePath::parse(denied_target)?,
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(digest),
            mode_octal: None,
            owner_id: None,
            group_id: None,
        };
        assert!(
            matches!(
                policy.validate_manage_file(&cmd),
                Err(HostError::InvalidCommandParams(_))
            ),
            "expected protected user target {denied_target} to be refused"
        );
    }
    let allowed_cmd = ManageFileCommand {
        path: HostFilePath::parse("/home/alice/.config/myapp/settings.toml")?,
        operation: FileOperation::EnsurePresent,
        content_sha512: Some(digest),
        mode_octal: None,
        owner_id: None,
        group_id: None,
    };
    policy.validate_manage_file(&allowed_cmd)?;

    Ok(())
}

#[test]
fn backend_local_cancel_does_not_mutate_shared_caller_cancel_flag() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-local-cancel", suite);
    let peer = PeerIdentity::Unix {
        uid: 3610,
        gid: 3610,
    };
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let spec = TestWorkItemSpec::observe_default()?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev = WorkItemStepReverifier::new(&verifier, &wall_clock);

    struct SelfCancellingBackend {
        calls: usize,
        saw_cancelled_after_local_cancel: bool,
    }

    impl HostStepBackend for SelfCancellingBackend {
        fn execute_step(
            &mut self,
            _step: &VerifiedHostStep,
            ctx: &HostStepExecutionContext<'_>,
        ) -> Result<HostStepExecutionOutput, HostError> {
            self.calls += 1;
            assert!(!ctx.is_cancelled());
            ctx.cancel();
            self.saw_cancelled_after_local_cancel = ctx.is_cancelled();
            ctx.check_deadline()?;
            Ok(HostStepExecutionOutput {
                outcome: HostStepOutcome::Applied,
                evidence_digest: Sha512Digest::from_bytes([0x55; 64]),
                detail_code: None,
            })
        }
    }

    let shared_shutdown = AtomicBool::new(false);

    // Connection 1: backend calls ctx.cancel(), observes local cancellation, and aborts cleanly,
    // without mutating shared_shutdown.
    let req1 = make_signed_request(
        "req-local-cancel-1",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn1 = MockServerConnection::new(peer.clone(), encode_frame(&req1.to_json()?)?);
    let mut replay = HostIpcReplayGuard::new();
    let mut self_cancel_backend = SelfCancellingBackend {
        calls: 0,
        saw_cancelled_after_local_cancel: false,
    };
    let mut audit1 = InMemoryHostAuditSink::new();
    let outcome1 = server.handle_connection_with_cancel(
        &mut conn1,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay,
        &rev,
        &mut self_cancel_backend,
        &CryptoEvidenceHasher,
        &mut audit1,
        &shared_shutdown,
    )?;
    assert_eq!(self_cancel_backend.calls, 1);
    assert!(self_cancel_backend.saw_cancelled_after_local_cancel);
    assert!(
        !shared_shutdown.load(Ordering::Acquire),
        "backend ctx.cancel() MUST NOT mutate caller's shared shutdown AtomicBool"
    );
    assert!(matches!(
        outcome1,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            ref request_id,
            outcome: HostStepOutcome::Failed,
            detail_code: Some(ref code),
            ..
        }) if request_id == "req-local-cancel-1" && code == DETAIL_CODE_BACKEND_EXECUTION_FAILED
    ));

    // Connection 2: reusing the same shared_shutdown flag MUST execute normally.
    let req2 = make_signed_request(
        "req-local-cancel-2",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn2 = MockServerConnection::new(peer, encode_frame(&req2.to_json()?)?);
    let mut healthy_backend = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x66; 64]),
        None,
    );
    let mut audit2 = InMemoryHostAuditSink::new();
    let outcome2 = server.handle_connection_with_cancel(
        &mut conn2,
        &FixedMonoClock(2_000),
        &auth_ctx,
        &mut replay,
        &rev,
        &mut healthy_backend,
        &CryptoEvidenceHasher,
        &mut audit2,
        &shared_shutdown,
    )?;
    assert_eq!(healthy_backend.calls, 1);
    assert!(matches!(
        outcome2,
        HostConnectionOutcome::Executed(HostStepResponse {
            ref request_id,
            outcome: HostStepOutcome::Applied,
            ..
        }) if request_id == "req-local-cancel-2"
    ));

    Ok(())
}

#[test]
fn policy_digest_hasher_failure_reports_failed_evidence_hash_failed_distinct_from_param_refusal()
-> TestResult {
    assert!(munio_contracts::ids::is_canonical_identifier(
        DETAIL_CODE_EVIDENCE_HASH_FAILED
    ));

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-hasher-fail", suite);
    let peer = PeerIdentity::Unix {
        uid: 3620,
        gid: 3620,
    };
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default().with_policy_setting(PolicySettingPolicy::new(
            vec![PolicySettingPrefix::parse(
                PolicyBackendKind::Sysctl,
                "net.ipv4",
            )?],
        )),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;

    let desired_val = JsonValue::Int(1);
    let canonical_val = desired_val.to_canonical_string()?;
    let val_digest = try_sha512_domain(
        DOMAIN_HOST_POLICY_VALUE_SHA512_TAG,
        canonical_val.as_bytes(),
    )?;
    let policy_params = params_from(&[
        ("backend_kind", JsonValue::String(String::from("sysctl"))),
        (
            "setting_key",
            JsonValue::String(String::from("net.ipv4.ip_forward")),
        ),
        ("operation", JsonValue::String(String::from("set"))),
        ("desired_value", desired_val),
        ("value_digest", JsonValue::String(val_digest.to_hex())),
    ]);

    let mut base_spec = TestWorkItemSpec::observe_default()?;
    base_spec.action_kind = ActionKind::Converge;
    let spec =
        base_spec.with_step_commitment(TypedHostAction::ApplyPolicySetting, &policy_params)?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev = WorkItemStepReverifier::new(&verifier, &wall_clock);

    // Case 1: Transient hasher failure (fails once during verify_command_digests, succeeds for
    // synthesized response hashing) -> peer receives Failed + DETAIL_CODE_EVIDENCE_HASH_FAILED.
    struct FailFirstHasher {
        calls: Cell<usize>,
    }

    impl HostEvidenceHasher for FailFirstHasher {
        fn sha512_domain(
            &self,
            domain: DomainTag<'_>,
            canonical_bytes: &[u8],
        ) -> Result<Sha512Digest, HostError> {
            let n = self.calls.get();
            self.calls.set(n + 1);
            if n == 0 {
                return Err(HostError::Transport(
                    "transient policy value hasher failure",
                ));
            }
            CryptoEvidenceHasher.sha512_domain(domain, canonical_bytes)
        }
    }

    let req1 = make_signed_request(
        "req-hash-transient",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::ApplyPolicySetting,
        policy_params.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn1 = MockServerConnection::new(peer.clone(), encode_frame(&req1.to_json()?)?);
    let mut replay1 = HostIpcReplayGuard::new();
    let mut backend1 = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x77; 64]),
        None,
    );
    let mut audit1 = InMemoryHostAuditSink::new();
    let transient_hasher = FailFirstHasher {
        calls: Cell::new(0),
    };
    let outcome1 = server.handle_connection(
        &mut conn1,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay1,
        &rev,
        &mut backend1,
        &transient_hasher,
        &mut audit1,
    )?;
    assert_eq!(backend1.calls, 0);
    assert_eq!(transient_hasher.calls.get(), 2);
    assert!(conn1.closed);
    assert_eq!(conn1.written_frames.len(), 1);
    assert!(matches!(
        outcome1,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            ref request_id,
            outcome: HostStepOutcome::Failed,
            detail_code: Some(ref code),
            ..
        }) if request_id == "req-hash-transient" && code == DETAIL_CODE_EVIDENCE_HASH_FAILED
    ));
    assert!(matches!(
        audit1.events(),
        [HostAuditEvent::StepRefused {
            request_id,
            detail_code,
            ..
        }] if request_id == "req-hash-transient"
            && *detail_code == DETAIL_CODE_EVIDENCE_HASH_FAILED
    ));

    // Case 2: Persistent hasher failure (fails during both verify_command_digests and synthesized
    // response hashing) -> returns Err(HostError::Transport), records StepRefused with
    // DETAIL_CODE_EVIDENCE_HASH_FAILED followed by ResponseDeliveryFailed, writes no frame.
    let req2 = make_signed_request(
        "req-hash-persistent",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::ApplyPolicySetting,
        policy_params,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn2 = MockServerConnection::new(peer, encode_frame(&req2.to_json()?)?);
    let mut replay2 = HostIpcReplayGuard::new();
    let mut backend2 = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x88; 64]),
        None,
    );
    let mut audit2 = InMemoryHostAuditSink::new();
    let err2 = server.handle_connection(
        &mut conn2,
        &FixedMonoClock(2_000),
        &auth_ctx,
        &mut replay2,
        &rev,
        &mut backend2,
        &FailingEvidenceHasher,
        &mut audit2,
    );
    assert!(matches!(err2, Err(HostError::Transport(_))));
    assert_eq!(backend2.calls, 0);
    assert!(conn2.closed);
    assert!(conn2.written_frames.is_empty());
    assert_eq!(audit2.events().len(), 2);
    assert!(matches!(
        &audit2.events()[0],
        HostAuditEvent::StepRefused {
            request_id,
            detail_code,
            ..
        } if request_id == "req-hash-persistent"
            && *detail_code == DETAIL_CODE_EVIDENCE_HASH_FAILED
    ));
    assert!(matches!(
        &audit2.events()[1],
        HostAuditEvent::ResponseDeliveryFailed {
            request_id,
            ..
        } if request_id == "req-hash-persistent"
    ));

    Ok(())
}

#[test]
fn policy_setting_policy_allowlist_and_protected_key_enforcement()
-> Result<(), Box<dyn std::error::Error>> {
    // 0. Backend-scoped case-sensitivity matrix for policy setting identities.
    assert!(PolicyBackendKind::Registry.uses_case_insensitive_identity());
    for byte_exact_backend in [
        PolicyBackendKind::Sysctl,
        PolicyBackendKind::Defaults,
        PolicyBackendKind::Pam,
        PolicyBackendKind::SystemdUnit,
        PolicyBackendKind::FirewallRule,
        PolicyBackendKind::AuditRule,
    ] {
        assert!(!byte_exact_backend.uses_case_insensitive_identity());
    }

    // 1. Valid prefixes across all 7 PolicyBackendKind variants, getters, Display, and matches_key.
    let valid_prefixes = [
        (
            PolicyBackendKind::Sysctl,
            "net.ipv4",
            "sysctl:net.ipv4",
            "net.ipv4.ip_forward",
            "net.ipv40.ip_forward",
        ),
        (
            PolicyBackendKind::Registry,
            r"HKLM\SOFTWARE\Munio",
            r"registry:HKLM\SOFTWARE\Munio",
            r"HKEY_LOCAL_MACHINE\software\munio\Agent",
            r"HKLM\SOFTWARE\MunioExtra\Agent",
        ),
        (
            PolicyBackendKind::Registry,
            r"HKCU\Software\Munio",
            r"registry:HKCU\Software\Munio",
            r"HKEY_CURRENT_USER\Software\Munio\Prefs",
            r"HKLM\Software\Munio\Prefs",
        ),
        (
            PolicyBackendKind::Registry,
            r"HKU\S-1-5-18\Software\Munio",
            r"registry:HKU\S-1-5-18\Software\Munio",
            r"HKEY_USERS\S-1-5-18\Software\Munio\Opt",
            r"HKCU\S-1-5-18\Software\Munio\Opt",
        ),
        (
            PolicyBackendKind::Registry,
            r"HKCC\Software\Munio",
            r"registry:HKCC\Software\Munio",
            r"HKEY_CURRENT_CONFIG\Software\Munio\Opt",
            r"HKCU\Software\Munio\Opt",
        ),
        (
            PolicyBackendKind::Defaults,
            "com.example.app",
            "defaults:com.example.app",
            "com.example.app:Theme",
            "COM.EXAMPLE.APP:Theme",
        ),
        (
            PolicyBackendKind::Defaults,
            "com.example.app:ui",
            "defaults:com.example.app:ui",
            "com.example.app:ui.dark",
            "com.example.app:ui2",
        ),
        (
            PolicyBackendKind::Pam,
            "munio-app",
            "pam:munio-app",
            "munio-app:retries",
            "munio-app2:retries",
        ),
        (
            PolicyBackendKind::Pam,
            "munio-app:faillock",
            "pam:munio-app:faillock",
            "munio-app:faillock.deny",
            "munio-app:faillock2",
        ),
        (
            PolicyBackendKind::SystemdUnit,
            "nginx.service",
            "systemd-unit:nginx.service",
            "nginx.service:TimeoutStartSec",
            "nginx.service2:TimeoutStartSec",
        ),
        (
            PolicyBackendKind::SystemdUnit,
            "nginx.service:LimitNOFILE",
            "systemd-unit:nginx.service:LimitNOFILE",
            "nginx.service:LimitNOFILE",
            "nginx.service:LimitNOFILE2",
        ),
        (
            PolicyBackendKind::FirewallRule,
            "munio.ingress",
            "firewall-rule:munio.ingress",
            "munio.ingress:https",
            "munio.ingress2:https",
        ),
        (
            PolicyBackendKind::FirewallRule,
            "munio.ingress:https",
            "firewall-rule:munio.ingress:https",
            "munio.ingress:https.v4",
            "munio.ingress:https2",
        ),
        (
            PolicyBackendKind::AuditRule,
            "munio.audit",
            "audit-rule:munio.audit",
            "munio.audit:execve",
            "munio.audit2:execve",
        ),
        (
            PolicyBackendKind::AuditRule,
            "munio.audit:execve",
            "audit-rule:munio.audit:execve",
            "munio.audit:execve.root",
            "munio.audit:execve2",
        ),
    ];
    for (kind, raw, display, matching_key, non_matching_key) in valid_prefixes {
        let prefix = PolicySettingPrefix::parse(kind, raw)?;
        assert_eq!(prefix.backend_kind(), kind);
        assert_eq!(prefix.as_str(), raw);
        assert_eq!(prefix.to_string(), display);
        assert!(prefix.matches_key(kind, raw));
        assert!(prefix.matches_key(kind, matching_key));
        assert!(!prefix.matches_key(kind, non_matching_key));
        let other_kind = if kind == PolicyBackendKind::Sysctl {
            PolicyBackendKind::AuditRule
        } else {
            PolicyBackendKind::Sysctl
        };
        assert!(!prefix.matches_key(other_kind, matching_key));
    }
    let reg_prefix =
        PolicySettingPrefix::parse(PolicyBackendKind::Registry, r"HKLM\SOFTWARE\Munio")?;
    assert!(!reg_prefix.matches_key(PolicyBackendKind::Registry, "HKLM"));
    assert!(!reg_prefix.matches_key(PolicyBackendKind::Registry, r"UNKNOWN\SOFTWARE\Munio"));

    // 2. PolicySettingPrefix::parse rejects bad grammar, overly broad namespaces, and protected targets.
    let bad_prefixes = [
        (PolicyBackendKind::Sysctl, ""),
        (PolicyBackendKind::Sysctl, "single"),
        (PolicyBackendKind::Registry, "HKLM"),
        (PolicyBackendKind::Registry, r"HKLM\SOFTWARE\Microsoft"),
        (
            PolicyBackendKind::Registry,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies",
        ),
        (PolicyBackendKind::Registry, r"HKLM\SOFTWARE\WOW6432Node"),
        (
            PolicyBackendKind::Registry,
            r"HKLM\SYSTEM\CurrentControlSet",
        ),
        (PolicyBackendKind::Registry, r"HKCR\Software\Munio"),
        (
            PolicyBackendKind::Registry,
            r"HKEY_CLASSES_ROOT\Software\Munio",
        ),
        (PolicyBackendKind::Registry, r"HKLM\SAM\Domains"),
        (PolicyBackendKind::Registry, r"HKLM\SOFTWARE\Munio\Run"),
        (PolicyBackendKind::Sysctl, "kernel.core_pattern"),
        (PolicyBackendKind::Sysctl, "KERNEL.YAMA.ptrace_scope"),
        (PolicyBackendKind::Defaults, "single"),
        (PolicyBackendKind::Defaults, "com.apple.loginwindow"),
        (PolicyBackendKind::Defaults, "com.apple.security.firewall"),
        (PolicyBackendKind::Defaults, "com.example.app:LoginHook"),
        (PolicyBackendKind::Pam, "sshd"),
        (PolicyBackendKind::Pam, "sudo"),
        (PolicyBackendKind::Pam, "munio-app:pam_exec"),
        (PolicyBackendKind::SystemdUnit, "systemd-journald.service"),
        (PolicyBackendKind::SystemdUnit, "sshd.service"),
        (PolicyBackendKind::SystemdUnit, "sshd@0.service"),
        (PolicyBackendKind::SystemdUnit, "nginx.service:ExecStart"),
        (PolicyBackendKind::FirewallRule, "disable"),
        (PolicyBackendKind::FirewallRule, "munio:flush-all"),
        (PolicyBackendKind::AuditRule, "immutable-off"),
        (PolicyBackendKind::AuditRule, "munio:delete-all"),
    ];
    for (kind, raw) in bad_prefixes {
        assert!(
            matches!(
                PolicySettingPrefix::parse(kind, raw),
                Err(HostError::InvalidServerConfig(_))
            ),
            "expected InvalidServerConfig for ({kind:?}, {raw})"
        );
    }

    // 3. Direct is_protected_policy_setting_key coverage (protected, malformed fail-closed, safe).
    let protected_keys = [
        (PolicyBackendKind::Sysctl, "kernel.core_pattern"),
        (PolicyBackendKind::Sysctl, "kernel.usermodehelper.bset"),
        (PolicyBackendKind::Sysctl, "fs.suid_dumpable"),
        (PolicyBackendKind::Registry, "HKLM"),
        (PolicyBackendKind::Registry, r"HKCR\CLSID\Test"),
        (PolicyBackendKind::Registry, r"HKLM\SECURITY\Policy"),
        (
            PolicyBackendKind::Registry,
            r"HKLM\SOFTWARE\Munio\ImageFileExecutionOptions\app.exe",
        ),
        (PolicyBackendKind::Defaults, "no-colon-domain"),
        (PolicyBackendKind::Defaults, "com.apple.alf:globalstate"),
        (
            PolicyBackendKind::Defaults,
            "com.example.app:DisableGatekeeper",
        ),
        (PolicyBackendKind::Pam, "no-colon-service"),
        (PolicyBackendKind::Pam, "common-auth:retries"),
        (PolicyBackendKind::Pam, "munio-app:nullok.extra"),
        (PolicyBackendKind::SystemdUnit, "no-colon-unit"),
        (PolicyBackendKind::SystemdUnit, "systemd-logind.service:Max"),
        (PolicyBackendKind::SystemdUnit, "muniod.service:Restart"),
        (
            PolicyBackendKind::SystemdUnit,
            "nginx.service:EnvironmentFile",
        ),
        (PolicyBackendKind::FirewallRule, "allow-all"),
        (PolicyBackendKind::FirewallRule, "bypass:https"),
        (PolicyBackendKind::FirewallRule, "munio:default-accept.v4"),
        (PolicyBackendKind::AuditRule, "never-audit"),
        (PolicyBackendKind::AuditRule, "reset:execve"),
        (PolicyBackendKind::AuditRule, "munio:flush.all"),
    ];
    for (kind, key) in protected_keys {
        assert!(
            is_protected_policy_setting_key(kind, key),
            "expected protected key for ({kind:?}, {key})"
        );
    }
    let safe_keys = [
        (PolicyBackendKind::Sysctl, "net.ipv4.tcp_syncookies"),
        (PolicyBackendKind::Registry, r"HKLM\SOFTWARE\Munio\Agent"),
        (PolicyBackendKind::Defaults, "com.example.app:Theme"),
        (PolicyBackendKind::Pam, "munio-app:faillock.deny"),
        (
            PolicyBackendKind::SystemdUnit,
            "nginx.service:TimeoutStartSec",
        ),
        (PolicyBackendKind::FirewallRule, "munio:https"),
        (PolicyBackendKind::AuditRule, "munio:execve"),
    ];
    for (kind, key) in safe_keys {
        assert!(
            !is_protected_policy_setting_key(kind, key),
            "expected safe key for ({kind:?}, {key})"
        );
    }

    // 4. PolicySettingPolicy::validate bounds, case/hive-alias dedup, and server config rejection.
    let mut exact_max = Vec::new();
    for idx in 0..MAX_POLICY_SETTING_POLICY_PREFIXES {
        exact_max.push(PolicySettingPrefix::parse(
            PolicyBackendKind::Sysctl,
            &format!("net.ipv4.k{idx}"),
        )?);
    }
    PolicySettingPolicy::new(exact_max.clone())
        .with_allowed_read_prefixes(exact_max.clone())
        .validate()?;

    let mut over_max = exact_max;
    over_max.push(PolicySettingPrefix::parse(
        PolicyBackendKind::Sysctl,
        "net.ipv4.overflow",
    )?);
    assert!(matches!(
        PolicySettingPolicy::new(over_max.clone()).validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        PolicySettingPolicy::default()
            .with_allowed_read_prefixes(over_max)
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    for (short_hive, long_hive) in [
        (r"HKLM\SOFTWARE\Munio", r"HKEY_LOCAL_MACHINE\software\munio"),
        (r"HKCU\SOFTWARE\Munio", r"HKEY_CURRENT_USER\software\munio"),
        (
            r"HKU\S-1-5-18\Software\Munio",
            r"HKEY_USERS\s-1-5-18\software\munio",
        ),
        (
            r"HKCC\System\CurrentControlSet\Munio",
            r"HKEY_CURRENT_CONFIG\system\currentcontrolset\munio",
        ),
    ] {
        let dup_reg_a = PolicySettingPrefix::parse(PolicyBackendKind::Registry, short_hive)?;
        let dup_reg_b = PolicySettingPrefix::parse(PolicyBackendKind::Registry, long_hive)?;
        assert!(matches!(
            PolicySettingPolicy::new(vec![dup_reg_a.clone(), dup_reg_b.clone()]).validate(),
            Err(HostError::InvalidServerConfig(_))
        ));
        assert!(matches!(
            PolicySettingPolicy::default()
                .with_allowed_read_prefixes(vec![dup_reg_a, dup_reg_b])
                .validate(),
            Err(HostError::InvalidServerConfig(_))
        ));
    }

    // POSIX backends (e.g. Sysctl) use byte-exact prefix matching and deduplication, so
    // case-distinct prefixes are distinct while exact duplicates fail validation and startup.
    let sysctl_lower = PolicySettingPrefix::parse(PolicyBackendKind::Sysctl, "net.ipv4")?;
    let sysctl_upper = PolicySettingPrefix::parse(PolicyBackendKind::Sysctl, "NET.IPV4")?;
    PolicySettingPolicy::new(vec![sysctl_lower.clone(), sysctl_upper]).validate()?;
    let invalid_policy = PolicySettingPolicy::new(vec![sysctl_lower.clone(), sysctl_lower]);
    let bad_server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([PeerIdentity::Unix {
                uid: 1000,
                gid: 1000,
            }]),
        )?,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default().with_policy_setting(invalid_policy),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    });
    assert!(matches!(bad_server, Err(HostError::InvalidServerConfig(_))));

    // Backend-scoped case sensitivity: Sysctl and SystemdUnit are byte-exact on both mutation and
    // postcondition-read paths, whereas Windows Registry remains ASCII case- and hive-alias-insensitive.
    let case_policy =
        HostCommandPolicy::default().with_policy_setting(PolicySettingPolicy::new(vec![
            PolicySettingPrefix::parse(PolicyBackendKind::Sysctl, "net.ipv4")?,
            PolicySettingPrefix::parse(PolicyBackendKind::SystemdUnit, "myapp.service")?,
            PolicySettingPrefix::parse(PolicyBackendKind::Registry, r"HKLM\SOFTWARE\Munio")?,
        ]));
    let case_val = JsonValue::Int(1);
    let case_digest = try_sha512_domain(
        DOMAIN_HOST_POLICY_VALUE_SHA512_TAG,
        case_val.to_canonical_string()?.as_bytes(),
    )?;
    for (backend_str, exact_key, wrong_case_key, exact_subject, wrong_case_subject) in [
        (
            "sysctl",
            "net.ipv4.ip_forward",
            "NET.IPV4.ip_forward",
            "sysctl:net.ipv4.ip_forward",
            "sysctl:NET.IPV4.ip_forward",
        ),
        (
            "systemd-unit",
            "myapp.service:Restart",
            "MYAPP.SERVICE:Restart",
            "systemd-unit:myapp.service:Restart",
            "systemd-unit:MYAPP.SERVICE:Restart",
        ),
    ] {
        let ok_apply = params_from(&[
            ("backend_kind", JsonValue::String(String::from(backend_str))),
            ("operation", JsonValue::String(String::from("set"))),
            ("setting_key", JsonValue::String(String::from(exact_key))),
            ("desired_value", case_val.clone()),
            ("value_digest", JsonValue::String(case_digest.to_hex())),
        ]);
        let bad_apply = params_from(&[
            ("backend_kind", JsonValue::String(String::from(backend_str))),
            ("operation", JsonValue::String(String::from("set"))),
            (
                "setting_key",
                JsonValue::String(String::from(wrong_case_key)),
            ),
            ("desired_value", case_val.clone()),
            ("value_digest", JsonValue::String(case_digest.to_hex())),
        ]);
        let ok_read = params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("policy-setting")),
            ),
            ("subject_id", JsonValue::String(String::from(exact_subject))),
            ("expected_value", JsonValue::String(String::from("1"))),
        ]);
        let bad_read = params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("policy-setting")),
            ),
            (
                "subject_id",
                JsonValue::String(String::from(wrong_case_subject)),
            ),
            ("expected_value", JsonValue::String(String::from("1"))),
        ]);
        assert!(
            TypedHostCommand::parse(TypedHostAction::ApplyPolicySetting, &ok_apply, &case_policy)
                .is_ok()
        );
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::ApplyPolicySetting,
                &bad_apply,
                &case_policy
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
        assert!(
            TypedHostCommand::parse(TypedHostAction::VerifyPostcondition, &ok_read, &case_policy)
                .is_ok()
        );
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::VerifyPostcondition,
                &bad_read,
                &case_policy
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
    }
    let reg_alias_apply = params_from(&[
        ("backend_kind", JsonValue::String(String::from("registry"))),
        ("operation", JsonValue::String(String::from("set"))),
        (
            "setting_key",
            JsonValue::String(String::from(r"HKEY_LOCAL_MACHINE\software\munio\Setting")),
        ),
        ("desired_value", case_val),
        ("value_digest", JsonValue::String(case_digest.to_hex())),
    ]);
    let reg_alias_read = params_from(&[
        (
            "check_kind",
            JsonValue::String(String::from("policy-setting")),
        ),
        (
            "subject_id",
            JsonValue::String(String::from(
                r"registry:HKEY_LOCAL_MACHINE\software\munio\Setting",
            )),
        ),
        ("expected_value", JsonValue::String(String::from("1"))),
    ]);
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ApplyPolicySetting,
            &reg_alias_apply,
            &case_policy
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &reg_alias_read,
            &case_policy
        )
        .is_ok()
    );

    // 5. TypedHostCommand::parse enforces PolicySettingPolicy fail-closed for both ApplyPolicySetting
    //    and VerifyPostcondition(PolicySetting), plus read-only prefix isolation and protected-key
    //    precedence over allowed prefixes.
    let apply_val = JsonValue::Int(1);
    let apply_digest = try_sha512_domain(
        DOMAIN_HOST_POLICY_VALUE_SHA512_TAG,
        apply_val.to_canonical_string()?.as_bytes(),
    )?;
    let apply_sysctl = params_from(&[
        ("backend_kind", JsonValue::String(String::from("sysctl"))),
        ("operation", JsonValue::String(String::from("set"))),
        (
            "setting_key",
            JsonValue::String(String::from("net.ipv4.ip_forward")),
        ),
        ("desired_value", apply_val.clone()),
        ("value_digest", JsonValue::String(apply_digest.to_hex())),
    ]);
    let verify_sysctl = params_from(&[
        (
            "check_kind",
            JsonValue::String(String::from("policy-setting")),
        ),
        (
            "subject_id",
            JsonValue::String(String::from("sysctl:net.ipv4.ip_forward")),
        ),
        ("expected_value", JsonValue::String(String::from("1"))),
    ]);
    // Fail-closed under default empty policy.
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ApplyPolicySetting,
            &apply_sysctl,
            &HostCommandPolicy::default()
        ),
        Err(HostError::InvalidCommandParams(_))
    ));
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &verify_sysctl,
            &HostCommandPolicy::default()
        ),
        Err(HostError::InvalidCommandParams(_))
    ));

    // Read-only prefix allows VerifyPostcondition(PolicySetting) but refuses ApplyPolicySetting.
    let ro_policy = PolicySettingPolicy::default().with_allowed_read_prefixes(vec![
        PolicySettingPrefix::parse(PolicyBackendKind::Sysctl, "net.ipv4")?,
    ]);
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &verify_sysctl,
            &HostCommandPolicy::default().with_policy_setting(ro_policy.clone())
        )
        .is_ok()
    );
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ApplyPolicySetting,
            &apply_sysctl,
            &HostCommandPolicy::default().with_policy_setting(ro_policy.clone())
        ),
        Err(HostError::InvalidCommandParams(_))
    ));

    // Protected key under an otherwise allowed prefix is STILL refused for both mutate and read.
    let broad_allowed = PolicySettingPolicy::new(vec![
        PolicySettingPrefix::parse(PolicyBackendKind::Registry, r"HKLM\SOFTWARE\Munio")?,
        PolicySettingPrefix::parse(PolicyBackendKind::SystemdUnit, "nginx.service")?,
    ]);
    let protected_reg_apply = params_from(&[
        ("backend_kind", JsonValue::String(String::from("registry"))),
        ("operation", JsonValue::String(String::from("set"))),
        (
            "setting_key",
            JsonValue::String(String::from(r"HKLM\SOFTWARE\Munio\Run\Evil")),
        ),
        ("desired_value", apply_val.clone()),
        ("value_digest", JsonValue::String(apply_digest.to_hex())),
    ]);
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ApplyPolicySetting,
            &protected_reg_apply,
            &HostCommandPolicy::default().with_policy_setting(broad_allowed.clone())
        ),
        Err(HostError::InvalidCommandParams(_))
    ));
    let protected_unit_read = params_from(&[
        (
            "check_kind",
            JsonValue::String(String::from("policy-setting")),
        ),
        (
            "subject_id",
            JsonValue::String(String::from("systemd-unit:nginx.service:ExecStart")),
        ),
        ("expected_value", JsonValue::String(String::from("x"))),
    ]);
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &protected_unit_read,
            &HostCommandPolicy::default().with_policy_setting(broad_allowed.clone())
        ),
        Err(HostError::InvalidCommandParams(_))
    ));

    // 6. Server E2E refuses out-of-policy ApplyPolicySetting before backend execution.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-pol-refuse", suite);
    let peer = PeerIdentity::Unix {
        uid: 1000,
        gid: 1000,
    };
    let mut spec = TestWorkItemSpec::observe_default()?;
    spec.action_kind = ActionKind::Converge;
    spec = spec.with_step_commitment(TypedHostAction::ApplyPolicySetting, &apply_sysctl)?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let req = make_signed_request(
        "req-pol-refuse",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::ApplyPolicySetting,
        apply_sysctl,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev = WorkItemStepReverifier::new(&verifier, &wall_clock);
    let mut conn = MockServerConnection::new(peer, encode_frame(&req.to_json()?)?);
    let mut replay = HostIpcReplayGuard::new();
    let mut backend = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x99; 64]),
        None,
    );
    let mut audit = InMemoryHostAuditSink::new();
    let outcome = server.handle_connection(
        &mut conn,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend,
        &CryptoEvidenceHasher,
        &mut audit,
    )?;
    assert_eq!(backend.calls, 0);
    assert_eq!(conn.close_calls, 1);
    assert!(matches!(
        outcome,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            outcome: HostStepOutcome::Refused,
            detail_code: Some(ref code),
            ..
        }) if code == DETAIL_CODE_INVALID_COMMAND_PARAMS
    ));

    Ok(())
}

#[test]
fn host_audit_sink_pre_dispatch_ordering_and_fail_closed_propagation()
-> Result<(), Box<dyn std::error::Error>> {
    use std::cell::RefCell;
    use std::error::Error as _;
    use std::rc::Rc;

    // 1. HostError::AuditFailure metadata: exit code, wire sanitization, Display, Error::source.
    let audit_err = HostError::AuditFailure("disk full");
    assert_eq!(audit_err.exit_code(), MunioExitCode::GeneralError);
    assert_eq!(audit_err.sanitize_for_wire(), WIRE_ERROR_REQUEST_DENIED);
    assert!(audit_err.to_string().contains("disk full"));
    assert!(audit_err.source().is_none());

    // 2. Shared timeline proves StepDispatchIntended is recorded STRICTLY BEFORE backend.execute_step,
    //    carrying exact command_commitment, followed by StepExecuted.
    struct TimelineAuditSink {
        log: Rc<RefCell<Vec<&'static str>>>,
        events: Vec<HostAuditEvent>,
    }
    impl HostAuditSink for TimelineAuditSink {
        fn record(&mut self, event: HostAuditEvent) -> Result<(), HostError> {
            let tag = match &event {
                HostAuditEvent::StepDispatchIntended { .. } => "audit:dispatch-intended",
                HostAuditEvent::StepExecuted { .. } => "audit:executed",
                _ => "audit:other",
            };
            self.log.borrow_mut().push(tag);
            self.events.push(event);
            Ok(())
        }
    }
    struct TimelineBackend {
        log: Rc<RefCell<Vec<&'static str>>>,
    }
    impl HostStepBackend for TimelineBackend {
        fn execute_step(
            &mut self,
            _step: &VerifiedHostStep,
            _ctx: &HostStepExecutionContext<'_>,
        ) -> Result<HostStepExecutionOutput, HostError> {
            self.log.borrow_mut().push("backend:execute");
            Ok(HostStepExecutionOutput {
                outcome: HostStepOutcome::Applied,
                evidence_digest: Sha512Digest::from_bytes([0x55; 64]),
                detail_code: None,
            })
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-audit-order", suite);
    let peer = PeerIdentity::Unix {
        uid: 1000,
        gid: 1000,
    };
    let req_params = params_from(&[("scope", JsonValue::String(String::from("system-summary")))]);
    let spec = TestWorkItemSpec::observe_default()?
        .with_step_commitment(TypedHostAction::InspectFacts, &req_params)?;
    let expected_commitment =
        compute_host_step_commitment(TypedHostAction::InspectFacts, &req_params)?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier_ok = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev = WorkItemStepReverifier::new(&verifier_ok, &wall_clock);

    let make_obs_req = |req_id: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let r = make_signed_request(
            req_id,
            &spec.tenant_id,
            &spec.operation_id,
            &spec.step_id,
            &spec.target_id,
            "adapter-01",
            &spec.executor_id,
            &spec.lease_id,
            plan_digest,
            TypedHostAction::InspectFacts,
            req_params.clone(),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        Ok(encode_frame(&r.to_json()?)?)
    };

    let timeline = Rc::new(RefCell::new(Vec::new()));
    let mut tl_audit = TimelineAuditSink {
        log: Rc::clone(&timeline),
        events: Vec::new(),
    };
    let mut tl_backend = TimelineBackend {
        log: Rc::clone(&timeline),
    };
    let mut conn_ok = MockServerConnection::new(peer.clone(), make_obs_req("req-audit-order")?);
    let mut replay_ok = HostIpcReplayGuard::new();
    let outcome_ok = server.handle_connection(
        &mut conn_ok,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay_ok,
        &rev,
        &mut tl_backend,
        &CryptoEvidenceHasher,
        &mut tl_audit,
    )?;
    assert!(matches!(outcome_ok, HostConnectionOutcome::Executed(_)));
    assert_eq!(conn_ok.close_calls, 1);
    assert_eq!(
        timeline.borrow().as_slice(),
        &[
            "audit:dispatch-intended",
            "backend:execute",
            "audit:executed",
        ]
    );
    assert!(matches!(
        &tl_audit.events[0],
        HostAuditEvent::StepDispatchIntended {
            peer: ev_peer,
            request_id,
            tenant_id,
            action,
            command_commitment,
        } if ev_peer == &peer
            && request_id == "req-audit-order"
            && tenant_id == &spec.tenant_id
            && *action == TypedHostAction::InspectFacts
            && *command_commitment == expected_commitment
    ));

    // Helper selective failing audit sink.
    struct SelectiveFailingAuditSink {
        fail_on: fn(&HostAuditEvent) -> bool,
        seen: Vec<HostAuditEvent>,
    }
    impl HostAuditSink for SelectiveFailingAuditSink {
        fn record(&mut self, event: HostAuditEvent) -> Result<(), HostError> {
            let should_fail = (self.fail_on)(&event);
            self.seen.push(event);
            if should_fail {
                Err(HostError::AuditFailure("injected durable audit failure"))
            } else {
                Ok(())
            }
        }
    }

    // 3. Failing StepDispatchIntended: never calls backend, returns Err(AuditFailure),
    //    writes correlated Refused frame with DETAIL_CODE_AUDIT_RECORD_FAILED, closes once.
    let mut conn_fail_disp =
        MockServerConnection::new(peer.clone(), make_obs_req("req-audit-fail-disp")?);
    let mut replay_fail_disp = HostIpcReplayGuard::new();
    let mut backend_never = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x66; 64]),
        None,
    );
    let mut sink_fail_disp = SelectiveFailingAuditSink {
        fail_on: |e| matches!(e, HostAuditEvent::StepDispatchIntended { .. }),
        seen: Vec::new(),
    };
    let res_disp = server.handle_connection(
        &mut conn_fail_disp,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay_fail_disp,
        &rev,
        &mut backend_never,
        &CryptoEvidenceHasher,
        &mut sink_fail_disp,
    );
    assert!(matches!(res_disp, Err(HostError::AuditFailure(_))));
    assert_eq!(backend_never.calls, 0);
    assert_eq!(conn_fail_disp.close_calls, 1);
    assert_eq!(conn_fail_disp.written_frames.len(), 1);
    let frame_payload = &conn_fail_disp.written_frames[0][4..];
    let frame_str = std::str::from_utf8(frame_payload)?;
    assert!(frame_str.contains(DETAIL_CODE_AUDIT_RECORD_FAILED));
    assert!(frame_str.contains("req-audit-fail-disp"));

    // 3b. Failing StepDispatchIntended with FailingEvidenceHasher still preserves primary AuditFailure
    //     and closes connection exactly once.
    let mut conn_fail_disp_hash =
        MockServerConnection::new(peer.clone(), make_obs_req("req-audit-fail-disp-hash")?);
    let mut replay_fail_disp_hash = HostIpcReplayGuard::new();
    let mut backend_never2 = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x66; 64]),
        None,
    );
    let mut sink_fail_disp2 = SelectiveFailingAuditSink {
        fail_on: |e| matches!(e, HostAuditEvent::StepDispatchIntended { .. }),
        seen: Vec::new(),
    };
    let res_disp2 = server.handle_connection(
        &mut conn_fail_disp_hash,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay_fail_disp_hash,
        &rev,
        &mut backend_never2,
        &FailingEvidenceHasher,
        &mut sink_fail_disp2,
    );
    assert!(matches!(res_disp2, Err(HostError::AuditFailure(_))));
    assert_eq!(backend_never2.calls, 0);
    assert_eq!(conn_fail_disp_hash.close_calls, 1);
    assert!(conn_fail_disp_hash.written_frames.is_empty());

    // 4. Failing PeerRejected audit propagates Err(AuditFailure) with close_calls == 1.
    let mut conn_bad_peer = MockServerConnection::new(
        PeerIdentity::Unix {
            uid: 9999,
            gid: 9999,
        },
        Vec::new(),
    );
    let mut sink_peer = SelectiveFailingAuditSink {
        fail_on: |e| matches!(e, HostAuditEvent::PeerRejected { .. }),
        seen: Vec::new(),
    };
    let mut replay_unused = HostIpcReplayGuard::new();
    let res_peer = server.handle_connection(
        &mut conn_bad_peer,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay_unused,
        &rev,
        &mut backend_never,
        &CryptoEvidenceHasher,
        &mut sink_peer,
    );
    assert!(matches!(res_peer, Err(HostError::AuditFailure(_))));
    assert_eq!(conn_bad_peer.close_calls, 1);

    // 5. Failing RequestDenied audit (malformed frame) propagates Err(AuditFailure) with close_calls == 1.
    let mut conn_malformed = MockServerConnection::new(peer.clone(), vec![0, 0, 0, 2, b'{', b'!']);
    let mut sink_denied = SelectiveFailingAuditSink {
        fail_on: |e| matches!(e, HostAuditEvent::RequestDenied { .. }),
        seen: Vec::new(),
    };
    let res_denied = server.handle_connection(
        &mut conn_malformed,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay_unused,
        &rev,
        &mut backend_never,
        &CryptoEvidenceHasher,
        &mut sink_denied,
    );
    assert!(matches!(res_denied, Err(HostError::AuditFailure(_))));
    assert_eq!(conn_malformed.close_calls, 1);

    // 6. Failing StepRefused audit (reverification denied) propagates Err(AuditFailure) with close_calls == 1.
    let verifier_fail = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: true,
    };
    let rev_fail = WorkItemStepReverifier::new(&verifier_fail, &wall_clock);
    let mut conn_rev_fail =
        MockServerConnection::new(peer.clone(), make_obs_req("req-audit-fail-refused")?);
    let mut replay_ref = HostIpcReplayGuard::new();
    let mut sink_ref = SelectiveFailingAuditSink {
        fail_on: |e| matches!(e, HostAuditEvent::StepRefused { .. }),
        seen: Vec::new(),
    };
    let res_ref = server.handle_connection(
        &mut conn_rev_fail,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay_ref,
        &rev_fail,
        &mut backend_never,
        &CryptoEvidenceHasher,
        &mut sink_ref,
    );
    assert!(matches!(res_ref, Err(HostError::AuditFailure(_))));
    assert_eq!(conn_rev_fail.close_calls, 1);

    // 7. Failing StepBackendOutputRejected audit propagates Err(AuditFailure) with close_calls == 1.
    let mut conn_bad_out =
        MockServerConnection::new(peer.clone(), make_obs_req("req-audit-fail-bad-out")?);
    let mut replay_bad_out = HostIpcReplayGuard::new();
    let mut backend_bad_out = RecordingBackend::ok(
        HostStepOutcome::RebootRequired,
        Sha512Digest::from_bytes([0x77; 64]),
        None,
    );
    let mut sink_bad_out = SelectiveFailingAuditSink {
        fail_on: |e| matches!(e, HostAuditEvent::StepBackendOutputRejected { .. }),
        seen: Vec::new(),
    };
    let res_bad_out = server.handle_connection(
        &mut conn_bad_out,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay_bad_out,
        &rev,
        &mut backend_bad_out,
        &CryptoEvidenceHasher,
        &mut sink_bad_out,
    );
    assert!(matches!(res_bad_out, Err(HostError::AuditFailure(_))));
    assert_eq!(conn_bad_out.close_calls, 1);

    // 8. Failing StepExecuted audit propagates Err(AuditFailure) with close_calls == 1.
    let mut conn_exec_fail =
        MockServerConnection::new(peer.clone(), make_obs_req("req-audit-fail-exec")?);
    let mut replay_exec_fail = HostIpcReplayGuard::new();
    let mut backend_ok_exec = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x88; 64]),
        None,
    );
    let mut sink_exec = SelectiveFailingAuditSink {
        fail_on: |e| matches!(e, HostAuditEvent::StepExecuted { .. }),
        seen: Vec::new(),
    };
    let res_exec = server.handle_connection(
        &mut conn_exec_fail,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay_exec_fail,
        &rev,
        &mut backend_ok_exec,
        &CryptoEvidenceHasher,
        &mut sink_exec,
    );
    assert!(matches!(res_exec, Err(HostError::AuditFailure(_))));
    assert_eq!(conn_exec_fail.close_calls, 1);

    // 9. Secondary ResponseDeliveryFailed sink failure does NOT mask primary write Transport error.
    let mut conn_write_fail =
        MockServerConnection::new(peer, make_obs_req("req-audit-fail-delivery")?);
    conn_write_fail.fail_write = true;
    let mut replay_write_fail = HostIpcReplayGuard::new();
    let mut backend_write_fail = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x99; 64]),
        None,
    );
    let mut sink_delivery = SelectiveFailingAuditSink {
        fail_on: |e| matches!(e, HostAuditEvent::ResponseDeliveryFailed { .. }),
        seen: Vec::new(),
    };
    let res_delivery = server.handle_connection(
        &mut conn_write_fail,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay_write_fail,
        &rev,
        &mut backend_write_fail,
        &CryptoEvidenceHasher,
        &mut sink_delivery,
    );
    assert!(matches!(res_delivery, Err(HostError::Transport(_))));
    assert_eq!(conn_write_fail.close_calls, 1);
    assert!(
        sink_delivery
            .seen
            .iter()
            .any(|e| matches!(e, HostAuditEvent::ResponseDeliveryFailed { .. }))
    );

    Ok(())
}

#[test]
fn unified_typed_host_command_parse_enforces_file_target_policy_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let manage_file_params = params_from(&[
        (
            "path",
            JsonValue::String(String::from("/etc/munio/app.toml")),
        ),
        (
            "operation",
            JsonValue::String(String::from("ensure-present")),
        ),
        (
            "content_sha512",
            JsonValue::String(Sha512Digest::from_bytes([0x21; 64]).to_hex()),
        ),
        ("mode_octal", JsonValue::String(String::from("0644"))),
    ]);
    let verify_file_params = params_from(&[
        ("check_kind", JsonValue::String(String::from("file-digest"))),
        (
            "subject_id",
            JsonValue::String(String::from("/var/log/munio/audit.log")),
        ),
        (
            "expected_digest",
            JsonValue::String(Sha512Digest::from_bytes([0x22; 64]).to_hex()),
        ),
    ]);

    // Fail-closed under default FileTargetPolicy.
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &manage_file_params,
            &HostCommandPolicy::default()
        ),
        Err(HostError::InvalidCommandParams(_))
    ));
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &verify_file_params,
            &HostCommandPolicy::default()
        ),
        Err(HostError::InvalidCommandParams(_))
    ));

    // Scoped policy allows mutation root and read-only root separately, and gates world-writable modes.
    let mut policy = FileTargetPolicy::new(vec![HostManagedRoot::parse("/etc/munio")?])
        .with_managed_read_roots(vec![HostManagedRoot::parse("/var/log/munio")?]);
    policy.world_writable_exception_roots = vec![HostManagedRoot::parse("/etc/munio/drop")?];
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &manage_file_params,
            &HostCommandPolicy::default().with_file(policy.clone())
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &verify_file_params,
            &HostCommandPolicy::default().with_file(policy.clone())
        )
        .is_ok()
    );

    let mut ww_outside = manage_file_params.clone();
    ww_outside.insert(
        String::from("mode_octal"),
        JsonValue::String(String::from("0666")),
    );
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &ww_outside,
            &HostCommandPolicy::default().with_file(policy.clone())
        ),
        Err(HostError::InvalidCommandParams(_))
    ));

    let mut ww_inside = ww_outside;
    ww_inside.insert(
        String::from("path"),
        JsonValue::String(String::from("/etc/munio/drop/inbox.dat")),
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ManageFile,
            &ww_inside,
            &HostCommandPolicy::default().with_file(policy.clone()),
        )
        .is_ok()
    );

    Ok(())
}

#[test]
fn registry_protected_namespaces_cover_controlsets_wow64_and_hku_subtrees() -> TestResult {
    // Protected registry keys across numbered ControlSets, System boot/activation hives,
    // Control subtrees, SOFTWARE\Classes, WOW6432Node, and HKU SID-prefixed subtrees.
    let protected_keys = [
        r"HKLM\SYSTEM\ControlSet001\Services\Foo\ImagePath",
        r"HKLM\SYSTEM\ControlSet002\Control\Lsa\RunAsPPL",
        r"HKLM\SYSTEM\ControlSet999\Services\Bar",
        r"HKLM\SYSTEM\Select\Current",
        r"HKLM\SYSTEM\Setup\CmdLine",
        r"HKLM\SYSTEM\WPA\Key",
        r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal",
        r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Evil",
        r"HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order",
        r"HKLM\SOFTWARE\Classes\exefile\shell\open\command",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run\Persist",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
        r"HKLM\SOFTWARE\WOW6432Node\Policies\Microsoft\Windows Defender\DisableAntiSpyware",
        r"HKLM\SOFTWARE\WOW6432Node\Classes\CLSID\Test",
        r"HKU\S-1-5-21-1000_Classes\ms-settings\Shell\Open\command",
        r"HKEY_USERS\S-1-5-21-1000_CLASSES\CLSID\Test",
        r"HKU\S-1-5-21-1000\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        r"HKU\S-1-5-21-1000\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Evil",
        r"HKU\S-1-5-21-1000\Environment\PATH",
        r"HKU\S-1-5-21-1000\SOFTWARE\Classes\mscfile\shell\open\command",
        r"HKU\S-1-5-21-1000\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run\Evil",
        r"HKCU\Environment\UserInitMprLogonScript",
    ];
    for key in protected_keys {
        assert!(
            is_protected_policy_setting_key(PolicyBackendKind::Registry, key),
            "expected registry key {key:?} to be protected"
        );
        assert!(
            matches!(
                PolicySettingPrefix::parse(PolicyBackendKind::Registry, key),
                Err(HostError::InvalidServerConfig(_))
            ),
            "expected PolicySettingPrefix::parse to reject protected key {key:?}"
        );
    }

    // Broad registry namespaces rejected as prefixes (including numbered ControlSets, Control,
    // WOW6432Node, and HKU SID-prefixed broad prefixes).
    let broad_prefixes = [
        r"HKLM\SYSTEM\ControlSet001",
        r"HKLM\SYSTEM\CurrentControlSet\Control",
        r"HKLM\SOFTWARE\WOW6432Node",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft",
        r"HKLM\SOFTWARE\WOW6432Node\Policies",
        r"HKU\S-1-5-21-1000\SOFTWARE",
        r"HKU\S-1-5-21-1000\SOFTWARE\WOW6432Node",
        r"HKU\S-1-5-21-1000\SOFTWARE\Microsoft",
        r"HKU\S-1-5-21-1000\SOFTWARE\Policies",
        r"HKU\S-1-5-21-1000_Classes",
    ];
    for prefix in broad_prefixes {
        assert!(
            matches!(
                PolicySettingPrefix::parse(PolicyBackendKind::Registry, prefix),
                Err(HostError::InvalidServerConfig(_))
            ),
            "expected broad registry prefix {prefix:?} to be rejected"
        );
    }

    // Properly scoped non-protected prefixes under HKU, WOW6432Node, and non-numbered SYSTEM keys remain allowed.
    for safe_prefix in [
        r"HKU\S-1-5-21-1000\SOFTWARE\Munio",
        r"HKU\S-1-5-21-1000\SOFTWARE\Munio\App",
        r"HKLM\SOFTWARE\WOW6432Node\Munio",
        r"HKLM\SOFTWARE\WOW6432Node\Munio\App",
        r"HKLM\SYSTEM\ControlSet\Custom",
        r"HKLM\SYSTEM\ControlSetFoo\Custom",
        r"HKLM\SYSTEM\CustomApp123\Setting",
    ] {
        let parsed = PolicySettingPrefix::parse(PolicyBackendKind::Registry, safe_prefix)?;
        assert_eq!(parsed.as_str(), safe_prefix);
        assert!(!is_protected_policy_setting_key(
            PolicyBackendKind::Registry,
            &format!(r"{safe_prefix}\Setting")
        ));
    }

    Ok(())
}

#[test]
fn systemd_unit_policy_enforces_unit_type_directive_allowlist_and_scalar_values() -> TestResult {
    // Valid unit suffixes (.service, .socket, .timer, .scope, .slice) with matching safe directives.
    let valid_cases = [
        ("nginx.service", "nginx.service:Restart"),
        ("nginx.service", "nginx.service:LimitNOFILE"),
        ("nginx.service", "nginx.service:TimeoutStartSec"),
        ("nginx.service", "nginx.service:MemoryMax"),
        ("myapp.socket", "myapp.socket:MaxConnections"),
        ("myapp.socket", "myapp.socket:Backlog"),
        ("backup.timer", "backup.timer:OnCalendar"),
        ("backup.timer", "backup.timer:RandomizedDelaySec"),
        ("worker.scope", "worker.scope:CPUQuota"),
        ("worker.scope", "worker.scope:TasksMax"),
        ("app.slice", "app.slice:MemoryMax"),
        ("app.slice", "app.slice:CPUWeight"),
    ];
    let mut prefixes = Vec::new();
    let mut seen = BTreeSet::new();
    for (unit, key) in valid_cases {
        assert!(
            !is_protected_policy_setting_key(PolicyBackendKind::SystemdUnit, key),
            "expected safe systemd unit directive {key:?}"
        );
        if seen.insert(unit) {
            prefixes.push(PolicySettingPrefix::parse(
                PolicyBackendKind::SystemdUnit,
                unit,
            )?);
        }
        let exact_prefix = PolicySettingPrefix::parse(PolicyBackendKind::SystemdUnit, key)?;
        assert!(exact_prefix.matches_key(PolicyBackendKind::SystemdUnit, key));
    }

    // Cross-unit-type mismatches, bare unit suffixes, missing/unsupported suffixes, and unlisted directives are rejected.
    for bare_suffix in [
        ".service:Restart",
        ".socket:Backlog",
        ".timer:OnCalendar",
        ".scope:CPUQuota",
        ".slice:MemoryMax",
    ] {
        assert!(
            is_protected_policy_setting_key(PolicyBackendKind::SystemdUnit, bare_suffix),
            "expected bare systemd unit suffix {bare_suffix:?} to be protected"
        );
    }
    let rejected_keys = [
        "nginx.service:OnCalendar",
        "nginx.service:ListenStream",
        "myapp.socket:ListenStream",
        "backup.timer:Restart",
        "backup.timer:LimitNOFILE",
        "myapp.socket:Restart",
        "myapp.socket:OnCalendar",
        "app.slice:ListenStream",
        "app.slice:Restart",
        "worker.scope:Restart",
        "nginx:Restart",
        "data.mount:Restart",
        "multi-user.target:Restart",
        "watch.path:Restart",
        "data.automount:TimeoutIdleSec",
        "disk.swap:Priority",
        "nginx.service:WorkingDirectory",
        "nginx.service:StandardOutput",
        "nginx.service:StandardError",
        "nginx.service:ExecStart",
        "nginx.service:ExecStartPre",
        "nginx.service:Unit",
        "nginx.service:User",
        "nginx.service:Group",
        "nginx.service:Environment",
        "nginx.service:AmbientCapabilities",
        "nginx.service:Restart.ExecStart",
    ];
    for key in rejected_keys {
        assert!(
            is_protected_policy_setting_key(PolicyBackendKind::SystemdUnit, key),
            "expected systemd key {key:?} to be rejected"
        );
        assert!(
            matches!(
                PolicySettingPrefix::parse(PolicyBackendKind::SystemdUnit, key),
                Err(HostError::InvalidServerConfig(_))
            ),
            "expected PolicySettingPrefix::parse to reject {key:?}"
        );
    }
    // Suffixless or unsupported unit names are also rejected as unit-level prefixes.
    for bad_unit_prefix in ["nginx", "data.mount", "multi-user.target", "watch.path"] {
        assert!(
            matches!(
                PolicySettingPrefix::parse(PolicyBackendKind::SystemdUnit, bad_unit_prefix),
                Err(HostError::InvalidServerConfig(_))
            ),
            "expected PolicySettingPrefix::parse to reject unit prefix {bad_unit_prefix:?}"
        );
    }

    // SystemdUnit::Set requires non-blank scalar desired_value (Bool, Int, or non-blank String).
    let cmd_policy =
        HostCommandPolicy::default().with_policy_setting(PolicySettingPolicy::new(prefixes));
    let scalar_values = [
        JsonValue::Bool(true),
        JsonValue::Int(65_536),
        JsonValue::String(String::from("on-failure")),
    ];
    for val in scalar_values {
        let digest = try_sha512_domain(
            DOMAIN_HOST_POLICY_VALUE_SHA512_TAG,
            val.to_canonical_string()?.as_bytes(),
        )?;
        let params = params_from(&[
            (
                "backend_kind",
                JsonValue::String(String::from("systemd-unit")),
            ),
            ("operation", JsonValue::String(String::from("set"))),
            (
                "setting_key",
                JsonValue::String(String::from("nginx.service:Restart")),
            ),
            ("desired_value", val),
            ("value_digest", JsonValue::String(digest.to_hex())),
        ]);
        assert!(
            TypedHostCommand::parse(TypedHostAction::ApplyPolicySetting, &params, &cmd_policy)
                .is_ok()
        );
    }

    let rejected_values = [
        JsonValue::Null,
        JsonValue::Array(vec![JsonValue::String(String::from("on-failure"))]),
        JsonValue::Object(params_from(&[(
            "value",
            JsonValue::String(String::from("on-failure")),
        )])),
        JsonValue::String(String::new()),
        JsonValue::String(String::from("   ")),
        JsonValue::String(String::from("\t")),
    ];
    for bad_val in rejected_values {
        let digest = try_sha512_domain(
            DOMAIN_HOST_POLICY_VALUE_SHA512_TAG,
            bad_val.to_canonical_string()?.as_bytes(),
        )?;
        let params = params_from(&[
            (
                "backend_kind",
                JsonValue::String(String::from("systemd-unit")),
            ),
            ("operation", JsonValue::String(String::from("set"))),
            (
                "setting_key",
                JsonValue::String(String::from("nginx.service:Restart")),
            ),
            ("desired_value", bad_val.clone()),
            ("value_digest", JsonValue::String(digest.to_hex())),
        ]);
        assert!(
            matches!(
                TypedHostCommand::parse(TypedHostAction::ApplyPolicySetting, &params, &cmd_policy),
                Err(HostError::InvalidCommandParams(_))
            ),
            "expected systemd-unit Set to reject non-scalar or blank value {bad_val:?}"
        );
    }

    Ok(())
}

#[test]
fn service_and_package_target_policies_enforce_fail_closed_allowlists_and_protected_names()
-> TestResult {
    // 1. Protected service and package classification across Linux, Windows, and macOS.
    for protected_svc in [
        "sshd",
        "sshd.service",
        "sshd@0.service",
        "auditd",
        "muniod",
        "muniod.service",
        "WinDefend",
        "EventLog",
        "com.apple.securityd",
        "systemd-journald",
        "systemd-journald.service",
        "firewalld",
        "ufw",
        "nftables",
    ] {
        assert!(
            is_protected_service_name(protected_svc),
            "expected protected service {protected_svc:?}"
        );
        assert!(matches!(
            ServiceTargetName::parse(protected_svc),
            Err(HostError::InvalidServerConfig(_))
        ));
    }
    for protected_pkg in [
        "openssl",
        "libssl3",
        "sudo",
        "pam",
        "libpam0g",
        "linux-image-6.8",
        "linux-image-generic",
        "apt",
        "dpkg",
        "rpm",
        "systemd",
        "openssh-server",
        "munio-agent",
        "munio-cli",
        "muniod",
    ] {
        assert!(
            is_protected_package_name(protected_pkg),
            "expected protected package {protected_pkg:?}"
        );
        assert!(matches!(
            PackageTargetName::parse(protected_pkg),
            Err(HostError::InvalidServerConfig(_))
        ));
    }

    // Syntax errors rejected by target name parsers.
    for bad_svc in ["", "-nginx", "nginx;id", "nginx..service"] {
        assert!(matches!(
            ServiceTargetName::parse(bad_svc),
            Err(HostError::InvalidServerConfig(_))
        ));
    }
    for bad_pkg in ["", "-curl", "curl;id", "pkg..name"] {
        assert!(matches!(
            PackageTargetName::parse(bad_pkg),
            Err(HostError::InvalidServerConfig(_))
        ));
    }

    let svc_nginx = ServiceTargetName::parse("nginx")?;
    assert_eq!(svc_nginx.as_str(), "nginx");
    assert_eq!(svc_nginx.to_string(), "nginx");
    assert!(svc_nginx.matches("nginx"));
    assert!(!svc_nginx.matches("NGINX"));
    assert!(!svc_nginx.matches("redis"));
    assert!(svc_nginx.matches_for_manager(ServiceManagerKind::WindowsScm, "NGINX"));
    assert!(!svc_nginx.matches_for_manager(ServiceManagerKind::Systemd, "NGINX"));
    assert!(!svc_nginx.matches_for_manager(ServiceManagerKind::Launchd, "NGINX"));
    assert!(!svc_nginx.matches_for_manager(ServiceManagerKind::OpenRc, "NGINX"));
    assert!(!svc_nginx.matches_for_manager(ServiceManagerKind::Default, "NGINX"));

    let pkg_curl = PackageTargetName::parse("curl")?;
    assert_eq!(pkg_curl.as_str(), "curl");
    assert_eq!(pkg_curl.to_string(), "curl");
    assert!(pkg_curl.matches("curl"));
    assert!(!pkg_curl.matches("CURL"));
    assert!(!pkg_curl.matches("jq"));
    assert!(pkg_curl.matches_for_manager(PackageManagerKind::Winget, "CURL"));
    assert!(pkg_curl.matches_for_manager(PackageManagerKind::Msi, "CURL"));
    assert!(!pkg_curl.matches_for_manager(PackageManagerKind::Rpm, "CURL"));
    assert!(!pkg_curl.matches_for_manager(PackageManagerKind::Apt, "CURL"));
    assert!(!pkg_curl.matches_for_manager(PackageManagerKind::Default, "CURL"));

    // 2. ServiceTargetPolicy & PackageTargetPolicy validation (bounds + backend-scoped dedup).
    let mut exact_svcs = Vec::with_capacity(MAX_SERVICE_TARGET_POLICY_ENTRIES);
    for i in 0..MAX_SERVICE_TARGET_POLICY_ENTRIES {
        exact_svcs.push(ServiceTargetName::parse(&format!("app-svc-{i}"))?);
    }
    ServiceTargetPolicy::new(exact_svcs.clone())
        .with_allowed_read_services(exact_svcs.clone())
        .validate()?;
    let mut over_svcs = exact_svcs;
    over_svcs.push(ServiceTargetName::parse("app-svc-overflow")?);
    assert!(matches!(
        ServiceTargetPolicy::new(over_svcs.clone()).validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        ServiceTargetPolicy::default()
            .with_allowed_read_services(over_svcs)
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    // Default / POSIX service policies treat case-distinct entries as distinct, rejecting exact
    // duplicates; WindowsScm folds ASCII case and rejects case-folded duplicates.
    ServiceTargetPolicy::new(vec![
        ServiceTargetName::parse("nginx")?,
        ServiceTargetName::parse("NGINX")?,
    ])
    .with_manager(ServiceManagerKind::Systemd)
    .validate()?;
    let dup_svc_exact = ServiceTargetPolicy::new(vec![
        ServiceTargetName::parse("nginx")?,
        ServiceTargetName::parse("nginx")?,
    ]);
    assert!(matches!(
        dup_svc_exact.validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    let dup_svc_win_ci = ServiceTargetPolicy::new(vec![
        ServiceTargetName::parse("nginx")?,
        ServiceTargetName::parse("NGINX")?,
    ])
    .with_manager(ServiceManagerKind::WindowsScm);
    assert!(matches!(
        dup_svc_win_ci.validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        ServiceTargetPolicy::default()
            .with_manager(ServiceManagerKind::WindowsScm)
            .with_allowed_read_services(vec![
                ServiceTargetName::parse("redis")?,
                ServiceTargetName::parse("REDIS")?,
            ])
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    let mut exact_pkgs = Vec::with_capacity(MAX_PACKAGE_TARGET_POLICY_ENTRIES);
    for i in 0..MAX_PACKAGE_TARGET_POLICY_ENTRIES {
        exact_pkgs.push(PackageTargetName::parse(&format!("app-pkg-{i}"))?);
    }
    PackageTargetPolicy::new(exact_pkgs.clone())
        .with_allowed_read_packages(exact_pkgs.clone())
        .validate()?;
    let mut over_pkgs = exact_pkgs;
    over_pkgs.push(PackageTargetName::parse("app-pkg-overflow")?);
    assert!(matches!(
        PackageTargetPolicy::new(over_pkgs.clone()).validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        PackageTargetPolicy::default()
            .with_allowed_read_packages(over_pkgs)
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    // Default / POSIX package policies treat case-distinct entries as distinct, rejecting exact
    // duplicates; Windows Winget / Msi fold ASCII case and reject case-folded duplicates.
    PackageTargetPolicy::new(vec![
        PackageTargetName::parse("curl")?,
        PackageTargetName::parse("CURL")?,
    ])
    .with_manager(PackageManagerKind::Rpm)
    .validate()?;
    let dup_pkg_exact = PackageTargetPolicy::new(vec![
        PackageTargetName::parse("curl")?,
        PackageTargetName::parse("curl")?,
    ]);
    assert!(matches!(
        dup_pkg_exact.validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    let dup_pkg_win_ci = PackageTargetPolicy::new(vec![
        PackageTargetName::parse("curl")?,
        PackageTargetName::parse("CURL")?,
    ])
    .with_manager(PackageManagerKind::Winget);
    assert!(matches!(
        dup_pkg_win_ci.validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        PackageTargetPolicy::default()
            .with_manager(PackageManagerKind::Msi)
            .with_allowed_read_packages(vec![
                PackageTargetName::parse("jq")?,
                PackageTargetName::parse("JQ")?,
            ])
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    // HostAdapterServer::new enforces invalid service/package policies fail-closed at startup.
    let acl = HostIpcAclPolicy::for_executor(
        String::from("worker-exec-01"),
        BTreeSet::from([PeerIdentity::Unix {
            uid: 4100,
            gid: 4100,
        }]),
    )?;
    assert!(matches!(
        HostAdapterServer::new(HostAdapterServerConfig {
            client_acl: acl.clone(),
            max_concurrent_connections: 1,
            request_deadline_micros: 1_000_000,
            send_error_frame_on_post_acl_denial: true,
            command_policy: HostCommandPolicy::default().with_service(dup_svc_win_ci),
            peer_rejection_audit: PeerRejectionAuditPolicy::default(),
        }),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        HostAdapterServer::new(HostAdapterServerConfig {
            client_acl: acl,
            max_concurrent_connections: 1,
            request_deadline_micros: 1_000_000,
            send_error_frame_on_post_acl_denial: true,
            command_policy: HostCommandPolicy::default().with_package(dup_pkg_win_ci),
            peer_rejection_audit: PeerRejectionAuditPolicy::default(),
        }),
        Err(HostError::InvalidServerConfig(_))
    ));

    // 3. TypedHostCommand::parse fail-closed enforcement for services and packages.
    let pkg_digest = sha512_hex(b"curl-pkg-artifact")?;
    let mutate_svc = params_from(&[
        ("service_name", JsonValue::String(String::from("nginx"))),
        (
            "desired_state",
            JsonValue::String(String::from("restarted")),
        ),
    ]);
    let read_svc = params_from(&[
        (
            "check_kind",
            JsonValue::String(String::from("service-state")),
        ),
        ("subject_id", JsonValue::String(String::from("nginx"))),
        ("expected_value", JsonValue::String(String::from("active"))),
    ]);
    let mutate_pkg = params_from(&[
        ("package_name", JsonValue::String(String::from("curl"))),
        ("version", JsonValue::String(String::from("8.7.1"))),
        ("operation", JsonValue::String(String::from("install"))),
        ("artifact_sha512", JsonValue::String(pkg_digest)),
    ]);
    let read_pkg = params_from(&[
        (
            "check_kind",
            JsonValue::String(String::from("package-version")),
        ),
        ("subject_id", JsonValue::String(String::from("curl"))),
        ("expected_value", JsonValue::String(String::from("8.7.1"))),
    ]);

    let default_policy = HostCommandPolicy::default();
    assert!(matches!(
        TypedHostCommand::parse(TypedHostAction::ManageService, &mutate_svc, &default_policy),
        Err(HostError::InvalidCommandParams(_))
    ));
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &read_svc,
            &default_policy
        ),
        Err(HostError::InvalidCommandParams(_))
    ));
    assert!(matches!(
        TypedHostCommand::parse(TypedHostAction::ManagePackage, &mutate_pkg, &default_policy),
        Err(HostError::InvalidCommandParams(_))
    ));
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &read_pkg,
            &default_policy
        ),
        Err(HostError::InvalidCommandParams(_))
    ));

    // Read-only allowlists permit VerifyPostcondition while denying ManageService / ManagePackage.
    let ro_policy = HostCommandPolicy::default()
        .with_service(
            ServiceTargetPolicy::default().with_allowed_read_services(vec![svc_nginx.clone()]),
        )
        .with_package(
            PackageTargetPolicy::default().with_allowed_read_packages(vec![pkg_curl.clone()]),
        );
    assert!(
        TypedHostCommand::parse(TypedHostAction::VerifyPostcondition, &read_svc, &ro_policy)
            .is_ok()
    );
    assert!(
        TypedHostCommand::parse(TypedHostAction::VerifyPostcondition, &read_pkg, &ro_policy)
            .is_ok()
    );
    assert!(matches!(
        TypedHostCommand::parse(TypedHostAction::ManageService, &mutate_svc, &ro_policy),
        Err(HostError::InvalidCommandParams(_))
    ));
    assert!(matches!(
        TypedHostCommand::parse(TypedHostAction::ManagePackage, &mutate_pkg, &ro_policy),
        Err(HostError::InvalidCommandParams(_))
    ));

    // Mutation allowlists permit both Manage* and VerifyPostcondition.
    let rw_policy = HostCommandPolicy::default()
        .with_service(ServiceTargetPolicy::new(vec![svc_nginx.clone()]))
        .with_package(PackageTargetPolicy::new(vec![pkg_curl.clone()]));
    assert!(
        TypedHostCommand::parse(TypedHostAction::ManageService, &mutate_svc, &rw_policy).is_ok()
    );
    assert!(
        TypedHostCommand::parse(TypedHostAction::VerifyPostcondition, &read_svc, &rw_policy)
            .is_ok()
    );
    assert!(
        TypedHostCommand::parse(TypedHostAction::ManagePackage, &mutate_pkg, &rw_policy).is_ok()
    );
    assert!(
        TypedHostCommand::parse(TypedHostAction::VerifyPostcondition, &read_pkg, &rw_policy)
            .is_ok()
    );

    // Backend-scoped allowlist case sensitivity for services & packages:
    // Default and POSIX managers (Systemd, Rpm) reject case-distinct targets on BOTH mutation and
    // postcondition-read paths, even if a request asks for a Windows manager.
    let pkg_digest_ci = sha512_hex(b"curl-pkg-artifact-ci")?;
    let mutate_svc_upper = params_from(&[
        ("service_name", JsonValue::String(String::from("NGINX"))),
        (
            "desired_state",
            JsonValue::String(String::from("restarted")),
        ),
    ]);
    let mutate_svc_upper_win = params_from(&[
        ("service_name", JsonValue::String(String::from("NGINX"))),
        (
            "desired_state",
            JsonValue::String(String::from("restarted")),
        ),
        ("manager", JsonValue::String(String::from("windows-scm"))),
    ]);
    let read_svc_upper = params_from(&[
        (
            "check_kind",
            JsonValue::String(String::from("service-state")),
        ),
        ("subject_id", JsonValue::String(String::from("NGINX"))),
        ("expected_value", JsonValue::String(String::from("active"))),
    ]);
    let mutate_pkg_upper = params_from(&[
        ("package_name", JsonValue::String(String::from("CURL"))),
        ("version", JsonValue::String(String::from("8.7.1"))),
        ("operation", JsonValue::String(String::from("install"))),
        ("artifact_sha512", JsonValue::String(pkg_digest_ci.clone())),
    ]);
    let mutate_pkg_upper_winget = params_from(&[
        ("package_name", JsonValue::String(String::from("CURL"))),
        ("version", JsonValue::String(String::from("8.7.1"))),
        ("operation", JsonValue::String(String::from("install"))),
        ("manager", JsonValue::String(String::from("winget"))),
        ("artifact_sha512", JsonValue::String(pkg_digest_ci.clone())),
    ]);
    let mutate_pkg_upper_msi = params_from(&[
        ("package_name", JsonValue::String(String::from("CURL"))),
        ("version", JsonValue::String(String::from("8.7.1"))),
        ("operation", JsonValue::String(String::from("install"))),
        ("manager", JsonValue::String(String::from("msi"))),
        ("artifact_sha512", JsonValue::String(pkg_digest_ci)),
    ]);
    let read_pkg_upper = params_from(&[
        (
            "check_kind",
            JsonValue::String(String::from("package-version")),
        ),
        ("subject_id", JsonValue::String(String::from("CURL"))),
        ("expected_value", JsonValue::String(String::from("8.7.1"))),
    ]);

    let posix_policy = HostCommandPolicy::default()
        .with_service(
            ServiceTargetPolicy::new(vec![svc_nginx.clone()])
                .with_manager(ServiceManagerKind::Systemd),
        )
        .with_package(
            PackageTargetPolicy::new(vec![pkg_curl.clone()]).with_manager(PackageManagerKind::Rpm),
        );
    for strict_policy in [&rw_policy, &posix_policy] {
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::ManageService,
                &mutate_svc_upper,
                strict_policy
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::ManageService,
                &mutate_svc_upper_win,
                strict_policy
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::VerifyPostcondition,
                &read_svc_upper,
                strict_policy
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::ManagePackage,
                &mutate_pkg_upper,
                strict_policy
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::ManagePackage,
                &mutate_pkg_upper_winget,
                strict_policy
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
        assert!(matches!(
            TypedHostCommand::parse(
                TypedHostAction::VerifyPostcondition,
                &read_pkg_upper,
                strict_policy
            ),
            Err(HostError::InvalidCommandParams(_))
        ));
    }

    // Explicit Windows backends accept ASCII case-folded service/package identities on both
    // mutation and postcondition-read paths, while rejecting mismatched request managers.
    let windows_winget_policy = HostCommandPolicy::default()
        .with_service(
            ServiceTargetPolicy::new(vec![svc_nginx.clone()])
                .with_manager(ServiceManagerKind::WindowsScm),
        )
        .with_package(
            PackageTargetPolicy::new(vec![pkg_curl.clone()])
                .with_manager(PackageManagerKind::Winget),
        );
    let windows_msi_policy = HostCommandPolicy::default().with_package(
        PackageTargetPolicy::new(vec![pkg_curl]).with_manager(PackageManagerKind::Msi),
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ManageService,
            &mutate_svc_upper,
            &windows_winget_policy
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ManageService,
            &mutate_svc_upper_win,
            &windows_winget_policy
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &read_svc_upper,
            &windows_winget_policy
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ManagePackage,
            &mutate_pkg_upper,
            &windows_winget_policy
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ManagePackage,
            &mutate_pkg_upper_winget,
            &windows_winget_policy
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &read_pkg_upper,
            &windows_winget_policy
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ManagePackage,
            &mutate_pkg_upper_msi,
            &windows_msi_policy
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::VerifyPostcondition,
            &read_pkg_upper,
            &windows_msi_policy
        )
        .is_ok()
    );
    // Manager mismatch on Windows policies is rejected fail-closed.
    let mismatch_svc = params_from(&[
        ("service_name", JsonValue::String(String::from("nginx"))),
        (
            "desired_state",
            JsonValue::String(String::from("restarted")),
        ),
        ("manager", JsonValue::String(String::from("systemd"))),
    ]);
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ManageService,
            &mismatch_svc,
            &windows_winget_policy
        ),
        Err(HostError::InvalidCommandParams(_))
    ));
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ManagePackage,
            &mutate_pkg_upper_msi,
            &windows_winget_policy
        ),
        Err(HostError::InvalidCommandParams(_))
    ));

    // Non-service / non-package postconditions (for example FactAssertion) are not blocked by
    // service or package protected-name tables when their subject_id shares a protected token.
    for fact_subject in ["sshd", "openssl"] {
        let fact_params = params_from(&[
            (
                "check_kind",
                JsonValue::String(String::from("fact-assertion")),
            ),
            ("subject_id", JsonValue::String(String::from(fact_subject))),
            ("expected_value", JsonValue::String(String::from("ok"))),
        ]);
        assert!(
            TypedHostCommand::parse(
                TypedHostAction::VerifyPostcondition,
                &fact_params,
                &default_policy,
            )
            .is_ok()
        );
    }

    Ok(())
}

#[test]
fn pam_firewall_audit_protected_keys_cover_all_dot_segments_and_pam_services() -> TestResult {
    // Expanded PAM protected services.
    for pam_svc in [
        "common-session-noninteractive",
        "sudo_local",
        "gdm-password",
        "crond",
        "login",
        "sshd",
        "su-l",
        "system-auth-ac",
        "polkit-1",
    ] {
        assert!(
            is_protected_policy_setting_key(PolicyBackendKind::Pam, &format!("{pam_svc}:deny")),
            "expected PAM service {pam_svc:?} to be protected"
        );
        assert!(matches!(
            PolicySettingPrefix::parse(PolicyBackendKind::Pam, pam_svc),
            Err(HostError::InvalidServerConfig(_))
        ));
    }

    // Protected dot-separated tokens at ANY position (initial, middle, or final segment).
    for (backend, key) in [
        (PolicyBackendKind::Pam, "myapp:auth.pam_exec"),
        (PolicyBackendKind::Pam, "myapp:faillock.nullok"),
        (PolicyBackendKind::Pam, "myapp:rule.pam_env"),
        (PolicyBackendKind::Pam, "myapp:a.b.pam_succeed_if"),
        (PolicyBackendKind::Pam, "myapp:auth.pam_permit.extra"),
        (
            PolicyBackendKind::FirewallRule,
            "munio.ingress:rule.disable",
        ),
        (PolicyBackendKind::FirewallRule, "munio.ingress:a.flush"),
        (
            PolicyBackendKind::FirewallRule,
            "munio.ingress:a.default-accept.v4",
        ),
        (PolicyBackendKind::AuditRule, "munio.audit:rule.flush"),
        (PolicyBackendKind::AuditRule, "munio.audit:a.immutable-off"),
        (PolicyBackendKind::AuditRule, "munio.audit:a.never-audit.v1"),
    ] {
        assert!(
            is_protected_policy_setting_key(backend, key),
            "expected ({backend:?}, {key:?}) to be protected"
        );
        assert!(matches!(
            PolicySettingPrefix::parse(backend, key),
            Err(HostError::InvalidServerConfig(_))
        ));
    }

    // Benign dot-separated segments remain allowed.
    for (backend, key) in [
        (PolicyBackendKind::Pam, "myapp:faillock.deny"),
        (PolicyBackendKind::FirewallRule, "munio.ingress:https.v4"),
        (PolicyBackendKind::AuditRule, "munio.audit:execve.root"),
    ] {
        assert!(!is_protected_policy_setting_key(backend, key));
    }

    Ok(())
}

#[test]
fn file_target_policy_enforces_ascii_paths_group_writable_owners_and_user_home_protections()
-> TestResult {
    // 1. Non-ASCII / confusable / fullwidth bytes rejected in HostFilePath::parse.
    for non_ascii in [
        "/etc/munio/\u{0430}pp.toml",
        "/etc/munio/\u{FF43}onf.toml",
        "C:\\ProgramData\\Munio\\caf\u{00E9}.toml",
        "C:\\ProgramData\\Munio\\\u{0430}pp.toml",
    ] {
        assert!(!non_ascii.is_ascii());
        assert!(
            matches!(
                HostFilePath::parse(non_ascii),
                Err(HostError::InvalidCommandParams(_))
            ),
            "expected non-ASCII path {non_ascii:?} to be rejected"
        );
        assert!(matches!(
            HostManagedRoot::parse(non_ascii),
            Err(HostError::InvalidServerConfig(_))
        ));
    }

    // 2. Expanded POSIX, macOS, and Windows user-home protections.
    let home_policy = FileTargetPolicy::new(vec![
        HostManagedRoot::parse("/home/alice")?,
        HostManagedRoot::parse("/Users/alice")?,
        HostManagedRoot::parse(r"C:\Users\alice")?,
    ]);
    home_policy.validate()?;
    let digest = sha512_of(b"home-test")?;

    for protected_home in [
        "/home/alice/.bash_aliases",
        "/home/alice/.env",
        "/home/alice/.gitconfig",
        "/home/alice/.netrc",
        "/home/alice/.aws/credentials",
        "/home/alice/.kube/config",
        "/home/alice/.local/bin/tool",
        "/home/alice/bin/tool",
        "/home/alice/.config/git/config",
        "/home/alice/.config/Code/User/settings.json",
        "/Users/alice/Library/Preferences/com.apple.plist",
        "/Users/alice/Library/Scripts/run.sh",
        "/Users/alice/Library/Application Support/com.apple.TCC/TCC.db",
        r"C:\Users\alice\NTUSER.DAT",
        r"C:\Users\alice\NTUSER.DAT.LOG1",
        r"C:\Users\alice\UsrClass.dat",
        r"C:\Users\alice\Start Menu\Programs\Startup\run.lnk",
        r"C:\Users\alice\PowerShell\profile.ps1",
        r"C:\Users\alice\Documents\WindowsPowerShell\profile.ps1",
        r"C:\Users\alice\.aws\credentials",
    ] {
        let parsed = HostFilePath::parse(protected_home)?;
        assert!(
            parsed.is_protected_system_path(),
            "expected user-home path {protected_home:?} to be protected"
        );
        assert!(
            matches!(
                home_policy.validate_manage_file(&ManageFileCommand {
                    path: parsed,
                    operation: FileOperation::EnsurePresent,
                    content_sha512: Some(digest),
                    mode_octal: None,
                    owner_id: None,
                    group_id: None,
                }),
                Err(HostError::InvalidCommandParams(_))
            ),
            "expected protected user-home path {protected_home:?} to be denied"
        );
    }

    // Safe scoped app subdirectories in user homes remain allowed.
    for safe_home in [
        "/home/alice/.config/myapp/settings.toml",
        "/Users/alice/Library/Application Support/MyApp/settings.toml",
        r"C:\Users\alice\Documents\Munio\settings.toml",
    ] {
        let parsed = HostFilePath::parse(safe_home)?;
        assert!(!parsed.is_protected_system_path());
        home_policy.validate_manage_file(&ManageFileCommand {
            path: parsed,
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(digest),
            mode_octal: None,
            owner_id: None,
            group_id: None,
        })?;
    }

    // 3. FileModeOctal::is_group_writable and group_writable_exception_roots + owner/group allowlists.
    for gw in ["0660", "0664", "0770", "0020"] {
        assert!(FileModeOctal::parse(gw)?.is_group_writable());
    }
    assert!(FileModeOctal::parse("0666").is_err());
    assert!(FileModeOctal::parse_allowing_world_writable("0666")?.is_group_writable());
    for non_gw in ["0640", "0644", "0755", "0600", "0400"] {
        assert!(!FileModeOctal::parse(non_gw)?.is_group_writable());
    }

    let managed_root = HostManagedRoot::parse("/etc/munio")?;
    let gw_root = HostManagedRoot::parse("/etc/munio/shared-grp")?;
    let ww_root = HostManagedRoot::parse("/etc/munio/shared-world")?;

    // Validation rejects orphan, duplicate, and oversized group_writable_exception_roots.
    assert!(matches!(
        FileTargetPolicy::new(vec![managed_root.clone()])
            .with_group_writable_exception_roots(vec![HostManagedRoot::parse("/var/tmp/orphan")?])
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        FileTargetPolicy::new(vec![managed_root.clone()])
            .with_group_writable_exception_roots(vec![gw_root.clone(), gw_root.clone()])
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    let mut exact_gw = Vec::with_capacity(MAX_FILE_TARGET_POLICY_ROOTS);
    for i in 0..MAX_FILE_TARGET_POLICY_ROOTS {
        exact_gw.push(HostManagedRoot::parse(&format!("/etc/munio/gw{i}"))?);
    }
    FileTargetPolicy::new(vec![managed_root.clone()])
        .with_group_writable_exception_roots(exact_gw.clone())
        .validate()?;
    let mut too_many_gw = exact_gw;
    too_many_gw.push(HostManagedRoot::parse("/etc/munio/gw-overflow")?);
    assert!(matches!(
        FileTargetPolicy::new(vec![managed_root.clone()])
            .with_group_writable_exception_roots(too_many_gw)
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    // Validation rejects invalid syntax, duplicates, and > MAX_FILE_TARGET_POLICY_IDENTITIES on owners/groups.
    assert!(matches!(
        FileTargetPolicy::new(vec![managed_root.clone()])
            .with_allowed_owners(vec![String::from("-bad")])
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        FileTargetPolicy::new(vec![managed_root.clone()])
            .with_allowed_owners(vec![String::from("munio"), String::from("munio")])
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        FileTargetPolicy::new(vec![managed_root.clone()])
            .with_allowed_groups(vec![String::from("bad:grp")])
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        FileTargetPolicy::new(vec![managed_root.clone()])
            .with_allowed_groups(vec![String::from("munio"), String::from("munio")])
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    let mut exact_ids = Vec::with_capacity(MAX_FILE_TARGET_POLICY_IDENTITIES);
    for i in 0..MAX_FILE_TARGET_POLICY_IDENTITIES {
        exact_ids.push(format!("id-{i}"));
    }
    FileTargetPolicy::new(vec![managed_root.clone()])
        .with_allowed_owners(exact_ids.clone())
        .with_allowed_groups(exact_ids.clone())
        .validate()?;
    let mut over_ids = exact_ids;
    over_ids.push(String::from("id-overflow"));
    assert!(matches!(
        FileTargetPolicy::new(vec![managed_root.clone()])
            .with_allowed_owners(over_ids.clone())
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        FileTargetPolicy::new(vec![managed_root.clone()])
            .with_allowed_groups(over_ids)
            .validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    // Runtime enforcement of group-writable modes and owner_id / group_id allowlists.
    let scoped = FileTargetPolicy::new(vec![managed_root])
        .with_group_writable_exception_roots(vec![gw_root])
        .with_world_writable_exception_roots(vec![ww_root])
        .with_allowed_owners(vec![String::from("munio")])
        .with_allowed_groups(vec![String::from("munio-grp")]);
    scoped.validate()?;

    // Group-writable denied outside exception roots, allowed inside group or world exception roots.
    assert!(matches!(
        scoped.validate_manage_file(&ManageFileCommand {
            path: HostFilePath::parse("/etc/munio/config.toml")?,
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(digest),
            mode_octal: Some(FileModeOctal::parse("0660")?),
            owner_id: None,
            group_id: None,
        }),
        Err(HostError::InvalidCommandParams(_))
    ));
    scoped.validate_manage_file(&ManageFileCommand {
        path: HostFilePath::parse("/etc/munio/shared-grp/team.toml")?,
        operation: FileOperation::EnsurePresent,
        content_sha512: Some(digest),
        mode_octal: Some(FileModeOctal::parse("0660")?),
        owner_id: Some(String::from("munio")),
        group_id: Some(String::from("munio-grp")),
    })?;
    scoped.validate_manage_file(&ManageFileCommand {
        path: HostFilePath::parse("/etc/munio/shared-world/drop.toml")?,
        operation: FileOperation::EnsurePresent,
        content_sha512: Some(digest),
        mode_octal: Some(FileModeOctal::parse("0660")?),
        owner_id: None,
        group_id: None,
    })?;

    // Disallowed owner_id or group_id rejected fail-closed.
    assert!(matches!(
        scoped.validate_manage_file(&ManageFileCommand {
            path: HostFilePath::parse("/etc/munio/config.toml")?,
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(digest),
            mode_octal: Some(FileModeOctal::parse("0640")?),
            owner_id: Some(String::from("root")),
            group_id: None,
        }),
        Err(HostError::InvalidCommandParams(_))
    ));
    assert!(matches!(
        scoped.validate_manage_file(&ManageFileCommand {
            path: HostFilePath::parse("/etc/munio/config.toml")?,
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(digest),
            mode_octal: Some(FileModeOctal::parse("0640")?),
            owner_id: None,
            group_id: Some(String::from("wheel")),
        }),
        Err(HostError::InvalidCommandParams(_))
    ));

    Ok(())
}

struct SharedCellMonoClock {
    now: Arc<std::sync::atomic::AtomicU64>,
}

impl HostIpcMonotonicClock for SharedCellMonoClock {
    fn now_monotonic_micros(&self) -> u64 {
        self.now.load(Ordering::Acquire)
    }
}

struct DispatchIntentHookAuditSink {
    events: Vec<HostAuditEvent>,
    cancel_on_intent: Option<Arc<AtomicBool>>,
    advance_clock_on_intent: Option<(Arc<std::sync::atomic::AtomicU64>, u64)>,
}

impl HostAuditSink for DispatchIntentHookAuditSink {
    fn record(&mut self, event: HostAuditEvent) -> Result<(), HostError> {
        if matches!(event, HostAuditEvent::StepDispatchIntended { .. }) {
            if let Some(cancel) = &self.cancel_on_intent {
                cancel.store(true, Ordering::Release);
            }
            if let Some((clock, delta)) = &self.advance_clock_on_intent {
                clock.fetch_add(*delta, Ordering::AcqRel);
            }
        }
        self.events.push(event);
        Ok(())
    }
}

#[test]
fn server_rechecks_cancellation_and_deadline_after_dispatch_intent_audit() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-post-audit", suite);
    let peer = PeerIdentity::Unix {
        uid: 4200,
        gid: 4200,
    };
    let acl = HostIpcAclPolicy::for_executor(
        String::from("worker-exec-01"),
        BTreeSet::from([peer.clone()]),
    )?;
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: acl,
        max_concurrent_connections: 2,
        request_deadline_micros: 100,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;

    let obs_params = params_from(&[("scope", JsonValue::String(String::from("system-summary")))]);
    let spec = TestWorkItemSpec::observe_default()?
        .with_step_commitment(TypedHostAction::InspectFacts, &obs_params)?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev = WorkItemStepReverifier::new(&verifier, &wall_clock);
    let ev = sha512_of(b"post-audit-ev")?;
    let mut replay = HostIpcReplayGuard::new();

    // Case A: Cancellation triggers during StepDispatchIntended audit persistence.
    let cancel_a = Arc::new(AtomicBool::new(false));
    let clock_a = SharedCellMonoClock {
        now: Arc::new(std::sync::atomic::AtomicU64::new(1_000)),
    };
    let req_a = make_signed_request(
        "req-cancel-during-audit",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        obs_params.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn_a = MockServerConnection::new(peer.clone(), encode_frame(&req_a.to_json()?)?);
    let mut backend_a = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
    let mut audit_a = DispatchIntentHookAuditSink {
        events: Vec::new(),
        cancel_on_intent: Some(Arc::clone(&cancel_a)),
        advance_clock_on_intent: None,
    };
    let outcome_a = server.handle_connection_with_cancel(
        &mut conn_a,
        &clock_a,
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend_a,
        &CryptoEvidenceHasher,
        &mut audit_a,
        &cancel_a,
    )?;
    assert_eq!(backend_a.calls, 0);
    assert!(conn_a.closed);
    assert!(matches!(
        outcome_a,
        HostConnectionOutcome::RefusedOrFailed(HostStepResponse {
            outcome: HostStepOutcome::Refused,
            detail_code: Some(ref code),
            ..
        }) if code == DETAIL_CODE_DISPATCH_CANCELLED
    ));
    assert_eq!(audit_a.events.len(), 2);
    assert!(matches!(
        &audit_a.events[0],
        HostAuditEvent::StepDispatchIntended { request_id, .. } if request_id == "req-cancel-during-audit"
    ));
    assert!(matches!(
        &audit_a.events[1],
        HostAuditEvent::StepRefused {
            request_id,
            detail_code,
            ..
        } if request_id == "req-cancel-during-audit" && *detail_code == DETAIL_CODE_DISPATCH_CANCELLED
    ));

    // Case B: Monotonic deadline expires while StepDispatchIntended audit persistence blocks.
    let now_b = Arc::new(std::sync::atomic::AtomicU64::new(5_000));
    let clock_b = SharedCellMonoClock {
        now: Arc::clone(&now_b),
    };
    let req_b = make_signed_request(
        "req-deadline-during-audit",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        obs_params.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn_b = MockServerConnection::new(peer.clone(), encode_frame(&req_b.to_json()?)?);
    let mut backend_b = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
    let mut audit_b = DispatchIntentHookAuditSink {
        events: Vec::new(),
        cancel_on_intent: None,
        // Advance monotonic clock past request_deadline_micros (100us).
        advance_clock_on_intent: Some((Arc::clone(&now_b), 120)),
    };
    let cancel_b = AtomicBool::new(false);
    let res_b = server.handle_connection_with_cancel(
        &mut conn_b,
        &clock_b,
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend_b,
        &CryptoEvidenceHasher,
        &mut audit_b,
        &cancel_b,
    );
    assert_eq!(backend_b.calls, 0);
    assert!(conn_b.closed);
    assert!(matches!(res_b, Err(HostError::Transport(_))));
    assert_eq!(audit_b.events.len(), 3);
    assert!(matches!(
        &audit_b.events[0],
        HostAuditEvent::StepDispatchIntended { request_id, .. } if request_id == "req-deadline-during-audit"
    ));
    assert!(matches!(
        &audit_b.events[1],
        HostAuditEvent::StepRefused {
            request_id,
            detail_code,
            ..
        } if request_id == "req-deadline-during-audit" && *detail_code == DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED
    ));
    assert!(matches!(
        &audit_b.events[2],
        HostAuditEvent::ResponseDeliveryFailed { request_id, .. } if request_id == "req-deadline-during-audit"
    ));

    // Case C: Non-expiring audit delay reduces initial_remaining passed to the OS backend.
    let now_c = Arc::new(std::sync::atomic::AtomicU64::new(10_000));
    let clock_c = SharedCellMonoClock {
        now: Arc::clone(&now_c),
    };
    let req_c = make_signed_request(
        "req-delay-during-audit",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        obs_params,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn_c = MockServerConnection::new(peer, encode_frame(&req_c.to_json()?)?);
    let mut backend_c = BudgetCaptureBackend {
        calls: 0,
        captured_deadline_micros: None,
        captured_initial_remaining: None,
        captured_remaining_budget: None,
        output: HostStepExecutionOutput {
            outcome: HostStepOutcome::Applied,
            evidence_digest: ev,
            detail_code: None,
        },
    };
    let mut audit_c = DispatchIntentHookAuditSink {
        events: Vec::new(),
        cancel_on_intent: None,
        advance_clock_on_intent: Some((Arc::clone(&now_c), 35)),
    };
    let outcome_c = server.handle_connection(
        &mut conn_c,
        &clock_c,
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend_c,
        &CryptoEvidenceHasher,
        &mut audit_c,
    )?;
    assert!(matches!(outcome_c, HostConnectionOutcome::Executed(_)));
    assert_eq!(backend_c.calls, 1);
    assert_eq!(
        backend_c.captured_initial_remaining,
        Some(Duration::from_micros(65))
    );

    Ok(())
}

#[test]
fn server_bounds_in_memory_audit_sink_and_rate_limits_peer_rejection_audits() -> TestResult {
    // 1. InMemoryHostAuditSink bounded capacity checks.
    assert_eq!(
        InMemoryHostAuditSink::new().capacity_limit(),
        DEFAULT_IN_MEMORY_AUDIT_SINK_CAPACITY
    );
    assert!(matches!(
        InMemoryHostAuditSink::with_capacity_limit(0),
        Err(HostError::InvalidServerConfig(_))
    ));
    assert!(matches!(
        InMemoryHostAuditSink::with_capacity_limit(MAX_IN_MEMORY_AUDIT_SINK_CAPACITY + 1),
        Err(HostError::InvalidServerConfig(_))
    ));
    let exact_max_sink =
        InMemoryHostAuditSink::with_capacity_limit(MAX_IN_MEMORY_AUDIT_SINK_CAPACITY)?;
    assert_eq!(
        exact_max_sink.capacity_limit(),
        MAX_IN_MEMORY_AUDIT_SINK_CAPACITY
    );

    let mut tiny_sink = InMemoryHostAuditSink::with_capacity_limit(2)?;
    assert_eq!(tiny_sink.capacity_limit(), 2);
    let rogue_peer = PeerIdentity::Unix {
        uid: 9999,
        gid: 9999,
    };
    tiny_sink.record(HostAuditEvent::PeerRejected {
        peer: rogue_peer.clone(),
    })?;
    tiny_sink.record(HostAuditEvent::PeerRejected {
        peer: rogue_peer.clone(),
    })?;
    assert!(matches!(
        tiny_sink.record(HostAuditEvent::PeerRejected {
            peer: rogue_peer.clone(),
        }),
        Err(HostError::AuditFailure(_))
    ));
    assert_eq!(tiny_sink.events().len(), 2);

    // 2. PeerRejectionAuditPolicy validation bounds.
    let default_pol = PeerRejectionAuditPolicy::default();
    assert_eq!(
        default_pol.window_micros,
        DEFAULT_PEER_REJECTION_AUDIT_WINDOW_MICROS
    );
    assert_eq!(
        default_pol.max_events_per_window,
        DEFAULT_MAX_PEER_REJECTION_AUDITS_PER_WINDOW
    );
    default_pol.validate()?;
    PeerRejectionAuditPolicy {
        window_micros: 1,
        max_events_per_window: 1,
    }
    .validate()?;
    PeerRejectionAuditPolicy {
        window_micros: MAX_PEER_REJECTION_AUDIT_WINDOW_MICROS,
        max_events_per_window: MAX_PEER_REJECTION_AUDITS_PER_WINDOW,
    }
    .validate()?;
    for bad_pol in [
        PeerRejectionAuditPolicy {
            window_micros: 0,
            max_events_per_window: 1,
        },
        PeerRejectionAuditPolicy {
            window_micros: MAX_PEER_REJECTION_AUDIT_WINDOW_MICROS + 1,
            max_events_per_window: 1,
        },
        PeerRejectionAuditPolicy {
            window_micros: 1_000,
            max_events_per_window: 0,
        },
        PeerRejectionAuditPolicy {
            window_micros: 1_000,
            max_events_per_window: MAX_PEER_REJECTION_AUDITS_PER_WINDOW + 1,
        },
    ] {
        assert!(matches!(
            bad_pol.validate(),
            Err(HostError::InvalidServerConfig(_))
        ));
    }

    // 3. Burst suppression and coalesced summary flush across unauthorized and authorized traffic.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-peer-rl", suite);
    let good_peer = PeerIdentity::Unix {
        uid: 4300,
        gid: 4300,
    };
    let acl = HostIpcAclPolicy::for_executor(
        String::from("worker-exec-01"),
        BTreeSet::from([good_peer.clone()]),
    )?;
    assert!(matches!(
        HostAdapterServer::new(HostAdapterServerConfig {
            client_acl: acl.clone(),
            max_concurrent_connections: 1,
            request_deadline_micros: 1_000_000,
            send_error_frame_on_post_acl_denial: true,
            command_policy: HostCommandPolicy::default(),
            peer_rejection_audit: PeerRejectionAuditPolicy {
                window_micros: 0,
                max_events_per_window: 2,
            },
        }),
        Err(HostError::InvalidServerConfig(_))
    ));

    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: acl,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy {
            window_micros: 1_000,
            max_events_per_window: 2,
        },
    })?;

    let obs_params = params_from(&[("scope", JsonValue::String(String::from("system-summary")))]);
    let spec = TestWorkItemSpec::observe_default()?
        .with_step_commitment(TypedHostAction::InspectFacts, &obs_params)?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev = WorkItemStepReverifier::new(&verifier, &wall_clock);
    let ev = sha512_of(b"peer-rl-ev")?;
    let mut replay = HostIpcReplayGuard::new();
    let mut backend = RecordingBackend::ok(HostStepOutcome::Applied, ev, None);
    let mut audit = InMemoryHostAuditSink::new();

    // Window 1 [1_000 .. 2_000): 5 unauthorized peers -> 2 PeerRejected emitted, 3 suppressed.
    for offset in [0_u64, 100, 200, 300, 999] {
        let mut rogue_conn = MockServerConnection::new(rogue_peer.clone(), Vec::new());
        let res = server.handle_connection(
            &mut rogue_conn,
            &FixedMonoClock(1_000 + offset),
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        );
        assert!(matches!(res, Err(HostError::UnauthorizedPeer)));
        assert!(rogue_conn.closed);
    }
    assert_eq!(audit.events().len(), 2);
    assert!(matches!(
        &audit.events()[0],
        HostAuditEvent::PeerRejected { peer } if *peer == rogue_peer
    ));
    assert!(matches!(
        &audit.events()[1],
        HostAuditEvent::PeerRejected { peer } if *peer == rogue_peer
    ));

    // Window 2 starts at t=2_500: first unauthorized peer flushes coalesced summary (3 suppressed)
    // AND emits a fresh PeerRejected; 3 more in window 2 emit 1 PeerRejected + suppress 2.
    for offset in [0_u64, 100, 200, 300] {
        let mut rogue_conn = MockServerConnection::new(rogue_peer.clone(), Vec::new());
        let res = server.handle_connection(
            &mut rogue_conn,
            &FixedMonoClock(2_500 + offset),
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        );
        assert!(matches!(res, Err(HostError::UnauthorizedPeer)));
        assert!(rogue_conn.closed);
    }
    assert_eq!(audit.events().len(), 5);
    assert_eq!(
        audit.events()[2],
        HostAuditEvent::PeerRejectionsCoalesced {
            suppressed_count: 3,
            window_start_micros: 1_000,
            flushed_at_micros: 2_500,
        }
    );
    assert!(matches!(
        &audit.events()[3],
        HostAuditEvent::PeerRejected { peer } if *peer == rogue_peer
    ));
    assert!(matches!(
        &audit.events()[4],
        HostAuditEvent::PeerRejected { peer } if *peer == rogue_peer
    ));

    // After window 2 elapses (t=4_000), a legitimate authorized connection flushes the remaining
    // 2 suppressed rejections before proceeding to dispatch and execute normally.
    let good_req = make_signed_request(
        "req-after-peer-burst",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        obs_params,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut good_conn =
        MockServerConnection::new(good_peer.clone(), encode_frame(&good_req.to_json()?)?);
    let outcome = server.handle_connection(
        &mut good_conn,
        &FixedMonoClock(4_000),
        &auth_ctx,
        &mut replay,
        &rev,
        &mut backend,
        &CryptoEvidenceHasher,
        &mut audit,
    )?;
    assert!(matches!(outcome, HostConnectionOutcome::Executed(_)));
    assert_eq!(backend.calls, 1);
    assert_eq!(audit.events().len(), 8);
    assert_eq!(
        audit.events()[5],
        HostAuditEvent::PeerRejectionsCoalesced {
            suppressed_count: 2,
            window_start_micros: 2_500,
            flushed_at_micros: 4_000,
        }
    );
    assert!(matches!(
        &audit.events()[6],
        HostAuditEvent::StepDispatchIntended { request_id, .. } if request_id == "req-after-peer-burst"
    ));
    assert!(matches!(
        &audit.events()[7],
        HostAuditEvent::StepExecuted { request_id, .. } if request_id == "req-after-peer-burst"
    ));

    // When zero rejections were suppressed in a window, neither a subsequent unauthorized peer in
    // a new window nor an authorized peer after the window elapses emits a zero-count summary.
    let mut rogue_zero_1 = MockServerConnection::new(rogue_peer.clone(), Vec::new());
    assert!(matches!(
        server.handle_connection(
            &mut rogue_zero_1,
            &FixedMonoClock(5_000),
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        ),
        Err(HostError::UnauthorizedPeer)
    ));
    let mut rogue_zero_2 = MockServerConnection::new(rogue_peer.clone(), Vec::new());
    assert!(matches!(
        server.handle_connection(
            &mut rogue_zero_2,
            &FixedMonoClock(6_500),
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        ),
        Err(HostError::UnauthorizedPeer)
    ));
    assert_eq!(audit.events().len(), 10);
    assert!(matches!(
        &audit.events()[8],
        HostAuditEvent::PeerRejected { .. }
    ));
    assert!(matches!(
        &audit.events()[9],
        HostAuditEvent::PeerRejected { .. }
    ));

    let good_req_zero = make_signed_request(
        "req-after-zero-suppressed",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut good_conn_zero =
        MockServerConnection::new(good_peer.clone(), encode_frame(&good_req_zero.to_json()?)?);
    assert!(matches!(
        server.handle_connection(
            &mut good_conn_zero,
            &FixedMonoClock(8_000),
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?,
        HostConnectionOutcome::Executed(_)
    ));
    // Exactly +2 events (StepDispatchIntended + StepExecuted), zero PeerRejectionsCoalesced.
    assert_eq!(audit.events().len(), 12);

    // Exact window boundary + clock-rewind handling on authorized flush:
    // Window starts at t=10_000 with 3 unauthorized peers (2 emitted, 1 suppressed).
    for offset in [0_u64, 10, 20] {
        let mut rogue = MockServerConnection::new(rogue_peer.clone(), Vec::new());
        assert!(matches!(
            server.handle_connection(
                &mut rogue,
                &FixedMonoClock(10_000 + offset),
                &auth_ctx,
                &mut replay,
                &rev,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit,
            ),
            Err(HostError::UnauthorizedPeer)
        ));
    }
    assert_eq!(audit.events().len(), 14);

    // At t=10_999 (1us before window_micros=1_000 expires), authorized traffic must NOT flush yet.
    let good_req_early = make_signed_request(
        "req-before-window-end",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut good_conn_early =
        MockServerConnection::new(good_peer.clone(), encode_frame(&good_req_early.to_json()?)?);
    assert!(matches!(
        server.handle_connection(
            &mut good_conn_early,
            &FixedMonoClock(10_999),
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?,
        HostConnectionOutcome::Executed(_)
    ));
    assert_eq!(audit.events().len(), 16);

    // At exact boundary t=11_000 (elapsed == window_micros), authorized traffic flushes the 1 suppressed event.
    let good_req_exact = make_signed_request(
        "req-at-exact-window-end",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut good_conn_exact =
        MockServerConnection::new(good_peer.clone(), encode_frame(&good_req_exact.to_json()?)?);
    assert!(matches!(
        server.handle_connection(
            &mut good_conn_exact,
            &FixedMonoClock(11_000),
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?,
        HostConnectionOutcome::Executed(_)
    ));
    assert_eq!(audit.events().len(), 19);
    assert_eq!(
        audit.events()[16],
        HostAuditEvent::PeerRejectionsCoalesced {
            suppressed_count: 1,
            window_start_micros: 10_000,
            flushed_at_micros: 11_000,
        }
    );

    // Non-monotonic clock rewind (now < window_start) flushes cleanly rather than stalling suppression.
    for offset in [0_u64, 10, 20] {
        let mut rogue = MockServerConnection::new(rogue_peer.clone(), Vec::new());
        assert!(matches!(
            server.handle_connection(
                &mut rogue,
                &FixedMonoClock(20_000 + offset),
                &auth_ctx,
                &mut replay,
                &rev,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit,
            ),
            Err(HostError::UnauthorizedPeer)
        ));
    }
    let good_req_rewind = make_signed_request(
        "req-after-clock-rewind",
        &spec.tenant_id,
        &spec.operation_id,
        &spec.step_id,
        &spec.target_id,
        "adapter-01",
        &spec.executor_id,
        &spec.lease_id,
        plan_digest,
        TypedHostAction::InspectFacts,
        params_from(&[("scope", JsonValue::String(String::from("system-summary")))]),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut good_conn_rewind =
        MockServerConnection::new(good_peer, encode_frame(&good_req_rewind.to_json()?)?);
    assert!(matches!(
        server.handle_connection(
            &mut good_conn_rewind,
            &FixedMonoClock(19_000),
            &auth_ctx,
            &mut replay,
            &rev,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut audit,
        )?,
        HostConnectionOutcome::Executed(_)
    ));
    assert_eq!(
        audit.events()[21],
        HostAuditEvent::PeerRejectionsCoalesced {
            suppressed_count: 1,
            window_start_micros: 20_000,
            flushed_at_micros: 19_000,
        }
    );

    Ok(())
}

#[test]
fn reboot_policy_fails_closed_by_default_and_enforces_delay_bounds() -> TestResult {
    let default_policy = HostCommandPolicy::default();
    assert!(!default_policy.reboot.allow_schedule_reboot);
    assert_eq!(default_policy.reboot.max_delay_secs, 0);
    default_policy.validate()?;

    let reboot_zero = params_from(&[
        ("checkpoint_id", JsonValue::String(String::from("chk-0"))),
        ("delay_secs", JsonValue::Int(0)),
        ("reason_code", JsonValue::String(String::from("patch"))),
    ]);
    let reboot_60 = params_from(&[
        ("checkpoint_id", JsonValue::String(String::from("chk-60"))),
        ("delay_secs", JsonValue::Int(60)),
        ("reason_code", JsonValue::String(String::from("patch"))),
    ]);
    let reboot_61 = params_from(&[
        ("checkpoint_id", JsonValue::String(String::from("chk-61"))),
        ("delay_secs", JsonValue::Int(61)),
        ("reason_code", JsonValue::String(String::from("patch"))),
    ]);

    // Default HostCommandPolicy fails closed for ScheduleReboot even with delay_secs == 0.
    assert!(matches!(
        TypedHostCommand::parse(
            TypedHostAction::ScheduleReboot,
            &reboot_zero,
            &default_policy
        ),
        Err(HostError::InvalidCommandParams(_))
    ));

    // Constructor and manual-struct validation reject out-of-range or inconsistent policies.
    assert!(matches!(
        RebootPolicy::allow_up_to(MAX_REBOOT_DELAY_SECS + 1),
        Err(HostError::InvalidServerConfig(_))
    ));
    let invalid_disabled_with_delay = RebootPolicy {
        allow_schedule_reboot: false,
        max_delay_secs: 10,
    };
    assert!(matches!(
        invalid_disabled_with_delay.validate(),
        Err(HostError::InvalidServerConfig(_))
    ));
    let invalid_over_max = RebootPolicy {
        allow_schedule_reboot: true,
        max_delay_secs: MAX_REBOOT_DELAY_SECS + 1,
    };
    assert!(matches!(
        invalid_over_max.validate(),
        Err(HostError::InvalidServerConfig(_))
    ));

    // HostAdapterServer::new enforces invalid RebootPolicy fail-closed at startup.
    let peer = PeerIdentity::Unix {
        uid: 4200,
        gid: 4200,
    };
    let acl = HostIpcAclPolicy::for_executor(
        String::from("worker-exec-01"),
        BTreeSet::from([peer.clone()]),
    )?;
    for bad_reboot_policy in [invalid_disabled_with_delay, invalid_over_max] {
        assert!(matches!(
            HostAdapterServer::new(HostAdapterServerConfig {
                client_acl: acl.clone(),
                max_concurrent_connections: 1,
                request_deadline_micros: 1_000_000,
                send_error_frame_on_post_acl_denial: true,
                command_policy: HostCommandPolicy::default().with_reboot(bad_reboot_policy),
                peer_rejection_audit: PeerRejectionAuditPolicy::default(),
            }),
            Err(HostError::InvalidServerConfig(_))
        ));
    }

    // Explicit RebootPolicy::allow_up_to(60) admits delay_secs <= 60 and rejects delay_secs > 60.
    let bounded_policy = HostCommandPolicy::default().with_reboot(RebootPolicy::allow_up_to(60)?);
    assert!(
        TypedHostCommand::parse(
            TypedHostAction::ScheduleReboot,
            &reboot_zero,
            &bounded_policy
        )
        .is_ok()
    );
    assert!(
        TypedHostCommand::parse(TypedHostAction::ScheduleReboot, &reboot_60, &bounded_policy)
            .is_ok()
    );
    assert!(matches!(
        TypedHostCommand::parse(TypedHostAction::ScheduleReboot, &reboot_61, &bounded_policy),
        Err(HostError::InvalidCommandParams(_))
    ));

    // End-to-end through HostAdapterServer: default policy denies ScheduleReboot before backend
    // execution, whereas explicit RebootPolicy::allow_up_to(60) executes delay_secs == 60 and
    // denies delay_secs == 61.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-reboot-policy", suite);
    let mut base_spec = TestWorkItemSpec::observe_default()?;
    base_spec.action_kind = ActionKind::Converge;
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        base_spec.lease_id.clone(),
        base_spec.tenant_id.clone(),
        base_spec.operation_id.clone(),
        base_spec.step_id.clone(),
        base_spec.target_id.clone(),
        base_spec.executor_id.clone(),
        base_spec.lease_window,
    )?);
    let target_id = base_spec.target_id.clone();
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };

    let srv_default = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: acl.clone(),
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let srv_bounded = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: acl,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: bounded_policy,
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;

    let spec_60 = base_spec
        .clone()
        .with_step_commitment(TypedHostAction::ScheduleReboot, &reboot_60)?;
    let (_, pd_60) = build_verified_work_item(&spec_60, BASE_NOW_UNIX)?;
    let verifier_60 = StubWorkItemVerifier {
        spec: spec_60.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_60 = WorkItemStepReverifier::new(&verifier_60, &wall_clock);
    let req_60_denied = make_signed_request(
        "req-reboot-default-deny",
        &spec_60.tenant_id,
        &spec_60.operation_id,
        &spec_60.step_id,
        &spec_60.target_id,
        "adapter-01",
        &spec_60.executor_id,
        &spec_60.lease_id,
        pd_60,
        TypedHostAction::ScheduleReboot,
        reboot_60.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn_deny =
        MockServerConnection::new(peer.clone(), encode_frame(&req_60_denied.to_json()?)?);
    let mut replay = HostIpcReplayGuard::new();
    let mut backend_deny = RecordingBackend::ok(
        HostStepOutcome::RebootRequired,
        sha512_of(b"reboot-ev")?,
        None,
    );
    let mut audit = InMemoryHostAuditSink::new();
    let deny_outcome = srv_default.handle_connection(
        &mut conn_deny,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay,
        &rev_60,
        &mut backend_deny,
        &CryptoEvidenceHasher,
        &mut audit,
    )?;
    assert!(matches!(
        deny_outcome,
        HostConnectionOutcome::RefusedOrFailed(ref resp)
            if resp.outcome == HostStepOutcome::Refused
                && resp.detail_code.as_deref() == Some(DETAIL_CODE_INVALID_COMMAND_PARAMS)
    ));
    assert_eq!(backend_deny.calls, 0);

    let req_60_ok = make_signed_request(
        "req-reboot-bounded-ok",
        &spec_60.tenant_id,
        &spec_60.operation_id,
        &spec_60.step_id,
        &spec_60.target_id,
        "adapter-01",
        &spec_60.executor_id,
        &spec_60.lease_id,
        pd_60,
        TypedHostAction::ScheduleReboot,
        reboot_60,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn_ok = MockServerConnection::new(peer.clone(), encode_frame(&req_60_ok.to_json()?)?);
    let mut replay_ok = HostIpcReplayGuard::new();
    let mut backend_ok = RecordingBackend::ok(
        HostStepOutcome::RebootRequired,
        sha512_of(b"reboot-ok-ev")?,
        None,
    );
    assert!(matches!(
        srv_bounded.handle_connection(
            &mut conn_ok,
            &FixedMonoClock(1_000),
            &auth_ctx,
            &mut replay_ok,
            &rev_60,
            &mut backend_ok,
            &CryptoEvidenceHasher,
            &mut audit,
        )?,
        HostConnectionOutcome::Executed(HostStepResponse {
            outcome: HostStepOutcome::RebootRequired,
            ..
        })
    ));
    assert_eq!(backend_ok.calls, 1);

    let spec_61 = base_spec.with_step_commitment(TypedHostAction::ScheduleReboot, &reboot_61)?;
    let (_, pd_61) = build_verified_work_item(&spec_61, BASE_NOW_UNIX)?;
    let verifier_61 = StubWorkItemVerifier {
        spec: spec_61.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_61 = WorkItemStepReverifier::new(&verifier_61, &wall_clock);
    let req_61 = make_signed_request(
        "req-reboot-bounded-exceed",
        &spec_61.tenant_id,
        &spec_61.operation_id,
        &spec_61.step_id,
        &spec_61.target_id,
        "adapter-01",
        &spec_61.executor_id,
        &spec_61.lease_id,
        pd_61,
        TypedHostAction::ScheduleReboot,
        reboot_61,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let mut conn_61 = MockServerConnection::new(peer, encode_frame(&req_61.to_json()?)?);
    let mut replay_61 = HostIpcReplayGuard::new();
    let mut backend_61 = RecordingBackend::ok(
        HostStepOutcome::RebootRequired,
        sha512_of(b"reboot-61-ev")?,
        None,
    );
    let exceed_outcome = srv_bounded.handle_connection(
        &mut conn_61,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay_61,
        &rev_61,
        &mut backend_61,
        &CryptoEvidenceHasher,
        &mut audit,
    )?;
    assert!(matches!(
        exceed_outcome,
        HostConnectionOutcome::RefusedOrFailed(ref resp)
            if resp.outcome == HostStepOutcome::Refused
                && resp.detail_code.as_deref() == Some(DETAIL_CODE_INVALID_COMMAND_PARAMS)
    ));
    assert_eq!(backend_61.calls, 0);

    Ok(())
}

#[test]
fn secondary_audit_and_response_write_failures_increment_server_counters() -> TestResult {
    struct SelectiveFailingSink {
        fail_on: fn(&HostAuditEvent) -> bool,
    }
    impl HostAuditSink for SelectiveFailingSink {
        fn record(&mut self, event: HostAuditEvent) -> Result<(), HostError> {
            if (self.fail_on)(&event) {
                Err(HostError::AuditFailure("injected secondary sink failure"))
            } else {
                Ok(())
            }
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-secondary-stats", suite);
    let peer = PeerIdentity::Unix {
        uid: 4300,
        gid: 4300,
    };
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            String::from("worker-exec-01"),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    assert_eq!(
        server.secondary_failure_stats(),
        HostSecondaryFailureStats {
            secondary_audit_failures: 0,
            secondary_response_write_failures: 0,
            secondary_denial_write_failures: 0,
        }
    );

    let obs_params = params_from(&[("scope", JsonValue::String(String::from("system-summary")))]);
    let spec = TestWorkItemSpec::observe_default()?
        .with_step_commitment(TypedHostAction::InspectFacts, &obs_params)?;
    let (_, plan_digest) = build_verified_work_item(&spec, BASE_NOW_UNIX)?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier_ok = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_ok = WorkItemStepReverifier::new(&verifier_ok, &wall_clock);
    let verifier_fail = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: true,
    };
    let rev_fail = WorkItemStepReverifier::new(&verifier_fail, &wall_clock);

    let make_req_frame = |req_id: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let req = make_signed_request(
            req_id,
            &spec.tenant_id,
            &spec.operation_id,
            &spec.step_id,
            &spec.target_id,
            "adapter-01",
            &spec.executor_id,
            &spec.lease_id,
            plan_digest,
            TypedHostAction::InspectFacts,
            obs_params.clone(),
            BASE_NOW_UNIX - 20,
            BASE_NOW_UNIX + 200,
            suite,
            &ipc_signing,
        )?;
        Ok(encode_frame(&req.to_json()?)?)
    };

    // 1. Failing StepDispatchIntended audit + failing best-effort refusal frame write
    //    increments secondary_response_write_failures while preserving primary AuditFailure.
    let mut conn1 = MockServerConnection::new(peer.clone(), make_req_frame("req-sec-1")?);
    conn1.fail_write = true;
    let mut replay = HostIpcReplayGuard::new();
    let mut backend = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x11; 64]),
        None,
    );
    let mut sink_fail_disp = SelectiveFailingSink {
        fail_on: |e| matches!(e, HostAuditEvent::StepDispatchIntended { .. }),
    };
    assert!(matches!(
        server.handle_connection(
            &mut conn1,
            &FixedMonoClock(1_000),
            &auth_ctx,
            &mut replay,
            &rev_ok,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut sink_fail_disp,
        ),
        Err(HostError::AuditFailure(_))
    ));
    assert_eq!(backend.calls, 0);
    assert_eq!(
        server.secondary_failure_stats(),
        HostSecondaryFailureStats {
            secondary_audit_failures: 0,
            secondary_response_write_failures: 1,
            secondary_denial_write_failures: 0,
        }
    );

    // 2. Failing StepDispatchIntended audit + failing refusal response synthesis also
    //    increments secondary_response_write_failures while preserving primary AuditFailure.
    let mut conn2 = MockServerConnection::new(peer.clone(), make_req_frame("req-sec-2")?);
    assert!(matches!(
        server.handle_connection(
            &mut conn2,
            &FixedMonoClock(1_000),
            &auth_ctx,
            &mut replay,
            &rev_ok,
            &mut backend,
            &FailingEvidenceHasher,
            &mut sink_fail_disp,
        ),
        Err(HostError::AuditFailure(_))
    ));
    assert_eq!(
        server.secondary_failure_stats(),
        HostSecondaryFailureStats {
            secondary_audit_failures: 0,
            secondary_response_write_failures: 2,
            secondary_denial_write_failures: 0,
        }
    );

    // 3. Failing response write after StepExecuted + failing ResponseDeliveryFailed audit
    //    increments secondary_audit_failures while preserving primary Transport error.
    let mut conn3 = MockServerConnection::new(peer.clone(), make_req_frame("req-sec-3")?);
    conn3.fail_write = true;
    let mut sink_fail_delivery = SelectiveFailingSink {
        fail_on: |e| matches!(e, HostAuditEvent::ResponseDeliveryFailed { .. }),
    };
    assert!(matches!(
        server.handle_connection(
            &mut conn3,
            &FixedMonoClock(1_000),
            &auth_ctx,
            &mut replay,
            &rev_ok,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut sink_fail_delivery,
        ),
        Err(HostError::Transport(_))
    ));
    assert_eq!(
        server.secondary_failure_stats(),
        HostSecondaryFailureStats {
            secondary_audit_failures: 1,
            secondary_response_write_failures: 2,
            secondary_denial_write_failures: 0,
        }
    );

    // 4. Failing response write inside emit_synthesized_response + failing ResponseDeliveryFailed
    //    audit increments secondary_audit_failures while preserving primary Transport error.
    let mut conn4 = MockServerConnection::new(peer.clone(), make_req_frame("req-sec-4")?);
    conn4.fail_write = true;
    assert!(matches!(
        server.handle_connection(
            &mut conn4,
            &FixedMonoClock(1_000),
            &auth_ctx,
            &mut replay,
            &rev_fail,
            &mut backend,
            &CryptoEvidenceHasher,
            &mut sink_fail_delivery,
        ),
        Err(HostError::Transport(_))
    ));
    assert_eq!(
        server.secondary_failure_stats(),
        HostSecondaryFailureStats {
            secondary_audit_failures: 2,
            secondary_response_write_failures: 2,
            secondary_denial_write_failures: 0,
        }
    );

    // 5. Failing evidence hashing inside emit_synthesized_response + failing ResponseDeliveryFailed
    //    audit increments secondary_audit_failures while preserving primary hasher error.
    let mut conn5 = MockServerConnection::new(peer, make_req_frame("req-sec-5")?);
    assert!(matches!(
        server.handle_connection(
            &mut conn5,
            &FixedMonoClock(1_000),
            &auth_ctx,
            &mut replay,
            &rev_fail,
            &mut backend,
            &FailingEvidenceHasher,
            &mut sink_fail_delivery,
        ),
        Err(HostError::Transport(_))
    ));
    assert_eq!(
        server.secondary_failure_stats(),
        HostSecondaryFailureStats {
            secondary_audit_failures: 3,
            secondary_response_write_failures: 2,
            secondary_denial_write_failures: 0,
        }
    );

    Ok(())
}

#[test]
fn secondary_denial_frame_write_failures_are_counted_without_masking_primary_denials() -> TestResult
{
    struct SelectiveFailingSink {
        fail_on: fn(&HostAuditEvent) -> bool,
        recorded: Vec<HostAuditEvent>,
    }
    impl HostAuditSink for SelectiveFailingSink {
        fn record(&mut self, event: HostAuditEvent) -> Result<(), HostError> {
            let should_fail = (self.fail_on)(&event);
            self.recorded.push(event);
            if should_fail {
                Err(HostError::AuditFailure("injected denial audit failure"))
            } else {
                Ok(())
            }
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, _ipc_signing) = make_keys("ipc-denial-write-stats", suite);
    let peer = PeerIdentity::Unix {
        uid: 4301,
        gid: 4301,
    };
    let unauthorized_peer = PeerIdentity::Unix {
        uid: 9999,
        gid: 9999,
    };
    let obs_params = params_from(&[("scope", JsonValue::String(String::from("system-summary")))]);
    let spec = TestWorkItemSpec::observe_default()?
        .with_step_commitment(TypedHostAction::InspectFacts, &obs_params)?;
    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            spec.executor_id.clone(),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 1,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let server_no_denial_frame = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::for_executor(
            spec.executor_id.clone(),
            BTreeSet::from([peer.clone()]),
        )?,
        max_concurrent_connections: 1,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: false,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;
    let lease_lookup = InMemoryHostIpcLeaseLookup::single(HostIpcLeaseBinding::new(
        spec.lease_id.clone(),
        spec.tenant_id.clone(),
        spec.operation_id.clone(),
        spec.step_id.clone(),
        spec.target_id.clone(),
        spec.executor_id.clone(),
        spec.lease_window,
    )?);
    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &spec.target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };
    let verifier_ok = StubWorkItemVerifier {
        spec: spec.clone(),
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_ok = WorkItemStepReverifier::new(&verifier_ok, &wall_clock);
    let mut replay = HostIpcReplayGuard::new();
    let mut backend = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x22; 64]),
        None,
    );
    let malformed_frame = encode_frame(&JsonValue::String(String::from("not-a-request-object")))?;

    // 0. Unauthorized peers are rejected before any read or denial-frame write, even with
    //    `fail_write = true`, so `secondary_denial_write_failures` stays 0.
    {
        let mut conn = MockServerConnection::new(unauthorized_peer, malformed_frame.clone());
        conn.fail_write = true;
        let mut audit = InMemoryHostAuditSink::new();
        assert!(matches!(
            server.handle_connection(
                &mut conn,
                &FixedMonoClock(1_000),
                &auth_ctx,
                &mut replay,
                &rev_ok,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit,
            ),
            Err(HostError::UnauthorizedPeer)
        ));
        assert!(conn.closed);
        assert!(conn.written_frames.is_empty());
        assert_eq!(
            server.secondary_failure_stats(),
            HostSecondaryFailureStats::default()
        );
    }

    // --- Site 1: Concurrency saturation denial ---
    {
        let _permit = server.connection_limiter().try_acquire()?;

        // 1a. Audit failure only (denial frame write succeeds): returns AuditFailure,
        //     counter remains 0, denial frame is written, connection closed.
        let mut conn_audit_only = MockServerConnection::new(peer.clone(), Vec::new());
        let mut sink_fail = SelectiveFailingSink {
            fail_on: |e| matches!(e, HostAuditEvent::RequestDenied { .. }),
            recorded: Vec::new(),
        };
        assert!(matches!(
            server.handle_connection(
                &mut conn_audit_only,
                &FixedMonoClock(1_000),
                &auth_ctx,
                &mut replay,
                &rev_ok,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut sink_fail,
            ),
            Err(HostError::AuditFailure(_))
        ));
        assert!(conn_audit_only.closed);
        assert_eq!(conn_audit_only.written_frames.len(), 1);
        assert_eq!(sink_fail.recorded.len(), 1);
        assert_eq!(
            server.secondary_failure_stats(),
            HostSecondaryFailureStats {
                secondary_audit_failures: 0,
                secondary_response_write_failures: 0,
                secondary_denial_write_failures: 0,
            }
        );

        // 1b. Write failure only (audit succeeds): returns ConcurrencyLimitExceeded,
        //     protected RequestDenied audit event recorded, counter increments to 1.
        let mut conn_write_only = MockServerConnection::new(peer.clone(), Vec::new());
        conn_write_only.fail_write = true;
        let mut audit_ok = InMemoryHostAuditSink::new();
        assert_eq!(
            server.handle_connection(
                &mut conn_write_only,
                &FixedMonoClock(1_000),
                &auth_ctx,
                &mut replay,
                &rev_ok,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit_ok,
            ),
            Err(HostError::ConcurrencyLimitExceeded)
        );
        assert!(conn_write_only.closed);
        assert!(conn_write_only.written_frames.is_empty());
        assert_eq!(audit_ok.events().len(), 1);
        assert!(matches!(
            audit_ok.events()[0],
            HostAuditEvent::RequestDenied { .. }
        ));
        assert_eq!(
            server.secondary_failure_stats(),
            HostSecondaryFailureStats {
                secondary_audit_failures: 0,
                secondary_response_write_failures: 0,
                secondary_denial_write_failures: 1,
            }
        );

        // 1c. Combined audit + write failure: primary AuditFailure preserved AND counter increments to 2.
        let mut conn_both = MockServerConnection::new(peer.clone(), Vec::new());
        conn_both.fail_write = true;
        let mut sink_fail_both = SelectiveFailingSink {
            fail_on: |e| matches!(e, HostAuditEvent::RequestDenied { .. }),
            recorded: Vec::new(),
        };
        assert!(matches!(
            server.handle_connection(
                &mut conn_both,
                &FixedMonoClock(1_000),
                &auth_ctx,
                &mut replay,
                &rev_ok,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut sink_fail_both,
            ),
            Err(HostError::AuditFailure(_))
        ));
        assert!(conn_both.closed);
        assert_eq!(sink_fail_both.recorded.len(), 1);
        assert_eq!(
            server.secondary_failure_stats(),
            HostSecondaryFailureStats {
                secondary_audit_failures: 0,
                secondary_response_write_failures: 0,
                secondary_denial_write_failures: 2,
            }
        );
    }

    // 1d. Saturation with send_error_frame_on_post_acl_denial = false never attempts a write.
    {
        let _permit = server_no_denial_frame.connection_limiter().try_acquire()?;
        let mut conn = MockServerConnection::new(peer.clone(), Vec::new());
        conn.fail_write = true;
        let mut audit = InMemoryHostAuditSink::new();
        assert_eq!(
            server_no_denial_frame.handle_connection(
                &mut conn,
                &FixedMonoClock(1_000),
                &auth_ctx,
                &mut replay,
                &rev_ok,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit,
            ),
            Err(HostError::ConcurrencyLimitExceeded)
        );
        assert!(conn.closed);
        assert_eq!(
            server_no_denial_frame.secondary_failure_stats(),
            HostSecondaryFailureStats::default()
        );
    }

    // --- Site 2: Post-ACL admission/authorization refusal ---
    // 2a. Audit failure only (denial frame write succeeds): returns AuditFailure,
    //     counter remains at 2, denial frame is written, connection closed.
    {
        let mut conn_audit_only = MockServerConnection::new(peer.clone(), malformed_frame.clone());
        let mut sink_fail = SelectiveFailingSink {
            fail_on: |e| matches!(e, HostAuditEvent::RequestDenied { .. }),
            recorded: Vec::new(),
        };
        assert!(matches!(
            server.handle_connection(
                &mut conn_audit_only,
                &FixedMonoClock(1_000),
                &auth_ctx,
                &mut replay,
                &rev_ok,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut sink_fail,
            ),
            Err(HostError::AuditFailure(_))
        ));
        assert!(conn_audit_only.closed);
        assert_eq!(conn_audit_only.written_frames.len(), 1);
        assert_eq!(sink_fail.recorded.len(), 1);
        assert_eq!(
            server.secondary_failure_stats(),
            HostSecondaryFailureStats {
                secondary_audit_failures: 0,
                secondary_response_write_failures: 0,
                secondary_denial_write_failures: 2,
            }
        );
    }

    // 2b. Write failure only (audit succeeds): returns Execution error, protected
    //     RequestDenied audit event recorded, counter increments to 3.
    {
        let mut conn_write_only = MockServerConnection::new(peer.clone(), malformed_frame.clone());
        conn_write_only.fail_write = true;
        let mut audit_ok = InMemoryHostAuditSink::new();
        assert!(matches!(
            server.handle_connection(
                &mut conn_write_only,
                &FixedMonoClock(1_000),
                &auth_ctx,
                &mut replay,
                &rev_ok,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit_ok,
            ),
            Err(HostError::Execution(_))
        ));
        assert!(conn_write_only.closed);
        assert!(conn_write_only.written_frames.is_empty());
        assert_eq!(audit_ok.events().len(), 1);
        assert!(matches!(
            audit_ok.events()[0],
            HostAuditEvent::RequestDenied { .. }
        ));
        assert_eq!(
            server.secondary_failure_stats(),
            HostSecondaryFailureStats {
                secondary_audit_failures: 0,
                secondary_response_write_failures: 0,
                secondary_denial_write_failures: 3,
            }
        );
    }

    // 2c. Combined audit + write failure: primary AuditFailure preserved AND counter increments to 4.
    {
        let mut conn_both = MockServerConnection::new(peer.clone(), malformed_frame.clone());
        conn_both.fail_write = true;
        let mut sink_fail_both = SelectiveFailingSink {
            fail_on: |e| matches!(e, HostAuditEvent::RequestDenied { .. }),
            recorded: Vec::new(),
        };
        assert!(matches!(
            server.handle_connection(
                &mut conn_both,
                &FixedMonoClock(1_000),
                &auth_ctx,
                &mut replay,
                &rev_ok,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut sink_fail_both,
            ),
            Err(HostError::AuditFailure(_))
        ));
        assert!(conn_both.closed);
        assert_eq!(sink_fail_both.recorded.len(), 1);
        assert_eq!(
            server.secondary_failure_stats(),
            HostSecondaryFailureStats {
                secondary_audit_failures: 0,
                secondary_response_write_failures: 0,
                secondary_denial_write_failures: 4,
            }
        );
    }

    // 2d. Post-ACL refusal with send_error_frame_on_post_acl_denial = false never attempts a write.
    {
        let mut conn = MockServerConnection::new(peer, malformed_frame);
        conn.fail_write = true;
        let mut audit = InMemoryHostAuditSink::new();
        assert!(matches!(
            server_no_denial_frame.handle_connection(
                &mut conn,
                &FixedMonoClock(1_000),
                &auth_ctx,
                &mut replay,
                &rev_ok,
                &mut backend,
                &CryptoEvidenceHasher,
                &mut audit,
            ),
            Err(HostError::Execution(_))
        ));
        assert!(conn.closed);
        assert_eq!(
            server_no_denial_frame.secondary_failure_stats(),
            HostSecondaryFailureStats::default()
        );
    }

    assert_eq!(backend.calls, 0);
    Ok(())
}

#[test]
fn protected_paths_cover_usr_share_container_runtime_k8s_and_chocolatey_subtrees() -> TestResult {
    let digest = sha512_of(b"protected-subtree-regression")?;
    let empty_policy = FileTargetPolicy::default();

    for protected in [
        "/usr/share/polkit-1",
        "/usr/share/polkit-1/rules.d/50-default.rules",
        "/usr/share/dbus-1",
        "/usr/share/dbus-1/system-services/org.example.service",
        "/usr/local/share/polkit-1",
        "/usr/local/share/polkit-1/actions/custom.policy",
        "/usr/local/share/dbus-1",
        "/usr/local/share/dbus-1/system-services/custom.service",
        "/etc/bash_completion.d",
        "/etc/bash_completion.d/munio",
        "/etc/containerd",
        "/etc/containerd/config.toml",
        "/etc/kubernetes",
        "/etc/kubernetes/admin.conf",
        "/etc/cni",
        "/etc/cni/net.d/10-flannel.conflist",
        "/etc/crio",
        "/etc/crio/crio.conf",
        "/private/etc/bash_completion.d/munio",
        "/private/etc/kubernetes/admin.conf",
        "/var/lib/docker",
        "/var/lib/docker/containers/id/config.v2.json",
        "/var/lib/containerd",
        "/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db",
        "/var/lib/kubelet",
        "/var/lib/kubelet/config.yaml",
        "/private/var/lib/docker/volumes/v1",
        "/run/docker.sock",
        "/run/containerd",
        "/run/containerd/containerd.sock",
        "/var/run/docker.sock",
        "/var/run/containerd",
        "/var/run/containerd/containerd.sock",
        "/private/var/run/docker.sock",
        r"C:\ProgramData\chocolatey",
        r"C:\ProgramData\chocolatey\bin\tool.exe",
        r"C:\ProgramData\Chocolatey\lib\pkg\tools\install.ps1",
    ] {
        let parsed = HostFilePath::parse(protected)?;
        assert!(
            parsed.is_protected_system_path(),
            "expected {protected:?} to be classified as protected"
        );
        assert!(
            matches!(
                HostManagedRoot::parse(protected),
                Err(HostError::InvalidServerConfig(_))
            ),
            "expected HostManagedRoot::parse({protected:?}) to fail"
        );
        assert!(
            matches!(
                empty_policy.validate_manage_file(&ManageFileCommand {
                    path: parsed,
                    operation: FileOperation::EnsurePresent,
                    content_sha512: Some(digest),
                    mode_octal: None,
                    owner_id: None,
                    group_id: None,
                }),
                Err(HostError::InvalidCommandParams(_))
            ),
            "expected ManageFile target {protected:?} to be refused"
        );
    }

    // Scoped application-owned sibling directories remain admissible.
    for benign_root in [
        "/usr/share/myapp",
        "/usr/local/share/myapp",
        "/var/lib/myapp",
        "/run/myapp",
        r"C:\ProgramData\MyApp",
    ] {
        let parsed = HostFilePath::parse(benign_root)?;
        assert!(
            !parsed.is_protected_system_path(),
            "expected benign app root {benign_root:?} not to be protected"
        );
        let root = HostManagedRoot::parse(benign_root)?;
        let policy = FileTargetPolicy::new(vec![root]);
        policy.validate()?;
        let child = match parsed.kind() {
            HostPathKind::PosixAbsolute => format!("{benign_root}/config.toml"),
            HostPathKind::WindowsDriveAbsolute => format!(r"{benign_root}\config.toml"),
        };
        policy.validate_manage_file(&ManageFileCommand {
            path: HostFilePath::parse(&child)?,
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(digest),
            mode_octal: None,
            owner_id: None,
            group_id: None,
        })?;
    }

    Ok(())
}

#[test]
fn server_rejects_acl_admitted_peer_impersonating_another_executor() -> TestResult {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (ipc_trusted, ipc_signing) = make_keys("ipc-peer-bind", suite);
    let peer_alpha = PeerIdentity::Unix {
        uid: 4401,
        gid: 4401,
    };
    let peer_beta = PeerIdentity::Unix {
        uid: 4402,
        gid: 4402,
    };

    let server = HostAdapterServer::new(HostAdapterServerConfig {
        client_acl: HostIpcAclPolicy::new(BTreeMap::from([
            (
                String::from("worker-exec-alpha"),
                BTreeSet::from([peer_alpha.clone()]),
            ),
            (
                String::from("worker-exec-beta"),
                BTreeSet::from([peer_beta.clone()]),
            ),
        ]))?,
        max_concurrent_connections: 2,
        request_deadline_micros: 5_000_000,
        send_error_frame_on_post_acl_denial: true,
        command_policy: HostCommandPolicy::default(),
        peer_rejection_audit: PeerRejectionAuditPolicy::default(),
    })?;

    let req_params = params_from(&[("scope", JsonValue::String(String::from("system-summary")))]);
    let commitment = compute_host_step_commitment(TypedHostAction::InspectFacts, &req_params)?;

    let mut spec_alpha = TestWorkItemSpec::observe_default()?;
    spec_alpha.executor_id = String::from("worker-exec-alpha");
    spec_alpha.lease_id = String::from("lease-alpha-01");
    spec_alpha.step_commitment = Some(commitment);
    let (_, plan_digest_alpha) = build_verified_work_item(&spec_alpha, BASE_NOW_UNIX)?;

    let mut spec_beta = TestWorkItemSpec::observe_default()?;
    spec_beta.executor_id = String::from("worker-exec-beta");
    spec_beta.lease_id = String::from("lease-beta-01");
    spec_beta.step_commitment = Some(commitment);
    let (_, plan_digest_beta) = build_verified_work_item(&spec_beta, BASE_NOW_UNIX)?;

    let req_alpha = make_signed_request(
        "req-peer-exec-alpha-01",
        &spec_alpha.tenant_id,
        &spec_alpha.operation_id,
        &spec_alpha.step_id,
        &spec_alpha.target_id,
        "adapter-01",
        &spec_alpha.executor_id,
        &spec_alpha.lease_id,
        plan_digest_alpha,
        TypedHostAction::InspectFacts,
        req_params.clone(),
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;
    let req_beta = make_signed_request(
        "req-peer-exec-beta-01",
        &spec_beta.tenant_id,
        &spec_beta.operation_id,
        &spec_beta.step_id,
        &spec_beta.target_id,
        "adapter-01",
        &spec_beta.executor_id,
        &spec_beta.lease_id,
        plan_digest_beta,
        TypedHostAction::InspectFacts,
        req_params,
        BASE_NOW_UNIX - 20,
        BASE_NOW_UNIX + 200,
        suite,
        &ipc_signing,
    )?;

    let mut lease_lookup = InMemoryHostIpcLeaseLookup::new();
    lease_lookup.insert(HostIpcLeaseBinding::new(
        spec_alpha.lease_id.clone(),
        spec_alpha.tenant_id.clone(),
        spec_alpha.operation_id.clone(),
        spec_alpha.step_id.clone(),
        spec_alpha.target_id.clone(),
        spec_alpha.executor_id.clone(),
        spec_alpha.lease_window,
    )?);
    lease_lookup.insert(HostIpcLeaseBinding::new(
        spec_beta.lease_id.clone(),
        spec_beta.tenant_id.clone(),
        spec_beta.operation_id.clone(),
        spec_beta.step_id.clone(),
        spec_beta.target_id.clone(),
        spec_beta.executor_id.clone(),
        spec_beta.lease_window,
    )?);

    let wall_clock = FixedHostIpcClock::new(BASE_NOW_UNIX, 5);
    let target_id = spec_alpha.target_id.clone();
    let auth_ctx = HostIpcAuthContext {
        local_target_id: &target_id,
        local_adapter_host_id: "adapter-01",
        lease_lookup: &lease_lookup,
        clock_provider: &wall_clock,
        trusted_max_lease_duration_secs: MAX_EXECUTION_LEASE_DURATION_SECS,
        crypto_profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: suite,
        profile_epoch: 0,
        profile_selection: None,
        profile_exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        trusted_keys: &ipc_trusted,
        signature_verifier: &TestVerifier,
    };

    let mut replay = HostIpcReplayGuard::new();
    let frame_beta = encode_frame(&req_beta.to_json()?)?;
    let frame_alpha = encode_frame(&req_alpha.to_json()?)?;

    // 1. peer_alpha (ACL-admitted for worker-exec-alpha) submits a validly signed request for
    //    worker-exec-beta -> rejected fail-closed with sanitized wire error, zero backend calls,
    //    and zero replay consumption.
    let verifier_beta = StubWorkItemVerifier {
        spec: spec_beta,
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_beta = WorkItemStepReverifier::new(&verifier_beta, &wall_clock);
    let mut impersonation_conn = MockServerConnection::new(peer_alpha.clone(), frame_beta.clone());
    let mut backend = RecordingBackend::ok(
        HostStepOutcome::Applied,
        Sha512Digest::from_bytes([0x55; 64]),
        None,
    );
    let mut audit = InMemoryHostAuditSink::new();
    let err = server.handle_connection(
        &mut impersonation_conn,
        &FixedMonoClock(1_000),
        &auth_ctx,
        &mut replay,
        &rev_beta,
        &mut backend,
        &CryptoEvidenceHasher,
        &mut audit,
    );
    assert!(matches!(
        err,
        Err(HostError::Execution(ExecutionError::AuthDenied(_)))
    ));
    assert!(impersonation_conn.closed);
    assert_eq!(backend.calls, 0);
    assert!(replay.is_empty());
    assert_eq!(impersonation_conn.written_frames.len(), 1);
    assert_eq!(
        decode_wire_error_frame(&impersonation_conn.written_frames[0])?,
        WIRE_ERROR_REQUEST_DENIED
    );
    assert!(audit.events().iter().any(|ev| matches!(
        ev,
        HostAuditEvent::RequestDenied {
            wire_reason,
            ..
        } if *wire_reason == WIRE_ERROR_REQUEST_DENIED
    )));

    // 2. peer_beta submits the exact same signed request for worker-exec-beta -> succeeds.
    let mut beta_conn = MockServerConnection::new(peer_beta, frame_beta);
    let beta_outcome = server.handle_connection(
        &mut beta_conn,
        &FixedMonoClock(2_000),
        &auth_ctx,
        &mut replay,
        &rev_beta,
        &mut backend,
        &CryptoEvidenceHasher,
        &mut audit,
    )?;
    assert!(matches!(beta_outcome, HostConnectionOutcome::Executed(_)));
    assert!(beta_conn.closed);
    assert_eq!(backend.calls, 1);

    // 3. peer_alpha submits its own signed request for worker-exec-alpha -> succeeds.
    let verifier_alpha = StubWorkItemVerifier {
        spec: spec_alpha,
        verify_now_unix: BASE_NOW_UNIX,
        fail: false,
    };
    let rev_alpha = WorkItemStepReverifier::new(&verifier_alpha, &wall_clock);
    let mut alpha_conn = MockServerConnection::new(peer_alpha, frame_alpha);
    let alpha_outcome = server.handle_connection(
        &mut alpha_conn,
        &FixedMonoClock(3_000),
        &auth_ctx,
        &mut replay,
        &rev_alpha,
        &mut backend,
        &CryptoEvidenceHasher,
        &mut audit,
    )?;
    assert!(matches!(alpha_outcome, HostConnectionOutcome::Executed(_)));
    assert!(alpha_conn.closed);
    assert_eq!(backend.calls, 2);
    Ok(())
}

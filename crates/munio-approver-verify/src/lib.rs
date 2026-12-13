//! Pure signing-free tenant hardware quorum verification, authenticated enrollment validation,
//! independent `CompiledPlan` verification, and replay consumption for Munio.
//!
//! This `#![no_std]` (`alloc`) crate carries **zero** private-key or signing dependencies (it does
//! not depend on `munio-custody` or `munio-approver`) so workspace executors and control-plane
//! verification services can independently verify human hardware quorums without ever linking
//! ceremony signing logic.
//!
//! It provides:
//! - signer-independent canonical [`subject::AuthorizationSubject`] (binding concrete
//!   [`munio_crypto::registry::SignatureDomain`]), typed [`subject::ExecutionWindow`], and
//!   per-human [`subject::ApproverAttestation`] MCJ-1 encoding and closed-schema decoding,
//! - hardware-custody enforcement, governance-authenticated & device-attested
//!   [`enrollment::VerifiedApproverEnrollment`], immutable principal-sorted
//!   [`enrollment::ApproverSetSnapshot`] (constructible exclusively via
//!   [`enrollment::ApproverSetSnapshot::verify_signed`]), and tenant-bound pinned
//!   [`enrollment::ApprovalPolicy`],
//! - pure [`plan::CeremonyState`], [`plan::IndependentPlanView`], and independent
//!   `CompiledPlan` digest/scope/window/content/impact verification,
//! - executor-side [`verifier::verify_quorum`], opaque [`verifier::VerifiedQuorum`] enforcing both
//!   subject validity (`issued_at <= now < expires_at`) and scheduled [`subject::ExecutionWindow`]
//!   (`start_unix_secs <= now < end_unix_secs`), and logical [`verifier::ReplayStore`] /
//!   [`verifier::ReplayGuard`].
//!
//! # Example
//!
//! ```
//! use munio_approver_verify::subject::{ExecutionWindow, ImpactClass, QuorumSpec};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let quorum = QuorumSpec::new(2, 3)?;
//! assert_eq!(quorum.required(), 2);
//! assert_eq!(quorum.eligible(), 3);
//! let window = ExecutionWindow::new(1_700_000_000, 1_700_003_600, Some("maint-1".into()))?;
//! assert!(window.contains(1_700_000_000));
//! assert!(!window.contains(1_700_003_600));
//! assert!(ImpactClass::Destructive.requires_tenant_quorum());
//! assert!(!ImpactClass::Observe.requires_tenant_quorum());
//! # Ok(())
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod activation;
pub mod enrollment;
pub mod error;
pub mod plan;
pub mod subject;
pub mod verifier;

#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::collections::BTreeMap;
    use std::error::Error as _;
    use std::format;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    use munio_contracts::digest::{Sha256Digest, Sha512Digest};
    use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
    use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT};
    use munio_contracts::plan::{
        ActionKind, CompiledPlan, PLAN_SCHEMA_VERSION, PlanAction, PlanSnapshot,
    };
    use munio_crypto::digest::{try_sha256, try_sha512, try_sha512_parts};
    use munio_crypto::registry::{
        AssuranceLabel, CryptoPolicyError, CryptoProfile, ExceptionScope, SignatureDomain,
        SignatureSuite, SuiteId,
    };
    use munio_crypto::roles::SignatureVerifier;
    use munio_crypto::verify::{
        CoSignatureEnvelope, ComponentSignature, FailClosedGovernanceVerifier, GovernanceTrustRoot,
        GovernanceTrustRootEntry, GovernanceTrustRootRegister, GovernanceVerifyError,
        TrustedComponentKey, VerifyError, encode_profile_exception_record,
        encode_profile_selection_record, encode_signature_preimage, signature_context,
        verify_profile_exception_envelope, verify_profile_selection_envelope,
    };
    use munio_kernel::KernelError;
    use munio_kernel::quorum::MAX_QUORUM_APPROVERS;

    use crate::activation::{
        DeviceActivationAssertion, HARDWARE_ACTIVATION_DIGEST_DOMAIN, HARDWARE_ACTIVATION_DOMAIN,
        activation_signature_context, encode_activation_assertion_preimage,
        verify_device_activation_assertion,
    };
    use crate::enrollment::{
        APPROVAL_POLICY_DOMAIN, APPROVER_OBJECT_SCHEMA_VERSION, APPROVER_SET_AUTH_DOMAIN,
        APPROVER_SET_DOMAIN, ApprovalPolicy, ApprovalPolicyInput, ApproverEnrollment,
        ApproverSetSnapshot, ComponentCustody, ComponentCustodyRecord, DEVICE_ATTESTATION_DOMAIN,
        DeviceAttestationVerifier, ENROLLMENT_AUTH_DOMAIN, ENROLLMENT_BINDING_DOMAIN,
        EnrolledComponentKey, FailClosedDeviceAttestationVerifier, HardwareActivationPolicy,
        HardwareDeviceAttestationEvidence, HardwarePinPolicy, HardwarePresencePolicy,
        MAX_ACTIVATION_AGE_SECS, MAX_SUBJECT_VALIDITY_SECS, SignedApproverEnrollment,
        VerifiedApproverEnrollment, encode_approver_set_auth_subject,
        encode_enrollment_auth_subject,
    };
    use crate::error::{ApproverError, HARDWARE_PROFILE_UNAVAILABLE_CODE};
    use crate::plan::{
        ActionImpactClassifier, CeremonyState, ConservativeImpactClassifier,
        EXECUTION_WINDOW_DOMAIN, QuorumRequirement, TARGET_SCOPE_DOMAIN,
        compute_target_scope_digests, compute_window_digest, derive_minimum_impact_class,
        derive_minimum_impact_class_with_classifier, evaluate_quorum_requirement,
        evaluate_quorum_requirement_with_classifier, extract_plan_content_digests,
        parse_plan_execution_window, verify_and_render_plan,
        verify_and_render_plan_with_classifier,
    };
    use crate::subject::{
        APPROVER_ATTESTATION_DOMAIN, AUTHORIZATION_SUBJECT_DOMAIN,
        AUTHORIZATION_SUBJECT_SCHEMA_VERSION, ApproverAttestation, AttestationSubjectType,
        AuthorityScope, AuthorizationSubject, AuthorizationSubjectInput, ExecutionWindow,
        ImpactClass, MAX_CEREMONY_TOKEN_LEN, MAX_SUBJECT_LIST_ITEMS, QuorumSpec,
    };
    use crate::verifier::{
        ReplayGuard, ReplayKey, ReplayStore, SignedApproval, SubjectPolicyExpectations,
        TrustedEpochFloors, VerificationContext, validate_subject_policy_compatibility,
        validate_subject_window_and_epochs, verify_quorum,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct TestVerifier;

    impl TestVerifier {
        fn derive_pk(algorithm: &str, secret: &[u8]) -> Vec<u8> {
            try_sha512_parts(&[b"verify-pk", algorithm.as_bytes(), secret])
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
                b"verify-sig",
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
            keys: &[(String, String, Vec<u8>)],
        ) -> Result<CoSignatureEnvelope, Box<dyn std::error::Error>> {
            let subject_sha256 = try_sha256(&canonical_subject)?;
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

    struct TestDeviceAttestationVerifier {
        expected_root_der: Vec<u8>,
    }

    impl TestDeviceAttestationVerifier {
        fn new() -> Self {
            Self {
                expected_root_der: b"TRUSTED-HSM-ROOT-CA-DER".to_vec(),
            }
        }

        fn make_statement(
            tenant_id: &TenantId,
            principal_id: &PrincipalId,
            component: &EnrolledComponentKey,
        ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let d = try_sha512_parts(&[
                b"hw-attest-stmt",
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
                    b"LEAF-DEVICE-CERT-DER".to_vec(),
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
                    "device attestation certificate chain does not anchor to trusted root",
                ));
            }
            let expected_stmt = Self::make_statement(tenant_id, principal_id, component)
                .map_err(|_| ApproverError::CanonicalEncode("failed to derive test statement"))?;
            if evidence.attestation_statement != expected_stmt {
                return Err(ApproverError::EnrollmentAuthenticationFailed(
                    "device attestation statement does not bind enrolled hardware key",
                ));
            }
            Ok(())
        }
    }

    struct GovFixture {
        trust_root: GovernanceTrustRoot,
        signing_keys: Vec<(String, String, Vec<u8>)>,
    }

    fn make_gov_root(epoch: u64, label: &str) -> Result<GovFixture, Box<dyn std::error::Error>> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let mut trusted = Vec::new();
        let mut signing_keys = Vec::new();
        for (idx, alg) in suite.component_algorithms().iter().enumerate() {
            let kid = format!("gov:{label}:{epoch}:{idx}");
            let sk = format!("gov-sk:{label}:{epoch}:{alg}").into_bytes();
            let pk = TestVerifier::derive_pk(alg, &sk);
            trusted.push(TrustedComponentKey {
                algorithm: String::from(*alg),
                key_id: kid.clone(),
                public_key: pk,
            });
            signing_keys.push((String::from(*alg), kid, sk));
        }
        let reg =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: epoch,
                governance_suite: suite,
                trusted_keys: trusted,
            }])?;
        let trust_root = reg
            .resolve_epoch(epoch)
            .ok_or("missing trust root")?
            .clone();
        Ok(GovFixture {
            trust_root,
            signing_keys,
        })
    }

    struct VerifiedMemberFixture {
        verified: VerifiedApproverEnrollment,
        signing_keys: Vec<(String, String, Vec<u8>)>,
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture helper binds enrollment, device attestation, and governance signing"
    )]
    fn make_verified_enrollment(
        tenant_id: &TenantId,
        principal: &str,
        key_id: &str,
        suite: SignatureSuite,
        pq_custody: ComponentCustody,
        revoked: bool,
        gov: &GovFixture,
        device_verifier: &TestDeviceAttestationVerifier,
    ) -> Result<VerifiedMemberFixture, Box<dyn std::error::Error>> {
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
                pq_custody
            };
            let comp = EnrolledComponentKey {
                algorithm: String::from(*alg),
                key_id: comp_kid.clone(),
                public_key: pk,
                custody,
                certified_non_exportable: custody.is_hardware_backed(),
                enforced_pin_policy: if custody.is_hardware_backed() {
                    HardwarePinPolicy::Always
                } else {
                    HardwarePinPolicy::NotApplicable
                },
                enforced_presence_policy: if custody.is_hardware_backed() {
                    HardwarePresencePolicy::AlwaysPerSignature
                } else {
                    HardwarePresencePolicy::NotApplicable
                },
            };
            if custody.is_hardware_backed() {
                device_attestations.push(device_verifier.make_evidence(
                    tenant_id,
                    &principal_id,
                    &comp,
                )?);
            }
            components.push(comp);
            signing_keys.push((String::from(*alg), comp_kid, sk));
        }
        let enrollment = ApproverEnrollment::new(
            principal_id,
            String::from(key_id),
            suite,
            components,
            revoked,
        )?;
        let auth_subject = encode_enrollment_auth_subject(
            tenant_id,
            gov.trust_root.root_epoch(),
            &enrollment,
            &device_attestations,
        )?;
        let governance_envelope = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            gov.trust_root.governance_suite(),
            auth_subject,
            &gov.signing_keys,
        )?;
        let verified = VerifiedApproverEnrollment::verify(
            SignedApproverEnrollment {
                tenant_id: tenant_id.clone(),
                enrollment,
                device_attestations,
                governance_envelope,
            },
            &gov.trust_root,
            0,
            None,
            device_verifier,
            &TestVerifier,
        )?;
        Ok(VerifiedMemberFixture {
            verified,
            signing_keys,
        })
    }

    fn build_signed_snapshot(
        tenant_id: &TenantId,
        verified_enrollments: Vec<VerifiedApproverEnrollment>,
        gov: &GovFixture,
    ) -> Result<ApproverSetSnapshot, Box<dyn std::error::Error>> {
        let raw_enrollments: Vec<ApproverEnrollment> = verified_enrollments
            .iter()
            .map(|v| v.enrollment().clone())
            .collect();
        let (_canonical, digest) =
            ApproverSetSnapshot::canonical_snapshot_bytes(tenant_id, raw_enrollments)?;
        let auth_subject =
            encode_approver_set_auth_subject(tenant_id, gov.trust_root.root_epoch(), digest)?;
        let env = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            gov.trust_root.governance_suite(),
            auth_subject,
            &gov.signing_keys,
        )?;
        Ok(ApproverSetSnapshot::verify_signed(
            tenant_id.clone(),
            verified_enrollments,
            &env,
            &gov.trust_root,
            0,
            None,
            &TestVerifier,
        )?)
    }

    fn sample_tenant() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?)
    }

    fn sample_plan(
        tenant_id: &TenantId,
        window: Option<ExecutionWindow>,
    ) -> Result<CompiledPlan, Box<dyn std::error::Error>> {
        let pkg_digest = try_sha256(b"content:pkg-1")?;
        let mut extra_fields = BTreeMap::new();
        extra_fields.insert(
            String::from("content_digests"),
            JsonValue::Array(vec![JsonValue::String(format!(
                "sha256:{}",
                pkg_digest.to_hex()
            ))]),
        );
        if let Some(w) = window {
            extra_fields.insert(String::from("execution_window"), w.to_json_value()?);
        }
        let snapshot = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant_id.clone(),
            plan_id: String::from("plan:patch-ring-0"),
            actions: vec![
                PlanAction {
                    action_id: String::from("act-observe"),
                    target: String::from("host:srv-01"),
                    kind: ActionKind::Observe,
                    priority: 1,
                    extra_fields: BTreeMap::new(),
                },
                PlanAction {
                    action_id: String::from("act-converge"),
                    target: String::from("host:srv-02"),
                    kind: ActionKind::Converge,
                    priority: 2,
                    extra_fields: BTreeMap::new(),
                },
            ],
            extra_fields,
        };
        Ok(CompiledPlan::from_snapshot(snapshot)?)
    }

    fn default_activation_policy() -> HardwareActivationPolicy {
        HardwareActivationPolicy {
            require_pin: true,
            require_per_signature_presence: true,
            require_certified_non_exportable: true,
            allow_local_sealed_pq_software: true,
            max_activation_age_secs: 60,
        }
    }

    fn build_policy(
        tenant_id: &TenantId,
        m: usize,
        n: usize,
        profile: CryptoProfile,
        suite: SignatureSuite,
        assurance_label: AssuranceLabel,
    ) -> Result<ApprovalPolicy, Box<dyn std::error::Error>> {
        Ok(ApprovalPolicy::new(ApprovalPolicyInput {
            tenant_id: tenant_id.clone(),
            quorum: QuorumSpec::new(m, n)?,
            enforce_requester_separation: true,
            profile,
            suite,
            assurance_label,
            activation_policy: default_activation_policy(),
            max_validity_secs: 3_600,
            min_recovery_generation: 2,
            min_trust_epoch: 3,
            min_revocation_epoch: 4,
            min_profile_epoch: 0,
            min_key_set_epoch: 6,
        })?)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture builder mirrors AuthorizationSubjectInput construction"
    )]
    fn build_subject(
        tenant_id: &TenantId,
        plan: &CompiledPlan,
        snapshot: &ApproverSetSnapshot,
        policy: &ApprovalPolicy,
        requester: &str,
        signature_domain: SignatureDomain,
        impact_class: ImpactClass,
        profile_exception_ref: Option<Sha512Digest>,
        profile_selection_ref: Option<Sha512Digest>,
    ) -> Result<AuthorizationSubject, Box<dyn std::error::Error>> {
        let plan_digest = try_sha256(plan.canonical_bytes())?;
        let secure_plan_digest = try_sha512(plan.canonical_bytes())?;
        let (target_scope_digest, secure_scope_digest) = compute_target_scope_digests(plan)?;
        let content_digests = extract_plan_content_digests(plan)?;
        let window_digest = compute_window_digest(plan)?;
        let p = policy.fields();
        Ok(AuthorizationSubject::new(AuthorizationSubjectInput {
            ceremony_id: String::from("ceremony:2026-001"),
            logical_operation: String::from("op:apply-ring-0"),
            nonce_b64: String::from("YWJjZGVmZ2hpamtsbW5vcA"),
            tenant_id: tenant_id.clone(),
            authority: AuthorityScope::Tenant,
            signature_domain,
            plan_digest,
            secure_plan_digest,
            target_scope_digest,
            secure_scope_digest,
            impact_class,
            content_digests,
            window_digest,
            approval_refs: vec![String::from("CHG-10042")],
            approval_policy_revision: policy.policy_revision(),
            requester: PrincipalId::parse(requester)?,
            issued_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            recovery_generation: p.min_recovery_generation,
            trust_epoch: p.min_trust_epoch,
            revocation_epoch: p.min_revocation_epoch,
            profile_epoch: p.min_profile_epoch,
            key_set_epoch: p.min_key_set_epoch,
            required_components: p
                .suite
                .component_algorithms()
                .iter()
                .map(|s| String::from(*s))
                .collect(),
            approver_set_digest: snapshot.snapshot_digest(),
            approval_policy_digest: policy.policy_digest(),
            quorum: p.quorum,
            profile_exception_ref,
            profile_selection_ref,
            assurance_label: p.assurance_label,
        })?)
    }

    fn sign_activation_for(
        subject: &AuthorizationSubject,
        member: &VerifiedMemberFixture,
        domain: SignatureDomain,
        suite: SignatureSuite,
        issued_at_unix_secs: u64,
        nonce_seed: u32,
    ) -> Result<DeviceActivationAssertion, Box<dyn std::error::Error>> {
        let e = member.verified.enrollment();
        let hw_comp = e
            .components()
            .iter()
            .find(|c| c.custody.is_hardware_backed())
            .ok_or("no hardware component in member fixture")?;
        let mut nonce = [0u8; 32];
        let nonce_hash = try_sha512_parts(&[
            b"test-activation-nonce",
            e.principal_id().as_str().as_bytes(),
            e.key_id().as_bytes(),
            &issued_at_unix_secs.to_le_bytes(),
            &nonce_seed.to_le_bytes(),
        ])?;
        nonce.copy_from_slice(&nonce_hash.as_bytes()[..32]);
        let mut assertion = DeviceActivationAssertion {
            subject_digest: subject.subject_digest(),
            challenge_nonce: nonce,
            issued_at_unix_secs,
            principal_id: e.principal_id().clone(),
            key_id: String::from(e.key_id()),
            domain,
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
        let ctx = activation_signature_context(domain, &hw_comp.algorithm)?;
        assertion.device_signature = TestVerifier::compute_sig(
            &hw_comp.algorithm,
            &hw_comp.public_key,
            &preimage,
            ctx.as_deref(),
        );
        Ok(assertion)
    }

    fn sign_attestation_at(
        subject: &AuthorizationSubject,
        member: &VerifiedMemberFixture,
        domain: SignatureDomain,
        suite: SignatureSuite,
        issued_at_unix_secs: u64,
        signed_at_unix_secs: u64,
        nonce_seed: u32,
    ) -> Result<SignedApproval, Box<dyn std::error::Error>> {
        let e = member.verified.enrollment();
        let activation_assertion = sign_activation_for(
            subject,
            member,
            domain,
            suite,
            issued_at_unix_secs,
            nonce_seed,
        )?;
        let att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: subject.subject_digest(),
            key_id: String::from(e.key_id()),
            signer_principal_id: e.principal_id().clone(),
            enrollment_binding_digest: e.binding_digest(),
            activation_assertion_digest: activation_assertion.evidence_digest()?,
            signed_at_unix_secs,
        };
        let envelope = TestVerifier::sign_envelope(
            domain,
            suite,
            att.to_canonical_bytes()?,
            &member.signing_keys,
        )?;
        Ok(SignedApproval {
            envelope,
            activation_assertion,
        })
    }

    fn sign_attestation_for(
        subject: &AuthorizationSubject,
        member: &VerifiedMemberFixture,
        domain: SignatureDomain,
        suite: SignatureSuite,
    ) -> Result<SignedApproval, Box<dyn std::error::Error>> {
        let ts = subject.fields().issued_at;
        sign_attestation_at(subject, member, domain, suite, ts, ts, 1)
    }

    #[test]
    fn authenticated_enrollment_snapshot_execution_window_and_quorum_flow() -> TestResult {
        let tenant = sample_tenant()?;
        let window =
            ExecutionWindow::new(1_700_001_000, 1_700_002_000, Some(String::from("maint-1")))?;
        assert_eq!(window.start_unix_secs(), 1_700_001_000);
        assert_eq!(window.end_unix_secs(), 1_700_002_000);
        assert_eq!(window.window_id(), Some("maint-1"));
        assert!(!window.contains(1_700_000_999));
        assert!(window.contains(1_700_001_000));
        assert!(window.contains(1_700_001_999));
        assert!(!window.contains(1_700_002_000));

        let plan = sample_plan(&tenant, Some(window.clone()))?;
        assert_eq!(parse_plan_execution_window(&plan)?, Some(window.clone()));

        let gov = make_gov_root(1, "primary")?;
        let dev = TestDeviceAttestationVerifier::new();
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let alice = make_verified_enrollment(
            &tenant,
            "alice@hospital.example",
            "key:alice-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        let bob = make_verified_enrollment(
            &tenant,
            "bob@hospital.example",
            "key:bob-1",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
            &gov,
            &dev,
        )?;
        let carol = make_verified_enrollment(
            &tenant,
            "carol@hospital.example",
            "key:carol-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        assert_eq!(alice.verified.tenant_id(), &tenant);
        assert_eq!(
            alice.verified.governance_root_binding(),
            &gov.trust_root.binding()
        );

        let snap_a = build_signed_snapshot(
            &tenant,
            vec![
                carol.verified.clone(),
                alice.verified.clone(),
                bob.verified.clone(),
            ],
            &gov,
        )?;
        let snap_b = build_signed_snapshot(
            &tenant,
            vec![
                alice.verified.clone(),
                bob.verified.clone(),
                carol.verified.clone(),
            ],
            &gov,
        )?;
        assert_eq!(snap_a.snapshot_digest(), snap_b.snapshot_digest());
        assert_eq!(snap_a.governance_root_binding(), &gov.trust_root.binding());
        assert_eq!(snap_a.distinct_eligible_humans(), 3);
        assert!(!snap_a.canonical_bytes().is_empty());

        let policy = build_policy(
            &tenant,
            2,
            3,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        assert!(!policy.canonical_bytes().is_empty());

        let subject = build_subject(
            &tenant,
            &plan,
            &snap_a,
            &policy,
            "requester@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::Destructive,
            None,
            None,
        )?;
        assert!(
            core::str::from_utf8(subject.canonical_bytes())?.contains(AUTHORIZATION_SUBJECT_DOMAIN)
        );
        assert!(
            core::str::from_utf8(subject.canonical_bytes())?
                .contains(AUTHORIZATION_SUBJECT_SCHEMA_VERSION)
        );

        let env_a = sign_attestation_for(
            &subject,
            &alice,
            SignatureDomain::TenantAuthorization,
            suite,
        )?;
        let env_b =
            sign_attestation_for(&subject, &bob, SignatureDomain::TenantAuthorization, suite)?;

        let root_binding = gov.trust_root.binding();
        let other_gov = make_gov_root(2, "other")?;
        let other_binding = other_gov.trust_root.binding();
        let make_ctx =
            |now: u64, domain: SignatureDomain, use_other_root: bool| VerificationContext {
                logical_operation: "op:apply-ring-0",
                expected_authority: AuthorityScope::Tenant,
                expected_domain: domain,
                expected_approver_set_digest: snap_a.snapshot_digest(),
                expected_approval_policy_digest: policy.policy_digest(),
                min_epochs: TrustedEpochFloors::from_policy(&policy),
                now,
                impact_classifier: &ConservativeImpactClassifier,
                profile_selection: None,
                profile_exception: None,
                expected_trust_root: Some(if use_other_root {
                    &other_binding
                } else {
                    &root_binding
                }),
                verifier: &TestVerifier,
            };

        // Outside execution window (within subject validity [1_700_000_000, 1_700_003_600),
        // but before execution_window start 1_700_001_000 and at/after end 1_700_002_000).
        let before_err = verify_quorum(
            &subject,
            &plan,
            &snap_a,
            &policy,
            &[env_a.clone(), env_b.clone()],
            &make_ctx(1_700_000_999, SignatureDomain::TenantAuthorization, false),
        );
        assert_eq!(
            before_err,
            Err(ApproverError::OutsideExecutionWindow {
                start_unix_secs: 1_700_001_000,
                end_unix_secs: 1_700_002_000,
                now: 1_700_000_999,
            })
        );
        let after_err = verify_quorum(
            &subject,
            &plan,
            &snap_a,
            &policy,
            &[env_a.clone(), env_b.clone()],
            &make_ctx(1_700_002_000, SignatureDomain::TenantAuthorization, false),
        );
        assert_eq!(
            after_err,
            Err(ApproverError::OutsideExecutionWindow {
                start_unix_secs: 1_700_001_000,
                end_unix_secs: 1_700_002_000,
                now: 1_700_002_000,
            })
        );

        // Wrong expected trust root fails closed.
        assert!(matches!(
            verify_quorum(
                &subject,
                &plan,
                &snap_a,
                &policy,
                &[env_a.clone(), env_b.clone()],
                &make_ctx(1_700_001_500, SignatureDomain::TenantAuthorization, true),
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));

        // Wrong expected signature domain fails closed with MixedSubject.
        assert_eq!(
            verify_quorum(
                &subject,
                &plan,
                &snap_a,
                &policy,
                &[env_a.clone(), env_b.clone()],
                &make_ctx(1_700_001_500, SignatureDomain::TrustRootUpdate, false),
            ),
            Err(ApproverError::MixedSubject)
        );

        // Inside execution window: succeeds.
        let mut verified = verify_quorum(
            &subject,
            &plan,
            &snap_a,
            &policy,
            &[env_a.clone(), env_b.clone()],
            &make_ctx(1_700_001_500, SignatureDomain::TenantAuthorization, false),
        )?;
        assert_eq!(verified.tenant_id(), &tenant);
        assert_eq!(verified.ceremony_id(), "ceremony:2026-001");
        assert_eq!(verified.logical_operation(), "op:apply-ring-0");
        assert_eq!(verified.subject_digest(), subject.subject_digest());
        assert_eq!(verified.issued_at(), 1_700_000_000);
        assert_eq!(verified.expires_at(), 1_700_003_600);
        assert_eq!(verified.plan_view().execution_window, Some(window));
        assert_eq!(verified.distinct_approvers(), 2);
        assert_eq!(verified.verified_humans().len(), 2);
        assert_eq!(verified.state(), CeremonyState::Verified);
        assert_eq!(
            verified.policy_decision().assurance_label,
            AssuranceLabel::FullDiversity
        );

        // Consumption outside execution window fails closed without mutating replay_store or state!
        let mut replay = ReplayGuard::new();
        assert_eq!(
            verified.consume(&mut replay, 1_700_002_000),
            Err(ApproverError::OutsideExecutionWindow {
                start_unix_secs: 1_700_001_000,
                end_unix_secs: 1_700_002_000,
                now: 1_700_002_000,
            })
        );
        assert_eq!(verified.state(), CeremonyState::Verified);
        assert!(!replay.is_consumed(&verified.replay_key()));

        let expected_key = ReplayKey::for_subject(&subject, "op:apply-ring-0")?;
        assert_eq!(expected_key.tenant_id(), &tenant);
        assert_eq!(expected_key.ceremony_id(), "ceremony:2026-001");
        assert_eq!(expected_key.logical_operation(), "op:apply-ring-0");
        assert_eq!(expected_key.subject_digest(), subject.subject_digest());

        assert_eq!(
            verified.consume_expected(&mut replay, &expected_key, 1_700_000_500),
            Err(ApproverError::OutsideExecutionWindow {
                start_unix_secs: 1_700_001_000,
                end_unix_secs: 1_700_002_000,
                now: 1_700_000_500,
            })
        );
        assert_eq!(verified.state(), CeremonyState::Verified);

        // Consumption inside execution window succeeds and blocks replay.
        verified.consume_expected(&mut replay, &expected_key, 1_700_001_999)?;
        assert_eq!(verified.state(), CeremonyState::Consumed);
        assert!(replay.is_consumed(&expected_key));
        assert!(ReplayStore::is_consumed(&replay, &expected_key)?);

        // Second witness with same ceremony cannot replay.
        let mut verified2 = verify_quorum(
            &subject,
            &plan,
            &snap_a,
            &policy,
            &[env_a, env_b],
            &make_ctx(1_700_001_500, SignatureDomain::TenantAuthorization, false),
        )?;
        assert_eq!(
            verified2.consume(&mut replay, 1_700_001_500),
            Err(ApproverError::ReplayDetected)
        );
        Ok(())
    }

    #[test]
    fn enrollment_authentication_rejects_forged_governance_and_device_attestation() -> TestResult {
        let tenant = sample_tenant()?;
        let other_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-ffffffffffff")?;
        let gov = make_gov_root(1, "primary")?;
        let rogue_gov = make_gov_root(1, "rogue")?;
        let dev = TestDeviceAttestationVerifier::new();
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

        // Build raw enrollment & valid evidence.
        let principal = PrincipalId::parse("alice@hospital.example")?;
        let mut comps = Vec::new();
        let mut evidences = Vec::new();
        for (idx, alg) in suite.component_algorithms().iter().enumerate() {
            let kid = format!("key:a:{alg}:{idx}");
            let pk = TestVerifier::derive_pk(alg, format!("sk:{alg}").as_bytes());
            let custody = if suite.is_classical_component(alg) {
                ComponentCustody::HardwareToken
            } else {
                ComponentCustody::TenantLocalSealedSoftware
            };
            let comp = EnrolledComponentKey {
                algorithm: String::from(*alg),
                key_id: kid,
                public_key: pk,
                custody,
                certified_non_exportable: custody.is_hardware_backed(),
                enforced_pin_policy: if custody.is_hardware_backed() {
                    HardwarePinPolicy::Always
                } else {
                    HardwarePinPolicy::NotApplicable
                },
                enforced_presence_policy: if custody.is_hardware_backed() {
                    HardwarePresencePolicy::AlwaysPerSignature
                } else {
                    HardwarePresencePolicy::NotApplicable
                },
            };
            if custody.is_hardware_backed() {
                evidences.push(dev.make_evidence(&tenant, &principal, &comp)?);
            }
            comps.push(comp);
        }
        let enrollment =
            ApproverEnrollment::new(principal, String::from("key:a"), suite, comps, false)?;
        assert!(!enrollment.binding_canonical_bytes().is_empty());
        assert!(
            core::str::from_utf8(enrollment.binding_canonical_bytes())?
                .contains(ENROLLMENT_BINDING_DOMAIN)
        );
        assert_eq!(
            evidences[0].evidence_digest()?,
            evidences[0].evidence_digest()?
        );

        let auth_subject = encode_enrollment_auth_subject(
            &tenant,
            gov.trust_root.root_epoch(),
            &enrollment,
            &evidences,
        )?;
        assert!(core::str::from_utf8(&auth_subject)?.contains(ENROLLMENT_AUTH_DOMAIN));

        // 1. FailClosedDeviceAttestationVerifier refuses everything.
        let valid_gov_env = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            gov.trust_root.governance_suite(),
            auth_subject.clone(),
            &gov.signing_keys,
        )?;
        assert!(matches!(
            VerifiedApproverEnrollment::verify(
                SignedApproverEnrollment {
                    tenant_id: tenant.clone(),
                    enrollment: enrollment.clone(),
                    device_attestations: evidences.clone(),
                    governance_envelope: valid_gov_env.clone(),
                },
                &gov.trust_root,
                0,
                None,
                &FailClosedDeviceAttestationVerifier,
                &TestVerifier,
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));

        // 1b. Non-genesis profile epoch without VerifiedProfileSelection fails closed on policy.
        assert!(matches!(
            VerifiedApproverEnrollment::verify(
                SignedApproverEnrollment {
                    tenant_id: tenant.clone(),
                    enrollment: enrollment.clone(),
                    device_attestations: evidences.clone(),
                    governance_envelope: valid_gov_env.clone(),
                },
                &gov.trust_root,
                1,
                None,
                &dev,
                &TestVerifier,
            ),
            Err(ApproverError::CryptoPolicy(_))
        ));

        // 2. Rogue governance signer rejected.
        let rogue_env = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            rogue_gov.trust_root.governance_suite(),
            auth_subject.clone(),
            &rogue_gov.signing_keys,
        )?;
        assert!(matches!(
            VerifiedApproverEnrollment::verify(
                SignedApproverEnrollment {
                    tenant_id: tenant.clone(),
                    enrollment: enrollment.clone(),
                    device_attestations: evidences.clone(),
                    governance_envelope: rogue_env,
                },
                &gov.trust_root,
                0,
                None,
                &dev,
                &TestVerifier,
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));

        // 3. Tampered governance envelope canonical_subject rejected.
        let mut bad_subj_env = valid_gov_env.clone();
        bad_subj_env.canonical_subject = b"{}".to_vec();
        assert!(matches!(
            VerifiedApproverEnrollment::verify(
                SignedApproverEnrollment {
                    tenant_id: tenant.clone(),
                    enrollment: enrollment.clone(),
                    device_attestations: evidences.clone(),
                    governance_envelope: bad_subj_env,
                },
                &gov.trust_root,
                0,
                None,
                &dev,
                &TestVerifier,
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));

        // 4. Missing or mismatched device attestation rejected.
        assert!(matches!(
            encode_enrollment_auth_subject(&tenant, 1, &enrollment, &[]),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));
        let mut wrong_alg_ev = evidences[0].clone();
        wrong_alg_ev.component_algorithm = String::from("ml-dsa-65");
        assert!(matches!(
            encode_enrollment_auth_subject(&tenant, 1, &enrollment, &[wrong_alg_ev]),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));

        // 5. Malformed device attestation evidence structure rejected.
        for mutate in [
            |e: &mut HardwareDeviceAttestationEvidence| {
                e.component_algorithm = String::from("BAD!")
            },
            |e: &mut HardwareDeviceAttestationEvidence| e.component_key_id = String::from("BAD!"),
            |e: &mut HardwareDeviceAttestationEvidence| e.attestation_format = String::from("BAD!"),
            |e: &mut HardwareDeviceAttestationEvidence| e.certificate_chain_der.clear(),
            |e: &mut HardwareDeviceAttestationEvidence| e.certificate_chain_der.push(Vec::new()),
            |e: &mut HardwareDeviceAttestationEvidence| e.attestation_statement.clear(),
            |e: &mut HardwareDeviceAttestationEvidence| {
                e.attested_pin_policy = HardwarePinPolicy::NotApplicable
            },
            |e: &mut HardwareDeviceAttestationEvidence| {
                e.attested_presence_policy = HardwarePresencePolicy::NotApplicable
            },
        ] {
            let mut bad = evidences[0].clone();
            mutate(&mut bad);
            assert!(matches!(
                bad.validate_structure(),
                Err(ApproverError::EnrollmentAuthenticationFailed(_))
            ));
        }

        // 5b. Device attestation PIN/presence policy mismatch against enrolled component rejected.
        let mut wrong_pin_ev = evidences[0].clone();
        wrong_pin_ev.attested_pin_policy = HardwarePinPolicy::Once;
        assert!(matches!(
            encode_enrollment_auth_subject(&tenant, 1, &enrollment, &[wrong_pin_ev]),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));
        let mut wrong_pres_ev = evidences[0].clone();
        wrong_pres_ev.attested_presence_policy = HardwarePresencePolicy::Cached;
        assert!(matches!(
            encode_enrollment_auth_subject(&tenant, 1, &enrollment, &[wrong_pres_ev]),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));

        // 6. Untrusted device root cert or tampered attestation statement rejected.
        let mut untrusted_ev = evidences[0].clone();
        untrusted_ev.certificate_chain_der = vec![b"UNTRUSTED-ROOT".to_vec()];
        let untrusted_subj =
            encode_enrollment_auth_subject(&tenant, 1, &enrollment, &[untrusted_ev.clone()])?;
        let untrusted_env = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            gov.trust_root.governance_suite(),
            untrusted_subj,
            &gov.signing_keys,
        )?;
        assert!(matches!(
            VerifiedApproverEnrollment::verify(
                SignedApproverEnrollment {
                    tenant_id: tenant.clone(),
                    enrollment: enrollment.clone(),
                    device_attestations: vec![untrusted_ev],
                    governance_envelope: untrusted_env,
                },
                &gov.trust_root,
                0,
                None,
                &dev,
                &TestVerifier,
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));

        // 7. Nil tenant rejected by encode helpers.
        let nil = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
        assert!(matches!(
            encode_enrollment_auth_subject(&nil, 1, &enrollment, &evidences),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            encode_approver_set_auth_subject(&nil, 1, Sha512Digest::from_bytes([0x11; 64])),
            Err(ApproverError::InvalidEnrollment(_))
        ));

        // 8. ApproverSetSnapshot::verify_signed rejects cross-tenant enrollment, cross-trust-root
        // enrollment, missing non-genesis profile selection, mismatched snapshot envelope subject,
        // and forged snapshot signature.
        let verified_ok = VerifiedApproverEnrollment::verify(
            SignedApproverEnrollment {
                tenant_id: tenant.clone(),
                enrollment: enrollment.clone(),
                device_attestations: evidences,
                governance_envelope: valid_gov_env,
            },
            &gov.trust_root,
            0,
            None,
            &dev,
            &TestVerifier,
        )?;
        let (_canon, digest) =
            ApproverSetSnapshot::canonical_snapshot_bytes(&tenant, vec![enrollment])?;
        let snap_subj = encode_approver_set_auth_subject(&tenant, 1, digest)?;
        assert!(core::str::from_utf8(&snap_subj)?.contains(APPROVER_SET_AUTH_DOMAIN));
        let snap_env = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            gov.trust_root.governance_suite(),
            snap_subj.clone(),
            &gov.signing_keys,
        )?;
        // Non-genesis profile epoch without VerifiedProfileSelection fails closed on policy.
        assert!(matches!(
            ApproverSetSnapshot::verify_signed(
                tenant.clone(),
                vec![verified_ok.clone()],
                &snap_env,
                &gov.trust_root,
                1,
                None,
                &TestVerifier,
            ),
            Err(ApproverError::CryptoPolicy(_))
        ));
        // Cross-tenant enrollment inside snapshot rejected.
        assert!(matches!(
            ApproverSetSnapshot::verify_signed(
                other_tenant,
                vec![verified_ok.clone()],
                &snap_env,
                &gov.trust_root,
                0,
                None,
                &TestVerifier,
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));
        // Cross-trust-root enrollment inside snapshot rejected.
        assert!(matches!(
            ApproverSetSnapshot::verify_signed(
                tenant.clone(),
                vec![verified_ok.clone()],
                &snap_env,
                &rogue_gov.trust_root,
                0,
                None,
                &TestVerifier,
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));
        // Forged snapshot governance signature rejected.
        let rogue_snap_env = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            rogue_gov.trust_root.governance_suite(),
            snap_subj,
            &rogue_gov.signing_keys,
        )?;
        assert!(matches!(
            ApproverSetSnapshot::verify_signed(
                tenant.clone(),
                vec![verified_ok.clone()],
                &rogue_snap_env,
                &gov.trust_root,
                0,
                None,
                &TestVerifier,
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));
        // Wrong snapshot subject rejected.
        let mut wrong_snap_env = snap_env;
        wrong_snap_env.canonical_subject = b"{}".to_vec();
        assert!(matches!(
            ApproverSetSnapshot::verify_signed(
                tenant,
                vec![verified_ok],
                &wrong_snap_env,
                &gov.trust_root,
                0,
                None,
                &TestVerifier,
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));
        Ok(())
    }

    #[test]
    fn signature_domain_binding_and_execution_window_parsing_validation() -> TestResult {
        let tenant = sample_tenant()?;
        let gov = make_gov_root(1, "dom")?;
        let dev = TestDeviceAttestationVerifier::new();
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let a = make_verified_enrollment(
            &tenant,
            "alice@hospital.example",
            "key:a",
            suite,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        let b = make_verified_enrollment(
            &tenant,
            "bob@hospital.example",
            "key:b",
            suite,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        let snap = build_signed_snapshot(&tenant, vec![a.verified, b.verified], &gov)?;
        let policy = build_policy(
            &tenant,
            1,
            2,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let plan = sample_plan(&tenant, None)?;

        // TrustRootUpdate with TrustChange produces a strictly different digest from
        // TenantAuthorization with TrustChange.
        let s_tenant = build_subject(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::TrustChange,
            None,
            None,
        )?;
        let s_trust = build_subject(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            SignatureDomain::TrustRootUpdate,
            ImpactClass::TrustChange,
            None,
            None,
        )?;
        assert_ne!(s_tenant.subject_digest(), s_trust.subject_digest());
        assert!(core::str::from_utf8(s_trust.canonical_bytes())?.contains("trust-root-update"));

        // TrustRootUpdate without TrustChange impact is rejected at construction.
        let bad_trust = build_subject(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            SignatureDomain::TrustRootUpdate,
            ImpactClass::Destructive,
            None,
            None,
        );
        assert!(bad_trust.is_err());

        // Disallowed SignatureDomain variant (e.g., Delivery) rejected at construction.
        let bad_domain = build_subject(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            SignatureDomain::Delivery,
            ImpactClass::TrustChange,
            None,
            None,
        );
        assert!(bad_domain.is_err());

        // ExecutionWindow validation & JSON parsing negative cases.
        assert!(matches!(
            ExecutionWindow::new(100, 100, None),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            ExecutionWindow::new(200, 100, None),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            ExecutionWindow::new(100, 200, Some(String::from("BAD ID!"))),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert_eq!(ExecutionWindow::parse_from_json(&JsonValue::Null)?, None);
        assert!(matches!(
            ExecutionWindow::parse_from_json(&JsonValue::Bool(true)),
            Err(ApproverError::InvalidSubject(_))
        ));
        let mut unknown_key = BTreeMap::new();
        unknown_key.insert(String::from("start_unix_secs"), JsonValue::Int(10));
        unknown_key.insert(String::from("end_unix_secs"), JsonValue::Int(20));
        unknown_key.insert(String::from("rogue"), JsonValue::Bool(true));
        assert!(matches!(
            ExecutionWindow::parse_from_json(&JsonValue::Object(unknown_key)),
            Err(ApproverError::InvalidSubject(_))
        ));
        let mut neg_start = BTreeMap::new();
        neg_start.insert(String::from("start_unix_secs"), JsonValue::Int(-1));
        neg_start.insert(String::from("end_unix_secs"), JsonValue::Int(20));
        assert!(matches!(
            ExecutionWindow::parse_from_json(&JsonValue::Object(neg_start)),
            Err(ApproverError::InvalidSubject(_))
        ));
        let mut bad_wid = BTreeMap::new();
        bad_wid.insert(String::from("start_unix_secs"), JsonValue::Int(10));
        bad_wid.insert(String::from("end_unix_secs"), JsonValue::Int(20));
        bad_wid.insert(String::from("window_id"), JsonValue::Int(7));
        assert!(matches!(
            ExecutionWindow::parse_from_json(&JsonValue::Object(bad_wid)),
            Err(ApproverError::InvalidSubject(_))
        ));

        let roundtrip = ExecutionWindow::new(10, 20, Some(String::from("win-a")))?;
        assert_eq!(
            ExecutionWindow::parse_from_json(&roundtrip.to_json_value()?)?,
            Some(roundtrip)
        );
        let roundtrip_no_id = ExecutionWindow::new(10, 20, None)?;
        assert_eq!(roundtrip_no_id.window_id(), None);
        assert_eq!(
            ExecutionWindow::parse_from_json(&roundtrip_no_id.to_json_value()?)?,
            Some(roundtrip_no_id)
        );
        Ok(())
    }

    #[test]
    fn error_display_exit_codes_sources_and_constants_are_complete() -> TestResult {
        assert_eq!(APPROVER_OBJECT_SCHEMA_VERSION, "0.1");
        assert_eq!(APPROVER_SET_DOMAIN, "munio/auth01/approver-set/01");
        assert_eq!(APPROVAL_POLICY_DOMAIN, "munio/auth01/approval-policy/01");
        assert_eq!(
            DEVICE_ATTESTATION_DOMAIN,
            "munio/auth01/device-attestation/01"
        );
        assert_eq!(APPROVER_ATTESTATION_DOMAIN, "munio/auth01/approver/01");
        assert_eq!(TARGET_SCOPE_DOMAIN, "munio/auth01/target-scope/01");
        assert_eq!(EXECUTION_WINDOW_DOMAIN, "munio/auth01/window/01");
        assert_eq!(MAX_SUBJECT_VALIDITY_SECS, 86_400);
        assert_eq!(MAX_CEREMONY_TOKEN_LEN, 256);
        assert_eq!(MAX_SUBJECT_LIST_ITEMS, 256);
        assert_eq!(
            HARDWARE_PROFILE_UNAVAILABLE_CODE,
            "hardware_profile_unavailable"
        );

        let cases: Vec<(ApproverError, MunioExitCode, Option<&str>, bool)> = vec![
            (
                ApproverError::InvalidSubject("s"),
                MunioExitCode::ValidationError,
                None,
                false,
            ),
            (
                ApproverError::InvalidPolicy("p"),
                MunioExitCode::ValidationError,
                None,
                false,
            ),
            (
                ApproverError::InvalidEnrollment("e"),
                MunioExitCode::ValidationError,
                None,
                false,
            ),
            (
                ApproverError::CanonicalEncode("c"),
                MunioExitCode::ValidationError,
                None,
                false,
            ),
            (
                ApproverError::InvalidTransition {
                    from: CeremonyState::Prepared,
                    to: CeremonyState::Signed,
                },
                MunioExitCode::Conflict,
                None,
                false,
            ),
            (
                ApproverError::ReplayDetected,
                MunioExitCode::Conflict,
                None,
                false,
            ),
            (
                ApproverError::EnrollmentAuthenticationFailed("auth"),
                MunioExitCode::AuthDenied,
                None,
                false,
            ),
            (
                ApproverError::Expired {
                    issued_at: 1,
                    expires_at: 2,
                    now: 3,
                },
                MunioExitCode::AuthDenied,
                None,
                false,
            ),
            (
                ApproverError::ApproverNotEnrolled,
                MunioExitCode::AuthDenied,
                None,
                false,
            ),
            (
                ApproverError::KeyRevoked,
                MunioExitCode::AuthDenied,
                None,
                false,
            ),
            (
                ApproverError::ActivationRequired("pin"),
                MunioExitCode::AuthDenied,
                None,
                false,
            ),
            (
                ApproverError::OutsideExecutionWindow {
                    start_unix_secs: 10,
                    end_unix_secs: 20,
                    now: 25,
                },
                MunioExitCode::PolicyRefused,
                None,
                false,
            ),
            (
                ApproverError::RequesterSelfApproval,
                MunioExitCode::PolicyRefused,
                None,
                false,
            ),
            (
                ApproverError::CustodyViolation("cust"),
                MunioExitCode::PolicyRefused,
                None,
                false,
            ),
            (
                ApproverError::QuorumNotMet {
                    required: 2,
                    distinct: 1,
                },
                MunioExitCode::PolicyRefused,
                None,
                false,
            ),
            (
                ApproverError::Kernel(KernelError::QuorumNotMet {
                    required: 2,
                    distinct: 1,
                }),
                MunioExitCode::PolicyRefused,
                None,
                true,
            ),
            (
                ApproverError::HardwareProfileUnavailable("hw"),
                MunioExitCode::CryptoProfileUnavailable,
                Some(HARDWARE_PROFILE_UNAVAILABLE_CODE),
                false,
            ),
            (
                ApproverError::PlanDigestMismatch,
                MunioExitCode::CryptoProfileUnavailable,
                None,
                false,
            ),
            (
                ApproverError::SubjectDigestMismatch,
                MunioExitCode::CryptoProfileUnavailable,
                None,
                false,
            ),
            (
                ApproverError::PolicyDigestMismatch,
                MunioExitCode::CryptoProfileUnavailable,
                None,
                false,
            ),
            (
                ApproverError::ApproverSetDigestMismatch,
                MunioExitCode::CryptoProfileUnavailable,
                None,
                false,
            ),
            (
                ApproverError::EpochRegression {
                    field: "trust_epoch",
                    required_min: 3,
                    found: 2,
                },
                MunioExitCode::CryptoProfileUnavailable,
                None,
                false,
            ),
            (
                ApproverError::MixedSubject,
                MunioExitCode::CryptoProfileUnavailable,
                None,
                false,
            ),
            (
                ApproverError::AttestationMalformed("bad"),
                MunioExitCode::CryptoProfileUnavailable,
                None,
                false,
            ),
            (
                ApproverError::CryptoPolicy(CryptoPolicyError::SuiteNotAdmittedByProfile {
                    profile: CryptoProfile::HybridDefenseInDepth,
                    suite: SuiteId::Mns3Ed25519MlDsa65Slh192s,
                }),
                MunioExitCode::CryptoProfileUnavailable,
                None,
                true,
            ),
            (
                ApproverError::SignatureVerify(VerifyError::Integrity),
                MunioExitCode::CryptoProfileUnavailable,
                None,
                true,
            ),
            (
                ApproverError::SigningFailed("sign"),
                MunioExitCode::CryptoProfileUnavailable,
                None,
                false,
            ),
        ];

        for (err, expected_exit, expected_code, has_source) in cases {
            assert_eq!(err.exit_code(), expected_exit);
            assert_eq!(err.machine_code(), expected_code);
            assert_eq!(err.source().is_some(), has_source);
            assert!(!format!("{err}").is_empty());
        }

        // Verify plan helpers, enum displays, and safe-int boundary.
        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant, None)?;
        assert_eq!(
            derive_minimum_impact_class(&plan)?,
            ImpactClass::DisruptiveChange
        );
        assert_eq!(
            evaluate_quorum_requirement(&plan, ImpactClass::Destructive)?,
            QuorumRequirement::MandatoryHardwareQuorum
        );
        struct FixedClassifier(ImpactClass);
        impl ActionImpactClassifier for FixedClassifier {
            fn classify_action(&self, _action: &PlanAction) -> Result<ImpactClass, ApproverError> {
                Ok(self.0)
            }
        }
        assert_eq!(
            derive_minimum_impact_class_with_classifier(
                &plan,
                &FixedClassifier(ImpactClass::TrustChange)
            )?,
            ImpactClass::TrustChange
        );
        assert_eq!(
            evaluate_quorum_requirement_with_classifier(
                &plan,
                ImpactClass::TrustChange,
                &FixedClassifier(ImpactClass::TrustChange)
            )?,
            QuorumRequirement::MandatoryHardwareQuorum
        );
        assert!(
            verify_and_render_plan(
                &build_subject(
                    &tenant,
                    &plan,
                    &build_signed_snapshot(
                        &tenant,
                        vec![
                            make_verified_enrollment(
                                &tenant,
                                "a@hospital.example",
                                "key:a1",
                                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                                ComponentCustody::TenantHsm,
                                false,
                                &make_gov_root(1, "p")?,
                                &TestDeviceAttestationVerifier::new(),
                            )?
                            .verified
                        ],
                        &make_gov_root(1, "p")?,
                    )?,
                    &build_policy(
                        &tenant,
                        1,
                        1,
                        CryptoProfile::HybridDefenseInDepth,
                        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                        AssuranceLabel::FullDiversity,
                    )?,
                    "req@hospital.example",
                    SignatureDomain::TenantAuthorization,
                    ImpactClass::Destructive,
                    None,
                    None,
                )?,
                &plan
            )
            .is_ok()
        );

        // Exercise profile selection/exception witness binding and epoch checks.
        let gov = make_gov_root(1, "wit")?;
        let dev = TestDeviceAttestationVerifier::new();
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let a = make_verified_enrollment(
            &tenant,
            "alice@hospital.example",
            "key:wa",
            suite,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        let snap = build_signed_snapshot(&tenant, vec![a.verified], &gov)?;
        let policy = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let sel_bytes = encode_profile_selection_record(CryptoProfile::HybridDefenseInDepth, 1)?;
        let sel_env = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            gov.trust_root.governance_suite(),
            sel_bytes,
            &gov.signing_keys,
        )?;
        assert_eq!(
            verify_profile_selection_envelope(
                &sel_env,
                &gov.trust_root,
                &FailClosedGovernanceVerifier,
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );
        let exc_bytes = encode_profile_exception_record(
            CryptoProfile::HybridDefenseInDepth,
            1,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::SignatureDomain(SignatureDomain::TenantAuthorization),
        )?;
        let exc_env = TestVerifier::sign_envelope(
            SignatureDomain::TrustRootUpdate,
            gov.trust_root.governance_suite(),
            exc_bytes,
            &gov.signing_keys,
        )?;
        assert_eq!(
            verify_profile_exception_envelope(
                &exc_env,
                &gov.trust_root,
                &FailClosedGovernanceVerifier,
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );
        let root_binding = gov.trust_root.binding();
        let subj_with_unverified_sel = build_subject(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::Destructive,
            None,
            Some(Sha512Digest::from_bytes([0xAA; 64])),
        )?;
        assert!(matches!(
            validate_subject_policy_compatibility(
                &subj_with_unverified_sel,
                &snap,
                &policy,
                &SubjectPolicyExpectations {
                    logical_operation: "op:apply-ring-0",
                    expected_authority: AuthorityScope::Tenant,
                    expected_domain: SignatureDomain::TenantAuthorization,
                    expected_approver_set_digest: snap.snapshot_digest(),
                    expected_approval_policy_digest: policy.policy_digest(),
                    min_epochs: TrustedEpochFloors::from_policy(&policy),
                    now: 1_700_000_500,
                    profile_selection: None,
                    profile_exception: None,
                    expected_trust_root: Some(&root_binding),
                },
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        // Full-diversity subject cannot carry profile_exception_ref.
        assert!(
            build_subject(
                &tenant,
                &plan,
                &snap,
                &policy,
                "req@hospital.example",
                SignatureDomain::TenantAuthorization,
                ImpactClass::Destructive,
                Some(Sha512Digest::from_bytes([0xBB; 64])),
                None,
            )
            .is_err()
        );
        // Reduced-diversity subject with unverified profile_exception_ref fails closed.
        let reduced_policy = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns2Ed25519MlDsa65,
            AssuranceLabel::ReducedDiversity,
        )?;
        let subj_with_unverified_exc = build_subject(
            &tenant,
            &plan,
            &snap,
            &reduced_policy,
            "req@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::Destructive,
            Some(Sha512Digest::from_bytes([0xBB; 64])),
            None,
        )?;
        assert!(matches!(
            validate_subject_policy_compatibility(
                &subj_with_unverified_exc,
                &snap,
                &reduced_policy,
                &SubjectPolicyExpectations {
                    logical_operation: "op:apply-ring-0",
                    expected_authority: AuthorityScope::Tenant,
                    expected_domain: SignatureDomain::TenantAuthorization,
                    expected_approver_set_digest: snap.snapshot_digest(),
                    expected_approval_policy_digest: reduced_policy.policy_digest(),
                    min_epochs: TrustedEpochFloors::from_policy(&reduced_policy),
                    now: 1_700_000_500,
                    profile_selection: None,
                    profile_exception: None,
                    expected_trust_root: Some(&root_binding),
                },
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let subj = build_subject(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::Destructive,
            None,
            None,
        )?;
        validate_subject_policy_compatibility(
            &subj,
            &snap,
            &policy,
            &SubjectPolicyExpectations {
                logical_operation: "op:apply-ring-0",
                expected_authority: AuthorityScope::Tenant,
                expected_domain: SignatureDomain::TenantAuthorization,
                expected_approver_set_digest: snap.snapshot_digest(),
                expected_approval_policy_digest: policy.policy_digest(),
                min_epochs: TrustedEpochFloors::from_policy(&policy),
                now: 1_700_000_500,
                profile_selection: None,
                profile_exception: None,
                expected_trust_root: Some(&root_binding),
            },
        )?;
        validate_subject_window_and_epochs(subj.fields(), &policy, 1_700_000_500)?;
        let _ = (
            MCJ1_MAX_SAFE_INT,
            MAX_QUORUM_APPROVERS,
            verify_and_render_plan_with_classifier(&subj, &plan, &ConservativeImpactClassifier)?,
        );
        Ok(())
    }

    #[test]
    fn exhaustive_verifier_edge_and_rejection_coverage() -> TestResult {
        let tenant = sample_tenant()?;
        let other_tenant = TenantId::parse("99999999-9999-4999-8999-999999999999")?;
        let nil_tenant = TenantId::nil();
        let gov = make_gov_root(1, "cov")?;
        let other_gov = make_gov_root(2, "cov2")?;
        let root_binding = gov.trust_root.binding();
        let other_binding = other_gov.trust_root.binding();
        let dev = TestDeviceAttestationVerifier::new();
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

        // 1. Enum Display/as_str/parse/is_terminal coverage across subject.rs, plan.rs, enrollment.rs
        for custody in [
            ComponentCustody::HardwareToken,
            ComponentCustody::TenantHsm,
            ComponentCustody::TenantLocalSealedSoftware,
            ComponentCustody::ManagementPlaneSoftware,
        ] {
            assert_eq!(format!("{custody}"), custody.as_str());
        }
        for st in [
            CeremonyState::Prepared,
            CeremonyState::Reviewed,
            CeremonyState::Activated,
            CeremonyState::Signed,
            CeremonyState::Verified,
            CeremonyState::Consumed,
            CeremonyState::Denied,
            CeremonyState::Expired,
            CeremonyState::Revoked,
            CeremonyState::Failed,
        ] {
            assert_eq!(format!("{st}"), st.as_str());
            assert_eq!(
                st.is_terminal(),
                matches!(
                    st,
                    CeremonyState::Consumed
                        | CeremonyState::Denied
                        | CeremonyState::Expired
                        | CeremonyState::Revoked
                        | CeremonyState::Failed
                )
            );
        }
        for impact in [
            ImpactClass::Observe,
            ImpactClass::StandardChange,
            ImpactClass::DisruptiveChange,
            ImpactClass::Destructive,
            ImpactClass::PrivilegedAccess,
            ImpactClass::TrustChange,
        ] {
            assert_eq!(ImpactClass::parse(impact.as_str()), Some(impact));
            assert_eq!(format!("{impact}"), impact.as_str());
        }
        assert_eq!(ImpactClass::parse("unknown"), None);
        for scope in [
            AuthorityScope::Tenant,
            AuthorityScope::Site,
            AuthorityScope::OfflineSelf,
        ] {
            assert_eq!(AuthorityScope::parse(scope.as_str()), Some(scope));
            assert_eq!(format!("{scope}"), scope.as_str());
        }
        assert_eq!(AuthorityScope::parse("unknown"), None);
        for stype in [
            AttestationSubjectType::AuthorizationSubject,
            AttestationSubjectType::ProfileException,
            AttestationSubjectType::AgentlessTransportException,
            AttestationSubjectType::CryptoProfileSelection,
            AttestationSubjectType::LegacyMechanismException,
        ] {
            assert_eq!(AttestationSubjectType::parse(stype.as_str()), Some(stype));
            assert_eq!(format!("{stype}"), stype.as_str());
        }
        assert_eq!(AttestationSubjectType::parse("unknown"), None);
        assert!(matches!(
            QuorumSpec::new(0, 1),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            QuorumSpec::new(2, 1),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            QuorumSpec::new(1, MAX_QUORUM_APPROVERS + 1),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            ExecutionWindow::new(0, u64::MAX, None),
            Err(ApproverError::CanonicalEncode(_))
        ));
        assert!(matches!(
            ExecutionWindow::new(0, (MCJ1_MAX_SAFE_INT as u64) + 1, None),
            Err(ApproverError::CanonicalEncode(_))
        ));

        // 2. Enrollment custody, construction, snapshot, and policy validation edges
        assert!(matches!(
            HardwareActivationPolicy {
                require_pin: true,
                require_per_signature_presence: false,
                require_certified_non_exportable: true,
                allow_local_sealed_pq_software: false,
                max_activation_age_secs: 60,
            }
            .validate(),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            HardwareActivationPolicy {
                require_pin: true,
                require_per_signature_presence: true,
                require_certified_non_exportable: false,
                allow_local_sealed_pq_software: false,
                max_activation_age_secs: 60,
            }
            .validate(),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            HardwareActivationPolicy {
                require_pin: true,
                require_per_signature_presence: true,
                require_certified_non_exportable: true,
                allow_local_sealed_pq_software: false,
                max_activation_age_secs: 0,
            }
            .validate(),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            HardwareActivationPolicy {
                require_pin: true,
                require_per_signature_presence: true,
                require_certified_non_exportable: true,
                allow_local_sealed_pq_software: false,
                max_activation_age_secs: MAX_ACTIVATION_AGE_SECS + 1,
            }
            .validate(),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let strict_act = HardwareActivationPolicy {
            require_pin: true,
            require_per_signature_presence: true,
            require_certified_non_exportable: true,
            allow_local_sealed_pq_software: false,
            max_activation_age_secs: MAX_ACTIVATION_AGE_SECS,
        };
        strict_act.validate()?;
        let hw_rec = |alg: &str,
                      custody: ComponentCustody,
                      non_exp: bool,
                      pin: HardwarePinPolicy,
                      pres: HardwarePresencePolicy| ComponentCustodyRecord {
            algorithm: String::from(alg),
            custody,
            certified_non_exportable: non_exp,
            enforced_pin_policy: pin,
            enforced_presence_policy: pres,
        };
        assert!(matches!(
            strict_act.check_component_custody(
                suite,
                &hw_rec(
                    "not-in-suite",
                    ComponentCustody::TenantHsm,
                    true,
                    HardwarePinPolicy::Always,
                    HardwarePresencePolicy::AlwaysPerSignature,
                ),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert!(matches!(
            strict_act.check_component_custody(
                suite,
                &hw_rec(
                    "ed25519",
                    ComponentCustody::ManagementPlaneSoftware,
                    true,
                    HardwarePinPolicy::Always,
                    HardwarePresencePolicy::AlwaysPerSignature,
                ),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert!(matches!(
            strict_act.check_component_custody(
                suite,
                &hw_rec(
                    "ed25519",
                    ComponentCustody::TenantLocalSealedSoftware,
                    true,
                    HardwarePinPolicy::NotApplicable,
                    HardwarePresencePolicy::NotApplicable,
                ),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert!(matches!(
            strict_act.check_component_custody(
                suite,
                &hw_rec(
                    "ml-dsa-65",
                    ComponentCustody::TenantLocalSealedSoftware,
                    true,
                    HardwarePinPolicy::NotApplicable,
                    HardwarePresencePolicy::NotApplicable,
                ),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        // Hardware components must enforce PIN=Always and Presence=AlwaysPerSignature.
        for weak_pin in [
            HardwarePinPolicy::Once,
            HardwarePinPolicy::Never,
            HardwarePinPolicy::NotApplicable,
        ] {
            assert!(matches!(
                strict_act.check_component_custody(
                    suite,
                    &hw_rec(
                        "ed25519",
                        ComponentCustody::HardwareToken,
                        true,
                        weak_pin,
                        HardwarePresencePolicy::AlwaysPerSignature,
                    ),
                ),
                Err(ApproverError::CustodyViolation(_))
            ));
        }
        for weak_pres in [
            HardwarePresencePolicy::Cached,
            HardwarePresencePolicy::Never,
            HardwarePresencePolicy::NotApplicable,
        ] {
            assert!(matches!(
                strict_act.check_component_custody(
                    suite,
                    &hw_rec(
                        "ed25519",
                        ComponentCustody::HardwareToken,
                        true,
                        HardwarePinPolicy::Always,
                        weak_pres,
                    ),
                ),
                Err(ApproverError::CustodyViolation(_))
            ));
        }
        assert!(matches!(
            strict_act.check_suite_custodies(
                suite,
                &[
                    hw_rec(
                        "ml-dsa-65",
                        ComponentCustody::TenantHsm,
                        true,
                        HardwarePinPolicy::Always,
                        HardwarePresencePolicy::AlwaysPerSignature,
                    ),
                    hw_rec(
                        "ed25519",
                        ComponentCustody::TenantHsm,
                        true,
                        HardwarePinPolicy::Always,
                        HardwarePresencePolicy::AlwaysPerSignature,
                    ),
                ]
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        let allow_pq_sw = HardwareActivationPolicy {
            allow_local_sealed_pq_software: true,
            ..strict_act
        };
        assert!(matches!(
            allow_pq_sw.check_suite_custodies(
                SignatureSuite::Cnsa2MlDsa87,
                &[hw_rec(
                    "ml-dsa-87",
                    ComponentCustody::TenantLocalSealedSoftware,
                    false,
                    HardwarePinPolicy::NotApplicable,
                    HardwarePresencePolicy::NotApplicable,
                )]
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        // Software PQ slot with non-NotApplicable hardware policy is rejected.
        assert!(matches!(
            allow_pq_sw.check_component_custody(
                suite,
                &hw_rec(
                    "ml-dsa-65",
                    ComponentCustody::TenantLocalSealedSoftware,
                    false,
                    HardwarePinPolicy::Always,
                    HardwarePresencePolicy::NotApplicable,
                ),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert!(matches!(
            allow_pq_sw.check_component_custody(
                suite,
                &hw_rec(
                    "ml-dsa-65",
                    ComponentCustody::TenantLocalSealedSoftware,
                    false,
                    HardwarePinPolicy::NotApplicable,
                    HardwarePresencePolicy::AlwaysPerSignature,
                ),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        let alice_p = PrincipalId::parse("alice@hospital.example")?;
        let bob_p = PrincipalId::parse("bob@hospital.example")?;
        let make_comp = |alg: &str, kid: &str, pk: Vec<u8>| EnrolledComponentKey {
            algorithm: String::from(alg),
            key_id: String::from(kid),
            public_key: pk,
            custody: ComponentCustody::TenantHsm,
            certified_non_exportable: true,
            enforced_pin_policy: HardwarePinPolicy::Always,
            enforced_presence_policy: HardwarePresencePolicy::AlwaysPerSignature,
        };
        let valid_comps = |prefix: &str, seed: u8| {
            vec![
                make_comp("ed25519", &format!("{prefix}:ed"), vec![seed, 1]),
                make_comp("ml-dsa-65", &format!("{prefix}:ml"), vec![seed, 2]),
                make_comp("slh-dsa-sha2-192s", &format!("{prefix}:slh"), vec![seed, 3]),
            ]
        };
        assert!(matches!(
            ApproverEnrollment::new(
                alice_p.clone(),
                String::from("bad key id"),
                suite,
                valid_comps("a", 1),
                false
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            ApproverEnrollment::new(
                alice_p.clone(),
                String::from("key:bad-ord"),
                suite,
                vec![make_comp("ed25519", "a:ed", vec![1])],
                false
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            ApproverEnrollment::new(
                alice_p.clone(),
                String::from("key:bad-ck"),
                suite,
                vec![
                    make_comp("ed25519", "bad comp", vec![1]),
                    make_comp("ml-dsa-65", "a:ml", vec![2]),
                    make_comp("slh-dsa-sha2-192s", "a:slh", vec![3]),
                ],
                false
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            ApproverEnrollment::new(
                alice_p.clone(),
                String::from("key:dup-ck"),
                suite,
                vec![
                    make_comp("ed25519", "dup:k", vec![1]),
                    make_comp("ml-dsa-65", "dup:k", vec![2]),
                    make_comp("slh-dsa-sha2-192s", "a:slh", vec![3]),
                ],
                false
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            ApproverEnrollment::new(
                alice_p.clone(),
                String::from("key:empty-pk"),
                suite,
                vec![
                    make_comp("ed25519", "a:ed", Vec::new()),
                    make_comp("ml-dsa-65", "a:ml", vec![2]),
                    make_comp("slh-dsa-sha2-192s", "a:slh", vec![3]),
                ],
                false
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));

        // Snapshot canonicalization rejections (empty, nil tenant, duplicate key_id, duplicate comp key_id, duplicate pk, all revoked)
        let a_ok = make_verified_enrollment(
            &tenant,
            "alice@hospital.example",
            "key:cov-a",
            suite,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        assert!(matches!(
            ApproverSetSnapshot::canonical_snapshot_bytes(
                &nil_tenant,
                vec![a_ok.verified.enrollment().clone()]
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            ApproverSetSnapshot::canonical_snapshot_bytes(&tenant, Vec::new()),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            ApproverSetSnapshot::canonical_snapshot_bytes(
                &tenant,
                vec![
                    a_ok.verified.enrollment().clone(),
                    a_ok.verified.enrollment().clone()
                ]
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        let a_rev = make_verified_enrollment(
            &tenant,
            "rev@hospital.example",
            "key:cov-rev",
            suite,
            ComponentCustody::TenantHsm,
            true,
            &gov,
            &dev,
        )?;
        assert!(matches!(
            ApproverSetSnapshot::canonical_snapshot_bytes(
                &tenant,
                vec![a_rev.verified.enrollment().clone()]
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        let dup_ck_enroll = ApproverEnrollment::new(
            bob_p.clone(),
            String::from("key:cov-dup-ck"),
            suite,
            vec![
                make_comp(
                    "ed25519",
                    &a_ok.verified.enrollment().components()[0].key_id,
                    vec![9, 1],
                ),
                make_comp("ml-dsa-65", "b:ml", vec![9, 2]),
                make_comp("slh-dsa-sha2-192s", "b:slh", vec![9, 3]),
            ],
            false,
        )?;
        let dup_pk_enroll = ApproverEnrollment::new(
            bob_p.clone(),
            String::from("key:cov-dup-pk"),
            suite,
            vec![
                make_comp(
                    "ed25519",
                    "b:ed-uniq",
                    a_ok.verified.enrollment().components()[0]
                        .public_key
                        .clone(),
                ),
                make_comp("ml-dsa-65", "b:ml-uniq", vec![8, 2]),
                make_comp("slh-dsa-sha2-192s", "b:slh-uniq", vec![8, 3]),
            ],
            false,
        )?;
        assert!(matches!(
            ApproverSetSnapshot::canonical_snapshot_bytes(
                &tenant,
                vec![a_ok.verified.enrollment().clone(), dup_ck_enroll]
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            ApproverSetSnapshot::canonical_snapshot_bytes(
                &tenant,
                vec![a_ok.verified.enrollment().clone(), dup_pk_enroll]
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));

        // ApprovalPolicy::new and validate_against_snapshot errors
        let base_pol_input = ApprovalPolicyInput {
            tenant_id: tenant.clone(),
            quorum: QuorumSpec::new(1, 1)?,
            enforce_requester_separation: true,
            profile: CryptoProfile::HybridDefenseInDepth,
            suite,
            assurance_label: AssuranceLabel::FullDiversity,
            activation_policy: strict_act,
            max_validity_secs: 900,
            min_recovery_generation: 2,
            min_trust_epoch: 2,
            min_revocation_epoch: 2,
            min_profile_epoch: 2,
            min_key_set_epoch: 2,
        };
        assert!(matches!(
            ApprovalPolicy::new(ApprovalPolicyInput {
                tenant_id: nil_tenant.clone(),
                ..base_pol_input.clone()
            }),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            ApprovalPolicy::new(ApprovalPolicyInput {
                enforce_requester_separation: false,
                ..base_pol_input.clone()
            }),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            ApprovalPolicy::new(ApprovalPolicyInput {
                max_validity_secs: 0,
                ..base_pol_input.clone()
            }),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            ApprovalPolicy::new(ApprovalPolicyInput {
                max_validity_secs: MAX_SUBJECT_VALIDITY_SECS + 1,
                ..base_pol_input.clone()
            }),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            ApprovalPolicy::new(ApprovalPolicyInput {
                suite: SignatureSuite::Cnsa2MlDsa87,
                ..base_pol_input.clone()
            }),
            Err(ApproverError::InvalidPolicy(_))
        ));

        let snap = build_signed_snapshot(&tenant, vec![a_ok.verified.clone()], &gov)?;
        let other_pol = ApprovalPolicy::new(ApprovalPolicyInput {
            tenant_id: other_tenant.clone(),
            ..base_pol_input.clone()
        })?;
        assert!(matches!(
            other_pol.validate_against_snapshot(&snap, &bob_p),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let wrong_n_pol = ApprovalPolicy::new(ApprovalPolicyInput {
            quorum: QuorumSpec::new(1, 2)?,
            ..base_pol_input.clone()
        })?;
        assert!(matches!(
            wrong_n_pol.validate_against_snapshot(&snap, &bob_p),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let valid_pol = ApprovalPolicy::new(base_pol_input)?;
        assert!(matches!(
            valid_pol.validate_against_snapshot(&snap, &alice_p),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // 3. Plan digest, content_digest, impact classification, and rendering error branches
        let observe_action = PlanAction {
            action_id: String::from("act-obs"),
            kind: ActionKind::Observe,
            target: String::from("node-1"),
            priority: 1,
            extra_fields: BTreeMap::new(),
        };
        let observe_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: String::from("plan-obs"),
            tenant_id: tenant.clone(),
            actions: vec![observe_action.clone()],
            extra_fields: BTreeMap::new(),
        })?;
        assert_eq!(
            evaluate_quorum_requirement(&observe_plan, ImpactClass::Observe)?,
            QuorumRequirement::Optional
        );
        let plan_with_single_digest = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: String::from("plan-cd"),
            tenant_id: tenant.clone(),
            actions: vec![PlanAction {
                action_id: String::from("act-cd"),
                kind: ActionKind::Converge,
                target: String::from("node-1"),
                priority: 1,
                extra_fields: BTreeMap::from([(
                    String::from("impact_class"),
                    JsonValue::String(String::from("destructive")),
                )]),
            }],
            extra_fields: BTreeMap::from([
                (
                    String::from("content_digest"),
                    JsonValue::String(format!("sha256:{}", "aa".repeat(32))),
                ),
                (
                    String::from("impact_class"),
                    JsonValue::String(String::from("privileged-access")),
                ),
            ]),
        })?;
        assert_eq!(
            extract_plan_content_digests(&plan_with_single_digest)?.len(),
            1
        );
        assert_eq!(
            derive_minimum_impact_class(&plan_with_single_digest)?,
            ImpactClass::PrivilegedAccess
        );
        assert!(matches!(
            evaluate_quorum_requirement(&plan_with_single_digest, ImpactClass::Destructive),
            Err(ApproverError::InvalidSubject(_))
        ));

        let bad_cd_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: String::from("plan-bad-cd"),
            tenant_id: tenant.clone(),
            actions: vec![observe_action.clone()],
            extra_fields: BTreeMap::from([(String::from("content_digest"), JsonValue::Int(42))]),
        })?;
        assert!(matches!(
            extract_plan_content_digests(&bad_cd_plan),
            Err(ApproverError::PlanDigestMismatch)
        ));
        let bad_cd_list_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: String::from("plan-bad-cdl"),
            tenant_id: tenant.clone(),
            actions: vec![observe_action.clone()],
            extra_fields: BTreeMap::from([(
                String::from("content_digests"),
                JsonValue::String(String::from("not-an-array")),
            )]),
        })?;
        assert!(matches!(
            extract_plan_content_digests(&bad_cd_list_plan),
            Err(ApproverError::PlanDigestMismatch)
        ));
        let bad_imp_str = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: String::from("plan-bad-imp1"),
            tenant_id: tenant.clone(),
            actions: vec![observe_action.clone()],
            extra_fields: BTreeMap::from([(
                String::from("impact_class"),
                JsonValue::String(String::from("bogus")),
            )]),
        })?;
        assert!(matches!(
            derive_minimum_impact_class(&bad_imp_str),
            Err(ApproverError::InvalidSubject(_))
        ));
        let bad_imp_non_str = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: String::from("plan-bad-imp2"),
            tenant_id: tenant.clone(),
            actions: vec![observe_action],
            extra_fields: BTreeMap::from([(String::from("impact_class"), JsonValue::Bool(true))]),
        })?;
        assert!(matches!(
            derive_minimum_impact_class(&bad_imp_non_str),
            Err(ApproverError::InvalidSubject(_))
        ));
        let conv_obs_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: String::from("plan-conv-obs"),
            tenant_id: tenant.clone(),
            actions: vec![PlanAction {
                action_id: String::from("act-co"),
                kind: ActionKind::Converge,
                target: String::from("node-1"),
                priority: 1,
                extra_fields: BTreeMap::from([(
                    String::from("impact_class"),
                    JsonValue::String(String::from("observe")),
                )]),
            }],
            extra_fields: BTreeMap::new(),
        })?;
        assert!(matches!(
            derive_minimum_impact_class(&conv_obs_plan),
            Err(ApproverError::InvalidSubject(_))
        ));
        struct ObserveClassifier;
        impl ActionImpactClassifier for ObserveClassifier {
            fn classify_action(&self, _action: &PlanAction) -> Result<ImpactClass, ApproverError> {
                Ok(ImpactClass::Observe)
            }
        }
        let plan = sample_plan(&tenant, None)?;
        assert!(matches!(
            derive_minimum_impact_class_with_classifier(&plan, &ObserveClassifier),
            Err(ApproverError::InvalidSubject(_))
        ));

        // ExecutionWindow malformed non-int start
        let bad_win_json = JsonValue::Object(BTreeMap::from([
            (
                String::from("start_unix_secs"),
                JsonValue::String(String::from("nope")),
            ),
            (String::from("end_unix_secs"), JsonValue::Int(100)),
        ]));
        assert!(matches!(
            ExecutionWindow::parse_from_json(&bad_win_json),
            Err(ApproverError::InvalidSubject(_))
        ));

        // 4. AuthorizationSubject::new validation errors + ApproverAttestation::from_canonical_bytes errors
        let mut base_subj = build_subject(
            &tenant,
            &plan,
            &snap,
            &valid_pol,
            "req@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::Destructive,
            None,
            None,
        )?
        .fields()
        .clone();
        base_subj.expires_at = base_subj.issued_at + 600;
        base_subj.recovery_generation = 2;
        base_subj.trust_epoch = 2;
        base_subj.revocation_epoch = 2;
        base_subj.profile_epoch = 2;
        base_subj.key_set_epoch = 2;

        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                ceremony_id: String::from("bad id"),
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                logical_operation: String::from("bad op"),
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                nonce_b64: String::new(),
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                tenant_id: nil_tenant,
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                expires_at: base_subj.issued_at,
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                content_digests: vec![
                    Sha256Digest::from_bytes([1; 32]);
                    MAX_SUBJECT_LIST_ITEMS + 1
                ],
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                approval_refs: vec![String::from("r"); MAX_SUBJECT_LIST_ITEMS + 1],
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                approval_refs: vec![String::from("bad \"ref\"")],
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                required_components: Vec::new(),
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                required_components: vec![String::from("ed25519"), String::from("ed25519")],
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                assurance_label: AssuranceLabel::ReducedDiversity,
                profile_exception_ref: None,
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                assurance_label: AssuranceLabel::CnsaSingleFamily,
                profile_exception_ref: Some(Sha512Digest::from_bytes([1; 64])),
                profile_selection_ref: Some(Sha512Digest::from_bytes([2; 64])),
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            AuthorizationSubject::new(AuthorizationSubjectInput {
                assurance_label: AssuranceLabel::CnsaSingleFamily,
                profile_exception_ref: None,
                profile_selection_ref: None,
                ..base_subj.clone()
            }),
            Err(ApproverError::InvalidSubject(_))
        ));

        let good_subj = AuthorizationSubject::new(base_subj.clone())?;
        let good_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: good_subj.subject_digest(),
            key_id: String::from("key:cov-a"),
            signer_principal_id: alice_p.clone(),
            enrollment_binding_digest: a_ok.verified.enrollment().binding_digest(),
            activation_assertion_digest: Sha512Digest::from_bytes([0x42; 64]),
            signed_at_unix_secs: 1_700_000_010,
        };
        assert!(matches!(
            ApproverAttestation {
                key_id: String::from("bad id"),
                ..good_att.clone()
            }
            .to_canonical_bytes(),
            Err(ApproverError::AttestationMalformed(_))
        ));
        assert!(matches!(
            ApproverAttestation {
                signed_at_unix_secs: 0,
                ..good_att.clone()
            }
            .to_canonical_bytes(),
            Err(ApproverError::AttestationMalformed(_))
        ));
        let att_bytes = good_att.to_canonical_bytes()?;
        assert_eq!(
            ApproverAttestation::from_canonical_bytes(&att_bytes)?,
            good_att
        );
        let malformed_samples: Vec<Vec<u8>> = vec![
            vec![0xff, 0xfe],
            b"{not-json".to_vec(),
            b" {\"a\":1} ".to_vec(),
            b"[]".to_vec(),
            b"{}".to_vec(),
            format!(
                "{{\"activation_assertion_digest\":\"sha512:{d}\",\"attestation_domain\":\"wrong\",\"enrollment_binding_digest\":\"sha512:{d}\",\"key_id\":\"key:a\",\"signed_at_unix_secs\":10,\"signer_principal_id\":\"alice@hospital.example\",\"subject_digest\":\"sha512:{d}\",\"subject_type\":\"AuthorizationSubject\"}}",
                d = "00".repeat(64)
            )
            .into_bytes(),
            format!(
                "{{\"activation_assertion_digest\":\"sha512:{d}\",\"attestation_domain\":\"{APPROVER_ATTESTATION_DOMAIN}\",\"enrollment_binding_digest\":\"sha512:{d}\",\"key_id\":\"key:a\",\"signed_at_unix_secs\":10,\"signer_principal_id\":\"alice@hospital.example\",\"subject_digest\":\"sha512:{d}\",\"subject_type\":\"Bogus\"}}",
                d = "00".repeat(64)
            )
            .into_bytes(),
            format!(
                "{{\"activation_assertion_digest\":\"sha512:{d}\",\"attestation_domain\":\"{APPROVER_ATTESTATION_DOMAIN}\",\"enrollment_binding_digest\":\"sha512:{d}\",\"key_id\":\"bad id\",\"signed_at_unix_secs\":10,\"signer_principal_id\":\"alice@hospital.example\",\"subject_digest\":\"sha512:{d}\",\"subject_type\":\"AuthorizationSubject\"}}",
                d = "00".repeat(64)
            )
            .into_bytes(),
            format!(
                "{{\"activation_assertion_digest\":\"sha512:{d}\",\"attestation_domain\":\"{APPROVER_ATTESTATION_DOMAIN}\",\"enrollment_binding_digest\":\"sha512:{d}\",\"key_id\":\"key:a\",\"signed_at_unix_secs\":10,\"signer_principal_id\":\"not a principal\",\"subject_digest\":\"sha512:{d}\",\"subject_type\":\"AuthorizationSubject\"}}",
                d = "00".repeat(64)
            )
            .into_bytes(),
            format!(
                "{{\"activation_assertion_digest\":\"sha512:{d}\",\"attestation_domain\":\"{APPROVER_ATTESTATION_DOMAIN}\",\"enrollment_binding_digest\":\"bad\",\"key_id\":\"key:a\",\"signed_at_unix_secs\":10,\"signer_principal_id\":\"alice@hospital.example\",\"subject_digest\":\"sha512:{d}\",\"subject_type\":\"AuthorizationSubject\"}}",
                d = "00".repeat(64)
            )
            .into_bytes(),
            format!(
                "{{\"activation_assertion_digest\":\"bad\",\"attestation_domain\":\"{APPROVER_ATTESTATION_DOMAIN}\",\"enrollment_binding_digest\":\"sha512:{d}\",\"key_id\":\"key:a\",\"signed_at_unix_secs\":10,\"signer_principal_id\":\"alice@hospital.example\",\"subject_digest\":\"sha512:{d}\",\"subject_type\":\"AuthorizationSubject\"}}",
                d = "00".repeat(64)
            )
            .into_bytes(),
            format!(
                "{{\"activation_assertion_digest\":\"sha512:{d}\",\"attestation_domain\":\"{APPROVER_ATTESTATION_DOMAIN}\",\"enrollment_binding_digest\":\"sha512:{d}\",\"key_id\":\"key:a\",\"signed_at_unix_secs\":0,\"signer_principal_id\":\"alice@hospital.example\",\"subject_digest\":\"sha512:{d}\",\"subject_type\":\"AuthorizationSubject\"}}",
                d = "00".repeat(64)
            )
            .into_bytes(),
            format!(
                "{{\"activation_assertion_digest\":\"sha512:{d}\",\"attestation_domain\":\"{APPROVER_ATTESTATION_DOMAIN}\",\"enrollment_binding_digest\":\"sha512:{d}\",\"key_id\":\"key:a\",\"signed_at_unix_secs\":\"10\",\"signer_principal_id\":\"alice@hospital.example\",\"subject_digest\":\"sha512:{d}\",\"subject_type\":\"AuthorizationSubject\"}}",
                d = "00".repeat(64)
            )
            .into_bytes(),
            format!(
                "{{\"activation_assertion_digest\":\"sha512:{d}\",\"attestation_domain\":123,\"enrollment_binding_digest\":\"sha512:{d}\",\"key_id\":\"key:a\",\"signed_at_unix_secs\":10,\"signer_principal_id\":\"alice@hospital.example\",\"subject_digest\":\"sha512:{d}\",\"subject_type\":\"AuthorizationSubject\"}}",
                d = "00".repeat(64)
            )
            .into_bytes(),
        ];
        for sample in malformed_samples {
            assert!(matches!(
                ApproverAttestation::from_canonical_bytes(&sample),
                Err(ApproverError::AttestationMalformed(_))
            ));
        }

        // Plan mismatch branches in verify_and_render_plan
        let wrong_tenant_plan = sample_plan(&other_tenant, None)?;
        assert!(matches!(
            verify_and_render_plan(&good_subj, &wrong_tenant_plan),
            Err(ApproverError::PlanDigestMismatch)
        ));
        assert!(matches!(
            verify_and_render_plan(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    plan_digest: Sha256Digest::from_bytes([9; 32]),
                    ..base_subj.clone()
                })?,
                &plan
            ),
            Err(ApproverError::PlanDigestMismatch)
        ));
        assert!(matches!(
            verify_and_render_plan(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    secure_plan_digest: Sha512Digest::from_bytes([9; 64]),
                    ..base_subj.clone()
                })?,
                &plan
            ),
            Err(ApproverError::PlanDigestMismatch)
        ));
        assert!(matches!(
            verify_and_render_plan(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    target_scope_digest: Sha256Digest::from_bytes([9; 32]),
                    ..base_subj.clone()
                })?,
                &plan
            ),
            Err(ApproverError::PlanDigestMismatch)
        ));
        assert!(matches!(
            verify_and_render_plan(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    window_digest: Sha256Digest::from_bytes([9; 32]),
                    ..base_subj.clone()
                })?,
                &plan
            ),
            Err(ApproverError::PlanDigestMismatch)
        ));
        assert!(matches!(
            verify_and_render_plan(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    content_digests: vec![Sha256Digest::from_bytes([9; 32])],
                    ..base_subj.clone()
                })?,
                &plan
            ),
            Err(ApproverError::PlanDigestMismatch)
        ));

        // 5. Verifier epochs, ReplayKey, compatibility, and verify_quorum edges
        assert!(matches!(
            ReplayKey::for_subject(&good_subj, "bad op"),
            Err(ApproverError::InvalidSubject(_))
        ));
        let mut long_subj = base_subj.clone();
        long_subj.expires_at = long_subj.issued_at + 10_000;
        assert!(matches!(
            validate_subject_window_and_epochs(&long_subj, &valid_pol, long_subj.issued_at + 1),
            Err(ApproverError::Expired { .. })
        ));
        for mut_fn in [
            (|s: &mut AuthorizationSubjectInput| s.recovery_generation = 1)
                as fn(&mut AuthorizationSubjectInput),
            |s| s.trust_epoch = 1,
            |s| s.revocation_epoch = 1,
            |s| s.profile_epoch = 1,
            |s| s.key_set_epoch = 1,
        ] {
            let mut bad = base_subj.clone();
            mut_fn(&mut bad);
            assert!(matches!(
                validate_subject_window_and_epochs(&bad, &valid_pol, bad.issued_at + 10),
                Err(ApproverError::EpochRegression { .. })
            ));
        }

        let base_exp = SubjectPolicyExpectations {
            logical_operation: "op:apply-ring-0",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap.snapshot_digest(),
            expected_approval_policy_digest: valid_pol.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&valid_pol),
            now: base_subj.issued_at + 10,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: Some(&root_binding),
        };
        assert!(matches!(
            validate_subject_policy_compatibility(
                &good_subj,
                &snap,
                &valid_pol,
                &SubjectPolicyExpectations {
                    logical_operation: "bad op",
                    ..base_exp
                }
            ),
            Err(ApproverError::InvalidSubject(_))
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &good_subj,
                &snap,
                &valid_pol,
                &SubjectPolicyExpectations {
                    logical_operation: "op:other",
                    ..base_exp
                }
            ),
            Err(ApproverError::MixedSubject)
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &good_subj,
                &snap,
                &valid_pol,
                &SubjectPolicyExpectations {
                    expected_authority: AuthorityScope::Site,
                    ..base_exp
                }
            ),
            Err(ApproverError::MixedSubject)
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &good_subj,
                &snap,
                &valid_pol,
                &SubjectPolicyExpectations {
                    expected_trust_root: Some(&other_binding),
                    ..base_exp
                }
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(&good_subj, &snap, &other_pol, &base_exp),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let other_a = make_verified_enrollment(
            &other_tenant,
            "alice@hospital.example",
            "key:other-a",
            suite,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        let other_snap = build_signed_snapshot(&other_tenant, vec![other_a.verified], &gov)?;
        assert!(matches!(
            validate_subject_policy_compatibility(&good_subj, &other_snap, &valid_pol, &base_exp),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &good_subj,
                &snap,
                &valid_pol,
                &SubjectPolicyExpectations {
                    expected_approval_policy_digest: Sha512Digest::from_bytes([7; 64]),
                    ..base_exp
                }
            ),
            Err(ApproverError::PolicyDigestMismatch)
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &good_subj,
                &snap,
                &valid_pol,
                &SubjectPolicyExpectations {
                    expected_approver_set_digest: Sha512Digest::from_bytes([7; 64]),
                    ..base_exp
                }
            ),
            Err(ApproverError::ApproverSetDigestMismatch)
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    approval_policy_digest: Sha512Digest::from_bytes([7; 64]),
                    ..base_subj.clone()
                })?,
                &snap,
                &valid_pol,
                &base_exp
            ),
            Err(ApproverError::PolicyDigestMismatch)
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    approval_policy_revision: Sha256Digest::from_bytes([7; 32]),
                    ..base_subj.clone()
                })?,
                &snap,
                &valid_pol,
                &base_exp
            ),
            Err(ApproverError::PolicyDigestMismatch)
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    approver_set_digest: Sha512Digest::from_bytes([7; 64]),
                    ..base_subj.clone()
                })?,
                &snap,
                &valid_pol,
                &base_exp
            ),
            Err(ApproverError::ApproverSetDigestMismatch)
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    quorum: QuorumSpec::new(1, 2)?,
                    ..base_subj.clone()
                })?,
                &snap,
                &valid_pol,
                &base_exp
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    assurance_label: AssuranceLabel::ReducedDiversity,
                    profile_exception_ref: Some(Sha512Digest::from_bytes([3; 64])),
                    ..base_subj.clone()
                })?,
                &snap,
                &valid_pol,
                &base_exp
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &AuthorizationSubject::new(AuthorizationSubjectInput {
                    required_components: vec![String::from("ed25519")],
                    ..base_subj.clone()
                })?,
                &snap,
                &valid_pol,
                &base_exp
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        assert!(matches!(
            validate_subject_policy_compatibility(
                &good_subj,
                &snap,
                &valid_pol,
                &SubjectPolicyExpectations {
                    min_epochs: TrustedEpochFloors {
                        min_recovery_generation: 99,
                        ..TrustedEpochFloors::from_policy(&valid_pol)
                    },
                    ..base_exp
                }
            ),
            Err(ApproverError::EpochRegression { .. })
        ));
        let low_pol = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let low_subj = build_subject(
            &tenant,
            &plan,
            &snap,
            &low_pol,
            "req@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::Destructive,
            None,
            None,
        )?;
        assert!(matches!(
            validate_subject_policy_compatibility(
                &low_subj,
                &snap,
                &low_pol,
                &SubjectPolicyExpectations {
                    expected_approval_policy_digest: low_pol.policy_digest(),
                    min_epochs: TrustedEpochFloors {
                        min_key_set_epoch: 0,
                        min_profile_epoch: 0,
                        min_recovery_generation: 0,
                        min_revocation_epoch: 0,
                        min_trust_epoch: 0,
                    },
                    ..base_exp
                }
            ),
            Ok(())
        ));

        // verify_quorum edge failures: empty envelopes (QuorumNotMet), too many envelopes, wrong subject digest, self-approval, binding digest mismatch, consume_expected MixedSubject
        let make_vctx = |pol: &ApprovalPolicy| VerificationContext {
            logical_operation: "op:apply-ring-0",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap.snapshot_digest(),
            expected_approval_policy_digest: pol.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(pol),
            now: low_subj.fields().issued_at + 10,
            impact_classifier: &ConservativeImpactClassifier,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: Some(&root_binding),
            verifier: &TestVerifier,
        };
        assert!(matches!(
            verify_quorum(&low_subj, &plan, &snap, &low_pol, &[], &make_vctx(&low_pol)),
            Err(ApproverError::QuorumNotMet {
                required: 1,
                distinct: 0
            })
        ));
        let valid_env = sign_attestation_for(
            &low_subj,
            &a_ok,
            SignatureDomain::TenantAuthorization,
            suite,
        )?;
        let too_many = vec![valid_env.clone(); MAX_QUORUM_APPROVERS + 1];
        assert!(matches!(
            verify_quorum(
                &low_subj,
                &plan,
                &snap,
                &low_pol,
                &too_many,
                &make_vctx(&low_pol)
            ),
            Err(ApproverError::Kernel(
                KernelError::TooManyQuorumApprovers { .. }
            ))
        ));
        let wrong_att_bytes = ApproverAttestation {
            subject_type: AttestationSubjectType::ProfileException,
            subject_digest: low_subj.subject_digest(),
            key_id: String::from("key:cov-a"),
            signer_principal_id: alice_p.clone(),
            enrollment_binding_digest: a_ok.verified.enrollment().binding_digest(),
            activation_assertion_digest: valid_env.activation_assertion.evidence_digest()?,
            signed_at_unix_secs: low_subj.fields().issued_at,
        }
        .to_canonical_bytes()?;
        let mut wrong_type_env = valid_env.clone();
        wrong_type_env.envelope.canonical_subject = wrong_att_bytes;
        assert!(matches!(
            verify_quorum(
                &low_subj,
                &plan,
                &snap,
                &low_pol,
                &[wrong_type_env],
                &make_vctx(&low_pol)
            ),
            Err(ApproverError::MixedSubject)
        ));
        let wrong_bind_bytes = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: low_subj.subject_digest(),
            key_id: String::from("key:cov-a"),
            signer_principal_id: alice_p.clone(),
            enrollment_binding_digest: Sha512Digest::from_bytes([5; 64]),
            activation_assertion_digest: valid_env.activation_assertion.evidence_digest()?,
            signed_at_unix_secs: low_subj.fields().issued_at,
        }
        .to_canonical_bytes()?;
        let mut wrong_bind_env = valid_env.clone();
        wrong_bind_env.envelope.canonical_subject = wrong_bind_bytes;
        assert!(matches!(
            verify_quorum(
                &low_subj,
                &plan,
                &snap,
                &low_pol,
                &[wrong_bind_env],
                &make_vctx(&low_pol)
            ),
            Err(ApproverError::AttestationMalformed(_))
        ));
        let b_ok = make_verified_enrollment(
            &tenant,
            "bob@hospital.example",
            "key:cov-b",
            suite,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        let snap_two =
            build_signed_snapshot(&tenant, vec![a_ok.verified.clone(), b_ok.verified], &gov)?;
        let two_pol = build_policy(
            &tenant,
            1,
            2,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let self_subj = build_subject(
            &tenant,
            &plan,
            &snap_two,
            &two_pol,
            "alice@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::Destructive,
            None,
            None,
        )?;
        let self_env = sign_attestation_for(
            &self_subj,
            &a_ok,
            SignatureDomain::TenantAuthorization,
            suite,
        )?;
        assert!(matches!(
            verify_quorum(
                &self_subj,
                &plan,
                &snap_two,
                &two_pol,
                &[self_env],
                &VerificationContext {
                    expected_approver_set_digest: snap_two.snapshot_digest(),
                    expected_approval_policy_digest: two_pol.policy_digest(),
                    min_epochs: TrustedEpochFloors::from_policy(&two_pol),
                    ..make_vctx(&two_pol)
                },
            ),
            Err(ApproverError::RequesterSelfApproval)
        ));

        let mut verified = verify_quorum(
            &low_subj,
            &plan,
            &snap,
            &low_pol,
            core::slice::from_ref(&valid_env),
            &make_vctx(&low_pol),
        )?;
        let wrong_key = ReplayKey::for_subject(&good_subj, "op:apply-ring-0")?;
        let mut guard = ReplayGuard::new();
        assert!(matches!(
            verified.consume_expected(&mut guard, &wrong_key, low_subj.fields().issued_at + 10),
            Err(ApproverError::MixedSubject)
        ));
        // Consumption outside validity window fails closed before mutating replay guard or state
        assert!(matches!(
            verified.consume(&mut guard, low_subj.fields().issued_at - 1),
            Err(ApproverError::Expired { .. })
        ));
        assert!(matches!(
            verified.consume(&mut guard, low_subj.fields().expires_at),
            Err(ApproverError::Expired { .. })
        ));
        let consumed_key = verified.consume(&mut guard, low_subj.fields().issued_at + 10)?;
        assert_eq!(consumed_key, verified.replay_key());
        assert_eq!(verified.state(), CeremonyState::Consumed);

        // validate_subject_window_and_epochs: now < issued_at and now >= expires_at
        assert!(matches!(
            validate_subject_window_and_epochs(
                low_subj.fields(),
                &low_pol,
                low_subj.fields().issued_at - 1,
            ),
            Err(ApproverError::Expired { .. })
        ));
        assert!(matches!(
            validate_subject_window_and_epochs(
                low_subj.fields(),
                &low_pol,
                low_subj.fields().expires_at,
            ),
            Err(ApproverError::Expired { .. })
        ));

        // Executor epoch floor exceeded by subject_val when policy_min >= executor_min
        let mut low_epoch_subj_fields = base_subj.clone();
        low_epoch_subj_fields.recovery_generation = 1;
        let low_epoch_subj = AuthorizationSubject::new(low_epoch_subj_fields)?;
        assert!(matches!(
            validate_subject_policy_compatibility(
                &low_epoch_subj,
                &snap,
                &valid_pol,
                &SubjectPolicyExpectations {
                    expected_approval_policy_digest: valid_pol.policy_digest(),
                    min_epochs: TrustedEpochFloors::from_policy(&valid_pol),
                    ..base_exp
                }
            ),
            Err(ApproverError::EpochRegression {
                field: "recovery_generation",
                required_min: 2,
                found: 1,
            })
        ));

        // TrustRootUpdate domain with non-TrustChange impact_class rejected at subject construction
        assert!(
            build_subject(
                &tenant,
                &plan,
                &snap,
                &low_pol,
                "req@hospital.example",
                SignatureDomain::TrustRootUpdate,
                ImpactClass::Destructive,
                None,
                None,
            )
            .is_err()
        );

        // Tampered envelope signature maps to SignatureVerify error
        let mut tampered_env = valid_env;
        if let Some(first_sig) = tampered_env.envelope.components.first_mut() {
            first_sig.signature = vec![0xAA; 32];
        }
        assert!(matches!(
            verify_quorum(
                &low_subj,
                &plan,
                &snap,
                &low_pol,
                &[tampered_env],
                &make_vctx(&low_pol),
            ),
            Err(ApproverError::SignatureVerify(_))
        ));

        // Enrolled key suite mismatch against policy suite fails closed with HardwareProfileUnavailable
        let cnsa_suite = SignatureSuite::Cnsa2MlDsa87;
        let cnsa_member = make_verified_enrollment(
            &tenant,
            "charlie@hospital.example",
            "key:cov-cnsa",
            cnsa_suite,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        let mixed_snap = build_signed_snapshot(
            &tenant,
            vec![a_ok.verified.clone(), cnsa_member.verified.clone()],
            &gov,
        )?;
        let mixed_pol = build_policy(
            &tenant,
            1,
            2,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let mixed_subj = build_subject(
            &tenant,
            &plan,
            &mixed_snap,
            &mixed_pol,
            "req@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::Destructive,
            None,
            None,
        )?;
        let wrong_suite_env = sign_attestation_for(
            &mixed_subj,
            &cnsa_member,
            SignatureDomain::TenantAuthorization,
            cnsa_suite,
        )?;
        assert!(matches!(
            verify_quorum(
                &mixed_subj,
                &plan,
                &mixed_snap,
                &mixed_pol,
                &[wrong_suite_env],
                &VerificationContext {
                    expected_approver_set_digest: mixed_snap.snapshot_digest(),
                    expected_approval_policy_digest: mixed_pol.policy_digest(),
                    min_epochs: TrustedEpochFloors::from_policy(&mixed_pol),
                    ..make_vctx(&mixed_pol)
                },
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // Exhaustive wire-string & boundary coverage killing remaining mutants:
        assert_eq!(ComponentCustody::HardwareToken.as_str(), "hardware-token");
        assert_eq!(ComponentCustody::TenantHsm.as_str(), "tenant-hsm");
        assert_eq!(
            ComponentCustody::TenantLocalSealedSoftware.as_str(),
            "tenant-local-sealed-software"
        );
        assert_eq!(
            ComponentCustody::ManagementPlaneSoftware.as_str(),
            "management-plane-software"
        );
        for (state, expected) in [
            (CeremonyState::Prepared, "prepared"),
            (CeremonyState::Reviewed, "reviewed"),
            (CeremonyState::Activated, "activated"),
            (CeremonyState::Signed, "signed"),
            (CeremonyState::Verified, "verified"),
            (CeremonyState::Consumed, "consumed"),
            (CeremonyState::Denied, "denied"),
            (CeremonyState::Expired, "expired"),
            (CeremonyState::Revoked, "revoked"),
            (CeremonyState::Failed, "failed"),
        ] {
            assert_eq!(state.as_str(), expected);
        }

        // ApproverEnrollment::is_revoked true/false and resolve_active individual field mismatches
        assert!(!a_ok.verified.enrollment().is_revoked());
        let rev_member = make_verified_enrollment(
            &tenant,
            "rev@hospital.example",
            "key:cov-rev",
            suite,
            ComponentCustody::HardwareToken,
            true,
            &gov,
            &dev,
        )?;
        assert!(rev_member.verified.enrollment().is_revoked());
        assert!(matches!(
            snap.resolve_active("key:cov-a", &PrincipalId::parse("other@hospital.example")?),
            Err(ApproverError::ApproverNotEnrolled)
        ));
        assert!(matches!(
            snap.resolve_active("key:unknown", a_ok.verified.enrollment().principal_id()),
            Err(ApproverError::ApproverNotEnrolled)
        ));

        // checked_mcj1_u64 exact max boundary accepted, max + 1 rejected
        let max_safe = u64::try_from(munio_contracts::mcj1::MCJ1_MAX_SAFE_INT)?;
        assert_eq!(
            crate::subject::checked_mcj1_u64(max_safe)?,
            munio_contracts::mcj1::MCJ1_MAX_SAFE_INT
        );
        assert!(matches!(
            crate::subject::checked_mcj1_u64(max_safe + 1),
            Err(ApproverError::CanonicalEncode(_))
        ));

        // Plan with mixed Observe + Converge verifies converge_action_count == 1 and
        // pure Observe/StandardChange plan verifies requires_tenant_quorum == false.
        let mixed_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: String::from("plan:mixed-cov"),
            tenant_id: tenant.clone(),
            actions: vec![
                PlanAction {
                    action_id: String::from("act-obs"),
                    kind: ActionKind::Observe,
                    target: String::from("node-1"),
                    priority: 1,
                    extra_fields: BTreeMap::new(),
                },
                PlanAction {
                    action_id: String::from("act-conv"),
                    kind: ActionKind::Converge,
                    target: String::from("node-2"),
                    priority: 2,
                    extra_fields: BTreeMap::new(),
                },
            ],
            extra_fields: BTreeMap::new(),
        })?;
        let mixed_plan_subj = build_subject(
            &tenant,
            &mixed_plan,
            &snap,
            &low_pol,
            "req@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::DisruptiveChange,
            None,
            None,
        )?;
        let mixed_view = verify_and_render_plan(&mixed_plan_subj, &mixed_plan)?;
        assert_eq!(mixed_view.action_count, 2);
        assert_eq!(mixed_view.converge_action_count, 1);
        assert!(mixed_view.requires_tenant_quorum);

        let routine_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: String::from("plan:routine-cov"),
            tenant_id: tenant.clone(),
            actions: vec![PlanAction {
                action_id: String::from("act-obs-only"),
                kind: ActionKind::Observe,
                target: String::from("node-1"),
                priority: 1,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: BTreeMap::new(),
        })?;
        let routine_subj = build_subject(
            &tenant,
            &routine_plan,
            &snap,
            &low_pol,
            "req@hospital.example",
            SignatureDomain::TenantAuthorization,
            ImpactClass::StandardChange,
            None,
            None,
        )?;
        let routine_view = verify_and_render_plan(&routine_subj, &routine_plan)?;
        assert_eq!(routine_view.action_count, 1);
        assert_eq!(routine_view.converge_action_count, 0);
        assert!(!routine_view.requires_tenant_quorum);

        // Exact issued_at boundary accepted by validate_subject_window_and_epochs and consume
        let issued_at_exact = low_subj.fields().issued_at;
        validate_subject_window_and_epochs(low_subj.fields(), &low_pol, issued_at_exact)?;
        let exact_env = sign_attestation_for(
            &low_subj,
            &a_ok,
            SignatureDomain::TenantAuthorization,
            suite,
        )?;
        let mut vq_exact = verify_quorum(
            &low_subj,
            &plan,
            &snap,
            &low_pol,
            core::slice::from_ref(&exact_env),
            &VerificationContext {
                now: issued_at_exact,
                ..make_vctx(&low_pol)
            },
        )?;
        let mut rg_exact = ReplayGuard::new();
        vq_exact.consume(&mut rg_exact, issued_at_exact)?;

        // Valid TrustRootUpdate + TrustChange passes verify_quorum (kills != -> ==)
        let trust_subj = build_subject(
            &tenant,
            &plan,
            &snap,
            &low_pol,
            "req@hospital.example",
            SignatureDomain::TrustRootUpdate,
            ImpactClass::TrustChange,
            None,
            None,
        )?;
        let trust_env =
            sign_attestation_for(&trust_subj, &a_ok, SignatureDomain::TrustRootUpdate, suite)?;
        let vq_trust = verify_quorum(
            &trust_subj,
            &plan,
            &snap,
            &low_pol,
            &[trust_env],
            &VerificationContext {
                expected_domain: SignatureDomain::TrustRootUpdate,
                ..make_vctx(&low_pol)
            },
        )?;
        assert_eq!(vq_trust.distinct_approvers(), 1);

        // Envelopes length exact ceiling (MAX_QUORUM_APPROVERS) with distinct activation nonces
        // passes length check, while MAX_QUORUM_APPROVERS + 1 and MAX_QUORUM_APPROVERS + 2 return
        // TooManyQuorumApprovers
        let mut max_envs = Vec::with_capacity(munio_kernel::quorum::MAX_QUORUM_APPROVERS);
        for idx in 0..munio_kernel::quorum::MAX_QUORUM_APPROVERS {
            max_envs.push(sign_attestation_at(
                &low_subj,
                &a_ok,
                SignatureDomain::TenantAuthorization,
                suite,
                issued_at_exact,
                issued_at_exact,
                u32::try_from(idx + 1)?,
            )?);
        }
        let vq_max = verify_quorum(
            &low_subj,
            &plan,
            &snap,
            &low_pol,
            &max_envs,
            &make_vctx(&low_pol),
        )?;
        assert_eq!(vq_max.distinct_approvers(), 1);
        for extra in [1usize, 2usize] {
            let over_envs =
                vec![exact_env.clone(); munio_kernel::quorum::MAX_QUORUM_APPROVERS + extra];
            assert!(matches!(
                verify_quorum(
                    &low_subj,
                    &plan,
                    &snap,
                    &low_pol,
                    &over_envs,
                    &make_vctx(&low_pol),
                ),
                Err(ApproverError::Kernel(
                    munio_kernel::KernelError::TooManyQuorumApprovers { .. }
                ))
            ));
        }

        // Executor-side DeviceActivationAssertion, max_activation_age_secs, duplicate nonce, and
        // HardwarePinPolicy/HardwarePresencePolicy wire-string coverage.
        assert_eq!(HardwarePinPolicy::Always.as_str(), "always");
        assert_eq!(HardwarePinPolicy::Once.as_str(), "once");
        assert_eq!(HardwarePinPolicy::Never.as_str(), "never");
        assert_eq!(HardwarePinPolicy::NotApplicable.as_str(), "not-applicable");
        assert_eq!(
            HardwarePresencePolicy::AlwaysPerSignature.as_str(),
            "always-per-signature"
        );
        assert_eq!(HardwarePresencePolicy::Cached.as_str(), "cached");
        assert_eq!(HardwarePresencePolicy::Never.as_str(), "never");
        assert_eq!(
            HardwarePresencePolicy::NotApplicable.as_str(),
            "not-applicable"
        );
        assert!(HARDWARE_ACTIVATION_DOMAIN.starts_with("munio/"));
        assert!(HARDWARE_ACTIVATION_DIGEST_DOMAIN.starts_with("munio/"));

        // Duplicate activation challenge_nonce within a quorum is rejected fail-closed.
        assert!(matches!(
            verify_quorum(
                &low_subj,
                &plan,
                &snap,
                &low_pol,
                &[exact_env.clone(), exact_env.clone()],
                &make_vctx(&low_pol),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Tampered activation assertion device signature rejected at executor.
        let mut bad_act_sig = exact_env.clone();
        bad_act_sig.activation_assertion.device_signature = vec![0xEE; 32];
        assert!(matches!(
            verify_quorum(
                &low_subj,
                &plan,
                &snap,
                &low_pol,
                &[bad_act_sig],
                &make_vctx(&low_pol),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Valid activation assertion with mismatched digest against signed attestation rejected.
        let other_act = sign_activation_for(
            &low_subj,
            &a_ok,
            SignatureDomain::TenantAuthorization,
            suite,
            issued_at_exact,
            99,
        )?;
        let mut mismatched_act = exact_env;
        mismatched_act.activation_assertion = other_act;
        assert!(matches!(
            verify_quorum(
                &low_subj,
                &plan,
                &snap,
                &low_pol,
                &[mismatched_act],
                &make_vctx(&low_pol),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Exact max_activation_age_secs boundary succeeds, +1 second fails, clock regression fails,
        // and future signed_at_unix_secs (> ctx.now) fails.
        let max_age = low_pol.fields().activation_policy.max_activation_age_secs;
        let at_age_boundary = sign_attestation_at(
            &low_subj,
            &a_ok,
            SignatureDomain::TenantAuthorization,
            suite,
            issued_at_exact,
            issued_at_exact + max_age,
            51,
        )?;
        verify_quorum(
            &low_subj,
            &plan,
            &snap,
            &low_pol,
            &[at_age_boundary],
            &VerificationContext {
                now: issued_at_exact + max_age,
                ..make_vctx(&low_pol)
            },
        )?;
        // Future signed_at (> ctx.now) rejected.
        let future_signed = sign_attestation_at(
            &low_subj,
            &a_ok,
            SignatureDomain::TenantAuthorization,
            suite,
            issued_at_exact,
            issued_at_exact + 20,
            52,
        )?;
        assert!(matches!(
            verify_quorum(
                &low_subj,
                &plan,
                &snap,
                &low_pol,
                &[future_signed],
                &VerificationContext {
                    now: issued_at_exact + 19,
                    ..make_vctx(&low_pol)
                },
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        // Stale activation (signed_at - issued_at == max_age + 1) rejected.
        let stale_signed = sign_attestation_at(
            &low_subj,
            &a_ok,
            SignatureDomain::TenantAuthorization,
            suite,
            issued_at_exact,
            issued_at_exact + max_age + 1,
            53,
        )?;
        assert!(matches!(
            verify_quorum(
                &low_subj,
                &plan,
                &snap,
                &low_pol,
                &[stale_signed],
                &VerificationContext {
                    now: issued_at_exact + max_age + 1,
                    ..make_vctx(&low_pol)
                },
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        // Clock regression (signed_at < activation issued_at) rejected.
        let regressed_signed = sign_attestation_at(
            &low_subj,
            &a_ok,
            SignatureDomain::TenantAuthorization,
            suite,
            issued_at_exact + 10,
            issued_at_exact + 9,
            54,
        )?;
        assert!(matches!(
            verify_quorum(
                &low_subj,
                &plan,
                &snap,
                &low_pol,
                &[regressed_signed],
                &VerificationContext {
                    now: issued_at_exact + 20,
                    ..make_vctx(&low_pol)
                },
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        // Activation issued before subject.issued_at or at/after subject.expires_at rejected.
        for bad_act_ts in [issued_at_exact - 1, low_subj.fields().expires_at] {
            let bad_ts_approval = sign_attestation_at(
                &low_subj,
                &a_ok,
                SignatureDomain::TenantAuthorization,
                suite,
                bad_act_ts,
                issued_at_exact,
                55,
            )?;
            assert!(matches!(
                verify_quorum(
                    &low_subj,
                    &plan,
                    &snap,
                    &low_pol,
                    &[bad_ts_approval],
                    &VerificationContext {
                        now: issued_at_exact + 10,
                        ..make_vctx(&low_pol)
                    },
                ),
                Err(ApproverError::ActivationRequired(
                    "hardware activation timestamp falls outside authorization subject window"
                ))
            ));
        }
        // Attestation signed before subject.issued_at or at/after subject.expires_at rejected.
        for bad_sign_ts in [issued_at_exact - 1, low_subj.fields().expires_at] {
            let bad_sign_approval = sign_attestation_at(
                &low_subj,
                &a_ok,
                SignatureDomain::TenantAuthorization,
                suite,
                issued_at_exact,
                bad_sign_ts,
                56,
            )?;
            assert!(matches!(
                verify_quorum(
                    &low_subj,
                    &plan,
                    &snap,
                    &low_pol,
                    &[bad_sign_approval],
                    &VerificationContext {
                        now: issued_at_exact + 10,
                        ..make_vctx(&low_pol)
                    },
                ),
                Err(ApproverError::ActivationRequired(
                    "attestation signing timestamp falls outside authorization subject window"
                ))
            ));
        }

        // Direct verify_device_activation_assertion rejects software-signed component, zero nonce,
        // false PIN/presence flags, and tampered component custody policy.
        let sw_pq_member = make_verified_enrollment(
            &tenant,
            "swpq@hospital.example",
            "key:cov-swpq",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
            &gov,
            &dev,
        )?;
        let sw_pq_enrollment = sw_pq_member.verified.enrollment();
        let mut sw_act = sign_activation_for(
            &low_subj,
            &sw_pq_member,
            SignatureDomain::TenantAuthorization,
            suite,
            issued_at_exact,
            60,
        )?;
        let base_act_pol = default_activation_policy();
        verify_device_activation_assertion(
            &sw_act,
            low_subj.subject_digest(),
            SignatureDomain::TenantAuthorization,
            suite,
            sw_pq_enrollment,
            &base_act_pol,
            &TestVerifier,
        )?;
        let pq_comp = &sw_pq_enrollment.components()[1];
        sw_act.hardware_component_algorithm = pq_comp.algorithm.clone();
        sw_act.hardware_component_key_id = pq_comp.key_id.clone();
        assert!(matches!(
            verify_device_activation_assertion(
                &sw_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // Exact boundary and single-field mismatch checks for activation encoding & verification.
        let valid_act = sign_activation_for(
            &low_subj,
            &sw_pq_member,
            SignatureDomain::TenantAuthorization,
            suite,
            issued_at_exact,
            61,
        )?;
        let max_safe = u64::try_from(munio_contracts::mcj1::MCJ1_MAX_SAFE_INT)?;
        let max_safe_act = sign_activation_for(
            &low_subj,
            &sw_pq_member,
            SignatureDomain::TenantAuthorization,
            suite,
            max_safe,
            62,
        )?;
        assert!(!encode_activation_assertion_preimage(&max_safe_act)?.is_empty());
        verify_device_activation_assertion(
            &max_safe_act,
            low_subj.subject_digest(),
            SignatureDomain::TenantAuthorization,
            suite,
            sw_pq_enrollment,
            &base_act_pol,
            &TestVerifier,
        )?;
        let min_safe_act = sign_activation_for(
            &low_subj,
            &sw_pq_member,
            SignatureDomain::TenantAuthorization,
            suite,
            1,
            63,
        )?;
        assert!(!encode_activation_assertion_preimage(&min_safe_act)?.is_empty());
        verify_device_activation_assertion(
            &min_safe_act,
            low_subj.subject_digest(),
            SignatureDomain::TenantAuthorization,
            suite,
            sw_pq_enrollment,
            &base_act_pol,
            &TestVerifier,
        )?;
        for bad_ts in [0u64, max_safe + 1, u64::MAX] {
            let mut ts_act = valid_act.clone();
            ts_act.issued_at_unix_secs = bad_ts;
            assert_eq!(
                encode_activation_assertion_preimage(&ts_act),
                Err(ApproverError::CanonicalEncode(
                    "activation assertion issued_at_unix_secs must be a positive safe integer"
                ))
            );
            assert_eq!(
                verify_device_activation_assertion(
                    &ts_act,
                    low_subj.subject_digest(),
                    SignatureDomain::TenantAuthorization,
                    suite,
                    sw_pq_enrollment,
                    &base_act_pol,
                    &TestVerifier,
                ),
                Err(ApproverError::ActivationRequired(
                    "activation assertion issued_at_unix_secs must be a positive safe integer"
                ))
            );
        }
        // Single-field principal mismatch and single-field key_id mismatch (re-signed with the
        // enrolled hardware key so only the explicit enrollment match check rejects them).
        let hw_alg = valid_act.hardware_component_algorithm.clone();
        let hw_ctx = activation_signature_context(SignatureDomain::TenantAuthorization, &hw_alg)?;
        let hw_pk = &sw_pq_enrollment.components()[0].public_key;

        let mut wrong_principal_act = valid_act.clone();
        wrong_principal_act.principal_id = PrincipalId::parse("other@hospital.example")?;
        let wp_preimage = encode_activation_assertion_preimage(&wrong_principal_act)?;
        wrong_principal_act.device_signature =
            TestVerifier::compute_sig(&hw_alg, hw_pk, &wp_preimage, hw_ctx.as_deref());
        assert_eq!(
            verify_device_activation_assertion(
                &wrong_principal_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion principal or key_id does not match enrollment"
            ))
        );
        let mut wrong_kid_act = valid_act.clone();
        wrong_kid_act.key_id = String::from("key:other-composite");
        let wk_preimage = encode_activation_assertion_preimage(&wrong_kid_act)?;
        wrong_kid_act.device_signature =
            TestVerifier::compute_sig(&hw_alg, hw_pk, &wk_preimage, hw_ctx.as_deref());
        assert_eq!(
            verify_device_activation_assertion(
                &wrong_kid_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion principal or key_id does not match enrollment"
            ))
        );
        // Single-field domain mismatch and single-field suite mismatch (re-signed with the
        // enrolled hardware key).
        let mut wrong_domain_act = valid_act.clone();
        wrong_domain_act.domain = SignatureDomain::TrustRootUpdate;
        let wd_preimage = encode_activation_assertion_preimage(&wrong_domain_act)?;
        wrong_domain_act.device_signature =
            TestVerifier::compute_sig(&hw_alg, hw_pk, &wd_preimage, hw_ctx.as_deref());
        assert_eq!(
            verify_device_activation_assertion(
                &wrong_domain_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion domain or suite does not match authorization context"
            ))
        );
        let mut wrong_suite_act = valid_act.clone();
        wrong_suite_act.suite = SignatureSuite::Mns2Ed25519MlDsa65;
        let ws_preimage = encode_activation_assertion_preimage(&wrong_suite_act)?;
        wrong_suite_act.device_signature =
            TestVerifier::compute_sig(&hw_alg, hw_pk, &ws_preimage, hw_ctx.as_deref());
        assert_eq!(
            verify_device_activation_assertion(
                &wrong_suite_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion domain or suite does not match authorization context"
            ))
        );
        // Reported custody mismatch against enrollment even when policy-valid (TenantHsm vs HardwareToken).
        let mut wrong_custody_act = valid_act.clone();
        wrong_custody_act.component_custodies[0].custody = ComponentCustody::TenantHsm;
        assert!(matches!(
            verify_device_activation_assertion(
                &wrong_custody_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        // Hardware component algorithm matches enrollment while hardware_component_key_id is forged
        // (and device_signature is legitimately signed by the enrolled hardware component key).
        let mut forged_hw_kid_act = valid_act.clone();
        forged_hw_kid_act.hardware_component_key_id = String::from("key:forged-hw-slot");
        let forged_preimage = encode_activation_assertion_preimage(&forged_hw_kid_act)?;
        forged_hw_kid_act.device_signature =
            TestVerifier::compute_sig(&hw_alg, hw_pk, &forged_preimage, hw_ctx.as_deref());
        assert_eq!(
            verify_device_activation_assertion(
                &forged_hw_kid_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion signing component is not enrolled"
            ))
        );
        // Hardware component key_id matches enrollment while algorithm is forged.
        let mut forged_hw_alg_act = valid_act.clone();
        forged_hw_alg_act.hardware_component_algorithm = String::from("slh-dsa-sha2-128s");
        let forged_alg_preimage = encode_activation_assertion_preimage(&forged_hw_alg_act)?;
        forged_hw_alg_act.device_signature =
            TestVerifier::compute_sig(&hw_alg, hw_pk, &forged_alg_preimage, hw_ctx.as_deref());
        assert_eq!(
            verify_device_activation_assertion(
                &forged_hw_alg_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion signing component is not enrolled"
            ))
        );

        // Activation signature context derivation (None for Ed25519, dedicated prefix for ML-DSA,
        // error for unknown algorithm) and non-trivial hex nibble encoding in preimage.
        assert_eq!(
            activation_signature_context(SignatureDomain::TenantAuthorization, "ed25519")?,
            None
        );
        assert_eq!(
            activation_signature_context(SignatureDomain::TenantAuthorization, "ml-dsa-65")?,
            Some(b"munio/01/hw-activation/tenant-authorization".to_vec())
        );
        assert!(matches!(
            activation_signature_context(SignatureDomain::TenantAuthorization, "unknown-alg"),
            Err(ApproverError::SignatureVerify(_))
        ));
        let mut hex_probe_act = valid_act.clone();
        hex_probe_act.challenge_nonce = [
            0x0a, 0xf5, 0x1e, 0x9c, 0x20, 0x3b, 0x47, 0x8d, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08, 0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb,
            0xdc, 0xed, 0xfe, 0xff,
        ];
        let hex_probe_preimage = encode_activation_assertion_preimage(&hex_probe_act)?;
        assert!(
            hex_probe_preimage
                .windows(16)
                .any(|w| w == b"0af51e9c203b478d")
        );

        // Evidence digest rejects empty signature and commits to signature bytes.
        let mut empty_sig_act = valid_act.clone();
        empty_sig_act.device_signature.clear();
        assert_eq!(
            empty_sig_act.evidence_digest(),
            Err(ApproverError::ActivationRequired(
                "device activation assertion signature cannot be empty"
            ))
        );
        assert_eq!(
            verify_device_activation_assertion(
                &empty_sig_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::ActivationRequired(
                "device activation assertion signature cannot be empty"
            ))
        );
        let mut alt_sig_act = valid_act.clone();
        alt_sig_act.device_signature.push(0x42);
        assert_ne!(valid_act.evidence_digest()?, alt_sig_act.evidence_digest()?);

        // Zero challenge nonce rejected even when cryptographically signed.
        let mut zero_nonce_act = valid_act.clone();
        zero_nonce_act.challenge_nonce = [0u8; 32];
        let zn_preimage = encode_activation_assertion_preimage(&zero_nonce_act)?;
        zero_nonce_act.device_signature =
            TestVerifier::compute_sig(&hw_alg, hw_pk, &zn_preimage, hw_ctx.as_deref());
        assert_eq!(
            verify_device_activation_assertion(
                &zero_nonce_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion challenge nonce cannot be all zeros"
            ))
        );

        // Subject digest mismatch rejected with SubjectDigestMismatch.
        let wrong_digest = munio_contracts::digest::Sha512Digest::from_bytes([0xAB; 64]);
        assert_eq!(
            verify_device_activation_assertion(
                &valid_act,
                wrong_digest,
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::SubjectDigestMismatch)
        );

        // Enrollment suite mismatch rejected with HardwareProfileUnavailable.
        assert_eq!(
            verify_device_activation_assertion(
                &wrong_suite_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                SignatureSuite::Mns2Ed25519MlDsa65,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::HardwareProfileUnavailable(
                "enrolled suite does not match activation suite"
            ))
        );

        // False pin_verified and false per_signature_presence_verified rejected even when signed.
        let mut no_pin_act = valid_act.clone();
        no_pin_act.pin_verified = false;
        let np_preimage = encode_activation_assertion_preimage(&no_pin_act)?;
        no_pin_act.device_signature =
            TestVerifier::compute_sig(&hw_alg, hw_pk, &np_preimage, hw_ctx.as_deref());
        assert_eq!(
            verify_device_activation_assertion(
                &no_pin_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::ActivationRequired(
                "PIN user verification is required by policy"
            ))
        );
        let mut no_presence_act = valid_act.clone();
        no_presence_act.per_signature_presence_verified = false;
        let npr_preimage = encode_activation_assertion_preimage(&no_presence_act)?;
        no_presence_act.device_signature =
            TestVerifier::compute_sig(&hw_alg, hw_pk, &npr_preimage, hw_ctx.as_deref());
        assert_eq!(
            verify_device_activation_assertion(
                &no_presence_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &base_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::ActivationRequired(
                "fresh per-signature hardware presence is required (cached touch is disallowed)"
            ))
        );
        // Invalid activation policy rejected before signature checks.
        let bad_act_pol = HardwareActivationPolicy {
            max_activation_age_secs: 0,
            ..base_act_pol
        };
        assert!(matches!(
            verify_device_activation_assertion(
                &valid_act,
                low_subj.subject_digest(),
                SignatureDomain::TenantAuthorization,
                suite,
                sw_pq_enrollment,
                &bad_act_pol,
                &TestVerifier,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // ApproverAttestation::to_canonical_bytes / from_canonical_bytes exact MCJ1_MAX_SAFE_INT boundary.
        let mut boundary_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: low_subj.subject_digest(),
            key_id: String::from(sw_pq_enrollment.key_id()),
            signer_principal_id: sw_pq_enrollment.principal_id().clone(),
            enrollment_binding_digest: sw_pq_enrollment.binding_digest(),
            activation_assertion_digest: max_safe_act.evidence_digest()?,
            signed_at_unix_secs: max_safe,
        };
        let encoded_max_att = boundary_att.to_canonical_bytes()?;
        assert_eq!(
            ApproverAttestation::from_canonical_bytes(&encoded_max_att)?,
            boundary_att
        );
        boundary_att.signed_at_unix_secs = max_safe + 1;
        assert_eq!(
            boundary_att.to_canonical_bytes(),
            Err(ApproverError::AttestationMalformed(
                "signed_at_unix_secs must be a positive safe integer"
            ))
        );
        let over_max_json = core::str::from_utf8(&encoded_max_att)?
            .replace(&format!("{max_safe}"), &format!("{}", max_safe + 1));
        assert!(matches!(
            ApproverAttestation::from_canonical_bytes(over_max_json.as_bytes()),
            Err(ApproverError::AttestationMalformed(_))
        ));

        Ok(())
    }
}

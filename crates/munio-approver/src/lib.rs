//! Independent tenant-controlled hardware quorum approver for Munio.
//!
//! This `#![no_std]` (`alloc`) crate is linked exclusively into the separately installed tenant
//! approver artifact (`munio-approve`, enforced by `[gates.approver_boundary]` in `ci/gates.toml`)
//! and never into management-plane binaries. It implements:
//! - signer-independent canonical [`subject::AuthorizationSubject`] and per-human
//!   [`subject::ApproverAttestation`] MCJ-1 encoding and closed-schema decoding,
//! - hardware-custody enforcement, tenant-bound immutable principal-sorted
//!   [`enrollment::ApproverSetSnapshot`], and tenant-bound pinned [`enrollment::ApprovalPolicy`]
//!   with mandatory PIN or equivalent user verification under every accepted policy,
//! - independent [`ceremony::CeremonySession`] with fail-closed pre-activation policy, authority,
//!   snapshot, witness, epoch, plan, scope, window, content, and impact verification, deterministic
//!   review rendering, challenge-response hardware activation over opaque
//!   [`ceremony::HardwareKeyHandle`] handles backed by [`ceremony::HardwareDeviceBackend`],
//!   single-use [`ceremony::ActivatedCeremonyPermit`] permits, and split-custody
//!   [`ceremony::HardwareSplitApproverSigner`] composite co-signature emission,
//! - executor-side [`verifier::verify_quorum`], opaque [`verifier::VerifiedQuorum`], and logical
//!   [`verifier::ReplayStore`] / [`verifier::ReplayGuard`] delegating distinct-human counting to
//!   `munio-kernel::quorum::evaluate_quorum`.
//!
//! # Hardware Trust Boundary
//!
//! Hardware-backed custody, non-exportability, PIN verification, and per-signature physical
//! presence are enforced at enrollment and inside the local [`ceremony::HardwareDeviceBackend`]
//! implementation (`munio-approve` talking to a hardware token, smartcard, FIDO2/PIV module, or
//! tenant HSM). [`verifier::verify_quorum`] operates strictly on the tenant-pinned
//! [`enrollment::ApproverSetSnapshot`], [`enrollment::ApprovalPolicy`], and composite
//! `CoSignatureEnvelope`s; it cannot independently prove hardware non-exportability or physical
//! user presence from an unattested software signer if enrollment accepted an uncertified key.
//!
//! # Example
//!
//! ```
//! use munio_approver::subject::{ImpactClass, QuorumSpec};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let quorum = QuorumSpec::new(2, 3)?;
//! assert_eq!(quorum.required(), 2);
//! assert_eq!(quorum.eligible(), 3);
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

pub mod ceremony;
pub mod enrollment;
pub mod error;
pub mod subject;
pub mod verifier;

#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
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
        CoSignatureEnvelope, FailClosedGovernanceVerifier, GovernanceTrustRootEntry,
        GovernanceTrustRootRegister, GovernanceVerifyError, TrustedComponentKey, VerifyError,
        encode_profile_exception_record, encode_profile_selection_record, signature_context,
        verify_profile_exception_envelope, verify_profile_selection_envelope,
    };
    use munio_custody::secret::SecretVec;
    use munio_custody::sign::{
        CustodySignError, SignatureSigner, SigningComponentKey, sign_cosignature_envelope,
    };
    use munio_kernel::KernelError;
    use munio_kernel::quorum::MAX_QUORUM_APPROVERS;

    use crate::ceremony::{
        ActionImpactClassifier, ActivatedCeremonyPermit, ActivationNonceGuard, ApproverKeySlot,
        CeremonyPrepareContext, CeremonySession, CeremonyState, ConservativeImpactClassifier,
        DeviceActivationAssertion, HARDWARE_ACTIVATION_CONTEXT_PREFIX, HardwareActivationChallenge,
        HardwareApproverSigner, HardwareDeviceBackend, HardwareKeyAttestation, HardwareKeyHandle,
        HardwareSplitApproverSigner, LocalSealedPqSlot, QuorumRequirement,
        activation_signature_context, compute_target_scope_digests, compute_window_digest,
        derive_minimum_impact_class, derive_minimum_impact_class_with_classifier,
        encode_activation_assertion_preimage, evaluate_quorum_requirement,
        evaluate_quorum_requirement_with_classifier, extract_plan_content_digests,
        verify_and_render_plan, verify_and_render_plan_with_classifier,
    };
    use crate::enrollment::{
        APPROVAL_POLICY_DOMAIN, APPROVER_OBJECT_SCHEMA_VERSION, APPROVER_SET_DOMAIN,
        ApprovalPolicy, ApprovalPolicyInput, ApproverEnrollment, ApproverSetSnapshot,
        ComponentCustody, ENROLLMENT_BINDING_DOMAIN, EnrolledComponentKey,
        HardwareActivationPolicy, MAX_SUBJECT_VALIDITY_SECS,
    };
    use crate::error::{ApproverError, HARDWARE_PROFILE_UNAVAILABLE_CODE};
    use crate::subject::{
        APPROVER_ATTESTATION_DOMAIN, AUTHORIZATION_SUBJECT_DOMAIN,
        AUTHORIZATION_SUBJECT_SCHEMA_VERSION, ApproverAttestation, AttestationSubjectType,
        AuthorityScope, AuthorizationSubject, AuthorizationSubjectInput, ImpactClass,
        MAX_CEREMONY_TOKEN_LEN, MAX_SUBJECT_LIST_ITEMS, QuorumSpec,
    };
    use crate::verifier::{
        ReplayGuard, ReplayKey, ReplayStore, TrustedEpochFloors, VerificationContext, verify_quorum,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct TestSignerVerifier;

    impl TestSignerVerifier {
        fn derive_pk(algorithm: &str, secret_key: &[u8]) -> Vec<u8> {
            try_sha512_parts(&[b"approver-pk", algorithm.as_bytes(), secret_key])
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
                b"approver-sig",
                algorithm.as_bytes(),
                public_key,
                &ctx_flag,
                ctx_bytes,
                message,
            ])
            .map(|d| d.as_bytes()[..32].to_vec())
            .unwrap_or_default()
        }
    }

    impl SignatureSigner for TestSignerVerifier {
        fn sign_component(
            &self,
            algorithm: &str,
            secret_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, CustodySignError> {
            let pk = Self::derive_pk(algorithm, secret_key);
            Ok(Self::compute_sig(algorithm, &pk, message, context))
        }
    }

    impl SignatureVerifier for TestSignerVerifier {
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

    /// Simulated hardware device holding private keys exclusively behind opaque slot IDs.
    struct MockHardwareSlot {
        algorithm: String,
        secret_key: SecretVec,
        public_key: Vec<u8>,
        custody: ComponentCustody,
        certified_non_exportable: bool,
    }

    struct MockHardwareDeviceBackend {
        slots: RefCell<BTreeMap<String, MockHardwareSlot>>,
        pin_verified: bool,
        per_signature_presence_verified: bool,
        tamper_activation_sig: bool,
        empty_activation_sig: bool,
        empty_component_sig: bool,
        override_activation_subject: Option<Sha512Digest>,
        override_activation_nonce: Option<[u8; 32]>,
    }

    impl MockHardwareDeviceBackend {
        fn new() -> Self {
            Self {
                slots: RefCell::new(BTreeMap::new()),
                pin_verified: true,
                per_signature_presence_verified: true,
                tamper_activation_sig: false,
                empty_activation_sig: false,
                empty_component_sig: false,
                override_activation_subject: None,
                override_activation_nonce: None,
            }
        }

        fn insert_slot(
            &self,
            slot_id: String,
            algorithm: &str,
            secret_key: Vec<u8>,
            custody: ComponentCustody,
            certified_non_exportable: bool,
        ) -> Vec<u8> {
            let pk = TestSignerVerifier::derive_pk(algorithm, &secret_key);
            self.slots.borrow_mut().insert(
                slot_id,
                MockHardwareSlot {
                    algorithm: String::from(algorithm),
                    secret_key: SecretVec::new(secret_key),
                    public_key: pk.clone(),
                    custody,
                    certified_non_exportable,
                },
            );
            pk
        }

        fn clone_with_flags(
            &self,
            pin_verified: bool,
            per_signature_presence_verified: bool,
        ) -> Self {
            let mut cloned = BTreeMap::new();
            for (k, v) in self.slots.borrow().iter() {
                cloned.insert(
                    k.clone(),
                    MockHardwareSlot {
                        algorithm: v.algorithm.clone(),
                        secret_key: SecretVec::new(v.secret_key.as_slice().to_vec()),
                        public_key: v.public_key.clone(),
                        custody: v.custody,
                        certified_non_exportable: v.certified_non_exportable,
                    },
                );
            }
            Self {
                slots: RefCell::new(cloned),
                pin_verified,
                per_signature_presence_verified,
                tamper_activation_sig: false,
                empty_activation_sig: false,
                empty_component_sig: false,
                override_activation_subject: None,
                override_activation_nonce: None,
            }
        }
    }

    impl HardwareDeviceBackend for MockHardwareDeviceBackend {
        fn inspect_key(
            &self,
            handle: &HardwareKeyHandle,
        ) -> Result<HardwareKeyAttestation, ApproverError> {
            let slots = self.slots.borrow();
            let slot = slots.get(handle.device_slot_id()).ok_or(
                ApproverError::HardwareProfileUnavailable(
                    "hardware key slot not present on device",
                ),
            )?;
            if slot.algorithm != handle.algorithm() {
                return Err(ApproverError::HardwareProfileUnavailable(
                    "hardware key slot algorithm mismatch",
                ));
            }
            Ok(HardwareKeyAttestation {
                custody: slot.custody,
                certified_non_exportable: slot.certified_non_exportable,
                public_key: slot.public_key.clone(),
            })
        }

        fn activate_and_sign_challenge(
            &self,
            handle: &HardwareKeyHandle,
            challenge: &HardwareActivationChallenge,
            component_custodies: Vec<(String, ComponentCustody, bool)>,
        ) -> Result<DeviceActivationAssertion, ApproverError> {
            let slots = self.slots.borrow();
            let slot = slots.get(handle.device_slot_id()).ok_or(
                ApproverError::HardwareProfileUnavailable(
                    "hardware key slot not present on device",
                ),
            )?;
            let mut assertion = DeviceActivationAssertion {
                subject_digest: self
                    .override_activation_subject
                    .unwrap_or_else(|| challenge.subject_digest()),
                challenge_nonce: self
                    .override_activation_nonce
                    .unwrap_or_else(|| challenge.challenge_nonce()),
                principal_id: challenge.principal_id().clone(),
                key_id: String::from(challenge.key_id()),
                domain: challenge.domain(),
                suite: challenge.suite(),
                pin_verified: self.pin_verified,
                per_signature_presence_verified: self.per_signature_presence_verified,
                hardware_component_algorithm: String::from(handle.algorithm()),
                hardware_component_key_id: String::from(handle.key_id()),
                component_custodies,
                device_signature: Vec::new(),
            };
            let preimage = encode_activation_assertion_preimage(&assertion)?;
            let context = activation_signature_context(assertion.domain, handle.algorithm())?;
            let mut sig = TestSignerVerifier
                .sign_component(
                    handle.algorithm(),
                    slot.secret_key.as_slice(),
                    &preimage,
                    context.as_deref(),
                )
                .map_err(ApproverError::CustodySign)?;
            if self.tamper_activation_sig
                && let Some(first) = sig.first_mut()
            {
                *first ^= 0xff;
            }
            if self.empty_activation_sig {
                sig.clear();
            }
            assertion.device_signature = sig;
            Ok(assertion)
        }

        fn sign_with_handle(
            &self,
            handle: &HardwareKeyHandle,
            _domain: SignatureDomain,
            _suite: SignatureSuite,
            preimage: &[u8],
            context: Option<&[u8]>,
            _assertion: &DeviceActivationAssertion,
        ) -> Result<Vec<u8>, ApproverError> {
            if self.empty_component_sig {
                return Ok(Vec::new());
            }
            let slots = self.slots.borrow();
            let slot = slots.get(handle.device_slot_id()).ok_or(
                ApproverError::HardwareProfileUnavailable(
                    "hardware key slot not present on device",
                ),
            )?;
            TestSignerVerifier
                .sign_component(
                    handle.algorithm(),
                    slot.secret_key.as_slice(),
                    preimage,
                    context,
                )
                .map_err(ApproverError::CustodySign)
        }
    }

    struct EnrolledApproverFixture {
        enrollment: ApproverEnrollment,
        slots: Vec<ApproverKeySlot>,
        raw_signing_keys: Vec<SigningComponentKey>,
    }

    fn make_enrollment_and_slots(
        backend: &MockHardwareDeviceBackend,
        principal: &str,
        key_id: &str,
        suite: SignatureSuite,
        pq_custody: ComponentCustody,
        revoked: bool,
    ) -> Result<EnrolledApproverFixture, Box<dyn std::error::Error>> {
        let principal_id = PrincipalId::parse(principal)?;
        let mut enrolled_comps = Vec::new();
        let mut slots = Vec::new();
        let mut raw_signing_keys = Vec::new();

        for (idx, alg) in suite.component_algorithms().iter().enumerate() {
            let comp_key_id = format!("{key_id}:{alg}:{idx}");
            let slot_id = format!("slot:{key_id}:{alg}:{idx}");
            let sk_bytes = format!("sk:{principal}:{key_id}:{alg}").into_bytes();
            let custody = if suite.is_classical_component(alg) {
                ComponentCustody::HardwareToken
            } else {
                pq_custody
            };
            let certified_non_exportable = custody.is_hardware_backed();
            let pk = if custody.is_hardware_backed() {
                let hw_pk = backend.insert_slot(
                    slot_id.clone(),
                    alg,
                    sk_bytes.clone(),
                    custody,
                    certified_non_exportable,
                );
                let handle = HardwareKeyHandle::new(
                    String::from(*alg),
                    comp_key_id.clone(),
                    slot_id,
                    hw_pk.clone(),
                )?;
                slots.push(ApproverKeySlot::Hardware(handle));
                hw_pk
            } else {
                let sw_pk = TestSignerVerifier::derive_pk(alg, &sk_bytes);
                let pq_slot = LocalSealedPqSlot::new(
                    suite,
                    SigningComponentKey {
                        algorithm: String::from(*alg),
                        key_id: comp_key_id.clone(),
                        secret_key: SecretVec::new(sk_bytes.clone()),
                    },
                    sw_pk.clone(),
                )?;
                slots.push(ApproverKeySlot::LocalSealedPq(pq_slot));
                sw_pk
            };
            enrolled_comps.push(EnrolledComponentKey {
                algorithm: String::from(*alg),
                key_id: comp_key_id.clone(),
                public_key: pk,
                custody,
                certified_non_exportable,
            });
            raw_signing_keys.push(SigningComponentKey {
                algorithm: String::from(*alg),
                key_id: comp_key_id,
                secret_key: SecretVec::new(sk_bytes),
            });
        }

        let enrollment = ApproverEnrollment::new(
            principal_id,
            String::from(key_id),
            suite,
            enrolled_comps,
            revoked,
        )?;
        Ok(EnrolledApproverFixture {
            enrollment,
            slots,
            raw_signing_keys,
        })
    }

    fn sample_tenant() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?)
    }

    fn sample_plan(tenant_id: &TenantId) -> Result<CompiledPlan, Box<dyn std::error::Error>> {
        let pkg_digest = try_sha256(b"content:pkg-1")?;
        let mut extra_fields = BTreeMap::new();
        extra_fields.insert(
            String::from("content_digests"),
            JsonValue::Array(vec![JsonValue::String(format!(
                "sha256:{}",
                pkg_digest.to_hex()
            ))]),
        );
        let mut window_obj = BTreeMap::new();
        window_obj.insert(
            String::from("window_id"),
            JsonValue::String(String::from("maint-1")),
        );
        extra_fields.insert(
            String::from("execution_window"),
            JsonValue::Object(window_obj),
        );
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

    fn prepare_ctx<'a>(
        subject: &'a AuthorizationSubject,
        snapshot: &ApproverSetSnapshot,
        policy: &ApprovalPolicy,
        domain: SignatureDomain,
        now: u64,
    ) -> CeremonyPrepareContext<'a> {
        CeremonyPrepareContext {
            logical_operation: &subject.fields().logical_operation,
            expected_authority: subject.fields().authority,
            domain,
            expected_approver_set_digest: snapshot.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(policy),
            now,
            profile_selection: None,
            profile_exception: None,
        }
    }

    fn build_subject(
        tenant_id: &TenantId,
        plan: &CompiledPlan,
        snapshot: &ApproverSetSnapshot,
        policy: &ApprovalPolicy,
        requester: &str,
        profile_exception_ref: Option<Sha512Digest>,
        profile_selection_ref: Option<Sha512Digest>,
    ) -> Result<AuthorizationSubject, Box<dyn std::error::Error>> {
        build_subject_for_op(
            tenant_id,
            plan,
            snapshot,
            policy,
            requester,
            "op:apply-ring-0",
            profile_exception_ref,
            profile_selection_ref,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture builder mirrors AuthorizationSubjectInput construction"
    )]
    fn build_subject_for_op(
        tenant_id: &TenantId,
        plan: &CompiledPlan,
        snapshot: &ApproverSetSnapshot,
        policy: &ApprovalPolicy,
        requester: &str,
        logical_operation: &str,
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
            logical_operation: String::from(logical_operation),
            nonce_b64: String::from("YWJjZGVmZ2hpamtsbW5vcA"),
            tenant_id: tenant_id.clone(),
            authority: AuthorityScope::Tenant,
            plan_digest,
            secure_plan_digest,
            target_scope_digest,
            secure_scope_digest,
            impact_class: ImpactClass::Destructive,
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

    #[test]
    fn full_2_of_3_distinct_human_quorum_ceremony_and_replay_guard() -> TestResult {
        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice1 = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let alice2 = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-2",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
        )?;
        let bob = make_enrollment_and_slots(
            &hw,
            "bob@hospital.example",
            "key:bob-1",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
        )?;
        let carol = make_enrollment_and_slots(
            &hw,
            "carol@hospital.example",
            "key:carol-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;

        // Pass unsorted to prove canonical stable-principal sorting gives identical digests.
        let snap_a = ApproverSetSnapshot::new(
            tenant.clone(),
            vec![
                carol.enrollment.clone(),
                alice2.enrollment.clone(),
                bob.enrollment.clone(),
                alice1.enrollment.clone(),
            ],
        )?;
        let snap_b = ApproverSetSnapshot::new(
            tenant.clone(),
            vec![
                alice1.enrollment,
                alice2.enrollment,
                bob.enrollment,
                carol.enrollment,
            ],
        )?;
        assert_eq!(snap_a.snapshot_digest(), snap_b.snapshot_digest());
        assert_eq!(snap_a.tenant_id(), &tenant);
        assert_eq!(snap_a.distinct_eligible_humans(), 3);
        assert_eq!(snap_a.enrollments().len(), 4);

        let policy = build_policy(
            &tenant,
            2,
            3,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let subject = build_subject(
            &tenant,
            &plan,
            &snap_a,
            &policy,
            "requester@hospital.example",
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

        let now = 1_700_000_500;
        let tv = TestSignerVerifier;
        let mut nonce_guard = ActivationNonceGuard::new();

        // Alice signs with key-1 and also with key-2 (still counts as 1 human!).
        let alice_signer_1 = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            alice1.slots,
            &hw,
            None,
        )?;
        let pctx = prepare_ctx(
            &subject,
            &snap_a,
            &policy,
            SignatureDomain::TenantAuthorization,
            now,
        );
        let mut s_a1 = CeremonySession::prepare(
            &subject,
            &snap_a,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-1"),
            &pctx,
        )?;
        assert_eq!(s_a1.state(), CeremonyState::Prepared);
        let view = s_a1.review_plan(&plan)?;
        assert_eq!(view.plan_id, "plan:patch-ring-0");
        assert_eq!(view.action_count, 2);
        assert_eq!(view.converge_action_count, 1);
        assert_eq!(view.derived_minimum_impact, ImpactClass::DisruptiveChange);
        assert!(view.requires_tenant_quorum);
        assert_eq!(
            view.targets,
            vec![String::from("host:srv-01"), String::from("host:srv-02")]
        );
        assert_eq!(s_a1.state(), CeremonyState::Reviewed);
        let act = s_a1.activate(&alice_signer_1, [0x11; 32], &tv, &mut nonce_guard)?;
        assert_eq!(act.subject_digest, subject.subject_digest());
        assert_eq!(act.challenge_nonce, [0x11; 32]);
        assert!(nonce_guard.is_consumed(&[0x11; 32]));
        assert_eq!(s_a1.state(), CeremonyState::Activated);
        let env_a1 = s_a1.sign(&alice_signer_1, now)?;
        assert_eq!(s_a1.state(), CeremonyState::Signed);

        let alice_signer_2 = HardwareSplitApproverSigner::new(
            String::from("key:alice-2"),
            suite,
            alice2.slots,
            &hw,
            Some(&tv),
        )?;
        let mut s_a2 = CeremonySession::prepare(
            &subject,
            &snap_a,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-2"),
            &pctx,
        )?;
        let _ = s_a2.review_plan(&plan)?;
        let _ = s_a2.activate(&alice_signer_2, [0x22; 32], &tv, &mut nonce_guard)?;
        let env_a2 = s_a2.sign(&alice_signer_2, now)?;

        let ctx = VerificationContext {
            logical_operation: "op:apply-ring-0",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap_a.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&policy),
            now,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            impact_classifier: &ConservativeImpactClassifier,
            verifier: &tv,
        };

        // Two distinct keys from the SAME human (Alice) MUST NOT satisfy 2-of-3 quorum!
        assert_eq!(
            verify_quorum(
                &subject,
                &plan,
                &snap_a,
                &policy,
                &[env_a1.clone(), env_a2],
                &ctx
            ),
            Err(ApproverError::QuorumNotMet {
                required: 2,
                distinct: 1,
            })
        );

        // Bob signs -> 2 distinct verified humans (Alice + Bob) satisfy 2-of-3 quorum!
        let bob_signer = HardwareSplitApproverSigner::new(
            String::from("key:bob-1"),
            suite,
            bob.slots,
            &hw,
            Some(&tv),
        )?;
        let mut s_bob = CeremonySession::prepare(
            &subject,
            &snap_a,
            &policy,
            PrincipalId::parse("bob@hospital.example")?,
            String::from("key:bob-1"),
            &pctx,
        )?;
        let _ = s_bob.review_plan(&plan)?;
        let _ = s_bob.activate(&bob_signer, [0x33; 32], &tv, &mut nonce_guard)?;
        let env_bob = s_bob.sign(&bob_signer, now)?;

        let mut verified =
            verify_quorum(&subject, &plan, &snap_a, &policy, &[env_a1, env_bob], &ctx)?;
        assert_eq!(verified.distinct_approvers(), 2);
        assert_eq!(verified.state(), CeremonyState::Verified);
        assert_eq!(verified.verified_humans().len(), 2);
        assert_eq!(verified.tenant_id(), &tenant);
        assert_eq!(verified.ceremony_id(), "ceremony:2026-001");
        assert_eq!(verified.logical_operation(), "op:apply-ring-0");
        assert_eq!(verified.subject_digest(), subject.subject_digest());
        assert_eq!(verified.plan_view().plan_id, "plan:patch-ring-0");
        assert_eq!(
            verified.policy_decision().assurance_label,
            AssuranceLabel::FullDiversity
        );

        // Consume with replay protection through opaque VerifiedQuorum & ReplayStore.
        let mut replay = ReplayGuard::new();
        let expected_rkey = ReplayKey::for_subject(&subject, "op:apply-ring-0")?;
        assert_eq!(verified.replay_key(), expected_rkey);
        assert_eq!(expected_rkey.tenant_id(), &tenant);
        assert_eq!(expected_rkey.ceremony_id(), "ceremony:2026-001");
        assert_eq!(expected_rkey.logical_operation(), "op:apply-ring-0");
        assert_eq!(expected_rkey.subject_digest(), subject.subject_digest());
        assert!(!replay.is_consumed(&expected_rkey));

        // Mismatched expected replay key fails closed with MixedSubject without consuming.
        let wrong_op_key = ReplayKey::for_subject(&subject, "op:other-operation")?;
        assert_eq!(
            verified.consume_expected(&mut replay, &wrong_op_key, now),
            Err(ApproverError::MixedSubject)
        );
        assert_eq!(verified.state(), CeremonyState::Verified);
        assert!(!replay.is_consumed(&expected_rkey));

        // Consuming with the internally bound key succeeds.
        let consumed_key = verified.consume(&mut replay, now)?;
        assert_eq!(consumed_key, expected_rkey);
        assert_eq!(verified.state(), CeremonyState::Consumed);
        assert!(replay.is_consumed(&expected_rkey));

        // Second consume on same VerifiedQuorum fails with InvalidTransition.
        assert_eq!(
            verified.consume(&mut replay, now),
            Err(ApproverError::InvalidTransition {
                from: CeremonyState::Consumed,
                to: CeremonyState::Consumed,
            })
        );
        // Replay guard rejects duplicate consumption of same ReplayKey.
        assert_eq!(
            replay.consume(expected_rkey),
            Err(ApproverError::ReplayDetected)
        );
        assert!(ReplayKey::for_subject(&subject, "BAD OP").is_err());

        // Non-canonical logical_operation rejected by verify_quorum.
        let bad_op_ctx = VerificationContext {
            logical_operation: "BAD OP",
            ..ctx
        };
        assert!(matches!(
            verify_quorum(&subject, &plan, &snap_a, &policy, &[], &bad_op_ctx),
            Err(ApproverError::InvalidSubject(_))
        ));
        Ok(())
    }

    #[test]
    fn custom_replay_store_and_consume_expected_paths() -> TestResult {
        struct DurableMockStore {
            keys: BTreeSet<ReplayKey>,
            fail_writes: bool,
        }

        impl ReplayStore for DurableMockStore {
            fn is_consumed(&self, key: &ReplayKey) -> Result<bool, ApproverError> {
                Ok(self.keys.contains(key))
            }

            fn consume(&mut self, key: ReplayKey) -> Result<(), ApproverError> {
                if self.fail_writes {
                    return Err(ApproverError::ReplayDetected);
                }
                if !self.keys.insert(key) {
                    return Err(ApproverError::ReplayDetected);
                }
                Ok(())
            }
        }

        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-dur",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![alice.enrollment])?;
        let policy = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let subject = build_subject_for_op(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:durable-test",
            None,
            None,
        )?;
        let now = 1_700_000_100;
        let tv = TestSignerVerifier;
        let mut nonce_guard = ActivationNonceGuard::new();
        let signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-dur"),
            suite,
            alice.slots,
            &hw,
            None,
        )?;
        let pctx = prepare_ctx(
            &subject,
            &snap,
            &policy,
            SignatureDomain::TenantAuthorization,
            now,
        );
        let mut session = CeremonySession::prepare(
            &subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-dur"),
            &pctx,
        )?;
        let _ = session.review_plan(&plan)?;
        let _ = session.activate(&signer, [0x91; 32], &tv, &mut nonce_guard)?;
        let env = session.sign(&signer, now)?;

        let ctx = VerificationContext {
            logical_operation: "op:durable-test",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&policy),
            now,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            impact_classifier: &ConservativeImpactClassifier,
            verifier: &tv,
        };
        let mut verified = verify_quorum(&subject, &plan, &snap, &policy, &[env], &ctx)?;
        let key = ReplayKey::for_subject(&subject, "op:durable-test")?;

        let mut failing_store = DurableMockStore {
            keys: BTreeSet::new(),
            fail_writes: true,
        };
        assert_eq!(
            verified.consume_expected(&mut failing_store, &key, now),
            Err(ApproverError::ReplayDetected)
        );
        // Failed durable write leaves verified state unchanged.
        assert_eq!(verified.state(), CeremonyState::Verified);

        let mut store = DurableMockStore {
            keys: BTreeSet::new(),
            fail_writes: false,
        };
        assert!(!store.is_consumed(&key)?);
        verified.consume_expected(&mut store, &key, now)?;
        assert_eq!(verified.state(), CeremonyState::Consumed);
        assert!(store.is_consumed(&key)?);
        // Second consume_expected on same witness fails with InvalidTransition.
        assert_eq!(
            verified.consume_expected(&mut store, &key, now),
            Err(ApproverError::InvalidTransition {
                from: CeremonyState::Consumed,
                to: CeremonyState::Consumed,
            })
        );
        Ok(())
    }

    #[test]
    fn subject_and_attestation_validation_and_parsing_edge_cases() -> TestResult {
        // ImpactClass roundtrip & quorum requirement.
        for (raw, expected, req) in [
            ("observe", ImpactClass::Observe, false),
            ("standard-change", ImpactClass::StandardChange, false),
            ("disruptive-change", ImpactClass::DisruptiveChange, true),
            ("destructive", ImpactClass::Destructive, true),
            ("privileged-access", ImpactClass::PrivilegedAccess, true),
            ("trust-change", ImpactClass::TrustChange, true),
        ] {
            assert_eq!(ImpactClass::parse(raw), Some(expected));
            assert_eq!(expected.as_str(), raw);
            assert_eq!(format!("{expected}"), raw);
            assert_eq!(expected.requires_tenant_quorum(), req);
        }
        assert_eq!(ImpactClass::parse("unknown"), None);
        assert!(ImpactClass::Observe < ImpactClass::StandardChange);
        assert!(ImpactClass::StandardChange < ImpactClass::DisruptiveChange);
        assert!(ImpactClass::DisruptiveChange < ImpactClass::Destructive);
        assert!(ImpactClass::Destructive < ImpactClass::PrivilegedAccess);
        assert!(ImpactClass::PrivilegedAccess < ImpactClass::TrustChange);

        // AuthorityScope roundtrip.
        for (raw, expected) in [
            ("tenant", AuthorityScope::Tenant),
            ("site", AuthorityScope::Site),
            ("offline-self", AuthorityScope::OfflineSelf),
        ] {
            assert_eq!(AuthorityScope::parse(raw), Some(expected));
            assert_eq!(expected.as_str(), raw);
            assert_eq!(format!("{expected}"), raw);
        }
        assert_eq!(AuthorityScope::parse("global"), None);

        // AttestationSubjectType roundtrip.
        for (raw, expected) in [
            (
                "AuthorizationSubject",
                AttestationSubjectType::AuthorizationSubject,
            ),
            ("ProfileException", AttestationSubjectType::ProfileException),
            (
                "AgentlessTransportException",
                AttestationSubjectType::AgentlessTransportException,
            ),
            (
                "CryptoProfileSelection",
                AttestationSubjectType::CryptoProfileSelection,
            ),
            (
                "LegacyMechanismException",
                AttestationSubjectType::LegacyMechanismException,
            ),
        ] {
            assert_eq!(AttestationSubjectType::parse(raw), Some(expected));
            assert_eq!(expected.as_str(), raw);
            assert_eq!(format!("{expected}"), raw);
        }
        assert_eq!(AttestationSubjectType::parse("Other"), None);

        // QuorumSpec bounds.
        assert!(QuorumSpec::new(0, 1).is_err());
        assert!(QuorumSpec::new(3, 2).is_err());
        assert!(QuorumSpec::new(1, MAX_QUORUM_APPROVERS + 1).is_err());
        assert!(QuorumSpec::new(1, MAX_QUORUM_APPROVERS).is_ok());

        // AuthorizationSubject field validation rejections.
        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let a_fix = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:a1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![a_fix.enrollment])?;
        let policy = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let base_subject = build_subject(
            &tenant,
            &plan,
            &snap,
            &policy,
            "requester@hospital.example",
            None,
            None,
        )?;
        let base = base_subject.fields().clone();

        // Exact token max length passes; +1 fails.
        let mut ok_max = base.clone();
        ok_max.nonce_b64 = "a".repeat(MAX_CEREMONY_TOKEN_LEN);
        assert!(AuthorizationSubject::new(ok_max).is_ok());

        let mut bad = base.clone();
        bad.ceremony_id = String::from("BAD ID");
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.nonce_b64 = String::new();
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.nonce_b64 = "a".repeat(MAX_CEREMONY_TOKEN_LEN + 1);
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.nonce_b64 = String::from("bad\"quote");
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.nonce_b64 = String::from("bad\\slash");
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.tenant_id = TenantId::nil();
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.expires_at = bad.issued_at;
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.content_digests = vec![try_sha256(b"x")?; MAX_SUBJECT_LIST_ITEMS + 1];
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.approval_refs = vec![String::from("ref"); MAX_SUBJECT_LIST_ITEMS + 1];
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.approval_refs = vec![String::from("bad ref")];
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.required_components = Vec::new();
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.required_components = vec![String::from("ed25519"), String::from("ed25519")];
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.required_components = vec![String::from("BAD ALG")];
        assert!(AuthorizationSubject::new(bad).is_err());

        // Assurance label coupling rules (both refs are SHA-512 matching munio-crypto).
        let mut bad = base.clone();
        bad.profile_exception_ref = Some(try_sha512(b"exc")?);
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.assurance_label = AssuranceLabel::ReducedDiversity;
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut ok_reduced = base.clone();
        ok_reduced.assurance_label = AssuranceLabel::ReducedDiversity;
        ok_reduced.profile_exception_ref = Some(try_sha512(b"exc")?);
        assert!(AuthorizationSubject::new(ok_reduced).is_ok());

        let mut bad = base.clone();
        bad.assurance_label = AssuranceLabel::CnsaSingleFamily;
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.assurance_label = AssuranceLabel::CnsaHashHedged;
        bad.profile_selection_ref = Some(try_sha512(b"sel")?);
        bad.profile_exception_ref = Some(try_sha512(b"exc")?);
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut ok_cnsa = base.clone();
        ok_cnsa.assurance_label = AssuranceLabel::CnsaHashHedged;
        ok_cnsa.profile_selection_ref = Some(try_sha512(b"sel")?);
        assert!(AuthorizationSubject::new(ok_cnsa).is_ok());

        // MCJ-1 counter overflow check.
        let mut bad = base.clone();
        bad.recovery_generation = u64::MAX;
        assert!(matches!(
            AuthorizationSubject::new(bad),
            Err(ApproverError::CanonicalEncode(_))
        ));
        let mut bad = base.clone();
        bad.trust_epoch = (MCJ1_MAX_SAFE_INT as u64) + 1;
        assert!(matches!(
            AuthorizationSubject::new(bad),
            Err(ApproverError::CanonicalEncode(_))
        ));

        // ApproverAttestation canonical encode/decode roundtrip and negative checks.
        let att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: base_subject.subject_digest(),
            key_id: String::from("key:a1"),
            signer_principal_id: PrincipalId::parse("alice@hospital.example")?,
            enrollment_binding_digest: try_sha512(b"binding")?,
        };
        let bytes = att.to_canonical_bytes()?;
        assert_eq!(ApproverAttestation::from_canonical_bytes(&bytes)?, att);

        let mut bad_att = att.clone();
        bad_att.key_id = String::from("BAD KEY");
        assert!(bad_att.to_canonical_bytes().is_err());

        assert!(ApproverAttestation::from_canonical_bytes(&[0xff, 0xfe]).is_err());
        assert!(ApproverAttestation::from_canonical_bytes(b"not-json").is_err());
        assert!(ApproverAttestation::from_canonical_bytes(b"[]").is_err());
        assert!(ApproverAttestation::from_canonical_bytes(b"{}").is_err());
        let non_canonical = format!(" {} ", core::str::from_utf8(&bytes)?);
        assert!(ApproverAttestation::from_canonical_bytes(non_canonical.as_bytes()).is_err());

        let bad_domain =
            core::str::from_utf8(&bytes)?.replace(APPROVER_ATTESTATION_DOMAIN, "munio/other");
        assert!(ApproverAttestation::from_canonical_bytes(bad_domain.as_bytes()).is_err());

        let bad_type = core::str::from_utf8(&bytes)?.replace("AuthorizationSubject", "UnknownType");
        assert!(ApproverAttestation::from_canonical_bytes(bad_type.as_bytes()).is_err());

        let bad_digest = core::str::from_utf8(&bytes)?.replace(
            &format!("sha512:{}", att.subject_digest.to_hex()),
            "sha512:nothex",
        );
        assert!(ApproverAttestation::from_canonical_bytes(bad_digest.as_bytes()).is_err());

        let missing_prefix = core::str::from_utf8(&bytes)?.replace(
            &format!("sha512:{}", att.subject_digest.to_hex()),
            &att.subject_digest.to_hex(),
        );
        assert!(ApproverAttestation::from_canonical_bytes(missing_prefix.as_bytes()).is_err());

        let bad_key = core::str::from_utf8(&bytes)?.replace("key:a1", "BAD KEY");
        assert!(ApproverAttestation::from_canonical_bytes(bad_key.as_bytes()).is_err());

        let bad_principal =
            core::str::from_utf8(&bytes)?.replace("alice@hospital.example", "ALICE");
        assert!(ApproverAttestation::from_canonical_bytes(bad_principal.as_bytes()).is_err());

        let bad_bind = core::str::from_utf8(&bytes)?.replace(
            &format!("sha512:{}", att.enrollment_binding_digest.to_hex()),
            "sha512:bad",
        );
        assert!(ApproverAttestation::from_canonical_bytes(bad_bind.as_bytes()).is_err());

        let non_str_field = core::str::from_utf8(&bytes)?.replace("\"key:a1\"", "123");
        assert!(ApproverAttestation::from_canonical_bytes(non_str_field.as_bytes()).is_err());
        Ok(())
    }

    #[test]
    fn custody_enrollment_snapshot_and_policy_invariants() -> TestResult {
        for (c, hw) in [
            (ComponentCustody::HardwareToken, true),
            (ComponentCustody::TenantHsm, true),
            (ComponentCustody::TenantLocalSealedSoftware, false),
            (ComponentCustody::ManagementPlaneSoftware, false),
        ] {
            assert_eq!(c.is_hardware_backed(), hw);
            assert_eq!(format!("{c}"), c.as_str());
        }

        // SignatureSuite::is_classical_component registry classification.
        assert!(SignatureSuite::Mns3Ed25519MlDsa65Slh192s.is_classical_component("ed25519"));
        assert!(!SignatureSuite::Mns3Ed25519MlDsa65Slh192s.is_classical_component("ml-dsa-65"));
        assert!(
            !SignatureSuite::Mns3Ed25519MlDsa65Slh192s.is_classical_component("slh-dsa-sha2-192s")
        );
        assert!(SignatureSuite::Mns2Ed25519MlDsa65.is_classical_component("ed25519"));
        assert!(!SignatureSuite::Cnsa2MlDsa87.is_classical_component("ml-dsa-87"));
        assert!(!SignatureSuite::Cnsa2MlDsa87.is_classical_component("ed25519"));

        // HardwareActivationPolicy validation & suite-aware custody enforcement.
        let bad_presence = HardwareActivationPolicy {
            require_pin: true,
            require_per_signature_presence: false,
            require_certified_non_exportable: true,
            allow_local_sealed_pq_software: false,
        };
        assert!(bad_presence.validate().is_err());

        let bad_cert = HardwareActivationPolicy {
            require_pin: true,
            require_per_signature_presence: true,
            require_certified_non_exportable: false,
            allow_local_sealed_pq_software: false,
        };
        assert!(bad_cert.validate().is_err());

        let strict_hw = HardwareActivationPolicy {
            require_pin: true,
            require_per_signature_presence: true,
            require_certified_non_exportable: true,
            allow_local_sealed_pq_software: false,
        };
        let hybrid_suite = SignatureSuite::Mns2Ed25519MlDsa65;
        assert!(
            strict_hw
                .check_component_custody(
                    hybrid_suite,
                    "ed25519",
                    ComponentCustody::ManagementPlaneSoftware,
                    true,
                )
                .is_err()
        );
        assert!(
            strict_hw
                .check_component_custody(
                    hybrid_suite,
                    "ed25519",
                    ComponentCustody::TenantLocalSealedSoftware,
                    false,
                )
                .is_err()
        );
        assert!(
            strict_hw
                .check_component_custody(
                    hybrid_suite,
                    "ml-dsa-65",
                    ComponentCustody::TenantLocalSealedSoftware,
                    false,
                )
                .is_err()
        );
        assert!(
            strict_hw
                .check_component_custody(
                    hybrid_suite,
                    "ed25519",
                    ComponentCustody::HardwareToken,
                    false,
                )
                .is_err()
        );
        assert!(
            strict_hw
                .check_component_custody(
                    hybrid_suite,
                    "unknown-alg",
                    ComponentCustody::TenantHsm,
                    true,
                )
                .is_err()
        );
        assert!(
            strict_hw
                .check_component_custody(
                    hybrid_suite,
                    "ml-dsa-65",
                    ComponentCustody::TenantHsm,
                    true
                )
                .is_ok()
        );

        // CNSA 2.0 all-software custody is unconditionally rejected even when
        // allow_local_sealed_pq_software is enabled (at least one hardware-backed component).
        let split_policy = default_activation_policy();
        assert_eq!(
            split_policy.check_suite_custodies(
                SignatureSuite::Cnsa2MlDsa87,
                &[(
                    "ml-dsa-87",
                    ComponentCustody::TenantLocalSealedSoftware,
                    false
                )],
            ),
            Err(ApproverError::CustodyViolation(
                "at least one enrolled component must be hardware-backed",
            ))
        );
        assert!(
            split_policy
                .check_suite_custodies(
                    SignatureSuite::Cnsa2MlDsa87Slh256s,
                    &[
                        (
                            "ml-dsa-87",
                            ComponentCustody::TenantLocalSealedSoftware,
                            false
                        ),
                        (
                            "slh-dsa-sha2-256s",
                            ComponentCustody::TenantLocalSealedSoftware,
                            false,
                        ),
                    ],
                )
                .is_err()
        );
        assert!(
            split_policy
                .check_suite_custodies(
                    SignatureSuite::Cnsa2MlDsa87Slh256s,
                    &[
                        ("ml-dsa-87", ComponentCustody::TenantHsm, true),
                        (
                            "slh-dsa-sha2-256s",
                            ComponentCustody::TenantLocalSealedSoftware,
                            false,
                        ),
                    ],
                )
                .is_ok()
        );
        assert!(
            split_policy
                .check_suite_custodies(
                    SignatureSuite::Cnsa2MlDsa87,
                    &[("ml-dsa-87", ComponentCustody::TenantHsm, true)],
                )
                .is_ok()
        );

        // Enrollment rejections.
        let suite = SignatureSuite::Mns2Ed25519MlDsa65;
        let alice = PrincipalId::parse("alice@hospital.example")?;
        let good_comps = vec![
            EnrolledComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("k:ed"),
                public_key: vec![1, 2, 3],
                custody: ComponentCustody::HardwareToken,
                certified_non_exportable: true,
            },
            EnrolledComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("k:ml"),
                public_key: vec![4, 5, 6],
                custody: ComponentCustody::TenantLocalSealedSoftware,
                certified_non_exportable: false,
            },
        ];

        assert!(
            ApproverEnrollment::new(
                alice.clone(),
                String::from("BAD"),
                suite,
                good_comps.clone(),
                false,
            )
            .is_err()
        );
        // Wrong order.
        let mut wrong_order = good_comps.clone();
        wrong_order.reverse();
        assert!(
            ApproverEnrollment::new(
                alice.clone(),
                String::from("k:1"),
                suite,
                wrong_order,
                false,
            )
            .is_err()
        );
        // Bad component key id.
        let mut bad_cid = good_comps.clone();
        bad_cid[0].key_id = String::from("BAD ID");
        assert!(
            ApproverEnrollment::new(alice.clone(), String::from("k:1"), suite, bad_cid, false)
                .is_err()
        );
        // Duplicate component key id.
        let mut dup_cid = good_comps.clone();
        dup_cid[1].key_id = dup_cid[0].key_id.clone();
        assert!(
            ApproverEnrollment::new(alice.clone(), String::from("k:1"), suite, dup_cid, false)
                .is_err()
        );
        // Empty public key.
        let mut empty_pk = good_comps.clone();
        empty_pk[0].public_key.clear();
        assert!(
            ApproverEnrollment::new(alice.clone(), String::from("k:1"), suite, empty_pk, false)
                .is_err()
        );
        // All-software CNSA enrollment is rejected directly at construction.
        assert_eq!(
            ApproverEnrollment::new(
                alice.clone(),
                String::from("k:cnsa-sw"),
                SignatureSuite::Cnsa2MlDsa87,
                vec![EnrolledComponentKey {
                    algorithm: String::from("ml-dsa-87"),
                    key_id: String::from("k:cnsa-sw:ml"),
                    public_key: vec![9, 8, 7],
                    custody: ComponentCustody::TenantLocalSealedSoftware,
                    certified_non_exportable: false,
                }],
                false,
            ),
            Err(ApproverError::CustodyViolation(
                "at least one enrolled component must be hardware-backed",
            ))
        );

        // Snapshot rejections: empty, nil tenant, duplicate composite key_id, all revoked.
        let tenant = sample_tenant()?;
        assert!(ApproverSetSnapshot::new(tenant.clone(), Vec::new()).is_err());
        let e1 = ApproverEnrollment::new(
            alice.clone(),
            String::from("key:dup"),
            suite,
            good_comps.clone(),
            false,
        )?;
        let e2 = ApproverEnrollment::new(
            PrincipalId::parse("bob@hospital.example")?,
            String::from("key:dup"),
            suite,
            good_comps.clone(),
            false,
        )?;
        assert!(ApproverSetSnapshot::new(tenant.clone(), vec![e1.clone(), e2]).is_err());
        let rev_comps = vec![
            EnrolledComponentKey {
                algorithm: String::from("ed25519"),
                key_id: String::from("k:rev-ed"),
                public_key: vec![11, 12, 13],
                custody: ComponentCustody::HardwareToken,
                certified_non_exportable: true,
            },
            EnrolledComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("k:rev-ml"),
                public_key: vec![14, 15, 16],
                custody: ComponentCustody::TenantLocalSealedSoftware,
                certified_non_exportable: false,
            },
        ];
        let revoked_e = ApproverEnrollment::new(
            alice.clone(),
            String::from("key:rev"),
            suite,
            rev_comps,
            true,
        )?;
        assert!(ApproverSetSnapshot::new(tenant.clone(), vec![revoked_e.clone()]).is_err());

        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![e1, revoked_e])?;
        assert_eq!(snap.distinct_eligible_humans(), 1);
        assert_eq!(
            snap.resolve_active("key:rev", &alice),
            Err(ApproverError::KeyRevoked)
        );
        assert_eq!(
            snap.resolve_active("key:unknown", &alice),
            Err(ApproverError::ApproverNotEnrolled)
        );
        assert_eq!(
            snap.resolve_active("key:dup", &PrincipalId::parse("bob@hospital.example")?),
            Err(ApproverError::ApproverNotEnrolled)
        );

        // Policy rejections: separation off, validity 0 or > MAX, profile/suite mismatch,
        // snapshot n mismatch, impossible quorum after excluding requester.
        let mut bad_p = ApprovalPolicyInput {
            tenant_id: tenant.clone(),
            quorum: QuorumSpec::new(1, 1)?,
            enforce_requester_separation: false,
            profile: CryptoProfile::HybridDefenseInDepth,
            suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            assurance_label: AssuranceLabel::FullDiversity,
            activation_policy: default_activation_policy(),
            max_validity_secs: 60,
            min_recovery_generation: 1,
            min_trust_epoch: 1,
            min_revocation_epoch: 1,
            min_profile_epoch: 1,
            min_key_set_epoch: 1,
        };
        assert!(ApprovalPolicy::new(bad_p.clone()).is_err());
        bad_p.enforce_requester_separation = true;
        bad_p.max_validity_secs = 0;
        assert!(ApprovalPolicy::new(bad_p.clone()).is_err());
        bad_p.max_validity_secs = MAX_SUBJECT_VALIDITY_SECS + 1;
        assert!(ApprovalPolicy::new(bad_p.clone()).is_err());
        bad_p.max_validity_secs = MAX_SUBJECT_VALIDITY_SECS;
        assert!(ApprovalPolicy::new(bad_p.clone()).is_ok());

        bad_p.profile = CryptoProfile::Cnsa2_0;
        assert!(ApprovalPolicy::new(bad_p).is_err());

        // Validate against snapshot: impossible when sole enrolled human is the requester.
        let pol_1_of_1 = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            AssuranceLabel::FullDiversity,
        )?;
        assert!(pol_1_of_1.validate_against_snapshot(&snap, &alice).is_err());
        let pol_1_of_2 = build_policy(
            &tenant,
            1,
            2,
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            AssuranceLabel::FullDiversity,
        )?;
        assert!(
            pol_1_of_2
                .validate_against_snapshot(&snap, &PrincipalId::parse("other@hospital.example")?)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn hardware_handles_slots_and_challenge_response_activation_guards() -> TestResult {
        // HardwareKeyHandle validation.
        assert!(
            HardwareKeyHandle::new(
                String::from("BAD"),
                String::from("k:1"),
                String::from("slot:1"),
                vec![1],
            )
            .is_err()
        );
        assert!(
            HardwareKeyHandle::new(
                String::from("ed25519"),
                String::from("BAD"),
                String::from("slot:1"),
                vec![1],
            )
            .is_err()
        );
        assert!(
            HardwareKeyHandle::new(
                String::from("ed25519"),
                String::from("k:1"),
                String::from("BAD"),
                vec![1],
            )
            .is_err()
        );
        assert!(
            HardwareKeyHandle::new(
                String::from("ed25519"),
                String::from("k:1"),
                String::from("slot:1"),
                Vec::new(),
            )
            .is_err()
        );

        // LocalSealedPqSlot rejects classical components and malformed inputs.
        let suite = SignatureSuite::Mns2Ed25519MlDsa65;
        assert!(matches!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ed25519"),
                    key_id: String::from("k:ed"),
                    secret_key: SecretVec::new(vec![1, 2, 3]),
                },
                vec![4, 5, 6],
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert!(matches!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ml-dsa-87"),
                    key_id: String::from("k:ml"),
                    secret_key: SecretVec::new(vec![1, 2, 3]),
                },
                vec![4, 5, 6],
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("BAD"),
                    secret_key: SecretVec::new(vec![1, 2, 3]),
                },
                vec![4, 5, 6],
            )
            .is_err()
        );
        assert!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("k:ml"),
                    secret_key: SecretVec::new(Vec::new()),
                },
                vec![4, 5, 6],
            )
            .is_err()
        );
        assert!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("k:ml"),
                    secret_key: SecretVec::new(vec![1, 2, 3]),
                },
                Vec::new(),
            )
            .is_err()
        );

        // HardwareSplitApproverSigner rejects all-software CNSA suite, missing PQ adapter,
        // non-hardware backend report, and mismatched public key.
        let hw = MockHardwareDeviceBackend::new();
        let tv = TestSignerVerifier;
        let cnsa_sw_slot = ApproverKeySlot::LocalSealedPq(LocalSealedPqSlot::new(
            SignatureSuite::Cnsa2MlDsa87,
            SigningComponentKey {
                algorithm: String::from("ml-dsa-87"),
                key_id: String::from("k:cnsa:ml"),
                secret_key: SecretVec::new(vec![7, 8, 9]),
            },
            vec![1, 2, 3],
        )?);
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:cnsa-sw"),
                SignatureSuite::Cnsa2MlDsa87,
                vec![cnsa_sw_slot],
                &hw,
                Some(&tv),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        let fix_split = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-split",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
        )?;
        // Missing pq_software_signer when a LocalSealedPq slot is present fails closed.
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:alice-split"),
                suite,
                fix_split.slots,
                &hw,
                None,
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // Hardware backend reporting non-hardware custody or mismatched public key rejected.
        let bad_custody_hw = MockHardwareDeviceBackend::new();
        let bad_pk = bad_custody_hw.insert_slot(
            String::from("slot:bad-custody"),
            "ml-dsa-87",
            vec![1, 2, 3],
            ComponentCustody::ManagementPlaneSoftware,
            false,
        );
        let bad_handle = HardwareKeyHandle::new(
            String::from("ml-dsa-87"),
            String::from("k:bad"),
            String::from("slot:bad-custody"),
            bad_pk,
        )?;
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:bad"),
                SignatureSuite::Cnsa2MlDsa87,
                vec![ApproverKeySlot::Hardware(bad_handle)],
                &bad_custody_hw,
                None,
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        let mismatched_pk_hw = MockHardwareDeviceBackend::new();
        let _real_pk = mismatched_pk_hw.insert_slot(
            String::from("slot:mismatch"),
            "ml-dsa-87",
            vec![1, 2, 3],
            ComponentCustody::TenantHsm,
            true,
        );
        let mismatch_handle = HardwareKeyHandle::new(
            String::from("ml-dsa-87"),
            String::from("k:mismatch"),
            String::from("slot:mismatch"),
            vec![0xff; 32],
        )?;
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:mismatch"),
                SignatureSuite::Cnsa2MlDsa87,
                vec![ApproverKeySlot::Hardware(mismatch_handle)],
                &mismatched_pk_hw,
                None,
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // ActivationNonceGuard & HardwareActivationChallenge checks.
        let alice = PrincipalId::parse("alice@hospital.example")?;
        let subj_digest = try_sha512(b"kat-subject")?;
        assert!(
            HardwareActivationChallenge::new(
                subj_digest,
                [0u8; 32],
                alice.clone(),
                String::from("key:a1"),
                SignatureDomain::TenantAuthorization,
                suite,
            )
            .is_err()
        );
        assert!(
            HardwareActivationChallenge::new(
                subj_digest,
                [1u8; 32],
                alice.clone(),
                String::from("BAD"),
                SignatureDomain::TenantAuthorization,
                suite,
            )
            .is_err()
        );
        let mut guard = ActivationNonceGuard::new();
        assert!(guard.record_fresh([0u8; 32]).is_err());
        guard.record_fresh([0xaa; 32])?;
        assert!(guard.is_consumed(&[0xaa; 32]));
        assert!(guard.record_fresh([0xaa; 32]).is_err());
        Ok(())
    }

    #[test]
    fn ceremony_state_machine_activation_and_error_paths() -> TestResult {
        // Exhaustive state transition checks.
        assert!(!CeremonyState::Prepared.is_terminal());
        assert!(!CeremonyState::Reviewed.is_terminal());
        assert!(!CeremonyState::Activated.is_terminal());
        assert!(!CeremonyState::Signed.is_terminal());
        assert!(!CeremonyState::Verified.is_terminal());
        assert!(CeremonyState::Consumed.is_terminal());
        assert!(CeremonyState::Denied.is_terminal());
        assert!(CeremonyState::Expired.is_terminal());
        assert!(CeremonyState::Revoked.is_terminal());
        assert!(CeremonyState::Failed.is_terminal());

        for state in [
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
            assert_eq!(format!("{state}"), state.as_str());
        }
        assert!(
            CeremonyState::Prepared
                .transition_to(CeremonyState::Signed)
                .is_err()
        );
        assert!(
            CeremonyState::Reviewed
                .transition_to(CeremonyState::Verified)
                .is_err()
        );
        assert!(
            CeremonyState::Activated
                .transition_to(CeremonyState::Consumed)
                .is_err()
        );
        assert!(
            CeremonyState::Signed
                .transition_to(CeremonyState::Verified)
                .is_ok()
        );
        assert!(
            CeremonyState::Signed
                .transition_to(CeremonyState::Denied)
                .is_err()
        );
        assert!(
            CeremonyState::Verified
                .transition_to(CeremonyState::Consumed)
                .is_ok()
        );
        assert!(
            CeremonyState::Verified
                .transition_to(CeremonyState::Denied)
                .is_err()
        );
        assert!(
            CeremonyState::Denied
                .transition_to(CeremonyState::Prepared)
                .is_err()
        );

        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let bob = make_enrollment_and_slots(
            &hw,
            "bob@hospital.example",
            "key:bob-1",
            SignatureSuite::Mns2Ed25519MlDsa65,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(
            tenant.clone(),
            vec![alice.enrollment.clone(), bob.enrollment],
        )?;
        let policy = build_policy(
            &tenant,
            1,
            2,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let subject = build_subject(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            None,
            None,
        )?;
        let now = 1_700_000_000; // inclusive issued_at boundary!

        // Plan mismatch checks (tenant, plan digest, scope, window, content, impact).
        let other_tenant = TenantId::parse("11111111-1111-1111-1111-111111111111")?;
        let other_tenant_plan = sample_plan(&other_tenant)?;
        assert_eq!(
            verify_and_render_plan(&subject, &other_tenant_plan),
            Err(ApproverError::PlanDigestMismatch)
        );
        let mut modified_snap = plan.snapshot().clone();
        modified_snap.plan_id = String::from("plan:tampered");
        let tampered_plan = CompiledPlan::from_snapshot(modified_snap)?;
        assert_eq!(
            verify_and_render_plan(&subject, &tampered_plan),
            Err(ApproverError::PlanDigestMismatch)
        );

        // Scope digest, window digest, and content digest tampering are each independently caught.
        let mut bad_scope = subject.fields().clone();
        bad_scope.target_scope_digest = try_sha256(b"wrong-scope")?;
        assert_eq!(
            verify_and_render_plan(&AuthorizationSubject::new(bad_scope)?, &plan),
            Err(ApproverError::PlanDigestMismatch)
        );
        let mut bad_sec_scope = subject.fields().clone();
        bad_sec_scope.secure_scope_digest = try_sha512(b"wrong-sec-scope")?;
        assert_eq!(
            verify_and_render_plan(&AuthorizationSubject::new(bad_sec_scope)?, &plan),
            Err(ApproverError::PlanDigestMismatch)
        );
        let mut bad_window = subject.fields().clone();
        bad_window.window_digest = try_sha256(b"wrong-window")?;
        assert_eq!(
            verify_and_render_plan(&AuthorizationSubject::new(bad_window)?, &plan),
            Err(ApproverError::PlanDigestMismatch)
        );
        let mut bad_content = subject.fields().clone();
        bad_content.content_digests = vec![try_sha256(b"wrong-content")?];
        assert_eq!(
            verify_and_render_plan(&AuthorizationSubject::new(bad_content)?, &plan),
            Err(ApproverError::PlanDigestMismatch)
        );

        // Understated impact_class fails closed (Converge plan cannot be labeled Observe).
        let mut understated = subject.fields().clone();
        understated.impact_class = ImpactClass::Observe;
        assert!(matches!(
            verify_and_render_plan(&AuthorizationSubject::new(understated)?, &plan),
            Err(ApproverError::InvalidSubject(_))
        ));

        // Plan with embedded destructive impact_class elevates minimum impact and rejects StandardChange.
        let mut destructive_snap = plan.snapshot().clone();
        destructive_snap.actions[1].extra_fields.insert(
            String::from("impact_class"),
            JsonValue::String(String::from("destructive")),
        );
        let destructive_plan = CompiledPlan::from_snapshot(destructive_snap)?;
        assert_eq!(
            derive_minimum_impact_class(&destructive_plan)?,
            ImpactClass::Destructive
        );
        assert_eq!(
            evaluate_quorum_requirement(&destructive_plan, ImpactClass::Destructive)?,
            QuorumRequirement::MandatoryHardwareQuorum
        );
        assert!(
            evaluate_quorum_requirement(&destructive_plan, ImpactClass::DisruptiveChange).is_err()
        );

        // Observe-only plan allows Optional quorum requirement.
        let observe_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:obs-only"),
            actions: vec![PlanAction {
                action_id: String::from("act-1"),
                target: String::from("host:srv-01"),
                kind: ActionKind::Observe,
                priority: 1,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: BTreeMap::new(),
        })?;
        assert_eq!(
            derive_minimum_impact_class(&observe_plan)?,
            ImpactClass::Observe
        );
        assert_eq!(
            evaluate_quorum_requirement(&observe_plan, ImpactClass::Observe)?,
            QuorumRequirement::Optional
        );

        // Malformed impact_class or content_digest in plan metadata fails closed.
        let mut bad_meta_snap = plan.snapshot().clone();
        bad_meta_snap.extra_fields.insert(
            String::from("impact_class"),
            JsonValue::String(String::from("not-an-impact")),
        );
        let bad_meta_plan = CompiledPlan::from_snapshot(bad_meta_snap)?;
        assert!(derive_minimum_impact_class(&bad_meta_plan).is_err());

        let mut bad_content_meta = plan.snapshot().clone();
        bad_content_meta.extra_fields.insert(
            String::from("content_digest"),
            JsonValue::String(String::from("not-a-sha256")),
        );
        let bad_content_plan = CompiledPlan::from_snapshot(bad_content_meta)?;
        assert_eq!(
            extract_plan_content_digests(&bad_content_plan),
            Err(ApproverError::PlanDigestMismatch)
        );

        // Prepare error branches: requester self-approval, wrong enrolled suite, TrustRootUpdate
        // without TrustChange impact class.
        let pctx = prepare_ctx(
            &subject,
            &snap,
            &policy,
            SignatureDomain::TenantAuthorization,
            now,
        );
        let trust_pctx = prepare_ctx(
            &subject,
            &snap,
            &policy,
            SignatureDomain::TrustRootUpdate,
            now,
        );
        assert_eq!(
            CeremonySession::prepare(
                &subject,
                &snap,
                &policy,
                PrincipalId::parse("req@hospital.example")?,
                String::from("key:alice-1"),
                &pctx,
            )
            .err(),
            Some(ApproverError::RequesterSelfApproval)
        );
        assert!(matches!(
            CeremonySession::prepare(
                &subject,
                &snap,
                &policy,
                PrincipalId::parse("bob@hospital.example")?,
                String::from("key:bob-1"),
                &pctx,
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        assert!(matches!(
            CeremonySession::prepare(
                &subject,
                &snap,
                &policy,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-1"),
                &trust_pctx,
            ),
            Err(ApproverError::InvalidSubject(_))
        ));

        // Deny transition works from Prepared.
        let mut deny_session = CeremonySession::prepare(
            &subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-1"),
            &pctx,
        )?;
        deny_session.deny()?;
        assert_eq!(deny_session.state(), CeremonyState::Denied);
        assert!(deny_session.review_plan(&plan).is_err());

        // Hardware activation failures: cached touch, missing PIN, zero nonce, tampered signature,
        // empty signature, wrong subject digest, nonce reuse, custody mismatch, wrong signer key_id.
        let tv = TestSignerVerifier;
        let mut nonce_guard = ActivationNonceGuard::new();

        let make_alice_slots = |backend: &MockHardwareDeviceBackend| -> Result<Vec<ApproverKeySlot>, Box<dyn std::error::Error>> {
            let mut slots = Vec::new();
            for (idx, comp) in alice.enrollment.components().iter().enumerate() {
                let slot_id = format!("slot:key:alice-1:{}:{idx}", comp.algorithm);
                let _ = backend.insert_slot(
                    slot_id.clone(),
                    &comp.algorithm,
                    format!("sk:alice@hospital.example:key:alice-1:{}", comp.algorithm).into_bytes(),
                    comp.custody,
                    comp.certified_non_exportable,
                );
                slots.push(ApproverKeySlot::Hardware(HardwareKeyHandle::new(
                    comp.algorithm.clone(),
                    comp.key_id.clone(),
                    slot_id,
                    comp.public_key.clone(),
                )?));
            }
            Ok(slots)
        };

        let make_reviewed_session =
            || -> Result<CeremonySession<'_>, Box<dyn std::error::Error>> {
                let mut session = CeremonySession::prepare(
                    &subject,
                    &snap,
                    &policy,
                    PrincipalId::parse("alice@hospital.example")?,
                    String::from("key:alice-1"),
                    &pctx,
                )?;
                let _ = session.review_plan(&plan)?;
                Ok(session)
            };

        // Cached touch rejected and transitions session to terminal Failed.
        let mut s_cached = make_reviewed_session()?;
        let hw_cached = hw.clone_with_flags(true, false);
        let cached_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            make_alice_slots(&hw_cached)?,
            &hw_cached,
            None,
        )?;
        assert!(matches!(
            s_cached.activate(&cached_signer, [0x01; 32], &tv, &mut nonce_guard),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(s_cached.state(), CeremonyState::Failed);

        // Missing PIN rejected and transitions session to terminal Failed.
        let mut s_nopin = make_reviewed_session()?;
        let hw_nopin = hw.clone_with_flags(false, true);
        let nopin_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            make_alice_slots(&hw_nopin)?,
            &hw_nopin,
            None,
        )?;
        assert!(matches!(
            s_nopin.activate(&nopin_signer, [0x02; 32], &tv, &mut nonce_guard),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(s_nopin.state(), CeremonyState::Failed);

        // Zero challenge nonce rejected and transitions session to terminal Failed.
        let mut s_zero = make_reviewed_session()?;
        let valid_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            make_alice_slots(&hw)?,
            &hw,
            None,
        )?;
        assert!(matches!(
            s_zero.activate(&valid_signer, [0x00; 32], &tv, &mut nonce_guard),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(s_zero.state(), CeremonyState::Failed);

        // Tampered device signature rejected, does NOT consume nonce, transitions to Failed.
        let mut s_tampered = make_reviewed_session()?;
        let mut hw_tampered = hw.clone_with_flags(true, true);
        hw_tampered.tamper_activation_sig = true;
        let tampered_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            make_alice_slots(&hw_tampered)?,
            &hw_tampered,
            None,
        )?;
        assert!(matches!(
            s_tampered.activate(&tampered_signer, [0x03; 32], &tv, &mut nonce_guard),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(s_tampered.state(), CeremonyState::Failed);
        assert!(!nonce_guard.is_consumed(&[0x03; 32]));

        // Empty device signature rejected.
        let mut s_empty_sig = make_reviewed_session()?;
        let mut hw_empty = hw.clone_with_flags(true, true);
        hw_empty.empty_activation_sig = true;
        let empty_sig_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            make_alice_slots(&hw_empty)?,
            &hw_empty,
            None,
        )?;
        assert!(matches!(
            s_empty_sig.activate(&empty_sig_signer, [0x04; 32], &tv, &mut nonce_guard),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(s_empty_sig.state(), CeremonyState::Failed);

        // Subject digest mismatch in device assertion rejected.
        let mut s_wrong_subj = make_reviewed_session()?;
        let mut hw_wrong_subj = hw.clone_with_flags(true, true);
        hw_wrong_subj.override_activation_subject = Some(try_sha512(b"wrong-subject")?);
        let wrong_subj_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            make_alice_slots(&hw_wrong_subj)?,
            &hw_wrong_subj,
            None,
        )?;
        assert_eq!(
            s_wrong_subj.activate(&wrong_subj_signer, [0x05; 32], &tv, &mut nonce_guard),
            Err(ApproverError::SubjectDigestMismatch)
        );
        assert_eq!(s_wrong_subj.state(), CeremonyState::Failed);

        // Challenge nonce mismatch in device assertion rejected.
        let mut s_wrong_nonce = make_reviewed_session()?;
        let mut hw_wrong_nonce = hw.clone_with_flags(true, true);
        hw_wrong_nonce.override_activation_nonce = Some([0xee; 32]);
        let wrong_nonce_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            make_alice_slots(&hw_wrong_nonce)?,
            &hw_wrong_nonce,
            None,
        )?;
        assert!(matches!(
            s_wrong_nonce.activate(&wrong_nonce_signer, [0x06; 32], &tv, &mut nonce_guard),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(s_wrong_nonce.state(), CeremonyState::Failed);

        // Live custody mismatch vs enrollment rejected.
        let mut s_wrong_cust = make_reviewed_session()?;
        let hw_wrong_cust = MockHardwareDeviceBackend::new();
        let wrong_cust_fix = make_enrollment_and_slots(
            &hw_wrong_cust,
            "alice@hospital.example",
            "key:alice-1",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
        )?;
        let wrong_cust_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            wrong_cust_fix.slots,
            &hw_wrong_cust,
            Some(&tv),
        )?;
        assert!(matches!(
            s_wrong_cust.activate(&wrong_cust_signer, [0x07; 32], &tv, &mut nonce_guard),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert_eq!(s_wrong_cust.state(), CeremonyState::Failed);

        // Wrong signer key_id returns HardwareProfileUnavailable.
        let mut s_other_key = make_reviewed_session()?;
        let other_key_signer = HardwareSplitApproverSigner::new(
            String::from("key:other"),
            suite,
            make_alice_slots(&hw)?,
            &hw,
            None,
        )?;
        assert!(matches!(
            s_other_key.activate(&other_key_signer, [0x08; 32], &tv, &mut nonce_guard),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        assert_eq!(s_other_key.state(), CeremonyState::Failed);

        // Successful activation records nonce; replaying the SAME nonce in a second session fails!
        let mut s_expired = make_reviewed_session()?;
        let _ = s_expired.activate(&valid_signer, [0x09; 32], &tv, &mut nonce_guard)?;
        let mut s_replay = make_reviewed_session()?;
        assert!(matches!(
            s_replay.activate(&valid_signer, [0x09; 32], &tv, &mut nonce_guard),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(s_replay.state(), CeremonyState::Failed);

        // Expiry at exact exclusive boundary expires_at fails and transitions session to Expired;
        // fresh activated session at expires_at - 1 succeeds.
        assert!(matches!(
            s_expired.sign(&valid_signer, 1_700_003_600),
            Err(ApproverError::Expired { .. })
        ));
        assert_eq!(s_expired.state(), CeremonyState::Expired);
        let mut s_boundary_ok = make_reviewed_session()?;
        let _ = s_boundary_ok.activate(&valid_signer, [0x0c; 32], &tv, &mut nonce_guard)?;
        assert!(s_boundary_ok.sign(&valid_signer, 1_700_003_599).is_ok());
        assert_eq!(s_boundary_ok.state(), CeremonyState::Signed);

        // Direct ActivatedCeremonyPermit verification edge cases: mismatched signer/domain on sign_attestation.
        let ch = HardwareActivationChallenge::new(
            subject.subject_digest(),
            [0x0a; 32],
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-1"),
            SignatureDomain::TenantAuthorization,
            suite,
        )?;
        let assertion = valid_signer.activate_for_challenge(&ch)?;
        let permit = ActivatedCeremonyPermit::verify_and_mint(
            &ch,
            &alice.enrollment,
            &policy.fields().activation_policy,
            assertion,
            &tv,
            &mut nonce_guard,
        )?;
        assert_eq!(permit.challenge_nonce(), [0x0a; 32]);
        // Wrong domain fails closed when consuming permit.
        assert!(matches!(
            valid_signer.sign_attestation(SignatureDomain::TrustRootUpdate, suite, b"{}", permit,),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Empty component signature returned by hardware backend fails closed.
        let mut hw_empty_comp = hw.clone_with_flags(true, true);
        hw_empty_comp.empty_component_sig = true;
        let empty_comp_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            make_alice_slots(&hw_empty_comp)?,
            &hw_empty_comp,
            None,
        )?;
        let mut s_empty = CeremonySession::prepare(
            &subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-1"),
            &pctx,
        )?;
        let _ = s_empty.review_plan(&plan)?;
        let _ = s_empty.activate(&empty_comp_signer, [0x0b; 32], &tv, &mut nonce_guard)?;
        assert!(matches!(
            s_empty.sign(&empty_comp_signer, now),
            Err(ApproverError::CustodySign(_))
        ));
        assert_eq!(s_empty.state(), CeremonyState::Failed);
        // Subsequent sign on failed session reports InvalidTransition (never orphaned Activated).
        assert_eq!(
            s_empty.sign(&empty_comp_signer, now),
            Err(ApproverError::InvalidTransition {
                from: CeremonyState::Failed,
                to: CeremonyState::Signed,
            })
        );
        Ok(())
    }

    #[test]
    fn verifier_rejects_epochs_mixed_subjects_tampered_sigs_and_verifies_governance_witnesses()
    -> TestResult {
        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let alice_alt = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-mns2-alt",
            SignatureSuite::Mns2Ed25519MlDsa65,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let req = make_enrollment_and_slots(
            &hw,
            "req@hospital.example",
            "key:req-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(
            tenant.clone(),
            vec![
                alice.enrollment.clone(),
                alice_alt.enrollment.clone(),
                req.enrollment.clone(),
            ],
        )?;
        let policy = build_policy(
            &tenant,
            1,
            2,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let subject = build_subject_for_op(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:verify-test",
            None,
            None,
        )?;
        let now = 1_700_000_100;
        let tv = TestSignerVerifier;
        let mut nonce_guard = ActivationNonceGuard::new();

        let alice_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-1"),
            suite,
            alice.slots,
            &hw,
            None,
        )?;
        let pctx = prepare_ctx(
            &subject,
            &snap,
            &policy,
            SignatureDomain::TenantAuthorization,
            now,
        );
        let mut s = CeremonySession::prepare(
            &subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-1"),
            &pctx,
        )?;
        let _ = s.review_plan(&plan)?;
        let _ = s.activate(&alice_signer, [0x44; 32], &tv, &mut nonce_guard)?;
        let env_alice = s.sign(&alice_signer, now)?;

        let ctx = VerificationContext {
            logical_operation: "op:verify-test",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&policy),
            now,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            impact_classifier: &ConservativeImpactClassifier,
            verifier: &tv,
        };

        // Empty envelopes -> QuorumNotMet.
        assert_eq!(
            verify_quorum(&subject, &plan, &snap, &policy, &[], &ctx),
            Err(ApproverError::QuorumNotMet {
                required: 1,
                distinct: 0,
            })
        );

        // TrustRootUpdate domain requires TrustChange impact_class.
        let trust_ctx = VerificationContext {
            expected_domain: SignatureDomain::TrustRootUpdate,
            ..ctx
        };
        assert!(matches!(
            verify_quorum(
                &subject,
                &plan,
                &snap,
                &policy,
                std::slice::from_ref(&env_alice),
                &trust_ctx,
            ),
            Err(ApproverError::InvalidSubject(_))
        ));

        // Mixed subject type (signed ProfileException attestation) is hard-rejected by verify_quorum.
        let wrong_type_att = ApproverAttestation {
            subject_type: AttestationSubjectType::ProfileException,
            subject_digest: subject.subject_digest(),
            key_id: String::from("key:alice-1"),
            signer_principal_id: PrincipalId::parse("alice@hospital.example")?,
            enrollment_binding_digest: alice.enrollment.binding_digest(),
        };
        let wrong_type_env = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            suite,
            &wrong_type_att.to_canonical_bytes()?,
            &alice.raw_signing_keys,
            &tv,
        )?;
        assert_eq!(
            verify_quorum(&subject, &plan, &snap, &policy, &[wrong_type_env], &ctx),
            Err(ApproverError::MixedSubject)
        );

        // Tampered signature fails strict AND verification.
        let mut tampered_env = env_alice.clone();
        tampered_env.components[0].signature[0] ^= 0xff;
        assert_eq!(
            verify_quorum(&subject, &plan, &snap, &policy, &[tampered_env], &ctx),
            Err(ApproverError::SignatureVerify(VerifyError::Integrity))
        );

        // Requester-signed envelope rejected even when directly constructed.
        let req_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: subject.subject_digest(),
            key_id: String::from("key:req-1"),
            signer_principal_id: PrincipalId::parse("req@hospital.example")?,
            enrollment_binding_digest: req.enrollment.binding_digest(),
        };
        let req_env = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            suite,
            &req_att.to_canonical_bytes()?,
            &req.raw_signing_keys,
            &tv,
        )?;
        assert_eq!(
            verify_quorum(&subject, &plan, &snap, &policy, &[req_env], &ctx),
            Err(ApproverError::RequesterSelfApproval)
        );

        // Bad enrollment_binding_digest rejected.
        let bad_bind_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: subject.subject_digest(),
            key_id: String::from("key:alice-1"),
            signer_principal_id: PrincipalId::parse("alice@hospital.example")?,
            enrollment_binding_digest: try_sha512(b"wrong-binding")?,
        };
        let bad_bind_env = CoSignatureEnvelope {
            canonical_subject: bad_bind_att.to_canonical_bytes()?,
            ..env_alice.clone()
        };
        assert!(matches!(
            verify_quorum(&subject, &plan, &snap, &policy, &[bad_bind_env], &ctx),
            Err(ApproverError::AttestationMalformed(_))
        ));

        // Enrolled key with different suite than pinned policy fails closed.
        let alt_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: subject.subject_digest(),
            key_id: String::from("key:alice-mns2-alt"),
            signer_principal_id: PrincipalId::parse("alice@hospital.example")?,
            enrollment_binding_digest: alice_alt.enrollment.binding_digest(),
        };
        let alt_env = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            SignatureSuite::Mns2Ed25519MlDsa65,
            &alt_att.to_canonical_bytes()?,
            &alice_alt.raw_signing_keys,
            &tv,
        )?;
        assert!(matches!(
            verify_quorum(&subject, &plan, &snap, &policy, &[alt_env], &ctx),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // Excess envelope count fails closed before cryptographic verification.
        let oversized_envelopes = vec![env_alice.clone(); MAX_QUORUM_APPROVERS + 1];
        assert_eq!(
            verify_quorum(&subject, &plan, &snap, &policy, &oversized_envelopes, &ctx),
            Err(ApproverError::Kernel(KernelError::TooManyQuorumApprovers {
                max: MAX_QUORUM_APPROVERS,
                found: MAX_QUORUM_APPROVERS + 1,
            }))
        );

        // Window and all 5 epoch regressions tested individually.
        let expired_early = VerificationContext {
            now: subject.fields().issued_at - 1,
            ..ctx
        };
        assert!(matches!(
            verify_quorum(
                &subject,
                &plan,
                &snap,
                &policy,
                std::slice::from_ref(&env_alice),
                &expired_early,
            ),
            Err(ApproverError::Expired { .. })
        ));
        let expired_late = VerificationContext {
            now: subject.fields().expires_at,
            ..ctx
        };
        assert!(matches!(
            verify_quorum(
                &subject,
                &plan,
                &snap,
                &policy,
                std::slice::from_ref(&env_alice),
                &expired_late,
            ),
            Err(ApproverError::Expired { .. })
        ));

        for field_idx in 0..5 {
            let mut mutated = subject.fields().clone();
            match field_idx {
                0 => mutated.expires_at = mutated.issued_at + 3_601,
                1 => mutated.recovery_generation = 1,
                2 => mutated.trust_epoch = 2,
                3 => mutated.revocation_epoch = 3,
                _ => mutated.key_set_epoch = 5,
            }
            let bad_subj = AuthorizationSubject::new(mutated)?;
            let res = verify_quorum(&bad_subj, &plan, &snap, &policy, &[], &ctx);
            if field_idx == 0 {
                assert!(matches!(res, Err(ApproverError::Expired { .. })));
            } else {
                assert!(matches!(res, Err(ApproverError::EpochRegression { .. })));
            }
        }
        let mut high_pe_input = policy.fields().clone();
        high_pe_input.min_profile_epoch = 5;
        let high_pe_policy = ApprovalPolicy::new(high_pe_input)?;
        let high_pe_ctx = VerificationContext {
            expected_approval_policy_digest: high_pe_policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&high_pe_policy),
            ..ctx
        };
        let mut pe_regressed = subject.fields().clone();
        pe_regressed.approval_policy_digest = high_pe_policy.policy_digest();
        pe_regressed.approval_policy_revision = high_pe_policy.policy_revision();
        pe_regressed.profile_epoch = 4;
        assert_eq!(
            verify_quorum(
                &AuthorizationSubject::new(pe_regressed)?,
                &plan,
                &snap,
                &high_pe_policy,
                &[],
                &high_pe_ctx,
            ),
            Err(ApproverError::EpochRegression {
                field: "profile_epoch",
                required_min: 5,
                found: 4,
            })
        );

        // Policy digest, snapshot digest, quorum, assurance label, required_components mismatches.
        let mut wrong_pd = subject.fields().clone();
        wrong_pd.approval_policy_digest = try_sha512(b"wrong-policy")?;
        assert_eq!(
            verify_quorum(
                &AuthorizationSubject::new(wrong_pd)?,
                &plan,
                &snap,
                &policy,
                &[],
                &ctx,
            ),
            Err(ApproverError::PolicyDigestMismatch)
        );
        let mut wrong_sd = subject.fields().clone();
        wrong_sd.approver_set_digest = try_sha512(b"wrong-snap")?;
        assert_eq!(
            verify_quorum(
                &AuthorizationSubject::new(wrong_sd)?,
                &plan,
                &snap,
                &policy,
                &[],
                &ctx,
            ),
            Err(ApproverError::ApproverSetDigestMismatch)
        );
        let mut wrong_q = subject.fields().clone();
        wrong_q.quorum = QuorumSpec::new(2, 2)?;
        assert!(matches!(
            verify_quorum(
                &AuthorizationSubject::new(wrong_q)?,
                &plan,
                &snap,
                &policy,
                &[],
                &ctx,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let mut wrong_al = subject.fields().clone();
        wrong_al.assurance_label = AssuranceLabel::ReducedDiversity;
        wrong_al.profile_exception_ref = Some(try_sha512(b"exc")?);
        assert!(matches!(
            verify_quorum(
                &AuthorizationSubject::new(wrong_al)?,
                &plan,
                &snap,
                &policy,
                &[],
                &ctx,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let mut wrong_rc = subject.fields().clone();
        wrong_rc.required_components = vec![String::from("ed25519")];
        assert!(matches!(
            verify_quorum(
                &AuthorizationSubject::new(wrong_rc)?,
                &plan,
                &snap,
                &policy,
                &[],
                &ctx,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // Sealed governance verifier boundary and fail-closed witness binding checks for
        // `mns2` (VerifiedProfileException) and `CNSA 2.0` (VerifiedProfileSelection).
        let gov_keys: Vec<SigningComponentKey> = SignatureSuite::Mns3Ed25519MlDsa65Slh192s
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(i, alg)| SigningComponentKey {
                algorithm: String::from(*alg),
                key_id: format!("gov:{alg}:{i}"),
                secret_key: SecretVec::new(format!("gov-sk:{alg}").into_bytes()),
            })
            .collect();
        let gov_trusted: Vec<TrustedComponentKey> = gov_keys
            .iter()
            .map(|k| TrustedComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                public_key: TestSignerVerifier::derive_pk(&k.algorithm, k.secret_key.as_slice()),
            })
            .collect();
        let gov_reg =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                trusted_keys: gov_trusted,
            }])?;
        let exc_bytes = encode_profile_exception_record(
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::SignatureDomain(SignatureDomain::TenantAuthorization),
        )?;
        let exc_env = sign_cosignature_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &exc_bytes,
            &gov_keys,
            &tv,
        )?;
        assert_eq!(
            verify_profile_exception_envelope(
                &exc_env,
                gov_reg.active_root(),
                &FailClosedGovernanceVerifier,
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );
        let exc_digest = try_sha512(&exc_bytes)?;

        let mns2_suite = SignatureSuite::Mns2Ed25519MlDsa65;
        let m2 = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-mns2",
            mns2_suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let m2_snap = ApproverSetSnapshot::new(tenant.clone(), vec![m2.enrollment.clone()])?;
        let m2_policy = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            mns2_suite,
            AssuranceLabel::ReducedDiversity,
        )?;
        let m2_subject = build_subject_for_op(
            &tenant,
            &plan,
            &m2_snap,
            &m2_policy,
            "req@hospital.example",
            "op:verify-test",
            Some(exc_digest),
            None,
        )?;
        // Missing exception witness fails closed already at CeremonySession::prepare.
        let m2_pctx = prepare_ctx(
            &m2_subject,
            &m2_snap,
            &m2_policy,
            SignatureDomain::TenantAuthorization,
            now,
        );
        assert!(matches!(
            CeremonySession::prepare(
                &m2_subject,
                &m2_snap,
                &m2_policy,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-mns2"),
                &m2_pctx,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let m2_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: m2_subject.subject_digest(),
            key_id: String::from("key:alice-mns2"),
            signer_principal_id: PrincipalId::parse("alice@hospital.example")?,
            enrollment_binding_digest: m2.enrollment.binding_digest(),
        };
        let env_m2 = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            mns2_suite,
            &m2_att.to_canonical_bytes()?,
            &m2.raw_signing_keys,
            &tv,
        )?;

        // Missing exception witness fails closed when subject carries profile_exception_ref.
        let m2_ctx = VerificationContext {
            expected_approver_set_digest: m2_snap.snapshot_digest(),
            expected_approval_policy_digest: m2_policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&m2_policy),
            ..ctx
        };
        assert!(matches!(
            verify_quorum(
                &m2_subject,
                &plan,
                &m2_snap,
                &m2_policy,
                std::slice::from_ref(&env_m2),
                &m2_ctx,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // Unwaived reduced-diversity subject fails closed at subject construction.
        let unwaived_err = build_subject(
            &tenant,
            &plan,
            &m2_snap,
            &m2_policy,
            "req@hospital.example",
            None,
            None,
        )
        .err()
        .ok_or("expected reduced-diversity subject without exception ref to fail")?;
        assert_eq!(
            unwaived_err.downcast_ref::<ApproverError>(),
            Some(&ApproverError::InvalidSubject(
                "reduced-diversity subject requires profile_exception_ref",
            ))
        );

        // CNSA 2.0 sealed governance verifier boundary and missing selection witness checks.
        let cnsa_gov_keys: Vec<SigningComponentKey> = SignatureSuite::Cnsa2MlDsa87
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(i, alg)| SigningComponentKey {
                algorithm: String::from(*alg),
                key_id: format!("cnsa-gov:{alg}:{i}"),
                secret_key: SecretVec::new(format!("cnsa-gov-sk:{alg}").into_bytes()),
            })
            .collect();
        let cnsa_gov_trusted: Vec<TrustedComponentKey> = cnsa_gov_keys
            .iter()
            .map(|k| TrustedComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                public_key: TestSignerVerifier::derive_pk(&k.algorithm, k.secret_key.as_slice()),
            })
            .collect();
        let cnsa_reg =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: SignatureSuite::Cnsa2MlDsa87,
                trusted_keys: cnsa_gov_trusted,
            }])?;
        let sel_bytes = encode_profile_selection_record(CryptoProfile::Cnsa2_0, 5)?;
        let sel_env = sign_cosignature_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Cnsa2MlDsa87,
            &sel_bytes,
            &cnsa_gov_keys,
            &tv,
        )?;
        assert_eq!(
            verify_profile_selection_envelope(
                &sel_env,
                cnsa_reg.active_root(),
                &FailClosedGovernanceVerifier,
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );
        let sel_digest = try_sha512(&sel_bytes)?;

        let cnsa_suite = SignatureSuite::Cnsa2MlDsa87;
        let c_fix = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-cnsa",
            cnsa_suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let c_snap = ApproverSetSnapshot::new(tenant.clone(), vec![c_fix.enrollment.clone()])?;
        let c_policy = ApprovalPolicy::new(ApprovalPolicyInput {
            tenant_id: tenant.clone(),
            quorum: QuorumSpec::new(1, 1)?,
            enforce_requester_separation: true,
            profile: CryptoProfile::Cnsa2_0,
            suite: cnsa_suite,
            assurance_label: AssuranceLabel::CnsaSingleFamily,
            activation_policy: default_activation_policy(),
            max_validity_secs: 3_600,
            min_recovery_generation: 2,
            min_trust_epoch: 3,
            min_revocation_epoch: 4,
            min_profile_epoch: 5,
            min_key_set_epoch: 6,
        })?;
        let c_subject = build_subject_for_op(
            &tenant,
            &plan,
            &c_snap,
            &c_policy,
            "req@hospital.example",
            "op:verify-test",
            None,
            Some(sel_digest),
        )?;
        // Missing selection witness fails closed already at CeremonySession::prepare.
        let c_pctx = prepare_ctx(
            &c_subject,
            &c_snap,
            &c_policy,
            SignatureDomain::TenantAuthorization,
            now,
        );
        assert!(matches!(
            CeremonySession::prepare(
                &c_subject,
                &c_snap,
                &c_policy,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-cnsa"),
                &c_pctx,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let c_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: c_subject.subject_digest(),
            key_id: String::from("key:alice-cnsa"),
            signer_principal_id: PrincipalId::parse("alice@hospital.example")?,
            enrollment_binding_digest: c_fix.enrollment.binding_digest(),
        };
        let env_c = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            cnsa_suite,
            &c_att.to_canonical_bytes()?,
            &c_fix.raw_signing_keys,
            &tv,
        )?;

        // Missing selection witness fails closed when subject carries profile_selection_ref.
        let c_ctx = VerificationContext {
            expected_approver_set_digest: c_snap.snapshot_digest(),
            expected_approval_policy_digest: c_policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&c_policy),
            ..ctx
        };
        assert!(matches!(
            verify_quorum(
                &c_subject,
                &plan,
                &c_snap,
                &c_policy,
                std::slice::from_ref(&env_c),
                &c_ctx,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // CNSA 2.0 subject without profile_selection_ref fails closed at subject construction.
        let unselected_err = build_subject(
            &tenant,
            &plan,
            &c_snap,
            &c_policy,
            "req@hospital.example",
            None,
            None,
        )
        .err()
        .ok_or("expected CNSA subject without profile selection ref to fail")?;
        assert_eq!(
            unselected_err.downcast_ref::<ApproverError>(),
            Some(&ApproverError::InvalidSubject(
                "CNSA subject requires profile_selection_ref",
            ))
        );
        Ok(())
    }

    #[test]
    fn frozen_mcj1_known_answer_vectors_for_all_canonical_objects() -> TestResult {
        // Independently precomputed canonical MCJ-1 JSON strings and SHA-256/SHA-512 digests
        // locking wire compatibility across enrollment, snapshot, policy, subject, and attestation.
        const ENR_BYTES: &str = concat!(
            "{\"components\":[",
            "{\"algorithm\":\"ed25519\",\"certified_non_exportable\":true,",
            "\"custody\":\"hardware-token\",\"key_id\":\"key:kat-alice-1:ed\",",
            "\"public_key_hex\":\"01020304\"},",
            "{\"algorithm\":\"ml-dsa-65\",\"certified_non_exportable\":true,",
            "\"custody\":\"tenant-hsm\",\"key_id\":\"key:kat-alice-1:ml\",",
            "\"public_key_hex\":\"05060708\"}],",
            "\"domain\":\"munio/auth01/enrollment/01\",",
            "\"key_id\":\"key:kat-alice-1\",",
            "\"principal_id\":\"alice@hospital.example\",",
            "\"schema_version\":\"0.1\",",
            "\"suite_id\":\"mns2-ed25519-mldsa65-01\"}",
        );
        const ENR_SHA512: &str = "317ed9c6190bb5e62df6cdbc4a346cfcc5d2182063afc75c2137bb89892168c73727e132da01bdb95ec7f87b911e475bd74df8ea2b5b18e2f13cb7e11eaa950e";
        const SNAP_SHA512: &str = "39cd51d01c5a79e925360f7303f90bf72522eec56854c8350385ec4fa8da9967a5d7bfde7ecd54b0c04fd722d57961a06d6a6f77ebcc8ce2166b6a89d7014ef2";
        const POL_SHA512: &str = "6d1fb2dc50748b950d93d8962966fd3844b24de60f026d67ff47b1b3c4044d47a4e16c559f093439c59210be395900a7db94b3a39ece003a04e02ce0bc7db224";
        const SUBJ_STD_SHA256: &str =
            "df154d4ff45ed325e157226baa491ec8c59ab93b5e9f3dabccaa0d44df73f822";
        const SUBJ_STD_SHA512: &str = "ce6d8123bfd705c23178c682df2879d50663649dc3677cded658bf858da5558822f0cf23c7ac6ab40bd1f3d4be8b1cd0733d196ec539d4ac08617af7aeeb59e2";
        const SUBJ_NULL_SHA512: &str = "ca9d0cc70977ed62d76c58480ba17104e3c9426f3deff16d410283ecefb2ec53cb143ae55fb7323eaeaa36254d185e647b7f84ec90318dd665c9fb5fa934af62";
        const ATT_BYTES: &str = concat!(
            "{\"attestation_domain\":\"munio/auth01/approver/01\",",
            "\"enrollment_binding_digest\":\"sha512:317ed9c6190bb5e62df6cdbc4a346cfcc5d2182063afc75c2137bb89892168c73727e132da01bdb95ec7f87b911e475bd74df8ea2b5b18e2f13cb7e11eaa950e\",",
            "\"key_id\":\"key:kat-alice-1\",",
            "\"signer_principal_id\":\"alice@hospital.example\",",
            "\"subject_digest\":\"sha512:ce6d8123bfd705c23178c682df2879d50663649dc3677cded658bf858da5558822f0cf23c7ac6ab40bd1f3d4be8b1cd0733d196ec539d4ac08617af7aeeb59e2\",",
            "\"subject_type\":\"AuthorizationSubject\"}",
        );
        const ATT_SHA256: &str = "2c6fe36b223eb3c389b322cda2b5e2b188c0663747188e49333af0b4d06bcb95";
        const ATT_SHA512: &str = "8d1ced92bd91f2c5c5ea879782590944bbfd423b182dfc6bc0dfe5de365db22027efc95d5f1b7401cca18c459bca4f34c8d62300515f1f7a681e624ad35ad6a3";

        assert_eq!(APPROVER_OBJECT_SCHEMA_VERSION, "0.1");
        assert_eq!(ENROLLMENT_BINDING_DOMAIN, "munio/auth01/enrollment/01");
        assert_eq!(APPROVER_SET_DOMAIN, "munio/auth01/approver-set/01");
        assert_eq!(APPROVAL_POLICY_DOMAIN, "munio/auth01/approval-policy/01");

        let enr = ApproverEnrollment::new(
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:kat-alice-1"),
            SignatureSuite::Mns2Ed25519MlDsa65,
            vec![
                EnrolledComponentKey {
                    algorithm: String::from("ed25519"),
                    key_id: String::from("key:kat-alice-1:ed"),
                    public_key: vec![1, 2, 3, 4],
                    custody: ComponentCustody::HardwareToken,
                    certified_non_exportable: true,
                },
                EnrolledComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("key:kat-alice-1:ml"),
                    public_key: vec![5, 6, 7, 8],
                    custody: ComponentCustody::TenantHsm,
                    certified_non_exportable: true,
                },
            ],
            false,
        )?;
        assert_eq!(enr.binding_digest().to_hex(), ENR_SHA512);
        assert_eq!(try_sha512(ENR_BYTES.as_bytes())?.to_hex(), ENR_SHA512);

        let tenant = sample_tenant()?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![enr.clone()])?;
        assert_eq!(snap.snapshot_digest().to_hex(), SNAP_SHA512);

        let pol = ApprovalPolicy::new(ApprovalPolicyInput {
            tenant_id: tenant,
            quorum: QuorumSpec::new(1, 1)?,
            enforce_requester_separation: true,
            profile: CryptoProfile::HybridDefenseInDepth,
            suite: SignatureSuite::Mns2Ed25519MlDsa65,
            assurance_label: AssuranceLabel::ReducedDiversity,
            activation_policy: HardwareActivationPolicy {
                require_pin: true,
                require_per_signature_presence: true,
                require_certified_non_exportable: true,
                allow_local_sealed_pq_software: false,
            },
            max_validity_secs: 3_600,
            min_recovery_generation: 1,
            min_trust_epoch: 2,
            min_revocation_epoch: 3,
            min_profile_epoch: 4,
            min_key_set_epoch: 5,
        })?;
        assert_eq!(pol.policy_digest().to_hex(), POL_SHA512);

        let subj_input = AuthorizationSubjectInput {
            ceremony_id: String::from("ceremony:kat-01"),
            logical_operation: String::from("op:kat-apply"),
            nonce_b64: String::from("a2F0LW5vbmNlLTAx"),
            tenant_id: sample_tenant()?,
            authority: AuthorityScope::Tenant,
            plan_digest: Sha256Digest::from_bytes([0x11; 32]),
            secure_plan_digest: Sha512Digest::from_bytes([0x22; 64]),
            target_scope_digest: Sha256Digest::from_bytes([0x33; 32]),
            secure_scope_digest: Sha512Digest::from_bytes([0x44; 64]),
            impact_class: ImpactClass::Destructive,
            content_digests: vec![Sha256Digest::from_bytes([0x55; 32])],
            window_digest: Sha256Digest::from_bytes([0x66; 32]),
            approval_refs: vec![String::from("CHG-KAT-1")],
            approval_policy_revision: Sha256Digest::from_bytes([0x77; 32]),
            requester: PrincipalId::parse("req@hospital.example")?,
            issued_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            recovery_generation: u64::try_from(MCJ1_MAX_SAFE_INT)?,
            trust_epoch: 2,
            revocation_epoch: 3,
            profile_epoch: 4,
            key_set_epoch: 5,
            required_components: vec![String::from("ed25519"), String::from("ml-dsa-65")],
            approver_set_digest: snap.snapshot_digest(),
            approval_policy_digest: pol.policy_digest(),
            quorum: QuorumSpec::new(1, 1)?,
            profile_exception_ref: Some(Sha512Digest::from_bytes([0x88; 64])),
            profile_selection_ref: Some(Sha512Digest::from_bytes([0x99; 64])),
            assurance_label: AssuranceLabel::ReducedDiversity,
        };
        let subj_std = AuthorizationSubject::new(subj_input.clone())?;
        assert_eq!(
            try_sha256(subj_std.canonical_bytes())?.to_hex(),
            SUBJ_STD_SHA256
        );
        assert_eq!(subj_std.subject_digest().to_hex(), SUBJ_STD_SHA512);

        let mut null_input = subj_input;
        null_input.profile_exception_ref = None;
        null_input.profile_selection_ref = None;
        null_input.assurance_label = AssuranceLabel::FullDiversity;
        let subj_null = AuthorizationSubject::new(null_input)?;
        assert_eq!(subj_null.subject_digest().to_hex(), SUBJ_NULL_SHA512);

        let att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: subj_std.subject_digest(),
            key_id: String::from("key:kat-alice-1"),
            signer_principal_id: PrincipalId::parse("alice@hospital.example")?,
            enrollment_binding_digest: enr.binding_digest(),
        };
        let att_bytes = att.to_canonical_bytes()?;
        assert_eq!(core::str::from_utf8(&att_bytes)?, ATT_BYTES);
        assert_eq!(try_sha256(&att_bytes)?.to_hex(), ATT_SHA256);
        assert_eq!(try_sha512(&att_bytes)?.to_hex(), ATT_SHA512);
        assert_eq!(ApproverAttestation::from_canonical_bytes(&att_bytes)?, att);
        Ok(())
    }

    #[test]
    fn error_exit_codes_machine_codes_display_and_sources() {
        let cases: Vec<(ApproverError, MunioExitCode, Option<&str>, bool)> = vec![
            (
                ApproverError::InvalidSubject("bad"),
                MunioExitCode::ValidationError,
                None,
                false,
            ),
            (
                ApproverError::InvalidPolicy("bad"),
                MunioExitCode::ValidationError,
                None,
                false,
            ),
            (
                ApproverError::InvalidEnrollment("bad"),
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
                ApproverError::HardwareProfileUnavailable("missing"),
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
                ApproverError::EpochRegression {
                    field: "trust_epoch",
                    required_min: 5,
                    found: 4,
                },
                MunioExitCode::CryptoProfileUnavailable,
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
                ApproverError::CustodyViolation("mgmt"),
                MunioExitCode::PolicyRefused,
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
                ApproverError::ReplayDetected,
                MunioExitCode::Conflict,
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
                ApproverError::AttestationMalformed("json"),
                MunioExitCode::CryptoProfileUnavailable,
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
                ApproverError::CryptoPolicy(CryptoPolicyError::SelectionRefRequired {
                    profile: CryptoProfile::Cnsa2_0,
                    profile_epoch: 1,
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
                ApproverError::CustodySign(CustodySignError::Integrity),
                MunioExitCode::CryptoProfileUnavailable,
                None,
                true,
            ),
            (
                ApproverError::Kernel(KernelError::InvalidQuorumThreshold),
                MunioExitCode::PolicyRefused,
                None,
                true,
            ),
            (
                ApproverError::CanonicalEncode("overflow"),
                MunioExitCode::ValidationError,
                None,
                false,
            ),
        ];

        for (err, expected_exit, expected_code, has_source) in cases {
            assert_eq!(err.exit_code(), expected_exit);
            assert_eq!(err.machine_code(), expected_code);
            assert!(!format!("{err}").is_empty());
            assert_eq!(err.source().is_some(), has_source);
        }
    }

    #[test]
    fn exact_wire_strings_accessors_and_boundary_invariants() -> TestResult {
        // Exact CeremonyState::as_str wire strings.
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
            assert_eq!(format!("{state}"), expected);
        }

        // Exact ComponentCustody::as_str wire strings.
        for (custody, expected) in [
            (ComponentCustody::HardwareToken, "hardware-token"),
            (ComponentCustody::TenantHsm, "tenant-hsm"),
            (
                ComponentCustody::TenantLocalSealedSoftware,
                "tenant-local-sealed-software",
            ),
            (
                ComponentCustody::ManagementPlaneSoftware,
                "management-plane-software",
            ),
        ] {
            assert_eq!(custody.as_str(), expected);
            assert_eq!(format!("{custody}"), expected);
        }

        // Enrollment accessors: key_id and is_revoked.
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let active = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-exact",
            suite,
            ComponentCustody::HardwareToken,
            false,
        )?;
        assert_eq!(active.enrollment.key_id(), "key:alice-exact");
        assert!(!active.enrollment.is_revoked());
        let revoked = make_enrollment_and_slots(
            &hw,
            "bob@hospital.example",
            "key:bob-revoked",
            suite,
            ComponentCustody::TenantHsm,
            true,
        )?;
        assert_eq!(revoked.enrollment.key_id(), "key:bob-revoked");
        assert!(revoked.enrollment.is_revoked());

        // verify_and_render_plan: mixed Observe (2) + Converge (1) action counts and single-digest mismatches.
        let tenant = sample_tenant()?;
        let mixed_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:mixed-1"),
            actions: vec![
                PlanAction {
                    action_id: String::from("act-obs-1"),
                    target: String::from("host:a"),
                    kind: ActionKind::Observe,
                    priority: 1,
                    extra_fields: BTreeMap::new(),
                },
                PlanAction {
                    action_id: String::from("act-obs-2"),
                    target: String::from("host:b"),
                    kind: ActionKind::Observe,
                    priority: 2,
                    extra_fields: BTreeMap::new(),
                },
                PlanAction {
                    action_id: String::from("act-conv-1"),
                    target: String::from("host:a"),
                    kind: ActionKind::Converge,
                    priority: 3,
                    extra_fields: BTreeMap::new(),
                },
            ],
            extra_fields: BTreeMap::new(),
        })?;
        let bob_active = make_enrollment_and_slots(
            &hw,
            "bob@hospital.example",
            "key:bob-exact",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(
            tenant.clone(),
            vec![active.enrollment, bob_active.enrollment],
        )?;
        let policy = build_policy(
            &tenant,
            1,
            2,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let valid_subject = build_subject_for_op(
            &tenant,
            &mixed_plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:boundary-test",
            None,
            None,
        )?;
        let view = verify_and_render_plan(&valid_subject, &mixed_plan)?;
        assert_eq!(view.action_count, 3);
        assert_eq!(view.converge_action_count, 1);
        assert_eq!(
            view.targets,
            vec![String::from("host:a"), String::from("host:b")]
        );

        let base_input = valid_subject.fields().clone();

        // Only SHA-256 differs (SHA-512 matches).
        let mut bad_sha256 = base_input.clone();
        bad_sha256.plan_digest = try_sha256(b"other-plan-256")?;
        assert_eq!(
            verify_and_render_plan(&AuthorizationSubject::new(bad_sha256)?, &mixed_plan),
            Err(ApproverError::PlanDigestMismatch)
        );
        // Only SHA-512 differs (SHA-256 matches).
        let mut bad_sha512 = base_input.clone();
        bad_sha512.secure_plan_digest = try_sha512(b"other-plan-512")?;
        assert_eq!(
            verify_and_render_plan(&AuthorizationSubject::new(bad_sha512)?, &mixed_plan),
            Err(ApproverError::PlanDigestMismatch)
        );

        // MCJ-1 safe integer exact boundary: MAX succeeds, MAX + 1 and MAX + 2 fail.
        let max_safe_u64 = u64::try_from(MCJ1_MAX_SAFE_INT)?;
        let mut at_max = base_input.clone();
        at_max.recovery_generation = max_safe_u64;
        assert!(AuthorizationSubject::new(at_max).is_ok());
        let mut max_plus_1 = base_input.clone();
        max_plus_1.recovery_generation = max_safe_u64.saturating_add(1);
        assert!(matches!(
            AuthorizationSubject::new(max_plus_1),
            Err(ApproverError::CanonicalEncode(_))
        ));
        let mut max_plus_2 = base_input;
        max_plus_2.recovery_generation = max_safe_u64.saturating_add(2);
        assert!(matches!(
            AuthorizationSubject::new(max_plus_2),
            Err(ApproverError::CanonicalEncode(_))
        ));

        // MAX_QUORUM_APPROVERS exact boundary: len == MAX passes DoS guard, len == MAX + 2 fails.
        let tv = TestSignerVerifier;
        let ctx = VerificationContext {
            logical_operation: "op:boundary-test",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&policy),
            now: 1_700_000_100,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            impact_classifier: &ConservativeImpactClassifier,
            verifier: &tv,
        };
        let dummy_env = CoSignatureEnvelope {
            domain: SignatureDomain::TenantAuthorization,
            suite,
            canonical_subject: b"not-json".to_vec(),
            subject_sha256: try_sha256(b"not-json")?,
            subject_sha512: try_sha512(b"not-json")?,
            components: Vec::new(),
        };
        let at_limit = vec![dummy_env.clone(); MAX_QUORUM_APPROVERS];
        let at_limit_res =
            verify_quorum(&valid_subject, &mixed_plan, &snap, &policy, &at_limit, &ctx);
        assert!(
            matches!(at_limit_res, Err(ApproverError::AttestationMalformed(_))),
            "exact MAX_QUORUM_APPROVERS must pass DoS count guard and proceed to envelope parsing"
        );
        let over_limit_by_two = vec![dummy_env; MAX_QUORUM_APPROVERS + 2];
        assert_eq!(
            verify_quorum(
                &valid_subject,
                &mixed_plan,
                &snap,
                &policy,
                &over_limit_by_two,
                &ctx,
            ),
            Err(ApproverError::Kernel(KernelError::TooManyQuorumApprovers {
                max: MAX_QUORUM_APPROVERS,
                found: MAX_QUORUM_APPROVERS + 2,
            }))
        );
        Ok(())
    }

    #[test]
    fn ceremony_activation_impact_and_canonical_bytes_boundaries() -> TestResult {
        // 1. Plan impact derivation & content_digests parsing branches.
        let tenant = sample_tenant()?;
        let valid_digest = try_sha256(b"artifact-bytes")?;
        let mut plan_extra = BTreeMap::new();
        plan_extra.insert(
            String::from("impact_class"),
            JsonValue::String(String::from("disruptive-change")),
        );
        plan_extra.insert(
            String::from("content_digests"),
            JsonValue::Array(vec![JsonValue::String(format!(
                "sha256:{}",
                valid_digest.to_hex()
            ))]),
        );
        let mut action_obs_extra = BTreeMap::new();
        action_obs_extra.insert(
            String::from("impact_class"),
            JsonValue::String(String::from("observe")),
        );
        let mut action_trust_extra = BTreeMap::new();
        action_trust_extra.insert(
            String::from("impact_class"),
            JsonValue::String(String::from("trust-change")),
        );
        let plan_high = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:high"),
            actions: vec![PlanAction {
                action_id: String::from("act:1"),
                kind: ActionKind::Observe,
                target: String::from("host:a"),
                priority: 1,
                extra_fields: action_obs_extra.clone(),
            }],
            extra_fields: plan_extra,
        })?;
        assert_eq!(
            derive_minimum_impact_class(&plan_high)?,
            ImpactClass::DisruptiveChange
        );
        assert_eq!(
            extract_plan_content_digests(&plan_high)?,
            vec![valid_digest]
        );

        // Converge action declaring `observe` impact_class MUST fail closed.
        let plan_converge_observe = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:converge-observe"),
            actions: vec![PlanAction {
                action_id: String::from("act:1"),
                kind: ActionKind::Converge,
                target: String::from("host:a"),
                priority: 1,
                extra_fields: action_obs_extra,
            }],
            extra_fields: BTreeMap::new(),
        })?;
        assert!(matches!(
            derive_minimum_impact_class(&plan_converge_observe),
            Err(ApproverError::InvalidSubject(_))
        ));

        let mut action_disruptive_extra = BTreeMap::new();
        action_disruptive_extra.insert(
            String::from("impact_class"),
            JsonValue::String(String::from("disruptive-change")),
        );
        let plan_converge_and_trust = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:trust"),
            actions: vec![
                PlanAction {
                    action_id: String::from("act:1"),
                    kind: ActionKind::Converge,
                    target: String::from("host:a"),
                    priority: 1,
                    extra_fields: action_disruptive_extra,
                },
                PlanAction {
                    action_id: String::from("act:2"),
                    kind: ActionKind::Observe,
                    target: String::from("host:b"),
                    priority: 2,
                    extra_fields: action_trust_extra,
                },
            ],
            extra_fields: BTreeMap::new(),
        })?;
        assert_eq!(
            derive_minimum_impact_class(&plan_converge_and_trust)?,
            ImpactClass::TrustChange
        );

        let mut bad_impact_extra = BTreeMap::new();
        bad_impact_extra.insert(String::from("impact_class"), JsonValue::Bool(true));
        let bad_impact_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:bad-impact"),
            actions: vec![PlanAction {
                action_id: String::from("act:1"),
                kind: ActionKind::Observe,
                target: String::from("host:a"),
                priority: 1,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: bad_impact_extra,
        })?;
        assert!(matches!(
            derive_minimum_impact_class(&bad_impact_plan),
            Err(ApproverError::InvalidSubject(_))
        ));

        let mut bad_digests_extra = BTreeMap::new();
        bad_digests_extra.insert(String::from("content_digests"), JsonValue::Bool(false));
        let bad_digests_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:bad-digests"),
            actions: vec![PlanAction {
                action_id: String::from("act:1"),
                kind: ActionKind::Observe,
                target: String::from("host:a"),
                priority: 1,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: bad_digests_extra,
        })?;
        assert_eq!(
            extract_plan_content_digests(&bad_digests_plan),
            Err(ApproverError::PlanDigestMismatch)
        );

        let mut bad_digest_item_extra = BTreeMap::new();
        bad_digest_item_extra.insert(String::from("content_digest"), JsonValue::Bool(true));
        let bad_digest_item_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:bad-digest-item"),
            actions: vec![PlanAction {
                action_id: String::from("act:1"),
                kind: ActionKind::Observe,
                target: String::from("host:a"),
                priority: 1,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: bad_digest_item_extra,
        })?;
        assert_eq!(
            extract_plan_content_digests(&bad_digest_item_plan),
            Err(ApproverError::PlanDigestMismatch)
        );

        // 2. ApproverKeySlot::public_key, LocalSealedPqSlot::public_key, and canonical bytes getters.
        let hw = MockHardwareDeviceBackend::new();
        let tv = TestSignerVerifier;
        let split_suite = SignatureSuite::Mns2Ed25519MlDsa65;
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-split",
            split_suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
        )?;
        let bob = make_enrollment_and_slots(
            &hw,
            "bob@hospital.example",
            "key:bob-split",
            split_suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        assert_eq!(alice.slots.len(), 2);
        assert_eq!(
            alice.slots[0].public_key(),
            alice.enrollment.components()[0].public_key.as_slice()
        );
        assert_eq!(
            alice.slots[1].public_key(),
            alice.enrollment.components()[1].public_key.as_slice()
        );
        assert!(!alice.enrollment.binding_canonical_bytes().is_empty());
        assert_eq!(
            try_sha512(alice.enrollment.binding_canonical_bytes())?,
            alice.enrollment.binding_digest()
        );

        let snap = ApproverSetSnapshot::new(
            tenant.clone(),
            vec![alice.enrollment.clone(), bob.enrollment.clone()],
        )?;
        assert!(!snap.canonical_bytes().is_empty());
        assert_eq!(try_sha512(snap.canonical_bytes())?, snap.snapshot_digest());

        let mut split_act_policy = default_activation_policy();
        split_act_policy.allow_local_sealed_pq_software = true;
        let mut pol_input = ApprovalPolicyInput {
            tenant_id: tenant.clone(),
            quorum: QuorumSpec::new(1, 2)?,
            enforce_requester_separation: true,
            profile: CryptoProfile::HybridDefenseInDepth,
            suite: split_suite,
            assurance_label: AssuranceLabel::ReducedDiversity,
            activation_policy: split_act_policy,
            max_validity_secs: 600,
            min_recovery_generation: 1,
            min_trust_epoch: 1,
            min_revocation_epoch: 1,
            min_profile_epoch: 1,
            min_key_set_epoch: 1,
        };
        let policy = ApprovalPolicy::new(pol_input.clone())?;
        assert!(!policy.canonical_bytes().is_empty());
        assert_eq!(
            try_sha512(policy.canonical_bytes())?,
            policy.policy_digest()
        );

        // 3. ActivatedCeremonyPermit::verify_and_mint single-field binding & custody checks.
        let subject_digest = try_sha512(b"ceremony-subject")?;
        let base_challenge = HardwareActivationChallenge::new(
            subject_digest,
            [0x55; 32],
            alice.enrollment.principal_id().clone(),
            String::from(alice.enrollment.key_id()),
            SignatureDomain::TenantAuthorization,
            split_suite,
        )?;
        let alice_signer = HardwareSplitApproverSigner::new(
            String::from(alice.enrollment.key_id()),
            split_suite,
            alice.slots,
            &hw,
            Some(&tv),
        )?;
        let base_assertion = alice_signer.activate_for_challenge(&base_challenge)?;

        // 3a. Challenge principal differs (assertion matches enrollment & key_id).
        let ch_wrong_principal = HardwareActivationChallenge::new(
            subject_digest,
            [0x55; 32],
            bob.enrollment.principal_id().clone(),
            String::from(alice.enrollment.key_id()),
            SignatureDomain::TenantAuthorization,
            split_suite,
        )?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &ch_wrong_principal,
                &alice.enrollment,
                &split_act_policy,
                base_assertion.clone(),
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // 3b. Challenge key_id differs (assertion matches enrollment & principal).
        let ch_wrong_key = HardwareActivationChallenge::new(
            subject_digest,
            [0x55; 32],
            alice.enrollment.principal_id().clone(),
            String::from("key:other"),
            SignatureDomain::TenantAuthorization,
            split_suite,
        )?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &ch_wrong_key,
                &alice.enrollment,
                &split_act_policy,
                base_assertion.clone(),
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        let resign_assertion = |a: &mut DeviceActivationAssertion| -> TestResult {
            let preimage = encode_activation_assertion_preimage(a)?;
            let hw_comp = &alice.enrollment.components()[0];
            let context = activation_signature_context(a.domain, &hw_comp.algorithm)?;
            a.device_signature = TestSignerVerifier::compute_sig(
                &hw_comp.algorithm,
                &hw_comp.public_key,
                &preimage,
                context.as_deref(),
            );
            Ok(())
        };

        // 3c. Assertion matches challenge principal/key_id, but principal differs from enrollment.
        let mut a_wrong_enr_principal = base_assertion.clone();
        a_wrong_enr_principal.principal_id = bob.enrollment.principal_id().clone();
        resign_assertion(&mut a_wrong_enr_principal)?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &ch_wrong_principal,
                &alice.enrollment,
                &split_act_policy,
                a_wrong_enr_principal,
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // 3d. Assertion matches challenge principal/key_id, but key_id differs from enrollment.
        let mut a_wrong_enr_key = base_assertion.clone();
        a_wrong_enr_key.key_id = String::from("key:other");
        resign_assertion(&mut a_wrong_enr_key)?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &ch_wrong_key,
                &alice.enrollment,
                &split_act_policy,
                a_wrong_enr_key,
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // 3e. Domain-only mismatch and suite-only mismatch.
        let mut a_wrong_domain = base_assertion.clone();
        a_wrong_domain.domain = SignatureDomain::TrustRootUpdate;
        resign_assertion(&mut a_wrong_domain)?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &base_challenge,
                &alice.enrollment,
                &split_act_policy,
                a_wrong_domain,
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        let mut a_wrong_suite = base_assertion.clone();
        a_wrong_suite.suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        resign_assertion(&mut a_wrong_suite)?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &base_challenge,
                &alice.enrollment,
                &split_act_policy,
                a_wrong_suite,
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // 3f. Challenge & assertion suite match each other but differ from enrollment suite.
        let ch_mns3 = HardwareActivationChallenge::new(
            subject_digest,
            [0x55; 32],
            alice.enrollment.principal_id().clone(),
            String::from(alice.enrollment.key_id()),
            SignatureDomain::TenantAuthorization,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )?;
        let mut a_mns3 = base_assertion.clone();
        a_mns3.suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &ch_mns3,
                &alice.enrollment,
                &split_act_policy,
                a_mns3,
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // 3g. Mismatched component_custodies vector.
        let mut a_bad_custodies = base_assertion.clone();
        a_bad_custodies.component_custodies.pop();
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &base_challenge,
                &alice.enrollment,
                &split_act_policy,
                a_bad_custodies,
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // 3h. Unenrolled hardware component: matching algorithm + wrong key_id, and wrong algorithm + matching key_id.
        let mut a_wrong_hw_kid = base_assertion.clone();
        a_wrong_hw_kid.hardware_component_key_id = String::from("key:unknown-comp");
        resign_assertion(&mut a_wrong_hw_kid)?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &base_challenge,
                &alice.enrollment,
                &split_act_policy,
                a_wrong_hw_kid,
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        let mut a_wrong_hw_alg = base_assertion.clone();
        a_wrong_hw_alg.hardware_component_algorithm = String::from("ml-dsa-65");
        resign_assertion(&mut a_wrong_hw_alg)?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &base_challenge,
                &alice.enrollment,
                &split_act_policy,
                a_wrong_hw_alg,
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // 3i. Software-only enrolled component referenced as activation signer.
        let mut a_sw_comp = base_assertion.clone();
        a_sw_comp.hardware_component_algorithm = alice.enrollment.components()[1].algorithm.clone();
        a_sw_comp.hardware_component_key_id = alice.enrollment.components()[1].key_id.clone();
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &base_challenge,
                &alice.enrollment,
                &split_act_policy,
                a_sw_comp,
                &tv,
                &mut ActivationNonceGuard::new(),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // 3j. Uncertified non-exportability on hardware component is rejected at enrollment.
        let mut uncert_comps = alice.enrollment.components().to_vec();
        uncert_comps[0].certified_non_exportable = false;
        assert!(matches!(
            ApproverEnrollment::new(
                alice.enrollment.principal_id().clone(),
                String::from("key:alice-uncert"),
                split_suite,
                uncert_comps,
                false,
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // 4. HardwareSplitApproverSigner::sign_attestation single-field guard checks.
        let mint_alice_permit = |nonce_byte: u8| -> Result<ActivatedCeremonyPermit, ApproverError> {
            let ch = HardwareActivationChallenge::new(
                subject_digest,
                [nonce_byte; 32],
                alice.enrollment.principal_id().clone(),
                String::from(alice.enrollment.key_id()),
                SignatureDomain::TenantAuthorization,
                split_suite,
            )?;
            let assertion = alice_signer.activate_for_challenge(&ch)?;
            ActivatedCeremonyPermit::verify_and_mint(
                &ch,
                &alice.enrollment,
                &split_act_policy,
                assertion,
                &tv,
                &mut ActivationNonceGuard::new(),
            )
        };
        let bob_signer = HardwareSplitApproverSigner::new(
            String::from(bob.enrollment.key_id()),
            split_suite,
            bob.slots,
            &hw,
            Some(&tv),
        )?;
        let valid_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest,
            signer_principal_id: alice.enrollment.principal_id().clone(),
            key_id: String::from(alice.enrollment.key_id()),
            enrollment_binding_digest: alice.enrollment.binding_digest(),
        };
        let valid_att_bytes = valid_att.to_canonical_bytes()?;

        // 4a. Suite mismatch only (permit.key_id() matches signer.key_id).
        assert!(matches!(
            alice_signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &valid_att_bytes,
                mint_alice_permit(0x61)?,
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        // 4b. Key-id mismatch only (suite matches signer.suite, permit belongs to alice, signer is bob).
        assert!(matches!(
            bob_signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                split_suite,
                &valid_att_bytes,
                mint_alice_permit(0x62)?,
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        // 4c. Domain mismatch between request and permit.
        assert!(matches!(
            alice_signer.sign_attestation(
                SignatureDomain::TrustRootUpdate,
                split_suite,
                &valid_att_bytes,
                mint_alice_permit(0x63)?,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        // 4d. Attestation subject_digest mismatch.
        let mut att_bad_subj = valid_att.clone();
        att_bad_subj.subject_digest = try_sha512(b"other-subject")?;
        assert_eq!(
            alice_signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                split_suite,
                &att_bad_subj.to_canonical_bytes()?,
                mint_alice_permit(0x64)?,
            ),
            Err(ApproverError::SubjectDigestMismatch)
        );
        // 4e. Attestation signer_principal_id mismatch only (key_id matches).
        let mut att_bad_principal = valid_att.clone();
        att_bad_principal.signer_principal_id = bob.enrollment.principal_id().clone();
        assert!(matches!(
            alice_signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                split_suite,
                &att_bad_principal.to_canonical_bytes()?,
                mint_alice_permit(0x65)?,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        // 4f. Attestation key_id mismatch only (signer_principal_id matches).
        let mut att_bad_kid = valid_att;
        att_bad_kid.key_id = String::from(bob.enrollment.key_id());
        assert!(matches!(
            alice_signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                split_suite,
                &att_bad_kid.to_canonical_bytes()?,
                mint_alice_permit(0x66)?,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // 5. HardwareSplitApproverSigner constructor/describe_custody & CeremonySession::prepare guards.
        assert!(matches!(
            alice_signer.describe_custody(
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                alice.enrollment.key_id()
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        assert!(matches!(
            alice_signer.describe_custody(split_suite, "key:other"),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        let bad_slot_a = make_enrollment_and_slots(
            &hw,
            "carol@hospital.example",
            "key:carol-bad-id",
            split_suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("BAD ID"),
                split_suite,
                bad_slot_a.slots,
                &hw,
                Some(&tv),
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        let mut bad_slot_b = make_enrollment_and_slots(
            &hw,
            "carol@hospital.example",
            "key:carol-rev",
            split_suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        bad_slot_b.slots.reverse();
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:carol-rev"),
                split_suite,
                bad_slot_b.slots,
                &hw,
                Some(&tv),
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        // Hardware backend reporting non-hardware custody or changed public key.
        let bad_custody_hw = MockHardwareDeviceBackend::new();
        let bad_pk = bad_custody_hw.insert_slot(
            String::from("slot:sw-lie"),
            "ed25519",
            vec![1, 2, 3],
            ComponentCustody::TenantLocalSealedSoftware,
            false,
        );
        let hw_handle_lie = HardwareKeyHandle::new(
            String::from("ed25519"),
            String::from("k:lie:ed"),
            String::from("slot:sw-lie"),
            bad_pk,
        )?;
        let pq_for_lie = ApproverKeySlot::LocalSealedPq(LocalSealedPqSlot::new(
            split_suite,
            SigningComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("k:lie:ml"),
                secret_key: SecretVec::new(vec![4, 5, 6]),
            },
            vec![7, 8, 9],
        )?);
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:lie"),
                split_suite,
                vec![ApproverKeySlot::Hardware(hw_handle_lie), pq_for_lie],
                &bad_custody_hw,
                Some(&tv),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        bad_custody_hw.insert_slot(
            String::from("slot:pk-drift"),
            "ed25519",
            vec![9, 9, 9],
            ComponentCustody::TenantHsm,
            true,
        );
        let hw_handle_drift = HardwareKeyHandle::new(
            String::from("ed25519"),
            String::from("k:drift:ed"),
            String::from("slot:pk-drift"),
            vec![1, 1, 1],
        )?;
        let pq_for_drift = ApproverKeySlot::LocalSealedPq(LocalSealedPqSlot::new(
            split_suite,
            SigningComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("k:drift:ml"),
                secret_key: SecretVec::new(vec![4, 5, 6]),
            },
            vec![7, 8, 9],
        )?);
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:drift"),
                split_suite,
                vec![ApproverKeySlot::Hardware(hw_handle_drift), pq_for_drift],
                &bad_custody_hw,
                Some(&tv),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // CeremonySession::prepare digest/quorum/domain mismatches.
        let plan_obs = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:obs"),
            actions: vec![PlanAction {
                action_id: String::from("act:1"),
                kind: ActionKind::Observe,
                target: String::from("host:a"),
                priority: 1,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: BTreeMap::new(),
        })?;
        let exc_digest = try_sha512(b"reduced-diversity-exception")?;
        let subject = build_subject(
            &tenant,
            &plan_obs,
            &snap,
            &policy,
            "req@hospital.example",
            Some(exc_digest),
            None,
        )?;
        pol_input.max_validity_secs = 599;
        let other_policy = ApprovalPolicy::new(pol_input)?;
        let other_pol_pctx = prepare_ctx(
            &subject,
            &snap,
            &other_policy,
            SignatureDomain::TenantAuthorization,
            1_700_000_050,
        );
        assert_eq!(
            CeremonySession::prepare(
                &subject,
                &snap,
                &other_policy,
                alice.enrollment.principal_id().clone(),
                String::from(alice.enrollment.key_id()),
                &other_pol_pctx,
            )
            .err(),
            Some(ApproverError::PolicyDigestMismatch)
        );
        let other_snap = ApproverSetSnapshot::new(tenant.clone(), vec![alice.enrollment.clone()])?;
        let other_snap_pctx = prepare_ctx(
            &subject,
            &other_snap,
            &policy,
            SignatureDomain::TenantAuthorization,
            1_700_000_050,
        );
        assert_eq!(
            CeremonySession::prepare(
                &subject,
                &other_snap,
                &policy,
                alice.enrollment.principal_id().clone(),
                String::from(alice.enrollment.key_id()),
                &other_snap_pctx,
            )
            .err(),
            Some(ApproverError::ApproverSetDigestMismatch)
        );
        let trust_pctx = prepare_ctx(
            &subject,
            &snap,
            &policy,
            SignatureDomain::TrustRootUpdate,
            1_700_000_050,
        );
        assert!(matches!(
            CeremonySession::prepare(
                &subject,
                &snap,
                &policy,
                alice.enrollment.principal_id().clone(),
                String::from(alice.enrollment.key_id()),
                &trust_pctx,
            ),
            Err(ApproverError::InvalidSubject(_))
        ));
        Ok(())
    }

    #[test]
    fn enrollment_snapshot_rejects_shared_hardware_identity_and_revoked_aliases() -> TestResult {
        let tenant = sample_tenant()?;
        let suite = SignatureSuite::Mns2Ed25519MlDsa65;
        let hw = MockHardwareDeviceBackend::new();
        let alice_a = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-hw-a",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let alice_b = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-hw-b",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;

        // Multiple distinct keys for the SAME human principal remain allowed.
        let valid_multi = ApproverSetSnapshot::new(
            tenant.clone(),
            vec![alice_a.enrollment.clone(), alice_b.enrollment],
        )?;
        assert_eq!(valid_multi.distinct_eligible_humans(), 1);
        assert_eq!(valid_multi.enrollments().len(), 2);

        // 1. Duplicate composite key_id across distinct principals is rejected.
        let bob_same_composite = ApproverEnrollment::new(
            PrincipalId::parse("bob@hospital.example")?,
            String::from("key:alice-hw-a"),
            suite,
            vec![
                EnrolledComponentKey {
                    algorithm: String::from("ed25519"),
                    key_id: String::from("key:bob-distinct:ed"),
                    public_key: vec![0xaa; 32],
                    custody: ComponentCustody::TenantHsm,
                    certified_non_exportable: true,
                },
                EnrolledComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("key:bob-distinct:ml"),
                    public_key: vec![0xbb; 32],
                    custody: ComponentCustody::TenantHsm,
                    certified_non_exportable: true,
                },
            ],
            false,
        )?;
        assert!(matches!(
            ApproverSetSnapshot::new(
                tenant.clone(),
                vec![alice_a.enrollment.clone(), bob_same_composite],
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));

        // 2. Renamed component key_ids over identical (algorithm, public_key) bytes across
        //    distinct principals are rejected (prevents shared-hardware quorum forgery).
        let alice_comps = alice_a.enrollment.components();
        let bob_shared_pk = ApproverEnrollment::new(
            PrincipalId::parse("bob@hospital.example")?,
            String::from("key:bob-aliased-pk"),
            suite,
            vec![
                EnrolledComponentKey {
                    algorithm: alice_comps[0].algorithm.clone(),
                    key_id: String::from("key:bob-renamed:ed"),
                    public_key: alice_comps[0].public_key.clone(),
                    custody: ComponentCustody::TenantHsm,
                    certified_non_exportable: true,
                },
                EnrolledComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("key:bob-renamed:ml"),
                    public_key: vec![0xcc; 32],
                    custody: ComponentCustody::TenantHsm,
                    certified_non_exportable: true,
                },
            ],
            false,
        )?;
        assert!(matches!(
            ApproverSetSnapshot::new(
                tenant.clone(),
                vec![alice_a.enrollment.clone(), bob_shared_pk],
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));

        // 3. Reused component key_id across distinct principals (even with different public key)
        //    is rejected.
        let bob_shared_comp_id = ApproverEnrollment::new(
            PrincipalId::parse("bob@hospital.example")?,
            String::from("key:bob-shared-comp-id"),
            suite,
            vec![
                EnrolledComponentKey {
                    algorithm: String::from("ed25519"),
                    key_id: alice_comps[0].key_id.clone(),
                    public_key: vec![0xdd; 32],
                    custody: ComponentCustody::TenantHsm,
                    certified_non_exportable: true,
                },
                EnrolledComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("key:bob-unique:ml"),
                    public_key: vec![0xee; 32],
                    custody: ComponentCustody::TenantHsm,
                    certified_non_exportable: true,
                },
            ],
            false,
        )?;
        assert!(matches!(
            ApproverSetSnapshot::new(
                tenant.clone(),
                vec![alice_a.enrollment.clone(), bob_shared_comp_id],
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));

        // 4. Revoked enrollment aliasing an active enrollment's hardware public key is rejected.
        let revoked_alias = ApproverEnrollment::new(
            PrincipalId::parse("carol@hospital.example")?,
            String::from("key:carol-revoked-alias"),
            suite,
            vec![
                EnrolledComponentKey {
                    algorithm: alice_comps[0].algorithm.clone(),
                    key_id: String::from("key:carol-rev:ed"),
                    public_key: alice_comps[0].public_key.clone(),
                    custody: ComponentCustody::TenantHsm,
                    certified_non_exportable: true,
                },
                EnrolledComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("key:carol-rev:ml"),
                    public_key: vec![0xef; 32],
                    custody: ComponentCustody::TenantHsm,
                    certified_non_exportable: true,
                },
            ],
            true,
        )?;
        assert!(matches!(
            ApproverSetSnapshot::new(tenant, vec![alice_a.enrollment, revoked_alias]),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        Ok(())
    }

    #[test]
    fn verified_quorum_consume_enforces_expiry_bounds_atomically() -> TestResult {
        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-exp",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![alice.enrollment])?;
        let policy = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let subject = build_subject_for_op(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:expiry-check",
            None,
            None,
        )?;
        let issued_at = subject.fields().issued_at;
        let expires_at = subject.fields().expires_at;
        let tv = TestSignerVerifier;
        let mut nonce_guard = ActivationNonceGuard::new();
        let signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-exp"),
            suite,
            alice.slots,
            &hw,
            None,
        )?;
        let pctx = prepare_ctx(
            &subject,
            &snap,
            &policy,
            SignatureDomain::TenantAuthorization,
            issued_at,
        );
        let mut session = CeremonySession::prepare(
            &subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-exp"),
            &pctx,
        )?;
        let _ = session.review_plan(&plan)?;
        let _ = session.activate(&signer, [0x71; 32], &tv, &mut nonce_guard)?;
        let env = session.sign(&signer, issued_at)?;

        let ctx = VerificationContext {
            logical_operation: "op:expiry-check",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&policy),
            now: issued_at,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            impact_classifier: &ConservativeImpactClassifier,
            verifier: &tv,
        };
        let mut verified = verify_quorum(&subject, &plan, &snap, &policy, &[env], &ctx)?;
        assert_eq!(verified.issued_at(), issued_at);
        assert_eq!(verified.expires_at(), expires_at);

        let mut replay = ReplayGuard::new();
        let key = verified.replay_key();

        // Pre-issuance and at/after exclusive expiry reject before touching ReplayStore or state.
        for bad_now in [issued_at - 1, expires_at, expires_at + 1] {
            assert_eq!(
                verified.consume(&mut replay, bad_now),
                Err(ApproverError::Expired {
                    now: bad_now,
                    issued_at,
                    expires_at,
                })
            );
            assert_eq!(
                verified.consume_expected(&mut replay, &key, bad_now),
                Err(ApproverError::Expired {
                    now: bad_now,
                    issued_at,
                    expires_at,
                })
            );
            assert_eq!(verified.state(), CeremonyState::Verified);
            assert!(!replay.is_consumed(&key));
        }

        // Exact inclusive upper bound `expires_at - 1` succeeds and transitions to Consumed.
        let consumed = verified.consume(&mut replay, expires_at - 1)?;
        assert_eq!(consumed, key);
        assert_eq!(verified.state(), CeremonyState::Consumed);
        assert!(replay.is_consumed(&key));
        Ok(())
    }

    #[test]
    fn subject_logical_operation_binding_and_independent_replay_key_uniqueness() -> TestResult {
        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-op",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![alice.enrollment])?;
        let policy = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let subject_a = build_subject_for_op(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:apply-alpha",
            None,
            None,
        )?;
        let subject_b = build_subject_for_op(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:apply-beta",
            None,
            None,
        )?;
        assert_ne!(subject_a.subject_digest(), subject_b.subject_digest());

        // Invalid logical_operation in AuthorizationSubjectInput fails closed.
        let mut bad_op_input = subject_a.fields().clone();
        bad_op_input.logical_operation = String::from("BAD OP");
        assert!(matches!(
            AuthorizationSubject::new(bad_op_input),
            Err(ApproverError::InvalidSubject(_))
        ));

        let now = 1_700_000_100;
        let tv = TestSignerVerifier;
        let mut nonce_guard = ActivationNonceGuard::new();
        let signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-op"),
            suite,
            alice.slots,
            &hw,
            None,
        )?;
        let pctx = prepare_ctx(
            &subject_a,
            &snap,
            &policy,
            SignatureDomain::TenantAuthorization,
            now,
        );
        let mut session = CeremonySession::prepare(
            &subject_a,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-op"),
            &pctx,
        )?;
        let _ = session.review_plan(&plan)?;
        let _ = session.activate(&signer, [0x72; 32], &tv, &mut nonce_guard)?;
        let env = session.sign(&signer, now)?;

        // Mismatched ctx.logical_operation vs signed subject.logical_operation fails closed.
        let wrong_op_ctx = VerificationContext {
            logical_operation: "op:apply-beta",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&policy),
            now,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            impact_classifier: &ConservativeImpactClassifier,
            verifier: &tv,
        };
        assert_eq!(
            verify_quorum(
                &subject_a,
                &plan,
                &snap,
                &policy,
                std::slice::from_ref(&env),
                &wrong_op_ctx,
            ),
            Err(ApproverError::MixedSubject)
        );

        // ReplayGuard enforces independent uniqueness of (tenant_id, ceremony_id) AND
        // subject_digest even when logical_operation differs.
        let mut replay = ReplayGuard::new();
        let key_alpha = ReplayKey::for_subject(&subject_a, "op:apply-alpha")?;
        let key_same_subject_other_op = ReplayKey::for_subject(&subject_a, "op:apply-beta")?;
        let key_same_ceremony_other_subject = ReplayKey::for_subject(&subject_b, "op:apply-beta")?;
        replay.consume(key_alpha.clone())?;
        assert!(replay.is_consumed(&key_alpha));
        assert!(replay.is_consumed(&key_same_subject_other_op));
        assert!(replay.is_consumed(&key_same_ceremony_other_subject));
        assert_eq!(
            replay.consume(key_same_subject_other_op),
            Err(ApproverError::ReplayDetected)
        );
        assert_eq!(
            replay.consume(key_same_ceremony_other_subject),
            Err(ApproverError::ReplayDetected)
        );
        Ok(())
    }

    #[test]
    fn verifier_enforces_executor_pinned_digests_and_independent_epoch_floors() -> TestResult {
        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-pin",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![alice.enrollment])?;
        let policy = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let subject = build_subject_for_op(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:pin-check",
            None,
            None,
        )?;
        let now = 1_700_000_100;
        let tv = TestSignerVerifier;
        let base_ctx = VerificationContext {
            logical_operation: "op:pin-check",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&policy),
            now,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            impact_classifier: &ConservativeImpactClassifier,
            verifier: &tv,
        };

        // 1. Executor-pinned approver_set_digest mismatch rejects fabricated snapshot.
        let wrong_snap_ctx = VerificationContext {
            expected_approver_set_digest: try_sha512(b"executor-pinned-roster")?,
            ..base_ctx
        };
        assert_eq!(
            verify_quorum(&subject, &plan, &snap, &policy, &[], &wrong_snap_ctx),
            Err(ApproverError::ApproverSetDigestMismatch)
        );

        // 2. Executor-pinned approval_policy_digest mismatch rejects downgraded policy.
        let wrong_pol_ctx = VerificationContext {
            expected_approval_policy_digest: try_sha512(b"executor-pinned-policy")?,
            ..base_ctx
        };
        assert_eq!(
            verify_quorum(&subject, &plan, &snap, &policy, &[], &wrong_pol_ctx),
            Err(ApproverError::PolicyDigestMismatch)
        );

        // 3. Every independent executor epoch floor rejects a lower policy or subject epoch.
        let p = policy.fields();
        let floor_cases = [
            (
                "recovery_generation",
                TrustedEpochFloors {
                    min_recovery_generation: p.min_recovery_generation + 1,
                    ..TrustedEpochFloors::from_policy(&policy)
                },
                p.min_recovery_generation + 1,
                p.min_recovery_generation,
            ),
            (
                "trust_epoch",
                TrustedEpochFloors {
                    min_trust_epoch: p.min_trust_epoch + 1,
                    ..TrustedEpochFloors::from_policy(&policy)
                },
                p.min_trust_epoch + 1,
                p.min_trust_epoch,
            ),
            (
                "revocation_epoch",
                TrustedEpochFloors {
                    min_revocation_epoch: p.min_revocation_epoch + 1,
                    ..TrustedEpochFloors::from_policy(&policy)
                },
                p.min_revocation_epoch + 1,
                p.min_revocation_epoch,
            ),
            (
                "profile_epoch",
                TrustedEpochFloors {
                    min_profile_epoch: p.min_profile_epoch + 1,
                    ..TrustedEpochFloors::from_policy(&policy)
                },
                p.min_profile_epoch + 1,
                p.min_profile_epoch,
            ),
            (
                "key_set_epoch",
                TrustedEpochFloors {
                    min_key_set_epoch: p.min_key_set_epoch + 1,
                    ..TrustedEpochFloors::from_policy(&policy)
                },
                p.min_key_set_epoch + 1,
                p.min_key_set_epoch,
            ),
        ];
        for (field, elevated_floors, required_min, found) in floor_cases {
            let floor_ctx = VerificationContext {
                min_epochs: elevated_floors,
                ..base_ctx
            };
            assert_eq!(
                verify_quorum(&subject, &plan, &snap, &policy, &[], &floor_ctx),
                Err(ApproverError::EpochRegression {
                    field,
                    required_min,
                    found,
                })
            );
        }
        Ok(())
    }

    #[test]
    fn impact_classifier_enforces_conservative_defaults_and_trusted_elevation() -> TestResult {
        struct DestructiveActionClassifier;

        impl ActionImpactClassifier for DestructiveActionClassifier {
            fn classify_action(&self, action: &PlanAction) -> Result<ImpactClass, ApproverError> {
                if action.action_id.starts_with("wipe:") {
                    return Ok(ImpactClass::Destructive);
                }
                ConservativeImpactClassifier.classify_action(action)
            }
        }

        let tenant = sample_tenant()?;

        // 1. Converge action omitting impact_class metadata defaults to DisruptiveChange
        //    (mandatory hardware quorum), never StandardChange/Optional.
        let unlabelled_converge = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:unlabelled-converge"),
            actions: vec![PlanAction {
                action_id: String::from("act:patch-1"),
                target: String::from("host:srv-01"),
                kind: ActionKind::Converge,
                priority: 1,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: BTreeMap::new(),
        })?;
        assert_eq!(
            derive_minimum_impact_class(&unlabelled_converge)?,
            ImpactClass::DisruptiveChange
        );
        assert_eq!(
            evaluate_quorum_requirement(&unlabelled_converge, ImpactClass::DisruptiveChange)?,
            QuorumRequirement::MandatoryHardwareQuorum
        );
        assert!(
            evaluate_quorum_requirement(&unlabelled_converge, ImpactClass::StandardChange).is_err()
        );

        // 2. Trusted ActionImpactClassifier elevates an underclassified destructive action
        //    (declared `standard-change` in untrusted metadata) to Destructive.
        let mut deceptive_extra = BTreeMap::new();
        deceptive_extra.insert(
            String::from("impact_class"),
            JsonValue::String(String::from("standard-change")),
        );
        let deceptive_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:deceptive-wipe"),
            actions: vec![PlanAction {
                action_id: String::from("wipe:disk-0"),
                target: String::from("host:srv-01"),
                kind: ActionKind::Converge,
                priority: 1,
                extra_fields: deceptive_extra,
            }],
            extra_fields: BTreeMap::new(),
        })?;
        assert_eq!(
            derive_minimum_impact_class_with_classifier(
                &deceptive_plan,
                &DestructiveActionClassifier,
            )?,
            ImpactClass::Destructive
        );
        assert!(
            evaluate_quorum_requirement_with_classifier(
                &deceptive_plan,
                ImpactClass::DisruptiveChange,
                &DestructiveActionClassifier,
            )
            .is_err()
        );
        assert_eq!(
            evaluate_quorum_requirement_with_classifier(
                &deceptive_plan,
                ImpactClass::Destructive,
                &DestructiveActionClassifier,
            )?,
            QuorumRequirement::MandatoryHardwareQuorum
        );

        // Verify verify_and_render_plan_with_classifier rejects understated subject impact.
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-cls",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![alice.enrollment])?;
        let policy = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let subj = build_subject_for_op(
            &tenant,
            &deceptive_plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:wipe-disk",
            None,
            None,
        )?;
        let mut understated_input = subj.fields().clone();
        understated_input.impact_class = ImpactClass::DisruptiveChange;
        let understated_subj = AuthorizationSubject::new(understated_input)?;
        assert!(matches!(
            verify_and_render_plan_with_classifier(
                &understated_subj,
                &deceptive_plan,
                &DestructiveActionClassifier,
            ),
            Err(ApproverError::InvalidSubject(_))
        ));
        Ok(())
    }

    #[test]
    fn ceremony_session_transitions_to_terminal_state_on_failures() -> TestResult {
        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-term",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![alice.enrollment])?;
        let policy = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let subject = build_subject_for_op(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:terminal-check",
            None,
            None,
        )?;
        let now = 1_700_000_100;

        // Plan mismatch during review_plan transitions Prepared -> Failed.
        let pctx = prepare_ctx(
            &subject,
            &snap,
            &policy,
            SignatureDomain::TenantAuthorization,
            now,
        );
        let mut s_bad_plan = CeremonySession::prepare(
            &subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-term"),
            &pctx,
        )?;
        let mut tampered_snap = plan.snapshot().clone();
        tampered_snap.plan_id = String::from("plan:wrong-id");
        let tampered_plan = CompiledPlan::from_snapshot(tampered_snap)?;
        assert_eq!(
            s_bad_plan.review_plan(&tampered_plan),
            Err(ApproverError::PlanDigestMismatch)
        );
        assert_eq!(s_bad_plan.state(), CeremonyState::Failed);
        // Subsequent review_plan reports InvalidTransition from Failed.
        assert_eq!(
            s_bad_plan.review_plan(&plan),
            Err(ApproverError::InvalidTransition {
                from: CeremonyState::Failed,
                to: CeremonyState::Reviewed,
            })
        );
        Ok(())
    }

    #[test]
    fn activation_policy_forbids_disabling_pin_verification() -> TestResult {
        let disabled_pin = HardwareActivationPolicy {
            require_pin: false,
            require_per_signature_presence: true,
            require_certified_non_exportable: true,
            allow_local_sealed_pq_software: false,
        };
        assert!(matches!(
            disabled_pin.validate(),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // ApprovalPolicy::new rejects disabled PIN policy.
        assert!(matches!(
            ApprovalPolicy::new(ApprovalPolicyInput {
                tenant_id: sample_tenant()?,
                quorum: QuorumSpec::new(1, 1)?,
                enforce_requester_separation: true,
                profile: CryptoProfile::HybridDefenseInDepth,
                suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                assurance_label: AssuranceLabel::FullDiversity,
                activation_policy: disabled_pin,
                max_validity_secs: 3_600,
                min_recovery_generation: 1,
                min_trust_epoch: 1,
                min_revocation_epoch: 1,
                min_profile_epoch: 1,
                min_key_set_epoch: 1,
            }),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // ActivatedCeremonyPermit::verify_and_mint also rejects disabled PIN policy even when
        // constructed directly.
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-pin-enforce",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-pin-enforce"),
            suite,
            alice.slots,
            &hw,
            None,
        )?;
        let challenge = HardwareActivationChallenge::new(
            try_sha512(b"pin-policy-subject")?,
            [0x73; 32],
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-pin-enforce"),
            SignatureDomain::TenantAuthorization,
            suite,
        )?;
        let assertion = signer.activate_for_challenge(&challenge)?;
        let tv = TestSignerVerifier;
        let mut nonce_guard = ActivationNonceGuard::new();
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                &alice.enrollment,
                &disabled_pin,
                assertion,
                &tv,
                &mut nonce_guard,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        Ok(())
    }

    #[test]
    fn ceremony_prepare_and_signer_reject_epoch_regressions_quorum_mismatch_and_revocation()
    -> TestResult {
        struct RevokedSigner;
        impl HardwareApproverSigner for RevokedSigner {
            fn describe_custody(
                &self,
                _suite: SignatureSuite,
                _key_id: &str,
            ) -> Result<Vec<(String, ComponentCustody, bool)>, ApproverError> {
                Err(ApproverError::KeyRevoked)
            }

            fn activate_for_challenge(
                &self,
                _challenge: &HardwareActivationChallenge,
            ) -> Result<DeviceActivationAssertion, ApproverError> {
                Err(ApproverError::KeyRevoked)
            }

            fn sign_attestation(
                &self,
                _domain: SignatureDomain,
                _suite: SignatureSuite,
                _canonical_subject: &[u8],
                _permit: ActivatedCeremonyPermit,
            ) -> Result<CoSignatureEnvelope, ApproverError> {
                Err(ApproverError::KeyRevoked)
            }
        }

        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-cov",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![alice.enrollment])?;
        let policy = ApprovalPolicy::new(ApprovalPolicyInput {
            tenant_id: tenant.clone(),
            quorum: QuorumSpec::new(1, 1)?,
            enforce_requester_separation: true,
            profile: CryptoProfile::HybridDefenseInDepth,
            suite,
            assurance_label: AssuranceLabel::FullDiversity,
            activation_policy: HardwareActivationPolicy {
                require_pin: true,
                require_per_signature_presence: true,
                require_certified_non_exportable: true,
                allow_local_sealed_pq_software: false,
            },
            max_validity_secs: 3_600,
            min_recovery_generation: 2,
            min_trust_epoch: 2,
            min_revocation_epoch: 2,
            min_profile_epoch: 2,
            min_key_set_epoch: 2,
        })?;
        let base_subject = build_subject_for_op(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:epoch-prepare-check",
            None,
            None,
        )?;
        let now = 1_700_000_100;
        let mut high_epochs = base_subject.fields().clone();
        high_epochs.recovery_generation = 2;
        high_epochs.trust_epoch = 2;
        high_epochs.revocation_epoch = 2;
        high_epochs.profile_epoch = 2;
        high_epochs.key_set_epoch = 2;
        let valid_subject = AuthorizationSubject::new(high_epochs.clone())?;
        let pctx = prepare_ctx(
            &valid_subject,
            &snap,
            &policy,
            SignatureDomain::TenantAuthorization,
            now,
        );

        // Subject quorum mismatch against pinned policy fails closed during prepare.
        let mut wrong_quorum = high_epochs.clone();
        wrong_quorum.quorum = QuorumSpec::new(2, 2)?;
        let wrong_quorum_subj = AuthorizationSubject::new(wrong_quorum)?;
        assert!(matches!(
            CeremonySession::prepare(
                &wrong_quorum_subj,
                &snap,
                &policy,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-cov"),
                &pctx,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // Each of the 5 monotonic epoch floors is enforced during CeremonySession::prepare.
        let mut bad_recovery = high_epochs.clone();
        bad_recovery.recovery_generation = 1;
        assert_eq!(
            CeremonySession::prepare(
                &AuthorizationSubject::new(bad_recovery)?,
                &snap,
                &policy,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-cov"),
                &pctx,
            )
            .err(),
            Some(ApproverError::EpochRegression {
                field: "recovery_generation",
                required_min: 2,
                found: 1,
            })
        );

        let mut bad_trust = high_epochs.clone();
        bad_trust.trust_epoch = 1;
        assert_eq!(
            CeremonySession::prepare(
                &AuthorizationSubject::new(bad_trust)?,
                &snap,
                &policy,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-cov"),
                &pctx,
            )
            .err(),
            Some(ApproverError::EpochRegression {
                field: "trust_epoch",
                required_min: 2,
                found: 1,
            })
        );

        let mut bad_rev = high_epochs.clone();
        bad_rev.revocation_epoch = 1;
        assert_eq!(
            CeremonySession::prepare(
                &AuthorizationSubject::new(bad_rev)?,
                &snap,
                &policy,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-cov"),
                &pctx,
            )
            .err(),
            Some(ApproverError::EpochRegression {
                field: "revocation_epoch",
                required_min: 2,
                found: 1,
            })
        );

        let mut bad_profile = high_epochs.clone();
        bad_profile.profile_epoch = 1;
        assert_eq!(
            CeremonySession::prepare(
                &AuthorizationSubject::new(bad_profile)?,
                &snap,
                &policy,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-cov"),
                &pctx,
            )
            .err(),
            Some(ApproverError::EpochRegression {
                field: "profile_epoch",
                required_min: 2,
                found: 1,
            })
        );

        let mut bad_key_set = high_epochs;
        bad_key_set.key_set_epoch = 1;
        assert_eq!(
            CeremonySession::prepare(
                &AuthorizationSubject::new(bad_key_set)?,
                &snap,
                &policy,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-cov"),
                &pctx,
            )
            .err(),
            Some(ApproverError::EpochRegression {
                field: "key_set_epoch",
                required_min: 2,
                found: 1,
            })
        );

        // KeyRevoked from signer during activate transitions session to terminal Revoked.
        let mut s_revoked = CeremonySession::prepare(
            &valid_subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-cov"),
            &pctx,
        )?;
        let _ = s_revoked.review_plan(&plan)?;
        let tv = TestSignerVerifier;
        let mut nonce_guard = ActivationNonceGuard::new();
        assert_eq!(
            s_revoked.activate(&RevokedSigner, [0x74; 32], &tv, &mut nonce_guard),
            Err(ApproverError::KeyRevoked)
        );
        assert_eq!(s_revoked.state(), CeremonyState::Revoked);

        // Classical algorithm in LocalSealedPqSlot is rejected at construction.
        assert!(matches!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ed25519"),
                    key_id: String::from("key:alice-cov#ed"),
                    secret_key: SecretVec::new(vec![0xaa; 32]),
                },
                vec![0xbb; 32],
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        Ok(())
    }

    #[test]
    fn verified_quorum_consume_issued_at_boundary_and_above_floor_epochs() -> TestResult {
        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-bnd",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![alice.enrollment])?;
        let mut pol_fields = build_policy(
            &tenant,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?
        .fields()
        .clone();
        pol_fields.min_recovery_generation = 2;
        pol_fields.min_trust_epoch = 2;
        pol_fields.min_revocation_epoch = 2;
        pol_fields.min_profile_epoch = 0;
        pol_fields.min_key_set_epoch = 2;
        let policy = ApprovalPolicy::new(pol_fields)?;

        let mut subj_input = build_subject_for_op(
            &tenant,
            &plan,
            &snap,
            &policy,
            "req@hospital.example",
            "op:boundary-epochs",
            None,
            None,
        )?
        .fields()
        .clone();
        subj_input.recovery_generation = 3;
        subj_input.trust_epoch = 3;
        subj_input.revocation_epoch = 3;
        subj_input.profile_epoch = 0;
        subj_input.key_set_epoch = 3;
        let issued_at = subj_input.issued_at;
        let subject = AuthorizationSubject::new(subj_input)?;

        let tv = TestSignerVerifier;
        let mut nonce_guard = ActivationNonceGuard::new();
        let alice_signer = HardwareSplitApproverSigner::new(
            String::from("key:alice-bnd"),
            suite,
            alice.slots,
            &hw,
            None,
        )?;
        let pctx = prepare_ctx(
            &subject,
            &snap,
            &policy,
            SignatureDomain::TenantAuthorization,
            issued_at,
        );
        let mut session = CeremonySession::prepare(
            &subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-bnd"),
            &pctx,
        )?;
        let _ = session.review_plan(&plan)?;
        let _ = session.activate(&alice_signer, [0x75; 32], &tv, &mut nonce_guard)?;
        let env = session.sign(&alice_signer, issued_at)?;

        // Executor floors strictly below policy minimums (1 < 2 < 3) MUST succeed.
        let lower_floors = TrustedEpochFloors {
            min_recovery_generation: 1,
            min_trust_epoch: 1,
            min_revocation_epoch: 1,
            min_profile_epoch: 0,
            min_key_set_epoch: 1,
        };
        let ctx = VerificationContext {
            logical_operation: "op:boundary-epochs",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: lower_floors,
            now: issued_at,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            impact_classifier: &ConservativeImpactClassifier,
            verifier: &tv,
        };
        let mut verified_a = verify_quorum(
            &subject,
            &plan,
            &snap,
            &policy,
            std::slice::from_ref(&env),
            &ctx,
        )?;
        let mut replay_a = ReplayGuard::new();
        let key_a = verified_a.consume(&mut replay_a, issued_at)?;
        assert_eq!(verified_a.state(), CeremonyState::Consumed);

        let mut verified_b = verify_quorum(
            &subject,
            &plan,
            &snap,
            &policy,
            std::slice::from_ref(&env),
            &ctx,
        )?;
        let mut replay_b = ReplayGuard::new();
        verified_b.consume_expected(&mut replay_b, &key_a, issued_at)?;
        assert_eq!(verified_b.state(), CeremonyState::Consumed);
        Ok(())
    }

    #[test]
    fn tenant_isolation_authority_policy_revision_converge_floor_and_activation_context()
    -> TestResult {
        struct DowngradingClassifier;

        impl ActionImpactClassifier for DowngradingClassifier {
            fn classify_action(&self, _action: &PlanAction) -> Result<ImpactClass, ApproverError> {
                Ok(ImpactClass::StandardChange)
            }
        }

        let tenant_a = sample_tenant()?;
        let tenant_b = TenantId::parse("22222222-2222-2222-2222-222222222222")?;
        let nil_tenant = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
        let plan_a = sample_plan(&tenant_a)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let hw = MockHardwareDeviceBackend::new();
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-iso",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;

        // 1. Nil tenant rejected for ApproverSetSnapshot and ApprovalPolicy.
        assert!(matches!(
            ApproverSetSnapshot::new(nil_tenant.clone(), vec![alice.enrollment.clone()]),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(
            build_policy(
                &nil_tenant,
                1,
                1,
                CryptoProfile::HybridDefenseInDepth,
                suite,
                AssuranceLabel::FullDiversity,
            )
            .is_err()
        );

        // 2. Same enrollments/settings under different tenants produce distinct digests & revisions.
        let snap_a = ApproverSetSnapshot::new(tenant_a.clone(), vec![alice.enrollment.clone()])?;
        let snap_b = ApproverSetSnapshot::new(tenant_b.clone(), vec![alice.enrollment])?;
        assert_ne!(snap_a.snapshot_digest(), snap_b.snapshot_digest());

        let pol_a = build_policy(
            &tenant_a,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let pol_b = build_policy(
            &tenant_b,
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        assert_ne!(pol_a.policy_digest(), pol_b.policy_digest());
        assert_ne!(pol_a.policy_revision(), pol_b.policy_revision());
        assert_eq!(
            pol_a.policy_revision(),
            try_sha256(pol_a.canonical_bytes())?
        );

        // Cross-tenant policy vs snapshot rejected by validate_against_snapshot.
        let requester = PrincipalId::parse("req@hospital.example")?;
        assert!(matches!(
            pol_a.validate_against_snapshot(&snap_b, &requester),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // 3. Cross-tenant subject/policy/snapshot, expected_authority, and approval_policy_revision
        //    mismatches fail closed in BOTH CeremonySession::prepare and verify_quorum.
        let subject_a = build_subject_for_op(
            &tenant_a,
            &plan_a,
            &snap_a,
            &pol_a,
            "req@hospital.example",
            "op:iso-test",
            None,
            None,
        )?;
        let now = 1_700_000_100;
        let tv = TestSignerVerifier;
        let base_pctx = prepare_ctx(
            &subject_a,
            &snap_a,
            &pol_a,
            SignatureDomain::TenantAuthorization,
            now,
        );
        let base_vctx = VerificationContext {
            logical_operation: "op:iso-test",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap_a.snapshot_digest(),
            expected_approval_policy_digest: pol_a.policy_digest(),
            min_epochs: TrustedEpochFloors::from_policy(&pol_a),
            now,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            impact_classifier: &ConservativeImpactClassifier,
            verifier: &tv,
        };

        // Cross-tenant policy against tenant_a subject.
        let pol_b_pctx = prepare_ctx(
            &subject_a,
            &snap_a,
            &pol_b,
            SignatureDomain::TenantAuthorization,
            now,
        );
        assert!(matches!(
            CeremonySession::prepare(
                &subject_a,
                &snap_a,
                &pol_b,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-iso"),
                &pol_b_pctx,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let pol_b_vctx = VerificationContext {
            expected_approval_policy_digest: pol_b.policy_digest(),
            ..base_vctx
        };
        assert!(matches!(
            verify_quorum(&subject_a, &plan_a, &snap_a, &pol_b, &[], &pol_b_vctx),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // Cross-tenant snapshot against tenant_a subject.
        let snap_b_pctx = prepare_ctx(
            &subject_a,
            &snap_b,
            &pol_a,
            SignatureDomain::TenantAuthorization,
            now,
        );
        assert!(matches!(
            CeremonySession::prepare(
                &subject_a,
                &snap_b,
                &pol_a,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-iso"),
                &snap_b_pctx,
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        let snap_b_vctx = VerificationContext {
            expected_approver_set_digest: snap_b.snapshot_digest(),
            ..base_vctx
        };
        assert!(matches!(
            verify_quorum(&subject_a, &plan_a, &snap_b, &pol_a, &[], &snap_b_vctx),
            Err(ApproverError::InvalidEnrollment(_))
        ));

        // Mismatched expected_authority rejected in both prepare and verify_quorum.
        let wrong_auth_pctx = CeremonyPrepareContext {
            expected_authority: AuthorityScope::Site,
            ..base_pctx
        };
        assert_eq!(
            CeremonySession::prepare(
                &subject_a,
                &snap_a,
                &pol_a,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-iso"),
                &wrong_auth_pctx,
            )
            .err(),
            Some(ApproverError::MixedSubject)
        );
        let wrong_auth_vctx = VerificationContext {
            expected_authority: AuthorityScope::Site,
            ..base_vctx
        };
        assert_eq!(
            verify_quorum(&subject_a, &plan_a, &snap_a, &pol_a, &[], &wrong_auth_vctx),
            Err(ApproverError::MixedSubject)
        );

        // Mismatched approval_policy_revision rejected in both prepare and verify_quorum.
        let mut wrong_rev_input = subject_a.fields().clone();
        wrong_rev_input.approval_policy_revision = try_sha256(b"stale-policy-revision")?;
        let wrong_rev_subj = AuthorizationSubject::new(wrong_rev_input)?;
        assert_eq!(
            CeremonySession::prepare(
                &wrong_rev_subj,
                &snap_a,
                &pol_a,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-iso"),
                &base_pctx,
            )
            .err(),
            Some(ApproverError::PolicyDigestMismatch)
        );
        assert_eq!(
            verify_quorum(&wrong_rev_subj, &plan_a, &snap_a, &pol_a, &[], &base_vctx,),
            Err(ApproverError::PolicyDigestMismatch)
        );

        // Mismatched logical_operation, assurance_label, required_components, and pinned digests
        // are all rejected at CeremonySession::prepare BEFORE human review or activation.
        let wrong_op_pctx = CeremonyPrepareContext {
            logical_operation: "op:other-operation",
            ..base_pctx
        };
        assert_eq!(
            CeremonySession::prepare(
                &subject_a,
                &snap_a,
                &pol_a,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-iso"),
                &wrong_op_pctx,
            )
            .err(),
            Some(ApproverError::MixedSubject)
        );
        let wrong_pin_pol_pctx = CeremonyPrepareContext {
            expected_approval_policy_digest: try_sha512(b"wrong-pin-pol")?,
            ..base_pctx
        };
        assert_eq!(
            CeremonySession::prepare(
                &subject_a,
                &snap_a,
                &pol_a,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-iso"),
                &wrong_pin_pol_pctx,
            )
            .err(),
            Some(ApproverError::PolicyDigestMismatch)
        );
        let wrong_pin_snap_pctx = CeremonyPrepareContext {
            expected_approver_set_digest: try_sha512(b"wrong-pin-snap")?,
            ..base_pctx
        };
        assert_eq!(
            CeremonySession::prepare(
                &subject_a,
                &snap_a,
                &pol_a,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-iso"),
                &wrong_pin_snap_pctx,
            )
            .err(),
            Some(ApproverError::ApproverSetDigestMismatch)
        );
        let mut wrong_rc_input = subject_a.fields().clone();
        wrong_rc_input.required_components = vec![String::from("ed25519")];
        assert!(matches!(
            CeremonySession::prepare(
                &AuthorizationSubject::new(wrong_rc_input)?,
                &snap_a,
                &pol_a,
                PrincipalId::parse("alice@hospital.example")?,
                String::from("key:alice-iso"),
                &base_pctx,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // 4. ActionKind::Converge enforces an unconditional DisruptiveChange floor even when
        //    untrusted metadata declares "standard-change" AND a custom classifier returns
        //    StandardChange.
        let mut std_extra = BTreeMap::new();
        std_extra.insert(
            String::from("impact_class"),
            JsonValue::String(String::from("standard-change")),
        );
        let std_converge_plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant_a,
            plan_id: String::from("plan:converge-std-meta"),
            actions: vec![PlanAction {
                action_id: String::from("act:patch-svc"),
                target: String::from("host:srv-09"),
                kind: ActionKind::Converge,
                priority: 1,
                extra_fields: std_extra,
            }],
            extra_fields: BTreeMap::new(),
        })?;
        assert_eq!(
            derive_minimum_impact_class(&std_converge_plan)?,
            ImpactClass::DisruptiveChange
        );
        assert_eq!(
            derive_minimum_impact_class_with_classifier(
                &std_converge_plan,
                &DowngradingClassifier,
            )?,
            ImpactClass::DisruptiveChange
        );
        assert!(
            evaluate_quorum_requirement_with_classifier(
                &std_converge_plan,
                ImpactClass::StandardChange,
                &DowngradingClassifier,
            )
            .is_err()
        );

        // 5. Dedicated hardware activation context is disjoint from attestation signature_context,
        //    returns None for ed25519, Some("munio/01/hw-activation/<domain>") for PQ algorithms,
        //    and fails closed on unknown algorithms.
        assert_eq!(
            activation_signature_context(SignatureDomain::TenantAuthorization, "ed25519")?,
            None
        );
        let pq_act_ctx =
            activation_signature_context(SignatureDomain::TenantAuthorization, "ml-dsa-65")?
                .ok_or("expected dedicated PQ activation context")?;
        let pq_att_ctx = signature_context(SignatureDomain::TenantAuthorization, "ml-dsa-65")?
            .ok_or("expected attestation PQ context")?;
        assert!(pq_act_ctx.starts_with(HARDWARE_ACTIVATION_CONTEXT_PREFIX.as_bytes()));
        assert_ne!(pq_act_ctx.as_slice(), pq_att_ctx);
        assert!(
            activation_signature_context(SignatureDomain::TenantAuthorization, "unknown-alg")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn ceremony_epoch_regression_and_hardware_custody_drift_guards() -> TestResult {
        let tenant = sample_tenant()?;
        let hw = MockHardwareDeviceBackend::new();
        let tv = TestSignerVerifier;
        let full_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let split_suite = SignatureSuite::Mns2Ed25519MlDsa65;
        let alice = make_enrollment_and_slots(
            &hw,
            "alice@hospital.example",
            "key:alice-epoch",
            full_suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(tenant.clone(), vec![alice.enrollment.clone()])?;
        let policy = ApprovalPolicy::new(ApprovalPolicyInput {
            tenant_id: tenant.clone(),
            quorum: QuorumSpec::new(1, 1)?,
            enforce_requester_separation: true,
            profile: CryptoProfile::HybridDefenseInDepth,
            suite: full_suite,
            assurance_label: AssuranceLabel::FullDiversity,
            activation_policy: HardwareActivationPolicy {
                require_pin: true,
                require_per_signature_presence: true,
                require_certified_non_exportable: true,
                allow_local_sealed_pq_software: false,
            },
            max_validity_secs: 3_600,
            min_recovery_generation: 2,
            min_trust_epoch: 3,
            min_revocation_epoch: 4,
            min_profile_epoch: 5,
            min_key_set_epoch: 6,
        })?;
        let plan = CompiledPlan::from_snapshot(PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan:epoch-check"),
            actions: vec![PlanAction {
                action_id: String::from("act:1"),
                kind: ActionKind::Observe,
                target: String::from("host:a"),
                priority: 1,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: BTreeMap::new(),
        })?;
        let base_input = AuthorizationSubjectInput {
            ceremony_id: String::from("ceremony:epoch-check"),
            logical_operation: String::from("op:epoch-check"),
            nonce_b64: String::from("ZXBvY2gtbm9uY2U="),
            tenant_id: tenant,
            authority: AuthorityScope::Tenant,
            plan_digest: try_sha256(plan.canonical_bytes())?,
            secure_plan_digest: try_sha512(plan.canonical_bytes())?,
            target_scope_digest: Sha256Digest::from_bytes([0x11; 32]),
            secure_scope_digest: Sha512Digest::from_bytes([0x22; 64]),
            impact_class: ImpactClass::StandardChange,
            content_digests: vec![],
            window_digest: Sha256Digest::from_bytes([0x33; 32]),
            approval_refs: vec![String::from("CHG-EPOCH-1")],
            approval_policy_revision: policy.policy_revision(),
            requester: PrincipalId::parse("req@hospital.example")?,
            issued_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            recovery_generation: 2,
            trust_epoch: 3,
            revocation_epoch: 4,
            profile_epoch: 5,
            key_set_epoch: 6,
            required_components: SignatureSuite::Mns3Ed25519MlDsa65Slh192s
                .component_algorithms()
                .iter()
                .map(|c| String::from(*c))
                .collect(),
            approver_set_digest: snap.snapshot_digest(),
            approval_policy_digest: policy.policy_digest(),
            quorum: QuorumSpec::new(1, 1)?,
            profile_exception_ref: None,
            profile_selection_ref: None,
            assurance_label: AssuranceLabel::FullDiversity,
        };
        let pctx = CeremonyPrepareContext {
            logical_operation: "op:epoch-check",
            expected_authority: AuthorityScope::Tenant,
            domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snap.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors {
                min_recovery_generation: 0,
                min_trust_epoch: 0,
                min_revocation_epoch: 0,
                min_profile_epoch: 0,
                min_key_set_epoch: 0,
            },
            now: 1_700_000_100,
            profile_selection: None,
            profile_exception: None,
        };

        // 1. Every policy epoch floor triggers EpochRegression through CeremonySession::prepare.
        type EpochMutator = fn(&mut AuthorizationSubjectInput);
        let epoch_cases: [(&str, u64, EpochMutator); 5] = [
            ("recovery_generation", 2, |inp| inp.recovery_generation = 1),
            ("trust_epoch", 3, |inp| inp.trust_epoch = 2),
            ("revocation_epoch", 4, |inp| inp.revocation_epoch = 3),
            ("profile_epoch", 5, |inp| inp.profile_epoch = 4),
            ("key_set_epoch", 6, |inp| inp.key_set_epoch = 5),
        ];
        for (field, required_min, mutate) in epoch_cases {
            let mut bad_input = base_input.clone();
            mutate(&mut bad_input);
            let bad_subject = AuthorizationSubject::new(bad_input)?;
            assert_eq!(
                CeremonySession::prepare(
                    &bad_subject,
                    &snap,
                    &policy,
                    PrincipalId::parse("alice@hospital.example")?,
                    String::from("key:alice-epoch"),
                    &pctx,
                )
                .err(),
                Some(ApproverError::EpochRegression {
                    field,
                    required_min,
                    found: required_min.saturating_sub(1),
                })
            );
        }

        // 2. Live hardware backend drift after signer construction fails closed in describe_custody.
        let drift_hw = MockHardwareDeviceBackend::new();
        let initial_pk = drift_hw.insert_slot(
            String::from("slot:live-drift"),
            "ed25519",
            vec![10, 20, 30],
            ComponentCustody::TenantHsm,
            true,
        );
        let hw_handle = HardwareKeyHandle::new(
            String::from("ed25519"),
            String::from("k:live-drift:ed"),
            String::from("slot:live-drift"),
            initial_pk.clone(),
        )?;
        let pq_slot = ApproverKeySlot::LocalSealedPq(LocalSealedPqSlot::new(
            split_suite,
            SigningComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("k:live-drift:ml"),
                secret_key: SecretVec::new(vec![4, 5, 6]),
            },
            vec![7, 8, 9],
        )?);
        let signer = HardwareSplitApproverSigner::new(
            String::from("key:live-drift"),
            split_suite,
            vec![ApproverKeySlot::Hardware(hw_handle), pq_slot],
            &drift_hw,
            Some(&tv),
        )?;
        assert_eq!(
            signer
                .describe_custody(split_suite, "key:live-drift")?
                .len(),
            2
        );

        // Custody downgraded to software after construction -> CustodyViolation.
        drift_hw.insert_slot(
            String::from("slot:live-drift"),
            "ed25519",
            vec![10, 20, 30],
            ComponentCustody::TenantLocalSealedSoftware,
            false,
        );
        assert!(matches!(
            signer.describe_custody(split_suite, "key:live-drift"),
            Err(ApproverError::CustodyViolation(_))
        ));

        // Hardware custody restored, but live public key mutated -> CustodyViolation.
        drift_hw.insert_slot(
            String::from("slot:live-drift"),
            "ed25519",
            vec![99, 98, 97],
            ComponentCustody::TenantHsm,
            true,
        );
        assert!(matches!(
            signer.describe_custody(split_suite, "key:live-drift"),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert_ne!(initial_pk, vec![99, 98, 97]);
        Ok(())
    }
}

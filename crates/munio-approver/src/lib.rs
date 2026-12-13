//! Independent tenant-controlled hardware quorum approval ceremony and split-custody signing for
//! Munio.
//!
//! This `#![no_std]` (`alloc`) crate is linked exclusively into the separately installed tenant
//! approver artifact (`munio-approve`, enforced by `[gates.approver_boundary]` in `ci/gates.toml`)
//! and never into management-plane binaries. Pure signing-free verification types and executor
//! quorum verification live in [`munio_approver_verify`] and are re-exported here via
//! [`enrollment`], [`error`], [`plan`], [`subject`], and [`verifier`].
//!
//! This crate adds the hardware-custody ceremony and signing layer in [`ceremony`]:
//! - opaque [`ceremony::HardwareKeyHandle`] handles executed behind
//!   [`ceremony::HardwareDeviceBackend`] (raw hardware private key bytes never cross into the
//!   approver process),
//! - tenant-local [`ceremony::LocalSealedPqSlot`] slots strictly limited to non-classical
//!   post-quantum components when permitted by policy,
//! - internally generated CSPRNG challenge nonces ([`ceremony::ChallengeNonceGenerator`]),
//!   timestamp-bound [`ceremony::HardwareActivationChallenge`] /
//!   [`ceremony::DeviceActivationAssertion`] preimages, durable replay tracking
//!   ([`ceremony::ActivationNonceStore`]), and non-cloneable single-use
//!   [`ceremony::ActivatedCeremonyPermit`] permits,
//! - stateful [`ceremony::CeremonySession`] (`Prepared -> Reviewed -> Activated -> Signed`) and
//!   [`ceremony::HardwareSplitApproverSigner`] composite co-signature emission.
//!
//! # Hardware Trust Boundary
//!
//! Hardware-backed custody, non-exportability, PIN verification, and per-signature physical
//! presence are enforced at enrollment and inside the local [`ceremony::HardwareDeviceBackend`]
//! implementation (`munio-approve` talking to a hardware token, smartcard, FIDO2/PIV module, or
//! tenant HSM). Executor-side [`verifier::verify_quorum`] operates strictly on the
//! governance-authenticated, device-attested [`enrollment::ApproverSetSnapshot`],
//! [`enrollment::ApprovalPolicy`], and [`verifier::SignedApproval`] records pairing each
//! composite `CoSignatureEnvelope` with its device-signed [`activation::DeviceActivationAssertion`].
//!
//! # Example
//!
//! ```
//! use munio_approver::ceremony::ActivationNonceGuard;
//! use munio_approver::subject::{ImpactClass, QuorumSpec};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let quorum = QuorumSpec::new(2, 3)?;
//! assert_eq!(quorum.required(), 2);
//! assert_eq!(quorum.eligible(), 3);
//! assert!(ImpactClass::Destructive.requires_tenant_quorum());
//! assert!(!ImpactClass::Observe.requires_tenant_quorum());
//!
//! let mut guard = ActivationNonceGuard::new();
//! let nonce = [0x42u8; 32];
//! assert!(!guard.is_consumed(&nonce));
//! guard.record_fresh(nonce)?;
//! assert!(guard.is_consumed(&nonce));
//! # Ok(())
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod ceremony;
pub use munio_approver_verify::{activation, enrollment, error, plan, subject, verifier};

#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::format;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    use munio_contracts::ids::{PrincipalId, TenantId};
    use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT};
    use munio_contracts::plan::{
        ActionKind, CompiledPlan, PLAN_SCHEMA_VERSION, PlanAction, PlanSnapshot,
    };
    use munio_crypto::digest::{try_sha256, try_sha512, try_sha512_parts};
    use munio_crypto::registry::{AssuranceLabel, CryptoProfile, SignatureDomain, SignatureSuite};
    use munio_crypto::roles::SignatureVerifier;
    use munio_crypto::verify::{
        CoSignatureEnvelope, ComponentSignature, GovernanceTrustRoot, GovernanceTrustRootEntry,
        GovernanceTrustRootRegister, TrustedComponentKey, encode_signature_preimage,
        signature_context,
    };
    use munio_custody::secret::SecretVec;
    use munio_custody::sign::{CustodySignError, SignatureSigner, SigningComponentKey};

    use crate::ceremony::{
        ActionImpactClassifier, ActivatedCeremonyPermit, ActivationNonceGuard,
        ActivationNonceStore, ApproverKeySlot, CeremonyPrepareContext, CeremonySession,
        CeremonyState, ChallengeNonceGenerator, ConservativeImpactClassifier,
        DeviceActivationAssertion, HARDWARE_ACTIVATION_CONTEXT_PREFIX, HardwareActivationChallenge,
        HardwareApproverSigner, HardwareDeviceBackend, HardwareKeyAttestation, HardwareKeyHandle,
        HardwareSplitApproverSigner, LocalSealedPqSlot, activation_signature_context,
        compute_target_scope_digests, compute_window_digest, encode_activation_assertion_preimage,
        extract_plan_content_digests,
    };
    use crate::enrollment::{
        ApprovalPolicy, ApprovalPolicyInput, ApproverEnrollment, ApproverSetSnapshot,
        ComponentCustody, ComponentCustodyRecord, DeviceAttestationVerifier, EnrolledComponentKey,
        HardwareActivationPolicy, HardwareDeviceAttestationEvidence, HardwarePinPolicy,
        HardwarePresencePolicy, SignedApproverEnrollment, VerifiedApproverEnrollment,
        encode_approver_set_auth_subject, encode_enrollment_auth_subject,
    };
    use crate::error::ApproverError;
    use crate::subject::{
        ApproverAttestation, AttestationSubjectType, AuthorityScope, AuthorizationSubject,
        AuthorizationSubjectInput, ExecutionWindow, ImpactClass, QuorumSpec,
    };
    use crate::verifier::{ReplayGuard, TrustedEpochFloors, VerificationContext, verify_quorum};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct TestCrypto;

    impl TestCrypto {
        fn derive_pk(algorithm: &str, secret: &[u8]) -> Vec<u8> {
            try_sha512_parts(&[b"approver-pk", algorithm.as_bytes(), secret])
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

    impl SignatureVerifier for TestCrypto {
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

    struct TestPqSoftwareSigner {
        fail_integrity: bool,
        return_empty: bool,
    }

    impl TestPqSoftwareSigner {
        fn ok() -> Self {
            Self {
                fail_integrity: false,
                return_empty: false,
            }
        }
    }

    impl SignatureSigner for TestPqSoftwareSigner {
        fn sign_component(
            &self,
            algorithm: &str,
            secret_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, CustodySignError> {
            if self.fail_integrity {
                return Err(CustodySignError::Integrity);
            }
            if self.return_empty {
                return Ok(Vec::new());
            }
            let pk = TestCrypto::derive_pk(algorithm, secret_key);
            Ok(TestCrypto::compute_sig(algorithm, &pk, message, context))
        }
    }

    #[derive(Clone)]
    struct StoredHwSlot {
        algorithm: String,
        public_key: Vec<u8>,
        custody: ComponentCustody,
        certified_non_exportable: bool,
        enforced_pin_policy: HardwarePinPolicy,
        enforced_presence_policy: HardwarePresencePolicy,
    }

    struct MockHardwareDevice {
        slots: RefCell<BTreeMap<String, StoredHwSlot>>,
        pin_verified: RefCell<bool>,
        per_signature_presence: RefCell<bool>,
        tamper_issued_at: RefCell<Option<u64>>,
        tamper_device_sig: RefCell<bool>,
        empty_device_sig: RefCell<bool>,
        empty_component_sig: RefCell<bool>,
        fail_sign_with_revoked: RefCell<bool>,
        fail_activate_with_revoked: RefCell<bool>,
        sign_calls: RefCell<usize>,
    }

    impl MockHardwareDevice {
        fn new() -> Self {
            Self {
                slots: RefCell::new(BTreeMap::new()),
                pin_verified: RefCell::new(true),
                per_signature_presence: RefCell::new(true),
                tamper_issued_at: RefCell::new(None),
                tamper_device_sig: RefCell::new(false),
                empty_device_sig: RefCell::new(false),
                empty_component_sig: RefCell::new(false),
                fail_sign_with_revoked: RefCell::new(false),
                fail_activate_with_revoked: RefCell::new(false),
                sign_calls: RefCell::new(0),
            }
        }

        fn insert_slot(
            &self,
            slot_id: &str,
            algorithm: &str,
            secret: Vec<u8>,
            custody: ComponentCustody,
            certified_non_exportable: bool,
        ) -> Vec<u8> {
            let public_key = TestCrypto::derive_pk(algorithm, &secret);
            let enforced_pin_policy = if custody.is_hardware_backed() {
                HardwarePinPolicy::Always
            } else {
                HardwarePinPolicy::NotApplicable
            };
            let enforced_presence_policy = if custody.is_hardware_backed() {
                HardwarePresencePolicy::AlwaysPerSignature
            } else {
                HardwarePresencePolicy::NotApplicable
            };
            self.slots.borrow_mut().insert(
                String::from(slot_id),
                StoredHwSlot {
                    algorithm: String::from(algorithm),
                    public_key: public_key.clone(),
                    custody,
                    certified_non_exportable,
                    enforced_pin_policy,
                    enforced_presence_policy,
                },
            );
            public_key
        }
    }

    impl HardwareDeviceBackend for MockHardwareDevice {
        fn inspect_key(
            &self,
            handle: &HardwareKeyHandle,
        ) -> Result<HardwareKeyAttestation, ApproverError> {
            let slots = self.slots.borrow();
            let Some(slot) = slots.get(handle.device_slot_id()) else {
                return Err(ApproverError::HardwareProfileUnavailable(
                    "mock hardware slot missing",
                ));
            };
            Ok(HardwareKeyAttestation {
                custody: slot.custody,
                certified_non_exportable: slot.certified_non_exportable,
                enforced_pin_policy: slot.enforced_pin_policy,
                enforced_presence_policy: slot.enforced_presence_policy,
                public_key: slot.public_key.clone(),
            })
        }

        fn activate_and_sign_challenge(
            &self,
            handle: &HardwareKeyHandle,
            challenge: &HardwareActivationChallenge,
            component_custodies: Vec<ComponentCustodyRecord>,
        ) -> Result<DeviceActivationAssertion, ApproverError> {
            if *self.fail_activate_with_revoked.borrow() {
                return Err(ApproverError::KeyRevoked);
            }
            let slots = self.slots.borrow();
            let Some(slot) = slots.get(handle.device_slot_id()) else {
                return Err(ApproverError::HardwareProfileUnavailable(
                    "mock hardware slot missing",
                ));
            };
            let issued_at = self
                .tamper_issued_at
                .borrow()
                .unwrap_or(challenge.issued_at_unix_secs());
            let mut assertion = DeviceActivationAssertion {
                subject_digest: challenge.subject_digest(),
                challenge_nonce: challenge.challenge_nonce(),
                issued_at_unix_secs: issued_at,
                principal_id: challenge.principal_id().clone(),
                key_id: String::from(challenge.key_id()),
                domain: challenge.domain(),
                suite: challenge.suite(),
                pin_verified: *self.pin_verified.borrow(),
                per_signature_presence_verified: *self.per_signature_presence.borrow(),
                hardware_component_algorithm: slot.algorithm.clone(),
                hardware_component_key_id: String::from(handle.key_id()),
                component_custodies,
                device_signature: Vec::new(),
            };
            let preimage = encode_activation_assertion_preimage(&assertion)?;
            let context = activation_signature_context(assertion.domain, &slot.algorithm)?;
            let mut sig = TestCrypto::compute_sig(
                &slot.algorithm,
                &slot.public_key,
                &preimage,
                context.as_deref(),
            );
            if *self.tamper_device_sig.borrow()
                && let Some(first) = sig.first_mut()
            {
                *first ^= 0xff;
            }
            if *self.empty_device_sig.borrow() {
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
            _permit: &ActivatedCeremonyPermit,
        ) -> Result<Vec<u8>, ApproverError> {
            *self.sign_calls.borrow_mut() += 1;
            if *self.fail_sign_with_revoked.borrow() {
                return Err(ApproverError::KeyRevoked);
            }
            if *self.empty_component_sig.borrow() {
                return Ok(Vec::new());
            }
            let slots = self.slots.borrow();
            let Some(slot) = slots.get(handle.device_slot_id()) else {
                return Err(ApproverError::HardwareProfileUnavailable(
                    "mock hardware slot missing",
                ));
            };
            Ok(TestCrypto::compute_sig(
                &slot.algorithm,
                &slot.public_key,
                preimage,
                context,
            ))
        }
    }

    struct CounterNonceGen {
        counter: u8,
        fixed_override: Option<[u8; 32]>,
        fail: bool,
    }

    impl CounterNonceGen {
        fn new(seed: u8) -> Self {
            Self {
                counter: seed,
                fixed_override: None,
                fail: false,
            }
        }
    }

    impl ChallengeNonceGenerator for CounterNonceGen {
        fn next_challenge_nonce(&mut self) -> Result<[u8; 32], ApproverError> {
            if self.fail {
                return Err(ApproverError::ActivationRequired("csprng unavailable"));
            }
            if let Some(fixed) = self.fixed_override {
                return Ok(fixed);
            }
            self.counter = self.counter.wrapping_add(1);
            if self.counter == 0 {
                self.counter = 1;
            }
            Ok([self.counter; 32])
        }
    }

    struct FaultyNonceStore {
        consumed: BTreeSet<[u8; 32]>,
        fail_is_consumed: bool,
        fail_record_fresh: bool,
    }

    impl FaultyNonceStore {
        fn new() -> Self {
            Self {
                consumed: BTreeSet::new(),
                fail_is_consumed: false,
                fail_record_fresh: false,
            }
        }
    }

    impl ActivationNonceStore for FaultyNonceStore {
        fn is_consumed(&self, nonce: &[u8; 32]) -> Result<bool, ApproverError> {
            if self.fail_is_consumed {
                return Err(ApproverError::ActivationRequired(
                    "durable nonce store read error",
                ));
            }
            Ok(self.consumed.contains(nonce))
        }

        fn record_fresh(&mut self, nonce: [u8; 32]) -> Result<(), ApproverError> {
            if self.fail_record_fresh {
                return Err(ApproverError::ActivationRequired(
                    "durable nonce store write error",
                ));
            }
            if nonce == [0u8; 32] || !self.consumed.insert(nonce) {
                return Err(ApproverError::ActivationRequired(
                    "durable nonce store duplicate or zero nonce",
                ));
            }
            Ok(())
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
                certificate_chain_der: vec![
                    b"LEAF-DEVICE-CERT-DER".to_vec(),
                    self.expected_root_der.clone(),
                ],
                attestation_statement: Self::make_statement(tenant_id, principal_id, component)?,
                attested_pin_policy: component.enforced_pin_policy,
                attested_presence_policy: component.enforced_presence_policy,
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
            let pk = TestCrypto::derive_pk(alg, &sk);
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

    struct MemberFixture {
        verified: VerifiedApproverEnrollment,
        key_id: String,
        suite: SignatureSuite,
        device: MockHardwareDevice,
        slots: Vec<ApproverKeySlot>,
    }

    impl MemberFixture {
        fn make_signer<'a>(
            &'a self,
            pq_signer: Option<&'a dyn SignatureSigner>,
        ) -> Result<HardwareSplitApproverSigner<'a>, ApproverError> {
            let mut cloned_slots = Vec::new();
            for (idx, comp) in self.verified.enrollment().components().iter().enumerate() {
                if comp.custody.is_hardware_backed() {
                    let slot_id = format!("slot:{}:{idx}", self.key_id);
                    let handle = HardwareKeyHandle::new(
                        comp.algorithm.clone(),
                        comp.key_id.clone(),
                        slot_id,
                        comp.public_key.clone(),
                    )?;
                    cloned_slots.push(ApproverKeySlot::Hardware(handle));
                } else {
                    let sk = format!(
                        "sk:{}:{}:{}",
                        self.verified.enrollment().principal_id().as_str(),
                        self.key_id,
                        comp.algorithm
                    )
                    .into_bytes();
                    let pq = LocalSealedPqSlot::new(
                        self.suite,
                        SigningComponentKey {
                            algorithm: comp.algorithm.clone(),
                            key_id: comp.key_id.clone(),
                            secret_key: SecretVec::new(sk),
                        },
                        comp.public_key.clone(),
                    )?;
                    cloned_slots.push(ApproverKeySlot::LocalSealedPq(pq));
                }
            }
            HardwareSplitApproverSigner::new(
                self.key_id.clone(),
                self.suite,
                cloned_slots,
                &self.device,
                pq_signer,
            )
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture binds enrollment, hardware slots, device attestation, and governance signature"
    )]
    fn make_member(
        tenant_id: &TenantId,
        principal: &str,
        key_id: &str,
        suite: SignatureSuite,
        pq_custody: ComponentCustody,
        revoked: bool,
        gov: &GovFixture,
        device_verifier: &TestDeviceAttestationVerifier,
    ) -> Result<MemberFixture, Box<dyn std::error::Error>> {
        let principal_id = PrincipalId::parse(principal)?;
        let device = MockHardwareDevice::new();
        let mut components = Vec::new();
        let mut slots = Vec::new();
        let mut device_attestations = Vec::new();

        for (idx, alg) in suite.component_algorithms().iter().enumerate() {
            let comp_kid = format!("{key_id}:{alg}:{idx}");
            let sk = format!("sk:{principal}:{key_id}:{alg}").into_bytes();
            let custody = if suite.is_classical_component(alg) {
                ComponentCustody::HardwareToken
            } else {
                pq_custody
            };
            let certified = custody.is_hardware_backed();
            let pk = if custody.is_hardware_backed() {
                let slot_id = format!("slot:{key_id}:{idx}");
                let pk = device.insert_slot(&slot_id, alg, sk, custody, certified);
                let handle = HardwareKeyHandle::new(
                    String::from(*alg),
                    comp_kid.clone(),
                    slot_id,
                    pk.clone(),
                )?;
                slots.push(ApproverKeySlot::Hardware(handle));
                pk
            } else {
                let pk = TestCrypto::derive_pk(alg, &sk);
                let pq_slot = LocalSealedPqSlot::new(
                    suite,
                    SigningComponentKey {
                        algorithm: String::from(*alg),
                        key_id: comp_kid.clone(),
                        secret_key: SecretVec::new(sk),
                    },
                    pk.clone(),
                )?;
                slots.push(ApproverKeySlot::LocalSealedPq(pq_slot));
                pk
            };
            let enforced_pin_policy = if custody.is_hardware_backed() {
                HardwarePinPolicy::Always
            } else {
                HardwarePinPolicy::NotApplicable
            };
            let enforced_presence_policy = if custody.is_hardware_backed() {
                HardwarePresencePolicy::AlwaysPerSignature
            } else {
                HardwarePresencePolicy::NotApplicable
            };
            let comp = EnrolledComponentKey {
                algorithm: String::from(*alg),
                key_id: comp_kid,
                public_key: pk,
                custody,
                certified_non_exportable: certified,
                enforced_pin_policy,
                enforced_presence_policy,
            };
            if custody.is_hardware_backed() {
                device_attestations.push(device_verifier.make_evidence(
                    tenant_id,
                    &principal_id,
                    &comp,
                )?);
            }
            components.push(comp);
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
        let governance_envelope = TestCrypto::sign_envelope(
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
            &TestCrypto,
        )?;
        Ok(MemberFixture {
            verified,
            key_id: String::from(key_id),
            suite,
            device,
            slots,
        })
    }

    fn build_signed_snapshot(
        tenant_id: &TenantId,
        verified_enrollments: Vec<VerifiedApproverEnrollment>,
        gov: &GovFixture,
    ) -> Result<ApproverSetSnapshot, Box<dyn std::error::Error>> {
        let raw: Vec<ApproverEnrollment> = verified_enrollments
            .iter()
            .map(|v| v.enrollment().clone())
            .collect();
        let (_canonical, digest) = ApproverSetSnapshot::canonical_snapshot_bytes(tenant_id, raw)?;
        let auth_subject =
            encode_approver_set_auth_subject(tenant_id, gov.trust_root.root_epoch(), digest)?;
        let env = TestCrypto::sign_envelope(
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
            &TestCrypto,
        )?)
    }

    fn sample_tenant() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?)
    }

    fn sample_plan(
        tenant_id: &TenantId,
        window: Option<ExecutionWindow>,
    ) -> Result<CompiledPlan, Box<dyn std::error::Error>> {
        let pkg_digest = try_sha256(b"content:ceremony-pkg-1")?;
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
            plan_id: String::from("plan:ceremony-ring-0"),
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

    fn build_policy(
        tenant_id: &TenantId,
        m: usize,
        n: usize,
        suite: SignatureSuite,
        allow_local_sealed_pq_software: bool,
    ) -> Result<ApprovalPolicy, Box<dyn std::error::Error>> {
        Ok(ApprovalPolicy::new(ApprovalPolicyInput {
            tenant_id: tenant_id.clone(),
            quorum: QuorumSpec::new(m, n)?,
            enforce_requester_separation: true,
            profile: CryptoProfile::HybridDefenseInDepth,
            suite,
            assurance_label: AssuranceLabel::FullDiversity,
            activation_policy: HardwareActivationPolicy {
                require_pin: true,
                require_per_signature_presence: true,
                require_certified_non_exportable: true,
                allow_local_sealed_pq_software,
                max_activation_age_secs: 60,
            },
            max_validity_secs: 3_600,
            min_recovery_generation: 2,
            min_trust_epoch: 3,
            min_revocation_epoch: 4,
            min_profile_epoch: 0,
            min_key_set_epoch: 6,
        })?)
    }

    fn build_subject(
        tenant_id: &TenantId,
        plan: &CompiledPlan,
        snapshot: &ApproverSetSnapshot,
        policy: &ApprovalPolicy,
        requester: &str,
        domain: SignatureDomain,
    ) -> Result<AuthorizationSubject, Box<dyn std::error::Error>> {
        let plan_digest = try_sha256(plan.canonical_bytes())?;
        let secure_plan_digest = try_sha512(plan.canonical_bytes())?;
        let (target_scope_digest, secure_scope_digest) = compute_target_scope_digests(plan)?;
        let content_digests = extract_plan_content_digests(plan)?;
        let window_digest = compute_window_digest(plan)?;
        let p = policy.fields();
        Ok(AuthorizationSubject::new(AuthorizationSubjectInput {
            ceremony_id: String::from("ceremony:2026-042"),
            logical_operation: String::from("op:deploy-ring-0"),
            nonce_b64: String::from("YWJjZGVmZ2hpamtsbW5vcA"),
            tenant_id: tenant_id.clone(),
            authority: AuthorityScope::Tenant,
            signature_domain: domain,
            plan_digest,
            secure_plan_digest,
            target_scope_digest,
            secure_scope_digest,
            impact_class: ImpactClass::Destructive,
            content_digests,
            window_digest,
            approval_refs: vec![String::from("CHG-20099")],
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
            profile_exception_ref: None,
            profile_selection_ref: None,
            assurance_label: p.assurance_label,
        })?)
    }

    fn make_prepare_ctx<'a>(
        snapshot: &ApproverSetSnapshot,
        policy: &ApprovalPolicy,
        now: u64,
        expected_trust_root: Option<&'a munio_crypto::registry::GovernanceTrustRootBinding>,
    ) -> CeremonyPrepareContext<'a> {
        CeremonyPrepareContext {
            logical_operation: "op:deploy-ring-0",
            expected_authority: AuthorityScope::Tenant,
            domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snapshot.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors {
                min_recovery_generation: 2,
                min_trust_epoch: 3,
                min_revocation_epoch: 4,
                min_profile_epoch: 0,
                min_key_set_epoch: 6,
            },
            now,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root,
        }
    }

    #[test]
    fn key_handles_slots_challenges_nonce_guard_and_activation_context() -> TestResult {
        // HardwareKeyHandle validation & getters
        assert!(matches!(
            HardwareKeyHandle::new(
                String::from("bad alg"),
                String::from("k1"),
                String::from("s1"),
                vec![1]
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            HardwareKeyHandle::new(
                String::from("ed25519"),
                String::from("bad key"),
                String::from("s1"),
                vec![1]
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            HardwareKeyHandle::new(
                String::from("ed25519"),
                String::from("k1"),
                String::from("bad slot"),
                vec![1]
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            HardwareKeyHandle::new(
                String::from("ed25519"),
                String::from("k1"),
                String::from("s1"),
                Vec::new()
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        let handle = HardwareKeyHandle::new(
            String::from("ed25519"),
            String::from("k1"),
            String::from("slot-1"),
            vec![0xaa, 0xbb],
        )?;
        assert_eq!(handle.algorithm(), "ed25519");
        assert_eq!(handle.key_id(), "k1");
        assert_eq!(handle.device_slot_id(), "slot-1");
        assert_eq!(handle.public_key(), &[0xaa, 0xbb]);

        // LocalSealedPqSlot validation & getters
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        assert!(matches!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ml-dsa-87"),
                    key_id: String::from("pq1"),
                    secret_key: SecretVec::new(vec![1]),
                },
                vec![2],
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert!(matches!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ed25519"),
                    key_id: String::from("cl1"),
                    secret_key: SecretVec::new(vec![1]),
                },
                vec![2],
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert!(matches!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("bad id"),
                    secret_key: SecretVec::new(vec![1]),
                },
                vec![2],
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("pq1"),
                    secret_key: SecretVec::new(Vec::new()),
                },
                vec![2],
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        assert!(matches!(
            LocalSealedPqSlot::new(
                suite,
                SigningComponentKey {
                    algorithm: String::from("ml-dsa-65"),
                    key_id: String::from("pq1"),
                    secret_key: SecretVec::new(vec![1]),
                },
                Vec::new(),
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));
        let pq_slot = LocalSealedPqSlot::new(
            suite,
            SigningComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("pq1"),
                secret_key: SecretVec::new(vec![1, 2]),
            },
            vec![3, 4],
        )?;
        assert_eq!(pq_slot.algorithm(), "ml-dsa-65");
        assert_eq!(pq_slot.key_id(), "pq1");
        assert_eq!(pq_slot.public_key(), &[3, 4]);

        // ApproverKeySlot getters for both variants
        let slot_hw = ApproverKeySlot::Hardware(handle);
        assert_eq!(slot_hw.algorithm(), "ed25519");
        assert_eq!(slot_hw.key_id(), "k1");
        assert_eq!(slot_hw.public_key(), &[0xaa, 0xbb]);
        let slot_pq = ApproverKeySlot::LocalSealedPq(pq_slot);
        assert_eq!(slot_pq.algorithm(), "ml-dsa-65");
        assert_eq!(slot_pq.key_id(), "pq1");
        assert_eq!(slot_pq.public_key(), &[3, 4]);

        // HardwareActivationChallenge validation & getters
        let digest = try_sha512(b"subject")?;
        let principal = PrincipalId::parse("user:alice@tenant.example")?;
        let max_safe = u64::try_from(MCJ1_MAX_SAFE_INT)?;
        assert!(matches!(
            HardwareActivationChallenge::new(
                digest,
                [0u8; 32],
                1_700_000_000,
                principal.clone(),
                String::from("key-1"),
                SignatureDomain::TenantAuthorization,
                suite,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert!(matches!(
            HardwareActivationChallenge::new(
                digest,
                [1u8; 32],
                0,
                principal.clone(),
                String::from("key-1"),
                SignatureDomain::TenantAuthorization,
                suite,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert!(matches!(
            HardwareActivationChallenge::new(
                digest,
                [1u8; 32],
                max_safe + 1,
                principal.clone(),
                String::from("key-1"),
                SignatureDomain::TenantAuthorization,
                suite,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert!(matches!(
            HardwareActivationChallenge::new(
                digest,
                [1u8; 32],
                1_700_000_000,
                principal.clone(),
                String::from("bad key"),
                SignatureDomain::TenantAuthorization,
                suite,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        let boundary_challenge = HardwareActivationChallenge::new(
            digest,
            [9u8; 32],
            max_safe,
            principal.clone(),
            String::from("key-1"),
            SignatureDomain::TenantAuthorization,
            suite,
        )?;
        assert_eq!(boundary_challenge.subject_digest(), digest);
        assert_eq!(boundary_challenge.challenge_nonce(), [9u8; 32]);
        assert_eq!(boundary_challenge.issued_at_unix_secs(), max_safe);
        assert_eq!(boundary_challenge.principal_id(), &principal);
        assert_eq!(boundary_challenge.key_id(), "key-1");
        assert_eq!(
            boundary_challenge.domain(),
            SignatureDomain::TenantAuthorization
        );
        assert_eq!(boundary_challenge.suite(), suite);

        // ActivationNonceGuard & ActivationNonceStore trait impl
        let mut guard = ActivationNonceGuard::new();
        assert!(matches!(
            guard.record_fresh([0u8; 32]),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert!(!guard.is_consumed(&[7u8; 32]));
        guard.record_fresh([7u8; 32])?;
        assert!(guard.is_consumed(&[7u8; 32]));
        assert!(matches!(
            guard.record_fresh([7u8; 32]),
            Err(ApproverError::ActivationRequired(_))
        ));
        let trait_store: &mut dyn ActivationNonceStore = &mut guard;
        assert!(trait_store.is_consumed(&[7u8; 32])?);
        assert!(!trait_store.is_consumed(&[8u8; 32])?);
        trait_store.record_fresh([8u8; 32])?;
        assert!(trait_store.is_consumed(&[8u8; 32])?);

        // activation_signature_context disjointness & error handling
        assert_eq!(
            activation_signature_context(SignatureDomain::TenantAuthorization, "ed25519")?,
            None
        );
        let pq_ctx =
            activation_signature_context(SignatureDomain::TenantAuthorization, "ml-dsa-65")?;
        let expected_ctx = format!(
            "{HARDWARE_ACTIVATION_CONTEXT_PREFIX}{}",
            SignatureDomain::TenantAuthorization.as_str()
        )
        .into_bytes();
        assert_eq!(pq_ctx, Some(expected_ctx.clone()));
        assert_ne!(
            pq_ctx.as_deref(),
            signature_context(SignatureDomain::TenantAuthorization, "ml-dsa-65")?
        );
        assert!(matches!(
            activation_signature_context(SignatureDomain::TenantAuthorization, "unknown-alg"),
            Err(ApproverError::SignatureVerify(_))
        ));

        // encode_activation_assertion_preimage bounds & timestamp sensitivity
        let mut assertion = DeviceActivationAssertion {
            subject_digest: digest,
            challenge_nonce: [0x12u8; 32],
            issued_at_unix_secs: 1_700_000_010,
            principal_id: principal,
            key_id: String::from("key-1"),
            domain: SignatureDomain::TenantAuthorization,
            suite,
            pin_verified: true,
            per_signature_presence_verified: true,
            hardware_component_algorithm: String::from("ed25519"),
            hardware_component_key_id: String::from("key-1:ed25519:0"),
            component_custodies: vec![ComponentCustodyRecord {
                algorithm: String::from("ed25519"),
                custody: ComponentCustody::HardwareToken,
                certified_non_exportable: true,
                enforced_pin_policy: HardwarePinPolicy::Always,
                enforced_presence_policy: HardwarePresencePolicy::AlwaysPerSignature,
            }],
            device_signature: vec![0x01],
        };
        let p1 = encode_activation_assertion_preimage(&assertion)?;
        assertion.issued_at_unix_secs = 1_700_000_011;
        let p2 = encode_activation_assertion_preimage(&assertion)?;
        assert_ne!(p1, p2);
        assertion.issued_at_unix_secs = max_safe;
        assert!(!encode_activation_assertion_preimage(&assertion)?.is_empty());
        assertion.issued_at_unix_secs = 0;
        assert!(matches!(
            encode_activation_assertion_preimage(&assertion),
            Err(ApproverError::CanonicalEncode(_))
        ));
        assertion.issued_at_unix_secs = max_safe + 1;
        assert!(matches!(
            encode_activation_assertion_preimage(&assertion),
            Err(ApproverError::CanonicalEncode(_))
        ));

        Ok(())
    }

    #[test]
    fn permit_verify_and_mint_exhaustive_failure_and_success_paths() -> TestResult {
        let tenant = sample_tenant()?;
        let gov = make_gov_root(1, "permit")?;
        let dev = TestDeviceAttestationVerifier::new();
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let alice = make_member(
            &tenant,
            "user:alice@tenant.example",
            "key:alice",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
            &gov,
            &dev,
        )?;
        let enrollment = alice.verified.enrollment();
        let pq_signer = TestPqSoftwareSigner::ok();
        let signer = alice.make_signer(Some(&pq_signer))?;
        let digest = try_sha512(b"permit-subject")?;
        let nonce = [0x55u8; 32];
        let issued_at = 1_700_000_100;
        let challenge = HardwareActivationChallenge::new(
            digest,
            nonce,
            issued_at,
            enrollment.principal_id().clone(),
            String::from(enrollment.key_id()),
            SignatureDomain::TenantAuthorization,
            suite,
        )?;
        let policy = HardwareActivationPolicy {
            require_pin: true,
            require_per_signature_presence: true,
            require_certified_non_exportable: true,
            allow_local_sealed_pq_software: true,
            max_activation_age_secs: 60,
        };
        let valid_assertion = signer.activate_for_challenge(&challenge)?;

        // Invalid policy (PIN disabled)
        let mut bad_policy = policy;
        bad_policy.require_pin = false;
        let mut guard = ActivationNonceGuard::new();
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &bad_policy,
                valid_assertion.clone(),
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // Mismatched subject digest
        let mut bad = valid_assertion.clone();
        bad.subject_digest = try_sha512(b"other-subject")?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::SubjectDigestMismatch)
        ));

        // Mismatched challenge nonce
        let mut bad = valid_assertion.clone();
        bad.challenge_nonce = [0x66u8; 32];
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Mismatched issued_at_unix_secs
        let mut bad = valid_assertion.clone();
        bad.issued_at_unix_secs = issued_at + 1;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Mismatched principal / key_id vs challenge & enrollment
        let mut bad = valid_assertion.clone();
        bad.principal_id = PrincipalId::parse("user:bob@tenant.example")?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        let mut bad = valid_assertion.clone();
        bad.key_id = String::from("key:bob");
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        let wrong_enrollment = make_member(
            &tenant,
            "user:bob@tenant.example",
            "key:bob",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
            &gov,
            &dev,
        )?;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                wrong_enrollment.verified.enrollment(),
                &policy,
                valid_assertion.clone(),
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Mismatched domain / suite
        let mut bad = valid_assertion.clone();
        bad.domain = SignatureDomain::TrustRootUpdate;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        let mut bad = valid_assertion.clone();
        bad.suite = SignatureSuite::Cnsa2MlDsa87Slh256s;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Enrollment suite mismatch with challenge suite
        let cnsa_challenge = HardwareActivationChallenge::new(
            digest,
            nonce,
            issued_at,
            enrollment.principal_id().clone(),
            String::from(enrollment.key_id()),
            SignatureDomain::TenantAuthorization,
            SignatureSuite::Cnsa2MlDsa87Slh256s,
        )?;
        let mut bad = valid_assertion.clone();
        bad.suite = SignatureSuite::Cnsa2MlDsa87Slh256s;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &cnsa_challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // pin_verified == false and per_signature_presence_verified == false
        let mut bad = valid_assertion.clone();
        bad.pin_verified = false;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        let mut bad = valid_assertion.clone();
        bad.per_signature_presence_verified = false;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Mismatched component_custodies
        let mut bad = valid_assertion.clone();
        bad.component_custodies.pop();
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // Policy rejects local sealed PQ software
        let mut strict_policy = policy;
        strict_policy.allow_local_sealed_pq_software = false;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &strict_policy,
                valid_assertion.clone(),
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // Unenrolled hardware component
        let mut bad = valid_assertion.clone();
        bad.hardware_component_key_id = String::from("key:unknown");
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Non-hardware enrolled component referenced as assertion signer
        let mut bad = valid_assertion.clone();
        bad.hardware_component_algorithm = String::from("ml-dsa-65");
        bad.hardware_component_key_id = String::from("key:alice:ml-dsa-65:1");
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // Individual principal / key_id / domain / suite / hardware component field mismatches
        // (each of the four identity disjuncts is triggered in complete isolation while the
        // other three remain equal).
        let same_key_other_principal = make_member(
            &tenant,
            "user:mallory@tenant.example",
            enrollment.key_id(),
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
            &gov,
            &dev,
        )?;
        let same_principal_other_key = make_member(
            &tenant,
            enrollment.principal_id().as_str(),
            "key:other-enrolled",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
            &gov,
            &dev,
        )?;
        // 1) assertion.principal_id != challenge.principal_id (matches enrollment)
        let mut bad_assert_principal = valid_assertion.clone();
        bad_assert_principal.principal_id = same_key_other_principal
            .verified
            .enrollment()
            .principal_id()
            .clone();
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                same_key_other_principal.verified.enrollment(),
                &policy,
                bad_assert_principal,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion principal or key_id does not match session challenge"
            ))
        ));
        // 2) assertion.key_id != challenge.key_id (matches enrollment)
        let mut bad_assert_key_id = valid_assertion.clone();
        bad_assert_key_id.key_id =
            String::from(same_principal_other_key.verified.enrollment().key_id());
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                same_principal_other_key.verified.enrollment(),
                &policy,
                bad_assert_key_id,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion principal or key_id does not match session challenge"
            ))
        ));
        // 3) assertion.principal_id != enrollment.principal_id (matches challenge)
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                same_key_other_principal.verified.enrollment(),
                &policy,
                valid_assertion.clone(),
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion principal or key_id does not match enrollment"
            ))
        ));
        // 4) assertion.key_id != enrollment.key_id (matches challenge)
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                same_principal_other_key.verified.enrollment(),
                &policy,
                valid_assertion.clone(),
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion principal or key_id does not match enrollment"
            ))
        ));

        let mut bad_domain = valid_assertion.clone();
        bad_domain.domain = SignatureDomain::TrustRootUpdate;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad_domain,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion domain or suite does not match authorization context"
            ))
        ));

        let mut bad_suite = valid_assertion.clone();
        bad_suite.suite = SignatureSuite::Cnsa2MlDsa87;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad_suite,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion domain or suite does not match authorization context"
            ))
        ));

        let mut bad_hw_key_only = valid_assertion.clone();
        bad_hw_key_only.hardware_component_key_id = String::from("key:alice:ed25519:wrong");
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad_hw_key_only,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion signing component is not enrolled"
            ))
        ));

        let mut bad_hw_alg_only = valid_assertion.clone();
        bad_hw_alg_only.hardware_component_algorithm = String::from("ecdsa-p256");
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad_hw_alg_only,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(
                "activation assertion signing component is not enrolled"
            ))
        ));

        // Uncertified non-exportable hardware component rejected at enrollment and assertion custody check
        let mut uncertified_components = enrollment.components().to_vec();
        uncertified_components[0].certified_non_exportable = false;
        assert!(matches!(
            ApproverEnrollment::new(
                enrollment.principal_id().clone(),
                String::from(enrollment.key_id()),
                suite,
                uncertified_components,
                false,
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        let mut bad = valid_assertion.clone();
        bad.component_custodies[0].certified_non_exportable = false;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // Empty and tampered device signature
        let mut bad = valid_assertion.clone();
        bad.device_signature.clear();
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        let mut bad = valid_assertion.clone();
        bad.device_signature[0] ^= 0xff;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                bad,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Custom durable nonce store failures (read error & write error)
        let mut faulty_store = FaultyNonceStore::new();
        faulty_store.fail_is_consumed = true;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                valid_assertion.clone(),
                &TestCrypto,
                &mut faulty_store,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        faulty_store.fail_is_consumed = false;
        faulty_store.fail_record_fresh = true;
        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                valid_assertion.clone(),
                &TestCrypto,
                &mut faulty_store,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Valid mint + getters + replay rejection on second attempt
        let permit = ActivatedCeremonyPermit::verify_and_mint(
            &challenge,
            enrollment,
            &policy,
            valid_assertion.clone(),
            &TestCrypto,
            &mut guard,
        )?;
        assert_eq!(permit.subject_digest(), digest);
        assert_eq!(permit.challenge_nonce(), nonce);
        assert_eq!(permit.issued_at_unix_secs(), issued_at);
        assert_eq!(permit.principal_id(), enrollment.principal_id());
        assert_eq!(permit.key_id(), enrollment.key_id());
        assert_eq!(permit.domain(), SignatureDomain::TenantAuthorization);
        assert_eq!(permit.suite(), suite);
        assert_eq!(
            permit.activation_assertion_digest(),
            valid_assertion.evidence_digest()?
        );
        assert_eq!(permit.assertion(), &valid_assertion);

        assert!(matches!(
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &policy,
                valid_assertion,
                &TestCrypto,
                &mut guard,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));

        Ok(())
    }

    #[test]
    fn split_approver_signer_construction_drift_and_signing_errors() -> TestResult {
        let tenant = sample_tenant()?;
        let gov = make_gov_root(1, "signer")?;
        let dev = TestDeviceAttestationVerifier::new();
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let alice = make_member(
            &tenant,
            "user:alice@tenant.example",
            "key:alice",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
            &gov,
            &dev,
        )?;
        let pq_ok = TestPqSoftwareSigner::ok();

        // Invalid composite key_id
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("bad key id"),
                suite,
                Vec::new(),
                &alice.device,
                Some(&pq_ok),
            ),
            Err(ApproverError::InvalidEnrollment(_))
        ));

        // Missing / wrong component order
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:alice"),
                suite,
                Vec::new(),
                &alice.device,
                Some(&pq_ok),
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // Missing pq_software_signer when LocalSealedPq slots exist
        assert!(matches!(
            alice.make_signer(None),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // Hardware backend reports non-hardware custody during construction
        let bad_dev = MockHardwareDevice::new();
        let bad_pk = bad_dev.insert_slot(
            "slot:bad:0",
            "ed25519",
            b"bad-sk".to_vec(),
            ComponentCustody::TenantLocalSealedSoftware,
            false,
        );
        let hw_h = HardwareKeyHandle::new(
            String::from("ed25519"),
            String::from("k:0"),
            String::from("slot:bad:0"),
            bad_pk.clone(),
        )?;
        let pq1 = LocalSealedPqSlot::new(
            suite,
            SigningComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("k:1"),
                secret_key: SecretVec::new(b"s1".to_vec()),
            },
            vec![1],
        )?;
        let pq2 = LocalSealedPqSlot::new(
            suite,
            SigningComponentKey {
                algorithm: String::from("slh-dsa-sha2-192s"),
                key_id: String::from("k:2"),
                secret_key: SecretVec::new(b"s2".to_vec()),
            },
            vec![2],
        )?;
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:bad"),
                suite,
                vec![
                    ApproverKeySlot::Hardware(hw_h),
                    ApproverKeySlot::LocalSealedPq(pq1),
                    ApproverKeySlot::LocalSealedPq(pq2),
                ],
                &bad_dev,
                Some(&pq_ok),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // Hardware backend public key mismatch during construction
        let mismatch_dev = MockHardwareDevice::new();
        let _real_pk = mismatch_dev.insert_slot(
            "slot:mm:0",
            "ed25519",
            b"real-sk".to_vec(),
            ComponentCustody::HardwareToken,
            true,
        );
        let wrong_h = HardwareKeyHandle::new(
            String::from("ed25519"),
            String::from("k:0"),
            String::from("slot:mm:0"),
            vec![0xff; 32],
        )?;
        let pq1 = LocalSealedPqSlot::new(
            suite,
            SigningComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("k:1"),
                secret_key: SecretVec::new(b"s1".to_vec()),
            },
            vec![1],
        )?;
        let pq2 = LocalSealedPqSlot::new(
            suite,
            SigningComponentKey {
                algorithm: String::from("slh-dsa-sha2-192s"),
                key_id: String::from("k:2"),
                secret_key: SecretVec::new(b"s2".to_vec()),
            },
            vec![2],
        )?;
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:mm"),
                suite,
                vec![
                    ApproverKeySlot::Hardware(wrong_h),
                    ApproverKeySlot::LocalSealedPq(pq1),
                    ApproverKeySlot::LocalSealedPq(pq2),
                ],
                &mismatch_dev,
                Some(&pq_ok),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // All-software CNSA suite (no hardware slot at all) rejected
        let cnsa = SignatureSuite::Cnsa2MlDsa87Slh256s;
        let c1 = LocalSealedPqSlot::new(
            cnsa,
            SigningComponentKey {
                algorithm: String::from("ml-dsa-87"),
                key_id: String::from("c:0"),
                secret_key: SecretVec::new(b"c1".to_vec()),
            },
            vec![1],
        )?;
        let c2 = LocalSealedPqSlot::new(
            cnsa,
            SigningComponentKey {
                algorithm: String::from("slh-dsa-sha2-256s"),
                key_id: String::from("c:1"),
                secret_key: SecretVec::new(b"c2".to_vec()),
            },
            vec![2],
        )?;
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:cnsa"),
                cnsa,
                vec![
                    ApproverKeySlot::LocalSealedPq(c1),
                    ApproverKeySlot::LocalSealedPq(c2),
                ],
                &mismatch_dev,
                Some(&pq_ok),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // Hardware backend reports NotApplicable PIN or presence policy during construction
        let bad_pol_dev = MockHardwareDevice::new();
        let bad_pol_pk = bad_pol_dev.insert_slot(
            "slot:badpol:0",
            "ed25519",
            b"badpol-sk".to_vec(),
            ComponentCustody::HardwareToken,
            true,
        );
        if let Some(slot) = bad_pol_dev.slots.borrow_mut().get_mut("slot:badpol:0") {
            slot.enforced_pin_policy = HardwarePinPolicy::NotApplicable;
        }
        let bad_pol_h = HardwareKeyHandle::new(
            String::from("ed25519"),
            String::from("k:0"),
            String::from("slot:badpol:0"),
            bad_pol_pk.clone(),
        )?;
        let bpq1 = LocalSealedPqSlot::new(
            suite,
            SigningComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("k:1"),
                secret_key: SecretVec::new(b"s1".to_vec()),
            },
            vec![1],
        )?;
        let bpq2 = LocalSealedPqSlot::new(
            suite,
            SigningComponentKey {
                algorithm: String::from("slh-dsa-sha2-192s"),
                key_id: String::from("k:2"),
                secret_key: SecretVec::new(b"s2".to_vec()),
            },
            vec![2],
        )?;
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:badpol"),
                suite,
                vec![
                    ApproverKeySlot::Hardware(bad_pol_h),
                    ApproverKeySlot::LocalSealedPq(bpq1),
                    ApproverKeySlot::LocalSealedPq(bpq2),
                ],
                &bad_pol_dev,
                Some(&pq_ok),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        if let Some(slot) = bad_pol_dev.slots.borrow_mut().get_mut("slot:badpol:0") {
            slot.enforced_pin_policy = HardwarePinPolicy::Always;
            slot.enforced_presence_policy = HardwarePresencePolicy::NotApplicable;
        }
        let bad_pol_h2 = HardwareKeyHandle::new(
            String::from("ed25519"),
            String::from("k:0"),
            String::from("slot:badpol:0"),
            bad_pol_pk,
        )?;
        let bpq3 = LocalSealedPqSlot::new(
            suite,
            SigningComponentKey {
                algorithm: String::from("ml-dsa-65"),
                key_id: String::from("k:1"),
                secret_key: SecretVec::new(b"s1".to_vec()),
            },
            vec![1],
        )?;
        let bpq4 = LocalSealedPqSlot::new(
            suite,
            SigningComponentKey {
                algorithm: String::from("slh-dsa-sha2-192s"),
                key_id: String::from("k:2"),
                secret_key: SecretVec::new(b"s2".to_vec()),
            },
            vec![2],
        )?;
        assert!(matches!(
            HardwareSplitApproverSigner::new(
                String::from("key:badpol"),
                suite,
                vec![
                    ApproverKeySlot::Hardware(bad_pol_h2),
                    ApproverKeySlot::LocalSealedPq(bpq3),
                    ApproverKeySlot::LocalSealedPq(bpq4),
                ],
                &bad_pol_dev,
                Some(&pq_ok),
            ),
            Err(ApproverError::CustodyViolation(_))
        ));

        // describe_custody: suite/key_id mismatch, live custody drift, live policy drift, live pk drift
        let signer = alice.make_signer(Some(&pq_ok))?;
        assert!(matches!(
            signer.describe_custody(SignatureSuite::Cnsa2MlDsa87Slh256s, "key:alice"),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        assert!(matches!(
            signer.describe_custody(suite, "key:wrong"),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        let custodies = signer.describe_custody(suite, "key:alice")?;
        assert_eq!(custodies.len(), 3);
        assert_eq!(custodies[0].custody, ComponentCustody::HardwareToken);
        assert_eq!(custodies[0].enforced_pin_policy, HardwarePinPolicy::Always);
        assert_eq!(
            custodies[0].enforced_presence_policy,
            HardwarePresencePolicy::AlwaysPerSignature
        );
        assert_eq!(
            custodies[1].custody,
            ComponentCustody::TenantLocalSealedSoftware
        );
        assert!(!custodies[1].certified_non_exportable);
        assert_eq!(
            custodies[1].enforced_pin_policy,
            HardwarePinPolicy::NotApplicable
        );
        assert_eq!(
            custodies[1].enforced_presence_policy,
            HardwarePresencePolicy::NotApplicable
        );

        // Live custody drift on hardware slot
        if let Some(slot) = alice.device.slots.borrow_mut().get_mut("slot:key:alice:0") {
            slot.custody = ComponentCustody::TenantLocalSealedSoftware;
        }
        assert!(matches!(
            signer.describe_custody(suite, "key:alice"),
            Err(ApproverError::CustodyViolation(_))
        ));
        // Live PIN / presence policy drift on hardware slot
        if let Some(slot) = alice.device.slots.borrow_mut().get_mut("slot:key:alice:0") {
            slot.custody = ComponentCustody::HardwareToken;
            slot.enforced_pin_policy = HardwarePinPolicy::NotApplicable;
        }
        assert!(matches!(
            signer.describe_custody(suite, "key:alice"),
            Err(ApproverError::CustodyViolation(_))
        ));
        if let Some(slot) = alice.device.slots.borrow_mut().get_mut("slot:key:alice:0") {
            slot.enforced_pin_policy = HardwarePinPolicy::Always;
            slot.enforced_presence_policy = HardwarePresencePolicy::NotApplicable;
        }
        assert!(matches!(
            signer.describe_custody(suite, "key:alice"),
            Err(ApproverError::CustodyViolation(_))
        ));
        // Restore policies, mutate public key
        if let Some(slot) = alice.device.slots.borrow_mut().get_mut("slot:key:alice:0") {
            slot.enforced_presence_policy = HardwarePresencePolicy::AlwaysPerSignature;
            slot.public_key[0] ^= 0xff;
        }
        assert!(matches!(
            signer.describe_custody(suite, "key:alice"),
            Err(ApproverError::CustodyViolation(_))
        ));
        // Restore public key
        if let Some(slot) = alice.device.slots.borrow_mut().get_mut("slot:key:alice:0") {
            slot.public_key[0] ^= 0xff;
        }

        // sign_attestation error paths
        let enrollment = alice.verified.enrollment();
        let digest = try_sha512(b"sign-err-subject")?;
        let policy = HardwareActivationPolicy {
            require_pin: true,
            require_per_signature_presence: true,
            require_certified_non_exportable: true,
            allow_local_sealed_pq_software: true,
            max_activation_age_secs: 60,
        };
        let mut guard = ActivationNonceGuard::new();
        let mut mint_permit = |nonce_byte: u8| -> Result<ActivatedCeremonyPermit, ApproverError> {
            let ch = HardwareActivationChallenge::new(
                digest,
                [nonce_byte; 32],
                1_700_000_200,
                enrollment.principal_id().clone(),
                String::from(enrollment.key_id()),
                SignatureDomain::TenantAuthorization,
                suite,
            )?;
            let assertion = signer.activate_for_challenge(&ch)?;
            ActivatedCeremonyPermit::verify_and_mint(
                &ch,
                enrollment,
                &policy,
                assertion,
                &TestCrypto,
                &mut guard,
            )
        };

        let make_att_for = |permit: &ActivatedCeremonyPermit| -> Result<Vec<u8>, ApproverError> {
            ApproverAttestation {
                subject_type: AttestationSubjectType::AuthorizationSubject,
                subject_digest: digest,
                key_id: String::from(enrollment.key_id()),
                signer_principal_id: enrollment.principal_id().clone(),
                enrollment_binding_digest: enrollment.binding_digest(),
                activation_assertion_digest: permit.activation_assertion_digest(),
                signed_at_unix_secs: permit.issued_at_unix_secs(),
            }
            .to_canonical_bytes()
        };

        // Wrong suite to sign_attestation
        let p1 = mint_permit(1)?;
        let att1 = make_att_for(&p1)?;
        assert!(matches!(
            signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                SignatureSuite::Cnsa2MlDsa87Slh256s,
                &att1,
                p1,
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        // Wrong domain vs permit
        let p2 = mint_permit(2)?;
        let att2 = make_att_for(&p2)?;
        assert!(matches!(
            signer.sign_attestation(SignatureDomain::TrustRootUpdate, suite, &att2, p2),
            Err(ApproverError::ActivationRequired(_))
        ));
        // Malformed attestation bytes
        assert!(matches!(
            signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                suite,
                b"not-json",
                mint_permit(3)?,
            ),
            Err(ApproverError::AttestationMalformed(_))
        ));
        // Mismatched subject_digest in attestation
        let p4 = mint_permit(4)?;
        let wrong_digest_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: try_sha512(b"wrong-subject")?,
            key_id: String::from(enrollment.key_id()),
            signer_principal_id: enrollment.principal_id().clone(),
            enrollment_binding_digest: enrollment.binding_digest(),
            activation_assertion_digest: p4.activation_assertion_digest(),
            signed_at_unix_secs: p4.issued_at_unix_secs(),
        }
        .to_canonical_bytes()?;
        assert!(matches!(
            signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                suite,
                &wrong_digest_att,
                p4,
            ),
            Err(ApproverError::SubjectDigestMismatch)
        ));
        // Mismatched signer_principal_id / key_id in attestation
        let p5 = mint_permit(5)?;
        let wrong_principal_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: digest,
            key_id: String::from(enrollment.key_id()),
            signer_principal_id: PrincipalId::parse("user:bob@tenant.example")?,
            enrollment_binding_digest: enrollment.binding_digest(),
            activation_assertion_digest: p5.activation_assertion_digest(),
            signed_at_unix_secs: p5.issued_at_unix_secs(),
        }
        .to_canonical_bytes()?;
        assert!(matches!(
            signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                suite,
                &wrong_principal_att,
                p5,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        let p6 = mint_permit(6)?;
        let wrong_key_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: digest,
            key_id: String::from("key:bob"),
            signer_principal_id: enrollment.principal_id().clone(),
            enrollment_binding_digest: enrollment.binding_digest(),
            activation_assertion_digest: p6.activation_assertion_digest(),
            signed_at_unix_secs: p6.issued_at_unix_secs(),
        }
        .to_canonical_bytes()?;
        assert!(matches!(
            signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                suite,
                &wrong_key_att,
                p6,
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        // Mismatched activation_assertion_digest in attestation
        let p10 = mint_permit(10)?;
        let wrong_activation_digest_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: digest,
            key_id: String::from(enrollment.key_id()),
            signer_principal_id: enrollment.principal_id().clone(),
            enrollment_binding_digest: enrollment.binding_digest(),
            activation_assertion_digest: try_sha512(b"wrong-activation-digest")?,
            signed_at_unix_secs: p10.issued_at_unix_secs(),
        }
        .to_canonical_bytes()?;
        assert!(matches!(
            signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                suite,
                &wrong_activation_digest_att,
                p10,
            ),
            Err(ApproverError::ActivationRequired(
                "attestation activation_assertion_digest does not match activation permit"
            ))
        ));
        // Regressed signed_at_unix_secs before permit issuance
        let p11 = mint_permit(11)?;
        let regressed_signed_at_att = ApproverAttestation {
            subject_type: AttestationSubjectType::AuthorizationSubject,
            subject_digest: digest,
            key_id: String::from(enrollment.key_id()),
            signer_principal_id: enrollment.principal_id().clone(),
            enrollment_binding_digest: enrollment.binding_digest(),
            activation_assertion_digest: p11.activation_assertion_digest(),
            signed_at_unix_secs: p11.issued_at_unix_secs() - 1,
        }
        .to_canonical_bytes()?;
        assert!(matches!(
            signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                suite,
                &regressed_signed_at_att,
                p11,
            ),
            Err(ApproverError::ActivationRequired(
                "attestation signed_at_unix_secs regressed before activation permit issuance"
            ))
        ));

        // Empty hardware component signature -> SigningFailed
        let p7 = mint_permit(7)?;
        let att7 = make_att_for(&p7)?;
        *alice.device.empty_component_sig.borrow_mut() = true;
        assert!(matches!(
            signer.sign_attestation(SignatureDomain::TenantAuthorization, suite, &att7, p7),
            Err(ApproverError::SigningFailed(_))
        ));
        *alice.device.empty_component_sig.borrow_mut() = false;

        // PQ software signer CustodySignError::Integrity -> ApproverError::SigningFailed
        let pq_fail = TestPqSoftwareSigner {
            fail_integrity: true,
            return_empty: false,
        };
        let signer_fail_pq = alice.make_signer(Some(&pq_fail))?;
        let p8 = mint_permit(8)?;
        let att8 = make_att_for(&p8)?;
        assert!(matches!(
            signer_fail_pq
                .sign_attestation(SignatureDomain::TenantAuthorization, suite, &att8, p8,),
            Err(ApproverError::SigningFailed(_))
        ));

        // PQ software signer returns empty signature -> SigningFailed
        let pq_empty = TestPqSoftwareSigner {
            fail_integrity: false,
            return_empty: true,
        };
        let signer_empty_pq = alice.make_signer(Some(&pq_empty))?;
        let p9 = mint_permit(9)?;
        let att9 = make_att_for(&p9)?;
        assert!(matches!(
            signer_empty_pq.sign_attestation(
                SignatureDomain::TenantAuthorization,
                suite,
                &att9,
                p9,
            ),
            Err(ApproverError::SigningFailed(_))
        ));

        // Ensure slots field on MemberFixture was built properly (smoke check)
        assert_eq!(alice.slots.len(), 3);

        Ok(())
    }

    struct AlwaysDestructiveClassifier;
    impl ActionImpactClassifier for AlwaysDestructiveClassifier {
        fn classify_action(&self, _action: &PlanAction) -> Result<ImpactClass, ApproverError> {
            Ok(ImpactClass::Destructive)
        }
    }

    #[test]
    fn ceremony_session_lifecycle_errors_clock_regression_and_e2e_quorum() -> TestResult {
        let tenant = sample_tenant()?;
        let window =
            ExecutionWindow::new(1_700_000_500, 1_700_002_500, Some(String::from("win-1")))?;
        let plan = sample_plan(&tenant, Some(window))?;
        let gov = make_gov_root(1, "ceremony")?;
        let other_gov = make_gov_root(2, "other-root")?;
        let dev = TestDeviceAttestationVerifier::new();
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;

        // Alice uses full HardwareToken/TenantHsm (no software PQ signer needed);
        // Bob & Carol use split HardwareToken + TenantLocalSealedSoftware.
        let alice = make_member(
            &tenant,
            "user:alice@tenant.example",
            "key:alice",
            suite,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        let bob = make_member(
            &tenant,
            "user:bob@tenant.example",
            "key:bob",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
            &gov,
            &dev,
        )?;
        let carol = make_member(
            &tenant,
            "user:carol@tenant.example",
            "key:carol",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
            &gov,
            &dev,
        )?;
        let snapshot = build_signed_snapshot(
            &tenant,
            vec![
                alice.verified.clone(),
                bob.verified.clone(),
                carol.verified.clone(),
            ],
            &gov,
        )?;
        let policy = build_policy(&tenant, 2, 3, suite, true)?;
        let subject = build_subject(
            &tenant,
            &plan,
            &snapshot,
            &policy,
            "user:requester@tenant.example",
            SignatureDomain::TenantAuthorization,
        )?;
        let expected_root_binding = gov.trust_root.binding();
        let wrong_root_binding = other_gov.trust_root.binding();

        // Prepare failure: wrong expected_trust_root
        let ctx_wrong_root =
            make_prepare_ctx(&snapshot, &policy, 1_700_001_000, Some(&wrong_root_binding));
        assert!(matches!(
            CeremonySession::prepare(
                &subject,
                &snapshot,
                &policy,
                PrincipalId::parse("user:alice@tenant.example")?,
                String::from("key:alice"),
                &ctx_wrong_root,
            ),
            Err(ApproverError::EnrollmentAuthenticationFailed(_))
        ));

        // Prepare failure: requester self-approval
        let ctx = make_prepare_ctx(
            &snapshot,
            &policy,
            1_700_001_000,
            Some(&expected_root_binding),
        );
        assert!(matches!(
            CeremonySession::prepare(
                &subject,
                &snapshot,
                &policy,
                PrincipalId::parse("user:requester@tenant.example")?,
                String::from("key:alice"),
                &ctx,
            ),
            Err(ApproverError::RequesterSelfApproval)
        ));

        // Prepare failure: enrolled key suite mismatch with policy suite
        let cnsa_member = make_member(
            &tenant,
            "user:dave@tenant.example",
            "key:dave",
            SignatureSuite::Cnsa2MlDsa87Slh256s,
            ComponentCustody::TenantHsm,
            false,
            &gov,
            &dev,
        )?;
        let mixed_snapshot = build_signed_snapshot(
            &tenant,
            vec![
                alice.verified.clone(),
                bob.verified.clone(),
                cnsa_member.verified.clone(),
            ],
            &gov,
        )?;
        let mixed_subject = build_subject(
            &tenant,
            &plan,
            &mixed_snapshot,
            &policy,
            "user:requester@tenant.example",
            SignatureDomain::TenantAuthorization,
        )?;
        let mixed_ctx = make_prepare_ctx(
            &mixed_snapshot,
            &policy,
            1_700_001_000,
            Some(&expected_root_binding),
        );
        assert!(matches!(
            CeremonySession::prepare(
                &mixed_subject,
                &mixed_snapshot,
                &policy,
                PrincipalId::parse("user:dave@tenant.example")?,
                String::from("key:dave"),
                &mixed_ctx,
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // Review failure -> terminal Failed
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        assert_eq!(sess.state(), CeremonyState::Prepared);
        let other_plan = sample_plan(&tenant, None)?;
        assert!(matches!(
            sess.review_plan(&other_plan),
            Err(ApproverError::PlanDigestMismatch)
        ));
        assert_eq!(sess.state(), CeremonyState::Failed);
        assert!(matches!(
            sess.deny(),
            Err(ApproverError::InvalidTransition { .. })
        ));

        // Deny from Prepared -> terminal Denied
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.deny()?;
        assert_eq!(sess.state(), CeremonyState::Denied);

        // Activate failures: expired clock -> Expired; revoked hardware -> Revoked;
        // CSPRNG error -> Failed; zero nonce -> Failed; live custody drift -> Failed;
        // tampered issued_at -> Failed; cached touch -> Failed
        let alice_signer = alice.make_signer(None)?;
        let pq_signer = TestPqSoftwareSigner::ok();
        let bob_signer = bob.make_signer(Some(&pq_signer))?;
        let mut nonce_guard = ActivationNonceGuard::new();
        let mut rng = CounterNonceGen::new(10);

        // Expired at activate
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan_with_classifier(&plan, &AlwaysDestructiveClassifier)?;
        assert!(matches!(
            sess.activate(
                &alice_signer,
                &mut rng,
                1_700_003_600,
                &TestCrypto,
                &mut nonce_guard
            ),
            Err(ApproverError::Expired { .. })
        ));
        assert_eq!(sess.state(), CeremonyState::Expired);

        // KeyRevoked at activate -> Revoked
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan(&plan)?;
        *alice.device.fail_activate_with_revoked.borrow_mut() = true;
        assert!(matches!(
            sess.activate(
                &alice_signer,
                &mut rng,
                1_700_001_000,
                &TestCrypto,
                &mut nonce_guard
            ),
            Err(ApproverError::KeyRevoked)
        ));
        assert_eq!(sess.state(), CeremonyState::Revoked);
        *alice.device.fail_activate_with_revoked.borrow_mut() = false;

        // CSPRNG failure at activate -> Failed
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan(&plan)?;
        rng.fail = true;
        assert!(matches!(
            sess.activate(
                &alice_signer,
                &mut rng,
                1_700_001_000,
                &TestCrypto,
                &mut nonce_guard
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(sess.state(), CeremonyState::Failed);
        rng.fail = false;

        // Zero nonce from CSPRNG -> Failed
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan(&plan)?;
        rng.fixed_override = Some([0u8; 32]);
        assert!(matches!(
            sess.activate(
                &alice_signer,
                &mut rng,
                1_700_001_000,
                &TestCrypto,
                &mut nonce_guard
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(sess.state(), CeremonyState::Failed);
        rng.fixed_override = None;

        // Live custody drift vs enrollment at activate -> Failed
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan(&plan)?;
        if let Some(slot) = alice.device.slots.borrow_mut().get_mut("slot:key:alice:0") {
            slot.certified_non_exportable = false;
        }
        assert!(matches!(
            sess.activate(
                &alice_signer,
                &mut rng,
                1_700_001_000,
                &TestCrypto,
                &mut nonce_guard
            ),
            Err(ApproverError::CustodyViolation(_))
        ));
        assert_eq!(sess.state(), CeremonyState::Failed);
        if let Some(slot) = alice.device.slots.borrow_mut().get_mut("slot:key:alice:0") {
            slot.certified_non_exportable = true;
        }

        // Tampered issued_at in assertion -> Failed
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan(&plan)?;
        *alice.device.tamper_issued_at.borrow_mut() = Some(1_700_001_005);
        assert!(matches!(
            sess.activate(
                &alice_signer,
                &mut rng,
                1_700_001_000,
                &TestCrypto,
                &mut nonce_guard
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(sess.state(), CeremonyState::Failed);
        *alice.device.tamper_issued_at.borrow_mut() = None;

        // Cached touch rejected -> Failed
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan(&plan)?;
        *alice.device.per_signature_presence.borrow_mut() = false;
        assert!(matches!(
            sess.activate(
                &alice_signer,
                &mut rng,
                1_700_001_000,
                &TestCrypto,
                &mut nonce_guard
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(sess.state(), CeremonyState::Failed);
        *alice.device.per_signature_presence.borrow_mut() = true;

        // Sign failures: clock regression before activation timestamp -> Failed
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan(&plan)?;
        let assertion = sess.activate(
            &alice_signer,
            &mut rng,
            1_700_001_050,
            &TestCrypto,
            &mut nonce_guard,
        )?;
        assert_eq!(assertion.issued_at_unix_secs, 1_700_001_050);
        assert_eq!(sess.state(), CeremonyState::Activated);
        assert!(matches!(
            sess.sign(&alice_signer, 1_700_001_049),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(sess.state(), CeremonyState::Failed);

        // Sign failure: stale activation exceeding max_activation_age_secs (60) -> Failed
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan(&plan)?;
        sess.activate(
            &alice_signer,
            &mut rng,
            1_700_001_055,
            &TestCrypto,
            &mut nonce_guard,
        )?;
        assert!(matches!(
            sess.sign(&alice_signer, 1_700_001_116),
            Err(ApproverError::ActivationRequired(_))
        ));
        assert_eq!(sess.state(), CeremonyState::Failed);

        // Sign failure: expired at sign -> Expired
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan(&plan)?;
        sess.activate(
            &alice_signer,
            &mut rng,
            1_700_001_060,
            &TestCrypto,
            &mut nonce_guard,
        )?;
        assert!(matches!(
            sess.sign(&alice_signer, 1_700_003_600),
            Err(ApproverError::Expired { .. })
        ));
        assert_eq!(sess.state(), CeremonyState::Expired);

        // Sign failure: KeyRevoked during hardware signing -> Revoked
        let mut sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        sess.review_plan(&plan)?;
        sess.activate(
            &alice_signer,
            &mut rng,
            1_700_001_070,
            &TestCrypto,
            &mut nonce_guard,
        )?;
        *alice.device.fail_sign_with_revoked.borrow_mut() = true;
        assert!(matches!(
            sess.sign(&alice_signer, 1_700_001_071),
            Err(ApproverError::KeyRevoked)
        ));
        assert_eq!(sess.state(), CeremonyState::Revoked);
        *alice.device.fail_sign_with_revoked.borrow_mut() = false;

        // End-to-end 2-of-3 quorum ceremony: Alice (full hardware) + Bob (split hardware + sealed PQ)
        let mut alice_sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:alice@tenant.example")?,
            String::from("key:alice"),
            &ctx,
        )?;
        let alice_view = alice_sess.review_plan(&plan)?;
        assert_eq!(alice_view.plan_id, "plan:ceremony-ring-0");
        assert_eq!(alice_sess.state(), CeremonyState::Reviewed);
        alice_sess.activate(
            &alice_signer,
            &mut rng,
            1_700_001_100,
            &TestCrypto,
            &mut nonce_guard,
        )?;
        let alice_env = alice_sess.sign(&alice_signer, 1_700_001_100)?;
        assert_eq!(alice_sess.state(), CeremonyState::Signed);
        assert!(matches!(
            alice_sess.sign(&alice_signer, 1_700_001_101),
            Err(ApproverError::InvalidTransition { .. })
        ));

        let mut bob_sess = CeremonySession::prepare(
            &subject,
            &snapshot,
            &policy,
            PrincipalId::parse("user:bob@tenant.example")?,
            String::from("key:bob"),
            &ctx,
        )?;
        bob_sess.review_plan(&plan)?;
        bob_sess.activate(
            &bob_signer,
            &mut rng,
            1_700_001_110,
            &TestCrypto,
            &mut nonce_guard,
        )?;
        // Exact max_activation_age_secs (60) boundary succeeds.
        let bob_env = bob_sess.sign(&bob_signer, 1_700_001_170)?;
        assert_eq!(bob_sess.state(), CeremonyState::Signed);

        // Executor-side independent verification using munio-approver-verify
        let mut replay_guard = ReplayGuard::new();
        let verify_ctx = VerificationContext {
            logical_operation: "op:deploy-ring-0",
            expected_authority: AuthorityScope::Tenant,
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_approver_set_digest: snapshot.snapshot_digest(),
            expected_approval_policy_digest: policy.policy_digest(),
            min_epochs: TrustedEpochFloors {
                min_recovery_generation: 2,
                min_trust_epoch: 3,
                min_revocation_epoch: 4,
                min_profile_epoch: 0,
                min_key_set_epoch: 6,
            },
            now: 1_700_001_200,
            impact_classifier: &ConservativeImpactClassifier,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: Some(&expected_root_binding),
            verifier: &TestCrypto,
        };
        let mut verified = verify_quorum(
            &subject,
            &plan,
            &snapshot,
            &policy,
            &[alice_env, bob_env],
            &verify_ctx,
        )?;
        assert_eq!(verified.distinct_approvers(), 2);
        assert_eq!(verified.state(), CeremonyState::Verified);
        verified.consume(&mut replay_guard, 1_700_001_200)?;
        assert_eq!(verified.state(), CeremonyState::Consumed);

        Ok(())
    }
}

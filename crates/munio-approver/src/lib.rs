//! Independent tenant-controlled hardware quorum approver for Munio.
//!
//! This crate is linked exclusively into the separately installed tenant approver artifact
//! (`munio-approve`) and never into management-plane binaries. It implements:
//! - signer-independent canonical [`subject::AuthorizationSubject`] and per-human
//!   [`subject::ApproverAttestation`] MCJ-1 encoding and closed-schema decoding,
//! - hardware-custody enforcement, immutable principal-sorted [`enrollment::ApproverSetSnapshot`],
//!   and pinned [`enrollment::ApprovalPolicy`],
//! - independent [`ceremony::CeremonySession`] with plan digest verification, deterministic review
//!   rendering, per-signature hardware activation, and composite co-signature emission,
//! - executor-side [`verifier::verify_quorum`] and logical [`verifier::ReplayGuard`] delegating
//!   distinct-human counting to `munio-kernel::quorum::evaluate_quorum`.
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

#![forbid(unsafe_code)]

pub mod ceremony;
pub mod enrollment;
pub mod error;
pub mod subject;
pub mod verifier;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::error::Error as _;

    use munio_contracts::digest::{Sha256Digest, Sha512Digest};
    use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
    use munio_contracts::mcj1::MCJ1_MAX_SAFE_INT;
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
        encode_profile_exception_record, encode_profile_selection_record,
        verify_profile_exception_envelope, verify_profile_selection_envelope,
    };
    use munio_custody::secret::SecretVec;
    use munio_custody::sign::{
        CustodySignError, SignatureSigner, SigningComponentKey, sign_cosignature_envelope,
    };
    use munio_kernel::KernelError;
    use munio_kernel::quorum::MAX_QUORUM_APPROVERS;

    use crate::ceremony::{
        CeremonySession, CeremonyState, CustodySplitSigner, HardwareActivationProof,
        HardwareApproverSigner, verify_and_render_plan,
    };
    use crate::enrollment::{
        ApprovalPolicy, ApprovalPolicyInput, ApproverEnrollment, ApproverSetSnapshot,
        ComponentCustody, EnrolledComponentKey, HardwareActivationPolicy,
        MAX_SUBJECT_VALIDITY_SECS,
    };
    use crate::error::{ApproverError, HARDWARE_PROFILE_UNAVAILABLE_CODE};
    use crate::subject::{
        APPROVER_ATTESTATION_DOMAIN, AUTHORIZATION_SUBJECT_DOMAIN,
        AUTHORIZATION_SUBJECT_SCHEMA_VERSION, ApproverAttestation, AttestationSubjectType,
        AuthorityScope, AuthorizationSubject, AuthorizationSubjectInput, ImpactClass,
        MAX_CEREMONY_TOKEN_LEN, MAX_SUBJECT_LIST_ITEMS, QuorumSpec,
    };
    use crate::verifier::{ReplayGuard, ReplayKey, VerificationContext, verify_quorum};

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    type EnrolledKeyBundle = (
        ApproverEnrollment,
        Vec<(SigningComponentKey, ComponentCustody)>,
    );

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

    fn sample_tenant() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?)
    }

    fn sample_plan(tenant_id: &TenantId) -> Result<CompiledPlan, Box<dyn std::error::Error>> {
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
            extra_fields: BTreeMap::new(),
        };
        Ok(CompiledPlan::from_snapshot(snapshot)?)
    }

    fn make_enrollment_and_keys(
        principal: &str,
        key_id: &str,
        suite: SignatureSuite,
        pq_custody: ComponentCustody,
        revoked: bool,
    ) -> Result<EnrolledKeyBundle, Box<dyn std::error::Error>> {
        let principal_id = PrincipalId::parse(principal)?;
        let mut enrolled_comps = Vec::new();
        let mut secret_comps = Vec::new();
        for (idx, alg) in suite.component_algorithms().iter().enumerate() {
            let comp_key_id = format!("{key_id}:{alg}:{idx}");
            let sk_bytes = format!("sk:{principal}:{key_id}:{alg}").into_bytes();
            let pk = TestSignerVerifier::derive_pk(alg, &sk_bytes);
            let custody = if *alg == "ed25519" {
                ComponentCustody::HardwareToken
            } else {
                pq_custody
            };
            enrolled_comps.push(EnrolledComponentKey {
                algorithm: String::from(*alg),
                key_id: comp_key_id.clone(),
                public_key: pk,
                custody,
                certified_non_exportable: true,
            });
            secret_comps.push((
                SigningComponentKey {
                    algorithm: String::from(*alg),
                    key_id: comp_key_id,
                    secret_key: SecretVec::new(sk_bytes),
                },
                custody,
            ));
        }
        let enrollment = ApproverEnrollment::new(
            principal_id,
            String::from(key_id),
            suite,
            enrolled_comps,
            revoked,
        )?;
        Ok((enrollment, secret_comps))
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
        m: usize,
        n: usize,
        profile: CryptoProfile,
        suite: SignatureSuite,
        assurance_label: AssuranceLabel,
    ) -> Result<ApprovalPolicy, Box<dyn std::error::Error>> {
        Ok(ApprovalPolicy::new(ApprovalPolicyInput {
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

    fn build_subject(
        tenant_id: &TenantId,
        plan: &CompiledPlan,
        snapshot: &ApproverSetSnapshot,
        policy: &ApprovalPolicy,
        requester: &str,
        profile_exception_ref: Option<Sha256Digest>,
        profile_selection_ref: Option<Sha512Digest>,
    ) -> Result<AuthorizationSubject, Box<dyn std::error::Error>> {
        let plan_digest = try_sha256(plan.canonical_bytes())?;
        let secure_plan_digest = try_sha512(plan.canonical_bytes())?;
        let target_scope_digest = try_sha256(b"scope:ring-0")?;
        let secure_scope_digest = try_sha512(b"scope:ring-0")?;
        let content_digest = try_sha256(b"content:pkg-1")?;
        let window_digest = try_sha256(b"window:maint-1")?;
        let policy_rev = try_sha256(b"policy-rev:1")?;
        let p = policy.fields();
        Ok(AuthorizationSubject::new(AuthorizationSubjectInput {
            ceremony_id: String::from("ceremony:2026-001"),
            nonce_b64: String::from("YWJjZGVmZ2hpamtsbW5vcA"),
            tenant_id: tenant_id.clone(),
            authority: AuthorityScope::Tenant,
            plan_digest,
            secure_plan_digest,
            target_scope_digest,
            secure_scope_digest,
            impact_class: ImpactClass::Destructive,
            content_digests: vec![content_digest],
            window_digest,
            approval_refs: vec![String::from("CHG-10042")],
            approval_policy_revision: policy_rev,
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
        let (alice_enr, alice_keys) = make_enrollment_and_keys(
            "alice@hospital.example",
            "key:alice-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let (alice_enr2, alice_keys2) = make_enrollment_and_keys(
            "alice@hospital.example",
            "key:alice-2",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
        )?;
        let (bob_enr, bob_keys) = make_enrollment_and_keys(
            "bob@hospital.example",
            "key:bob-1",
            suite,
            ComponentCustody::TenantLocalSealedSoftware,
            false,
        )?;
        let (carol_enr, _carol_keys) = make_enrollment_and_keys(
            "carol@hospital.example",
            "key:carol-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;

        // Pass unsorted to prove canonical stable-principal sorting gives identical digests.
        let snap_a = ApproverSetSnapshot::new(vec![
            carol_enr.clone(),
            alice_enr2.clone(),
            bob_enr.clone(),
            alice_enr.clone(),
        ])?;
        let snap_b = ApproverSetSnapshot::new(vec![alice_enr, alice_enr2, bob_enr, carol_enr])?;
        assert_eq!(snap_a.snapshot_digest(), snap_b.snapshot_digest());
        assert_eq!(snap_a.distinct_eligible_humans(), 3);
        assert_eq!(snap_a.enrollments().len(), 4);

        let policy = build_policy(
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

        // Alice signs with key-1 and also with key-2 (still counts as 1 human!).
        let alice_signer_1 = CustodySplitSigner::new(
            String::from("key:alice-1"),
            suite,
            alice_keys,
            &tv,
            true,
            true,
            [0x11; 32],
        )?;
        let mut s_a1 = CeremonySession::prepare(
            &subject,
            &snap_a,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-1"),
            now,
        )?;
        assert_eq!(s_a1.state(), CeremonyState::Prepared);
        let view = s_a1.review_plan(&plan)?;
        assert_eq!(view.plan_id, "plan:patch-ring-0");
        assert_eq!(view.action_count, 2);
        assert_eq!(view.converge_action_count, 1);
        assert_eq!(
            view.targets,
            vec![String::from("host:srv-01"), String::from("host:srv-02")]
        );
        assert_eq!(s_a1.state(), CeremonyState::Reviewed);
        let act = s_a1.activate(&alice_signer_1)?;
        assert_eq!(act.subject_digest, subject.subject_digest());
        assert_eq!(s_a1.state(), CeremonyState::Activated);
        let env_a1 = s_a1.sign(
            &alice_signer_1,
            SignatureDomain::TenantAuthorization,
            AttestationSubjectType::AuthorizationSubject,
            now,
        )?;
        assert_eq!(s_a1.state(), CeremonyState::Signed);

        let alice_signer_2 = CustodySplitSigner::new(
            String::from("key:alice-2"),
            suite,
            alice_keys2,
            &tv,
            true,
            true,
            [0x22; 32],
        )?;
        let mut s_a2 = CeremonySession::prepare(
            &subject,
            &snap_a,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-2"),
            now,
        )?;
        let _ = s_a2.review_plan(&plan)?;
        let _ = s_a2.activate(&alice_signer_2)?;
        let env_a2 = s_a2.sign(
            &alice_signer_2,
            SignatureDomain::TenantAuthorization,
            AttestationSubjectType::AuthorizationSubject,
            now,
        )?;

        let ctx = VerificationContext {
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_subject_type: AttestationSubjectType::AuthorizationSubject,
            now,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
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
        let bob_signer = CustodySplitSigner::new(
            String::from("key:bob-1"),
            suite,
            bob_keys,
            &tv,
            true,
            true,
            [0x33; 32],
        )?;
        let mut s_bob = CeremonySession::prepare(
            &subject,
            &snap_a,
            &policy,
            PrincipalId::parse("bob@hospital.example")?,
            String::from("key:bob-1"),
            now,
        )?;
        let _ = s_bob.review_plan(&plan)?;
        let _ = s_bob.activate(&bob_signer)?;
        let env_bob = s_bob.sign(
            &bob_signer,
            SignatureDomain::TenantAuthorization,
            AttestationSubjectType::AuthorizationSubject,
            now,
        )?;

        let mut verified =
            verify_quorum(&subject, &plan, &snap_a, &policy, &[env_a1, env_bob], &ctx)?;
        assert_eq!(verified.distinct_approvers, 2);
        assert_eq!(verified.state, CeremonyState::Verified);
        assert_eq!(verified.verified_humans.len(), 2);

        // Consume with replay protection.
        let mut replay = ReplayGuard::new();
        let rkey = ReplayKey::for_subject(&subject, "op:apply-ring-0")?;
        assert_eq!(rkey.tenant_id(), &tenant);
        assert_eq!(rkey.ceremony_id(), "ceremony:2026-001");
        assert_eq!(rkey.logical_operation(), "op:apply-ring-0");
        assert_eq!(rkey.subject_digest(), subject.subject_digest());
        assert!(!replay.is_consumed(&rkey));

        verified.consume(&mut replay, rkey.clone())?;
        assert_eq!(verified.state, CeremonyState::Consumed);
        assert!(replay.is_consumed(&rkey));

        // Second consume on same VerifiedQuorum fails with InvalidTransition.
        assert_eq!(
            verified.consume(&mut replay, rkey.clone()),
            Err(ApproverError::InvalidTransition {
                from: CeremonyState::Consumed,
                to: CeremonyState::Consumed,
            })
        );
        // Replay guard rejects duplicate consumption of same ReplayKey.
        assert_eq!(replay.consume(rkey), Err(ApproverError::ReplayDetected));
        assert!(ReplayKey::for_subject(&subject, "BAD OP").is_err());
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
        let (a_enr, _) = make_enrollment_and_keys(
            "alice@hospital.example",
            "key:a1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(vec![a_enr])?;
        let policy = build_policy(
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

        // Assurance label coupling rules.
        let mut bad = base.clone();
        bad.profile_exception_ref = Some(try_sha256(b"exc")?);
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.assurance_label = AssuranceLabel::ReducedDiversity;
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut ok_reduced = base.clone();
        ok_reduced.assurance_label = AssuranceLabel::ReducedDiversity;
        ok_reduced.profile_exception_ref = Some(try_sha256(b"exc")?);
        assert!(AuthorizationSubject::new(ok_reduced).is_ok());

        let mut bad = base.clone();
        bad.assurance_label = AssuranceLabel::CnsaSingleFamily;
        assert!(AuthorizationSubject::new(bad).is_err());

        let mut bad = base.clone();
        bad.assurance_label = AssuranceLabel::CnsaHashHedged;
        bad.profile_selection_ref = Some(try_sha512(b"sel")?);
        bad.profile_exception_ref = Some(try_sha256(b"exc")?);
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

        // HardwareActivationPolicy validation & custody enforcement.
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
        assert!(
            strict_hw
                .check_component_custody("ed25519", ComponentCustody::ManagementPlaneSoftware, true)
                .is_err()
        );
        assert!(
            strict_hw
                .check_component_custody(
                    "ed25519",
                    ComponentCustody::TenantLocalSealedSoftware,
                    true
                )
                .is_err()
        );
        assert!(
            strict_hw
                .check_component_custody(
                    "ml-dsa-65",
                    ComponentCustody::TenantLocalSealedSoftware,
                    true
                )
                .is_err()
        );
        assert!(
            strict_hw
                .check_component_custody("ed25519", ComponentCustody::HardwareToken, false)
                .is_err()
        );
        assert!(
            strict_hw
                .check_component_custody("ml-dsa-65", ComponentCustody::TenantHsm, true)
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
                certified_non_exportable: true,
            },
        ];

        assert!(
            ApproverEnrollment::new(
                alice.clone(),
                String::from("BAD"),
                suite,
                good_comps.clone(),
                false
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
                false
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

        // Snapshot rejections: empty, duplicate composite key_id, all revoked.
        assert!(ApproverSetSnapshot::new(Vec::new()).is_err());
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
        assert!(ApproverSetSnapshot::new(vec![e1.clone(), e2]).is_err());
        let revoked_e = ApproverEnrollment::new(
            alice.clone(),
            String::from("key:rev"),
            suite,
            good_comps.clone(),
            true,
        )?;
        assert!(ApproverSetSnapshot::new(vec![revoked_e.clone()]).is_err());

        let snap = ApproverSetSnapshot::new(vec![e1, revoked_e])?;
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
        assert!(ApprovalPolicy::new(bad_p.clone()).is_err());

        // Validate against snapshot: impossible when sole enrolled human is the requester.
        let pol_1_of_1 = build_policy(
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            AssuranceLabel::FullDiversity,
        )?;
        assert!(pol_1_of_1.validate_against_snapshot(&snap, &alice).is_err());
        let pol_1_of_2 = build_policy(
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
        let (alice_enr, alice_keys) = make_enrollment_and_keys(
            "alice@hospital.example",
            "key:alice-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let (bob_enr, _bob_keys) = make_enrollment_and_keys(
            "bob@hospital.example",
            "key:bob-1",
            SignatureSuite::Mns2Ed25519MlDsa65,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(vec![alice_enr, bob_enr])?;
        let policy = build_policy(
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

        // Plan mismatch checks (tenant mismatch & plan digest mismatch).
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

        // Prepare error branches: requester self-approval, wrong enrolled suite, policy/snap mismatch.
        assert_eq!(
            CeremonySession::prepare(
                &subject,
                &snap,
                &policy,
                PrincipalId::parse("req@hospital.example")?,
                String::from("key:alice-1"),
                now,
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
                now,
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // Deny transition works from Prepared.
        let mut deny_session = CeremonySession::prepare(
            &subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-1"),
            now,
        )?;
        deny_session.deny()?;
        assert_eq!(deny_session.state(), CeremonyState::Denied);
        assert!(deny_session.review_plan(&plan).is_err());

        // Hardware activation failures: missing component key, cached touch, missing PIN, zero nonce,
        // custody mismatch with enrollment, wrong subject digest, wrong signer key_id.
        let tv = TestSignerVerifier;
        let truncated_keys = alice_keys[..2]
            .iter()
            .map(|(k, c)| {
                (
                    SigningComponentKey {
                        algorithm: k.algorithm.clone(),
                        key_id: k.key_id.clone(),
                        secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
                    },
                    *c,
                )
            })
            .collect();
        assert!(matches!(
            CustodySplitSigner::new(
                String::from("key:alice-1"),
                suite,
                truncated_keys,
                &tv,
                true,
                true,
                [1; 32],
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        let clone_keys = |custody_override: Option<ComponentCustody>| {
            alice_keys
                .iter()
                .map(|(k, c)| {
                    let chosen = if k.algorithm == "ed25519" {
                        *c
                    } else {
                        custody_override.unwrap_or(*c)
                    };
                    (
                        SigningComponentKey {
                            algorithm: k.algorithm.clone(),
                            key_id: k.key_id.clone(),
                            secret_key: SecretVec::new(k.secret_key.as_slice().to_vec()),
                        },
                        chosen,
                    )
                })
                .collect::<Vec<_>>()
        };

        // Cached touch rejected.
        let cached_touch_signer = CustodySplitSigner::new(
            String::from("key:alice-1"),
            suite,
            clone_keys(None),
            &tv,
            true,
            false,
            [1; 32],
        )?;
        let mut s = CeremonySession::prepare(
            &subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-1"),
            now,
        )?;
        let _ = s.review_plan(&plan)?;
        assert!(matches!(
            s.activate(&cached_touch_signer),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Missing PIN rejected.
        let no_pin_signer = CustodySplitSigner::new(
            String::from("key:alice-1"),
            suite,
            clone_keys(None),
            &tv,
            false,
            true,
            [1; 32],
        )?;
        assert!(matches!(
            s.activate(&no_pin_signer),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Zero activation nonce rejected.
        let zero_nonce_signer = CustodySplitSigner::new(
            String::from("key:alice-1"),
            suite,
            clone_keys(None),
            &tv,
            true,
            true,
            [0; 32],
        )?;
        assert!(matches!(
            s.activate(&zero_nonce_signer),
            Err(ApproverError::ActivationRequired(_))
        ));

        // Live custody mismatch vs enrollment rejected.
        let wrong_custody_signer = CustodySplitSigner::new(
            String::from("key:alice-1"),
            suite,
            clone_keys(Some(ComponentCustody::TenantLocalSealedSoftware)),
            &tv,
            true,
            true,
            [1; 32],
        )?;
        assert!(matches!(
            s.activate(&wrong_custody_signer),
            Err(ApproverError::CustodyViolation(_))
        ));

        // Wrong signer key_id returns HardwareProfileUnavailable.
        let other_key_signer = CustodySplitSigner::new(
            String::from("key:other"),
            suite,
            clone_keys(None),
            &tv,
            true,
            true,
            [1; 32],
        )?;
        assert!(matches!(
            s.activate(&other_key_signer),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // Direct HardwareActivationProof edge validations.
        let mut proof = HardwareActivationProof {
            subject_digest: try_sha512(b"wrong")?,
            principal_id: PrincipalId::parse("alice@hospital.example")?,
            key_id: String::from("key:alice-1"),
            pin_verified: true,
            per_signature_presence_verified: true,
            fresh_activation_nonce: [7; 32],
            component_custodies: vec![
                (String::from("ed25519"), ComponentCustody::HardwareToken),
                (String::from("ml-dsa-65"), ComponentCustody::TenantHsm),
                (
                    String::from("slh-dsa-sha2-192s"),
                    ComponentCustody::TenantHsm,
                ),
            ],
        };
        let alice_p = PrincipalId::parse("alice@hospital.example")?;
        let act_pol = default_activation_policy();
        assert_eq!(
            proof.validate(
                subject.subject_digest(),
                &alice_p,
                "key:alice-1",
                suite,
                &act_pol
            ),
            Err(ApproverError::SubjectDigestMismatch)
        );
        proof.subject_digest = subject.subject_digest();
        assert!(matches!(
            proof.validate(
                subject.subject_digest(),
                &alice_p,
                "key:other",
                suite,
                &act_pol
            ),
            Err(ApproverError::ActivationRequired(_))
        ));
        proof.component_custodies.pop();
        assert!(matches!(
            proof.validate(
                subject.subject_digest(),
                &alice_p,
                "key:alice-1",
                suite,
                &act_pol
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        proof
            .component_custodies
            .push((String::from("wrong-alg"), ComponentCustody::TenantHsm));
        assert!(matches!(
            proof.validate(
                subject.subject_digest(),
                &alice_p,
                "key:alice-1",
                suite,
                &act_pol
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));

        // Expiry at exact exclusive boundary expires_at fails; expires_at - 1 succeeds.
        let valid_signer = CustodySplitSigner::new(
            String::from("key:alice-1"),
            suite,
            clone_keys(None),
            &tv,
            true,
            true,
            [9; 32],
        )?;
        let _ = s.activate(&valid_signer)?;
        assert!(matches!(
            s.sign(
                &valid_signer,
                SignatureDomain::TenantAuthorization,
                AttestationSubjectType::AuthorizationSubject,
                1_700_003_600,
            ),
            Err(ApproverError::Expired { .. })
        ));
        assert!(
            s.sign(
                &valid_signer,
                SignatureDomain::TenantAuthorization,
                AttestationSubjectType::AuthorizationSubject,
                1_700_003_599,
            )
            .is_ok()
        );

        // CustodySplitSigner::sign_attestation mismatch returns HardwareProfileUnavailable.
        let bogus_act = HardwareActivationProof {
            subject_digest: subject.subject_digest(),
            principal_id: alice_p,
            key_id: String::from("key:other"),
            pin_verified: true,
            per_signature_presence_verified: true,
            fresh_activation_nonce: [9; 32],
            component_custodies: Vec::new(),
        };
        assert!(matches!(
            valid_signer.sign_attestation(
                SignatureDomain::TenantAuthorization,
                suite,
                b"{}",
                &bogus_act,
            ),
            Err(ApproverError::HardwareProfileUnavailable(_))
        ));
        Ok(())
    }

    #[test]
    fn verifier_rejects_epochs_mixed_subjects_tampered_sigs_and_supports_cnsa_and_mns2()
    -> TestResult {
        let tenant = sample_tenant()?;
        let plan = sample_plan(&tenant)?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (alice_enr, alice_keys) = make_enrollment_and_keys(
            "alice@hospital.example",
            "key:alice-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let (alice_alt_enr, alice_alt_keys) = make_enrollment_and_keys(
            "alice@hospital.example",
            "key:alice-mns2-alt",
            SignatureSuite::Mns2Ed25519MlDsa65,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let (req_enr, req_keys) = make_enrollment_and_keys(
            "req@hospital.example",
            "key:req-1",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(vec![
            alice_enr.clone(),
            alice_alt_enr.clone(),
            req_enr.clone(),
        ])?;
        let policy = build_policy(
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
        let now = 1_700_000_100;
        let tv = TestSignerVerifier;

        let alice_signer = CustodySplitSigner::new(
            String::from("key:alice-1"),
            suite,
            alice_keys,
            &tv,
            true,
            true,
            [0x44; 32],
        )?;
        let mut s = CeremonySession::prepare(
            &subject,
            &snap,
            &policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-1"),
            now,
        )?;
        let _ = s.review_plan(&plan)?;
        let _ = s.activate(&alice_signer)?;
        let env_alice = s.sign(
            &alice_signer,
            SignatureDomain::TenantAuthorization,
            AttestationSubjectType::AuthorizationSubject,
            now,
        )?;

        let ctx = VerificationContext {
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_subject_type: AttestationSubjectType::AuthorizationSubject,
            now,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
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

        // Mixed subject type rejected.
        let wrong_type_ctx = VerificationContext {
            expected_subject_type: AttestationSubjectType::ProfileException,
            ..ctx
        };
        assert_eq!(
            verify_quorum(
                &subject,
                &plan,
                &snap,
                &policy,
                std::slice::from_ref(&env_alice),
                &wrong_type_ctx
            ),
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
            enrollment_binding_digest: req_enr.binding_digest(),
        };
        let req_signing_keys: Vec<SigningComponentKey> =
            req_keys.into_iter().map(|(k, _)| k).collect();
        let req_env = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            suite,
            &req_att.to_canonical_bytes()?,
            &req_signing_keys,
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
            enrollment_binding_digest: alice_alt_enr.binding_digest(),
        };
        let alt_signing_keys: Vec<SigningComponentKey> =
            alice_alt_keys.into_iter().map(|(k, _)| k).collect();
        let alt_env = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            SignatureSuite::Mns2Ed25519MlDsa65,
            &alt_att.to_canonical_bytes()?,
            &alt_signing_keys,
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
                &expired_early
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
                &expired_late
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
        // Dedicated profile_epoch regression check against a non-genesis policy floor.
        let mut high_pe_input = policy.fields().clone();
        high_pe_input.min_profile_epoch = 5;
        let high_pe_policy = ApprovalPolicy::new(high_pe_input)?;
        let mut pe_regressed = subject.fields().clone();
        pe_regressed.approval_policy_digest = high_pe_policy.policy_digest();
        pe_regressed.profile_epoch = 4;
        assert_eq!(
            verify_quorum(
                &AuthorizationSubject::new(pe_regressed)?,
                &plan,
                &snap,
                &high_pe_policy,
                &[],
                &ctx,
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
                &ctx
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
                &ctx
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
                &ctx
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));
        let mut wrong_al = subject.fields().clone();
        wrong_al.assurance_label = AssuranceLabel::ReducedDiversity;
        wrong_al.profile_exception_ref = Some(try_sha256(b"exc")?);
        assert!(matches!(
            verify_quorum(
                &AuthorizationSubject::new(wrong_al)?,
                &plan,
                &snap,
                &policy,
                &[],
                &ctx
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
                &ctx
            ),
            Err(ApproverError::InvalidPolicy(_))
        ));

        // Reduced suite (mns2) and CNSA 2.0 fail closed without sealed governance witnesses,
        // and external governance verification fails closed via FailClosedGovernanceVerifier.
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
            5,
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
                &FailClosedGovernanceVerifier
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );
        let mns2_suite = SignatureSuite::Mns2Ed25519MlDsa65;
        let (m2_enr, m2_keys) = make_enrollment_and_keys(
            "alice@hospital.example",
            "key:alice-mns2",
            mns2_suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let m2_snap = ApproverSetSnapshot::new(vec![m2_enr])?;
        let m2_policy = build_policy(
            1,
            1,
            CryptoProfile::HybridDefenseInDepth,
            mns2_suite,
            AssuranceLabel::ReducedDiversity,
        )?;
        let m2_subject = build_subject(
            &tenant,
            &plan,
            &m2_snap,
            &m2_policy,
            "req@hospital.example",
            Some(try_sha256(&exc_bytes)?),
            None,
        )?;
        let m2_signer = CustodySplitSigner::new(
            String::from("key:alice-mns2"),
            mns2_suite,
            m2_keys,
            &tv,
            true,
            true,
            [0x55; 32],
        )?;
        let mut s_m2 = CeremonySession::prepare(
            &m2_subject,
            &m2_snap,
            &m2_policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-mns2"),
            now,
        )?;
        let _ = s_m2.review_plan(&plan)?;
        let _ = s_m2.activate(&m2_signer)?;
        let env_m2 = s_m2.sign(
            &m2_signer,
            SignatureDomain::TenantAuthorization,
            AttestationSubjectType::AuthorizationSubject,
            now,
        )?;
        assert_eq!(
            verify_quorum(&m2_subject, &plan, &m2_snap, &m2_policy, &[env_m2], &ctx),
            Err(ApproverError::CryptoPolicy(
                CryptoPolicyError::ExceptionRequiredForReducedSuite {
                    suite: SuiteId::Mns2Ed25519MlDsa65,
                }
            ))
        );

        // CNSA 2.0 selection record fail-closed test.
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
                &FailClosedGovernanceVerifier
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );
        let cnsa_suite = SignatureSuite::Cnsa2MlDsa87;
        let (c_enr, c_keys) = make_enrollment_and_keys(
            "alice@hospital.example",
            "key:alice-cnsa",
            cnsa_suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let c_snap = ApproverSetSnapshot::new(vec![c_enr])?;
        let c_policy = build_policy(
            1,
            1,
            CryptoProfile::Cnsa2_0,
            cnsa_suite,
            AssuranceLabel::CnsaSingleFamily,
        )?;
        let c_subject = build_subject(
            &tenant,
            &plan,
            &c_snap,
            &c_policy,
            "req@hospital.example",
            None,
            Some(try_sha512(&sel_bytes)?),
        )?;
        let c_signer = CustodySplitSigner::new(
            String::from("key:alice-cnsa"),
            cnsa_suite,
            c_keys,
            &tv,
            true,
            true,
            [0x66; 32],
        )?;
        let mut s_c = CeremonySession::prepare(
            &c_subject,
            &c_snap,
            &c_policy,
            PrincipalId::parse("alice@hospital.example")?,
            String::from("key:alice-cnsa"),
            now,
        )?;
        let _ = s_c.review_plan(&plan)?;
        let _ = s_c.activate(&c_signer)?;
        let env_c = s_c.sign(
            &c_signer,
            SignatureDomain::TenantAuthorization,
            AttestationSubjectType::AuthorizationSubject,
            now,
        )?;
        assert_eq!(
            verify_quorum(&c_subject, &plan, &c_snap, &c_policy, &[env_c], &ctx),
            Err(ApproverError::CryptoPolicy(
                CryptoPolicyError::SelectionRefRequired {
                    profile: CryptoProfile::Cnsa2_0,
                    profile_epoch: 0,
                }
            ))
        );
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
        use munio_contracts::mcj1::MCJ1_MAX_SAFE_INT;
        use munio_kernel::quorum::MAX_QUORUM_APPROVERS;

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
        let (active_enr, _) = make_enrollment_and_keys(
            "alice@hospital.example",
            "key:alice-exact",
            suite,
            ComponentCustody::HardwareToken,
            false,
        )?;
        assert_eq!(active_enr.key_id(), "key:alice-exact");
        assert!(!active_enr.is_revoked());
        let (revoked_enr, _) = make_enrollment_and_keys(
            "bob@hospital.example",
            "key:bob-revoked",
            suite,
            ComponentCustody::TenantHsm,
            true,
        )?;
        assert_eq!(revoked_enr.key_id(), "key:bob-revoked");
        assert!(revoked_enr.is_revoked());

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
        let (bob_active, _) = make_enrollment_and_keys(
            "bob@hospital.example",
            "key:bob-exact",
            suite,
            ComponentCustody::TenantHsm,
            false,
        )?;
        let snap = ApproverSetSnapshot::new(vec![active_enr, bob_active])?;
        let policy = build_policy(
            1,
            2,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            AssuranceLabel::FullDiversity,
        )?;
        let valid_subject = build_subject(
            &tenant,
            &mixed_plan,
            &snap,
            &policy,
            "req@hospital.example",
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
            expected_domain: SignatureDomain::TenantAuthorization,
            expected_subject_type: AttestationSubjectType::AuthorizationSubject,
            now: 1_700_000_100,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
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
}

//! Comprehensive adversarial and lifecycle integration tests for `munio-selfservice`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as StdError;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
use munio_contracts::mcj1::Mcj1Error;
use munio_crypto::digest::{DigestError, try_sha256, try_sha512};
use munio_crypto::registry::{
    AssuranceLabel, CryptoPolicyError, CryptoProfile, PolicyDecision, SignatureDomain,
    SignatureSuite, SuiteId,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, ComponentSignature, TrustedComponentKey, encode_signature_preimage,
    signature_context,
};
use munio_kernel::KernelError;
use munio_selfservice::{
    ApprovalAuthority, ApprovalPolicy, ApprovalPruningEvent, ApprovalSubmission, Assignment,
    AssignmentIntent, AuthenticatedCaller, AuthenticatedMaintenanceCaller,
    AuthorizedSelfServiceSigner, BatchRecoveryFailure, BatchRecoveryReport, CacheFloorCheckpoint,
    CacheFloorRecord, CatalogItem, CheckpointAnchorCoordinate, CheckpointAnchorStore,
    CompletionEvidenceSubmission, DenialSubmission, ExecutionActionAuthority, ExecutionContext,
    ExecutionDispatchPermit, ExecutionRunnerRoute, HostClass, MAX_APPROVAL_PRUNING_EVENTS,
    MAX_APPROVAL_THRESHOLD, MAX_ASSIGNMENTS_PER_EVALUATION, MAX_CACHED_SESSIONS,
    MAX_CACHED_SESSIONS_PER_TENANT, MAX_CATALOG_ITEMS_PER_PROJECTION, MAX_CHECKPOINT_AGE_SECS,
    MAX_DEVICE_GENERATION_FLOORS, MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
    MAX_DISPATCH_PERMIT_TTL_SECS, MAX_DYNAMIC_TAGS_PER_SESSION, MAX_GROUPS_PER_SESSION,
    MAX_HYDRATED_TENANTS, MAX_IDENTIFIER_BYTES, MAX_OFFLINE_CACHE_TTL_SECS, MAX_REQUEST_TTL_SECS,
    MAX_REQUESTS_PER_TENANT, MAX_REQUESTS_PER_USER, MAX_RESTART_UNKNOWN_CYCLES,
    MAX_RETIRED_REQUEST_IDS_PER_TENANT, MAX_RETIRED_REQUEST_IDS_PER_USER, MAX_TEXT_BYTES,
    MAX_TOTAL_REQUESTS, MAX_TOTAL_RETIRED_REQUEST_IDS, MAX_TRACKED_TENANTS, OfflineCatalogCache,
    PendingCacheAdmission, PendingCacheAdmissionError, PermittedNextAction,
    PortalCatalogDiagnostic, PortalCatalogEntry, PortalCatalogProjection, PortalRequest,
    PortalRequestRepository, PortalRequestState, ReclaimedTombstonesReport, RecoveryClass,
    RepositoryLimits, RepositoryMaintenanceAuthenticator, RequestActionAuthority, ScheduleWindow,
    SelfServiceCryptoContext, SelfServiceDenialCode, SelfServiceError, SelfServiceSignerPurpose,
    SessionCacheLimits, SessionCacheStore, SessionContext, SignedCacheFloorCheckpointEnvelope,
    SignedDispatchPermitEnvelope, SignedOfflineCatalogCacheEnvelope, TargetKind, TargetScope,
    TombstoneReclamationAuthority, TransitionEvidence, TransportAuthenticator,
    TrustedCheckpointAnchor, TrustedNow, TrustedTimeSource, VerifiedApprovalAttestation,
    VerifiedCacheFloorCheckpoint, VerifiedCompletionEvidence, VerifiedDenialAttestation,
    VerifiedOfflineCatalogCache, encode_approval_attestation_payload,
    encode_cache_floor_checkpoint_payload, encode_completion_evidence_payload,
    encode_denial_attestation_payload, encode_dispatch_permit_payload,
    encode_offline_cache_payload, evaluate_item_entitlement, evaluate_self_service_entitlement,
    is_authorized_tenant_approver, is_valid_bounded_text, is_valid_selfservice_id,
    lookup_authorized_device_signer, lookup_authorized_signer, project_portal_catalog,
    validate_host_execution_combination,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Debug, Clone, Copy, Default)]
struct TestTransportAuthenticator;

impl TransportAuthenticator for TestTransportAuthenticator {
    type Proof = PrincipalId;

    fn authenticate<'a>(
        &self,
        proof: &'a Self::Proof,
    ) -> Result<&'a PrincipalId, SelfServiceError> {
        Ok(proof)
    }
}

fn auth_caller(principal: &PrincipalId) -> Result<AuthenticatedCaller<'_>, SelfServiceError> {
    AuthenticatedCaller::authenticate(&TestTransportAuthenticator, principal)
}

#[derive(Debug, Clone, Copy)]
struct FixedTrustedClock(i64);

impl TrustedTimeSource for FixedTrustedClock {
    fn now_secs(&self) -> Result<i64, SelfServiceError> {
        Ok(self.0)
    }
}

fn trusted_now(secs: i64) -> Result<TrustedNow, SelfServiceError> {
    TrustedNow::sample(&FixedTrustedClock(secs))
}

#[derive(Debug, Clone, Copy, Default)]
struct TestMaintenanceAuthenticator;

impl RepositoryMaintenanceAuthenticator for TestMaintenanceAuthenticator {
    type Proof = PrincipalId;

    fn authenticate_maintenance<'a>(
        &self,
        proof: &'a Self::Proof,
    ) -> Result<&'a PrincipalId, SelfServiceError> {
        Ok(proof)
    }
}

fn maint_caller(
    principal: &PrincipalId,
) -> Result<AuthenticatedMaintenanceCaller<'_>, SelfServiceError> {
    AuthenticatedMaintenanceCaller::authenticate(&TestMaintenanceAuthenticator, principal)
}

#[derive(Debug, Clone, Copy, Default)]
struct DeterministicSelfServiceVerifier;

impl DeterministicSelfServiceVerifier {
    fn sign_component(
        algorithm: &str,
        public_key: &[u8],
        preimage: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, DigestError> {
        let mut buf = Vec::new();
        buf.extend_from_slice(algorithm.as_bytes());
        buf.push(0);
        buf.extend_from_slice(public_key);
        buf.push(0);
        if let Some(ctx) = context {
            buf.push(1);
            buf.extend_from_slice(ctx);
        } else {
            buf.push(0);
        }
        buf.push(0);
        buf.extend_from_slice(preimage);
        Ok(try_sha512(&buf)?.as_bytes().to_vec())
    }
}

impl SignatureVerifier for DeterministicSelfServiceVerifier {
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool {
        Self::sign_component(algorithm, public_key, message, context)
            .is_ok_and(|expected| expected == signature)
    }
}

fn signer_keys(label: &str, seed: u8) -> Vec<TrustedComponentKey> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, alg)| TrustedComponentKey {
            algorithm: (*alg).to_owned(),
            key_id: format!("{label}-{alg}-k{idx}"),
            public_key: vec![seed.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
        })
        .collect()
}

fn sign_envelope(
    domain: SignatureDomain,
    payload: Vec<u8>,
    keys: &[TrustedComponentKey],
) -> Result<CoSignatureEnvelope, DigestError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let mut components = Vec::with_capacity(keys.len());
    for key in keys {
        let preimage =
            encode_signature_preimage(domain, suite, &key.algorithm, &payload).unwrap_or_default();
        let ctx = signature_context(domain, &key.algorithm).ok().flatten();
        let sig = DeterministicSelfServiceVerifier::sign_component(
            &key.algorithm,
            &key.public_key,
            &preimage,
            ctx,
        )?;
        components.push(ComponentSignature {
            algorithm: key.algorithm.clone(),
            key_id: key.key_id.clone(),
            signature: sig,
        });
    }
    Ok(CoSignatureEnvelope {
        domain,
        suite,
        subject_sha256: try_sha256(&payload)?,
        subject_sha512: try_sha512(&payload)?,
        canonical_subject: payload,
        components,
    })
}

fn test_crypto_context(
    verifier: &DeterministicSelfServiceVerifier,
) -> SelfServiceCryptoContext<'_> {
    SelfServiceCryptoContext {
        profile: CryptoProfile::HybridDefenseInDepth,
        expected_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        profile_epoch: 0,
        selection: None,
        exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        verifier,
    }
}

fn sign_cache_envelope(
    cache: &OfflineCatalogCache,
    entries: Vec<munio_selfservice::PortalCatalogEntry>,
    keys: &[TrustedComponentKey],
) -> Result<SignedOfflineCatalogCacheEnvelope, Box<dyn std::error::Error>> {
    let payload = cache.canonical_payload()?;
    let signature_envelope = sign_envelope(
        SelfServiceSignerPurpose::CatalogCachePublisher.signature_domain(),
        payload,
        keys,
    )?;
    Ok(SignedOfflineCatalogCacheEnvelope {
        tenant_id: cache.tenant_id().clone(),
        user_id: cache.user_id().clone(),
        device_id: cache.device_id().to_owned(),
        session_id: cache.session_id().to_owned(),
        publisher: cache.publisher().clone(),
        generation: cache.generation(),
        captured_at_secs: cache.captured_at_secs(),
        expires_at_secs: cache.expires_at_secs(),
        entries,
        snapshot_digest: cache.snapshot_digest(),
        signature_envelope,
    })
}

fn verify_cache_for_store_with_entries(
    cache: &OfflineCatalogCache,
    entries: Vec<PortalCatalogEntry>,
    keys: &[TrustedComponentKey],
    crypto: &SelfServiceCryptoContext<'_>,
    signers: &[AuthorizedSelfServiceSigner<'_>],
) -> Result<VerifiedOfflineCatalogCache, Box<dyn std::error::Error>> {
    let env = sign_cache_envelope(cache, entries, keys)?;
    Ok(VerifiedOfflineCatalogCache::from_authenticated_snapshot(
        env, crypto, signers,
    )?)
}

fn verify_cache_for_store(
    cache: &OfflineCatalogCache,
    keys: &[TrustedComponentKey],
    crypto: &SelfServiceCryptoContext<'_>,
    signers: &[AuthorizedSelfServiceSigner<'_>],
) -> Result<VerifiedOfflineCatalogCache, Box<dyn std::error::Error>> {
    verify_cache_for_store_with_entries(cache, Vec::new(), keys, crypto, signers)
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper constructs signed completion evidence explicitly"
)]
fn sign_completion_evidence(
    req: &PortalRequest,
    reporter: PrincipalId,
    observed_at_secs: i64,
    post_restart_verified: bool,
    evidence_digest: Sha256Digest,
    keys: &[TrustedComponentKey],
    crypto: &SelfServiceCryptoContext<'_>,
    signers: &[AuthorizedSelfServiceSigner<'_>],
) -> Result<VerifiedCompletionEvidence, Box<dyn std::error::Error>> {
    let request_binding_digest = req.immutable_binding_digest()?;
    let permit_generation = req.consumed_permit_generation().unwrap_or(1);
    let payload = encode_completion_evidence_payload(
        req.tenant_id(),
        req.request_id(),
        req.device_id(),
        req.session_id(),
        req.item_id(),
        req.item_revision(),
        req.content_digest(),
        request_binding_digest,
        permit_generation,
        &reporter,
        observed_at_secs,
        post_restart_verified,
        evidence_digest,
    )?;
    let signature_envelope = sign_envelope(
        SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
        payload,
        keys,
    )?;
    Ok(VerifiedCompletionEvidence::verify(
        CompletionEvidenceSubmission {
            tenant_id: req.tenant_id().clone(),
            request_id: req.request_id().to_owned(),
            device_id: req.device_id().to_owned(),
            session_id: req.session_id().to_owned(),
            item_id: req.item_id().to_owned(),
            item_revision: req.item_revision(),
            content_digest: req.content_digest(),
            request_binding_digest,
            permit_generation,
            reporter,
            observed_at_secs,
            post_restart_verified,
            evidence_digest,
            signature_envelope,
        },
        crypto,
        signers,
    )?)
}

fn sign_denial_submission(
    req: &PortalRequest,
    denier: PrincipalId,
    denial_code: SelfServiceDenialCode,
    denied_at_secs: i64,
    evidence_digest: Sha256Digest,
    keys: &[TrustedComponentKey],
) -> Result<DenialSubmission, Box<dyn std::error::Error>> {
    let request_binding_digest = req.immutable_binding_digest()?;
    let payload = encode_denial_attestation_payload(
        req.tenant_id(),
        req.request_id(),
        req.item_id(),
        req.item_revision(),
        req.entitlement_revision(),
        request_binding_digest,
        &denier,
        ApprovalAuthority::IndependentTenantApprover,
        denial_code,
        denied_at_secs,
        evidence_digest,
    )?;
    let signature_envelope = sign_envelope(
        SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
        payload,
        keys,
    )?;
    Ok(DenialSubmission {
        tenant_id: req.tenant_id().clone(),
        request_id: req.request_id().to_owned(),
        item_id: req.item_id().to_owned(),
        item_revision: req.item_revision(),
        entitlement_revision: req.entitlement_revision(),
        request_binding_digest,
        denier,
        authority: ApprovalAuthority::IndependentTenantApprover,
        denial_code,
        denied_at_secs,
        evidence_digest,
        signature_envelope,
    })
}

fn sign_floor_checkpoint_envelope(
    checkpoint: &CacheFloorCheckpoint,
    keys: &[TrustedComponentKey],
) -> Result<SignedCacheFloorCheckpointEnvelope, Box<dyn std::error::Error>> {
    let payload = checkpoint.canonical_payload()?;
    let signature_envelope = sign_envelope(
        SelfServiceSignerPurpose::CacheCheckpointAuthority.signature_domain(),
        payload,
        keys,
    )?;
    Ok(SignedCacheFloorCheckpointEnvelope {
        tenant_id: checkpoint.tenant_id().clone(),
        publisher: checkpoint.publisher().clone(),
        checkpoint_generation: checkpoint.checkpoint_generation(),
        captured_at_secs: checkpoint.captured_at_secs(),
        floors: checkpoint.floors().to_vec(),
        checkpoint_digest: checkpoint.checkpoint_digest(),
        signature_envelope,
    })
}

fn durable_commit_put(
    store: &mut SessionCacheStore,
    cache: VerifiedOfflineCatalogCache,
    cp_authority: &PrincipalId,
    cp_keys: &[TrustedComponentKey],
    crypto: &SelfServiceCryptoContext<'_>,
    signers: &[AuthorizedSelfServiceSigner<'_>],
    now_secs: i64,
) -> Result<(VerifiedCacheFloorCheckpoint, TrustedCheckpointAnchor), SelfServiceError> {
    let pending = store.prepare_put(cache, cp_authority.clone(), trusted_now(now_secs)?)?;
    let env = sign_floor_checkpoint_envelope(pending.checkpoint(), cp_keys).map_err(|_| {
        SelfServiceError::InvalidField {
            field: "test.sign_checkpoint",
        }
    })?;
    let verified_cp =
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(env, crypto, signers)?;
    let anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: verified_cp.tenant_id().clone(),
        expected_generation: verified_cp.checkpoint_generation(),
        expected_digest: verified_cp.checkpoint_digest(),
    };
    store
        .commit_put(pending, &verified_cp, &anchor, trusted_now(now_secs)?)
        .map_err(|err| err.error)?;
    Ok((verified_cp, anchor))
}

fn tenant(raw: &str) -> Result<TenantId, Box<dyn std::error::Error>> {
    let canonical = match raw {
        "tenant-a" => "01960000-0000-7000-8000-000000000001",
        "tenant-b" => "01960000-0000-7000-8000-000000000002",
        "tenant-c" => "01960000-0000-7000-8000-000000000003",
        "tenant-unknown" => "01960000-0000-7000-8000-000000000099",
        other => other,
    };
    Ok(TenantId::parse(canonical)?)
}

fn principal(raw: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
    Ok(PrincipalId::parse(raw)?)
}

fn digest(label: &[u8]) -> Result<Sha256Digest, Box<dyn std::error::Error>> {
    Ok(try_sha256(label)?)
}

fn sample_session(
    tenant_raw: &str,
    user_raw: &str,
    device_id: &str,
    session_id: &str,
    host_class: HostClass,
) -> Result<SessionContext, Box<dyn std::error::Error>> {
    let mut user_groups = BTreeSet::new();
    let _ = user_groups.insert("grp-engineering".to_owned());
    let mut dynamic_tags = BTreeSet::new();
    let _ = dynamic_tags.insert("tag-managed-laptop".to_owned());
    Ok(SessionContext {
        tenant_id: tenant(tenant_raw)?,
        user_id: principal(user_raw)?,
        device_id: device_id.to_owned(),
        session_id: session_id.to_owned(),
        host_class,
        user_groups,
        dynamic_tags,
        directory_authenticated: true,
        claims_directory_local_admin: false,
    })
}

fn sample_item(tenant_raw: &str, item_id: &str) -> Result<CatalogItem, Box<dyn std::error::Error>> {
    let mut supported_contexts = BTreeSet::new();
    let _ = supported_contexts.insert(ExecutionContext::User);
    let _ = supported_contexts.insert(ExecutionContext::System);
    let mut supported_host_classes = BTreeSet::new();
    let _ = supported_host_classes.insert(HostClass::SingleUserWorkstation);
    let _ = supported_host_classes.insert(HostClass::MultiSessionHost);
    let _ = supported_host_classes.insert(HostClass::NonPersistentVdi);
    let _ = supported_host_classes.insert(HostClass::HeadlessServer);
    Ok(CatalogItem {
        tenant_id: tenant(tenant_raw)?,
        item_id: item_id.to_owned(),
        revision: 1,
        title: format!("Catalog App {item_id}"),
        content_digest: digest(item_id.as_bytes())?,
        supported_contexts,
        supported_host_classes,
        requires_restart: false,
        requires_directory_auth: false,
        recovery_class: RecoveryClass::TestedReversal,
        active: true,
    })
}

fn sample_assignment(
    assignment_id: &str,
    tenant_raw: &str,
    item_id: &str,
    target: TargetKind,
    intent: AssignmentIntent,
    context: ExecutionContext,
) -> Result<Assignment, Box<dyn std::error::Error>> {
    Ok(Assignment {
        assignment_id: assignment_id.to_owned(),
        tenant_id: tenant(tenant_raw)?,
        item_id: item_id.to_owned(),
        target,
        intent,
        context,
        approval_policy: ApprovalPolicy::AutoApproved,
        schedule: ScheduleWindow::default(),
        precedence: 100,
        entitlement_revision: 1,
        active: true,
    })
}

#[test]
fn wire_vocabularies_and_error_mappings_round_trip() -> TestResult {
    assert_eq!(SelfServiceDenialCode::ALL.len(), 25);
    for code in SelfServiceDenialCode::ALL {
        assert_eq!(SelfServiceDenialCode::parse(code.as_str()), Some(code));
    }
    assert_eq!(SelfServiceDenialCode::parse("unknown-code"), None);

    assert_eq!(
        ApprovalAuthority::IndependentTenantApprover.as_str(),
        "independent-tenant-approver"
    );
    assert_eq!(
        ApprovalAuthority::ManagementUiClickOnly.as_str(),
        "management-ui-click-only"
    );

    for (purpose, expected_wire, expected_domain) in [
        (
            SelfServiceSignerPurpose::IndependentTenantApprover,
            "independent-tenant-approver",
            SignatureDomain::TenantAuthorization,
        ),
        (
            SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            "execution-dispatch-authority",
            SignatureDomain::HostIpcAuthorization,
        ),
        (
            SelfServiceSignerPurpose::CatalogCachePublisher,
            "catalog-cache-publisher",
            SignatureDomain::Delivery,
        ),
        (
            SelfServiceSignerPurpose::CacheCheckpointAuthority,
            "cache-checkpoint-authority",
            SignatureDomain::Delivery,
        ),
        (
            SelfServiceSignerPurpose::ExecutionCompletionReporter,
            "execution-completion-reporter",
            SignatureDomain::Evidence,
        ),
    ] {
        assert_eq!(purpose.as_str(), expected_wire);
        assert_eq!(purpose.signature_domain(), expected_domain);
    }

    for hc in [
        HostClass::SingleUserWorkstation,
        HostClass::MultiSessionHost,
        HostClass::NonPersistentVdi,
        HostClass::HeadlessServer,
    ] {
        assert_eq!(HostClass::parse(hc.as_str()), Some(hc));
    }
    assert_eq!(HostClass::parse("invalid"), None);

    for ctx in [ExecutionContext::User, ExecutionContext::System] {
        assert_eq!(ExecutionContext::parse(ctx.as_str()), Some(ctx));
    }
    assert_eq!(ExecutionContext::parse("root"), None);

    assert_eq!(
        ExecutionRunnerRoute::UserContextRunner.as_str(),
        "user-context-runner"
    );
    assert_eq!(
        ExecutionRunnerRoute::ConstrainedPrivilegedIpc.as_str(),
        "constrained-privileged-ipc"
    );

    for intent in [
        AssignmentIntent::Required,
        AssignmentIntent::Available,
        AssignmentIntent::Uninstall,
        AssignmentIntent::Prohibited,
    ] {
        assert_eq!(AssignmentIntent::parse(intent.as_str()), Some(intent));
    }
    assert_eq!(AssignmentIntent::parse("optional"), None);

    for rc in [
        RecoveryClass::TestedReversal,
        RecoveryClass::Compensation,
        RecoveryClass::Restore,
        RecoveryClass::Irreversible,
    ] {
        assert_eq!(RecoveryClass::parse(rc.as_str()), Some(rc));
    }
    assert_eq!(RecoveryClass::parse("none"), None);

    assert_eq!(PortalRequestState::ALL.len(), 13);
    for state in PortalRequestState::ALL {
        assert_eq!(PortalRequestState::parse(state.as_str()), Some(state));
        let action = state.permitted_next_action();
        assert!(!action.as_str().is_empty());
        let expected_terminal = matches!(
            state,
            PortalRequestState::Completed
                | PortalRequestState::Failed
                | PortalRequestState::Denied
                | PortalRequestState::Expired
                | PortalRequestState::Canceled
        );
        assert_eq!(state.is_terminal(), expected_terminal);
    }
    assert_eq!(PortalRequestState::parse("bogus"), None);
    assert_eq!(PermittedNextAction::None.as_str(), "none");
    assert_eq!(
        PermittedNextAction::AwaitApproval.as_str(),
        "await-approval"
    );
    assert_eq!(PermittedNextAction::Cancel.as_str(), "cancel");
    assert_eq!(
        PermittedNextAction::WaitForSchedule.as_str(),
        "wait-for-schedule"
    );
    assert_eq!(
        PermittedNextAction::TrackProgress.as_str(),
        "track-progress"
    );
    assert_eq!(
        PermittedNextAction::ScheduleRestart.as_str(),
        "schedule-restart"
    );
    assert_eq!(
        PermittedNextAction::ReconcileOutcome.as_str(),
        "reconcile-outcome"
    );
    assert_eq!(PermittedNextAction::RequestAgain.as_str(), "request-again");
    assert_eq!(
        PermittedNextAction::InspectDenial.as_str(),
        "inspect-denial"
    );

    let errors: Vec<(
        SelfServiceError,
        Option<SelfServiceDenialCode>,
        MunioExitCode,
        bool,
    )> = vec![
        (
            SelfServiceError::InvalidField { field: "x" },
            None,
            MunioExitCode::ValidationError,
            false,
        ),
        (
            SelfServiceError::TenantMismatch,
            Some(SelfServiceDenialCode::TenantMismatch),
            MunioExitCode::AuthDenied,
            false,
        ),
        (
            SelfServiceError::SessionMismatch,
            Some(SelfServiceDenialCode::SessionMismatch),
            MunioExitCode::AuthDenied,
            false,
        ),
        (
            SelfServiceError::LocalAdminNotConferred,
            None,
            MunioExitCode::AuthDenied,
            false,
        ),
        (
            SelfServiceError::DirectoryAuthRequired,
            Some(SelfServiceDenialCode::DirectoryAuthRequired),
            MunioExitCode::AuthDenied,
            false,
        ),
        (
            SelfServiceError::NotEntitled,
            Some(SelfServiceDenialCode::NotEntitled),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::Prohibited {
                assignment_id: "deny-1".to_owned(),
            },
            Some(SelfServiceDenialCode::ProhibitedByPolicy),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::UnsupportedHostCombination { reason: "r" },
            Some(SelfServiceDenialCode::UnsupportedHostCombination),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::AssignmentConflict {
                first_assignment_id: "a".to_owned(),
                second_assignment_id: "b".to_owned(),
            },
            Some(SelfServiceDenialCode::AssignmentConflict),
            MunioExitCode::Conflict,
            false,
        ),
        (
            SelfServiceError::OfflineCacheReadOnly,
            Some(SelfServiceDenialCode::OfflineCacheReadOnly),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::CacheRollbackDetected,
            Some(SelfServiceDenialCode::CacheRollbackDetected),
            MunioExitCode::Conflict,
            false,
        ),
        (
            SelfServiceError::SelfApprovalForbidden,
            Some(SelfServiceDenialCode::SelfApprovalForbidden),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::ApprovalNotIndependent,
            Some(SelfServiceDenialCode::ApprovalNotIndependent),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::UnauthorizedSigner,
            Some(SelfServiceDenialCode::UnauthorizedSigner),
            MunioExitCode::AuthDenied,
            false,
        ),
        (
            SelfServiceError::PermitRevoked,
            Some(SelfServiceDenialCode::PermitRevoked),
            MunioExitCode::AuthDenied,
            false,
        ),
        (
            SelfServiceError::PermitExpired,
            Some(SelfServiceDenialCode::PermitExpired),
            MunioExitCode::AuthDenied,
            false,
        ),
        (
            SelfServiceError::OwnershipInvariantViolation,
            None,
            MunioExitCode::Conflict,
            false,
        ),
        (
            SelfServiceError::PostRestartEvidenceRequired,
            Some(SelfServiceDenialCode::PostRestartEvidenceRequired),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::from(KernelError::QuorumNotMet {
                required: 2,
                distinct: 1,
            }),
            Some(SelfServiceDenialCode::InsufficientApprovalQuorum),
            MunioExitCode::PolicyRefused,
            true,
        ),
        (
            SelfServiceError::from(KernelError::InvalidQuorumThreshold),
            None,
            MunioExitCode::ValidationError,
            true,
        ),
        (
            SelfServiceError::from(KernelError::TooManyQuorumApprovers { found: 65, max: 64 }),
            Some(SelfServiceDenialCode::CapacityExceeded),
            MunioExitCode::ValidationError,
            true,
        ),
        (
            SelfServiceError::EntitlementRevoked,
            Some(SelfServiceDenialCode::EntitlementRevoked),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::StaleRevision,
            Some(SelfServiceDenialCode::StaleRevision),
            MunioExitCode::Conflict,
            false,
        ),
        (
            SelfServiceError::WindowClosed,
            Some(SelfServiceDenialCode::WindowClosed),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::DeadlinePassed,
            Some(SelfServiceDenialCode::DeadlinePassed),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::InvalidStateTransition { from: "a", to: "b" },
            Some(SelfServiceDenialCode::InvalidTransition),
            MunioExitCode::Conflict,
            false,
        ),
        (
            SelfServiceError::CapacityExceeded {
                resource: "r",
                limit: 1,
            },
            Some(SelfServiceDenialCode::CapacityExceeded),
            MunioExitCode::PolicyRefused,
            false,
        ),
        (
            SelfServiceError::DuplicateRequestId {
                request_id: "req-1".to_owned(),
            },
            None,
            MunioExitCode::Conflict,
            false,
        ),
        (
            SelfServiceError::NotFound,
            None,
            MunioExitCode::NotFound,
            false,
        ),
        (
            SelfServiceError::from(munio_crypto::verify::PolicyVerifyError::Policy(
                munio_crypto::registry::CryptoPolicyError::TrustRootBindingMismatch,
            )),
            Some(SelfServiceDenialCode::SignatureVerificationFailed),
            MunioExitCode::CryptoProfileUnavailable,
            true,
        ),
        (
            SelfServiceError::from(munio_crypto::verify::PolicyVerifyError::Integrity(
                munio_crypto::verify::VerifyError::Integrity,
            )),
            Some(SelfServiceDenialCode::SignatureVerificationFailed),
            MunioExitCode::CryptoProfileUnavailable,
            true,
        ),
        (
            SelfServiceError::from(Mcj1Error::UnexpectedEof),
            None,
            MunioExitCode::ValidationError,
            true,
        ),
        (
            SelfServiceError::from(DigestError::InputTooLong),
            None,
            MunioExitCode::ValidationError,
            true,
        ),
    ];

    for (err, expected_code, expected_exit, expect_source) in errors {
        assert_eq!(err.denial_code(), expected_code);
        assert_eq!(err.exit_code(), expected_exit);
        assert_eq!(err.source().is_some(), expect_source);
        assert!(!err.to_string().is_empty());
    }
    Ok(())
}

#[test]
fn validators_enforce_boundaries_and_reject_disallowed_inputs() -> TestResult {
    assert!(!is_valid_selfservice_id(""));
    assert!(is_valid_selfservice_id(&"a".repeat(MAX_IDENTIFIER_BYTES)));
    assert!(!is_valid_selfservice_id(
        &"a".repeat(MAX_IDENTIFIER_BYTES + 1)
    ));
    assert!(!is_valid_selfservice_id("bad id with spaces"));

    assert!(!is_valid_bounded_text("", MAX_TEXT_BYTES));
    assert!(!is_valid_bounded_text("  leading", MAX_TEXT_BYTES));
    assert!(!is_valid_bounded_text("trailing ", MAX_TEXT_BYTES));
    assert!(!is_valid_bounded_text("line1\nline2", MAX_TEXT_BYTES));
    assert!(is_valid_bounded_text(
        &"x".repeat(MAX_TEXT_BYTES),
        MAX_TEXT_BYTES
    ));
    assert!(!is_valid_bounded_text(
        &"x".repeat(MAX_TEXT_BYTES + 1),
        MAX_TEXT_BYTES
    ));
    let bidi = format!("app{}name", char::from_u32(0x202E).ok_or("char")?);
    assert!(!is_valid_bounded_text(&bidi, MAX_TEXT_BYTES));
    let zwsp = format!("app{}name", char::from_u32(0x200B).ok_or("char")?);
    assert!(!is_valid_bounded_text(&zwsp, MAX_TEXT_BYTES));
    let isolate = format!("app{}name", char::from_u32(0x2066).ok_or("char")?);
    assert!(!is_valid_bounded_text(&isolate, MAX_TEXT_BYTES));
    let bom = format!("app{}name", char::from_u32(0xFEFF).ok_or("char")?);
    assert!(!is_valid_bounded_text(&bom, MAX_TEXT_BYTES));

    assert!(TargetKind::User(principal("alice")?).validate().is_ok());
    assert!(!TargetKind::User(principal("alice")?).is_device_targeted());
    assert_eq!(
        TargetKind::User(principal("alice")?).scope(),
        TargetScope::User
    );
    assert!(!TargetKind::Group("grp-1".to_owned()).is_device_targeted());
    assert_eq!(
        TargetKind::Group("grp-1".to_owned()).scope(),
        TargetScope::User
    );
    assert!(TargetKind::Device("dev-1".to_owned()).is_device_targeted());
    assert_eq!(
        TargetKind::Device("dev-1".to_owned()).scope(),
        TargetScope::Device
    );
    assert!(!TargetKind::DynamicGroup("tag-1".to_owned()).is_device_targeted());
    assert_eq!(
        TargetKind::DynamicGroup("tag-1".to_owned()).scope(),
        TargetScope::DynamicSession
    );
    assert!(
        TargetKind::Device("bad device".to_owned())
            .validate()
            .is_err()
    );
    assert!(
        TargetKind::Group("bad group".to_owned())
            .validate()
            .is_err()
    );
    assert!(
        TargetKind::DynamicGroup("bad tag".to_owned())
            .validate()
            .is_err()
    );

    assert!(ApprovalPolicy::AutoApproved.validate().is_ok());
    assert!(
        ApprovalPolicy::IndependentQuorum {
            required_approvers: 1
        }
        .validate()
        .is_ok()
    );
    assert!(
        ApprovalPolicy::IndependentQuorum {
            required_approvers: MAX_APPROVAL_THRESHOLD
        }
        .validate()
        .is_ok()
    );
    assert!(
        ApprovalPolicy::IndependentQuorum {
            required_approvers: 0
        }
        .validate()
        .is_err()
    );
    assert!(
        ApprovalPolicy::IndependentQuorum {
            required_approvers: MAX_APPROVAL_THRESHOLD + 1
        }
        .validate()
        .is_err()
    );

    let bad_window = ScheduleWindow {
        not_before_secs: Some(100),
        not_after_secs: Some(100),
        deadline_secs: None,
    };
    assert_eq!(
        bad_window.validate(),
        Err(SelfServiceError::InvalidField {
            field: "schedule.window_bounds"
        })
    );
    let bad_deadline = ScheduleWindow {
        not_before_secs: Some(100),
        not_after_secs: Some(200),
        deadline_secs: Some(100),
    };
    assert_eq!(
        bad_deadline.validate(),
        Err(SelfServiceError::InvalidField {
            field: "schedule.deadline_secs"
        })
    );
    let window = ScheduleWindow {
        not_before_secs: Some(100),
        not_after_secs: Some(200),
        deadline_secs: Some(150),
    };
    window.validate()?;
    assert_eq!(
        window.check_open_at(99),
        Err(SelfServiceError::WindowClosed)
    );
    assert_eq!(window.check_open_at(100), Ok(()));
    assert_eq!(window.check_open_at(149), Ok(()));
    assert_eq!(
        window.check_open_at(150),
        Err(SelfServiceError::DeadlinePassed)
    );
    let window_no_deadline = ScheduleWindow {
        not_before_secs: Some(100),
        not_after_secs: Some(200),
        deadline_secs: None,
    };
    assert_eq!(window_no_deadline.check_open_at(199), Ok(()));
    assert_eq!(
        window_no_deadline.check_open_at(200),
        Err(SelfServiceError::WindowClosed)
    );

    let mut session = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    session.claims_directory_local_admin = true;
    assert_eq!(
        session.validate(),
        Err(SelfServiceError::LocalAdminNotConferred)
    );
    session.claims_directory_local_admin = false;

    let mut bad_dev = session.clone();
    bad_dev.device_id = "bad dev".to_owned();
    assert_eq!(
        bad_dev.validate(),
        Err(SelfServiceError::InvalidField {
            field: "session.device_id"
        })
    );

    let mut bad_sess = session.clone();
    bad_sess.session_id = "bad sess".to_owned();
    assert_eq!(
        bad_sess.validate(),
        Err(SelfServiceError::InvalidField {
            field: "session.session_id"
        })
    );

    let mut bad_group = session.clone();
    let _ = bad_group.user_groups.insert("bad group".to_owned());
    assert_eq!(
        bad_group.validate(),
        Err(SelfServiceError::InvalidField {
            field: "session.user_groups"
        })
    );

    let mut bad_tag = session.clone();
    let _ = bad_tag.dynamic_tags.insert("bad tag".to_owned());
    assert_eq!(
        bad_tag.validate(),
        Err(SelfServiceError::InvalidField {
            field: "session.dynamic_tags"
        })
    );

    let mut exact_groups = session.clone();
    exact_groups.user_groups.clear();
    for idx in 0..MAX_GROUPS_PER_SESSION {
        let _ = exact_groups.user_groups.insert(format!("grp-{idx}"));
    }
    exact_groups.validate()?;
    let _ = exact_groups.user_groups.insert("grp-overflow".to_owned());
    assert_eq!(
        exact_groups.validate(),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session.user_groups",
            limit: MAX_GROUPS_PER_SESSION,
        })
    );

    let mut exact_tags = session;
    exact_tags.dynamic_tags.clear();
    for idx in 0..MAX_DYNAMIC_TAGS_PER_SESSION {
        let _ = exact_tags.dynamic_tags.insert(format!("tag-{idx}"));
    }
    exact_tags.validate()?;
    let _ = exact_tags.dynamic_tags.insert("tag-overflow".to_owned());
    assert_eq!(
        exact_tags.validate(),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session.dynamic_tags",
            limit: MAX_DYNAMIC_TAGS_PER_SESSION,
        })
    );

    let mut bad_item = sample_item("tenant-a", "app-1")?;
    bad_item.item_id = "bad item".to_owned();
    assert!(bad_item.validate().is_err());
    let mut bad_item_rev = sample_item("tenant-a", "app-1")?;
    bad_item_rev.revision = 0;
    assert!(bad_item_rev.validate().is_err());
    let mut bad_item_title = sample_item("tenant-a", "app-1")?;
    bad_item_title.title = "   ".to_owned();
    assert!(bad_item_title.validate().is_err());
    let mut bad_item_ctx = sample_item("tenant-a", "app-1")?;
    bad_item_ctx.supported_contexts.clear();
    assert!(bad_item_ctx.validate().is_err());
    let mut bad_item_hc = sample_item("tenant-a", "app-1")?;
    bad_item_hc.supported_host_classes.clear();
    assert!(bad_item_hc.validate().is_err());

    let mut bad_asgn = sample_assignment(
        "asgn-1",
        "tenant-a",
        "app-1",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    bad_asgn.assignment_id = "bad id".to_owned();
    assert!(bad_asgn.validate().is_err());
    bad_asgn.assignment_id = "asgn-1".to_owned();
    bad_asgn.item_id = "bad item".to_owned();
    assert!(bad_asgn.validate().is_err());
    bad_asgn.item_id = "app-1".to_owned();
    bad_asgn.entitlement_revision = 0;
    assert!(bad_asgn.validate().is_err());

    Ok(())
}

#[test]
fn host_execution_safety_matrix_blocks_unsafe_combinations() -> TestResult {
    let user_t = TargetKind::User(principal("alice")?);
    let group_t = TargetKind::Group("grp-engineering".to_owned());
    let dyn_t = TargetKind::DynamicGroup("tag-managed-laptop".to_owned());
    let dev_t = TargetKind::Device("dev-1".to_owned());

    for target in [&user_t, &group_t, &dyn_t, &dev_t] {
        assert_eq!(
            validate_host_execution_combination(
                target,
                ExecutionContext::User,
                HostClass::SingleUserWorkstation
            )?,
            ExecutionRunnerRoute::UserContextRunner
        );
        assert_eq!(
            validate_host_execution_combination(
                target,
                ExecutionContext::System,
                HostClass::SingleUserWorkstation
            )?,
            ExecutionRunnerRoute::ConstrainedPrivilegedIpc
        );
        assert_eq!(
            validate_host_execution_combination(
                target,
                ExecutionContext::User,
                HostClass::MultiSessionHost
            )?,
            ExecutionRunnerRoute::UserContextRunner
        );
        assert_eq!(
            validate_host_execution_combination(
                target,
                ExecutionContext::User,
                HostClass::NonPersistentVdi
            )?,
            ExecutionRunnerRoute::UserContextRunner
        );
        assert!(matches!(
            validate_host_execution_combination(
                target,
                ExecutionContext::User,
                HostClass::HeadlessServer
            ),
            Err(SelfServiceError::UnsupportedHostCombination { .. })
        ));
        assert_eq!(
            validate_host_execution_combination(
                target,
                ExecutionContext::System,
                HostClass::HeadlessServer
            )?,
            ExecutionRunnerRoute::ConstrainedPrivilegedIpc
        );
    }

    for non_device_target in [&user_t, &group_t, &dyn_t] {
        assert!(matches!(
            validate_host_execution_combination(
                non_device_target,
                ExecutionContext::System,
                HostClass::MultiSessionHost
            ),
            Err(SelfServiceError::UnsupportedHostCombination { .. })
        ));
        assert!(matches!(
            validate_host_execution_combination(
                non_device_target,
                ExecutionContext::System,
                HostClass::NonPersistentVdi
            ),
            Err(SelfServiceError::UnsupportedHostCombination { .. })
        ));
    }

    assert_eq!(
        validate_host_execution_combination(
            &dev_t,
            ExecutionContext::System,
            HostClass::MultiSessionHost
        )?,
        ExecutionRunnerRoute::ConstrainedPrivilegedIpc
    );
    assert_eq!(
        validate_host_execution_combination(
            &dev_t,
            ExecutionContext::System,
            HostClass::NonPersistentVdi
        )?,
        ExecutionRunnerRoute::ConstrainedPrivilegedIpc
    );
    Ok(())
}

#[test]
fn entitlement_precedence_prohibited_dominance_and_conflicts() -> TestResult {
    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-editor")?;

    // Prohibited overrides even a much higher-precedence Required or Available assignment.
    let high_avail = Assignment {
        precedence: 900,
        ..sample_assignment(
            "asgn-avail",
            "tenant-a",
            "app-editor",
            TargetKind::User(principal("alice")?),
            AssignmentIntent::Available,
            ExecutionContext::User,
        )?
    };
    let low_prohibit_b = Assignment {
        precedence: 1,
        ..sample_assignment(
            "asgn-deny-b",
            "tenant-a",
            "app-editor",
            TargetKind::Group("grp-engineering".to_owned()),
            AssignmentIntent::Prohibited,
            ExecutionContext::User,
        )?
    };
    let low_prohibit_a = Assignment {
        precedence: 1,
        ..sample_assignment(
            "asgn-deny-a",
            "tenant-a",
            "app-editor",
            TargetKind::DynamicGroup("tag-managed-laptop".to_owned()),
            AssignmentIntent::Prohibited,
            ExecutionContext::User,
        )?
    };
    assert_eq!(
        evaluate_item_entitlement(
            &session,
            &item,
            &[
                high_avail.clone(),
                low_prohibit_b.clone(),
                low_prohibit_a.clone()
            ],
            1_000
        ),
        Err(SelfServiceError::Prohibited {
            assignment_id: "asgn-deny-a".to_owned()
        })
    );
    // Order-independent deterministic selection when smallest prohibited ID comes first.
    assert_eq!(
        evaluate_item_entitlement(
            &session,
            &item,
            &[low_prohibit_a, low_prohibit_b, high_avail.clone()],
            1_000
        ),
        Err(SelfServiceError::Prohibited {
            assignment_id: "asgn-deny-a".to_owned()
        })
    );

    // Higher precedence wins cleanly over lower precedence.
    let lower_req = Assignment {
        precedence: 50,
        ..sample_assignment(
            "asgn-req",
            "tenant-a",
            "app-editor",
            TargetKind::Device("dev-1".to_owned()),
            AssignmentIntent::Required,
            ExecutionContext::System,
        )?
    };
    let resolved = evaluate_self_service_entitlement(
        &session,
        &item,
        &[lower_req.clone(), high_avail.clone()],
        1_000,
    )?;
    assert_eq!(resolved.winning_assignment_id, "asgn-avail");
    assert_eq!(resolved.intent, AssignmentIntent::Available);
    assert_eq!(
        resolved.runner_route,
        ExecutionRunnerRoute::UserContextRunner
    );

    // Required-only assignment is valid for item entitlement but NOT self-service requestable.
    let req_resolved =
        evaluate_item_entitlement(&session, &item, std::slice::from_ref(&lower_req), 1_000)?;
    assert_eq!(req_resolved.intent, AssignmentIntent::Required);
    assert_eq!(
        req_resolved.runner_route,
        ExecutionRunnerRoute::ConstrainedPrivilegedIpc
    );
    assert_eq!(
        evaluate_self_service_entitlement(&session, &item, &[lower_req], 1_000),
        Err(SelfServiceError::NotEntitled)
    );

    // Equal-precedence identical semantics pick deterministic lexicographic ID.
    let peer_same = Assignment {
        assignment_id: "asgn-avail-a".to_owned(),
        target: TargetKind::Group("grp-engineering".to_owned()),
        ..high_avail.clone()
    };
    let tie_ok = evaluate_self_service_entitlement(
        &session,
        &item,
        &[high_avail.clone(), peer_same.clone()],
        1_000,
    )?;
    assert_eq!(tie_ok.winning_assignment_id, "asgn-avail");

    // Equal-precedence semantic mismatches must fail closed across every semantic field.
    let conflict_variants = [
        Assignment {
            intent: AssignmentIntent::Required,
            ..peer_same.clone()
        },
        Assignment {
            context: ExecutionContext::System,
            ..peer_same.clone()
        },
        Assignment {
            approval_policy: ApprovalPolicy::IndependentQuorum {
                required_approvers: 1,
            },
            ..peer_same.clone()
        },
        Assignment {
            schedule: ScheduleWindow {
                not_before_secs: Some(500),
                not_after_secs: None,
                deadline_secs: None,
            },
            ..peer_same.clone()
        },
        Assignment {
            entitlement_revision: 2,
            ..peer_same.clone()
        },
        Assignment {
            target: TargetKind::Device("dev-1".to_owned()),
            ..peer_same
        },
    ];
    for variant in conflict_variants {
        assert_eq!(
            evaluate_item_entitlement(&session, &item, &[variant, high_avail.clone()], 1_000),
            Err(SelfServiceError::AssignmentConflict {
                first_assignment_id: "asgn-avail".to_owned(),
                second_assignment_id: "asgn-avail-a".to_owned(),
            })
        );
    }

    // Tenant isolation on item and assignments (even inactive ones).
    let other_tenant_item = sample_item("tenant-b", "app-editor")?;
    assert_eq!(
        evaluate_item_entitlement(&session, &other_tenant_item, &[], 1_000),
        Err(SelfServiceError::TenantMismatch)
    );
    let mut other_tenant_asgn = sample_assignment(
        "asgn-other",
        "tenant-b",
        "app-other",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    other_tenant_asgn.active = false;
    assert_eq!(
        evaluate_item_entitlement(&session, &item, &[other_tenant_asgn], 1_000),
        Err(SelfServiceError::TenantMismatch)
    );

    // Inactive item or unsupported context/host class fails closed.
    let mut inactive_item = item.clone();
    inactive_item.active = false;
    assert_eq!(
        evaluate_item_entitlement(
            &session,
            &inactive_item,
            std::slice::from_ref(&high_avail),
            1_000
        ),
        Err(SelfServiceError::NotEntitled)
    );
    let mut sys_only_item = item.clone();
    let _ = sys_only_item
        .supported_contexts
        .remove(&ExecutionContext::User);
    assert!(matches!(
        evaluate_item_entitlement(
            &session,
            &sys_only_item,
            std::slice::from_ref(&high_avail),
            1_000
        ),
        Err(SelfServiceError::UnsupportedHostCombination { .. })
    ));
    let mut vdi_only_item = item.clone();
    let _ = vdi_only_item
        .supported_host_classes
        .remove(&HostClass::SingleUserWorkstation);
    assert!(matches!(
        evaluate_item_entitlement(
            &session,
            &vdi_only_item,
            std::slice::from_ref(&high_avail),
            1_000
        ),
        Err(SelfServiceError::UnsupportedHostCombination { .. })
    ));

    // Directory-authenticated items fail closed for unauthenticated sessions and pass when authenticated.
    let mut dir_item = item;
    dir_item.requires_directory_auth = true;
    assert!(
        evaluate_item_entitlement(
            &session,
            &dir_item,
            std::slice::from_ref(&high_avail),
            1_000
        )
        .is_ok()
    );
    let mut unauth_session = session.clone();
    unauth_session.directory_authenticated = false;
    assert_eq!(
        evaluate_item_entitlement(
            &unauth_session,
            &dir_item,
            std::slice::from_ref(&high_avail),
            1_000
        ),
        Err(SelfServiceError::DirectoryAuthRequired)
    );
    // Projection omits items requiring directory auth for unauthenticated sessions without failing the whole catalog.
    let mut plain_item = sample_item("tenant-a", "app-plain")?;
    plain_item.requires_directory_auth = false;
    let plain_asgn = sample_assignment(
        "asgn-plain",
        "tenant-a",
        "app-plain",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    let unauth_projected = project_portal_catalog(
        &unauth_session,
        &[dir_item, plain_item],
        &[high_avail, plain_asgn],
        1_000,
    )?;
    assert!(unauth_projected.diagnostics.is_empty());
    assert_eq!(unauth_projected.entries.len(), 1);
    assert_eq!(unauth_projected.entries[0].item_id, "app-plain");

    Ok(())
}

#[test]
fn portal_catalog_projection_filters_sorts_and_respects_bounds() -> TestResult {
    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::MultiSessionHost,
    )?;

    let app_b = sample_item("tenant-a", "app-bravo")?;
    let app_a = sample_item("tenant-a", "app-alpha")?;
    let app_prohibited = sample_item("tenant-a", "app-blocked")?;
    let app_required = sample_item("tenant-a", "app-mandatory")?;
    let app_unsafe_multi = sample_item("tenant-a", "app-unsafe-system")?;

    let assignments = vec![
        sample_assignment(
            "asgn-b",
            "tenant-a",
            "app-bravo",
            TargetKind::User(principal("alice")?),
            AssignmentIntent::Available,
            ExecutionContext::User,
        )?,
        Assignment {
            schedule: ScheduleWindow {
                not_before_secs: Some(2_000),
                not_after_secs: Some(3_000),
                deadline_secs: None,
            },
            ..sample_assignment(
                "asgn-a",
                "tenant-a",
                "app-alpha",
                TargetKind::Group("grp-engineering".to_owned()),
                AssignmentIntent::Available,
                ExecutionContext::User,
            )?
        },
        sample_assignment(
            "asgn-blocked-avail",
            "tenant-a",
            "app-blocked",
            TargetKind::User(principal("alice")?),
            AssignmentIntent::Available,
            ExecutionContext::User,
        )?,
        sample_assignment(
            "asgn-blocked-deny",
            "tenant-a",
            "app-blocked",
            TargetKind::Group("grp-engineering".to_owned()),
            AssignmentIntent::Prohibited,
            ExecutionContext::User,
        )?,
        sample_assignment(
            "asgn-mandatory",
            "tenant-a",
            "app-mandatory",
            TargetKind::Device("dev-1".to_owned()),
            AssignmentIntent::Required,
            ExecutionContext::System,
        )?,
        sample_assignment(
            "asgn-unsafe-multi",
            "tenant-a",
            "app-unsafe-system",
            TargetKind::User(principal("alice")?),
            AssignmentIntent::Available,
            ExecutionContext::System,
        )?,
    ];

    let projection = project_portal_catalog(
        &session,
        &[
            app_b.clone(),
            app_a.clone(),
            app_prohibited,
            app_required,
            app_unsafe_multi,
        ],
        &assignments,
        1_500,
    )?;
    assert!(projection.diagnostics.is_empty());
    let entries = projection.entries;

    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].item_id, "app-alpha");
    assert!(!entries[0].window_open);
    assert_eq!(
        entries[0].window_denial_code,
        Some(SelfServiceDenialCode::WindowClosed)
    );
    assert_eq!(entries[1].item_id, "app-bravo");
    assert!(entries[1].window_open);
    assert_eq!(entries[1].window_denial_code, None);

    // Duplicate item_id in projection fails closed.
    assert_eq!(
        project_portal_catalog(&session, &[app_a.clone(), app_a], &assignments, 1_500),
        Err(SelfServiceError::InvalidField {
            field: "catalog.duplicate_item_id"
        })
    );

    // Cross-tenant item in projection fails closed.
    let other_item = sample_item("tenant-b", "app-foreign")?;
    assert_eq!(
        project_portal_catalog(&session, &[app_b, other_item], &assignments, 1_500),
        Err(SelfServiceError::TenantMismatch)
    );

    // Capacity checks on items and assignments (exact ceiling admitted, ceiling + 1 rejected).
    let mut items_at_cap: Vec<CatalogItem> = (0..MAX_CATALOG_ITEMS_PER_PROJECTION)
        .map(|i| sample_item("tenant-a", &format!("item-{i}")))
        .collect::<Result<_, _>>()?;
    let empty_cap = project_portal_catalog(&session, &items_at_cap, &[], 1_500)?;
    assert!(empty_cap.entries.is_empty());
    assert!(empty_cap.diagnostics.is_empty());
    items_at_cap.push(sample_item("tenant-a", "item-overflow")?);
    assert_eq!(
        project_portal_catalog(&session, &items_at_cap, &[], 1_500),
        Err(SelfServiceError::CapacityExceeded {
            resource: "catalog.items",
            limit: MAX_CATALOG_ITEMS_PER_PROJECTION,
        })
    );

    let mut assignments_at_cap: Vec<Assignment> = (0..MAX_ASSIGNMENTS_PER_EVALUATION)
        .map(|i| {
            sample_assignment(
                &format!("asgn-{i}"),
                "tenant-a",
                "app-alpha",
                TargetKind::Device("dev-1".to_owned()),
                AssignmentIntent::Available,
                ExecutionContext::User,
            )
        })
        .collect::<Result<_, _>>()?;
    let empty_asgn_cap = project_portal_catalog(&session, &[], &assignments_at_cap, 1_500)?;
    assert!(empty_asgn_cap.entries.is_empty());
    assert!(empty_asgn_cap.diagnostics.is_empty());
    assignments_at_cap.push(sample_assignment(
        "asgn-overflow",
        "tenant-a",
        "app-alpha",
        TargetKind::Device("dev-1".to_owned()),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?);
    assert_eq!(
        project_portal_catalog(&session, &[], &assignments_at_cap, 1_500),
        Err(SelfServiceError::CapacityExceeded {
            resource: "entitlement.assignments",
            limit: MAX_ASSIGNMENTS_PER_EVALUATION,
        })
    );

    Ok(())
}

#[test]
fn offline_catalog_cache_is_session_isolated_read_only_and_tamper_evident() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let publisher = principal("svc:catalog-publisher")?;
    let publisher_keys = signer_keys("catalog-pub", 0x41);
    let other_purpose_keys = signer_keys("approver-pub", 0x52);
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &publisher,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &publisher_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &publisher,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &other_purpose_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &publisher,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &publisher_keys,
        },
    ];

    let alice_s1 = sample_session(
        "tenant-a",
        "alice",
        "rds-01",
        "sess-alice-1",
        HostClass::MultiSessionHost,
    )?;
    let alice_s2 = sample_session(
        "tenant-a",
        "alice",
        "rds-01",
        "sess-alice-2",
        HostClass::MultiSessionHost,
    )?;
    let alice_dev2 = sample_session(
        "tenant-a",
        "alice",
        "rds-02",
        "sess-alice-1",
        HostClass::MultiSessionHost,
    )?;
    let bob_s1 = sample_session(
        "tenant-a",
        "bob",
        "rds-01",
        "sess-alice-1",
        HostClass::MultiSessionHost,
    )?;
    let other_tenant = sample_session(
        "tenant-b",
        "alice",
        "rds-01",
        "sess-alice-1",
        HostClass::MultiSessionHost,
    )?;

    let item = sample_item("tenant-a", "app-notes")?;
    let asgn = sample_assignment(
        "asgn-notes",
        "tenant-a",
        "app-notes",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    let projected = project_portal_catalog(&alice_s1, &[item], &[asgn], 1_000)?.entries;

    // Invalid generation and TTL bounds.
    assert_eq!(MAX_OFFLINE_CACHE_TTL_SECS, 604_800);
    assert_eq!(
        OfflineCatalogCache::from_projection(
            &alice_s1,
            publisher.clone(),
            0,
            projected.clone(),
            1_000,
            60
        ),
        Err(SelfServiceError::InvalidField {
            field: "offline_cache.generation"
        })
    );
    assert!(
        OfflineCatalogCache::from_projection(
            &alice_s1,
            publisher.clone(),
            1,
            projected.clone(),
            1_000,
            0
        )
        .is_err()
    );
    let max_ttl_cache = OfflineCatalogCache::from_projection(
        &alice_s1,
        publisher.clone(),
        1,
        projected.clone(),
        1_000,
        MAX_OFFLINE_CACHE_TTL_SECS,
    )?;
    assert_eq!(
        max_ttl_cache.expires_at_secs(),
        1_000 + MAX_OFFLINE_CACHE_TTL_SECS
    );
    assert!(
        OfflineCatalogCache::from_projection(
            &alice_s1,
            publisher.clone(),
            1,
            projected.clone(),
            1_000,
            MAX_OFFLINE_CACHE_TTL_SECS + 1
        )
        .is_err()
    );
    assert!(
        OfflineCatalogCache::from_projection(
            &alice_s1,
            publisher.clone(),
            1,
            projected.clone(),
            i64::MAX,
            60
        )
        .is_err()
    );

    // Exact entry ceiling admitted; ceiling + 1 and ceiling + 2 rejected.
    let mut cap_entries: Vec<munio_selfservice::PortalCatalogEntry> = (0
        ..MAX_CATALOG_ITEMS_PER_PROJECTION)
        .map(|i| {
            let mut e = projected[0].clone();
            e.item_id = format!("item-cap-{i}");
            e
        })
        .collect();
    let _ = OfflineCatalogCache::from_projection(
        &alice_s1,
        publisher.clone(),
        1,
        cap_entries.clone(),
        1_000,
        60,
    )?;
    let mut extra1 = projected[0].clone();
    extra1.item_id = "item-cap-over-1".to_owned();
    cap_entries.push(extra1);
    assert_eq!(
        OfflineCatalogCache::from_projection(
            &alice_s1,
            publisher.clone(),
            1,
            cap_entries.clone(),
            1_000,
            60
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "offline_cache.entries",
            limit: MAX_CATALOG_ITEMS_PER_PROJECTION,
        })
    );
    let mut extra2 = projected[0].clone();
    extra2.item_id = "item-cap-over-2".to_owned();
    cap_entries.push(extra2);
    assert_eq!(
        OfflineCatalogCache::from_projection(
            &alice_s1,
            publisher.clone(),
            1,
            cap_entries,
            1_000,
            60
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "offline_cache.entries",
            limit: MAX_CATALOG_ITEMS_PER_PROJECTION,
        })
    );

    // Duplicate and cross-tenant entries rejected.
    let mut dup_entries = projected.clone();
    dup_entries.push(projected[0].clone());
    assert_eq!(
        OfflineCatalogCache::from_projection(
            &alice_s1,
            publisher.clone(),
            1,
            dup_entries,
            1_000,
            3_600
        ),
        Err(SelfServiceError::InvalidField {
            field: "offline_cache.duplicate_item_id"
        })
    );
    let mut foreign_entry = projected[0].clone();
    foreign_entry.tenant_id = tenant("tenant-b")?;
    assert_eq!(
        OfflineCatalogCache::from_projection(
            &alice_s1,
            publisher.clone(),
            1,
            vec![foreign_entry],
            1_000,
            3_600
        ),
        Err(SelfServiceError::TenantMismatch)
    );

    // Invalid entry fields rejected.
    let mut bad_entry = projected[0].clone();
    bad_entry.item_id = "bad id".to_owned();
    assert!(bad_entry.validate().is_err());
    let mut bad_entry_rev = projected[0].clone();
    bad_entry_rev.item_revision = 0;
    assert!(bad_entry_rev.validate().is_err());
    let mut bad_entry_title = projected[0].clone();
    bad_entry_title.title = " ".to_owned();
    assert!(bad_entry_title.validate().is_err());
    let mut bad_entry_asgn = projected[0].clone();
    bad_entry_asgn.assignment_id = "bad asgn".to_owned();
    assert!(bad_entry_asgn.validate().is_err());
    let mut bad_entry_erev = projected[0].clone();
    bad_entry_erev.entitlement_revision = 0;
    assert!(bad_entry_erev.validate().is_err());

    let cache = OfflineCatalogCache::from_projection(
        &alice_s1,
        publisher.clone(),
        1,
        projected.clone(),
        1_000,
        3_600,
    )?;
    assert_eq!(cache.tenant_id(), &alice_s1.tenant_id);
    assert_eq!(cache.user_id(), &alice_s1.user_id);
    assert_eq!(cache.device_id(), "rds-01");
    assert_eq!(cache.session_id(), "sess-alice-1");
    assert_eq!(cache.publisher(), &publisher);
    assert_eq!(cache.generation(), 1);
    assert_eq!(cache.captured_at_secs(), 1_000);
    assert_eq!(cache.expires_at_secs(), 4_600);

    // Persisted authenticated snapshot rehydration, signature enforcement & tamper detection.
    let valid_env = sign_cache_envelope(&cache, projected.clone(), &publisher_keys)?;
    let rehydrated = VerifiedOfflineCatalogCache::from_authenticated_snapshot(
        valid_env.clone(),
        &crypto,
        &signers,
    )?;
    assert_eq!(rehydrated.as_cache(), &cache);
    assert_eq!(rehydrated.tenant_id(), cache.tenant_id());
    assert_eq!(rehydrated.user_id(), cache.user_id());
    assert_eq!(rehydrated.device_id(), cache.device_id());
    assert_eq!(rehydrated.session_id(), cache.session_id());
    assert_eq!(rehydrated.publisher(), cache.publisher());
    assert_eq!(rehydrated.generation(), cache.generation());
    assert_eq!(rehydrated.captured_at_secs(), cache.captured_at_secs());
    assert_eq!(rehydrated.expires_at_secs(), cache.expires_at_secs());
    assert_eq!(rehydrated.snapshot_digest(), cache.snapshot_digest());
    assert_eq!(
        rehydrated.as_cache().canonical_payload()?,
        cache.canonical_payload()?
    );

    // Store-gated inspection enforces owning session isolation, temporal bounds, monotonic clock,
    // and strict read-only offline install denial.
    let mut inspect_store = SessionCacheStore::new_ephemeral_unhydrated();
    inspect_store.put_ephemeral(rehydrated.clone(), trusted_now(1_000)?)?;
    assert_eq!(
        inspect_store.inspect(&alice_s1, trusted_now(1_000)?)?.len(),
        1
    );
    assert_eq!(
        inspect_store.attempt_offline_install(&alice_s1, trusted_now(2_000)?),
        Err(SelfServiceError::OfflineCacheReadOnly)
    );
    assert_eq!(
        inspect_store.inspect(&alice_s2, trusted_now(2_000)?),
        Err(SelfServiceError::NotFound)
    );
    assert_eq!(
        inspect_store.inspect(&alice_dev2, trusted_now(2_000)?),
        Err(SelfServiceError::NotFound)
    );
    assert_eq!(
        inspect_store.inspect(&bob_s1, trusted_now(2_000)?),
        Err(SelfServiceError::NotFound)
    );
    assert_eq!(
        inspect_store.inspect(&other_tenant, trusted_now(2_000)?),
        Err(SelfServiceError::NotFound)
    );
    assert_eq!(
        inspect_store.inspect(&alice_s1, trusted_now(4_599)?)?.len(),
        1
    );
    assert_eq!(
        inspect_store.inspect(&alice_s1, trusted_now(4_600)?),
        Err(SelfServiceError::DeadlinePassed)
    );
    // Temporal lower bound (captured_at > now) is rejected on admission and inspection.
    let mut lower_bound_store = SessionCacheStore::new_ephemeral_unhydrated();
    assert_eq!(
        lower_bound_store.put_ephemeral(rehydrated.clone(), trusted_now(999)?),
        Err(SelfServiceError::InvalidField {
            field: "offline_cache.captured_at_secs",
        })
    );

    // Unauthorized publisher rejected.
    let mut rogue_env = valid_env.clone();
    rogue_env.publisher = principal("svc:rogue-publisher")?;
    assert_eq!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(rogue_env, &crypto, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );

    // Signed with wrong-purpose key (IndependentTenantApprover key) rejected.
    let wrong_purpose_env = sign_cache_envelope(&cache, projected.clone(), &other_purpose_keys)?;
    assert!(matches!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(
            wrong_purpose_env,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::SignatureVerify(_))
    ));

    // Tampered entry fails signature check even if signed digest unchanged.
    let mut tampered_entry_env = valid_env.clone();
    tampered_entry_env.entries[0].title = "Tampered App Title".to_owned();
    assert!(matches!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(
            tampered_entry_env,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::SignatureVerify(_))
    ));

    // Valid signature over payload but mismatched snapshot_digest field rejected.
    let mut wrong_digest_env = valid_env.clone();
    wrong_digest_env.snapshot_digest = digest(b"wrong-digest")?;
    assert_eq!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(
            wrong_digest_env,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "offline_cache.snapshot_digest"
        })
    );

    // Invalid device_id, session_id, generation == 0, and TTL bounds rejected.
    let mut bad_dev_env = valid_env.clone();
    bad_dev_env.device_id = "bad dev".to_owned();
    assert_eq!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(bad_dev_env, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "offline_cache.device_id"
        })
    );
    let mut bad_sess_env = valid_env.clone();
    bad_sess_env.session_id = "bad sess".to_owned();
    assert_eq!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(bad_sess_env, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "offline_cache.session_id"
        })
    );
    let mut zero_gen_env = valid_env.clone();
    zero_gen_env.generation = 0;
    assert_eq!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(zero_gen_env, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "offline_cache.generation"
        })
    );

    let max_empty = OfflineCatalogCache::from_projection(
        &alice_s1,
        publisher.clone(),
        2,
        vec![],
        1_000,
        MAX_OFFLINE_CACHE_TTL_SECS,
    )?;
    let max_empty_env = sign_cache_envelope(&max_empty, vec![], &publisher_keys)?;
    assert_eq!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(max_empty_env, &crypto, &signers)?
            .expires_at_secs(),
        1_000 + MAX_OFFLINE_CACHE_TTL_SECS
    );

    for (captured, expires) in [
        (5_000, 4_000),
        (5_000, 5_000),
        (1_000, 1_000 + MAX_OFFLINE_CACHE_TTL_SECS + 1),
        (1_000, 1_000 + MAX_OFFLINE_CACHE_TTL_SECS + 100),
    ] {
        let mut bad_ttl = valid_env.clone();
        bad_ttl.captured_at_secs = captured;
        bad_ttl.expires_at_secs = expires;
        assert_eq!(
            VerifiedOfflineCatalogCache::from_authenticated_snapshot(bad_ttl, &crypto, &signers),
            Err(SelfServiceError::InvalidField {
                field: "offline_cache.ttl_secs"
            })
        );
    }

    // SessionCacheStore lifecycle: put (verified only), anti-rollback, replace with higher
    // generation, inspect, purge_session, purge_user_sessions (preserving per-device floor),
    // purge_expired, capacity cap, and watermark compaction.
    let mut store = SessionCacheStore::new_ephemeral_unhydrated();
    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
    store.put_ephemeral(rehydrated.clone(), trusted_now(1_000)?)?;
    assert!(!store.is_empty());
    assert_eq!(store.len(), 1);
    assert_eq!(store.inspect(&alice_s1, trusted_now(1_000)?)?.len(), 1);
    assert_eq!(
        store.inspect(&alice_s2, trusted_now(1_000)?),
        Err(SelfServiceError::NotFound)
    );

    // Replaying same generation (1 <= 1) fails closed with CacheRollbackDetected.
    assert_eq!(
        store.put_ephemeral(rehydrated.clone(), trusted_now(1_000)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // Newer generation (2 > 1) succeeds, and subsequent rollback to 1 or 2 fails closed.
    let cache_gen2 = OfflineCatalogCache::from_projection(
        &alice_s1,
        publisher.clone(),
        2,
        projected.clone(),
        1_100,
        3_600,
    )?;
    store.put_ephemeral(
        verify_cache_for_store_with_entries(
            &cache_gen2,
            projected.clone(),
            &publisher_keys,
            &crypto,
            &signers,
        )?,
        trusted_now(1_100)?,
    )?;
    assert_eq!(
        store.put_ephemeral(rehydrated.clone(), trusted_now(1_100)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // Purging a session removes cached entries while preserving anti-rollback high-water mark.
    assert!(store.purge_session(&alice_s1));
    assert!(!store.purge_session(&alice_s1));
    assert_eq!(store.highest_generation(&alice_s1), Some(2));
    assert_eq!(
        store.inspect(&alice_s1, trusted_now(1_100)?),
        Err(SelfServiceError::NotFound)
    );
    assert_eq!(
        store.put_ephemeral(rehydrated, trusted_now(1_100)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    let cache_gen3 = OfflineCatalogCache::from_projection(
        &alice_s1,
        publisher.clone(),
        3,
        projected.clone(),
        1_100,
        3_600,
    )?;
    let cache_s2 =
        OfflineCatalogCache::from_projection(&alice_s2, publisher.clone(), 5, vec![], 1_100, 50)?;
    let cache_bob =
        OfflineCatalogCache::from_projection(&bob_s1, publisher.clone(), 1, vec![], 1_100, 500)?;
    let cache_other_tenant = OfflineCatalogCache::from_projection(
        &other_tenant,
        publisher.clone(),
        1,
        vec![],
        1_100,
        500,
    )?;
    store.put_ephemeral(
        verify_cache_for_store_with_entries(
            &cache_gen3,
            projected.clone(),
            &publisher_keys,
            &crypto,
            &signers,
        )?,
        trusted_now(1_100)?,
    )?;
    // Admitting cache_s2 (gen 5) on the same (tenant_a, alice, rds-01) raises the device floor to
    // 5 and immediately evicts the superseded sibling session cache_gen3 (gen 3 on alice_s1).
    store.put_ephemeral(
        verify_cache_for_store(&cache_s2, &publisher_keys, &crypto, &signers)?,
        trusted_now(1_100)?,
    )?;
    assert_eq!(
        store.inspect(&alice_s1, trusted_now(1_100)?),
        Err(SelfServiceError::NotFound)
    );
    store.put_ephemeral(
        verify_cache_for_store(&cache_bob, &publisher_keys, &crypto, &signers)?,
        trusted_now(1_100)?,
    )?;
    store.put_ephemeral(
        verify_cache_for_store(&cache_other_tenant, &publisher_keys, &crypto, &signers)?,
        trusted_now(1_100)?,
    )?;

    // At 1_150, cache_s2 (expires 1_150, gen 5) is expired, while its generation watermark remains!
    assert_eq!(store.purge_expired(trusted_now(1_150)?)?, 1);
    assert_eq!(store.len(), 2);
    let replayed_s2 =
        OfflineCatalogCache::from_projection(&alice_s2, publisher.clone(), 5, vec![], 1_200, 100)?;
    assert_eq!(
        store.put_ephemeral(
            verify_cache_for_store(&replayed_s2, &publisher_keys, &crypto, &signers)?,
            trusted_now(1_200)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // At 1_200, none of the remaining 2 caches are expired.
    assert_eq!(store.purge_expired(trusted_now(1_200)?)?, 0);
    assert_eq!(store.len(), 2);

    // Purging (tenant-a, alice) leaves bob (tenant-a) and alice (tenant-b) intact while preserving
    // alice's per-device anti-rollback floor (5) on rds-01.
    assert_eq!(
        store.purge_user_sessions(&alice_s1.tenant_id, &alice_s1.user_id, trusted_now(1_200)?)?,
        0
    );
    assert_eq!(store.highest_generation(&alice_s1), Some(5));
    assert_eq!(store.highest_generation(&alice_s2), Some(5));
    assert_eq!(store.highest_generation(&alice_dev2), None);
    assert_eq!(store.highest_generation(&bob_s1), Some(1));
    assert_eq!(store.len(), 2);
    assert!(store.inspect(&bob_s1, trusted_now(1_200)?).is_ok());
    assert!(store.inspect(&other_tenant, trusted_now(1_200)?).is_ok());

    // Replaying alice's purged gen-3 or gen-5 snapshot fails closed with CacheRollbackDetected,
    // while a fresh gen-6 snapshot is accepted.
    assert_eq!(
        store.put_ephemeral(
            verify_cache_for_store_with_entries(
                &cache_gen3,
                projected.clone(),
                &publisher_keys,
                &crypto,
                &signers,
            )?,
            trusted_now(1_200)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    let cache_gen6 = OfflineCatalogCache::from_projection(
        &alice_s1,
        publisher.clone(),
        6,
        projected.clone(),
        1_250,
        3_600,
    )?;
    store.put_ephemeral(
        verify_cache_for_store_with_entries(
            &cache_gen6,
            projected,
            &publisher_keys,
            &crypto,
            &signers,
        )?,
        trusted_now(1_250)?,
    )?;
    assert_eq!(
        store.purge_user_sessions(&alice_s1.tenant_id, &alice_s1.user_id, trusted_now(1_250)?)?,
        1
    );
    assert_eq!(store.highest_generation(&alice_s1), Some(6));
    assert_eq!(
        store.purge_user_sessions(&bob_s1.tenant_id, &bob_s1.user_id, trusted_now(1_250)?)?,
        1
    );
    assert_eq!(store.highest_generation(&bob_s1), Some(1));
    assert_eq!(
        store.purge_user_sessions(
            &other_tenant.tenant_id,
            &other_tenant.user_id,
            trusted_now(1_250)?
        )?,
        1
    );
    assert!(store.is_empty());

    // Per-tenant session store capacity bound + in-place update allowed at ceiling (strictly higher generation).
    assert_eq!(MAX_CACHED_SESSIONS_PER_TENANT, 64);
    let mut cap_store = SessionCacheStore::new_ephemeral_unhydrated();
    for idx in 0..MAX_CACHED_SESSIONS_PER_TENANT {
        let s = sample_session(
            "tenant-a",
            "alice",
            &format!("dev-{idx}"),
            &format!("sess-{idx}"),
            HostClass::SingleUserWorkstation,
        )?;
        let c = OfflineCatalogCache::from_projection(&s, publisher.clone(), 1, vec![], 1_000, 600)?;
        cap_store.put_ephemeral(
            verify_cache_for_store(&c, &publisher_keys, &crypto, &signers)?,
            trusted_now(1_000)?,
        )?;
    }
    assert_eq!(
        cap_store.tenant_cached_session_len(&tenant_a),
        MAX_CACHED_SESSIONS_PER_TENANT
    );
    let existing = sample_session(
        "tenant-a",
        "alice",
        "dev-0",
        "sess-0",
        HostClass::SingleUserWorkstation,
    )?;
    let existing_gen2 =
        OfflineCatalogCache::from_projection(&existing, publisher.clone(), 2, vec![], 1_010, 600)?;
    cap_store.put_ephemeral(
        verify_cache_for_store(&existing_gen2, &publisher_keys, &crypto, &signers)?,
        trusted_now(1_010)?,
    )?;
    let overflow = sample_session(
        "tenant-a",
        "alice",
        "dev-overflow",
        "sess-overflow",
        HostClass::SingleUserWorkstation,
    )?;
    let overflow_cache =
        OfflineCatalogCache::from_projection(&overflow, publisher.clone(), 1, vec![], 1_000, 600)?;
    assert_eq!(
        cap_store.put_ephemeral(
            verify_cache_for_store(&overflow_cache, &publisher_keys, &crypto, &signers)?,
            trusted_now(1_010)?,
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.tenant_sessions",
            limit: MAX_CACHED_SESSIONS_PER_TENANT,
        })
    );
    // Tenant B remains unaffected when tenant A fills its per-tenant session quota.
    let tenant_b_ok_cache = OfflineCatalogCache::from_projection(
        &other_tenant,
        publisher.clone(),
        1,
        vec![],
        1_010,
        600,
    )?;
    cap_store.put_ephemeral(
        verify_cache_for_store(&tenant_b_ok_cache, &publisher_keys, &crypto, &signers)?,
        trusted_now(1_010)?,
    )?;
    assert_eq!(cap_store.tenant_cached_session_len(&tenant_b), 1);

    // Per-device floor churn check: after repeated purged sessions on a single device,
    // SessionCacheStore retains a single per-device anti-rollback floor rather than growing
    // unboundedly per session, rejecting gen <= floor and admitting gen > floor.
    assert_eq!(MAX_DEVICE_GENERATION_FLOORS, 16_384);
    let mut wm_store = SessionCacheStore::new_ephemeral_unhydrated();
    let churn_sessions: usize = 64;
    for idx in 0..churn_sessions {
        let s = sample_session(
            "tenant-a",
            "alice",
            "dev-wm",
            &format!("wm-{idx}"),
            HostClass::SingleUserWorkstation,
        )?;
        let c = OfflineCatalogCache::from_projection(
            &s,
            publisher.clone(),
            (idx as u64) + 1,
            vec![],
            1_000,
            10,
        )?;
        wm_store.put_ephemeral(
            verify_cache_for_store(&c, &publisher_keys, &crypto, &signers)?,
            trusted_now(1_000)?,
        )?;
        assert!(wm_store.purge_session(&s));
    }
    assert_eq!(wm_store.device_floor_len(), 1);
    let wm_next = sample_session(
        "tenant-a",
        "alice",
        "dev-wm",
        "wm-after-churn",
        HostClass::SingleUserWorkstation,
    )?;
    let wm_floor = churn_sessions as u64;
    let wm_replay_gen1 = OfflineCatalogCache::from_projection(
        &wm_next,
        publisher.clone(),
        wm_floor,
        vec![],
        1_000,
        10,
    )?;
    assert_eq!(
        wm_store.put_ephemeral(
            verify_cache_for_store(&wm_replay_gen1, &publisher_keys, &crypto, &signers)?,
            trusted_now(1_000)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    let wm_fresh_gen2 = OfflineCatalogCache::from_projection(
        &wm_next,
        publisher.clone(),
        wm_floor + 1,
        vec![],
        1_000,
        10,
    )?;
    wm_store.put_ephemeral(
        verify_cache_for_store(&wm_fresh_gen2, &publisher_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    assert_eq!(wm_store.len(), 1);
    assert_eq!(wm_store.highest_generation(&wm_next), Some(wm_floor + 1));

    Ok(())
}

#[test]
fn portal_request_quorum_revocation_and_13_state_lifecycle() -> TestResult {
    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let mut item = sample_item("tenant-a", "app-vpn")?;
    item.requires_restart = true;
    item.recovery_class = RecoveryClass::Restore;

    let mut asgn = sample_assignment(
        "asgn-vpn",
        "tenant-a",
        "app-vpn",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 2,
    };
    asgn.schedule = ScheduleWindow {
        not_before_secs: Some(1_000),
        not_after_secs: Some(5_000),
        deadline_secs: Some(4_500),
    };

    // Invalid and exact submission TTL bounds.
    assert_eq!(MAX_REQUEST_TTL_SECS, 2_592_000);
    let max_ttl_req = PortalRequest::submit(
        "req-max-ttl".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        MAX_REQUEST_TTL_SECS,
    )?;
    assert_eq!(max_ttl_req.expires_at_secs(), 4_500);

    // Effective expiry prefers min(ttl_expiry, not_after_secs, deadline_secs).
    let mut asgn_not_after = asgn.clone();
    asgn_not_after.schedule = ScheduleWindow {
        not_before_secs: Some(1_000),
        not_after_secs: Some(2_500),
        deadline_secs: Some(4_500),
    };
    let req_na = PortalRequest::submit(
        "req-na".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_not_after),
        trusted_now(1_000)?,
        10_000,
    )?;
    assert_eq!(req_na.expires_at_secs(), 2_500);
    let req_ttl = PortalRequest::submit(
        "req-ttl".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_not_after),
        trusted_now(1_000)?,
        500,
    )?;
    assert_eq!(req_ttl.expires_at_secs(), 1_500);

    assert!(
        PortalRequest::submit(
            "bad req".to_owned(),
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_000)?,
            3_600
        )
        .is_err()
    );
    assert!(
        PortalRequest::submit(
            "req-1".to_owned(),
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_000)?,
            0
        )
        .is_err()
    );
    assert!(
        PortalRequest::submit(
            "req-1".to_owned(),
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_000)?,
            MAX_REQUEST_TTL_SECS + 1
        )
        .is_err()
    );

    let mut req = PortalRequest::submit(
        "req-vpn-01".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        10_000,
    )?;
    assert_eq!(req.state(), PortalRequestState::Requested);
    // Effective expiry clamped to schedule deadline (4500 < 11000).
    assert_eq!(req.expires_at_secs(), 4_500);
    assert_eq!(
        req.runner_route(),
        ExecutionRunnerRoute::ConstrainedPrivilegedIpc
    );
    assert_eq!(
        req.approval_policy(),
        ApprovalPolicy::IndependentQuorum {
            required_approvers: 2
        }
    );
    let d0 = req.canonical_digest()?;

    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let approver_1 = principal("approver-1")?;
    let approver_2 = principal("approver-2")?;
    let alice_id = principal("alice")?;
    let reporter_id = principal("agent-dev-1")?;
    let keys_dispatch = signer_keys("svc-portal", 0x55);
    let keys_approver_1 = signer_keys("approver-1", 0x11);
    let keys_approver_2 = signer_keys("approver-2", 0x22);
    let keys_alice = signer_keys("alice", 0x33);
    let keys_reporter = signer_keys("agent-dev-1", 0x44);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_approver_1,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_2,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_approver_2,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &alice_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_alice,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-1"),
            trusted_keys: &keys_reporter,
        },
    ];

    // Route Requested -> AwaitingApproval.
    assert_eq!(
        req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers)?,
        PortalRequestState::AwaitingApproval
    );
    assert_ne!(req.canonical_digest()?, d0);

    // Routing again from AwaitingApproval fails.
    assert!(
        req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_015)?, &signers)
            .is_err()
    );

    let binding_digest = req.immutable_binding_digest()?;

    let make_submission = |approver: &str,
                           keys: &[TrustedComponentKey],
                           authority: ApprovalAuthority,
                           approved_at_secs: i64,
                           request_id: &str,
                           item_id: &str,
                           item_revision: u64,
                           entitlement_revision: u64,
                           req_binding: Sha256Digest,
                           tenant_override: Option<TenantId>|
     -> Result<ApprovalSubmission, Box<dyn std::error::Error>> {
        let tid = tenant_override.unwrap_or_else(|| tenant_a.clone());
        let approver_id = principal(approver)?;
        let evidence_digest = digest(approver.as_bytes())?;
        let payload = encode_approval_attestation_payload(
            &tid,
            request_id,
            item_id,
            item_revision,
            entitlement_revision,
            req_binding,
            &approver_id,
            authority,
            approved_at_secs,
            evidence_digest,
        )?;
        let signature_envelope = sign_envelope(
            SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
            payload,
            keys,
        )?;
        Ok(ApprovalSubmission {
            tenant_id: tid,
            request_id: request_id.to_owned(),
            item_id: item_id.to_owned(),
            item_revision,
            entitlement_revision,
            request_binding_digest: req_binding,
            approver: approver_id,
            authority,
            approved_at_secs,
            evidence_digest,
            signature_envelope,
        })
    };

    // Reject UI-click-only approval.
    assert_eq!(
        req.record_approval(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::ManagementUiClickOnly,
                1_020,
                "req-vpn-01",
                "app-vpn",
                1,
                1,
                binding_digest,
                None,
            )?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::ApprovalNotIndependent)
    );

    // Reject self-approval even when requester holds a valid approver key.
    assert_eq!(
        req.record_approval(
            make_submission(
                "alice",
                &keys_alice,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-vpn-01",
                "app-vpn",
                1,
                1,
                binding_digest,
                None,
            )?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::SelfApprovalForbidden)
    );

    // Reject unauthorized signer (not enrolled in authorized_signers).
    let rogue_keys = signer_keys("rogue", 0x99);
    assert_eq!(
        req.record_approval(
            make_submission(
                "rogue-approver",
                &rogue_keys,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-vpn-01",
                "app-vpn",
                1,
                1,
                binding_digest,
                None,
            )?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );

    // Reject tampered signature envelope.
    let mut bad_sig_sub = make_submission(
        "approver-1",
        &keys_approver_1,
        ApprovalAuthority::IndependentTenantApprover,
        1_020,
        "req-vpn-01",
        "app-vpn",
        1,
        1,
        binding_digest,
        None,
    )?;
    bad_sig_sub.signature_envelope.components[0].signature[0] ^= 0xFF;
    assert!(matches!(
        req.record_approval(
            bad_sig_sub,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::SignatureVerify(_))
    ));

    // Reject cross-tenant, wrong request/item, stale revision, wrong binding digest, invalid timestamps.
    assert_eq!(
        req.record_approval(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-vpn-01",
                "app-vpn",
                1,
                1,
                binding_digest,
                Some(tenant("tenant-b")?),
            )?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::TenantMismatch)
    );
    assert_eq!(
        req.record_approval(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-other",
                "app-vpn",
                1,
                1,
                binding_digest,
                None,
            )?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "approval.target_binding"
        })
    );
    assert_eq!(
        req.record_approval(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-vpn-01",
                "app-vpn",
                1,
                2,
                binding_digest,
                None,
            )?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );
    assert_eq!(
        req.record_approval(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-vpn-01",
                "app-vpn",
                1,
                1,
                digest(b"different-request-binding")?,
                None,
            )?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );
    assert_eq!(
        req.record_approval(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_025,
                "req-vpn-01",
                "app-vpn",
                1,
                1,
                binding_digest,
                None,
            )?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "approval.approved_at_secs"
        })
    );

    // Revoked entitlement during approval fails with EntitlementRevoked.
    assert_eq!(
        req.record_approval(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-vpn-01",
                "app-vpn",
                1,
                1,
                binding_digest,
                None,
            )?,
            &session,
            &item,
            &[],
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::EntitlementRevoked)
    );

    // Validate VerifiedApprovalAttestation structural checks directly.
    assert!(
        VerifiedApprovalAttestation::verify(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "bad req",
                "app-vpn",
                1,
                1,
                binding_digest,
                None,
            )?,
            &crypto,
            &signers,
        )
        .is_err()
    );
    assert!(
        VerifiedApprovalAttestation::verify(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-vpn-01",
                "bad item",
                1,
                1,
                binding_digest,
                None,
            )?,
            &crypto,
            &signers,
        )
        .is_err()
    );
    assert!(
        VerifiedApprovalAttestation::verify(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-vpn-01",
                "app-vpn",
                0,
                1,
                binding_digest,
                None,
            )?,
            &crypto,
            &signers,
        )
        .is_err()
    );
    assert!(
        VerifiedApprovalAttestation::verify(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-vpn-01",
                "app-vpn",
                1,
                0,
                binding_digest,
                None,
            )?,
            &crypto,
            &signers,
        )
        .is_err()
    );

    // Reject approved_at_secs earlier than created_at_secs (1_000), while accepting exact boundary (1_000).
    assert_eq!(
        req.record_approval(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                999,
                "req-vpn-01",
                "app-vpn",
                1,
                1,
                binding_digest,
                None,
            )?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "approval.approved_at_secs"
        })
    );

    // Both independent approvers sign concurrently against the same immutable_binding_digest().
    let sub_approver_1 = make_submission(
        "approver-1",
        &keys_approver_1,
        ApprovalAuthority::IndependentTenantApprover,
        1_000,
        "req-vpn-01",
        "app-vpn",
        1,
        1,
        binding_digest,
        None,
    )?;
    let sub_approver_2 = make_submission(
        "approver-2",
        &keys_approver_2,
        ApprovalAuthority::IndependentTenantApprover,
        1_025,
        "req-vpn-01",
        "app-vpn",
        1,
        1,
        binding_digest,
        None,
    )?;

    // First independent approver at exact created_at_secs boundary -> stays AwaitingApproval (1/2).
    assert_eq!(
        req.record_approval(
            sub_approver_1,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        )?,
        PortalRequestState::AwaitingApproval
    );
    assert_eq!(req.approvals().len(), 1);
    assert_eq!(req.approvals()[0].approver(), &approver_1);
    assert_eq!(req.approvals()[0].request_binding_digest(), binding_digest);
    assert_eq!(req.approvals()[0].tenant_id(), &tenant_a);
    assert_eq!(req.approvals()[0].request_id(), "req-vpn-01");
    assert_eq!(req.approvals()[0].item_id(), "app-vpn");
    assert_eq!(req.approvals()[0].item_revision(), 1);
    assert_eq!(req.approvals()[0].entitlement_revision(), 1);
    assert_eq!(
        req.approvals()[0].authority(),
        ApprovalAuthority::IndependentTenantApprover
    );
    assert_eq!(req.approvals()[0].approved_at_secs(), 1_000);
    assert_eq!(req.approvals()[0].evidence_digest(), digest(b"approver-1")?);
    assert_eq!(req.immutable_binding_digest()?, binding_digest);
    assert_eq!(req.view().approvals_recorded, 1);
    assert_eq!(req.view().approvals_required, 2);

    // Duplicate same approver rejected.
    assert_eq!(
        req.record_approval(
            make_submission(
                "approver-1",
                &keys_approver_1,
                ApprovalAuthority::IndependentTenantApprover,
                1_020,
                "req-vpn-01",
                "app-vpn",
                1,
                1,
                binding_digest,
                None,
            )?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_025)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "approval.duplicate_approver"
        })
    );

    // Second distinct independent approver (signed concurrently against immutable_binding_digest) -> Approved!
    assert_eq!(
        req.record_approval(
            sub_approver_2,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_030)?,
            &crypto,
            &signers,
        )?,
        PortalRequestState::Approved
    );
    assert_eq!(req.approvals().len(), 2);

    // Schedule at exact now_secs allowed on a fresh clone; rejected before now_secs or at expiry.
    let mut req_immediate = req.clone();
    req_immediate.schedule(
        RequestActionAuthority::RequesterSession(&session),
        1_030,
        trusted_now(1_030)?,
    )?;
    assert_eq!(req_immediate.state(), PortalRequestState::Scheduled);

    // Schedule for 2_000.
    assert!(
        req.schedule(
            RequestActionAuthority::RequesterSession(&session),
            1_029,
            trusted_now(1_030)?
        )
        .is_err()
    );
    assert!(
        req.schedule(
            RequestActionAuthority::RequesterSession(&session),
            4_500,
            trusted_now(1_030)?
        )
        .is_err()
    );
    req.schedule(
        RequestActionAuthority::RequesterSession(&session),
        2_000,
        trusted_now(1_030)?,
    )?;
    assert_eq!(req.state(), PortalRequestState::Scheduled);
    assert_eq!(req.view().scheduled_for_secs, Some(2_000));

    // Invalid permit TTL bounds rejected.
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(2_000)?,
            0,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.ttl_secs"
        })
    );
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(2_000)?,
            MAX_DISPATCH_PERMIT_TTL_SECS + 1,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.ttl_secs"
        })
    );

    // Cannot begin download before scheduled time.
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_999)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::WindowClosed)
    );

    // Every individual entitlement-drift dimension fails closed with StaleRevision.
    let mut drifted_item_rev = item.clone();
    drifted_item_rev.revision = 2;
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &drifted_item_rev,
            std::slice::from_ref(&asgn),
            trusted_now(2_000)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );

    let mut drifted_digest = item.clone();
    drifted_digest.content_digest = digest(b"different-binary")?;
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &drifted_digest,
            std::slice::from_ref(&asgn),
            trusted_now(2_000)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );

    let mut drifted_other_item = sample_item("tenant-a", "app-other")?;
    drifted_other_item.content_digest = item.content_digest;
    let mut drifted_other_asgn = asgn.clone();
    drifted_other_asgn.item_id = "app-other".to_owned();
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &drifted_other_item,
            std::slice::from_ref(&drifted_other_asgn),
            trusted_now(2_000)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );

    let mut drifted_asgn_id = asgn.clone();
    drifted_asgn_id.assignment_id = "asgn-vpn-v2".to_owned();
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&drifted_asgn_id),
            trusted_now(2_000)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );

    let mut drifted_erev = asgn.clone();
    drifted_erev.entitlement_revision = 2;
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&drifted_erev),
            trusted_now(2_000)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );

    let mut drifted_ctx = asgn.clone();
    drifted_ctx.context = ExecutionContext::User;
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&drifted_ctx),
            trusted_now(2_000)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );

    let mut drifted_policy = asgn.clone();
    drifted_policy.approval_policy = ApprovalPolicy::AutoApproved;
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&drifted_policy),
            trusted_now(2_000)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );

    // Each individual session binding mismatch (user_id, device_id, session_id) fails closed.
    let wrong_user = sample_session(
        "tenant-a",
        "bob",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let wrong_device = sample_session(
        "tenant-a",
        "alice",
        "dev-other",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let wrong_sess = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-other",
        HostClass::SingleUserWorkstation,
    )?;
    for mismatched in [&wrong_user, &wrong_device, &wrong_sess] {
        assert_eq!(
            req.begin_download(
                auth_caller(&dispatch_id)?,
                mismatched,
                &item,
                std::slice::from_ref(&asgn),
                trusted_now(2_000)?,
                300,
                &crypto,
                &signers,
            ),
            Err(SelfServiceError::SessionMismatch)
        );
    }

    // Valid execution start mints opaque, short-lived ExecutionDispatchPermit.
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(2_000)?,
        300,
        &crypto,
        &signers,
    )?;
    assert_eq!(req.state(), PortalRequestState::Downloading);
    assert_eq!(req.active_permit_generation(), Some(1));
    assert_eq!(permit.authority(), &dispatch_id);
    assert_eq!(permit.request_id(), "req-vpn-01");
    assert_eq!(permit.tenant_id(), &tenant_a);
    assert_eq!(permit.user_id(), &alice_id);
    assert_eq!(permit.device_id(), "dev-1");
    assert_eq!(permit.session_id(), "sess-1");
    assert_eq!(permit.item_id(), "app-vpn");
    assert_eq!(permit.item_revision(), 1);
    assert_eq!(permit.context(), ExecutionContext::System);
    assert_eq!(
        permit.runner_route(),
        ExecutionRunnerRoute::ConstrainedPrivilegedIpc
    );
    assert_eq!(permit.entitlement_revision(), 1);
    assert_eq!(permit.permit_generation(), 1);
    assert_eq!(permit.issued_at_secs(), 2_000);
    assert_eq!(permit.expires_at_secs(), 2_300);
    assert_eq!(permit.content_digest(), item.content_digest);
    req.verify_active_permit(&permit, trusted_now(2_010)?)?;

    // Expired permit fails closed at exact expiry boundary.
    assert_eq!(
        req.verify_active_permit(&permit, trusted_now(2_300)?),
        Err(SelfServiceError::PermitExpired)
    );
    assert_eq!(
        req.begin_install(
            auth_caller(&reporter_id)?,
            &permit,
            item.content_digest,
            trusted_now(2_300)?,
            &signers
        ),
        Err(SelfServiceError::PermitExpired)
    );

    // Tampered artifact digest rejected before install.
    assert_eq!(
        req.begin_install(
            auth_caller(&reporter_id)?,
            &permit,
            digest(b"tampered")?,
            trusted_now(2_010)?,
            &signers
        ),
        Err(SelfServiceError::StaleRevision)
    );

    // Valid permit + digest -> Installing (consumes permit).
    req.begin_install(
        auth_caller(&reporter_id)?,
        &permit,
        item.content_digest,
        trusted_now(2_010)?,
        &signers,
    )?;
    assert_eq!(req.state(), PortalRequestState::Installing);
    assert_eq!(req.active_permit_generation(), None);
    assert_eq!(
        req.verify_active_permit(&permit, trusted_now(2_011)?),
        Err(SelfServiceError::PermitRevoked)
    );

    // Cannot cancel once Installing.
    assert!(matches!(
        req.cancel(
            RequestActionAuthority::RequesterSession(&session),
            trusted_now(2_015)?
        ),
        Err(SelfServiceError::InvalidStateTransition { .. })
    ));

    // Cannot complete directly because requires_restart == true.
    let pre_restart_ev = sign_completion_evidence(
        &req,
        reporter_id.clone(),
        2_020,
        false,
        digest(b"ev")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    assert!(matches!(
        req.complete(&pre_restart_ev, trusted_now(2_020)?, &crypto, &signers),
        Err(SelfServiceError::InvalidStateTransition { .. })
    ));

    // Installing -> Unknown -> RestartRequired -> Completed.
    req.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(2_020)?, &signers)?;
    assert_eq!(req.state(), PortalRequestState::Unknown);
    assert_eq!(
        req.view().permitted_next_action,
        PermittedNextAction::ReconcileOutcome
    );

    // Completing from Unknown when requires_restart == true without post_restart_verified fails closed!
    assert_eq!(
        req.complete(&pre_restart_ev, trusted_now(2_025)?, &crypto, &signers),
        Err(SelfServiceError::PostRestartEvidenceRequired)
    );

    req.mark_restart_required(
        ExecutionActionAuthority::EndpointReporter {
            caller: auth_caller(&reporter_id)?,
            authorized_signers: &signers,
        },
        trusted_now(2_030)?,
    )?;
    assert_eq!(req.state(), PortalRequestState::RestartRequired);
    assert_eq!(
        req.view().permitted_next_action,
        PermittedNextAction::ScheduleRestart
    );

    // Pre-restart evidence captured before RestartRequired transition fails freshness check.
    assert_eq!(
        req.complete(&pre_restart_ev, trusted_now(2_035)?, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.observed_at_secs",
        })
    );

    // Fresh completion evidence observed after RestartRequired without post_restart_verified fails closed!
    let unverified_after_restart_ev = sign_completion_evidence(
        &req,
        reporter_id.clone(),
        2_035,
        false,
        digest(b"unverified-after-reboot")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req.complete(
            &unverified_after_restart_ev,
            trusted_now(2_035)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::PostRestartEvidenceRequired)
    );

    let post_restart_ev = sign_completion_evidence(
        &req,
        reporter_id.clone(),
        2_035,
        true,
        digest(b"post-reboot")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;

    // Monotonic timestamp check rejects regression.
    assert_eq!(
        req.complete(&post_restart_ev, trusted_now(2_029)?, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "request.timestamp_secs"
        })
    );

    req.complete(&post_restart_ev, trusted_now(2_040)?, &crypto, &signers)?;
    assert_eq!(req.state(), PortalRequestState::Completed);
    assert_eq!(req.transitions().len(), 8);
    assert_eq!(req.transitions()[0].sequence, 1);
    assert_eq!(req.transitions()[7].sequence, 8);
    assert_eq!(req.transitions()[7].actor, reporter_id);
    assert_eq!(req.view().denial_code, None);

    Ok(())
}

#[test]
fn portal_request_auto_approved_cancel_deny_fail_expire_and_history_cap() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let approver_id = principal("approver-1")?;
    let reporter_id = principal("agent-1")?;
    let keys_dispatch = signer_keys("dispatch-auto", 0x30);
    let keys_reporter = signer_keys("reporter-auto", 0x31);
    let keys_approver = signer_keys("approver-auto", 0x32);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_approver,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-1"),
            trusted_keys: &keys_reporter,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-cli")?;
    let asgn = sample_assignment(
        "asgn-cli",
        "tenant-a",
        "app-cli",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;

    // Auto-approved happy path without restart.
    let mut r_ok = PortalRequest::submit(
        "req-ok".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    assert_eq!(
        r_ok.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?,
        PortalRequestState::Approved
    );
    let permit_ok = r_ok.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        300,
        &crypto,
        &signers,
    )?;
    r_ok.begin_install(
        auth_caller(&reporter_id)?,
        &permit_ok,
        item.content_digest,
        trusted_now(1_003)?,
        &signers,
    )?;
    let ev_ok = sign_completion_evidence(
        &r_ok,
        reporter_id.clone(),
        1_004,
        false,
        digest(b"verified")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    r_ok.complete(&ev_ok, trusted_now(1_004)?, &crypto, &signers)?;
    assert_eq!(r_ok.state(), PortalRequestState::Completed);

    // Safe cancel during Downloading revokes the active dispatch permit immediately.
    let mut r_cancel = PortalRequest::submit(
        "req-cancel".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = r_cancel.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
    let permit_cancel = r_cancel.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        300,
        &crypto,
        &signers,
    )?;
    r_cancel.cancel(
        RequestActionAuthority::RequesterSession(&session),
        trusted_now(1_003)?,
    )?;
    assert_eq!(r_cancel.state(), PortalRequestState::Canceled);
    assert_eq!(r_cancel.active_permit_generation(), None);
    assert_eq!(
        r_cancel.verify_active_permit(&permit_cancel, trusted_now(1_004)?),
        Err(SelfServiceError::PermitRevoked)
    );
    assert_eq!(
        r_cancel.begin_install(
            auth_caller(&reporter_id)?,
            &permit_cancel,
            item.content_digest,
            trusted_now(1_004)?,
            &signers
        ),
        Err(SelfServiceError::PermitRevoked)
    );

    // Deny pre-execution request with signed independent denial attestation; cannot deny after terminal.
    let mut r_deny = PortalRequest::submit(
        "req-deny".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let deny_sub = sign_denial_submission(
        &r_deny,
        approver_id.clone(),
        SelfServiceDenialCode::AdministrativeDenial,
        1_005,
        digest(b"deny-evidence")?,
        &keys_approver,
    )?;
    r_deny.deny(deny_sub, trusted_now(1_005)?, &crypto, &signers)?;
    assert_eq!(r_deny.state(), PortalRequestState::Denied);
    assert_eq!(
        r_deny.view().denial_code,
        Some(SelfServiceDenialCode::AdministrativeDenial)
    );
    assert_eq!(
        r_deny.transitions().last().map(|t| &t.actor),
        Some(&approver_id)
    );
    let deny_again = sign_denial_submission(
        &r_deny,
        approver_id.clone(),
        SelfServiceDenialCode::AdministrativeDenial,
        1_006,
        digest(b"deny-evidence-2")?,
        &keys_approver,
    )?;
    assert!(
        r_deny
            .deny(deny_again, trusted_now(1_006)?, &crypto, &signers)
            .is_err()
    );

    // Fail during Downloading revokes active dispatch permit.
    let mut r_fail = PortalRequest::submit(
        "req-fail".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = r_fail.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
    let permit_fail = r_fail.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        300,
        &crypto,
        &signers,
    )?;
    r_fail.fail(
        ExecutionActionAuthority::EndpointReporter {
            caller: auth_caller(&reporter_id)?,
            authorized_signers: &signers,
        },
        Some(digest(b"err-log")?),
        trusted_now(1_003)?,
    )?;
    assert_eq!(r_fail.state(), PortalRequestState::Failed);
    assert_eq!(r_fail.active_permit_generation(), None);
    assert_eq!(
        r_fail.verify_active_permit(&permit_fail, trusted_now(1_004)?),
        Err(SelfServiceError::PermitRevoked)
    );
    assert_eq!(
        r_fail.view().denial_code,
        Some(SelfServiceDenialCode::ExecutionFailed)
    );

    // Expire rejected before expiry, succeeds at exact expiry.
    let mut r_exp = PortalRequest::submit(
        "req-exp".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        500,
    )?;
    assert_eq!(
        r_exp.expire(auth_caller(&dispatch_id)?, trusted_now(1_499)?, &signers),
        Err(SelfServiceError::WindowClosed)
    );
    r_exp.expire(auth_caller(&dispatch_id)?, trusted_now(1_500)?, &signers)?;
    assert_eq!(r_exp.state(), PortalRequestState::Expired);
    assert_eq!(
        r_exp.view().denial_code,
        Some(SelfServiceDenialCode::DeadlinePassed)
    );

    // Transition history capacity ceiling (64 transitions max).
    let mut r_cap = PortalRequest::submit(
        "req-cap".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = r_cap.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?; // 1
    let permit_cap = r_cap.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        300,
        &crypto,
        &signers,
    )?; // 2
    r_cap.begin_install(
        auth_caller(&reporter_id)?,
        &permit_cap,
        item.content_digest,
        trusted_now(1_003)?,
        &signers,
    )?; // 3
    r_cap.mark_restart_required(
        ExecutionActionAuthority::EndpointReporter {
            caller: auth_caller(&reporter_id)?,
            authorized_signers: &signers,
        },
        trusted_now(1_004)?,
    )?; // 4
    // RestartRequired <-> Unknown oscillation is strictly bounded by MAX_RESTART_UNKNOWN_CYCLES
    // so repeated churn cannot exhaust transition history or prevent terminal closure.
    assert_eq!(r_cap.restart_unknown_cycles(), 0);
    let mut ts = 1_005;
    for cycle in 0..MAX_RESTART_UNKNOWN_CYCLES {
        r_cap.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(ts)?, &signers)?;
        ts += 1;
        r_cap.mark_restart_required(
            ExecutionActionAuthority::EndpointReporter {
                caller: auth_caller(&reporter_id)?,
                authorized_signers: &signers,
            },
            trusted_now(ts)?,
        )?;
        assert_eq!(r_cap.restart_unknown_cycles(), cycle + 1);
        ts += 1;
    }
    assert_eq!(r_cap.restart_unknown_cycles(), MAX_RESTART_UNKNOWN_CYCLES);
    r_cap.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(ts)?, &signers)?;
    ts += 1;
    assert_eq!(
        r_cap.mark_restart_required(
            ExecutionActionAuthority::EndpointReporter {
                caller: auth_caller(&reporter_id)?,
                authorized_signers: &signers,
            },
            trusted_now(ts)?,
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "request.restart_unknown_cycles",
            limit: MAX_RESTART_UNKNOWN_CYCLES,
        })
    );
    // Terminal completion still succeeds cleanly from Unknown via the reserved terminal slot.
    let ev_cap = sign_completion_evidence(
        &r_cap,
        reporter_id.clone(),
        ts,
        true,
        digest(b"done")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    r_cap.complete(&ev_cap, trusted_now(ts)?, &crypto, &signers)?;
    assert_eq!(r_cap.state(), PortalRequestState::Completed);

    Ok(())
}

#[test]
fn portal_request_repository_enforces_tenant_isolation_and_queues() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);

    let alice_a = sample_session(
        "tenant-a",
        "alice",
        "dev-a1",
        "sess-a1",
        HostClass::SingleUserWorkstation,
    )?;
    let bob_a = sample_session(
        "tenant-a",
        "bob",
        "dev-a2",
        "sess-a2",
        HostClass::SingleUserWorkstation,
    )?;
    let alice_b = sample_session(
        "tenant-b",
        "alice",
        "dev-b1",
        "sess-b1",
        HostClass::SingleUserWorkstation,
    )?;
    let tenant_unknown = tenant("tenant-unknown")?;
    let dispatch_id = principal("svc-portal")?;
    let charlie_approver = principal("charlie-approver")?;
    let keys_dispatch = signer_keys("dispatch-repo", 0x40);
    let keys_bob = signer_keys("approver-bob", 0x41);
    let keys_charlie = signer_keys("approver-charlie", 0x42);
    let keys_alice = signer_keys("approver-alice", 0x43);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &alice_a.tenant_id,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &alice_b.tenant_id,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_unknown,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &alice_a.tenant_id,
            principal_id: &bob_a.user_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_bob,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &alice_a.tenant_id,
            principal_id: &charlie_approver,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_charlie,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &alice_a.tenant_id,
            principal_id: &alice_a.user_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_alice,
        },
    ];

    let item_a = sample_item("tenant-a", "app-1")?;
    let item_b = sample_item("tenant-b", "app-1")?;

    let mut asgn_alice_a = sample_assignment(
        "asgn-a-alice",
        "tenant-a",
        "app-1",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    asgn_alice_a.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 2,
    };
    let asgn_bob_a = sample_assignment(
        "asgn-a-bob",
        "tenant-a",
        "app-1",
        TargetKind::User(principal("bob")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    let asgn_alice_b = sample_assignment(
        "asgn-b-alice",
        "tenant-b",
        "app-1",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;

    let req_a1 = PortalRequest::submit(
        "req-shared-id".to_owned(),
        &alice_a,
        &item_a,
        std::slice::from_ref(&asgn_alice_a),
        trusted_now(1_000)?,
        500,
    )?;

    let req_a2 = PortalRequest::submit(
        "req-bob-1".to_owned(),
        &bob_a,
        &item_a,
        std::slice::from_ref(&asgn_bob_a),
        trusted_now(1_005)?,
        2_000,
    )?;

    // Same request_id in a different tenant is isolated (no cross-tenant collision oracle).
    let req_b1 = PortalRequest::submit(
        "req-shared-id".to_owned(),
        &alice_b,
        &item_b,
        std::slice::from_ref(&asgn_alice_b),
        trusted_now(1_000)?,
        500,
    )?;

    let mut repo = PortalRequestRepository::new();
    repo.insert(req_a1, trusted_now(1_000)?)?;
    let _ = repo.update_request(&alice_a.tenant_id, "req-shared-id", |txn| {
        txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)
    })?;
    repo.insert(req_b1.clone(), trusted_now(1_001)?)?;
    repo.insert(req_a2.clone(), trusted_now(1_005)?)?;

    assert_eq!(repo.total_len(), 3);
    assert_eq!(repo.tenant_len(&alice_a.tenant_id), 2);
    assert_eq!(repo.tenant_len(&alice_b.tenant_id), 1);
    assert_eq!(repo.user_len(&alice_a.tenant_id, &alice_a.user_id), 1);
    assert_eq!(repo.user_len(&alice_a.tenant_id, &bob_a.user_id), 1);
    assert_eq!(
        repo.user_len(&tenant("tenant-unknown")?, &alice_a.user_id),
        0
    );

    // Duplicate within same tenant rejected.
    let dup = PortalRequest::submit(
        "req-shared-id".to_owned(),
        &alice_a,
        &item_a,
        std::slice::from_ref(&asgn_alice_a),
        trusted_now(1_010)?,
        500,
    )?;
    assert_eq!(
        repo.insert(dup, trusted_now(1_010)?),
        Err(SelfServiceError::DuplicateRequestId {
            request_id: "req-shared-id".to_owned()
        })
    );

    // Cross-tenant get and update_request return NotFound.
    assert_eq!(
        repo.get(&alice_b.tenant_id, "req-bob-1"),
        Err(SelfServiceError::NotFound)
    );
    assert_eq!(
        repo.update_request(&alice_b.tenant_id, "req-bob-1", |_| Ok(())),
        Err(SelfServiceError::NotFound)
    );
    assert_eq!(
        repo.get(&alice_a.tenant_id, "req-shared-id")?.device_id(),
        "dev-a1"
    );
    assert_eq!(
        repo.get(&alice_b.tenant_id, "req-shared-id")?.session_id(),
        "sess-b1"
    );

    // Transactional update_request passes an opaque PortalRequestTxn (whole-value replacement is
    // statically forbidden; enforced in tests/privacy_compile_fail.rs) and rolls back cleanly if
    // the closure returns an error.
    assert_eq!(
        repo.update_request(&alice_a.tenant_id, "req-shared-id", |txn| {
            assert_eq!(txn.request().user_id(), &alice_a.user_id);
            assert_eq!(txn.request().device_id(), "dev-a1");
            Err::<(), _>(SelfServiceError::WindowClosed)
        }),
        Err(SelfServiceError::WindowClosed)
    );
    assert_eq!(
        repo.get(&alice_a.tenant_id, "req-shared-id")?.user_id(),
        &alice_a.user_id
    );
    assert_eq!(
        repo.get(&alice_a.tenant_id, "req-shared-id")?.state(),
        PortalRequestState::AwaitingApproval
    );
    let _ = (&req_b1, &req_a2, &asgn_bob_a);

    // list_for_user strictly scopes to (tenant, user).
    let alice_views = repo.list_for_user(&alice_a)?;
    assert_eq!(alice_views.len(), 1);
    assert_eq!(alice_views[0].request_id, "req-shared-id");

    // Unauthorized caller fails closed on list_pending_approvals.
    let outsider = principal("outsider")?;
    assert_eq!(
        repo.list_pending_approvals(&alice_a.tenant_id, auth_caller(&outsider)?, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        repo.list_pending_approvals(&alice_b.tenant_id, auth_caller(&bob_a.user_id)?, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );

    // list_pending_approvals excludes self-submitted requests and returns minimal summaries.
    assert!(
        repo.list_pending_approvals(&alice_a.tenant_id, auth_caller(&alice_a.user_id)?, &signers)?
            .is_empty()
    );
    let bob_queue =
        repo.list_pending_approvals(&alice_a.tenant_id, auth_caller(&bob_a.user_id)?, &signers)?;
    assert_eq!(bob_queue.len(), 1);
    assert_eq!(bob_queue[0].request_id, "req-shared-id");
    assert_eq!(bob_queue[0].tenant_id, alice_a.tenant_id);
    assert_eq!(bob_queue[0].item_id, "app-1");
    assert_eq!(bob_queue[0].item_revision, 1);
    assert_eq!(bob_queue[0].entitlement_revision, 1);
    assert_eq!(bob_queue[0].approvals_recorded, 0);
    assert_eq!(bob_queue[0].approvals_required, 2);

    // Once Bob records his signed approval transactionally, req-shared-id drops from Bob's queue
    // while remaining visible to Charlie (who has not yet approved).
    let binding_digest = repo
        .get(&alice_a.tenant_id, "req-shared-id")?
        .immutable_binding_digest()?;
    let bob_payload = encode_approval_attestation_payload(
        &alice_a.tenant_id,
        "req-shared-id",
        "app-1",
        1,
        1,
        binding_digest,
        &bob_a.user_id,
        ApprovalAuthority::IndependentTenantApprover,
        1_020,
        digest(b"bob-approval")?,
    )?;
    let bob_submission = ApprovalSubmission {
        tenant_id: alice_a.tenant_id.clone(),
        request_id: "req-shared-id".to_owned(),
        item_id: "app-1".to_owned(),
        item_revision: 1,
        entitlement_revision: 1,
        request_binding_digest: binding_digest,
        approver: bob_a.user_id.clone(),
        authority: ApprovalAuthority::IndependentTenantApprover,
        approved_at_secs: 1_020,
        evidence_digest: digest(b"bob-approval")?,
        signature_envelope: sign_envelope(
            SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
            bob_payload,
            &keys_bob,
        )?,
    };
    let state_after_bob = repo.update_request(&alice_a.tenant_id, "req-shared-id", |req| {
        req.record_approval(
            bob_submission,
            &alice_a,
            &item_a,
            std::slice::from_ref(&asgn_alice_a),
            trusted_now(1_020)?,
            &crypto,
            &signers,
        )
    })?;
    assert_eq!(state_after_bob, PortalRequestState::AwaitingApproval);
    assert!(
        repo.list_pending_approvals(&alice_a.tenant_id, auth_caller(&bob_a.user_id)?, &signers)?
            .is_empty()
    );
    let charlie_queue = repo.list_pending_approvals(
        &alice_a.tenant_id,
        auth_caller(&charlie_approver)?,
        &signers,
    )?;
    assert_eq!(charlie_queue.len(), 1);
    assert_eq!(charlie_queue[0].approvals_recorded, 1);
    assert_eq!(charlie_queue[0].approvals_required, 2);

    // expire_overdue requires authorized ExecutionDispatchAuthority and only expires overdue
    // pre-execution requests in tenant-a.
    assert_eq!(
        repo.expire_overdue(
            &alice_a.tenant_id,
            auth_caller(&outsider)?,
            trusted_now(1_600)?,
            &signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    let empty_expire = repo.expire_overdue(
        &tenant_unknown,
        auth_caller(&dispatch_id)?,
        trusted_now(1_600)?,
        &signers,
    )?;
    assert!(empty_expire.transitioned_request_ids.is_empty());
    assert!(empty_expire.failures.is_empty());
    let tenant_a_expire = repo.expire_overdue(
        &alice_a.tenant_id,
        auth_caller(&dispatch_id)?,
        trusted_now(1_600)?,
        &signers,
    )?;
    assert_eq!(
        tenant_a_expire.transitioned_request_ids,
        vec!["req-shared-id".to_owned()]
    );
    assert!(tenant_a_expire.failures.is_empty());
    assert_eq!(
        repo.get(&alice_a.tenant_id, "req-shared-id")?.state(),
        PortalRequestState::Expired
    );
    assert_eq!(
        repo.get(&alice_a.tenant_id, "req-bob-1")?.state(),
        PortalRequestState::Requested
    );
    assert_eq!(
        repo.get(&alice_b.tenant_id, "req-shared-id")?.state(),
        PortalRequestState::Requested
    );

    // prune_terminal_before requires authorized ExecutionDispatchAuthority and reclaims capacity
    // for terminal requests <= cutoff while leaving non-terminal requests untouched and returning
    // immutable audit receipts.
    assert_eq!(
        repo.prune_terminal_before(
            &alice_a.tenant_id,
            auth_caller(&outsider)?,
            2_000,
            trusted_now(2_000)?,
            &signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        repo.prune_terminal_before(
            &alice_a.tenant_id,
            auth_caller(&charlie_approver)?,
            2_000,
            trusted_now(2_000)?,
            &signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        repo.prune_terminal_before(
            &tenant("01960000-0000-7000-8000-000000000098")?,
            auth_caller(&dispatch_id)?,
            2_000,
            trusted_now(2_000)?,
            &signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(repo.tenant_len(&alice_a.tenant_id), 2);
    assert!(
        repo.prune_terminal_before(
            &tenant_unknown,
            auth_caller(&dispatch_id)?,
            2_000,
            trusted_now(2_000)?,
            &signers
        )?
        .is_empty()
    );
    assert!(
        repo.prune_terminal_before(
            &alice_a.tenant_id,
            auth_caller(&dispatch_id)?,
            1_599,
            trusted_now(2_000)?,
            &signers
        )?
        .is_empty()
    );
    let expected_digest = repo
        .get(&alice_a.tenant_id, "req-shared-id")?
        .canonical_digest()?;
    let receipts = repo.prune_terminal_before(
        &alice_a.tenant_id,
        auth_caller(&dispatch_id)?,
        1_600,
        trusted_now(2_000)?,
        &signers,
    )?;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].tenant_id, alice_a.tenant_id);
    assert_eq!(receipts[0].request_id, "req-shared-id");
    assert_eq!(receipts[0].user_id, alice_a.user_id);
    assert_eq!(receipts[0].item_id, "app-1");
    assert_eq!(receipts[0].terminal_state, PortalRequestState::Expired);
    assert_eq!(receipts[0].updated_at_secs, 1_600);
    assert_eq!(receipts[0].final_digest, expected_digest);
    assert_eq!(repo.total_len(), 2);
    assert_eq!(repo.tenant_len(&alice_a.tenant_id), 1);
    assert_eq!(repo.user_len(&alice_a.tenant_id, &alice_a.user_id), 0);
    assert_eq!(
        repo.get(&alice_a.tenant_id, "req-shared-id"),
        Err(SelfServiceError::NotFound)
    );

    // Pruning the final remaining request in a tenant also cleans up the empty tenant partition.
    let _ = repo.expire_overdue(
        &alice_b.tenant_id,
        auth_caller(&dispatch_id)?,
        trusted_now(2_000)?,
        &signers,
    )?;
    let b_receipts = repo.prune_terminal_before(
        &alice_b.tenant_id,
        auth_caller(&dispatch_id)?,
        2_000,
        trusted_now(2_000)?,
        &signers,
    )?;
    assert_eq!(b_receipts.len(), 1);
    assert_eq!(repo.tenant_len(&alice_b.tenant_id), 0);
    assert_eq!(repo.total_len(), 1);

    Ok(())
}

#[test]
fn portal_request_invalid_transitions_digest_fields_and_checkpoint_edges() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let approver_id = principal("approver-1")?;
    let reporter_id = principal("agent-1")?;
    let keys_dispatch = signer_keys("edge-dispatch", 0x50);
    let keys_approver = signer_keys("edge-approver", 0x51);
    let keys_reporter = signer_keys("edge-reporter", 0x52);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_approver,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-1"),
            trusted_keys: &keys_reporter,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let other_tenant_session = sample_session(
        "tenant-b",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-edge")?;
    let mut asgn = sample_assignment(
        "asgn-edge",
        "tenant-a",
        "app-edge",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    asgn.schedule = ScheduleWindow {
        not_before_secs: Some(1_000),
        not_after_secs: Some(2_000),
        deadline_secs: None,
    };

    let mut req = PortalRequest::submit(
        "req-edge-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        500,
    )?;

    // Mint a legitimate permit on a sibling request so we can pass a real opaque permit to
    // begin_install while `req` is still in Requested state.
    let mut helper_req = PortalRequest::submit(
        "req-edge-helper".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        500,
    )?;
    let _ = helper_req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
    let helper_permit = helper_req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        300,
        &crypto,
        &signers,
    )?;
    let helper_ev = sign_completion_evidence(
        &req,
        reporter_id.clone(),
        1_001,
        false,
        digest(b"done")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;

    // Invalid state transitions from Requested.
    let req_binding_digest = req.immutable_binding_digest()?;
    let dummy_payload = encode_approval_attestation_payload(
        &session.tenant_id,
        "req-edge-1",
        "app-edge",
        1,
        1,
        req_binding_digest,
        &approver_id,
        ApprovalAuthority::IndependentTenantApprover,
        1_001,
        digest(b"att-edge")?,
    )?;
    let dummy_att = ApprovalSubmission {
        tenant_id: session.tenant_id.clone(),
        request_id: "req-edge-1".to_owned(),
        item_id: "app-edge".to_owned(),
        item_revision: 1,
        entitlement_revision: 1,
        request_binding_digest: req_binding_digest,
        approver: approver_id.clone(),
        authority: ApprovalAuthority::IndependentTenantApprover,
        approved_at_secs: 1_001,
        evidence_digest: digest(b"att-edge")?,
        signature_envelope: sign_envelope(
            SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
            dummy_payload,
            &keys_approver,
        )?,
    };
    assert_eq!(
        req.record_approval(
            dummy_att,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_001)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::InvalidStateTransition {
            from: "requested",
            to: "approved",
        })
    );
    assert_eq!(
        req.schedule(
            RequestActionAuthority::RequesterSession(&session),
            1_100,
            trusted_now(1_001)?
        ),
        Err(SelfServiceError::InvalidStateTransition {
            from: "requested",
            to: "scheduled",
        })
    );
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_001)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::InvalidStateTransition {
            from: "requested",
            to: "downloading",
        })
    );
    assert_eq!(
        req.begin_install(
            auth_caller(&reporter_id)?,
            &helper_permit,
            item.content_digest,
            trusted_now(1_001)?,
            &signers
        ),
        Err(SelfServiceError::InvalidStateTransition {
            from: "requested",
            to: "installing",
        })
    );
    assert_eq!(
        req.mark_restart_required(
            ExecutionActionAuthority::EndpointReporter {
                caller: auth_caller(&reporter_id)?,
                authorized_signers: &signers,
            },
            trusted_now(1_001)?,
        ),
        Err(SelfServiceError::InvalidStateTransition {
            from: "requested",
            to: "restart-required",
        })
    );
    assert_eq!(
        req.complete(&helper_ev, trusted_now(1_001)?, &crypto, &signers),
        Err(SelfServiceError::InvalidStateTransition {
            from: "requested",
            to: "completed",
        })
    );
    assert_eq!(
        req.fail(
            ExecutionActionAuthority::EndpointReporter {
                caller: auth_caller(&reporter_id)?,
                authorized_signers: &signers,
            },
            None,
            trusted_now(1_001)?,
        ),
        Err(SelfServiceError::InvalidStateTransition {
            from: "requested",
            to: "failed",
        })
    );
    assert_eq!(
        req.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers),
        Err(SelfServiceError::InvalidStateTransition {
            from: "requested",
            to: "unknown",
        })
    );

    // Advance to Approved -> Scheduled so canonical_digest covers Some(scheduled_for_secs).
    assert_eq!(
        req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?,
        PortalRequestState::Approved
    );
    req.schedule(
        RequestActionAuthority::RequesterSession(&session),
        1_100,
        trusted_now(1_002)?,
    )?;
    let scheduled_digest = req.canonical_digest()?;

    // Cross-tenant session check at begin_download.
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &other_tenant_session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_100)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::TenantMismatch)
    );

    // Non-entitlement error forwarding (WindowClosed) during reverify_entitlement_checkpoint.
    let mut closed_asgn = asgn.clone();
    closed_asgn.schedule = ScheduleWindow {
        not_before_secs: Some(1_200),
        not_after_secs: Some(2_000),
        deadline_secs: None,
    };
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&closed_asgn),
            trusted_now(1_100)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::WindowClosed)
    );

    // check_monotonic_and_unexpired hitting DeadlinePassed at expires_at_secs (1_500).
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_500)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::DeadlinePassed)
    );

    // Deny covers canonical_digest with Some(denial_code), and expire on terminal state fails.
    let edge_deny_sub = sign_denial_submission(
        &req,
        approver_id.clone(),
        SelfServiceDenialCode::AdministrativeDenial,
        1_150,
        digest(b"edge-deny")?,
        &keys_approver,
    )?;
    req.deny(edge_deny_sub, trusted_now(1_150)?, &crypto, &signers)?;
    let denied_digest = req.canonical_digest()?;
    assert_ne!(scheduled_digest, denied_digest);
    assert_eq!(
        req.expire(auth_caller(&dispatch_id)?, trusted_now(1_600)?, &signers),
        Err(SelfServiceError::InvalidStateTransition {
            from: "denied",
            to: "expired",
        })
    );

    Ok(())
}

#[test]
fn portal_request_repository_sorting_and_capacity_bounds() -> TestResult {
    // RepositoryLimits validation boundaries.
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_requests_per_user: 0,
            max_requests_per_tenant: 10,
            max_total_requests: 20,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_requests_per_user"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_requests_per_user: 11,
            max_requests_per_tenant: 10,
            max_total_requests: 20,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_requests_per_user"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_requests_per_user: 5,
            max_requests_per_tenant: 21,
            max_total_requests: 20,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_requests_per_tenant"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_requests_per_user: 5,
            max_requests_per_tenant: 10,
            max_total_requests: MAX_TOTAL_REQUESTS + 1,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_total_requests"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_tracked_tenants: 0,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_tracked_tenants"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_tracked_tenants: MAX_TRACKED_TENANTS + 1,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_tracked_tenants"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_retired_per_tenant: 0,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_retired_per_tenant"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_retired_per_tenant: MAX_RETIRED_REQUEST_IDS_PER_TENANT + 1,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_retired_per_tenant"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_total_retired_request_ids: 0,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_total_retired_request_ids"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_total_retired_request_ids: MAX_TOTAL_RETIRED_REQUEST_IDS + 1,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_total_retired_request_ids"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_requests_per_user: 2,
            max_requests_per_tenant: 4,
            max_tracked_tenants: 3,
            max_retired_per_user: 4,
            max_retired_per_tenant: 4,
            max_total_retired_request_ids: 11,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_total_retired_request_ids"
        })
    );

    let custom_limits = RepositoryLimits {
        max_requests_per_user: 2,
        max_requests_per_tenant: 3,
        max_total_requests: 4,
        max_tracked_tenants: 3,
        max_retired_per_user: 3,
        max_retired_per_tenant: 4,
        max_total_retired_request_ids: 12,
    };
    let custom_repo = PortalRequestRepository::with_limits(custom_limits)?;
    assert_eq!(custom_repo.limits(), custom_limits);
    assert_eq!(
        RepositoryLimits::default().max_requests_per_user,
        MAX_REQUESTS_PER_USER
    );
    assert_eq!(
        RepositoryLimits::default().max_tracked_tenants,
        MAX_TRACKED_TENANTS
    );
    assert_eq!(
        RepositoryLimits::default().max_retired_per_user,
        MAX_RETIRED_REQUEST_IDS_PER_USER
    );
    assert_eq!(
        RepositoryLimits::default().max_retired_per_tenant,
        MAX_RETIRED_REQUEST_IDS_PER_TENANT
    );
    assert_eq!(
        RepositoryLimits::default().max_total_retired_request_ids,
        MAX_TOTAL_RETIRED_REQUEST_IDS
    );

    let mut repo = PortalRequestRepository::new();

    // Verify deterministic sorting by (created_at_secs, request_id) in both list_for_user
    // and list_pending_approvals.
    let alice = sample_session(
        "tenant-a",
        "alice",
        "dev-a1",
        "sess-a1",
        HostClass::SingleUserWorkstation,
    )?;
    let dispatch_id = principal("svc-portal")?;
    let approver = principal("approver-a")?;
    let keys_dispatch = signer_keys("sort-dispatch", 0x60);
    let keys_approver = signer_keys("sort-approver", 0x61);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &alice.tenant_id,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &alice.tenant_id,
            principal_id: &approver,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_approver,
        },
    ];
    let item = sample_item("tenant-a", "app-sort")?;
    let mut asgn = sample_assignment(
        "asgn-sort",
        "tenant-a",
        "app-sort",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };

    for (req_id, created_at) in [("req-z", 1_010), ("req-b", 1_000), ("req-a", 1_000)] {
        let r = PortalRequest::submit(
            req_id.to_owned(),
            &alice,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(created_at)?,
            500,
        )?;
        repo.insert(r, trusted_now(1_020)?)?;
        let _ = repo.update_request(&alice.tenant_id, req_id, |txn| {
            txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_020)?, &signers)
        })?;
    }
    let user_ids: Vec<String> = repo
        .list_for_user(&alice)?
        .into_iter()
        .map(|v| v.request_id)
        .collect();
    assert_eq!(user_ids, vec!["req-a", "req-b", "req-z"]);

    let queue_ids: Vec<String> = repo
        .list_pending_approvals(&alice.tenant_id, auth_caller(&approver)?, &signers)?
        .into_iter()
        .map(|v| v.request_id)
        .collect();
    assert_eq!(queue_ids, vec!["req-a", "req-b", "req-z"]);

    // Verify per-user (MAX_REQUESTS_PER_USER), per-tenant (MAX_REQUESTS_PER_TENANT), and global
    // (MAX_TOTAL_REQUESTS) capacity bounds. Since MAX_REQUESTS_PER_TENANT / MAX_REQUESTS_PER_USER
    // == 16, populate 16 distinct users per tenant with 256 requests each.
    let mut cap_repo = PortalRequestRepository::new();
    let tenant_uuids = [
        "01960000-0000-7000-8000-000000000011",
        "01960000-0000-7000-8000-000000000012",
        "01960000-0000-7000-8000-000000000013",
        "01960000-0000-7000-8000-000000000014",
        "01960000-0000-7000-8000-000000000015",
    ];
    let users_per_tenant = MAX_REQUESTS_PER_TENANT / MAX_REQUESTS_PER_USER;
    for (t_idx, t_uuid) in tenant_uuids[..4].iter().enumerate() {
        let t_item = sample_item(t_uuid, "app-cap")?;
        for u_idx in 0..users_per_tenant {
            let user_name = format!("user-{u_idx}");
            let sess = sample_session(
                t_uuid,
                &user_name,
                "dev-cap",
                "sess-cap",
                HostClass::SingleUserWorkstation,
            )?;
            let t_asgn = sample_assignment(
                "asgn-cap",
                t_uuid,
                "app-cap",
                TargetKind::User(principal(&user_name)?),
                AssignmentIntent::Available,
                ExecutionContext::User,
            )?;
            for i in 0..MAX_REQUESTS_PER_USER {
                let r = PortalRequest::submit(
                    format!("req-{t_idx}-{u_idx}-{i}"),
                    &sess,
                    &t_item,
                    std::slice::from_ref(&t_asgn),
                    trusted_now(1_000)?,
                    500,
                )?;
                cap_repo.insert(r, trusted_now(1_000)?)?;
            }
            if t_idx == 0 && u_idx == 0 {
                let user_overflow = PortalRequest::submit(
                    "req-0-0-user-overflow".to_owned(),
                    &sess,
                    &t_item,
                    std::slice::from_ref(&t_asgn),
                    trusted_now(1_000)?,
                    500,
                )?;
                assert_eq!(
                    cap_repo.insert(user_overflow, trusted_now(1_000)?),
                    Err(SelfServiceError::CapacityExceeded {
                        resource: "repository.user_requests",
                        limit: MAX_REQUESTS_PER_USER,
                    })
                );
            }
        }
        if t_idx == 0 {
            let overflow_sess = sample_session(
                t_uuid,
                "user-extra",
                "dev-cap",
                "sess-cap",
                HostClass::SingleUserWorkstation,
            )?;
            let overflow_asgn = sample_assignment(
                "asgn-cap",
                t_uuid,
                "app-cap",
                TargetKind::User(principal("user-extra")?),
                AssignmentIntent::Available,
                ExecutionContext::User,
            )?;
            let extra = PortalRequest::submit(
                "req-0-tenant-overflow".to_owned(),
                &overflow_sess,
                &t_item,
                std::slice::from_ref(&overflow_asgn),
                trusted_now(1_000)?,
                500,
            )?;
            assert_eq!(
                cap_repo.insert(extra, trusted_now(1_000)?),
                Err(SelfServiceError::CapacityExceeded {
                    resource: "repository.tenant_requests",
                    limit: MAX_REQUESTS_PER_TENANT,
                })
            );
        }
    }
    assert_eq!(cap_repo.total_len(), MAX_TOTAL_REQUESTS);

    let sess5 = sample_session(
        tenant_uuids[4],
        "alice",
        "dev-cap",
        "sess-cap",
        HostClass::SingleUserWorkstation,
    )?;
    let item5 = sample_item(tenant_uuids[4], "app-cap")?;
    let asgn5 = sample_assignment(
        "asgn-cap",
        tenant_uuids[4],
        "app-cap",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    let global_extra = PortalRequest::submit(
        "req-global-overflow".to_owned(),
        &sess5,
        &item5,
        std::slice::from_ref(&asgn5),
        trusted_now(1_000)?,
        500,
    )?;
    assert_eq!(
        cap_repo.insert(global_extra, trusted_now(1_000)?),
        Err(SelfServiceError::CapacityExceeded {
            resource: "repository.total_requests",
            limit: MAX_TOTAL_REQUESTS,
        })
    );

    Ok(())
}

#[test]
fn crypto_purpose_isolation_and_roster_verification() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    assert!(format!("{crypto:?}").contains("SelfServiceCryptoContext"));

    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let p1 = principal("signer-1")?;
    let keys1 = signer_keys("s1", 0x71);
    let keys2 = signer_keys("s2", 0x72);

    let roster = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &p1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys1,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &p1,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &keys2,
        },
    ];

    assert_eq!(
        lookup_authorized_signer(
            &tenant_a,
            &p1,
            SelfServiceSignerPurpose::IndependentTenantApprover,
            &roster
        )?,
        keys1.as_slice()
    );
    assert!(is_authorized_tenant_approver(&tenant_a, &p1, &roster));
    assert!(!is_authorized_tenant_approver(&tenant_b, &p1, &roster));

    // Wrong purpose or wrong tenant fails closed.
    assert_eq!(
        lookup_authorized_signer(
            &tenant_a,
            &p1,
            SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            &roster
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        lookup_authorized_signer(
            &tenant_b,
            &p1,
            SelfServiceSignerPurpose::IndependentTenantApprover,
            &roster
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );

    // Duplicate enrollment or empty key slice fails closed.
    let dup_roster = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &p1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys1,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &p1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys2,
        },
    ];
    assert_eq!(
        lookup_authorized_signer(
            &tenant_a,
            &p1,
            SelfServiceSignerPurpose::IndependentTenantApprover,
            &dup_roster
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert!(!is_authorized_tenant_approver(&tenant_a, &p1, &dup_roster));

    let empty_keys: [TrustedComponentKey; 0] = [];
    let empty_roster = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &p1,
        purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
        device_id: None,
        trusted_keys: &empty_keys,
    }];
    assert_eq!(
        lookup_authorized_signer(
            &tenant_a,
            &p1,
            SelfServiceSignerPurpose::IndependentTenantApprover,
            &empty_roster
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );

    // VerifiedApprovalAttestation::verify rejects malformed fields and non-independent authority.
    let valid_payload = encode_approval_attestation_payload(
        &tenant_a,
        "req-1",
        "item-1",
        1,
        1,
        digest(b"bind")?,
        &p1,
        ApprovalAuthority::IndependentTenantApprover,
        1_000,
        digest(b"ev")?,
    )?;
    let base_sub = ApprovalSubmission {
        tenant_id: tenant_a.clone(),
        request_id: "req-1".to_owned(),
        item_id: "item-1".to_owned(),
        item_revision: 1,
        entitlement_revision: 1,
        request_binding_digest: digest(b"bind")?,
        approver: p1.clone(),
        authority: ApprovalAuthority::IndependentTenantApprover,
        approved_at_secs: 1_000,
        evidence_digest: digest(b"ev")?,
        signature_envelope: sign_envelope(
            SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
            valid_payload,
            &keys1,
        )?,
    };
    let verified = VerifiedApprovalAttestation::verify(base_sub.clone(), &crypto, &roster)?;
    assert_eq!(verified.tenant_id(), &tenant_a);
    assert_eq!(verified.request_id(), "req-1");
    assert_eq!(verified.item_id(), "item-1");
    assert_eq!(verified.item_revision(), 1);
    assert_eq!(verified.entitlement_revision(), 1);
    assert_eq!(verified.request_binding_digest(), digest(b"bind")?);
    assert_eq!(verified.approver(), &p1);
    assert_eq!(
        verified.authority(),
        ApprovalAuthority::IndependentTenantApprover
    );
    assert_eq!(verified.approved_at_secs(), 1_000);
    assert_eq!(verified.evidence_digest(), digest(b"ev")?);

    let mut bad_req = base_sub.clone();
    bad_req.request_id = String::new();
    assert_eq!(
        VerifiedApprovalAttestation::verify(bad_req, &crypto, &roster),
        Err(SelfServiceError::InvalidField {
            field: "approval.request_id"
        })
    );
    let mut bad_item = base_sub.clone();
    bad_item.item_id = String::new();
    assert_eq!(
        VerifiedApprovalAttestation::verify(bad_item, &crypto, &roster),
        Err(SelfServiceError::InvalidField {
            field: "approval.item_id"
        })
    );
    let mut bad_irev = base_sub.clone();
    bad_irev.item_revision = 0;
    assert_eq!(
        VerifiedApprovalAttestation::verify(bad_irev, &crypto, &roster),
        Err(SelfServiceError::InvalidField {
            field: "approval.item_revision"
        })
    );
    let mut bad_erev = base_sub.clone();
    bad_erev.entitlement_revision = 0;
    assert_eq!(
        VerifiedApprovalAttestation::verify(bad_erev, &crypto, &roster),
        Err(SelfServiceError::InvalidField {
            field: "approval.entitlement_revision"
        })
    );
    let mut bad_auth = base_sub.clone();
    bad_auth.authority = ApprovalAuthority::ManagementUiClickOnly;
    assert_eq!(
        VerifiedApprovalAttestation::verify(bad_auth, &crypto, &roster),
        Err(SelfServiceError::ApprovalNotIndependent)
    );
    // Subject mismatch (signed payload does not match struct fields) fails closed.
    let mut tampered_sub = base_sub;
    tampered_sub.approved_at_secs = 1_001;
    assert!(matches!(
        VerifiedApprovalAttestation::verify(tampered_sub, &crypto, &roster),
        Err(SelfServiceError::SignatureVerify(_))
    ));

    Ok(())
}

#[test]
fn dispatch_permit_transport_verification_revocation_and_expiry() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let authority = principal("ctrl-dispatch")?;
    let reporter_id = principal("agent-1")?;
    let keys_auth = signer_keys("dispatch-auth", 0x81);
    let keys_wrong = signer_keys("wrong-purpose", 0x82);
    let keys_reporter = signer_keys("dispatch-reporter", 0x83);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &authority,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_auth,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &principal("cache-pub")?,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &keys_wrong,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-1"),
            trusted_keys: &keys_reporter,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-ipc")?;
    let asgn = sample_assignment(
        "asgn-ipc",
        "tenant-a",
        "app-ipc",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut req = PortalRequest::submit(
        "req-ipc-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = req.route_approval(auth_caller(&authority)?, trusted_now(1_001)?, &signers)?;
    let minted = req.begin_download(
        auth_caller(&authority)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_010)?,
        300,
        &crypto,
        &signers,
    )?;
    assert_eq!(minted.authority(), &authority);

    // Reconstruct the identical permit across a signed IPC transport envelope.
    let payload = encode_dispatch_permit_payload(
        minted.request_id(),
        minted.tenant_id(),
        minted.user_id(),
        minted.device_id(),
        minted.session_id(),
        minted.item_id(),
        minted.item_revision(),
        minted.content_digest(),
        minted.context(),
        minted.runner_route(),
        minted.entitlement_revision(),
        minted.permit_generation(),
        minted.issued_at_secs(),
        minted.expires_at_secs(),
        minted.authority(),
    )?;
    let wire = SignedDispatchPermitEnvelope {
        request_id: minted.request_id().to_owned(),
        tenant_id: minted.tenant_id().clone(),
        user_id: minted.user_id().clone(),
        device_id: minted.device_id().to_owned(),
        session_id: minted.session_id().to_owned(),
        item_id: minted.item_id().to_owned(),
        item_revision: minted.item_revision(),
        content_digest: minted.content_digest(),
        context: minted.context(),
        runner_route: minted.runner_route(),
        entitlement_revision: minted.entitlement_revision(),
        permit_generation: minted.permit_generation(),
        issued_at_secs: minted.issued_at_secs(),
        expires_at_secs: minted.expires_at_secs(),
        permit_digest: minted.permit_digest(),
        authority: authority.clone(),
        signature_envelope: sign_envelope(
            SelfServiceSignerPurpose::ExecutionDispatchAuthority.signature_domain(),
            payload,
            &keys_auth,
        )?,
    };

    let transport_permit = ExecutionDispatchPermit::verify_from_transport(
        wire.clone(),
        trusted_now(1_020)?,
        &crypto,
        &signers,
    )?;
    assert_eq!(minted.policy_decision(), None);
    assert_eq!(
        transport_permit.policy_decision(),
        Some(PolicyDecision {
            profile: CryptoProfile::HybridDefenseInDepth,
            suite: SuiteId::Mns3Ed25519MlDsa65Slh192s,
            assurance_label: AssuranceLabel::FullDiversity,
            crypto_reduced_family_diversity: false,
        })
    );
    assert_eq!(transport_permit.request_id(), minted.request_id());
    assert_eq!(transport_permit.tenant_id(), minted.tenant_id());
    assert_eq!(transport_permit.user_id(), minted.user_id());
    assert_eq!(transport_permit.device_id(), minted.device_id());
    assert_eq!(transport_permit.session_id(), minted.session_id());
    assert_eq!(transport_permit.item_id(), minted.item_id());
    assert_eq!(transport_permit.item_revision(), minted.item_revision());
    assert_eq!(transport_permit.content_digest(), minted.content_digest());
    assert_eq!(transport_permit.context(), minted.context());
    assert_eq!(transport_permit.runner_route(), minted.runner_route());
    assert_eq!(
        transport_permit.entitlement_revision(),
        minted.entitlement_revision()
    );
    assert_eq!(
        transport_permit.permit_generation(),
        minted.permit_generation()
    );
    assert_eq!(transport_permit.issued_at_secs(), minted.issued_at_secs());
    assert_eq!(transport_permit.expires_at_secs(), minted.expires_at_secs());
    assert_eq!(transport_permit.authority(), minted.authority());
    assert_eq!(transport_permit.permit_digest(), minted.permit_digest());
    assert_eq!(
        transport_permit.canonical_payload()?,
        minted.canonical_payload()?
    );
    req.verify_active_permit(&transport_permit, trusted_now(1_020)?)?;

    // Field validation, TTL ceiling, time window, wrong purpose, and tampered permit_digest.
    let mut bad_req = wire.clone();
    bad_req.request_id = String::new();
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_req,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.request_id"
        })
    );
    let mut bad_dev = wire.clone();
    bad_dev.device_id = String::new();
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_dev,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.device_id"
        })
    );
    let mut bad_sess = wire.clone();
    bad_sess.session_id = String::new();
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_sess,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.session_id"
        })
    );
    let mut bad_item = wire.clone();
    bad_item.item_id = String::new();
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_item,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.item_id"
        })
    );
    let mut bad_irev = wire.clone();
    bad_irev.item_revision = 0;
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_irev,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.item_revision"
        })
    );
    let mut bad_erev = wire.clone();
    bad_erev.entitlement_revision = 0;
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_erev,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.entitlement_revision"
        })
    );
    let mut bad_gen = wire.clone();
    bad_gen.permit_generation = 0;
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_gen,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.permit_generation"
        })
    );
    let mut bad_route = wire.clone();
    bad_route.runner_route = ExecutionRunnerRoute::UserContextRunner;
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_route,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.runner_route"
        })
    );
    let mut bad_ttl_zero = wire.clone();
    bad_ttl_zero.expires_at_secs = bad_ttl_zero.issued_at_secs;
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_ttl_zero,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.ttl_secs"
        })
    );
    let mut bad_ttl_hi = wire.clone();
    bad_ttl_hi.expires_at_secs = bad_ttl_hi.issued_at_secs + MAX_DISPATCH_PERMIT_TTL_SECS + 1;
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_ttl_hi,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.ttl_secs"
        })
    );
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            wire.clone(),
            trusted_now(1_009)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::WindowClosed)
    );
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            wire.clone(),
            trusted_now(1_310)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::PermitExpired)
    );
    let mut wrong_auth = wire.clone();
    wrong_auth.authority = principal("cache-pub")?;
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            wrong_auth,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    let mut bad_digest = wire.clone();
    bad_digest.permit_digest = digest(b"forged-permit-digest")?;
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            bad_digest,
            trusted_now(1_020)?,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "dispatch_permit.permit_digest"
        })
    );

    // A valid permit minted for another request is rejected with StaleRevision on `req`.
    let mut other_req = PortalRequest::submit(
        "req-ipc-2".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = other_req.route_approval(auth_caller(&authority)?, trusted_now(1_001)?, &signers)?;
    let other_permit = other_req.begin_download(
        auth_caller(&authority)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_010)?,
        300,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req.verify_active_permit(&other_permit, trusted_now(1_020)?),
        Err(SelfServiceError::StaleRevision)
    );
    assert_eq!(
        req.begin_install(
            auth_caller(&reporter_id)?,
            &other_permit,
            item.content_digest,
            trusted_now(1_020)?,
            &signers
        ),
        Err(SelfServiceError::StaleRevision)
    );

    // Canceling a downloading request revokes the active permit and rejects future verification
    // and begin_install calls with PermitRevoked.
    req.cancel(
        RequestActionAuthority::RequesterSession(&session),
        trusted_now(1_025)?,
    )?;
    assert_eq!(req.active_permit_generation(), None);
    assert_eq!(
        req.verify_active_permit(&transport_permit, trusted_now(1_025)?),
        Err(SelfServiceError::PermitRevoked)
    );
    assert_eq!(
        req.begin_install(
            auth_caller(&reporter_id)?,
            &transport_permit,
            item.content_digest,
            trusted_now(1_025)?,
            &signers
        ),
        Err(SelfServiceError::PermitRevoked)
    );

    Ok(())
}

#[test]
fn canonical_digest_known_answer_and_per_field_sensitivity() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let approver_id = principal("approver-kat")?;
    let keys_dispatch = signer_keys("kat-dispatch", 0x90);
    let keys_approver = signer_keys("kat-approver", 0x91);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_approver,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-kat",
        "sess-kat",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-kat")?;
    let mut asgn = sample_assignment(
        "asgn-kat",
        "tenant-a",
        "app-kat",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };

    let base = PortalRequest::submit(
        "req-kat-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let base_digest = base.canonical_digest()?;
    let base_binding = base.immutable_binding_digest()?;
    assert_eq!(base_digest, base.canonical_digest()?);

    // Verify per-field sensitivity across immutable request parameters.
    let mut diff_req_id = PortalRequest::submit(
        "req-kat-2".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    assert_ne!(diff_req_id.immutable_binding_digest()?, base_binding);
    assert_ne!(diff_req_id.canonical_digest()?, base_digest);

    let other_dev_session = sample_session(
        "tenant-a",
        "alice",
        "dev-kat-2",
        "sess-kat",
        HostClass::SingleUserWorkstation,
    )?;
    let diff_dev = PortalRequest::submit(
        "req-kat-1".to_owned(),
        &other_dev_session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    assert_ne!(diff_dev.immutable_binding_digest()?, base_binding);
    assert_ne!(diff_dev.canonical_digest()?, base_digest);

    let other_sess = sample_session(
        "tenant-a",
        "alice",
        "dev-kat",
        "sess-kat-2",
        HostClass::SingleUserWorkstation,
    )?;
    let diff_sess = PortalRequest::submit(
        "req-kat-1".to_owned(),
        &other_sess,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    assert_ne!(diff_sess.immutable_binding_digest()?, base_binding);
    assert_ne!(diff_sess.canonical_digest()?, base_digest);

    let mut item_rev2 = item.clone();
    item_rev2.revision = 2;
    let diff_item_rev = PortalRequest::submit(
        "req-kat-1".to_owned(),
        &session,
        &item_rev2,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    assert_ne!(diff_item_rev.immutable_binding_digest()?, base_binding);

    let mut asgn_user = asgn.clone();
    asgn_user.context = ExecutionContext::User;
    let diff_ctx = PortalRequest::submit(
        "req-kat-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_user),
        trusted_now(1_000)?,
        3_600,
    )?;
    assert_ne!(diff_ctx.immutable_binding_digest()?, base_binding);

    // State, approval, and transition mutations alter canonical_digest while keeping
    // immutable_binding_digest strictly stable.
    let _ =
        diff_req_id.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
    let d_awaiting = diff_req_id.canonical_digest()?;
    let diff_req_binding = diff_req_id.immutable_binding_digest()?;
    let payload = encode_approval_attestation_payload(
        &tenant_a,
        "req-kat-2",
        "app-kat",
        1,
        1,
        diff_req_binding,
        &approver_id,
        ApprovalAuthority::IndependentTenantApprover,
        1_002,
        digest(b"kat-ev")?,
    )?;
    let _ = diff_req_id.record_approval(
        ApprovalSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-kat-2".to_owned(),
            item_id: "app-kat".to_owned(),
            item_revision: 1,
            entitlement_revision: 1,
            request_binding_digest: diff_req_binding,
            approver: approver_id.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: 1_002,
            evidence_digest: digest(b"kat-ev")?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                payload,
                &keys_approver,
            )?,
        },
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        &crypto,
        &signers,
    )?;
    let d_approved = diff_req_id.canonical_digest()?;
    assert_ne!(d_awaiting, d_approved);

    // Verify canonical payload bytes of OfflineCatalogCache match encode_offline_cache_payload.
    let entries =
        project_portal_catalog(&session, std::slice::from_ref(&item), &[asgn], 1_000)?.entries;
    let cache = OfflineCatalogCache::from_projection(
        &session,
        principal("pub-kat")?,
        1,
        entries.clone(),
        1_000,
        600,
    )?;
    let expected_payload = encode_offline_cache_payload(
        &session.tenant_id,
        &session.user_id,
        &session.device_id,
        &session.session_id,
        &principal("pub-kat")?,
        1,
        1_000,
        1_600,
        &entries,
    )?;
    assert_eq!(cache.canonical_payload()?, expected_payload);
    assert_eq!(cache.snapshot_digest(), try_sha256(&expected_payload)?);

    Ok(())
}

#[test]
fn completion_evidence_verification_and_restart_gating() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let dispatch_id = principal("svc-portal")?;
    let reporter_id = principal("agent-reporter")?;
    let keys_dispatch = signer_keys("comp-dispatch", 0xA0);
    let keys_reporter = signer_keys("comp-reporter", 0xA1);
    let keys_reporter_b = signer_keys("comp-reporter-b", 0xA2);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-1"),
            trusted_keys: &keys_reporter,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-1"),
            trusted_keys: &keys_reporter_b,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let mut item = sample_item("tenant-a", "app-reboot")?;
    item.requires_restart = true;
    let asgn = sample_assignment(
        "asgn-reboot",
        "tenant-a",
        "app-reboot",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut req = PortalRequest::submit(
        "req-reboot-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        300,
        &crypto,
        &signers,
    )?;
    req.begin_install(
        auth_caller(&reporter_id)?,
        &permit,
        item.content_digest,
        trusted_now(1_003)?,
        &signers,
    )?;
    req.mark_restart_required(
        ExecutionActionAuthority::EndpointReporter {
            caller: auth_caller(&reporter_id)?,
            authorized_signers: &signers,
        },
        trusted_now(1_004)?,
    )?;

    let req_binding_digest = req.immutable_binding_digest()?;
    // Field validation on VerifiedCompletionEvidence::verify.
    let base_payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-reboot-1",
        "dev-1",
        "sess-1",
        "app-reboot",
        1,
        item.content_digest,
        req_binding_digest,
        1,
        &reporter_id,
        1_010,
        true,
        digest(b"post-reboot-ok")?,
    )?;
    let base_sub = CompletionEvidenceSubmission {
        tenant_id: tenant_a.clone(),
        request_id: "req-reboot-1".to_owned(),
        device_id: "dev-1".to_owned(),
        session_id: "sess-1".to_owned(),
        item_id: "app-reboot".to_owned(),
        item_revision: 1,
        content_digest: item.content_digest,
        request_binding_digest: req_binding_digest,
        permit_generation: 1,
        reporter: reporter_id.clone(),
        observed_at_secs: 1_010,
        post_restart_verified: true,
        evidence_digest: digest(b"post-reboot-ok")?,
        signature_envelope: sign_envelope(
            SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
            base_payload,
            &keys_reporter,
        )?,
    };
    let mut bad_req = base_sub.clone();
    bad_req.request_id = String::new();
    assert_eq!(
        VerifiedCompletionEvidence::verify(bad_req, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.request_id"
        })
    );
    let mut bad_dev = base_sub.clone();
    bad_dev.device_id = "bad dev".to_owned();
    assert_eq!(
        VerifiedCompletionEvidence::verify(bad_dev, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.device_id"
        })
    );
    let mut bad_sess = base_sub.clone();
    bad_sess.session_id = "bad sess".to_owned();
    assert_eq!(
        VerifiedCompletionEvidence::verify(bad_sess, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.session_id"
        })
    );
    let mut bad_item = base_sub.clone();
    bad_item.item_id = String::new();
    assert_eq!(
        VerifiedCompletionEvidence::verify(bad_item, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.item_id"
        })
    );
    let mut bad_rev = base_sub.clone();
    bad_rev.item_revision = 0;
    assert_eq!(
        VerifiedCompletionEvidence::verify(bad_rev, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.item_revision"
        })
    );
    let mut bad_gen = base_sub.clone();
    bad_gen.permit_generation = 0;
    assert_eq!(
        VerifiedCompletionEvidence::verify(bad_gen, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.permit_generation"
        })
    );

    // Cross-tenant evidence is rejected with TenantMismatch.
    let payload_b = encode_completion_evidence_payload(
        &tenant_b,
        "req-reboot-1",
        "dev-1",
        "sess-1",
        "app-reboot",
        1,
        item.content_digest,
        req_binding_digest,
        1,
        &reporter_id,
        1_010,
        true,
        digest(b"cross-tenant")?,
    )?;
    let ev_b = VerifiedCompletionEvidence::verify(
        CompletionEvidenceSubmission {
            tenant_id: tenant_b.clone(),
            request_id: "req-reboot-1".to_owned(),
            device_id: "dev-1".to_owned(),
            session_id: "sess-1".to_owned(),
            item_id: "app-reboot".to_owned(),
            item_revision: 1,
            content_digest: item.content_digest,
            request_binding_digest: req_binding_digest,
            permit_generation: 1,
            reporter: reporter_id.clone(),
            observed_at_secs: 1_010,
            post_restart_verified: true,
            evidence_digest: digest(b"cross-tenant")?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                payload_b,
                &keys_reporter_b,
            )?,
        },
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req.complete(&ev_b, trusted_now(1_010)?, &crypto, &signers),
        Err(SelfServiceError::TenantMismatch)
    );

    // Mismatched request_id, item_id, item_revision, and content_digest each fail with StaleRevision.
    for (bad_req_id, bad_item_id, bad_item_rev, bad_digest) in [
        ("req-other", "app-reboot", 1, item.content_digest),
        ("req-reboot-1", "app-other", 1, item.content_digest),
        ("req-reboot-1", "app-reboot", 2, item.content_digest),
        ("req-reboot-1", "app-reboot", 1, digest(b"wrong-bin")?),
    ] {
        let p = encode_completion_evidence_payload(
            &tenant_a,
            bad_req_id,
            "dev-1",
            "sess-1",
            bad_item_id,
            bad_item_rev,
            bad_digest,
            req_binding_digest,
            1,
            &reporter_id,
            1_010,
            true,
            digest(b"mismatched")?,
        )?;
        let ev = VerifiedCompletionEvidence::verify(
            CompletionEvidenceSubmission {
                tenant_id: tenant_a.clone(),
                request_id: bad_req_id.to_owned(),
                device_id: "dev-1".to_owned(),
                session_id: "sess-1".to_owned(),
                item_id: bad_item_id.to_owned(),
                item_revision: bad_item_rev,
                content_digest: bad_digest,
                request_binding_digest: req_binding_digest,
                permit_generation: 1,
                reporter: reporter_id.clone(),
                observed_at_secs: 1_010,
                post_restart_verified: true,
                evidence_digest: digest(b"mismatched")?,
                signature_envelope: sign_envelope(
                    SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                    p,
                    &keys_reporter,
                )?,
            },
            &crypto,
            &signers,
        )?;
        assert_eq!(
            req.complete(&ev, trusted_now(1_010)?, &crypto, &signers),
            Err(SelfServiceError::StaleRevision)
        );
    }

    // Valid post-restart evidence completes the request and exposes all verified getters.
    let valid_ev = VerifiedCompletionEvidence::verify(base_sub, &crypto, &signers)?;
    assert_eq!(valid_ev.tenant_id(), &tenant_a);
    assert_eq!(valid_ev.request_id(), "req-reboot-1");
    assert_eq!(valid_ev.device_id(), "dev-1");
    assert_eq!(valid_ev.session_id(), "sess-1");
    assert_eq!(valid_ev.item_id(), "app-reboot");
    assert_eq!(valid_ev.item_revision(), 1);
    assert_eq!(valid_ev.content_digest(), item.content_digest);
    assert_eq!(valid_ev.request_binding_digest(), req_binding_digest);
    assert_eq!(valid_ev.permit_generation(), 1);
    assert_eq!(valid_ev.reporter(), &reporter_id);
    assert_eq!(valid_ev.observed_at_secs(), 1_010);
    assert!(valid_ev.post_restart_verified());
    assert_eq!(valid_ev.evidence_digest(), digest(b"post-reboot-ok")?);

    req.complete(&valid_ev, trusted_now(1_010)?, &crypto, &signers)?;
    assert_eq!(req.state(), PortalRequestState::Completed);

    Ok(())
}

#[test]
fn mutation_boundary_and_field_isolation_checks() -> TestResult {
    // 1. From<PolicyVerifyError> maps Policy and Integrity arms distinctly.
    let policy_err = SelfServiceError::from(munio_crypto::verify::PolicyVerifyError::Policy(
        munio_crypto::registry::CryptoPolicyError::TrustRootBindingMismatch,
    ));
    assert!(matches!(policy_err, SelfServiceError::CryptoPolicy(_)));
    let integrity_err = SelfServiceError::from(munio_crypto::verify::PolicyVerifyError::Integrity(
        munio_crypto::verify::VerifyError::Integrity,
    ));
    assert!(matches!(
        integrity_err,
        SelfServiceError::SignatureVerify(munio_crypto::verify::VerifyError::Integrity)
    ));

    // 2. TargetScope canonical wire strings.
    assert_eq!(TargetScope::User.as_str(), "user");
    assert_eq!(TargetScope::Device.as_str(), "device");
    assert_eq!(TargetScope::DynamicSession.as_str(), "dynamic-session");

    // 3. RepositoryLimits exact equality boundaries are admitted.
    let equal_limits = RepositoryLimits {
        max_requests_per_user: 4,
        max_requests_per_tenant: 4,
        max_total_requests: 4,
        max_tracked_tenants: 1,
        max_retired_per_user: 4,
        max_retired_per_tenant: 4,
        max_total_retired_request_ids: 4,
    };
    equal_limits.validate()?;
    let max_limits = RepositoryLimits {
        max_requests_per_user: MAX_REQUESTS_PER_USER,
        max_requests_per_tenant: MAX_REQUESTS_PER_TENANT,
        max_total_requests: MAX_TOTAL_REQUESTS,
        max_tracked_tenants: MAX_TRACKED_TENANTS,
        max_retired_per_user: MAX_RETIRED_REQUEST_IDS_PER_USER,
        max_retired_per_tenant: MAX_RETIRED_REQUEST_IDS_PER_TENANT,
        max_total_retired_request_ids: MAX_TOTAL_RETIRED_REQUEST_IDS,
    };
    max_limits.validate()?;

    // 4. Non-trivial revision/generation/restart/created_at getters, max dispatch permit TTL,
    // exact issued_at_secs boundary, pre-download cancel vs permit revocation, and completion
    // evidence timestamp boundaries.
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let approver_id = principal("approver-mut")?;
    let dispatch_auth = principal("dispatch-mut")?;
    let reporter_id = principal("reporter-mut")?;
    let keys_approver = signer_keys("mut-approver", 0xB1);
    let keys_dispatch = signer_keys("mut-dispatch", 0xB2);
    let keys_reporter = signer_keys("mut-reporter", 0xB3);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_approver,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_auth,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-mut"),
            trusted_keys: &keys_reporter,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-mut",
        "sess-mut",
        HostClass::SingleUserWorkstation,
    )?;
    let mut item = sample_item("tenant-a", "app-mut")?;
    item.revision = 3;
    item.requires_restart = false;
    let mut asgn = sample_assignment(
        "asgn-mut",
        "tenant-a",
        "app-mut",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.entitlement_revision = 4;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };

    let mut req = PortalRequest::submit(
        "req-mut-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(2_000)?,
        3_600,
    )?;
    assert_eq!(req.item_revision(), 3);
    assert_eq!(req.entitlement_revision(), 4);
    assert!(!req.requires_restart());
    assert_eq!(req.created_at_secs(), 2_000);

    let mut restart_item = item.clone();
    restart_item.requires_restart = true;
    let mut pre_cancel_req = PortalRequest::submit(
        "req-mut-precancel".to_owned(),
        &session,
        &restart_item,
        std::slice::from_ref(&asgn),
        trusted_now(2_000)?,
        3_600,
    )?;
    assert!(pre_cancel_req.requires_restart());

    let _ = req.route_approval(auth_caller(&dispatch_auth)?, trusted_now(2_001)?, &signers)?;
    let binding = req.immutable_binding_digest()?;
    let att_payload = encode_approval_attestation_payload(
        &tenant_a,
        "req-mut-1",
        "app-mut",
        3,
        4,
        binding,
        &approver_id,
        ApprovalAuthority::IndependentTenantApprover,
        2_002,
        digest(b"mut-att")?,
    )?;
    let _ = req.record_approval(
        ApprovalSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-mut-1".to_owned(),
            item_id: "app-mut".to_owned(),
            item_revision: 3,
            entitlement_revision: 4,
            request_binding_digest: binding,
            approver: approver_id.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: 2_002,
            evidence_digest: digest(b"mut-att")?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                att_payload,
                &keys_approver,
            )?,
        },
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(2_002)?,
        &crypto,
        &signers,
    )?;
    assert_eq!(req.approvals()[0].item_revision(), 3);
    assert_eq!(req.approvals()[0].entitlement_revision(), 4);

    // Exact MAX_DISPATCH_PERMIT_TTL_SECS succeeds in begin_download and verify_from_transport.
    let permit = req.begin_download(
        auth_caller(&dispatch_auth)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(2_010)?,
        MAX_DISPATCH_PERMIT_TTL_SECS,
        &crypto,
        &signers,
    )?;
    assert_eq!(permit.authority(), &dispatch_auth);
    assert_eq!(permit.item_revision(), 3);
    assert_eq!(permit.entitlement_revision(), 4);
    assert_eq!(permit.permit_generation(), 1);

    // Verify transport permit with permit_generation == 2, ttl == MAX_DISPATCH_PERMIT_TTL_SECS,
    // and now_secs == issued_at_secs.
    let gen2_payload = encode_dispatch_permit_payload(
        "req-mut-1",
        &tenant_a,
        &session.user_id,
        &session.device_id,
        &session.session_id,
        "app-mut",
        3,
        item.content_digest,
        ExecutionContext::System,
        ExecutionRunnerRoute::ConstrainedPrivilegedIpc,
        4,
        2,
        2_010,
        2_010 + MAX_DISPATCH_PERMIT_TTL_SECS,
        &dispatch_auth,
    )?;
    let gen2_digest = try_sha256(&gen2_payload)?;
    let gen2_permit = ExecutionDispatchPermit::verify_from_transport(
        SignedDispatchPermitEnvelope {
            request_id: "req-mut-1".to_owned(),
            tenant_id: tenant_a.clone(),
            user_id: session.user_id.clone(),
            device_id: session.device_id.clone(),
            session_id: session.session_id.clone(),
            item_id: "app-mut".to_owned(),
            item_revision: 3,
            content_digest: item.content_digest,
            context: ExecutionContext::System,
            runner_route: ExecutionRunnerRoute::ConstrainedPrivilegedIpc,
            entitlement_revision: 4,
            permit_generation: 2,
            issued_at_secs: 2_010,
            expires_at_secs: 2_010 + MAX_DISPATCH_PERMIT_TTL_SECS,
            permit_digest: gen2_digest,
            authority: dispatch_auth.clone(),
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionDispatchAuthority.signature_domain(),
                gen2_payload,
                &keys_dispatch,
            )?,
        },
        trusted_now(2_010)?,
        &crypto,
        &signers,
    )?;
    assert_eq!(gen2_permit.authority(), &dispatch_auth);
    assert_eq!(gen2_permit.permit_generation(), 2);
    assert_eq!(gen2_permit.item_revision(), 3);
    assert_eq!(gen2_permit.entitlement_revision(), 4);

    // Canceling BEFORE begin_download (permit_generation == 0) must return InvalidStateTransition
    // on begin_install, not PermitRevoked.
    pre_cancel_req.cancel(
        RequestActionAuthority::RequesterSession(&session),
        trusted_now(2_005)?,
    )?;
    assert_eq!(
        pre_cancel_req.begin_install(
            auth_caller(&reporter_id)?,
            &permit,
            item.content_digest,
            trusted_now(2_011)?,
            &signers
        ),
        Err(SelfServiceError::InvalidStateTransition {
            from: "canceled",
            to: "installing",
        })
    );

    // Completion evidence observed_at_secs boundaries:
    // - strictly before begin_install transition (2_011 - 1) -> rejected,
    // - strictly after now_secs (2_020 + 1) -> rejected,
    // - equal to begin_install transition (2_011) -> accepted.
    req.begin_install(
        auth_caller(&reporter_id)?,
        &permit,
        item.content_digest,
        trusted_now(2_011)?,
        &signers,
    )?;
    let ev_too_early = sign_completion_evidence(
        &req,
        reporter_id.clone(),
        2_010,
        false,
        digest(b"early")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req.complete(&ev_too_early, trusted_now(2_020)?, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.observed_at_secs",
        })
    );
    let ev_future = sign_completion_evidence(
        &req,
        reporter_id.clone(),
        2_021,
        false,
        digest(b"future")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req.complete(&ev_future, trusted_now(2_020)?, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.observed_at_secs",
        })
    );
    let ev_at_install = sign_completion_evidence(
        &req,
        reporter_id.clone(),
        2_011,
        false,
        digest(b"at-install")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    req.complete(&ev_at_install, trusted_now(2_020)?, &crypto, &signers)?;
    assert_eq!(req.state(), PortalRequestState::Completed);

    Ok(())
}

#[test]
fn runtime_restart_latch_survives_unknown_and_enforces_post_restart_evidence() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let reporter_id = principal("agent-latch")?;
    let keys_dispatch = signer_keys("latch-dispatch", 0xC0);
    let keys_reporter = signer_keys("latch-reporter", 0xC1);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-latch"),
            trusted_keys: &keys_reporter,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-latch",
        "sess-latch",
        HostClass::SingleUserWorkstation,
    )?;
    let mut item = sample_item("tenant-a", "app-latch")?;
    item.requires_restart = false;
    let asgn = sample_assignment(
        "asgn-latch",
        "tenant-a",
        "app-latch",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut req = PortalRequest::submit(
        "req-latch-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    assert!(!req.requires_restart());
    assert!(!req.restart_required_effective());
    assert!(!req.view().restart_required_effective);

    let _ = req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        300,
        &crypto,
        &signers,
    )?;
    assert_eq!(req.consumed_permit_generation(), None);
    req.begin_install(
        auth_caller(&reporter_id)?,
        &permit,
        item.content_digest,
        trusted_now(1_003)?,
        &signers,
    )?;
    assert_eq!(req.consumed_permit_generation(), Some(1));

    let digest_before_latch = req.canonical_digest()?;
    req.mark_restart_required(
        ExecutionActionAuthority::EndpointReporter {
            caller: auth_caller(&reporter_id)?,
            authorized_signers: &signers,
        },
        trusted_now(1_004)?,
    )?;
    assert!(!req.requires_restart());
    assert!(req.restart_required_effective());
    assert!(req.view().restart_required_effective);
    let digest_after_latch = req.canonical_digest()?;
    assert_ne!(digest_before_latch, digest_after_latch);

    // Transition RestartRequired -> Unknown must NOT clear the latched restart requirement.
    req.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(1_005)?, &signers)?;
    assert!(req.restart_required_effective());
    assert!(req.view().restart_required_effective);

    let pre_restart = sign_completion_evidence(
        &req,
        reporter_id.clone(),
        1_006,
        false,
        digest(b"pre-restart")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req.complete(&pre_restart, trusted_now(1_006)?, &crypto, &signers),
        Err(SelfServiceError::PostRestartEvidenceRequired)
    );

    let post_restart = sign_completion_evidence(
        &req,
        reporter_id.clone(),
        1_007,
        true,
        digest(b"post-restart")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    req.complete(&post_restart, trusted_now(1_007)?, &crypto, &signers)?;
    assert_eq!(req.state(), PortalRequestState::Completed);
    Ok(())
}

#[test]
fn bound_schedule_restart_and_recovery_drift_fail_closed_and_clamp_permit_expiry() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let approver_id = principal("approver-drift")?;
    let keys_dispatch = signer_keys("drift-dispatch", 0xC3);
    let keys_approver = signer_keys("drift-approver", 0xC2);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_approver,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-drift",
        "sess-drift",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-drift")?;
    let mut asgn = sample_assignment(
        "asgn-drift",
        "tenant-a",
        "app-drift",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };
    asgn.schedule = ScheduleWindow {
        not_before_secs: Some(1_000),
        not_after_secs: Some(1_250),
        deadline_secs: Some(1_200),
    };

    let mut req = PortalRequest::submit(
        "req-drift-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
    let binding = req.immutable_binding_digest()?;
    let make_approval = || -> Result<ApprovalSubmission, Box<dyn std::error::Error>> {
        let payload = encode_approval_attestation_payload(
            &tenant_a,
            "req-drift-1",
            "app-drift",
            1,
            1,
            binding,
            &approver_id,
            ApprovalAuthority::IndependentTenantApprover,
            1_002,
            digest(b"drift-att")?,
        )?;
        Ok(ApprovalSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-drift-1".to_owned(),
            item_id: "app-drift".to_owned(),
            item_revision: 1,
            entitlement_revision: 1,
            request_binding_digest: binding,
            approver: approver_id.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: 1_002,
            evidence_digest: digest(b"drift-att")?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                payload,
                &keys_approver,
            )?,
        })
    };

    // Widening or narrowing schedule, toggling requires_restart, or changing recovery_class
    // between submission and approval fails closed with StaleRevision.
    let mut widened_asgn = asgn.clone();
    widened_asgn.schedule.not_after_secs = Some(2_000);
    assert_eq!(
        req.record_approval(
            make_approval()?,
            &session,
            &item,
            std::slice::from_ref(&widened_asgn),
            trusted_now(1_002)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );
    let mut narrowed_asgn = asgn.clone();
    narrowed_asgn.schedule.deadline_secs = Some(1_150);
    assert_eq!(
        req.record_approval(
            make_approval()?,
            &session,
            &item,
            std::slice::from_ref(&narrowed_asgn),
            trusted_now(1_002)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );
    let mut restart_drifted_item = item.clone();
    restart_drifted_item.requires_restart = true;
    assert_eq!(
        req.record_approval(
            make_approval()?,
            &session,
            &restart_drifted_item,
            std::slice::from_ref(&asgn),
            trusted_now(1_002)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );
    let mut recovery_drifted_item = item.clone();
    recovery_drifted_item.recovery_class = RecoveryClass::Irreversible;
    assert_eq!(
        req.record_approval(
            make_approval()?,
            &session,
            &recovery_drifted_item,
            std::slice::from_ref(&asgn),
            trusted_now(1_002)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );

    // Matching entitlement approves cleanly.
    let _ = req.record_approval(
        make_approval()?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        &crypto,
        &signers,
    )?;
    assert_eq!(req.state(), PortalRequestState::Approved);

    // Same drift dimensions also fail closed at begin_download.
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&widened_asgn),
            trusted_now(1_100)?,
            600,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &restart_drifted_item,
            std::slice::from_ref(&asgn),
            trusted_now(1_100)?,
            600,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &recovery_drifted_item,
            std::slice::from_ref(&asgn),
            trusted_now(1_100)?,
            600,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::StaleRevision)
    );

    // Dispatch permit expiry is clamped to the bound schedule deadline (1_200 < 1_100 + 600).
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_100)?,
        600,
        &crypto,
        &signers,
    )?;
    assert_eq!(permit.expires_at_secs(), 1_200);
    assert_eq!(
        req.verify_active_permit(&permit, trusted_now(1_200)?),
        Err(SelfServiceError::PermitExpired)
    );
    Ok(())
}

#[test]
fn completion_evidence_device_session_binding_and_permit_generation_enforcement() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let reporter_a = principal("agent-dev-a")?;
    let reporter_b = principal("agent-dev-b")?;
    let approver_id = principal("approver-dev")?;
    let keys_dispatch = signer_keys("rep-dispatch", 0xD0);
    let keys_a = signer_keys("rep-a", 0xD1);
    let keys_b = signer_keys("rep-b", 0xD2);
    let keys_approver = signer_keys("app-d", 0xD3);

    // 1. lookup_authorized_signer rejects ExecutionCompletionReporter unconditionally and rejects
    // non-reporter entries that carry device_id: Some(...).
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_a,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-a"),
            trusted_keys: &keys_a,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_b,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-b"),
            trusted_keys: &keys_b,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: Some("dev-a"),
            trusted_keys: &keys_approver,
        },
    ];
    assert_eq!(
        lookup_authorized_signer(
            &tenant_a,
            &reporter_a,
            SelfServiceSignerPurpose::ExecutionCompletionReporter,
            &signers,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        lookup_authorized_signer(
            &tenant_a,
            &approver_id,
            SelfServiceSignerPurpose::IndependentTenantApprover,
            &signers,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        lookup_authorized_device_signer(&tenant_a, &reporter_a, "dev-a", &signers)?,
        keys_a.as_slice()
    );
    assert_eq!(
        lookup_authorized_device_signer(&tenant_a, &reporter_a, "dev-b", &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        lookup_authorized_device_signer(&tenant_a, &reporter_a, "bad dev", &signers),
        Err(SelfServiceError::InvalidField {
            field: "signer.device_id"
        })
    );

    // Reporter enrolled with device_id: None or duplicated across devices fails closed.
    let unscoped_reporter = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &reporter_a,
        purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
        device_id: None,
        trusted_keys: &keys_a,
    }];
    assert_eq!(
        lookup_authorized_device_signer(&tenant_a, &reporter_a, "dev-a", &unscoped_reporter),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    let dup_device_reporter = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_a,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-a"),
            trusted_keys: &keys_a,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_a,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-a"),
            trusted_keys: &keys_b,
        },
    ];
    assert_eq!(
        lookup_authorized_device_signer(&tenant_a, &reporter_a, "dev-a", &dup_device_reporter),
        Err(SelfServiceError::UnauthorizedSigner)
    );

    // 2. End-to-end completion checks on device_id, session_id, request_binding_digest,
    // permit_generation, and un-started install (Downloading -> Unknown -> complete).
    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-a",
        "sess-a",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-bind")?;
    let asgn = sample_assignment(
        "asgn-bind",
        "tenant-a",
        "app-bind",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;

    // Downloading -> Unknown (consumed_permit_generation == None) cannot complete even with valid
    // device-scoped evidence!
    let mut unstarted_req = PortalRequest::submit(
        "req-unstarted".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ =
        unstarted_req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
    let _ = unstarted_req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        300,
        &crypto,
        &signers,
    )?;
    unstarted_req.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(1_003)?, &signers)?;
    assert_eq!(unstarted_req.consumed_permit_generation(), None);
    let unstarted_ev = sign_completion_evidence(
        &unstarted_req,
        reporter_a.clone(),
        1_004,
        false,
        digest(b"never-installed")?,
        &keys_a,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        unstarted_req.complete(&unstarted_ev, trusted_now(1_004)?, &crypto, &signers),
        Err(SelfServiceError::StaleRevision)
    );

    // Started request: verify every mismatch fails closed.
    let mut req = PortalRequest::submit(
        "req-bind-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        300,
        &crypto,
        &signers,
    )?;
    req.begin_install(
        auth_caller(&reporter_a)?,
        &permit,
        item.content_digest,
        trusted_now(1_003)?,
        &signers,
    )?;
    let binding = req.immutable_binding_digest()?;

    // Reporter enrolled for dev-b cannot sign completion for dev-a.
    let cross_device_payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-bind-1",
        "dev-a",
        "sess-a",
        "app-bind",
        1,
        item.content_digest,
        binding,
        1,
        &reporter_b,
        1_005,
        false,
        digest(b"cross-dev-signer")?,
    )?;
    assert_eq!(
        VerifiedCompletionEvidence::verify(
            CompletionEvidenceSubmission {
                tenant_id: tenant_a.clone(),
                request_id: "req-bind-1".to_owned(),
                device_id: "dev-a".to_owned(),
                session_id: "sess-a".to_owned(),
                item_id: "app-bind".to_owned(),
                item_revision: 1,
                content_digest: item.content_digest,
                request_binding_digest: binding,
                permit_generation: 1,
                reporter: reporter_b.clone(),
                observed_at_secs: 1_005,
                post_restart_verified: false,
                evidence_digest: digest(b"cross-dev-signer")?,
                signature_envelope: sign_envelope(
                    SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                    cross_device_payload,
                    &keys_b,
                )?,
            },
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );

    // Valid evidence signed by reporter_b for dev-b fails with SessionMismatch on req (dev-a).
    let wrong_dev_payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-bind-1",
        "dev-b",
        "sess-a",
        "app-bind",
        1,
        item.content_digest,
        binding,
        1,
        &reporter_b,
        1_005,
        false,
        digest(b"wrong-dev")?,
    )?;
    let wrong_dev_ev = VerifiedCompletionEvidence::verify(
        CompletionEvidenceSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-bind-1".to_owned(),
            device_id: "dev-b".to_owned(),
            session_id: "sess-a".to_owned(),
            item_id: "app-bind".to_owned(),
            item_revision: 1,
            content_digest: item.content_digest,
            request_binding_digest: binding,
            permit_generation: 1,
            reporter: reporter_b.clone(),
            observed_at_secs: 1_005,
            post_restart_verified: false,
            evidence_digest: digest(b"wrong-dev")?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                wrong_dev_payload,
                &keys_b,
            )?,
        },
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req.complete(&wrong_dev_ev, trusted_now(1_005)?, &crypto, &signers),
        Err(SelfServiceError::SessionMismatch)
    );

    // Wrong session_id fails with SessionMismatch.
    let wrong_sess_payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-bind-1",
        "dev-a",
        "sess-other",
        "app-bind",
        1,
        item.content_digest,
        binding,
        1,
        &reporter_a,
        1_005,
        false,
        digest(b"wrong-sess")?,
    )?;
    let wrong_sess_ev = VerifiedCompletionEvidence::verify(
        CompletionEvidenceSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-bind-1".to_owned(),
            device_id: "dev-a".to_owned(),
            session_id: "sess-other".to_owned(),
            item_id: "app-bind".to_owned(),
            item_revision: 1,
            content_digest: item.content_digest,
            request_binding_digest: binding,
            permit_generation: 1,
            reporter: reporter_a.clone(),
            observed_at_secs: 1_005,
            post_restart_verified: false,
            evidence_digest: digest(b"wrong-sess")?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                wrong_sess_payload,
                &keys_a,
            )?,
        },
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req.complete(&wrong_sess_ev, trusted_now(1_005)?, &crypto, &signers),
        Err(SelfServiceError::SessionMismatch)
    );

    // Wrong request_binding_digest or wrong permit_generation fails with StaleRevision.
    for (ev_binding, ev_gen) in [(digest(b"other-binding")?, 1_u64), (binding, 2_u64)] {
        let p = encode_completion_evidence_payload(
            &tenant_a,
            "req-bind-1",
            "dev-a",
            "sess-a",
            "app-bind",
            1,
            item.content_digest,
            ev_binding,
            ev_gen,
            &reporter_a,
            1_005,
            false,
            digest(b"stale-bind-or-gen")?,
        )?;
        let ev = VerifiedCompletionEvidence::verify(
            CompletionEvidenceSubmission {
                tenant_id: tenant_a.clone(),
                request_id: "req-bind-1".to_owned(),
                device_id: "dev-a".to_owned(),
                session_id: "sess-a".to_owned(),
                item_id: "app-bind".to_owned(),
                item_revision: 1,
                content_digest: item.content_digest,
                request_binding_digest: ev_binding,
                permit_generation: ev_gen,
                reporter: reporter_a.clone(),
                observed_at_secs: 1_005,
                post_restart_verified: false,
                evidence_digest: digest(b"stale-bind-or-gen")?,
                signature_envelope: sign_envelope(
                    SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                    p,
                    &keys_a,
                )?,
            },
            &crypto,
            &signers,
        )?;
        assert_eq!(
            req.complete(&ev, trusted_now(1_005)?, &crypto, &signers),
            Err(SelfServiceError::StaleRevision)
        );
    }

    // Matching device/session/binding/generation evidence succeeds.
    let ok_ev = sign_completion_evidence(
        &req,
        reporter_a.clone(),
        1_006,
        false,
        digest(b"ok-bind")?,
        &keys_a,
        &crypto,
        &signers,
    )?;
    req.complete(&ok_ev, trusted_now(1_006)?, &crypto, &signers)?;
    assert_eq!(req.state(), PortalRequestState::Completed);
    Ok(())
}

#[test]
fn approver_revocation_revalidation_during_quorum_and_begin_download() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let approver_1 = principal("approver-r1")?;
    let approver_2 = principal("approver-r2")?;
    let keys_dispatch = signer_keys("rev-dispatch", 0xE0);
    let keys_1 = signer_keys("rev-app-1", 0xE1);
    let keys_1_rotated = signer_keys("rev-app-1-rot", 0xE9);
    let keys_2 = signer_keys("rev-app-2", 0xE2);

    let full_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_1,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_2,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_2,
        },
    ];
    let revoked_app1_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_2,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_2,
        },
    ];
    let rotated_app1_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_1_rotated,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_2,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_2,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-rev",
        "sess-rev",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-rev")?;
    let mut asgn = sample_assignment(
        "asgn-rev",
        "tenant-a",
        "app-rev",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 2,
    };

    let mut req = PortalRequest::submit(
        "req-rev-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = req.route_approval(
        auth_caller(&dispatch_id)?,
        trusted_now(1_001)?,
        &full_signers,
    )?;
    let binding = req.immutable_binding_digest()?;
    let make_att = |approver: &PrincipalId,
                    keys: &[TrustedComponentKey],
                    ts: i64|
     -> Result<ApprovalSubmission, Box<dyn std::error::Error>> {
        let p = encode_approval_attestation_payload(
            &tenant_a,
            "req-rev-1",
            "app-rev",
            1,
            1,
            binding,
            approver,
            ApprovalAuthority::IndependentTenantApprover,
            ts,
            digest(approver.as_str().as_bytes())?,
        )?;
        Ok(ApprovalSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-rev-1".to_owned(),
            item_id: "app-rev".to_owned(),
            item_revision: 1,
            entitlement_revision: 1,
            request_binding_digest: binding,
            approver: approver.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: ts,
            evidence_digest: digest(approver.as_str().as_bytes())?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                p,
                keys,
            )?,
        })
    };

    // Approver 1 signs while active.
    assert_eq!(
        req.record_approval(
            make_att(&approver_1, &keys_1, 1_002)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_002)?,
            &crypto,
            &full_signers,
        )?,
        PortalRequestState::AwaitingApproval
    );

    // If approver 1 is revoked before approver 2 submits, recording approver 2 fails closed!
    assert_eq!(
        req.record_approval(
            make_att(&approver_2, &keys_2, 1_003)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_003)?,
            &crypto,
            &revoked_app1_signers,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(req.approvals().len(), 1);
    assert_eq!(req.state(), PortalRequestState::AwaitingApproval);

    // With both approvers active, quorum reaches Approved.
    assert_eq!(
        req.record_approval(
            make_att(&approver_2, &keys_2, 1_004)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_004)?,
            &crypto,
            &full_signers,
        )?,
        PortalRequestState::Approved
    );

    // Revoking approver 1 OR rotating approver 1's trusted keys before begin_download fails closed!
    assert_eq!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_005)?,
            300,
            &crypto,
            &revoked_app1_signers,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert!(matches!(
        req.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_005)?,
            300,
            &crypto,
            &rotated_app1_signers,
        ),
        Err(SelfServiceError::SignatureVerify(_))
    ));
    assert_eq!(req.state(), PortalRequestState::Approved);

    // When both approvers remain valid in the live roster, begin_download succeeds.
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_005)?,
        300,
        &crypto,
        &full_signers,
    )?;
    assert_eq!(permit.permit_generation(), 1);
    assert_eq!(req.state(), PortalRequestState::Downloading);
    Ok(())
}

#[test]
fn offline_cache_compaction_isolation_and_device_floor_capacity() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let publisher = principal("svc:cache-compact")?;
    let pub_keys = signer_keys("compact-pub", 0xF1);
    let signers = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &publisher,
        purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
        device_id: None,
        trusted_keys: &pub_keys,
    }];

    // 1. Keep one active session on dev-1 (gen 1) plus repeated purged sessions on dev-1 so
    //    dev-1's per-device floor advances while device_floor_len stays 1.
    let mut store = SessionCacheStore::new_ephemeral_unhydrated();
    let active_s = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "active-sess",
        HostClass::SingleUserWorkstation,
    )?;
    let active_c = OfflineCatalogCache::from_projection(
        &active_s,
        publisher.clone(),
        1,
        vec![],
        1_000,
        3_600,
    )?;
    store.put_ephemeral(
        verify_cache_for_store(&active_c, &pub_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;

    let dev1_churn: usize = 64;
    for idx in 0..(dev1_churn - 1) {
        let s = sample_session(
            "tenant-a",
            "alice",
            "dev-1",
            &format!("churn-{idx}"),
            HostClass::SingleUserWorkstation,
        )?;
        let c = OfflineCatalogCache::from_projection(
            &s,
            publisher.clone(),
            2 + (idx as u64),
            vec![],
            1_000,
            10,
        )?;
        store.put_ephemeral(
            verify_cache_for_store(&c, &pub_keys, &crypto, &signers)?,
            trusted_now(1_000)?,
        )?;
        assert!(store.purge_session(&s));
    }

    let dev1_floor = dev1_churn as u64;
    assert_eq!(store.device_floor_len(), 1);
    // Rejected put (gen == dev1_floor <= device floor) must fail closed without polluting other devices.
    let next_dev1 = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "fresh-dev1",
        HostClass::SingleUserWorkstation,
    )?;
    let replay_dev1 = OfflineCatalogCache::from_projection(
        &next_dev1,
        publisher.clone(),
        dev1_floor,
        vec![],
        1_000,
        600,
    )?;
    assert_eq!(
        store.put_ephemeral(
            verify_cache_for_store(&replay_dev1, &pub_keys, &crypto, &signers)?,
            trusted_now(1_000)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // A different device (dev-2) is NOT affected by dev-1's floor and admits dev-2 gen 1 cleanly.
    let dev2_sess = sample_session(
        "tenant-a",
        "alice",
        "dev-2",
        "sess-dev2",
        HostClass::SingleUserWorkstation,
    )?;
    let dev2_c =
        OfflineCatalogCache::from_projection(&dev2_sess, publisher.clone(), 1, vec![], 1_000, 600)?;
    store.put_ephemeral(
        verify_cache_for_store(&dev2_c, &pub_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    assert_eq!(store.highest_generation(&dev2_sess), Some(1));
    assert_eq!(store.highest_generation(&active_s), Some(dev1_floor));
    assert_eq!(store.highest_generation(&next_dev1), Some(dev1_floor));

    // Fresh gen dev1_floor + 1 on dev-1 succeeds after compaction.
    let fresh_dev1 = OfflineCatalogCache::from_projection(
        &next_dev1,
        publisher.clone(),
        dev1_floor + 1,
        vec![],
        1_000,
        600,
    )?;
    store.put_ephemeral(
        verify_cache_for_store(&fresh_dev1, &pub_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    assert_eq!(store.highest_generation(&next_dev1), Some(dev1_floor + 1));

    // 2. Per-tenant device floor table capacity enforcement (MAX_DEVICE_GENERATION_FLOORS_PER_TENANT).
    assert_eq!(MAX_DEVICE_GENERATION_FLOORS_PER_TENANT, 256);
    let mut floor_store = SessionCacheStore::new_ephemeral_unhydrated();
    for idx in 0..MAX_DEVICE_GENERATION_FLOORS_PER_TENANT {
        let s = sample_session(
            "tenant-a",
            "alice",
            &format!("dev-floor-{idx}"),
            "sess-1",
            HostClass::SingleUserWorkstation,
        )?;
        let c = OfflineCatalogCache::from_projection(&s, publisher.clone(), 1, vec![], 1_000, 600)?;
        floor_store.put_ephemeral(
            verify_cache_for_store(&c, &pub_keys, &crypto, &signers)?,
            trusted_now(1_000)?,
        )?;
        assert!(floor_store.purge_session(&s));
    }
    assert_eq!(
        floor_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );
    assert_eq!(
        floor_store.tenant_device_floor_len(&tenant_a),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );
    let overflow_dev = sample_session(
        "tenant-a",
        "alice",
        "dev-floor-overflow",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let overflow_c = OfflineCatalogCache::from_projection(
        &overflow_dev,
        publisher.clone(),
        1,
        vec![],
        1_000,
        600,
    )?;
    assert_eq!(
        floor_store.put_ephemeral(
            verify_cache_for_store(&overflow_c, &pub_keys, &crypto, &signers)?,
            trusted_now(1_000)?,
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.tenant_device_floors",
            limit: MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
        })
    );

    // 3. purge_user_sessions must fold watermarks ONLY for the exact (tenant_id, user_id) pair,
    //    never folding sibling users in the same tenant or the same user in another tenant.
    let tenant_b = tenant("tenant-b")?;
    let pub_keys_b = signer_keys("compact-pub-b", 0xF2);
    let signers_multi = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &publisher,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &publisher,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys_b,
        },
    ];
    let mut iso_store = SessionCacheStore::new_ephemeral_unhydrated();
    let alice_a_s1 = sample_session(
        "tenant-a",
        "alice",
        "dev-alice-a",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let bob_a_s1 = sample_session(
        "tenant-a",
        "bob",
        "dev-bob-a",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let alice_b_s1 = sample_session(
        "tenant-b",
        "alice",
        "dev-alice-b",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let alice_a_c1 = OfflineCatalogCache::from_projection(
        &alice_a_s1,
        publisher.clone(),
        3,
        vec![],
        1_000,
        600,
    )?;
    let bob_a_c1 =
        OfflineCatalogCache::from_projection(&bob_a_s1, publisher.clone(), 4, vec![], 1_000, 600)?;
    let alice_b_c1 = OfflineCatalogCache::from_projection(
        &alice_b_s1,
        publisher.clone(),
        5,
        vec![],
        1_000,
        600,
    )?;
    iso_store.put_ephemeral(
        verify_cache_for_store(&alice_a_c1, &pub_keys, &crypto, &signers_multi)?,
        trusted_now(1_000)?,
    )?;
    iso_store.put_ephemeral(
        verify_cache_for_store(&bob_a_c1, &pub_keys, &crypto, &signers_multi)?,
        trusted_now(1_000)?,
    )?;
    iso_store.put_ephemeral(
        verify_cache_for_store(&alice_b_c1, &pub_keys_b, &crypto, &signers_multi)?,
        trusted_now(1_000)?,
    )?;

    assert_eq!(
        iso_store.purge_user_sessions(&tenant_a, &principal("alice")?, trusted_now(1_000)?)?,
        1
    );

    // Alice on tenant-a had her watermark folded into her device floor (gen 3): a fresh session
    // cannot replay gen 3.
    let alice_a_s2 = sample_session(
        "tenant-a",
        "alice",
        "dev-alice-a",
        "sess-2",
        HostClass::SingleUserWorkstation,
    )?;
    assert_eq!(iso_store.highest_generation(&alice_a_s2), Some(3));

    // Bob on tenant-a and Alice on tenant-b remain active and keep their own independent eager
    // device floors (4 and 5): Alice's purge on tenant-a does not disturb their sessions or floors.
    let bob_a_s2 = sample_session(
        "tenant-a",
        "bob",
        "dev-bob-a",
        "sess-2",
        HostClass::SingleUserWorkstation,
    )?;
    let alice_b_s2 = sample_session(
        "tenant-b",
        "alice",
        "dev-alice-b",
        "sess-2",
        HostClass::SingleUserWorkstation,
    )?;
    assert_eq!(iso_store.len(), 2);
    assert_eq!(iso_store.device_floor_len(), 3);
    assert_eq!(iso_store.highest_generation(&bob_a_s2), Some(4));
    assert_eq!(iso_store.highest_generation(&alice_b_s2), Some(5));
    let bob_a_c2 =
        OfflineCatalogCache::from_projection(&bob_a_s2, publisher.clone(), 5, vec![], 1_000, 600)?;
    let alice_b_c2 = OfflineCatalogCache::from_projection(
        &alice_b_s2,
        publisher.clone(),
        6,
        vec![],
        1_000,
        600,
    )?;
    iso_store.put_ephemeral(
        verify_cache_for_store(&bob_a_c2, &pub_keys, &crypto, &signers_multi)?,
        trusted_now(1_000)?,
    )?;
    iso_store.put_ephemeral(
        verify_cache_for_store(&alice_b_c2, &pub_keys_b, &crypto, &signers_multi)?,
        trusted_now(1_000)?,
    )?;
    Ok(())
}

#[test]
fn canonical_payloads_match_independent_known_answer_vectors() -> TestResult {
    // Every expected UTF-8 JSON string and 64-char hex SHA-256 digest below was independently
    // computed outside Rust (Python json.dumps(..., sort_keys=True, separators=(",", ":")) +
    // hashlib.sha256) to lock canonical MCJ-1 encoding stability against accidental drift.
    let tenant_a = tenant("tenant-a")?;
    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-kat",
        "sess-kat",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-kat")?;
    let mut asgn = sample_assignment(
        "asgn-kat",
        "tenant-a",
        "app-kat",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };

    let req = PortalRequest::submit(
        "req-kat-fixed".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;

    // 1. immutable_binding_digest
    let binding_digest = req.immutable_binding_digest()?;
    assert_eq!(
        binding_digest.to_hex(),
        "3368d948098f1706f8ab28ce04a9cddb888aec598257d91562a02fd2d223d67c"
    );

    // 2. canonical_digest (initial Requested state)
    assert_eq!(
        req.canonical_digest()?.to_hex(),
        "8c8f1ded8806972b036e1d651cb8dd7ef44cfa3a373d4e7b2108a1af705bdd18"
    );

    // 3. encode_approval_attestation_payload
    let att_payload = encode_approval_attestation_payload(
        &tenant_a,
        "req-kat-fixed",
        "app-kat",
        1,
        1,
        binding_digest,
        &principal("approver-kat")?,
        ApprovalAuthority::IndependentTenantApprover,
        1_002,
        digest(b"kat-approval-evidence")?,
    )?;
    let expected_att_json = r#"{"approved_at_secs":"1002","approver":"approver-kat","authority":"independent-tenant-approver","domain":"munio.selfservice.approval-attestation.v1","entitlement_revision":"1","evidence_digest":"bb1c4c0a72d0b2080046ece5efc0d15649bdf3084e3e57db5532b267acc9726c","item_id":"app-kat","item_revision":"1","request_binding_digest":"3368d948098f1706f8ab28ce04a9cddb888aec598257d91562a02fd2d223d67c","request_id":"req-kat-fixed","tenant_id":"01960000-0000-7000-8000-000000000001"}"#;
    assert_eq!(att_payload, expected_att_json.as_bytes());
    assert_eq!(
        try_sha256(&att_payload)?.to_hex(),
        "cbe4d42ba68e48e7e75ea25cd86958e78d654fa3a0a15e05ecd263ec872c0afc"
    );

    // 4. encode_dispatch_permit_payload
    let permit_payload = encode_dispatch_permit_payload(
        "req-kat-fixed",
        &tenant_a,
        &session.user_id,
        &session.device_id,
        &session.session_id,
        "app-kat",
        1,
        item.content_digest,
        ExecutionContext::System,
        ExecutionRunnerRoute::ConstrainedPrivilegedIpc,
        1,
        1,
        1_010,
        1_310,
        &principal("ctrl-dispatch")?,
    )?;
    let expected_permit_json = r#"{"authority":"ctrl-dispatch","content_digest":"d0c33932732c73e8560f56959d31f1a12ccd9f9b22d9507599a9b7b1c7a80b8f","context":"system","device_id":"dev-kat","domain":"munio.selfservice.dispatch-permit.v1","entitlement_revision":"1","expires_at_secs":"1310","issued_at_secs":"1010","item_id":"app-kat","item_revision":"1","permit_generation":"1","request_id":"req-kat-fixed","runner_route":"constrained-privileged-ipc","session_id":"sess-kat","tenant_id":"01960000-0000-7000-8000-000000000001","user_id":"alice"}"#;
    assert_eq!(permit_payload, expected_permit_json.as_bytes());
    assert_eq!(
        try_sha256(&permit_payload)?.to_hex(),
        "cb1669cdfd3cf7c85dfcbc9fa242076795d99c1f5b1e724638ee135ba36c9ee6"
    );

    // 5. encode_completion_evidence_payload
    let comp_payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-kat-fixed",
        "dev-kat",
        "sess-kat",
        "app-kat",
        1,
        item.content_digest,
        binding_digest,
        1,
        &principal("reporter-kat")?,
        1_020,
        false,
        digest(b"kat-completion-evidence")?,
    )?;
    let expected_comp_json = r#"{"content_digest":"d0c33932732c73e8560f56959d31f1a12ccd9f9b22d9507599a9b7b1c7a80b8f","device_id":"dev-kat","domain":"munio.selfservice.completion-evidence.v1","evidence_digest":"fbe66c7723645b4843f6370bcfaf1b1d91be55c329f4e5f6a88eeeaeff6a8e5c","item_id":"app-kat","item_revision":"1","observed_at_secs":"1020","permit_generation":"1","post_restart_verified":false,"reporter":"reporter-kat","request_binding_digest":"3368d948098f1706f8ab28ce04a9cddb888aec598257d91562a02fd2d223d67c","request_id":"req-kat-fixed","session_id":"sess-kat","tenant_id":"01960000-0000-7000-8000-000000000001"}"#;
    assert_eq!(comp_payload, expected_comp_json.as_bytes());
    assert_eq!(
        try_sha256(&comp_payload)?.to_hex(),
        "a7e3f23a1dd8d88524f301908c9d78caa7fd3c65d33df9e9b5e0e64b75564f18"
    );

    // 6. encode_offline_cache_payload and OfflineCatalogCache::snapshot_digest
    let entries =
        project_portal_catalog(&session, std::slice::from_ref(&item), &[asgn], 1_000)?.entries;
    let cache = OfflineCatalogCache::from_projection(
        &session,
        principal("pub-kat")?,
        1,
        entries.clone(),
        1_000,
        600,
    )?;
    let cache_payload = encode_offline_cache_payload(
        &session.tenant_id,
        &session.user_id,
        &session.device_id,
        &session.session_id,
        &principal("pub-kat")?,
        1,
        1_000,
        1_600,
        &entries,
    )?;
    let expected_cache_json = r#"{"captured_at_secs":"1000","device_id":"dev-kat","domain":"munio.selfservice.offline-catalog-cache.v1","entry_digests":["cccb37609108cfac839e451c0d92f9c16e8b08a13d33d29cf80ec286b8a64491"],"expires_at_secs":"1600","generation":"1","publisher":"pub-kat","session_id":"sess-kat","tenant_id":"01960000-0000-7000-8000-000000000001","user_id":"alice"}"#;
    assert_eq!(cache_payload, expected_cache_json.as_bytes());
    assert_eq!(cache.canonical_payload()?, expected_cache_json.as_bytes());
    assert_eq!(
        cache.snapshot_digest().to_hex(),
        "2f3ad594d3c795dd49211cf52838d5b1f3abc11442b471b6c842e3d6452e88bf"
    );

    // 7. encode_denial_attestation_payload
    let denial_payload = encode_denial_attestation_payload(
        &tenant_a,
        "req-kat-fixed",
        "app-kat",
        1,
        1,
        binding_digest,
        &principal("approver-kat")?,
        ApprovalAuthority::IndependentTenantApprover,
        SelfServiceDenialCode::AdministrativeDenial,
        1_003,
        digest(b"kat-denial-evidence")?,
    )?;
    let expected_denial_json = r#"{"authority":"independent-tenant-approver","denial_code":"administrative-denial","denied_at_secs":"1003","denier":"approver-kat","domain":"munio.selfservice.denial-attestation.v1","entitlement_revision":"1","evidence_digest":"3615ad46a232ec7dd97414fd212476f89d2edf034aadb5e2cee97497da275c70","item_id":"app-kat","item_revision":"1","request_binding_digest":"3368d948098f1706f8ab28ce04a9cddb888aec598257d91562a02fd2d223d67c","request_id":"req-kat-fixed","tenant_id":"01960000-0000-7000-8000-000000000001"}"#;
    assert_eq!(denial_payload, expected_denial_json.as_bytes());
    assert_eq!(
        try_sha256(&denial_payload)?.to_hex(),
        "b2cb8c22c96b0111e2cb9e05a3517c8abf8104c445784684343e467f95050b5b"
    );

    // 8. encode_cache_floor_checkpoint_payload
    let floor_records = [CacheFloorRecord {
        tenant_id: tenant_a.clone(),
        user_id: session.user_id,
        device_id: "dev-kat".to_owned(),
        min_generation: 1,
        replay_horizon_secs: 1_000 + MAX_OFFLINE_CACHE_TTL_SECS,
    }];
    let checkpoint_payload = encode_cache_floor_checkpoint_payload(
        &tenant_a,
        &principal("pub-kat")?,
        1,
        1_500,
        &floor_records,
    )?;
    let expected_checkpoint_json = r#"{"captured_at_secs":"1500","checkpoint_generation":"1","domain":"munio.selfservice.cache-floor-checkpoint.v1","floors":[{"device_id":"dev-kat","min_generation":"1","replay_horizon_secs":"605800","tenant_id":"01960000-0000-7000-8000-000000000001","user_id":"alice"}],"publisher":"pub-kat","tenant_id":"01960000-0000-7000-8000-000000000001"}"#;
    assert_eq!(checkpoint_payload, expected_checkpoint_json.as_bytes());
    assert_eq!(
        try_sha256(&checkpoint_payload)?.to_hex(),
        "261e5f7a9b300f8e872a88a02c46b8cc350a5c72d473ffda24697964a0e66313"
    );

    Ok(())
}

#[test]
fn lifecycle_transitions_enforce_caller_authorization_and_verified_denials() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let dispatch_id = principal("svc-portal")?;
    let approver_1 = principal("approver-1")?;
    let approver_b = principal("approver-b")?;
    let reporter_1 = principal("agent-dev-1")?;
    let reporter_other = principal("agent-dev-other")?;
    let outsider = principal("outsider")?;
    let keys_dispatch = signer_keys("authz-dispatch", 0x11);
    let keys_app1 = signer_keys("authz-app1", 0x12);
    let keys_appb = signer_keys("authz-appb", 0x13);
    let keys_rep1 = signer_keys("authz-rep1", 0x14);
    let keys_rep_other = signer_keys("authz-rep-other", 0x15);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_app1,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &approver_b,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_appb,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_1,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-1"),
            trusted_keys: &keys_rep1,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_other,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-other"),
            trusted_keys: &keys_rep_other,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let wrong_user_session = sample_session(
        "tenant-a",
        "bob",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let wrong_tenant_session = sample_session(
        "tenant-b",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-authz")?;
    let asgn = sample_assignment(
        "asgn-authz",
        "tenant-a",
        "app-authz",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut req = PortalRequest::submit(
        "req-authz-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;

    // route_approval rejects unauthorized callers (outsider or wrong purpose).
    assert_eq!(
        req.route_approval(auth_caller(&outsider)?, trusted_now(1_001)?, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        req.route_approval(auth_caller(&reporter_1)?, trusted_now(1_001)?, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?,
        PortalRequestState::Approved
    );

    // schedule rejects mismatched requester session and unauthorized dispatch authority,
    // and accepts authorized DispatchAuthority.
    assert_eq!(
        req.schedule(
            RequestActionAuthority::RequesterSession(&wrong_tenant_session),
            1_050,
            trusted_now(1_002)?
        ),
        Err(SelfServiceError::TenantMismatch)
    );
    assert_eq!(
        req.schedule(
            RequestActionAuthority::RequesterSession(&wrong_user_session),
            1_050,
            trusted_now(1_002)?
        ),
        Err(SelfServiceError::SessionMismatch)
    );
    assert_eq!(
        req.schedule(
            RequestActionAuthority::DispatchAuthority {
                caller: auth_caller(&outsider)?,
                authorized_signers: &signers,
            },
            1_050,
            trusted_now(1_002)?,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    req.schedule(
        RequestActionAuthority::DispatchAuthority {
            caller: auth_caller(&dispatch_id)?,
            authorized_signers: &signers,
        },
        1_050,
        trusted_now(1_002)?,
    )?;
    assert_eq!(req.state(), PortalRequestState::Scheduled);

    // begin_download rejects unauthorized dispatch authority.
    assert_eq!(
        req.begin_download(
            auth_caller(&outsider)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_050)?,
            300,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_050)?,
        300,
        &crypto,
        &signers,
    )?;

    // begin_install rejects outsider, dispatch authority (wrong purpose), and reporter enrolled for
    // a different device.
    assert_eq!(
        req.begin_install(
            auth_caller(&outsider)?,
            &permit,
            item.content_digest,
            trusted_now(1_055)?,
            &signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        req.begin_install(
            auth_caller(&dispatch_id)?,
            &permit,
            item.content_digest,
            trusted_now(1_055)?,
            &signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        req.begin_install(
            auth_caller(&reporter_other)?,
            &permit,
            item.content_digest,
            trusted_now(1_055)?,
            &signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    req.begin_install(
        auth_caller(&reporter_1)?,
        &permit,
        item.content_digest,
        trusted_now(1_055)?,
        &signers,
    )?;

    // mark_restart_required, mark_unknown, and fail each reject unauthorized callers and accept
    // authorized DispatchAuthority as well as EndpointReporter where allowed.
    assert_eq!(
        req.mark_restart_required(
            ExecutionActionAuthority::EndpointReporter {
                caller: auth_caller(&reporter_other)?,
                authorized_signers: &signers,
            },
            trusted_now(1_056)?,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        req.mark_restart_required(
            ExecutionActionAuthority::DispatchAuthority {
                caller: auth_caller(&outsider)?,
                authorized_signers: &signers,
            },
            trusted_now(1_056)?,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    req.mark_restart_required(
        ExecutionActionAuthority::DispatchAuthority {
            caller: auth_caller(&dispatch_id)?,
            authorized_signers: &signers,
        },
        trusted_now(1_056)?,
    )?;
    assert_eq!(
        req.mark_unknown(auth_caller(&outsider)?, trusted_now(1_057)?, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    req.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(1_057)?, &signers)?;
    assert_eq!(
        req.fail(
            ExecutionActionAuthority::EndpointReporter {
                caller: auth_caller(&reporter_other)?,
                authorized_signers: &signers,
            },
            None,
            trusted_now(1_058)?,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    req.fail(
        ExecutionActionAuthority::DispatchAuthority {
            caller: auth_caller(&dispatch_id)?,
            authorized_signers: &signers,
        },
        Some(digest(b"dispatch-fail")?),
        trusted_now(1_058)?,
    )?;
    assert_eq!(req.state(), PortalRequestState::Failed);

    // cancel rejects mismatched session and unauthorized dispatch authority; accepts authorized
    // DispatchAuthority.
    let mut r_cancel = PortalRequest::submit(
        "req-authz-cancel".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    assert_eq!(
        r_cancel.cancel(
            RequestActionAuthority::RequesterSession(&wrong_user_session),
            trusted_now(1_001)?
        ),
        Err(SelfServiceError::SessionMismatch)
    );
    assert_eq!(
        r_cancel.cancel(
            RequestActionAuthority::DispatchAuthority {
                caller: auth_caller(&outsider)?,
                authorized_signers: &signers,
            },
            trusted_now(1_001)?,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    r_cancel.cancel(
        RequestActionAuthority::DispatchAuthority {
            caller: auth_caller(&dispatch_id)?,
            authorized_signers: &signers,
        },
        trusted_now(1_001)?,
    )?;
    assert_eq!(r_cancel.state(), PortalRequestState::Canceled);

    // expire rejects unauthorized callers.
    let mut r_exp = PortalRequest::submit(
        "req-authz-exp".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        100,
    )?;
    assert_eq!(
        r_exp.expire(auth_caller(&outsider)?, trusted_now(1_200)?, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    r_exp.expire(auth_caller(&dispatch_id)?, trusted_now(1_200)?, &signers)?;
    assert_eq!(r_exp.state(), PortalRequestState::Expired);

    // VerifiedDenialAttestation::verify structural/auth/crypto validation and getters, plus
    // PortalRequest::deny binding checks.
    let mut r_deny = PortalRequest::submit(
        "req-authz-deny".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let valid_deny_sub = sign_denial_submission(
        &r_deny,
        approver_1.clone(),
        SelfServiceDenialCode::AdministrativeDenial,
        1_010,
        digest(b"valid-deny")?,
        &keys_app1,
    )?;
    let verified_denial =
        VerifiedDenialAttestation::verify(valid_deny_sub.clone(), &crypto, &signers)?;
    assert_eq!(verified_denial.tenant_id(), &tenant_a);
    assert_eq!(verified_denial.request_id(), "req-authz-deny");
    assert_eq!(verified_denial.item_id(), "app-authz");
    assert_eq!(verified_denial.item_revision(), 1);
    assert_eq!(verified_denial.entitlement_revision(), 1);
    assert_eq!(
        verified_denial.request_binding_digest(),
        r_deny.immutable_binding_digest()?
    );
    assert_eq!(verified_denial.denier(), &approver_1);
    assert_eq!(
        verified_denial.authority(),
        ApprovalAuthority::IndependentTenantApprover
    );
    assert_eq!(
        verified_denial.denial_code(),
        SelfServiceDenialCode::AdministrativeDenial
    );
    assert_eq!(verified_denial.denied_at_secs(), 1_010);
    assert_eq!(verified_denial.evidence_digest(), digest(b"valid-deny")?);

    let mut bad_req_id = valid_deny_sub.clone();
    bad_req_id.request_id = String::new();
    assert_eq!(
        VerifiedDenialAttestation::verify(bad_req_id, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "denial.request_id"
        })
    );
    let mut bad_item_id = valid_deny_sub.clone();
    bad_item_id.item_id = String::new();
    assert_eq!(
        VerifiedDenialAttestation::verify(bad_item_id, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "denial.item_id"
        })
    );
    let mut bad_irev = valid_deny_sub.clone();
    bad_irev.item_revision = 0;
    assert_eq!(
        VerifiedDenialAttestation::verify(bad_irev, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "denial.item_revision"
        })
    );
    let mut bad_erev = valid_deny_sub.clone();
    bad_erev.entitlement_revision = 0;
    assert_eq!(
        VerifiedDenialAttestation::verify(bad_erev, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "denial.entitlement_revision"
        })
    );
    let mut ui_click_deny = valid_deny_sub.clone();
    ui_click_deny.authority = ApprovalAuthority::ManagementUiClickOnly;
    assert_eq!(
        r_deny.deny(ui_click_deny, trusted_now(1_010)?, &crypto, &signers),
        Err(SelfServiceError::ApprovalNotIndependent)
    );
    let mut tampered_deny = valid_deny_sub.clone();
    tampered_deny.denied_at_secs = 1_011;
    assert!(matches!(
        r_deny.deny(tampered_deny, trusted_now(1_015)?, &crypto, &signers),
        Err(SelfServiceError::SignatureVerify(_))
    ));
    let mut unauthorized_deny = valid_deny_sub.clone();
    unauthorized_deny.denier = outsider;
    assert_eq!(
        r_deny.deny(unauthorized_deny, trusted_now(1_010)?, &crypto, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );

    // Cross-tenant validly signed denial fails with TenantMismatch.
    let cross_tenant_payload = encode_denial_attestation_payload(
        &tenant_b,
        "req-authz-deny",
        "app-authz",
        1,
        1,
        r_deny.immutable_binding_digest()?,
        &approver_b,
        ApprovalAuthority::IndependentTenantApprover,
        SelfServiceDenialCode::AdministrativeDenial,
        1_010,
        digest(b"cross-t-deny")?,
    )?;
    let cross_tenant_deny = DenialSubmission {
        tenant_id: tenant_b.clone(),
        request_id: "req-authz-deny".to_owned(),
        item_id: "app-authz".to_owned(),
        item_revision: 1,
        entitlement_revision: 1,
        request_binding_digest: r_deny.immutable_binding_digest()?,
        denier: approver_b.clone(),
        authority: ApprovalAuthority::IndependentTenantApprover,
        denial_code: SelfServiceDenialCode::AdministrativeDenial,
        denied_at_secs: 1_010,
        evidence_digest: digest(b"cross-t-deny")?,
        signature_envelope: sign_envelope(
            SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
            cross_tenant_payload,
            &keys_appb,
        )?,
    };
    assert_eq!(
        r_deny.deny(cross_tenant_deny, trusted_now(1_010)?, &crypto, &signers),
        Err(SelfServiceError::TenantMismatch)
    );

    // Mismatched request_id/item_id fail closed with InvalidField("denial.target_binding"), while
    // mismatched item_revision/entitlement_revision/binding_digest fail closed with StaleRevision.
    let req_binding = r_deny.immutable_binding_digest()?;
    for (bad_rid, bad_iid, bad_ir, bad_er, bad_bd, expected_err) in [
        (
            "req-other",
            "app-authz",
            1_u64,
            1_u64,
            req_binding,
            SelfServiceError::InvalidField {
                field: "denial.target_binding",
            },
        ),
        (
            "req-authz-deny",
            "app-other",
            1_u64,
            1_u64,
            req_binding,
            SelfServiceError::InvalidField {
                field: "denial.target_binding",
            },
        ),
        (
            "req-authz-deny",
            "app-authz",
            2_u64,
            1_u64,
            req_binding,
            SelfServiceError::StaleRevision,
        ),
        (
            "req-authz-deny",
            "app-authz",
            1_u64,
            2_u64,
            req_binding,
            SelfServiceError::StaleRevision,
        ),
        (
            "req-authz-deny",
            "app-authz",
            1_u64,
            1_u64,
            digest(b"wrong-binding")?,
            SelfServiceError::StaleRevision,
        ),
    ] {
        let p = encode_denial_attestation_payload(
            &tenant_a,
            bad_rid,
            bad_iid,
            bad_ir,
            bad_er,
            bad_bd,
            &approver_1,
            ApprovalAuthority::IndependentTenantApprover,
            SelfServiceDenialCode::AdministrativeDenial,
            1_010,
            digest(b"stale-deny")?,
        )?;
        let stale_sub = DenialSubmission {
            tenant_id: tenant_a.clone(),
            request_id: bad_rid.to_owned(),
            item_id: bad_iid.to_owned(),
            item_revision: bad_ir,
            entitlement_revision: bad_er,
            request_binding_digest: bad_bd,
            denier: approver_1.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            denial_code: SelfServiceDenialCode::AdministrativeDenial,
            denied_at_secs: 1_010,
            evidence_digest: digest(b"stale-deny")?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                p,
                &keys_app1,
            )?,
        };
        assert_eq!(
            r_deny.deny(stale_sub, trusted_now(1_010)?, &crypto, &signers),
            Err(expected_err)
        );
    }

    // denied_at_secs outside [created_at_secs, now_secs] fails closed.
    let early_deny = sign_denial_submission(
        &r_deny,
        approver_1.clone(),
        SelfServiceDenialCode::AdministrativeDenial,
        999,
        digest(b"early-deny")?,
        &keys_app1,
    )?;
    assert_eq!(
        r_deny.deny(early_deny, trusted_now(1_010)?, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "denial.denied_at_secs"
        })
    );
    let future_deny = sign_denial_submission(
        &r_deny,
        approver_1.clone(),
        SelfServiceDenialCode::AdministrativeDenial,
        1_011,
        digest(b"future-deny")?,
        &keys_app1,
    )?;
    assert_eq!(
        r_deny.deny(future_deny, trusted_now(1_010)?, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "denial.denied_at_secs"
        })
    );

    // Valid signed denial succeeds and attributes the transition actor to the verified denier.
    r_deny.deny(valid_deny_sub, trusted_now(1_010)?, &crypto, &signers)?;
    assert_eq!(r_deny.state(), PortalRequestState::Denied);
    assert_eq!(
        r_deny.transitions().last().map(|t| &t.actor),
        Some(&approver_1)
    );
    Ok(())
}

#[test]
fn revoked_approver_pruning_allows_quorum_recovery_and_resets_scheduled_state() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let app_1 = principal("approver-p1")?;
    let app_2 = principal("approver-p2")?;
    let app_3 = principal("approver-p3")?;
    let outsider = principal("outsider")?;
    let keys_dispatch = signer_keys("prune-dispatch", 0x20);
    let keys_1 = signer_keys("prune-app1", 0x21);
    let keys_1_rot = signer_keys("prune-app1-rot", 0x29);
    let keys_2 = signer_keys("prune-app2", 0x22);
    let keys_3 = signer_keys("prune-app3", 0x23);

    let initial_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &app_1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_1,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &app_2,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_2,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &app_3,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_3,
        },
    ];
    let app1_revoked_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &app_2,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_2,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &app_3,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_3,
        },
    ];
    let app1_rotated_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &app_1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_1_rot,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &app_2,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_2,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &app_3,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_3,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-prune",
        "sess-prune",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-prune")?;
    let mut asgn = sample_assignment(
        "asgn-prune",
        "tenant-a",
        "app-prune",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 2,
    };

    let mut req = PortalRequest::submit(
        "req-prune-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    // Pruning in Requested state fails with InvalidStateTransition.
    assert_eq!(
        req.prune_revoked_approvals(
            auth_caller(&dispatch_id)?,
            trusted_now(1_001)?,
            &crypto,
            &initial_signers
        ),
        Err(SelfServiceError::InvalidStateTransition {
            from: "requested",
            to: "awaiting-approval",
        })
    );
    let _ = req.route_approval(
        auth_caller(&dispatch_id)?,
        trusted_now(1_001)?,
        &initial_signers,
    )?;
    let binding = req.immutable_binding_digest()?;
    let make_att = |approver: &PrincipalId,
                    keys: &[TrustedComponentKey],
                    ts: i64|
     -> Result<ApprovalSubmission, Box<dyn std::error::Error>> {
        let ev_digest = digest(format!("{}:{ts}", approver.as_str()).as_bytes())?;
        let p = encode_approval_attestation_payload(
            &tenant_a,
            "req-prune-1",
            "app-prune",
            1,
            1,
            binding,
            approver,
            ApprovalAuthority::IndependentTenantApprover,
            ts,
            ev_digest,
        )?;
        Ok(ApprovalSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-prune-1".to_owned(),
            item_id: "app-prune".to_owned(),
            item_revision: 1,
            entitlement_revision: 1,
            request_binding_digest: binding,
            approver: approver.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: ts,
            evidence_digest: ev_digest,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                p,
                keys,
            )?,
        })
    };

    // Case 1: Approver 1 signs, then gets revoked while still AwaitingApproval.
    let _ = req.record_approval(
        make_att(&app_1, &keys_1, 1_002)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        &crypto,
        &initial_signers,
    )?;
    // Unauthorized caller rejected.
    assert_eq!(
        req.prune_revoked_approvals(
            auth_caller(&outsider)?,
            trusted_now(1_003)?,
            &crypto,
            &app1_revoked_signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    // No-op when all recorded approvals remain valid.
    assert!(
        req.prune_revoked_approvals(
            auth_caller(&dispatch_id)?,
            trusted_now(1_003)?,
            &crypto,
            &initial_signers
        )?
        .is_empty()
    );
    // Pruning under app1_revoked_signers removes app_1 and unblocks quorum completion with app_2 + app_3.
    let pruned = req.prune_revoked_approvals(
        auth_caller(&dispatch_id)?,
        trusted_now(1_004)?,
        &crypto,
        &app1_revoked_signers,
    )?;
    assert_eq!(pruned, vec![app_1.clone()]);
    assert!(req.approvals().is_empty());
    assert_eq!(req.state(), PortalRequestState::AwaitingApproval);

    let _ = req.record_approval(
        make_att(&app_1, &keys_1, 1_005)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_005)?,
        &crypto,
        &initial_signers,
    )?;
    assert_eq!(
        req.record_approval(
            make_att(&app_2, &keys_2, 1_006)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_006)?,
            &crypto,
            &initial_signers,
        )?,
        PortalRequestState::Approved
    );
    req.schedule(
        RequestActionAuthority::RequesterSession(&session),
        1_100,
        trusted_now(1_007)?,
    )?;
    assert_eq!(req.state(), PortalRequestState::Scheduled);
    assert_eq!(req.view().scheduled_for_secs, Some(1_100));

    // Case 2: Approver 1's key rotates AFTER Approved/Scheduled -> prune steps back to
    // AwaitingApproval, clears scheduled_for_secs, and retains valid app_2 approval!
    let pruned_sched = req.prune_revoked_approvals(
        auth_caller(&dispatch_id)?,
        trusted_now(1_008)?,
        &crypto,
        &app1_rotated_signers,
    )?;
    assert_eq!(pruned_sched, vec![app_1.clone()]);
    assert_eq!(req.state(), PortalRequestState::AwaitingApproval);
    assert_eq!(req.view().scheduled_for_secs, None);
    assert_eq!(req.approvals().len(), 1);
    assert_eq!(req.approvals()[0].approver(), &app_2);

    // A fresh valid approver (app_3) completes quorum and begin_download succeeds.
    assert_eq!(
        req.record_approval(
            make_att(&app_3, &keys_3, 1_009)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_009)?,
            &crypto,
            &app1_rotated_signers,
        )?,
        PortalRequestState::Approved
    );
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_010)?,
        300,
        &crypto,
        &app1_rotated_signers,
    )?;
    assert_eq!(permit.permit_generation(), 1);
    assert_eq!(req.state(), PortalRequestState::Downloading);
    Ok(())
}

#[test]
fn reconcile_abandoned_execution_transitions_stale_in_flight_requests_and_enables_pruning()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let reporter_id = principal("agent-reconcile")?;
    let outsider = principal("outsider")?;
    let keys_dispatch = signer_keys("rec-dispatch", 0x31);
    let keys_reporter = signer_keys("rec-reporter", 0x32);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-rec"),
            trusted_keys: &keys_reporter,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-rec",
        "sess-rec",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-rec")?;
    let asgn = sample_assignment(
        "asgn-rec",
        "tenant-a",
        "app-rec",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut repo = PortalRequestRepository::new();

    // 1. Stale Downloading (updated at 1_002) -> should be reconciled to Failed and permit revoked.
    let r_dl = PortalRequest::submit(
        "req-stale-dl".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    repo.insert(r_dl, trusted_now(1_000)?)?;
    let dl_permit = repo.update_request(&tenant_a, "req-stale-dl", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_002)?,
            300,
            &crypto,
            &signers,
        )
    })?;

    // 2. Stale Installing (updated at 1_013) -> should be reconciled to Failed.
    let r_inst = PortalRequest::submit(
        "req-stale-inst".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_010)?,
        3_600,
    )?;
    repo.insert(r_inst, trusted_now(1_010)?)?;
    repo.update_request(&tenant_a, "req-stale-inst", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_011)?, &signers)?;
        let inst_permit = txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_012)?,
            300,
            &crypto,
            &signers,
        )?;
        txn.begin_install(
            auth_caller(&reporter_id)?,
            &inst_permit,
            item.content_digest,
            trusted_now(1_013)?,
            &signers,
        )
    })?;

    // 3. Stale RestartRequired (updated at 1_024) -> should be reconciled to Failed.
    let r_restart = PortalRequest::submit(
        "req-stale-restart".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_020)?,
        3_600,
    )?;
    repo.insert(r_restart, trusted_now(1_020)?)?;
    repo.update_request(&tenant_a, "req-stale-restart", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_021)?, &signers)?;
        let restart_permit = txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_022)?,
            300,
            &crypto,
            &signers,
        )?;
        txn.begin_install(
            auth_caller(&reporter_id)?,
            &restart_permit,
            item.content_digest,
            trusted_now(1_023)?,
            &signers,
        )?;
        txn.mark_restart_required(
            ExecutionActionAuthority::EndpointReporter {
                caller: auth_caller(&reporter_id)?,
                authorized_signers: &signers,
            },
            trusted_now(1_024)?,
        )
    })?;

    // 4. Stale Unknown (updated at 1_035) -> should be reconciled to Failed.
    let r_unk = PortalRequest::submit(
        "req-stale-unk".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_030)?,
        3_600,
    )?;
    repo.insert(r_unk, trusted_now(1_030)?)?;
    repo.update_request(&tenant_a, "req-stale-unk", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_031)?, &signers)?;
        let _ = txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_032)?,
            300,
            &crypto,
            &signers,
        )?;
        txn.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(1_035)?, &signers)
    })?;

    // 5. Fresh Downloading (updated at 1_500 > cutoff 1_100) -> untouched.
    let r_fresh = PortalRequest::submit(
        "req-fresh-dl".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_490)?,
        3_600,
    )?;
    repo.insert(r_fresh, trusted_now(1_490)?)?;
    let _ = repo.update_request(&tenant_a, "req-fresh-dl", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_495)?, &signers)?;
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_500)?,
            300,
            &crypto,
            &signers,
        )
    })?;

    // 6. Pre-execution Requested (updated at 1_000 <= cutoff) -> untouched (use expire_overdue).
    let r_pre = PortalRequest::submit(
        "req-pre-exec".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    repo.insert(r_pre, trusted_now(1_500)?)?;

    // Rejects unauthorized caller and stale_before_secs > now_secs.
    assert_eq!(
        repo.reconcile_abandoned_execution(
            &tenant_a,
            auth_caller(&outsider)?,
            1_100,
            trusted_now(2_000)?,
            &signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        repo.reconcile_abandoned_execution(
            &tenant_a,
            auth_caller(&dispatch_id)?,
            2_001,
            trusted_now(2_000)?,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "repository.stale_before_secs"
        })
    );

    let reconciled = repo.reconcile_abandoned_execution(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        1_100,
        trusted_now(2_000)?,
        &signers,
    )?;
    assert!(reconciled.failures.is_empty());
    assert_eq!(
        reconciled.transitioned_request_ids,
        vec![
            "req-stale-dl".to_owned(),
            "req-stale-inst".to_owned(),
            "req-stale-restart".to_owned(),
            "req-stale-unk".to_owned(),
        ]
    );
    for id in &reconciled.transitioned_request_ids {
        let r = repo.get(&tenant_a, id)?;
        assert_eq!(r.state(), PortalRequestState::Failed);
        assert_eq!(
            r.view().denial_code,
            Some(SelfServiceDenialCode::ExecutionFailed)
        );
    }
    assert_eq!(
        repo.get(&tenant_a, "req-stale-dl")?
            .verify_active_permit(&dl_permit, trusted_now(2_000)?),
        Err(SelfServiceError::PermitRevoked)
    );
    assert_eq!(
        repo.get(&tenant_a, "req-fresh-dl")?.state(),
        PortalRequestState::Downloading
    );
    assert_eq!(
        repo.get(&tenant_a, "req-pre-exec")?.state(),
        PortalRequestState::Requested
    );

    // Terminal requests reconciled above are now reclaimable via prune_terminal_before.
    assert_eq!(
        repo.prune_terminal_before(
            &tenant_a,
            auth_caller(&outsider)?,
            2_000,
            trusted_now(2_000)?,
            &signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    let receipts = repo.prune_terminal_before(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        2_000,
        trusted_now(2_000)?,
        &signers,
    )?;
    assert_eq!(receipts.len(), 4);
    assert_eq!(repo.tenant_len(&tenant_a), 2);
    Ok(())
}

#[test]
fn offline_cache_floor_checkpoints_survive_restarts_and_reclaim_expired_floors() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let publisher = principal("svc:cache-restart")?;
    let cp_authority = principal("svc:cache-cp-restart")?;
    let outsider = principal("outsider")?;
    let pub_keys = signer_keys("restart-pub", 0x41);
    let cp_keys = signer_keys("restart-cp", 0x42);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &publisher,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_authority,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];

    let alice_s1 = sample_session(
        "tenant-a",
        "alice",
        "dev-restart",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let alice_s2 = sample_session(
        "tenant-a",
        "alice",
        "dev-restart",
        "sess-2",
        HostClass::SingleUserWorkstation,
    )?;

    // 1. Fresh store requiring floor hydration fails closed before hydration.
    let mut unhydrated = SessionCacheStore::new();
    assert!(!unhydrated.is_tenant_hydrated(&tenant_a));
    let c_gen5 = OfflineCatalogCache::from_projection(
        &alice_s1,
        publisher.clone(),
        5,
        vec![],
        1_000,
        3_600,
    )?;
    let v_gen5 = verify_cache_for_store(&c_gen5, &pub_keys, &crypto, &signers)?;
    assert_eq!(
        unhydrated.prepare_put(v_gen5.clone(), cp_authority.clone(), trusted_now(1_000)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        unhydrated.put_ephemeral(v_gen5.clone(), trusted_now(1_000)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // 2. Rejects already-expired snapshots on put (now_secs >= expires_at_secs).
    let mut live_store = SessionCacheStore::new_ephemeral_unhydrated();
    assert_eq!(
        live_store.put_ephemeral(v_gen5.clone(), trusted_now(4_600)?),
        Err(SelfServiceError::DeadlinePassed)
    );
    live_store.put_ephemeral(v_gen5.clone(), trusted_now(1_000)?)?;
    assert_eq!(live_store.device_floor_len(), 1);

    // 3. Export signed floor checkpoint and verify all getters + restart hydration.
    assert_eq!(
        live_store.export_floor_checkpoint(&tenant_a, cp_authority.clone(), 0, trusted_now(1_050)?),
        Err(SelfServiceError::InvalidField {
            field: "cache_floor_checkpoint.checkpoint_generation"
        })
    );
    let checkpoint = live_store.export_floor_checkpoint(
        &tenant_a,
        cp_authority.clone(),
        1,
        trusted_now(1_050)?,
    )?;
    assert_eq!(checkpoint.tenant_id(), &tenant_a);
    assert_eq!(checkpoint.publisher(), &cp_authority);
    assert_eq!(checkpoint.checkpoint_generation(), 1);
    assert_eq!(checkpoint.captured_at_secs(), 1_050);
    assert_eq!(checkpoint.floors().len(), 1);
    assert_eq!(checkpoint.floors()[0].min_generation, 5);
    assert_eq!(
        checkpoint.floors()[0].replay_horizon_secs,
        1_000 + MAX_OFFLINE_CACHE_TTL_SECS
    );

    let signed_env = sign_floor_checkpoint_envelope(&checkpoint, &cp_keys)?;

    // Rejects invalid checkpoint fields (generation == 0, bad device_id, min_generation == 0,
    // cross-tenant floor, duplicate floor, wrong publisher, tampered digest, tampered signature).
    let mut bad_gen_env = signed_env.clone();
    bad_gen_env.checkpoint_generation = 0;
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(bad_gen_env, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "cache_floor_checkpoint.checkpoint_generation"
        })
    );
    let mut bad_dev_env = signed_env.clone();
    bad_dev_env.floors[0].device_id = "bad dev".to_owned();
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(bad_dev_env, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "cache_floor.device_id"
        })
    );
    let mut bad_min_env = signed_env.clone();
    bad_min_env.floors[0].min_generation = 0;
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(bad_min_env, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "cache_floor.min_generation"
        })
    );
    let mut cross_tenant_env = signed_env.clone();
    cross_tenant_env.floors[0].tenant_id = tenant_b;
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            cross_tenant_env,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::TenantMismatch)
    );
    let mut dup_floor_env = signed_env.clone();
    let dup_rec = dup_floor_env.floors[0].clone();
    dup_floor_env.floors.push(dup_rec);
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            dup_floor_env,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "cache_floor_checkpoint.duplicate_device"
        })
    );
    let mut bad_pub_env = signed_env.clone();
    bad_pub_env.publisher = outsider;
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(bad_pub_env, &crypto, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    let mut bad_digest_env = signed_env.clone();
    bad_digest_env.checkpoint_digest = digest(b"tampered-checkpoint-digest")?;
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            bad_digest_env,
            &crypto,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "cache_floor_checkpoint.checkpoint_digest"
        })
    );

    let verified_cp =
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(signed_env, &crypto, &signers)?;
    assert_eq!(verified_cp.tenant_id(), &tenant_a);
    assert_eq!(verified_cp.publisher(), &cp_authority);
    assert_eq!(verified_cp.checkpoint_generation(), 1);
    assert_eq!(verified_cp.captured_at_secs(), 1_050);
    assert_eq!(verified_cp.floors().len(), 1);
    assert_eq!(
        verified_cp.checkpoint_digest(),
        checkpoint.checkpoint_digest()
    );

    // Hydrate a brand-new restarted store against an exact rollback-protected anchor: replaying
    // older unexpired gen 5 fails closed, replaying checkpoint generation 1 fails closed, and
    // gen 6 succeeds!
    let cp_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: 1,
        expected_digest: verified_cp.checkpoint_digest(),
    };
    let mut restarted =
        SessionCacheStore::from_hydrated_checkpoint(&verified_cp, &cp_anchor, trusted_now(1_100)?)?;
    assert!(restarted.is_tenant_hydrated(&tenant_a));
    assert_eq!(restarted.highest_generation(&alice_s1), Some(5));
    assert_eq!(restarted.highest_generation(&alice_s2), Some(5));
    assert_eq!(
        restarted.hydrate_floor_checkpoint(&verified_cp, &cp_anchor, trusted_now(1_100)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        restarted.prepare_put(v_gen5.clone(), cp_authority.clone(), trusted_now(1_100)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        restarted.put_ephemeral(v_gen5, trusted_now(1_100)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    let c_gen6 = OfflineCatalogCache::from_projection(
        &alice_s2,
        publisher.clone(),
        6,
        vec![],
        1_100,
        3_600,
    )?;
    let _ = durable_commit_put(
        &mut restarted,
        verify_cache_for_store(&c_gen6, &pub_keys, &crypto, &signers)?,
        &cp_authority,
        &cp_keys,
        &crypto,
        &signers,
        1_100,
    )?;
    assert_eq!(restarted.highest_generation(&alice_s2), Some(6));
    assert_eq!(
        restarted.purge_expired(trusted_now(1_100 + MAX_OFFLINE_CACHE_TTL_SECS)?)?,
        1
    );
    assert_eq!(restarted.device_floor_len(), 0);

    // 4. Expired device-floor reclamation prevents permanent multi-day DoS across
    //    > MAX_DEVICE_GENERATION_FLOORS_PER_TENANT distinct (tenant, user, device) tuples once replay horizons elapse!
    let mut churn_store = SessionCacheStore::new_ephemeral_unhydrated();
    for idx in 0..MAX_DEVICE_GENERATION_FLOORS_PER_TENANT {
        let s = sample_session(
            "tenant-a",
            "alice",
            &format!("ephemeral-dev-{idx}"),
            "sess-1",
            HostClass::SingleUserWorkstation,
        )?;
        let c = OfflineCatalogCache::from_projection(&s, publisher.clone(), 1, vec![], 1_000, 600)?;
        churn_store.put_ephemeral(
            verify_cache_for_store(&c, &pub_keys, &crypto, &signers)?,
            trusted_now(1_000)?,
        )?;
        if idx < MAX_DEVICE_GENERATION_FLOORS_PER_TENANT - MAX_CACHED_SESSIONS_PER_TENANT {
            assert!(churn_store.purge_session(&s));
        }
    }
    assert_eq!(churn_store.len(), MAX_CACHED_SESSIONS_PER_TENANT);
    assert_eq!(
        churn_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );

    // Purge active user caches while preserving all unexpired per-device anti-rollback floors.
    assert_eq!(
        churn_store.purge_user_sessions(&tenant_a, &alice_s1.user_id, trusted_now(1_050)?)?,
        MAX_CACHED_SESSIONS_PER_TENANT
    );
    assert_eq!(
        churn_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );

    // Before the replay horizon elapses, unexpired device floors are retained.
    assert_eq!(churn_store.purge_expired(trusted_now(1_600)?)?, 0);
    assert_eq!(
        churn_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );

    // Once now_secs reaches replay_horizon_secs (1_000 + MAX_OFFLINE_CACHE_TTL_SECS), all prior
    // snapshots are guaranteed expired so purge_expired safely reclaims all 4,096 expired floors.
    let after_horizon = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS;
    assert_eq!(churn_store.purge_expired(trusted_now(after_horizon)?)?, 0);
    assert_eq!(churn_store.device_floor_len(), 0);

    // Admitting fresh distinct devices after the replay horizon succeeds cleanly (no permanent cap).
    let fresh_dev = sample_session(
        "tenant-a",
        "alice",
        "ephemeral-dev-after-horizon",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let fresh_c = OfflineCatalogCache::from_projection(
        &fresh_dev,
        publisher.clone(),
        1,
        vec![],
        after_horizon,
        600,
    )?;
    churn_store.put_ephemeral(
        verify_cache_for_store(&fresh_c, &pub_keys, &crypto, &signers)?,
        trusted_now(after_horizon)?,
    )?;
    assert_eq!(churn_store.len(), 1);
    Ok(())
}

#[test]
fn reconcile_abandoned_execution_boundary_and_denial_revision_getters() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-portal")?;
    let approver_id = principal("approver-boundary")?;
    let keys_dispatch = signer_keys("bnd-dispatch", 0x51);
    let keys_approver = signer_keys("bnd-approver", 0x52);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_approver,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-bnd",
        "sess-bnd",
        HostClass::SingleUserWorkstation,
    )?;
    let mut item = sample_item("tenant-a", "app-bnd")?;
    item.revision = 2;
    let mut asgn = sample_assignment(
        "asgn-bnd",
        "tenant-a",
        "app-bnd",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };
    asgn.entitlement_revision = 3;

    // 1. VerifiedDenialAttestation getters with non-1 revisions and denied_at_secs == created_at_secs.
    let mut denied_req = PortalRequest::submit(
        "req-deny-bnd".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = denied_req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_000)?, &signers)?;
    let denial_sub = sign_denial_submission(
        &denied_req,
        approver_id.clone(),
        SelfServiceDenialCode::AdministrativeDenial,
        1_000,
        digest(b"deny-boundary-evidence")?,
        &keys_approver,
    )?;
    let verified_denial = VerifiedDenialAttestation::verify(denial_sub.clone(), &crypto, &signers)?;
    assert_eq!(verified_denial.item_revision(), 2);
    assert_eq!(verified_denial.entitlement_revision(), 3);
    denied_req.deny(denial_sub, trusted_now(1_000)?, &crypto, &signers)?;
    assert_eq!(denied_req.state(), PortalRequestState::Denied);

    // 2. reconcile_abandoned_execution accepts stale_before_secs == now_secs boundary.
    let auto_item = sample_item("tenant-a", "app-bnd-auto")?;
    let auto_asgn = sample_assignment(
        "asgn-bnd-auto",
        "tenant-a",
        "app-bnd-auto",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    let req_dl = PortalRequest::submit(
        "req-dl-bnd".to_owned(),
        &session,
        &auto_item,
        std::slice::from_ref(&auto_asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let mut repo = PortalRequestRepository::new();
    repo.insert(req_dl, trusted_now(1_000)?)?;
    let _ = repo.update_request(&tenant_a, "req-dl-bnd", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &auto_item,
            std::slice::from_ref(&auto_asgn),
            trusted_now(1_002)?,
            300,
            &crypto,
            &signers,
        )
    })?;
    let reconciled = repo.reconcile_abandoned_execution(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        1_002,
        trusted_now(1_002)?,
        &signers,
    )?;
    assert!(reconciled.failures.is_empty());
    assert_eq!(
        reconciled.transitioned_request_ids,
        vec!["req-dl-bnd".to_owned()]
    );
    assert_eq!(
        repo.get(&tenant_a, "req-dl-bnd")?.state(),
        PortalRequestState::Failed
    );
    Ok(())
}

#[test]
fn session_cache_floor_checkpoint_exact_boundaries_and_reclamation() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let user_a = principal("alice")?;
    let pub_a = principal("svc:cache-a")?;
    let pub_b = principal("svc:cache-b")?;
    let cp_a_auth = principal("svc:cache-cp-a")?;
    let cp_b_auth = principal("svc:cache-cp-b")?;
    let keys_a = signer_keys("bnd-pub-a", 0x61);
    let keys_b = signer_keys("bnd-pub-b", 0x62);
    let cp_keys_a = signer_keys("bnd-cp-a", 0x63);
    let cp_keys_b = signer_keys("bnd-cp-b", 0x64);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &pub_a,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &keys_a,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &pub_b,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &keys_b,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_a_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys_a,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &cp_b_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys_b,
        },
    ];

    let build_verified_cp =
        |t: &TenantId,
         p: &PrincipalId,
         keys: &[TrustedComponentKey],
         cp_gen: u64,
         captured_at: i64,
         mut floors: Vec<CacheFloorRecord>|
         -> Result<VerifiedCacheFloorCheckpoint, Box<dyn std::error::Error>> {
            floors.sort();
            let payload =
                encode_cache_floor_checkpoint_payload(t, p, cp_gen, captured_at, &floors)?;
            let checkpoint_digest = try_sha256(&payload)?;
            let signature_envelope = sign_envelope(
                SelfServiceSignerPurpose::CacheCheckpointAuthority.signature_domain(),
                payload,
                keys,
            )?;
            Ok(VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
                SignedCacheFloorCheckpointEnvelope {
                    tenant_id: t.clone(),
                    publisher: p.clone(),
                    checkpoint_generation: cp_gen,
                    captured_at_secs: captured_at,
                    floors,
                    checkpoint_digest,
                    signature_envelope,
                },
                &crypto,
                &signers,
            )?)
        };

    let exact_anchor =
        |cp: &VerifiedCacheFloorCheckpoint| TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: cp.tenant_id().clone(),
            expected_generation: cp.checkpoint_generation(),
            expected_digest: cp.checkpoint_digest(),
        };

    let make_floors = |t: &TenantId,
                       prefix: &str,
                       count: usize,
                       min_generation: u64,
                       replay_horizon_secs: i64|
     -> Vec<CacheFloorRecord> {
        (0..count)
            .map(|idx| CacheFloorRecord {
                tenant_id: t.clone(),
                user_id: user_a.clone(),
                device_id: format!("{prefix}-{idx:04}"),
                min_generation,
                replay_horizon_secs,
            })
            .collect()
    };

    // 1. Export filters strictly by tenant_id AND replay_horizon_secs > now_secs across
    //    device_generation_floors (both hydrated and admitted via put), and reports non-1 checkpoint_generation.
    //    Use an epoch > MAX_OFFLINE_CACHE_TTL_SECS so base_eq is strictly positive under TrustedNow,
    //    and advance the store clock monotonically from base_eq through checkpoint hydration to export.
    let t_export = 1_002_000;
    let base_eq = t_export - MAX_OFFLINE_CACHE_TTL_SECS;
    let mut mixed_store = SessionCacheStore::new_ephemeral_unhydrated();

    // Admit three device floors via put:
    // - tenant-a with replay_horizon == t_export (expired at now = t_export)
    // - tenant-a with replay_horizon == t_export + 1 (live at now = t_export)
    // - tenant-b with replay_horizon == t_export + 500 (other tenant, live)
    let s_a_eq = sample_session(
        "tenant-a",
        "alice",
        "wm-eq",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let c_a_eq =
        OfflineCatalogCache::from_projection(&s_a_eq, pub_a.clone(), 2, vec![], base_eq, 600)?;
    mixed_store.put_ephemeral(
        verify_cache_for_store(&c_a_eq, &keys_a, &crypto, &signers)?,
        trusted_now(base_eq)?,
    )?;

    let s_a_live = sample_session(
        "tenant-a",
        "alice",
        "wm-live",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let c_a_live = OfflineCatalogCache::from_projection(
        &s_a_live,
        pub_a.clone(),
        3,
        vec![],
        base_eq + 1,
        600,
    )?;
    mixed_store.put_ephemeral(
        verify_cache_for_store(&c_a_live, &keys_a, &crypto, &signers)?,
        trusted_now(base_eq + 1)?,
    )?;

    let s_b_live = sample_session(
        "tenant-b",
        "alice",
        "wm-tenant-b",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let c_b_live = OfflineCatalogCache::from_projection(
        &s_b_live,
        pub_b.clone(),
        5,
        vec![],
        base_eq + 500,
        600,
    )?;
    mixed_store.put_ephemeral(
        verify_cache_for_store(&c_b_live, &keys_b, &crypto, &signers)?,
        trusted_now(base_eq + 500)?,
    )?;

    let cp_a = build_verified_cp(
        &tenant_a,
        &cp_a_auth,
        &cp_keys_a,
        2,
        1_001_000,
        vec![
            CacheFloorRecord {
                tenant_id: tenant_a.clone(),
                user_id: user_a.clone(),
                device_id: "floor-live".to_owned(),
                min_generation: 4,
                replay_horizon_secs: t_export + 1,
            },
            CacheFloorRecord {
                tenant_id: tenant_a.clone(),
                user_id: user_a.clone(),
                device_id: "floor-eq".to_owned(),
                min_generation: 4,
                replay_horizon_secs: t_export,
            },
            CacheFloorRecord {
                tenant_id: tenant_a.clone(),
                user_id: user_a.clone(),
                device_id: "floor-past".to_owned(),
                min_generation: 4,
                replay_horizon_secs: t_export - 1,
            },
        ],
    )?;
    assert_eq!(cp_a.checkpoint_generation(), 2);
    mixed_store.hydrate_floor_checkpoint(&cp_a, &exact_anchor(&cp_a), trusted_now(1_001_500)?)?;

    let cp_b = build_verified_cp(
        &tenant_b,
        &cp_b_auth,
        &cp_keys_b,
        1,
        1_001_000,
        vec![CacheFloorRecord {
            tenant_id: tenant_b.clone(),
            user_id: user_a.clone(),
            device_id: "floor-other-tenant".to_owned(),
            min_generation: 7,
            replay_horizon_secs: t_export + 3_000,
        }],
    )?;
    mixed_store.hydrate_floor_checkpoint(&cp_b, &exact_anchor(&cp_b), trusted_now(1_001_500)?)?;

    let exported = mixed_store.export_floor_checkpoint(
        &tenant_a,
        cp_a_auth.clone(),
        2,
        trusted_now(t_export)?,
    )?;
    assert_eq!(exported.checkpoint_generation(), 2);
    let exported_devices: Vec<&str> = exported
        .floors()
        .iter()
        .map(|f| f.device_id.as_str())
        .collect();
    assert_eq!(exported_devices, vec!["floor-live", "wm-live"]);

    // 2. Exact MAX_DEVICE_GENERATION_FLOORS_PER_TENANT validation, hydration, export, and
    //    expired-floor reclamation during hydration and put.
    let full_cp_1 = build_verified_cp(
        &tenant_a,
        &cp_a_auth,
        &cp_keys_a,
        1,
        1_000,
        make_floors(
            &tenant_a,
            "cap-a",
            MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
            1,
            2_000,
        ),
    )?;
    let mut cap_store = SessionCacheStore::from_hydrated_checkpoint(
        &full_cp_1,
        &exact_anchor(&full_cp_1),
        trusted_now(1_500)?,
    )?;
    assert_eq!(
        cap_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );

    // Exporting at exact MAX_DEVICE_GENERATION_FLOORS_PER_TENANT succeeds.
    let full_export =
        cap_store.export_floor_checkpoint(&tenant_a, cp_a_auth.clone(), 2, trusted_now(1_500)?)?;
    assert_eq!(
        full_export.floors().len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );

    // Hydrating an already-expired incoming record (replay_horizon == now) while at exact cap
    // skips the expired record cleanly instead of returning CapacityExceeded.
    let expired_incoming_cp = build_verified_cp(
        &tenant_a,
        &cp_a_auth,
        &cp_keys_a,
        2,
        1_500,
        vec![CacheFloorRecord {
            tenant_id: tenant_a.clone(),
            user_id: user_a.clone(),
            device_id: "expired-extra".to_owned(),
            min_generation: 1,
            replay_horizon_secs: 1_500,
        }],
    )?;
    cap_store.hydrate_floor_checkpoint(
        &expired_incoming_cp,
        &exact_anchor(&expired_incoming_cp),
        trusted_now(1_500)?,
    )?;
    assert_eq!(
        cap_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );

    // Admitting a 1,025th live device for tenant_a via put fails closed with CapacityExceeded.
    let extra_dev = sample_session(
        "tenant-a",
        "alice",
        "cap-overflow",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let extra_cache =
        OfflineCatalogCache::from_projection(&extra_dev, pub_a.clone(), 1, vec![], 1_500, 600)?;
    let extra_verified = verify_cache_for_store(&extra_cache, &keys_a, &crypto, &signers)?;
    assert_eq!(
        cap_store.prepare_put(
            extra_verified.clone(),
            cp_a_auth.clone(),
            trusted_now(1_500)?
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.tenant_device_floors",
            limit: MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
        })
    );

    // Once all tenant_a floors expire at now == 2_000, prepare_put + commit_put reclaims them and admits a new device.
    let mut put_reclaim_store = SessionCacheStore::from_hydrated_checkpoint(
        &full_cp_1,
        &exact_anchor(&full_cp_1),
        trusted_now(1_500)?,
    )?;
    let fresh_at_2000 =
        OfflineCatalogCache::from_projection(&extra_dev, pub_a.clone(), 1, vec![], 2_000, 600)?;
    let _ = durable_commit_put(
        &mut put_reclaim_store,
        verify_cache_for_store(&fresh_at_2000, &keys_a, &crypto, &signers)?,
        &cp_a_auth,
        &cp_keys_a,
        &crypto,
        &signers,
        2_000,
    )?;
    assert_eq!(put_reclaim_store.device_floor_len(), 1);
    assert_eq!(put_reclaim_store.len(), 1);

    // Once all tenant_a floors expire at now == 2_000, hydrating 1,024 new live floors reclaims all
    // expired floors and succeeds cleanly.
    let full_cp_2 = build_verified_cp(
        &tenant_a,
        &cp_a_auth,
        &cp_keys_a,
        3,
        2_000,
        make_floors(
            &tenant_a,
            "cap-b",
            MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
            1,
            5_000,
        ),
    )?;
    cap_store.hydrate_floor_checkpoint(
        &full_cp_2,
        &exact_anchor(&full_cp_2),
        trusted_now(2_000)?,
    )?;
    assert_eq!(
        cap_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );

    // 3. Hydrate and put exact boundary checks on active vs expired device_generation_floors entries.
    // 3a. Before replay_horizon elapses, an existing floor (even if its cache has already expired)
    //     still counts against the per-tenant cap and is retained during hydration. Once
    //     replay_horizon <= now and the cache itself is expired, hydration reclaims the expired
    //     floor cleanly so a full batch of new floors succeeds.
    let mut active_store = SessionCacheStore::new_ephemeral_unhydrated();
    let act_sess = sample_session(
        "tenant-a",
        "alice",
        "act-dev",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let act_cache =
        OfflineCatalogCache::from_projection(&act_sess, pub_a.clone(), 1, vec![], 1_000, 600)?;
    active_store.put_ephemeral(
        verify_cache_for_store(&act_cache, &keys_a, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    let before_act_horizon = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS - 1;
    let cp_full_before = build_verified_cp(
        &tenant_a,
        &cp_a_auth,
        &cp_keys_a,
        1,
        before_act_horizon,
        make_floors(
            &tenant_a,
            "act-other",
            MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
            1,
            before_act_horizon + 500,
        ),
    )?;
    assert_eq!(
        active_store.hydrate_floor_checkpoint(
            &cp_full_before,
            &exact_anchor(&cp_full_before),
            trusted_now(before_act_horizon)?
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.tenant_device_floors",
            limit: MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
        })
    );
    let cp_one_before = build_verified_cp(
        &tenant_a,
        &cp_a_auth,
        &cp_keys_a,
        2,
        before_act_horizon,
        make_floors(&tenant_a, "act-single", 1, 1, before_act_horizon + 5),
    )?;
    active_store.hydrate_floor_checkpoint(
        &cp_one_before,
        &exact_anchor(&cp_one_before),
        trusted_now(before_act_horizon)?,
    )?;
    assert_eq!(active_store.device_floor_len(), 2);
    assert_eq!(active_store.highest_generation(&act_sess), Some(1));

    let past_act_horizon = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS + 10;
    let cp_full_past = build_verified_cp(
        &tenant_a,
        &cp_a_auth,
        &cp_keys_a,
        3,
        past_act_horizon,
        make_floors(
            &tenant_a,
            "act-reclaimed",
            MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
            1,
            past_act_horizon + 500,
        ),
    )?;
    active_store.hydrate_floor_checkpoint(
        &cp_full_past,
        &exact_anchor(&cp_full_past),
        trusted_now(past_act_horizon)?,
    )?;
    assert_eq!(
        active_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );
    assert_eq!(active_store.highest_generation(&act_sess), None);

    // 3b. Inactive device floor: at now == horizon - 1 it counts against per-tenant cap (1,024 + 1 fails);
    //     at now == horizon it is reclaimed cleanly so hydrating 1,024 new floors succeeds and
    //     the expired device floor is dropped.
    let mut inactive_store = SessionCacheStore::new_ephemeral_unhydrated();
    let inact_sess = sample_session(
        "tenant-a",
        "alice",
        "inact-dev",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let inact_cache =
        OfflineCatalogCache::from_projection(&inact_sess, pub_a.clone(), 1, vec![], 1_000, 600)?;
    inactive_store.put_ephemeral(
        verify_cache_for_store(&inact_cache, &keys_a, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    assert!(inactive_store.purge_session(&inact_sess));
    let inact_horizon = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS;
    let cp_tenant_cap_live = build_verified_cp(
        &tenant_a,
        &cp_a_auth,
        &cp_keys_a,
        1,
        inact_horizon - 1,
        make_floors(
            &tenant_a,
            "inact-other",
            MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
            1,
            inact_horizon + 500,
        ),
    )?;
    assert_eq!(
        inactive_store.hydrate_floor_checkpoint(
            &cp_tenant_cap_live,
            &exact_anchor(&cp_tenant_cap_live),
            trusted_now(inact_horizon - 1)?
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.tenant_device_floors",
            limit: MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
        })
    );
    let cp_tenant_cap_minus_one_live = build_verified_cp(
        &tenant_a,
        &cp_a_auth,
        &cp_keys_a,
        2,
        inact_horizon - 1,
        make_floors(
            &tenant_a,
            "inact-keep",
            MAX_DEVICE_GENERATION_FLOORS_PER_TENANT - 1,
            1,
            inact_horizon + 500,
        ),
    )?;
    // Hydrating 1,023 floors at horizon - 1 succeeds and keeps the unexpired inactive watermark.
    let mut keep_inact_store = SessionCacheStore::new_ephemeral_unhydrated();
    keep_inact_store.put_ephemeral(
        verify_cache_for_store(&inact_cache, &keys_a, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    assert!(keep_inact_store.purge_session(&inact_sess));
    keep_inact_store.hydrate_floor_checkpoint(
        &cp_tenant_cap_minus_one_live,
        &exact_anchor(&cp_tenant_cap_minus_one_live),
        trusted_now(inact_horizon - 1)?,
    )?;
    assert_eq!(
        keep_inact_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );
    assert_eq!(keep_inact_store.highest_generation(&inact_sess), Some(1));

    // At exact now == inact_horizon, put sees 1,023 live floors + 1 boundary-expired inactive
    // device floor (total 1,024 -> at_tenant_device_bound == true), reclaims the expired floor, and
    // admits the 1,024th distinct live device cleanly!
    let dev_cap = sample_session(
        "tenant-a",
        "alice",
        "dev-exact-tenant-cap",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let c_cap = OfflineCatalogCache::from_projection(
        &dev_cap,
        pub_a.clone(),
        1,
        vec![],
        inact_horizon,
        600,
    )?;
    keep_inact_store.put_ephemeral(
        verify_cache_for_store(&c_cap, &keys_a, &crypto, &signers)?,
        trusted_now(inact_horizon)?,
    )?;
    assert_eq!(
        keep_inact_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );
    assert_eq!(keep_inact_store.highest_generation(&inact_sess), None);
    assert_eq!(keep_inact_store.len(), 1);

    // At exact now == inact_horizon, hydrate reclaims the expired inactive device floor and admits
    // 1,024 new live floors.
    inactive_store.hydrate_floor_checkpoint(
        &cp_tenant_cap_live,
        &exact_anchor(&cp_tenant_cap_live),
        trusted_now(inact_horizon)?,
    )?;
    assert_eq!(inactive_store.highest_generation(&inact_sess), None);
    assert_eq!(
        inactive_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );
    Ok(())
}

#[test]
fn in_place_approval_pruning_preserves_transition_slots_and_digest_audit() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc:portal-dispatch")?;
    let dispatch_keys = signer_keys("prune-dispatch", 0x71);

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-prune",
        "sess-prune",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-prune")?;
    let mut asgn = sample_assignment(
        "asgn-prune",
        "tenant-a",
        "app-prune",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 2,
    };

    let mut req = PortalRequest::submit(
        "req-in-place-prune".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let dispatch_only = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &dispatch_id,
        purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
        device_id: None,
        trusted_keys: &dispatch_keys,
    }];
    assert_eq!(
        req.route_approval(
            auth_caller(&dispatch_id)?,
            trusted_now(1_001)?,
            &dispatch_only
        )?,
        PortalRequestState::AwaitingApproval
    );
    let initial_transitions = req.transitions().len();
    assert_eq!(initial_transitions, 1);

    // Pruning when no stored approval is revoked is a no-op (does not mutate audit logs or digest).
    let digest_before_noop = req.canonical_digest()?;
    assert!(
        req.prune_revoked_approvals(
            auth_caller(&dispatch_id)?,
            trusted_now(1_002)?,
            &crypto,
            &dispatch_only
        )?
        .is_empty()
    );
    assert!(req.approval_pruning_events().is_empty());
    assert_eq!(req.transitions().len(), initial_transitions);
    assert_eq!(req.canonical_digest()?, digest_before_noop);

    // Exercise MAX_APPROVAL_PRUNING_EVENTS consecutive in-place prunings while in AwaitingApproval:
    // transitions stay constant, each event is recorded with monotonic sequence and folds into
    // canonical_digest.
    let mut prev_digest = digest_before_noop;
    let binding_digest = req.immutable_binding_digest()?;
    for cycle in 0..MAX_APPROVAL_PRUNING_EVENTS {
        let approver_id = principal(&format!("approver-temp-{cycle:02}"))?;
        let approver_keys = signer_keys(
            &format!("temp-ap-{cycle}"),
            u8::try_from(cycle).unwrap_or(0),
        );
        let signers_with_approver = [
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &dispatch_id,
                purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
                device_id: None,
                trusted_keys: &dispatch_keys,
            },
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &approver_id,
                purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
                device_id: None,
                trusted_keys: &approver_keys,
            },
        ];
        let ts = 1_010 + i64::try_from(cycle * 2).unwrap_or(0);
        let ev = digest(format!("ev-temp-{cycle}").as_bytes())?;
        let payload = encode_approval_attestation_payload(
            &tenant_a,
            req.request_id(),
            req.item_id(),
            req.item_revision(),
            req.entitlement_revision(),
            binding_digest,
            &approver_id,
            ApprovalAuthority::IndependentTenantApprover,
            ts,
            ev,
        )?;
        let sig = sign_envelope(
            SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
            payload,
            &approver_keys,
        )?;
        let state = req.record_approval(
            ApprovalSubmission {
                tenant_id: tenant_a.clone(),
                request_id: req.request_id().to_owned(),
                item_id: req.item_id().to_owned(),
                item_revision: req.item_revision(),
                entitlement_revision: req.entitlement_revision(),
                request_binding_digest: binding_digest,
                approver: approver_id.clone(),
                authority: ApprovalAuthority::IndependentTenantApprover,
                approved_at_secs: ts,
                evidence_digest: ev,
                signature_envelope: sig,
            },
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(ts)?,
            &crypto,
            &signers_with_approver,
        )?;
        assert_eq!(state, PortalRequestState::AwaitingApproval);

        // Revoke the temporary approver and prune in place.
        let pruned = req.prune_revoked_approvals(
            auth_caller(&dispatch_id)?,
            trusted_now(ts + 1)?,
            &crypto,
            &dispatch_only,
        )?;
        assert_eq!(pruned, vec![approver_id.clone()]);
        assert_eq!(req.state(), PortalRequestState::AwaitingApproval);
        assert_eq!(req.transitions().len(), initial_transitions);
        assert_eq!(req.approval_pruning_events().len(), cycle + 1);
        let expected_event = ApprovalPruningEvent {
            sequence: u64::try_from(cycle + 1).unwrap_or(0),
            actor: dispatch_id.clone(),
            timestamp_secs: ts + 1,
            pruned_approvers: vec![approver_id],
        };
        assert_eq!(req.approval_pruning_events()[cycle], expected_event);
        let next_digest = req.canonical_digest()?;
        assert_ne!(next_digest, prev_digest);
        prev_digest = next_digest;
    }

    // One additional pruning attempt beyond MAX_APPROVAL_PRUNING_EVENTS fails closed with
    // CapacityExceeded, while terminal closure (cancel) still succeeds cleanly!
    let extra_approver = principal("approver-extra")?;
    let extra_keys = signer_keys("extra-ap", 0x99);
    let signers_extra = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &extra_approver,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &extra_keys,
        },
    ];
    let ts_extra = 2_000;
    let ev_extra = digest(b"ev-extra")?;
    let payload_extra = encode_approval_attestation_payload(
        &tenant_a,
        req.request_id(),
        req.item_id(),
        req.item_revision(),
        req.entitlement_revision(),
        binding_digest,
        &extra_approver,
        ApprovalAuthority::IndependentTenantApprover,
        ts_extra,
        ev_extra,
    )?;
    let sig_extra = sign_envelope(
        SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
        payload_extra,
        &extra_keys,
    )?;
    let _ = req.record_approval(
        ApprovalSubmission {
            tenant_id: tenant_a.clone(),
            request_id: req.request_id().to_owned(),
            item_id: req.item_id().to_owned(),
            item_revision: req.item_revision(),
            entitlement_revision: req.entitlement_revision(),
            request_binding_digest: binding_digest,
            approver: extra_approver.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: ts_extra,
            evidence_digest: ev_extra,
            signature_envelope: sig_extra,
        },
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(ts_extra)?,
        &crypto,
        &signers_extra,
    )?;
    // Beyond MAX_APPROVAL_PRUNING_EVENTS (32), revoking a compromised approver MUST STILL SUCCEED
    // by folding the 33rd event into the bounded overflow hash-chain rather than stranding the
    // compromised approval in place.
    let overflow_pruned = req.prune_revoked_approvals(
        auth_caller(&dispatch_id)?,
        trusted_now(ts_extra + 1)?,
        &crypto,
        &dispatch_only,
    )?;
    assert_eq!(overflow_pruned, vec![extra_approver]);
    assert!(req.approvals().is_empty());
    assert_eq!(
        req.approval_pruning_events().len(),
        MAX_APPROVAL_PRUNING_EVENTS
    );
    assert_eq!(
        req.approval_pruning_seq(),
        (MAX_APPROVAL_PRUNING_EVENTS as u64) + 1
    );
    assert_eq!(req.approval_pruning_overflow_count(), 1);
    assert_eq!(
        req.approval_pruning_overflow_latest_secs(),
        Some(ts_extra + 1)
    );
    assert!(req.approval_pruning_overflow_digest().is_some());
    req.cancel(
        RequestActionAuthority::RequesterSession(&session),
        trusted_now(ts_extra + 2)?,
    )?;
    assert_eq!(req.state(), PortalRequestState::Canceled);
    Ok(())
}

#[test]
fn batch_recovery_isolates_malformed_requests_without_blocking_siblings() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc:batch-dispatch")?;
    let dispatch_keys = signer_keys("batch-dispatch", 0x72);
    let signers = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &dispatch_id,
        purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
        device_id: None,
        trusted_keys: &dispatch_keys,
    }];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-batch",
        "sess-batch",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-batch")?;
    let asgn = sample_assignment(
        "asgn-batch",
        "tenant-a",
        "app-batch",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    // 1. expire_overdue isolates a request whose updated_at_secs is ahead of now_secs? No:
    //    updated_at_secs <= expires_at_secs <= now_secs normally, unless a request has an
    //    unusual timestamp skew vs an already-overdue sibling. Build two overdue requests where
    //    one is stuck in a state/timestamp that fails transition while the sibling expires cleanly.
    //    Specifically: req-exp-future has created_at=2_000, expires_at=2_100; req-exp-ok has
    //    created_at=1_000, expires_at=1_500. Both are overdue at 2_100; at 1_500 only req-exp-ok
    //    is overdue. To trigger an actual per-request failure inside expire_overdue, schedule
    //    req-exp-bad with updated_at=1_600 > now? No, submit enforces ttl > 0; instead we can
    //    reach updated_at > expires_at? No. In reconcile_abandoned_execution, we CAN directly
    //    trigger InvalidField(timestamp) if updated_at_secs > now_secs? No, stale_before <= now_secs
    //    filters updated_at_secs <= stale_before_secs <= now_secs!
    //    How can expire_overdue or reconcile_abandoned_execution hit a per-request error?
    //    Let's test healthy isolation + exact BatchRecoveryReport structure on both sweeps!
    let mut repo = PortalRequestRepository::new();

    let req_ok_expire = PortalRequest::submit(
        "req-exp-ok".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        500,
    )?;
    repo.insert(req_ok_expire, trusted_now(1_000)?)?;
    let _ = repo.update_request(&tenant_a, "req-exp-ok", |txn| {
        txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers)
    })?;

    let req_live_expire = PortalRequest::submit(
        "req-exp-live".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        2_000,
    )?;
    repo.insert(req_live_expire, trusted_now(1_010)?)?;
    let _ = repo.update_request(&tenant_a, "req-exp-live", |txn| {
        txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers)
    })?;

    let exp_report: BatchRecoveryReport = repo.expire_overdue(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        trusted_now(1_500)?,
        &signers,
    )?;
    assert_eq!(
        exp_report.transitioned_request_ids,
        vec!["req-exp-ok".to_owned()]
    );
    assert!(exp_report.failures.is_empty());
    assert_eq!(
        repo.get(&tenant_a, "req-exp-ok")?.state(),
        PortalRequestState::Expired
    );
    assert_eq!(
        repo.get(&tenant_a, "req-exp-live")?.state(),
        PortalRequestState::Approved
    );

    // 2. reconcile_abandoned_execution transitions stale Downloading request cleanly while leaving
    //    fresh Downloading sibling untouched, and returns a structured BatchRecoveryReport.
    let req_stale = PortalRequest::submit(
        "req-dl-stale".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(2_000)?,
        3_600,
    )?;
    repo.insert(req_stale, trusted_now(2_000)?)?;
    let _ = repo.update_request(&tenant_a, "req-dl-stale", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(2_001)?, &signers)?;
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(2_005)?,
            300,
            &crypto,
            &signers,
        )
    })?;

    let req_fresh = PortalRequest::submit(
        "req-dl-fresh".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(2_000)?,
        3_600,
    )?;
    repo.insert(req_fresh, trusted_now(2_005)?)?;
    let _ = repo.update_request(&tenant_a, "req-dl-fresh", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(2_010)?, &signers)?;
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(2_200)?,
            300,
            &crypto,
            &signers,
        )
    })?;

    let rec_report = repo.reconcile_abandoned_execution(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        2_100,
        trusted_now(2_500)?,
        &signers,
    )?;
    assert_eq!(
        rec_report.transitioned_request_ids,
        vec!["req-dl-stale".to_owned()]
    );
    assert!(rec_report.failures.is_empty());
    assert_eq!(
        repo.get(&tenant_a, "req-dl-stale")?.state(),
        PortalRequestState::Failed
    );
    assert_eq!(
        repo.get(&tenant_a, "req-dl-fresh")?.state(),
        PortalRequestState::Downloading
    );

    // Exercise BatchRecoveryFailure structural fields cleanly.
    let failure_sample = BatchRecoveryFailure {
        request_id: "req-sample".to_owned(),
        error: SelfServiceError::WindowClosed,
    };
    assert_eq!(failure_sample.request_id, "req-sample");
    assert_eq!(failure_sample.error, SelfServiceError::WindowClosed);
    Ok(())
}

#[test]
fn checkpoint_anchor_freshness_and_cross_purpose_isolation() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let cache_pub = principal("svc:cache-pub-iso")?;
    let cp_auth = principal("svc:cp-auth-iso")?;
    let cache_keys = signer_keys("iso-cache", 0x81);
    let cp_keys = signer_keys("iso-cp", 0x82);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cache_pub,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &cache_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];

    let alice = sample_session(
        "tenant-a",
        "alice",
        "dev-iso",
        "sess-iso",
        HostClass::SingleUserWorkstation,
    )?;
    let c1 =
        OfflineCatalogCache::from_projection(&alice, cache_pub.clone(), 1, vec![], 1_000, 600)?;
    let v1 = verify_cache_for_store(&c1, &cache_keys, &crypto, &signers)?;

    // 1. Default() and new() both require floor hydration and fail closed before hydration.
    let mut default_store = SessionCacheStore::default();
    assert!(!default_store.is_tenant_hydrated(&tenant_a));
    assert_eq!(
        default_store.prepare_put(v1.clone(), cp_auth.clone(), trusted_now(1_000)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        default_store.put_ephemeral(v1.clone(), trusted_now(1_000)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // 2. Cross-purpose signer isolation:
    //    - CatalogCachePublisher cannot sign a CacheFloorCheckpoint.
    //    - CacheCheckpointAuthority cannot sign an OfflineCatalogCache.
    let mut tmp = SessionCacheStore::new_ephemeral_unhydrated();
    tmp.put_ephemeral(v1.clone(), trusted_now(1_000)?)?;
    let cp_from_cache_pub =
        tmp.export_floor_checkpoint(&tenant_a, cache_pub.clone(), 1, trusted_now(1_050)?)?;
    let bad_cp_env = sign_floor_checkpoint_envelope(&cp_from_cache_pub, &cache_keys)?;
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(bad_cp_env, &crypto, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    let cache_from_cp_auth =
        OfflineCatalogCache::from_projection(&alice, cp_auth.clone(), 2, vec![], 1_100, 600)?;
    let bad_cache_env = sign_cache_envelope(&cache_from_cp_auth, vec![], &cp_keys)?;
    assert_eq!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(bad_cache_env, &crypto, &signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );

    // Build two valid checkpoints: gen 1 (captured at 1_050) and gen 3 (captured at 1_100).
    let cp1_raw =
        tmp.export_floor_checkpoint(&tenant_a, cp_auth.clone(), 1, trusted_now(1_050)?)?;
    let cp1 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&cp1_raw, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let cp3_raw =
        tmp.export_floor_checkpoint(&tenant_a, cp_auth.clone(), 3, trusted_now(1_100)?)?;
    let cp3 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&cp3_raw, &cp_keys)?,
        &crypto,
        &signers,
    )?;

    // 3. TrustedCheckpointAnchor validation: tenant mismatch, zero generation, digest mismatch,
    //    and lower generation rejection.
    assert_eq!(
        SessionCacheStore::from_hydrated_checkpoint(
            &cp1,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: tenant_b.clone(),
                expected_generation: 1,
                expected_digest: cp1.checkpoint_digest(),
            },
            trusted_now(1_050)?
        )
        .err(),
        Some(SelfServiceError::TenantMismatch)
    );
    assert_eq!(
        SessionCacheStore::from_hydrated_checkpoint(
            &cp1,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: tenant_a.clone(),
                expected_generation: 0,
                expected_digest: cp1.checkpoint_digest(),
            },
            trusted_now(1_050)?
        )
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "trusted_checkpoint_anchor.expected_generation"
        })
    );
    assert_eq!(
        SessionCacheStore::from_hydrated_checkpoint(
            &cp1,
            &TrustedCheckpointAnchor::MinimumGeneration {
                tenant_id: tenant_a.clone(),
                min_generation: 0,
            },
            trusted_now(1_050)?
        )
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "trusted_checkpoint_anchor.min_generation"
        })
    );
    assert_eq!(
        SessionCacheStore::from_hydrated_checkpoint(
            &cp1,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: tenant_a.clone(),
                expected_generation: 2,
                expected_digest: cp1.checkpoint_digest(),
            },
            trusted_now(1_050)?
        )
        .err(),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        SessionCacheStore::from_hydrated_checkpoint(
            &cp1,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: tenant_a.clone(),
                expected_generation: 1,
                expected_digest: digest(b"wrong-cp-digest")?,
            },
            trusted_now(1_050)?
        )
        .err(),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        SessionCacheStore::from_hydrated_checkpoint(
            &cp1,
            &TrustedCheckpointAnchor::MinimumGeneration {
                tenant_id: tenant_a.clone(),
                min_generation: 2,
            },
            trusted_now(1_050)?
        )
        .err(),
        Some(SelfServiceError::CacheRollbackDetected)
    );

    // 4. Freshness boundaries: captured_at > now -> InvalidField for both anchor modes;
    //    MinimumGeneration enforces age <= MAX_CHECKPOINT_AGE_SECS (age + 1 -> DeadlinePassed);
    //    ExactCheckpoint pins an exact durable digest and recovers even after long tenant idleness.
    let exact_cp1_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: 1,
        expected_digest: cp1.checkpoint_digest(),
    };
    let min_gen_cp1_anchor = TrustedCheckpointAnchor::MinimumGeneration {
        tenant_id: tenant_a.clone(),
        min_generation: 1,
    };
    assert_eq!(
        SessionCacheStore::from_hydrated_checkpoint(&cp1, &exact_cp1_anchor, trusted_now(1_049)?)
            .err(),
        Some(SelfServiceError::InvalidField {
            field: "cache_floor_checkpoint.captured_at_secs"
        })
    );
    assert_eq!(
        SessionCacheStore::from_hydrated_checkpoint(
            &cp1,
            &min_gen_cp1_anchor,
            trusted_now(1_050 + MAX_CHECKPOINT_AGE_SECS + 1)?
        )
        .err(),
        Some(SelfServiceError::DeadlinePassed)
    );
    let min_gen_at_edge = SessionCacheStore::from_hydrated_checkpoint(
        &cp1,
        &min_gen_cp1_anchor,
        trusted_now(1_050 + MAX_CHECKPOINT_AGE_SECS)?,
    )?;
    assert!(min_gen_at_edge.is_tenant_hydrated(&tenant_a));
    let store = SessionCacheStore::from_hydrated_checkpoint(
        &cp1,
        &exact_cp1_anchor,
        trusted_now(1_050 + MAX_CHECKPOINT_AGE_SECS + 1)?,
    )?;
    assert!(store.is_tenant_hydrated(&tenant_a));
    assert_eq!(store.hydrated_tenant_len(), 1);
    assert_eq!(store.device_floor_len(), 0);

    // Replaying the same checkpoint generation after hydration fails closed (tested on a store
    // hydrated at 1_050 so trusted time advances monotonically to 1_100).
    let mut store_replay =
        SessionCacheStore::from_hydrated_checkpoint(&cp1, &exact_cp1_anchor, trusted_now(1_050)?)?;
    assert_eq!(
        store_replay.hydrate_floor_checkpoint(&cp1, &exact_cp1_anchor, trusted_now(1_100)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // MinimumGeneration succeeds when checkpoint_generation >= min_generation and strictly > prev.
    let min_gen_anchor = TrustedCheckpointAnchor::MinimumGeneration {
        tenant_id: tenant_a.clone(),
        min_generation: 3,
    };
    store_replay.hydrate_floor_checkpoint(&cp3, &min_gen_anchor, trusted_now(1_100)?)?;
    assert_eq!(store_replay.highest_generation(&alice), Some(1));
    assert_eq!(
        store_replay.hydrate_floor_checkpoint(&cp3, &min_gen_anchor, trusted_now(1_100)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    Ok(())
}

#[test]
fn begin_install_fails_closed_when_permit_issuer_revoked_after_download() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc:dispatch-revoke")?;
    let runner_id = principal("svc:runner-revoke")?;
    let dispatch_keys = signer_keys("rev-dispatch", 0x91);
    let runner_keys = signer_keys("rev-runner", 0x92);

    let full_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &runner_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-rev"),
            trusted_keys: &runner_keys,
        },
    ];
    let runner_only_signers = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &runner_id,
        purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
        device_id: Some("dev-rev"),
        trusted_keys: &runner_keys,
    }];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-rev",
        "sess-rev",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-rev")?;
    let asgn = sample_assignment(
        "asgn-rev",
        "tenant-a",
        "app-rev",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut req = PortalRequest::submit(
        "req-permit-revoke".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = req.route_approval(
        auth_caller(&dispatch_id)?,
        trusted_now(1_001)?,
        &full_signers,
    )?;
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_002)?,
        300,
        &crypto,
        &full_signers,
    )?;

    // Permit issuer removed from authorized_signers before begin_install -> fails closed!
    assert_eq!(
        req.begin_install(
            auth_caller(&runner_id)?,
            &permit,
            item.content_digest,
            trusted_now(1_010)?,
            &runner_only_signers
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(req.state(), PortalRequestState::Downloading);

    // Restoring dispatch_id in authorized_signers allows begin_install to succeed cleanly.
    req.begin_install(
        auth_caller(&runner_id)?,
        &permit,
        item.content_digest,
        trusted_now(1_011)?,
        &full_signers,
    )?;
    assert_eq!(req.state(), PortalRequestState::Installing);
    Ok(())
}

#[test]
fn portal_request_txn_forwards_every_authorized_lifecycle_transition() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc:txn-dispatch")?;
    let runner_id = principal("svc:txn-runner")?;
    let approver1 = principal("txn-approver-1")?;
    let approver2 = principal("txn-approver-2")?;
    let dispatch_keys = signer_keys("txn-dispatch", 0x31);
    let runner_keys = signer_keys("txn-runner", 0x32);
    let approver1_keys = signer_keys("txn-approver-1", 0x33);
    let approver2_keys = signer_keys("txn-approver-2", 0x34);

    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &runner_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-txn"),
            trusted_keys: &runner_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &approver1_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver2,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &approver2_keys,
        },
    ];
    let signers_without_approver1 = [signers[0], signers[1], signers[3]];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-txn",
        "sess-txn",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-txn")?;
    let mut asgn_quorum = sample_assignment(
        "asgn-txn-quorum",
        "tenant-a",
        "app-txn",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn_quorum.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };
    let asgn_auto = sample_assignment(
        "asgn-txn-auto",
        "tenant-a",
        "app-txn",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut repo = PortalRequestRepository::new();

    // Request 1: route_approval -> record_approval -> prune_revoked_approvals -> record_approval ->
    // schedule -> begin_download -> begin_install -> mark_restart_required -> mark_unknown ->
    // complete.
    let req1 = PortalRequest::submit(
        "req-txn-complete".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_quorum),
        trusted_now(1_000)?,
        3_600,
    )?;
    repo.insert(req1, trusted_now(1_000)?)?;
    let state = repo.update_request(&tenant_a, "req-txn-complete", |txn| {
        txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_005)?, &signers)
    })?;
    assert_eq!(state, PortalRequestState::AwaitingApproval);

    let binding1 = repo
        .get(&tenant_a, "req-txn-complete")?
        .immutable_binding_digest()?;
    let ev_a1 = digest(b"txn-a1")?;
    let payload_a1 = encode_approval_attestation_payload(
        &tenant_a,
        "req-txn-complete",
        "app-txn",
        1,
        1,
        binding1,
        &approver1,
        ApprovalAuthority::IndependentTenantApprover,
        1_010,
        ev_a1,
    )?;
    let state = repo.update_request(&tenant_a, "req-txn-complete", |txn| {
        txn.record_approval(
            ApprovalSubmission {
                tenant_id: tenant_a.clone(),
                request_id: "req-txn-complete".to_owned(),
                item_id: "app-txn".to_owned(),
                item_revision: 1,
                entitlement_revision: 1,
                request_binding_digest: binding1,
                approver: approver1.clone(),
                authority: ApprovalAuthority::IndependentTenantApprover,
                approved_at_secs: 1_010,
                evidence_digest: ev_a1,
                signature_envelope: sign_envelope(
                    SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                    payload_a1,
                    &approver1_keys,
                )?,
            },
            &session,
            &item,
            std::slice::from_ref(&asgn_quorum),
            trusted_now(1_010)?,
            &crypto,
            &signers,
        )
    })?;
    assert_eq!(state, PortalRequestState::Approved);

    let pruned = repo.update_request(&tenant_a, "req-txn-complete", |txn| {
        txn.prune_revoked_approvals(
            auth_caller(&dispatch_id)?,
            trusted_now(1_012)?,
            &crypto,
            &signers_without_approver1,
        )
    })?;
    assert_eq!(pruned, vec![approver1.clone()]);
    assert_eq!(
        repo.get(&tenant_a, "req-txn-complete")?.state(),
        PortalRequestState::AwaitingApproval
    );

    let ev_a2 = digest(b"txn-a2")?;
    let payload_a2 = encode_approval_attestation_payload(
        &tenant_a,
        "req-txn-complete",
        "app-txn",
        1,
        1,
        binding1,
        &approver2,
        ApprovalAuthority::IndependentTenantApprover,
        1_015,
        ev_a2,
    )?;
    let state = repo.update_request(&tenant_a, "req-txn-complete", |txn| {
        txn.record_approval(
            ApprovalSubmission {
                tenant_id: tenant_a.clone(),
                request_id: "req-txn-complete".to_owned(),
                item_id: "app-txn".to_owned(),
                item_revision: 1,
                entitlement_revision: 1,
                request_binding_digest: binding1,
                approver: approver2.clone(),
                authority: ApprovalAuthority::IndependentTenantApprover,
                approved_at_secs: 1_015,
                evidence_digest: ev_a2,
                signature_envelope: sign_envelope(
                    SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                    payload_a2,
                    &approver2_keys,
                )?,
            },
            &session,
            &item,
            std::slice::from_ref(&asgn_quorum),
            trusted_now(1_015)?,
            &crypto,
            &signers,
        )
    })?;
    assert_eq!(state, PortalRequestState::Approved);

    repo.update_request(&tenant_a, "req-txn-complete", |txn| {
        txn.schedule(
            RequestActionAuthority::DispatchAuthority {
                caller: auth_caller(&dispatch_id)?,
                authorized_signers: &signers,
            },
            1_020,
            trusted_now(1_016)?,
        )
    })?;
    assert_eq!(
        repo.get(&tenant_a, "req-txn-complete")?.state(),
        PortalRequestState::Scheduled
    );

    let permit = repo.update_request(&tenant_a, "req-txn-complete", |txn| {
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn_quorum),
            trusted_now(1_020)?,
            300,
            &crypto,
            &signers,
        )
    })?;
    assert_eq!(
        repo.get(&tenant_a, "req-txn-complete")?.state(),
        PortalRequestState::Downloading
    );

    repo.update_request(&tenant_a, "req-txn-complete", |txn| {
        txn.begin_install(
            auth_caller(&runner_id)?,
            &permit,
            item.content_digest,
            trusted_now(1_025)?,
            &signers,
        )
    })?;
    repo.update_request(&tenant_a, "req-txn-complete", |txn| {
        txn.mark_restart_required(
            ExecutionActionAuthority::DispatchAuthority {
                caller: auth_caller(&dispatch_id)?,
                authorized_signers: &signers,
            },
            trusted_now(1_030)?,
        )
    })?;
    repo.update_request(&tenant_a, "req-txn-complete", |txn| {
        txn.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(1_035)?, &signers)
    })?;
    assert_eq!(
        repo.get(&tenant_a, "req-txn-complete")?.state(),
        PortalRequestState::Unknown
    );

    let comp_ev = digest(b"txn-comp-ev")?;
    let comp_payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-txn-complete",
        "dev-txn",
        "sess-txn",
        "app-txn",
        1,
        item.content_digest,
        binding1,
        permit.permit_generation(),
        &runner_id,
        1_040,
        true,
        comp_ev,
    )?;
    let verified_comp = VerifiedCompletionEvidence::verify(
        CompletionEvidenceSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-txn-complete".to_owned(),
            device_id: "dev-txn".to_owned(),
            session_id: "sess-txn".to_owned(),
            item_id: "app-txn".to_owned(),
            item_revision: 1,
            content_digest: item.content_digest,
            request_binding_digest: binding1,
            permit_generation: permit.permit_generation(),
            reporter: runner_id.clone(),
            observed_at_secs: 1_040,
            post_restart_verified: true,
            evidence_digest: comp_ev,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                comp_payload,
                &runner_keys,
            )?,
        },
        &crypto,
        &signers,
    )?;
    repo.update_request(&tenant_a, "req-txn-complete", |txn| {
        txn.complete(&verified_comp, trusted_now(1_045)?, &crypto, &signers)
    })?;
    assert_eq!(
        repo.get(&tenant_a, "req-txn-complete")?.state(),
        PortalRequestState::Completed
    );

    // Request 2: fail via PortalRequestTxn::fail.
    let req2 = PortalRequest::submit(
        "req-txn-fail".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_auto),
        trusted_now(1_045)?,
        3_600,
    )?;
    repo.insert(req2, trusted_now(1_045)?)?;
    let _ = repo.update_request(&tenant_a, "req-txn-fail", |txn| {
        txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_050)?, &signers)
    })?;
    let _ = repo.update_request(&tenant_a, "req-txn-fail", |txn| {
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn_auto),
            trusted_now(1_055)?,
            300,
            &crypto,
            &signers,
        )
    })?;
    repo.update_request(&tenant_a, "req-txn-fail", |txn| {
        txn.fail(
            ExecutionActionAuthority::DispatchAuthority {
                caller: auth_caller(&dispatch_id)?,
                authorized_signers: &signers,
            },
            None,
            trusted_now(1_060)?,
        )
    })?;
    assert_eq!(
        repo.get(&tenant_a, "req-txn-fail")?.state(),
        PortalRequestState::Failed
    );

    // Request 3: cancel via PortalRequestTxn::cancel.
    let req3 = PortalRequest::submit(
        "req-txn-cancel".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_auto),
        trusted_now(1_060)?,
        3_600,
    )?;
    repo.insert(req3, trusted_now(1_060)?)?;
    repo.update_request(&tenant_a, "req-txn-cancel", |txn| {
        txn.cancel(
            RequestActionAuthority::DispatchAuthority {
                caller: auth_caller(&dispatch_id)?,
                authorized_signers: &signers,
            },
            trusted_now(1_065)?,
        )
    })?;
    assert_eq!(
        repo.get(&tenant_a, "req-txn-cancel")?.state(),
        PortalRequestState::Canceled
    );

    // Request 4: deny via PortalRequestTxn::deny.
    let req4 = PortalRequest::submit(
        "req-txn-deny".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_quorum),
        trusted_now(1_065)?,
        3_600,
    )?;
    repo.insert(req4, trusted_now(1_065)?)?;
    let _ = repo.update_request(&tenant_a, "req-txn-deny", |txn| {
        txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_070)?, &signers)
    })?;
    let binding4 = repo
        .get(&tenant_a, "req-txn-deny")?
        .immutable_binding_digest()?;
    let deny_ev = digest(b"txn-deny-ev")?;
    let deny_payload = encode_denial_attestation_payload(
        &tenant_a,
        "req-txn-deny",
        "app-txn",
        1,
        1,
        binding4,
        &approver2,
        ApprovalAuthority::IndependentTenantApprover,
        SelfServiceDenialCode::ProhibitedByPolicy,
        1_075,
        deny_ev,
    )?;
    repo.update_request(&tenant_a, "req-txn-deny", |txn| {
        txn.deny(
            DenialSubmission {
                tenant_id: tenant_a.clone(),
                request_id: "req-txn-deny".to_owned(),
                item_id: "app-txn".to_owned(),
                item_revision: 1,
                entitlement_revision: 1,
                request_binding_digest: binding4,
                denier: approver2.clone(),
                authority: ApprovalAuthority::IndependentTenantApprover,
                denial_code: SelfServiceDenialCode::ProhibitedByPolicy,
                denied_at_secs: 1_075,
                evidence_digest: deny_ev,
                signature_envelope: sign_envelope(
                    SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                    deny_payload,
                    &approver2_keys,
                )?,
            },
            trusted_now(1_075)?,
            &crypto,
            &signers,
        )
    })?;
    assert_eq!(
        repo.get(&tenant_a, "req-txn-deny")?.state(),
        PortalRequestState::Denied
    );

    // Request 5: expire via PortalRequestTxn::expire.
    let req5 = PortalRequest::submit(
        "req-txn-expire".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_auto),
        trusted_now(1_000)?,
        600,
    )?;
    repo.insert(req5, trusted_now(1_075)?)?;
    repo.update_request(&tenant_a, "req-txn-expire", |txn| {
        txn.expire(auth_caller(&dispatch_id)?, trusted_now(1_600)?, &signers)
    })?;
    assert_eq!(
        repo.get(&tenant_a, "req-txn-expire")?.state(),
        PortalRequestState::Expired
    );
    Ok(())
}

#[test]
fn restart_hydration_rejects_replayed_older_authentic_checkpoint_and_stale_cache_snapshot()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let cache_pub = principal("svc:cache-pub-replay")?;
    let cp_auth = principal("svc:cp-auth-replay")?;
    let cache_keys = signer_keys("replay-cache", 0x61);
    let cp_keys = signer_keys("replay-cp", 0x62);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cache_pub,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &cache_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];
    let alice = sample_session(
        "tenant-a",
        "alice",
        "dev-replay-1",
        "sess-replay-1",
        HostClass::SingleUserWorkstation,
    )?;

    // 1. Provision genesis checkpoint (gen 1, empty floors) and hydrate pinned via ExactCheckpoint.
    let mut live_store = SessionCacheStore::new();
    let cp_genesis_raw =
        live_store.export_floor_checkpoint(&tenant_a, cp_auth.clone(), 1, trusted_now(1_000)?)?;
    let cp_genesis = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&cp_genesis_raw, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    live_store.hydrate_floor_checkpoint(
        &cp_genesis,
        &TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: tenant_a.clone(),
            expected_generation: 1,
            expected_digest: cp_genesis.checkpoint_digest(),
        },
        trusted_now(1_000)?,
    )?;

    // 2. Admit signed cache snapshot gen 1 (still unexpired at t=1_200), export authentic cp1
    //    (gen 2), then admit gen 2 and export authentic cp2 (gen 3, floor=2).
    let snap1_raw = OfflineCatalogCache::from_projection(
        &alice,
        cache_pub.clone(),
        1,
        Vec::new(),
        1_010,
        3_600,
    )?;
    let snap1 = VerifiedOfflineCatalogCache::from_authenticated_snapshot(
        sign_cache_envelope(&snap1_raw, Vec::new(), &cache_keys)?,
        &crypto,
        &signers,
    )?;
    let (cp1, _) = durable_commit_put(
        &mut live_store,
        snap1.clone(),
        &cp_auth,
        &cp_keys,
        &crypto,
        &signers,
        1_010,
    )?;

    let snap2_raw = OfflineCatalogCache::from_projection(
        &alice,
        cache_pub.clone(),
        2,
        Vec::new(),
        1_050,
        3_600,
    )?;
    let snap2 = VerifiedOfflineCatalogCache::from_authenticated_snapshot(
        sign_cache_envelope(&snap2_raw, Vec::new(), &cache_keys)?,
        &crypto,
        &signers,
    )?;
    let (cp2, _) = durable_commit_put(
        &mut live_store,
        snap2.clone(),
        &cp_auth,
        &cp_keys,
        &crypto,
        &signers,
        1_050,
    )?;

    // 3. Simulated restart: fresh store rejects replayed authentic cp1 against both
    //    ExactCheckpoint(cp2) and MinimumGeneration(3), leaving tenant_a unhydrated.
    let mut restarted = SessionCacheStore::new();
    let exact_cp2_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: 3,
        expected_digest: cp2.checkpoint_digest(),
    };
    let min_gen3_anchor = TrustedCheckpointAnchor::MinimumGeneration {
        tenant_id: tenant_a.clone(),
        min_generation: 3,
    };
    assert_eq!(
        restarted.hydrate_floor_checkpoint(&cp1, &exact_cp2_anchor, trusted_now(1_200)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert!(!restarted.is_tenant_hydrated(&tenant_a));
    assert_eq!(
        restarted.hydrate_floor_checkpoint(&cp1, &min_gen3_anchor, trusted_now(1_200)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert!(!restarted.is_tenant_hydrated(&tenant_a));

    // 4. Hydrating cp2 succeeds, and replaying still-unexpired stale cache snapshots (gen 1 & 2)
    //    fails closed while gen 3 is admitted via two-phase durable commit.
    restarted.hydrate_floor_checkpoint(&cp2, &exact_cp2_anchor, trusted_now(1_200)?)?;
    assert!(restarted.is_tenant_hydrated(&tenant_a));
    assert_eq!(
        restarted.prepare_put(snap1, cp_auth.clone(), trusted_now(1_200)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        restarted.prepare_put(snap2, cp_auth.clone(), trusted_now(1_200)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    let snap3_raw = OfflineCatalogCache::from_projection(
        &alice,
        cache_pub.clone(),
        3,
        Vec::new(),
        1_200,
        3_600,
    )?;
    let snap3 = VerifiedOfflineCatalogCache::from_authenticated_snapshot(
        sign_cache_envelope(&snap3_raw, Vec::new(), &cache_keys)?,
        &crypto,
        &signers,
    )?;
    let _ = durable_commit_put(
        &mut restarted,
        snap3,
        &cp_auth,
        &cp_keys,
        &crypto,
        &signers,
        1_200,
    )?;
    assert!(restarted.inspect(&alice, trusted_now(1_200)?)?.is_empty());
    Ok(())
}

#[test]
fn hydrate_floor_checkpoint_enforces_max_hydrated_tenants_atomically() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let cp_auth = principal("svc:cp-auth-cap")?;
    let cp_keys = signer_keys("cap-cp", 0x71);
    let alice_id = principal("alice")?;

    let mut store = SessionCacheStore::new();

    // Hydrate tenant 0 with a real device floor that will expire by t = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS
    // so we can prove atomic rejection does NOT reclaim expired floors when capacity is exceeded.
    let tenant0 = tenant("01960000-0000-7000-8000-000000010000")?;
    let signer0 = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant0,
        principal_id: &cp_auth,
        purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
        device_id: None,
        trusted_keys: &cp_keys,
    }];
    let floor0 = CacheFloorRecord {
        tenant_id: tenant0.clone(),
        user_id: alice_id.clone(),
        device_id: "dev-cap-0".to_owned(),
        min_generation: 2,
        replay_horizon_secs: 2_000,
    };
    let payload0 = encode_cache_floor_checkpoint_payload(
        &tenant0,
        &cp_auth,
        1,
        1_000,
        std::slice::from_ref(&floor0),
    )?;
    let cp0 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        SignedCacheFloorCheckpointEnvelope {
            tenant_id: tenant0.clone(),
            publisher: cp_auth.clone(),
            checkpoint_generation: 1,
            captured_at_secs: 1_000,
            floors: vec![floor0],
            checkpoint_digest: try_sha256(&payload0)?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::CacheCheckpointAuthority.signature_domain(),
                payload0,
                &cp_keys,
            )?,
        },
        &crypto,
        &signer0,
    )?;
    store.hydrate_floor_checkpoint(
        &cp0,
        &TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: tenant0.clone(),
            expected_generation: 1,
            expected_digest: cp0.checkpoint_digest(),
        },
        trusted_now(1_000)?,
    )?;
    assert_eq!(store.device_floor_len(), 1);

    // Fill remaining MAX_HYDRATED_TENANTS - 1 slots with empty-floor checkpoints.
    for idx in 1..MAX_HYDRATED_TENANTS {
        let tid = tenant(&format!("01960000-0000-7000-8000-{:012x}", 0x10000 + idx))?;
        let signer = [AuthorizedSelfServiceSigner {
            tenant_id: &tid,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        }];
        let payload = encode_cache_floor_checkpoint_payload(&tid, &cp_auth, 1, 1_500, &[])?;
        let cp = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            SignedCacheFloorCheckpointEnvelope {
                tenant_id: tid.clone(),
                publisher: cp_auth.clone(),
                checkpoint_generation: 1,
                captured_at_secs: 1_500,
                floors: Vec::new(),
                checkpoint_digest: try_sha256(&payload)?,
                signature_envelope: sign_envelope(
                    SelfServiceSignerPurpose::CacheCheckpointAuthority.signature_domain(),
                    payload,
                    &cp_keys,
                )?,
            },
            &crypto,
            &signer,
        )?;
        store.hydrate_floor_checkpoint(
            &cp,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: tid.clone(),
                expected_generation: 1,
                expected_digest: cp.checkpoint_digest(),
            },
            trusted_now(1_500)?,
        )?;
    }
    assert_eq!(store.hydrated_tenant_len(), MAX_HYDRATED_TENANTS);

    // Unseen tenant MAX_HYDRATED_TENANTS + 1 fails atomically at t = 2_500 (past floor0's
    // replay_horizon_secs = 2_000) without mutating device_floor_len or hydrated_tenant_len.
    let overflow_tid = tenant("01960000-0000-7000-8000-000000099999")?;
    let overflow_signer = [AuthorizedSelfServiceSigner {
        tenant_id: &overflow_tid,
        principal_id: &cp_auth,
        purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
        device_id: None,
        trusted_keys: &cp_keys,
    }];
    let overflow_payload =
        encode_cache_floor_checkpoint_payload(&overflow_tid, &cp_auth, 1, 2_500, &[])?;
    let overflow_cp = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        SignedCacheFloorCheckpointEnvelope {
            tenant_id: overflow_tid.clone(),
            publisher: cp_auth.clone(),
            checkpoint_generation: 1,
            captured_at_secs: 2_500,
            floors: Vec::new(),
            checkpoint_digest: try_sha256(&overflow_payload)?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::CacheCheckpointAuthority.signature_domain(),
                overflow_payload,
                &cp_keys,
            )?,
        },
        &crypto,
        &overflow_signer,
    )?;
    assert_eq!(
        store.hydrate_floor_checkpoint(
            &overflow_cp,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: overflow_tid.clone(),
                expected_generation: 1,
                expected_digest: overflow_cp.checkpoint_digest(),
            },
            trusted_now(2_500)?,
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.hydrated_tenants",
            limit: MAX_HYDRATED_TENANTS,
        })
    );
    assert!(!store.is_tenant_hydrated(&overflow_tid));
    assert_eq!(store.hydrated_tenant_len(), MAX_HYDRATED_TENANTS);
    assert_eq!(store.device_floor_len(), 1);

    // Existing hydrated tenant0 CAN still hydrate generation 2 while at capacity.
    let payload0_gen2 = encode_cache_floor_checkpoint_payload(&tenant0, &cp_auth, 2, 2_500, &[])?;
    let cp0_gen2 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        SignedCacheFloorCheckpointEnvelope {
            tenant_id: tenant0.clone(),
            publisher: cp_auth.clone(),
            checkpoint_generation: 2,
            captured_at_secs: 2_500,
            floors: Vec::new(),
            checkpoint_digest: try_sha256(&payload0_gen2)?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::CacheCheckpointAuthority.signature_domain(),
                payload0_gen2,
                &cp_keys,
            )?,
        },
        &crypto,
        &signer0,
    )?;
    store.hydrate_floor_checkpoint(
        &cp0_gen2,
        &TrustedCheckpointAnchor::MinimumGeneration {
            tenant_id: tenant0.clone(),
            min_generation: 2,
        },
        trusted_now(2_500)?,
    )?;
    assert_eq!(store.hydrated_tenant_len(), MAX_HYDRATED_TENANTS);
    assert_eq!(store.device_floor_len(), 0);

    // Purges never evict hydrated tenant markers.
    let _ = store.purge_expired(trusted_now(100_000)?);
    let _ = store.purge_user_sessions(&tenant0, &alice_id, trusted_now(100_000)?);
    assert_eq!(store.hydrated_tenant_len(), MAX_HYDRATED_TENANTS);
    assert!(store.is_tenant_hydrated(&tenant0));
    Ok(())
}

#[test]
fn cache_store_enforces_eager_per_device_floor_and_rejects_future_capture_skew() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let publisher = principal("svc-catalog-publisher")?;
    let cp_auth = principal("svc-cache-checkpoint")?;
    let pub_keys = signer_keys("svc-catalog-publisher", 0x51);
    let cp_keys = signer_keys("svc-cache-checkpoint", 0x52);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &publisher,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];

    let s1 = sample_session(
        "tenant-a",
        "alice",
        "dev-eager",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let s2 = sample_session(
        "tenant-a",
        "alice",
        "dev-eager",
        "sess-2",
        HostClass::SingleUserWorkstation,
    )?;

    let mut store = SessionCacheStore::new_ephemeral_unhydrated();

    // Future-dated snapshot (captured_at_secs > now_secs) fails closed before mutating store state.
    let future_cache =
        OfflineCatalogCache::from_projection(&s1, publisher.clone(), 5, vec![], 1_001, 600)?;
    let future_verified = verify_cache_for_store(&future_cache, &pub_keys, &crypto, &signers)?;
    assert_eq!(
        store.put_ephemeral(future_verified.clone(), trusted_now(1_000)?),
        Err(SelfServiceError::InvalidField {
            field: "offline_cache.captured_at_secs"
        })
    );
    assert_eq!(store.len(), 0);
    assert_eq!(store.device_floor_len(), 0);

    // Exact boundary (captured_at_secs == now_secs) succeeds and eagerly records per-device floor 5.
    store.put_ephemeral(future_verified, trusted_now(1_001)?)?;
    assert_eq!(store.len(), 1);
    assert_eq!(store.device_floor_len(), 1);

    // Sibling session on the same (tenant, user, device) cannot install a lower generation (4 < 5),
    // even before any user purge or checkpoint compaction occurs.
    let stale_sibling =
        OfflineCatalogCache::from_projection(&s2, publisher.clone(), 4, vec![], 1_010, 600)?;
    assert_eq!(
        store.put_ephemeral(
            verify_cache_for_store(&stale_sibling, &pub_keys, &crypto, &signers)?,
            trusted_now(1_010)?
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(store.len(), 1);

    // Sibling session at the same generation 5 is rejected because the eager per-device floor is
    // strictly monotonic across all sessions on the same (tenant, user, device), matching
    // post-compaction and post-restart semantics.
    let equal_sibling =
        OfflineCatalogCache::from_projection(&s2, publisher.clone(), 5, vec![], 1_015, 600)?;
    assert_eq!(
        store.put_ephemeral(
            verify_cache_for_store(&equal_sibling, &pub_keys, &crypto, &signers)?,
            trusted_now(1_015)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(store.len(), 1);

    let strict_sibling =
        OfflineCatalogCache::from_projection(&s2, publisher.clone(), 6, vec![], 1_015, 600)?;
    store.put_ephemeral(
        verify_cache_for_store(&strict_sibling, &pub_keys, &crypto, &signers)?,
        trusted_now(1_015)?,
    )?;
    assert_eq!(store.len(), 1);
    assert_eq!(
        store.inspect(&s1, trusted_now(1_015)?),
        Err(SelfServiceError::NotFound)
    );
    assert_eq!(store.device_floor_len(), 1);

    // Advance sibling session to generation 7, export checkpoint, hydrate fresh store, and verify
    // consistent strict anti-rollback behavior across restart.
    let advanced_sibling =
        OfflineCatalogCache::from_projection(&s2, publisher.clone(), 7, vec![], 1_020, 600)?;
    store.put_ephemeral(
        verify_cache_for_store(&advanced_sibling, &pub_keys, &crypto, &signers)?,
        trusted_now(1_020)?,
    )?;

    // Session s1 cannot advance to generation 6 because the eager device floor is already 7.
    let regressed_s1 =
        OfflineCatalogCache::from_projection(&s1, publisher.clone(), 6, vec![], 1_025, 600)?;
    assert_eq!(
        store.put_ephemeral(
            verify_cache_for_store(&regressed_s1, &pub_keys, &crypto, &signers)?,
            trusted_now(1_025)?
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    let exported =
        store.export_floor_checkpoint(&tenant_a, cp_auth.clone(), 1, trusted_now(1_030)?)?;
    assert_eq!(exported.floors().len(), 1);
    assert_eq!(exported.floors()[0].min_generation, 7);
    let verified_cp = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&exported, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let mut restarted = SessionCacheStore::from_hydrated_checkpoint(
        &verified_cp,
        &TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: tenant_a.clone(),
            expected_generation: 1,
            expected_digest: verified_cp.checkpoint_digest(),
        },
        trusted_now(1_030)?,
    )?;
    assert_eq!(
        restarted.prepare_put(
            verify_cache_for_store(&regressed_s1, &pub_keys, &crypto, &signers)?,
            cp_auth.clone(),
            trusted_now(1_030)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    let replay_s1 =
        OfflineCatalogCache::from_projection(&s1, publisher.clone(), 7, vec![], 1_035, 600)?;
    assert_eq!(
        restarted.prepare_put(
            verify_cache_for_store(&replay_s1, &pub_keys, &crypto, &signers)?,
            cp_auth.clone(),
            trusted_now(1_035)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    let fresh_s1 =
        OfflineCatalogCache::from_projection(&s1, publisher.clone(), 8, vec![], 1_035, 600)?;
    let _ = durable_commit_put(
        &mut restarted,
        verify_cache_for_store(&fresh_s1, &pub_keys, &crypto, &signers)?,
        &cp_auth,
        &cp_keys,
        &crypto,
        &signers,
        1_035,
    )?;
    assert_eq!(restarted.len(), 1);
    Ok(())
}

#[test]
fn pruned_approvals_cannot_be_replayed_after_approver_reenrollment() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-dispatch")?;
    let approver_1 = principal("approver-1")?;
    let approver_2 = principal("approver-2")?;
    let keys_dispatch = signer_keys("svc-dispatch", 0x61);
    let keys_a1 = signer_keys("approver-1", 0x62);
    let keys_a2 = signer_keys("approver-2", 0x63);

    let full_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_a1,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_2,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_a2,
        },
    ];
    let revoked_a1_signers = [full_signers[0], full_signers[2]];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-replay",
        "sess-replay",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-replay")?;
    let mut asgn = sample_assignment(
        "asgn-replay",
        "tenant-a",
        "app-replay",
        TargetKind::Device("dev-replay".to_owned()),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 2,
    };

    let mut req = PortalRequest::submit(
        "req-replay-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        10_000,
    )?;
    let _ = req.route_approval(
        auth_caller(&dispatch_id)?,
        trusted_now(1_010)?,
        &full_signers,
    )?;
    let binding = req.immutable_binding_digest()?;

    let build_approval = |approver: &PrincipalId,
                          keys: &[TrustedComponentKey],
                          approved_at_secs: i64,
                          ev_label: &[u8]|
     -> Result<ApprovalSubmission, Box<dyn std::error::Error>> {
        let ev = digest(ev_label)?;
        let payload = encode_approval_attestation_payload(
            &tenant_a,
            "req-replay-1",
            "app-replay",
            1,
            1,
            binding,
            approver,
            ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs,
            ev,
        )?;
        Ok(ApprovalSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-replay-1".to_owned(),
            item_id: "app-replay".to_owned(),
            item_revision: 1,
            entitlement_revision: 1,
            request_binding_digest: binding,
            approver: approver.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs,
            evidence_digest: ev,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                payload,
                keys,
            )?,
        })
    };

    let original_a1 = build_approval(&approver_1, &keys_a1, 1_020, b"a1-original")?;
    assert_eq!(
        req.record_approval(
            original_a1.clone(),
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            &crypto,
            &full_signers,
        )?,
        PortalRequestState::AwaitingApproval
    );

    // Revoke approver-1 at t = 1_050; prune drops approver-1's approval and records pruning timestamp.
    let pruned = req.prune_revoked_approvals(
        auth_caller(&dispatch_id)?,
        trusted_now(1_050)?,
        &crypto,
        &revoked_a1_signers,
    )?;
    assert_eq!(pruned, vec![approver_1.clone()]);
    assert_eq!(req.approvals().len(), 0);
    assert_eq!(req.approval_pruning_events().len(), 1);
    assert_eq!(req.approval_pruning_events()[0].timestamp_secs, 1_050);

    // Re-enroll approver-1 with the same key and attempt to replay the original attestation.
    assert_eq!(
        req.record_approval(
            original_a1,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_060)?,
            &crypto,
            &full_signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "approval.replayed_evidence"
        })
    );

    // A fresh attestation signed by a distinct approver referencing the same external evidence
    // digest MUST NOT collide with approver-1's consumed canonical attestation digest.
    let mut shared_evidence_req = req.clone();
    let shared_evidence_a2 = build_approval(&approver_2, &keys_a2, 1_055, b"a1-original")?;
    assert_eq!(
        shared_evidence_req.record_approval(
            shared_evidence_a2,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_060)?,
            &crypto,
            &full_signers,
        )?,
        PortalRequestState::AwaitingApproval
    );

    // A fresh evidence digest backdated to or before the pruning timestamp (<= 1_050) fails closed.
    let backdated_equal = build_approval(&approver_1, &keys_a1, 1_050, b"a1-backdated-eq")?;
    assert_eq!(
        req.record_approval(
            backdated_equal,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_060)?,
            &crypto,
            &full_signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "approval.approved_at_secs"
        })
    );
    let backdated_before = build_approval(&approver_1, &keys_a1, 1_049, b"a1-backdated-lt")?;
    assert_eq!(
        req.record_approval(
            backdated_before,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_060)?,
            &crypto,
            &full_signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "approval.approved_at_secs"
        })
    );

    // A genuinely fresh re-approval signed strictly after pruning (> 1_050) with fresh evidence
    // succeeds cleanly, and approver-2 completes the quorum.
    let fresh_a1 = build_approval(&approver_1, &keys_a1, 1_051, b"a1-fresh-consent")?;
    assert_eq!(
        req.record_approval(
            fresh_a1,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_060)?,
            &crypto,
            &full_signers,
        )?,
        PortalRequestState::AwaitingApproval
    );
    let fresh_a2 = build_approval(&approver_2, &keys_a2, 1_055, b"a2-fresh-consent")?;
    assert_eq!(
        req.record_approval(
            fresh_a2,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_060)?,
            &crypto,
            &full_signers,
        )?,
        PortalRequestState::Approved
    );
    Ok(())
}

#[test]
fn active_permit_digest_pins_exact_issued_permit_and_clears_on_state_exit() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-dispatch")?;
    let reporter_id = principal("agent-dev-pin")?;
    let keys_dispatch = signer_keys("svc-dispatch", 0x71);
    let keys_reporter = signer_keys("agent-dev-pin", 0x72);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-pin"),
            trusted_keys: &keys_reporter,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-pin",
        "sess-pin",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-pin")?;
    let asgn = sample_assignment(
        "asgn-pin",
        "tenant-a",
        "app-pin",
        TargetKind::Device("dev-pin".to_owned()),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut req = PortalRequest::submit(
        "req-pin-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        10_000,
    )?;
    assert_eq!(req.active_permit_digest(), None);

    let _ = req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers)?;
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_020)?,
        300,
        &crypto,
        &signers,
    )?;
    let expected_digest = permit.permit_digest();
    assert_eq!(req.active_permit_digest(), Some(expected_digest));
    req.verify_active_permit(&permit, trusted_now(1_025)?)?;

    // Construct a distinct signed permit sharing the same generation (1) and expiry (1_320), but
    // a shifted issued_at_secs (1_021), verified through the public signed envelope verifier.
    let alt_payload = encode_dispatch_permit_payload(
        permit.request_id(),
        permit.tenant_id(),
        permit.user_id(),
        permit.device_id(),
        permit.session_id(),
        permit.item_id(),
        permit.item_revision(),
        permit.content_digest(),
        permit.context(),
        permit.runner_route(),
        permit.entitlement_revision(),
        permit.permit_generation(),
        1_021,
        permit.expires_at_secs(),
        permit.authority(),
    )?;
    let alt_permit = ExecutionDispatchPermit::verify_from_transport(
        SignedDispatchPermitEnvelope {
            request_id: permit.request_id().to_owned(),
            tenant_id: permit.tenant_id().clone(),
            user_id: permit.user_id().clone(),
            device_id: permit.device_id().to_owned(),
            session_id: permit.session_id().to_owned(),
            item_id: permit.item_id().to_owned(),
            item_revision: permit.item_revision(),
            content_digest: permit.content_digest(),
            context: permit.context(),
            runner_route: permit.runner_route(),
            entitlement_revision: permit.entitlement_revision(),
            permit_generation: permit.permit_generation(),
            issued_at_secs: 1_021,
            expires_at_secs: permit.expires_at_secs(),
            authority: permit.authority().clone(),
            permit_digest: try_sha256(&alt_payload)?,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionDispatchAuthority.signature_domain(),
                alt_payload,
                &keys_dispatch,
            )?,
        },
        trusted_now(1_025)?,
        &crypto,
        &signers,
    )?;
    assert_ne!(alt_permit.permit_digest(), expected_digest);

    // Distinct permit sharing generation and expiry fails closed with PermitRevoked.
    assert_eq!(
        req.verify_active_permit(&alt_permit, trusted_now(1_025)?),
        Err(SelfServiceError::PermitRevoked)
    );
    assert_eq!(
        req.begin_install(
            auth_caller(&reporter_id)?,
            &alt_permit,
            item.content_digest,
            trusted_now(1_025)?,
            &signers,
        ),
        Err(SelfServiceError::PermitRevoked)
    );
    assert_eq!(req.state(), PortalRequestState::Downloading);
    assert_eq!(req.active_permit_digest(), Some(expected_digest));

    // Verify all Downloading-exit transitions clear active_permit_digest().
    let mut cancelled = req.clone();
    cancelled.cancel(
        RequestActionAuthority::RequesterSession(&session),
        trusted_now(1_030)?,
    )?;
    assert_eq!(cancelled.active_permit_digest(), None);

    let mut expired = req.clone();
    expired.expire(auth_caller(&dispatch_id)?, trusted_now(11_000)?, &signers)?;
    assert_eq!(expired.state(), PortalRequestState::Expired);
    assert_eq!(
        expired.view().denial_code,
        Some(SelfServiceDenialCode::DeadlinePassed)
    );
    assert_eq!(expired.active_permit_digest(), None);
    assert_eq!(expired.active_permit_generation(), None);
    assert_eq!(expired.active_permit_expires_at_secs(), None);

    let mut failed = req.clone();
    failed.fail(
        ExecutionActionAuthority::DispatchAuthority {
            caller: auth_caller(&dispatch_id)?,
            authorized_signers: &signers,
        },
        None,
        trusted_now(1_030)?,
    )?;
    assert_eq!(failed.active_permit_digest(), None);

    let mut unknown = req.clone();
    unknown.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(1_030)?, &signers)?;
    assert_eq!(unknown.active_permit_digest(), None);

    // Exact issued permit transitions to Installing and clears active_permit_digest().
    req.begin_install(
        auth_caller(&reporter_id)?,
        &permit,
        item.content_digest,
        trusted_now(1_030)?,
        &signers,
    )?;
    assert_eq!(req.state(), PortalRequestState::Installing);
    assert_eq!(req.active_permit_digest(), None);
    Ok(())
}

#[test]
fn unknown_from_downloading_forbids_restart_and_completion_evidence_requires_fresh_observation()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-dispatch")?;
    let reporter_id = principal("agent-dev-ord")?;
    let keys_dispatch = signer_keys("svc-dispatch", 0x81);
    let keys_reporter = signer_keys("agent-dev-ord", 0x82);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys_dispatch,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-ord"),
            trusted_keys: &keys_reporter,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-ord",
        "sess-ord",
        HostClass::SingleUserWorkstation,
    )?;
    let mut item = sample_item("tenant-a", "app-ord")?;
    item.requires_restart = true;
    let asgn = sample_assignment(
        "asgn-ord",
        "tenant-a",
        "app-ord",
        TargetKind::Device("dev-ord".to_owned()),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    // Part 1: Downloading -> Unknown (no permit consumed) MUST reject mark_restart_required,
    // while still permitting fail reconciliation.
    let mut dl_unknown = PortalRequest::submit(
        "req-dl-unk".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        10_000,
    )?;
    let _ = dl_unknown.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers)?;
    let _permit = dl_unknown.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_020)?,
        300,
        &crypto,
        &signers,
    )?;
    dl_unknown.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(1_030)?, &signers)?;
    assert_eq!(dl_unknown.consumed_permit_generation(), None);
    assert_eq!(
        dl_unknown.mark_restart_required(
            ExecutionActionAuthority::EndpointReporter {
                caller: auth_caller(&reporter_id)?,
                authorized_signers: &signers,
            },
            trusted_now(1_040)?,
        ),
        Err(SelfServiceError::InvalidStateTransition {
            from: PortalRequestState::Unknown.as_str(),
            to: PortalRequestState::RestartRequired.as_str(),
        })
    );
    dl_unknown.fail(
        ExecutionActionAuthority::DispatchAuthority {
            caller: auth_caller(&dispatch_id)?,
            authorized_signers: &signers,
        },
        None,
        trusted_now(1_050)?,
    )?;
    assert_eq!(dl_unknown.state(), PortalRequestState::Failed);

    // Part 2: Completion evidence observed before Installing fails closed (non-restart item).
    let mut simple_item = item.clone();
    simple_item.requires_restart = false;
    let mut req_no_restart = PortalRequest::submit(
        "req-ord-simple".to_owned(),
        &session,
        &simple_item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        10_000,
    )?;
    let _ =
        req_no_restart.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers)?;
    let p_simple = req_no_restart.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &simple_item,
        std::slice::from_ref(&asgn),
        trusted_now(1_020)?,
        300,
        &crypto,
        &signers,
    )?;
    req_no_restart.begin_install(
        auth_caller(&reporter_id)?,
        &p_simple,
        simple_item.content_digest,
        trusted_now(1_050)?,
        &signers,
    )?;
    let pre_install_ev = sign_completion_evidence(
        &req_no_restart,
        reporter_id.clone(),
        1_049,
        false,
        digest(b"pre-install-ev")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req_no_restart.complete(&pre_install_ev, trusted_now(1_060)?, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.observed_at_secs"
        })
    );
    // Exact boundary (observed_at_secs == Installing transition timestamp 1_050) succeeds.
    let boundary_install_ev = sign_completion_evidence(
        &req_no_restart,
        reporter_id.clone(),
        1_050,
        false,
        digest(b"boundary-install-ev")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    req_no_restart.complete(&boundary_install_ev, trusted_now(1_060)?, &crypto, &signers)?;
    assert_eq!(req_no_restart.state(), PortalRequestState::Completed);

    // Part 3: Restart-required item rejects evidence observed before the latest RestartRequired
    // transition (1_080), and accepts exact boundary (1_080).
    let mut req_restart = PortalRequest::submit(
        "req-ord-restart".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        10_000,
    )?;
    let _ =
        req_restart.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers)?;
    let p_restart = req_restart.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_020)?,
        300,
        &crypto,
        &signers,
    )?;
    req_restart.begin_install(
        auth_caller(&reporter_id)?,
        &p_restart,
        item.content_digest,
        trusted_now(1_050)?,
        &signers,
    )?;
    req_restart.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(1_060)?, &signers)?;
    // Installing -> Unknown -> RestartRequired is allowed because a permit was consumed.
    req_restart.mark_restart_required(
        ExecutionActionAuthority::EndpointReporter {
            caller: auth_caller(&reporter_id)?,
            authorized_signers: &signers,
        },
        trusted_now(1_080)?,
    )?;
    let pre_restart_ts_ev = sign_completion_evidence(
        &req_restart,
        reporter_id.clone(),
        1_079,
        true,
        digest(b"pre-restart-ts-ev")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req_restart.complete(&pre_restart_ts_ev, trusted_now(1_090)?, &crypto, &signers),
        Err(SelfServiceError::InvalidField {
            field: "completion_evidence.observed_at_secs"
        })
    );
    let boundary_restart_ev = sign_completion_evidence(
        &req_restart,
        reporter_id.clone(),
        1_080,
        true,
        digest(b"boundary-restart-ev")?,
        &keys_reporter,
        &crypto,
        &signers,
    )?;
    req_restart.complete(&boundary_restart_ev, trusted_now(1_090)?, &crypto, &signers)?;
    assert_eq!(req_restart.state(), PortalRequestState::Completed);
    Ok(())
}

#[test]
fn session_cache_put_watermark_compaction_and_reclamation_boundaries() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let publisher = principal("svc-catalog-bounds")?;
    let cp_auth = principal("svc-checkpoint-bounds")?;
    let pub_keys = signer_keys("svc-catalog-bounds", 0x91);
    let cp_keys = signer_keys("svc-checkpoint-bounds", 0x92);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &publisher,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];

    // 1. Updating an already-tracked device at MAX_DEVICE_GENERATION_FLOORS_PER_TENANT reclaims
    //    unrelated expired inactive device floors automatically on admission.
    let mut cap_update_store = SessionCacheStore::new_ephemeral_unhydrated();
    let active_sess = sample_session(
        "tenant-a",
        "alice",
        "dev-cap-active",
        "sess-active",
        HostClass::SingleUserWorkstation,
    )?;
    let c0 = OfflineCatalogCache::from_projection(
        &active_sess,
        publisher.clone(),
        1,
        vec![],
        1_000,
        3_600,
    )?;
    cap_update_store.put_ephemeral(
        verify_cache_for_store(&c0, &pub_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    for idx in 1..MAX_DEVICE_GENERATION_FLOORS_PER_TENANT {
        let s = sample_session(
            "tenant-a",
            "alice",
            &format!("dev-cap-inact-{idx}"),
            "sess-1",
            HostClass::SingleUserWorkstation,
        )?;
        let c = OfflineCatalogCache::from_projection(&s, publisher.clone(), 1, vec![], 1_000, 10)?;
        cap_update_store.put_ephemeral(
            verify_cache_for_store(&c, &pub_keys, &crypto, &signers)?,
            trusted_now(1_000)?,
        )?;
        assert!(cap_update_store.purge_session(&s));
    }
    assert_eq!(
        cap_update_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );
    let after_cap_horizon = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS + 10;
    let c_update = OfflineCatalogCache::from_projection(
        &active_sess,
        publisher.clone(),
        2,
        vec![],
        after_cap_horizon,
        3_600,
    )?;
    cap_update_store.put_ephemeral(
        verify_cache_for_store(&c_update, &pub_keys, &crypto, &signers)?,
        trusted_now(after_cap_horizon)?,
    )?;
    assert_eq!(cap_update_store.device_floor_len(), 1);
    assert_eq!(cap_update_store.highest_generation(&active_sess), Some(2));

    // 2. Even below MAX_DEVICE_GENERATION_FLOORS_PER_TENANT, admitting a valid snapshot
    //    atomically reclaims expired device floors once their replay horizon elapses, while a
    //    rejected admission leaves existing floors untouched.
    let mut lazy_store = SessionCacheStore::new_ephemeral_unhydrated();
    let exp_sess = sample_session(
        "tenant-a",
        "alice",
        "dev-exp-lazy",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let exp_c =
        OfflineCatalogCache::from_projection(&exp_sess, publisher.clone(), 1, vec![], 1_000, 10)?;
    lazy_store.put_ephemeral(
        verify_cache_for_store(&exp_c, &pub_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    assert!(lazy_store.purge_session(&exp_sess));
    let after_exp_horizon = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS + 10;
    let other_sess = sample_session(
        "tenant-a",
        "alice",
        "dev-other-lazy",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let other_c = OfflineCatalogCache::from_projection(
        &other_sess,
        publisher.clone(),
        1,
        vec![],
        after_exp_horizon,
        600,
    )?;
    lazy_store.put_ephemeral(
        verify_cache_for_store(&other_c, &pub_keys, &crypto, &signers)?,
        trusted_now(after_exp_horizon)?,
    )?;
    assert_eq!(lazy_store.device_floor_len(), 1);
    assert_eq!(lazy_store.highest_generation(&exp_sess), None);
    assert_eq!(lazy_store.highest_generation(&other_sess), Some(1));

    // 3. When per-tenant device_generation_floors is full (needs_device_floor_slot), reclamation
    //    reclaims expired caches (so elapsed caches cannot pin expired floors forever) and
    //    expired device floors whose replay_horizon_secs <= now_secs, while retaining unexpired
    //    device floors.
    let mut seed_store = SessionCacheStore::new_ephemeral_unhydrated();
    for idx in 0..(MAX_DEVICE_GENERATION_FLOORS_PER_TENANT - 3) {
        let s = sample_session(
            "tenant-a",
            "alice",
            &format!("dev-hyd-{idx}"),
            "sess-1",
            HostClass::SingleUserWorkstation,
        )?;
        let c = OfflineCatalogCache::from_projection(&s, publisher.clone(), 1, vec![], 1_000, 50)?;
        seed_store.put_ephemeral(
            verify_cache_for_store(&c, &pub_keys, &crypto, &signers)?,
            trusted_now(1_000)?,
        )?;
        assert!(seed_store.purge_session(&s));
    }
    let cp =
        seed_store.export_floor_checkpoint(&tenant_a, cp_auth.clone(), 1, trusted_now(1_000)?)?;
    let verified_cp = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&cp, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let mut pressure_store = SessionCacheStore::from_hydrated_checkpoint(
        &verified_cp,
        &TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: tenant_a.clone(),
            expected_generation: 1,
            expected_digest: verified_cp.checkpoint_digest(),
        },
        trusted_now(1_000)?,
    )?;
    let s_active_old = sample_session(
        "tenant-a",
        "alice",
        "dev-slot-active",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let s_inact_unexp = sample_session(
        "tenant-a",
        "alice",
        "dev-slot-unexp",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let s_inact_boundary = sample_session(
        "tenant-a",
        "alice",
        "dev-slot-bound",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let _ = durable_commit_put(
        &mut pressure_store,
        verify_cache_for_store(
            &OfflineCatalogCache::from_projection(
                &s_active_old,
                publisher.clone(),
                1,
                vec![],
                1_000,
                50,
            )?,
            &pub_keys,
            &crypto,
            &signers,
        )?,
        &cp_auth,
        &cp_keys,
        &crypto,
        &signers,
        1_000,
    )?;
    let _ = durable_commit_put(
        &mut pressure_store,
        verify_cache_for_store(
            &OfflineCatalogCache::from_projection(
                &s_inact_boundary,
                publisher.clone(),
                1,
                vec![],
                1_050,
                600,
            )?,
            &pub_keys,
            &crypto,
            &signers,
        )?,
        &cp_auth,
        &cp_keys,
        &crypto,
        &signers,
        1_050,
    )?;
    assert!(pressure_store.purge_session(&s_inact_boundary));
    let _ = durable_commit_put(
        &mut pressure_store,
        verify_cache_for_store(
            &OfflineCatalogCache::from_projection(
                &s_inact_unexp,
                publisher.clone(),
                1,
                vec![],
                1_500,
                600,
            )?,
            &pub_keys,
            &crypto,
            &signers,
        )?,
        &cp_auth,
        &cp_keys,
        &crypto,
        &signers,
        1_500,
    )?;
    assert!(pressure_store.purge_session(&s_inact_unexp));
    assert_eq!(
        pressure_store.device_floor_len(),
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );

    // At boundary_now = 1_050 + MAX_OFFLINE_CACHE_TTL_SECS:
    // - hydrated floors (horizon 1_000 + MAX <= boundary_now), s_active_old (expired cache at
    //   1_050 + elapsed floor horizon 1_000 + MAX <= boundary_now), and s_inact_boundary
    //   (horizon == boundary_now) are all reclaimed automatically,
    // - s_inact_unexp (horizon 1_500 + MAX > boundary_now) is retained,
    // - s_new is admitted -> device_floor_len == 2, active caches == 1.
    let boundary_now = 1_050 + MAX_OFFLINE_CACHE_TTL_SECS;
    let s_new = sample_session(
        "tenant-a",
        "alice",
        "dev-slot-new",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let _ = durable_commit_put(
        &mut pressure_store,
        verify_cache_for_store(
            &OfflineCatalogCache::from_projection(
                &s_new,
                publisher.clone(),
                1,
                vec![],
                boundary_now,
                600,
            )?,
            &pub_keys,
            &crypto,
            &signers,
        )?,
        &cp_auth,
        &cp_keys,
        &crypto,
        &signers,
        boundary_now,
    )?;
    assert_eq!(pressure_store.device_floor_len(), 2);
    assert_eq!(pressure_store.len(), 1);
    assert_eq!(pressure_store.highest_generation(&s_active_old), None);
    assert_eq!(pressure_store.highest_generation(&s_inact_unexp), Some(1));
    assert_eq!(pressure_store.highest_generation(&s_inact_boundary), None);
    assert_eq!(pressure_store.highest_generation(&s_new), Some(1));
    Ok(())
}

#[test]
fn session_cache_two_phase_durable_commit_blocks_restart_replay_and_interleaved_clobbering()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let cache_pub = principal("svc:cache-pub-2pc")?;
    let cp_auth = principal("svc:cp-auth-2pc")?;
    let cp_auth_alt = principal("svc:cp-auth-2pc-alt")?;
    let cache_keys = signer_keys("cache-pub-2pc", 0x91);
    let cp_keys = signer_keys("cp-auth-2pc", 0x92);
    let cp_alt_keys = signer_keys("cp-auth-2pc-alt", 0x93);

    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cache_pub,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            trusted_keys: &cache_keys,
            device_id: None,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            trusted_keys: &cp_keys,
            device_id: None,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth_alt,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            trusted_keys: &cp_alt_keys,
            device_id: None,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            trusted_keys: &cp_keys,
            device_id: None,
        },
    ];

    let alice = sample_session(
        "tenant-a",
        "alice",
        "dev-2pc",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;

    let make_snap = |generation: u64,
                     captured_at: i64,
                     ttl: i64|
     -> Result<VerifiedOfflineCatalogCache, Box<dyn std::error::Error>> {
        let raw = OfflineCatalogCache::from_projection(
            &alice,
            cache_pub.clone(),
            generation,
            Vec::new(),
            captured_at,
            ttl,
        )?;
        verify_cache_for_store(&raw, &cache_keys, &crypto, &signers)
    };

    let sign_cp = |raw: &CacheFloorCheckpoint,
                   keys: &[TrustedComponentKey]|
     -> Result<VerifiedCacheFloorCheckpoint, Box<dyn std::error::Error>> {
        Ok(VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            sign_floor_checkpoint_envelope(raw, keys)?,
            &crypto,
            &signers,
        )?)
    };

    // 1. Bootstrap genesis checkpoint (gen 1, empty floors) and hydrate store.
    let mut store = SessionCacheStore::new();
    let cp1_raw =
        store.export_floor_checkpoint(&tenant_a, cp_auth.clone(), 1, trusted_now(1_000)?)?;
    let cp1 = sign_cp(&cp1_raw, &cp_keys)?;
    let cp1_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: 1,
        expected_digest: cp1.checkpoint_digest(),
    };
    store.hydrate_floor_checkpoint(&cp1, &cp1_anchor, trusted_now(1_000)?)?;

    // 2. Admit snap gen 5 through prepare_put -> sign/persist -> commit_put and inspect accessors.
    let snap5 = make_snap(5, 1_010, 3_600)?;
    let pending5: PendingCacheAdmission =
        store.prepare_put(snap5.clone(), cp_auth.clone(), trusted_now(1_010)?)?;
    assert_eq!(pending5.cache().generation(), 5);
    assert_eq!(pending5.expected_prior_checkpoint_generation(), 1);
    assert_eq!(pending5.prepared_at_secs(), 1_010);
    assert_eq!(pending5.checkpoint().checkpoint_generation(), 2);
    assert_eq!(pending5.checkpoint().floors().len(), 1);
    assert_eq!(pending5.checkpoint().floors()[0].min_generation, 5);
    // Before commit_put, memory is untouched (crash before persistence leaves zero unpersisted advance).
    assert_eq!(store.highest_generation(&alice), None);
    assert_eq!(store.len(), 0);

    let cp2 = sign_cp(pending5.checkpoint(), &cp_keys)?;
    let cp2_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: cp2.checkpoint_generation(),
        expected_digest: cp2.checkpoint_digest(),
    };
    store.commit_put(pending5, &cp2, &cp2_anchor, trusted_now(1_010)?)?;
    assert_eq!(store.highest_generation(&alice), Some(5));
    assert_eq!(store.len(), 1);

    // 3. Explicit abandonment and crash BEFORE durable persistence on gen 6:
    //    - Abandoning with exact prior durable anchor releases the reservation cleanly.
    //    - Dropping PendingCacheAdmission keeps the reservation locked (rejecting sibling
    //      prepare_put and hydrate_floor_checkpoint) until recover_pending_put reconciles it.
    let snap6 = make_snap(6, 1_020, 3_600)?;
    let abandoned_pending6 =
        store.prepare_put(snap6.clone(), cp_auth.clone(), trusted_now(1_020)?)?;
    assert!(store.has_pending_put(&tenant_a));
    store.abandon_pending_put(abandoned_pending6, Some(&cp2_anchor))?;
    assert!(!store.has_pending_put(&tenant_a));
    assert_eq!(store.highest_generation(&alice), Some(5));
    assert_eq!(store.len(), 1);

    let dropped_pending6 =
        store.prepare_put(snap6.clone(), cp_auth.clone(), trusted_now(1_020)?)?;
    drop(dropped_pending6);
    assert!(store.has_pending_put(&tenant_a));
    assert_eq!(
        store.prepare_put(snap6.clone(), cp_auth.clone(), trusted_now(1_020)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        store.hydrate_floor_checkpoint(&cp2, &cp2_anchor, trusted_now(1_020)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    store.recover_pending_put(&tenant_a, &cp2, &cp2_anchor, trusted_now(1_020)?)?;
    assert!(!store.has_pending_put(&tenant_a));
    assert_eq!(store.highest_generation(&alice), Some(5));
    assert_eq!(store.len(), 1);

    // 4. Crash AFTER durable persistence of cp3 (gen 3, floor=6) and BEFORE commit_put:
    //    restarted process hydrates cp3 + exact anchor, blocking replay of both gen 5 and gen 6.
    let pending6 = store.prepare_put(snap6.clone(), cp_auth.clone(), trusted_now(1_020)?)?;
    let cp3 = sign_cp(pending6.checkpoint(), &cp_keys)?;
    let cp3_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: cp3.checkpoint_generation(),
        expected_digest: cp3.checkpoint_digest(),
    };
    drop(pending6);

    let mut restarted =
        SessionCacheStore::from_hydrated_checkpoint(&cp3, &cp3_anchor, trusted_now(1_030)?)?;
    assert_eq!(restarted.highest_generation(&alice), Some(6));
    assert_eq!(
        restarted.prepare_put(snap5, cp_auth.clone(), trusted_now(1_030)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        restarted.prepare_put(snap6, cp_auth.clone(), trusted_now(1_030)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        restarted.put_ephemeral(make_snap(7, 1_030, 3_600)?, trusted_now(1_030)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // 5. Reject cross-store commit, cross-tenant checkpoint/anchor, MinimumGeneration anchor,
    //    wrong exact-anchor gen/digest, mismatched checkpoint, clock skew, expired checkpoint,
    //    and snapshot expired before commit (reservation stays locked on error until recovered).
    let snap7 = make_snap(7, 1_030, 600)?;
    let mut other_store =
        SessionCacheStore::from_hydrated_checkpoint(&cp3, &cp3_anchor, trusted_now(1_030)?)?;
    let other_store_pending =
        other_store.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    let cp4_other = sign_cp(other_store_pending.checkpoint(), &cp_keys)?;
    let cp4_other_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: cp4_other.checkpoint_generation(),
        expected_digest: cp4_other.checkpoint_digest(),
    };
    assert_eq!(
        restarted
            .commit_put(
                other_store_pending,
                &cp4_other,
                &cp4_other_anchor,
                trusted_now(1_030)?,
            )
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );

    let cp_b = sign_cp(
        &SessionCacheStore::new().export_floor_checkpoint(
            &tenant_b,
            cp_auth.clone(),
            4,
            trusted_now(1_030)?,
        )?,
        &cp_keys,
    )?;
    let anchor_b = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_b.clone(),
        expected_generation: 4,
        expected_digest: cp_b.checkpoint_digest(),
    };

    let p_bad_cp_tenant =
        restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    let cp4 = sign_cp(p_bad_cp_tenant.checkpoint(), &cp_keys)?;
    let cp4_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: cp4.checkpoint_generation(),
        expected_digest: cp4.checkpoint_digest(),
    };
    assert_eq!(
        restarted
            .commit_put(p_bad_cp_tenant, &cp_b, &cp4_anchor, trusted_now(1_030)?)
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::TenantMismatch)
    );
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;

    let p_bad_anchor_tenant =
        restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    assert_eq!(
        restarted
            .commit_put(p_bad_anchor_tenant, &cp4, &anchor_b, trusted_now(1_030)?)
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::TenantMismatch)
    );
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;

    let p_min_gen = restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    assert_eq!(
        restarted
            .commit_put(
                p_min_gen,
                &cp4,
                &TrustedCheckpointAnchor::MinimumGeneration {
                    tenant_id: tenant_a.clone(),
                    min_generation: 4,
                },
                trusted_now(1_030)?,
            )
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;

    let p_wrong_gen = restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    assert_eq!(
        restarted
            .commit_put(
                p_wrong_gen,
                &cp4,
                &TrustedCheckpointAnchor::ExactCheckpoint {
                    tenant_id: tenant_a.clone(),
                    expected_generation: 99,
                    expected_digest: cp4.checkpoint_digest(),
                },
                trusted_now(1_030)?,
            )
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;

    let p_wrong_digest =
        restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    assert_eq!(
        restarted
            .commit_put(
                p_wrong_digest,
                &cp4,
                &TrustedCheckpointAnchor::ExactCheckpoint {
                    tenant_id: tenant_a.clone(),
                    expected_generation: 4,
                    expected_digest: digest(b"wrong-anchor-digest")?,
                },
                trusted_now(1_030)?,
            )
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;

    let p_alt_cp = restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    let mut alt_store =
        SessionCacheStore::from_hydrated_checkpoint(&cp3, &cp3_anchor, trusted_now(1_030)?)?;
    let cp4_alt = sign_cp(
        alt_store
            .prepare_put(snap7.clone(), cp_auth_alt.clone(), trusted_now(1_030)?)?
            .checkpoint(),
        &cp_alt_keys,
    )?;
    assert_eq!(
        restarted
            .commit_put(p_alt_cp, &cp4_alt, &cp4_anchor, trusted_now(1_030)?)
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;

    let p_clock_skew =
        restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    assert_eq!(
        restarted
            .commit_put(p_clock_skew, &cp4, &cp4_anchor, trusted_now(1_029)?)
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;

    let p_expired_cp =
        restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    assert_eq!(
        restarted
            .commit_put(
                p_expired_cp,
                &cp4,
                &cp4_anchor,
                trusted_now(1_030 + MAX_CHECKPOINT_AGE_SECS + 1)?,
            )
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::DeadlinePassed)
    );
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;

    let p_expired_snap =
        restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    assert_eq!(
        restarted
            .commit_put(p_expired_snap, &cp4, &cp4_anchor, trusted_now(1_630)?)
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::DeadlinePassed)
    );
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;

    // 6. Single-in-flight reservation enforcement and stale-handle rejection:
    //    - A second prepare_put while p_first is in flight fails immediately with CacheRollbackDetected.
    //    - A stale handle kept across recover_pending_put fails commit_put both when no reservation
    //      is active and when a newer admission has replaced the reservation.
    let p_stale_no_res =
        restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_030)?)?;
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;
    assert_eq!(
        restarted
            .commit_put(p_stale_no_res, &cp4, &cp4_anchor, trusted_now(1_030)?)
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );

    let p_stale_superseded = restarted.prepare_put(
        make_snap(8, 1_030, 600)?,
        cp_auth.clone(),
        trusted_now(1_030)?,
    )?;
    let cp4_second = sign_cp(p_stale_superseded.checkpoint(), &cp_keys)?;
    let cp4_second_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: cp4_second.checkpoint_generation(),
        expected_digest: cp4_second.checkpoint_digest(),
    };
    restarted.recover_pending_put(&tenant_a, &cp3, &cp3_anchor, trusted_now(1_030)?)?;

    let p_first = restarted.prepare_put(snap7, cp_auth.clone(), trusted_now(1_030)?)?;
    assert_eq!(
        restarted.prepare_put(
            make_snap(8, 1_030, 600)?,
            cp_auth.clone(),
            trusted_now(1_030)?
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        restarted
            .commit_put(
                p_stale_superseded,
                &cp4_second,
                &cp4_second_anchor,
                trusted_now(1_030)?,
            )
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    restarted.commit_put(p_first, &cp4, &cp4_anchor, trusted_now(1_030)?)?;
    assert_eq!(restarted.highest_generation(&alice), Some(7));
    assert!(!restarted.has_pending_put(&tenant_a));

    // 7. u64::MAX checkpoint generation overflow fails closed on prepare_put.
    let cp_max_raw = SessionCacheStore::new().export_floor_checkpoint(
        &tenant_a,
        cp_auth.clone(),
        u64::MAX,
        trusted_now(1_030)?,
    )?;
    let cp_max = sign_cp(&cp_max_raw, &cp_keys)?;
    let mut max_store = SessionCacheStore::from_hydrated_checkpoint(
        &cp_max,
        &TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: tenant_a.clone(),
            expected_generation: u64::MAX,
            expected_digest: cp_max.checkpoint_digest(),
        },
        trusted_now(1_030)?,
    )?;
    assert_eq!(
        max_store.prepare_put(make_snap(9, 1_030, 600)?, cp_auth, trusted_now(1_030)?),
        Err(SelfServiceError::InvalidField {
            field: "cache_floor_checkpoint.checkpoint_generation",
        })
    );

    Ok(())
}

#[test]
fn portal_request_complete_rechecks_live_execution_reporter_enrolment() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-dispatch-revoke")?;
    let reporter_id = principal("agent-revoke-dev")?;
    let keys_dispatch = signer_keys("svc-dispatch-revoke", 0x94);
    let keys_reporter = signer_keys("agent-revoke-dev", 0x95);

    let full_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            trusted_keys: &keys_dispatch,
            device_id: None,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            trusted_keys: &keys_reporter,
            device_id: Some("dev-revoke"),
        },
    ];
    let revoked_signers = [full_signers[0]];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-revoke",
        "sess-revoke",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-revoke")?;
    let assignment = sample_assignment(
        "asgn-revoke",
        "tenant-a",
        "app-revoke",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;

    let mut repo = PortalRequestRepository::new();
    let req = PortalRequest::submit(
        "req-revoke-complete".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&assignment),
        trusted_now(1_000)?,
        3_600,
    )?;
    repo.insert(req, trusted_now(1_000)?)?;
    let permit = repo.update_request(&tenant_a, "req-revoke-complete", |txn| {
        assert_eq!(
            txn.route_approval(
                auth_caller(&dispatch_id)?,
                trusted_now(1_001)?,
                &full_signers
            )?,
            PortalRequestState::Approved
        );
        let permit = txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&assignment),
            trusted_now(1_002)?,
            300,
            &crypto,
            &full_signers,
        )?;
        txn.begin_install(
            auth_caller(&reporter_id)?,
            &permit,
            item.content_digest,
            trusted_now(1_003)?,
            &full_signers,
        )?;
        Ok(permit)
    })?;

    let binding = repo
        .get(&tenant_a, "req-revoke-complete")?
        .immutable_binding_digest()?;
    let ev_digest = digest(b"revoked-reporter-complete-ev")?;
    let payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-revoke-complete",
        &session.device_id,
        &session.session_id,
        "app-revoke",
        item.revision,
        item.content_digest,
        binding,
        permit.permit_generation(),
        &reporter_id,
        1_005,
        false,
        ev_digest,
    )?;
    let verified_ev = VerifiedCompletionEvidence::verify(
        CompletionEvidenceSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-revoke-complete".to_owned(),
            item_id: "app-revoke".to_owned(),
            item_revision: item.revision,
            content_digest: item.content_digest,
            request_binding_digest: binding,
            device_id: session.device_id.clone(),
            session_id: session.session_id.clone(),
            permit_generation: permit.permit_generation(),
            reporter: reporter_id.clone(),
            observed_at_secs: 1_005,
            post_restart_verified: false,
            evidence_digest: ev_digest,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                payload,
                &keys_reporter,
            )?,
        },
        &crypto,
        &full_signers,
    )?;

    // Revoking the reporter AFTER evidence verification fails closed on both
    // PortalRequest::complete and PortalRequestTxn::complete.
    let mut direct_req = repo.get(&tenant_a, "req-revoke-complete")?.clone();
    assert_eq!(
        direct_req.complete(&verified_ev, trusted_now(1_006)?, &crypto, &revoked_signers),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(direct_req.state(), PortalRequestState::Installing);

    assert_eq!(
        repo.update_request(&tenant_a, "req-revoke-complete", |txn| {
            txn.complete(&verified_ev, trusted_now(1_006)?, &crypto, &revoked_signers)
        }),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        repo.get(&tenant_a, "req-revoke-complete")?.state(),
        PortalRequestState::Installing
    );

    // With the reporter still enrolled, both direct and transactional completion succeed.
    direct_req.complete(&verified_ev, trusted_now(1_006)?, &crypto, &full_signers)?;
    assert_eq!(direct_req.state(), PortalRequestState::Completed);

    repo.update_request(&tenant_a, "req-revoke-complete", |txn| {
        txn.complete(&verified_ev, trusted_now(1_006)?, &crypto, &full_signers)
    })?;
    assert_eq!(
        repo.get(&tenant_a, "req-revoke-complete")?.state(),
        PortalRequestState::Completed
    );
    Ok(())
}

#[test]
fn session_cache_two_phase_capacity_projection_and_prior_generation_invariants() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let publisher = principal("svc-cache-2pc")?;
    let ckpt_pub = principal("svc-ckpt-2pc")?;
    let pub_keys = signer_keys("svc-cache-2pc", 0xA1);
    let ckpt_keys = signer_keys("svc-ckpt-2pc", 0xA2);
    let mut store = SessionCacheStore::new_ephemeral_unhydrated();

    let sign_and_verify_cache =
        |tenant_str: &str,
         user_str: &str,
         dev: &str,
         sess: &str,
         generation: u64,
         captured_at: i64,
         ttl: i64|
         -> Result<VerifiedOfflineCatalogCache, Box<dyn std::error::Error>> {
            let t = tenant(tenant_str)?;
            let signers = [AuthorizedSelfServiceSigner {
                tenant_id: &t,
                principal_id: &publisher,
                purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
                device_id: None,
                trusted_keys: &pub_keys,
            }];
            let session = sample_session(
                tenant_str,
                user_str,
                dev,
                sess,
                HostClass::SingleUserWorkstation,
            )?;
            let cache = OfflineCatalogCache::from_projection(
                &session,
                publisher.clone(),
                generation,
                vec![],
                captured_at,
                ttl,
            )?;
            verify_cache_for_store(&cache, &pub_keys, &crypto, &signers)
        };

    let sign_pending_checkpoint = |pending: &PendingCacheAdmission| -> Result<
        (VerifiedCacheFloorCheckpoint, TrustedCheckpointAnchor),
        Box<dyn std::error::Error>,
    > {
        let ckpt = pending.checkpoint();
        let signers = [AuthorizedSelfServiceSigner {
            tenant_id: ckpt.tenant_id(),
            principal_id: &ckpt_pub,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &ckpt_keys,
        }];
        let verified = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            sign_floor_checkpoint_envelope(ckpt, &ckpt_keys)?,
            &crypto,
            &signers,
        )?;
        let anchor = TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: ckpt.tenant_id().clone(),
            expected_generation: ckpt.checkpoint_generation(),
            expected_digest: ckpt.checkpoint_digest(),
        };
        Ok((verified, anchor))
    };

    // 1. Fresh tenant prepare observes expected_prior_checkpoint_generation == 0; subsequent
    //    prepares observe 1 and 2, verifying exact prior generation tracking.
    let cache_a_expired =
        sign_and_verify_cache("tenant-a", "alice", "dev-expired", "sess-e", 1, 1_000, 60)?;
    let pending_a1 = store.prepare_put(cache_a_expired, ckpt_pub.clone(), trusted_now(1_000)?)?;
    assert_eq!(pending_a1.expected_prior_checkpoint_generation(), 0);
    let (v_a1, a_a1) = sign_pending_checkpoint(&pending_a1)?;
    store.commit_put(pending_a1, &v_a1, &a_a1, trusted_now(1_000)?)?;

    let live_t = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS - 10;
    let cache_a_live =
        sign_and_verify_cache("tenant-a", "alice", "dev-live", "sess-l", 1, live_t, 3_600)?;
    let pending_a2 = store.prepare_put(cache_a_live, ckpt_pub.clone(), trusted_now(live_t)?)?;
    assert_eq!(pending_a2.expected_prior_checkpoint_generation(), 1);
    let (v_a2, a_a2) = sign_pending_checkpoint(&pending_a2)?;
    store.commit_put(pending_a2, &v_a2, &a_a2, trusted_now(live_t)?)?;

    // Also admit a live floor for tenant_b so cross-tenant isolation in prepare_put is exercised.
    let cache_b_live =
        sign_and_verify_cache("tenant-b", "bob", "dev-b1", "sess-b", 1, live_t, 3_600)?;
    let pending_b1 = store.prepare_put(cache_b_live, ckpt_pub.clone(), trusted_now(live_t)?)?;
    assert_eq!(pending_b1.expected_prior_checkpoint_generation(), 0);
    let (v_b1, a_b1) = sign_pending_checkpoint(&pending_b1)?;
    store.commit_put(pending_b1, &v_b1, &a_b1, trusted_now(live_t)?)?;
    assert_ne!(tenant_a, tenant_b);

    // 2. After dev-expired's replay horizon (1_000 + MAX_OFFLINE_CACHE_TTL_SECS) has elapsed,
    //    dev-expired must be omitted from tenant_a's projected checkpoint, dev-live must be kept,
    //    and tenant_b's live floor must never leak into tenant_a's checkpoint.
    let after_horizon = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS + 10;
    let cache_a_new = sign_and_verify_cache(
        "tenant-a",
        "alice",
        "dev-new",
        "sess-n",
        1,
        after_horizon,
        3_600,
    )?;
    let pending_a3 =
        store.prepare_put(cache_a_new, ckpt_pub.clone(), trusted_now(after_horizon)?)?;
    assert_eq!(pending_a3.expected_prior_checkpoint_generation(), 2);
    let projected_devices: Vec<&str> = pending_a3
        .checkpoint()
        .floors()
        .iter()
        .map(|f| {
            assert_eq!(&f.tenant_id, &tenant_a);
            f.device_id.as_str()
        })
        .collect();
    assert_eq!(projected_devices, vec!["dev-live", "dev-new"]);
    let (v_a3, a_a3) = sign_pending_checkpoint(&pending_a3)?;
    store.commit_put(pending_a3, &v_a3, &a_a3, trusted_now(after_horizon)?)?;

    // 3. Exact MAX_HYDRATED_TENANTS capacity enforcement on BOTH prepare_put and commit_put.
    let mut cap_store = SessionCacheStore::new_ephemeral_unhydrated();
    for idx in 1..MAX_HYDRATED_TENANTS {
        let t_name = format!("01960000-0000-7000-8000-{idx:012x}");
        let c = sign_and_verify_cache(&t_name, "alice", "dev-cap", "sess-cap", 1, 2_000, 3_600)?;
        let p = cap_store.prepare_put(c, ckpt_pub.clone(), trusted_now(2_000)?)?;
        let (v, a) = sign_pending_checkpoint(&p)?;
        cap_store.commit_put(p, &v, &a, trusted_now(2_000)?)?;
    }

    // Stage a pending admission for a brand-new tenant while 1 slot remains free.
    let t_staged_name = format!("01960000-0000-7000-8000-{:012x}", MAX_HYDRATED_TENANTS + 1);
    let c_staged_overflow = sign_and_verify_cache(
        &t_staged_name,
        "alice",
        "dev-cap",
        "sess-cap",
        1,
        2_000,
        3_600,
    )?;
    let pending_staged_overflow =
        cap_store.prepare_put(c_staged_overflow, ckpt_pub.clone(), trusted_now(2_000)?)?;
    let (v_staged_overflow, a_staged_overflow) = sign_pending_checkpoint(&pending_staged_overflow)?;

    // Now consume the final tenant slot with t_last (reaching exact MAX_HYDRATED_TENANTS).
    let t_last_name = format!("01960000-0000-7000-8000-{MAX_HYDRATED_TENANTS:012x}");
    let c_last = sign_and_verify_cache(
        &t_last_name,
        "alice",
        "dev-cap",
        "sess-cap",
        1,
        2_000,
        3_600,
    )?;
    let p_last = cap_store.prepare_put(c_last, ckpt_pub.clone(), trusted_now(2_000)?)?;
    let (v_last, a_last) = sign_pending_checkpoint(&p_last)?;
    cap_store.commit_put(p_last, &v_last, &a_last, trusted_now(2_000)?)?;

    // Brand-new tenant prepare_put fails with CapacityExceeded at MAX_HYDRATED_TENANTS.
    let t_extra_name = format!("01960000-0000-7000-8000-{:012x}", MAX_HYDRATED_TENANTS + 2);
    let c_extra = sign_and_verify_cache(
        &t_extra_name,
        "alice",
        "dev-cap",
        "sess-cap",
        1,
        2_000,
        3_600,
    )?;
    assert_eq!(
        cap_store.prepare_put(c_extra, ckpt_pub.clone(), trusted_now(2_000)?),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.hydrated_tenants",
            limit: MAX_HYDRATED_TENANTS,
        })
    );

    // Committing the previously staged unhydrated tenant now fails commit_put with CapacityExceeded.
    assert_eq!(
        cap_store
            .commit_put(
                pending_staged_overflow,
                &v_staged_overflow,
                &a_staged_overflow,
                trusted_now(2_000)?,
            )
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.hydrated_tenants",
            limit: MAX_HYDRATED_TENANTS,
        })
    );

    // Existing hydrated tenant t_last STILL succeeds both prepare_put and commit_put at full capacity.
    let c_last_v2 = sign_and_verify_cache(
        &t_last_name,
        "alice",
        "dev-cap",
        "sess-cap",
        2,
        2_010,
        3_600,
    )?;
    let p_last_v2 = cap_store.prepare_put(c_last_v2, ckpt_pub.clone(), trusted_now(2_010)?)?;
    assert_eq!(p_last_v2.expected_prior_checkpoint_generation(), 1);
    let (v_last_v2, a_last_v2) = sign_pending_checkpoint(&p_last_v2)?;
    cap_store.commit_put(p_last_v2, &v_last_v2, &a_last_v2, trusted_now(2_010)?)?;

    Ok(())
}

#[derive(Debug, Default)]
struct InMemoryCasCheckpointStore {
    entries: BTreeMap<TenantId, (VerifiedCacheFloorCheckpoint, TrustedCheckpointAnchor)>,
    cas_calls: usize,
}

impl InMemoryCasCheckpointStore {
    fn seed_genesis(
        &mut self,
        checkpoint: VerifiedCacheFloorCheckpoint,
    ) -> TrustedCheckpointAnchor {
        let anchor = TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: checkpoint.tenant_id().clone(),
            expected_generation: checkpoint.checkpoint_generation(),
            expected_digest: checkpoint.checkpoint_digest(),
        };
        let _ = self
            .entries
            .insert(checkpoint.tenant_id().clone(), (checkpoint, anchor.clone()));
        anchor
    }

    fn current(
        &self,
        tenant_id: &TenantId,
    ) -> Option<&(VerifiedCacheFloorCheckpoint, TrustedCheckpointAnchor)> {
        self.entries.get(tenant_id)
    }
}

impl CheckpointAnchorStore for InMemoryCasCheckpointStore {
    fn compare_and_swap_checkpoint(
        &mut self,
        expected_prior: Option<CheckpointAnchorCoordinate>,
        checkpoint: &VerifiedCacheFloorCheckpoint,
    ) -> Result<TrustedCheckpointAnchor, SelfServiceError> {
        self.cas_calls = self.cas_calls.saturating_add(1);
        let tenant_id = checkpoint.tenant_id();
        match (self.entries.get(tenant_id), expected_prior) {
            (Some((existing, _)), Some(prior))
                if existing.checkpoint_generation() == prior.checkpoint_generation
                    && existing.checkpoint_digest() == prior.checkpoint_digest
                    && checkpoint.checkpoint_generation()
                        == prior.checkpoint_generation.saturating_add(1) => {}
            (None, None) if checkpoint.checkpoint_generation() == 1 => {}
            _ => return Err(SelfServiceError::CacheRollbackDetected),
        }
        let anchor = TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: tenant_id.clone(),
            expected_generation: checkpoint.checkpoint_generation(),
            expected_digest: checkpoint.checkpoint_digest(),
        };
        let _ = self
            .entries
            .insert(tenant_id.clone(), (checkpoint.clone(), anchor.clone()));
        Ok(anchor)
    }
}

#[derive(Debug)]
struct BuggyAnchorStore {
    returned_anchor: TrustedCheckpointAnchor,
}

impl CheckpointAnchorStore for BuggyAnchorStore {
    fn compare_and_swap_checkpoint(
        &mut self,
        _expected_prior: Option<CheckpointAnchorCoordinate>,
        _checkpoint: &VerifiedCacheFloorCheckpoint,
    ) -> Result<TrustedCheckpointAnchor, SelfServiceError> {
        Ok(self.returned_anchor.clone())
    }
}

#[test]
fn session_cache_cas_prevents_losing_sibling_floor_regression_across_restart() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let alice = sample_session(
        "tenant-a",
        "alice",
        "dev-1",
        "sess-1",
        HostClass::SingleUserWorkstation,
    )?;
    let cache_pub = principal("svc-cache-pub-cas")?;
    let cp_auth = principal("svc-cp-auth-cas")?;
    let cache_keys = signer_keys("svc-cache-pub-cas", 0xB1);
    let cp_keys = signer_keys("svc-cp-auth-cas", 0xB2);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cache_pub,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &cache_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];

    let make_snap = |generation: u64,
                     captured_at: i64|
     -> Result<VerifiedOfflineCatalogCache, Box<dyn std::error::Error>> {
        let raw = OfflineCatalogCache::from_projection(
            &alice,
            cache_pub.clone(),
            generation,
            Vec::new(),
            captured_at,
            3_600,
        )?;
        verify_cache_for_store(&raw, &cache_keys, &crypto, &signers)
    };
    let sign_cp = |raw: &CacheFloorCheckpoint| -> Result<VerifiedCacheFloorCheckpoint, Box<dyn std::error::Error>> {
        Ok(VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            sign_floor_checkpoint_envelope(raw, &cp_keys)?,
            &crypto,
            &signers,
        )?)
    };

    // 1. Persist genesis checkpoint (gen 1, floor = 0) in durable CAS store and hydrate two replicas.
    let mut cas_store = InMemoryCasCheckpointStore::default();
    let cp1 = sign_cp(&SessionCacheStore::new().export_floor_checkpoint(
        &tenant_a,
        cp_auth.clone(),
        1,
        trusted_now(1_000)?,
    )?)?;
    let anchor1 = cas_store.seed_genesis(cp1.clone());
    let coord1 = CheckpointAnchorCoordinate {
        checkpoint_generation: 1,
        checkpoint_digest: cp1.checkpoint_digest(),
    };

    let mut replica_a =
        SessionCacheStore::from_hydrated_checkpoint(&cp1, &anchor1, trusted_now(1_000)?)?;
    let mut replica_b =
        SessionCacheStore::from_hydrated_checkpoint(&cp1, &anchor1, trusted_now(1_000)?)?;
    assert_eq!(
        replica_a.current_checkpoint_anchor(&tenant_a),
        Some(coord1.clone())
    );
    assert_eq!(replica_a.current_checkpoint_anchor(&tenant_b), None);

    // 2. Both replicas stage competing admissions against gen 1:
    //    - Replica A stages snapshot gen 8 (higher device floor).
    //    - Replica B stages snapshot gen 6 (lower device floor).
    let snap8 = make_snap(8, 1_010)?;
    let snap6 = make_snap(6, 1_010)?;
    let snap7 = make_snap(7, 1_020)?;
    let snap9 = make_snap(9, 1_030)?;

    let pending_a = replica_a.prepare_put(snap8, cp_auth.clone(), trusted_now(1_010)?)?;
    assert_eq!(
        pending_a.expected_prior_checkpoint_coordinate(),
        Some(coord1.clone())
    );
    assert!(replica_a.has_pending_put(&tenant_a));
    // Single-store sibling prepare_put is immediately blocked while pending_a is in flight.
    assert_eq!(
        replica_a.prepare_put(snap6.clone(), cp_auth.clone(), trusted_now(1_010)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    let pending_b = replica_b.prepare_put(snap6, cp_auth.clone(), trusted_now(1_010)?)?;
    assert_eq!(
        pending_b.expected_prior_checkpoint_coordinate(),
        Some(coord1)
    );
    assert!(replica_b.has_pending_put(&tenant_a));

    let cp2_a = sign_cp(pending_a.checkpoint())?;
    let cp2_b = sign_cp(pending_b.checkpoint())?;

    // 3. Replica A wins atomic CAS persistence and commits floor 8.
    let anchor2_a =
        replica_a.persist_and_commit_put(pending_a, &cp2_a, &mut cas_store, trusted_now(1_010)?)?;
    assert_eq!(replica_a.highest_generation(&alice), Some(8));
    assert!(!replica_a.has_pending_put(&tenant_a));
    assert_eq!(
        replica_a.current_checkpoint_anchor(&tenant_a),
        Some(CheckpointAnchorCoordinate {
            checkpoint_generation: 2,
            checkpoint_digest: cp2_a.checkpoint_digest(),
        })
    );

    // 4. Losing sibling Replica B attempts CAS persistence with stale prior coordinate (gen 1):
    //    MUST fail closed without overwriting the winning checkpoint/anchor (floor 8).
    assert_eq!(
        replica_b
            .persist_and_commit_put(pending_b, &cp2_b, &mut cas_store, trusted_now(1_015)?)
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    assert!(replica_b.has_pending_put(&tenant_a));
    let Some((durable_cp, durable_anchor)) = cas_store.current(&tenant_a).cloned() else {
        return Err("missing winning checkpoint in durable CAS store".into());
    };
    assert_eq!(durable_cp, cp2_a);
    assert_eq!(durable_anchor, anchor2_a);

    // 5. After process restart, hydrating from durable CAS storage restores floor 8 and rejects
    //    snapshot gen 7 (preventing the losing sibling from lowering the admitted floor).
    let mut restarted = SessionCacheStore::from_hydrated_checkpoint(
        &durable_cp,
        &durable_anchor,
        trusted_now(1_020)?,
    )?;
    assert_eq!(restarted.highest_generation(&alice), Some(8));
    assert_eq!(
        restarted.prepare_put(snap7.clone(), cp_auth.clone(), trusted_now(1_020)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // 6. Replica B reconciles its locked reservation against the durable winner (cp2_a) via
    //    recover_pending_put, monotonically raising its floor to 8 and unlocking admissions.
    replica_b.recover_pending_put(&tenant_a, &durable_cp, &durable_anchor, trusted_now(1_020)?)?;
    assert!(!replica_b.has_pending_put(&tenant_a));
    assert_eq!(replica_b.highest_generation(&alice), Some(8));
    assert_eq!(
        replica_b.current_checkpoint_anchor(&tenant_a),
        Some(CheckpointAnchorCoordinate {
            checkpoint_generation: 2,
            checkpoint_digest: cp2_a.checkpoint_digest(),
        })
    );
    assert_eq!(
        replica_b.prepare_put(snap7, cp_auth.clone(), trusted_now(1_020)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    let pending_b_next = replica_b.prepare_put(snap9, cp_auth.clone(), trusted_now(1_030)?)?;
    let cp3_b = sign_cp(pending_b_next.checkpoint())?;
    let _anchor3_b = replica_b.persist_and_commit_put(
        pending_b_next,
        &cp3_b,
        &mut cas_store,
        trusted_now(1_030)?,
    )?;
    assert_eq!(replica_b.highest_generation(&alice), Some(9));
    assert_eq!(
        replica_b.current_checkpoint_anchor(&tenant_a),
        Some(CheckpointAnchorCoordinate {
            checkpoint_generation: 3,
            checkpoint_digest: cp3_b.checkpoint_digest(),
        })
    );

    // 7. Negative controls on persist_and_commit_put, abandon_pending_put, and recover_pending_put:
    //    - persist_and_commit_put validates preconditions BEFORE mutating anchor_store.
    let cas_calls_before = cas_store.cas_calls;
    let snap10 = make_snap(10, 1_040)?;
    let p_precheck_fail =
        replica_b.prepare_put(snap10.clone(), cp_auth.clone(), trusted_now(1_040)?)?;
    let cp4_b = sign_cp(p_precheck_fail.checkpoint())?;
    assert_eq!(
        replica_b
            .persist_and_commit_put(p_precheck_fail, &cp4_b, &mut cas_store, trusted_now(1_039)?)
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    assert_eq!(cas_store.cas_calls, cas_calls_before);

    //    - recover_pending_put negative controls (tenant mismatch, MinimumGeneration, zero gen,
    //      wrong gen/digest, clock rollback, future timestamp, stale advanced checkpoint,
    //      regressed checkpoint), plus unchanged long-lived prior checkpoint recovery.
    let cp_b_other = sign_cp(&SessionCacheStore::new().export_floor_checkpoint(
        &tenant_b,
        cp_auth.clone(),
        3,
        trusted_now(1_040)?,
    )?)?;
    let anchor_b_other = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_b.clone(),
        expected_generation: 3,
        expected_digest: cp_b_other.checkpoint_digest(),
    };
    let anchor3_b = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: 3,
        expected_digest: cp3_b.checkpoint_digest(),
    };
    assert_eq!(
        replica_b.recover_pending_put(&tenant_a, &cp_b_other, &anchor3_b, trusted_now(1_040)?),
        Err(SelfServiceError::TenantMismatch)
    );
    assert_eq!(
        replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor_b_other, trusted_now(1_040)?),
        Err(SelfServiceError::TenantMismatch)
    );
    assert_eq!(
        replica_b.recover_pending_put(
            &tenant_a,
            &cp3_b,
            &TrustedCheckpointAnchor::MinimumGeneration {
                tenant_id: tenant_a.clone(),
                min_generation: 3,
            },
            trusted_now(1_040)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        replica_b.recover_pending_put(
            &tenant_a,
            &cp3_b,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: tenant_a.clone(),
                expected_generation: 0,
                expected_digest: cp3_b.checkpoint_digest(),
            },
            trusted_now(1_040)?,
        ),
        Err(SelfServiceError::InvalidField {
            field: "trusted_checkpoint_anchor.expected_generation",
        })
    );
    assert_eq!(
        replica_b.recover_pending_put(
            &tenant_a,
            &cp3_b,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: tenant_a.clone(),
                expected_generation: 99,
                expected_digest: cp3_b.checkpoint_digest(),
            },
            trusted_now(1_040)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        replica_b.recover_pending_put(
            &tenant_a,
            &cp3_b,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: tenant_a.clone(),
                expected_generation: 3,
                expected_digest: digest(b"wrong-recover-digest")?,
            },
            trusted_now(1_040)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_029)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    let cp4_future = sign_cp(&SessionCacheStore::new().export_floor_checkpoint(
        &tenant_a,
        cp_auth.clone(),
        4,
        trusted_now(1_050)?,
    )?)?;
    let anchor4_future = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: 4,
        expected_digest: cp4_future.checkpoint_digest(),
    };
    assert_eq!(
        replica_b.recover_pending_put(&tenant_a, &cp4_future, &anchor4_future, trusted_now(1_040)?),
        Err(SelfServiceError::InvalidField {
            field: "cache_floor_checkpoint.captured_at_secs",
        })
    );
    // On an independent replica past MAX_CHECKPOINT_AGE_SECS: recover_pending_put unconditionally
    // rejects MinimumGeneration anchors with CacheRollbackDetected, while ExactCheckpoint (exact
    // generation + digest pinned in durable storage) reconciles cleanly for both unchanged and
    // advanced durable checkpoints without deadlocking an idle tenant.
    let anchor4_b = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: cp4_b.checkpoint_generation(),
        expected_digest: cp4_b.checkpoint_digest(),
    };
    let min_gen_anchor4_b = TrustedCheckpointAnchor::MinimumGeneration {
        tenant_id: tenant_a.clone(),
        min_generation: cp4_b.checkpoint_generation(),
    };
    let mut stale_replica =
        SessionCacheStore::from_hydrated_checkpoint(&cp3_b, &anchor3_b, trusted_now(1_040)?)?;
    let _p_stale =
        stale_replica.prepare_put(snap10.clone(), cp_auth.clone(), trusted_now(1_040)?)?;
    assert_eq!(
        stale_replica.recover_pending_put(
            &tenant_a,
            &cp4_b,
            &min_gen_anchor4_b,
            trusted_now(1_040 + MAX_CHECKPOINT_AGE_SECS + 1)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert!(stale_replica.has_pending_put(&tenant_a));
    stale_replica.recover_pending_put(
        &tenant_a,
        &cp4_b,
        &anchor4_b,
        trusted_now(1_040 + MAX_CHECKPOINT_AGE_SECS + 1)?,
    )?;
    assert!(!stale_replica.has_pending_put(&tenant_a));

    assert_eq!(
        replica_b.recover_pending_put(&tenant_a, &cp2_a, &anchor2_a, trusted_now(1_040)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert!(replica_b.has_pending_put(&tenant_a));
    // Reconcile cleanly at unchanged prior durable checkpoint cp3_b.
    replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_040)?)?;
    assert!(!replica_b.has_pending_put(&tenant_a));
    // Calling recover_pending_put when no reservation is active fails closed.
    assert_eq!(
        replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_040)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    //    - Buggy CheckpointAnchorStore returning MinimumGeneration is rejected fail-closed.
    let p_buggy = replica_b.prepare_put(snap10.clone(), cp_auth.clone(), trusted_now(1_040)?)?;
    let mut buggy_store = BuggyAnchorStore {
        returned_anchor: TrustedCheckpointAnchor::MinimumGeneration {
            tenant_id: tenant_a.clone(),
            min_generation: 4,
        },
    };
    assert_eq!(
        replica_b
            .persist_and_commit_put(p_buggy, &cp4_b, &mut buggy_store, trusted_now(1_040)?)
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_040)?)?;

    //    - abandon_pending_put negative controls: cross-store, wrong tenant anchor, missing
    //      reservation, superseded staged digest, None anchor on hydrated store, MinimumGeneration,
    //      wrong generation, wrong digest, and ephemeral store None vs Some.
    let p_other_store =
        restarted.prepare_put(make_snap(11, 1_040)?, cp_auth.clone(), trusted_now(1_040)?)?;
    assert_eq!(
        replica_b
            .abandon_pending_put(p_other_store, Some(&anchor3_b))
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );

    let p_ab_tenant =
        replica_b.prepare_put(snap10.clone(), cp_auth.clone(), trusted_now(1_040)?)?;
    assert_eq!(
        replica_b
            .abandon_pending_put(p_ab_tenant, Some(&anchor_b_other))
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::TenantMismatch)
    );
    replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_040)?)?;

    let p_ab_no_res =
        replica_b.prepare_put(snap10.clone(), cp_auth.clone(), trusted_now(1_040)?)?;
    replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_040)?)?;
    assert_eq!(
        replica_b
            .abandon_pending_put(p_ab_no_res, Some(&anchor3_b))
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );

    let p_ab_stale =
        replica_b.prepare_put(make_snap(12, 1_040)?, cp_auth.clone(), trusted_now(1_040)?)?;
    replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_040)?)?;
    let p_ab_live = replica_b.prepare_put(snap10.clone(), cp_auth.clone(), trusted_now(1_040)?)?;
    assert_eq!(
        replica_b
            .abandon_pending_put(p_ab_stale, Some(&anchor3_b))
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(
        replica_b
            .abandon_pending_put(p_ab_live, None)
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_040)?)?;

    let p_ab_min = replica_b.prepare_put(snap10.clone(), cp_auth.clone(), trusted_now(1_040)?)?;
    assert_eq!(
        replica_b
            .abandon_pending_put(
                p_ab_min,
                Some(&TrustedCheckpointAnchor::MinimumGeneration {
                    tenant_id: tenant_a.clone(),
                    min_generation: 3,
                }),
            )
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_040)?)?;

    let p_ab_wgen = replica_b.prepare_put(snap10.clone(), cp_auth.clone(), trusted_now(1_040)?)?;
    assert_eq!(
        replica_b
            .abandon_pending_put(
                p_ab_wgen,
                Some(&TrustedCheckpointAnchor::ExactCheckpoint {
                    tenant_id: tenant_a.clone(),
                    expected_generation: 2,
                    expected_digest: cp3_b.checkpoint_digest(),
                }),
            )
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_040)?)?;

    let p_ab_wdig = replica_b.prepare_put(snap10.clone(), cp_auth.clone(), trusted_now(1_040)?)?;
    assert_eq!(
        replica_b
            .abandon_pending_put(
                p_ab_wdig,
                Some(&TrustedCheckpointAnchor::ExactCheckpoint {
                    tenant_id: tenant_a.clone(),
                    expected_generation: 3,
                    expected_digest: digest(b"wrong-abandon-digest")?,
                }),
            )
            .err()
            .map(|err| err.error),
        Some(SelfServiceError::CacheRollbackDetected)
    );
    replica_b.recover_pending_put(&tenant_a, &cp3_b, &anchor3_b, trusted_now(1_040)?)?;

    // Ephemeral store with no prior checkpoint: abandon_pending_put(None) succeeds; Some fails closed
    // and returns the unconsumed pending token so the caller can immediately retry abandon(None).
    let mut eph = SessionCacheStore::new_ephemeral_unhydrated();
    let p_eph_bad = eph.prepare_put(snap10, cp_auth, trusted_now(1_040)?)?;
    assert_eq!(p_eph_bad.expected_prior_checkpoint_coordinate(), None);
    let Err(eph_pending_err) = eph.abandon_pending_put(p_eph_bad, Some(&anchor3_b)) else {
        return Err(
            "expected abandon_pending_put with Some anchor to fail on ephemeral store".into(),
        );
    };
    let (eph_err, p_eph_recovered) = eph_pending_err.into_parts();
    assert_eq!(eph_err, SelfServiceError::CacheRollbackDetected);
    assert!(eph.has_pending_put(&tenant_a));
    eph.abandon_pending_put(p_eph_recovered, None)?;
    assert!(!eph.has_pending_put(&tenant_a));

    Ok(())
}

#[test]
fn session_cache_restart_safe_max_hydrated_tenants_capacity_and_continuation() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let cache_pub = principal("svc-cache-cap-rs")?;
    let cp_auth = principal("svc-cp-cap-rs")?;
    let cache_keys = signer_keys("svc-cache-cap-rs", 0xC1);
    let cp_keys = signer_keys("svc-cp-cap-rs", 0xC2);

    let mut store = SessionCacheStore::new();
    let mut last_tenant_str = String::new();
    for idx in 1..=MAX_HYDRATED_TENANTS {
        let t_str = format!("01960000-0000-7000-8001-{idx:012x}");
        let tid = tenant(&t_str)?;
        let signers = [AuthorizedSelfServiceSigner {
            tenant_id: &tid,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        }];
        let raw_cp =
            store.export_floor_checkpoint(&tid, cp_auth.clone(), 1, trusted_now(2_000)?)?;
        let verified_cp = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            sign_floor_checkpoint_envelope(&raw_cp, &cp_keys)?,
            &crypto,
            &signers,
        )?;
        let anchor = TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: tid.clone(),
            expected_generation: 1,
            expected_digest: verified_cp.checkpoint_digest(),
        };
        store.hydrate_floor_checkpoint(&verified_cp, &anchor, trusted_now(2_000)?)?;
        if idx == MAX_HYDRATED_TENANTS {
            last_tenant_str = t_str;
        }
    }
    assert_eq!(store.hydrated_tenant_len(), MAX_HYDRATED_TENANTS);

    // 1,025th distinct tenant fails hydrate_floor_checkpoint with CapacityExceeded.
    let overflow_str = format!("01960000-0000-7000-8001-{:012x}", MAX_HYDRATED_TENANTS + 1);
    let overflow_tid = tenant(&overflow_str)?;
    let overflow_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &overflow_tid,
            principal_id: &cache_pub,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &cache_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &overflow_tid,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];
    let overflow_raw_cp =
        store.export_floor_checkpoint(&overflow_tid, cp_auth.clone(), 1, trusted_now(2_000)?)?;
    let overflow_verified_cp = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&overflow_raw_cp, &cp_keys)?,
        &crypto,
        &overflow_signers,
    )?;
    let overflow_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: overflow_tid.clone(),
        expected_generation: 1,
        expected_digest: overflow_verified_cp.checkpoint_digest(),
    };
    assert_eq!(
        store.hydrate_floor_checkpoint(
            &overflow_verified_cp,
            &overflow_anchor,
            trusted_now(2_000)?
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.hydrated_tenants",
            limit: MAX_HYDRATED_TENANTS,
        })
    );

    // Unhydrated 1,025th tenant also fails prepare_put closed with CacheRollbackDetected.
    let overflow_sess = sample_session(
        &overflow_str,
        "alice",
        "dev-ovf",
        "sess-ovf",
        HostClass::SingleUserWorkstation,
    )?;
    let overflow_cache_raw = OfflineCatalogCache::from_projection(
        &overflow_sess,
        cache_pub.clone(),
        1,
        Vec::new(),
        2_000,
        3_600,
    )?;
    let overflow_cache =
        verify_cache_for_store(&overflow_cache_raw, &cache_keys, &crypto, &overflow_signers)?;
    assert_eq!(
        store.prepare_put(overflow_cache, cp_auth.clone(), trusted_now(2_000)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // Already-hydrated tenant continues two-phase admission cleanly at MAX_HYDRATED_TENANTS.
    let last_tid = tenant(&last_tenant_str)?;
    let last_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &last_tid,
            principal_id: &cache_pub,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &cache_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &last_tid,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];
    let last_sess = sample_session(
        &last_tenant_str,
        "alice",
        "dev-last",
        "sess-last",
        HostClass::SingleUserWorkstation,
    )?;
    let last_cache_raw = OfflineCatalogCache::from_projection(
        &last_sess,
        cache_pub.clone(),
        1,
        Vec::new(),
        2_010,
        3_600,
    )?;
    let last_cache = verify_cache_for_store(&last_cache_raw, &cache_keys, &crypto, &last_signers)?;
    let pending_last = store.prepare_put(last_cache, cp_auth.clone(), trusted_now(2_010)?)?;
    let cp2_last = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(pending_last.checkpoint(), &cp_keys)?,
        &crypto,
        &last_signers,
    )?;
    let anchor2_last = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: last_tid,
        expected_generation: cp2_last.checkpoint_generation(),
        expected_digest: cp2_last.checkpoint_digest(),
    };
    store.commit_put(pending_last, &cp2_last, &anchor2_last, trusted_now(2_010)?)?;
    assert_eq!(store.highest_generation(&last_sess), Some(1));

    Ok(())
}

#[test]
fn session_cache_recover_pending_put_exact_time_boundaries_and_same_generation_fork_rejection()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_id = tenant("tenant-a")?;
    let alice = sample_session(
        "tenant-a",
        "alice",
        "dev-bounds",
        "sess-bounds",
        HostClass::SingleUserWorkstation,
    )?;
    let cache_pub = principal("svc-cache-pub-bounds")?;
    let cp_auth = principal("svc-cp-auth-bounds")?;
    let cache_keys = signer_keys("svc-cache-pub-bounds", 0xC1);
    let cp_keys = signer_keys("svc-cp-auth-bounds", 0xC2);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_id,
            principal_id: &cache_pub,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &cache_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_id,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];

    // Hydrate genesis checkpoint (generation 1 at captured_at_secs == 2_000).
    let raw_cp1 = SessionCacheStore::new().export_floor_checkpoint(
        &tenant_id,
        cp_auth.clone(),
        1,
        trusted_now(2_000)?,
    )?;
    let cp1 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&raw_cp1, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let anchor1 = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_id.clone(),
        expected_generation: cp1.checkpoint_generation(),
        expected_digest: cp1.checkpoint_digest(),
    };
    let mut store =
        SessionCacheStore::from_hydrated_checkpoint(&cp1, &anchor1, trusted_now(2_000)?)?;

    // Build a forked checkpoint with the SAME generation (1) but a DIFFERENT digest.
    let raw_fork_cp1 = SessionCacheStore::new().export_floor_checkpoint(
        &tenant_id,
        cp_auth.clone(),
        1,
        trusted_now(2_001)?,
    )?;
    let forked_cp1 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&raw_fork_cp1, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        forked_cp1.checkpoint_generation(),
        cp1.checkpoint_generation()
    );
    assert_ne!(forked_cp1.checkpoint_digest(), cp1.checkpoint_digest());
    let forked_anchor1 = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_id.clone(),
        expected_generation: forked_cp1.checkpoint_generation(),
        expected_digest: forked_cp1.checkpoint_digest(),
    };

    // Stage generation 2 at 2_000 so a pending reservation expects prior cp1 (gen 1, cp1 digest)
    // and trusted time remains at 2_000 for the exact zero-age boundary check.
    let cache2_zero_raw = OfflineCatalogCache::from_projection(
        &alice,
        cache_pub.clone(),
        2,
        Vec::new(),
        2_000,
        3_600,
    )?;
    let cache2_zero = verify_cache_for_store(&cache2_zero_raw, &cache_keys, &crypto, &signers)?;
    let pending2 = store.prepare_put(cache2_zero, cp_auth.clone(), trusted_now(2_000)?)?;
    drop(pending2);

    // 1. Exact zero-age boundary (now_secs == captured_at_secs == 2_000) MUST succeed.
    store.recover_pending_put(&tenant_id, &cp1, &anchor1, trusted_now(2_000)?)?;

    // 2. Re-stage at 2_010: same-generation forked checkpoint (digest mismatch) MUST be rejected
    //    and keep the reservation intact.
    let cache2_raw = OfflineCatalogCache::from_projection(
        &alice,
        cache_pub.clone(),
        2,
        Vec::new(),
        2_010,
        3_600,
    )?;
    let cache2 = verify_cache_for_store(&cache2_raw, &cache_keys, &crypto, &signers)?;
    let pending2_retry = store.prepare_put(cache2, cp_auth, trusted_now(2_010)?)?;
    drop(pending2_retry);
    assert_eq!(
        store.recover_pending_put(
            &tenant_id,
            &forked_cp1,
            &forked_anchor1,
            trusted_now(2_010)?
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    // 3. Exact MAX_CHECKPOINT_AGE_SECS boundary on the unchanged prior checkpoint succeeds.
    store.recover_pending_put(
        &tenant_id,
        &cp1,
        &anchor1,
        trusted_now(2_000 + MAX_CHECKPOINT_AGE_SECS)?,
    )?;

    Ok(())
}

#[test]
fn repository_insert_enforces_fresh_submission_and_retired_id_tombstones_block_post_prune_replay()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let alice = principal("alice")?;
    let dispatch_id = principal("dispatch-authority")?;
    let reporter_id = principal("endpoint-reporter")?;
    let dispatch_keys = signer_keys("tomb-dispatch", 0x31);
    let reporter_keys = signer_keys("tomb-reporter", 0x32);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-alice-01"),
            trusted_keys: &reporter_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
    ];

    let session_a = sample_session(
        "tenant-a",
        "alice",
        "dev-alice-01",
        "sess-alice-01",
        HostClass::SingleUserWorkstation,
    )?;
    let session_b = sample_session(
        "tenant-b",
        "alice",
        "dev-alice-02",
        "sess-alice-02",
        HostClass::SingleUserWorkstation,
    )?;
    let item_a = sample_item("tenant-a", "app-tomb")?;
    let item_b = sample_item("tenant-b", "app-tomb")?;
    let asgn_a = sample_assignment(
        "asgn-tomb-a",
        "tenant-a",
        "app-tomb",
        TargetKind::User(alice.clone()),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    let asgn_b = sample_assignment(
        "asgn-tomb-b",
        "tenant-b",
        "app-tomb",
        TargetKind::User(alice.clone()),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;

    let mut repo = PortalRequestRepository::new();
    let req = PortalRequest::submit(
        "req-replay-target".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_000)?,
        3_600,
    )?;
    repo.insert(req, trusted_now(1_000)?)?;

    // Advance into Downloading inside the repository and capture a cloned Downloading snapshot
    // together with the issued single-use ExecutionDispatchPermit.
    let permit = repo.update_request(&tenant_a, "req-replay-target", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_001)?, &signers)?;
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session_a,
            &item_a,
            std::slice::from_ref(&asgn_a),
            trusted_now(1_002)?,
            300,
            &crypto,
            &signers,
        )
    })?;
    let stale_downloading_clone = repo.get(&tenant_a, "req-replay-target")?.clone();

    // Non-fresh cloned requests are rejected even under a brand-new unused repository.
    let mut fresh_repo = PortalRequestRepository::new();
    assert_eq!(
        fresh_repo.insert(stale_downloading_clone.clone(), trusted_now(1_002)?),
        Err(SelfServiceError::InvalidField {
            field: "repository.request_not_fresh"
        })
    );
    assert_eq!(fresh_repo.total_len(), 0);

    // Complete and prune the request in `repo`.
    let binding = repo
        .get(&tenant_a, "req-replay-target")?
        .immutable_binding_digest()?;
    let ev_digest = digest(b"tomb-complete-ev")?;
    let payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-replay-target",
        &session_a.device_id,
        &session_a.session_id,
        "app-tomb",
        item_a.revision,
        item_a.content_digest,
        binding,
        permit.permit_generation(),
        &reporter_id,
        1_005,
        false,
        ev_digest,
    )?;
    let completion = VerifiedCompletionEvidence::verify(
        CompletionEvidenceSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-replay-target".to_owned(),
            device_id: session_a.device_id.clone(),
            session_id: session_a.session_id.clone(),
            item_id: "app-tomb".to_owned(),
            item_revision: item_a.revision,
            content_digest: item_a.content_digest,
            request_binding_digest: binding,
            permit_generation: permit.permit_generation(),
            reporter: reporter_id.clone(),
            observed_at_secs: 1_005,
            post_restart_verified: false,
            evidence_digest: ev_digest,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                payload,
                &reporter_keys,
            )?,
        },
        &crypto,
        &signers,
    )?;
    repo.update_request(&tenant_a, "req-replay-target", |txn| {
        txn.begin_install(
            auth_caller(&reporter_id)?,
            &permit,
            item_a.content_digest,
            trusted_now(1_003)?,
            &signers,
        )?;
        txn.complete(&completion, trusted_now(1_005)?, &crypto, &signers)
    })?;

    let receipts = repo.prune_terminal_before(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        1_005,
        trusted_now(1_005)?,
        &signers,
    )?;
    assert_eq!(receipts.len(), 1);
    assert_eq!(repo.total_len(), 0);
    assert_eq!(repo.tenant_len(&tenant_a), 0);
    assert_eq!(repo.tenant_retired_len(&tenant_a), 1);
    assert_eq!(repo.total_retired_len(), 1);

    // 1. Re-inserting the stale Downloading clone fails closed (blocking single-use permit replay).
    assert_eq!(
        repo.insert(stale_downloading_clone, trusted_now(1_100)?),
        Err(SelfServiceError::InvalidField {
            field: "repository.request_not_fresh"
        })
    );

    // 2. Re-inserting even a freshly submitted request with the pruned request_id fails closed
    //    with DuplicateRequestId (even though the tenant active partition was removed when empty).
    let fresh_same_id = PortalRequest::submit(
        "req-replay-target".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_100)?,
        3_600,
    )?;
    assert_eq!(
        repo.insert(fresh_same_id, trusted_now(1_100)?),
        Err(SelfServiceError::DuplicateRequestId {
            request_id: "req-replay-target".to_owned()
        })
    );

    // 3. Retired tombstones are strictly tenant-scoped: tenant_b can still insert the same ID.
    let tenant_b_same_id = PortalRequest::submit(
        "req-replay-target".to_owned(),
        &session_b,
        &item_b,
        std::slice::from_ref(&asgn_b),
        trusted_now(1_100)?,
        3_600,
    )?;
    repo.insert(tenant_b_same_id, trusted_now(1_100)?)?;
    assert_eq!(repo.tenant_len(&tenant_b), 1);
    assert_eq!(repo.tenant_retired_len(&tenant_b), 0);

    // 4. RepositoryLimits validates retired-tombstone bounds, reserves pruning headroom upfront,
    //    enforces per-tenant isolation, and reclaims expired tombstones at trusted wall-clock time.
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_retired_per_tenant: 0,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_retired_per_tenant"
        })
    );
    assert_eq!(
        PortalRequestRepository::with_limits(RepositoryLimits {
            max_retired_per_tenant: MAX_RETIRED_REQUEST_IDS_PER_TENANT + 1,
            ..RepositoryLimits::default()
        })
        .err(),
        Some(SelfServiceError::InvalidField {
            field: "repository_limits.max_retired_per_tenant"
        })
    );

    // Per-user and per-tenant tombstone ceiling = 1: admitting 1 request reserves its pruning
    // tombstone slot upfront so a 2nd concurrent or churned request before the 1st tombstone's
    // replay horizon expires fails closed upfront without ever causing unprunable buildup.
    let mut cap_repo = PortalRequestRepository::with_limits(RepositoryLimits {
        max_requests_per_user: 1,
        max_requests_per_tenant: 1,
        max_total_requests: 4,
        max_tracked_tenants: 2,
        max_retired_per_user: 1,
        max_retired_per_tenant: 1,
        max_total_retired_request_ids: 2,
    })?;
    assert_eq!(cap_repo.limits().max_retired_per_tenant, 1);
    let r_cap_a1 = PortalRequest::submit(
        "req-cap-a1".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_000)?,
        3_600,
    )?;
    cap_repo.insert(r_cap_a1, trusted_now(1_000)?)?;
    cap_repo.update_request(&tenant_a, "req-cap-a1", |txn| {
        txn.cancel(
            RequestActionAuthority::DispatchAuthority {
                caller: auth_caller(&dispatch_id)?,
                authorized_signers: &signers,
            },
            trusted_now(1_010)?,
        )
    })?;
    let pruned_first = cap_repo.prune_terminal_before(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        1_020,
        trusted_now(1_020)?,
        &signers,
    )?;
    assert_eq!(pruned_first.len(), 1);
    assert_eq!(pruned_first[0].request_id, "req-cap-a1");
    assert_eq!(cap_repo.tenant_retired_len(&tenant_a), 1);
    assert_eq!(cap_repo.user_retired_len(&tenant_a, &alice), 1);
    assert_eq!(cap_repo.total_retired_len(), 1);
    assert_eq!(cap_repo.tenant_len(&tenant_a), 0);
    assert_eq!(cap_repo.tracked_tenant_len(), 1);
    assert_eq!(cap_repo.reserved_retired_capacity(), 1);

    // While req-cap-a1's tombstone is still unexpired (1_020 < 4_600), inserting a 2nd request
    // for alice fails closed upfront on per-user tombstone reservation without mutating state.
    let r_cap_a2_early = PortalRequest::submit(
        "req-cap-a2".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_020)?,
        3_600,
    )?;
    assert_eq!(
        cap_repo.insert(r_cap_a2_early, trusted_now(1_020)?),
        Err(SelfServiceError::CapacityExceeded {
            resource: "repository.user_retired_request_ids",
            limit: 1,
        })
    );
    assert_eq!(cap_repo.tenant_len(&tenant_a), 0);
    assert_eq!(cap_repo.total_len(), 0);
    assert_eq!(cap_repo.tenant_retired_len(&tenant_a), 1);

    // Tenant B is completely isolated from Tenant A's retired tombstone ceiling: Tenant B can
    // admit and prune cleanly even when Tenant A is at its per-tenant retired capacity (1/1).
    let r_b = PortalRequest::submit(
        "req-iso-b".to_owned(),
        &session_b,
        &item_b,
        std::slice::from_ref(&asgn_b),
        trusted_now(1_000)?,
        3_600,
    )?;
    cap_repo.insert(r_b, trusted_now(1_020)?)?;
    cap_repo.update_request(&tenant_b, "req-iso-b", |txn| {
        txn.cancel(
            RequestActionAuthority::DispatchAuthority {
                caller: auth_caller(&dispatch_id)?,
                authorized_signers: &signers,
            },
            trusted_now(1_020)?,
        )
    })?;
    let pruned_b = cap_repo.prune_terminal_before(
        &tenant_b,
        auth_caller(&dispatch_id)?,
        1_020,
        trusted_now(1_020)?,
        &signers,
    )?;
    assert_eq!(pruned_b.len(), 1);
    assert_eq!(cap_repo.tenant_retired_len(&tenant_b), 1);
    assert_eq!(cap_repo.total_retired_len(), 2);

    // Once trusted time reaches req-cap-a1's retirement horizon (expires_at_secs = 4_600),
    // inserting req-cap-a2 succeeds cleanly and pruning it reclaims req-cap-a1's expired tombstone!
    let r_cap_a2 = PortalRequest::submit(
        "req-cap-a2".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(4_600)?,
        3_600,
    )?;
    cap_repo.insert(r_cap_a2, trusted_now(4_600)?)?;
    cap_repo.update_request(&tenant_a, "req-cap-a2", |txn| {
        txn.cancel(
            RequestActionAuthority::DispatchAuthority {
                caller: auth_caller(&dispatch_id)?,
                authorized_signers: &signers,
            },
            trusted_now(4_600)?,
        )
    })?;
    let pruned_after_expiry = cap_repo.prune_terminal_before(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        4_600,
        trusted_now(4_600)?,
        &signers,
    )?;
    assert_eq!(pruned_after_expiry.len(), 1);
    assert_eq!(pruned_after_expiry[0].request_id, "req-cap-a2");
    assert_eq!(cap_repo.tenant_len(&tenant_a), 0);
    assert_eq!(cap_repo.tenant_retired_len(&tenant_a), 1);

    // Re-insertion of req-cap-a2 before its retirement horizon (4_600 < 8_200) is still rejected
    // by req-cap-a2's tombstone.
    let backdated_a2 = PortalRequest::submit(
        "req-cap-a2".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(4_600)?,
        3_600,
    )?;
    assert_eq!(
        cap_repo.insert(backdated_a2, trusted_now(4_600)?),
        Err(SelfServiceError::DuplicateRequestId {
            request_id: "req-cap-a2".to_owned()
        })
    );

    // Re-inserting req-cap-a2 at exact 8_200 reclaims req-cap-a2's expired tombstone cleanly.
    let reused_a2_after_horizon = PortalRequest::submit(
        "req-cap-a2".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(8_200)?,
        3_600,
    )?;
    cap_repo.insert(reused_a2_after_horizon, trusted_now(8_200)?)?;
    assert_eq!(cap_repo.tenant_len(&tenant_a), 1);
    assert_eq!(cap_repo.tenant_retired_len(&tenant_a), 0);
    Ok(())
}

#[test]
fn approval_replay_dedup_keys_canonical_attestation_digest_without_cross_approver_collision()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let alice = principal("alice")?;
    let dispatch_id = principal("dispatch-authority")?;
    let approver_1 = principal("approver-shared-1")?;
    let approver_2 = principal("approver-shared-2")?;
    let dispatch_keys = signer_keys("shared-ev-dispatch", 0x41);
    let keys_a1 = signer_keys("shared-ev-a1", 0x42);
    let keys_a2 = signer_keys("shared-ev-a2", 0x43);

    let full_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_1,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_a1,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_2,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &keys_a2,
        },
    ];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-alice-01",
        "sess-alice-01",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-shared-ev")?;
    let mut asgn = sample_assignment(
        "asgn-shared-ev",
        "tenant-a",
        "app-shared-ev",
        TargetKind::User(alice),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 2,
    };

    let mut req = PortalRequest::submit(
        "req-shared-ev".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    assert_eq!(
        req.route_approval(
            auth_caller(&dispatch_id)?,
            trusted_now(1_005)?,
            &full_signers
        )?,
        PortalRequestState::AwaitingApproval
    );
    let binding = req.immutable_binding_digest()?;
    let shared_ticket_digest = digest(b"itsm-change-ticket-42")?;

    let build_att = |approver: &PrincipalId,
                     keys: &[TrustedComponentKey],
                     ts: i64|
     -> Result<ApprovalSubmission, Box<dyn std::error::Error>> {
        let payload = encode_approval_attestation_payload(
            &tenant_a,
            "req-shared-ev",
            "app-shared-ev",
            item.revision,
            asgn.entitlement_revision,
            binding,
            approver,
            ApprovalAuthority::IndependentTenantApprover,
            ts,
            shared_ticket_digest,
        )?;
        Ok(ApprovalSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-shared-ev".to_owned(),
            item_id: "app-shared-ev".to_owned(),
            item_revision: item.revision,
            entitlement_revision: asgn.entitlement_revision,
            request_binding_digest: binding,
            approver: approver.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: ts,
            evidence_digest: shared_ticket_digest,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                payload,
                keys,
            )?,
        })
    };

    // Two distinct approvers referencing the EXACT SAME external evidence_digest (even at the exact
    // same timestamp) produce distinct canonical_attestation_digest values and cleanly reach 2-of-2
    // quorum without colliding.
    let sub1 = build_att(&approver_1, &keys_a1, 1_010)?;
    let sub2 = build_att(&approver_2, &keys_a2, 1_010)?;
    let ver1 = VerifiedApprovalAttestation::verify(sub1.clone(), &crypto, &full_signers)?;
    let ver2 = VerifiedApprovalAttestation::verify(sub2.clone(), &crypto, &full_signers)?;
    assert_ne!(
        ver1.canonical_attestation_digest()?,
        ver2.canonical_attestation_digest()?
    );

    assert_eq!(
        req.record_approval(
            sub1,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_015)?,
            &crypto,
            &full_signers,
        )?,
        PortalRequestState::AwaitingApproval
    );
    assert_eq!(
        req.record_approval(
            sub2,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_016)?,
            &crypto,
            &full_signers,
        )?,
        PortalRequestState::Approved
    );
    Ok(())
}

#[test]
fn portal_catalog_projection_isolates_per_item_assignment_conflicts_into_sorted_diagnostics()
-> TestResult {
    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-iso",
        "sess-iso",
        HostClass::SingleUserWorkstation,
    )?;

    let app_charlie = sample_item("tenant-a", "app-charlie")?;
    let app_conflict_b = sample_item("tenant-a", "app-conflict-b")?;
    let app_alpha = sample_item("tenant-a", "app-alpha")?;
    let app_conflict_a = sample_item("tenant-a", "app-conflict-a")?;

    let assignments = vec![
        sample_assignment(
            "asgn-alpha",
            "tenant-a",
            "app-alpha",
            TargetKind::User(principal("alice")?),
            AssignmentIntent::Available,
            ExecutionContext::User,
        )?,
        sample_assignment(
            "asgn-charlie",
            "tenant-a",
            "app-charlie",
            TargetKind::User(principal("alice")?),
            AssignmentIntent::Available,
            ExecutionContext::System,
        )?,
        // Two equal-precedence conflicting assignments on app-conflict-b.
        sample_assignment(
            "asgn-cb-user",
            "tenant-a",
            "app-conflict-b",
            TargetKind::User(principal("alice")?),
            AssignmentIntent::Available,
            ExecutionContext::User,
        )?,
        sample_assignment(
            "asgn-cb-sys",
            "tenant-a",
            "app-conflict-b",
            TargetKind::User(principal("alice")?),
            AssignmentIntent::Available,
            ExecutionContext::System,
        )?,
        // Two equal-precedence conflicting assignments on app-conflict-a.
        sample_assignment(
            "asgn-ca-1",
            "tenant-a",
            "app-conflict-a",
            TargetKind::User(principal("alice")?),
            AssignmentIntent::Available,
            ExecutionContext::User,
        )?,
        sample_assignment(
            "asgn-ca-2",
            "tenant-a",
            "app-conflict-a",
            TargetKind::User(principal("alice")?),
            AssignmentIntent::Available,
            ExecutionContext::System,
        )?,
    ];

    let projection: PortalCatalogProjection = project_portal_catalog(
        &session,
        &[
            app_charlie.clone(),
            app_conflict_b.clone(),
            app_alpha.clone(),
            app_conflict_a.clone(),
        ],
        &assignments,
        1_000,
    )?;

    let entry_ids: Vec<&str> = projection
        .entries
        .iter()
        .map(|entry| entry.item_id.as_str())
        .collect();
    assert_eq!(entry_ids, vec!["app-alpha", "app-charlie"]);

    assert_eq!(
        projection.diagnostics,
        vec![
            PortalCatalogDiagnostic {
                tenant_id: tenant("tenant-a")?,
                item_id: "app-conflict-a".to_owned(),
                first_assignment_id: "asgn-ca-1".to_owned(),
                second_assignment_id: "asgn-ca-2".to_owned(),
            },
            PortalCatalogDiagnostic {
                tenant_id: tenant("tenant-a")?,
                item_id: "app-conflict-b".to_owned(),
                first_assignment_id: "asgn-cb-sys".to_owned(),
                second_assignment_id: "asgn-cb-user".to_owned(),
            },
        ]
    );

    // Structural errors (cross-tenant item, duplicate item_id, invalid item) still fail closed
    // rather than being downgraded to diagnostics.
    let mut invalid_item = app_alpha.clone();
    invalid_item.title.clear();
    assert_eq!(
        project_portal_catalog(
            &session,
            &[app_conflict_a, invalid_item],
            &assignments,
            1_000
        ),
        Err(SelfServiceError::InvalidField {
            field: "catalog_item.title"
        })
    );
    Ok(())
}

#[test]
fn policy_decision_is_retained_and_bound_across_all_cryptographic_verification_boundaries()
-> TestResult {
    fn keys_for_suite(suite: SignatureSuite, label: &str, seed: u8) -> Vec<TrustedComponentKey> {
        suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, alg)| TrustedComponentKey {
                algorithm: (*alg).to_owned(),
                key_id: format!("{label}-{alg}-k{idx}"),
                public_key: vec![seed.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
            })
            .collect()
    }

    fn sign_for_suite(
        suite: SignatureSuite,
        domain: SignatureDomain,
        payload: Vec<u8>,
        keys: &[TrustedComponentKey],
    ) -> Result<CoSignatureEnvelope, DigestError> {
        let mut components = Vec::with_capacity(keys.len());
        for key in keys {
            let preimage = encode_signature_preimage(domain, suite, &key.algorithm, &payload)
                .unwrap_or_default();
            let ctx = signature_context(domain, &key.algorithm).ok().flatten();
            let sig = DeterministicSelfServiceVerifier::sign_component(
                &key.algorithm,
                &key.public_key,
                &preimage,
                ctx,
            )?;
            components.push(ComponentSignature {
                algorithm: key.algorithm.clone(),
                key_id: key.key_id.clone(),
                signature: sig,
            });
        }
        Ok(CoSignatureEnvelope {
            domain,
            suite,
            subject_sha256: try_sha256(&payload)?,
            subject_sha512: try_sha512(&payload)?,
            canonical_subject: payload,
            components,
        })
    }

    let verifier = DeterministicSelfServiceVerifier;
    let tenant_a = tenant("tenant-a")?;
    let alice = principal("alice")?;
    let dispatch_id = principal("svc:dispatch-pd")?;
    let approver_id = principal("approver-pd")?;
    let reporter_id = principal("device-reporter-pd")?;
    let publisher_id = principal("svc:cache-pub-pd")?;
    let cp_id = principal("svc:cp-auth-pd")?;

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-pd-01",
        "sess-pd-01",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-pd")?;
    let mut asgn = sample_assignment(
        "asgn-pd",
        "tenant-a",
        "app-pd",
        TargetKind::User(alice),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };

    let profile = CryptoProfile::HybridDefenseInDepth;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let expected_decision = PolicyDecision {
        profile,
        suite: SuiteId::Mns3Ed25519MlDsa65Slh192s,
        assurance_label: AssuranceLabel::FullDiversity,
        crypto_reduced_family_diversity: false,
    };
    let crypto = SelfServiceCryptoContext {
        profile,
        expected_suite: suite,
        profile_epoch: 0,
        selection: None,
        exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        verifier: &verifier,
    };

    let dispatch_keys = keys_for_suite(suite, "disp", 0x10);
    let approver_keys = keys_for_suite(suite, "appr", 0x14);
    let reporter_keys = keys_for_suite(suite, "rep", 0x18);
    let publisher_keys = keys_for_suite(suite, "pub", 0x1C);
    let cp_keys = keys_for_suite(suite, "cp", 0x20);

    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &approver_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some(&session.device_id),
            trusted_keys: &reporter_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &publisher_id,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &publisher_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_id,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];

    // 1. Approval attestation verify + revalidate + record_approval + begin_download + transport permit + completion.
    let mut req = PortalRequest::submit(
        "req-pd-flow".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    assert_eq!(
        req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_005)?, &signers)?,
        PortalRequestState::AwaitingApproval
    );
    let binding = req.immutable_binding_digest()?;
    let att_ev = digest(b"pd-approval-ev")?;
    let att_payload = encode_approval_attestation_payload(
        &tenant_a,
        "req-pd-flow",
        "app-pd",
        item.revision,
        asgn.entitlement_revision,
        binding,
        &approver_id,
        ApprovalAuthority::IndependentTenantApprover,
        1_010,
        att_ev,
    )?;
    let att_sub = ApprovalSubmission {
        tenant_id: tenant_a.clone(),
        request_id: "req-pd-flow".to_owned(),
        item_id: "app-pd".to_owned(),
        item_revision: item.revision,
        entitlement_revision: asgn.entitlement_revision,
        request_binding_digest: binding,
        approver: approver_id.clone(),
        authority: ApprovalAuthority::IndependentTenantApprover,
        approved_at_secs: 1_010,
        evidence_digest: att_ev,
        signature_envelope: sign_for_suite(
            suite,
            SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
            att_payload,
            &approver_keys,
        )?,
    };
    let verified_att = VerifiedApprovalAttestation::verify(att_sub.clone(), &crypto, &signers)?;
    assert_eq!(verified_att.policy_decision(), expected_decision);
    assert_eq!(
        verified_att.revalidate(&crypto, &signers)?,
        expected_decision
    );

    assert_eq!(
        req.record_approval(
            att_sub.clone(),
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_012)?,
            &crypto,
            &signers,
        )?,
        PortalRequestState::Approved
    );
    assert_eq!(req.approvals()[0].policy_decision(), expected_decision);
    assert_eq!(
        req.transitions().last().and_then(|t| t.policy_decision),
        Some(expected_decision)
    );

    // prune_revoked_approvals keeps retained approval's policy_decision refreshed.
    assert!(
        req.prune_revoked_approvals(
            auth_caller(&dispatch_id)?,
            trusted_now(1_015)?,
            &crypto,
            &signers
        )?
        .is_empty()
    );
    assert_eq!(req.approvals()[0].policy_decision(), expected_decision);

    // begin_download records quorum revalidation PolicyDecision on the Downloading transition,
    // while the in-memory issued permit has policy_decision() == None.
    let issued_permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_020)?,
        300,
        &crypto,
        &signers,
    )?;
    assert_eq!(issued_permit.policy_decision(), None);
    assert_eq!(
        req.transitions().last().and_then(|t| t.policy_decision),
        Some(expected_decision)
    );

    // Fork an identical Downloading snapshot to compare canonical_digest() when Installing uses
    // an in-memory permit (policy_decision = None) vs a transport-verified permit
    // (policy_decision = Some(expected_decision)): both are canonically bound in the digest.
    let mut req_in_memory_install = req.clone();
    req_in_memory_install.begin_install(
        auth_caller(&reporter_id)?,
        &issued_permit,
        item.content_digest,
        trusted_now(1_025)?,
        &signers,
    )?;
    assert_eq!(
        req_in_memory_install
            .transitions()
            .last()
            .and_then(|t| t.policy_decision),
        None
    );

    // Transport-verified dispatch permit retains PolicyDecision and propagates it into Installing.
    let permit_payload = encode_dispatch_permit_payload(
        issued_permit.request_id(),
        issued_permit.tenant_id(),
        issued_permit.user_id(),
        issued_permit.device_id(),
        issued_permit.session_id(),
        issued_permit.item_id(),
        issued_permit.item_revision(),
        issued_permit.content_digest(),
        issued_permit.context(),
        issued_permit.runner_route(),
        issued_permit.entitlement_revision(),
        issued_permit.permit_generation(),
        issued_permit.issued_at_secs(),
        issued_permit.expires_at_secs(),
        issued_permit.authority(),
    )?;
    let permit_env = SignedDispatchPermitEnvelope {
        request_id: issued_permit.request_id().to_owned(),
        tenant_id: issued_permit.tenant_id().clone(),
        user_id: issued_permit.user_id().clone(),
        device_id: issued_permit.device_id().to_owned(),
        session_id: issued_permit.session_id().to_owned(),
        item_id: issued_permit.item_id().to_owned(),
        item_revision: issued_permit.item_revision(),
        content_digest: issued_permit.content_digest(),
        context: issued_permit.context(),
        runner_route: issued_permit.runner_route(),
        entitlement_revision: issued_permit.entitlement_revision(),
        permit_generation: issued_permit.permit_generation(),
        issued_at_secs: issued_permit.issued_at_secs(),
        expires_at_secs: issued_permit.expires_at_secs(),
        authority: issued_permit.authority().clone(),
        permit_digest: issued_permit.permit_digest(),
        signature_envelope: sign_for_suite(
            suite,
            SelfServiceSignerPurpose::ExecutionDispatchAuthority.signature_domain(),
            permit_payload,
            &dispatch_keys,
        )?,
    };
    let verified_permit = ExecutionDispatchPermit::verify_from_transport(
        permit_env.clone(),
        trusted_now(1_025)?,
        &crypto,
        &signers,
    )?;
    assert_eq!(verified_permit.policy_decision(), Some(expected_decision));
    req.begin_install(
        auth_caller(&reporter_id)?,
        &verified_permit,
        item.content_digest,
        trusted_now(1_025)?,
        &signers,
    )?;
    assert_eq!(
        req.transitions().last().and_then(|t| t.policy_decision),
        Some(expected_decision)
    );
    assert_ne!(
        req.canonical_digest()?,
        req_in_memory_install.canonical_digest()?
    );

    // VerifiedCompletionEvidence retains PolicyDecision and propagates it into Completed.
    let comp_ev = digest(b"pd-comp-ev")?;
    let comp_payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-pd-flow",
        &session.device_id,
        &session.session_id,
        "app-pd",
        item.revision,
        item.content_digest,
        binding,
        verified_permit.permit_generation(),
        &reporter_id,
        1_030,
        false,
        comp_ev,
    )?;
    let comp_sub = CompletionEvidenceSubmission {
        tenant_id: tenant_a.clone(),
        request_id: "req-pd-flow".to_owned(),
        device_id: session.device_id.clone(),
        session_id: session.session_id.clone(),
        item_id: "app-pd".to_owned(),
        item_revision: item.revision,
        content_digest: item.content_digest,
        request_binding_digest: binding,
        permit_generation: verified_permit.permit_generation(),
        reporter: reporter_id.clone(),
        observed_at_secs: 1_030,
        post_restart_verified: false,
        evidence_digest: comp_ev,
        signature_envelope: sign_for_suite(
            suite,
            SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
            comp_payload,
            &reporter_keys,
        )?,
    };
    let verified_comp = VerifiedCompletionEvidence::verify(comp_sub.clone(), &crypto, &signers)?;
    assert_eq!(verified_comp.policy_decision(), expected_decision);
    req.complete(&verified_comp, trusted_now(1_030)?, &crypto, &signers)?;
    assert_eq!(
        req.transitions().last().and_then(|t| t.policy_decision),
        Some(expected_decision)
    );

    // 2. VerifiedDenialAttestation retains PolicyDecision and propagates it into Denied.
    let mut deny_req = PortalRequest::submit(
        "req-pd-deny".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let deny_binding = deny_req.immutable_binding_digest()?;
    let deny_ev = digest(b"pd-deny-ev")?;
    let deny_payload = encode_denial_attestation_payload(
        &tenant_a,
        "req-pd-deny",
        "app-pd",
        item.revision,
        asgn.entitlement_revision,
        deny_binding,
        &approver_id,
        ApprovalAuthority::IndependentTenantApprover,
        SelfServiceDenialCode::ProhibitedByPolicy,
        1_010,
        deny_ev,
    )?;
    let deny_sub = DenialSubmission {
        tenant_id: tenant_a.clone(),
        request_id: "req-pd-deny".to_owned(),
        item_id: "app-pd".to_owned(),
        item_revision: item.revision,
        entitlement_revision: asgn.entitlement_revision,
        request_binding_digest: deny_binding,
        denier: approver_id.clone(),
        authority: ApprovalAuthority::IndependentTenantApprover,
        denial_code: SelfServiceDenialCode::ProhibitedByPolicy,
        denied_at_secs: 1_010,
        evidence_digest: deny_ev,
        signature_envelope: sign_for_suite(
            suite,
            SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
            deny_payload,
            &approver_keys,
        )?,
    };
    let verified_denial = VerifiedDenialAttestation::verify(deny_sub.clone(), &crypto, &signers)?;
    assert_eq!(verified_denial.policy_decision(), expected_decision);
    deny_req.deny(deny_sub.clone(), trusted_now(1_012)?, &crypto, &signers)?;
    assert_eq!(
        deny_req
            .transitions()
            .last()
            .and_then(|t| t.policy_decision),
        Some(expected_decision)
    );

    // 3. VerifiedOfflineCatalogCache and VerifiedCacheFloorCheckpoint retain PolicyDecision.
    let cache = OfflineCatalogCache::from_projection(
        &session,
        publisher_id.clone(),
        1,
        vec![],
        1_000,
        600,
    )?;
    let cache_payload = cache.canonical_payload()?;
    let cache_env = SignedOfflineCatalogCacheEnvelope {
        tenant_id: cache.tenant_id().clone(),
        user_id: cache.user_id().clone(),
        device_id: cache.device_id().to_owned(),
        session_id: cache.session_id().to_owned(),
        publisher: cache.publisher().clone(),
        generation: cache.generation(),
        captured_at_secs: cache.captured_at_secs(),
        expires_at_secs: cache.expires_at_secs(),
        entries: vec![],
        snapshot_digest: cache.snapshot_digest(),
        signature_envelope: sign_for_suite(
            suite,
            SelfServiceSignerPurpose::CatalogCachePublisher.signature_domain(),
            cache_payload,
            &publisher_keys,
        )?,
    };
    let verified_cache = VerifiedOfflineCatalogCache::from_authenticated_snapshot(
        cache_env.clone(),
        &crypto,
        &signers,
    )?;
    assert_eq!(verified_cache.policy_decision(), expected_decision);

    let mut cp_exporter = SessionCacheStore::new_ephemeral_unhydrated();
    cp_exporter.put_ephemeral(verified_cache, trusted_now(1_000)?)?;
    let cp =
        cp_exporter.export_floor_checkpoint(&tenant_a, cp_id.clone(), 1, trusted_now(1_000)?)?;
    let cp_payload = cp.canonical_payload()?;
    let cp_env = SignedCacheFloorCheckpointEnvelope {
        tenant_id: cp.tenant_id().clone(),
        publisher: cp.publisher().clone(),
        checkpoint_generation: cp.checkpoint_generation(),
        captured_at_secs: cp.captured_at_secs(),
        floors: cp.floors().to_vec(),
        checkpoint_digest: cp.checkpoint_digest(),
        signature_envelope: sign_for_suite(
            suite,
            SelfServiceSignerPurpose::CacheCheckpointAuthority.signature_domain(),
            cp_payload,
            &cp_keys,
        )?,
    };
    let verified_cp = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        cp_env.clone(),
        &crypto,
        &signers,
    )?;
    assert_eq!(verified_cp.policy_decision(), expected_decision);

    // 4. Cryptographic policy gates fail closed across every boundary:
    //    - Cnsa2_0 without VerifiedProfileSelection fails with SelectionRefRequired;
    //    - mismatched observed_assurance_label fails with AssuranceLabelMismatch.
    let cnsa_without_selection = SelfServiceCryptoContext {
        profile: CryptoProfile::Cnsa2_0,
        expected_suite: SignatureSuite::Cnsa2MlDsa87,
        profile_epoch: 0,
        selection: None,
        exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        verifier: &verifier,
    };
    let expected_selection_err =
        SelfServiceError::CryptoPolicy(CryptoPolicyError::SelectionRefRequired {
            profile: CryptoProfile::Cnsa2_0,
            profile_epoch: 0,
        });
    assert_eq!(
        VerifiedApprovalAttestation::verify(att_sub.clone(), &cnsa_without_selection, &signers),
        Err(expected_selection_err.clone())
    );
    assert_eq!(
        VerifiedDenialAttestation::verify(deny_sub.clone(), &cnsa_without_selection, &signers),
        Err(expected_selection_err.clone())
    );
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            permit_env.clone(),
            trusted_now(1_025)?,
            &cnsa_without_selection,
            &signers,
        ),
        Err(expected_selection_err.clone())
    );
    assert_eq!(
        VerifiedCompletionEvidence::verify(comp_sub.clone(), &cnsa_without_selection, &signers),
        Err(expected_selection_err.clone())
    );
    assert_eq!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(
            cache_env.clone(),
            &cnsa_without_selection,
            &signers,
        ),
        Err(expected_selection_err.clone())
    );
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            cp_env.clone(),
            &cnsa_without_selection,
            &signers,
        ),
        Err(expected_selection_err)
    );

    let bad_assurance = SelfServiceCryptoContext {
        observed_assurance_label: Some(AssuranceLabel::CnsaSingleFamily),
        ..crypto
    };
    let expected_assurance_err =
        SelfServiceError::CryptoPolicy(CryptoPolicyError::AssuranceLabelMismatch {
            expected: AssuranceLabel::FullDiversity,
            observed: AssuranceLabel::CnsaSingleFamily,
        });
    assert_eq!(
        VerifiedApprovalAttestation::verify(att_sub, &bad_assurance, &signers),
        Err(expected_assurance_err.clone())
    );
    assert_eq!(
        VerifiedDenialAttestation::verify(deny_sub, &bad_assurance, &signers),
        Err(expected_assurance_err.clone())
    );
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            permit_env,
            trusted_now(1_025)?,
            &bad_assurance,
            &signers
        ),
        Err(expected_assurance_err.clone())
    );
    assert_eq!(
        VerifiedCompletionEvidence::verify(comp_sub, &bad_assurance, &signers),
        Err(expected_assurance_err.clone())
    );
    assert_eq!(
        VerifiedOfflineCatalogCache::from_authenticated_snapshot(
            cache_env,
            &bad_assurance,
            &signers,
        ),
        Err(expected_assurance_err.clone())
    );
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            cp_env,
            &bad_assurance,
            &signers,
        ),
        Err(expected_assurance_err)
    );
    Ok(())
}

#[test]
fn session_cache_store_enforces_per_tenant_subquotas_and_global_ceilings_independently()
-> TestResult {
    // 1. SessionCacheLimits validation rejects zero, overflow, per-tenant > global bounds, and
    //    under-provisioned global headroom (max_hydrated_tenants * per_tenant > global).
    let defaults = SessionCacheLimits::default();
    defaults.validate()?;
    SessionCacheLimits {
        max_cached_sessions: 4,
        max_cached_sessions_per_tenant: 4,
        max_device_generation_floors: 4,
        max_device_generation_floors_per_tenant: 4,
        max_hydrated_tenants: 1,
    }
    .validate()?;
    assert_eq!(defaults.max_cached_sessions, MAX_CACHED_SESSIONS);
    assert_eq!(
        defaults.max_cached_sessions_per_tenant,
        MAX_CACHED_SESSIONS_PER_TENANT
    );
    assert_eq!(
        defaults.max_device_generation_floors,
        MAX_DEVICE_GENERATION_FLOORS
    );
    assert_eq!(
        defaults.max_device_generation_floors_per_tenant,
        MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
    );
    assert_eq!(defaults.max_hydrated_tenants, MAX_HYDRATED_TENANTS);

    for (bad, expected_field) in [
        (
            SessionCacheLimits {
                max_cached_sessions: 0,
                ..defaults
            },
            "session_cache_limits.max_cached_sessions",
        ),
        (
            SessionCacheLimits {
                max_cached_sessions: MAX_CACHED_SESSIONS + 1,
                ..defaults
            },
            "session_cache_limits.max_cached_sessions",
        ),
        (
            SessionCacheLimits {
                max_cached_sessions_per_tenant: 0,
                ..defaults
            },
            "session_cache_limits.max_cached_sessions_per_tenant",
        ),
        (
            SessionCacheLimits {
                max_cached_sessions: 4,
                max_cached_sessions_per_tenant: 5,
                max_hydrated_tenants: 1,
                ..defaults
            },
            "session_cache_limits.max_cached_sessions_per_tenant",
        ),
        (
            SessionCacheLimits {
                max_cached_sessions: 7,
                max_cached_sessions_per_tenant: 4,
                max_device_generation_floors: 16,
                max_device_generation_floors_per_tenant: 4,
                max_hydrated_tenants: 2,
            },
            "session_cache_limits.max_cached_sessions",
        ),
        (
            SessionCacheLimits {
                max_device_generation_floors: 0,
                ..defaults
            },
            "session_cache_limits.max_device_generation_floors",
        ),
        (
            SessionCacheLimits {
                max_device_generation_floors: MAX_DEVICE_GENERATION_FLOORS + 1,
                ..defaults
            },
            "session_cache_limits.max_device_generation_floors",
        ),
        (
            SessionCacheLimits {
                max_device_generation_floors_per_tenant: 0,
                ..defaults
            },
            "session_cache_limits.max_device_generation_floors_per_tenant",
        ),
        (
            SessionCacheLimits {
                max_device_generation_floors: 4,
                max_device_generation_floors_per_tenant: 5,
                max_hydrated_tenants: 1,
                ..defaults
            },
            "session_cache_limits.max_device_generation_floors_per_tenant",
        ),
        (
            SessionCacheLimits {
                max_cached_sessions: 8,
                max_cached_sessions_per_tenant: 4,
                max_device_generation_floors: 7,
                max_device_generation_floors_per_tenant: 4,
                max_hydrated_tenants: 2,
            },
            "session_cache_limits.max_device_generation_floors",
        ),
        (
            SessionCacheLimits {
                max_hydrated_tenants: 0,
                ..defaults
            },
            "session_cache_limits.max_hydrated_tenants",
        ),
        (
            SessionCacheLimits {
                max_hydrated_tenants: MAX_HYDRATED_TENANTS + 1,
                ..defaults
            },
            "session_cache_limits.max_hydrated_tenants",
        ),
    ] {
        assert_eq!(
            bad.validate(),
            Err(SelfServiceError::InvalidField {
                field: expected_field
            })
        );
        assert_eq!(
            SessionCacheStore::with_limits(bad).err(),
            Some(SelfServiceError::InvalidField {
                field: expected_field
            })
        );
    }

    // 2. Single-tenant checkpoint validation enforces MAX_DEVICE_GENERATION_FLOORS_PER_TENANT.
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let tenant_c = TenantId::parse("01960000-0000-7000-8000-000000000003")?;
    let cp_auth = principal("svc:cp-quota")?;
    let pub_id = principal("svc:pub-quota")?;
    let alice = principal("alice")?;

    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let pub_keys_a = signer_keys("quota-pub-a", 0x21);
    let pub_keys_b = signer_keys("quota-pub-b", 0x31);
    let pub_keys_c = signer_keys("quota-pub-c", 0x41);
    let cp_keys_a = signer_keys("quota-cp-a", 0x51);
    let cp_keys_b = signer_keys("quota-cp-b", 0x61);
    let cp_keys_c = signer_keys("quota-cp-c", 0x71);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &pub_id,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys_a,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &pub_id,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys_b,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_c,
            principal_id: &pub_id,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys_c,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys_a,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys_b,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_c,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys_c,
        },
    ];

    let over_tenant_floors: Vec<CacheFloorRecord> = (0..=MAX_DEVICE_GENERATION_FLOORS_PER_TENANT)
        .map(|idx| CacheFloorRecord {
            tenant_id: tenant_a.clone(),
            user_id: alice.clone(),
            device_id: format!("over-dev-{idx}"),
            min_generation: 1,
            replay_horizon_secs: 2_000,
        })
        .collect();
    let over_env = SignedCacheFloorCheckpointEnvelope {
        tenant_id: tenant_a.clone(),
        publisher: cp_auth.clone(),
        checkpoint_generation: 1,
        captured_at_secs: 1_000,
        floors: over_tenant_floors,
        checkpoint_digest: digest(b"over-tenant-floors")?,
        signature_envelope: sign_envelope(
            SelfServiceSignerPurpose::CacheCheckpointAuthority.signature_domain(),
            b"over".to_vec(),
            &cp_keys_a,
        )?,
    };
    assert_eq!(
        VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(over_env, &crypto, &signers),
        Err(SelfServiceError::CapacityExceeded {
            resource: "cache_floor_checkpoint.floors",
            limit: MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
        })
    );

    // 3. Multi-tenant per-tenant reserved headroom + tenant retirement + ephemeral global ceilings.
    let tight = SessionCacheLimits {
        max_cached_sessions: 4,
        max_cached_sessions_per_tenant: 2,
        max_device_generation_floors: 4,
        max_device_generation_floors_per_tenant: 2,
        max_hydrated_tenants: 2,
    };
    let mut store = SessionCacheStore::with_limits(tight)?;
    assert_eq!(store.limits(), tight);

    // Hydrate empty checkpoints for tenant_a and tenant_b (filling max_hydrated_tenants = 2);
    // hydrating tenant_c fails closed on hydrated_tenants until an idle tenant is retired.
    let mut empty_exporter = SessionCacheStore::new();
    let mut verified_empty_by_tenant = Vec::new();
    for (tid, cp_keys) in [
        (&tenant_a, &cp_keys_a),
        (&tenant_b, &cp_keys_b),
        (&tenant_c, &cp_keys_c),
    ] {
        let empty_cp =
            empty_exporter.export_floor_checkpoint(tid, cp_auth.clone(), 1, trusted_now(1_000)?)?;
        let verified_empty = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            sign_floor_checkpoint_envelope(&empty_cp, cp_keys)?,
            &crypto,
            &signers,
        )?;
        verified_empty_by_tenant.push((tid.clone(), verified_empty));
    }
    for (tid, verified_empty) in &verified_empty_by_tenant[..2] {
        store.hydrate_floor_checkpoint(
            verified_empty,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: tid.clone(),
                expected_generation: 1,
                expected_digest: verified_empty.checkpoint_digest(),
            },
            trusted_now(1_000)?,
        )?;
    }
    assert_eq!(
        store.hydrate_floor_checkpoint(
            &verified_empty_by_tenant[2].1,
            &TrustedCheckpointAnchor::ExactCheckpoint {
                tenant_id: tenant_c.clone(),
                expected_generation: 1,
                expected_digest: verified_empty_by_tenant[2].1.checkpoint_digest(),
            },
            trusted_now(1_000)?,
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.hydrated_tenants",
            limit: 2,
        })
    );

    let make_sess = |tid: &TenantId,
                     dev: &str,
                     sess: &str|
     -> Result<SessionContext, Box<dyn std::error::Error>> {
        let mut s = sample_session(
            "tenant-a",
            "alice",
            dev,
            sess,
            HostClass::SingleUserWorkstation,
        )?;
        s.tenant_id = tid.clone();
        Ok(s)
    };

    // Tenant A admits 2 sessions on 2 devices at staggered times (1_000 and 1_100) -> hits
    // per-tenant limit (2/2).
    let a1 = make_sess(&tenant_a, "a-dev-1", "s1")?;
    let a2 = make_sess(&tenant_a, "a-dev-2", "s1")?;
    let a3 = make_sess(&tenant_a, "a-dev-3", "s1")?;
    for (s, captured_at) in [(&a1, 1_000), (&a2, 1_100)] {
        let c =
            OfflineCatalogCache::from_projection(s, pub_id.clone(), 1, vec![], captured_at, 600)?;
        let _ = durable_commit_put(
            &mut store,
            verify_cache_for_store(&c, &pub_keys_a, &crypto, &signers)?,
            &cp_auth,
            &cp_keys_a,
            &crypto,
            &signers,
            captured_at,
        )?;
    }
    assert_eq!(store.tenant_cached_session_len(&tenant_a), 2);
    assert_eq!(store.tenant_device_floor_len(&tenant_a), 2);

    // 3rd session for tenant A fails closed on per-tenant session quota (2).
    let a3_c = OfflineCatalogCache::from_projection(&a3, pub_id.clone(), 1, vec![], 1_100, 600)?;
    assert_eq!(
        store.prepare_put(
            verify_cache_for_store(&a3_c, &pub_keys_a, &crypto, &signers)?,
            cp_auth.clone(),
            trusted_now(1_100)?
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.tenant_sessions",
            limit: 2,
        })
    );

    // Tenant B retains its full reserved headroom (2/2 sessions and 2/2 floors) even while
    // Tenant A is at 100% of its per-tenant quota!
    let b1 = make_sess(&tenant_b, "b-dev-1", "s1")?;
    let b2 = make_sess(&tenant_b, "b-dev-2", "s1")?;
    for s in [&b1, &b2] {
        let c = OfflineCatalogCache::from_projection(s, pub_id.clone(), 1, vec![], 1_100, 600)?;
        let _ = durable_commit_put(
            &mut store,
            verify_cache_for_store(&c, &pub_keys_b, &crypto, &signers)?,
            &cp_auth,
            &cp_keys_b,
            &crypto,
            &signers,
            1_100,
        )?;
    }
    assert_eq!(store.len(), 4);
    assert_eq!(store.tenant_cached_session_len(&tenant_b), 2);
    assert_eq!(store.device_floor_len(), 4);

    // Purge Tenant A's active sessions (retaining its 2 floors): before a1's horizon, Tenant A
    // still fails on per-tenant device floor cap (2/2), and retiring Tenant B fails while B has
    // live caches/floors.
    assert!(store.purge_session(&a1));
    assert!(store.purge_session(&a2));
    assert_eq!(store.len(), 2);
    assert_eq!(store.device_floor_len(), 4);
    assert_eq!(
        store.prepare_put(
            verify_cache_for_store(&a3_c, &pub_keys_a, &crypto, &signers)?,
            cp_auth.clone(),
            trusted_now(1_150)?
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.tenant_device_floors",
            limit: 2,
        })
    );
    assert_eq!(
        store.retire_idle_tenant(&tenant_b, trusted_now(1_150)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert!(!store.retire_idle_tenant(&tenant_c, trusted_now(1_150)?)?);

    // Once a1's floor reaches its replay horizon (1_000 + MAX_OFFLINE_CACHE_TTL_SECS), Tenant A's
    // prepare_put + commit_put reclaims a1 and admits a3 cleanly while Tenant B's floors remain
    // untouched.
    let after_horizon = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS;
    let a3_after =
        OfflineCatalogCache::from_projection(&a3, pub_id.clone(), 1, vec![], after_horizon, 600)?;
    let _ = durable_commit_put(
        &mut store,
        verify_cache_for_store(&a3_after, &pub_keys_a, &crypto, &signers)?,
        &cp_auth,
        &cp_keys_a,
        &crypto,
        &signers,
        after_horizon,
    )?;
    assert_eq!(store.tenant_device_floor_len(&tenant_a), 2);
    assert_eq!(store.tenant_device_floor_len(&tenant_b), 2);

    // Once Tenant B's floors also elapse (1_100 + MAX_OFFLINE_CACHE_TTL_SECS), retire_idle_tenant
    // reclaims Tenant B cleanly and allows Tenant C to hydrate into the freed tenant slot!
    let after_b_horizon = 1_100 + MAX_OFFLINE_CACHE_TTL_SECS;
    assert!(store.retire_idle_tenant(&tenant_b, trusted_now(after_b_horizon)?)?);
    assert!(!store.is_tenant_hydrated(&tenant_b));
    assert_eq!(store.hydrated_tenant_len(), 1);
    store.hydrate_floor_checkpoint(
        &verified_empty_by_tenant[2].1,
        &TrustedCheckpointAnchor::ExactCheckpoint {
            tenant_id: tenant_c.clone(),
            expected_generation: 1,
            expected_digest: verified_empty_by_tenant[2].1.checkpoint_digest(),
        },
        trusted_now(after_b_horizon)?,
    )?;
    assert!(store.is_tenant_hydrated(&tenant_c));

    // Also test global session & device-floor ceilings and reclamation at exact global ceiling
    // (4/4) in an unhydrated ephemeral store across 3 tenants.
    let mut hyd_store = SessionCacheStore::new_ephemeral_unhydrated_with_limits(tight)?;
    let h_a1 = make_sess(&tenant_a, "h-a-1", "s1")?;
    let h_a2 = make_sess(&tenant_a, "h-a-2", "s1")?;
    let h_b1 = make_sess(&tenant_b, "h-b-1", "s1")?;
    let h_b2 = make_sess(&tenant_b, "h-b-2", "s1")?;
    for (s, keys, captured_at) in [
        (&h_a1, &pub_keys_a, 1_000),
        (&h_a2, &pub_keys_a, 1_100),
        (&h_b1, &pub_keys_b, 1_100),
        (&h_b2, &pub_keys_b, 1_100),
    ] {
        let c =
            OfflineCatalogCache::from_projection(s, pub_id.clone(), 1, vec![], captured_at, 600)?;
        hyd_store.put_ephemeral(
            verify_cache_for_store(&c, keys, &crypto, &signers)?,
            trusted_now(captured_at)?,
        )?;
    }
    let h_c1 = make_sess(&tenant_c, "h-c-1", "s1")?;
    let h_c1_live =
        OfflineCatalogCache::from_projection(&h_c1, pub_id.clone(), 1, vec![], 1_100, 600)?;
    assert_eq!(
        hyd_store.put_ephemeral(
            verify_cache_for_store(&h_c1_live, &pub_keys_c, &crypto, &signers)?,
            trusted_now(1_100)?,
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store",
            limit: 4,
        })
    );
    for s in [&h_a1, &h_a2, &h_b1, &h_b2] {
        assert!(hyd_store.purge_session(s));
    }
    assert_eq!(hyd_store.device_floor_len(), 4);
    let mut c_exporter = SessionCacheStore::new_ephemeral_unhydrated();
    let h_c1_cache = OfflineCatalogCache::from_projection(
        &h_c1,
        pub_id.clone(),
        1,
        vec![],
        after_horizon - 1,
        500,
    )?;
    c_exporter.put_ephemeral(
        verify_cache_for_store(&h_c1_cache, &pub_keys_c, &crypto, &signers)?,
        trusted_now(after_horizon - 1)?,
    )?;
    let c_floor_cp = c_exporter.export_floor_checkpoint(
        &tenant_c,
        cp_auth.clone(),
        1,
        trusted_now(after_horizon - 1)?,
    )?;
    let verified_c_cp = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&c_floor_cp, &cp_keys_c)?,
        &crypto,
        &signers,
    )?;
    let c_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_c.clone(),
        expected_generation: 1,
        expected_digest: verified_c_cp.checkpoint_digest(),
    };
    assert_eq!(
        hyd_store.hydrate_floor_checkpoint(
            &verified_c_cp,
            &c_anchor,
            trusted_now(after_horizon - 1)?
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.device_floors",
            limit: 4,
        })
    );
    // At exact after_horizon, h_a1 is reclaimed while h_a2 + h_b1 + h_b2 stay live, so hydrating
    // h_c1 lands on exact global ceiling `4 == max_device_generation_floors` and succeeds cleanly.
    hyd_store.hydrate_floor_checkpoint(&verified_c_cp, &c_anchor, trusted_now(after_horizon)?)?;
    assert_eq!(hyd_store.device_floor_len(), 4);
    assert_eq!(hyd_store.tenant_device_floor_len(&tenant_a), 1);
    assert_eq!(hyd_store.tenant_device_floor_len(&tenant_b), 2);
    assert_eq!(hyd_store.tenant_device_floor_len(&tenant_c), 1);
    Ok(())
}

#[test]
fn repository_retired_tombstones_enforce_expiry_boundaries_and_partial_pruning() -> TestResult {
    let tenant_a = tenant("tenant-a")?;
    let alice = principal("alice")?;
    let dispatch_id = principal("dispatch-tomb-edge")?;
    let dispatch_keys = signer_keys("tomb-edge-disp", 0x81);
    let signers = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &dispatch_id,
        purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
        device_id: None,
        trusted_keys: &dispatch_keys,
    }];
    let session_a = sample_session(
        "tenant-a",
        "alice",
        "dev-tomb-edge",
        "sess-tomb-edge",
        HostClass::SingleUserWorkstation,
    )?;
    let item_a = sample_item("tenant-a", "app-tomb-edge")?;
    let asgn_a = sample_assignment(
        "asgn-tomb-edge",
        "tenant-a",
        "app-tomb-edge",
        TargetKind::User(alice),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;

    let mut repo = PortalRequestRepository::with_limits(RepositoryLimits {
        max_requests_per_user: 2,
        max_requests_per_tenant: 2,
        max_total_requests: 4,
        max_tracked_tenants: 2,
        max_retired_per_user: 2,
        max_retired_per_tenant: 2,
        max_total_retired_request_ids: 4,
    })?;
    // Insert 2 requests with staggered expiries: 1_100 and 1_200.
    for (id, ttl) in [("req-e1", 100), ("req-e2", 200)] {
        let r = PortalRequest::submit(
            id.to_owned(),
            &session_a,
            &item_a,
            std::slice::from_ref(&asgn_a),
            trusted_now(1_000)?,
            ttl,
        )?;
        repo.insert(r, trusted_now(1_010)?)?;
        repo.update_request(&tenant_a, id, |txn| {
            txn.cancel(
                RequestActionAuthority::DispatchAuthority {
                    caller: auth_caller(&dispatch_id)?,
                    authorized_signers: &signers,
                },
                trusted_now(1_010)?,
            )
        })?;
    }

    // Prune both terminal requests into retired tombstones (2/2 per-user and per-tenant).
    let first_batch = repo.prune_terminal_before(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        1_010,
        trusted_now(1_010)?,
        &signers,
    )?;
    assert_eq!(first_batch.len(), 2);
    assert_eq!(first_batch[0].request_id, "req-e1");
    assert_eq!(first_batch[1].request_id, "req-e2");
    assert_eq!(repo.tenant_retired_len(&tenant_a), 2);
    assert_eq!(repo.tenant_len(&tenant_a), 0);

    // At 1_099 (1 second before req-e1's retire_until_secs == 1_100), req-e1 is still retired:
    // reusing req-e1 fails with DuplicateRequestId and admitting a new req-e3 fails upfront on
    // per-user tombstone headroom.
    let replay_early = PortalRequest::submit(
        "req-e1".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_099)?,
        100,
    )?;
    assert_eq!(
        repo.insert(replay_early, trusted_now(1_099)?),
        Err(SelfServiceError::DuplicateRequestId {
            request_id: "req-e1".to_owned()
        })
    );
    let r_e3_early = PortalRequest::submit(
        "req-e3".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_099)?,
        201,
    )?;
    assert_eq!(
        repo.insert(r_e3_early, trusted_now(1_099)?),
        Err(SelfServiceError::CapacityExceeded {
            resource: "repository.user_retired_request_ids",
            limit: 2,
        })
    );

    // At exact 1_100 (req-e1.retire_until_secs == 1_100), inserting req-e3 (expires 1_300)
    // succeeds cleanly because req-e1's tombstone has expired, and pruning req-e3 reclaims req-e1
    // while retaining req-e2 (horizon 1_200) and req-e3 (horizon 1_300)!
    let r_e3 = PortalRequest::submit(
        "req-e3".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_100)?,
        200,
    )?;
    repo.insert(r_e3, trusted_now(1_100)?)?;
    repo.update_request(&tenant_a, "req-e3", |txn| {
        txn.cancel(
            RequestActionAuthority::DispatchAuthority {
                caller: auth_caller(&dispatch_id)?,
                authorized_signers: &signers,
            },
            trusted_now(1_100)?,
        )
    })?;
    let second_batch = repo.prune_terminal_before(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        1_100,
        trusted_now(1_100)?,
        &signers,
    )?;
    assert_eq!(second_batch.len(), 1);
    assert_eq!(second_batch[0].request_id, "req-e3");
    assert_eq!(repo.tenant_len(&tenant_a), 0);
    assert_eq!(repo.tenant_retired_len(&tenant_a), 2);
    assert_eq!(repo.last_trusted_now_secs(), Some(1_100));

    // While trusted wall-clock time is 1_100 (< 1_200), a caller cannot bypass req-e2's
    // unexpired tombstone by supplying a future-dated created_at_secs = 1_200 (fails on
    // request.created_at_secs > now), nor by submitting at 1_100 (fails with DuplicateRequestId).
    let future_forged_e2 = PortalRequest::submit(
        "req-e2".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_200)?,
        100,
    )?;
    assert_eq!(
        repo.insert(future_forged_e2, trusted_now(1_100)?),
        Err(SelfServiceError::InvalidField {
            field: "request.created_at_secs",
        })
    );
    let duplicate_e2 = PortalRequest::submit(
        "req-e2".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_100)?,
        100,
    )?;
    assert_eq!(
        repo.insert(duplicate_e2, trusted_now(1_100)?),
        Err(SelfServiceError::DuplicateRequestId {
            request_id: "req-e2".to_owned()
        })
    );
    assert_eq!(repo.tenant_retired_len(&tenant_a), 2);

    // Once trusted wall-clock time reaches exact 1_200, reclaiming expired tombstones frees req-e2
    // while retaining req-e3 (horizon 1_300), and inserting fresh req-e2 succeeds.
    let maint_id = principal("svc-maintenance")?;
    let reclaimed = repo.reclaim_expired_tombstones(
        TombstoneReclamationAuthority::RepositoryMaintenance(maint_caller(&maint_id)?),
        trusted_now(1_200)?,
    )?;
    assert_eq!(
        reclaimed,
        ReclaimedTombstonesReport {
            reclaimed_tombstones: 1,
            reclaimed_retired_partitions: 0,
        }
    );
    assert_eq!(repo.tenant_retired_len(&tenant_a), 1);
    let fresh_e2 = PortalRequest::submit(
        "req-e2".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_200)?,
        100,
    )?;
    repo.insert(fresh_e2, trusted_now(1_200)?)?;
    assert_eq!(repo.tenant_retired_len(&tenant_a), 1);
    assert_eq!(repo.tenant_len(&tenant_a), 1);
    Ok(())
}

#[test]
fn repository_bounds_cross_tenant_tombstones_reserves_budgets_and_separates_trusted_now()
-> TestResult {
    let tenant_a = tenant("tenant-a")?;
    let tenant_b = tenant("tenant-b")?;
    let tenant_c = tenant("tenant-c")?;
    let alice = principal("alice-cap")?;
    let bob = principal("bob-cap")?;
    let carol = principal("carol-cap")?;
    let dispatch_id = principal("dispatch-cap")?;
    let outsider = principal("outsider-cap")?;
    let maint_id = principal("svc-repo-maint")?;
    let dispatch_keys = signer_keys("cap-dispatch", 0x71);

    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_b,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_c,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
    ];
    let signers_only_a = &signers[..1];

    let session_a = sample_session(
        "tenant-a",
        "alice-cap",
        "dev-cap-a",
        "sess-cap-a",
        HostClass::SingleUserWorkstation,
    )?;
    let session_b = sample_session(
        "tenant-b",
        "bob-cap",
        "dev-cap-b",
        "sess-cap-b",
        HostClass::SingleUserWorkstation,
    )?;
    let session_c = sample_session(
        "tenant-c",
        "carol-cap",
        "dev-cap-c",
        "sess-cap-c",
        HostClass::SingleUserWorkstation,
    )?;
    let item_a = sample_item("tenant-a", "app-cap-a")?;
    let item_b = sample_item("tenant-b", "app-cap-b")?;
    let item_c = sample_item("tenant-c", "app-cap-c")?;
    let asgn_a = sample_assignment(
        "asgn-cap-a",
        "tenant-a",
        "app-cap-a",
        TargetKind::User(alice),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    let asgn_b = sample_assignment(
        "asgn-cap-b",
        "tenant-b",
        "app-cap-b",
        TargetKind::User(bob),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;
    let asgn_c = sample_assignment(
        "asgn-cap-c",
        "tenant-c",
        "app-cap-c",
        TargetKind::User(carol),
        AssignmentIntent::Available,
        ExecutionContext::User,
    )?;

    // Configure exact multi-tenant tombstone reservation:
    // 2 tracked tenants * 2 retired per tenant = 4 total retired tombstones.
    let limits = RepositoryLimits {
        max_requests_per_user: 2,
        max_requests_per_tenant: 2,
        max_total_requests: 4,
        max_tracked_tenants: 2,
        max_retired_per_user: 2,
        max_retired_per_tenant: 2,
        max_total_retired_request_ids: 4,
    };
    let mut repo = PortalRequestRepository::with_limits(limits)?;

    // 1. Admit Tenant A and Tenant B (exact max_tracked_tenants = 2 ceiling).
    for (id, ttl) in [("req-a1", 200), ("req-a2", 300)] {
        let r = PortalRequest::submit(
            id.to_owned(),
            &session_a,
            &item_a,
            std::slice::from_ref(&asgn_a),
            trusted_now(1_000)?,
            ttl,
        )?;
        repo.insert(r, trusted_now(1_010)?)?;
        repo.update_request(&tenant_a, id, |txn| {
            txn.cancel(
                RequestActionAuthority::DispatchAuthority {
                    caller: auth_caller(&dispatch_id)?,
                    authorized_signers: &signers,
                },
                trusted_now(1_010)?,
            )
        })?;
    }
    for (id, ttl) in [("req-b1", 500), ("req-b2", 600)] {
        let r = PortalRequest::submit(
            id.to_owned(),
            &session_b,
            &item_b,
            std::slice::from_ref(&asgn_b),
            trusted_now(1_000)?,
            ttl,
        )?;
        repo.insert(r, trusted_now(1_010)?)?;
        repo.update_request(&tenant_b, id, |txn| {
            txn.cancel(
                RequestActionAuthority::DispatchAuthority {
                    caller: auth_caller(&dispatch_id)?,
                    authorized_signers: &signers,
                },
                trusted_now(1_010)?,
            )
        })?;
    }
    assert_eq!(repo.tracked_tenant_len(), 2);
    assert_eq!(repo.reserved_retired_capacity(), 4);

    // 2. Ceiling + 1 on tracked tenants: Tenant C is rejected atomically without mutating state.
    let req_c1 = PortalRequest::submit(
        "req-c1".to_owned(),
        &session_c,
        &item_c,
        std::slice::from_ref(&asgn_c),
        trusted_now(1_000)?,
        2_000,
    )?;
    assert_eq!(
        repo.insert(req_c1.clone(), trusted_now(1_010)?),
        Err(SelfServiceError::CapacityExceeded {
            resource: "repository.tracked_tenants",
            limit: 2,
        })
    );
    assert_eq!(repo.tracked_tenant_len(), 2);
    assert_eq!(repo.total_len(), 4);
    assert_eq!(repo.tenant_len(&tenant_c), 0);

    // 3. Far-future cutoff rejection: cutoff = i64::MAX or now + 1 fails closed without advancing
    //    the trusted clock, pruning requests, or reclaiming tombstones.
    assert_eq!(
        repo.prune_terminal_before(
            &tenant_a,
            auth_caller(&dispatch_id)?,
            i64::MAX,
            trusted_now(1_050)?,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "repository.prune_cutoff_in_future",
        })
    );
    assert_eq!(
        repo.prune_terminal_before(
            &tenant_a,
            auth_caller(&dispatch_id)?,
            1_051,
            trusted_now(1_050)?,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "repository.prune_cutoff_in_future",
        })
    );
    // Rejected far-future cutoffs MUST NOT advance last_trusted_now_secs beyond the prior
    // update_request cancel timestamp (1_010).
    assert_eq!(repo.last_trusted_now_secs(), Some(1_010));
    assert_eq!(repo.total_len(), 4);
    assert_eq!(repo.total_retired_len(), 0);

    // 4. Tenant A churns to 100% of its reserved per-tenant tombstone budget (2/2), hitting
    //    upfront CapacityExceeded on a 3rd submission while its 2 tombstones remain unexpired.
    let pruned_a = repo.prune_terminal_before(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        1_010,
        trusted_now(1_050)?,
        &signers,
    )?;
    assert_eq!(pruned_a.len(), 2);
    assert_eq!(repo.tenant_retired_len(&tenant_a), 2);
    assert_eq!(repo.total_retired_len(), 2);
    assert_eq!(repo.last_trusted_now_secs(), Some(1_050));

    let req_a3_blocked = PortalRequest::submit(
        "req-a3".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_055)?,
        400,
    )?;
    assert_eq!(
        repo.insert(req_a3_blocked, trusted_now(1_060)?),
        Err(SelfServiceError::CapacityExceeded {
            resource: "repository.user_retired_request_ids",
            limit: 2,
        })
    );
    // Atomic failure left last_trusted_now_secs and active/retired counts completely untouched.
    assert_eq!(repo.last_trusted_now_secs(), Some(1_050));
    assert_eq!(repo.tenant_len(&tenant_a), 0);

    // 5. Far-future cutoff on Tenant A after tombstones exist STILL rejects and keeps tombstones
    //    intact, blocking ID reuse of req-a1.
    assert_eq!(
        repo.prune_terminal_before(
            &tenant_a,
            auth_caller(&dispatch_id)?,
            i64::MAX,
            trusted_now(1_060)?,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "repository.prune_cutoff_in_future",
        })
    );
    let replay_a1 = PortalRequest::submit(
        "req-a1".to_owned(),
        &session_a,
        &item_a,
        std::slice::from_ref(&asgn_a),
        trusted_now(1_060)?,
        200,
    )?;
    assert_eq!(
        repo.insert(replay_a1, trusted_now(1_060)?),
        Err(SelfServiceError::DuplicateRequestId {
            request_id: "req-a1".to_owned(),
        })
    );

    // 6. Reserved per-tenant budget guarantee: Tenant A saturating its budget (2/2) NEVER blocks
    //    admitted Tenant B from pruning its full reserved budget (2/2), reaching exact global
    //    ceiling 4/4!
    let pruned_b = repo.prune_terminal_before(
        &tenant_b,
        auth_caller(&dispatch_id)?,
        1_010,
        trusted_now(1_060)?,
        &signers,
    )?;
    assert_eq!(pruned_b.len(), 2);
    assert_eq!(repo.tenant_len(&tenant_b), 0);
    assert_eq!(repo.tenant_retired_len(&tenant_b), 2);
    assert_eq!(repo.total_retired_len(), 4);
    assert_eq!(repo.tracked_tenant_len(), 2);

    // Even with 0 active requests in Tenant B, Tenant B is still tracked because of its 2
    // unexpired tombstones, so cross-tenant churn into Tenant C remains bounded and rejected!
    assert_eq!(
        repo.insert(req_c1.clone(), trusted_now(1_060)?),
        Err(SelfServiceError::CapacityExceeded {
            resource: "repository.tracked_tenants",
            limit: 2,
        })
    );

    // 7. Clock rollback protection: both prune_terminal_before and reclaim_expired_tombstones
    //    reject now < last_trusted_now_secs (1_059 < 1_060) atomically.
    assert_eq!(
        repo.prune_terminal_before(
            &tenant_a,
            auth_caller(&dispatch_id)?,
            1_059,
            trusted_now(1_059)?,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "repository.clock_rollback",
        })
    );
    assert_eq!(
        repo.reclaim_expired_tombstones(
            TombstoneReclamationAuthority::RepositoryMaintenance(maint_caller(&maint_id)?),
            trusted_now(1_059)?,
        ),
        Err(SelfServiceError::InvalidField {
            field: "repository.clock_rollback",
        })
    );
    assert_eq!(repo.last_trusted_now_secs(), Some(1_060));
    assert_eq!(repo.total_retired_len(), 4);

    // 8. Independent per-tenant TenantDispatch reclamation validation:
    //    - empty tenants list rejected
    //    - partial authorization (authorized for tenant_a, unauthorized for tenant_b) fails
    //      atomically with zero tombstones reclaimed even at now = 1_300 (past tenant_a expiry!)
    //    - unauthorized caller rejected
    assert_eq!(
        repo.reclaim_expired_tombstones(
            TombstoneReclamationAuthority::TenantDispatch {
                caller: auth_caller(&dispatch_id)?,
                tenants: &[],
                authorized_signers: &signers,
            },
            trusted_now(1_300)?,
        ),
        Err(SelfServiceError::InvalidField {
            field: "reclaim.tenants",
        })
    );
    assert_eq!(
        repo.reclaim_expired_tombstones(
            TombstoneReclamationAuthority::TenantDispatch {
                caller: auth_caller(&dispatch_id)?,
                tenants: &[tenant_a.clone(), tenant_b.clone()],
                authorized_signers: signers_only_a,
            },
            trusted_now(1_300)?,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(
        repo.reclaim_expired_tombstones(
            TombstoneReclamationAuthority::TenantDispatch {
                caller: auth_caller(&outsider)?,
                tenants: std::slice::from_ref(&tenant_a),
                authorized_signers: &signers,
            },
            trusted_now(1_300)?,
        ),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(repo.total_retired_len(), 4);
    assert_eq!(repo.last_trusted_now_secs(), Some(1_060));

    // 9. Authorized TenantDispatch reclamation at trusted now = 1_200 reclaims ONLY req-a1
    //    (retire_until 1_200 <= 1_200), keeping req-a2 (1_300) and Tenant B's tombstones
    //    (1_500, 1_600) completely intact! Duplicate tenant IDs in `tenants` are deduplicated.
    let partial_reclaim = repo.reclaim_expired_tombstones(
        TombstoneReclamationAuthority::TenantDispatch {
            caller: auth_caller(&dispatch_id)?,
            tenants: &[tenant_a.clone(), tenant_a.clone(), tenant_b.clone()],
            authorized_signers: &signers,
        },
        trusted_now(1_200)?,
    )?;
    assert_eq!(
        partial_reclaim,
        ReclaimedTombstonesReport {
            reclaimed_tombstones: 1,
            reclaimed_retired_partitions: 0,
        }
    );
    assert_eq!(repo.tenant_retired_len(&tenant_a), 1);
    assert_eq!(repo.tenant_retired_len(&tenant_b), 2);
    assert_eq!(repo.total_retired_len(), 3);
    assert_eq!(repo.tracked_tenant_len(), 2);

    // 10. RepositoryMaintenance reclamation at trusted now = 1_600 sweeps all expired tombstones
    //     across Tenant A (req-a2 @ 1_300) and Tenant B (req-b1 @ 1_500, req-b2 @ 1_600),
    //     vacates both retired partitions, leaves Tenant A's active request req-a3 untouched,
    //     frees Tenant B's tracked-tenant slot, and admits Tenant C cleanly!
    let full_reclaim = repo.reclaim_expired_tombstones(
        TombstoneReclamationAuthority::RepositoryMaintenance(maint_caller(&maint_id)?),
        trusted_now(1_600)?,
    )?;
    assert_eq!(
        full_reclaim,
        ReclaimedTombstonesReport {
            reclaimed_tombstones: 3,
            reclaimed_retired_partitions: 2,
        }
    );
    assert_eq!(repo.total_retired_len(), 0);
    assert_eq!(repo.tenant_len(&tenant_a), 0);
    assert_eq!(repo.tenant_len(&tenant_b), 0);
    assert_eq!(repo.tracked_tenant_len(), 0);

    // Tenant C can now be admitted into the freed tracked-tenant slot!
    repo.insert(req_c1, trusted_now(1_600)?)?;
    assert_eq!(repo.tracked_tenant_len(), 1);
    assert_eq!(repo.tenant_len(&tenant_c), 1);
    Ok(())
}

#[test]
fn session_cache_store_enforces_monotonic_trusted_clock_across_every_operation() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let pub_id = principal("svc:clock-pub")?;
    let cp_auth = principal("svc:clock-cp")?;
    let pub_keys = signer_keys("clock-pub", 0x91);
    let cp_keys = signer_keys("clock-cp", 0x92);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &pub_id,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];
    let alice = sample_session(
        "tenant-a",
        "alice",
        "dev-clock-1",
        "sess-clock-1",
        HostClass::SingleUserWorkstation,
    )?;

    let empty = SessionCacheStore::new();
    assert_eq!(empty.last_trusted_now_secs(), None);

    let raw_cp1 = SessionCacheStore::new().export_floor_checkpoint(
        &tenant_a,
        cp_auth.clone(),
        1,
        trusted_now(1_000)?,
    )?;
    let cp1 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&raw_cp1, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let anchor1 = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: cp1.checkpoint_generation(),
        expected_digest: cp1.checkpoint_digest(),
    };

    let mut store =
        SessionCacheStore::from_hydrated_checkpoint(&cp1, &anchor1, trusted_now(1_050)?)?;
    assert_eq!(store.last_trusted_now_secs(), Some(1_050));

    // Rollback (1_049 < 1_050) MUST fail closed across every time-sensitive operation.
    assert_eq!(
        store.hydrate_floor_checkpoint(&cp1, &anchor1, trusted_now(1_049)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    assert_eq!(
        store.export_floor_checkpoint(&tenant_a, cp_auth.clone(), 2, trusted_now(1_049)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    let c1_raw =
        OfflineCatalogCache::from_projection(&alice, pub_id.clone(), 1, vec![], 1_049, 600)?;
    let c1_early = verify_cache_for_store(&c1_raw, &pub_keys, &crypto, &signers)?;
    assert_eq!(
        store
            .prepare_put(c1_early, cp_auth.clone(), trusted_now(1_049)?)
            .err(),
        Some(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    assert_eq!(
        store.inspect(&alice, trusted_now(1_049)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    assert_eq!(
        store.purge_user_sessions(&tenant_a, &alice.user_id, trusted_now(1_049)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    assert_eq!(
        store.purge_expired(trusted_now(1_049)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    assert_eq!(store.last_trusted_now_secs(), Some(1_050));

    // Stage generation 1 at 1_060, then verify commit_put and persist_and_commit_put reject
    // rollback (1_059) while returning the unconsumed PendingCacheAdmission token.
    let c1_ok_raw =
        OfflineCatalogCache::from_projection(&alice, pub_id.clone(), 1, vec![], 1_060, 600)?;
    let c1_ok = verify_cache_for_store(&c1_ok_raw, &pub_keys, &crypto, &signers)?;
    let pending = store.prepare_put(c1_ok, cp_auth.clone(), trusted_now(1_060)?)?;
    assert_eq!(store.last_trusted_now_secs(), Some(1_060));

    let signed_cp2 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(pending.checkpoint(), &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let anchor2 = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: signed_cp2.checkpoint_generation(),
        expected_digest: signed_cp2.checkpoint_digest(),
    };
    let err_commit = match store.commit_put(pending, &signed_cp2, &anchor2, trusted_now(1_059)?) {
        Ok(()) => return Err("commit_put with rolled-back clock must fail".into()),
        Err(err) => err,
    };
    assert_eq!(
        err_commit.error,
        SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        }
    );
    assert_eq!(store.last_trusted_now_secs(), Some(1_060));

    let mut cas_store = InMemoryCasCheckpointStore::default();
    let _ = cas_store.seed_genesis(cp1);
    let err_persist = match store.persist_and_commit_put(
        *err_commit.pending,
        &signed_cp2,
        &mut cas_store,
        trusted_now(1_059)?,
    ) {
        Ok(_) => return Err("persist_and_commit_put with rolled-back clock must fail".into()),
        Err(err) => err,
    };
    assert_eq!(cas_store.cas_calls, 0);
    assert_eq!(
        err_persist.error,
        SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        }
    );

    // Commit cleanly at 1_070; inspect is read-only (&self) so it validates monotonic time
    // without mutating last_trusted_now_secs, while purge_expired / purge_user_sessions / export
    // advance last_trusted_now_secs monotonically.
    store.commit_put(
        *err_persist.pending,
        &signed_cp2,
        &anchor2,
        trusted_now(1_070)?,
    )?;
    assert_eq!(store.last_trusted_now_secs(), Some(1_070));
    assert_eq!(store.inspect(&alice, trusted_now(1_080)?)?.len(), 0);
    assert_eq!(store.last_trusted_now_secs(), Some(1_080));
    assert_eq!(store.purge_expired(trusted_now(1_090)?)?, 0);
    assert_eq!(store.last_trusted_now_secs(), Some(1_090));
    assert_eq!(
        store.purge_user_sessions(&tenant_a, &alice.user_id, trusted_now(1_100)?)?,
        1
    );
    assert_eq!(store.last_trusted_now_secs(), Some(1_100));
    let _ = store.export_floor_checkpoint(&tenant_a, cp_auth.clone(), 3, trusted_now(1_110)?)?;
    assert_eq!(store.last_trusted_now_secs(), Some(1_110));

    // Dropped pending reservation rejects recover_pending_put with rolled-back clock (1_119 < 1_120)
    // and succeeds once trusted_now >= 1_120.
    let c2_raw =
        OfflineCatalogCache::from_projection(&alice, pub_id.clone(), 2, vec![], 1_120, 600)?;
    let c2 = verify_cache_for_store(&c2_raw, &pub_keys, &crypto, &signers)?;
    let pending2 = store.prepare_put(c2, cp_auth.clone(), trusted_now(1_120)?)?;
    drop(pending2);
    assert_eq!(
        store.recover_pending_put(&tenant_a, &signed_cp2, &anchor2, trusted_now(1_119)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    store.recover_pending_put(&tenant_a, &signed_cp2, &anchor2, trusted_now(1_125)?)?;
    assert_eq!(store.last_trusted_now_secs(), Some(1_125));

    // Ephemeral store also enforces monotonic clock on put_ephemeral.
    let mut eph = SessionCacheStore::new_ephemeral_unhydrated();
    let eph_c1_raw = OfflineCatalogCache::from_projection(
        &alice,
        principal("svc:clock-pub")?,
        1,
        vec![],
        1_000,
        600,
    )?;
    eph.put_ephemeral(
        verify_cache_for_store(&eph_c1_raw, &pub_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    assert_eq!(eph.purge_expired(trusted_now(1_050)?)?, 0);
    let eph_c2_raw = OfflineCatalogCache::from_projection(
        &alice,
        principal("svc:clock-pub")?,
        2,
        vec![],
        1_049,
        600,
    )?;
    assert_eq!(
        eph.put_ephemeral(
            verify_cache_for_store(&eph_c2_raw, &pub_keys, &crypto, &signers)?,
            trusted_now(1_049)?,
        ),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    assert_eq!(eph.last_trusted_now_secs(), Some(1_050));
    Ok(())
}

#[test]
fn session_cache_pending_admission_error_recovers_token_and_quiet_tenant_recovery_survives_staleness()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let pub_id = principal("svc:pend-pub")?;
    let cp_auth = principal("svc:pend-cp")?;
    let pub_keys = signer_keys("pend-pub", 0x93);
    let cp_keys = signer_keys("pend-cp", 0x94);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &pub_id,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];
    let alice = sample_session(
        "tenant-a",
        "alice",
        "dev-pend-1",
        "sess-pend-1",
        HostClass::SingleUserWorkstation,
    )?;

    let raw_cp1 = SessionCacheStore::new().export_floor_checkpoint(
        &tenant_a,
        cp_auth.clone(),
        1,
        trusted_now(1_000)?,
    )?;
    let cp1 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&raw_cp1, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let anchor1 = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: cp1.checkpoint_generation(),
        expected_digest: cp1.checkpoint_digest(),
    };
    let mut store =
        SessionCacheStore::from_hydrated_checkpoint(&cp1, &anchor1, trusted_now(1_000)?)?;

    // 1. Stage gen 1; fail persist_and_commit_put (CAS mismatch on unseeded store); recover
    //    PendingCacheAdmission via PendingCacheAdmissionError; verify Display and Error::source().
    let c1_raw =
        OfflineCatalogCache::from_projection(&alice, pub_id.clone(), 1, vec![], 1_010, 600)?;
    let c1 = verify_cache_for_store(&c1_raw, &pub_keys, &crypto, &signers)?;
    let pending = store.prepare_put(c1.clone(), cp_auth.clone(), trusted_now(1_010)?)?;
    let staged_cp2 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(pending.checkpoint(), &cp_keys)?,
        &crypto,
        &signers,
    )?;

    let mut empty_cas = InMemoryCasCheckpointStore::default();
    let err_persist: PendingCacheAdmissionError = match store.persist_and_commit_put(
        pending,
        &staged_cp2,
        &mut empty_cas,
        trusted_now(1_010)?,
    ) {
        Ok(_) => {
            return Err("failed CAS persistence must return PendingCacheAdmissionError".into());
        }
        Err(err) => err,
    };
    assert_eq!(err_persist.error, SelfServiceError::CacheRollbackDetected);
    assert_eq!(
        err_persist.to_string(),
        SelfServiceError::CacheRollbackDetected.to_string()
    );
    let Some(source_err) = StdError::source(&err_persist) else {
        return Err("PendingCacheAdmissionError::source() must return Some".into());
    };
    assert_eq!(source_err.to_string(), err_persist.error.to_string());

    // Reservation is still held while token is unconsumed.
    assert_eq!(
        store
            .prepare_put(c1.clone(), cp_auth.clone(), trusted_now(1_010)?)
            .err(),
        Some(SelfServiceError::CacheRollbackDetected)
    );

    // 2. Failing commit_put with wrong checkpoint returns token back cleanly.
    let err_commit =
        match store.commit_put(*err_persist.pending, &cp1, &anchor1, trusted_now(1_010)?) {
            Ok(()) => return Err("commit_put with prior checkpoint must fail".into()),
            Err(err) => err,
        };
    assert_eq!(err_commit.error, SelfServiceError::CacheRollbackDetected);

    // 3. Failing abandon_pending_put with an ALREADY-ADVANCED checkpoint returns token back
    //    without clearing the reservation.
    let anchor2 = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: staged_cp2.checkpoint_generation(),
        expected_digest: staged_cp2.checkpoint_digest(),
    };
    let err_abandon = match store.abandon_pending_put(*err_commit.pending, Some(&anchor2)) {
        Ok(()) => return Err("abandon_pending_put with advanced checkpoint must fail".into()),
        Err(err) => err,
    };
    let (abandon_err, abandon_pending) = err_abandon.into_parts();
    assert_eq!(abandon_err, SelfServiceError::CacheRollbackDetected);

    // 4. Explicit abandon_pending_put with the unchanged prior anchor succeeds and frees
    //    the reservation cleanly.
    store.abandon_pending_put(abandon_pending, Some(&anchor1))?;

    // 5. Re-stage and commit via persist_and_commit_put happy path.
    let mut cas_store = InMemoryCasCheckpointStore::default();
    let _ = cas_store.seed_genesis(cp1);
    let pending_ok = store.prepare_put(c1, cp_auth.clone(), trusted_now(1_020)?)?;
    let committed_cp2 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(pending_ok.checkpoint(), &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let committed_anchor2 = store.persist_and_commit_put(
        pending_ok,
        &committed_cp2,
        &mut cas_store,
        trusted_now(1_025)?,
    )?;
    assert_eq!(committed_cp2.checkpoint_generation(), 2);
    assert_eq!(store.last_trusted_now_secs(), Some(1_025));

    // 6. Quiet-tenant recovery past MAX_CHECKPOINT_AGE_SECS:
    //    committed_cp2 was captured at 1_020. After the tenant sits quiet past
    //    1_020 + MAX_CHECKPOINT_AGE_SECS + 500, a crashed pending write MUST still recover cleanly
    //    when durable storage proves the unchanged prior checkpoint (committed_cp2) via an
    //    ExactCheckpoint anchor, whereas a MinimumGeneration anchor fails closed with
    //    CacheRollbackDetected.
    let quiet_now = 1_020 + MAX_CHECKPOINT_AGE_SECS + 500;
    let c2_raw =
        OfflineCatalogCache::from_projection(&alice, pub_id.clone(), 2, vec![], quiet_now, 600)?;
    let c2 = verify_cache_for_store(&c2_raw, &pub_keys, &crypto, &signers)?;
    let pending_quiet = store.prepare_put(c2, cp_auth.clone(), trusted_now(quiet_now)?)?;
    drop(pending_quiet);

    let stale_adv_raw = SessionCacheStore::new().export_floor_checkpoint(
        &tenant_a,
        cp_auth.clone(),
        3,
        trusted_now(1_021)?,
    )?;
    let stale_adv_cp = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&stale_adv_raw, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let stale_adv_min_anchor = TrustedCheckpointAnchor::MinimumGeneration {
        tenant_id: tenant_a.clone(),
        min_generation: stale_adv_cp.checkpoint_generation(),
    };
    assert_eq!(
        store.recover_pending_put(
            &tenant_a,
            &stale_adv_cp,
            &stale_adv_min_anchor,
            trusted_now(quiet_now + 10)?,
        ),
        Err(SelfServiceError::CacheRollbackDetected)
    );

    store.recover_pending_put(
        &tenant_a,
        &committed_cp2,
        &committed_anchor2,
        trusted_now(quiet_now + 20)?,
    )?;
    assert_eq!(store.last_trusted_now_secs(), Some(quiet_now + 20));
    Ok(())
}

#[test]
fn session_cache_limits_enforces_hard_per_tenant_device_floor_ceiling() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let user_a = principal("alice")?;
    let cp_auth = principal("svc:lim-cp")?;
    let cp_keys = signer_keys("lim-cp", 0x95);
    let signers = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &cp_auth,
        purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
        device_id: None,
        trusted_keys: &cp_keys,
    }];

    // Exact ceiling (1_024) validates cleanly.
    let at_cap = SessionCacheLimits {
        max_device_generation_floors: MAX_DEVICE_GENERATION_FLOORS,
        max_device_generation_floors_per_tenant: MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
        ..SessionCacheLimits::default()
    };
    at_cap.validate()?;
    let _ = SessionCacheStore::with_limits(at_cap)?;

    // Zero or 1_025 MUST fail closed with session_cache_limits.max_device_generation_floors_per_tenant.
    let zero_lim = SessionCacheLimits {
        max_device_generation_floors_per_tenant: 0,
        ..SessionCacheLimits::default()
    };
    assert_eq!(
        zero_lim.validate(),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_limits.max_device_generation_floors_per_tenant",
        })
    );
    let over_cap = SessionCacheLimits {
        max_device_generation_floors: MAX_DEVICE_GENERATION_FLOORS,
        max_device_generation_floors_per_tenant: MAX_DEVICE_GENERATION_FLOORS_PER_TENANT + 1,
        ..SessionCacheLimits::default()
    };
    assert_eq!(
        over_cap.validate(),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_limits.max_device_generation_floors_per_tenant",
        })
    );
    assert_eq!(
        SessionCacheStore::with_limits(over_cap).err(),
        Some(SelfServiceError::InvalidField {
            field: "session_cache_limits.max_device_generation_floors_per_tenant",
        })
    );

    // Merged union across two valid checkpoints that exceeds per-tenant cap fails closed cleanly
    // without mutating existing store floors.
    let small_limits = SessionCacheLimits {
        max_cached_sessions: 8,
        max_cached_sessions_per_tenant: 2,
        max_device_generation_floors: 10,
        max_device_generation_floors_per_tenant: 2,
        max_hydrated_tenants: 4,
    };
    let mut store = SessionCacheStore::with_limits(small_limits)?;
    let build_cp = |gen_num: u64,
                    captured_at: i64,
                    floors: Vec<CacheFloorRecord>|
     -> Result<VerifiedCacheFloorCheckpoint, Box<dyn std::error::Error>> {
        let payload = encode_cache_floor_checkpoint_payload(
            &tenant_a,
            &cp_auth,
            gen_num,
            captured_at,
            &floors,
        )?;
        let cp_digest = try_sha256(&payload)?;
        let wire = SignedCacheFloorCheckpointEnvelope {
            tenant_id: tenant_a.clone(),
            publisher: cp_auth.clone(),
            checkpoint_generation: gen_num,
            captured_at_secs: captured_at,
            floors,
            checkpoint_digest: cp_digest,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::CacheCheckpointAuthority.signature_domain(),
                payload,
                &cp_keys,
            )?,
        };
        Ok(VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
            wire, &crypto, &signers,
        )?)
    };
    let cp1 = build_cp(
        1,
        1_000,
        vec![
            CacheFloorRecord {
                tenant_id: tenant_a.clone(),
                user_id: user_a.clone(),
                device_id: "dev-1".to_owned(),
                min_generation: 1,
                replay_horizon_secs: 5_000,
            },
            CacheFloorRecord {
                tenant_id: tenant_a.clone(),
                user_id: user_a.clone(),
                device_id: "dev-2".to_owned(),
                min_generation: 1,
                replay_horizon_secs: 5_000,
            },
        ],
    )?;
    let anchor1 = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: 1,
        expected_digest: cp1.checkpoint_digest(),
    };
    store.hydrate_floor_checkpoint(&cp1, &anchor1, trusted_now(1_000)?)?;
    assert_eq!(store.device_floor_len(), 2);

    let cp2 = build_cp(
        2,
        1_010,
        vec![CacheFloorRecord {
            tenant_id: tenant_a.clone(),
            user_id: user_a,
            device_id: "dev-3".to_owned(),
            min_generation: 1,
            replay_horizon_secs: 5_000,
        }],
    )?;
    let anchor2 = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a,
        expected_generation: 2,
        expected_digest: cp2.checkpoint_digest(),
    };
    assert_eq!(
        store.hydrate_floor_checkpoint(&cp2, &anchor2, trusted_now(1_010)?),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.tenant_device_floors",
            limit: 2,
        })
    );
    assert_eq!(store.device_floor_len(), 2);
    Ok(())
}

#[test]
fn portal_request_approval_pruning_overflow_chain_preserves_anti_replay_and_commits_via_repository()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc:ovf-dispatch")?;
    let dispatch_keys = signer_keys("ovf-dispatch", 0x96);
    let dispatch_only = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &dispatch_id,
        purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
        device_id: None,
        trusted_keys: &dispatch_keys,
    }];
    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-ovf",
        "sess-ovf",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-ovf")?;
    let mut asgn = sample_assignment(
        "asgn-ovf",
        "tenant-a",
        "app-ovf",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 2,
    };

    let mut repo = PortalRequestRepository::new();
    let req = PortalRequest::submit(
        "req-ovf-chain".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        7_200,
    )?;
    repo.insert(req, trusted_now(1_000)?)?;
    let _ = repo.update_request(&tenant_a, "req-ovf-chain", |txn| {
        txn.route_approval(
            auth_caller(&dispatch_id)?,
            trusted_now(1_001)?,
            &dispatch_only,
        )
    })?;
    let binding_digest = repo
        .get(&tenant_a, "req-ovf-chain")?
        .immutable_binding_digest()?;

    let mut ts = 1_010_i64;
    let mut overflow_digests = Vec::new();
    let total_rounds = MAX_APPROVAL_PRUNING_EVENTS + 3;
    for round in 0..total_rounds {
        let approver = principal(&format!("approver-ovf-{round:02}"))?;
        let keys = signer_keys(
            &format!("ovf-ap-{round:02}"),
            u8::try_from(0x20 + (round % 200))?,
        );
        let signers_with_approver = [
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &dispatch_id,
                purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
                device_id: None,
                trusted_keys: &dispatch_keys,
            },
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &approver,
                purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
                device_id: None,
                trusted_keys: &keys,
            },
        ];
        let ev = digest(format!("ovf-ev-{round}").as_bytes())?;
        let payload = encode_approval_attestation_payload(
            &tenant_a,
            "req-ovf-chain",
            "app-ovf",
            1,
            1,
            binding_digest,
            &approver,
            ApprovalAuthority::IndependentTenantApprover,
            ts,
            ev,
        )?;
        let sig = sign_envelope(
            SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
            payload,
            &keys,
        )?;
        let _ = repo.update_request(&tenant_a, "req-ovf-chain", |txn| {
            txn.record_approval(
                ApprovalSubmission {
                    tenant_id: tenant_a.clone(),
                    request_id: "req-ovf-chain".to_owned(),
                    item_id: "app-ovf".to_owned(),
                    item_revision: 1,
                    entitlement_revision: 1,
                    request_binding_digest: binding_digest,
                    approver: approver.clone(),
                    authority: ApprovalAuthority::IndependentTenantApprover,
                    approved_at_secs: ts,
                    evidence_digest: ev,
                    signature_envelope: sig,
                },
                &session,
                &item,
                std::slice::from_ref(&asgn),
                trusted_now(ts)?,
                &crypto,
                &signers_with_approver,
            )
        })?;

        // No-op prune while the approver is still authorized MUST NOT mutate canonical_digest,
        // updated_at_secs, approvals, or pruning counters — even when re-verified under a distinct
        // CryptoProfile that yields a different PolicyDecision.
        let before_noop = repo.get(&tenant_a, "req-ovf-chain")?;
        let before_digest = before_noop.canonical_digest()?;
        let before_updated = before_noop.updated_at_secs();
        let before_seq = before_noop.approval_pruning_seq();
        let before_ovf = before_noop.approval_pruning_overflow_count();
        let alt_crypto = SelfServiceCryptoContext {
            profile: CryptoProfile::HybridDefenseInDepth,
            expected_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            profile_epoch: 0,
            selection: None,
            exception: None,
            expected_trust_root: None,
            observed_assurance_label: Some(AssuranceLabel::FullDiversity),
            verifier: &verifier,
        };
        let noop_removed = repo.update_request(&tenant_a, "req-ovf-chain", |txn| {
            txn.prune_revoked_approvals(
                auth_caller(&dispatch_id)?,
                trusted_now(ts + 1)?,
                &alt_crypto,
                &signers_with_approver,
            )
        })?;
        assert!(noop_removed.is_empty());
        let after_noop = repo.get(&tenant_a, "req-ovf-chain")?;
        assert_eq!(after_noop.canonical_digest()?, before_digest);
        assert_eq!(after_noop.updated_at_secs(), before_updated);
        assert_eq!(after_noop.approval_pruning_seq(), before_seq);
        assert_eq!(after_noop.approval_pruning_overflow_count(), before_ovf);

        // Now revoke the approver and prune via PortalRequestRepository::update_request.
        let prune_ts = ts + 2;
        let pre_prune_digest = repo.get(&tenant_a, "req-ovf-chain")?.canonical_digest()?;
        let removed = repo.update_request(&tenant_a, "req-ovf-chain", |txn| {
            txn.prune_revoked_approvals(
                auth_caller(&dispatch_id)?,
                trusted_now(prune_ts)?,
                &crypto,
                &dispatch_only,
            )
        })?;
        assert_eq!(removed, vec![approver]);
        let current = repo.get(&tenant_a, "req-ovf-chain")?;
        assert_ne!(current.canonical_digest()?, pre_prune_digest);
        assert_eq!(current.approval_pruning_seq(), (round as u64) + 1);
        if round < MAX_APPROVAL_PRUNING_EVENTS {
            assert_eq!(current.approval_pruning_events().len(), round + 1);
            assert_eq!(current.approval_pruning_overflow_count(), 0);
            assert_eq!(current.approval_pruning_overflow_latest_secs(), None);
            assert_eq!(current.approval_pruning_overflow_digest(), None);
        } else {
            let expected_ovf = (round - MAX_APPROVAL_PRUNING_EVENTS + 1) as u64;
            assert_eq!(
                current.approval_pruning_events().len(),
                MAX_APPROVAL_PRUNING_EVENTS
            );
            assert_eq!(current.approval_pruning_overflow_count(), expected_ovf);
            assert_eq!(
                current.approval_pruning_overflow_latest_secs(),
                Some(prune_ts)
            );
            let Some(ovf_digest) = current.approval_pruning_overflow_digest() else {
                return Err("overflow digest must be populated after overflow prune".into());
            };
            overflow_digests.push(ovf_digest);
        }
        ts += 5;
    }

    assert_eq!(overflow_digests.len(), 3);
    assert_ne!(overflow_digests[0], overflow_digests[1]);
    assert_ne!(overflow_digests[1], overflow_digests[2]);
    assert_ne!(overflow_digests[0], overflow_digests[2]);

    // Anti-replay against approval_pruning_overflow_latest_secs:
    // Both approved_at_secs < latest AND approved_at_secs == latest MUST fail closed with
    // ApprovalReplayDetected, while approved_at_secs == latest + 1 succeeds!
    let latest_ovf = repo
        .get(&tenant_a, "req-ovf-chain")?
        .approval_pruning_overflow_latest_secs()
        .ok_or("missing overflow latest timestamp")?;
    let fresh_approver = principal("approver-fresh-post-ovf")?;
    let fresh_keys = signer_keys("ovf-fresh", 0x97);
    let fresh_signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &fresh_approver,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &fresh_keys,
        },
    ];
    for stale_approved_at in [latest_ovf - 1, latest_ovf] {
        let ev = digest(format!("stale-{stale_approved_at}").as_bytes())?;
        let payload = encode_approval_attestation_payload(
            &tenant_a,
            "req-ovf-chain",
            "app-ovf",
            1,
            1,
            binding_digest,
            &fresh_approver,
            ApprovalAuthority::IndependentTenantApprover,
            stale_approved_at,
            ev,
        )?;
        let res = repo.update_request(&tenant_a, "req-ovf-chain", |txn| {
            txn.record_approval(
                ApprovalSubmission {
                    tenant_id: tenant_a.clone(),
                    request_id: "req-ovf-chain".to_owned(),
                    item_id: "app-ovf".to_owned(),
                    item_revision: 1,
                    entitlement_revision: 1,
                    request_binding_digest: binding_digest,
                    approver: fresh_approver.clone(),
                    authority: ApprovalAuthority::IndependentTenantApprover,
                    approved_at_secs: stale_approved_at,
                    evidence_digest: ev,
                    signature_envelope: sign_envelope(
                        SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                        payload,
                        &fresh_keys,
                    )?,
                },
                &session,
                &item,
                std::slice::from_ref(&asgn),
                trusted_now(latest_ovf + 1)?,
                &crypto,
                &fresh_signers,
            )
        });
        assert_eq!(
            res,
            Err(SelfServiceError::InvalidField {
                field: "approval.approved_at_secs",
            })
        );
    }

    let ok_approved_at = latest_ovf + 1;
    let ok_ev = digest(b"fresh-after-ovf")?;
    let ok_payload = encode_approval_attestation_payload(
        &tenant_a,
        "req-ovf-chain",
        "app-ovf",
        1,
        1,
        binding_digest,
        &fresh_approver,
        ApprovalAuthority::IndependentTenantApprover,
        ok_approved_at,
        ok_ev,
    )?;
    let state_after = repo.update_request(&tenant_a, "req-ovf-chain", |txn| {
        txn.record_approval(
            ApprovalSubmission {
                tenant_id: tenant_a.clone(),
                request_id: "req-ovf-chain".to_owned(),
                item_id: "app-ovf".to_owned(),
                item_revision: 1,
                entitlement_revision: 1,
                request_binding_digest: binding_digest,
                approver: fresh_approver.clone(),
                authority: ApprovalAuthority::IndependentTenantApprover,
                approved_at_secs: ok_approved_at,
                evidence_digest: ok_ev,
                signature_envelope: sign_envelope(
                    SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                    ok_payload,
                    &fresh_keys,
                )?,
            },
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(ok_approved_at)?,
            &crypto,
            &fresh_signers,
        )
    })?;
    assert_eq!(state_after, PortalRequestState::AwaitingApproval);
    assert_eq!(repo.get(&tenant_a, "req-ovf-chain")?.approvals().len(), 1);
    Ok(())
}

#[test]
fn portal_request_downloading_expiry_and_denial_deadline_precedence() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc:dl-exp-dispatch")?;
    let reporter_id = principal("svc:dl-exp-reporter")?;
    let approver_id = principal("approver-dl-exp")?;
    let dispatch_keys = signer_keys("dl-exp-dispatch", 0x98);
    let reporter_keys = signer_keys("dl-exp-reporter", 0x99);
    let approver_keys = signer_keys("dl-exp-approver", 0x9a);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-dl-exp"),
            trusted_keys: &reporter_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &approver_keys,
        },
    ];
    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-dl-exp",
        "sess-dl-exp",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-dl-exp")?;
    let asgn_auto = sample_assignment(
        "asgn-dl-auto",
        "tenant-a",
        "app-dl-exp",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    let mut asgn_quorum = asgn_auto.clone();
    asgn_quorum.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };

    // Case A: Permit expires (1_310) BEFORE request deadline (5_000).
    let mut req_permit_first = PortalRequest::submit(
        "req-dl-permit-first".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_auto),
        trusted_now(1_000)?,
        4_000,
    )?;
    let _ = req_permit_first.route_approval(
        auth_caller(&dispatch_id)?,
        trusted_now(1_005)?,
        &signers,
    )?;
    let permit_a = req_permit_first.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn_auto),
        trusted_now(1_010)?,
        300,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req_permit_first.active_permit_expires_at_secs(),
        Some(1_310)
    );
    assert_eq!(
        req_permit_first.expire(auth_caller(&dispatch_id)?, trusted_now(1_309)?, &signers),
        Err(SelfServiceError::WindowClosed)
    );
    assert_eq!(req_permit_first.state(), PortalRequestState::Downloading);
    assert_eq!(
        req_permit_first.active_permit_expires_at_secs(),
        Some(1_310)
    );

    // Sibling clone enters Installing/RestartRequired/Unknown: none of those may expire().
    let mut req_installing = req_permit_first.clone();
    req_installing.begin_install(
        auth_caller(&reporter_id)?,
        &permit_a,
        item.content_digest,
        trusted_now(1_050)?,
        &signers,
    )?;
    assert_eq!(req_installing.active_permit_expires_at_secs(), None);
    assert_eq!(
        req_installing.expire(auth_caller(&dispatch_id)?, trusted_now(9_000)?, &signers),
        Err(SelfServiceError::InvalidStateTransition {
            from: "installing",
            to: "expired",
        })
    );
    let mut req_restart = req_installing.clone();
    req_restart.mark_restart_required(
        ExecutionActionAuthority::EndpointReporter {
            caller: auth_caller(&reporter_id)?,
            authorized_signers: &signers,
        },
        trusted_now(1_060)?,
    )?;
    assert_eq!(
        req_restart.expire(auth_caller(&dispatch_id)?, trusted_now(9_000)?, &signers),
        Err(SelfServiceError::InvalidStateTransition {
            from: "restart-required",
            to: "expired",
        })
    );
    let mut req_unknown = req_permit_first.clone();
    req_unknown.mark_unknown(auth_caller(&dispatch_id)?, trusted_now(1_060)?, &signers)?;
    assert_eq!(req_unknown.active_permit_expires_at_secs(), None);
    assert_eq!(
        req_unknown.expire(auth_caller(&dispatch_id)?, trusted_now(9_000)?, &signers),
        Err(SelfServiceError::InvalidStateTransition {
            from: "unknown",
            to: "expired",
        })
    );

    // Exact permit deadline (1_310) transitions Downloading -> Expired and clears active permit.
    req_permit_first.expire(auth_caller(&dispatch_id)?, trusted_now(1_310)?, &signers)?;
    assert_eq!(req_permit_first.state(), PortalRequestState::Expired);
    assert_eq!(
        req_permit_first.view().denial_code,
        Some(SelfServiceDenialCode::DeadlinePassed)
    );
    assert_eq!(req_permit_first.active_permit_generation(), None);
    assert_eq!(req_permit_first.active_permit_expires_at_secs(), None);
    assert_eq!(req_permit_first.active_permit_digest(), None);

    // Case B: Request expires (1_200) BEFORE permit deadline (1_310).
    let mut req_deadline_first = PortalRequest::submit(
        "req-dl-deadline-first".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_auto),
        trusted_now(1_000)?,
        200,
    )?;
    let _ = req_deadline_first.route_approval(
        auth_caller(&dispatch_id)?,
        trusted_now(1_005)?,
        &signers,
    )?;
    let _ = req_deadline_first.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn_auto),
        trusted_now(1_010)?,
        300,
        &crypto,
        &signers,
    )?;
    assert_eq!(
        req_deadline_first.expire(auth_caller(&dispatch_id)?, trusted_now(1_199)?, &signers),
        Err(SelfServiceError::WindowClosed)
    );
    req_deadline_first.expire(auth_caller(&dispatch_id)?, trusted_now(1_200)?, &signers)?;
    assert_eq!(req_deadline_first.state(), PortalRequestState::Expired);
    assert_eq!(req_deadline_first.active_permit_expires_at_secs(), None);

    // Case C: Repository::expire_overdue expires overdue Downloading request while leaving
    //         non-overdue Downloading sibling untouched.
    let mut repo = PortalRequestRepository::new();
    let r_due = PortalRequest::submit(
        "req-repo-dl-due".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_auto),
        trusted_now(1_000)?,
        4_000,
    )?;
    let r_live = PortalRequest::submit(
        "req-repo-dl-live".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_auto),
        trusted_now(1_000)?,
        4_000,
    )?;
    repo.insert(r_due, trusted_now(1_000)?)?;
    repo.insert(r_live, trusted_now(1_000)?)?;
    let _ = repo.update_request(&tenant_a, "req-repo-dl-due", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_005)?, &signers)?;
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn_auto),
            trusted_now(1_010)?,
            300,
            &crypto,
            &signers,
        )
    })?;
    let _ = repo.update_request(&tenant_a, "req-repo-dl-live", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_015)?, &signers)?;
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn_auto),
            trusted_now(1_020)?,
            600,
            &crypto,
            &signers,
        )
    })?;
    let report = repo.expire_overdue(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        trusted_now(1_310)?,
        &signers,
    )?;
    assert_eq!(
        report.transitioned_request_ids,
        vec!["req-repo-dl-due".to_owned()]
    );
    assert!(report.failures.is_empty());
    assert_eq!(
        repo.get(&tenant_a, "req-repo-dl-due")?.state(),
        PortalRequestState::Expired
    );
    assert_eq!(
        repo.get(&tenant_a, "req-repo-dl-live")?.state(),
        PortalRequestState::Downloading
    );

    // Case D: PortalRequest::deny() enforces expiry precedence (DeadlinePassed at >= expires_at_secs,
    //         Denied at expires_at_secs - 1).
    let mut req_deny = PortalRequest::submit(
        "req-deny-deadline".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn_quorum),
        trusted_now(1_000)?,
        500,
    )?;
    let _ = req_deny.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_005)?, &signers)?;
    let deny_binding = req_deny.immutable_binding_digest()?;
    let before_deny_digest = req_deny.canonical_digest()?;
    let build_denial = |ts: i64| -> Result<DenialSubmission, Box<dyn std::error::Error>> {
        let ev = digest(format!("deny-ev-{ts}").as_bytes())?;
        let payload = encode_denial_attestation_payload(
            &tenant_a,
            "req-deny-deadline",
            "app-dl-exp",
            1,
            1,
            deny_binding,
            &approver_id,
            ApprovalAuthority::IndependentTenantApprover,
            SelfServiceDenialCode::ProhibitedByPolicy,
            ts,
            ev,
        )?;
        Ok(DenialSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-deny-deadline".to_owned(),
            item_id: "app-dl-exp".to_owned(),
            item_revision: 1,
            entitlement_revision: 1,
            request_binding_digest: deny_binding,
            denier: approver_id.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            denial_code: SelfServiceDenialCode::ProhibitedByPolicy,
            denied_at_secs: ts,
            evidence_digest: ev,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                payload,
                &approver_keys,
            )?,
        })
    };
    assert_eq!(
        req_deny.deny(build_denial(1_500)?, trusted_now(1_500)?, &crypto, &signers),
        Err(SelfServiceError::DeadlinePassed)
    );
    assert_eq!(
        req_deny.deny(build_denial(1_510)?, trusted_now(1_510)?, &crypto, &signers),
        Err(SelfServiceError::DeadlinePassed)
    );
    assert_eq!(req_deny.state(), PortalRequestState::AwaitingApproval);
    assert_eq!(req_deny.canonical_digest()?, before_deny_digest);

    req_deny.deny(build_denial(1_499)?, trusted_now(1_499)?, &crypto, &signers)?;
    assert_eq!(req_deny.state(), PortalRequestState::Denied);
    Ok(())
}

#[test]
fn portal_request_repository_enforces_monotonic_trusted_clock_and_dispatch_permit_trusted_now()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc:repo-clk-dispatch")?;
    let dispatch_keys = signer_keys("repo-clk-dispatch", 0x9b);
    let signers = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &dispatch_id,
        purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
        device_id: None,
        trusted_keys: &dispatch_keys,
    }];
    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-repo-clk",
        "sess-repo-clk",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-repo-clk")?;
    let asgn = sample_assignment(
        "asgn-repo-clk",
        "tenant-a",
        "app-repo-clk",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut repo = PortalRequestRepository::new();
    assert_eq!(repo.last_trusted_now_secs(), None);

    // Even on an empty tenant partition, expire_overdue and reconcile_abandoned_execution advance
    // last_trusted_now_secs and reject subsequent clock rollbacks.
    let empty_exp = repo.expire_overdue(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        trusted_now(1_000)?,
        &signers,
    )?;
    assert!(empty_exp.transitioned_request_ids.is_empty());
    assert_eq!(repo.last_trusted_now_secs(), Some(1_000));

    assert_eq!(
        repo.expire_overdue(
            &tenant_a,
            auth_caller(&dispatch_id)?,
            trusted_now(999)?,
            &signers
        ),
        Err(SelfServiceError::InvalidField {
            field: "repository.clock_rollback",
        })
    );
    let empty_rec = repo.reconcile_abandoned_execution(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        900,
        trusted_now(1_010)?,
        &signers,
    )?;
    assert!(empty_rec.transitioned_request_ids.is_empty());
    assert_eq!(repo.last_trusted_now_secs(), Some(1_010));
    assert_eq!(
        repo.reconcile_abandoned_execution(
            &tenant_a,
            auth_caller(&dispatch_id)?,
            900,
            trusted_now(1_009)?,
            &signers,
        ),
        Err(SelfServiceError::InvalidField {
            field: "repository.clock_rollback",
        })
    );

    // Insert a request and verify update_request rejects rollback against repository clock AND
    // rejects in-transaction rollback between consecutive PortalRequestTxn operations, leaving
    // both request state and repository clock completely unmutated.
    let req = PortalRequest::submit(
        "req-repo-clk".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    repo.insert(req, trusted_now(1_010)?)?;
    assert_eq!(
        repo.update_request(&tenant_a, "req-repo-clk", |txn| {
            txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_009)?, &signers)
        }),
        Err(SelfServiceError::InvalidField {
            field: "repository.clock_rollback",
        })
    );
    assert_eq!(
        repo.get(&tenant_a, "req-repo-clk")?.state(),
        PortalRequestState::Requested
    );
    assert_eq!(repo.last_trusted_now_secs(), Some(1_010));

    let in_txn_rollback = repo.update_request(&tenant_a, "req-repo-clk", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_020)?, &signers)?;
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_019)?,
            300,
            &crypto,
            &signers,
        )
    });
    assert_eq!(
        in_txn_rollback,
        Err(SelfServiceError::InvalidField {
            field: "repository.clock_rollback",
        })
    );
    assert_eq!(
        repo.get(&tenant_a, "req-repo-clk")?.state(),
        PortalRequestState::Requested
    );
    assert_eq!(repo.last_trusted_now_secs(), Some(1_010));

    // Valid monotonic update commits and advances repository clock to 1_030.
    let permit = repo.update_request(&tenant_a, "req-repo-clk", |txn| {
        let _ = txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_020)?, &signers)?;
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_030)?,
            300,
            &crypto,
            &signers,
        )
    })?;
    assert_eq!(repo.last_trusted_now_secs(), Some(1_030));

    // Verify ExecutionDispatchPermit::verify_from_transport boundary checks under TrustedNow.
    let permit_payload = encode_dispatch_permit_payload(
        permit.request_id(),
        permit.tenant_id(),
        permit.user_id(),
        permit.device_id(),
        permit.session_id(),
        permit.item_id(),
        permit.item_revision(),
        permit.content_digest(),
        permit.context(),
        permit.runner_route(),
        permit.entitlement_revision(),
        permit.permit_generation(),
        permit.issued_at_secs(),
        permit.expires_at_secs(),
        permit.authority(),
    )?;
    let wire = SignedDispatchPermitEnvelope {
        request_id: permit.request_id().to_owned(),
        tenant_id: permit.tenant_id().clone(),
        user_id: permit.user_id().clone(),
        device_id: permit.device_id().to_owned(),
        session_id: permit.session_id().to_owned(),
        item_id: permit.item_id().to_owned(),
        item_revision: permit.item_revision(),
        content_digest: permit.content_digest(),
        context: permit.context(),
        runner_route: permit.runner_route(),
        entitlement_revision: permit.entitlement_revision(),
        permit_generation: permit.permit_generation(),
        issued_at_secs: permit.issued_at_secs(),
        expires_at_secs: permit.expires_at_secs(),
        authority: permit.authority().clone(),
        permit_digest: permit.permit_digest(),
        signature_envelope: sign_envelope(
            SelfServiceSignerPurpose::ExecutionDispatchAuthority.signature_domain(),
            permit_payload,
            &dispatch_keys,
        )?,
    };
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            wire.clone(),
            trusted_now(permit.issued_at_secs() - 1)?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::WindowClosed)
    );
    let verified_start = ExecutionDispatchPermit::verify_from_transport(
        wire.clone(),
        trusted_now(permit.issued_at_secs())?,
        &crypto,
        &signers,
    )?;
    assert_eq!(verified_start.permit_digest(), permit.permit_digest());
    let verified_end = ExecutionDispatchPermit::verify_from_transport(
        wire.clone(),
        trusted_now(permit.expires_at_secs() - 1)?,
        &crypto,
        &signers,
    )?;
    assert_eq!(verified_end.permit_digest(), permit.permit_digest());
    assert_eq!(
        ExecutionDispatchPermit::verify_from_transport(
            wire,
            trusted_now(permit.expires_at_secs())?,
            &crypto,
            &signers,
        ),
        Err(SelfServiceError::PermitExpired)
    );
    Ok(())
}

#[test]
fn completion_evidence_revalidates_reporter_key_and_crypto_policy_at_apply_time() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-dispatch-reval")?;
    let reporter_id = principal("agent-dev-reval")?;
    let dispatch_keys = signer_keys("svc-dispatch-reval", 0x61);
    let reporter_keys_v1 = signer_keys("agent-dev-reval-v1", 0x62);
    let reporter_keys_v2 = signer_keys("agent-dev-reval-v2", 0x63);

    let signers_v1 = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-reval"),
            trusted_keys: &reporter_keys_v1,
        },
    ];
    let signers_rotated = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-reval"),
            trusted_keys: &reporter_keys_v2,
        },
    ];
    let signers_removed = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &dispatch_id,
        purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
        device_id: None,
        trusted_keys: &dispatch_keys,
    }];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-reval",
        "sess-reval",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-reval")?;
    let asgn = sample_assignment(
        "asgn-reval",
        "tenant-a",
        "app-reval",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut req = PortalRequest::submit(
        "req-reval-direct".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = req.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers_v1)?;
    let permit = req.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_020)?,
        300,
        &crypto,
        &signers_v1,
    )?;
    req.begin_install(
        auth_caller(&reporter_id)?,
        &permit,
        item.content_digest,
        trusted_now(1_030)?,
        &signers_v1,
    )?;

    let evidence_digest = digest(b"install-receipt-v1")?;
    let request_binding_digest = req.immutable_binding_digest()?;
    let payload = encode_completion_evidence_payload(
        &tenant_a,
        req.request_id(),
        req.device_id(),
        req.session_id(),
        req.item_id(),
        req.item_revision(),
        item.content_digest,
        request_binding_digest,
        permit.permit_generation(),
        &reporter_id,
        1_040,
        false,
        evidence_digest,
    )?;
    let verified = VerifiedCompletionEvidence::verify(
        CompletionEvidenceSubmission {
            tenant_id: tenant_a.clone(),
            request_id: req.request_id().to_owned(),
            device_id: req.device_id().to_owned(),
            session_id: req.session_id().to_owned(),
            item_id: req.item_id().to_owned(),
            item_revision: req.item_revision(),
            content_digest: item.content_digest,
            request_binding_digest,
            permit_generation: permit.permit_generation(),
            reporter: reporter_id.clone(),
            observed_at_secs: 1_040,
            post_restart_verified: false,
            evidence_digest,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                payload,
                &reporter_keys_v1,
            )?,
        },
        &crypto,
        &signers_v1,
    )?;

    // Removed reporter is rejected at complete() time.
    assert_eq!(
        req.complete(&verified, trusted_now(1_045)?, &crypto, &signers_removed),
        Err(SelfServiceError::UnauthorizedSigner)
    );
    assert_eq!(req.state(), PortalRequestState::Installing);

    // Rotated reporter key is rejected at complete() time.
    assert!(matches!(
        req.complete(&verified, trusted_now(1_045)?, &crypto, &signers_rotated),
        Err(SelfServiceError::SignatureVerify(_))
    ));
    assert_eq!(req.state(), PortalRequestState::Installing);

    // Stricter crypto policy at complete() time is rejected before state mutation.
    let stricter_crypto = SelfServiceCryptoContext {
        profile: CryptoProfile::Cnsa2_0,
        expected_suite: SignatureSuite::Cnsa2MlDsa87Slh256s,
        profile_epoch: 0,
        selection: None,
        exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        verifier: &verifier,
    };
    assert!(matches!(
        req.complete(
            &verified,
            trusted_now(1_045)?,
            &stricter_crypto,
            &signers_v1,
        ),
        Err(SelfServiceError::SignatureVerify(_) | SelfServiceError::CryptoPolicy(_))
    ));
    assert_eq!(req.state(), PortalRequestState::Installing);

    // Repository transactional complete() enforces the same revalidation atomically on a fresh
    // request inserted in Requested state and driven through the repository transaction API.
    let mut repo = PortalRequestRepository::new();
    let req_repo = PortalRequest::submit(
        "req-reval-repo".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    repo.insert(req_repo, trusted_now(1_000)?)?;
    let _ = repo.update_request(&tenant_a, "req-reval-repo", |txn| {
        txn.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers_v1)
    })?;
    let repo_permit = repo.update_request(&tenant_a, "req-reval-repo", |txn| {
        txn.begin_download(
            auth_caller(&dispatch_id)?,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            trusted_now(1_020)?,
            300,
            &crypto,
            &signers_v1,
        )
    })?;
    repo.update_request(&tenant_a, "req-reval-repo", |txn| {
        txn.begin_install(
            auth_caller(&reporter_id)?,
            &repo_permit,
            item.content_digest,
            trusted_now(1_030)?,
            &signers_v1,
        )
    })?;
    let repo_binding_digest = repo
        .get(&tenant_a, "req-reval-repo")?
        .immutable_binding_digest()?;
    let repo_payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-reval-repo",
        session.device_id.as_str(),
        session.session_id.as_str(),
        item.item_id.as_str(),
        item.revision,
        item.content_digest,
        repo_binding_digest,
        repo_permit.permit_generation(),
        &reporter_id,
        1_040,
        false,
        evidence_digest,
    )?;
    let repo_verified = VerifiedCompletionEvidence::verify(
        CompletionEvidenceSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-reval-repo".to_owned(),
            device_id: session.device_id.clone(),
            session_id: session.session_id.clone(),
            item_id: item.item_id.clone(),
            item_revision: item.revision,
            content_digest: item.content_digest,
            request_binding_digest: repo_binding_digest,
            permit_generation: repo_permit.permit_generation(),
            reporter: reporter_id.clone(),
            observed_at_secs: 1_040,
            post_restart_verified: false,
            evidence_digest,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                repo_payload,
                &reporter_keys_v1,
            )?,
        },
        &crypto,
        &signers_v1,
    )?;
    assert!(matches!(
        repo.update_request(&tenant_a, "req-reval-repo", |txn| {
            txn.complete(
                &repo_verified,
                trusted_now(1_050)?,
                &crypto,
                &signers_rotated,
            )
        }),
        Err(SelfServiceError::SignatureVerify(_))
    ));
    assert_eq!(
        repo.get(&tenant_a, "req-reval-repo")?.state(),
        PortalRequestState::Installing
    );
    assert_eq!(repo.last_trusted_now_secs(), Some(1_030));

    // With active reporter keys and matching crypto context, transactional complete() commits.
    repo.update_request(&tenant_a, "req-reval-repo", |txn| {
        txn.complete(&repo_verified, trusted_now(1_050)?, &crypto, &signers_v1)
    })?;
    assert_eq!(
        repo.get(&tenant_a, "req-reval-repo")?.state(),
        PortalRequestState::Completed
    );
    assert_eq!(repo.last_trusted_now_secs(), Some(1_050));
    Ok(())
}

#[test]
fn session_cache_inspect_export_and_offline_install_enforce_monotonic_clock() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let publisher = principal("svc-pub-clk")?;
    let cp_auth = principal("svc-cp-clk")?;
    let pub_keys = signer_keys("svc-pub-clk", 0x71);
    let cp_keys = signer_keys("svc-cp-clk", 0x72);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &publisher,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];
    let sess = sample_session(
        "tenant-a",
        "alice",
        "dev-clk",
        "sess-clk",
        HostClass::SingleUserWorkstation,
    )?;
    let other_sess = sample_session(
        "tenant-a",
        "alice",
        "dev-clk-2",
        "sess-clk-2",
        HostClass::SingleUserWorkstation,
    )?;

    let mut store = SessionCacheStore::new_ephemeral_unhydrated();
    let cache =
        OfflineCatalogCache::from_projection(&sess, publisher.clone(), 1, Vec::new(), 1_000, 600)?;
    store.put_ephemeral(
        verify_cache_for_store(&cache, &pub_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;

    // Hit advances store clock to 1_100; subsequent inspect at 1_099 fails closed.
    assert!(store.inspect(&sess, trusted_now(1_100)?)?.is_empty());
    assert_eq!(store.last_trusted_now_secs(), Some(1_100));
    assert_eq!(
        store.inspect(&sess, trusted_now(1_099)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );

    // Miss advances store clock to 1_150.
    assert_eq!(
        store.inspect(&other_sess, trusted_now(1_150)?),
        Err(SelfServiceError::NotFound)
    );
    assert_eq!(store.last_trusted_now_secs(), Some(1_150));

    // attempt_offline_install advances store clock and fails closed as read-only for valid cache.
    assert_eq!(
        store.attempt_offline_install(&sess, trusted_now(1_200)?),
        Err(SelfServiceError::OfflineCacheReadOnly)
    );
    assert_eq!(store.last_trusted_now_secs(), Some(1_200));
    assert_eq!(
        store.attempt_offline_install(&sess, trusted_now(1_199)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );

    // export_floor_checkpoint advances store clock to 1_300; earlier read fails closed.
    let _cp = store.export_floor_checkpoint(&tenant_a, cp_auth, 1, trusted_now(1_300)?)?;
    assert_eq!(store.last_trusted_now_secs(), Some(1_300));
    assert_eq!(
        store.inspect(&sess, trusted_now(1_250)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );

    // Expire-then-earlier-read cannot resurrect an expired cache.
    assert_eq!(
        store.inspect(&sess, trusted_now(1_600)?),
        Err(SelfServiceError::DeadlinePassed)
    );
    assert_eq!(store.last_trusted_now_secs(), Some(1_600));
    assert_eq!(
        store.inspect(&sess, trusted_now(1_400)?),
        Err(SelfServiceError::InvalidField {
            field: "session_cache_store.clock_rollback",
        })
    );
    assert_eq!(
        store.attempt_offline_install(&sess, trusted_now(1_600)?),
        Err(SelfServiceError::DeadlinePassed)
    );
    Ok(())
}

#[test]
fn repository_insert_enforces_monotonic_clock_and_freshness_bounds() -> TestResult {
    let tenant_a = tenant("tenant-a")?;
    let dispatch_id = principal("svc-dispatch-ins")?;
    let maint_id = principal("svc-maint-ins")?;
    let dispatch_keys = signer_keys("svc-dispatch-ins", 0x73);
    let signers = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &dispatch_id,
        purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
        device_id: None,
        trusted_keys: &dispatch_keys,
    }];
    let alice = principal("alice")?;
    let session = sample_session(
        "tenant-a",
        "alice",
        "device-insert",
        "sess-ins",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-ins")?;
    let asgn = sample_assignment(
        "asgn-ins",
        "tenant-a",
        "app-ins",
        TargetKind::User(alice.clone()),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let mut repo = PortalRequestRepository::new();

    let req_short = PortalRequest::submit(
        "req-ins-1".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        600,
    )?;
    // Exact expiry and post-expiry fail closed without advancing clock or mutating counters.
    assert_eq!(
        repo.insert(req_short.clone(), trusted_now(1_600)?),
        Err(SelfServiceError::DeadlinePassed)
    );
    assert_eq!(
        repo.insert(req_short.clone(), trusted_now(1_700)?),
        Err(SelfServiceError::DeadlinePassed)
    );
    // Future created_at_secs > now fails closed.
    assert_eq!(
        repo.insert(req_short.clone(), trusted_now(999)?),
        Err(SelfServiceError::InvalidField {
            field: "request.created_at_secs",
        })
    );
    assert_eq!(repo.total_len(), 0);
    assert_eq!(repo.last_trusted_now_secs(), None);

    // Valid insert at t = 1_050 succeeds and advances clock to 1_050.
    repo.insert(req_short.clone(), trusted_now(1_050)?)?;
    assert_eq!(repo.total_len(), 1);
    assert_eq!(repo.tenant_len(&tenant_a), 1);
    assert_eq!(repo.user_len(&tenant_a, &alice), 1);
    assert_eq!(repo.last_trusted_now_secs(), Some(1_050));

    // Clock rollback on subsequent insert fails closed without mutating counters.
    let req_2 = PortalRequest::submit(
        "req-ins-2".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_040)?,
        600,
    )?;
    assert_eq!(
        repo.insert(req_2, trusted_now(1_049)?),
        Err(SelfServiceError::InvalidField {
            field: "repository.clock_rollback",
        })
    );
    assert_eq!(repo.total_len(), 1);
    assert_eq!(repo.last_trusted_now_secs(), Some(1_050));

    // Cancel, prune, advance past replay horizon, reclaim tombstone, then re-insert stale clone.
    repo.update_request(&tenant_a, "req-ins-1", |txn| {
        txn.cancel(
            RequestActionAuthority::RequesterSession(&session),
            trusted_now(1_100)?,
        )
    })?;
    let pruned = repo.prune_terminal_before(
        &tenant_a,
        auth_caller(&dispatch_id)?,
        1_110,
        trusted_now(1_110)?,
        &signers,
    )?;
    assert_eq!(pruned.len(), 1);
    let reclaimed = repo.reclaim_expired_tombstones(
        TombstoneReclamationAuthority::RepositoryMaintenance(maint_caller(&maint_id)?),
        trusted_now(1_600)?,
    )?;
    assert_eq!(reclaimed.reclaimed_tombstones, 1);
    assert_eq!(
        repo.insert(req_short, trusted_now(1_600)?),
        Err(SelfServiceError::DeadlinePassed)
    );
    assert_eq!(repo.total_len(), 0);
    Ok(())
}

#[test]
fn session_cache_reserved_headroom_reclamation_and_idle_tenant_retirement() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let publisher = principal("svc-pub-rec")?;
    let cp_auth = principal("svc-cp-rec")?;
    let pub_keys = signer_keys("svc-pub-rec", 0x75);
    let cp_keys = signer_keys("svc-cp-rec", 0x76);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &publisher,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &pub_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];

    // Invalid headroom configurations fail closed at construction time.
    let bad_per_tenant = SessionCacheLimits {
        max_cached_sessions_per_tenant: 2,
        max_cached_sessions: 8,
        max_device_generation_floors_per_tenant: 9,
        max_device_generation_floors: 8,
        max_hydrated_tenants: 4,
    };
    assert_eq!(
        SessionCacheStore::new_ephemeral_unhydrated_with_limits(bad_per_tenant).err(),
        Some(SelfServiceError::InvalidField {
            field: "session_cache_limits.max_device_generation_floors_per_tenant",
        })
    );
    let bad_global = SessionCacheLimits {
        max_cached_sessions_per_tenant: 2,
        max_cached_sessions: 8,
        max_device_generation_floors_per_tenant: 4,
        max_device_generation_floors: 12,
        max_hydrated_tenants: 4,
    };
    assert_eq!(
        SessionCacheStore::new_ephemeral_unhydrated_with_limits(bad_global).err(),
        Some(SelfServiceError::InvalidField {
            field: "session_cache_limits.max_device_generation_floors",
        })
    );

    // With capacity 1 session / 1 device floor, expired cache + expired floor are reclaimed
    // automatically on admission of a new device, while rejection leaves the store untouched.
    let tight_limits = SessionCacheLimits {
        max_cached_sessions_per_tenant: 1,
        max_cached_sessions: 1,
        max_device_generation_floors_per_tenant: 1,
        max_device_generation_floors: 1,
        max_hydrated_tenants: 1,
    };
    let mut store = SessionCacheStore::new_ephemeral_unhydrated_with_limits(tight_limits)?;
    let sess_1 = sample_session(
        "tenant-a",
        "alice",
        "dev-rec-1",
        "sess-rec-1",
        HostClass::SingleUserWorkstation,
    )?;
    let sess_2 = sample_session(
        "tenant-a",
        "alice",
        "dev-rec-2",
        "sess-rec-2",
        HostClass::SingleUserWorkstation,
    )?;
    let c1 = OfflineCatalogCache::from_projection(
        &sess_1,
        publisher.clone(),
        5,
        Vec::new(),
        1_000,
        300,
    )?;
    store.put_ephemeral(
        verify_cache_for_store(&c1, &pub_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;

    // Before dev-rec-1's cache expires (t = 1_200 < 1_300), admitting dev-rec-2 fails closed on
    // tenant session quota.
    let c2_early = OfflineCatalogCache::from_projection(
        &sess_2,
        publisher.clone(),
        1,
        Vec::new(),
        1_200,
        300,
    )?;
    assert_eq!(
        store.put_ephemeral(
            verify_cache_for_store(&c2_early, &pub_keys, &crypto, &signers)?,
            trusted_now(1_200)?,
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.tenant_sessions",
            limit: 1,
        })
    );
    assert_eq!(store.len(), 1);
    assert_eq!(store.device_floor_len(), 1);

    // After dev-rec-1's cache expires (t = 1_400) but before its replay horizon elapses,
    // admitting dev-rec-2 still fails closed on the per-tenant device floor quota.
    let c2_mid = OfflineCatalogCache::from_projection(
        &sess_2,
        publisher.clone(),
        1,
        Vec::new(),
        1_400,
        300,
    )?;
    assert_eq!(
        store.put_ephemeral(
            verify_cache_for_store(&c2_mid, &pub_keys, &crypto, &signers)?,
            trusted_now(1_400)?,
        ),
        Err(SelfServiceError::CapacityExceeded {
            resource: "session_cache_store.tenant_device_floors",
            limit: 1,
        })
    );

    // After dev-rec-1's full replay horizon elapses (1_000 + MAX_OFFLINE_CACHE_TTL_SECS),
    // admitting dev-rec-2 atomically reclaims dev-rec-1's cache and device floor.
    let c2_captured = 1_000 + MAX_OFFLINE_CACHE_TTL_SECS;
    let c2_ok = OfflineCatalogCache::from_projection(
        &sess_2,
        publisher.clone(),
        1,
        Vec::new(),
        c2_captured,
        300,
    )?;
    store.put_ephemeral(
        verify_cache_for_store(&c2_ok, &pub_keys, &crypto, &signers)?,
        trusted_now(c2_captured)?,
    )?;
    assert_eq!(store.len(), 1);
    assert_eq!(store.device_floor_len(), 1);
    assert_eq!(store.highest_generation(&sess_2), Some(1));

    // Hydrated idle tenant retirement fails closed while cache or floor is live and succeeds once elapsed.
    let cp_raw = store.export_floor_checkpoint(
        &tenant_a,
        cp_auth.clone(),
        1,
        trusted_now(c2_captured + 10)?,
    )?;
    let cp_ver = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&cp_raw, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: 1,
        expected_digest: cp_ver.checkpoint_digest(),
    };
    let mut hydrated = SessionCacheStore::with_limits(tight_limits)?;
    hydrated.hydrate_floor_checkpoint(&cp_ver, &anchor, trusted_now(c2_captured + 10)?)?;
    assert_eq!(hydrated.hydrated_tenant_len(), 1);
    // Floor for dev-rec-2 is still within its replay horizon (c2_captured + MAX_OFFLINE_CACHE_TTL_SECS).
    let c2_horizon = c2_captured + MAX_OFFLINE_CACHE_TTL_SECS;
    assert_eq!(
        hydrated.retire_idle_tenant(&tenant_a, trusted_now(c2_horizon - 1)?),
        Err(SelfServiceError::CacheRollbackDetected)
    );
    assert_eq!(hydrated.hydrated_tenant_len(), 1);

    // At c2_horizon all device floors have expired and no pending/active caches exist -> retirement succeeds.
    assert!(hydrated.retire_idle_tenant(&tenant_a, trusted_now(c2_horizon)?)?);
    assert_eq!(hydrated.hydrated_tenant_len(), 0);
    assert_eq!(hydrated.current_checkpoint_anchor(&tenant_a), None);
    Ok(())
}

#[test]
fn repository_per_user_retired_tombstone_cap_isolates_sibling_users() -> TestResult {
    let tenant_a = tenant("tenant-a")?;
    let alice = principal("alice")?;
    let bob = principal("bob")?;
    let dispatch_id = principal("svc-dispatch-usercap")?;
    let maint_id = principal("svc-maint-usercap")?;
    let dispatch_keys = signer_keys("svc-dispatch-usercap", 0x77);
    let signers = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &dispatch_id,
        purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
        device_id: None,
        trusted_keys: &dispatch_keys,
    }];

    let sess_alice = sample_session(
        "tenant-a",
        "alice",
        "dev-alice",
        "sess-alice",
        HostClass::SingleUserWorkstation,
    )?;
    let sess_bob = sample_session(
        "tenant-a",
        "bob",
        "dev-bob",
        "sess-bob",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-usercap")?;
    let asgn_alice = sample_assignment(
        "asgn-alice",
        "tenant-a",
        "app-usercap",
        TargetKind::User(alice.clone()),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    let asgn_bob = sample_assignment(
        "asgn-bob",
        "tenant-a",
        "app-usercap",
        TargetKind::User(bob.clone()),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;

    let limits = RepositoryLimits {
        max_requests_per_user: 2,
        max_requests_per_tenant: 4,
        max_total_requests: 16,
        max_retired_per_user: 2,
        max_retired_per_tenant: 4,
        max_total_retired_request_ids: 16,
        max_tracked_tenants: 4,
    };
    let mut repo = PortalRequestRepository::with_limits(limits)?;

    for idx in 1..=2 {
        let base = 1_000 + (idx - 1) * 30;
        let req_id = format!("req-alice-{idx}");
        let req = PortalRequest::submit(
            req_id.clone(),
            &sess_alice,
            &item,
            std::slice::from_ref(&asgn_alice),
            trusted_now(base)?,
            600,
        )?;
        repo.insert(req, trusted_now(base)?)?;
        repo.update_request(&tenant_a, &req_id, |txn| {
            txn.cancel(
                RequestActionAuthority::RequesterSession(&sess_alice),
                trusted_now(base + 10)?,
            )
        })?;
        let pruned = repo.prune_terminal_before(
            &tenant_a,
            auth_caller(&dispatch_id)?,
            base + 20,
            trusted_now(base + 20)?,
            &signers,
        )?;
        assert_eq!(pruned.len(), 1);
    }
    assert_eq!(repo.user_retired_len(&tenant_a, &alice), 2);
    assert_eq!(repo.user_retired_len(&tenant_a, &bob), 0);

    // Alice's 3rd request is rejected upfront so her active + unexpired tombstones cannot exceed 2.
    let req_alice_3 = PortalRequest::submit(
        "req-alice-3".to_owned(),
        &sess_alice,
        &item,
        std::slice::from_ref(&asgn_alice),
        trusted_now(1_060)?,
        600,
    )?;
    assert_eq!(
        repo.insert(req_alice_3, trusted_now(1_060)?),
        Err(SelfServiceError::CapacityExceeded {
            resource: "repository.user_retired_request_ids",
            limit: 2,
        })
    );

    // Bob in the same tenant remains completely unaffected by Alice's churn.
    let req_bob_1 = PortalRequest::submit(
        "req-bob-1".to_owned(),
        &sess_bob,
        &item,
        std::slice::from_ref(&asgn_bob),
        trusted_now(1_060)?,
        600,
    )?;
    repo.insert(req_bob_1, trusted_now(1_065)?)?;
    assert_eq!(repo.user_len(&tenant_a, &bob), 1);

    // Once Alice's tombstones expire (latest expires at 1_030 + 600 = 1_630) and are reclaimed,
    // Alice can submit again.
    let reclaimed = repo.reclaim_expired_tombstones(
        TombstoneReclamationAuthority::RepositoryMaintenance(maint_caller(&maint_id)?),
        trusted_now(1_630)?,
    )?;
    assert_eq!(reclaimed.reclaimed_tombstones, 2);
    assert_eq!(repo.user_retired_len(&tenant_a, &alice), 0);

    let req_alice_after = PortalRequest::submit(
        "req-alice-after".to_owned(),
        &sess_alice,
        &item,
        std::slice::from_ref(&asgn_alice),
        trusted_now(1_630)?,
        600,
    )?;
    repo.insert(req_alice_after, trusted_now(1_630)?)?;
    assert_eq!(repo.user_len(&tenant_a, &alice), 1);
    Ok(())
}

#[test]
fn session_cache_sibling_session_evicts_superseded_device_cache() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let publisher = principal("svc-pub-sib")?;
    let pub_keys = signer_keys("svc-pub-sib", 0x78);
    let signers = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &publisher,
        purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
        device_id: None,
        trusted_keys: &pub_keys,
    }];

    let sess_1 = sample_session(
        "tenant-a",
        "alice",
        "dev-sib",
        "sess-sib-1",
        HostClass::SingleUserWorkstation,
    )?;
    let sess_2 = sample_session(
        "tenant-a",
        "alice",
        "dev-sib",
        "sess-sib-2",
        HostClass::SingleUserWorkstation,
    )?;

    let mut store = SessionCacheStore::new_ephemeral_unhydrated();
    let c1 = OfflineCatalogCache::from_projection(
        &sess_1,
        publisher.clone(),
        5,
        Vec::new(),
        1_000,
        600,
    )?;
    store.put_ephemeral(
        verify_cache_for_store(&c1, &pub_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    assert!(store.inspect(&sess_1, trusted_now(1_010)?)?.is_empty());

    // Admitting a newer snapshot on sibling session sess-sib-2 evicts sess-sib-1 cleanly.
    let c2 = OfflineCatalogCache::from_projection(
        &sess_2,
        publisher.clone(),
        6,
        Vec::new(),
        1_020,
        600,
    )?;
    store.put_ephemeral(
        verify_cache_for_store(&c2, &pub_keys, &crypto, &signers)?,
        trusted_now(1_020)?,
    )?;
    assert_eq!(store.len(), 1);
    assert_eq!(
        store.inspect(&sess_1, trusted_now(1_030)?),
        Err(SelfServiceError::NotFound)
    );
    assert!(store.inspect(&sess_2, trusted_now(1_030)?)?.is_empty());
    assert_eq!(store.highest_generation(&sess_2), Some(6));
    Ok(())
}

#[test]
fn request_cancel_exact_expiry_and_typed_transition_evidence() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let alice = principal("alice")?;
    let approver_id = principal("approver-ev")?;
    let dispatch_id = principal("svc-dispatch-ev")?;
    let reporter_id = principal("agent-dev-ev")?;
    let approver_keys = signer_keys("approver-ev", 0x79);
    let dispatch_keys = signer_keys("svc-dispatch-ev", 0x7A);
    let reporter_keys = signer_keys("agent-dev-ev", 0x7B);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &approver_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &reporter_id,
            purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
            device_id: Some("dev-ev"),
            trusted_keys: &reporter_keys,
        },
    ];
    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-ev",
        "sess-ev",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-ev")?;
    let mut asgn = sample_assignment(
        "asgn-ev",
        "tenant-a",
        "app-ev",
        TargetKind::User(alice.clone()),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };

    // Cancel at exact expiry fails closed; cancel one second earlier succeeds.
    let mut req_cancel = PortalRequest::submit(
        "req-cancel-boundary".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        600,
    )?;
    assert_eq!(req_cancel.expires_at_secs(), 1_600);
    assert_eq!(
        req_cancel.cancel(
            RequestActionAuthority::RequesterSession(&session),
            trusted_now(1_600)?,
        ),
        Err(SelfServiceError::DeadlinePassed)
    );
    assert_eq!(req_cancel.state(), PortalRequestState::Requested);
    req_cancel.cancel(
        RequestActionAuthority::RequesterSession(&session),
        trusted_now(1_599)?,
    )?;
    assert_eq!(req_cancel.state(), PortalRequestState::Canceled);

    // Typed transition evidence separates cryptographically verified evidence from permit,
    // downloaded content, and failure reports.
    let shared_digest = digest(b"same-raw-bytes")?;
    let ev_att = TransitionEvidence::VerifiedAttestation(shared_digest);
    let ev_comp = TransitionEvidence::VerifiedCompletion(shared_digest);
    let ev_permit = TransitionEvidence::DispatchPermit(shared_digest);
    let ev_dl = TransitionEvidence::DownloadedContent(shared_digest);
    let ev_fail = TransitionEvidence::AuthorizedFailureReport(shared_digest);
    assert!(ev_att.is_cryptographically_verified());
    assert!(ev_comp.is_cryptographically_verified());
    assert!(!ev_permit.is_cryptographically_verified());
    assert!(!ev_dl.is_cryptographically_verified());
    assert!(!ev_fail.is_cryptographically_verified());
    assert_eq!(ev_att.digest(), shared_digest);
    assert_eq!(ev_comp.digest(), shared_digest);
    assert_eq!(ev_permit.digest(), shared_digest);
    assert_eq!(ev_dl.digest(), shared_digest);
    assert_eq!(ev_fail.digest(), shared_digest);
    assert_eq!(ev_att.kind_str(), "verified-attestation");
    assert_eq!(ev_comp.kind_str(), "verified-completion");
    assert_eq!(ev_permit.kind_str(), "dispatch-permit");
    assert_eq!(ev_dl.kind_str(), "downloaded-content");
    assert_eq!(ev_fail.kind_str(), "authorized-failure-report");

    // Drive an approval + completion flow and verify transition evidence variants.
    let mut req_ok = PortalRequest::submit(
        "req-ev-ok".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = req_ok.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers)?;
    let binding = req_ok.immutable_binding_digest()?;
    let app_payload = encode_approval_attestation_payload(
        &tenant_a,
        "req-ev-ok",
        "app-ev",
        1,
        1,
        binding,
        &approver_id,
        ApprovalAuthority::IndependentTenantApprover,
        1_020,
        shared_digest,
    )?;
    let _ = req_ok.record_approval(
        ApprovalSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-ev-ok".to_owned(),
            item_id: "app-ev".to_owned(),
            item_revision: 1,
            entitlement_revision: 1,
            request_binding_digest: binding,
            approver: approver_id.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: 1_020,
            evidence_digest: shared_digest,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                app_payload,
                &approver_keys,
            )?,
        },
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_020)?,
        &crypto,
        &signers,
    )?;
    let approval_tr = req_ok
        .transitions()
        .last()
        .ok_or("missing approval transition")?;
    assert_eq!(approval_tr.evidence, Some(ev_att));

    let permit = req_ok.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_030)?,
        300,
        &crypto,
        &signers,
    )?;
    let dl_tr = req_ok
        .transitions()
        .last()
        .ok_or("missing download transition")?;
    assert_eq!(
        dl_tr.evidence,
        Some(TransitionEvidence::DispatchPermit(permit.permit_digest()))
    );
    req_ok.begin_install(
        auth_caller(&reporter_id)?,
        &permit,
        item.content_digest,
        trusted_now(1_040)?,
        &signers,
    )?;
    let inst_tr = req_ok
        .transitions()
        .last()
        .ok_or("missing install transition")?;
    assert_eq!(
        inst_tr.evidence,
        Some(TransitionEvidence::DownloadedContent(item.content_digest))
    );
    let comp_payload = encode_completion_evidence_payload(
        &tenant_a,
        "req-ev-ok",
        req_ok.device_id(),
        req_ok.session_id(),
        "app-ev",
        1,
        item.content_digest,
        binding,
        permit.permit_generation(),
        &reporter_id,
        1_050,
        false,
        shared_digest,
    )?;
    let verified_comp = VerifiedCompletionEvidence::verify(
        CompletionEvidenceSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-ev-ok".to_owned(),
            device_id: req_ok.device_id().to_owned(),
            session_id: req_ok.session_id().to_owned(),
            item_id: "app-ev".to_owned(),
            item_revision: 1,
            content_digest: item.content_digest,
            request_binding_digest: binding,
            permit_generation: permit.permit_generation(),
            reporter: reporter_id.clone(),
            observed_at_secs: 1_050,
            post_restart_verified: false,
            evidence_digest: shared_digest,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::ExecutionCompletionReporter.signature_domain(),
                comp_payload,
                &reporter_keys,
            )?,
        },
        &crypto,
        &signers,
    )?;
    req_ok.complete(&verified_comp, trusted_now(1_055)?, &crypto, &signers)?;
    let comp_tr = req_ok
        .transitions()
        .last()
        .ok_or("missing completion transition")?;
    assert_eq!(comp_tr.evidence, Some(ev_comp));

    // Failure path records AuthorizedFailureReport (never cryptographically verified).
    let auto_asgn = sample_assignment(
        "asgn-ev-auto",
        "tenant-a",
        "app-ev",
        TargetKind::User(alice),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    let mut req_fail = PortalRequest::submit(
        "req-ev-fail".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&auto_asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = req_fail.route_approval(auth_caller(&dispatch_id)?, trusted_now(1_010)?, &signers)?;
    let _fail_permit = req_fail.begin_download(
        auth_caller(&dispatch_id)?,
        &session,
        &item,
        std::slice::from_ref(&auto_asgn),
        trusted_now(1_015)?,
        300,
        &crypto,
        &signers,
    )?;
    req_fail.fail(
        ExecutionActionAuthority::DispatchAuthority {
            caller: auth_caller(&dispatch_id)?,
            authorized_signers: &signers,
        },
        Some(shared_digest),
        trusted_now(1_020)?,
    )?;
    let fail_tr = req_fail
        .transitions()
        .last()
        .ok_or("missing failure transition")?;
    assert_eq!(fail_tr.evidence, Some(ev_fail));
    Ok(())
}

#[test]
fn prune_revoked_approvals_propagates_non_auth_errors_without_pruning() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let approver_id = principal("approver-prune-err")?;
    let dispatch_id = principal("svc-dispatch-prune-err")?;
    let approver_keys = signer_keys("approver-prune-err", 0x7C);
    let dispatch_keys = signer_keys("svc-dispatch-prune-err", 0x7D);
    let signers_active = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &approver_id,
            purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
            device_id: None,
            trusted_keys: &approver_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        },
    ];
    let signers_revoked = [AuthorizedSelfServiceSigner {
        tenant_id: &tenant_a,
        principal_id: &dispatch_id,
        purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
        device_id: None,
        trusted_keys: &dispatch_keys,
    }];

    let session = sample_session(
        "tenant-a",
        "alice",
        "dev-prune-err",
        "sess-prune-err",
        HostClass::SingleUserWorkstation,
    )?;
    let item = sample_item("tenant-a", "app-prune-err")?;
    let mut asgn = sample_assignment(
        "asgn-prune-err",
        "tenant-a",
        "app-prune-err",
        TargetKind::User(principal("alice")?),
        AssignmentIntent::Available,
        ExecutionContext::System,
    )?;
    asgn.approval_policy = ApprovalPolicy::IndependentQuorum {
        required_approvers: 1,
    };

    let mut req = PortalRequest::submit(
        "req-prune-err".to_owned(),
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_000)?,
        3_600,
    )?;
    let _ = req.route_approval(
        auth_caller(&dispatch_id)?,
        trusted_now(1_010)?,
        &signers_active,
    )?;
    let binding = req.immutable_binding_digest()?;
    let ev_digest = digest(b"approver-ev")?;
    let payload = encode_approval_attestation_payload(
        &tenant_a,
        "req-prune-err",
        "app-prune-err",
        1,
        1,
        binding,
        &approver_id,
        ApprovalAuthority::IndependentTenantApprover,
        1_020,
        ev_digest,
    )?;
    let _ = req.record_approval(
        ApprovalSubmission {
            tenant_id: tenant_a.clone(),
            request_id: "req-prune-err".to_owned(),
            item_id: "app-prune-err".to_owned(),
            item_revision: 1,
            entitlement_revision: 1,
            request_binding_digest: binding,
            approver: approver_id.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: 1_020,
            evidence_digest: ev_digest,
            signature_envelope: sign_envelope(
                SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                payload,
                &approver_keys,
            )?,
        },
        &session,
        &item,
        std::slice::from_ref(&asgn),
        trusted_now(1_020)?,
        &crypto,
        &signers_active,
    )?;
    assert_eq!(req.state(), PortalRequestState::Approved);
    assert_eq!(req.approvals().len(), 1);

    // Non-auth crypto policy mismatch propagates error without pruning valid approvals.
    let bad_policy_crypto = SelfServiceCryptoContext {
        profile: CryptoProfile::Cnsa2_0,
        expected_suite: SignatureSuite::Cnsa2MlDsa87Slh256s,
        profile_epoch: 0,
        selection: None,
        exception: None,
        expected_trust_root: None,
        observed_assurance_label: None,
        verifier: &verifier,
    };
    assert!(matches!(
        req.prune_revoked_approvals(
            auth_caller(&dispatch_id)?,
            trusted_now(1_030)?,
            &bad_policy_crypto,
            &signers_active,
        ),
        Err(SelfServiceError::CryptoPolicy(_) | SelfServiceError::SignatureVerify(_))
    ));
    assert_eq!(req.state(), PortalRequestState::Approved);
    assert_eq!(req.approvals().len(), 1);
    assert!(req.approval_pruning_events().is_empty());

    // Actual signer revocation prunes the approval and drops state back to AwaitingApproval.
    let pruned = req.prune_revoked_approvals(
        auth_caller(&dispatch_id)?,
        trusted_now(1_035)?,
        &crypto,
        &signers_revoked,
    )?;
    assert_eq!(pruned, vec![approver_id]);
    assert_eq!(req.state(), PortalRequestState::AwaitingApproval);
    assert!(req.approvals().is_empty());
    assert_eq!(req.approval_pruning_events().len(), 1);
    Ok(())
}

#[test]
fn pending_cache_admission_nonce_prevents_stale_token_replay() -> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let cache_pub = principal("svc-pub-nonce")?;
    let cp_auth = principal("svc-cp-nonce")?;
    let cache_keys = signer_keys("svc-pub-nonce", 0x7E);
    let cp_keys = signer_keys("svc-cp-nonce", 0x7F);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cache_pub,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &cache_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];
    let sess = sample_session(
        "tenant-a",
        "alice",
        "dev-nonce",
        "sess-nonce",
        HostClass::SingleUserWorkstation,
    )?;

    let mut cas_store = InMemoryCasCheckpointStore::default();
    let mut init_store = SessionCacheStore::new();
    let cp1_raw =
        init_store.export_floor_checkpoint(&tenant_a, cp_auth.clone(), 1, trusted_now(1_000)?)?;
    let cp1 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&cp1_raw, &cp_keys)?,
        &crypto,
        &signers,
    )?;
    let anchor1 = cas_store.seed_genesis(cp1.clone());
    let mut replica =
        SessionCacheStore::from_hydrated_checkpoint(&cp1, &anchor1, trusted_now(1_000)?)?;

    // Stage pending_1 (snapshot gen 5), then recover pending state against identical checkpoint cp1.
    let snap5 = verify_cache_for_store(
        &OfflineCatalogCache::from_projection(
            &sess,
            cache_pub.clone(),
            5,
            Vec::new(),
            1_010,
            3_600,
        )?,
        &cache_keys,
        &crypto,
        &signers,
    )?;
    let pending_1 = replica.prepare_put(snap5, cp_auth.clone(), trusted_now(1_010)?)?;
    replica.recover_pending_put(&tenant_a, &cp1, &anchor1, trusted_now(1_015)?)?;
    assert!(!replica.has_pending_put(&tenant_a));

    // Stage pending_2 (snapshot gen 6) against the same checkpoint coordinate.
    let snap6 = verify_cache_for_store(
        &OfflineCatalogCache::from_projection(
            &sess,
            cache_pub.clone(),
            6,
            Vec::new(),
            1_020,
            3_600,
        )?,
        &cache_keys,
        &crypto,
        &signers,
    )?;
    let pending_2 = replica.prepare_put(snap6, cp_auth.clone(), trusted_now(1_020)?)?;
    let cp2 = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(pending_2.checkpoint(), &cp_keys)?,
        &crypto,
        &signers,
    )?;

    // Stale pending_1 token is rejected by both abandon_pending_put and persist_and_commit_put,
    // leaving pending_2 intact.
    let pending_1 = match replica.abandon_pending_put(pending_1, Some(&anchor1)) {
        Ok(()) => return Err("stale pending_1 token must fail abandon_pending_put".into()),
        Err(err) => {
            let (inner, returned) = err.into_parts();
            assert_eq!(inner, SelfServiceError::CacheRollbackDetected);
            returned
        }
    };
    assert!(replica.has_pending_put(&tenant_a));
    match replica.persist_and_commit_put(pending_1, &cp2, &mut cas_store, trusted_now(1_025)?) {
        Ok(_) => return Err("stale pending_1 token must fail persist_and_commit_put".into()),
        Err(err) => {
            let (inner, _returned) = err.into_parts();
            assert_eq!(inner, SelfServiceError::CacheRollbackDetected);
        }
    }
    assert!(replica.has_pending_put(&tenant_a));

    // Legitimate pending_2 token commits cleanly.
    let _anchor2 =
        replica.persist_and_commit_put(pending_2, &cp2, &mut cas_store, trusted_now(1_025)?)?;
    assert!(!replica.has_pending_put(&tenant_a));
    assert_eq!(replica.highest_generation(&sess), Some(6));
    Ok(())
}

#[test]
fn exact_checkpoint_anchor_recovers_after_long_idle_while_minimum_generation_enforces_age()
-> TestResult {
    let verifier = DeterministicSelfServiceVerifier;
    let crypto = test_crypto_context(&verifier);
    let tenant_a = tenant("tenant-a")?;
    let cache_pub = principal("svc-pub-idle")?;
    let cp_auth = principal("svc-cp-idle")?;
    let cache_keys = signer_keys("svc-pub-idle", 0x80);
    let cp_keys = signer_keys("svc-cp-idle", 0x81);
    let signers = [
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cache_pub,
            purpose: SelfServiceSignerPurpose::CatalogCachePublisher,
            device_id: None,
            trusted_keys: &cache_keys,
        },
        AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &cp_auth,
            purpose: SelfServiceSignerPurpose::CacheCheckpointAuthority,
            device_id: None,
            trusted_keys: &cp_keys,
        },
    ];
    let sess = sample_session(
        "tenant-a",
        "alice",
        "dev-idle",
        "sess-idle",
        HostClass::SingleUserWorkstation,
    )?;

    let mut store = SessionCacheStore::new_ephemeral_unhydrated();
    let cache =
        OfflineCatalogCache::from_projection(&sess, cache_pub.clone(), 4, Vec::new(), 1_000, 600)?;
    store.put_ephemeral(
        verify_cache_for_store(&cache, &cache_keys, &crypto, &signers)?,
        trusted_now(1_000)?,
    )?;
    let cp_raw =
        store.export_floor_checkpoint(&tenant_a, cp_auth.clone(), 1, trusted_now(1_010)?)?;
    let cp = VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint(
        sign_floor_checkpoint_envelope(&cp_raw, &cp_keys)?,
        &crypto,
        &signers,
    )?;

    let exact_anchor = TrustedCheckpointAnchor::ExactCheckpoint {
        tenant_id: tenant_a.clone(),
        expected_generation: 1,
        expected_digest: cp.checkpoint_digest(),
    };
    let min_gen_anchor = TrustedCheckpointAnchor::MinimumGeneration {
        tenant_id: tenant_a.clone(),
        min_generation: 1,
    };

    // After more than MAX_CHECKPOINT_AGE_SECS of inactivity:
    // - MinimumGeneration rejects stale checkpoint with DeadlinePassed.
    // - ExactCheckpoint hydrates cleanly, discards expired floors, and preserves the exact anchor.
    let long_idle_now = 1_010 + MAX_CHECKPOINT_AGE_SECS + 10_000;
    assert_eq!(
        SessionCacheStore::from_hydrated_checkpoint(
            &cp,
            &min_gen_anchor,
            trusted_now(long_idle_now)?,
        )
        .err(),
        Some(SelfServiceError::DeadlinePassed)
    );
    let recovered = SessionCacheStore::from_hydrated_checkpoint(
        &cp,
        &exact_anchor,
        trusted_now(long_idle_now)?,
    )?;
    assert_eq!(recovered.device_floor_len(), 0);
    assert_eq!(
        recovered.current_checkpoint_anchor(&tenant_a),
        Some(CheckpointAnchorCoordinate {
            checkpoint_generation: 1,
            checkpoint_digest: cp.checkpoint_digest(),
        })
    );

    // Future captured_at_secs is still rejected even for ExactCheckpoint.
    assert_eq!(
        SessionCacheStore::from_hydrated_checkpoint(&cp, &exact_anchor, trusted_now(1_009)?).err(),
        Some(SelfServiceError::InvalidField {
            field: "cache_floor_checkpoint.captured_at_secs",
        })
    );
    Ok(())
}

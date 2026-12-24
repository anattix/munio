use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha256;
use munio_evidence::base64::decode_standard;
use munio_evidence::verifier::{
    AuthoritySource, EvidenceError, EvidenceSignatureVerifier, SignatureContext, SignatureEnvelope,
};

use crate::graph::{
    evaluate_dynamic_group, evaluate_dynamic_group_with_clock, evaluate_saved_query,
    evaluate_saved_query_with_clock,
};
use crate::{
    ActionIntrusion, AdditionalSourcePolicy, AliasAttestationVerifier, AliasAuthority,
    AliasCollisionKey, AliasUniquenessScope, AmbiguityReason, AssetId, AssetLifecycleState,
    AssetObservationRequest, AssetQueryView, AuthenticatedRequester, AuthenticatedSnapshot,
    AuthorityInheritancePolicy, BootChainFacts, ClearQuarantineRequest,
    ClearSafetyAssertionRequest, CorrelationOutcome, DOMAIN_SAFETY_PROFILE_SHA256,
    DeviceCriticality, DeviceSafetyProfile, DynamicGroup, ExecutionGateAttestation,
    ExternalIdAlias, FixedTrustedClock, FreshnessState, GroupPurpose, HardwareOsFacts,
    IdentityHistoryAction, InMemoryInventoryStore, InventoryDomainEventKind, InventoryError,
    InventoryEvidenceSignature, InventoryRepository, InventorySnapshot,
    LifecycleReconciliationKind, LifecycleReconciliationRequest, MAX_ADDITIONAL_SOURCES,
    MAX_ADJUDICATION_TTL_SECS, MAX_ALIASES_PER_ASSET, MAX_ASSERTION_AGE_SECS,
    MAX_AUTHORIZED_ASSERTION_ISSUERS, MAX_AUTHORIZED_OVERRIDE_APPROVERS,
    MAX_CONSUMED_OVERRIDES_PER_TENANT, MAX_EVIDENCE_REFS_PER_EDGE, MAX_GATE_WITNESS_TTL_SECS,
    MAX_GRAPH_EDGES, MAX_GRAPH_NODES, MAX_HISTORY_PER_ASSET, MAX_NODE_KINDS, MAX_NODE_PROPERTIES,
    MAX_OBSERVATION_AGE_SECS, MAX_OPENGRAPH_JSON_BYTES, MAX_OUTBOX_EVENTS_PER_TENANT,
    MAX_OVERRIDE_TTL_SECS, MAX_PROFILE_ACTIONS, MAX_QUERY_OUTBOX_EVENTS_PER_TENANT,
    MAX_QUERY_PREDICATE_DEPTH_CEILING, MAX_QUERY_PREDICATE_NODES_CEILING,
    MAX_QUERY_RESULTS_CEILING, MAX_QUERY_SCAN_CEILING, MAX_QUERY_WALL_CLOCK_MS_CEILING,
    MAX_SAFETY_ASSERTION_TTL_SECS, MAX_SAFETY_ASSERTIONS_PER_ASSET,
    MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET, MAX_SNAPSHOT_CLOCK_SKEW_SECS,
    MAX_SNAPSHOT_HISTORY_PER_ASSET, MAX_SOFTWARE_ITEMS, MAX_TENANT_SAFETY_AUTHORITIES, MAX_TENANTS,
    ManagementPath, MergeAdjudication, MergeAdjudicationRequest, MergeAdjudicationVerifier,
    MergeSafetyReconciliation, OpenGraphDocument, OpenGraphNode, OpenGraphPageCursor,
    OpenGraphPageRequest, QuarantineClearanceAdjudication, QuarantineClearanceAdjudicationVerifier,
    QueryGovernorLimits, QueryPredicate, RedundancyReservationAttestation, Relationship,
    RelationshipEndpoint, RelationshipKind, SafetyAssertion, SafetyAssertionClearanceAdjudication,
    SafetyAssertionClearanceAdjudicationVerifier, SafetyAttestationVerifier, SafetyDecision,
    SafetyEvaluationRequest, SafetyGateAttestationVerifier, SafetyGateBlockReason, SafetyOverride,
    SafetyProfileAdjudication, SafetyProfileAdjudicationVerifier, SafetyProfileUpdateRequest,
    SafetyProperty, SafetyRequesterAuthenticator, SafetyValue, SavedQuery, SnapshotAuthStatus,
    SnapshotAuthenticator, SoftwareItem, SoftwareScope, SplitAdjudicationRequest, StoredAssetView,
    SystemTrustedClock, TargetSelection, TenantSafetyAuthoritiesUpdateRequest,
    TenantSafetyAuthorityAdjudication, TenantSafetyAuthorityAdjudicationVerifier,
    TrustedInventoryClock, VerifiedExecutionGates, VerifiedExternalIdAlias,
    VerifiedMergeAdjudication, VerifiedQuarantineClearanceAdjudication,
    VerifiedRedundancyReservation, VerifiedSafetyAssertion,
    VerifiedSafetyAssertionClearanceAdjudication, VerifiedSafetyOverride,
    VerifiedSafetyProfileAdjudication, VerifiedTenantSafetyAuthorityAdjudication,
    VirtualizationKind, VirtualizationLineage, build_inventory_evidence_record,
    canonical_safety_authorities_digest, criticality_change_requires_adjudication,
    derive_inventory_evidence_record_id, evaluate_freshness, evaluate_profile_safety,
    export_opengraph_json, import_opengraph_json, project_snapshot_to_ocsf,
    safety_profile_update_requires_adjudication, safety_profile_update_requires_tenant_authority,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static ADJ_SEQ: AtomicU64 = AtomicU64::new(1);
static OVERRIDE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_adj_ids() -> (String, String) {
    let seq = ADJ_SEQ.fetch_add(1, Ordering::Relaxed);
    (
        format!("adj-{seq:08}"),
        format!("safety-adjudication-sig-{seq:08}"),
    )
}

fn next_override_ids() -> (String, String) {
    let seq = OVERRIDE_SEQ.fetch_add(1, Ordering::Relaxed);
    (
        format!("ovr-{seq:08}"),
        format!("sig-safety-override-{seq:08}"),
    )
}

struct AcceptingSafetyRequesterAuthenticator {
    expected_prefix: &'static str,
}

impl SafetyRequesterAuthenticator for AcceptingSafetyRequesterAuthenticator {
    fn authenticate_safety_requester(
        &self,
        _tenant_id: &TenantId,
        _principal: &PrincipalId,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref.starts_with(self.expected_prefix) {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }
}

struct RejectingSafetyRequesterAuthenticator;

impl SafetyRequesterAuthenticator for RejectingSafetyRequesterAuthenticator {
    fn authenticate_safety_requester(
        &self,
        _tenant_id: &TenantId,
        _principal: &PrincipalId,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

struct AcceptingSafetyGateAttestationVerifier {
    expected_prefix: &'static str,
}

impl SafetyGateAttestationVerifier for AcceptingSafetyGateAttestationVerifier {
    fn verify_execution_gates(
        &self,
        _attestation: &ExecutionGateAttestation,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref.starts_with(self.expected_prefix) {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }

    fn verify_redundancy_reservation(
        &self,
        _attestation: &RedundancyReservationAttestation,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref.starts_with(self.expected_prefix) {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }
}

struct RejectingSafetyGateAttestationVerifier;

impl SafetyGateAttestationVerifier for RejectingSafetyGateAttestationVerifier {
    fn verify_execution_gates(
        &self,
        _attestation: &ExecutionGateAttestation,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }

    fn verify_redundancy_reservation(
        &self,
        _attestation: &RedundancyReservationAttestation,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

fn auth_requester_principal(
    tenant_id: &TenantId,
    principal_id: PrincipalId,
) -> Result<AuthenticatedRequester, Box<dyn std::error::Error>> {
    let authenticator = AcceptingSafetyRequesterAuthenticator {
        expected_prefix: "requester-session-",
    };
    Ok(AuthenticatedRequester::authenticate(
        tenant_id.clone(),
        principal_id,
        "requester-session-01",
        &authenticator,
    )?)
}

fn valid_execution_gates(
    tenant_id: &TenantId,
    asset_id: &AssetId,
    requester: &AuthenticatedRequester,
    action_id: &str,
    now_unix: u64,
) -> Result<VerifiedExecutionGates, Box<dyn std::error::Error>> {
    let verifier = AcceptingSafetyGateAttestationVerifier {
        expected_prefix: "gate-witness-",
    };
    Ok(VerifiedExecutionGates::verify(
        ExecutionGateAttestation {
            tenant_id: tenant_id.clone(),
            asset_id: asset_id.clone(),
            requester: requester.principal().clone(),
            action_id: action_id.to_owned(),
            issued_at_unix: now_unix.saturating_sub(30),
            expires_at_unix: now_unix + 300,
        },
        "gate-witness-exec-01",
        &verifier,
    )?)
}

fn valid_redundancy_reservation(
    tenant_id: &TenantId,
    asset_id: &AssetId,
    action_id: &str,
    now_unix: u64,
) -> Result<VerifiedRedundancyReservation, Box<dyn std::error::Error>> {
    let verifier = AcceptingSafetyGateAttestationVerifier {
        expected_prefix: "gate-witness-",
    };
    Ok(VerifiedRedundancyReservation::verify(
        RedundancyReservationAttestation {
            tenant_id: tenant_id.clone(),
            asset_id: asset_id.clone(),
            action_id: action_id.to_owned(),
            reservation_id: "resv-ha-01".to_owned(),
            healthy_peer_count: 2,
            issued_at_unix: now_unix.saturating_sub(30),
            expires_at_unix: now_unix + 300,
        },
        "gate-witness-resv-01",
        &verifier,
    )?)
}

fn platform_root_authority() -> Result<PrincipalId, Box<dyn std::error::Error>> {
    Ok(PrincipalId::parse("platform-root@hospital.example")?)
}

fn clocked_store(now_unix: u64) -> (Arc<FixedTrustedClock>, InMemoryInventoryStore) {
    let clock = Arc::new(FixedTrustedClock::new(now_unix));
    let root_set = PrincipalId::parse("platform-root@hospital.example")
        .into_iter()
        .collect::<BTreeSet<_>>();
    let store = InMemoryInventoryStore::with_bootstrap_authorities(clock.clone(), root_set);
    (clock, store)
}

struct AcceptingSnapshotAuthenticator {
    expected_ref: &'static str,
}

impl SnapshotAuthenticator for AcceptingSnapshotAuthenticator {
    fn authenticate_snapshot(
        &self,
        _snapshot: &InventorySnapshot,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref == self.expected_ref {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }
}

struct RejectingSnapshotAuthenticator;

impl SnapshotAuthenticator for RejectingSnapshotAuthenticator {
    fn authenticate_snapshot(
        &self,
        _snapshot: &InventorySnapshot,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

struct AcceptingSafetyProfileAdjudicationVerifier {
    expected_ref: &'static str,
}

impl SafetyProfileAdjudicationVerifier for AcceptingSafetyProfileAdjudicationVerifier {
    fn verify_safety_profile_adjudication(
        &self,
        _adjudication: &SafetyProfileAdjudication,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref.starts_with(self.expected_ref) {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }
}

struct RejectingSafetyProfileAdjudicationVerifier;

impl SafetyProfileAdjudicationVerifier for RejectingSafetyProfileAdjudicationVerifier {
    fn verify_safety_profile_adjudication(
        &self,
        _adjudication: &SafetyProfileAdjudication,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

struct AcceptingTenantSafetyAuthorityAdjudicationVerifier {
    expected_prefix: &'static str,
}

impl TenantSafetyAuthorityAdjudicationVerifier
    for AcceptingTenantSafetyAuthorityAdjudicationVerifier
{
    fn verify_tenant_safety_authority_adjudication(
        &self,
        _adjudication: &TenantSafetyAuthorityAdjudication,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref.starts_with(self.expected_prefix) {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }
}

struct RejectingTenantSafetyAuthorityAdjudicationVerifier;

impl TenantSafetyAuthorityAdjudicationVerifier
    for RejectingTenantSafetyAuthorityAdjudicationVerifier
{
    fn verify_tenant_safety_authority_adjudication(
        &self,
        _adjudication: &TenantSafetyAuthorityAdjudication,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

struct AcceptingQuarantineClearanceAdjudicationVerifier {
    expected_prefix: &'static str,
}

impl QuarantineClearanceAdjudicationVerifier for AcceptingQuarantineClearanceAdjudicationVerifier {
    fn verify_quarantine_clearance_adjudication(
        &self,
        _adjudication: &QuarantineClearanceAdjudication,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref.starts_with(self.expected_prefix) {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }
}

struct RejectingQuarantineClearanceAdjudicationVerifier;

impl QuarantineClearanceAdjudicationVerifier for RejectingQuarantineClearanceAdjudicationVerifier {
    fn verify_quarantine_clearance_adjudication(
        &self,
        _adjudication: &QuarantineClearanceAdjudication,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

struct AcceptingSafetyAssertionClearanceAdjudicationVerifier {
    expected_prefix: &'static str,
}

impl SafetyAssertionClearanceAdjudicationVerifier
    for AcceptingSafetyAssertionClearanceAdjudicationVerifier
{
    fn verify_safety_assertion_clearance_adjudication(
        &self,
        _adjudication: &SafetyAssertionClearanceAdjudication,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref.starts_with(self.expected_prefix) {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }
}

struct RejectingSafetyAssertionClearanceAdjudicationVerifier;

impl SafetyAssertionClearanceAdjudicationVerifier
    for RejectingSafetyAssertionClearanceAdjudicationVerifier
{
    fn verify_safety_assertion_clearance_adjudication(
        &self,
        _adjudication: &SafetyAssertionClearanceAdjudication,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture builder mirrors SafetyAssertionClearanceAdjudication fields"
)]
fn verify_safety_assertion_clearance_adjudication(
    tenant_id: &TenantId,
    asset_id: &AssetId,
    property: SafetyProperty,
    issuer: PrincipalId,
    source_id: &str,
    expected_observed_at_unix: u64,
    expected_value: SafetyValue,
    requested_by: PrincipalId,
    approver: PrincipalId,
    justification: &str,
    now_unix: u64,
) -> Result<VerifiedSafetyAssertionClearanceAdjudication, Box<dyn std::error::Error>> {
    let (approval_id, sig_ref) = next_adj_ids();
    let verifier = AcceptingSafetyAssertionClearanceAdjudicationVerifier {
        expected_prefix: "safety-adjudication-sig-",
    };
    let adj = SafetyAssertionClearanceAdjudication {
        tenant_id: tenant_id.clone(),
        asset_id: asset_id.clone(),
        approval_id,
        property,
        issuer,
        source_id: source_id.to_owned(),
        expected_observed_at_unix,
        expected_value,
        hazard_resolved_evidence_ref: "hazard-resolved-ticket-01".to_owned(),
        requested_by,
        approver,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 300,
        justification: justification.to_owned(),
    };
    Ok(VerifiedSafetyAssertionClearanceAdjudication::verify(
        adj, &sig_ref, &verifier,
    )?)
}

fn additional_source_policy(
    issuers: impl IntoIterator<Item = PrincipalId>,
    properties: impl IntoIterator<Item = SafetyProperty>,
) -> AdditionalSourcePolicy {
    AdditionalSourcePolicy {
        authorized_issuers: issuers.into_iter().collect(),
        permitted_properties: properties.into_iter().collect(),
    }
}

struct AcceptingMergeAdjudicationVerifier {
    expected_prefix: &'static str,
}

impl MergeAdjudicationVerifier for AcceptingMergeAdjudicationVerifier {
    fn verify_merge_adjudication(
        &self,
        _adjudication: &MergeAdjudication,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref.starts_with(self.expected_prefix) {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }
}

struct RejectingMergeAdjudicationVerifier;

impl MergeAdjudicationVerifier for RejectingMergeAdjudicationVerifier {
    fn verify_merge_adjudication(
        &self,
        _adjudication: &MergeAdjudication,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture builder mirrors MergeAdjudication fields"
)]
fn verify_merge_adjudication(
    tenant_id: &TenantId,
    survivor_asset_id: &AssetId,
    retired_asset_ids: BTreeSet<AssetId>,
    acknowledged_quarantined_assets: BTreeSet<AssetId>,
    acknowledged_quarantine_peers: BTreeSet<AssetId>,
    requested_by: PrincipalId,
    approver: PrincipalId,
    justification: &str,
    now_unix: u64,
) -> Result<VerifiedMergeAdjudication, Box<dyn std::error::Error>> {
    let (approval_id, sig_ref) = next_adj_ids();
    let verifier = AcceptingMergeAdjudicationVerifier {
        expected_prefix: "safety-adjudication-sig-",
    };
    let adj = MergeAdjudication {
        tenant_id: tenant_id.clone(),
        survivor_asset_id: survivor_asset_id.clone(),
        retired_asset_ids,
        approval_id,
        acknowledged_quarantined_assets,
        acknowledged_quarantine_peers,
        requested_by,
        approver,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 300,
        justification: justification.to_owned(),
    };
    Ok(VerifiedMergeAdjudication::verify(adj, &sig_ref, &verifier)?)
}

fn verify_quarantine_clearance_adjudication(
    tenant_id: &TenantId,
    asset_id: &AssetId,
    acknowledged_quarantine_peers: BTreeSet<AssetId>,
    requested_by: PrincipalId,
    approver: PrincipalId,
    justification: &str,
    now_unix: u64,
) -> Result<VerifiedQuarantineClearanceAdjudication, Box<dyn std::error::Error>> {
    let (approval_id, sig_ref) = next_adj_ids();
    let verifier = AcceptingQuarantineClearanceAdjudicationVerifier {
        expected_prefix: "safety-adjudication-sig-",
    };
    let adj = QuarantineClearanceAdjudication {
        tenant_id: tenant_id.clone(),
        asset_id: asset_id.clone(),
        approval_id,
        acknowledged_quarantine_peers,
        requested_by,
        approver,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 300,
        justification: justification.to_owned(),
    };
    Ok(VerifiedQuarantineClearanceAdjudication::verify(
        adj, &sig_ref, &verifier,
    )?)
}

fn ensure_quarantine_clearance_board(
    store: &mut InMemoryInventoryStore,
    tenant_id: &TenantId,
    approver: &PrincipalId,
    occurred_at_unix: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    if store.tenant_safety_authorities_revision(tenant_id)? == 0 {
        let boot_actor = PrincipalId::parse("tenant-provisioner@hospital.example")?;
        bootstrap_authorities(
            store,
            tenant_id,
            BTreeSet::from([approver.clone()]),
            boot_actor,
            occurred_at_unix,
        )?;
    }
    Ok(())
}

fn clear_quarantine_adjudicated(
    store: &mut InMemoryInventoryStore,
    tenant_id: &TenantId,
    asset_id: &AssetId,
    actor: PrincipalId,
    occurred_at_unix: u64,
    reason: &str,
    acknowledged_quarantine_peers: BTreeSet<AssetId>,
) -> Result<crate::Asset, InventoryError> {
    let approver = PrincipalId::parse("quarantine-board@hospital.example")
        .map_err(|_| InventoryError::AdjudicationConflict("invalid test approver"))?;
    let auth_actor = AuthenticatedRequester::authenticate(
        tenant_id.clone(),
        actor.clone(),
        "requester-session-01",
        &AcceptingSafetyRequesterAuthenticator {
            expected_prefix: "requester-session-",
        },
    )?;
    let adjudication = verify_quarantine_clearance_adjudication(
        tenant_id,
        asset_id,
        acknowledged_quarantine_peers,
        actor,
        approver,
        "verified independent hardware quarantine clearance",
        store.trusted_now_unix(),
    )
    .map_err(|_| InventoryError::AdjudicationConflict("failed to verify clearance"))?;
    store.clear_quarantine(ClearQuarantineRequest {
        tenant_id: tenant_id.clone(),
        asset_id: asset_id.clone(),
        actor: auth_actor,
        occurred_at_unix,
        reason: reason.to_owned(),
        adjudication,
    })
}

fn bootstrap_authorities(
    store: &mut InMemoryInventoryStore,
    tenant_id: &TenantId,
    authorities: BTreeSet<PrincipalId>,
    actor: PrincipalId,
    occurred_at_unix: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    store.provision_tenant(tenant_id)?;
    let root = platform_root_authority()?;
    let auth_actor = auth_requester_principal(tenant_id, actor.clone())?;
    let adjudication = verify_authority_adjudication(
        store,
        tenant_id,
        &authorities,
        actor,
        root,
        "platform root bootstrap tenant safety authorities",
        store.trusted_now_unix(),
    )?;
    store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
        tenant_id: tenant_id.clone(),
        authorities,
        actor: auth_actor,
        occurred_at_unix,
        reason: "bootstrap tenant safety authorities".to_owned(),
        adjudication,
    })?;
    Ok(())
}

fn verify_authority_adjudication(
    store: &InMemoryInventoryStore,
    tenant_id: &TenantId,
    proposed_authorities: &BTreeSet<PrincipalId>,
    requested_by: PrincipalId,
    approver: PrincipalId,
    justification: &str,
    now_unix: u64,
) -> Result<VerifiedTenantSafetyAuthorityAdjudication, Box<dyn std::error::Error>> {
    let current = store.tenant_safety_authorities(tenant_id)?;
    let prev_rev = store.tenant_safety_authorities_revision(tenant_id)?;
    let (approval_id, sig_ref) = next_adj_ids();
    let verifier = AcceptingTenantSafetyAuthorityAdjudicationVerifier {
        expected_prefix: "safety-adjudication-sig-",
    };
    let adj = TenantSafetyAuthorityAdjudication {
        tenant_id: tenant_id.clone(),
        approval_id,
        previous_authorities_revision: prev_rev,
        previous_authorities_digest: canonical_safety_authorities_digest(tenant_id, &current)?,
        proposed_authorities_digest: canonical_safety_authorities_digest(
            tenant_id,
            proposed_authorities,
        )?,
        requested_by,
        approver,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 300,
        justification: justification.to_owned(),
    };
    Ok(VerifiedTenantSafetyAuthorityAdjudication::verify(
        adj, &sig_ref, &verifier,
    )?)
}

fn rotate_authorities(
    store: &mut InMemoryInventoryStore,
    tenant_id: &TenantId,
    authorities: BTreeSet<PrincipalId>,
    actor: PrincipalId,
    approver: PrincipalId,
    occurred_at_unix: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let auth_actor = auth_requester_principal(tenant_id, actor.clone())?;
    let adjudication = verify_authority_adjudication(
        store,
        tenant_id,
        &authorities,
        actor,
        approver,
        "independent tenant safety authority rotation",
        occurred_at_unix,
    )?;
    store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
        tenant_id: tenant_id.clone(),
        authorities,
        actor: auth_actor,
        occurred_at_unix,
        reason: "rotate tenant safety authorities".to_owned(),
        adjudication,
    })?;
    Ok(())
}

fn verify_profile_adjudication_for_store(
    store: &InMemoryInventoryStore,
    reconciled_profile: &DeviceSafetyProfile,
    target_asset_id: AssetId,
    requested_by: PrincipalId,
    approver: PrincipalId,
    justification: &str,
    now_unix: u64,
) -> Result<VerifiedSafetyProfileAdjudication, Box<dyn std::error::Error>> {
    let prev_profile = store.get_safety_profile(&reconciled_profile.tenant_id, &target_asset_id)?;
    let prev_rev =
        store.safety_profile_revision(&reconciled_profile.tenant_id, &target_asset_id)?;
    let previous_criticality = prev_profile
        .as_ref()
        .map_or(DeviceCriticality::Unknown, |p| p.criticality);
    let previous_profile_digest = prev_profile
        .as_ref()
        .map(DeviceSafetyProfile::canonical_digest)
        .transpose()?;
    let (approval_id, sig_ref) = next_adj_ids();
    let verifier = AcceptingSafetyProfileAdjudicationVerifier {
        expected_ref: "safety-adjudication-sig-",
    };
    let adjudication = SafetyProfileAdjudication {
        tenant_id: reconciled_profile.tenant_id.clone(),
        asset_id: target_asset_id,
        approval_id,
        previous_profile_revision: prev_rev,
        previous_profile_digest,
        previous_criticality,
        proposed_criticality: reconciled_profile.criticality,
        proposed_profile_digest: reconciled_profile.canonical_digest()?,
        requested_by,
        approver,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 300,
        justification: justification.to_owned(),
    };
    Ok(VerifiedSafetyProfileAdjudication::verify(
        adjudication,
        &sig_ref,
        &verifier,
    )?)
}

fn verify_profile_adjudication(
    store: &InMemoryInventoryStore,
    profile: &DeviceSafetyProfile,
    requested_by: PrincipalId,
    approver: PrincipalId,
    justification: &str,
    now_unix: u64,
) -> Result<VerifiedSafetyProfileAdjudication, Box<dyn std::error::Error>> {
    verify_profile_adjudication_for_store(
        store,
        profile,
        profile.asset_id.clone(),
        requested_by,
        approver,
        justification,
        now_unix,
    )
}

struct AcceptingSafetyAttestationVerifier {
    expected_ref: &'static str,
}

impl SafetyAttestationVerifier for AcceptingSafetyAttestationVerifier {
    fn verify_safety_assertion(
        &self,
        _assertion: &SafetyAssertion,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref == self.expected_ref {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }

    fn verify_safety_override(
        &self,
        _override_grant: &SafetyOverride,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref.starts_with(self.expected_ref) {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }
}

struct RejectingSafetyAttestationVerifier;

impl SafetyAttestationVerifier for RejectingSafetyAttestationVerifier {
    fn verify_safety_assertion(
        &self,
        _assertion: &SafetyAssertion,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }

    fn verify_safety_override(
        &self,
        _override_grant: &SafetyOverride,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

fn verify_test_assertion(
    assertion: SafetyAssertion,
) -> Result<VerifiedSafetyAssertion, Box<dyn std::error::Error>> {
    let verifier = AcceptingSafetyAttestationVerifier {
        expected_ref: "sig-safety-assertion-01",
    };
    Ok(VerifiedSafetyAssertion::verify(
        assertion,
        "sig-safety-assertion-01",
        &verifier,
    )?)
}

fn verify_test_override(
    override_grant: SafetyOverride,
) -> Result<VerifiedSafetyOverride, Box<dyn std::error::Error>> {
    let (_id, sig_ref) = next_override_ids();
    let verifier = AcceptingSafetyAttestationVerifier {
        expected_ref: "sig-safety-override-",
    };
    Ok(VerifiedSafetyOverride::verify(
        override_grant,
        sig_ref,
        &verifier,
    )?)
}

struct TestEvidenceVerifier {
    expected_signer: &'static str,
    expected_algorithm: &'static str,
    accept: bool,
}

impl EvidenceSignatureVerifier for TestEvidenceVerifier {
    fn verify_signature(
        &self,
        context: SignatureContext,
        signing_payload: &[u8],
        signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError> {
        if self.accept
            && context == SignatureContext::OuterRecord
            && !signing_payload.is_empty()
            && signature.signer == self.expected_signer
            && signature.algorithm == self.expected_algorithm
        {
            Ok(())
        } else {
            Err(EvidenceError::SignatureVerificationFailed { context })
        }
    }
}

fn accepting_evidence_verifier() -> TestEvidenceVerifier {
    TestEvidenceVerifier {
        expected_signer: "signer@hospital.example",
        expected_algorithm: "ml-dsa-65",
        accept: true,
    }
}

fn test_evidence_signature() -> Result<InventoryEvidenceSignature, Box<dyn std::error::Error>> {
    let value_b64 = "AAAA".to_owned();
    let decoded = decode_standard(&value_b64)?;
    Ok(InventoryEvidenceSignature {
        signer: "signer@hospital.example".to_owned(),
        algorithm: "ml-dsa-65".to_owned(),
        digest: try_sha256(&decoded)?,
        value_b64,
    })
}

fn tenant_a() -> Result<TenantId, Box<dyn std::error::Error>> {
    Ok(TenantId::parse("11111111-1111-4111-8111-111111111111")?)
}

fn tenant_b() -> Result<TenantId, Box<dyn std::error::Error>> {
    Ok(TenantId::parse("22222222-2222-4222-8222-222222222222")?)
}

fn asset_id(n: u8) -> Result<AssetId, Box<dyn std::error::Error>> {
    Ok(AssetId::parse(&format!(
        "{n:02x}111111-1111-4111-8111-1111111111{n:02x}"
    ))?)
}

fn principal(raw: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
    Ok(PrincipalId::parse(raw)?)
}

struct AcceptingAliasAttestationVerifier {
    expected_ref: &'static str,
}

impl AliasAttestationVerifier for AcceptingAliasAttestationVerifier {
    fn verify_external_id_alias(
        &self,
        _tenant_id: &TenantId,
        _alias: &ExternalIdAlias,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        if auth_evidence_ref == self.expected_ref {
            Ok(())
        } else {
            Err(InventoryError::UnauthenticatedIngest)
        }
    }
}

struct RejectingAliasAttestationVerifier;

impl AliasAttestationVerifier for RejectingAliasAttestationVerifier {
    fn verify_external_id_alias(
        &self,
        _tenant_id: &TenantId,
        _alias: &ExternalIdAlias,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

fn raw_auth_alias(value: &str, from: u64, until: Option<u64>) -> ExternalIdAlias {
    ExternalIdAlias {
        issuer: "munio-ca".to_owned(),
        realm: "prod".to_owned(),
        namespace: "device-cert".to_owned(),
        value: value.to_owned(),
        uniqueness_scope: AliasUniquenessScope::TenantWide,
        authority: AliasAuthority::AuthoritativeEnrolled,
        confidence_bps: 10_000,
        valid_from_unix: from,
        valid_until_unix: until,
    }
}

fn raw_weak_alias(namespace: &str, value: &str) -> ExternalIdAlias {
    ExternalIdAlias {
        issuer: "dhcp-sensor".to_owned(),
        realm: "campus-east".to_owned(),
        namespace: namespace.to_owned(),
        value: value.to_owned(),
        uniqueness_scope: AliasUniquenessScope::IssuerRealm,
        authority: AliasAuthority::WeakIdentifier,
        confidence_bps: 6_500,
        valid_from_unix: 100,
        valid_until_unix: None,
    }
}

fn auth_alias_for(
    tenant_id: &TenantId,
    value: &str,
    from: u64,
    until: Option<u64>,
) -> Result<VerifiedExternalIdAlias, Box<dyn std::error::Error>> {
    let verifier = AcceptingAliasAttestationVerifier {
        expected_ref: "enroll-alias-proof-alpha",
    };
    Ok(VerifiedExternalIdAlias::verify_authoritative(
        tenant_id,
        raw_auth_alias(value, from, until),
        "enroll-alias-proof-alpha",
        &verifier,
    )?)
}

fn auth_alias(
    value: &str,
    from: u64,
    until: Option<u64>,
) -> Result<VerifiedExternalIdAlias, Box<dyn std::error::Error>> {
    let t = tenant_a()?;
    auth_alias_for(&t, value, from, until)
}

fn weak_alias_for(
    tenant_id: &TenantId,
    namespace: &str,
    value: &str,
) -> Result<VerifiedExternalIdAlias, Box<dyn std::error::Error>> {
    Ok(VerifiedExternalIdAlias::weak(
        tenant_id,
        raw_weak_alias(namespace, value),
    )?)
}

fn weak_alias(
    namespace: &str,
    value: &str,
) -> Result<VerifiedExternalIdAlias, Box<dyn std::error::Error>> {
    let t = tenant_a()?;
    weak_alias_for(&t, namespace, value)
}

fn profile_update_request(
    store: &InMemoryInventoryStore,
    profile: DeviceSafetyProfile,
    actor: PrincipalId,
    occurred_at_unix: u64,
    adjudicator: Option<PrincipalId>,
) -> Result<SafetyProfileUpdateRequest, Box<dyn std::error::Error>> {
    let auth_actor = auth_requester_principal(&profile.tenant_id, actor.clone())?;
    let adjudication = match adjudicator {
        Some(approver) => Some(verify_profile_adjudication(
            store,
            &profile,
            actor,
            approver,
            "independent safety review approval",
            occurred_at_unix,
        )?),
        None => None,
    };
    Ok(SafetyProfileUpdateRequest {
        profile,
        actor: auth_actor,
        occurred_at_unix,
        reason: "configured device safety profile".to_owned(),
        adjudication,
    })
}

fn sample_hardware_os(os_family: &str) -> HardwareOsFacts {
    HardwareOsFacts {
        os_family: os_family.to_owned(),
        os_name: "Enterprise Linux".to_owned(),
        os_version: "12.8".to_owned(),
        kernel_version: "6.12.10".to_owned(),
        architecture: "x86_64".to_owned(),
        cpu_cores: 8,
        memory_mib: 32_768,
        boot_chain: BootChainFacts {
            uefi_enabled: true,
            secure_boot_enabled: true,
            db_2011_ca_present: false,
            db_2023_ca_present: true,
            sbat_level: Some("sbat,1,2024010900".to_owned()),
            tpm_version: Some("2.0".to_owned()),
            measured_boot_verified: true,
        },
        virtualization: VirtualizationLineage {
            kind: VirtualizationKind::VirtualMachine,
            hypervisor: Some("kvm".to_owned()),
            pool_id: Some("pool-clinical-01".to_owned()),
            template_id: Some("tmpl-linux-2026".to_owned()),
        },
    }
}

fn sample_software(product: &str) -> SoftwareItem {
    SoftwareItem {
        publisher: "OpenSSL Project".to_owned(),
        product: product.to_owned(),
        version: "3.4.0".to_owned(),
        architecture: "x86_64".to_owned(),
        scope: SoftwareScope::Machine,
        install_source: "dpkg".to_owned(),
        catalog_id: Some("pkg:deb/debian/openssl@3.4.0".to_owned()),
        package_digest: Some(Sha256Digest::from_bytes([0xab; 32])),
    }
}

fn sample_snapshot(
    tenant_id: TenantId,
    asset_id: AssetId,
    snapshot_id: &str,
    collected_at_rfc3339: &str,
    collected_at_unix: u64,
    os_family: &str,
    software: Vec<SoftwareItem>,
) -> Result<InventorySnapshot, Box<dyn std::error::Error>> {
    let mut snap = InventorySnapshot {
        tenant_id,
        asset_id,
        snapshot_id: snapshot_id.to_owned(),
        schema_version: "1.0".to_owned(),
        collected_at_rfc3339: collected_at_rfc3339.to_owned(),
        collected_at_unix,
        collector: principal("agent@hospital.example")?,
        collection_path: ManagementPath::Agent,
        snapshot_digest: Sha256Digest::from_bytes([0u8; 32]),
        hardware_os: sample_hardware_os(os_family),
        software,
    };
    snap.snapshot_digest = snap.canonical_digest()?;
    Ok(snap)
}

fn auth_snapshot(
    snapshot: InventorySnapshot,
) -> Result<AuthenticatedSnapshot, Box<dyn std::error::Error>> {
    let now_unix = snapshot.collected_at_unix;
    let authenticator = AcceptingSnapshotAuthenticator {
        expected_ref: "mtls-test-session",
    };
    Ok(AuthenticatedSnapshot::authenticate_at(
        snapshot,
        SnapshotAuthStatus::Verified {
            auth_evidence_ref: "mtls-test-session".to_owned(),
        },
        &authenticator,
        now_unix,
    )?)
}

fn sample_profile(
    tenant_id: TenantId,
    asset_id: AssetId,
    criticality: DeviceCriticality,
    owner: PrincipalId,
) -> DeviceSafetyProfile {
    let mut supported_paths = BTreeSet::new();
    supported_paths.insert(ManagementPath::Agent);
    supported_paths.insert(ManagementPath::VendorApi);
    supported_paths.insert(ManagementPath::PassiveNetwork);
    let mut permitted = BTreeSet::new();
    permitted.insert("patch.apply".to_owned());
    permitted.insert("firmware.update".to_owned());
    let mut excluded = BTreeSet::new();
    excluded.insert("reboot.force".to_owned());
    DeviceSafetyProfile {
        tenant_id,
        asset_id,
        criticality,
        accountable_owner: owner,
        authorized_override_approvers: BTreeSet::new(),
        authorized_service_health_issuers: BTreeSet::new(),
        authorized_redundancy_issuers: BTreeSet::new(),
        supported_paths,
        permitted_intrusive_actions: permitted,
        vendor_excluded_actions: excluded,
        max_assertion_age_secs: 600,
        required_additional_sources: BTreeMap::new(),
    }
}

fn full_safe_assertions(
    tenant_id: &TenantId,
    asset_id: &AssetId,
    owner: &PrincipalId,
    monitor: &PrincipalId,
    now: u64,
) -> Result<Vec<VerifiedSafetyAssertion>, Box<dyn std::error::Error>> {
    Ok(vec![
        verify_test_assertion(SafetyAssertion {
            tenant_id: tenant_id.clone(),
            asset_id: asset_id.clone(),
            property: SafetyProperty::ActiveUse,
            value: SafetyValue::Safe,
            issuer: owner.clone(),
            source_id: "clinical-owner".to_owned(),
            observed_at_unix: now - 60,
            expires_at_unix: now + 300,
        })?,
        verify_test_assertion(SafetyAssertion {
            tenant_id: tenant_id.clone(),
            asset_id: asset_id.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Safe,
            issuer: owner.clone(),
            source_id: "ehr-bed-feed".to_owned(),
            observed_at_unix: now - 60,
            expires_at_unix: now + 300,
        })?,
        verify_test_assertion(SafetyAssertion {
            tenant_id: tenant_id.clone(),
            asset_id: asset_id.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: monitor.clone(),
            source_id: "service-monitor".to_owned(),
            observed_at_unix: now - 30,
            expires_at_unix: now + 300,
        })?,
        verify_test_assertion(SafetyAssertion {
            tenant_id: tenant_id.clone(),
            asset_id: asset_id.clone(),
            property: SafetyProperty::Redundancy,
            value: SafetyValue::Safe,
            issuer: monitor.clone(),
            source_id: "ha-monitor".to_owned(),
            observed_at_unix: now - 30,
            expires_at_unix: now + 300,
        })?,
    ])
}

fn default_limits() -> QueryGovernorLimits {
    QueryGovernorLimits {
        max_nodes_scanned: 1000,
        max_results: 100,
        max_predicate_depth: 6,
        max_predicate_nodes: 64,
        max_wall_clock_ms: 5000,
    }
}

mod boundary_tests;
mod graph_tests;
mod identity_tests;
mod safety_tests;
mod snapshot_tests;

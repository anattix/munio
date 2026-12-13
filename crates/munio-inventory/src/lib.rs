//! Tenant-scoped asset inventory, issuer-qualified identity correlation, clinical and OT
//! device safety gating, relationship graph OpenGraph import/export, governor-bounded queries,
//! and OCSF 1.10.0 class `5001` evidence projection.
//!
//! # Example
//!
//! ```rust
//! use munio_contracts::ids::{PrincipalId, TenantId};
//! use munio_inventory::{
//!     AliasAttestationVerifier, AliasAuthority, AliasUniquenessScope, AssetId,
//!     AssetObservationRequest, CorrelationOutcome, ExternalIdAlias, InMemoryInventoryStore,
//!     InventoryError, InventoryRepository, VerifiedExternalIdAlias,
//! };
//!
//! struct EnrollmentVerifier;
//!
//! impl AliasAttestationVerifier for EnrollmentVerifier {
//!     fn verify_external_id_alias(
//!         &self,
//!         _tenant_id: &TenantId,
//!         _alias: &ExternalIdAlias,
//!         auth_evidence_ref: &str,
//!     ) -> Result<(), InventoryError> {
//!         if auth_evidence_ref == "enroll-cert-proof-alpha" {
//!             Ok(())
//!         } else {
//!             Err(InventoryError::UnauthenticatedIngest)
//!         }
//!     }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let tenant = TenantId::parse("11111111-1111-4111-8111-111111111111")?;
//! let asset_id = AssetId::parse("22222222-2222-4222-8222-222222222222")?;
//! let actor = PrincipalId::parse("collector@hospital.example")?;
//! let alias = VerifiedExternalIdAlias::verify_authoritative(
//!     &tenant,
//!     ExternalIdAlias {
//!         issuer: "munio-ca".to_owned(),
//!         realm: "hospital-prod".to_owned(),
//!         namespace: "device-cert-thumbprint".to_owned(),
//!         value: "sha256:abcdef0123456789".to_owned(),
//!         uniqueness_scope: AliasUniquenessScope::TenantWide,
//!         authority: AliasAuthority::AuthoritativeEnrolled,
//!         confidence_bps: 10_000,
//!         valid_from_unix: 1_700_000_000,
//!         valid_until_unix: None,
//!     },
//!     "enroll-cert-proof-alpha",
//!     &EnrollmentVerifier,
//! )?;
//!
//! let mut store = InMemoryInventoryStore::new();
//! let outcome = store.correlate_or_register_asset(AssetObservationRequest {
//!     tenant_id: tenant.clone(),
//!     proposed_asset_id: asset_id.clone(),
//!     display_name: "ward-a-workstation-01".to_owned(),
//!     hostname: Some("ward-a-ws01.hospital.example".to_owned()),
//!     aliases: vec![alias],
//!     actor,
//!     observed_at_unix: 1_700_000_100,
//! })?;
//!
//! assert_eq!(outcome, CorrelationOutcome::CreatedNew { asset_id });
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod error;
pub mod graph;
pub mod identity;
pub mod repository;
pub mod safety;
pub mod snapshot;

pub use error::InventoryError;
pub use graph::{
    AssetQueryView, DynamicGroup, DynamicGroupDiff, GroupPurpose, MAX_EVIDENCE_REFS_PER_EDGE,
    MAX_GRAPH_EDGES, MAX_GRAPH_NODES, MAX_NODE_KINDS, MAX_NODE_PROPERTIES,
    MAX_QUERY_PREDICATE_DEPTH_CEILING, MAX_QUERY_PREDICATE_NODES_CEILING,
    MAX_QUERY_RESULTS_CEILING, MAX_QUERY_SCAN_CEILING, MAX_QUERY_WALL_CLOCK_MS_CEILING,
    OpenGraphDocument, OpenGraphExportPage, OpenGraphNode, OpenGraphPageCursor,
    OpenGraphPageRequest, QueryGovernorLimits, QueryPredicate, QueryResult, Relationship,
    RelationshipEndpoint, RelationshipKind, SavedQuery, evaluate_dynamic_group,
    evaluate_dynamic_group_iter_with_clock, evaluate_dynamic_group_with_clock,
    evaluate_saved_query, evaluate_saved_query_iter_with_clock, evaluate_saved_query_with_clock,
    export_opengraph_json, import_opengraph_json,
};
pub use identity::{
    AliasAttestationVerifier, AliasAuthority, AliasCollisionKey, AliasUniquenessScope,
    AmbiguityReason, Asset, AssetId, AssetLifecycleState, AuthorityInheritancePolicy,
    CorrelationOutcome, ExternalIdAlias, IdentityHistoryAction, IdentityHistoryEntry,
    LifecycleReconciliationKind, MAX_ALIASES_PER_ASSET, MAX_CONFIDENCE_BPS,
    MAX_IDENTITY_FIELD_BYTES, StoredAssetView, VerifiedExternalIdAlias,
};
pub use munio_kernel::device_safety::{
    ActionIntrusion, DeviceCriticality, SafetyDecision, SafetyGateBlockReason, SafetyProperty,
    SafetyValue, TargetSelection,
};
pub use repository::{
    AssetObservationRequest, ClearQuarantineRequest, FixedTrustedClock, InMemoryInventoryStore,
    InventoryDomainEvent, InventoryDomainEventKind, InventoryRepository,
    LifecycleReconciliationRequest, MAX_ASSETS_PER_TENANT, MAX_CONSUMED_ADJUDICATIONS_PER_TENANT,
    MAX_HISTORY_PER_ASSET, MAX_OUTBOX_EVENTS_PER_TENANT, MAX_QUERY_OUTBOX_EVENTS_PER_TENANT,
    MAX_RELATIONSHIPS_PER_TENANT, MAX_SAFETY_AUTHORITY_HISTORY_PER_TENANT,
    MAX_TENANT_SAFETY_AUTHORITIES, MAX_TENANTS, MergeAdjudicationRequest,
    MergeSafetyReconciliation, SafetyProfileAdjudication, SafetyProfileUpdateRequest,
    SplitAdjudicationRequest, SystemTrustedClock, TenantSafetyAuthoritiesUpdateRequest,
    TenantSafetyAuthorityHistoryEntry, TrustedInventoryClock,
};
pub use safety::{
    DOMAIN_SAFETY_AUTHORITIES_SHA256, DOMAIN_SAFETY_PROFILE_SHA256, DeviceSafetyProfile,
    MAX_ADDITIONAL_SOURCES, MAX_ADJUDICATION_TTL_SECS, MAX_ASSERTION_AGE_SECS,
    MAX_AUTHORIZED_ASSERTION_ISSUERS, MAX_AUTHORIZED_OVERRIDE_APPROVERS, MAX_OVERRIDE_TTL_SECS,
    MAX_PROFILE_ACTIONS, ManagementPath, QuarantineClearanceAdjudication,
    QuarantineClearanceAdjudicationVerifier, SafetyAssertion, SafetyAttestationVerifier,
    SafetyEvaluationRequest, SafetyOverride, SafetyProfileAdjudicationVerifier,
    TenantSafetyAuthorityAdjudication, TenantSafetyAuthorityAdjudicationVerifier,
    VerifiedQuarantineClearanceAdjudication, VerifiedSafetyAssertion, VerifiedSafetyOverride,
    VerifiedSafetyProfileAdjudication, VerifiedTenantSafetyAuthorityAdjudication,
    canonical_safety_authorities_digest, criticality_change_requires_adjudication,
    evaluate_profile_safety, safety_profile_update_requires_adjudication,
    safety_profile_update_requires_tenant_authority,
};
pub use snapshot::{
    AuthenticatedSnapshot, BootChainFacts, DOMAIN_INVENTORY_EVIDENCE_RECORD_ID_SHA256,
    DOMAIN_INVENTORY_SNAPSHOT_SHA256, FreshnessState, HardwareOsFacts, InventoryEvidenceSignature,
    InventorySnapshot, MAX_EVIDENCE_SIGNATURE_B64_BYTES, MAX_SNAPSHOT_CLOCK_SKEW_SECS,
    MAX_SNAPSHOT_HISTORY_PER_ASSET, MAX_SOFTWARE_ITEMS, SnapshotAuthStatus, SnapshotAuthenticator,
    SoftwareItem, SoftwareScope, VirtualizationKind, VirtualizationLineage,
    build_inventory_evidence_record, derive_inventory_evidence_record_id, evaluate_freshness,
    project_snapshot_to_ocsf,
};

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use munio_contracts::digest::Sha256Digest;
    use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
    use munio_contracts::mcj1::JsonValue;
    use munio_crypto::digest::sha256;
    use munio_evidence::base64::decode_standard;
    use munio_evidence::verifier::{
        AuthoritySource, EvidenceError, EvidenceSignatureVerifier, SignatureContext,
        SignatureEnvelope,
    };

    use crate::{
        ActionIntrusion, AliasAttestationVerifier, AliasAuthority, AliasCollisionKey,
        AliasUniquenessScope, AmbiguityReason, AssetId, AssetLifecycleState,
        AssetObservationRequest, AssetQueryView, AuthenticatedSnapshot, AuthorityInheritancePolicy,
        BootChainFacts, ClearQuarantineRequest, CorrelationOutcome, DOMAIN_SAFETY_PROFILE_SHA256,
        DeviceCriticality, DeviceSafetyProfile, DynamicGroup, ExternalIdAlias, FixedTrustedClock,
        FreshnessState, GroupPurpose, HardwareOsFacts, IdentityHistoryAction,
        InMemoryInventoryStore, InventoryDomainEventKind, InventoryError,
        InventoryEvidenceSignature, InventoryRepository, InventorySnapshot,
        LifecycleReconciliationKind, LifecycleReconciliationRequest, MAX_ADDITIONAL_SOURCES,
        MAX_ADJUDICATION_TTL_SECS, MAX_ALIASES_PER_ASSET, MAX_ASSERTION_AGE_SECS,
        MAX_AUTHORIZED_ASSERTION_ISSUERS, MAX_AUTHORIZED_OVERRIDE_APPROVERS,
        MAX_EVIDENCE_REFS_PER_EDGE, MAX_GRAPH_EDGES, MAX_GRAPH_NODES, MAX_HISTORY_PER_ASSET,
        MAX_NODE_KINDS, MAX_NODE_PROPERTIES, MAX_OUTBOX_EVENTS_PER_TENANT, MAX_OVERRIDE_TTL_SECS,
        MAX_PROFILE_ACTIONS, MAX_QUERY_OUTBOX_EVENTS_PER_TENANT, MAX_QUERY_PREDICATE_DEPTH_CEILING,
        MAX_QUERY_PREDICATE_NODES_CEILING, MAX_QUERY_RESULTS_CEILING, MAX_QUERY_SCAN_CEILING,
        MAX_QUERY_WALL_CLOCK_MS_CEILING, MAX_SNAPSHOT_CLOCK_SKEW_SECS,
        MAX_SNAPSHOT_HISTORY_PER_ASSET, MAX_SOFTWARE_ITEMS, MAX_TENANT_SAFETY_AUTHORITIES,
        MAX_TENANTS, ManagementPath, MergeAdjudicationRequest, MergeSafetyReconciliation,
        OpenGraphDocument, OpenGraphNode, OpenGraphPageCursor, OpenGraphPageRequest,
        QuarantineClearanceAdjudication, QuarantineClearanceAdjudicationVerifier,
        QueryGovernorLimits, QueryPredicate, Relationship, RelationshipEndpoint, RelationshipKind,
        SafetyAssertion, SafetyAttestationVerifier, SafetyDecision, SafetyEvaluationRequest,
        SafetyGateBlockReason, SafetyOverride, SafetyProfileAdjudication,
        SafetyProfileAdjudicationVerifier, SafetyProfileUpdateRequest, SafetyProperty, SafetyValue,
        SavedQuery, SnapshotAuthStatus, SnapshotAuthenticator, SoftwareItem, SoftwareScope,
        SplitAdjudicationRequest, StoredAssetView, SystemTrustedClock, TargetSelection,
        TenantSafetyAuthoritiesUpdateRequest, TenantSafetyAuthorityAdjudication,
        TenantSafetyAuthorityAdjudicationVerifier, TrustedInventoryClock, VerifiedExternalIdAlias,
        VerifiedQuarantineClearanceAdjudication, VerifiedSafetyAssertion, VerifiedSafetyOverride,
        VerifiedSafetyProfileAdjudication, VerifiedTenantSafetyAuthorityAdjudication,
        VirtualizationKind, VirtualizationLineage, build_inventory_evidence_record,
        canonical_safety_authorities_digest, criticality_change_requires_adjudication,
        derive_inventory_evidence_record_id, evaluate_dynamic_group,
        evaluate_dynamic_group_with_clock, evaluate_freshness, evaluate_profile_safety,
        evaluate_saved_query, evaluate_saved_query_with_clock, export_opengraph_json,
        import_opengraph_json, project_snapshot_to_ocsf,
        safety_profile_update_requires_adjudication,
        safety_profile_update_requires_tenant_authority,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    static ADJ_SEQ: AtomicU64 = AtomicU64::new(1);

    fn next_adj_ids() -> (String, String) {
        let seq = ADJ_SEQ.fetch_add(1, Ordering::Relaxed);
        (
            format!("adj-{seq:08}"),
            format!("safety-adjudication-sig-{seq:08}"),
        )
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

    fn verify_quarantine_clearance_adjudication(
        tenant_id: &TenantId,
        asset_id: &AssetId,
        acknowledged_quarantine_peers: BTreeSet<AssetId>,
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
        let adjudication = verify_quarantine_clearance_adjudication(
            tenant_id,
            asset_id,
            acknowledged_quarantine_peers,
            approver,
            "verified independent hardware quarantine clearance",
            store.trusted_now_unix(),
        )
        .map_err(|_| InventoryError::AdjudicationConflict("failed to verify clearance"))?;
        store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: tenant_id.clone(),
            asset_id: asset_id.clone(),
            actor,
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
        let adjudication = verify_authority_adjudication(
            store,
            tenant_id,
            &authorities,
            root,
            "platform root bootstrap tenant safety authorities",
            store.trusted_now_unix(),
        )?;
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: tenant_id.clone(),
            authorities,
            actor,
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
        let adjudication = verify_authority_adjudication(
            store,
            tenant_id,
            &authorities,
            approver,
            "independent tenant safety authority rotation",
            occurred_at_unix,
        )?;
        store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: tenant_id.clone(),
            authorities,
            actor,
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
        approver: PrincipalId,
        justification: &str,
        now_unix: u64,
    ) -> Result<VerifiedSafetyProfileAdjudication, Box<dyn std::error::Error>> {
        let prev_profile =
            store.get_safety_profile(&reconciled_profile.tenant_id, &target_asset_id)?;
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
        approver: PrincipalId,
        justification: &str,
        now_unix: u64,
    ) -> Result<VerifiedSafetyProfileAdjudication, Box<dyn std::error::Error>> {
        verify_profile_adjudication_for_store(
            store,
            profile,
            profile.asset_id.clone(),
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
            if auth_evidence_ref == self.expected_ref {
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
        let verifier = AcceptingSafetyAttestationVerifier {
            expected_ref: "sig-safety-override-01",
        };
        Ok(VerifiedSafetyOverride::verify(
            override_grant,
            "sig-safety-override-01",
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
            digest: sha256(&decoded),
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
        let adjudication = match adjudicator {
            Some(approver) => Some(verify_profile_adjudication(
                store,
                &profile,
                approver,
                "independent safety review approval",
                occurred_at_unix,
            )?),
            None => None,
        };
        Ok(SafetyProfileUpdateRequest {
            profile,
            actor,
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

    #[test]
    fn error_exit_codes_and_display_sanitization() -> TestResult {
        let cases: Vec<(InventoryError, MunioExitCode, &str)> = vec![
            (
                InventoryError::InvalidAssetId,
                MunioExitCode::ValidationError,
                "asset id must be a canonical non-nil",
            ),
            (
                InventoryError::NilTenant,
                MunioExitCode::ValidationError,
                "nil tenant id",
            ),
            (
                InventoryError::TenantMismatch,
                MunioExitCode::AuthDenied,
                "tenant id mismatch",
            ),
            (
                InventoryError::InvalidField {
                    field: "alias.issuer",
                    detail: "bad",
                },
                MunioExitCode::ValidationError,
                "alias.issuer",
            ),
            (
                InventoryError::TenantNotFound("t\x1b[31m-id".to_owned()),
                MunioExitCode::NotFound,
                "not found",
            ),
            (
                InventoryError::AssetNotFound("a\x1b[31mb".to_owned()),
                MunioExitCode::NotFound,
                "not found",
            ),
            (
                InventoryError::AssetQuarantined("q-id".to_owned()),
                MunioExitCode::PolicyRefused,
                "quarantined",
            ),
            (
                InventoryError::AssetInactive("r-id".to_owned()),
                MunioExitCode::PolicyRefused,
                "not active",
            ),
            (
                InventoryError::UnauthenticatedIngest,
                MunioExitCode::AuthDenied,
                "authenticated source",
            ),
            (
                InventoryError::LimitExceeded {
                    limit: "aliases",
                    max: 64,
                    found: 65,
                },
                MunioExitCode::ValidationError,
                "65 > 64",
            ),
            (
                InventoryError::DuplicateEntity {
                    kind: "asset",
                    id: "dup".to_owned(),
                },
                MunioExitCode::Conflict,
                "duplicate asset",
            ),
            (
                InventoryError::AdjudicationConflict("conflict"),
                MunioExitCode::Conflict,
                "adjudication conflict",
            ),
            (
                InventoryError::QueryGovernorExceeded {
                    metric: "nodes_scanned",
                    limit: 10,
                    observed: 11,
                },
                MunioExitCode::PolicyRefused,
                "11 > 10",
            ),
            (
                InventoryError::GraphFormat("bad json"),
                MunioExitCode::ValidationError,
                "OpenGraph format error",
            ),
            (
                InventoryError::EvidenceProjection("schema err".to_owned()),
                MunioExitCode::ValidationError,
                "evidence projection failed",
            ),
        ];
        for (err, expected_code, expected_substr) in cases {
            assert_eq!(err.exit_code(), expected_code);
            let rendered = err.to_string();
            assert!(rendered.contains(expected_substr));
            assert!(!rendered.contains('\x1b'));
        }
        Ok(())
    }

    #[test]
    fn asset_id_and_alias_and_enum_parsers() -> TestResult {
        assert_eq!(
            AssetId::parse("00000000-0000-0000-0000-000000000000"),
            Err(InventoryError::InvalidAssetId)
        );
        assert_eq!(
            AssetId::parse("not-a-uuid"),
            Err(InventoryError::InvalidAssetId)
        );
        let id = asset_id(1)?;
        assert_eq!(id.to_string(), id.as_str());

        for (raw, expected) in [
            ("active", Some(AssetLifecycleState::Active)),
            ("quarantined", Some(AssetLifecycleState::Quarantined)),
            ("retired", Some(AssetLifecycleState::Retired)),
            ("cloned", Some(AssetLifecycleState::Cloned)),
            ("reimaged", Some(AssetLifecycleState::Reimaged)),
            ("unknown", None),
        ] {
            assert_eq!(AssetLifecycleState::parse(raw), expected);
            if let Some(state) = expected {
                assert_eq!(state.to_string(), raw);
                assert_eq!(state.is_targetable(), state == AssetLifecycleState::Active);
            }
        }

        assert_eq!(
            AliasAuthority::AuthoritativeEnrolled.as_str(),
            "authoritative-enrolled"
        );
        assert_eq!(AliasAuthority::WeakIdentifier.as_str(), "weak-identifier");
        assert_eq!(AliasUniquenessScope::TenantWide.as_str(), "tenant-wide");
        assert_eq!(AliasUniquenessScope::IssuerRealm.as_str(), "issuer-realm");

        assert_eq!(
            LifecycleReconciliationKind::Reimage.predecessor_next_state(),
            AssetLifecycleState::Reimaged
        );
        assert_eq!(
            LifecycleReconciliationKind::ReEnrolment.predecessor_next_state(),
            AssetLifecycleState::Retired
        );
        assert_eq!(
            LifecycleReconciliationKind::VmClone.predecessor_next_state(),
            AssetLifecycleState::Cloned
        );
        assert_eq!(
            LifecycleReconciliationKind::VdiPoolMember.predecessor_next_state(),
            AssetLifecycleState::Active
        );
        assert_eq!(
            LifecycleReconciliationKind::HostnameReuse.predecessor_next_state(),
            AssetLifecycleState::Active
        );
        assert_eq!(LifecycleReconciliationKind::Reimage.as_str(), "reimage");
        assert_eq!(
            LifecycleReconciliationKind::ReEnrolment.as_str(),
            "re-enrolment"
        );
        assert_eq!(LifecycleReconciliationKind::VmClone.as_str(), "vm-clone");
        assert_eq!(
            LifecycleReconciliationKind::VdiPoolMember.as_str(),
            "vdi-pool-member"
        );
        assert_eq!(
            LifecycleReconciliationKind::HostnameReuse.as_str(),
            "hostname-reuse"
        );

        assert_eq!(
            AmbiguityReason::AliasCollisionAcrossAssets.as_str(),
            "alias-collision-across-assets"
        );
        assert_eq!(
            AmbiguityReason::ConflictingAuthoritativeAliases.as_str(),
            "conflicting-authoritative-aliases"
        );

        for (action, label) in [
            (IdentityHistoryAction::Created, "created"),
            (IdentityHistoryAction::AliasesUpdated, "aliases-updated"),
            (
                IdentityHistoryAction::SafetyProfileUpdated,
                "safety-profile-updated",
            ),
            (IdentityHistoryAction::Quarantined, "quarantined"),
            (IdentityHistoryAction::Merged, "merged"),
            (IdentityHistoryAction::Split, "split"),
            (
                IdentityHistoryAction::QuarantineCleared,
                "quarantine-cleared",
            ),
            (
                IdentityHistoryAction::LifecycleReconciled,
                "lifecycle-reconciled",
            ),
        ] {
            assert_eq!(action.as_str(), label);
        }

        // Alias validation edge cases
        let mut bad = raw_auth_alias("cert-1", 100, Some(200));
        assert!(bad.validate().is_ok());
        assert!(!bad.is_active_at(99));
        assert!(bad.is_active_at(100));
        assert!(bad.is_active_at(199));
        assert!(!bad.is_active_at(200));
        assert_eq!(
            bad.collision_key(),
            AliasCollisionKey::TenantWide {
                namespace: "device-cert".to_owned(),
                value: "cert-1".to_owned(),
            }
        );
        assert!(bad.collision_key().to_string().starts_with("tenant:"));

        bad.confidence_bps = 10_001;
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.confidence_bps",
                ..
            })
        ));
        bad.confidence_bps = 10_000;
        bad.valid_until_unix = Some(99);
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.valid_until_unix",
                ..
            })
        ));
        bad.valid_until_unix = Some(200);
        assert!(matches!(
            VerifiedExternalIdAlias::weak(&tenant_a()?, bad.clone()),
            Err(InventoryError::InvalidField {
                field: "alias.authority",
                ..
            })
        ));
        bad.issuer = "BAD UPPER".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.issuer",
                ..
            })
        ));
        bad.issuer = "munio-ca".to_owned();
        bad.value = "has\nnewline".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.value",
                ..
            })
        ));
        bad.value = "   ".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(InventoryError::InvalidField {
                field: "alias.value",
                ..
            })
        ));

        let weak = weak_alias("hostname", "ws-01")?;
        assert_eq!(
            weak.collision_key(),
            AliasCollisionKey::IssuerRealm {
                issuer: "dhcp-sensor".to_owned(),
                realm: "campus-east".to_owned(),
                namespace: "hostname".to_owned(),
                value: "ws-01".to_owned(),
            }
        );
        assert!(weak.collision_key().to_string().starts_with("issuer:"));
        Ok(())
    }

    #[test]
    fn authoritative_correlation_weak_non_displacement_and_collision_quarantine() -> TestResult {
        let (_clock, mut store) = clocked_store(300);
        let t_a = tenant_a()?;
        let t_b = tenant_b()?;
        let a1 = asset_id(1)?;
        let a2 = asset_id(2)?;
        let a3 = asset_id(3)?;
        let a4 = asset_id(4)?;
        let actor = principal("collector@hospital.example")?;

        // Nil tenant rejected
        assert_eq!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: TenantId::nil(),
                proposed_asset_id: a1.clone(),
                display_name: "bad".to_owned(),
                hostname: None,
                aliases: vec![auth_alias("c1", 100, None)?],
                actor: actor.clone(),
                observed_at_unix: 200,
            }),
            Err(InventoryError::NilTenant)
        );

        // Empty aliases and inactive aliases rejected
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: a1.clone(),
                display_name: "ws-1".to_owned(),
                hostname: None,
                aliases: vec![],
                actor: actor.clone(),
                observed_at_unix: 200,
            }),
            Err(InventoryError::InvalidField {
                field: "observation.aliases",
                ..
            })
        ));
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: a1.clone(),
                display_name: "ws-1".to_owned(),
                hostname: None,
                aliases: vec![auth_alias("c1", 500, None)?],
                actor: actor.clone(),
                observed_at_unix: 200,
            }),
            Err(InventoryError::InvalidField {
                field: "observation.aliases",
                ..
            })
        ));

        // Register enrolled asset A1
        let out1 = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "ws-1".to_owned(),
            hostname: Some("ws-1.hospital.example".to_owned()),
            aliases: vec![
                auth_alias("cert-1", 100, None)?,
                weak_alias("hostname", "ws-1")?,
            ],
            actor: actor.clone(),
            observed_at_unix: 200,
        })?;
        assert_eq!(
            out1,
            CorrelationOutcome::CreatedNew {
                asset_id: a1.clone()
            }
        );

        // Duplicate proposed ID for brand new authoritative alias rejected
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: a1.clone(),
                display_name: "ws-dup".to_owned(),
                hostname: None,
                aliases: vec![auth_alias("cert-unique", 100, None)?],
                actor: actor.clone(),
                observed_at_unix: 205,
            }),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));

        // Same authoritative alias updates existing A1
        let out_match = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a4.clone(),
            display_name: "ws-1-updated".to_owned(),
            hostname: Some("ws-1b.hospital.example".to_owned()),
            aliases: vec![
                auth_alias("cert-1", 100, None)?,
                weak_alias("serial", "SN-1")?,
            ],
            actor: actor.clone(),
            observed_at_unix: 210,
        })?;
        assert_eq!(
            out_match,
            CorrelationOutcome::MatchedExisting {
                asset_id: a1.clone()
            }
        );
        let fetched_a1 = store.get_asset(&t_a, &a1)?.ok_or("missing a1")?;
        assert_eq!(fetched_a1.display_name, "ws-1-updated");
        assert_eq!(fetched_a1.aliases.len(), 3);
        assert!(fetched_a1.has_active_authoritative_alias(210));
        assert!(fetched_a1.is_targetable());

        // Weak-identifier-only observation with SAME hostname does NOT merge into or displace A1
        let weak_out = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "unverified-ws-1".to_owned(),
            hostname: Some("ws-1.hospital.example".to_owned()),
            aliases: vec![weak_alias("hostname", "ws-1")?],
            actor: actor.clone(),
            observed_at_unix: 220,
        })?;
        assert_eq!(
            weak_out,
            CorrelationOutcome::WeakIdentifierOnlyNew {
                asset_id: a2.clone()
            }
        );
        let a1_after_weak = store.get_asset(&t_a, &a1)?.ok_or("missing a1")?;
        assert_eq!(a1_after_weak.lifecycle_state, AssetLifecycleState::Active);
        assert_eq!(a1_after_weak.display_name, "ws-1-updated");

        // Duplicate weak-only proposed asset ID rejected
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: a2.clone(),
                display_name: "dup-weak".to_owned(),
                hostname: None,
                aliases: vec![weak_alias("mac", "aa:bb:cc:dd:ee:ff")?],
                actor: actor.clone(),
                observed_at_unix: 225,
            }),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));

        // Tenant isolation: tenant B cannot see tenant A assets
        assert_eq!(store.get_asset(&t_b, &a1)?, None);
        assert!(store.list_assets(&t_b)?.is_empty());
        assert_eq!(store.list_assets(&t_a)?.len(), 2);

        // Register second authoritative asset A3
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a3.clone(),
            display_name: "ws-3".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-3", 100, None)?],
            actor: actor.clone(),
            observed_at_unix: 230,
        })?;

        // Conflicting authoritative aliases pointing to A1 and A3 -> quarantine BOTH!
        let conflict = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a4.clone(),
            display_name: "confused".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-1", 100, None)?,
                auth_alias("cert-3", 100, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: 240,
        })?;
        match conflict {
            CorrelationOutcome::QuarantinedAmbiguous {
                asset_ids, reason, ..
            } => {
                assert_eq!(reason, AmbiguityReason::ConflictingAuthoritativeAliases);
                assert!(asset_ids.contains(&a1));
                assert!(asset_ids.contains(&a3));
                assert_eq!(asset_ids.len(), 2);
            }
            other => return Err(format!("expected quarantine, got {other:?}").into()),
        }

        // Subsequent observation matching quarantined asset A1 fails closed
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: a4.clone(),
                display_name: "retry-a1".to_owned(),
                hostname: None,
                aliases: vec![auth_alias("cert-1", 100, None)?],
                actor: actor.clone(),
                observed_at_unix: 245,
            }),
            Err(InventoryError::AssetQuarantined(_))
        ));

        // Clear quarantine on A1 and A3 with verified independent clearance adjudication
        ensure_quarantine_clearance_board(
            &mut store,
            &t_a,
            &principal("quarantine-board@hospital.example")?,
            249,
        )?;
        let cleared = clear_quarantine_adjudicated(
            &mut store,
            &t_a,
            &a1,
            principal("secops@hospital.example")?,
            250,
            "verified hardware identity",
            BTreeSet::from([a3.clone()]),
        )?;
        assert_eq!(cleared.lifecycle_state, AssetLifecycleState::Active);
        assert_eq!(cleared.quarantine_reason, None);
        // Clearing quarantine on already-active asset fails closed
        assert!(matches!(
            clear_quarantine_adjudicated(
                &mut store,
                &t_a,
                &a1,
                principal("secops@hospital.example")?,
                251,
                "duplicate clear",
                BTreeSet::new(),
            ),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        clear_quarantine_adjudicated(
            &mut store,
            &t_a,
            &a3,
            principal("secops@hospital.example")?,
            252,
            "verified hardware identity",
            BTreeSet::new(),
        )?;

        // Overlapping future-dated authoritative alias on a5 is rejected fail-closed at admission
        // while a1 still holds active unbounded cert-1 [100, None).
        let a5 = asset_id(5)?;
        let overlap_err = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a5.clone(),
            display_name: "vdi-dup-cert".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-a5", 100, None)?,
                auth_alias("cert-1", 265, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: 260,
        });
        assert!(matches!(
            overlap_err,
            Err(InventoryError::AdjudicationConflict(_))
        ));
        // Non-overlapping touching intervals [100, 265) and [265, None) on distinct assets succeed.
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a5,
            display_name: "vdi-clean-cert".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-reissued", 100, Some(265))?],
            actor: actor.clone(),
            observed_at_unix: 260,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: a4,
            display_name: "vdi-reissued-successor".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-reissued", 265, None)?],
            actor,
            observed_at_unix: 270,
        })?;

        // Duplicate alias keys inside one request rejected; > MAX_ALIASES_PER_ASSET rejected
        let dup_key = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: asset_id(6)?,
            display_name: "dup-keys".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("same", 100, None)?,
                auth_alias("same", 100, None)?,
            ],
            actor: principal("collector@hospital.example")?,
            observed_at_unix: 280,
        });
        assert!(matches!(
            dup_key,
            Err(InventoryError::DuplicateEntity { kind: "alias", .. })
        ));

        let too_many: Vec<VerifiedExternalIdAlias> = (0..=MAX_ALIASES_PER_ASSET)
            .map(|i| weak_alias("tag", &format!("v-{i}")))
            .collect::<Result<Vec<_>, _>>()?;
        let over_limit = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: asset_id(7)?,
            display_name: "too-many".to_owned(),
            hostname: None,
            aliases: too_many,
            actor: principal("collector@hospital.example")?,
            observed_at_unix: 280,
        });
        assert!(matches!(
            over_limit,
            Err(InventoryError::LimitExceeded {
                limit: "asset.aliases",
                ..
            })
        ));

        let events = store.drain_outbox(&t_a)?;
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetObserved)
        );
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetQuarantined)
        );
        assert!(store.drain_outbox(&t_a)?.is_empty());
        Ok(())
    }

    #[test]
    fn lifecycle_reconciliation_and_explicit_merge_split_adjudication() -> TestResult {
        let mut store = InMemoryInventoryStore::new();
        let t = tenant_a()?;
        let a1 = asset_id(10)?;
        let a2 = asset_id(11)?;
        let a3 = asset_id(12)?;
        let a4 = asset_id(13)?;
        let actor = principal("admin@hospital.example")?;

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "server-01".to_owned(),
            hostname: Some("srv01.hospital.example".to_owned()),
            aliases: vec![
                auth_alias("cert-old", 100, None)?,
                weak_alias("serial", "SER-01")?,
            ],
            actor: actor.clone(),
            observed_at_unix: 100,
        })?;

        // Reimage creates distinct successor with NeverInherit and transitions predecessor to Reimaged
        let succ = store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
            tenant_id: t.clone(),
            predecessor_asset_id: a1.clone(),
            successor_asset_id: a2.clone(),
            kind: LifecycleReconciliationKind::Reimage,
            successor_display_name: "server-01-reimaged".to_owned(),
            successor_hostname: Some("srv01.hospital.example".to_owned()),
            successor_aliases: vec![
                auth_alias("cert-new", 200, None)?,
                weak_alias("serial", "SER-01")?,
            ],
            actor: actor.clone(),
            occurred_at_unix: 200,
            reason: "os upgrade reimage".to_owned(),
        })?;
        assert_eq!(succ.predecessor_asset_id, Some(a1.clone()));
        assert_eq!(
            succ.authority_inheritance,
            AuthorityInheritancePolicy::NeverInherit
        );
        let pred = store.get_asset(&t, &a1)?.ok_or("missing predecessor")?;
        assert_eq!(pred.lifecycle_state, AssetLifecycleState::Reimaged);
        assert!(!pred.is_targetable());

        // Same predecessor/successor fails closed
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t.clone(),
                predecessor_asset_id: a2.clone(),
                successor_asset_id: a2.clone(),
                kind: LifecycleReconciliationKind::VmClone,
                successor_display_name: "bad".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("cert-x", 210, None)?],
                actor: actor.clone(),
                occurred_at_unix: 210,
                reason: "invalid".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Register a3 and merge a3 into a2
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a3.clone(),
            display_name: "server-01-dup".to_owned(),
            hostname: None,
            aliases: vec![weak_alias("mac", "00:11:22:33:44:55")?],
            actor: actor.clone(),
            observed_at_unix: 220,
        })?;
        let mut retired = BTreeSet::new();
        retired.insert(a3.clone());
        let merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a2.clone(),
            retired_asset_ids: retired,
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: 230,
            reason: "confirmed same hardware via CMDB".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(merged.aliases.len(), 3);
        let a3_after = store.get_asset(&t, &a3)?.ok_or("missing a3")?;
        assert_eq!(a3_after.lifecycle_state, AssetLifecycleState::Retired);

        // Merge conflict cases
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a2.clone(),
                retired_asset_ids: BTreeSet::new(),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: 231,
                reason: "empty".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        let mut self_set = BTreeSet::new();
        self_set.insert(a2.clone());
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a2.clone(),
                retired_asset_ids: self_set,
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: 231,
                reason: "self".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Split moved alias out of a2 into a4
        let mut moved_keys = BTreeSet::new();
        moved_keys.insert(weak_alias("mac", "00:11:22:33:44:55")?.collision_key());
        let split_asset = store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t.clone(),
            source_asset_id: a2.clone(),
            new_asset_id: a4.clone(),
            new_display_name: "nic-dongle-host".to_owned(),
            new_hostname: Some("dongle.hospital.example".to_owned()),
            moved_alias_keys: moved_keys,
            actor: actor.clone(),
            occurred_at_unix: 240,
            reason: "USB Ethernet adapter moved to another workstation".to_owned(),
        })?;
        assert_eq!(split_asset.aliases.len(), 1);
        assert_eq!(split_asset.predecessor_asset_id, Some(a2.clone()));
        assert_eq!(
            split_asset.authority_inheritance,
            AuthorityInheritancePolicy::NeverInherit
        );
        let a2_after_split = store.get_asset(&t, &a2)?.ok_or("missing a2")?;
        assert_eq!(a2_after_split.aliases.len(), 2);

        // Split rejecting all remaining aliases or missing alias keys
        let mut all_keys: BTreeSet<AliasCollisionKey> = a2_after_split
            .aliases
            .iter()
            .map(VerifiedExternalIdAlias::collision_key)
            .collect();
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t.clone(),
                source_asset_id: a2.clone(),
                new_asset_id: asset_id(14)?,
                new_display_name: "empty-source".to_owned(),
                new_hostname: None,
                moved_alias_keys: all_keys.clone(),
                actor: actor.clone(),
                occurred_at_unix: 245,
                reason: "bad".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        all_keys.insert(AliasCollisionKey::TenantWide {
            namespace: "missing".to_owned(),
            value: "key".to_owned(),
        });
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t.clone(),
                source_asset_id: a2.clone(),
                new_asset_id: asset_id(14)?,
                new_display_name: "missing-key".to_owned(),
                new_hostname: None,
                moved_alias_keys: all_keys,
                actor,
                occurred_at_unix: 245,
                reason: "bad".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let hist = store.identity_history(&t, &a2)?;
        assert_eq!(hist.len(), 3);
        assert_eq!(hist[0].action, IdentityHistoryAction::LifecycleReconciled);
        assert_eq!(hist[1].action, IdentityHistoryAction::Merged);
        assert_eq!(hist[2].action, IdentityHistoryAction::Split);

        let events = store.drain_outbox(&t)?;
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetIdentityMerged)
        );
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetIdentitySplit)
        );
        for kind in [
            InventoryDomainEventKind::AssetObserved,
            InventoryDomainEventKind::AssetIdentityMerged,
            InventoryDomainEventKind::AssetIdentitySplit,
            InventoryDomainEventKind::AssetQuarantined,
            InventoryDomainEventKind::AssetQuarantineCleared,
            InventoryDomainEventKind::SafetyProfileChanged,
            InventoryDomainEventKind::InventoryChanged,
            InventoryDomainEventKind::QueryResultAvailable,
        ] {
            assert!(!kind.to_string().is_empty());
        }
        Ok(())
    }

    #[test]
    fn clinical_ot_device_safety_gate_and_fail_closed_assertions() -> TestResult {
        let now = 1_700_001_000u64;
        let (_clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let a1 = asset_id(20)?;
        let owner = principal("chief-nurse@hospital.example")?;
        let other = principal("it-ops@hospital.example")?;
        let monitor = principal("ha-monitor@hospital.example")?;

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "icu-ventilator-01".to_owned(),
            hostname: Some("icu-vent-01.hospital.example".to_owned()),
            aliases: vec![auth_alias("vent-cert-01", now - 1000, None)?],
            actor: owner.clone(),
            observed_at_unix: now - 500,
        })?;

        // Unprofiled asset fails closed as Unknown for intrusive actions
        let unprofiled_intrusive = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::Agent,
            assertions: &[],
            override_grant: None,
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            unprofiled_intrusive,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::UnknownClassification,
            }
        );
        // Unprofiled asset allows explicit passive observation when execution gates pass
        let unprofiled_passive = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "inventory.observe",
            intrusion: ActionIntrusion::PassiveObserve,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::PassiveNetwork,
            assertions: &[],
            override_grant: None,
            redundancy_reservation_leaves_healthy_member: false,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(unprofiled_passive, SafetyDecision::Allow);

        // Configure ClinicalLifeCritical profile requiring an additional biomedical-safety source
        let override_approver = principal("chief-biomed@hospital.example")?;
        let mut profile = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner.clone(),
        );
        profile
            .authorized_override_approvers
            .insert(override_approver.clone());
        profile
            .authorized_service_health_issuers
            .insert(monitor.clone());
        profile
            .authorized_redundancy_issuers
            .insert(monitor.clone());
        profile.required_additional_sources.insert(
            "biomed-interlock".to_owned(),
            BTreeSet::from([monitor.clone()]),
        );
        assert!(!profile.is_eligible_for_broad_campaign());
        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([override_approver.clone()]),
            owner.clone(),
            now,
        )?;
        let init_req = profile_update_request(
            &store,
            profile.clone(),
            owner.clone(),
            now,
            Some(override_approver.clone()),
        )?;
        store.upsert_safety_profile(init_req)?;
        assert_eq!(store.get_safety_profile(&t, &a1)?, Some(profile.clone()));

        // ManagementPath round-trip
        for (raw, path) in [
            ("agent", ManagementPath::Agent),
            ("winrm", ManagementPath::WinRm),
            ("ssh", ManagementPath::Ssh),
            ("vendor-api", ManagementPath::VendorApi),
            ("passive-network", ManagementPath::PassiveNetwork),
            ("offline-bundle", ManagementPath::OfflineBundle),
        ] {
            assert_eq!(ManagementPath::parse(raw), Some(path));
            assert_eq!(path.to_string(), raw);
        }
        assert_eq!(ManagementPath::parse("telnet"), None);

        let override_grant = verify_test_override(SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: other.clone(),
            approver: override_approver,
            issued_at_unix: now - 100,
            expires_at_unix: now + 300,
            reason: "scheduled ICU maintenance window".to_owned(),
        })?;

        // Without override -> blocked as PassiveOnlyDefault
        let mut assertions = full_safe_assertions(&t, &a1, &owner, &monitor, now)?;
        assertions.push(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: monitor.clone(),
            source_id: "biomed-interlock".to_owned(),
            observed_at_unix: now - 20,
            expires_at_unix: now + 300,
        })?);
        let no_override = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &assertions,
            override_grant: None,
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            no_override,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::PassiveOnlyRequiresOverride,
            }
        );

        // With valid narrow override and all safe verified assertions -> ALLOW
        let allowed = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &assertions,
            override_grant: Some(&override_grant),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(allowed, SafetyDecision::Allow);

        // Vendor-excluded action is ALWAYS blocked even with override
        let mut excluded_raw = override_grant.override_grant().clone();
        excluded_raw.action_id = "reboot.force".to_owned();
        let excluded_override = verify_test_override(excluded_raw)?;
        let vendor_blocked = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "reboot.force",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &assertions,
            override_grant: Some(&excluded_override),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            vendor_blocked,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::VendorPathExcluded,
            }
        );

        // Non-owner asserting ActiveUse=Safe cannot unlock active-use gate
        let mut non_owner_assertions = assertions.clone();
        let mut non_owner_first = non_owner_assertions[0].assertion().clone();
        non_owner_first.issuer = other.clone();
        non_owner_assertions[0] = verify_test_assertion(non_owner_first)?;
        let non_owner_res = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &non_owner_assertions,
            override_grant: Some(&override_grant),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            non_owner_res,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::SafetyPropertyUnknown,
            }
        );

        // Any verified Unsafe assertion vetoes even when owner also asserted Safe
        let mut veto_assertions = assertions.clone();
        veto_assertions.push(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            property: SafetyProperty::PatientInCare,
            value: SafetyValue::Unsafe,
            issuer: monitor.clone(),
            source_id: "bedside-sensor".to_owned(),
            observed_at_unix: now - 5,
            expires_at_unix: now + 60,
        })?);
        let veto_res = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &veto_assertions,
            override_grant: Some(&override_grant),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            veto_res,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::PatientInCareVeto,
            }
        );

        // Stale additional source fails closed
        let mut stale_additional = assertions.clone();
        if let Some(last) = stale_additional.last_mut() {
            let mut raw = last.assertion().clone();
            raw.observed_at_unix = now - 601;
            *last = verify_test_assertion(raw)?;
        }
        let stale_res = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &stale_additional,
            override_grant: Some(&override_grant),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            stale_res,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::AdditionalSourceUnverified,
            }
        );

        // Additional source reporting Unknown fails closed
        let mut unknown_additional = assertions.clone();
        if let Some(last) = unknown_additional.last_mut() {
            let mut raw = last.assertion().clone();
            raw.value = SafetyValue::Unknown;
            *last = verify_test_assertion(raw)?;
        }
        let unknown_add_res = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &unknown_additional,
            override_grant: Some(&override_grant),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            unknown_add_res,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::SafetyPropertyUnknown,
            }
        );

        // Override with wrong path fails closed
        let mut wrong_path_raw = override_grant.override_grant().clone();
        wrong_path_raw.management_path = ManagementPath::Agent;
        let wrong_path_override = verify_test_override(wrong_path_raw)?;
        let bad_ov = store.evaluate_asset_safety(&SafetyEvaluationRequest {
            tenant_id: &t,
            asset_id: &a1,
            requester: &other,
            action_id: "patch.apply",
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            management_path: ManagementPath::VendorApi,
            assertions: &assertions,
            override_grant: Some(&wrong_path_override),
            redundancy_reservation_leaves_healthy_member: true,
            execution_gates_satisfied: true,
        })?;
        assert_eq!(
            bad_ov,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::OverrideScopeMismatch,
            }
        );

        // Profile validation error boundaries
        let mut bad_prof = profile.clone();
        bad_prof.tenant_id = TenantId::nil();
        assert_eq!(bad_prof.validate(), Err(InventoryError::NilTenant));
        bad_prof.tenant_id = t.clone();
        bad_prof.supported_paths.clear();
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::InvalidField {
                field: "safety_profile.supported_paths",
                ..
            })
        ));
        bad_prof = profile.clone();
        bad_prof.max_assertion_age_secs = MAX_ASSERTION_AGE_SECS + 1;
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::InvalidField {
                field: "safety_profile.max_assertion_age_secs",
                ..
            })
        ));
        bad_prof = profile.clone();
        for i in 0..=MAX_PROFILE_ACTIONS {
            bad_prof
                .permitted_intrusive_actions
                .insert(format!("act.{i}"));
        }
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.permitted_intrusive_actions",
                ..
            })
        ));
        bad_prof = profile.clone();
        for i in 0..=MAX_PROFILE_ACTIONS {
            bad_prof.vendor_excluded_actions.insert(format!("excl.{i}"));
        }
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.vendor_excluded_actions",
                ..
            })
        ));
        bad_prof = profile.clone();
        for i in 0..=MAX_ADDITIONAL_SOURCES {
            bad_prof
                .required_additional_sources
                .insert(format!("src.{i}"), BTreeSet::from([monitor.clone()]));
        }
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.required_additional_sources",
                ..
            })
        ));

        // Direct evaluate_profile_safety tenant/asset mismatch
        let t_b = tenant_b()?;
        assert_eq!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t_b,
                    asset_id: &a1,
                    requester: &other,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    assertions: &[],
                    override_grant: None,
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
                now,
            ),
            Err(InventoryError::TenantMismatch)
        );
        assert!(matches!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &asset_id(21)?,
                    requester: &other,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    assertions: &[],
                    override_grant: None,
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
                now,
            ),
            Err(InventoryError::InvalidField {
                field: "safety_request.asset_id",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn snapshot_ingest_freshness_history_cap_and_ocsf_5001_projection() -> TestResult {
        let (clock, mut store) = clocked_store(1_797_069_600);
        let t = tenant_a()?;
        let a1 = asset_id(30)?;
        let actor = principal("agent@hospital.example")?;

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "app-node-01".to_owned(),
            hostname: Some("app01.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-app-01", 1_700_000_000, None)?],
            actor,
            observed_at_unix: 1_700_000_000,
        })?;

        // Freshness helper boundaries
        assert_eq!(
            evaluate_freshness(None, None, 1000, 300),
            FreshnessState::NeverObserved
        );
        assert_eq!(
            evaluate_freshness(Some(900), None, 1000, 300),
            FreshnessState::Stale
        );
        assert_eq!(
            evaluate_freshness(None, Some(900), 1000, 300),
            FreshnessState::Stale
        );
        assert_eq!(
            evaluate_freshness(Some(1001), Some(950), 1000, 300),
            FreshnessState::Stale
        );
        assert_eq!(
            evaluate_freshness(Some(700), Some(700), 1000, 300),
            FreshnessState::Fresh
        );
        assert_eq!(
            evaluate_freshness(Some(699), Some(900), 1000, 300),
            FreshnessState::Stale
        );
        assert_eq!(FreshnessState::Fresh.as_str(), "fresh");
        assert_eq!(FreshnessState::Stale.as_str(), "stale");
        assert_eq!(FreshnessState::NeverObserved.as_str(), "never-observed");
        assert_eq!(SoftwareScope::Machine.as_str(), "machine");
        assert_eq!(SoftwareScope::User.as_str(), "user");
        for (kind, s) in [
            (VirtualizationKind::Physical, "physical"),
            (VirtualizationKind::VirtualMachine, "virtual-machine"),
            (VirtualizationKind::VdiNonPersistent, "vdi-non-persistent"),
            (VirtualizationKind::VdiPersistent, "vdi-persistent"),
            (VirtualizationKind::Container, "container"),
        ] {
            assert_eq!(kind.to_string(), s);
        }

        // Unauthenticated snapshot rejected at the admission wrapper boundary
        let snap_auth = AcceptingSnapshotAuthenticator {
            expected_ref: "mtls-test-session",
        };
        let unauth = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-unauth",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            vec![sample_software("openssl")],
        )?;
        assert_eq!(
            AuthenticatedSnapshot::authenticate_at(
                unauth.clone(),
                SnapshotAuthStatus::Unauthenticated,
                &snap_auth,
                1_797_069_600,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        assert_eq!(
            AuthenticatedSnapshot::authenticate_at(
                unauth,
                SnapshotAuthStatus::Verified {
                    auth_evidence_ref: "mtls-test-session".to_owned(),
                },
                &RejectingSnapshotAuthenticator,
                1_797_069_600,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );

        // RFC 3339 / unix mismatch rejected
        let bad_ts = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-bad-ts",
            "2026-12-12T10:00:00Z",
            1_797_069_601,
            "linux",
            vec![],
        )?;
        assert!(matches!(
            AuthenticatedSnapshot::authenticate_at(
                bad_ts,
                SnapshotAuthStatus::Verified {
                    auth_evidence_ref: "mtls-test-session".to_owned(),
                },
                &snap_auth,
                1_797_069_601,
            ),
            Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                ..
            })
        ));

        // Software limit exceeded rejected
        let over_sw_items: Vec<SoftwareItem> = (0..=MAX_SOFTWARE_ITEMS)
            .map(|i| sample_software(&format!("openssl-{i:04}")))
            .collect();
        let over_sw = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-over-sw",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            over_sw_items,
        )?;
        assert!(matches!(
            over_sw.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "snapshot.software",
                ..
            })
        ));

        // Hardware zero cores / zero memory rejected
        let mut bad_hw = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-bad-hw",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            vec![],
        )?;
        bad_hw.hardware_os.cpu_cores = 0;
        bad_hw.snapshot_digest = bad_hw.canonical_digest()?;
        assert!(matches!(
            bad_hw.validate(),
            Err(InventoryError::InvalidField {
                field: "hardware_os.cpu_cores",
                ..
            })
        ));
        bad_hw.hardware_os.cpu_cores = 4;
        bad_hw.hardware_os.memory_mib = 0;
        bad_hw.snapshot_digest = bad_hw.canonical_digest()?;
        assert!(matches!(
            bad_hw.validate(),
            Err(InventoryError::InvalidField {
                field: "hardware_os.memory_mib",
                ..
            })
        ));

        // Valid snapshot ingest + duplicate snapshot_id rejection + history ring cap
        for i in 0..=MAX_SNAPSHOT_HISTORY_PER_ASSET {
            let secs = 1_797_069_600 + u64::try_from(i)?;
            clock.set(secs);
            let sec_part = i % 60;
            let min_part = i / 60;
            let rfc = format!("2026-12-12T10:{min_part:02}:{sec_part:02}Z");
            let snap = sample_snapshot(
                t.clone(),
                a1.clone(),
                &format!("snap-{i:03}"),
                &rfc,
                secs,
                "linux",
                vec![sample_software("openssl")],
            )?;
            store.ingest_snapshot(auth_snapshot(snap)?)?;
        }
        assert_eq!(
            store.snapshot_history(&t, &a1)?.len(),
            MAX_SNAPSHOT_HISTORY_PER_ASSET
        );
        let latest = store.latest_snapshot(&t, &a1)?.ok_or("missing latest")?;
        assert_eq!(
            latest.snapshot_id,
            format!("snap-{MAX_SNAPSHOT_HISTORY_PER_ASSET:03}")
        );

        // Duplicate snapshot ID fails closed
        let auth_latest = auth_snapshot(latest.clone())?;
        clock.set(latest.collected_at_unix);
        assert!(matches!(
            store.ingest_snapshot(auth_latest.clone()),
            Err(InventoryError::DuplicateEntity {
                kind: "snapshot",
                ..
            })
        ));

        // OCSF 1.10.0 class 5001 projection via munio-evidence
        let asset = store.get_asset_view(&t, &a1)?.ok_or("missing asset")?;
        let sig = test_evidence_signature()?;
        let verifier = accepting_evidence_verifier();
        let ocsf = project_snapshot_to_ocsf(
            &asset,
            &auth_latest,
            AuthoritySource::Server,
            &sig,
            &verifier,
        )?;
        assert_eq!(ocsf.ocsf_version, "1.10.0");
        assert_eq!(ocsf.manifest.class_uid, Some(5001));
        assert!(ocsf.manifest.native_only_reason.is_none());
        assert!(ocsf.manifest.truncated_unmapped_fields.is_empty());
        assert!(
            ocsf.manifest
                .unmapped_preserved_fields
                .contains(&"snapshot_digest")
        );
        assert!(
            ocsf.manifest
                .unmapped_preserved_fields
                .contains(&"inventory_schema_version")
        );
        assert!(
            ocsf.manifest
                .projected_and_preserved_fields
                .contains(&"subject")
        );
        let event_json = ocsf
            .event
            .as_ref()
            .ok_or("missing OCSF event")?
            .to_canonical_string()?;
        assert!(event_json.contains("app01.hospital.example"));
        assert!(event_json.contains(&latest.snapshot_digest.to_hex()));

        // Self-mode authority projection, mismatched signature digest rejection, and verifier failure
        let self_ocsf = project_snapshot_to_ocsf(
            &asset,
            &auth_latest,
            AuthoritySource::SelfMode,
            &sig,
            &verifier,
        )?;
        assert_eq!(self_ocsf.manifest.class_uid, Some(5001));
        let mut bad_sig = sig.clone();
        bad_sig.digest = Sha256Digest::from_bytes([0x22; 32]);
        assert!(matches!(
            project_snapshot_to_ocsf(
                &asset,
                &auth_latest,
                AuthoritySource::Server,
                &bad_sig,
                &verifier,
            ),
            Err(InventoryError::InvalidField {
                field: "evidence_signature.digest",
                ..
            })
        ));
        let rejecting_verifier = TestEvidenceVerifier {
            expected_signer: "signer@hospital.example",
            expected_algorithm: "ml-dsa-65",
            accept: false,
        };
        assert!(matches!(
            project_snapshot_to_ocsf(
                &asset,
                &auth_latest,
                AuthoritySource::Server,
                &sig,
                &rejecting_verifier,
            ),
            Err(InventoryError::EvidenceProjection(_))
        ));
        assert!(event_json.contains("sha256:"));

        // Empty and non-Base64 signature values rejected
        let mut bad_sig = sig.clone();
        bad_sig.value_b64.clear();
        assert!(matches!(
            project_snapshot_to_ocsf(
                &asset,
                &auth_latest,
                AuthoritySource::Server,
                &bad_sig,
                &verifier,
            ),
            Err(InventoryError::InvalidField {
                field: "evidence_signature.value_b64",
                ..
            })
        ));
        bad_sig.value_b64 = "not!valid!base64".to_owned();
        assert!(matches!(
            project_snapshot_to_ocsf(
                &asset,
                &auth_latest,
                AuthoritySource::Server,
                &bad_sig,
                &verifier,
            ),
            Err(InventoryError::InvalidField {
                field: "evidence_signature.value_b64",
                ..
            })
        ));

        // Cross-tenant projection mismatch fails closed
        let mut wrong_tenant_asset = asset.asset().clone();
        wrong_tenant_asset.tenant_id = tenant_b()?;
        let wrong_tenant_view = StoredAssetView::from_stored(wrong_tenant_asset);
        assert_eq!(
            project_snapshot_to_ocsf(
                &wrong_tenant_view,
                &auth_latest,
                AuthoritySource::Server,
                &sig,
                &verifier,
            ),
            Err(InventoryError::TenantMismatch)
        );
        Ok(())
    }

    #[test]
    fn opengraph_roundtrip_saved_queries_and_dynamic_group_campaign_exclusion() -> TestResult {
        let now = 1_797_069_650u64;
        let (_clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let t_b = tenant_b()?;
        let a_std = asset_id(40)?;
        let a_clin = asset_id(41)?;
        let a_unk = asset_id(42)?;
        let owner = principal("owner@hospital.example")?;

        for (id, name, os, sw) in [
            (&a_std, "std-linux", "linux", "openssl"),
            (&a_clin, "clinical-mri", "linux", "openssl"),
            (&a_unk, "unclassified-box", "windows", "notepad"),
        ] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: name.to_owned(),
                hostname: Some(format!("{name}.hospital.example")),
                aliases: vec![auth_alias(&format!("cert-{name}"), now - 1000, None)?],
                actor: owner.clone(),
                observed_at_unix: now - 100,
            })?;
            let snap = sample_snapshot(
                t.clone(),
                id.clone(),
                &format!("snap-{name}"),
                "2026-12-12T10:00:00Z",
                1_797_069_600,
                os,
                vec![sample_software(sw)],
            )?;
            store.ingest_snapshot(auth_snapshot(snap)?)?;
        }

        let safety_approver = principal("safety-approver@hospital.example")?;
        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([safety_approver.clone()]),
            owner.clone(),
            now,
        )?;
        let req_std = profile_update_request(
            &store,
            sample_profile(
                t.clone(),
                a_std.clone(),
                DeviceCriticality::Standard,
                owner.clone(),
            ),
            owner.clone(),
            now,
            Some(safety_approver.clone()),
        )?;
        store.upsert_safety_profile(req_std)?;
        let req_clin = profile_update_request(
            &store,
            sample_profile(
                t.clone(),
                a_clin.clone(),
                DeviceCriticality::ClinicalLifeCritical,
                owner.clone(),
            ),
            owner.clone(),
            now,
            Some(safety_approver),
        )?;
        store.upsert_safety_profile(req_clin)?;
        // a_unk intentionally left without a profile (defaults to Unknown)

        // Add relationships across all RelationshipKind variants
        for (raw, kind) in [
            ("member_of", RelationshipKind::MemberOf),
            ("admin_to", RelationshipKind::AdminTo),
            ("has_session", RelationshipKind::HasSession),
            ("runs", RelationshipKind::Runs),
            ("depends_on", RelationshipKind::DependsOn),
            ("owns", RelationshipKind::Owns),
        ] {
            assert_eq!(RelationshipKind::parse(raw), Some(kind));
            assert_eq!(kind.to_string(), raw);
        }
        assert_eq!(RelationshipKind::parse("invalid"), None);

        let mut ev = BTreeSet::new();
        ev.insert("ev-001".to_owned());
        let edge = Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-01".to_owned(),
            kind: RelationshipKind::Owns,
            source: RelationshipEndpoint::Principal(owner.clone()),
            target: RelationshipEndpoint::Asset(a_clin.clone()),
            evidence_refs: ev.clone(),
            observed_at_unix: now,
        };
        store.add_relationship(edge.clone())?;
        assert!(matches!(
            store.add_relationship(edge.clone()),
            Err(InventoryError::DuplicateEntity {
                kind: "relationship",
                ..
            })
        ));
        assert_eq!(store.list_relationships(&t)?.len(), 1);

        // Self-loop and empty evidence rejected
        let mut bad_edge = edge.clone();
        bad_edge.edge_id = "edge-self".to_owned();
        bad_edge.target = bad_edge.source.clone();
        assert!(matches!(
            store.add_relationship(bad_edge),
            Err(InventoryError::InvalidField {
                field: "relationship.target",
                ..
            })
        ));
        let mut no_ev_edge = edge.clone();
        no_ev_edge.edge_id = "edge-noev".to_owned();
        no_ev_edge.evidence_refs.clear();
        assert!(matches!(
            store.add_relationship(no_ev_edge),
            Err(InventoryError::InvalidField {
                field: "relationship.evidence_refs",
                ..
            })
        ));
        let mut over_ev_edge = edge;
        over_ev_edge.edge_id = "edge-overev".to_owned();
        for i in 0..=MAX_EVIDENCE_REFS_PER_EDGE {
            over_ev_edge.evidence_refs.insert(format!("ev-{i}"));
        }
        assert!(matches!(
            store.add_relationship(over_ev_edge),
            Err(InventoryError::LimitExceeded {
                limit: "relationship.evidence_refs",
                ..
            })
        ));

        // OpenGraph deterministic export + strict import round-trip + tenant enforcement
        let exported = store.export_tenant_opengraph(&t)?;
        let imported = import_opengraph_json(&t, &exported)?;
        assert_eq!(imported.tenant_id, t);
        assert_eq!(imported.edges.len(), 1);
        assert_eq!(imported.nodes.len(), 4);
        let re_exported = export_opengraph_json(&imported)?;
        assert_eq!(exported, re_exported);
        assert_eq!(
            import_opengraph_json(&t_b, &exported),
            Err(InventoryError::TenantMismatch)
        );
        assert_eq!(
            import_opengraph_json(&TenantId::nil(), &exported),
            Err(InventoryError::NilTenant)
        );
        assert!(matches!(
            import_opengraph_json(&t, "not-json"),
            Err(InventoryError::GraphFormat(_))
        ));
        assert!(matches!(
            import_opengraph_json(&t, "[]"),
            Err(InventoryError::GraphFormat(_))
        ));

        // OpenGraph node/doc limit checks
        let mut bad_node = OpenGraphNode {
            id: "node-1".to_owned(),
            kinds: BTreeSet::new(),
            properties: BTreeMap::new(),
        };
        assert!(matches!(
            bad_node.validate(),
            Err(InventoryError::InvalidField {
                field: "opengraph.node.kinds",
                ..
            })
        ));
        for i in 0..=MAX_NODE_KINDS {
            bad_node.kinds.insert(format!("k-{i}"));
        }
        assert!(matches!(
            bad_node.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.node.kinds",
                ..
            })
        ));
        bad_node.kinds.clear();
        bad_node.kinds.insert("asset".to_owned());
        for i in 0..=MAX_NODE_PROPERTIES {
            bad_node
                .properties
                .insert(format!("p-{i}"), "val".to_owned());
        }
        assert!(matches!(
            bad_node.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.node.properties",
                ..
            })
        ));

        let too_many_nodes = OpenGraphDocument {
            tenant_id: t.clone(),
            nodes: vec![
                OpenGraphNode {
                    id: "n".to_owned(),
                    kinds: BTreeSet::from(["asset".to_owned()]),
                    properties: BTreeMap::new(),
                };
                MAX_GRAPH_NODES + 1
            ],
            edges: vec![],
        };
        assert!(matches!(
            export_opengraph_json(&too_many_nodes),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.nodes",
                ..
            })
        ));
        let too_many_edges = OpenGraphDocument {
            tenant_id: t.clone(),
            nodes: vec![],
            edges: vec![
                Relationship {
                    tenant_id: t.clone(),
                    edge_id: "e".to_owned(),
                    kind: RelationshipKind::Runs,
                    source: RelationshipEndpoint::Service("svc-a".to_owned()),
                    target: RelationshipEndpoint::Service("svc-b".to_owned()),
                    evidence_refs: ev,
                    observed_at_unix: now,
                };
                MAX_GRAPH_EDGES + 1
            ],
        };
        assert!(matches!(
            export_opengraph_json(&too_many_edges),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.edges",
                ..
            })
        ));

        // Saved query with compound predicates (And, Or, Not, Criticality, Lifecycle, OsFamily, Software, Relationship, Freshness)
        let query = SavedQuery {
            tenant_id: t.clone(),
            query_id: "q-linux-openssl".to_owned(),
            name: "Fresh Linux hosts with OpenSSL".to_owned(),
            predicate: QueryPredicate::And(vec![
                QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
                QueryPredicate::OsFamilyEquals("linux".to_owned()),
                QueryPredicate::SoftwareProductPresent("openssl".to_owned()),
                QueryPredicate::FreshnessEquals(FreshnessState::Fresh),
                QueryPredicate::Or(vec![
                    QueryPredicate::CriticalityEquals(DeviceCriticality::Standard),
                    QueryPredicate::HasRelationshipKind(RelationshipKind::Owns),
                ]),
                QueryPredicate::Not(Box::new(QueryPredicate::CriticalityEquals(
                    DeviceCriticality::Unknown,
                ))),
            ]),
            limits: default_limits(),
        };
        let res = store.run_saved_query(&query, 300)?;
        assert_eq!(res.scanned_count, 3);
        assert!(!res.truncated);
        assert!(res.outbox_event_emitted);
        assert_eq!(res.asset_ids, vec![a_std.clone(), a_clin.clone()]);

        // Truncation check when max_results = 1
        let mut trunc_q = query.clone();
        trunc_q.limits.max_results = 1;
        let trunc_res = store.run_saved_query(&trunc_q, 300)?;
        assert!(trunc_res.truncated);
        assert_eq!(trunc_res.asset_ids.len(), 1);

        // Scan governor failure when max_nodes_scanned = 2 (< 3 assets)
        let mut scan_q = query.clone();
        scan_q.limits.max_nodes_scanned = 2;
        assert!(matches!(
            store.run_saved_query(&scan_q, 300),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                ..
            })
        ));

        // Predicate depth governor failure
        let mut depth_q = query.clone();
        depth_q.limits.max_predicate_depth = 2;
        assert!(matches!(
            store.run_saved_query(&depth_q, 300),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "predicate_depth",
                ..
            })
        ));

        // Governor ceiling validation boundaries
        for bad_limits in [
            QueryGovernorLimits {
                max_nodes_scanned: 0,
                ..default_limits()
            },
            QueryGovernorLimits {
                max_nodes_scanned: MAX_QUERY_SCAN_CEILING + 1,
                ..default_limits()
            },
            QueryGovernorLimits {
                max_results: MAX_QUERY_RESULTS_CEILING + 1,
                ..default_limits()
            },
            QueryGovernorLimits {
                max_predicate_depth: MAX_QUERY_PREDICATE_DEPTH_CEILING + 1,
                ..default_limits()
            },
            QueryGovernorLimits {
                max_wall_clock_ms: MAX_QUERY_WALL_CLOCK_MS_CEILING + 1,
                ..default_limits()
            },
        ] {
            assert!(matches!(
                bad_limits.validate(),
                Err(InventoryError::InvalidField { .. })
            ));
        }

        // DynamicGroup campaign exclusion: Standard enters members; ClinicalLifeCritical & Unknown excluded
        let group = DynamicGroup {
            tenant_id: t.clone(),
            group_id: "grp-patch-ring".to_owned(),
            name: "Active fleet".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
            purpose: GroupPurpose::Campaign,
        };
        let mut prev = BTreeSet::new();
        prev.insert(a_unk.clone());
        let diff = store.evaluate_group(&group, &prev, 300)?;
        assert_eq!(diff.members, BTreeSet::from([a_std.clone()]));
        assert_eq!(diff.added, BTreeSet::from([a_std]));
        assert_eq!(diff.removed, BTreeSet::from([a_unk.clone()]));
        assert_eq!(diff.excluded_passive_only, BTreeSet::from([a_clin, a_unk]));
        assert!(!diff.truncated);

        // Outbox contains QueryResultAvailable
        let events = store.drain_outbox(&t)?;
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::QueryResultAvailable)
        );
        Ok(())
    }

    #[test]
    fn edge_cases_validation_and_error_paths() -> TestResult {
        use crate::{AssetQueryView, evaluate_dynamic_group, evaluate_saved_query};

        let t1 = tenant_a()?;
        let t2 = tenant_b()?;
        let missing_tenant = TenantId::parse("33333333-3333-4333-8333-333333333333")?;
        let empty_grp_tenant = TenantId::parse("44444444-4444-4444-8444-444444444444")?;
        let nil_t = TenantId::nil();
        let actor = principal("auditor@hospital.example")?;
        let now = 1_796_206_400u64; // 2026-12-02T10:13:20Z

        // 1. OpenGraph export/import validation and error matrix
        let empty_doc = OpenGraphDocument {
            tenant_id: nil_t.clone(),
            nodes: Vec::new(),
            edges: Vec::new(),
        };
        assert!(matches!(
            export_opengraph_json(&empty_doc),
            Err(InventoryError::NilTenant)
        ));

        let valid_node = OpenGraphNode {
            id: "service:svc-a".to_owned(),
            kinds: BTreeSet::from(["service".to_owned()]),
            properties: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
        };
        assert!(matches!(
            export_opengraph_json(&OpenGraphDocument {
                tenant_id: t1.clone(),
                nodes: vec![valid_node.clone(), valid_node.clone()],
                edges: Vec::new(),
            }),
            Err(InventoryError::DuplicateEntity {
                kind: "opengraph-node",
                ..
            })
        ));

        let valid_node_b = OpenGraphNode {
            id: "service:svc-b".to_owned(),
            kinds: BTreeSet::from(["service".to_owned()]),
            properties: BTreeMap::new(),
        };
        let valid_edge = Relationship {
            tenant_id: t1.clone(),
            edge_id: "edge-1".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Service("svc-a".to_owned()),
            target: RelationshipEndpoint::Service("svc-b".to_owned()),
            evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
            observed_at_unix: now,
        };
        let mut wrong_tenant_edge = valid_edge.clone();
        wrong_tenant_edge.tenant_id = t2.clone();
        assert!(matches!(
            export_opengraph_json(&OpenGraphDocument {
                tenant_id: t1.clone(),
                nodes: vec![valid_node.clone(), valid_node_b.clone()],
                edges: vec![wrong_tenant_edge],
            }),
            Err(InventoryError::TenantMismatch)
        ));
        assert!(matches!(
            export_opengraph_json(&OpenGraphDocument {
                tenant_id: t1.clone(),
                nodes: vec![valid_node.clone(), valid_node_b.clone()],
                edges: vec![valid_edge.clone(), valid_edge.clone()],
            }),
            Err(InventoryError::DuplicateEntity {
                kind: "relationship",
                ..
            })
        ));
        let mut overflow_edge = valid_edge;
        overflow_edge.observed_at_unix = u64::MAX;
        assert!(matches!(
            export_opengraph_json(&OpenGraphDocument {
                tenant_id: t1.clone(),
                nodes: vec![valid_node, valid_node_b],
                edges: vec![overflow_edge],
            }),
            Err(InventoryError::InvalidField {
                field: "relationship.observed_at_unix",
                ..
            })
        ));

        let t1s = t1.as_str();
        let bad_imports = [
            format!(
                r#"{{"schema_version":"opengraph/2.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[]}}}}"#
            ),
            r#"{"schema_version":"opengraph/1.0","tenant_id":"not-a-uuid","graph":{"nodes":[],"edges":[]}}"#
                .to_owned(),
            format!(r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}"}}"#),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[123],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":"bad","properties":{{}}}}],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":[1],"properties":{{}}}}],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":[]}}],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":{{"k":5}}}}],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"n1","kinds":["asset"],"properties":{{}}}},{{"id":"n1","kinds":["asset"],"properties":{{}}}}],"edges":[]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[42]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"service:a","kinds":["service"],"properties":{{}}}},{{"id":"service:b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":"bad","observed_at_unix":1}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"service:a","kinds":["service"],"properties":{{}}}},{{"id":"service:b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":[9],"observed_at_unix":1}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"service:a","kinds":["service"],"properties":{{}}}},{{"id":"service:b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":["ev1"],"observed_at_unix":"nope"}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"service:a","kinds":["service"],"properties":{{}}}},{{"id":"service:b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":["ev1"],"observed_at_unix":-5}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"service:a","kinds":["service"],"properties":{{}}}},{{"id":"service:b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":["ev1"],"observed_at_unix":1}},{{"id":"e1","kind":"runs","source":"service:a","target":"service:b","evidence_refs":["ev1"],"observed_at_unix":1}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{t1s}","graph":{{"nodes":[{{"id":"unprefixed-a","kinds":["service"],"properties":{{}}}},{{"id":"unprefixed-b","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"unprefixed-a","target":"unprefixed-b","evidence_refs":["ev1"],"observed_at_unix":1}}]}}}}"#
            ),
            format!(
                r#"{{"schema_version":123,"tenant_id":"{t1s}","graph":{{"nodes":[],"edges":[]}}}}"#
            ),
        ];
        for raw in &bad_imports {
            assert!(
                import_opengraph_json(&t1, raw).is_err(),
                "expected OpenGraph import rejection for {raw}"
            );
        }

        // 2. SavedQuery and DynamicGroup direct validation, cross-tenant, depth, scan, non-match, and truncation
        let bad_q = SavedQuery {
            tenant_id: nil_t.clone(),
            query_id: "q-nil".to_owned(),
            name: "Nil".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
        };
        assert!(matches!(bad_q.validate(), Err(InventoryError::NilTenant)));

        let (_clock, mut store) = clocked_store(now + 20);
        let a1 = asset_id(0x71)?;
        let a2 = asset_id(0x72)?;
        let a_other = asset_id(0x73)?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t1.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "Host One".to_owned(),
            hostname: Some("h1.hospital.example".to_owned()),
            aliases: vec![auth_alias("h1-tpm", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t1.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "Host Two".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("h2-tpm", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t2.clone(),
            proposed_asset_id: a_other.clone(),
            display_name: "Other Tenant Host".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t2, "other-tpm", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let asset_t1_1 = store.get_asset_view(&t1, &a1)?.ok_or("missing a1")?;
        let asset_t1_2 = store.get_asset_view(&t1, &a2)?.ok_or("missing a2")?;
        let asset_t2 = store
            .get_asset_view(&t2, &a_other)?
            .ok_or("missing a_other")?;
        let prof_1 = sample_profile(
            t1.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let prof_2 = sample_profile(
            t1.clone(),
            a2.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let empty_rels = BTreeSet::new();

        let cross_view = AssetQueryView::new(&asset_t2, None, None, &empty_rels)?;
        let valid_q = SavedQuery {
            tenant_id: t1.clone(),
            query_id: "q-ok".to_owned(),
            name: "Valid".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
        };
        assert!(matches!(
            evaluate_saved_query(&valid_q, &[cross_view], now, 300),
            Err(InventoryError::TenantMismatch)
        ));

        let mut grp = DynamicGroup {
            tenant_id: nil_t,
            group_id: "grp-test".to_owned(),
            name: "Test".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
            purpose: GroupPurpose::Campaign,
        };
        assert!(matches!(
            evaluate_dynamic_group(&grp, &[], &BTreeSet::new(), now, 300),
            Err(InventoryError::NilTenant)
        ));
        grp.tenant_id = t1.clone();
        grp.predicate = QueryPredicate::Not(Box::new(QueryPredicate::Not(Box::new(
            QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
        ))));
        grp.limits.max_predicate_depth = 1;
        assert!(matches!(
            evaluate_dynamic_group(&grp, &[], &BTreeSet::new(), now, 300),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "predicate_depth",
                ..
            })
        ));
        grp.limits = default_limits();
        grp.predicate = QueryPredicate::LifecycleEquals(AssetLifecycleState::Active);
        assert!(matches!(
            evaluate_dynamic_group(&grp, &[cross_view], &BTreeSet::new(), now, 300),
            Err(InventoryError::TenantMismatch)
        ));
        let views = [
            AssetQueryView::new(&asset_t1_1, Some(&prof_1), None, &empty_rels)?,
            AssetQueryView::new(&asset_t1_2, Some(&prof_2), None, &empty_rels)?,
        ];
        grp.limits.max_nodes_scanned = 1;
        assert!(matches!(
            evaluate_dynamic_group(&grp, &views, &BTreeSet::new(), now, 300),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                ..
            })
        ));
        grp.limits = default_limits();
        grp.limits.max_results = 1;
        let trunc_diff = evaluate_dynamic_group(&grp, &views, &BTreeSet::new(), now, 300)?;
        assert!(trunc_diff.truncated);
        assert_eq!(trunc_diff.members.len(), 1);
        grp.predicate = QueryPredicate::LifecycleEquals(AssetLifecycleState::Retired);
        let non_match_diff = evaluate_dynamic_group(&grp, &views, &BTreeSet::new(), now, 300)?;
        assert!(non_match_diff.members.is_empty());

        // 3. Snapshot validation, leap-year calendar edge cases, and evidence asset_id mismatch
        assert!(
            BootChainFacts {
                uefi_enabled: true,
                secure_boot_enabled: true,
                db_2011_ca_present: false,
                db_2023_ca_present: true,
                sbat_level: Some("\n".to_owned()),
                tpm_version: None,
                measured_boot_verified: false,
            }
            .validate()
            .is_err()
        );
        assert!(
            BootChainFacts {
                uefi_enabled: true,
                secure_boot_enabled: true,
                db_2011_ca_present: false,
                db_2023_ca_present: true,
                sbat_level: Some("sbat-1".to_owned()),
                tpm_version: Some(String::new()),
                measured_boot_verified: false,
            }
            .validate()
            .is_err()
        );
        assert!(
            VirtualizationLineage {
                kind: VirtualizationKind::VirtualMachine,
                hypervisor: Some("\t".to_owned()),
                pool_id: None,
                template_id: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            VirtualizationLineage {
                kind: VirtualizationKind::VdiNonPersistent,
                hypervisor: Some("kvm".to_owned()),
                pool_id: Some("INVALID POOL".to_owned()),
                template_id: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            VirtualizationLineage {
                kind: VirtualizationKind::VdiNonPersistent,
                hypervisor: Some("kvm".to_owned()),
                pool_id: Some("pool-1".to_owned()),
                template_id: Some("INVALID TMPL".to_owned()),
            }
            .validate()
            .is_err()
        );

        // Leap year & 30-day & invalid RFC 3339 timestamps
        for (ts, expected_unix) in [
            ("2024-02-29T00:00:00Z", Some(1_709_164_800u64)),
            ("2000-02-29T00:00:00Z", Some(951_782_400u64)),
            ("2026-04-30T12:00:00Z", Some(1_777_550_400u64)),
            ("2026-02-28T12:00:00Z", Some(1_772_280_000u64)),
            ("2100-02-29T00:00:00Z", None),
            ("2026-02-29T00:00:00Z", None),
            ("2026-04-31T00:00:00Z", None),
            ("1969-12-31T23:59:59Z", None),
            ("2026-13-01T00:00:00Z", None),
            ("2026-01-00T00:00:00Z", None),
            ("2026-01-01T24:00:00Z", None),
            ("2026-01-01T00:60:00Z", None),
            ("2026-01-01T00:00:60Z", None),
            ("202a-01-01T00:00:00Z", None),
            ("2026-01-01 00:00:00Z", None),
        ] {
            let snap = sample_snapshot(
                t1.clone(),
                a1.clone(),
                "snap-ts",
                ts,
                expected_unix.unwrap_or(now),
                "linux",
                Vec::new(),
            )?;
            if expected_unix.is_some() {
                assert!(snap.validate().is_ok(), "expected valid RFC3339 {ts}");
            } else {
                assert!(snap.validate().is_err(), "expected invalid RFC3339 {ts}");
            }
        }

        let snap_a1 = auth_snapshot(sample_snapshot(
            t1.clone(),
            a1.clone(),
            "snap-a1",
            "2026-12-02T10:13:20Z",
            now,
            "linux",
            Vec::new(),
        )?)?;
        let sig = test_evidence_signature()?;
        let verifier = accepting_evidence_verifier();
        assert!(matches!(
            project_snapshot_to_ocsf(
                &asset_t1_2,
                &snap_a1,
                AuthoritySource::Server,
                &sig,
                &verifier,
            ),
            Err(InventoryError::InvalidField {
                field: "snapshot.asset_id",
                ..
            })
        ));
        let snap_a2 = auth_snapshot(sample_snapshot(
            t1.clone(),
            a2.clone(),
            "snap-a2",
            "2026-12-02T10:13:20Z",
            now,
            "linux",
            Vec::new(),
        )?)?;
        let ocsf_no_host = project_snapshot_to_ocsf(
            &asset_t1_2,
            &snap_a2,
            AuthoritySource::Server,
            &sig,
            &verifier,
        )?;
        assert_eq!(ocsf_no_host.manifest.class_uid, Some(5001));

        // 4. Repository error paths (unknown tenants/assets, quarantined/inactive guards, merge/split/reconcile edges)
        let missing_asset = asset_id(0x79)?;
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t1.clone(),
                predecessor_asset_id: a1.clone(),
                successor_asset_id: a2.clone(),
                kind: LifecycleReconciliationKind::Reimage,
                successor_display_name: "Dup".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("dup-tpm", now, None)?],
                actor: actor.clone(),
                occurred_at_unix: now + 1,
                reason: "dup successor".to_owned(),
            }),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t1.clone(),
                predecessor_asset_id: missing_asset.clone(),
                successor_asset_id: asset_id(0x7a)?,
                kind: LifecycleReconciliationKind::Reimage,
                successor_display_name: "New".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("new-tpm", now, None)?],
                actor: actor.clone(),
                occurred_at_unix: now + 1,
                reason: "missing pred".to_owned(),
            }),
            Err(InventoryError::AssetNotFound(_))
        ));

        // Merge errors: unknown tenant, unknown survivor, unknown retired, carry_aliases cap
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: missing_tenant.clone(),
                survivor_asset_id: a1.clone(),
                retired_asset_ids: BTreeSet::from([a2.clone()]),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: now + 2,
                reason: "missing tenant".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t1.clone(),
                survivor_asset_id: missing_asset.clone(),
                retired_asset_ids: BTreeSet::from([a2.clone()]),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: now + 2,
                reason: "missing survivor".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t1.clone(),
                survivor_asset_id: a1.clone(),
                retired_asset_ids: BTreeSet::from([missing_asset.clone()]),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: now + 2,
                reason: "missing retired".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::AssetNotFound(_))
        ));

        // Merge with carry_aliases = true exceeding MAX_ALIASES_PER_ASSET
        let a_full_1 = asset_id(0x81)?;
        let a_full_2 = asset_id(0x82)?;
        let aliases_1: Vec<VerifiedExternalIdAlias> = (0..MAX_ALIASES_PER_ASSET)
            .map(|idx| auth_alias(&format!("a1-{idx}"), now, None))
            .collect::<Result<Vec<_>, _>>()?;
        let aliases_2 = vec![auth_alias("a2-extra", now, None)?];
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t1.clone(),
            proposed_asset_id: a_full_1.clone(),
            display_name: "Full 1".to_owned(),
            hostname: None,
            aliases: aliases_1,
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t1.clone(),
            proposed_asset_id: a_full_2.clone(),
            display_name: "Full 2".to_owned(),
            hostname: None,
            aliases: aliases_2,
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t1.clone(),
                survivor_asset_id: a_full_1,
                retired_asset_ids: BTreeSet::from([a_full_2]),
                carry_aliases: true,
                actor: actor.clone(),
                occurred_at_unix: now + 3,
                reason: "overflow aliases".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::LimitExceeded {
                limit: "asset.aliases",
                ..
            })
        ));
        // Merge a2 into a1 with carry_aliases = true succeeds and retires a2
        let merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t1.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 4,
            reason: "carry aliases".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(merged.aliases.len(), 2);

        // Inactive asset guards for snapshot and safety evaluation (a2 is now Retired)
        assert!(matches!(
            store.ingest_snapshot(snap_a2),
            Err(InventoryError::AssetInactive(_))
        ));
        let passive_req = SafetyEvaluationRequest {
            tenant_id: &t1,
            asset_id: &a2,
            requester: &actor,
            action_id: "inventory-read",
            management_path: ManagementPath::Agent,
            intrusion: ActionIntrusion::PassiveObserve,
            target_selection: TargetSelection::NamedAsset,
            assertions: &[],
            override_grant: None,
            redundancy_reservation_leaves_healthy_member: false,
            execution_gates_satisfied: true,
        };
        assert!(matches!(
            store.evaluate_asset_safety(&passive_req),
            Err(InventoryError::AssetInactive(_))
        ));

        // Split error matrix
        let sample_key = AliasCollisionKey::TenantWide {
            namespace: "device-cert".to_owned(),
            value: "k".to_owned(),
        };
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t1.clone(),
                source_asset_id: a1.clone(),
                new_asset_id: a1.clone(),
                new_display_name: "Same".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::from([sample_key.clone()]),
                actor: actor.clone(),
                occurred_at_unix: now + 6,
                reason: "same id".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t1.clone(),
                source_asset_id: a1.clone(),
                new_asset_id: asset_id(0x83)?,
                new_display_name: "Empty".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::new(),
                actor: actor.clone(),
                occurred_at_unix: now + 6,
                reason: "empty keys".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: missing_tenant.clone(),
                source_asset_id: a1.clone(),
                new_asset_id: asset_id(0x83)?,
                new_display_name: "MissingT".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::from([sample_key.clone()]),
                actor: actor.clone(),
                occurred_at_unix: now + 6,
                reason: "missing tenant".to_owned(),
            }),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t1.clone(),
                source_asset_id: a1.clone(),
                new_asset_id: a2,
                new_display_name: "DupNew".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::from([sample_key.clone()]),
                actor: actor.clone(),
                occurred_at_unix: now + 6,
                reason: "dup new".to_owned(),
            }),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t1.clone(),
                source_asset_id: missing_asset.clone(),
                new_asset_id: asset_id(0x83)?,
                new_display_name: "MissingSrc".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::from([sample_key]),
                actor: actor.clone(),
                occurred_at_unix: now + 6,
                reason: "missing src".to_owned(),
            }),
            Err(InventoryError::AssetNotFound(_))
        ));

        // Quarantine guards on reconcile, ingest_snapshot, and evaluate_asset_safety
        let q_out = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t1.clone(),
            proposed_asset_id: asset_id(0x84)?,
            display_name: "Colliding".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("a1-0", now + 7, None)?,
                auth_alias("h1-tpm", now + 7, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: now + 7,
        })?;
        assert!(matches!(
            q_out,
            CorrelationOutcome::QuarantinedAmbiguous { .. }
        ));
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t1.clone(),
                predecessor_asset_id: a1.clone(),
                successor_asset_id: asset_id(0x85)?,
                kind: LifecycleReconciliationKind::Reimage,
                successor_display_name: "QPred".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("q-pred-tpm", now + 8, None)?],
                actor: actor.clone(),
                occurred_at_unix: now + 8,
                reason: "quarantined pred".to_owned(),
            }),
            Err(InventoryError::AssetQuarantined(_))
        ));
        assert!(matches!(
            store.ingest_snapshot(snap_a1),
            Err(InventoryError::AssetQuarantined(_))
        ));
        let q_safety_req = SafetyEvaluationRequest {
            tenant_id: &t1,
            asset_id: &a1,
            requester: &actor,
            action_id: "inventory-read",
            management_path: ManagementPath::Agent,
            intrusion: ActionIntrusion::PassiveObserve,
            target_selection: TargetSelection::NamedAsset,
            assertions: &[],
            override_grant: None,
            redundancy_reservation_leaves_healthy_member: false,
            execution_gates_satisfied: true,
        };
        assert!(matches!(
            store.evaluate_asset_safety(&q_safety_req),
            Err(InventoryError::AssetQuarantined(_))
        ));

        // Missing tenant & missing asset guards for clear_quarantine, ingest_snapshot, upsert_safety_profile, evaluate_asset_safety
        assert!(matches!(
            clear_quarantine_adjudicated(
                &mut store,
                &missing_tenant,
                &a1,
                actor.clone(),
                now + 9,
                "ok",
                BTreeSet::new(),
            ),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            clear_quarantine_adjudicated(
                &mut store,
                &t1,
                &missing_asset,
                actor.clone(),
                now + 9,
                "ok",
                BTreeSet::new(),
            ),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.ingest_snapshot(auth_snapshot(sample_snapshot(
                missing_tenant.clone(),
                a1.clone(),
                "s-mt",
                "2026-12-02T10:13:20Z",
                now,
                "linux",
                Vec::new(),
            )?)?),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.ingest_snapshot(auth_snapshot(sample_snapshot(
                t1.clone(),
                missing_asset.clone(),
                "s-ma",
                "2026-12-02T10:13:20Z",
                now,
                "linux",
                Vec::new(),
            )?)?),
            Err(InventoryError::AssetNotFound(_))
        ));
        let mt_prof_req = profile_update_request(
            &store,
            sample_profile(
                missing_tenant.clone(),
                a1.clone(),
                DeviceCriticality::Standard,
                actor.clone(),
            ),
            actor.clone(),
            now + 9,
            Some(principal("safety-approver@hospital.example")?),
        )?;
        assert!(matches!(
            store.upsert_safety_profile(mt_prof_req),
            Err(InventoryError::AssetNotFound(_))
        ));
        let ma_prof_req = profile_update_request(
            &store,
            sample_profile(
                t1.clone(),
                missing_asset.clone(),
                DeviceCriticality::Standard,
                actor.clone(),
            ),
            actor.clone(),
            now + 9,
            Some(principal("safety-approver@hospital.example")?),
        )?;
        assert!(matches!(
            store.upsert_safety_profile(ma_prof_req),
            Err(InventoryError::AssetNotFound(_))
        ));
        let mt_req = SafetyEvaluationRequest {
            tenant_id: &missing_tenant,
            asset_id: &a1,
            ..q_safety_req
        };
        assert!(matches!(
            store.evaluate_asset_safety(&mt_req),
            Err(InventoryError::AssetNotFound(_))
        ));
        let ma_req = SafetyEvaluationRequest {
            tenant_id: &t1,
            asset_id: &missing_asset,
            ..q_safety_req
        };
        assert!(matches!(
            store.evaluate_asset_safety(&ma_req),
            Err(InventoryError::AssetNotFound(_))
        ));

        // OpenGraph export with hostname + empty tenant queries/groups
        let og_t1 = store.export_tenant_opengraph(&t1)?;
        assert!(og_t1.contains("h1.hospital.example"));
        let og_empty = store.export_tenant_opengraph(&missing_tenant)?;
        assert!(
            import_opengraph_json(&missing_tenant, &og_empty)?
                .nodes
                .is_empty()
        );

        let empty_q = SavedQuery {
            tenant_id: missing_tenant,
            query_id: "q-empty".to_owned(),
            name: "Empty".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
        };
        assert!(store.run_saved_query(&empty_q, 300)?.asset_ids.is_empty());
        let empty_grp = DynamicGroup {
            tenant_id: empty_grp_tenant,
            group_id: "grp-empty".to_owned(),
            name: "Empty".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
            purpose: GroupPurpose::Campaign,
        };
        assert!(
            store
                .evaluate_group(&empty_grp, &BTreeSet::new(), 300)?
                .members
                .is_empty()
        );

        // Reject Unicode bidi overrides/isolates and zero-width spoofers in printable fields
        for (cp, suffix) in [
            (0x202E_u32, "txt"),
            (0x2066_u32, "iso"),
            (0x200B_u32, "zwsp"),
            (0xFEFF_u32, "bom"),
            (0x00AD_u32, "shy"),
            (0x061C_u32, "alm"),
            (0x180E_u32, "mvs"),
            (0x2028_u32, "lsep"),
            (0xFFF9_u32, "ia"),
        ] {
            let Some(ch) = char::from_u32(cp) else {
                return Err("valid scalar value".into());
            };
            let spoofed = format!("safe{ch}{suffix}");
            assert!(matches!(
                crate::identity::validate_printable_bounded(&spoofed, "display_name"),
                Err(InventoryError::InvalidField {
                    field: "display_name",
                    ..
                })
            ));
        }
        assert!(
            crate::identity::validate_printable_bounded("ICU Pump #1 — Ward B", "display_name")
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn exact_boundary_and_mutation_guards() -> TestResult {
        let tenant = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let a1 = asset_id(1)?;
        let a2 = asset_id(2)?;
        let a3 = asset_id(3)?;

        // 1. graph.rs exact limits: Relationship::validate, OpenGraphNode::validate,
        //    export_opengraph_json, import_opengraph_json.
        let exact_evidence: BTreeSet<String> = (0..MAX_EVIDENCE_REFS_PER_EDGE)
            .map(|i| format!("ev-{i:03}"))
            .collect();
        let exact_rel = Relationship {
            tenant_id: tenant.clone(),
            edge_id: "edge-exact-ev".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Asset(a1.clone()),
            target: RelationshipEndpoint::Asset(a2.clone()),
            evidence_refs: exact_evidence,
            observed_at_unix: 1_700_000_000,
        };
        exact_rel.validate()?;

        let exact_kinds: BTreeSet<String> = (0..MAX_NODE_KINDS)
            .map(|i| format!("kind-{i:02}"))
            .collect();
        let exact_props: BTreeMap<String, String> = (0..MAX_NODE_PROPERTIES)
            .map(|i| (format!("prop-{i:02}"), format!("val-{i:02}")))
            .collect();
        let exact_node = OpenGraphNode {
            id: a1.as_str().to_owned(),
            kinds: exact_kinds,
            properties: exact_props,
        };
        exact_node.validate()?;

        // OpenGraph exact node ceiling & +2 overshoot for export and import.
        let exact_nodes: Vec<OpenGraphNode> = (0..MAX_GRAPH_NODES)
            .map(|i| OpenGraphNode {
                id: format!("node-{i:04}"),
                kinds: BTreeSet::from(["asset".to_owned()]),
                properties: BTreeMap::new(),
            })
            .collect();
        let exported_max_nodes = export_opengraph_json(&OpenGraphDocument {
            tenant_id: tenant.clone(),
            nodes: exact_nodes,
            edges: Vec::new(),
        })?;
        let imported_max_nodes = import_opengraph_json(&tenant, &exported_max_nodes)?;
        assert_eq!(imported_max_nodes.nodes.len(), MAX_GRAPH_NODES);

        let too_many_nodes_json = {
            let mut s = format!(
                "{{\"schema_version\":\"opengraph/1.0\",\"tenant_id\":\"{}\",\"graph\":{{\"nodes\":[",
                tenant.as_str()
            );
            for i in 0..(MAX_GRAPH_NODES + 2) {
                if i > 0 {
                    s.push(',');
                }
                s.push_str("{}");
            }
            s.push_str("],\"edges\":[]}}");
            s
        };
        assert!(matches!(
            import_opengraph_json(&tenant, &too_many_nodes_json),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.nodes",
                ..
            })
        ));

        // OpenGraph exact edge ceiling & +2 overshoot for export and import.
        let exact_edges: Vec<Relationship> = (0..MAX_GRAPH_EDGES)
            .map(|i| Relationship {
                tenant_id: tenant.clone(),
                edge_id: format!("e-{i:05}"),
                kind: RelationshipKind::Runs,
                source: RelationshipEndpoint::Service("src-1".to_owned()),
                target: RelationshipEndpoint::Service("dst-1".to_owned()),
                evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
                observed_at_unix: 100,
            })
            .collect();
        let exported_max_edges = export_opengraph_json(&OpenGraphDocument {
            tenant_id: tenant.clone(),
            nodes: vec![
                OpenGraphNode {
                    id: "service:src-1".to_owned(),
                    kinds: BTreeSet::from(["service".to_owned()]),
                    properties: BTreeMap::new(),
                },
                OpenGraphNode {
                    id: "service:dst-1".to_owned(),
                    kinds: BTreeSet::from(["service".to_owned()]),
                    properties: BTreeMap::new(),
                },
            ],
            edges: exact_edges,
        })?;
        let imported_max_edges = import_opengraph_json(&tenant, &exported_max_edges)?;
        assert_eq!(imported_max_edges.edges.len(), MAX_GRAPH_EDGES);

        let too_many_edges_json = {
            let mut s = format!(
                "{{\"schema_version\":\"opengraph/1.0\",\"tenant_id\":\"{}\",\"graph\":{{\"nodes\":[],\"edges\":[",
                tenant.as_str()
            );
            for i in 0..(MAX_GRAPH_EDGES + 2) {
                if i > 0 {
                    s.push(',');
                }
                s.push_str("{}");
            }
            s.push_str("]}}");
            s
        };
        assert!(matches!(
            import_opengraph_json(&tenant, &too_many_edges_json),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.edges",
                ..
            })
        ));

        // 2. QueryGovernorLimits exact ceilings, SavedQuery & DynamicGroup exact depth & scan limits.
        let exact_ceiling_limits = QueryGovernorLimits {
            max_nodes_scanned: MAX_QUERY_SCAN_CEILING,
            max_results: MAX_QUERY_RESULTS_CEILING,
            max_predicate_depth: MAX_QUERY_PREDICATE_DEPTH_CEILING,
            max_predicate_nodes: MAX_QUERY_PREDICATE_NODES_CEILING,
            max_wall_clock_ms: MAX_QUERY_WALL_CLOCK_MS_CEILING,
        };
        exact_ceiling_limits.validate()?;

        let (_clock, mut store) = clocked_store(300);
        for (idx, aid) in [(1_u8, a1.clone()), (2_u8, a2.clone()), (3_u8, a3.clone())] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: tenant.clone(),
                proposed_asset_id: aid,
                display_name: format!("Node {idx}"),
                hostname: None,
                aliases: vec![auth_alias(&format!("cert-q-{idx}"), 100, None)?],
                actor: actor.clone(),
                observed_at_unix: 200,
            })?;
        }
        let scan_limit_one = QueryGovernorLimits {
            max_nodes_scanned: 1,
            max_results: 10,
            max_predicate_depth: 1,
            max_predicate_nodes: 16,
            max_wall_clock_ms: 1_000,
        };
        let scan_limit_three = QueryGovernorLimits {
            max_nodes_scanned: 3,
            max_results: 10,
            max_predicate_depth: 1,
            max_predicate_nodes: 16,
            max_wall_clock_ms: 1_000,
        };
        let q_exact_depth_and_scan = SavedQuery {
            tenant_id: tenant.clone(),
            query_id: "q-exact".to_owned(),
            name: "Exact".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: scan_limit_three,
        };
        assert_eq!(
            store
                .run_saved_query(&q_exact_depth_and_scan, 500)?
                .scanned_count,
            3
        );
        // 3 views with limit 1 triggers scanned == 2 (which is > 1 and != 1, killing > -> ==).
        let q_over_scan = SavedQuery {
            limits: scan_limit_one,
            ..q_exact_depth_and_scan
        };
        assert!(matches!(
            store.run_saved_query(&q_over_scan, 500),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                ..
            })
        ));
        // Also test 2 views > limit 1 AND 3 views > limit 1 for DynamicGroup.
        let grp_exact = DynamicGroup {
            tenant_id: tenant.clone(),
            group_id: "grp-exact".to_owned(),
            name: "Exact Group".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: scan_limit_three,
            purpose: GroupPurpose::PassiveObservation,
        };
        assert_eq!(
            store
                .evaluate_group(&grp_exact, &BTreeSet::new(), 500)?
                .members
                .len(),
            3
        );
        let grp_over_scan = DynamicGroup {
            limits: scan_limit_one,
            ..grp_exact
        };
        assert!(matches!(
            store.evaluate_group(&grp_over_scan, &BTreeSet::new(), 500),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "nodes_scanned",
                ..
            })
        ));
        // Confirm > vs == on nodes_scanned with limit 1 and views.len() == 3 (scanned reaches 2 != 1,
        // and also test limit 2 with 4 views? No: loop breaks on scanned == limit + 1, so we need
        // scanned > limit to trigger at limit + 1, which fails if mutated to `== limit` only when
        // scanned never equals limit — wait: when scanned starts at 0 and increments by 1:
        // with views.len() == 1 and limit == 1, scanned == 1: `1 == 1` wrongly rejects!).
        // That's why we MUST also test views.len() == max_nodes_scanned (already tested above: 3 == 3)!

        // 3. identity.rs exact boundaries & has_active_authoritative_alias guards.
        let zero_len_valid_alias = raw_auth_alias("cert-zero-win", 500, Some(500));
        zero_len_valid_alias.validate()?;
        let mut fake_asset = store.get_asset(&tenant, &a1)?.ok_or("missing asset a1")?;
        // Replace aliases with (a) weak active alias and (b) verified authoritative expired alias
        // -> all must fail has_active_authoritative_alias.
        fake_asset.aliases = vec![
            weak_alias("mac", "aa:bb:cc:dd:ee:01")?,
            auth_alias("expired-auth", 100, Some(150))?,
        ];
        assert!(!fake_asset.has_active_authoritative_alias(200));

        let exact_256_token = "a".repeat(crate::MAX_IDENTITY_FIELD_BYTES);
        let over_258_token = "a".repeat(crate::MAX_IDENTITY_FIELD_BYTES + 2);
        crate::identity::validate_canonical_token(&exact_256_token, "tok")?;
        assert!(crate::identity::validate_canonical_token(&over_258_token, "tok").is_err());
        crate::identity::validate_entity_id(&exact_256_token, "ent")?;
        assert!(crate::identity::validate_entity_id("", "ent").is_err());
        assert!(crate::identity::validate_entity_id(&over_258_token, "ent").is_err());
        assert!(crate::identity::validate_entity_id("BAD_ENTITY", "ent").is_err());
        crate::identity::validate_printable_bounded(&exact_256_token, "prt")?;
        assert!(crate::identity::validate_printable_bounded(&over_258_token, "prt").is_err());

        // 4. repository.rs: InventoryDomainEventKind::as_str/Display, first_key selection with leading
        //    unmatched alias, merged_by_key exact/overshoot MAX_ALIASES_PER_ASSET, adjudicate_merge exact.
        let expected_event_kinds = [
            (InventoryDomainEventKind::AssetObserved, "asset.observed"),
            (
                InventoryDomainEventKind::AssetIdentityMerged,
                "asset.identity_merged",
            ),
            (
                InventoryDomainEventKind::AssetIdentitySplit,
                "asset.identity_split",
            ),
            (
                InventoryDomainEventKind::AssetQuarantined,
                "asset.quarantined",
            ),
            (
                InventoryDomainEventKind::AssetQuarantineCleared,
                "asset.quarantine_cleared",
            ),
            (
                InventoryDomainEventKind::SafetyProfileChanged,
                "safety_profile.changed",
            ),
            (
                InventoryDomainEventKind::InventoryChanged,
                "inventory.changed",
            ),
            (
                InventoryDomainEventKind::QueryResultAvailable,
                "query.result_available",
            ),
        ];
        for (kind, wire) in expected_event_kinds {
            assert_eq!(kind.as_str(), wire);
            assert_eq!(format!("{kind}"), wire);
        }

        // Conflicting authoritative aliases with a leading unmatched alias: first_key must be the
        // first MATCHING alias (`TenantWide(device-cert, cert-q-1)`), not the leading unmatched alias,
        // and not overwritten by `cert-q-2`.
        let conflict_outcome = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: asset_id(99)?,
            display_name: "Conflict Probe".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("unmatched-leading-cert", 100, None)?,
                auth_alias("cert-q-1", 100, None)?,
                auth_alias("cert-q-2", 100, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: 250,
        })?;
        match conflict_outcome {
            CorrelationOutcome::QuarantinedAmbiguous {
                collision_key,
                reason,
                ..
            } => {
                assert_eq!(reason, AmbiguityReason::ConflictingAuthoritativeAliases);
                assert_eq!(
                    collision_key,
                    AliasCollisionKey::TenantWide {
                        namespace: "device-cert".to_owned(),
                        value: "cert-q-1".to_owned(),
                    }
                );
            }
            other => return Err(format!("expected QuarantinedAmbiguous, got {other:?}").into()),
        }

        // Exact MAX_ALIASES_PER_ASSET on merge into existing asset, then +2 overshoot.
        let a_cap = asset_id(10)?;
        let initial_aliases: Vec<VerifiedExternalIdAlias> = (0..32)
            .map(|i| {
                if i == 0 {
                    auth_alias("cert-cap-0", 100, None)
                } else {
                    weak_alias("tag", &format!("cap-{i:02}"))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: a_cap.clone(),
            display_name: "Cap Host".to_owned(),
            hostname: None,
            aliases: initial_aliases,
            actor: actor.clone(),
            observed_at_unix: 300,
        })?;
        // Add 32 more distinct aliases (plus the shared auth alias) => total == 64 (MAX_ALIASES_PER_ASSET).
        let mut exact_fill_aliases = vec![auth_alias("cert-cap-0", 100, None)?];
        for i in 32..MAX_ALIASES_PER_ASSET {
            exact_fill_aliases.push(weak_alias("tag", &format!("cap-{i:02}"))?);
        }
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: tenant.clone(),
                proposed_asset_id: asset_id(11)?,
                display_name: "Cap Host".to_owned(),
                hostname: None,
                aliases: exact_fill_aliases,
                actor: actor.clone(),
                observed_at_unix: 310,
            })?,
            CorrelationOutcome::MatchedExisting { .. }
        ));
        // Adding 2 more distinct aliases => total == 66 > 64 (kills > -> == and > -> >=).
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: tenant.clone(),
                proposed_asset_id: asset_id(12)?,
                display_name: "Cap Host".to_owned(),
                hostname: None,
                aliases: vec![
                    auth_alias("cert-cap-0", 100, None)?,
                    weak_alias("tag", "cap-extra-1")?,
                    weak_alias("tag", "cap-extra-2")?,
                ],
                actor: actor.clone(),
                observed_at_unix: 320,
            }),
            Err(InventoryError::LimitExceeded {
                limit: "asset.aliases",
                ..
            })
        ));

        // adjudicate_merge carrying exact MAX_ALIASES_PER_ASSET succeeds.
        let m_surv = asset_id(13)?;
        let m_ret = asset_id(14)?;
        let surv_aliases: Vec<VerifiedExternalIdAlias> = (0..32)
            .map(|i| {
                if i == 0 {
                    auth_alias("cert-msurv-0", 100, None)
                } else {
                    weak_alias("msurv", &format!("k-{i:02}"))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let ret_aliases: Vec<VerifiedExternalIdAlias> = (0..32)
            .map(|i| {
                if i == 0 {
                    auth_alias("cert-mret-0", 100, None)
                } else {
                    weak_alias("mret", &format!("k-{i:02}"))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: m_surv.clone(),
            display_name: "Merge Survivor".to_owned(),
            hostname: None,
            aliases: surv_aliases,
            actor: actor.clone(),
            observed_at_unix: 330,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: m_ret.clone(),
            display_name: "Merge Retired".to_owned(),
            hostname: None,
            aliases: ret_aliases,
            actor: actor.clone(),
            observed_at_unix: 330,
        })?;
        let merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: tenant.clone(),
            survivor_asset_id: m_surv,
            retired_asset_ids: BTreeSet::from([m_ret]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: 340,
            reason: "Exact alias capacity merge".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(merged.aliases.len(), MAX_ALIASES_PER_ASSET);

        // 5. safety.rs exact ceilings & exact expiry boundaries.
        let mut exact_profile = sample_profile(
            tenant.clone(),
            a3.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        exact_profile.max_assertion_age_secs = MAX_ASSERTION_AGE_SECS;
        exact_profile.permitted_intrusive_actions = (0..MAX_PROFILE_ACTIONS)
            .map(|i| format!("act-{i:03}"))
            .collect();
        exact_profile.vendor_excluded_actions = (0..MAX_PROFILE_ACTIONS)
            .map(|i| format!("excl-{i:03}"))
            .collect();
        exact_profile.required_additional_sources = (0..MAX_ADDITIONAL_SOURCES)
            .map(|i| (format!("src-{i:02}"), BTreeSet::from([actor.clone()])))
            .collect();
        exact_profile.validate()?;

        let exact_exp_assertion = verify_test_assertion(SafetyAssertion {
            tenant_id: tenant.clone(),
            asset_id: a3.clone(),
            property: SafetyProperty::ActiveUse,
            value: SafetyValue::Safe,
            issuer: actor.clone(),
            source_id: "ehr-feed".to_owned(),
            observed_at_unix: 1_000,
            expires_at_unix: 1_500,
        })?;
        assert!(exact_exp_assertion.is_fresh_for(&exact_profile, 1_499));
        assert!(!exact_exp_assertion.is_fresh_for(&exact_profile, 1_500));

        let req_principal = principal("requester@hospital.example")?;
        let exact_exp_override = verify_test_override(SafetyOverride {
            tenant_id: tenant.clone(),
            asset_id: a3.clone(),
            action_id: "act-000".to_owned(),
            management_path: ManagementPath::Agent,
            requester: req_principal.clone(),
            approver: actor,
            issued_at_unix: 1_000,
            expires_at_unix: 1_500,
            reason: "Approved window".to_owned(),
        })?;
        assert!(exact_exp_override.is_valid_for(
            &exact_profile,
            &req_principal,
            "act-000",
            ManagementPath::Agent,
            &[],
            1_499
        ));
        assert!(!exact_exp_override.is_valid_for(
            &exact_profile,
            &req_principal,
            "act-000",
            ManagementPath::Agent,
            &[],
            1_500
        ));

        // 6. snapshot.rs: SoftwareItem::validate error path, evaluate_freshness exact boundaries,
        //    MAX_SOFTWARE_ITEMS exact, MAX_EVIDENCE_SIGNATURE_B64_BYTES exact & +2,
        //    parse_rfc3339_utc_seconds & is_leap_year boundaries.
        let mut bad_sw = sample_software("openssl");
        bad_sw.publisher = String::new();
        let bad_sw_snap = sample_snapshot(
            tenant.clone(),
            a3.clone(),
            "snap-bad-sw",
            "2026-06-01T12:00:00Z",
            1_780_315_200,
            "linux",
            vec![bad_sw],
        )?;
        assert!(matches!(
            bad_sw_snap.validate(),
            Err(InventoryError::InvalidField {
                field: "software.publisher",
                ..
            })
        ));

        assert_eq!(
            evaluate_freshness(Some(2_000), Some(2_000), 2_000, 300),
            FreshnessState::Fresh
        );
        assert_eq!(
            evaluate_freshness(Some(2_000), Some(2_002), 2_000, 300),
            FreshnessState::Stale
        );
        assert_eq!(
            evaluate_freshness(Some(1_500), Some(1_000), 2_000, 600),
            FreshnessState::Stale
        );

        let exact_sw: Vec<SoftwareItem> = (0..MAX_SOFTWARE_ITEMS)
            .map(|i| sample_software(&format!("pkg-{i:04}")))
            .collect();
        let exact_sw_snap = sample_snapshot(
            tenant.clone(),
            a3.clone(),
            "snap-max-sw",
            "2026-06-01T12:00:00Z",
            1_780_315_200,
            "linux",
            exact_sw,
        )?;
        exact_sw_snap.validate()?;

        let exact_b64 = "A".repeat(crate::MAX_EVIDENCE_SIGNATURE_B64_BYTES);
        let exact_decoded = decode_standard(&exact_b64)?;
        let exact_sig = InventoryEvidenceSignature {
            signer: "key-1".to_owned(),
            algorithm: "ml-dsa-65".to_owned(),
            digest: sha256(&exact_decoded),
            value_b64: exact_b64,
        };
        exact_sig.validate()?;
        let over_sig = InventoryEvidenceSignature {
            value_b64: "A".repeat(crate::MAX_EVIDENCE_SIGNATURE_B64_BYTES + 4),
            ..exact_sig
        };
        assert!(over_sig.validate().is_err());

        // RFC 3339 single-delimiter corruptions, epoch 1970, pre-1970, hour/min/sec/day bounds, leap years.
        let valid_dates: &[(&str, u64)] = &[
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T23:59:59Z", 951_868_799),
            ("2024-02-29T12:34:56Z", 1_709_210_096),
        ];
        for (ts, secs) in valid_dates {
            let snap = sample_snapshot(
                tenant.clone(),
                a3.clone(),
                "snap-ts-ok",
                ts,
                *secs,
                "linux",
                Vec::new(),
            )?;
            snap.validate()?;
        }
        let invalid_dates = [
            "2026-01-01T00:00:00Z0",
            "2026/01/01T00:00:00Z",
            "2026-01/01T00:00:00Z",
            "2026-01-01 00:00:00Z",
            "2026-01-01T00-00:00Z",
            "2026-01-01T00:00-00Z",
            "2026-01-01T00:00:00+",
            "1969-12-31T23:59:59Z",
            "1968-01-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T25:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:61:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:61Z",
            "2100-02-29T00:00:00Z",
            "2023-02-29T00:00:00Z",
        ];
        for ts in invalid_dates {
            let snap = sample_snapshot(
                tenant.clone(),
                a3.clone(),
                "snap-ts-bad",
                ts,
                0,
                "linux",
                Vec::new(),
            )?;
            assert!(
                matches!(
                    snap.validate(),
                    Err(InventoryError::InvalidField {
                        field: "snapshot.collected_at_rfc3339",
                        ..
                    })
                ),
                "expected invalid RFC 3339 rejection for {ts}"
            );
        }

        Ok(())
    }

    #[test]
    fn alias_collision_keys_are_injective_and_authority_never_downgrades() -> TestResult {
        let mut store = InMemoryInventoryStore::new();
        let t = tenant_a()?;
        let a1 = asset_id(0xA1)?;
        let a2 = asset_id(0xA2)?;
        let actor = principal("operator@hospital.example")?;
        let now = 1_797_070_000u64;

        // Colons in values cannot collide across (issuer, realm, namespace, value) tuples
        let k_a = ExternalIdAlias {
            namespace: "ns".to_owned(),
            value: "b:c".to_owned(),
            issuer: "a".to_owned(),
            realm: "r1".to_owned(),
            uniqueness_scope: AliasUniquenessScope::IssuerRealm,
            authority: AliasAuthority::AuthoritativeEnrolled,
            confidence_bps: crate::identity::MAX_CONFIDENCE_BPS,
            valid_from_unix: 100,
            valid_until_unix: None,
        }
        .collision_key();
        let k_b = ExternalIdAlias {
            namespace: "ns".to_owned(),
            value: "c".to_owned(),
            issuer: "a:b".to_owned(),
            realm: "r1".to_owned(),
            uniqueness_scope: AliasUniquenessScope::IssuerRealm,
            authority: AliasAuthority::AuthoritativeEnrolled,
            confidence_bps: crate::identity::MAX_CONFIDENCE_BPS,
            valid_from_unix: 100,
            valid_until_unix: None,
        }
        .collision_key();
        assert_ne!(k_a, k_b);

        // Weak/unverified alias sharing the same key never downgrades a verified authoritative alias
        let verified_alias = auth_alias("cert-solid", 100, None)?;
        let match_alias = auth_alias("cert-match", 100, None)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "Solid Host".to_owned(),
            hostname: None,
            aliases: vec![verified_alias, match_alias.clone()],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let weak_same_key = VerifiedExternalIdAlias::weak(
            &t,
            ExternalIdAlias {
                namespace: "device-cert".to_owned(),
                value: "cert-solid".to_owned(),
                issuer: "dhcp-sensor".to_owned(),
                realm: "campus-east".to_owned(),
                uniqueness_scope: AliasUniquenessScope::TenantWide,
                authority: AliasAuthority::WeakIdentifier,
                confidence_bps: 5_000,
                valid_from_unix: 100,
                valid_until_unix: None,
            },
        )?;
        let weak_extra = weak_alias("tag", "extra")?;
        // Match a1 via cert-match while sending a weak/unverified shadow of cert-solid: rejected fail-closed!
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: asset_id(0xA9)?,
                display_name: "Solid Host".to_owned(),
                hostname: None,
                aliases: vec![match_alias, weak_same_key.clone(), weak_extra],
                actor: actor.clone(),
                observed_at_unix: now + 10,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        let stored_a1 = store.get_asset(&t, &a1)?.ok_or("missing a1")?;
        let cert_entry = stored_a1
            .aliases
            .iter()
            .find(|a| a.alias().namespace == "device-cert" && a.alias().value == "cert-solid")
            .ok_or("missing device-cert alias")?;
        assert_eq!(
            cert_entry.alias().authority,
            AliasAuthority::AuthoritativeEnrolled
        );
        assert!(cert_entry.is_verified_authoritative());

        // Merge with carry_aliases upgrades weak alias on survivor when retired holds verified authoritative
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "Weak Host".to_owned(),
            hostname: None,
            aliases: vec![weak_same_key],
            actor: actor.clone(),
            observed_at_unix: now + 20,
        })?;
        let merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a2.clone(),
            retired_asset_ids: BTreeSet::from([a1]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 30,
            reason: "Promote verified alias onto survivor".to_owned(),
            safety_reconciliation: None,
        })?;
        let promoted = merged
            .aliases
            .iter()
            .find(|a| a.alias().namespace == "device-cert" && a.alias().value == "cert-solid")
            .ok_or("missing promoted alias")?;
        assert_eq!(
            promoted.alias().authority,
            AliasAuthority::AuthoritativeEnrolled
        );
        assert!(promoted.is_verified_authoritative());

        // Reverse merge: survivor already holds verified authoritative cert-solid, retired holds weak cert-solid -> survivor keeps authoritative
        let a3 = asset_id(0xA3)?;
        let weak_crypto_verified = VerifiedExternalIdAlias::weak(
            &t,
            ExternalIdAlias {
                namespace: "device-cert".to_owned(),
                value: "cert-solid".to_owned(),
                issuer: "dhcp-sensor".to_owned(),
                realm: "campus-east".to_owned(),
                uniqueness_scope: AliasUniquenessScope::TenantWide,
                authority: AliasAuthority::WeakIdentifier,
                confidence_bps: 7_000,
                valid_from_unix: 100,
                valid_until_unix: None,
            },
        )?;
        // WeakIdentifier never correlates as AuthoritativeEnrolled
        let weak_outcome = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a3.clone(),
            display_name: "Weak Verified Host".to_owned(),
            hostname: None,
            aliases: vec![weak_crypto_verified],
            actor: actor.clone(),
            observed_at_unix: now + 35,
        })?;
        assert_eq!(
            weak_outcome,
            CorrelationOutcome::WeakIdentifierOnlyNew {
                asset_id: a3.clone()
            }
        );
        let merged_rev = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a2,
            retired_asset_ids: BTreeSet::from([a3]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 40,
            reason: "Authoritative survivor must not downgrade to retired weak alias".to_owned(),
            safety_reconciliation: None,
        })?;
        let kept_auth = merged_rev
            .aliases
            .iter()
            .find(|a| a.alias().namespace == "device-cert" && a.alias().value == "cert-solid")
            .ok_or("missing kept auth alias")?;
        assert_eq!(
            kept_auth.alias().authority,
            AliasAuthority::AuthoritativeEnrolled
        );
        assert!(kept_auth.is_verified_authoritative());

        // An authoritative observation MUST NOT match an existing asset whose same key is WeakIdentifier
        let a4 = asset_id(0xA4)?;
        let a5 = asset_id(0xA5)?;
        let weak_verified_only = VerifiedExternalIdAlias::weak(
            &t,
            ExternalIdAlias {
                namespace: "device-cert".to_owned(),
                value: "cert-weak-verified".to_owned(),
                issuer: "dhcp-sensor".to_owned(),
                realm: "campus-east".to_owned(),
                uniqueness_scope: AliasUniquenessScope::TenantWide,
                authority: AliasAuthority::WeakIdentifier,
                confidence_bps: 7_500,
                valid_from_unix: 100,
                valid_until_unix: None,
            },
        )?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a4.clone(),
            display_name: "Weak Verified Asset".to_owned(),
            hostname: None,
            aliases: vec![weak_verified_only],
            actor: actor.clone(),
            observed_at_unix: now + 45,
        })?;
        let auth_no_match = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a5.clone(),
            display_name: "True Authoritative Asset".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-weak-verified", 100, None)?],
            actor: actor.clone(),
            observed_at_unix: now + 46,
        })?;
        assert_eq!(
            auth_no_match,
            CorrelationOutcome::CreatedNew {
                asset_id: a5.clone()
            }
        );

        // Weak-onto-weak merge preserves survivor's weak alias metadata rather than overwriting with retired's weak alias
        let a6 = asset_id(0xA6)?;
        let survivor_weak = VerifiedExternalIdAlias::weak(
            &t,
            ExternalIdAlias {
                namespace: "tag".to_owned(),
                value: "shared-weak".to_owned(),
                issuer: "survivor-sensor".to_owned(),
                realm: "campus-east".to_owned(),
                uniqueness_scope: AliasUniquenessScope::TenantWide,
                authority: AliasAuthority::WeakIdentifier,
                confidence_bps: 9_000,
                valid_from_unix: 100,
                valid_until_unix: None,
            },
        )?;
        let retired_weak = VerifiedExternalIdAlias::weak(
            &t,
            ExternalIdAlias {
                namespace: "tag".to_owned(),
                value: "shared-weak".to_owned(),
                issuer: "retired-sensor".to_owned(),
                realm: "campus-west".to_owned(),
                uniqueness_scope: AliasUniquenessScope::TenantWide,
                authority: AliasAuthority::WeakIdentifier,
                confidence_bps: 1_000,
                valid_from_unix: 100,
                valid_until_unix: None,
            },
        )?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a6.clone(),
            display_name: "Weak Survivor".to_owned(),
            hostname: None,
            aliases: vec![survivor_weak],
            actor: actor.clone(),
            observed_at_unix: now + 47,
        })?;
        let a7 = asset_id(0xA7)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a7.clone(),
            display_name: "Weak Retired".to_owned(),
            hostname: None,
            aliases: vec![retired_weak],
            actor: actor.clone(),
            observed_at_unix: now + 48,
        })?;
        let weak_merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t,
            survivor_asset_id: a6,
            retired_asset_ids: BTreeSet::from([a7]),
            carry_aliases: true,
            actor,
            occurred_at_unix: now + 49,
            reason: "Survivor weak alias must not be overwritten by retired weak alias".to_owned(),
            safety_reconciliation: None,
        })?;
        let preserved_weak = weak_merged
            .aliases
            .iter()
            .find(|a| a.alias().namespace == "tag" && a.alias().value == "shared-weak")
            .ok_or("missing preserved weak alias")?;
        assert_eq!(preserved_weak.alias().issuer, "survivor-sensor");
        assert_eq!(preserved_weak.alias().confidence_bps, 9_000);
        assert_ne!(a4, a5);
        Ok(())
    }

    #[test]
    fn snapshot_digest_clock_skew_out_of_order_and_eviction_floor() -> TestResult {
        let base = 1_797_070_000u64; // 2026-12-12T10:06:40Z
        let (clock, mut store) = clocked_store(base);
        let t = tenant_a()?;
        let a1 = asset_id(0xB1)?;
        let actor = principal("agent@hospital.example")?;

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "Time Host".to_owned(),
            hostname: Some("time.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-time", base - 100, None)?],
            actor,
            observed_at_unix: base - 100,
        })?;

        // Tampered payload digest is rejected by validate() and AuthenticatedSnapshot::authenticate()
        let mut tampered = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-tamper",
            "2026-12-12T10:06:40Z",
            base,
            "linux",
            vec![sample_software("openssl")],
        )?;
        tampered.hardware_os.os_version = "99.99".to_owned();
        assert!(matches!(
            tampered.validate(),
            Err(InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                ..
            })
        ));
        assert!(matches!(
            AuthenticatedSnapshot::authenticate_at(
                tampered,
                SnapshotAuthStatus::Verified {
                    auth_evidence_ref: "mtls-1".to_owned(),
                },
                &AcceptingSnapshotAuthenticator {
                    expected_ref: "mtls-1",
                },
                base,
            ),
            Err(InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                ..
            })
        ));

        // Future timestamp beyond MAX_SNAPSHOT_CLOCK_SKEW_SECS (300s) is rejected fail-closed
        let future_secs = base + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1;
        let future_snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-future",
            "2026-12-12T10:11:41Z",
            future_secs,
            "linux",
            Vec::new(),
        )?;
        assert!(matches!(
            store.ingest_snapshot(auth_snapshot(future_snap)?),
            Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                ..
            })
        ));
        // Exact clock skew boundary (+300s) is accepted
        let boundary_secs = base + MAX_SNAPSHOT_CLOCK_SKEW_SECS;
        let boundary_snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-skew-ok",
            "2026-12-12T10:11:40Z",
            boundary_secs,
            "linux",
            Vec::new(),
        )?;
        store.ingest_snapshot(auth_snapshot(boundary_snap)?)?;

        // Out-of-order older snapshot sorts chronologically without overwriting latest_snapshot
        let older_snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-older",
            "2026-12-12T10:06:40Z",
            base,
            "linux",
            Vec::new(),
        )?;
        store.ingest_snapshot(auth_snapshot(older_snap)?)?;
        let latest = store.latest_snapshot(&t, &a1)?.ok_or("missing latest")?;
        assert_eq!(latest.snapshot_id, "snap-skew-ok");
        let hist = store.snapshot_history(&t, &a1)?;
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].snapshot_id, "snap-older");
        assert_eq!(hist[1].snapshot_id, "snap-skew-ok");

        // Fill history to EXACTLY MAX_SNAPSHOT_HISTORY_PER_ASSET (we already have 2 entries),
        // then confirm a snapshot older than the retained window is rejected BEFORE any eviction!
        for i in 1..=(MAX_SNAPSHOT_HISTORY_PER_ASSET - 2) {
            let secs = boundary_secs + u64::try_from(i)?;
            clock.set(secs);
            let total_sec = 40 + i;
            let min_part = 11 + total_sec / 60;
            let sec_part = total_sec % 60;
            let rfc = format!("2026-12-12T10:{min_part:02}:{sec_part:02}Z");
            let snap = sample_snapshot(
                t.clone(),
                a1.clone(),
                &format!("snap-fill-{i:03}"),
                &rfc,
                secs,
                "linux",
                Vec::new(),
            )?;
            store.ingest_snapshot(auth_snapshot(snap)?)?;
        }
        let pre_evict_old = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-too-old-window",
            "2026-12-12T10:06:39Z",
            base - 1,
            "linux",
            Vec::new(),
        )?;
        clock.set(boundary_secs + 100);
        assert!(matches!(
            store.ingest_snapshot(auth_snapshot(pre_evict_old)?),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Now ingest 2 more snapshots to push past MAX_SNAPSHOT_HISTORY_PER_ASSET and establish eviction floor
        for i in (MAX_SNAPSHOT_HISTORY_PER_ASSET - 1)..=MAX_SNAPSHOT_HISTORY_PER_ASSET {
            let secs = boundary_secs + u64::try_from(i)?;
            clock.set(secs);
            let total_sec = 40 + i;
            let min_part = 11 + total_sec / 60;
            let sec_part = total_sec % 60;
            let rfc = format!("2026-12-12T10:{min_part:02}:{sec_part:02}Z");
            let snap = sample_snapshot(
                t.clone(),
                a1.clone(),
                &format!("snap-fill-{i:03}"),
                &rfc,
                secs,
                "linux",
                Vec::new(),
            )?;
            store.ingest_snapshot(auth_snapshot(snap)?)?;
        }
        // Replaying an evicted timestamp/snapshot is rejected instead of accepted
        let evicted_replay = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-older",
            "2026-12-12T10:06:40Z",
            base,
            "linux",
            Vec::new(),
        )?;
        let verified_replay = auth_snapshot(evicted_replay)?;
        assert_eq!(verified_replay.auth_evidence_ref(), "mtls-test-session");
        clock.set(boundary_secs + 100);
        assert!(matches!(
            store.ingest_snapshot(verified_replay),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Exercise canonical_digest integer bounds and nil-tenant/optional-field validation
        let mut big_ts = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-big-ts",
            "2026-12-12T10:06:40Z",
            base,
            "linux",
            vec![sample_software("openssl")],
        )?;
        big_ts.collected_at_unix = u64::MAX;
        assert!(matches!(
            big_ts.canonical_digest(),
            Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                ..
            })
        ));
        big_ts.collected_at_unix = base;
        big_ts.hardware_os.memory_mib = u64::MAX;
        assert!(matches!(
            big_ts.canonical_digest(),
            Err(InventoryError::InvalidField {
                field: "hardware_os.memory_mib",
                ..
            })
        ));
        big_ts.hardware_os.memory_mib = 1024;
        big_ts.tenant_id = TenantId::nil();
        assert!(matches!(big_ts.validate(), Err(InventoryError::NilTenant)));
        big_ts.tenant_id = t.clone();
        big_ts.hardware_os.boot_chain.sbat_level = Some(String::new());
        assert!(matches!(
            big_ts.hardware_os.boot_chain.validate(),
            Err(InventoryError::InvalidField {
                field: "boot_chain.sbat_level",
                ..
            })
        ));
        big_ts.hardware_os.boot_chain.sbat_level = None;
        big_ts.hardware_os.boot_chain.tpm_version = Some("\u{0007}".to_owned());
        assert!(matches!(
            big_ts.hardware_os.boot_chain.validate(),
            Err(InventoryError::InvalidField {
                field: "boot_chain.tpm_version",
                ..
            })
        ));
        big_ts.hardware_os.boot_chain.tpm_version = None;
        big_ts.hardware_os.boot_chain.validate()?;
        big_ts.hardware_os.virtualization.hypervisor = Some(String::new());
        assert!(matches!(
            big_ts.hardware_os.virtualization.validate(),
            Err(InventoryError::InvalidField {
                field: "virtualization.hypervisor",
                ..
            })
        ));
        big_ts.hardware_os.virtualization.hypervisor = None;
        big_ts.hardware_os.virtualization.pool_id = Some("BAD POOL".to_owned());
        assert!(matches!(
            big_ts.hardware_os.virtualization.validate(),
            Err(InventoryError::InvalidField {
                field: "virtualization.pool_id",
                ..
            })
        ));
        big_ts.hardware_os.virtualization.pool_id = None;
        big_ts.hardware_os.virtualization.template_id = Some("BAD TMPL".to_owned());
        assert!(matches!(
            big_ts.hardware_os.virtualization.validate(),
            Err(InventoryError::InvalidField {
                field: "virtualization.template_id",
                ..
            })
        ));
        big_ts.hardware_os.virtualization.template_id = None;
        big_ts.hardware_os.virtualization.validate()?;
        let mut bad_sw = sample_software("openssl");
        bad_sw.catalog_id = Some(String::new());
        assert!(matches!(
            bad_sw.validate(),
            Err(InventoryError::InvalidField {
                field: "software.catalog_id",
                ..
            })
        ));
        bad_sw.catalog_id = None;
        bad_sw.validate()?;

        // Oversized header or software strings exceed MCJ-1 canonical bounds cleanly
        let huge = "a".repeat(1_048_577);
        let mut huge_header = big_ts.clone();
        huge_header.hardware_os.os_name = huge.clone();
        assert!(matches!(
            huge_header.canonical_digest(),
            Err(InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                ..
            })
        ));
        let mut huge_item = big_ts;
        if let Some(first_sw) = huge_item.software.first_mut() {
            first_sw.publisher = huge;
        }
        assert!(matches!(
            huge_item.canonical_digest(),
            Err(InventoryError::InvalidField {
                field: "snapshot.snapshot_digest",
                ..
            })
        ));

        // OCSF projection reflects the snapshot's actual collection_path in observation.method
        let mut ssh_snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-ssh-path",
            "2026-12-12T10:20:00Z",
            1_797_070_800,
            "linux",
            Vec::new(),
        )?;
        ssh_snap.collection_path = ManagementPath::Ssh;
        ssh_snap.snapshot_digest = ssh_snap.canonical_digest()?;
        let auth_ssh = auth_snapshot(ssh_snap)?;
        let asset = store.get_asset_view(&t, &a1)?.ok_or("missing asset")?;
        let sig = test_evidence_signature()?;
        let record =
            build_inventory_evidence_record(&asset, &auth_ssh, AuthoritySource::Server, &sig)?;
        let record_str = record.to_canonical_string()?;
        assert!(record_str.contains(r#""method":"ssh""#));
        assert!(!record_str.contains("authenticated-snapshot"));
        Ok(())
    }

    #[test]
    fn quarantine_three_way_partial_merge_and_inactive_mutation_guards() -> TestResult {
        let t = tenant_a()?;
        let a1 = asset_id(0xC1)?;
        let a2 = asset_id(0xC2)?;
        let a3 = asset_id(0xC3)?;
        let actor = principal("operator@hospital.example")?;
        let now = 1_797_071_000u64;
        let (_clock, mut store) = clocked_store(now + 1_000);

        for (id, cert) in [(&a1, "c-1"), (&a2, "c-2"), (&a3, "c-3")] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: format!("Host {cert}"),
                hostname: None,
                aliases: vec![auth_alias(cert, now - 100, None)?],
                actor: actor.clone(),
                observed_at_unix: now - 100,
            })?;
        }

        // Trigger a 3-way quarantine involving a1, a2, and a3
        let outcome = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xC9)?,
            display_name: "Three-Way Collision".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("c-1", now, None)?,
                auth_alias("c-2", now, None)?,
                auth_alias("c-3", now, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        assert!(matches!(
            outcome,
            CorrelationOutcome::QuarantinedAmbiguous { .. }
        ));

        // Upsert safety profile on quarantined asset fails closed
        assert!(matches!(
            store.upsert_safety_profile(profile_update_request(
                &store,
                sample_profile(
                    t.clone(),
                    a1.clone(),
                    DeviceCriticality::Standard,
                    actor.clone(),
                ),
                actor.clone(),
                now + 5,
                Some(principal("safety-approver@hospital.example")?),
            )?),
            Err(InventoryError::AssetQuarantined(_))
        ));

        // Partial merge retiring ONLY a2 into a1 leaves a3 unresolved -> survivor a1 MUST stay Quarantined
        let partial = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 10,
            reason: "Merge a2 into a1 while a3 still unresolved".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(partial.lifecycle_state, AssetLifecycleState::Quarantined);

        // Merging with a Retired survivor (a2) fails closed
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a2.clone(),
                retired_asset_ids: BTreeSet::from([a1.clone()]),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: now + 14,
                reason: "Retry retired survivor".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Merging a Retired asset (a2) again fails closed
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a1.clone(),
                retired_asset_ids: BTreeSet::from([a2.clone()]),
                carry_aliases: false,
                actor: actor.clone(),
                occurred_at_unix: now + 15,
                reason: "Retry retired asset".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Splitting a Retired asset (a2) fails closed
        assert!(matches!(
            store.adjudicate_split(SplitAdjudicationRequest {
                tenant_id: t.clone(),
                source_asset_id: a2.clone(),
                new_asset_id: asset_id(0xCA)?,
                new_display_name: "From Retired".to_owned(),
                new_hostname: None,
                moved_alias_keys: BTreeSet::from([AliasCollisionKey::TenantWide {
                    namespace: "device-cert".to_owned(),
                    value: "c-2".to_owned(),
                }]),
                actor: actor.clone(),
                occurred_at_unix: now + 16,
                reason: "Invalid split of retired".to_owned(),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Upsert safety profile on Retired asset (a2) fails closed
        assert!(matches!(
            store.upsert_safety_profile(profile_update_request(
                &store,
                sample_profile(
                    t.clone(),
                    a2.clone(),
                    DeviceCriticality::Standard,
                    actor.clone(),
                ),
                actor.clone(),
                now + 17,
                Some(principal("safety-approver@hospital.example")?),
            )?),
            Err(InventoryError::AssetInactive(_))
        ));

        // Reconciling a Retired predecessor (a2) fails closed
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t.clone(),
                predecessor_asset_id: a2,
                successor_asset_id: asset_id(0xCB)?,
                kind: LifecycleReconciliationKind::Reimage,
                successor_display_name: "From Retired".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![auth_alias("c-new", now + 17, None)?],
                actor: actor.clone(),
                occurred_at_unix: now + 17,
                reason: "Invalid reconcile of retired".to_owned(),
            }),
            Err(InventoryError::AssetInactive(_))
        ));

        // Now merge the remaining peer a3 into a1 -> all peers resolved -> a1 returns to Active
        let resolved = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a3]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 20,
            reason: "Merge final peer a3 into a1".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(resolved.lifecycle_state, AssetLifecycleState::Active);

        // 4-way quarantine + external colliding alias / expired-alias merge invariants
        let q1 = asset_id(0xD1)?;
        let q2 = asset_id(0xD2)?;
        let q3 = asset_id(0xD3)?;
        let q4 = asset_id(0xD4)?;
        let q_ext = asset_id(0xD5)?;
        let q_now = now + 500;
        for (id, cert) in [(&q1, "q-c1"), (&q2, "q-c2"), (&q3, "q-c3"), (&q4, "q-c4")] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: format!("Q-{cert}"),
                hostname: None,
                aliases: vec![auth_alias(cert, q_now - 100, None)?],
                actor: actor.clone(),
                observed_at_unix: q_now - 50,
            })?;
        }
        // Quarantine q1, q2, q3, q4 together
        let q_out = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xD9)?,
            display_name: "Q-Four".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("q-c1", q_now, None)?,
                auth_alias("q-c2", q_now, None)?,
                auth_alias("q-c3", q_now, None)?,
                auth_alias("q-c4", q_now, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: q_now,
        })?;
        assert!(matches!(
            q_out,
            CorrelationOutcome::QuarantinedAmbiguous { .. }
        ));
        // Merge q2 into q1 -> q3 and q4 remain -> q1 stays Quarantined AND keeps peers {q3, q4}
        let first_merge = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: q1.clone(),
            retired_asset_ids: BTreeSet::from([q2]),
            carry_aliases: false,
            actor: actor.clone(),
            occurred_at_unix: q_now + 1,
            reason: "Merge first of four".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(
            first_merge.lifecycle_state,
            AssetLifecycleState::Quarantined
        );
        // Merge q3 into q1 -> q4 STILL remains -> q1 MUST still stay Quarantined (proves peers were not cleared!)
        let second_merge = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: q1.clone(),
            retired_asset_ids: BTreeSet::from([q3]),
            carry_aliases: false,
            actor: actor.clone(),
            occurred_at_unix: q_now + 2,
            reason: "Merge second of four".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(
            second_merge.lifecycle_state,
            AssetLifecycleState::Quarantined
        );

        // Add external active asset q_ext carrying a disjoint expired alias AND a weak alias
        let q_ext_weak = weak_alias("tag", "ext-tag")?;
        let q_ext_expired = auth_alias("q-c1", q_now - 200, Some(q_now - 100))?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: q_ext,
            display_name: "External Active".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("q-ext-only", q_now - 100, None)?,
                q_ext_expired,
                q_ext_weak,
            ],
            actor: actor.clone(),
            observed_at_unix: q_now + 3,
        })?;
        // Merging final peer q4 into q1 at q_now + 10: q_ext only shares EXPIRED q-c1 and weak/non-overlapping aliases -> q1 clears to Active!
        let third_merge = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: q1,
            retired_asset_ids: BTreeSet::from([q4]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: q_now + 10,
            reason: "Resolve final peer when external alias is expired".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(third_merge.lifecycle_state, AssetLifecycleState::Active);

        // Non-peer overlapping future authoritative alias window is rejected fail-closed at admission
        let r1 = asset_id(0xE1)?;
        let r2 = asset_id(0xE2)?;
        let r3 = asset_id(0xE3)?;
        let r_now = q_now + 100;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: r1.clone(),
            display_name: "R1".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("r-c1", r_now - 50, None)?,
                auth_alias("r-exp", r_now - 50, Some(r_now))?,
            ],
            actor: actor.clone(),
            observed_at_unix: r_now - 20,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: r2.clone(),
            display_name: "R2".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("r-c2", r_now - 50, None)?,
                auth_alias("r-shared", r_now + 2, Some(r_now + 20))?,
            ],
            actor: actor.clone(),
            observed_at_unix: r_now - 20,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xE9)?,
            display_name: "R-Collide".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("r-c1", r_now, None)?,
                auth_alias("r-c2", r_now, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: r_now,
        })?;
        // Registering r3 with r-shared [r_now-50, None) overlapping r2's [r_now+2, r_now+20) fails closed
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: r3.clone(),
                display_name: "R3-NonPeer".to_owned(),
                hostname: None,
                aliases: vec![
                    auth_alias("r-c3", r_now - 50, None)?,
                    auth_alias("r-exp", r_now, None)?,
                    auth_alias("r-shared", r_now - 50, None)?,
                ],
                actor: actor.clone(),
                observed_at_unix: r_now + 1,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert!(store.get_asset(&t, &r3)?.is_none());

        // Fresh pair s1/s2 where s1 carries a disjoint EXPIRED alias s-exp also active on s3 -> s1 clears to Active
        let s1 = asset_id(0xF1)?;
        let s2 = asset_id(0xF2)?;
        let s3 = asset_id(0xF3)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: s1.clone(),
            display_name: "S1".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("s-c1", r_now - 50, None)?,
                auth_alias("s-exp", r_now - 50, Some(r_now))?,
            ],
            actor: actor.clone(),
            observed_at_unix: r_now + 5,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: s3,
            display_name: "S3-Disjoint".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("s-c3", r_now - 50, None)?,
                auth_alias("s-exp", r_now, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: r_now + 5,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: s2.clone(),
            display_name: "S2".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("s-c2", r_now - 50, None)?],
            actor: actor.clone(),
            observed_at_unix: r_now + 5,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xF9)?,
            display_name: "S-Collide".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("s-c1", r_now + 6, None)?,
                auth_alias("s-c2", r_now + 6, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: r_now + 6,
        })?;
        let s_merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: s1,
            retired_asset_ids: BTreeSet::from([s2]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: r_now + 10,
            reason: "Survivor expired alias does not block unquarantine".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(s_merged.lifecycle_state, AssetLifecycleState::Active);

        // Clearing quarantine emits AssetQuarantineCleared outbox event
        let a4 = asset_id(0xC4)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a4.clone(),
            display_name: "Host 4".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("c-4", now + 25, None)?],
            actor: actor.clone(),
            observed_at_unix: now + 25,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xCC)?,
            display_name: "Clash 1-4".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("c-1", now + 26, None)?,
                auth_alias("c-4", now + 26, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: now + 26,
        })?;
        ensure_quarantine_clearance_board(
            &mut store,
            &t,
            &principal("quarantine-board@hospital.example")?,
            now + 27,
        )?;
        let _ = store.drain_outbox(&t)?;
        clear_quarantine_adjudicated(
            &mut store,
            &t,
            &a4,
            actor,
            now + 30,
            "Verified distinct hardware",
            BTreeSet::from([a1]),
        )?;
        let cleared_events = store.drain_outbox(&t)?;
        assert_eq!(cleared_events.len(), 1);
        assert_eq!(
            cleared_events[0].kind,
            InventoryDomainEventKind::AssetQuarantineCleared
        );
        Ok(())
    }

    #[test]
    fn safety_override_authorization_separation_of_duty_and_ttl_bounds() -> TestResult {
        let t = tenant_a()?;
        let a1 = asset_id(0xD1)?;
        let owner = principal("owner@hospital.example")?;
        let delegate = principal("delegate-approver@hospital.example")?;
        let requester = principal("engineer@hospital.example")?;
        let unauthorized = principal("random@hospital.example")?;
        let monitor = principal("monitor@hospital.example")?;
        let now = 1_797_072_000u64;

        let mut profile = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner.clone(),
        );
        profile
            .authorized_override_approvers
            .insert(delegate.clone());
        profile
            .authorized_service_health_issuers
            .insert(monitor.clone());
        profile
            .authorized_redundancy_issuers
            .insert(monitor.clone());
        profile.validate()?;

        // Too many authorized_override_approvers fails validation
        let mut over_approvers = profile.clone();
        for i in 0..=MAX_AUTHORIZED_OVERRIDE_APPROVERS {
            over_approvers
                .authorized_override_approvers
                .insert(principal(&format!("approver-{i:02}@hospital.example"))?);
        }
        assert!(matches!(
            over_approvers.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.authorized_override_approvers",
                ..
            })
        ));

        let assertions = full_safe_assertions(&t, &a1, &owner, &monitor, now)?;

        // Self-approval (owner == requester) is rejected fail-closed
        let self_approved_raw = SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: owner.clone(),
            approver: owner.clone(),
            issued_at_unix: now - 10,
            expires_at_unix: now + 600,
            reason: "Self-approval attempt".to_owned(),
        };
        let self_approved = verify_test_override(self_approved_raw.clone())?;
        assert_eq!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a1,
                    requester: &owner,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    assertions: &assertions,
                    override_grant: Some(&self_approved),
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
                now,
            )?,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::OverrideScopeMismatch,
            }
        );

        // Unauthorized approver is rejected fail-closed
        let unauth_override = verify_test_override(SafetyOverride {
            requester: requester.clone(),
            approver: unauthorized,
            ..self_approved_raw.clone()
        })?;
        assert!(!unauth_override.is_valid_for(
            &profile,
            &requester,
            "patch.apply",
            ManagementPath::VendorApi,
            &assertions,
            now
        ));

        // Override TTL > MAX_OVERRIDE_TTL_SECS (24h) is rejected; exact 24h is allowed
        let too_long_override = verify_test_override(SafetyOverride {
            requester: requester.clone(),
            approver: delegate.clone(),
            issued_at_unix: now,
            expires_at_unix: now + MAX_OVERRIDE_TTL_SECS + 1,
            ..self_approved_raw.clone()
        })?;
        assert!(!too_long_override.is_valid_for(
            &profile,
            &requester,
            "patch.apply",
            ManagementPath::VendorApi,
            &assertions,
            now
        ));
        let exact_ttl_delegate_override = verify_test_override(SafetyOverride {
            requester: requester.clone(),
            approver: delegate,
            issued_at_unix: now,
            expires_at_unix: now + MAX_OVERRIDE_TTL_SECS,
            ..self_approved_raw
        })?;
        assert_eq!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a1,
                    requester: &requester,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    assertions: &assertions,
                    override_grant: Some(&exact_ttl_delegate_override),
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
                now,
            )?,
            SafetyDecision::Allow
        );
        Ok(())
    }

    #[test]
    fn graph_strict_schema_predicate_nodes_top_k_and_wall_clock_governors() -> TestResult {
        let t = tenant_a()?;
        let t_b = tenant_b()?;
        let actor = principal("operator@hospital.example")?;
        let now = 1_797_073_000u64;

        // 1. OpenGraph rejects dangling edges, unknown keys, and duplicate kinds/evidence_refs
        let dangling_doc = OpenGraphDocument {
            tenant_id: t.clone(),
            nodes: vec![OpenGraphNode {
                id: "service:n-1".to_owned(),
                kinds: BTreeSet::from(["service".to_owned()]),
                properties: BTreeMap::new(),
            }],
            edges: vec![Relationship {
                tenant_id: t.clone(),
                edge_id: "e-dangling".to_owned(),
                kind: RelationshipKind::Runs,
                source: RelationshipEndpoint::Service("n-1".to_owned()),
                target: RelationshipEndpoint::Service("n-missing".to_owned()),
                evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
                observed_at_unix: now,
            }],
        };
        assert!(matches!(
            export_opengraph_json(&dangling_doc),
            Err(InventoryError::GraphFormat(_))
        ));

        let ts = t.as_str();
        for strict_bad_json in [
            // Unknown top-level key
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","extra":1,"graph":{{"nodes":[],"edges":[]}}}}"#
            ),
            // Unknown graph key
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[],"edges":[],"extra":true}}}}"#
            ),
            // Unknown node key
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"service:n1","kinds":["service"],"properties":{{}},"extra":1}}],"edges":[]}}}}"#
            ),
            // Duplicate node kinds
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"service:n1","kinds":["service","service"],"properties":{{}}}}],"edges":[]}}}}"#
            ),
            // Unknown edge key
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"service:n1","kinds":["service"],"properties":{{}}}},{{"id":"service:n2","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:n1","target":"service:n2","evidence_refs":["ev1"],"observed_at_unix":1,"extra":0}}]}}}}"#
            ),
            // Duplicate evidence_refs
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"service:n1","kinds":["service"],"properties":{{}}}},{{"id":"service:n2","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:n1","target":"service:n2","evidence_refs":["ev1","ev1"],"observed_at_unix":1}}]}}}}"#
            ),
            // Dangling edge on import
            format!(
                r#"{{"schema_version":"opengraph/1.0","tenant_id":"{ts}","graph":{{"nodes":[{{"id":"service:n1","kinds":["service"],"properties":{{}}}}],"edges":[{{"id":"e1","kind":"runs","source":"service:n1","target":"service:n2","evidence_refs":["ev1"],"observed_at_unix":1}}]}}}}"#
            ),
        ] {
            assert!(
                import_opengraph_json(&t, &strict_bad_json).is_err(),
                "expected strict schema rejection for {strict_bad_json}"
            );
        }

        // 2. Iterative predicate node budget (width explosion) and deep nesting without stack overflow
        let wide_pred = QueryPredicate::And(vec![
            QueryPredicate::LifecycleEquals(
                AssetLifecycleState::Active
            );
            10
        ]);
        assert_eq!(wide_pred.node_count(), 11);
        assert_eq!(wide_pred.depth(), 2);
        let mut tight_limits = default_limits();
        tight_limits.max_predicate_nodes = 10;
        assert!(matches!(
            wide_pred.validate_bounds(&tight_limits),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "predicate_nodes",
                ..
            })
        ));
        tight_limits.max_predicate_nodes = 11;
        wide_pred.validate_bounds(&tight_limits)?;

        // Zero and over-ceiling max_predicate_nodes fail validation
        let zero_nodes = QueryGovernorLimits {
            max_predicate_nodes: 0,
            ..default_limits()
        };
        assert!(zero_nodes.validate().is_err());
        let over_nodes = QueryGovernorLimits {
            max_predicate_nodes: MAX_QUERY_PREDICATE_NODES_CEILING + 1,
            ..default_limits()
        };
        assert!(over_nodes.validate().is_err());

        // Deeply nested predicate (depth 128) is evaluated iteratively without overflowing stack
        let mut deep_pred = QueryPredicate::LifecycleEquals(AssetLifecycleState::Active);
        for _ in 0..128 {
            deep_pred = QueryPredicate::Not(Box::new(deep_pred));
        }
        assert_eq!(deep_pred.depth(), 129);
        assert_eq!(deep_pred.node_count(), 129);
        assert!(matches!(
            deep_pred.validate_bounds(&default_limits()),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "predicate_depth",
                ..
            })
        ));

        // 3. AssetQueryView::new enforces tenant and asset_id consistency on profile & snapshot
        let (_clock, mut store) = clocked_store(now);
        let a1 = asset_id(0xE1)?;
        let a2 = asset_id(0xE2)?;
        let a3 = asset_id(0xE3)?;
        for (id, name) in [(&a1, "n1"), (&a2, "n2"), (&a3, "n3")] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: name.to_owned(),
                hostname: None,
                aliases: vec![auth_alias(&format!("cert-{name}"), now, None)?],
                actor: actor.clone(),
                observed_at_unix: now,
            })?;
        }
        let rec1 = store.get_asset_view(&t, &a1)?.ok_or("missing a1")?;
        let rec2 = store.get_asset_view(&t, &a2)?.ok_or("missing a2")?;
        let rec3 = store.get_asset_view(&t, &a3)?.ok_or("missing a3")?;
        let prof_wrong_tenant = sample_profile(
            t_b.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let prof_wrong_asset = sample_profile(
            t.clone(),
            a2.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let snap_wrong_tenant = auth_snapshot(sample_snapshot(
            t_b,
            a1.clone(),
            "snap-wt",
            "2026-12-12T10:15:00Z",
            1_797_070_500,
            "linux",
            Vec::new(),
        )?)?;
        let snap_wrong_asset = auth_snapshot(sample_snapshot(
            t.clone(),
            a2.clone(),
            "snap-wa",
            "2026-12-12T10:15:00Z",
            1_797_070_500,
            "linux",
            Vec::new(),
        )?)?;
        let empty_rels = BTreeSet::new();
        assert!(matches!(
            AssetQueryView::new(&rec1, Some(&prof_wrong_tenant), None, &empty_rels),
            Err(InventoryError::TenantMismatch)
        ));
        assert!(matches!(
            AssetQueryView::new(&rec1, Some(&prof_wrong_asset), None, &empty_rels),
            Err(InventoryError::InvalidField {
                field: "query_view.safety_profile",
                ..
            })
        ));
        assert!(matches!(
            AssetQueryView::new(&rec1, None, Some(&snap_wrong_tenant), &empty_rels),
            Err(InventoryError::TenantMismatch)
        ));
        assert!(matches!(
            AssetQueryView::new(&rec1, None, Some(&snap_wrong_asset), &empty_rels),
            Err(InventoryError::InvalidField {
                field: "query_view.latest_snapshot",
                ..
            })
        ));

        // 4. Duplicate AssetId rejection & permutation-invariant top-K across saved query and dynamic group
        let prof1 = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let prof2 = sample_profile(
            t.clone(),
            a2.clone(),
            DeviceCriticality::Standard,
            actor.clone(),
        );
        let prof3 = sample_profile(t.clone(), a3.clone(), DeviceCriticality::Standard, actor);
        // Exercise AssetQueryView accessors, GroupPurpose::as_str, and exact wall-clock budget boundary
        let snap1_valid = auth_snapshot(sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-v1",
            "2026-12-12T10:15:00Z",
            1_797_070_500,
            "linux",
            Vec::new(),
        )?)?;
        let v1_full = AssetQueryView::new(&rec1, Some(&prof1), Some(&snap1_valid), &empty_rels)?;
        assert_eq!(v1_full.asset().asset_id, a1);
        assert!(v1_full.safety_profile().is_some());
        assert!(v1_full.latest_snapshot().is_some());
        assert!(v1_full.relationship_kinds().is_empty());
        assert_eq!(GroupPurpose::Campaign.as_str(), "campaign");
        assert_eq!(
            GroupPurpose::PassiveObservation.as_str(),
            "passive-observation"
        );
        // Exact max_authorized_override_approvers boundary succeeds; +1 fails
        let mut exact_approvers_prof = prof1.clone();
        for idx in 0..crate::MAX_AUTHORIZED_OVERRIDE_APPROVERS {
            exact_approvers_prof
                .authorized_override_approvers
                .insert(principal(&format!("approver{idx}@hospital.example"))?);
        }
        exact_approvers_prof.validate()?;
        exact_approvers_prof
            .authorized_override_approvers
            .insert(principal("approver-over@hospital.example")?);
        assert!(matches!(
            exact_approvers_prof.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.authorized_override_approvers",
                ..
            })
        ));
        // Exact wall-clock boundary (elapsed == max_wall_clock_ms) succeeds
        let exact_clock_query = SavedQuery {
            tenant_id: t.clone(),
            query_id: "q-clock-exact".to_owned(),
            name: "Exact Clock".to_owned(),
            predicate: QueryPredicate::CriticalityEquals(DeviceCriticality::Standard),
            limits: QueryGovernorLimits {
                max_results: 10,
                max_nodes_scanned: 10,
                max_predicate_depth: 2,
                max_predicate_nodes: 4,
                max_wall_clock_ms: 50,
            },
        };
        let exact_clock_res =
            evaluate_saved_query_with_clock(&exact_clock_query, &[v1_full], now, 3_600, || {
                Duration::from_millis(50)
            })?;
        assert_eq!(exact_clock_res.asset_ids, vec![a1.clone()]);

        let v1 = AssetQueryView::new(&rec1, Some(&prof1), None, &empty_rels)?;
        let v2 = AssetQueryView::new(&rec2, Some(&prof2), None, &empty_rels)?;
        let v3 = AssetQueryView::new(&rec3, Some(&prof3), None, &empty_rels)?;

        let q_top2 = SavedQuery {
            tenant_id: t.clone(),
            query_id: "q-top2".to_owned(),
            name: "Top 2".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: QueryGovernorLimits {
                max_results: 2,
                ..default_limits()
            },
        };
        assert!(matches!(
            evaluate_saved_query(&q_top2, &[v1, v1], now, 300),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));
        let res_fwd = evaluate_saved_query(&q_top2, &[v1, v2, v3], now, 300)?;
        let res_rev = evaluate_saved_query(&q_top2, &[v3, v2, v1], now, 300)?;
        assert_eq!(res_fwd.asset_ids, vec![a1.clone(), a2.clone()]);
        assert_eq!(res_fwd.asset_ids, res_rev.asset_ids);
        assert!(res_fwd.truncated && res_rev.truncated);

        // DynamicGroup default purpose is Campaign (safe-by-default) and permutation-invariant top-K
        assert_eq!(GroupPurpose::default(), GroupPurpose::Campaign);
        let grp_top2 = DynamicGroup {
            tenant_id: t,
            group_id: "grp-top2".to_owned(),
            name: "Top 2 Group".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: QueryGovernorLimits {
                max_results: 2,
                ..default_limits()
            },
            purpose: GroupPurpose::default(),
        };
        assert!(matches!(
            evaluate_dynamic_group(&grp_top2, &[v2, v2], &BTreeSet::new(), now, 300),
            Err(InventoryError::DuplicateEntity { kind: "asset", .. })
        ));
        let g_fwd = evaluate_dynamic_group(&grp_top2, &[v1, v2, v3], &BTreeSet::new(), now, 300)?;
        let g_rev = evaluate_dynamic_group(&grp_top2, &[v3, v2, v1], &BTreeSet::new(), now, 300)?;
        assert_eq!(g_fwd.members, BTreeSet::from([a1, a2]));
        assert_eq!(g_fwd.members, g_rev.members);
        assert!(g_fwd.truncated && g_rev.truncated);

        // 5. Deterministic wall-clock governor enforcement via evaluate_*_with_clock
        let expired_elapsed = || Duration::from_millis(q_top2.limits.max_wall_clock_ms + 1);
        assert!(matches!(
            evaluate_saved_query_with_clock(&q_top2, &[v1, v2], now, 300, expired_elapsed),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "wall_clock_ms",
                ..
            })
        ));
        assert!(matches!(
            evaluate_dynamic_group_with_clock(
                &grp_top2,
                &[v1, v2],
                &BTreeSet::new(),
                now,
                300,
                expired_elapsed
            ),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "wall_clock_ms",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn lifecycle_merge_split_and_clear_quarantine_collision_integrity_and_atomicity() -> TestResult
    {
        let t = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let now = 1_797_074_000u64;
        let (_clock, mut store) = clocked_store(now + 100);

        // 1. reconcile_lifecycle_event rejects successor authoritative alias colliding with another
        //    live asset across all 5 lifecycle kinds, leaving predecessor untouched (atomic).
        let live_other = asset_id(0x11)?;
        let pred = asset_id(0x12)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: live_other.clone(),
            display_name: "Other Live".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-live-other", now - 100, None)?],
            actor: actor.clone(),
            observed_at_unix: now - 50,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: pred.clone(),
            display_name: "Predecessor".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-pred", now - 100, None)?],
            actor: actor.clone(),
            observed_at_unix: now - 50,
        })?;

        for (idx, kind) in [
            LifecycleReconciliationKind::Reimage,
            LifecycleReconciliationKind::ReEnrolment,
            LifecycleReconciliationKind::VmClone,
            LifecycleReconciliationKind::VdiPoolMember,
            LifecycleReconciliationKind::HostnameReuse,
        ]
        .into_iter()
        .enumerate()
        {
            let succ_id = asset_id(0x20 + u8::try_from(idx)?)?;
            assert!(matches!(
                store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                    tenant_id: t.clone(),
                    predecessor_asset_id: pred.clone(),
                    successor_asset_id: succ_id.clone(),
                    kind,
                    successor_display_name: "Colliding Successor".to_owned(),
                    successor_hostname: None,
                    successor_aliases: vec![auth_alias("cert-live-other", now - 10, None)?],
                    actor: actor.clone(),
                    occurred_at_unix: now,
                    reason: "Collision probe".to_owned(),
                }),
                Err(InventoryError::AdjudicationConflict(_))
            ));
            // Atomic: predecessor stays Active and successor was not created
            let pred_after = store.get_asset(&t, &pred)?.ok_or("missing pred")?;
            assert_eq!(pred_after.lifecycle_state, AssetLifecycleState::Active);
            assert!(store.get_asset(&t, &succ_id)?.is_none());
        }

        // For VdiPoolMember & HostnameReuse where predecessor stays Active, colliding with
        // predecessor's own active authoritative alias is also rejected fail-closed.
        for kind in [
            LifecycleReconciliationKind::VdiPoolMember,
            LifecycleReconciliationKind::HostnameReuse,
        ] {
            assert!(matches!(
                store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                    tenant_id: t.clone(),
                    predecessor_asset_id: pred.clone(),
                    successor_asset_id: asset_id(0x29)?,
                    kind,
                    successor_display_name: "Pred Alias Clone".to_owned(),
                    successor_hostname: None,
                    successor_aliases: vec![auth_alias("cert-pred", now - 10, None)?],
                    actor: actor.clone(),
                    occurred_at_unix: now,
                    reason: "Self alias reuse on non-retiring kind".to_owned(),
                }),
                Err(InventoryError::AdjudicationConflict(_))
            ));
        }

        // 2. Overlapping future authoritative alias window is rejected fail-closed at admission,
        //    leaving existing live assets untouched.
        let surv_active = asset_id(0x31)?;
        let ret_src = asset_id(0x32)?;
        let third_peer = asset_id(0x33)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: surv_active.clone(),
            display_name: "Active Survivor".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-surv-act", now - 50, None)?,
                auth_alias("cert-surv-split-extra", now - 50, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: now - 20,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: ret_src.clone(),
            display_name: "Retired Carrier".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-ret-src", now - 50, None)?,
                auth_alias("cert-delayed-clash", now + 20, Some(now + 200))?,
            ],
            actor: actor.clone(),
            observed_at_unix: now - 20,
        })?;
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: third_peer.clone(),
                display_name: "Third Active Peer".to_owned(),
                hostname: None,
                aliases: vec![
                    auth_alias("cert-third", now - 50, None)?,
                    auth_alias("cert-delayed-clash", now - 10, None)?,
                ],
                actor: actor.clone(),
                observed_at_unix: now,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert!(store.get_asset(&t, &third_peer)?.is_none());

        // Quarantine surv_active and ret_src via an ambiguous multi-asset correlation
        let q_trigger = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0x35)?,
            display_name: "Ambiguous Correlation".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-surv-act", now + 30, None)?,
                auth_alias("cert-ret-src", now + 30, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: now + 30,
        })?;
        assert!(matches!(
            q_trigger,
            CorrelationOutcome::QuarantinedAmbiguous { .. }
        ));

        // 3. adjudicate_split of a Quarantined source MUST keep the new split asset Quarantined
        //    (preventing quarantine laundering), and clear_quarantine succeeds once investigated.
        let split_child = asset_id(0x34)?;
        let split_new = store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t.clone(),
            source_asset_id: surv_active.clone(),
            new_asset_id: split_child.clone(),
            new_display_name: "Split From Quarantined".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([AliasCollisionKey::TenantWide {
                namespace: "device-cert".to_owned(),
                value: "cert-surv-split-extra".to_owned(),
            }]),
            actor: actor.clone(),
            occurred_at_unix: now + 40,
            reason: "Split off secondary alias from quarantined asset".to_owned(),
        })?;
        let split_src = store.get_asset(&t, &surv_active)?.ok_or("missing surv")?;
        assert_eq!(split_src.lifecycle_state, AssetLifecycleState::Quarantined);
        assert_eq!(split_new.lifecycle_state, AssetLifecycleState::Quarantined);
        ensure_quarantine_clearance_board(
            &mut store,
            &t,
            &principal("quarantine-board@hospital.example")?,
            now + 44,
        )?;
        clear_quarantine_adjudicated(
            &mut store,
            &t,
            &surv_active,
            actor.clone(),
            now + 45,
            "Verified distinct asset after split",
            BTreeSet::from([ret_src.clone()]),
        )?;
        assert_eq!(
            store
                .get_asset(&t, &surv_active)?
                .ok_or("missing surv")?
                .lifecycle_state,
            AssetLifecycleState::Active
        );
        clear_quarantine_adjudicated(
            &mut store,
            &t,
            &split_child,
            actor,
            now + 46,
            "Verified split child hardware",
            BTreeSet::from([ret_src]),
        )?;
        assert_eq!(
            store
                .get_asset(&t, &split_child)?
                .ok_or("missing split child")?
                .lifecycle_state,
            AssetLifecycleState::Active
        );
        Ok(())
    }

    #[test]
    fn safety_issuer_authorization_fail_closed_vetoes_and_additional_source_binding() -> TestResult
    {
        let t = tenant_a()?;
        let a = asset_id(0x51)?;
        let owner = principal("owner@hospital.example")?;
        let requester = principal("engineer@hospital.example")?;
        let monitor = principal("monitor@hospital.example")?;
        let rogue = principal("rogue@hospital.example")?;
        let bms = principal("bms-sensor@hospital.example")?;
        let now = 1_797_075_000u64;

        let override_approver = principal("clinical-director@hospital.example")?;
        let mut profile = sample_profile(
            t.clone(),
            a.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner.clone(),
        );
        profile
            .authorized_override_approvers
            .insert(override_approver.clone());
        profile
            .authorized_service_health_issuers
            .insert(monitor.clone());
        profile
            .authorized_redundancy_issuers
            .insert(monitor.clone());
        profile
            .required_additional_sources
            .insert("bms-interlock".to_owned(), BTreeSet::from([bms.clone()]));
        profile.validate()?;

        // Reject empty authorized issuer set for required_additional_sources
        let mut bad_prof = profile.clone();
        bad_prof
            .required_additional_sources
            .insert("empty-src".to_owned(), BTreeSet::new());
        assert!(matches!(
            bad_prof.validate(),
            Err(InventoryError::InvalidField {
                field: "safety_profile.required_additional_sources",
                ..
            })
        ));
        // Reject exceeding MAX_AUTHORIZED_ASSERTION_ISSUERS
        let mut over_issuers = profile.clone();
        for i in 0..=MAX_AUTHORIZED_ASSERTION_ISSUERS {
            over_issuers
                .authorized_service_health_issuers
                .insert(principal(&format!("health-{i:02}@hospital.example"))?);
        }
        assert!(matches!(
            over_issuers.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.authorized_service_health_issuers",
                ..
            })
        ));

        let ov = verify_test_override(SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a.clone(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: requester.clone(),
            approver: override_approver,
            issued_at_unix: now - 10,
            expires_at_unix: now + 600,
            reason: "Authorized clinical maintenance window".to_owned(),
        })?;

        let mut assertions = full_safe_assertions(&t, &a, &owner, &monitor, now)?;
        assertions.push(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Safe,
            issuer: bms.clone(),
            source_id: "bms-interlock".to_owned(),
            observed_at_unix: now - 5,
            expires_at_unix: now + 300,
        })?);

        let eval =
            |prof: &DeviceSafetyProfile, list: &[VerifiedSafetyAssertion], req: &PrincipalId| {
                evaluate_profile_safety(
                    prof,
                    &SafetyEvaluationRequest {
                        tenant_id: &t,
                        asset_id: &a,
                        requester: req,
                        action_id: "patch.apply",
                        intrusion: ActionIntrusion::Intrusive,
                        target_selection: TargetSelection::NamedAsset,
                        management_path: ManagementPath::VendorApi,
                        assertions: list,
                        override_grant: Some(&ov),
                        redundancy_reservation_leaves_healthy_member: true,
                        execution_gates_satisfied: true,
                    },
                    now,
                )
            };

        // All authorized issuers + clean assertions -> Allow
        assert_eq!(
            eval(&profile, &assertions, &requester)?,
            SafetyDecision::Allow
        );

        // Rogue issuer for ServiceHealth cannot satisfy ServiceHealth
        let mut rogue_health = assertions.clone();
        let mut rh_raw = rogue_health[2].assertion().clone();
        rh_raw.issuer = rogue.clone();
        rogue_health[2] = verify_test_assertion(rh_raw)?;
        assert_eq!(
            eval(&profile, &rogue_health, &requester)?,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::SafetyPropertyUnknown,
            }
        );

        // Rogue issuer for Redundancy cannot satisfy Redundancy
        let mut rogue_redundancy = assertions.clone();
        let mut rr_raw = rogue_redundancy[3].assertion().clone();
        rr_raw.issuer = rogue.clone();
        rogue_redundancy[3] = verify_test_assertion(rr_raw)?;
        assert_eq!(
            eval(&profile, &rogue_redundancy, &requester)?,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::SafetyPropertyUnknown,
            }
        );

        // Rogue issuer for required additional source cannot satisfy bms-interlock
        let mut rogue_bms = assertions.clone();
        let mut rb_raw = rogue_bms[4].assertion().clone();
        rb_raw.issuer = rogue;
        rogue_bms[4] = verify_test_assertion(rb_raw)?;
        assert_eq!(
            eval(&profile, &rogue_bms, &requester)?,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::AdditionalSourceUnverified,
            }
        );

        // Requester self-attesting ServiceHealth is rejected by separation of duty even if listed
        let mut self_prof = profile.clone();
        self_prof
            .authorized_service_health_issuers
            .insert(requester.clone());
        let mut self_attested = assertions.clone();
        let mut sa_raw = self_attested[2].assertion().clone();
        sa_raw.issuer = requester.clone();
        self_attested[2] = verify_test_assertion(sa_raw)?;
        assert_eq!(
            eval(&self_prof, &self_attested, &requester)?,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::SafetyPropertyUnknown,
            }
        );

        // Fail-closed veto: an authorized Unsafe assertion overrides a concurrent Safe assertion
        let mut veto_unsafe = assertions.clone();
        veto_unsafe.push(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a.clone(),
            property: SafetyProperty::ActiveUse,
            value: SafetyValue::Unsafe,
            issuer: owner.clone(),
            source_id: "ehr-veto".to_owned(),
            observed_at_unix: now - 1,
            expires_at_unix: now + 300,
        })?);
        assert_eq!(
            eval(&profile, &veto_unsafe, &requester)?,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::ActiveUseVeto,
            }
        );

        // Fail-closed veto: an authorized Unknown assertion overrides a concurrent Safe assertion
        let mut veto_unknown = assertions;
        veto_unknown.push(verify_test_assertion(SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a.clone(),
            property: SafetyProperty::ServiceHealth,
            value: SafetyValue::Unknown,
            issuer: bms,
            source_id: "bms-interlock".to_owned(),
            observed_at_unix: now - 1,
            expires_at_unix: now + 300,
        })?);
        assert_eq!(
            eval(&profile, &veto_unknown, &requester)?,
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::SafetyPropertyUnknown,
            }
        );
        Ok(())
    }

    #[test]
    fn paginated_opengraph_software_set_invariance_and_store_hardening() -> TestResult {
        let t = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let now = 1_797_076_000u64;
        let (_clock, mut store) = clocked_store(now);

        // 1. Snapshot software set uniqueness and permutation-invariant canonical digest
        let a_sw = asset_id(0x61)?;
        let dup_sw_err = sample_snapshot(
            t.clone(),
            a_sw.clone(),
            "snap-dup-sw",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            vec![sample_software("openssl"), sample_software("openssl")],
        )
        .err()
        .and_then(|err| err.downcast::<InventoryError>().ok());
        assert!(matches!(
            dup_sw_err.as_deref(),
            Some(InventoryError::DuplicateEntity {
                kind: "software",
                ..
            })
        ));
        let sw_ab = sample_snapshot(
            t.clone(),
            a_sw.clone(),
            "snap-perm",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            vec![sample_software("alpha"), sample_software("zeta")],
        )?;
        let sw_ba = sample_snapshot(
            t.clone(),
            a_sw.clone(),
            "snap-perm",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            vec![sample_software("zeta"), sample_software("alpha")],
        )?;
        assert_eq!(sw_ab.snapshot_digest, sw_ba.snapshot_digest);

        // 2. SnapshotAuthenticator rejection prevents forging AuthenticatedSnapshot
        assert_eq!(
            AuthenticatedSnapshot::authenticate_at(
                sw_ab,
                SnapshotAuthStatus::Verified {
                    auth_evidence_ref: "forged-ref".to_owned(),
                },
                &RejectingSnapshotAuthenticator,
                1_797_069_600,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );

        // 3. RelationshipEndpoint::Asset requires provisioned tenant and existing asset;
        //    non-asset edges also fail closed on unprovisioned tenant with TenantNotFound
        let missing_asset = asset_id(0x62)?;
        assert!(matches!(
            store.add_relationship(Relationship {
                tenant_id: t.clone(),
                edge_id: "edge-unprovisioned".to_owned(),
                kind: RelationshipKind::Runs,
                source: RelationshipEndpoint::Asset(missing_asset.clone()),
                target: RelationshipEndpoint::Service("svc-a".to_owned()),
                evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
                observed_at_unix: now,
            }),
            Err(InventoryError::AssetNotFound(_))
        ));
        assert!(matches!(
            store.add_relationship(Relationship {
                tenant_id: t.clone(),
                edge_id: "edge-unprovisioned-non-asset".to_owned(),
                kind: RelationshipKind::Owns,
                source: RelationshipEndpoint::Principal(principal("ops-rel@hospital.example")?),
                target: RelationshipEndpoint::Service("svc-a".to_owned()),
                evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
                observed_at_unix: now,
            }),
            Err(InventoryError::TenantNotFound(_))
        ));
        store.provision_tenant(&t)?;
        assert!(matches!(
            store.add_relationship(Relationship {
                tenant_id: t.clone(),
                edge_id: "edge-unresolved".to_owned(),
                kind: RelationshipKind::Runs,
                source: RelationshipEndpoint::Asset(missing_asset),
                target: RelationshipEndpoint::Service("svc-a".to_owned()),
                evidence_refs: BTreeSet::from(["ev-1".to_owned()]),
                observed_at_unix: now,
            }),
            Err(InventoryError::AssetNotFound(_))
        ));

        // 4. Paginated OpenGraph export scales past MAX_GRAPH_NODES (2,050 assets + edges)
        //    while single-shot export fails closed with LimitExceeded.
        let total_assets = MAX_GRAPH_NODES + 2;
        let mut first_id: Option<AssetId> = None;
        let mut second_id: Option<AssetId> = None;
        for idx in 0..total_assets {
            let id = AssetId::parse(&format!("00000000-0000-4000-8000-{idx:012x}"))?;
            if idx == 0 {
                first_id = Some(id.clone());
            } else if idx == 1 {
                second_id = Some(id.clone());
            }
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id,
                display_name: format!("Host-{idx:04}"),
                hostname: None,
                aliases: vec![auth_alias(&format!("cert-scale-{idx:04}"), now - 10, None)?],
                actor: actor.clone(),
                observed_at_unix: now,
            })?;
        }
        let Some(first_id) = first_id else {
            return Err("missing first_id".into());
        };
        let Some(second_id) = second_id else {
            return Err("missing second_id".into());
        };
        store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-scale-1".to_owned(),
            kind: RelationshipKind::DependsOn,
            source: RelationshipEndpoint::Asset(first_id),
            target: RelationshipEndpoint::Asset(second_id),
            evidence_refs: BTreeSet::from(["ev-scale".to_owned()]),
            observed_at_unix: now,
        })?;
        store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-scale-2".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Service("web".to_owned()),
            target: RelationshipEndpoint::Group("clinical".to_owned()),
            evidence_refs: BTreeSet::from(["ev-scale-2".to_owned()]),
            observed_at_unix: now,
        })?;

        // Single-shot export fails closed above MAX_GRAPH_NODES
        assert!(matches!(
            store.export_tenant_opengraph(&t),
            Err(InventoryError::LimitExceeded {
                limit: "opengraph.nodes",
                ..
            })
        ));

        // Paginated export covers all nodes and edges in valid self-contained OpenGraph pages
        let mut node_cursor = OpenGraphPageCursor::Start;
        let mut edge_cursor = OpenGraphPageCursor::Start;
        let mut seen_nodes = BTreeSet::new();
        let mut seen_edges = BTreeSet::new();
        let mut page_count = 0usize;
        loop {
            let page = store.export_tenant_opengraph_page(
                &t,
                &OpenGraphPageRequest {
                    node_cursor: node_cursor.clone(),
                    edge_cursor: edge_cursor.clone(),
                    max_nodes: 1_000,
                    max_edges: 1,
                },
            )?;
            page_count += 1;
            let parsed = import_opengraph_json(&t, &page.json)?;
            assert_eq!(parsed.nodes.len(), page.node_count);
            assert_eq!(parsed.edges.len(), page.edge_count);
            for n in parsed.nodes {
                seen_nodes.insert(n.id);
            }
            for e in parsed.edges {
                seen_edges.insert(e.edge_id);
            }
            node_cursor = page.next_node_cursor;
            edge_cursor = page.next_edge_cursor;
            if !page.has_more {
                break;
            }
        }
        assert!(page_count >= 4);
        assert_eq!(seen_nodes.len(), total_assets + 2);
        assert_eq!(seen_edges.len(), 2);

        // 5. run_saved_query on an unknown tenant does NOT allocate a tenant entry and sets outbox_event_emitted = false
        let unknown_t = TenantId::parse("99999999-9999-4999-8999-999999999999")?;
        let empty_q = SavedQuery {
            tenant_id: unknown_t.clone(),
            query_id: "q-no-alloc".to_owned(),
            name: "No Alloc".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: default_limits(),
        };
        let empty_res = store.run_saved_query(&empty_q, 300)?;
        assert!(!empty_res.outbox_event_emitted);
        assert!(store.drain_outbox(&unknown_t)?.is_empty());

        // 6. MAX_TENANTS enforcement prevents unbounded tenant map allocation
        let (_multi_clock, mut multi_store) = clocked_store(now);
        for idx in 0..MAX_TENANTS {
            let tid = TenantId::parse(&format!("10000000-0000-4000-8000-{idx:012x}"))?;
            let aid = AssetId::parse(&format!("20000000-0000-4000-8000-{idx:012x}"))?;
            let alias = auth_alias_for(&tid, "c", now, None)?;
            multi_store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: tid,
                proposed_asset_id: aid,
                display_name: "T".to_owned(),
                hostname: None,
                aliases: vec![alias],
                actor: actor.clone(),
                observed_at_unix: now,
            })?;
        }
        let over_tid = TenantId::parse("10000000-0000-4000-8000-ffffffffffff")?;
        let over_aid = AssetId::parse("20000000-0000-4000-8000-ffffffffffff")?;
        let over_alias = auth_alias_for(&over_tid, "c", now, None)?;
        assert!(matches!(
            multi_store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: over_tid,
                proposed_asset_id: over_aid,
                display_name: "Over".to_owned(),
                hostname: None,
                aliases: vec![over_alias],
                actor,
                observed_at_unix: now,
            }),
            Err(InventoryError::LimitExceeded {
                limit: "store.tenants",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn opengraph_page_edge_cases_split_live_peer_quarantine_and_source_rel_queries() -> TestResult {
        let t = tenant_a()?;
        let unknown_t = tenant_b()?;
        let actor = principal("admin-cov@hospital.example")?;
        let now = 1_797_070_000_u64;
        let (_clock, mut store) = clocked_store(now + 2_000);

        // 1. Unknown tenant paginated export returns empty exhausted page.
        let unknown_page = store.export_tenant_opengraph_page(
            &unknown_t,
            &OpenGraphPageRequest {
                node_cursor: OpenGraphPageCursor::Start,
                edge_cursor: OpenGraphPageCursor::Start,
                max_nodes: 10,
                max_edges: 10,
            },
        )?;
        assert_eq!(unknown_page.node_count, 0);
        assert_eq!(unknown_page.edge_count, 0);
        assert_eq!(
            unknown_page.next_node_cursor,
            OpenGraphPageCursor::Exhausted
        );
        assert_eq!(
            unknown_page.next_edge_cursor,
            OpenGraphPageCursor::Exhausted
        );
        assert!(!unknown_page.has_more);

        // 2. Asset-only tenant (no relationships) transitions directly to exhausted edge cursor,
        //    and calling again with both cursors exhausted returns an empty page.
        let a_src = asset_id(0x73)?;
        let a_peer = asset_id(0x74)?;
        let a_split = asset_id(0x75)?;
        let delayed_shared = auth_alias("cert-split-overlap", now + 1_000, Some(now + 5_000))?;
        let keep_alias = auth_alias("cert-src-keep", now - 10, None)?;
        let peer_shared = auth_alias("cert-split-overlap", now - 10, Some(now + 5_000))?;

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_src.clone(),
            display_name: "Source-Asset".to_owned(),
            hostname: Some("src.example".to_owned()),
            aliases: vec![keep_alias, delayed_shared.clone()],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let no_rel_page = store.export_tenant_opengraph_page(
            &t,
            &OpenGraphPageRequest {
                node_cursor: OpenGraphPageCursor::Start,
                edge_cursor: OpenGraphPageCursor::Start,
                max_nodes: 10,
                max_edges: 10,
            },
        )?;
        assert_eq!(no_rel_page.node_count, 1);
        assert_eq!(no_rel_page.edge_count, 0);
        assert_eq!(no_rel_page.next_node_cursor, OpenGraphPageCursor::Exhausted);
        assert_eq!(no_rel_page.next_edge_cursor, OpenGraphPageCursor::Exhausted);
        assert!(!no_rel_page.has_more);

        let exhausted_page = store.export_tenant_opengraph_page(
            &t,
            &OpenGraphPageRequest {
                node_cursor: OpenGraphPageCursor::Exhausted,
                edge_cursor: OpenGraphPageCursor::Exhausted,
                max_nodes: 10,
                max_edges: 10,
            },
        )?;
        assert_eq!(exhausted_page.node_count, 0);
        assert_eq!(exhausted_page.edge_count, 0);
        assert!(!exhausted_page.has_more);

        // 3. Registering a live peer with an overlapping authoritative alias window fails closed
        //    at admission, and splitting an Active asset with a non-overlapping alias keeps both Active.
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: a_peer.clone(),
                display_name: "Peer-Asset".to_owned(),
                hostname: None,
                aliases: vec![peer_shared],
                actor: actor.clone(),
                observed_at_unix: now,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert!(store.get_asset(&t, &a_peer)?.is_none());
        let split_asset = store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t.clone(),
            source_asset_id: a_src.clone(),
            new_asset_id: a_split,
            new_display_name: "Split-Child".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([delayed_shared.collision_key()]),
            actor,
            occurred_at_unix: now + 2_000,
            reason: "split clean alias".to_owned(),
        })?;
        assert_eq!(split_asset.lifecycle_state, AssetLifecycleState::Active);

        // 4. Add two edges spanning 3 distinct nodes; edge-page export with max_nodes=2 stops on
        //    the second edge due to the node budget and resumes cleanly on the next page.
        store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-cov-1".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Asset(a_src.clone()),
            target: RelationshipEndpoint::Service("svc-one".to_owned()),
            evidence_refs: BTreeSet::from(["ev-cov-1".to_owned()]),
            observed_at_unix: now + 2_000,
        })?;
        store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-cov-2".to_owned(),
            kind: RelationshipKind::DependsOn,
            source: RelationshipEndpoint::Asset(a_src.clone()),
            target: RelationshipEndpoint::Service("svc-two".to_owned()),
            evidence_refs: BTreeSet::from(["ev-cov-2".to_owned()]),
            observed_at_unix: now + 2_000,
        })?;
        let edge_page_1 = store.export_tenant_opengraph_page(
            &t,
            &OpenGraphPageRequest {
                node_cursor: OpenGraphPageCursor::Exhausted,
                edge_cursor: OpenGraphPageCursor::Start,
                max_nodes: 2,
                max_edges: 10,
            },
        )?;
        assert_eq!(edge_page_1.edge_count, 1);
        assert_eq!(edge_page_1.node_count, 2);
        assert!(edge_page_1.has_more);
        let edge_page_2 = store.export_tenant_opengraph_page(
            &t,
            &OpenGraphPageRequest {
                node_cursor: OpenGraphPageCursor::Exhausted,
                edge_cursor: edge_page_1.next_edge_cursor,
                max_nodes: 2,
                max_edges: 10,
            },
        )?;
        assert_eq!(edge_page_2.edge_count, 1);
        assert!(!edge_page_2.has_more);

        // 5. Saved query & dynamic group matching incident relationship kind where asset is source.
        let rel_query = SavedQuery {
            tenant_id: t.clone(),
            query_id: "q-src-rel".to_owned(),
            name: "Source Runs".to_owned(),
            predicate: QueryPredicate::HasRelationshipKind(RelationshipKind::Runs),
            limits: default_limits(),
        };
        let q_res = store.run_saved_query(&rel_query, 300)?;
        assert_eq!(q_res.asset_ids, vec![a_src.clone()]);

        let rel_group = DynamicGroup {
            tenant_id: t,
            group_id: "g-src-rel".to_owned(),
            name: "Source Runs Group".to_owned(),
            predicate: QueryPredicate::HasRelationshipKind(RelationshipKind::Runs),
            limits: default_limits(),
            purpose: GroupPurpose::PassiveObservation,
        };
        let g_diff = store.evaluate_group(&rel_group, &BTreeSet::new(), 300)?;
        assert_eq!(g_diff.members, BTreeSet::from([a_src]));
        Ok(())
    }

    #[test]
    fn mutation_boundary_and_quarantine_edge_invariants() -> TestResult {
        let t = tenant_a()?;
        let actor = principal("auditor@hospital.example")?;
        let now = 1_797_080_000_u64;

        // 1. RelationshipEndpoint::node_kind and exact 256/257-byte wire id boundaries.
        let a_ep = asset_id(0x80)?;
        assert_eq!(RelationshipEndpoint::Asset(a_ep).node_kind(), "asset");
        assert_eq!(
            RelationshipEndpoint::Principal(actor.clone()).node_kind(),
            "principal"
        );
        assert_eq!(
            RelationshipEndpoint::Service("svc-a".to_owned()).node_kind(),
            "service"
        );
        assert_eq!(
            RelationshipEndpoint::Group("grp-a".to_owned()).node_kind(),
            "group"
        );
        let svc_256 = RelationshipEndpoint::Service("a".repeat(256 - "service:".len()));
        assert_eq!(svc_256.to_wire_id().len(), 256);
        assert_eq!(svc_256.validate("ep"), Ok(()));
        let svc_257 = RelationshipEndpoint::Service("a".repeat(257 - "service:".len()));
        assert_eq!(svc_257.to_wire_id().len(), 257);
        assert!(matches!(
            svc_257.validate("ep"),
            Err(InventoryError::InvalidField { field: "ep", .. })
        ));

        // 2. OpenGraphPageRequest::validate exact min/max bounds.
        let base_req = OpenGraphPageRequest {
            node_cursor: OpenGraphPageCursor::Start,
            edge_cursor: OpenGraphPageCursor::Start,
            max_nodes: 2,
            max_edges: 1,
        };
        assert_eq!(base_req.validate(), Ok(()));
        assert_eq!(
            OpenGraphPageRequest {
                max_nodes: MAX_GRAPH_NODES,
                max_edges: MAX_GRAPH_EDGES,
                ..base_req.clone()
            }
            .validate(),
            Ok(())
        );
        assert!(matches!(
            OpenGraphPageRequest {
                max_nodes: 1,
                ..base_req.clone()
            }
            .validate(),
            Err(InventoryError::InvalidField {
                field: "opengraph_page.max_nodes",
                ..
            })
        ));
        assert!(matches!(
            OpenGraphPageRequest {
                max_nodes: MAX_GRAPH_NODES + 1,
                ..base_req.clone()
            }
            .validate(),
            Err(InventoryError::InvalidField {
                field: "opengraph_page.max_nodes",
                ..
            })
        ));
        assert!(matches!(
            OpenGraphPageRequest {
                max_edges: 0,
                ..base_req.clone()
            }
            .validate(),
            Err(InventoryError::InvalidField {
                field: "opengraph_page.max_edges",
                ..
            })
        ));
        assert!(matches!(
            OpenGraphPageRequest {
                max_edges: MAX_GRAPH_EDGES + 1,
                ..base_req
            }
            .validate(),
            Err(InventoryError::InvalidField {
                field: "opengraph_page.max_edges",
                ..
            })
        ));

        // 3. DeviceSafetyProfile::validate exact issuer cap boundaries (== max ok, max + 1 err).
        let base_profile = sample_profile(
            t.clone(),
            asset_id(0x81)?,
            DeviceCriticality::ClinicalLifeCritical,
            actor.clone(),
        );
        let mut issuers_at_cap = BTreeSet::new();
        for idx in 0..MAX_AUTHORIZED_ASSERTION_ISSUERS {
            issuers_at_cap.insert(principal(&format!("issuer-{idx}@hospital.example"))?);
        }
        let mut issuers_over_cap = issuers_at_cap.clone();
        issuers_over_cap.insert(principal("issuer-overflow@hospital.example")?);

        let mut p_ok = base_profile.clone();
        p_ok.authorized_service_health_issuers = issuers_at_cap.clone();
        p_ok.authorized_redundancy_issuers = issuers_at_cap.clone();
        p_ok.required_additional_sources
            .insert("biomed-cap".to_owned(), issuers_at_cap);
        assert_eq!(p_ok.validate(), Ok(()));

        let mut p_bad_health = base_profile.clone();
        p_bad_health.authorized_service_health_issuers = issuers_over_cap.clone();
        assert!(matches!(
            p_bad_health.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.authorized_service_health_issuers",
                ..
            })
        ));

        let mut p_bad_red = base_profile.clone();
        p_bad_red.authorized_redundancy_issuers = issuers_over_cap.clone();
        assert!(matches!(
            p_bad_red.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.authorized_redundancy_issuers",
                ..
            })
        ));

        let mut p_bad_add = base_profile;
        p_bad_add
            .required_additional_sources
            .insert("biomed-over".to_owned(), issuers_over_cap);
        assert!(matches!(
            p_bad_add.validate(),
            Err(InventoryError::LimitExceeded {
                limit: "safety_profile.required_additional_sources.issuers",
                ..
            })
        ));

        // 4. InventoryEvidenceSignature::validate rejects valid Base64 exceeding 8192 bytes.
        let over_b64 = "AAAA".repeat((crate::MAX_EVIDENCE_SIGNATURE_B64_BYTES / 4) + 1);
        let over_decoded = decode_standard(&over_b64)?;
        let over_sig = InventoryEvidenceSignature {
            signer: "signer@hospital.example".to_owned(),
            algorithm: "ml-dsa-65".to_owned(),
            digest: sha256(&over_decoded),
            value_b64: over_b64,
        };
        assert!(matches!(
            over_sig.validate(),
            Err(InventoryError::InvalidField {
                field: "evidence_signature.value_b64",
                ..
            })
        ));

        // 5. Merge of already-quarantined survivor preserves original quarantine_reason without
        //    emitting duplicate AssetQuarantined events when no new collision occurs.
        let (_clock, mut store) = clocked_store(now + 200);
        let a_surv = asset_id(0x82)?;
        let a_peer1 = asset_id(0x83)?;
        let a_peer2 = asset_id(0x84)?;
        let a_ret1 = asset_id(0x85)?;
        let a_ret2 = asset_id(0x86)?;
        let a_other_live = asset_id(0x87)?;

        // Seed collision between a_surv and both a_peer1 & a_peer2 via a 3-way correlation.
        let shared_orig = auth_alias("cert-orig-collision", now - 50, None)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_surv.clone(),
            display_name: "Surv".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-surv-only", now - 50, None)?,
                shared_orig.clone(),
            ],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        // Register a_peer1 with an alias that activates at now+100 so initial registration succeeds,
        // then trigger collision at now+200 via a_peer2 sharing both a_surv and a_peer1 aliases.
        let p1_alias = auth_alias("cert-p1-only", now - 50, None)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_peer1.clone(),
            display_name: "Peer1".to_owned(),
            hostname: None,
            aliases: vec![p1_alias.clone()],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let p2_alias = auth_alias("cert-p2-only", now - 50, None)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_peer2.clone(),
            display_name: "Peer2".to_owned(),
            hostname: None,
            aliases: vec![p2_alias.clone()],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let q_out = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0x88)?,
            display_name: "Trigger".to_owned(),
            hostname: None,
            aliases: vec![shared_orig, p1_alias, p2_alias],
            actor: actor.clone(),
            observed_at_unix: now + 10,
        })?;
        assert!(matches!(
            q_out,
            CorrelationOutcome::QuarantinedAmbiguous { .. }
        ));

        let orig_reason = store
            .get_asset(&t, &a_surv)?
            .ok_or("missing surv")?
            .quarantine_reason
            .ok_or("expected initial quarantine reason")?;

        // Retire a_peer2 (by merging into a_ret1? No, register a_ret1 and merge a_peer2 into a_surv
        // won't remove a_peer1!). First register a_ret1 (clean active asset) and merge a_ret1 into
        // already-quarantined a_surv while a_peer1 & a_peer2 are still live.
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_ret1.clone(),
            display_name: "Ret1".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-ret1", now - 50, None)?],
            actor: actor.clone(),
            observed_at_unix: now + 20,
        })?;
        let _ = store.drain_outbox(&t)?;
        let merged_same = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_surv.clone(),
            retired_asset_ids: BTreeSet::from([a_ret1]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 30,
            reason: "merge clean retired into quarantined survivor".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(
            merged_same.lifecycle_state,
            AssetLifecycleState::Quarantined
        );
        assert_eq!(
            merged_same.quarantine_reason.as_deref(),
            Some(orig_reason.as_str())
        );
        let outbox_after_same = store.drain_outbox(&t)?;
        assert!(
            !outbox_after_same
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetQuarantined),
            "already-quarantined survivor with no new peers must not emit AssetQuarantined"
        );

        // Now retire a_peer2 via merge into a_surv while leaving a_peer1 live, then split a_surv:
        // live_quarantine_peers must include ONLY live a_peer1 and exclude retired a_peer2!
        let _ = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_surv.clone(),
            retired_asset_ids: BTreeSet::from([a_peer2.clone()]),
            carry_aliases: false,
            actor: actor.clone(),
            occurred_at_unix: now + 35,
            reason: "retire peer2 leaving peer1 live".to_owned(),
            safety_reconciliation: None,
        })?;
        let a_split_q = asset_id(0x89)?;
        let split_q = store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t.clone(),
            source_asset_id: a_surv.clone(),
            new_asset_id: a_split_q.clone(),
            new_display_name: "SplitFromQuarantined".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([
                auth_alias("cert-ret1", now - 50, None)?.collision_key()
            ]),
            actor: actor.clone(),
            occurred_at_unix: now + 40,
            reason: "split quarantined source without collision".to_owned(),
        })?;
        assert_eq!(split_q.lifecycle_state, AssetLifecycleState::Quarantined);
        assert_eq!(
            split_q.quarantine_reason.as_deref(),
            Some(orig_reason.as_str())
        );
        let split_q_hist = store.identity_history(&t, &a_split_q)?;
        let q_entry = split_q_hist
            .iter()
            .find(|h| h.action == IdentityHistoryAction::Quarantined)
            .ok_or("expected quarantine history entry on split child")?;
        assert_eq!(q_entry.related_assets, BTreeSet::from([a_peer1]));

        // Registering another live asset with an overlapping authoritative alias window fails closed
        // at admission before any delayed collision can enter the store.
        let delayed_collision = auth_alias("cert-delayed-merge-hit", now + 100, None)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_ret2,
            display_name: "Ret2".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-ret2-active", now, None)?,
                delayed_collision,
            ],
            actor: actor.clone(),
            observed_at_unix: now + 45,
        })?;
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: a_other_live.clone(),
                display_name: "OtherLive".to_owned(),
                hostname: None,
                aliases: vec![auth_alias("cert-delayed-merge-hit", now + 40, None)?],
                actor: actor.clone(),
                observed_at_unix: now + 45,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert!(store.get_asset(&t, &a_other_live)?.is_none());

        // 6. Split moving an EXPIRED authoritative alias colliding with another live asset stays
        //    Active, AND clear_quarantine succeeds when only an EXPIRED authoritative alias collides.
        let a_exp_src = asset_id(0x8a)?;
        let a_exp_live = asset_id(0x8b)?;
        let a_exp_child = asset_id(0x8c)?;
        let exp_alias = auth_alias("cert-expired-overlap", now - 100, Some(now - 10))?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_exp_src.clone(),
            display_name: "ExpSrc".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-exp-keep", now - 100, None)?,
                exp_alias.clone(),
            ],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_exp_live.clone(),
            display_name: "ExpLive".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-expired-overlap", now - 5, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let exp_child = store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: t.clone(),
            source_asset_id: a_exp_src.clone(),
            new_asset_id: a_exp_child.clone(),
            new_display_name: "ExpChild".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([exp_alias.collision_key()]),
            actor: actor.clone(),
            occurred_at_unix: now + 200,
            reason: "split expired alias".to_owned(),
        })?;
        assert_eq!(exp_child.lifecycle_state, AssetLifecycleState::Active);
        assert_eq!(exp_child.quarantine_reason, None);

        // Split a_split_q's own clean state? Better: clear_quarantine on a quarantined asset that
        // holds an expired alias overlapping a_exp_live succeeds at now + 250.
        let a_clr_q = asset_id(0x8d)?;
        let a_clr_peer = asset_id(0x8e)?;
        let clr_shared = auth_alias("cert-clr-exp", now, Some(now + 10))?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_clr_q.clone(),
            display_name: "ClrQ".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-clr-a", now, None)?, clr_shared.clone()],
            actor: actor.clone(),
            observed_at_unix: now + 1,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_clr_peer.clone(),
            display_name: "ClrPeer".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-clr-b", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now + 1,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0x8f)?,
            display_name: "ClrTrig".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias("cert-clr-a", now, None)?,
                auth_alias("cert-clr-b", now, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: now + 2,
        })?;
        // Register live asset holding active cert-clr-exp after clr_shared expires at now+10.
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0x90)?,
            display_name: "ClrActiveHolder".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-clr-exp", now + 20, None)?],
            actor: actor.clone(),
            observed_at_unix: now + 25,
        })?;
        ensure_quarantine_clearance_board(
            &mut store,
            &t,
            &principal("quarantine-board@hospital.example")?,
            now + 29,
        )?;
        let cleared = clear_quarantine_adjudicated(
            &mut store,
            &t,
            &a_clr_q,
            actor.clone(),
            now + 30,
            "expired alias no longer collides",
            BTreeSet::from([a_clr_peer]),
        )?;
        assert_eq!(cleared.lifecycle_state, AssetLifecycleState::Active);

        // 7. Edge pagination deduplicates shared source node in page_nodes budget:
        //    2 edges sharing the same source span 3 nodes and MUST fit in max_nodes=3, max_edges=2.
        let (_og_clock, mut og_store) = clocked_store(now);
        og_store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_exp_src.clone(),
            display_name: "Hub".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-hub", now, None)?],
            actor,
            observed_at_unix: now,
        })?;
        og_store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-shared-src-1".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Asset(a_exp_src.clone()),
            target: RelationshipEndpoint::Service("svc-alpha".to_owned()),
            evidence_refs: BTreeSet::from(["ev-s1".to_owned()]),
            observed_at_unix: now,
        })?;
        og_store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-shared-src-2".to_owned(),
            kind: RelationshipKind::DependsOn,
            source: RelationshipEndpoint::Asset(a_exp_src),
            target: RelationshipEndpoint::Service("svc-beta".to_owned()),
            evidence_refs: BTreeSet::from(["ev-s2".to_owned()]),
            observed_at_unix: now,
        })?;
        let fit_page = og_store.export_tenant_opengraph_page(
            &t,
            &OpenGraphPageRequest {
                node_cursor: OpenGraphPageCursor::Exhausted,
                edge_cursor: OpenGraphPageCursor::Start,
                max_nodes: 3,
                max_edges: 2,
            },
        )?;
        assert_eq!(fit_page.edge_count, 2);
        assert_eq!(fit_page.node_count, 3);
        assert!(!fit_page.has_more);

        Ok(())
    }

    #[test]
    fn lifecycle_evidence_guard_out_of_order_identity_and_verified_safety_separation() -> TestResult
    {
        let t = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let owner = principal("owner@hospital.example")?;
        let approver = principal("director@hospital.example")?;
        let requester = principal("engineer@hospital.example")?;
        let monitor = principal("monitor@hospital.example")?;
        let sig = test_evidence_signature()?;
        let ev_verifier = accepting_evidence_verifier();
        let snap_auth = AcceptingSnapshotAuthenticator {
            expected_ref: "mtls-session-01",
        };

        // 1. Evidence attribution & OCSF projection reject Quarantined and Inactive lifecycle states
        let a_ev = asset_id(0x91)?;
        let (clock, mut store) = clocked_store(1_797_000_100);
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_ev.clone(),
            display_name: "ward-ev-01".to_owned(),
            hostname: Some("ward-ev-01.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-ev-01", 1_797_000_000, None)?],
            actor: actor.clone(),
            observed_at_unix: 1_797_000_100,
        })?;
        let active_asset = store
            .get_asset_view(&t, &a_ev)?
            .ok_or("expected active asset for evidence guard test")?;
        let raw_snap = sample_snapshot(
            t.clone(),
            a_ev.clone(),
            "snap-lifecycle-guard",
            "2026-12-12T10:00:00Z",
            1_797_069_600,
            "linux",
            vec![sample_software("openssl")],
        )?;
        let auth_snap = AuthenticatedSnapshot::authenticate_at(
            raw_snap,
            SnapshotAuthStatus::Verified {
                auth_evidence_ref: "mtls-session-01".to_owned(),
            },
            &snap_auth,
            1_797_069_600,
        )?;

        // Active asset succeeds for both public entry points
        let _ = build_inventory_evidence_record(
            &active_asset,
            &auth_snap,
            AuthoritySource::Server,
            &sig,
        )?;
        let _ = project_snapshot_to_ocsf(
            &active_asset,
            &auth_snap,
            AuthoritySource::Server,
            &sig,
            &ev_verifier,
        )?;

        // Quarantined asset fails closed with AssetQuarantined on both public entry points
        let mut quarantined_raw = active_asset.asset().clone();
        quarantined_raw.lifecycle_state = AssetLifecycleState::Quarantined;
        let quarantined_asset = StoredAssetView::from_stored(quarantined_raw);
        assert_eq!(
            build_inventory_evidence_record(
                &quarantined_asset,
                &auth_snap,
                AuthoritySource::Server,
                &sig,
            ),
            Err(InventoryError::AssetQuarantined(a_ev.to_string()))
        );
        assert_eq!(
            project_snapshot_to_ocsf(
                &quarantined_asset,
                &auth_snap,
                AuthoritySource::Server,
                &sig,
                &ev_verifier,
            ),
            Err(InventoryError::AssetQuarantined(a_ev.to_string()))
        );

        // Retired, Cloned, and Reimaged assets fail closed with AssetInactive on both entry points
        for inactive_state in [
            AssetLifecycleState::Retired,
            AssetLifecycleState::Cloned,
            AssetLifecycleState::Reimaged,
        ] {
            let mut inactive_raw = active_asset.asset().clone();
            inactive_raw.lifecycle_state = inactive_state;
            let inactive_asset = StoredAssetView::from_stored(inactive_raw);
            assert_eq!(
                build_inventory_evidence_record(
                    &inactive_asset,
                    &auth_snap,
                    AuthoritySource::Server,
                    &sig,
                ),
                Err(InventoryError::AssetInactive(a_ev.to_string()))
            );
            assert_eq!(
                project_snapshot_to_ocsf(
                    &inactive_asset,
                    &auth_snap,
                    AuthoritySource::Server,
                    &sig,
                    &ev_verifier,
                ),
                Err(InventoryError::AssetInactive(a_ev.to_string()))
            );
        }

        // 2. Out-of-order identity observations never regress timestamps or overwrite newer state
        let a_ooo = asset_id(0x92)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a_ooo.clone(),
            display_name: "newer-name-2000".to_owned(),
            hostname: Some("newer-2000.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-ooo-01", 1_000, None)?],
            actor: actor.clone(),
            observed_at_unix: 2_000,
        })?;
        // Delayed observation at t=1000 MUST NOT replace display_name, hostname, or timestamps
        let delayed_outcome = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0x93)?,
            display_name: "stale-name-1000".to_owned(),
            hostname: Some("stale-1000.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-ooo-01", 1_000, None)?],
            actor: actor.clone(),
            observed_at_unix: 1_000,
        })?;
        assert_eq!(
            delayed_outcome,
            CorrelationOutcome::MatchedExisting {
                asset_id: a_ooo.clone(),
            }
        );
        let after_delayed = store
            .get_asset(&t, &a_ooo)?
            .ok_or("expected asset after delayed observation")?;
        assert_eq!(after_delayed.display_name, "newer-name-2000");
        assert_eq!(
            after_delayed.hostname.as_deref(),
            Some("newer-2000.hospital.example")
        );
        assert_eq!(after_delayed.updated_at_unix, 2_000);
        assert_eq!(after_delayed.last_seen_unix, Some(2_000));

        // Equal-timestamp observation at t=2000 updates name/hostname (exact >= boundary)
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0x94)?,
            display_name: "same-ts-name-2000".to_owned(),
            hostname: Some("same-ts-2000.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-ooo-01", 1_000, None)?],
            actor: actor.clone(),
            observed_at_unix: 2_000,
        })?;
        let after_equal = store
            .get_asset(&t, &a_ooo)?
            .ok_or("expected asset after equal-ts observation")?;
        assert_eq!(after_equal.display_name, "same-ts-name-2000");
        assert_eq!(
            after_equal.hostname.as_deref(),
            Some("same-ts-2000.hospital.example")
        );
        assert_eq!(after_equal.updated_at_unix, 2_000);
        assert_eq!(after_equal.last_seen_unix, Some(2_000));

        // Newer observation at t=2500 updates name/hostname and advances timestamps
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0x95)?,
            display_name: "fresh-name-2500".to_owned(),
            hostname: Some("fresh-2500.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-ooo-01", 1_000, None)?],
            actor: actor.clone(),
            observed_at_unix: 2_500,
        })?;
        let after_newer = store
            .get_asset(&t, &a_ooo)?
            .ok_or("expected asset after newer observation")?;
        assert_eq!(after_newer.display_name, "fresh-name-2500");
        assert_eq!(
            after_newer.hostname.as_deref(),
            Some("fresh-2500.hospital.example")
        );
        assert_eq!(after_newer.updated_at_unix, 2_500);
        assert_eq!(after_newer.last_seen_unix, Some(2_500));

        // Recent full snapshot at 2026-12-12T10:00:00Z (1_797_069_600) followed by older identity
        // observation at 1_797_069_000 retains full snapshot freshness and newer name/hostname
        let ooo_snap = AuthenticatedSnapshot::authenticate_at(
            sample_snapshot(
                t.clone(),
                a_ooo.clone(),
                "snap-ooo-fresh",
                "2026-12-12T10:00:00Z",
                1_797_069_600,
                "linux",
                vec![sample_software("openssl")],
            )?,
            SnapshotAuthStatus::Verified {
                auth_evidence_ref: "mtls-session-01".to_owned(),
            },
            &snap_auth,
            1_797_069_650,
        )?;
        clock.set(1_797_069_650);
        store.ingest_snapshot(ooo_snap)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0x96)?,
            display_name: "older-than-snapshot".to_owned(),
            hostname: Some("older-than-snapshot.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-ooo-01", 1_000, None)?],
            actor,
            observed_at_unix: 1_797_069_000,
        })?;
        let after_snap_and_old_obs = store
            .get_asset(&t, &a_ooo)?
            .ok_or("expected asset after snapshot + older observation")?;
        assert_eq!(after_snap_and_old_obs.display_name, "fresh-name-2500");
        assert_eq!(
            after_snap_and_old_obs.hostname.as_deref(),
            Some("fresh-2500.hospital.example")
        );
        assert_eq!(after_snap_and_old_obs.updated_at_unix, 1_797_069_600);
        assert_eq!(after_snap_and_old_obs.last_seen_unix, Some(1_797_069_600));
        assert_eq!(
            after_snap_and_old_obs.last_full_inventory_unix,
            Some(1_797_069_600)
        );
        assert_eq!(
            evaluate_freshness(
                after_snap_and_old_obs.last_seen_unix,
                after_snap_and_old_obs.last_full_inventory_unix,
                1_797_069_700,
                300,
            ),
            FreshnessState::Fresh
        );

        // 3. VerifiedSafetyAssertion & VerifiedSafetyOverride verifier port enforcement
        let now = 1_797_080_000u64;
        let accepting = AcceptingSafetyAttestationVerifier {
            expected_ref: "sig-verify-test",
        };
        let rejecting = RejectingSafetyAttestationVerifier;
        let valid_assertion_raw = SafetyAssertion {
            tenant_id: t.clone(),
            asset_id: a_ev.clone(),
            property: SafetyProperty::ActiveUse,
            value: SafetyValue::Safe,
            issuer: owner.clone(),
            source_id: "clinical-owner".to_owned(),
            observed_at_unix: now - 10,
            expires_at_unix: now + 300,
        };
        // Reject invalid auth_evidence_ref, nil tenant, invalid source_id, and verifier denial
        assert!(matches!(
            VerifiedSafetyAssertion::verify(valid_assertion_raw.clone(), "BAD REF!", &accepting),
            Err(InventoryError::InvalidField {
                field: "safety_assertion.auth_evidence_ref",
                ..
            })
        ));
        let mut nil_tenant_assertion = valid_assertion_raw.clone();
        nil_tenant_assertion.tenant_id = TenantId::nil();
        assert_eq!(
            VerifiedSafetyAssertion::verify(nil_tenant_assertion, "sig-verify-test", &accepting),
            Err(InventoryError::NilTenant)
        );
        let mut bad_source_assertion = valid_assertion_raw.clone();
        bad_source_assertion.source_id = "BAD SOURCE".to_owned();
        assert!(matches!(
            VerifiedSafetyAssertion::verify(bad_source_assertion, "sig-verify-test", &accepting),
            Err(InventoryError::InvalidField {
                field: "safety_assertion.source_id",
                ..
            })
        ));
        assert_eq!(
            VerifiedSafetyAssertion::verify(
                valid_assertion_raw.clone(),
                "sig-verify-test",
                &rejecting
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        let verified_assertion =
            VerifiedSafetyAssertion::verify(valid_assertion_raw, "sig-verify-test", &accepting)?;
        assert_eq!(verified_assertion.auth_evidence_ref(), "sig-verify-test");

        let valid_override_raw = SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a_ev.clone(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: requester.clone(),
            approver: approver.clone(),
            issued_at_unix: now - 10,
            expires_at_unix: now + 300,
            reason: "Independent clinical director approval".to_owned(),
        };
        assert!(matches!(
            VerifiedSafetyOverride::verify(valid_override_raw.clone(), "BAD REF!", &accepting),
            Err(InventoryError::InvalidField {
                field: "safety_override.auth_evidence_ref",
                ..
            })
        ));
        let mut nil_tenant_ov = valid_override_raw.clone();
        nil_tenant_ov.tenant_id = TenantId::nil();
        assert_eq!(
            VerifiedSafetyOverride::verify(nil_tenant_ov, "sig-verify-test", &accepting),
            Err(InventoryError::NilTenant)
        );
        let mut bad_action_ov = valid_override_raw.clone();
        bad_action_ov.action_id = "BAD ACTION".to_owned();
        assert!(matches!(
            VerifiedSafetyOverride::verify(bad_action_ov, "sig-verify-test", &accepting),
            Err(InventoryError::InvalidField {
                field: "safety_override.action_id",
                ..
            })
        ));
        let mut blank_reason_ov = valid_override_raw.clone();
        blank_reason_ov.reason = "   ".to_owned();
        assert!(matches!(
            VerifiedSafetyOverride::verify(blank_reason_ov, "sig-verify-test", &accepting),
            Err(InventoryError::InvalidField {
                field: "safety_override.reason",
                ..
            })
        ));
        assert_eq!(
            VerifiedSafetyOverride::verify(
                valid_override_raw.clone(),
                "sig-verify-test",
                &rejecting
            ),
            Err(InventoryError::UnauthenticatedIngest)
        );
        let verified_override =
            VerifiedSafetyOverride::verify(valid_override_raw, "sig-verify-test", &accepting)?;
        assert_eq!(verified_override.auth_evidence_ref(), "sig-verify-test");

        // 4. Separation between override approver and ActiveUse / PatientInCare Safe issuers
        let mut profile = sample_profile(
            t.clone(),
            a_ev.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner.clone(),
        );
        profile
            .authorized_override_approvers
            .insert(approver.clone());
        profile
            .authorized_service_health_issuers
            .insert(monitor.clone());
        profile
            .authorized_redundancy_issuers
            .insert(monitor.clone());
        let assertions = full_safe_assertions(&t, &a_ev, &owner, &monitor, now)?;

        // Owner both attesting ActiveUse/PatientInCare Safe AND approving override is REJECTED
        let owner_override = verify_test_override(SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a_ev.clone(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: requester.clone(),
            approver: owner.clone(),
            issued_at_unix: now - 10,
            expires_at_unix: now + 300,
            reason: "Owner attempting combined attestation and override".to_owned(),
        })?;
        assert!(!owner_override.is_valid_for(
            &profile,
            &requester,
            "patch.apply",
            ManagementPath::VendorApi,
            &assertions,
            now,
        ));
        // Only ActiveUse=Safe by owner still rejects owner as override approver
        assert!(!owner_override.is_valid_for(
            &profile,
            &requester,
            "patch.apply",
            ManagementPath::VendorApi,
            &assertions[0..1],
            now,
        ));
        // Only PatientInCare=Safe by owner still rejects owner as override approver
        assert!(!owner_override.is_valid_for(
            &profile,
            &requester,
            "patch.apply",
            ManagementPath::VendorApi,
            &assertions[1..2],
            now,
        ));
        // Direct evaluation blocks with OverrideScopeMismatch when owner approves override
        assert_eq!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a_ev,
                    requester: &requester,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    assertions: &assertions,
                    override_grant: Some(&owner_override),
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
                now,
            )?,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::OverrideScopeMismatch,
            }
        );

        // Single-property separation: even when only ActiveUse=Safe OR only PatientInCare=Safe is
        // attested by `owner`, `evaluate_profile_safety` must still block with OverrideScopeMismatch
        // (and never fall through to SafetyPropertyUnknown).
        for partial_assertions in [&assertions[0..1], &assertions[1..2]] {
            assert_eq!(
                evaluate_profile_safety(
                    &profile,
                    &SafetyEvaluationRequest {
                        tenant_id: &t,
                        asset_id: &a_ev,
                        requester: &requester,
                        action_id: "patch.apply",
                        intrusion: ActionIntrusion::Intrusive,
                        target_selection: TargetSelection::NamedAsset,
                        management_path: ManagementPath::VendorApi,
                        assertions: partial_assertions,
                        override_grant: Some(&owner_override),
                        redundancy_reservation_leaves_healthy_member: true,
                        execution_gates_satisfied: true,
                    },
                    now,
                )?,
                SafetyDecision::Blocked {
                    reason: SafetyGateBlockReason::OverrideScopeMismatch,
                }
            );
        }

        // Independent approver (distinct from requester and ActiveUse/PatientInCare issuer) ALLOWS
        assert!(verified_override.is_valid_for(
            &profile,
            &requester,
            "patch.apply",
            ManagementPath::VendorApi,
            &assertions,
            now,
        ));
        assert_eq!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a_ev,
                    requester: &requester,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    assertions: &assertions,
                    override_grant: Some(&verified_override),
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
                now,
            )?,
            SafetyDecision::Allow
        );

        // Approver may still be ServiceHealth/Redundancy monitor (only ActiveUse/PatientInCare
        // issuers are separated from override approval)
        profile
            .authorized_override_approvers
            .insert(monitor.clone());
        let monitor_override = verify_test_override(SafetyOverride {
            tenant_id: t.clone(),
            asset_id: a_ev.clone(),
            action_id: "patch.apply".to_owned(),
            management_path: ManagementPath::VendorApi,
            requester: requester.clone(),
            approver: monitor,
            issued_at_unix: now - 10,
            expires_at_unix: now + 300,
            reason: "Monitor approving override separate from clinical owner".to_owned(),
        })?;
        assert!(monitor_override.is_valid_for(
            &profile,
            &requester,
            "patch.apply",
            ManagementPath::VendorApi,
            &assertions,
            now,
        ));
        assert_eq!(
            evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a_ev,
                    requester: &requester,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    assertions: &assertions,
                    override_grant: Some(&monitor_override),
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
                now,
            )?,
            SafetyDecision::Allow
        );

        Ok(())
    }

    #[test]
    fn delayed_observations_preserve_newer_alias_metadata_and_ignore_stale_additions() -> TestResult
    {
        let (_clock, mut store) = clocked_store(1_500);
        let t = tenant_a()?;
        let a1 = asset_id(0xD1)?;
        let actor = principal("collector@hospital.example")?;
        let verifier = AcceptingAliasAttestationVerifier {
            expected_ref: "enroll-alias-proof-alpha",
        };

        let make_auth = |valid_until: Option<u64>,
                         confidence_bps: u16|
         -> Result<VerifiedExternalIdAlias, Box<dyn std::error::Error>> {
            let mut raw = raw_auth_alias("cert-monotonic", 900, valid_until);
            raw.confidence_bps = confidence_bps;
            Ok(VerifiedExternalIdAlias::verify_authoritative(
                &t,
                raw,
                "enroll-alias-proof-alpha",
                &verifier,
            )?)
        };
        let make_weak = |value: &str,
                         confidence_bps: u16|
         -> Result<VerifiedExternalIdAlias, Box<dyn std::error::Error>> {
            let mut raw = raw_weak_alias("tag", value);
            raw.confidence_bps = confidence_bps;
            Ok(VerifiedExternalIdAlias::weak(&t, raw)?)
        };

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "Monotonic Host".to_owned(),
            hostname: Some("mono.hospital.example".to_owned()),
            aliases: vec![make_auth(Some(2_000), 10_000)?],
            actor: actor.clone(),
            observed_at_unix: 1_000,
        })?;

        // Newer observation renews validity window to 5_000 and attaches tag/fresh
        let renewed = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xD2)?,
            display_name: "Monotonic Host".to_owned(),
            hostname: Some("mono.hospital.example".to_owned()),
            aliases: vec![make_auth(Some(5_000), 9_800)?, make_weak("fresh", 9_000)?],
            actor: actor.clone(),
            observed_at_unix: 1_200,
        })?;
        assert_eq!(
            renewed,
            CorrelationOutcome::MatchedExisting {
                asset_id: a1.clone()
            }
        );
        let hist_after_renew = store.identity_history(&t, &a1)?;
        assert_eq!(hist_after_renew.len(), 2);
        assert_eq!(
            hist_after_renew[1].action,
            IdentityHistoryAction::AliasesUpdated
        );
        assert_eq!(hist_after_renew[1].occurred_at_unix, 1_200);

        // Delayed observation (t=1_100 < 1_200) with shorter validity, lower confidence, and stale tag
        let delayed = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xD3)?,
            display_name: "Stale Name".to_owned(),
            hostname: Some("stale.hospital.example".to_owned()),
            aliases: vec![
                make_auth(Some(1_150), 5_000)?,
                make_weak("fresh", 2_000)?,
                make_weak("stale-delayed", 8_000)?,
            ],
            actor: actor.clone(),
            observed_at_unix: 1_100,
        })?;
        assert_eq!(
            delayed,
            CorrelationOutcome::MatchedExisting {
                asset_id: a1.clone()
            }
        );

        let stored = store.get_asset(&t, &a1)?.ok_or("missing a1")?;
        assert_eq!(stored.display_name, "Monotonic Host");
        assert_eq!(stored.updated_at_unix, 1_200);
        assert_eq!(stored.last_seen_unix, Some(1_200));
        assert_eq!(stored.aliases.len(), 2);
        let stored_cert = stored
            .aliases
            .iter()
            .find(|a| a.alias().value == "cert-monotonic")
            .ok_or("missing cert-monotonic")?;
        assert_eq!(stored_cert.alias().valid_until_unix, Some(5_000));
        assert_eq!(stored_cert.alias().confidence_bps, 9_800);
        let stored_fresh = stored
            .aliases
            .iter()
            .find(|a| a.alias().value == "fresh")
            .ok_or("missing fresh")?;
        assert_eq!(stored_fresh.alias().confidence_bps, 9_000);
        assert_eq!(store.identity_history(&t, &a1)?.len(), 2);

        // Observation at t=1_500 (past delayed expiry 1_150, before renewed 5_000) still matches a1
        let later = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xD4)?,
            display_name: "Monotonic Host".to_owned(),
            hostname: Some("mono.hospital.example".to_owned()),
            aliases: vec![make_auth(Some(5_000), 9_800)?],
            actor: actor.clone(),
            observed_at_unix: 1_500,
        })?;
        assert_eq!(
            later,
            CorrelationOutcome::MatchedExisting {
                asset_id: a1.clone()
            }
        );

        // Observation at exact equal timestamp (t=1_500) updates existing cert alias metadata
        let same_ts = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xD5)?,
            display_name: "Monotonic Host".to_owned(),
            hostname: Some("mono.hospital.example".to_owned()),
            aliases: vec![
                make_auth(Some(6_000), 9_900)?,
                make_weak("at-equal-ts", 7_000)?,
            ],
            actor,
            observed_at_unix: 1_500,
        })?;
        assert_eq!(
            same_ts,
            CorrelationOutcome::MatchedExisting {
                asset_id: a1.clone()
            }
        );
        let updated = store.get_asset(&t, &a1)?.ok_or("missing a1")?;
        assert_eq!(updated.aliases.len(), 3);
        let updated_cert = updated
            .aliases
            .iter()
            .find(|a| a.alias().value == "cert-monotonic")
            .ok_or("missing updated cert")?;
        assert_eq!(updated_cert.alias().valid_until_unix, Some(6_000));
        assert_eq!(store.identity_history(&t, &a1)?.len(), 3);
        Ok(())
    }

    #[test]
    fn matched_alias_mutation_audit_trail_and_history_capacity_fail_closed() -> TestResult {
        let t = tenant_a()?;
        let a1 = asset_id(0xD6)?;
        let actor = principal("collector@hospital.example")?;
        let base = 1_700_000_000u64;
        let (_clock, mut store) = clocked_store(base + 1_000);

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "Audit Host".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-audit", base, Some(base + 10_000))?],
            actor: actor.clone(),
            observed_at_unix: base,
        })?;

        // Identical re-observation does not append a spurious AliasesUpdated history entry
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xD7)?,
            display_name: "Audit Host".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-audit", base, Some(base + 10_000))?],
            actor: actor.clone(),
            observed_at_unix: base + 1,
        })?;
        assert_eq!(store.identity_history(&t, &a1)?.len(), 1);

        // Fill identity history to exact MAX_HISTORY_PER_ASSET via distinct validity renewals
        for i in 1..MAX_HISTORY_PER_ASSET {
            let step = u64::try_from(i)?;
            let ts = base + 10 + step;
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: asset_id(0xD8)?,
                display_name: "Audit Host".to_owned(),
                hostname: None,
                aliases: vec![auth_alias("cert-audit", base, Some(base + 20_000 + step))?],
                actor: actor.clone(),
                observed_at_unix: ts,
            })?;
        }
        let full_hist = store.identity_history(&t, &a1)?;
        assert_eq!(full_hist.len(), MAX_HISTORY_PER_ASSET);
        assert_eq!(full_hist[1].action, IdentityHistoryAction::AliasesUpdated);
        assert!(full_hist[1].detail.contains("device-cert"));

        let last_ts = base + 10 + u64::try_from(MAX_HISTORY_PER_ASSET)? - 1;
        // Identical re-observation still succeeds when history is full (no history write needed)
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xD9)?,
            display_name: "Audit Host".to_owned(),
            hostname: None,
            aliases: vec![auth_alias(
                "cert-audit",
                base,
                Some(base + 20_000 + u64::try_from(MAX_HISTORY_PER_ASSET)? - 1),
            )?],
            actor: actor.clone(),
            observed_at_unix: last_ts + 1,
        })?;

        // Mutating aliases when history is at MAX_HISTORY_PER_ASSET evicts the oldest entry
        // in FIFO ring-buffer order and advances identity_history_evicted_floor without bricking
        // subsequent identity updates.
        assert_eq!(store.identity_history_evicted_floor(&t, &a1)?, None);
        let first_hist_seq = store.identity_history(&t, &a1)?[0].event_seq;
        let ring_outcome = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: asset_id(0xDA)?,
            display_name: "Ring Buffer Commit".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias(
                    "cert-audit",
                    base,
                    Some(base + 20_000 + u64::try_from(MAX_HISTORY_PER_ASSET)? - 1),
                )?,
                weak_alias("tag", "ring-tag")?,
            ],
            actor,
            observed_at_unix: last_ts + 5,
        })?;
        assert!(matches!(
            ring_outcome,
            CorrelationOutcome::MatchedExisting { .. }
        ));
        let wrapped = store.identity_history(&t, &a1)?;
        assert_eq!(wrapped.len(), MAX_HISTORY_PER_ASSET);
        assert_eq!(
            store.identity_history_evicted_floor(&t, &a1)?,
            Some(first_hist_seq)
        );
        let updated = store.get_asset(&t, &a1)?.ok_or("missing a1")?;
        assert_eq!(updated.aliases.len(), 2);
        assert_eq!(updated.display_name, "Ring Buffer Commit");
        assert_eq!(updated.updated_at_unix, last_ts + 5);
        assert_eq!(updated.last_seen_unix, Some(last_ts + 5));
        Ok(())
    }

    #[test]
    fn verified_external_id_alias_witness_guards_and_cross_tenant_rejection() -> TestResult {
        let t_a = tenant_a()?;
        let t_b = tenant_b()?;
        let nil_tenant = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
        let accept = AcceptingAliasAttestationVerifier {
            expected_ref: "enroll-sig-01",
        };
        let reject = RejectingAliasAttestationVerifier;

        // Authoritative verification rejects nil tenant, weak authority, blank evidence, and rejecting verifier
        assert!(matches!(
            VerifiedExternalIdAlias::verify_authoritative(
                &nil_tenant,
                raw_auth_alias("cert-1", 100, None),
                "enroll-sig-01",
                &accept,
            ),
            Err(InventoryError::NilTenant)
        ));
        assert!(matches!(
            VerifiedExternalIdAlias::verify_authoritative(
                &t_a,
                raw_weak_alias("hostname", "ws-1"),
                "enroll-sig-01",
                &accept,
            ),
            Err(InventoryError::InvalidField {
                field: "alias.authority",
                ..
            })
        ));
        assert!(matches!(
            VerifiedExternalIdAlias::verify_authoritative(
                &t_a,
                raw_auth_alias("cert-1", 100, None),
                "   ",
                &accept,
            ),
            Err(InventoryError::InvalidField {
                field: "alias.auth_evidence_ref",
                ..
            })
        ));
        assert!(matches!(
            VerifiedExternalIdAlias::verify_authoritative(
                &t_a,
                raw_auth_alias("cert-1", 100, None),
                "wrong-ref",
                &accept,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        ));
        assert!(matches!(
            VerifiedExternalIdAlias::verify_authoritative(
                &t_a,
                raw_auth_alias("cert-1", 100, None),
                "enroll-sig-01",
                &reject,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        ));

        let verified = VerifiedExternalIdAlias::verify_authoritative(
            &t_a,
            raw_auth_alias("cert-1", 100, Some(200)),
            "enroll-sig-01",
            &accept,
        )?;
        assert_eq!(verified.tenant_id(), &t_a);
        assert_eq!(verified.alias().value, "cert-1");
        assert!(verified.is_verified_authoritative());
        assert_eq!(verified.auth_evidence_ref(), Some("enroll-sig-01"));
        assert!(verified.is_active_at(150));
        assert!(!verified.is_active_at(200));

        // Weak wrapper rejects nil tenant and authoritative authority
        assert!(matches!(
            VerifiedExternalIdAlias::weak(&nil_tenant, raw_weak_alias("mac", "aa:bb")),
            Err(InventoryError::NilTenant)
        ));
        assert!(matches!(
            VerifiedExternalIdAlias::weak(&t_a, raw_auth_alias("cert-1", 100, None)),
            Err(InventoryError::InvalidField {
                field: "alias.authority",
                ..
            })
        ));
        let weak = VerifiedExternalIdAlias::weak(&t_a, raw_weak_alias("mac", "aa:bb"))?;
        assert!(!weak.is_verified_authoritative());
        assert_eq!(weak.auth_evidence_ref(), None);

        // Cross-tenant alias witness is rejected in both correlation and lifecycle reconciliation
        let (_clock, mut store) = clocked_store(200);
        let actor = principal("collector@hospital.example")?;
        let cross_alias = auth_alias_for(&t_b, "cert-other-tenant", 100, None)?;
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t_a.clone(),
                proposed_asset_id: asset_id(0xDB)?,
                display_name: "Cross Tenant Attempt".to_owned(),
                hostname: None,
                aliases: vec![cross_alias.clone()],
                actor: actor.clone(),
                observed_at_unix: 150,
            }),
            Err(InventoryError::TenantMismatch)
        ));

        let pred = asset_id(0xDC)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_a.clone(),
            proposed_asset_id: pred.clone(),
            display_name: "Pred".to_owned(),
            hostname: None,
            aliases: vec![auth_alias("cert-pred-valid", 100, None)?],
            actor: actor.clone(),
            observed_at_unix: 150,
        })?;
        assert!(matches!(
            store.reconcile_lifecycle_event(LifecycleReconciliationRequest {
                tenant_id: t_a,
                predecessor_asset_id: pred,
                successor_asset_id: asset_id(0xDD)?,
                kind: LifecycleReconciliationKind::Reimage,
                successor_display_name: "Succ".to_owned(),
                successor_hostname: None,
                successor_aliases: vec![cross_alias],
                actor,
                occurred_at_unix: 160,
                reason: "cross tenant alias rejected".to_owned(),
            }),
            Err(InventoryError::TenantMismatch)
        ));
        Ok(())
    }

    #[test]
    fn safety_profile_upsert_enforces_attribution_adjudication_and_audit_trail() -> TestResult {
        let t = tenant_a()?;
        let a1 = asset_id(0xDE)?;
        let a2 = asset_id(0xDF)?;
        let actor = principal("ops-admin@hospital.example")?;
        let approver = principal("clinical-safety-officer@hospital.example")?;
        let owner_1 = principal("owner-one@hospital.example")?;
        let owner_2 = principal("owner-two@hospital.example")?;
        let override_approver = principal("override-approver@hospital.example")?;
        let now = 1_700_005_000u64;
        let (clock, mut store) = clocked_store(now);

        for (id, cert) in [(&a1, "cert-sp-1"), (&a2, "cert-sp-2")] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: "Safety Profile Host".to_owned(),
                hostname: None,
                aliases: vec![auth_alias(cert, now - 100, None)?],
                actor: actor.clone(),
                observed_at_unix: now - 50,
            })?;
        }

        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([approver.clone()]),
            actor.clone(),
            now,
        )?;
        let std_profile = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            owner_1.clone(),
        );

        // Blank reason rejected
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: std_profile.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "   ".to_owned(),
                adjudication: Some(verify_profile_adjudication(
                    &store,
                    &std_profile,
                    approver.clone(),
                    "approved",
                    now,
                )?),
            }),
            Err(InventoryError::InvalidField {
                field: "safety_profile_update.reason",
                ..
            })
        ));

        // Initial transition from implicit Unknown (passive-only) -> Standard requires independent adjudication
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: std_profile.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "initial standard classification".to_owned(),
                adjudication: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        // Self-adjudication rejected even if actor were a tenant safety authority
        rotate_authorities(
            &mut store,
            &t,
            BTreeSet::from([approver.clone(), actor.clone()]),
            actor.clone(),
            approver.clone(),
            now,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: std_profile.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "self approved".to_owned(),
                adjudication: Some(verify_profile_adjudication(
                    &store,
                    &std_profile,
                    actor.clone(),
                    "self ok",
                    now,
                )?),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        rotate_authorities(
            &mut store,
            &t,
            BTreeSet::from([approver.clone()]),
            actor.clone(),
            approver.clone(),
            now,
        )?;

        // Blank adjudication justification rejected during cryptographic adjudication verification
        assert!(matches!(
            VerifiedSafetyProfileAdjudication::verify(
                SafetyProfileAdjudication {
                    approval_id: "adj-blank-just".to_owned(),
                    tenant_id: t.clone(),
                    asset_id: a1.clone(),
                    previous_profile_revision: 0,
                    previous_profile_digest: None,
                    previous_criticality: DeviceCriticality::Unknown,
                    proposed_criticality: DeviceCriticality::Standard,
                    proposed_profile_digest: std_profile.canonical_digest()?,
                    approver: approver.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 300,
                    justification: "   ".to_owned(),
                },
                "safety-adjudication-sig-test",
                &AcceptingSafetyProfileAdjudicationVerifier {
                    expected_ref: "safety-adjudication-sig-test",
                },
            ),
            Err(InventoryError::InvalidField {
                field: "safety_profile_adjudication.justification",
                ..
            })
        ));

        // Independent adjudication succeeds and records history + SafetyProfileChanged event
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: std_profile.clone(),
            actor: actor.clone(),
            occurred_at_unix: now,
            reason: "verified standard workstation".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &std_profile,
                approver.clone(),
                "verified non-clinical workstation",
                now,
            )?),
        })?;
        let hist = store.identity_history(&t, &a1)?;
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[1].action, IdentityHistoryAction::SafetyProfileUpdated);
        assert_eq!(hist[1].actor, actor);
        assert!(
            hist[1]
                .detail
                .contains("clinical-safety-officer@hospital.example")
        );
        let events = store.drain_outbox(&t)?;
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::SafetyProfileChanged)
        );

        // Expanding supported management paths (adding Ssh) expands intrusive surface -> requires adjudication
        clock.set(now + 5);
        let mut tweaked = std_profile;
        tweaked.supported_paths.insert(ManagementPath::Ssh);
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: tweaked.clone(),
                actor: actor.clone(),
                occurred_at_unix: now + 5,
                reason: "enable ssh management path without approval".to_owned(),
                adjudication: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: tweaked.clone(),
            actor: actor.clone(),
            occurred_at_unix: now + 5,
            reason: "enable ssh management path".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &tweaked,
                approver.clone(),
                "approved ssh management path",
                now + 5,
            )?),
        })?;

        // Strictly tightening (removing Ssh management path) succeeds without adjudication
        clock.set(now + 7);
        let mut narrowed = tweaked;
        narrowed.supported_paths.remove(&ManagementPath::Ssh);
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: narrowed.clone(),
            actor: actor.clone(),
            occurred_at_unix: now + 7,
            reason: "disable ssh management path".to_owned(),
            adjudication: None,
        })?;

        // Changing accountable_owner requires independent adjudication
        clock.set(now + 10);
        let mut changed_owner = narrowed;
        changed_owner.accountable_owner = owner_2;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: changed_owner.clone(),
                actor: actor.clone(),
                occurred_at_unix: now + 10,
                reason: "transfer ownership".to_owned(),
                adjudication: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: changed_owner.clone(),
            actor: actor.clone(),
            occurred_at_unix: now + 10,
            reason: "transfer ownership".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &changed_owner,
                approver.clone(),
                "department handover",
                now + 10,
            )?),
        })?;

        // Changing authorized_override_approvers requires independent adjudication
        clock.set(now + 15);
        let mut changed_approvers = changed_owner;
        changed_approvers
            .authorized_override_approvers
            .insert(override_approver);
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: changed_approvers.clone(),
                actor: actor.clone(),
                occurred_at_unix: now + 15,
                reason: "add override approver".to_owned(),
                adjudication: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: changed_approvers.clone(),
            actor: actor.clone(),
            occurred_at_unix: now + 15,
            reason: "add override approver".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &changed_approvers,
                approver.clone(),
                "approved delegate",
                now + 15,
            )?),
        })?;

        // Tightening (Standard -> ClinicalLifeCritical) succeeds without adjudication
        clock.set(now + 20);
        let mut tightened = changed_approvers;
        tightened.criticality = DeviceCriticality::ClinicalLifeCritical;
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: tightened.clone(),
            actor: actor.clone(),
            occurred_at_unix: now + 20,
            reason: "reclassified to clinical life critical".to_owned(),
            adjudication: None,
        })?;

        // Downgrading out of ClinicalLifeCritical requires independent adjudication
        clock.set(now + 25);
        let mut downgraded = tightened;
        downgraded.criticality = DeviceCriticality::BusinessCritical;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: downgraded.clone(),
                actor: actor.clone(),
                occurred_at_unix: now + 25,
                reason: "downgrade criticality".to_owned(),
                adjudication: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: downgraded.clone(),
            actor: actor.clone(),
            occurred_at_unix: now + 25,
            reason: "downgrade criticality".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &downgraded,
                approver.clone(),
                "clinical unit decommissioned",
                now + 25,
            )?),
        })?;

        // Initial classification (None -> ClinicalLifeCritical) also requires tenant safety authority
        // adjudication so no actor can unilaterally appoint owner/approvers/permitted actions.
        clock.set(now + 30);
        let clin_a2 = sample_profile(
            t.clone(),
            a2.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner_1,
        );
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: clin_a2.clone(),
                actor: actor.clone(),
                occurred_at_unix: now + 30,
                reason: "unadjudicated initial clinical classification".to_owned(),
                adjudication: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: clin_a2.clone(),
            actor: actor.clone(),
            occurred_at_unix: now + 30,
            reason: "initial clinical classification".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &clin_a2,
                approver.clone(),
                "initial clinical onboarding",
                now + 30,
            )?),
        })?;

        // History capacity exhaustion fails closed BEFORE mutating the stored profile
        // (a2 already has 2 history entries: Created + initial SafetyProfileUpdated)
        let mut path_toggle = clin_a2;
        for i in 2..MAX_HISTORY_PER_ASSET {
            let step = u64::try_from(i)?;
            let ts = now + 30 + step;
            clock.set(ts);
            let needs_adj = if i % 2 == 0 {
                path_toggle.supported_paths.insert(ManagementPath::Ssh);
                true
            } else {
                path_toggle.supported_paths.remove(&ManagementPath::Ssh);
                false
            };
            let adjudication = if needs_adj {
                Some(verify_profile_adjudication(
                    &store,
                    &path_toggle,
                    approver.clone(),
                    "temporary ssh maintenance path",
                    ts,
                )?)
            } else {
                None
            };
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: path_toggle.clone(),
                actor: actor.clone(),
                occurred_at_unix: ts,
                reason: "path maintenance".to_owned(),
                adjudication,
            })?;
        }
        // Ring-buffer identity history prevents safety-profile updates from ever being bricked
        // when an asset reaches MAX_HISTORY_PER_ASSET.
        assert_eq!(
            store.identity_history(&t, &a2)?.len(),
            MAX_HISTORY_PER_ASSET
        );
        assert_eq!(store.identity_history_evicted_floor(&t, &a2)?, None);
        let first_a2_hist_seq = store.identity_history(&t, &a2)?[0].event_seq;
        clock.set(now + 1_000);
        let mut wrapped_profile = path_toggle;
        wrapped_profile.criticality = DeviceCriticality::Standard;
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: wrapped_profile.clone(),
            actor,
            occurred_at_unix: now + 1_000,
            reason: "history ring-buffer safety transition".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &wrapped_profile,
                approver,
                "approved safety transition at ring-buffer cap",
                now + 1_000,
            )?),
        })?;
        assert_eq!(
            store.identity_history(&t, &a2)?.len(),
            MAX_HISTORY_PER_ASSET
        );
        assert_eq!(
            store.identity_history_evicted_floor(&t, &a2)?,
            Some(first_a2_hist_seq)
        );
        assert_eq!(store.get_safety_profile(&t, &a2)?, Some(wrapped_profile));
        Ok(())
    }

    #[test]
    fn exhaustive_profile_safety_matrix_enforces_intrusive_invariants() -> TestResult {
        let t = tenant_a()?;
        let a_id = asset_id(0xE0)?;
        let owner = principal("owner@hospital.example")?;
        let requester = principal("ops@hospital.example")?;
        let approver = principal("approver@hospital.example")?;
        let monitor = principal("monitor@hospital.example")?;
        let now = 1_700_010_000u64;

        let all_criticalities = [
            DeviceCriticality::Unknown,
            DeviceCriticality::Standard,
            DeviceCriticality::BusinessCritical,
            DeviceCriticality::ClinicalSupport,
            DeviceCriticality::ClinicalLifeCritical,
            DeviceCriticality::OtControl,
            DeviceCriticality::VendorManaged,
        ];

        for criticality in all_criticalities {
            let mut profile = sample_profile(t.clone(), a_id.clone(), criticality, owner.clone());
            profile
                .authorized_override_approvers
                .insert(approver.clone());
            profile
                .authorized_service_health_issuers
                .insert(monitor.clone());
            profile
                .authorized_redundancy_issuers
                .insert(monitor.clone());

            let full_assertions = full_safe_assertions(&t, &a_id, &owner, &monitor, now)?;
            let valid_override = verify_test_override(SafetyOverride {
                tenant_id: t.clone(),
                asset_id: a_id.clone(),
                action_id: "patch.apply".to_owned(),
                management_path: ManagementPath::VendorApi,
                requester: requester.clone(),
                approver: approver.clone(),
                issued_at_unix: now - 10,
                expires_at_unix: now + 300,
                reason: "matrix verification".to_owned(),
            })?;

            // Passive-only classes must ALWAYS block intrusive actions without an override
            let without_override = evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a_id,
                    requester: &requester,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    assertions: &full_assertions,
                    override_grant: None,
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
                now,
            )?;
            if criticality.is_passive_only_default() {
                assert!(matches!(without_override, SafetyDecision::Blocked { .. }));
            } else {
                assert_eq!(without_override, SafetyDecision::Allow);
            }

            // Unknown must NEVER allow intrusive actions even with a valid override + full assertions
            let with_override = evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a_id,
                    requester: &requester,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::VendorApi,
                    assertions: &full_assertions,
                    override_grant: Some(&valid_override),
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
                now,
            )?;
            if criticality == DeviceCriticality::Unknown {
                assert_eq!(
                    with_override,
                    SafetyDecision::Blocked {
                        reason: SafetyGateBlockReason::UnknownClassification,
                    }
                );
            } else {
                assert_eq!(with_override, SafetyDecision::Allow);
            }

            // Broad campaign targeting must be blocked for every clinical/OT/unknown class
            let broad = evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a_id,
                    requester: &requester,
                    action_id: "patch.apply",
                    intrusion: ActionIntrusion::Intrusive,
                    target_selection: TargetSelection::BroadScope,
                    management_path: ManagementPath::VendorApi,
                    assertions: &full_assertions,
                    override_grant: Some(&valid_override),
                    redundancy_reservation_leaves_healthy_member: true,
                    execution_gates_satisfied: true,
                },
                now,
            )?;
            if !profile.is_eligible_for_broad_campaign() {
                assert!(matches!(broad, SafetyDecision::Blocked { .. }));
            }

            // Passive observation is always allowed when execution gates are satisfied
            let passive = evaluate_profile_safety(
                &profile,
                &SafetyEvaluationRequest {
                    tenant_id: &t,
                    asset_id: &a_id,
                    requester: &requester,
                    action_id: "inventory.observe",
                    intrusion: ActionIntrusion::PassiveObserve,
                    target_selection: TargetSelection::NamedAsset,
                    management_path: ManagementPath::PassiveNetwork,
                    assertions: &[],
                    override_grant: None,
                    redundancy_reservation_leaves_healthy_member: false,
                    execution_gates_satisfied: true,
                },
                now,
            )?;
            assert_eq!(passive, SafetyDecision::Allow);
        }
        Ok(())
    }

    #[test]
    fn public_controlled_clock_evaluators_enforce_deterministic_wall_clock_budgets() -> TestResult {
        let t = tenant_a()?;
        let a1 = asset_id(0xE9)?;
        let actor = principal("collector@hospital.example")?;
        let now = 1_797_070_000u64;
        let (_clock, mut store) = clocked_store(now);

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "Clocked Host".to_owned(),
            hostname: Some("clocked.hospital.example".to_owned()),
            aliases: vec![auth_alias("cert-clocked", now - 10, None)?],
            actor,
            observed_at_unix: now,
        })?;
        let _ = store.drain_outbox(&t)?;

        let query = SavedQuery {
            tenant_id: t.clone(),
            query_id: "q-clocked".to_owned(),
            name: "Clocked Query".to_owned(),
            predicate: QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
            limits: QueryGovernorLimits {
                max_predicate_depth: 4,
                max_predicate_nodes: 8,
                max_nodes_scanned: 10,
                max_results: 10,
                max_wall_clock_ms: 50,
            },
        };
        let group = DynamicGroup {
            tenant_id: t.clone(),
            group_id: "g-clocked".to_owned(),
            name: "Clocked Group".to_owned(),
            predicate: query.predicate.clone(),
            limits: query.limits,
            purpose: GroupPurpose::PassiveObservation,
        };

        // Store-level controlled-clock query & group evaluation succeed within budget
        let q_res = store.run_saved_query_with_clock(&query, 300, || Duration::from_millis(5))?;
        assert_eq!(q_res.asset_ids, vec![a1.clone()]);
        assert!(q_res.outbox_event_emitted);

        let g_diff = store.evaluate_group_with_clock(&group, &BTreeSet::new(), 300, || {
            Duration::from_millis(5)
        })?;
        assert_eq!(g_diff.members, BTreeSet::from([a1.clone()]));

        // Store-level controlled-clock query & group fail closed when wall_clock_ms is exceeded
        assert!(matches!(
            store.run_saved_query_with_clock(&query, 300, || Duration::from_millis(51)),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "wall_clock_ms",
                ..
            })
        ));
        assert!(matches!(
            store.evaluate_group_with_clock(&group, &BTreeSet::new(), 300, || {
                Duration::from_millis(51)
            }),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "wall_clock_ms",
                ..
            })
        ));

        // Direct crate-root re-exports also enforce deterministic clock budgets
        let asset_rec = store.get_asset_view(&t, &a1)?.ok_or("missing a1")?;
        let rels = BTreeSet::new();
        let view = AssetQueryView::new(&asset_rec, None, None, &rels)?;
        let direct_q = evaluate_saved_query_with_clock(&query, &[view], now, 300, || {
            Duration::from_millis(10)
        })?;
        assert_eq!(direct_q.asset_ids, vec![a1.clone()]);
        let direct_g =
            evaluate_dynamic_group_with_clock(&group, &[view], &BTreeSet::new(), now, 300, || {
                Duration::from_millis(10)
            })?;
        assert_eq!(direct_g.members, BTreeSet::from([a1]));
        Ok(())
    }

    #[test]
    fn mcj1_safe_integer_boundaries_for_snapshots_and_relationships() -> TestResult {
        const MCJ1_MAX_SAFE: u64 = 9_007_199_254_740_991;

        let t = tenant_a()?;
        let a1 = asset_id(0xEA)?;
        let a2 = asset_id(0xEB)?;

        // Snapshot HardwareOsFacts::memory_mib boundary (2^53 - 1 accepted, 2^53 rejected)
        let mut hw = sample_hardware_os("linux");
        hw.memory_mib = MCJ1_MAX_SAFE;
        hw.validate()?;
        hw.memory_mib = MCJ1_MAX_SAFE + 1;
        assert!(matches!(
            hw.validate(),
            Err(InventoryError::InvalidField {
                field: "hardware_os.memory_mib",
                ..
            })
        ));

        let mut snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-mcj1-ok",
            "2026-12-12T10:00:00Z",
            MCJ1_MAX_SAFE,
            "linux",
            Vec::new(),
        )?;
        snap.hardware_os.memory_mib = MCJ1_MAX_SAFE;
        let _ = snap.canonical_digest()?;

        snap.hardware_os.memory_mib = MCJ1_MAX_SAFE + 1;
        assert!(matches!(
            snap.canonical_digest(),
            Err(InventoryError::InvalidField {
                field: "hardware_os.memory_mib",
                ..
            })
        ));
        snap.hardware_os.memory_mib = MCJ1_MAX_SAFE;

        snap.collected_at_unix = MCJ1_MAX_SAFE + 1;
        assert!(matches!(
            snap.canonical_digest(),
            Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                ..
            })
        ));

        // Relationship::observed_at_unix boundary (2^53 - 1 accepted, 2^53 rejected in validate & export)
        let node_a1 = OpenGraphNode {
            id: RelationshipEndpoint::Asset(a1.clone()).to_wire_id(),
            kinds: BTreeSet::from(["asset".to_owned()]),
            properties: BTreeMap::new(),
        };
        let node_a2 = OpenGraphNode {
            id: RelationshipEndpoint::Asset(a2.clone()).to_wire_id(),
            kinds: BTreeSet::from(["asset".to_owned()]),
            properties: BTreeMap::new(),
        };
        let mut rel = Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-mcj1".to_owned(),
            kind: RelationshipKind::DependsOn,
            source: RelationshipEndpoint::Asset(a1),
            target: RelationshipEndpoint::Asset(a2),
            observed_at_unix: MCJ1_MAX_SAFE,
            evidence_refs: BTreeSet::from(["ev-mcj1".to_owned()]),
        };
        rel.validate()?;
        let valid_doc = OpenGraphDocument {
            tenant_id: t.clone(),
            nodes: vec![node_a1.clone(), node_a2.clone()],
            edges: vec![rel.clone()],
        };
        let exported = export_opengraph_json(&valid_doc)?;
        assert!(exported.contains(&MCJ1_MAX_SAFE.to_string()));

        rel.observed_at_unix = MCJ1_MAX_SAFE + 1;
        assert!(matches!(
            rel.validate(),
            Err(InventoryError::InvalidField {
                field: "relationship.observed_at_unix",
                ..
            })
        ));
        let invalid_doc = OpenGraphDocument {
            tenant_id: t,
            nodes: vec![node_a1, node_a2],
            edges: vec![rel],
        };
        assert!(matches!(
            export_opengraph_json(&invalid_doc),
            Err(InventoryError::InvalidField {
                field: "relationship.observed_at_unix",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn verified_safety_profile_adjudication_and_tenant_authorities_enforced() -> TestResult {
        assert!(!DOMAIN_SAFETY_PROFILE_SHA256.is_empty());
        let t = tenant_a()?;
        let t_b = tenant_b()?;
        let t_cap = TenantId::parse("33333333-3333-4333-8333-333333333333")?;
        let nil_t = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
        let a1 = asset_id(0xF1)?;
        let a2 = asset_id(0xF2)?;
        let actor = principal("ops-admin@hospital.example")?;
        let board_member = principal("safety-board@hospital.example")?;
        let owner = principal("clinical-owner@hospital.example")?;
        let delegate = principal("clinical-delegate@hospital.example")?;
        let outsider = principal("outsider@hospital.example")?;
        let monitor_a = principal("monitor-a@hospital.example")?;
        let monitor_b = principal("monitor-b@hospital.example")?;
        let now = 1_700_030_000u64;
        let (clock, mut store) = clocked_store(now);

        // Tenant safety authorities validation & bounds
        assert_eq!(store.tenant_safety_authorities(&t)?, BTreeSet::new());
        let root = platform_root_authority()?;
        let board_set = BTreeSet::from([board_member.clone()]);
        let nil_adj = verify_authority_adjudication(
            &store,
            &t_cap,
            &board_set,
            root.clone(),
            "platform bootstrap validation check",
            now,
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: nil_t.clone(),
                authorities: board_set.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "nil tenant".to_owned(),
                adjudication: nil_adj,
            }),
            Err(InventoryError::NilTenant)
        ));
        assert!(matches!(
            store.tenant_safety_authorities(&nil_t),
            Err(InventoryError::NilTenant)
        ));
        // Updating authorities on an unprovisioned tenant fails closed with TenantNotFound
        let unprov_adj = verify_authority_adjudication(
            &store,
            &t_cap,
            &board_set,
            root.clone(),
            "platform bootstrap validation check",
            now,
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t_cap.clone(),
                authorities: board_set.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "unprovisioned tenant".to_owned(),
                adjudication: unprov_adj,
            }),
            Err(InventoryError::TenantNotFound(_))
        ));
        store.provision_tenant(&t_cap)?;
        // Empty authority set is rejected fail-closed
        let empty_adj = verify_authority_adjudication(
            &store,
            &t_cap,
            &board_set,
            root.clone(),
            "platform bootstrap validation check",
            now,
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t_cap.clone(),
                authorities: BTreeSet::new(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "empty authorities".to_owned(),
                adjudication: empty_adj,
            }),
            Err(InventoryError::InvalidField {
                field: "tenant_safety_authorities.authorities",
                ..
            })
        ));

        let mut max_authorities = BTreeSet::new();
        for i in 0..MAX_TENANT_SAFETY_AUTHORITIES {
            max_authorities.insert(principal(&format!("authority-{i:03}@hospital.example"))?);
        }
        // Exact ceiling succeeds cleanly on bootstrap
        bootstrap_authorities(
            &mut store,
            &t_cap,
            max_authorities.clone(),
            actor.clone(),
            now,
        )?;
        assert_eq!(
            store.tenant_safety_authorities(&t_cap)?.len(),
            MAX_TENANT_SAFETY_AUTHORITIES
        );
        // Exceeding ceiling by 1 fails closed
        let mut too_many_authorities = max_authorities;
        too_many_authorities.insert(principal("authority-overflow@hospital.example")?);
        let overflow_adj = verify_authority_adjudication(
            &store,
            &t_cap,
            &board_set,
            root.clone(),
            "platform bootstrap validation check",
            now,
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t_cap.clone(),
                authorities: too_many_authorities,
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "overflow".to_owned(),
                adjudication: overflow_adj,
            }),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.safety_authorities",
                ..
            })
        ));
        // Rotating to empty set is also rejected fail-closed
        let clear_adj = verify_authority_adjudication(
            &store,
            &t_cap,
            &board_set,
            root,
            "platform bootstrap validation check",
            now,
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t_cap.clone(),
                authorities: BTreeSet::new(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "cannot clear board".to_owned(),
                adjudication: clear_adj,
            }),
            Err(InventoryError::InvalidField {
                field: "tenant_safety_authorities.authorities",
                ..
            })
        ));

        for (id, cert) in [(&a1, "cert-adj-1"), (&a2, "cert-adj-2")] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: "Adjudication Target".to_owned(),
                hostname: None,
                aliases: vec![auth_alias(cert, now - 100, None)?],
                actor: actor.clone(),
                observed_at_unix: now - 50,
            })?;
        }

        let mut base_profile = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            owner.clone(),
        );
        base_profile
            .authorized_override_approvers
            .insert(delegate.clone());
        base_profile
            .authorized_service_health_issuers
            .insert(monitor_a.clone());
        base_profile
            .authorized_redundancy_issuers
            .insert(monitor_a.clone());
        base_profile.required_additional_sources.insert(
            "biomed-interlock".to_owned(),
            BTreeSet::from([monitor_a.clone()]),
        );

        // Canonical digest is deterministic and changes whenever ANY security-relevant field changes
        let base_digest = base_profile.canonical_digest()?;
        assert_eq!(base_digest, base_profile.canonical_digest()?);
        let mutations: Vec<DeviceSafetyProfile> = vec![
            {
                let mut p = base_profile.clone();
                p.criticality = DeviceCriticality::ClinicalLifeCritical;
                p
            },
            {
                let mut p = base_profile.clone();
                p.accountable_owner = outsider.clone();
                p
            },
            {
                let mut p = base_profile.clone();
                p.authorized_override_approvers.insert(outsider.clone());
                p
            },
            {
                let mut p = base_profile.clone();
                p.supported_paths.insert(ManagementPath::Ssh);
                p
            },
            {
                let mut p = base_profile.clone();
                p.permitted_intrusive_actions
                    .insert("service.restart".to_owned());
                p
            },
            {
                let mut p = base_profile.clone();
                p.vendor_excluded_actions
                    .insert("kernel.upgrade".to_owned());
                p
            },
            {
                let mut p = base_profile.clone();
                p.authorized_service_health_issuers
                    .insert(monitor_b.clone());
                p
            },
            {
                let mut p = base_profile.clone();
                p.authorized_redundancy_issuers.insert(monitor_b.clone());
                p
            },
            {
                let mut p = base_profile.clone();
                p.max_assertion_age_secs = 60;
                p
            },
            {
                let mut p = base_profile.clone();
                p.required_additional_sources
                    .insert("nurse-station".to_owned(), BTreeSet::from([monitor_b]));
                p
            },
        ];
        for mutated in &mutations {
            assert_ne!(mutated.canonical_digest()?, base_digest);
        }

        // VerifiedSafetyProfileAdjudication::verify enforces fields & cryptographic verifier
        let verifier = AcceptingSafetyProfileAdjudicationVerifier {
            expected_ref: "safety-adjudication-sig-test",
        };
        let valid_raw = SafetyProfileAdjudication {
            approval_id: "adj-base-01".to_owned(),
            tenant_id: t.clone(),
            asset_id: a1.clone(),
            previous_profile_revision: 0,
            previous_profile_digest: None,
            previous_criticality: DeviceCriticality::Unknown,
            proposed_criticality: DeviceCriticality::Standard,
            proposed_profile_digest: base_digest,
            approver: board_member.clone(),
            issued_at_unix: now,
            expires_at_unix: now + 300,
            justification: "board approved initial profile".to_owned(),
        };
        assert!(matches!(
            VerifiedSafetyProfileAdjudication::verify(
                SafetyProfileAdjudication {
                    tenant_id: nil_t,
                    ..valid_raw.clone()
                },
                "safety-adjudication-sig-test",
                &verifier,
            ),
            Err(InventoryError::NilTenant)
        ));
        assert!(matches!(
            VerifiedSafetyProfileAdjudication::verify(valid_raw.clone(), "   ", &verifier,),
            Err(InventoryError::InvalidField {
                field: "safety_profile_adjudication.auth_evidence_ref",
                ..
            })
        ));
        assert!(matches!(
            VerifiedSafetyProfileAdjudication::verify(
                valid_raw.clone(),
                "safety-adjudication-sig-test",
                &RejectingSafetyProfileAdjudicationVerifier,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        ));
        let verified = VerifiedSafetyProfileAdjudication::verify(
            valid_raw.clone(),
            "safety-adjudication-sig-test",
            &verifier,
        )?;
        assert_eq!(verified.adjudication(), &valid_raw);
        assert_eq!(verified.auth_evidence_ref(), "safety-adjudication-sig-test");

        // Initial profile creation rejected while tenant_safety_authorities is empty
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: base_profile.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "no board configured".to_owned(),
                adjudication: Some(verified),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Configure tenant safety authority -> board_member succeeds; outsider still rejected
        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([board_member.clone()]),
            actor.clone(),
            now,
        )?;
        assert_eq!(
            store.tenant_safety_authorities(&t)?,
            BTreeSet::from([board_member.clone()])
        );
        let outsider_adj = verify_profile_adjudication(
            &store,
            &base_profile,
            outsider.clone(),
            "unauthorized approval",
            now,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: base_profile.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "outsider initial approval".to_owned(),
                adjudication: Some(outsider_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Mismatched tenant_id, asset_id, previous_criticality, proposed_criticality, digest rejected
        let wrong_tenant_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t_b,
                ..valid_raw.clone()
            },
            "safety-adjudication-sig-test-wt",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: base_profile.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "wrong tenant adj".to_owned(),
                adjudication: Some(wrong_tenant_adj),
            }),
            Err(InventoryError::TenantMismatch)
        ));
        let wrong_asset_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                asset_id: a2,
                ..valid_raw.clone()
            },
            "safety-adjudication-sig-test-wa",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: base_profile.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "wrong asset adj".to_owned(),
                adjudication: Some(wrong_asset_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        let wrong_prev_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                previous_criticality: DeviceCriticality::Standard,
                ..valid_raw.clone()
            },
            "safety-adjudication-sig-test-wp",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: base_profile.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "wrong prev crit adj".to_owned(),
                adjudication: Some(wrong_prev_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        let wrong_prop_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                proposed_criticality: DeviceCriticality::BusinessCritical,
                ..valid_raw.clone()
            },
            "safety-adjudication-sig-test-wpr",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: base_profile.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "wrong proposed crit adj".to_owned(),
                adjudication: Some(wrong_prop_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        let mut tampered_profile = base_profile.clone();
        tampered_profile
            .permitted_intrusive_actions
            .insert("tampered.action".to_owned());
        let tampered_adj = VerifiedSafetyProfileAdjudication::verify(
            valid_raw.clone(),
            "safety-adjudication-sig-test-tamp",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: tampered_profile,
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "digest mismatch after signing".to_owned(),
                adjudication: Some(tampered_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Authorized board_member initial approval succeeds
        let initial_verified = VerifiedSafetyProfileAdjudication::verify(
            valid_raw,
            "safety-adjudication-sig-test-init",
            &verifier,
        )?;
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: base_profile.clone(),
            actor: actor.clone(),
            occurred_at_unix: now,
            reason: "authorized initial profile".to_owned(),
            adjudication: Some(initial_verified),
        })?;

        // On an existing profile, accountable_owner and authorized_override_approvers may approve
        // operational path expansion, while outsider is rejected and governance/criticality changes
        // strictly require a tenant safety authority.
        clock.set(now + 5);
        let mut expanded = base_profile.clone();
        expanded.supported_paths.insert(ManagementPath::Ssh);
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: expanded.clone(),
                actor: actor.clone(),
                occurred_at_unix: now + 5,
                reason: "outsider tries to weaken".to_owned(),
                adjudication: Some(verify_profile_adjudication(
                    &store,
                    &expanded,
                    outsider.clone(),
                    "outsider approval",
                    now + 5,
                )?),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: expanded.clone(),
            actor: actor.clone(),
            occurred_at_unix: now + 5,
            reason: "delegate authorizes ssh path".to_owned(),
            adjudication: Some(verify_profile_adjudication(
                &store,
                &expanded,
                delegate.clone(),
                "delegate signed ssh expansion",
                now + 5,
            )?),
        })?;

        // Owner/delegate CANNOT approve accountable_owner transfer (requires tenant safety authority)
        let mut transfer_owner = expanded.clone();
        transfer_owner.accountable_owner = outsider;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: transfer_owner.clone(),
                actor: actor.clone(),
                occurred_at_unix: now + 5,
                reason: "delegate cannot transfer accountable owner".to_owned(),
                adjudication: Some(verify_profile_adjudication(
                    &store,
                    &transfer_owner,
                    delegate,
                    "delegate unauthorized governance change",
                    now + 5,
                )?),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: transfer_owner.clone(),
                actor: actor.clone(),
                occurred_at_unix: now + 5,
                reason: "owner cannot transfer accountable owner".to_owned(),
                adjudication: Some(verify_profile_adjudication(
                    &store,
                    &transfer_owner,
                    owner.clone(),
                    "owner unauthorized governance change",
                    now + 5,
                )?),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        clock.set(now + 10);
        let mut expanded2 = expanded;
        expanded2.supported_paths.insert(ManagementPath::WinRm);
        let winrm_adj = verify_profile_adjudication(
            &store,
            &expanded2,
            owner,
            "owner signed winrm expansion",
            now + 10,
        )?;
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: expanded2,
            actor,
            occurred_at_unix: now + 10,
            reason: "owner authorizes winrm path".to_owned(),
            adjudication: Some(winrm_adj),
        })?;
        Ok(())
    }

    #[test]
    fn safety_profile_adjudication_lattice_and_weakening_guards_are_exhaustive() -> TestResult {
        // Exhaustive 7x7 criticality lattice check
        let all = [
            DeviceCriticality::Unknown,
            DeviceCriticality::Standard,
            DeviceCriticality::BusinessCritical,
            DeviceCriticality::ClinicalSupport,
            DeviceCriticality::ClinicalLifeCritical,
            DeviceCriticality::OtControl,
            DeviceCriticality::VendorManaged,
        ];
        for prev in all {
            for next in all {
                let expected_no_adjudication = prev == next
                    || matches!(next, DeviceCriticality::Unknown)
                    || (!prev.is_passive_only_default() && next.is_passive_only_default());
                assert_eq!(
                    criticality_change_requires_adjudication(prev, next),
                    !expected_no_adjudication,
                    "mismatch for transition {prev:?} -> {next:?}"
                );
            }
        }

        let t = tenant_a()?;
        let a1 = asset_id(0xF3)?;
        let owner = principal("owner@hospital.example")?;
        let owner2 = principal("owner-2@hospital.example")?;
        let delegate = principal("delegate@hospital.example")?;
        let monitor_a = principal("monitor-a@hospital.example")?;
        let monitor_b = principal("monitor-b@hospital.example")?;

        let mut base = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            owner.clone(),
        );
        base.authorized_override_approvers.insert(delegate.clone());
        base.authorized_service_health_issuers
            .insert(monitor_a.clone());
        base.authorized_redundancy_issuers.insert(monitor_a.clone());
        base.required_additional_sources.insert(
            "biomed-interlock".to_owned(),
            BTreeSet::from([monitor_a.clone(), monitor_b.clone()]),
        );

        // Initial creation (even to Unknown) ALWAYS requires adjudication (blocks 2-step escalation)
        let mut init_unknown = base.clone();
        init_unknown.criticality = DeviceCriticality::Unknown;
        assert!(safety_profile_update_requires_adjudication(
            None,
            &init_unknown
        ));

        // No-op does not require adjudication
        assert!(!safety_profile_update_requires_adjudication(
            Some(&base),
            &base
        ));

        // Every single weakening category MUST require adjudication
        let weakenings: Vec<(&str, DeviceSafetyProfile)> = vec![
            ("remove vendor exclusion", {
                let mut p = base.clone();
                p.vendor_excluded_actions.clear();
                p
            }),
            ("add permitted intrusive action", {
                let mut p = base.clone();
                p.permitted_intrusive_actions
                    .insert("reboot.graceful".to_owned());
                p
            }),
            ("add supported management path", {
                let mut p = base.clone();
                p.supported_paths.insert(ManagementPath::Ssh);
                p
            }),
            ("add service health issuer", {
                let mut p = base.clone();
                p.authorized_service_health_issuers
                    .insert(monitor_b.clone());
                p
            }),
            ("add redundancy issuer", {
                let mut p = base.clone();
                p.authorized_redundancy_issuers.insert(monitor_b.clone());
                p
            }),
            ("increase max_assertion_age_secs", {
                let mut p = base.clone();
                p.max_assertion_age_secs += 1;
                p
            }),
            ("remove required additional source", {
                let mut p = base.clone();
                p.required_additional_sources.clear();
                p
            }),
            ("add issuer to required additional source", {
                let mut p = base.clone();
                p.required_additional_sources.insert(
                    "biomed-interlock".to_owned(),
                    BTreeSet::from([monitor_a.clone(), monitor_b.clone(), owner2.clone()]),
                );
                p
            }),
            ("change accountable_owner", {
                let mut p = base.clone();
                p.accountable_owner = owner2;
                p
            }),
            ("add override approver", {
                let mut p = base.clone();
                p.authorized_override_approvers.insert(monitor_b.clone());
                p
            }),
            ("remove override approver", {
                let mut p = base.clone();
                p.authorized_override_approvers.remove(&delegate);
                p
            }),
        ];
        for (label, candidate) in &weakenings {
            assert!(
                safety_profile_update_requires_adjudication(Some(&base), candidate),
                "weakening '{label}' MUST require adjudication"
            );
        }

        // Every strictly tightening category MUST succeed without adjudication
        let tightenings: Vec<(&str, DeviceSafetyProfile)> = vec![
            ("add vendor exclusion", {
                let mut p = base.clone();
                p.vendor_excluded_actions.insert("bios.flash".to_owned());
                p
            }),
            ("remove permitted intrusive action", {
                let mut p = base.clone();
                p.permitted_intrusive_actions.remove("firmware.update");
                p
            }),
            ("remove supported path", {
                let mut p = base.clone();
                p.supported_paths.remove(&ManagementPath::VendorApi);
                p
            }),
            ("remove service health issuer", {
                let mut p = base.clone();
                p.authorized_service_health_issuers.clear();
                p
            }),
            ("remove redundancy issuer", {
                let mut p = base.clone();
                p.authorized_redundancy_issuers.clear();
                p
            }),
            ("decrease max_assertion_age_secs", {
                let mut p = base.clone();
                p.max_assertion_age_secs -= 1;
                p
            }),
            ("add new required additional source", {
                let mut p = base.clone();
                p.required_additional_sources.insert(
                    "pharmacy-gate".to_owned(),
                    BTreeSet::from([monitor_a.clone()]),
                );
                p
            }),
            ("narrow issuers on retained required additional source", {
                let mut p = base.clone();
                p.required_additional_sources
                    .insert("biomed-interlock".to_owned(), BTreeSet::from([monitor_a]));
                p
            }),
        ];
        for (label, candidate) in &tightenings {
            assert!(
                !safety_profile_update_requires_adjudication(Some(&base), candidate),
                "strict tightening '{label}' should not require adjudication"
            );
        }
        Ok(())
    }

    #[test]
    fn merge_adjudication_enforces_safety_profile_reconciliation_and_atomicity() -> TestResult {
        let t = tenant_a()?;
        let t_b = tenant_b()?;
        let a_std = asset_id(0xF4)?;
        let a_clin = asset_id(0xF5)?;
        let a_unprof = asset_id(0xF6)?;
        let a_stricter = asset_id(0xF7)?;
        let a_weaker = asset_id(0xF8)?;
        let actor = principal("ops-merge@hospital.example")?;
        let board = principal("safety-board@hospital.example")?;
        let owner = principal("owner@hospital.example")?;
        let outsider = principal("outsider@hospital.example")?;
        let now = 1_700_040_000u64;
        let (clock, mut store) = clocked_store(now);

        store.provision_tenant(&t)?;
        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([board.clone()]),
            actor.clone(),
            now,
        )?;
        for (id, cert) in [
            (&a_std, "cert-m-std"),
            (&a_clin, "cert-m-clin"),
            (&a_unprof, "cert-m-unprof"),
            (&a_stricter, "cert-m-stricter"),
            (&a_weaker, "cert-m-weaker"),
        ] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: id.clone(),
                display_name: "Merge Safety Host".to_owned(),
                hostname: None,
                aliases: vec![auth_alias(cert, now - 100, None)?],
                actor: actor.clone(),
                observed_at_unix: now - 50,
            })?;
        }

        let std_prof = sample_profile(
            t.clone(),
            a_std.clone(),
            DeviceCriticality::Standard,
            owner.clone(),
        );
        let clin_prof = sample_profile(
            t.clone(),
            a_clin.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner.clone(),
        );
        let mut stricter_prof = sample_profile(
            t.clone(),
            a_stricter.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner.clone(),
        );
        stricter_prof
            .vendor_excluded_actions
            .insert("kernel.reboot".to_owned());
        stricter_prof.max_assertion_age_secs = 120;
        let weaker_prof = sample_profile(
            t.clone(),
            a_weaker.clone(),
            DeviceCriticality::Standard,
            owner,
        );

        for p in [&std_prof, &clin_prof, &stricter_prof, &weaker_prof] {
            store.upsert_safety_profile(profile_update_request(
                &store,
                p.clone(),
                actor.clone(),
                now,
                Some(board.clone()),
            )?)?;
        }

        // 1. Retiring ClinicalLifeCritical (a_clin) into Standard (a_std) WITHOUT reconciliation fails closed
        clock.set(now + 10);
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a_std.clone(),
                retired_asset_ids: BTreeSet::from([a_clin.clone()]),
                carry_aliases: true,
                actor: actor.clone(),
                occurred_at_unix: now + 10,
                reason: "unsafe clinical into standard merge".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        // Both assets remain untouched
        assert_eq!(
            store
                .get_asset(&t, &a_clin)?
                .ok_or("missing a_clin")?
                .lifecycle_state,
            AssetLifecycleState::Active
        );

        // 2. Retiring unprofiled (a_unprof) into Standard (a_std) WITHOUT reconciliation fails closed
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a_std.clone(),
                retired_asset_ids: BTreeSet::from([a_unprof.clone()]),
                carry_aliases: true,
                actor: actor.clone(),
                occurred_at_unix: now + 10,
                reason: "unprofiled into standard without reconciliation".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // 3. Merging weaker retired (a_weaker) into strictly tighter survivor (a_stricter) SUCCEEDS without reconciliation
        clock.set(now + 12);
        let merged_strict = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_stricter.clone(),
            retired_asset_ids: BTreeSet::from([a_weaker.clone()]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 12,
            reason: "stricter survivor dominates weaker retired asset".to_owned(),
            safety_reconciliation: None,
        })?;
        assert_eq!(merged_strict.asset_id, a_stricter);
        assert_eq!(
            store
                .get_asset(&t, &a_weaker)?
                .ok_or("missing a_weaker")?
                .lifecycle_state,
            AssetLifecycleState::Retired
        );

        // 4. Invalid MergeSafetyReconciliation cases fail closed
        clock.set(now + 15);
        let mut wrong_tenant_prof = std_prof.clone();
        wrong_tenant_prof.tenant_id = t_b;
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a_std.clone(),
                retired_asset_ids: BTreeSet::from([a_clin.clone()]),
                carry_aliases: true,
                actor: actor.clone(),
                occurred_at_unix: now + 15,
                reason: "wrong tenant in reconciliation".to_owned(),
                safety_reconciliation: Some(MergeSafetyReconciliation {
                    reconciled_profile: wrong_tenant_prof,
                    adjudications: Vec::new(),
                }),
            }),
            Err(InventoryError::TenantMismatch)
        ));

        let mut wrong_asset_prof = std_prof.clone();
        wrong_asset_prof.asset_id = a_clin.clone();
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a_std.clone(),
                retired_asset_ids: BTreeSet::from([a_clin.clone()]),
                carry_aliases: true,
                actor: actor.clone(),
                occurred_at_unix: now + 15,
                reason: "wrong survivor asset id in reconciliation".to_owned(),
                safety_reconciliation: Some(MergeSafetyReconciliation {
                    reconciled_profile: wrong_asset_prof,
                    adjudications: Vec::new(),
                }),
            }),
            Err(InventoryError::InvalidField {
                field: "merge.safety_reconciliation.reconciled_profile.asset_id",
                ..
            })
        ));

        // Extraneous asset_id adjudication rejected
        let clin_adj_extra = verify_profile_adjudication_for_store(
            &store,
            &std_prof,
            a_clin.clone(),
            board.clone(),
            "board approved clinical->standard merge reconciliation",
            now + 15,
        )?;
        let extra_adj = verify_profile_adjudication_for_store(
            &store,
            &std_prof,
            a_unprof.clone(),
            board.clone(),
            "uninvolved asset",
            now + 15,
        )?;
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a_std.clone(),
                retired_asset_ids: BTreeSet::from([a_clin.clone()]),
                carry_aliases: true,
                actor: actor.clone(),
                occurred_at_unix: now + 15,
                reason: "extraneous adjudication".to_owned(),
                safety_reconciliation: Some(MergeSafetyReconciliation {
                    reconciled_profile: std_prof.clone(),
                    adjudications: vec![clin_adj_extra, extra_adj],
                }),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Duplicate asset_id adjudication rejected
        let clin_adj_dup1 = verify_profile_adjudication_for_store(
            &store,
            &std_prof,
            a_clin.clone(),
            board.clone(),
            "dup 1",
            now + 15,
        )?;
        let clin_adj_dup2 = verify_profile_adjudication_for_store(
            &store,
            &std_prof,
            a_clin.clone(),
            board.clone(),
            "dup 2",
            now + 15,
        )?;
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a_std.clone(),
                retired_asset_ids: BTreeSet::from([a_clin.clone()]),
                carry_aliases: true,
                actor: actor.clone(),
                occurred_at_unix: now + 15,
                reason: "duplicate adjudication".to_owned(),
                safety_reconciliation: Some(MergeSafetyReconciliation {
                    reconciled_profile: std_prof.clone(),
                    adjudications: vec![clin_adj_dup1, clin_adj_dup2],
                }),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Unauthorized approver rejected
        let unauth_clin_adj = verify_profile_adjudication_for_store(
            &store,
            &std_prof,
            a_clin.clone(),
            outsider,
            "outsider merge approval",
            now + 15,
        )?;
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a_std.clone(),
                retired_asset_ids: BTreeSet::from([a_clin.clone()]),
                carry_aliases: true,
                actor: actor.clone(),
                occurred_at_unix: now + 15,
                reason: "unauthorized merge adjudication".to_owned(),
                safety_reconciliation: Some(MergeSafetyReconciliation {
                    reconciled_profile: std_prof.clone(),
                    adjudications: vec![unauth_clin_adj],
                }),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Missing adjudication for a_clin when reconciled_profile is Standard fails closed
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a_std.clone(),
                retired_asset_ids: BTreeSet::from([a_clin.clone()]),
                carry_aliases: true,
                actor: actor.clone(),
                occurred_at_unix: now + 15,
                reason: "missing clinical adjudication".to_owned(),
                safety_reconciliation: Some(MergeSafetyReconciliation {
                    reconciled_profile: std_prof.clone(),
                    adjudications: Vec::new(),
                }),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // 5. Valid MergeSafetyReconciliation with board adjudication succeeds and emits SafetyProfileChanged + AssetIdentityMerged
        clock.set(now + 20);
        let clin_adj = verify_profile_adjudication_for_store(
            &store,
            &std_prof,
            a_clin.clone(),
            board.clone(),
            "board approved clinical->standard merge reconciliation",
            now + 20,
        )?;
        let _ = store.drain_outbox(&t)?;
        let merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_std.clone(),
            retired_asset_ids: BTreeSet::from([a_clin]),
            carry_aliases: true,
            actor: actor.clone(),
            occurred_at_unix: now + 20,
            reason: "verified clinical decommission merge".to_owned(),
            safety_reconciliation: Some(MergeSafetyReconciliation {
                reconciled_profile: std_prof.clone(),
                adjudications: vec![clin_adj],
            }),
        })?;
        assert_eq!(merged.asset_id, a_std);
        assert_eq!(
            store.get_safety_profile(&t, &a_std)?,
            Some(std_prof.clone())
        );
        let events = store.drain_outbox(&t)?;
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::SafetyProfileChanged)
        );
        assert!(
            events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetIdentityMerged)
        );

        // 6. History capacity pre-check prevents partial mutation when survivor needs 2 history slots (SafetyProfileUpdated + Merged)
        let mut p_fill = std_prof;
        while store.identity_history(&t, &a_std)?.len() < MAX_HISTORY_PER_ASSET - 1 {
            let step = u64::try_from(store.identity_history(&t, &a_std)?.len())?;
            let ts = now + 30 + step;
            clock.set(ts);
            let adj = if p_fill.supported_paths.contains(&ManagementPath::Ssh) {
                p_fill.supported_paths.remove(&ManagementPath::Ssh);
                None
            } else {
                p_fill.supported_paths.insert(ManagementPath::Ssh);
                Some(verify_profile_adjudication(
                    &store,
                    &p_fill,
                    board.clone(),
                    "fill history",
                    ts,
                )?)
            };
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: p_fill.clone(),
                actor: actor.clone(),
                occurred_at_unix: ts,
                reason: "fill history".to_owned(),
                adjudication: adj,
            })?;
        }
        // 6. Ring-buffer history allows merge with 2 history writes (SafetyProfileUpdated + Merged)
        //    to succeed cleanly at MAX_HISTORY_PER_ASSET - 1 while advancing evicted floor by 1
        assert_eq!(
            store.identity_history(&t, &a_std)?.len(),
            MAX_HISTORY_PER_ASSET - 1
        );
        assert_eq!(store.identity_history_evicted_floor(&t, &a_std)?, None);
        let first_std_hist_seq = store.identity_history(&t, &a_std)?[0].event_seq;
        clock.set(now + 500);
        let unprof_adj = verify_profile_adjudication_for_store(
            &store,
            &p_fill,
            a_unprof.clone(),
            board,
            "approve unprofiled merge",
            now + 500,
        )?;
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a_std.clone(),
            retired_asset_ids: BTreeSet::from([a_unprof.clone()]),
            carry_aliases: false,
            actor,
            occurred_at_unix: now + 500,
            reason: "ring-buffer merge".to_owned(),
            safety_reconciliation: Some(MergeSafetyReconciliation {
                reconciled_profile: p_fill,
                adjudications: vec![unprof_adj],
            }),
        })?;
        assert_eq!(
            store.identity_history(&t, &a_std)?.len(),
            MAX_HISTORY_PER_ASSET
        );
        assert_eq!(
            store.identity_history_evicted_floor(&t, &a_std)?,
            Some(first_std_hist_seq)
        );
        assert_eq!(
            store
                .get_asset(&t, &a_unprof)?
                .ok_or("missing a_unprof")?
                .lifecycle_state,
            AssetLifecycleState::Retired
        );
        Ok(())
    }

    #[test]
    fn authenticated_snapshot_rejects_future_skew_at_authentication_boundary() -> TestResult {
        let t = tenant_a()?;
        let a1 = asset_id(0xF9)?;
        let base = 1_797_070_000u64;
        let auth = AcceptingSnapshotAuthenticator {
            expected_ref: "mtls-skew-test",
        };

        // Exact skew boundary (+300s) is accepted and records authenticated_at_unix
        let boundary_snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-skew-boundary",
            "2026-12-12T10:11:40Z",
            base + MAX_SNAPSHOT_CLOCK_SKEW_SECS,
            "linux",
            Vec::new(),
        )?;
        let verified = AuthenticatedSnapshot::authenticate_at(
            boundary_snap,
            SnapshotAuthStatus::Verified {
                auth_evidence_ref: "mtls-skew-test".to_owned(),
            },
            &auth,
            base,
        )?;
        assert_eq!(verified.authenticated_at_unix(), base);

        // Future timestamp (+301s) is rejected directly at authentication time before any downstream use
        let future_snap = sample_snapshot(
            t,
            a1,
            "snap-skew-future",
            "2026-12-12T10:11:41Z",
            base + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1,
            "linux",
            Vec::new(),
        )?;
        assert!(matches!(
            AuthenticatedSnapshot::authenticate_at(
                future_snap,
                SnapshotAuthStatus::Verified {
                    auth_evidence_ref: "mtls-skew-test".to_owned(),
                },
                &auth,
                base,
            ),
            Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn adjudication_single_use_ttl_revision_digest_and_batch_replay_enforced() -> TestResult {
        let now = 1_700_080_000u64;
        let (clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let owner = principal("owner@hospital.example")?;
        let board = principal("safety-board@hospital.example")?;
        let a1 = asset_id(0xE1)?;
        let a2 = asset_id(0xE2)?;
        let a3 = asset_id(0xE3)?;

        store.provision_tenant(&t)?;
        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([board.clone()]),
            actor.clone(),
            now,
        )?;

        for (aid, fqdn) in [
            (a1.clone(), "adj-replay-1.hospital.example"),
            (a2.clone(), "adj-replay-2.hospital.example"),
            (a3.clone(), "adj-replay-3.hospital.example"),
        ] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: aid,
                display_name: fqdn.to_owned(),
                hostname: Some(fqdn.to_owned()),
                aliases: vec![auth_alias_for(&t, fqdn, now - 60, None)?],
                actor: actor.clone(),
                observed_at_unix: now,
            })?;
        }

        let verifier = AcceptingSafetyProfileAdjudicationVerifier {
            expected_ref: "safety-adjudication-sig-",
        };

        let p1 = sample_profile(t.clone(), a1.clone(), DeviceCriticality::Standard, owner);
        let p1_digest = p1.canonical_digest()?;

        // 1. Over-TTL adjudication fails at verify() boundary
        assert!(matches!(
            VerifiedSafetyProfileAdjudication::verify(
                SafetyProfileAdjudication {
                    tenant_id: t.clone(),
                    asset_id: a1.clone(),
                    approval_id: "adj-over-ttl".to_owned(),
                    previous_profile_revision: 0,
                    previous_profile_digest: None,
                    previous_criticality: DeviceCriticality::Unknown,
                    proposed_criticality: DeviceCriticality::Standard,
                    proposed_profile_digest: p1_digest,
                    approver: board.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS + 1,
                    justification: "too long ttl".to_owned(),
                },
                "safety-adjudication-sig-over-ttl",
                &verifier,
            ),
            Err(InventoryError::InvalidField {
                field: "safety_profile_adjudication.expires_at_unix",
                ..
            })
        ));

        // 2. Expired adjudication and future-issued adjudication fail closed
        let expired_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "adj-expired".to_owned(),
                previous_profile_revision: 0,
                previous_profile_digest: None,
                previous_criticality: DeviceCriticality::Unknown,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1_digest,
                approver: board.clone(),
                issued_at_unix: now - 200,
                expires_at_unix: now - 1,
                justification: "expired".to_owned(),
            },
            "safety-adjudication-sig-expired",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: p1.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "expired adjudication".to_owned(),
                adjudication: Some(expired_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let future_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "adj-future".to_owned(),
                previous_profile_revision: 0,
                previous_profile_digest: None,
                previous_criticality: DeviceCriticality::Unknown,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1_digest,
                approver: board.clone(),
                issued_at_unix: now + 10,
                expires_at_unix: now + 100,
                justification: "future issued".to_owned(),
            },
            "safety-adjudication-sig-future",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: p1.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "future issued".to_owned(),
                adjudication: Some(future_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // 3. Valid initial creation consumes approval_id and auth_evidence_ref
        let first_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "adj-single-use-1".to_owned(),
                previous_profile_revision: 0,
                previous_profile_digest: None,
                previous_criticality: DeviceCriticality::Unknown,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1_digest,
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "initial standard profile".to_owned(),
            },
            "safety-adjudication-sig-single-use-1",
            &verifier,
        )?;
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p1.clone(),
            actor: actor.clone(),
            occurred_at_unix: now,
            reason: "initial profile".to_owned(),
            adjudication: Some(first_adj),
        })?;
        assert_eq!(store.safety_profile_revision(&t, &a1)?, 1);

        // 4. Stale previous_profile_revision and mismatched previous_profile_digest fail closed
        let mut p1_relaxed = p1.clone();
        p1_relaxed
            .permitted_intrusive_actions
            .insert("service.restart".to_owned());
        let p1_relaxed_digest = p1_relaxed.canonical_digest()?;

        // Revision 0 with Some(digest) fails at verify() boundary
        assert!(matches!(
            VerifiedSafetyProfileAdjudication::verify(
                SafetyProfileAdjudication {
                    tenant_id: t.clone(),
                    asset_id: a1.clone(),
                    approval_id: "adj-rev0-with-digest".to_owned(),
                    previous_profile_revision: 0,
                    previous_profile_digest: Some(p1_digest),
                    previous_criticality: DeviceCriticality::Standard,
                    proposed_criticality: DeviceCriticality::Standard,
                    proposed_profile_digest: p1_relaxed_digest,
                    approver: board.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 300,
                    justification: "invalid rev0 digest".to_owned(),
                },
                "safety-adjudication-sig-rev0-digest",
                &verifier,
            ),
            Err(InventoryError::InvalidField {
                field: "safety_profile_adjudication.previous_profile_revision",
                ..
            })
        ));

        let stale_rev_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "adj-stale-rev".to_owned(),
                previous_profile_revision: 0,
                previous_profile_digest: None,
                previous_criticality: DeviceCriticality::Standard,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1_relaxed_digest,
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "stale rev".to_owned(),
            },
            "safety-adjudication-sig-stale-rev",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: p1_relaxed.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "stale revision".to_owned(),
                adjudication: Some(stale_rev_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let wrong_prev_digest_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "adj-wrong-prev-digest".to_owned(),
                previous_profile_revision: 1,
                previous_profile_digest: Some(Sha256Digest::from_bytes([0x99; 32])),
                previous_criticality: DeviceCriticality::Standard,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1_relaxed_digest,
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "wrong prev digest".to_owned(),
            },
            "safety-adjudication-sig-wrong-prev-digest",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: p1_relaxed.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "wrong prev digest".to_owned(),
                adjudication: Some(wrong_prev_digest_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // 5. Replaying consumed approval_id or consumed auth_evidence_ref fails closed
        let replay_id_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "adj-single-use-1".to_owned(),
                previous_profile_revision: 1,
                previous_profile_digest: Some(p1_digest),
                previous_criticality: DeviceCriticality::Standard,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1_relaxed_digest,
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "replay id".to_owned(),
            },
            "safety-adjudication-sig-fresh-ref",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: p1_relaxed.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "replay approval id".to_owned(),
                adjudication: Some(replay_id_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let replay_ref_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "adj-fresh-id".to_owned(),
                previous_profile_revision: 1,
                previous_profile_digest: Some(p1_digest),
                previous_criticality: DeviceCriticality::Standard,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1_relaxed_digest,
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "replay sig ref".to_owned(),
            },
            "safety-adjudication-sig-single-use-1",
            &verifier,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: p1_relaxed,
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "replay auth ref".to_owned(),
                adjudication: Some(replay_ref_adj),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // 6. Intra-batch duplicate approval_id in MergeSafetyReconciliation fails closed
        clock.advance(5);
        let t_merge = clock.now_unix();
        let dup_a2 = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a2.clone(),
                approval_id: "adj-batch-dup".to_owned(),
                previous_profile_revision: 0,
                previous_profile_digest: None,
                previous_criticality: DeviceCriticality::Unknown,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1.canonical_digest()?,
                approver: board.clone(),
                issued_at_unix: t_merge,
                expires_at_unix: t_merge + 300,
                justification: "batch dup 1".to_owned(),
            },
            "safety-adjudication-sig-batch-1",
            &verifier,
        )?;
        let dup_a3 = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a3.clone(),
                approval_id: "adj-batch-dup".to_owned(),
                previous_profile_revision: 0,
                previous_profile_digest: None,
                previous_criticality: DeviceCriticality::Unknown,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1.canonical_digest()?,
                approver: board,
                issued_at_unix: t_merge,
                expires_at_unix: t_merge + 300,
                justification: "batch dup 2".to_owned(),
            },
            "safety-adjudication-sig-batch-2",
            &verifier,
        )?;
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t,
                survivor_asset_id: a1,
                retired_asset_ids: BTreeSet::from([a2, a3]),
                carry_aliases: false,
                actor,
                occurred_at_unix: t_merge,
                reason: "intra-batch duplicate approval id".to_owned(),
                safety_reconciliation: Some(MergeSafetyReconciliation {
                    reconciled_profile: p1,
                    adjudications: vec![dup_a2, dup_a3],
                }),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        Ok(())
    }

    #[test]
    fn tenant_authority_governance_rotation_and_audit_history() -> TestResult {
        let now = 1_700_081_000u64;
        let (clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let owner = principal("owner@hospital.example")?;
        let board_1 = principal("board-1@hospital.example")?;
        let board_2 = principal("board-2@hospital.example")?;
        let local_approver = principal("local-approver@hospital.example")?;
        let issuer_1 = principal("his-1@hospital.example")?;
        let issuer_2 = principal("his-2@hospital.example")?;
        let a1 = asset_id(0xE4)?;

        let root = platform_root_authority()?;
        let board_1_set = BTreeSet::from([board_1.clone()]);
        // Unprovisioned tenant fails closed on authority bootstrap
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: board_1_set.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "unprovisioned bootstrap".to_owned(),
                adjudication: verify_authority_adjudication(
                    &store,
                    &t,
                    &board_1_set,
                    root.clone(),
                    "unprovisioned bootstrap",
                    now,
                )?,
            }),
            Err(InventoryError::TenantNotFound(_))
        ));

        store.provision_tenant(&t)?;
        // Empty bootstrap fails closed
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: BTreeSet::new(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "empty bootstrap".to_owned(),
                adjudication: verify_authority_adjudication(
                    &store,
                    &t,
                    &board_1_set,
                    root.clone(),
                    "empty bootstrap",
                    now,
                )?,
            }),
            Err(InventoryError::InvalidField {
                field: "tenant_safety_authorities.authorities",
                ..
            })
        ));

        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([board_1.clone()]),
            actor.clone(),
            now,
        )?;
        assert_eq!(store.tenant_safety_authorities_revision(&t)?, 1);
        assert_eq!(store.tenant_safety_authority_history(&t)?.len(), 1);
        let boot_events = store.drain_outbox(&t)?;
        assert!(
            boot_events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::SafetyAuthoritiesChanged)
        );

        // Post-bootstrap mutation approved by an unauthorized principal (even platform root) fails closed
        let unauthorized_rot_adj = verify_authority_adjudication(
            &store,
            &t,
            &BTreeSet::from([board_1.clone(), board_2.clone()]),
            root.clone(),
            "platform root cannot rotate post-bootstrap",
            now,
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: BTreeSet::from([board_1.clone(), board_2.clone()]),
                actor: actor.clone(),
                occurred_at_unix: now + 1,
                reason: "unauthorized post-bootstrap rotation".to_owned(),
                adjudication: unauthorized_rot_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Rejected authority adjudication signature fails closed at verify() boundary
        assert!(matches!(
            VerifiedTenantSafetyAuthorityAdjudication::verify(
                TenantSafetyAuthorityAdjudication {
                    tenant_id: t.clone(),
                    approval_id: "adj-auth-rejected".to_owned(),
                    previous_authorities_revision: 1,
                    previous_authorities_digest: canonical_safety_authorities_digest(
                        &t,
                        &BTreeSet::from([board_1.clone()]),
                    )?,
                    proposed_authorities_digest: canonical_safety_authorities_digest(
                        &t,
                        &BTreeSet::from([board_1.clone(), board_2.clone()]),
                    )?,
                    approver: board_1.clone(),
                    issued_at_unix: now + 1,
                    expires_at_unix: now + 301,
                    justification: "invalid signature".to_owned(),
                },
                "safety-adjudication-sig-invalid",
                &RejectingTenantSafetyAuthorityAdjudicationVerifier,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        ));

        // Self-approval by actor == approver fails closed
        clock.set(now + 10);
        let self_adj = verify_authority_adjudication(
            &store,
            &t,
            &BTreeSet::from([board_1.clone(), board_2.clone()]),
            board_1.clone(),
            "self approve",
            now + 10,
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: BTreeSet::from([board_1.clone(), board_2.clone()]),
                actor: board_1.clone(),
                occurred_at_unix: now + 10,
                reason: "self rotation".to_owned(),
                adjudication: self_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Valid independent rotation advances revision, records history, and emits outbox event
        rotate_authorities(
            &mut store,
            &t,
            BTreeSet::from([board_1.clone(), board_2.clone()]),
            actor.clone(),
            board_1.clone(),
            now + 10,
        )?;
        assert_eq!(store.tenant_safety_authorities_revision(&t)?, 2);
        let hist = store.tenant_safety_authority_history(&t)?;
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].revision, 1);
        assert_eq!(hist[0].approver, root);
        assert_eq!(hist[1].revision, 2);
        assert_eq!(hist[1].approver, board_1);
        let rot_events = store.drain_outbox(&t)?;
        assert!(
            rot_events
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::SafetyAuthoritiesChanged)
        );

        // Asset-local override approver cannot approve governance field changes on DeviceSafetyProfile
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "gov-asset".to_owned(),
            hostname: Some("gov-asset.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-gov-asset", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now + 10,
        })?;
        let mut prof = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::ClinicalSupport,
            owner,
        );
        prof.authorized_service_health_issuers.insert(issuer_1);
        prof.authorized_override_approvers
            .insert(local_approver.clone());
        let create_req = profile_update_request(
            &store,
            prof.clone(),
            actor.clone(),
            now + 10,
            Some(board_2.clone()),
        )?;
        store.upsert_safety_profile(create_req)?;

        // Changing governance principals (authorized_override_approvers) requires a tenant
        // authority, NOT a per-asset local_approver
        prof.authorized_override_approvers.insert(issuer_2);
        assert!(safety_profile_update_requires_tenant_authority(
            store.get_safety_profile(&t, &a1)?.as_ref(),
            &prof
        ));
        let local_req = profile_update_request(
            &store,
            prof.clone(),
            actor.clone(),
            now + 10,
            Some(local_approver),
        )?;
        assert!(matches!(
            store.upsert_safety_profile(local_req),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let board_req = profile_update_request(&store, prof, actor, now + 10, Some(board_2))?;
        store.upsert_safety_profile(board_req)?;
        assert_eq!(store.safety_profile_revision(&t, &a1)?, 2);
        Ok(())
    }

    #[test]
    fn trusted_clock_enforces_future_skew_across_mutations_and_ingests() -> TestResult {
        let now = 1_700_000_000u64;
        let (_clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let board = principal("board@hospital.example")?;
        let a1 = asset_id(0xE5)?;

        assert!(SystemTrustedClock.now_unix() > 0);
        assert_eq!(store.trusted_now_unix(), now);

        // Future-skewed asset registration is rejected
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: a1.clone(),
                display_name: "skew-asset".to_owned(),
                hostname: Some("skew-asset.hospital.example".to_owned()),
                aliases: vec![auth_alias_for(&t, "ek-skew-asset", now, None)?],
                actor: actor.clone(),
                observed_at_unix: now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1,
            }),
            Err(InventoryError::InvalidField {
                field: "observation.observed_at_unix",
                ..
            })
        ));

        // Within skew succeeds
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "skew-asset".to_owned(),
            hostname: Some("skew-asset.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-skew-asset", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;

        // Future-skewed authority bootstrap rejected
        let skew_board = BTreeSet::from([board]);
        let skew_adj = verify_authority_adjudication(
            &store,
            &t,
            &skew_board,
            platform_root_authority()?,
            "future skewed authority bootstrap",
            now,
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: skew_board,
                actor,
                occurred_at_unix: now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1,
                reason: "future skewed authority bootstrap".to_owned(),
                adjudication: skew_adj,
            }),
            Err(InventoryError::InvalidField {
                field: "tenant_safety_authorities.occurred_at_unix",
                ..
            })
        ));

        // Snapshot authenticated with future timestamp relative to store trusted clock fails closed
        let snap = sample_snapshot(
            t,
            a1,
            "snap-skew-store",
            "2023-11-14T22:18:25Z",
            now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 5,
            "linux",
            Vec::new(),
        )?;
        let auth = AcceptingSnapshotAuthenticator {
            expected_ref: "mtls-test-session",
        };
        let verified_ahead = AuthenticatedSnapshot::authenticate_at(
            snap,
            SnapshotAuthStatus::Verified {
                auth_evidence_ref: "mtls-test-session".to_owned(),
            },
            &auth,
            now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 5,
        )?;
        assert!(matches!(
            store.ingest_snapshot(verified_ahead),
            Err(InventoryError::InvalidField {
                field: "snapshot.collected_at_unix",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn query_outbox_isolation_incremental_rel_index_and_merge_edge_rewrite() -> TestResult {
        let now = 1_700_083_000u64;
        let (_clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let a1 = asset_id(0xE6)?;
        let a2 = asset_id(0xE7)?;
        let a3 = asset_id(0xE8)?;

        for (aid, name) in [
            (a1.clone(), "rel-a1.hospital.example"),
            (a2.clone(), "rel-a2.hospital.example"),
            (a3.clone(), "rel-a3.hospital.example"),
        ] {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: aid,
                display_name: name.to_owned(),
                hostname: Some(name.to_owned()),
                aliases: vec![auth_alias_for(&t, name, now - 60, None)?],
                actor: actor.clone(),
                observed_at_unix: now,
            })?;
        }
        let _ = store.drain_outbox(&t)?;

        // Edge between a2 -> a1 (will become a1 -> a1 self-loop on merge and be dropped)
        // Edge between a2 -> a3 (will rewrite to a1 -> a3 on merge)
        // Edge between a1 -> a3 of same kind (will dedup with rewritten a2 -> a3)
        // Distinct edge a2 -> a3 of Runs (will survive on a1 and update incremental index)
        let make_edge =
            |id: &str, src: AssetId, dst: AssetId, kind: RelationshipKind| Relationship {
                tenant_id: t.clone(),
                edge_id: id.to_owned(),
                kind,
                source: RelationshipEndpoint::Asset(src),
                target: RelationshipEndpoint::Asset(dst),
                evidence_refs: BTreeSet::from(["ev-rel".to_owned()]),
                observed_at_unix: now,
            };
        store.add_relationship(make_edge(
            "edge-selfloop",
            a2.clone(),
            a1.clone(),
            RelationshipKind::DependsOn,
        ))?;
        store.add_relationship(make_edge(
            "edge-dup-a",
            a1.clone(),
            a3.clone(),
            RelationshipKind::DependsOn,
        ))?;
        store.add_relationship(make_edge(
            "edge-dup-b",
            a2.clone(),
            a3.clone(),
            RelationshipKind::DependsOn,
        ))?;
        store.add_relationship(make_edge(
            "edge-runs",
            a2.clone(),
            a3.clone(),
            RelationshipKind::Runs,
        ))?;

        let std_limits = QueryGovernorLimits {
            max_nodes_scanned: 100,
            max_results: 100,
            max_predicate_depth: 8,
            max_predicate_nodes: 32,
            max_wall_clock_ms: 5_000,
        };
        let query_runs = SavedQuery {
            tenant_id: t.clone(),
            query_id: "q-runs".to_owned(),
            name: "assets participating in runs edges".to_owned(),
            predicate: QueryPredicate::HasRelationshipKind(RelationshipKind::Runs),
            limits: std_limits,
        };
        let before_merge = store.run_saved_query(&query_runs, 3_600)?;
        assert_eq!(before_merge.asset_ids, vec![a2.clone(), a3.clone()]);

        // Merge a2 into survivor a1: edges rewrite atomically, self-loop drops, duplicate dedups
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2.clone()]),
            carry_aliases: false,
            actor: actor.clone(),
            occurred_at_unix: now + 5,
            reason: "merge with edge rewrite".to_owned(),
            safety_reconciliation: None,
        })?;

        let rels_after = store.list_relationships(&t)?;
        assert_eq!(rels_after.len(), 2);
        assert!(rels_after.iter().all(|r| r.source != r.target));

        let after_merge = store.run_saved_query(&query_runs, 3_600)?;
        assert_eq!(after_merge.asset_ids, vec![a1, a3.clone()]);

        // Retired endpoint is rejected on new add_relationship
        assert!(matches!(
            store.add_relationship(make_edge(
                "edge-retired-endpoint",
                a2,
                a3,
                RelationshipKind::DependsOn,
            )),
            Err(InventoryError::AssetInactive(_))
        ));

        // Exhausting query_outbox sets outbox_event_emitted == false without starving mutations
        let _ = store.drain_outbox(&t)?;
        for _ in 0..MAX_QUERY_OUTBOX_EVENTS_PER_TENANT {
            let res = store.run_saved_query(&query_runs, 3_600)?;
            assert!(res.outbox_event_emitted);
        }
        let saturated = store.run_saved_query(&query_runs, 3_600)?;
        assert!(!saturated.outbox_event_emitted);

        // Mutation still succeeds and emits into the primary mutation outbox
        let a4 = asset_id(0xE9)?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a4,
            display_name: "unstarved".to_owned(),
            hostname: Some("unstarved.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-unstarved", now, None)?],
            actor,
            observed_at_unix: now + 10,
        })?;
        let drained = store.drain_outbox(&t)?;
        assert!(
            drained
                .iter()
                .any(|e| e.kind == InventoryDomainEventKind::AssetObserved)
        );
        Ok(())
    }

    #[test]
    fn zero_match_wall_clock_budget_and_long_snapshot_evidence_id_and_alias_overlap() -> TestResult
    {
        let now = 1_700_000_000u64;
        let (_clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let a1 = asset_id(0xEA)?;
        let a2 = asset_id(0xEB)?;

        // 1. Overlapping authoritative alias windows rejected; strictly disjoint windows accepted
        let make_windowed_alias =
            |from: u64,
             until: u64|
             -> Result<VerifiedExternalIdAlias, Box<dyn std::error::Error>> {
                auth_alias_for(&t, "ek-window-shared", from, Some(until))
            };
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "win-1".to_owned(),
            hostname: Some("win-1.hospital.example".to_owned()),
            aliases: vec![make_windowed_alias(now - 500, now - 100)?],
            actor: actor.clone(),
            observed_at_unix: now - 200,
        })?;
        // Observed after a1's alias window [now - 500, now - 100] expired so it cannot correlate
        // to a1, yet its own window [now - 200, now] overlaps a1's historical claim and fails closed.
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: a2.clone(),
                display_name: "win-2".to_owned(),
                hostname: Some("win-2.hospital.example".to_owned()),
                aliases: vec![make_windowed_alias(now - 200, now)?],
                actor: actor.clone(),
                observed_at_unix: now - 50,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        // Adjacent half-open interval [now - 100, now + 10) does not overlap [now - 500, now - 100)
        // and is active at observed_at_unix == now.
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "win-2".to_owned(),
            hostname: Some("win-2.hospital.example".to_owned()),
            aliases: vec![make_windowed_alias(now - 100, now + 10)?],
            actor,
            observed_at_unix: now,
        })?;

        // 2. Zero-match saved query and dynamic group still enforce wall-clock budget
        let tight_limits = QueryGovernorLimits {
            max_nodes_scanned: 100,
            max_results: 100,
            max_predicate_depth: 8,
            max_predicate_nodes: 32,
            max_wall_clock_ms: 10,
        };
        let never_match_query = SavedQuery {
            tenant_id: t.clone(),
            query_id: "q-never-match".to_owned(),
            name: "never matching os".to_owned(),
            predicate: QueryPredicate::OsFamilyEquals("nonexistent-os".to_owned()),
            limits: tight_limits,
        };
        let expired_meter = || Duration::from_millis(50);
        assert!(matches!(
            store.run_saved_query_with_clock(&never_match_query, 3_600, expired_meter),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "wall_clock_ms",
                ..
            })
        ));
        let never_match_group = DynamicGroup {
            tenant_id: t.clone(),
            group_id: "g-never-match".to_owned(),
            name: "never matching group".to_owned(),
            predicate: QueryPredicate::OsFamilyEquals("nonexistent-os".to_owned()),
            limits: tight_limits,
            purpose: GroupPurpose::PassiveObservation,
        };
        assert!(matches!(
            store.evaluate_group_with_clock(
                &never_match_group,
                &BTreeSet::new(),
                3_600,
                expired_meter
            ),
            Err(InventoryError::QueryGovernorExceeded {
                metric: "wall_clock_ms",
                ..
            })
        ));

        // 3. Snapshot IDs at the raw boundary stay raw; longer snapshot_ids derive bounded hashed IDs
        let boundary_raw_id = derive_inventory_evidence_record_id(&a1, &"s".repeat(215))?;
        assert!(boundary_raw_id.starts_with("raw:"));
        assert!(boundary_raw_id.len() <= 256);

        let long_snap_id = "s".repeat(216);
        let derived_a = derive_inventory_evidence_record_id(&a1, &long_snap_id)?;
        let derived_b = derive_inventory_evidence_record_id(&a1, &long_snap_id)?;
        let derived_other = derive_inventory_evidence_record_id(&a2, &long_snap_id)?;
        assert_eq!(derived_a, derived_b);
        assert_ne!(derived_a, derived_other);
        assert!(derived_a.starts_with("h:"));
        assert!(derived_a.len() <= 128);

        let asset_a1 = store
            .get_asset_view(&t, &a1)?
            .ok_or("expected asset a1 to exist")?;
        let snap = sample_snapshot(
            t,
            a1,
            &long_snap_id,
            "2023-11-14T22:13:20Z",
            now,
            "linux",
            Vec::new(),
        )?;
        let auth_snap = auth_snapshot(snap)?;
        let sig = test_evidence_signature()?;
        let ev =
            build_inventory_evidence_record(&asset_a1, &auth_snap, AuthoritySource::Server, &sig)?;
        let JsonValue::Object(root) = ev else {
            return Err("expected evidence record object".into());
        };
        assert_eq!(root.get("record_id"), Some(&JsonValue::String(derived_a)));
        let ocsf = project_snapshot_to_ocsf(
            &asset_a1,
            &auth_snap,
            AuthoritySource::Server,
            &sig,
            &accepting_evidence_verifier(),
        )?;
        assert_eq!(ocsf.manifest.class_uid, Some(5001));
        Ok(())
    }

    #[test]
    fn mutation_boundary_guards_for_adjudication_clock_merge_and_opengraph() -> TestResult {
        use munio_contracts::mcj1::{MCJ1_MAX_NODES, MCJ1_MAX_STRING_BYTES};

        // 1. Mcj1BudgetCost::fits_mcj1 enforces BOTH nodes and string_bytes limits
        assert!(
            crate::graph::Mcj1BudgetCost {
                nodes: MCJ1_MAX_NODES,
                string_bytes: MCJ1_MAX_STRING_BYTES,
            }
            .fits_mcj1()
        );
        assert!(
            !crate::graph::Mcj1BudgetCost {
                nodes: MCJ1_MAX_NODES + 1,
                string_bytes: 0,
            }
            .fits_mcj1()
        );
        assert!(
            !crate::graph::Mcj1BudgetCost {
                nodes: 0,
                string_bytes: MCJ1_MAX_STRING_BYTES + 1,
            }
            .fits_mcj1()
        );

        // 2. adjudication_window_valid exact expiry (<) and subtraction (not division) TTL check
        assert!(crate::safety::adjudication_window_valid(100, 200, 199));
        assert!(!crate::safety::adjudication_window_valid(100, 200, 200));
        assert!(!crate::safety::adjudication_window_valid(
            1_000_000,
            1_000_000 + MAX_ADJUDICATION_TTL_SECS + 1,
            1_000_000,
        ));

        let now = 1_700_000_000u64;
        let (_clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let actor = principal("operator@hospital.example")?;
        let board = principal("board@hospital.example")?;
        let owner = principal("owner@hospital.example")?;
        let a1 = asset_id(0xF1)?;
        let a2 = asset_id(0xF2)?;
        let a3 = asset_id(0xF3)?;

        // 3. Exact future-skew boundary (now + MAX_SNAPSHOT_CLOCK_SKEW_SECS) succeeds
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "skew-exact".to_owned(),
            hostname: Some("skew-exact.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-skew-exact", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now + MAX_SNAPSHOT_CLOCK_SKEW_SECS,
        })?;
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: a2.clone(),
                display_name: "skew-over".to_owned(),
                hostname: Some("skew-over.hospital.example".to_owned()),
                aliases: vec![auth_alias_for(&t, "ek-skew-over", now, None)?],
                actor: actor.clone(),
                observed_at_unix: now + MAX_SNAPSHOT_CLOCK_SKEW_SECS + 1,
            }),
            Err(InventoryError::InvalidField {
                field: "observation.observed_at_unix",
                ..
            })
        ));
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "merge-peer-1".to_owned(),
            hostname: Some("merge-peer-1.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-merge-peer-1", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a3.clone(),
            display_name: "merge-peer-2".to_owned(),
            hostname: Some("merge-peer-2.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-merge-peer-2", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;

        // 4. OpenGraph edge pagination reuses already-present dst_wire without double-counting
        let make_refs = |prefix: &str, count: usize| -> BTreeSet<String> {
            (0..count).map(|i| format!("{prefix}-{i}")).collect()
        };
        store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-shared-1".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Asset(a1.clone()),
            target: RelationshipEndpoint::Service("svc-shared".to_owned()),
            evidence_refs: make_refs("ev-a1", MAX_EVIDENCE_REFS_PER_EDGE - 10),
            observed_at_unix: now,
        })?;
        store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-shared-2".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Asset(a2.clone()),
            target: RelationshipEndpoint::Service("svc-shared".to_owned()),
            evidence_refs: make_refs("ev-a2", 10),
            observed_at_unix: now,
        })?;
        // Two edges touching 3 unique nodes (a1, a2, svc-shared) must both fit when max_nodes == 3
        let page = store.export_tenant_opengraph_page(
            &t,
            &OpenGraphPageRequest {
                node_cursor: OpenGraphPageCursor::Exhausted,
                edge_cursor: OpenGraphPageCursor::Start,
                max_nodes: 3,
                max_edges: 10,
            },
        )?;
        assert_eq!(page.edge_count, 2);
        assert_eq!(page.next_edge_cursor, OpenGraphPageCursor::Exhausted);

        // 5. Merge edge evidence dedup allows exact MAX_EVIDENCE_REFS_PER_EDGE
        //    and fails closed when merged refs strictly exceed MAX_EVIDENCE_REFS_PER_EDGE
        store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: t.clone(),
            survivor_asset_id: a1.clone(),
            retired_asset_ids: BTreeSet::from([a2]),
            carry_aliases: false,
            actor: actor.clone(),
            occurred_at_unix: now,
            reason: "exact max evidence refs merge".to_owned(),
            safety_reconciliation: None,
        })?;
        store.add_relationship(Relationship {
            tenant_id: t.clone(),
            edge_id: "edge-shared-3".to_owned(),
            kind: RelationshipKind::Runs,
            source: RelationshipEndpoint::Asset(a3.clone()),
            target: RelationshipEndpoint::Service("svc-shared".to_owned()),
            evidence_refs: make_refs("ev-a3", 2),
            observed_at_unix: now,
        })?;
        assert!(matches!(
            store.adjudicate_merge(MergeAdjudicationRequest {
                tenant_id: t.clone(),
                survivor_asset_id: a1.clone(),
                retired_asset_ids: BTreeSet::from([a3]),
                carry_aliases: false,
                actor,
                occurred_at_unix: now,
                reason: "overflow evidence refs merge".to_owned(),
                safety_reconciliation: None,
            }),
            Err(InventoryError::LimitExceeded {
                limit: "relationship.evidence_refs",
                max: MAX_EVIDENCE_REFS_PER_EDGE,
                found,
            }) if found == MAX_EVIDENCE_REFS_PER_EDGE + 2
        ));

        // 6. SafetyProfileAdjudication exact MAX_ADJUDICATION_TTL_SECS boundary succeeds
        let profile_verifier = AcceptingSafetyProfileAdjudicationVerifier {
            expected_ref: "safety-adjudication-sig-",
        };
        let p = sample_profile(t.clone(), a1.clone(), DeviceCriticality::Standard, owner);
        let p_digest = p.canonical_digest()?;
        let _exact_profile_adj = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1,
                approval_id: "adj-exact-ttl".to_owned(),
                previous_profile_revision: 0,
                previous_profile_digest: None,
                previous_criticality: DeviceCriticality::Unknown,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p_digest,
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS,
                justification: "exact ttl boundary".to_owned(),
            },
            "safety-adjudication-sig-exact-ttl",
            &profile_verifier,
        )?;

        // 7. TenantSafetyAuthorityAdjudication TTL zero, exact max, and over-max boundaries
        let auth_verifier = AcceptingTenantSafetyAuthorityAdjudicationVerifier {
            expected_prefix: "tenant-authority-sig-",
        };
        let auth_set = BTreeSet::from([board.clone()]);
        let auth_digest = canonical_safety_authorities_digest(&t, &auth_set)?;
        assert!(matches!(
            VerifiedTenantSafetyAuthorityAdjudication::verify(
                TenantSafetyAuthorityAdjudication {
                    tenant_id: t.clone(),
                    approval_id: "auth-zero-ttl".to_owned(),
                    previous_authorities_revision: 0,
                    previous_authorities_digest: auth_digest,
                    proposed_authorities_digest: auth_digest,
                    approver: board.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now,
                    justification: "zero ttl".to_owned(),
                },
                "tenant-authority-sig-zero-ttl",
                &auth_verifier,
            ),
            Err(InventoryError::InvalidField {
                field: "tenant_safety_authority_adjudication.expires_at_unix",
                ..
            })
        ));
        let _exact_auth_adj = VerifiedTenantSafetyAuthorityAdjudication::verify(
            TenantSafetyAuthorityAdjudication {
                tenant_id: t.clone(),
                approval_id: "auth-exact-ttl".to_owned(),
                previous_authorities_revision: 0,
                previous_authorities_digest: auth_digest,
                proposed_authorities_digest: auth_digest,
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS,
                justification: "exact max ttl".to_owned(),
            },
            "tenant-authority-sig-exact-ttl",
            &auth_verifier,
        )?;
        assert!(matches!(
            VerifiedTenantSafetyAuthorityAdjudication::verify(
                TenantSafetyAuthorityAdjudication {
                    tenant_id: t,
                    approval_id: "auth-over-ttl".to_owned(),
                    previous_authorities_revision: 0,
                    previous_authorities_digest: auth_digest,
                    proposed_authorities_digest: auth_digest,
                    approver: board,
                    issued_at_unix: now,
                    expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS + 2,
                    justification: "over max ttl".to_owned(),
                },
                "tenant-authority-sig-over-ttl",
                &auth_verifier,
            ),
            Err(InventoryError::InvalidField {
                field: "tenant_safety_authority_adjudication.expires_at_unix",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn noop_safety_profile_and_safety_bounded_outbox_eviction_prevent_safety_liveness_dos()
    -> TestResult {
        let now = 1_700_005_000u64;
        let (_clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let a1 = asset_id(0xA1)?;
        let owner = principal("owner@hospital.example")?;
        let board = principal("board@hospital.example")?;
        let actor = principal("operator@hospital.example")?;

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "icu-pump-01".to_owned(),
            hostname: Some("icu-pump-01.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-icu-pump-01", now - 60, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([board.clone()]),
            actor.clone(),
            now,
        )?;

        let profile = sample_profile(t.clone(), a1.clone(), DeviceCriticality::Standard, owner);
        let req = profile_update_request(
            &store,
            profile.clone(),
            actor.clone(),
            now,
            Some(board.clone()),
        )?;
        store.upsert_safety_profile(req)?;
        let rev_after_init = store.safety_profile_revision(&t, &a1)?;
        assert_eq!(rev_after_init, 1);

        // Identical no-op safety profile update fails closed without advancing revision
        let noop_req = profile_update_request(
            &store,
            profile.clone(),
            actor.clone(),
            now,
            Some(board.clone()),
        )?;
        assert!(matches!(
            store.upsert_safety_profile(noop_req),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert_eq!(store.safety_profile_revision(&t, &a1)?, rev_after_init);

        // Flood routine outbox events up to MAX_OUTBOX_EVENTS_PER_TENANT
        let _ = store.drain_outbox(&t)?;
        assert_eq!(store.outbox_evicted_floor(&t)?, None);
        for step in 0..MAX_OUTBOX_EVENTS_PER_TENANT {
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: a1.clone(),
                display_name: format!("icu-pump-01-{step}"),
                hostname: Some("icu-pump-01.hospital.example".to_owned()),
                aliases: vec![auth_alias_for(&t, "ek-icu-pump-01", now - 60, None)?],
                actor: actor.clone(),
                observed_at_unix: now,
            })?;
        }
        // Further routine observation fails closed because routine outbox is full
        assert!(matches!(
            store.correlate_or_register_asset(AssetObservationRequest {
                tenant_id: t.clone(),
                proposed_asset_id: a1.clone(),
                display_name: "icu-pump-01-overflow".to_owned(),
                hostname: Some("icu-pump-01.hospital.example".to_owned()),
                aliases: vec![auth_alias_for(&t, "ek-icu-pump-01", now - 60, None)?],
                actor: actor.clone(),
                observed_at_unix: now,
            }),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.outbox",
                ..
            })
        ));
        // Safety-critical escalation succeeds by evicting oldest routine telemetry and advancing floor
        let mut escalated = profile;
        escalated.criticality = DeviceCriticality::ClinicalLifeCritical;
        let esc_req = profile_update_request(&store, escalated, actor, now, Some(board))?;
        store.upsert_safety_profile(esc_req)?;
        assert!(store.outbox_evicted_floor(&t)?.is_some());
        let drained = store.drain_outbox(&t)?;
        assert_eq!(drained.len(), MAX_OUTBOX_EVENTS_PER_TENANT);
        assert_eq!(
            drained.last().map(|ev| ev.kind),
            Some(InventoryDomainEventKind::SafetyProfileChanged)
        );

        // Nil-tenant eviction floor lookups fail closed
        assert_eq!(
            store.outbox_evicted_floor(&TenantId::nil()),
            Err(InventoryError::NilTenant)
        );
        assert_eq!(
            store.identity_history_evicted_floor(&TenantId::nil(), &a1),
            Err(InventoryError::NilTenant)
        );
        Ok(())
    }

    #[test]
    fn quarantine_clearance_requires_verified_board_adjudication_and_prevents_replay_and_deadlock()
    -> TestResult {
        let now = 1_700_006_000u64;
        let (_clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let t_other = tenant_b()?;
        let a1 = asset_id(0xB1)?;
        let a2 = asset_id(0xB2)?;
        let a3 = asset_id(0xB3)?;
        let actor = principal("secops@hospital.example")?;
        let board = principal("quarantine-board@hospital.example")?;
        let outsider = principal("outsider@hospital.example")?;
        let accept = AcceptingQuarantineClearanceAdjudicationVerifier {
            expected_prefix: "safety-adjudication-sig-",
        };

        // Verification field bounds and rejecting verifier
        assert_eq!(
            VerifiedQuarantineClearanceAdjudication::verify(
                QuarantineClearanceAdjudication {
                    tenant_id: TenantId::nil(),
                    asset_id: a1.clone(),
                    approval_id: "qc-nil".to_owned(),
                    acknowledged_quarantine_peers: BTreeSet::new(),
                    approver: board.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 60,
                    justification: "nil tenant".to_owned(),
                },
                "safety-adjudication-sig-nil",
                &accept,
            )
            .err(),
            Some(InventoryError::NilTenant)
        );
        assert!(matches!(
            VerifiedQuarantineClearanceAdjudication::verify(
                QuarantineClearanceAdjudication {
                    tenant_id: t.clone(),
                    asset_id: a1.clone(),
                    approval_id: String::new(),
                    acknowledged_quarantine_peers: BTreeSet::new(),
                    approver: board.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 60,
                    justification: "empty id".to_owned(),
                },
                "safety-adjudication-sig-empty-id",
                &accept,
            ),
            Err(InventoryError::InvalidField {
                field: "quarantine_clearance_adjudication.approval_id",
                ..
            })
        ));
        let _exact_qc_ttl = VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "qc-exact-ttl".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::new(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS,
                justification: "exact max ttl".to_owned(),
            },
            "safety-adjudication-sig-exact-ttl",
            &accept,
        )?;
        assert!(matches!(
            VerifiedQuarantineClearanceAdjudication::verify(
                QuarantineClearanceAdjudication {
                    tenant_id: t.clone(),
                    asset_id: a1.clone(),
                    approval_id: "qc-bad-ttl".to_owned(),
                    acknowledged_quarantine_peers: BTreeSet::new(),
                    approver: board.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + MAX_ADJUDICATION_TTL_SECS + 1,
                    justification: "bad ttl".to_owned(),
                },
                "safety-adjudication-sig-bad-ttl",
                &accept,
            ),
            Err(InventoryError::InvalidField {
                field: "quarantine_clearance_adjudication.expires_at_unix",
                ..
            })
        ));
        assert!(matches!(
            VerifiedQuarantineClearanceAdjudication::verify(
                QuarantineClearanceAdjudication {
                    tenant_id: t.clone(),
                    asset_id: a1.clone(),
                    approval_id: "qc-rejected".to_owned(),
                    acknowledged_quarantine_peers: BTreeSet::new(),
                    approver: board.clone(),
                    issued_at_unix: now,
                    expires_at_unix: now + 60,
                    justification: "reject verifier".to_owned(),
                },
                "safety-adjudication-sig-rejected",
                &RejectingQuarantineClearanceAdjudicationVerifier,
            ),
            Err(InventoryError::UnauthenticatedIngest)
        ));

        // Quarantine two assets a1 and a2 together via conflicting authoritative aliases
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "peer-1".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, "ek-peer-1", now - 60, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "peer-2".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, "ek-peer-2", now - 60, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let conflict = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a3,
            display_name: "conflict".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias_for(&t, "ek-peer-1", now - 60, None)?,
                auth_alias_for(&t, "ek-peer-2", now - 60, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        assert!(matches!(
            conflict,
            CorrelationOutcome::QuarantinedAmbiguous { .. }
        ));

        // Unbootstrapped tenant cannot clear quarantine
        let unboot_adj = verify_quarantine_clearance_adjudication(
            &t,
            &a1,
            BTreeSet::from([a2.clone()]),
            board.clone(),
            "before bootstrap",
            now,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "before bootstrap".to_owned(),
                adjudication: unboot_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([board.clone()]),
            actor.clone(),
            now,
        )?;

        // Unauthorized approver rejected
        let outsider_adj = verify_quarantine_clearance_adjudication(
            &t,
            &a1,
            BTreeSet::from([a2.clone()]),
            outsider,
            "outsider",
            now,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "outsider".to_owned(),
                adjudication: outsider_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Self-approval (actor == approver) rejected
        let self_adj = verify_quarantine_clearance_adjudication(
            &t,
            &a1,
            BTreeSet::from([a2.clone()]),
            board.clone(),
            "self approve",
            now,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                actor: board.clone(),
                occurred_at_unix: now,
                reason: "self approve".to_owned(),
                adjudication: self_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Tenant mismatch and asset mismatch rejected
        let wrong_tenant_adj = verify_quarantine_clearance_adjudication(
            &t_other,
            &a1,
            BTreeSet::from([a2.clone()]),
            board.clone(),
            "wrong tenant",
            now,
        )?;
        assert_eq!(
            store
                .clear_quarantine(ClearQuarantineRequest {
                    tenant_id: t.clone(),
                    asset_id: a1.clone(),
                    actor: actor.clone(),
                    occurred_at_unix: now,
                    reason: "wrong tenant".to_owned(),
                    adjudication: wrong_tenant_adj,
                })
                .err(),
            Some(InventoryError::TenantMismatch)
        );
        let wrong_asset_adj = verify_quarantine_clearance_adjudication(
            &t,
            &a2,
            BTreeSet::from([a1.clone()]),
            board.clone(),
            "wrong asset",
            now,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "wrong asset".to_owned(),
                adjudication: wrong_asset_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Expired and future adjudication windows rejected
        let expired_adj = VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "qc-expired-win".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::from([a2.clone()]),
                approver: board.clone(),
                issued_at_unix: now - 100,
                expires_at_unix: now,
                justification: "expired".to_owned(),
            },
            "safety-adjudication-sig-expired-win",
            &accept,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "expired".to_owned(),
                adjudication: expired_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        let future_adj = VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "qc-future-win".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::from([a2.clone()]),
                approver: board.clone(),
                issued_at_unix: now + 10,
                expires_at_unix: now + 100,
                justification: "future".to_owned(),
            },
            "safety-adjudication-sig-future-win",
            &accept,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "future".to_owned(),
                adjudication: future_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Mismatched acknowledged_quarantine_peers fails closed
        let wrong_peers_adj = verify_quarantine_clearance_adjudication(
            &t,
            &a1,
            BTreeSet::new(),
            board.clone(),
            "missing peer",
            now,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "missing peer".to_owned(),
                adjudication: wrong_peers_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Sequential clearance of a1 (acknowledging {a2}) removes a1 from a2's remaining peer set,
        // allowing a2 to clear cleanly with {} without deadlock, while blocking replay of ID or auth ref.
        let clear_a1_adj = VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "qc-clear-a1".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::from([a2.clone()]),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "clear a1 with peer ack".to_owned(),
            },
            "safety-adjudication-sig-clear-a1",
            &accept,
        )?;
        let cleared_a1 = store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t.clone(),
            asset_id: a1,
            actor: actor.clone(),
            occurred_at_unix: now,
            reason: "verified hardware a1".to_owned(),
            adjudication: clear_a1_adj,
        })?;
        assert_eq!(cleared_a1.lifecycle_state, AssetLifecycleState::Active);

        // Replay of approval_id fails closed
        let replay_id_adj = VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t.clone(),
                asset_id: a2.clone(),
                approval_id: "qc-clear-a1".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::new(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "replay id".to_owned(),
            },
            "safety-adjudication-sig-fresh-ref-1",
            &accept,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: t.clone(),
                asset_id: a2.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "replay id".to_owned(),
                adjudication: replay_id_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Replay of auth_evidence_ref fails closed
        let replay_ref_adj = VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t.clone(),
                asset_id: a2.clone(),
                approval_id: "qc-clear-a2-fresh-id".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::new(),
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 300,
                justification: "replay ref".to_owned(),
            },
            "safety-adjudication-sig-clear-a1",
            &accept,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: t.clone(),
                asset_id: a2.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "replay ref".to_owned(),
                adjudication: replay_ref_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Fresh clearance of a2 with empty remaining peer set succeeds
        let clear_a2_adj = verify_quarantine_clearance_adjudication(
            &t,
            &a2,
            BTreeSet::new(),
            board,
            "clear a2 after a1 resolved",
            now,
        )?;
        let cleared_a2 = store.clear_quarantine(ClearQuarantineRequest {
            tenant_id: t,
            asset_id: a2,
            actor,
            occurred_at_unix: now,
            reason: "verified hardware a2".to_owned(),
            adjudication: clear_a2_adj,
        })?;
        assert_eq!(cleared_a2.lifecycle_state, AssetLifecycleState::Active);
        Ok(())
    }

    #[test]
    fn non_tofu_platform_bootstrap_and_atomic_tenant_provisioning() -> TestResult {
        let now = 1_700_007_000u64;
        let clock = Arc::new(FixedTrustedClock::new(now));
        let t = tenant_a()?;
        let t_atomic = tenant_b()?;
        let a1 = asset_id(0xC1)?;
        let actor = principal("provisioner@hospital.example")?;
        let board = principal("board@hospital.example")?;
        let root = platform_root_authority()?;

        // Store with NO configured platform bootstrap authorities fails closed (no TOFU)
        let mut unconfigured_store = InMemoryInventoryStore::with_clock(clock.clone());
        let bad_boot_adj = verify_authority_adjudication(
            &unconfigured_store,
            &t,
            &BTreeSet::from([board.clone()]),
            root.clone(),
            "no platform bootstrap configured",
            now,
        )?;
        assert!(matches!(
            unconfigured_store.provision_tenant_with_safety_authorities(
                TenantSafetyAuthoritiesUpdateRequest {
                    tenant_id: t.clone(),
                    authorities: BTreeSet::from([board.clone()]),
                    actor: actor.clone(),
                    occurred_at_unix: now,
                    reason: "unconfigured platform root".to_owned(),
                    adjudication: bad_boot_adj,
                }
            ),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        unconfigured_store.provision_tenant(&t)?;
        let bad_set_adj = verify_authority_adjudication(
            &unconfigured_store,
            &t,
            &BTreeSet::from([board.clone()]),
            root.clone(),
            "no platform bootstrap configured on set",
            now,
        )?;
        assert!(matches!(
            unconfigured_store.set_tenant_safety_authorities(
                TenantSafetyAuthoritiesUpdateRequest {
                    tenant_id: t.clone(),
                    authorities: BTreeSet::from([board.clone()]),
                    actor: actor.clone(),
                    occurred_at_unix: now,
                    reason: "unconfigured set".to_owned(),
                    adjudication: bad_set_adj,
                }
            ),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Configured store rejects set_tenant_safety_authorities on an implicitly created tenant
        let (_clock2, mut store) = clocked_store(now);
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1,
            display_name: "implicit-tenant-asset".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, "ek-implicit", now - 60, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let implicit_adj = verify_authority_adjudication(
            &store,
            &t,
            &BTreeSet::from([board.clone()]),
            root.clone(),
            "implicit tenant rejected",
            now,
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: BTreeSet::from([board.clone()]),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "implicit tenant".to_owned(),
                adjudication: implicit_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        // Explicit provision_tenant unlocks bootstrap and emits a bootstrap-labeled outbox event
        let _ = store.drain_outbox(&t)?;
        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([board.clone()]),
            actor.clone(),
            now,
        )?;
        assert_eq!(store.tenant_safety_authorities_revision(&t)?, 1);
        let boot_events = store.drain_outbox(&t)?;
        assert!(boot_events.iter().any(|ev| {
            ev.kind == InventoryDomainEventKind::SafetyAuthoritiesChanged
                && ev.detail.contains("bootstrapped at rev 1")
        }));

        // Rotation emits an updated-labeled outbox event
        let board_alt = principal("board-alt@hospital.example")?;
        rotate_authorities(
            &mut store,
            &t,
            BTreeSet::from([board.clone(), board_alt.clone()]),
            actor.clone(),
            board.clone(),
            now,
        )?;
        let rot_events = store.drain_outbox(&t)?;
        assert!(rot_events.iter().any(|ev| {
            ev.kind == InventoryDomainEventKind::SafetyAuthoritiesChanged
                && ev.detail.contains("updated to rev 2")
        }));

        // Post-bootstrap no-op rotation fails closed without advancing revision
        let noop_rot_adj = verify_authority_adjudication(
            &store,
            &t,
            &BTreeSet::from([board.clone(), board_alt]),
            board.clone(),
            "noop authority rotation",
            now,
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: BTreeSet::from([
                    board.clone(),
                    principal("board-alt@hospital.example")?,
                ]),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "noop rotation".to_owned(),
                adjudication: noop_rot_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert_eq!(store.tenant_safety_authorities_revision(&t)?, 2);

        // Failed provision_tenant_with_safety_authorities is atomic (does NOT allocate tenant)
        let bad_atomic_adj = verify_authority_adjudication(
            &store,
            &t_atomic,
            &BTreeSet::from([board.clone()]),
            board.clone(),
            "unauthorized bootstrapper",
            now,
        )?;
        assert!(matches!(
            store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t_atomic.clone(),
                authorities: BTreeSet::from([board.clone()]),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "unauthorized atomic provision".to_owned(),
                adjudication: bad_atomic_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));
        assert_eq!(store.tenant_safety_authorities_revision(&t_atomic)?, 0);
        // Tenant was not provisioned by the failed call, so valid atomic provision succeeds
        let ok_atomic_adj = verify_authority_adjudication(
            &store,
            &t_atomic,
            &BTreeSet::from([board.clone()]),
            root.clone(),
            "valid atomic provision",
            now,
        )?;
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t_atomic.clone(),
            authorities: BTreeSet::from([board.clone()]),
            actor: actor.clone(),
            occurred_at_unix: now,
            reason: "valid atomic provision".to_owned(),
            adjudication: ok_atomic_adj,
        })?;
        assert_eq!(store.tenant_safety_authorities_revision(&t_atomic)?, 1);

        // Duplicate provision_tenant_with_safety_authorities fails closed
        let dup_atomic_adj = verify_authority_adjudication(
            &store,
            &t_atomic,
            &BTreeSet::from([board.clone()]),
            root.clone(),
            "duplicate atomic provision",
            now,
        )?;
        assert!(matches!(
            store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t_atomic,
                authorities: BTreeSet::from([board]),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "duplicate atomic provision".to_owned(),
                adjudication: dup_atomic_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Exact MAX_TENANT_SAFETY_AUTHORITIES succeeds on pre-existing rev-0 tenant, while > MAX fails closed
        let t_bounds = TenantId::parse("33333333-3333-4333-8333-333333333333")?;
        store.provision_tenant(&t_bounds)?;
        let mut exact_max_set = BTreeSet::new();
        for idx in 0..MAX_TENANT_SAFETY_AUTHORITIES {
            exact_max_set.insert(principal(&format!("max-board-{idx:03}@hospital.example"))?);
        }
        let mut over_max_set = exact_max_set.clone();
        over_max_set.insert(principal("max-board-overflow@hospital.example")?);
        let over_adj = verify_authority_adjudication(
            &store,
            &t_bounds,
            &exact_max_set,
            root.clone(),
            "over max authorities",
            now,
        )?;
        assert!(matches!(
            store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t_bounds.clone(),
                authorities: over_max_set,
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "over max".to_owned(),
                adjudication: over_adj,
            }),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.safety_authorities",
                ..
            })
        ));
        let exact_adj = verify_authority_adjudication(
            &store,
            &t_bounds,
            &exact_max_set,
            root,
            "exact max authorities on existing rev 0 tenant",
            now,
        )?;
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t_bounds.clone(),
            authorities: exact_max_set,
            actor,
            occurred_at_unix: now,
            reason: "exact max".to_owned(),
            adjudication: exact_adj,
        })?;
        assert_eq!(store.tenant_safety_authorities_revision(&t_bounds)?, 1);
        Ok(())
    }

    #[test]
    fn empty_compound_query_predicates_fail_closed() -> TestResult {
        let now = 1_700_008_000u64;
        let (_clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let a1 = asset_id(0xD1)?;
        let actor = principal("operator@hospital.example")?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "pred-host".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, "ek-pred-host", now - 60, None)?],
            actor,
            observed_at_unix: now,
        })?;
        let view_stored = store
            .get_asset_view(&t, &a1)?
            .ok_or("expected stored asset view")?;
        let empty_kinds = BTreeSet::new();
        let view = AssetQueryView::new(&view_stored, None, None, &empty_kinds)?;

        let limits = QueryGovernorLimits {
            max_nodes_scanned: 100,
            max_results: 100,
            max_predicate_depth: 8,
            max_predicate_nodes: 32,
            max_wall_clock_ms: 5_000,
        };
        let invalid_predicates = [
            (QueryPredicate::And(Vec::new()), "query_predicate.and"),
            (QueryPredicate::Or(Vec::new()), "query_predicate.or"),
            (
                QueryPredicate::Not(Box::new(QueryPredicate::And(Vec::new()))),
                "query_predicate.and",
            ),
            (
                QueryPredicate::And(vec![
                    QueryPredicate::LifecycleEquals(AssetLifecycleState::Active),
                    QueryPredicate::Or(Vec::new()),
                ]),
                "query_predicate.or",
            ),
        ];
        for (idx, (pred, expected_field)) in invalid_predicates.into_iter().enumerate() {
            assert!(matches!(
                pred.validate_bounds(&limits),
                Err(InventoryError::InvalidField { field, .. }) if field == expected_field
            ));
            let query = SavedQuery {
                tenant_id: t.clone(),
                query_id: format!("q-empty-{idx}"),
                name: "empty compound".to_owned(),
                predicate: pred.clone(),
                limits,
            };
            assert!(matches!(
                evaluate_saved_query(&query, &[view], now, 3_600),
                Err(InventoryError::InvalidField { field, .. }) if field == expected_field
            ));
            let group = DynamicGroup {
                tenant_id: t.clone(),
                group_id: format!("g-empty-{idx}"),
                name: "empty compound group".to_owned(),
                predicate: pred,
                limits,
                purpose: GroupPurpose::PassiveObservation,
            };
            assert!(matches!(
                evaluate_dynamic_group(&group, &[view], &BTreeSet::new(), now, 3_600),
                Err(InventoryError::InvalidField { field, .. }) if field == expected_field
            ));
        }
        Ok(())
    }

    #[test]
    fn stored_asset_view_and_authenticated_snapshot_round_trip_across_query_and_evidence()
    -> TestResult {
        let now = 1_700_000_000u64;
        let (_clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let a1 = asset_id(0xD2)?;
        let actor = principal("operator@hospital.example")?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "verified-view-host".to_owned(),
            hostname: Some("verified-view.hospital.example".to_owned()),
            aliases: vec![auth_alias_for(&t, "ek-verified-view", now - 60, None)?],
            actor,
            observed_at_unix: now,
        })?;
        let snap = sample_snapshot(
            t.clone(),
            a1.clone(),
            "snap-view-01",
            "2023-11-14T22:13:20Z",
            now,
            "linux",
            Vec::new(),
        )?;
        let auth_snap = auth_snapshot(snap)?;
        store.ingest_snapshot(auth_snap.clone())?;

        let stored_view: StoredAssetView = store
            .get_asset_view(&t, &a1)?
            .ok_or("expected stored asset view")?;
        assert_eq!(stored_view.asset().asset_id, a1);
        let empty_kinds = BTreeSet::new();
        let query_view = AssetQueryView::new(&stored_view, None, Some(&auth_snap), &empty_kinds)?;
        let query = SavedQuery {
            tenant_id: t,
            query_id: "q-view-rt".to_owned(),
            name: "linux active".to_owned(),
            predicate: QueryPredicate::OsFamilyEquals("linux".to_owned()),
            limits: QueryGovernorLimits {
                max_nodes_scanned: 100,
                max_results: 100,
                max_predicate_depth: 8,
                max_predicate_nodes: 32,
                max_wall_clock_ms: 5_000,
            },
        };
        let res = evaluate_saved_query(&query, &[query_view], now, 3_600)?;
        assert_eq!(res.asset_ids, vec![a1]);

        let sig = test_evidence_signature()?;
        let ev = build_inventory_evidence_record(
            &stored_view,
            &auth_snap,
            AuthoritySource::Server,
            &sig,
        )?;
        assert!(matches!(ev, JsonValue::Object(_)));
        let ocsf = project_snapshot_to_ocsf(
            &stored_view,
            &auth_snap,
            AuthoritySource::Server,
            &sig,
            &accepting_evidence_verifier(),
        )?;
        assert_eq!(ocsf.manifest.class_uid, Some(5001));
        Ok(())
    }

    #[test]
    fn expired_consumed_adjudications_allow_fresh_adjudications_while_blocking_active_replay()
    -> TestResult {
        let now = 1_700_010_000u64;
        let (clock, mut store) = clocked_store(now);
        let t = tenant_a()?;
        let a1 = asset_id(0xD3)?;
        let owner = principal("owner@hospital.example")?;
        let board = principal("board@hospital.example")?;
        let actor = principal("operator@hospital.example")?;
        let accept = AcceptingSafetyProfileAdjudicationVerifier {
            expected_ref: "safety-adjudication-sig-",
        };

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "ttl-prune-host".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, "ek-ttl-prune", now - 60, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        bootstrap_authorities(
            &mut store,
            &t,
            BTreeSet::from([board.clone()]),
            actor.clone(),
            now,
        )?;

        let p1 = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::Standard,
            owner.clone(),
        );
        let adj1 = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "ttl-adj-1".to_owned(),
                previous_profile_revision: 0,
                previous_profile_digest: None,
                previous_criticality: DeviceCriticality::Unknown,
                proposed_criticality: DeviceCriticality::Standard,
                proposed_profile_digest: p1.canonical_digest()?,
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 120,
                justification: "initial classification".to_owned(),
            },
            "safety-adjudication-sig-ttl-1",
            &accept,
        )?;
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p1.clone(),
            actor: actor.clone(),
            occurred_at_unix: now,
            reason: "initial classification".to_owned(),
            adjudication: Some(adj1),
        })?;

        // Active replay of approval_id before expiry is blocked
        let p2 = sample_profile(
            t.clone(),
            a1.clone(),
            DeviceCriticality::ClinicalLifeCritical,
            owner,
        );
        let active_replay = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "ttl-adj-1".to_owned(),
                previous_profile_revision: 1,
                previous_profile_digest: Some(p1.canonical_digest()?),
                previous_criticality: DeviceCriticality::Standard,
                proposed_criticality: DeviceCriticality::ClinicalLifeCritical,
                proposed_profile_digest: p2.canonical_digest()?,
                approver: board.clone(),
                issued_at_unix: now + 10,
                expires_at_unix: now + 200,
                justification: "active replay".to_owned(),
            },
            "safety-adjudication-sig-ttl-2-fresh",
            &accept,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: p2.clone(),
                actor: actor.clone(),
                occurred_at_unix: now + 10,
                reason: "active replay".to_owned(),
                adjudication: Some(active_replay),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Advance trusted clock past adj1 expiry (now + 120)
        let later = now + 200;
        clock.set(later);

        // Old expired adjudication fails window check
        let expired_reuse = VerifiedSafetyProfileAdjudication::verify(
            SafetyProfileAdjudication {
                tenant_id: t.clone(),
                asset_id: a1.clone(),
                approval_id: "ttl-adj-1".to_owned(),
                previous_profile_revision: 1,
                previous_profile_digest: Some(p1.canonical_digest()?),
                previous_criticality: DeviceCriticality::Standard,
                proposed_criticality: DeviceCriticality::ClinicalLifeCritical,
                proposed_profile_digest: p2.canonical_digest()?,
                approver: board.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 120,
                justification: "expired old adj".to_owned(),
            },
            "safety-adjudication-sig-ttl-1",
            &accept,
        )?;
        assert!(matches!(
            store.upsert_safety_profile(SafetyProfileUpdateRequest {
                profile: p2.clone(),
                actor: actor.clone(),
                occurred_at_unix: later,
                reason: "expired old adj".to_owned(),
                adjudication: Some(expired_reuse),
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Fresh adjudication with fresh window succeeds cleanly after pruning expired records
        let fresh_adj =
            verify_profile_adjudication(&store, &p2, board, "fresh after expiry", later)?;
        store.upsert_safety_profile(SafetyProfileUpdateRequest {
            profile: p2,
            actor,
            occurred_at_unix: later,
            reason: "fresh after expiry".to_owned(),
            adjudication: Some(fresh_adj),
        })?;
        assert_eq!(store.safety_profile_revision(&t, &a1)?, 2);
        Ok(())
    }

    #[test]
    fn safety_authority_bootstrap_update_and_snapshot_read_guards() -> TestResult {
        let now = 1_700_000_000u64;
        let (_clock, mut store) = clocked_store(now);
        let root = platform_root_authority()?;
        let actor = principal("operator@hospital.example")?;
        let board_a = principal("board-a@hospital.example")?;
        let board_b = principal("board-b@hospital.example")?;
        let t = tenant_a()?;
        let t_other = tenant_b()?;
        let accept = AcceptingTenantSafetyAuthorityAdjudicationVerifier {
            expected_prefix: "sig-",
        };
        let qc_accept = AcceptingQuarantineClearanceAdjudicationVerifier {
            expected_prefix: "sig-",
        };

        let empty_digest = canonical_safety_authorities_digest(&t, &BTreeSet::new())?;
        let set_a = BTreeSet::from([board_a.clone()]);
        let set_b = BTreeSet::from([board_a.clone(), board_b.clone()]);
        let digest_a = canonical_safety_authorities_digest(&t, &set_a)?;
        let digest_b = canonical_safety_authorities_digest(&t, &set_b)?;

        let make_auth_adj =
            |tenant_id: TenantId,
             approval_id: &str,
             prev_rev: u64,
             prev_digest: Sha256Digest,
             prop_digest: Sha256Digest,
             approver: PrincipalId,
             issued_at_unix: u64,
             expires_at_unix: u64,
             sig: &str|
             -> Result<VerifiedTenantSafetyAuthorityAdjudication, InventoryError> {
                VerifiedTenantSafetyAuthorityAdjudication::verify(
                    TenantSafetyAuthorityAdjudication {
                        tenant_id,
                        approval_id: approval_id.to_owned(),
                        previous_authorities_revision: prev_rev,
                        previous_authorities_digest: prev_digest,
                        proposed_authorities_digest: prop_digest,
                        approver,
                        issued_at_unix,
                        expires_at_unix,
                        justification: "authority lifecycle check".to_owned(),
                    },
                    sig,
                    &accept,
                )
            };

        // 1. provision_tenant_with_safety_authorities fail-closed guards
        let empty_boot_adj = make_auth_adj(
            t.clone(),
            "boot-empty",
            0,
            empty_digest,
            digest_a,
            root.clone(),
            now,
            now + 600,
            "sig-boot-empty",
        )?;
        assert!(matches!(
            store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: BTreeSet::new(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "empty".to_owned(),
                adjudication: empty_boot_adj,
            }),
            Err(InventoryError::InvalidField {
                field: "tenant_safety_authorities.authorities",
                ..
            })
        ));

        let wrong_tenant_adj = make_auth_adj(
            t_other.clone(),
            "boot-wrong-tenant",
            0,
            empty_digest,
            digest_a,
            root.clone(),
            now,
            now + 600,
            "sig-boot-wrong-tenant",
        )?;
        assert!(matches!(
            store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_a.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "wrong tenant".to_owned(),
                adjudication: wrong_tenant_adj,
            }),
            Err(InventoryError::TenantMismatch)
        ));

        let bad_prev_digest = make_auth_adj(
            t.clone(),
            "boot-bad-prev",
            0,
            digest_a,
            digest_a,
            root.clone(),
            now,
            now + 600,
            "sig-boot-bad-prev",
        )?;
        assert!(matches!(
            store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_a.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "bad prev digest".to_owned(),
                adjudication: bad_prev_digest,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let bad_prop_digest = make_auth_adj(
            t.clone(),
            "boot-bad-prop",
            0,
            empty_digest,
            digest_b,
            root.clone(),
            now,
            now + 600,
            "sig-boot-bad-prop",
        )?;
        assert!(matches!(
            store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_a.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "bad prop digest".to_owned(),
                adjudication: bad_prop_digest,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let expired_boot = make_auth_adj(
            t.clone(),
            "boot-expired",
            0,
            empty_digest,
            digest_a,
            root.clone(),
            now - 100,
            now - 10,
            "sig-boot-expired",
        )?;
        assert!(matches!(
            store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_a.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "expired".to_owned(),
                adjudication: expired_boot,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let self_approve_boot = make_auth_adj(
            t.clone(),
            "boot-self-approve",
            0,
            empty_digest,
            digest_a,
            root.clone(),
            now,
            now + 600,
            "sig-boot-self-approve",
        )?;
        assert!(matches!(
            store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_a.clone(),
                actor: root.clone(),
                occurred_at_unix: now,
                reason: "self approve".to_owned(),
                adjudication: self_approve_boot,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Succeed bootstrap for t, then verify re-bootstrap is refused.
        let valid_boot = make_auth_adj(
            t.clone(),
            "boot-valid",
            0,
            empty_digest,
            digest_a,
            root.clone(),
            now,
            now + 600,
            "sig-boot-valid",
        )?;
        store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
            tenant_id: t.clone(),
            authorities: set_a.clone(),
            actor: actor.clone(),
            occurred_at_unix: now,
            reason: "initial bootstrap".to_owned(),
            adjudication: valid_boot,
        })?;
        let re_boot = make_auth_adj(
            t.clone(),
            "boot-second",
            0,
            empty_digest,
            digest_b,
            root.clone(),
            now,
            now + 600,
            "sig-boot-second",
        )?;
        assert!(matches!(
            store.provision_tenant_with_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_b.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "already bootstrapped".to_owned(),
                adjudication: re_boot,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Pre-existing rev-0 tenant cannot clear quarantine before authorities bootstrap.
        let t_rev0 = TenantId::parse("01960000-0000-7000-8000-000000000099")?;
        store.provision_tenant(&t_rev0)?;
        let a_r1 = asset_id(91)?;
        let a_r2 = asset_id(92)?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_rev0.clone(),
            proposed_asset_id: a_r1.clone(),
            display_name: "Rev0 Node 1".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t_rev0, "ek-r0-1", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_rev0.clone(),
            proposed_asset_id: a_r2.clone(),
            display_name: "Rev0 Node 2".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t_rev0, "ek-r0-2", now, None)?],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t_rev0.clone(),
            proposed_asset_id: asset_id(93)?,
            display_name: "Rev0 Collision".to_owned(),
            hostname: None,
            aliases: vec![
                auth_alias_for(&t_rev0, "ek-r0-1", now, None)?,
                auth_alias_for(&t_rev0, "ek-r0-2", now, None)?,
            ],
            actor: actor.clone(),
            observed_at_unix: now,
        })?;
        let clearance = VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                tenant_id: t_rev0.clone(),
                asset_id: a_r1.clone(),
                approval_id: "rev0-consumed-id".to_owned(),
                acknowledged_quarantine_peers: BTreeSet::from([a_r2]),
                approver: root,
                issued_at_unix: now,
                expires_at_unix: now + 600,
                justification: "clear rev0 quarantine".to_owned(),
            },
            "sig-rev0-consumed",
            &qc_accept,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: t_rev0,
                asset_id: a_r1,
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "clear rev0 before bootstrap".to_owned(),
                adjudication: clearance,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // 2. set_tenant_safety_authorities fail-closed guards (tenant mismatch, prev rev,
        //    prev digest, prop digest, expired window, replayed approval_id, replayed auth_ref).
        let upd_wrong_tenant = make_auth_adj(
            t_other,
            "upd-wrong-tenant",
            1,
            digest_a,
            digest_b,
            board_a.clone(),
            now,
            now + 600,
            "sig-upd-wrong-tenant",
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_b.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "wrong tenant".to_owned(),
                adjudication: upd_wrong_tenant,
            }),
            Err(InventoryError::TenantMismatch)
        ));

        let upd_bad_rev = make_auth_adj(
            t.clone(),
            "upd-bad-rev",
            0,
            digest_a,
            digest_b,
            board_a.clone(),
            now,
            now + 600,
            "sig-upd-bad-rev",
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_b.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "bad rev".to_owned(),
                adjudication: upd_bad_rev,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let upd_bad_prev = make_auth_adj(
            t.clone(),
            "upd-bad-prev",
            1,
            empty_digest,
            digest_b,
            board_a.clone(),
            now,
            now + 600,
            "sig-upd-bad-prev",
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_b.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "bad prev".to_owned(),
                adjudication: upd_bad_prev,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let upd_bad_prop = make_auth_adj(
            t.clone(),
            "upd-bad-prop",
            1,
            digest_a,
            digest_a,
            board_a.clone(),
            now,
            now + 600,
            "sig-upd-bad-prop",
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_b.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "bad prop".to_owned(),
                adjudication: upd_bad_prop,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let upd_expired = make_auth_adj(
            t.clone(),
            "upd-expired",
            1,
            digest_a,
            digest_b,
            board_a.clone(),
            now - 100,
            now - 5,
            "sig-upd-expired",
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_b.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "expired".to_owned(),
                adjudication: upd_expired,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let upd_replay_id = make_auth_adj(
            t.clone(),
            "boot-valid",
            1,
            digest_a,
            digest_b,
            board_a.clone(),
            now,
            now + 600,
            "sig-upd-fresh-1",
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_b.clone(),
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "replay id".to_owned(),
                adjudication: upd_replay_id,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        let upd_replay_sig = make_auth_adj(
            t.clone(),
            "upd-fresh-id",
            1,
            digest_a,
            digest_b,
            board_a,
            now,
            now + 600,
            "sig-boot-valid",
        )?;
        assert!(matches!(
            store.set_tenant_safety_authorities(TenantSafetyAuthoritiesUpdateRequest {
                tenant_id: t.clone(),
                authorities: set_b,
                actor: actor.clone(),
                occurred_at_unix: now,
                reason: "replay sig".to_owned(),
                adjudication: upd_replay_sig,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // 3. latest_authenticated_snapshot read path (None and Some)
        let snap_asset = asset_id(94)?;
        assert!(
            store
                .latest_authenticated_snapshot(&t, &snap_asset)?
                .is_none()
        );
        let _ = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: t.clone(),
            proposed_asset_id: snap_asset.clone(),
            display_name: "Snap WS".to_owned(),
            hostname: None,
            aliases: vec![auth_alias_for(&t, "ek-snap-ws-1", now, None)?],
            actor,
            observed_at_unix: now,
        })?;
        let snap = sample_snapshot(
            t.clone(),
            snap_asset.clone(),
            "snap-auth-read-1",
            "2023-11-14T22:13:20Z",
            now,
            "linux",
            vec![],
        )?;
        let auth_snap = auth_snapshot(snap)?;
        store.ingest_snapshot(auth_snap)?;
        let fetched = store.latest_authenticated_snapshot(&t, &snap_asset)?;
        assert_eq!(
            fetched.as_ref().map(|s| s.snapshot().snapshot_id.as_str()),
            Some("snap-auth-read-1")
        );
        Ok(())
    }
}

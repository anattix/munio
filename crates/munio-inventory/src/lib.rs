//! Tenant-scoped asset inventory, issuer-qualified identity correlation, clinical and OT
//! device safety gating, relationship graph OpenGraph import/export, governor-bounded queries,
//! and OCSF 1.10.0 class `5001` evidence projection.
//!
//! # Security and Composition Contracts
//!
//! - **Verifier composition:** All cryptographic verification ports
//!   ([`AliasAttestationVerifier`], [`SnapshotAuthenticator`], [`SafetyAttestationVerifier`],
//!   [`SafetyGateAttestationVerifier`], [`SafetyProfileAdjudicationVerifier`],
//!   [`TenantSafetyAuthorityAdjudicationVerifier`], [`QuarantineClearanceAdjudicationVerifier`],
//!   [`MergeAdjudicationVerifier`], [`SafetyAssertionClearanceAdjudicationVerifier`], and
//!   [`SafetyRequesterAuthenticator`]) are composition-root ports bound once into an
//!   [`InventoryVerifierContext`] at trusted store construction. Every witness records the
//!   unforgeable identity of the [`InventoryVerifierContext`] that verified it, and
//!   [`InMemoryInventoryStore`] rejects witnesses minted from any foreign context fail-closed.
//! - **Tenant admission:** [`InMemoryInventoryStore`] isolates state per [`munio_contracts::ids::TenantId`]
//!   and caps tenant count at [`MAX_TENANTS`]. Upstream application boundaries MUST authenticate
//!   and authorize tenant admission before routing requests into repository operations.
//! - **Repository-enforced safety evaluation:** Safety evaluation MUST enter through
//!   [`InventoryRepository::evaluate_asset_safety`] so persisted vetoes, watermark replay
//!   protection, and one-shot override consumption cannot be bypassed via a standalone helper:
//!
//!   ```compile_fail
//!   use munio_inventory::evaluate_profile_safety;
//!   let _ = evaluate_profile_safety;
//!   ```
//! - **Live vs. historical projection:** Prefer
//!   [`InventoryRepository::build_live_inventory_evidence_record`] and
//!   [`InventoryRepository::project_live_snapshot_to_ocsf`] whenever current lifecycle eligibility
//!   and repository-trusted clock revalidation are required. The standalone helpers
//!   [`build_inventory_evidence_record`] and [`project_snapshot_to_ocsf`] operate on a historical
//!   [`StoredAssetView`] and caller-supplied authenticated snapshot.
//!
//! # Example
//!
//! ```rust
//! use std::sync::Arc;
//!
//! use munio_contracts::ids::{PrincipalId, TenantId};
//! use munio_inventory::{
//!     AliasAttestationVerifier, AliasAuthority, AliasUniquenessScope, AssetId,
//!     AssetObservationRequest, AuthenticatedRequester, CorrelationOutcome, ExternalIdAlias,
//!     FixedTrustedClock, InMemoryInventoryStore, InventoryError, InventoryRepository,
//!     InventoryVerifierContext, SafetyRequesterAuthenticator, VerifiedExternalIdAlias,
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
//! struct CollectorAuthenticator;
//!
//! impl SafetyRequesterAuthenticator for CollectorAuthenticator {
//!     fn authenticate_safety_requester(
//!         &self,
//!         _tenant_id: &TenantId,
//!         _principal: &PrincipalId,
//!         auth_evidence_ref: &str,
//!     ) -> Result<(), InventoryError> {
//!         if auth_evidence_ref == "collector-session-alpha" {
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
//! let verifiers = InventoryVerifierContext::builder()
//!     .with_alias_verifier(Arc::new(EnrollmentVerifier))
//!     .with_safety_requester_authenticator(Arc::new(CollectorAuthenticator))
//!     .build();
//! let actor = AuthenticatedRequester::authenticate(
//!     tenant.clone(),
//!     PrincipalId::parse("collector@hospital.example")?,
//!     "collector-session-alpha",
//!     &verifiers,
//! )?;
//! let alias = VerifiedExternalIdAlias::verify_authoritative(
//!     &tenant,
//!     ExternalIdAlias {
//!         issuer: "munio-ca".to_owned(),
//!         realm: "hospital-prod".to_owned(),
//!         namespace: "device-cert-thumbprint".to_owned(),
//!         value: "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_owned(),
//!         uniqueness_scope: AliasUniquenessScope::TenantWide,
//!         authority: AliasAuthority::AuthoritativeEnrolled,
//!         confidence_bps: 10_000,
//!         valid_from_unix: 1_700_000_000,
//!         valid_until_unix: None,
//!     },
//!     "enroll-cert-proof-alpha",
//!     &verifiers,
//! )?;
//!
//! let mut store = InMemoryInventoryStore::with_clock(
//!     Arc::new(FixedTrustedClock::new(1_700_000_100)),
//!     verifiers,
//! );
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
pub mod verifier;

pub use error::InventoryError;
pub use graph::{
    AssetQueryView, DynamicGroup, DynamicGroupDiff, GroupPurpose, MAX_EVIDENCE_REFS_PER_EDGE,
    MAX_GRAPH_EDGES, MAX_GRAPH_NODES, MAX_NODE_KINDS, MAX_NODE_PROPERTIES,
    MAX_OPENGRAPH_JSON_BYTES, MAX_QUERY_PREDICATE_DEPTH_CEILING, MAX_QUERY_PREDICATE_NODES_CEILING,
    MAX_QUERY_RESULTS_CEILING, MAX_QUERY_SCAN_CEILING, MAX_QUERY_WALL_CLOCK_MS_CEILING,
    OpenGraphDocument, OpenGraphExportPage, OpenGraphNode, OpenGraphPageCursor,
    OpenGraphPageRequest, QueryGovernorLimits, QueryPredicate, QueryResult, Relationship,
    RelationshipEndpoint, RelationshipKind, SavedQuery, export_opengraph_json,
    import_opengraph_json,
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
    AssetObservationRequest, ClearQuarantineRequest, ClearSafetyAssertionRequest,
    FixedTrustedClock, InMemoryInventoryStore, InventoryDomainEvent, InventoryDomainEventKind,
    InventoryRepository, LifecycleReconciliationRequest, MAX_ASSETS_PER_TENANT,
    MAX_CONSUMED_ADJUDICATIONS_PER_TENANT, MAX_CONSUMED_OVERRIDES_PER_TENANT,
    MAX_HISTORY_PER_ASSET, MAX_OBSERVATION_AGE_SECS, MAX_OUTBOX_EVENTS_PER_TENANT,
    MAX_QUERY_OUTBOX_EVENTS_PER_TENANT, MAX_RELATIONSHIPS_PER_TENANT,
    MAX_SAFETY_ASSERTION_WATERMARKS_PER_ASSET,
    MAX_SAFETY_ASSERTION_WATERMARKS_PER_ISSUER_PER_ASSET, MAX_SAFETY_ASSERTIONS_PER_ASSET,
    MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET, MAX_SAFETY_AUTHORITY_HISTORY_PER_TENANT,
    MAX_TENANT_SAFETY_AUTHORITIES, MAX_TENANTS, MergeAdjudicationRequest,
    MergeSafetyReconciliation, SafetyProfileAdjudication, SafetyProfileUpdateRequest,
    SplitAdjudicationRequest, SystemTrustedClock, TenantSafetyAuthoritiesUpdateRequest,
    TenantSafetyAuthorityHistoryEntry, TrustedInventoryClock,
};
pub use safety::{
    AdditionalSourcePolicy, AuthenticatedRequester, DOMAIN_SAFETY_AUTHORITIES_SHA256,
    DOMAIN_SAFETY_PROFILE_SHA256, DeviceSafetyProfile, ExecutionGateAttestation,
    MAX_ADDITIONAL_SOURCES, MAX_ADJUDICATION_TTL_SECS, MAX_ASSERTION_AGE_SECS,
    MAX_AUTHORIZED_ASSERTION_ISSUERS, MAX_AUTHORIZED_OVERRIDE_APPROVERS, MAX_GATE_WITNESS_TTL_SECS,
    MAX_OVERRIDE_TTL_SECS, MAX_PROFILE_ACTIONS, MAX_SAFETY_ASSERTION_TTL_SECS, ManagementPath,
    MergeAdjudication, MergeAdjudicationVerifier, QuarantineClearanceAdjudication,
    QuarantineClearanceAdjudicationVerifier, RedundancyReservationAttestation, SafetyAssertion,
    SafetyAssertionClearanceAdjudication, SafetyAssertionClearanceAdjudicationVerifier,
    SafetyAttestationVerifier, SafetyEvaluationRequest, SafetyGateAttestationVerifier,
    SafetyOverride, SafetyProfileAdjudicationVerifier, SafetyRequesterAuthenticator,
    TenantSafetyAuthorityAdjudication, TenantSafetyAuthorityAdjudicationVerifier,
    VerifiedExecutionGates, VerifiedMergeAdjudication, VerifiedQuarantineClearanceAdjudication,
    VerifiedRedundancyReservation, VerifiedSafetyAssertion,
    VerifiedSafetyAssertionClearanceAdjudication, VerifiedSafetyOverride,
    VerifiedSafetyProfileAdjudication, VerifiedTenantSafetyAuthorityAdjudication,
    canonical_safety_authorities_digest, criticality_change_requires_adjudication,
    safety_profile_update_requires_adjudication, safety_profile_update_requires_tenant_authority,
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
pub use verifier::{InventoryVerifierContext, InventoryVerifierContextBuilder};

#[cfg(test)]
mod tests;

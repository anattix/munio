//! Inventory repository port, outbox domain events, and deterministic in-memory store
//! enforcing tenant isolation, collision quarantine, non-displacing weak identifiers, explicit
//! merge/split adjudication, lifecycle reconciliation, and safety gate evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound;
use std::time::Duration;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_kernel::device_safety::{
    ActionIntrusion, DeviceCriticality, SafetyDecision, SafetyEvaluationInput, SafetyValue,
    evaluate_device_safety,
};

use crate::error::InventoryError;
use crate::graph::{
    AssetQueryView, DynamicGroup, DynamicGroupDiff, OpenGraphDocument, OpenGraphExportPage,
    OpenGraphNode, OpenGraphPageCursor, OpenGraphPageRequest, QueryResult, Relationship,
    RelationshipEndpoint, RelationshipKind, SavedQuery, evaluate_dynamic_group,
    evaluate_dynamic_group_with_clock, evaluate_saved_query, evaluate_saved_query_with_clock,
    export_opengraph_json,
};
use crate::identity::{
    AliasCollisionKey, AmbiguityReason, Asset, AssetId, AssetLifecycleState,
    AuthorityInheritancePolicy, CorrelationOutcome, IdentityHistoryAction, IdentityHistoryEntry,
    LifecycleReconciliationKind, MAX_ALIASES_PER_ASSET, VerifiedExternalIdAlias,
    validate_canonical_token, validate_printable_bounded,
};
pub use crate::safety::SafetyProfileAdjudication;
use crate::safety::{
    DeviceSafetyProfile, SafetyEvaluationRequest, VerifiedSafetyProfileAdjudication,
    evaluate_profile_safety, safety_profile_update_requires_adjudication,
};
use crate::snapshot::{AuthenticatedSnapshot, InventorySnapshot, MAX_SNAPSHOT_HISTORY_PER_ASSET};

/// Maximum number of distinct tenants permitted in the in-memory store.
pub const MAX_TENANTS: usize = 1_024;
/// Maximum number of asset records permitted per tenant in the in-memory store.
pub const MAX_ASSETS_PER_TENANT: usize = 10_000;
/// Maximum number of directed relationship edges permitted per tenant in the in-memory store.
pub const MAX_RELATIONSHIPS_PER_TENANT: usize = 50_000;
/// Maximum number of identity history entries retained per asset in the in-memory store.
pub const MAX_HISTORY_PER_ASSET: usize = 1_024;
/// Maximum number of undrained outbox domain events permitted per tenant in the in-memory store.
pub const MAX_OUTBOX_EVENTS_PER_TENANT: usize = 10_000;
/// Maximum number of tenant-level safety authorities authorized to adjudicate device safety
/// profile creation and governance transitions.
pub const MAX_TENANT_SAFETY_AUTHORITIES: usize = 64;

/// Domain event categories emitted by the inventory bounded context outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InventoryDomainEventKind {
    /// New or existing asset identity was observed.
    AssetObserved,
    /// Two or more assets were explicitly merged by operator adjudication.
    AssetIdentityMerged,
    /// One asset was explicitly split into a new asset by operator adjudication.
    AssetIdentitySplit,
    /// One or more assets were quarantined due to ambiguous identity correlation.
    AssetQuarantined,
    /// Operator explicitly cleared quarantine on an asset.
    AssetQuarantineCleared,
    /// Authenticated inventory snapshot updated an asset's observed state.
    InventoryChanged,
    /// Asset clinical/OT device safety profile was created or updated.
    SafetyProfileChanged,
    /// Read-only saved query produced a bounded result set.
    QueryResultAvailable,
}

impl InventoryDomainEventKind {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AssetObserved => "asset.observed",
            Self::AssetIdentityMerged => "asset.identity_merged",
            Self::AssetIdentitySplit => "asset.identity_split",
            Self::AssetQuarantined => "asset.quarantined",
            Self::AssetQuarantineCleared => "asset.quarantine_cleared",
            Self::InventoryChanged => "inventory.changed",
            Self::SafetyProfileChanged => "safety_profile.changed",
            Self::QueryResultAvailable => "query.result_available",
        }
    }
}

impl fmt::Display for InventoryDomainEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outbox domain event emitted atomically alongside inventory state transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryDomainEvent {
    /// Monotonic per-tenant event sequence number.
    pub event_seq: u64,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Event category.
    pub kind: InventoryDomainEventKind,
    /// Primary affected asset identifier when applicable.
    pub asset_id: Option<AssetId>,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded diagnostic detail.
    pub detail: String,
}

/// Request payload for correlating or registering an observed asset identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetObservationRequest {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Proposed canonical asset identifier used when creating a new asset record.
    pub proposed_asset_id: AssetId,
    /// Bounded asset display name.
    pub display_name: String,
    /// Optional observed hostname.
    pub hostname: Option<String>,
    /// Boundary-validated issuer-qualified identity aliases observed for this asset.
    pub aliases: Vec<VerifiedExternalIdAlias>,
    /// Principal submitting or attesting the observation.
    pub actor: PrincipalId,
    /// Observation timestamp (Unix seconds).
    pub observed_at_unix: u64,
}

/// Request payload for explicit lifecycle reconciliation (reimage, re-enrolment, VM clone, VDI pool,
/// or hostname reuse).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleReconciliationRequest {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Predecessor asset identifier.
    pub predecessor_asset_id: AssetId,
    /// Distinct successor asset identifier.
    pub successor_asset_id: AssetId,
    /// Lifecycle reconciliation category.
    pub kind: LifecycleReconciliationKind,
    /// Display name for the successor asset.
    pub successor_display_name: String,
    /// Optional hostname for the successor asset.
    pub successor_hostname: Option<String>,
    /// Fresh boundary-validated issuer-qualified aliases bound to the successor asset.
    pub successor_aliases: Vec<VerifiedExternalIdAlias>,
    /// Operator or enrolment principal recording the reconciliation.
    pub actor: PrincipalId,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded justification recorded in identity history.
    pub reason: String,
}

/// Explicit safety-profile reconciliation supplied when merging assets with differing,
/// unprofiled, or stricter safety postures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeSafetyReconciliation {
    /// Target [`DeviceSafetyProfile`] applied to the surviving asset (`asset_id` must match
    /// `survivor_asset_id`).
    pub reconciled_profile: DeviceSafetyProfile,
    /// Verified safety-profile adjudications covering every involved asset (survivor and retired)
    /// whose safety posture is initialized or relaxed by `reconciled_profile`.
    pub adjudications: Vec<VerifiedSafetyProfileAdjudication>,
}

/// Request payload for explicit operator merge adjudication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeAdjudicationRequest {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical surviving asset identifier.
    pub survivor_asset_id: AssetId,
    /// Non-empty set of retired asset identifiers merged into the survivor.
    pub retired_asset_ids: BTreeSet<AssetId>,
    /// Whether non-duplicate aliases from retired assets are carried onto the survivor.
    pub carry_aliases: bool,
    /// Adjudicating principal.
    pub actor: PrincipalId,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded operator justification.
    pub reason: String,
    /// Optional explicit safety-profile reconciliation required whenever merging assets would
    /// otherwise drop, weaken, or silently reclassify any involved asset's safety posture.
    pub safety_reconciliation: Option<MergeSafetyReconciliation>,
}

/// Request payload for explicit operator split adjudication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitAdjudicationRequest {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Existing source asset being split.
    pub source_asset_id: AssetId,
    /// Distinct new asset identifier created by the split.
    pub new_asset_id: AssetId,
    /// Display name for the newly split asset.
    pub new_display_name: String,
    /// Optional hostname for the newly split asset.
    pub new_hostname: Option<String>,
    /// Typed collision keys of aliases transferred from `source_asset_id` to `new_asset_id`.
    pub moved_alias_keys: BTreeSet<AliasCollisionKey>,
    /// Adjudicating principal.
    pub actor: PrincipalId,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded operator justification.
    pub reason: String,
}

/// Attributed request payload for creating or updating an asset's [`DeviceSafetyProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyProfileUpdateRequest {
    /// Validated device safety profile to persist.
    pub profile: DeviceSafetyProfile,
    /// Principal initiating the profile creation or update.
    pub actor: PrincipalId,
    /// Update timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded operator justification recorded in history and domain outbox.
    pub reason: String,
    /// Cryptographically verified independent adjudication required for initial profile creation
    /// and any safety-relaxing transition (criticality relaxation, governance principal changes,
    /// removing vendor exclusions, expanding intrusive actions or paths, adding assertion issuers,
    /// relaxing freshness windows, or relaxing required additional sources).
    pub adjudication: Option<VerifiedSafetyProfileAdjudication>,
}

/// Storage and query port for the tenant-scoped inventory bounded context.
pub trait InventoryRepository {
    /// Correlate an observed asset identity against tenant inventory or register a new record.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if tenant/field validation fails, the matched asset is already
    /// quarantined, or alias/identity bounds are violated.
    fn correlate_or_register_asset(
        &mut self,
        request: AssetObservationRequest,
    ) -> Result<CorrelationOutcome, InventoryError>;

    /// Reconcile a reimage, re-enrolment, VM clone, VDI pool member, or hostname reuse into a
    /// distinct successor asset that never inherits predecessor grants or approvals.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if tenant/predecessor checks fail or successor ID collides.
    fn reconcile_lifecycle_event(
        &mut self,
        request: LifecycleReconciliationRequest,
    ) -> Result<Asset, InventoryError>;

    /// Explicitly merge one or more assets into a canonical survivor asset.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if preconditions or alias limits are violated.
    fn adjudicate_merge(
        &mut self,
        request: MergeAdjudicationRequest,
    ) -> Result<Asset, InventoryError>;

    /// Explicitly split selected aliases out of an existing asset into a new asset.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if preconditions or alias partition invariants fail.
    fn adjudicate_split(
        &mut self,
        request: SplitAdjudicationRequest,
    ) -> Result<Asset, InventoryError>;

    /// Explicitly clear quarantine on a quarantined asset after operator investigation.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if the asset is not found or not currently quarantined.
    fn clear_quarantine(
        &mut self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        actor: PrincipalId,
        occurred_at_unix: u64,
        reason: String,
    ) -> Result<Asset, InventoryError>;

    /// Fetch a single tenant-scoped asset by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn get_asset(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<Asset>, InventoryError>;

    /// List all assets belonging to `tenant_id` in deterministic `AssetId` order.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn list_assets(&self, tenant_id: &TenantId) -> Result<Vec<Asset>, InventoryError>;

    /// Ingest an authenticated point-in-time inventory snapshot for an active asset, checking
    /// freshness skew against `now_unix` and monotonic eviction ordering.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if asset is missing/quarantined/inactive, skew/replay checks
    /// fail, or snapshot validation fails.
    fn ingest_snapshot(
        &mut self,
        snapshot: AuthenticatedSnapshot,
        now_unix: u64,
    ) -> Result<(), InventoryError>;

    /// Fetch the latest ingested snapshot for a tenant-scoped asset.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn latest_snapshot(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<InventorySnapshot>, InventoryError>;

    /// Fetch bounded snapshot history for a tenant-scoped asset (oldest to newest).
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn snapshot_history(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Vec<InventorySnapshot>, InventoryError>;

    /// Configure the tenant-level safety authorities authorized to adjudicate initial
    /// [`DeviceSafetyProfile`] creation and safety-profile governance transitions.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] or [`InventoryError::LimitExceeded`] if `tenant_id`
    /// is nil or `authorities.len()` exceeds [`MAX_TENANT_SAFETY_AUTHORITIES`].
    fn set_tenant_safety_authorities(
        &mut self,
        tenant_id: &TenantId,
        authorities: BTreeSet<PrincipalId>,
    ) -> Result<(), InventoryError>;

    /// Return the configured tenant-level safety authorities for `tenant_id` without allocating
    /// tenant state.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn tenant_safety_authorities(
        &self,
        tenant_id: &TenantId,
    ) -> Result<BTreeSet<PrincipalId>, InventoryError>;

    /// Insert or replace the [`DeviceSafetyProfile`] for an existing tenant-scoped asset with
    /// full actor attribution, audit history, outbox emission, and separation-of-duties
    /// adjudication on safety-sensitive transitions.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if profile or request validation fails, the asset is missing or
    /// non-active, required adjudication is absent or self-approved, or history/outbox capacity is
    /// exceeded.
    fn upsert_safety_profile(
        &mut self,
        request: SafetyProfileUpdateRequest,
    ) -> Result<(), InventoryError>;

    /// Fetch the [`DeviceSafetyProfile`] for a tenant-scoped asset, if configured.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn get_safety_profile(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<DeviceSafetyProfile>, InventoryError>;

    /// Evaluate the positive-allow clinical/OT device safety gate for an asset.
    ///
    /// Unprofiled active assets fail closed as [`DeviceCriticality::Unknown`].
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if the asset is missing, quarantined, inactive, or request
    /// validation fails.
    fn evaluate_asset_safety(
        &self,
        request: &SafetyEvaluationRequest<'_>,
    ) -> Result<SafetyDecision, InventoryError>;

    /// Insert a validated directed relationship edge into the tenant's inventory graph.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if validation fails or `edge_id` already exists in the tenant.
    fn add_relationship(&mut self, edge: Relationship) -> Result<(), InventoryError>;

    /// List all directed relationship edges in `tenant_id` ordered by `edge_id`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn list_relationships(&self, tenant_id: &TenantId)
    -> Result<Vec<Relationship>, InventoryError>;

    /// Export the tenant's assets and relationship graph as a single canonical OpenGraph JSON
    /// document (fails closed with [`InventoryError::LimitExceeded`] when the tenant exceeds
    /// single-document [`crate::graph::MAX_GRAPH_NODES`] / [`crate::graph::MAX_GRAPH_EDGES`]
    /// bounds; use [`Self::export_tenant_opengraph_page`] for larger tenants).
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if tenant is nil or single-document graph bounds are exceeded.
    fn export_tenant_opengraph(&self, tenant_id: &TenantId) -> Result<String, InventoryError>;

    /// Export one deterministic, self-contained `opengraph/1.0` page for `tenant_id`.
    ///
    /// Node pages stream tenant nodes in lexicographical wire-ID order (`edges = []`); once
    /// `next_node_cursor == OpenGraphPageCursor::Exhausted`, edge pages stream edges in
    /// lexicographical `edge_id` order along with their incident endpoint nodes so every page
    /// parses independently via [`crate::graph::import_opengraph_json`].
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if `tenant_id` is nil or pagination bounds/cursors are invalid.
    fn export_tenant_opengraph_page(
        &self,
        tenant_id: &TenantId,
        request: &OpenGraphPageRequest,
    ) -> Result<OpenGraphExportPage, InventoryError>;

    /// Execute a governor-bounded read-only [`SavedQuery`].
    ///
    /// Never allocates state for an unknown tenant and never fails due to a full outbox; sets
    /// [`QueryResult::outbox_event_emitted`] to `true` only when a
    /// [`InventoryDomainEventKind::QueryResultAvailable`] event was appended.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if query validation or governor ceilings fail.
    fn run_saved_query(
        &mut self,
        query: &SavedQuery,
        now_unix: u64,
        max_stale_secs: u64,
    ) -> Result<QueryResult, InventoryError>;

    /// Evaluate a [`DynamicGroup`] incrementally against `previous_members`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if group validation or governor ceilings fail.
    fn evaluate_group(
        &self,
        group: &DynamicGroup,
        previous_members: &BTreeSet<AssetId>,
        now_unix: u64,
        max_stale_secs: u64,
    ) -> Result<DynamicGroupDiff, InventoryError>;

    /// Return recorded identity history entries for a tenant-scoped asset.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn identity_history(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Vec<IdentityHistoryEntry>, InventoryError>;

    /// Drain all queued outbox domain events for `tenant_id` in monotonic sequence order.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn drain_outbox(
        &mut self,
        tenant_id: &TenantId,
    ) -> Result<Vec<InventoryDomainEvent>, InventoryError>;
}

#[derive(Debug, Default)]
struct TenantInventoryState {
    next_seq: u64,
    assets: BTreeMap<AssetId, Asset>,
    alias_observed_at: BTreeMap<AssetId, BTreeMap<AliasCollisionKey, u64>>,
    snapshots: BTreeMap<AssetId, Vec<InventorySnapshot>>,
    snapshot_evicted_floor: BTreeMap<AssetId, (u64, String)>,
    quarantine_peers: BTreeMap<AssetId, BTreeSet<AssetId>>,
    tenant_safety_authorities: BTreeSet<PrincipalId>,
    safety_profiles: BTreeMap<AssetId, DeviceSafetyProfile>,
    relationships: BTreeMap<String, Relationship>,
    history: BTreeMap<AssetId, Vec<IdentityHistoryEntry>>,
    outbox: Vec<InventoryDomainEvent>,
}

impl TenantInventoryState {
    fn check_seq_capacity(&self, adding: u64) -> Result<(), InventoryError> {
        if self.next_seq.checked_add(adding).is_none() {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.event_seq",
                max: usize::MAX,
                found: usize::MAX,
            });
        }
        Ok(())
    }

    fn check_asset_capacity(&self, adding: usize) -> Result<(), InventoryError> {
        let found = self.assets.len().saturating_add(adding);
        if found > MAX_ASSETS_PER_TENANT {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.assets",
                max: MAX_ASSETS_PER_TENANT,
                found,
            });
        }
        Ok(())
    }

    fn check_relationship_capacity(&self, adding: usize) -> Result<(), InventoryError> {
        let found = self.relationships.len().saturating_add(adding);
        if found > MAX_RELATIONSHIPS_PER_TENANT {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.relationships",
                max: MAX_RELATIONSHIPS_PER_TENANT,
                found,
            });
        }
        Ok(())
    }

    fn check_history_capacity(
        &self,
        asset_id: &AssetId,
        adding: usize,
    ) -> Result<(), InventoryError> {
        let current = self.history.get(asset_id).map_or(0, Vec::len);
        let found = current.saturating_add(adding);
        if found > MAX_HISTORY_PER_ASSET {
            return Err(InventoryError::LimitExceeded {
                limit: "asset.history",
                max: MAX_HISTORY_PER_ASSET,
                found,
            });
        }
        Ok(())
    }

    fn check_outbox_capacity(&self, adding: usize) -> Result<(), InventoryError> {
        let found = self.outbox.len().saturating_add(adding);
        if found > MAX_OUTBOX_EVENTS_PER_TENANT {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.outbox",
                max: MAX_OUTBOX_EVENTS_PER_TENANT,
                found,
            });
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "adjudication validation binds tenant, asset, prior profile, criticality, digest, actor, and verified proof"
    )]
    fn validate_verified_profile_adjudication(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        existing_profile: Option<&DeviceSafetyProfile>,
        proposed_criticality: DeviceCriticality,
        proposed_digest: Sha256Digest,
        actor: &PrincipalId,
        verified: &VerifiedSafetyProfileAdjudication,
    ) -> Result<(), InventoryError> {
        let adj = verified.adjudication();
        if &adj.tenant_id != tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        if &adj.asset_id != asset_id {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication asset_id does not match target asset",
            ));
        }
        let old_criticality =
            existing_profile.map_or(DeviceCriticality::Unknown, |p| p.criticality);
        if adj.previous_criticality != old_criticality {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication previous_criticality does not match current asset criticality",
            ));
        }
        if adj.proposed_criticality != proposed_criticality {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication proposed_criticality does not match proposed profile",
            ));
        }
        if adj.proposed_profile_digest != proposed_digest {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication digest does not match proposed safety profile",
            ));
        }
        if &adj.approver == actor {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication approver must differ from actor",
            ));
        }
        let authorized = match existing_profile {
            Some(prev) => {
                prev.is_authorized_override_approver(&adj.approver)
                    || self.tenant_safety_authorities.contains(&adj.approver)
            }
            None => self.tenant_safety_authorities.contains(&adj.approver),
        };
        if !authorized {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication approver is not authorized for this asset or tenant",
            ));
        }
        Ok(())
    }

    fn next_sequence(&mut self) -> Result<u64, InventoryError> {
        let next = self
            .next_seq
            .checked_add(1)
            .ok_or(InventoryError::LimitExceeded {
                limit: "tenant.event_seq",
                max: usize::MAX,
                found: usize::MAX,
            })?;
        self.next_seq = next;
        Ok(next)
    }

    fn record_history(
        &mut self,
        asset_id: &AssetId,
        action: IdentityHistoryAction,
        actor: PrincipalId,
        occurred_at_unix: u64,
        detail: String,
        related_assets: BTreeSet<AssetId>,
    ) -> Result<(), InventoryError> {
        self.check_history_capacity(asset_id, 1)?;
        let seq = self.next_sequence()?;
        self.history
            .entry(asset_id.clone())
            .or_default()
            .push(IdentityHistoryEntry {
                event_seq: seq,
                asset_id: asset_id.clone(),
                action,
                actor,
                occurred_at_unix,
                detail,
                related_assets,
            });
        Ok(())
    }

    fn emit_event(
        &mut self,
        tenant_id: &TenantId,
        kind: InventoryDomainEventKind,
        asset_id: Option<AssetId>,
        occurred_at_unix: u64,
        detail: String,
    ) -> Result<(), InventoryError> {
        self.check_outbox_capacity(1)?;
        let seq = self.next_sequence()?;
        self.outbox.push(InventoryDomainEvent {
            event_seq: seq,
            tenant_id: tenant_id.clone(),
            kind,
            asset_id,
            occurred_at_unix,
            detail,
        });
        Ok(())
    }

    fn remove_quarantine_peer(&mut self, asset_id: &AssetId) {
        self.quarantine_peers.remove(asset_id);
        for peers in self.quarantine_peers.values_mut() {
            peers.remove(asset_id);
        }
        self.quarantine_peers.retain(|_, peers| !peers.is_empty());
    }

    fn has_unresolved_quarantine_peers(
        &self,
        asset_id: &AssetId,
        excluding: &BTreeSet<AssetId>,
    ) -> bool {
        let Some(peers) = self.quarantine_peers.get(asset_id) else {
            return false;
        };
        peers.iter().any(|peer_id| {
            !excluding.contains(peer_id)
                && self.assets.get(peer_id).is_some_and(|peer| {
                    matches!(
                        peer.lifecycle_state,
                        AssetLifecycleState::Active | AssetLifecycleState::Quarantined
                    )
                })
        })
    }

    fn live_quarantine_peers(&self, asset_id: &AssetId) -> BTreeSet<AssetId> {
        self.quarantine_peers
            .get(asset_id)
            .map(|peers| {
                peers
                    .iter()
                    .filter(|peer_id| {
                        self.assets.get(*peer_id).is_some_and(|peer| {
                            matches!(
                                peer.lifecycle_state,
                                AssetLifecycleState::Active | AssetLifecycleState::Quarantined
                            )
                        })
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn live_authoritative_alias_collisions(
        &self,
        keys: &BTreeSet<AliasCollisionKey>,
        now_unix: u64,
        excluded_assets: &BTreeSet<AssetId>,
    ) -> BTreeSet<AssetId> {
        if keys.is_empty() {
            return BTreeSet::new();
        }
        let mut hits = BTreeSet::new();
        for existing in self.assets.values() {
            if excluded_assets.contains(&existing.asset_id)
                || !matches!(
                    existing.lifecycle_state,
                    AssetLifecycleState::Active | AssetLifecycleState::Quarantined
                )
            {
                continue;
            }
            let collides = existing.aliases.iter().any(|alias| {
                InMemoryInventoryStore::is_authoritative_verified(alias)
                    && alias.is_active_at(now_unix)
                    && keys.contains(&alias.collision_key())
            });
            if collides {
                hits.insert(existing.asset_id.clone());
            }
        }
        hits
    }

    fn incident_relationship_kinds(&self) -> BTreeMap<AssetId, BTreeSet<RelationshipKind>> {
        let mut by_asset: BTreeMap<AssetId, BTreeSet<RelationshipKind>> = BTreeMap::new();
        for edge in self.relationships.values() {
            if let Some(src_id) = edge.source.as_asset_id() {
                by_asset
                    .entry(src_id.clone())
                    .or_default()
                    .insert(edge.kind);
            }
            if let Some(dst_id) = edge.target.as_asset_id() {
                by_asset
                    .entry(dst_id.clone())
                    .or_default()
                    .insert(edge.kind);
            }
        }
        by_asset
    }

    fn build_opengraph_nodes(&self) -> BTreeMap<String, OpenGraphNode> {
        let mut nodes_by_id: BTreeMap<String, OpenGraphNode> = BTreeMap::new();
        for asset in self.assets.values() {
            let wire_id = RelationshipEndpoint::Asset(asset.asset_id.clone()).to_wire_id();
            let mut kinds = BTreeSet::new();
            kinds.insert("asset".to_owned());
            let mut properties = BTreeMap::new();
            properties.insert("display_name".to_owned(), asset.display_name.clone());
            properties.insert(
                "lifecycle_state".to_owned(),
                asset.lifecycle_state.as_str().to_owned(),
            );
            let criticality = self
                .safety_profiles
                .get(&asset.asset_id)
                .map_or(DeviceCriticality::Unknown, |p| p.criticality);
            properties.insert("criticality".to_owned(), criticality.as_str().to_owned());
            if let Some(hostname) = &asset.hostname {
                properties.insert("hostname".to_owned(), hostname.clone());
            }
            nodes_by_id.insert(
                wire_id.clone(),
                OpenGraphNode {
                    id: wire_id,
                    kinds,
                    properties,
                },
            );
        }
        for edge in self.relationships.values() {
            for endpoint in [&edge.source, &edge.target] {
                let wire_id = endpoint.to_wire_id();
                nodes_by_id.entry(wire_id.clone()).or_insert_with(|| {
                    let mut kinds = BTreeSet::new();
                    kinds.insert(endpoint.node_kind().to_owned());
                    OpenGraphNode {
                        id: wire_id,
                        kinds,
                        properties: BTreeMap::new(),
                    }
                });
            }
        }
        nodes_by_id
    }
}

/// Deterministic in-memory implementation of [`InventoryRepository`] enforcing strict tenant
/// isolation and all inventory identity, safety, snapshot, and query invariants.
#[derive(Debug, Default)]
pub struct InMemoryInventoryStore {
    tenants: BTreeMap<TenantId, TenantInventoryState>,
}

impl InMemoryInventoryStore {
    /// Create an empty in-memory inventory store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Execute a governor-bounded read-only [`SavedQuery`] using a caller-supplied elapsed-time
    /// clock for deterministic replay and controlled budget enforcement.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if query validation or governor ceilings fail.
    pub fn run_saved_query_with_clock(
        &mut self,
        query: &SavedQuery,
        now_unix: u64,
        max_stale_secs: u64,
        elapsed: impl FnMut() -> Duration,
    ) -> Result<QueryResult, InventoryError> {
        query.validate()?;
        let mut result = if let Some(state) = self.tenants.get(&query.tenant_id) {
            let rel_map = state.incident_relationship_kinds();
            let empty_rels = BTreeSet::new();
            let mut views = Vec::with_capacity(state.assets.len());
            for asset in state.assets.values() {
                views.push(AssetQueryView::new(
                    asset,
                    state.safety_profiles.get(&asset.asset_id),
                    state
                        .snapshots
                        .get(&asset.asset_id)
                        .and_then(|hist| hist.last()),
                    rel_map.get(&asset.asset_id).unwrap_or(&empty_rels),
                )?);
            }
            evaluate_saved_query_with_clock(query, &views, now_unix, max_stale_secs, elapsed)?
        } else {
            evaluate_saved_query_with_clock(query, &[], now_unix, max_stale_secs, elapsed)?
        };
        if let Some(state) = self.tenants.get_mut(&query.tenant_id)
            && state.check_outbox_capacity(1).is_ok()
            && state.check_seq_capacity(1).is_ok()
        {
            state.emit_event(
                &query.tenant_id,
                InventoryDomainEventKind::QueryResultAvailable,
                None,
                now_unix,
                format!(
                    "query {} matched {} assets",
                    query.query_id,
                    result.asset_ids.len()
                ),
            )?;
            result.outbox_event_emitted = true;
        }
        Ok(result)
    }

    /// Evaluate a [`DynamicGroup`] incrementally against `previous_members` using a
    /// caller-supplied elapsed-time clock for deterministic replay and controlled budget testing.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if group validation or governor ceilings fail.
    pub fn evaluate_group_with_clock(
        &self,
        group: &DynamicGroup,
        previous_members: &BTreeSet<AssetId>,
        now_unix: u64,
        max_stale_secs: u64,
        elapsed: impl FnMut() -> Duration,
    ) -> Result<DynamicGroupDiff, InventoryError> {
        if let Some(state) = self.tenants.get(&group.tenant_id) {
            let rel_map = state.incident_relationship_kinds();
            let empty_rels = BTreeSet::new();
            let mut views = Vec::with_capacity(state.assets.len());
            for asset in state.assets.values() {
                views.push(AssetQueryView::new(
                    asset,
                    state.safety_profiles.get(&asset.asset_id),
                    state
                        .snapshots
                        .get(&asset.asset_id)
                        .and_then(|hist| hist.last()),
                    rel_map.get(&asset.asset_id).unwrap_or(&empty_rels),
                )?);
            }
            evaluate_dynamic_group_with_clock(
                group,
                &views,
                previous_members,
                now_unix,
                max_stale_secs,
                elapsed,
            )
        } else {
            evaluate_dynamic_group_with_clock(
                group,
                &[],
                previous_members,
                now_unix,
                max_stale_secs,
                elapsed,
            )
        }
    }

    fn require_non_nil_tenant(tenant_id: &TenantId) -> Result<(), InventoryError> {
        if tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        Ok(())
    }

    fn get_or_create_tenant_mut(
        &mut self,
        tenant_id: &TenantId,
    ) -> Result<&mut TenantInventoryState, InventoryError> {
        if !self.tenants.contains_key(tenant_id) && self.tenants.len() >= MAX_TENANTS {
            return Err(InventoryError::LimitExceeded {
                limit: "store.tenants",
                max: MAX_TENANTS,
                found: self.tenants.len().saturating_add(1),
            });
        }
        Ok(self.tenants.entry(tenant_id.clone()).or_default())
    }

    const fn is_authoritative_verified(alias: &VerifiedExternalIdAlias) -> bool {
        alias.is_verified_authoritative()
    }

    fn merge_observed_alias(
        map: &mut BTreeMap<AliasCollisionKey, VerifiedExternalIdAlias>,
        alias_ts: &mut BTreeMap<AliasCollisionKey, u64>,
        incoming: VerifiedExternalIdAlias,
        observed_at_unix: u64,
        stored_watermark: u64,
        changed_keys: &mut BTreeSet<AliasCollisionKey>,
    ) -> Result<(), InventoryError> {
        let key = incoming.collision_key();
        if let Some(existing) = map.get(&key) {
            if Self::is_authoritative_verified(existing)
                && !Self::is_authoritative_verified(&incoming)
            {
                return Err(InventoryError::AdjudicationConflict(
                    "weak or unverified alias cannot displace authoritative enrolled alias",
                ));
            }
            let existing_ts = alias_ts.get(&key).copied().unwrap_or(stored_watermark);
            if observed_at_unix < existing_ts {
                // Delayed/out-of-order observation MUST NOT overwrite newer alias state.
                return Ok(());
            }
            if *existing != incoming {
                changed_keys.insert(key.clone());
                map.insert(key.clone(), incoming);
            }
            alias_ts.insert(key, observed_at_unix);
            return Ok(());
        }
        if observed_at_unix < stored_watermark {
            // Delayed observation older than the asset's current watermark MUST NOT re-attach or
            // inject stale aliases onto newer asset state.
            return Ok(());
        }
        changed_keys.insert(key.clone());
        map.insert(key.clone(), incoming);
        alias_ts.insert(key, observed_at_unix);
        Ok(())
    }

    fn validate_aliases(
        tenant_id: &TenantId,
        aliases: &[VerifiedExternalIdAlias],
        now_unix: u64,
    ) -> Result<(Vec<AliasCollisionKey>, Vec<AliasCollisionKey>), InventoryError> {
        if aliases.is_empty() {
            return Err(InventoryError::InvalidField {
                field: "observation.aliases",
                detail: "at least one alias is required",
            });
        }
        if aliases.len() > MAX_ALIASES_PER_ASSET {
            return Err(InventoryError::LimitExceeded {
                limit: "asset.aliases",
                max: MAX_ALIASES_PER_ASSET,
                found: aliases.len(),
            });
        }
        let mut seen_keys = BTreeSet::new();
        let mut active_auth_keys = Vec::new();
        let mut active_weak_keys = Vec::new();
        for alias in aliases {
            if alias.tenant_id() != tenant_id {
                return Err(InventoryError::TenantMismatch);
            }
            alias.alias().validate()?;
            let key = alias.collision_key();
            if !seen_keys.insert(key.clone()) {
                return Err(InventoryError::DuplicateEntity {
                    kind: "alias",
                    id: key.to_string(),
                });
            }
            if alias.is_active_at(now_unix) {
                if alias.is_verified_authoritative() {
                    active_auth_keys.push(key);
                } else {
                    active_weak_keys.push(key);
                }
            }
        }
        if active_auth_keys.is_empty() && active_weak_keys.is_empty() {
            return Err(InventoryError::InvalidField {
                field: "observation.aliases",
                detail: "at least one alias must be active at observation time",
            });
        }
        Ok((active_auth_keys, active_weak_keys))
    }
}

impl InventoryRepository for InMemoryInventoryStore {
    fn correlate_or_register_asset(
        &mut self,
        request: AssetObservationRequest,
    ) -> Result<CorrelationOutcome, InventoryError> {
        Self::require_non_nil_tenant(&request.tenant_id)?;
        validate_printable_bounded(&request.display_name, "observation.display_name")?;
        if let Some(hostname) = &request.hostname {
            validate_printable_bounded(hostname, "observation.hostname")?;
        }
        let (active_auth_keys, _active_weak_keys) = Self::validate_aliases(
            &request.tenant_id,
            &request.aliases,
            request.observed_at_unix,
        )?;

        let state = self.get_or_create_tenant_mut(&request.tenant_id)?;

        // Weak-identifier-only observations NEVER auto-merge into or displace any existing asset.
        if active_auth_keys.is_empty() {
            if state.assets.contains_key(&request.proposed_asset_id) {
                return Err(InventoryError::DuplicateEntity {
                    kind: "asset",
                    id: request.proposed_asset_id.to_string(),
                });
            }
            state.check_asset_capacity(1)?;
            state.check_history_capacity(&request.proposed_asset_id, 1)?;
            state.check_outbox_capacity(1)?;
            state.check_seq_capacity(2)?;
            let alias_timestamps: BTreeMap<AliasCollisionKey, u64> = request
                .aliases
                .iter()
                .map(|a| (a.collision_key(), request.observed_at_unix))
                .collect();
            let asset = Asset {
                tenant_id: request.tenant_id.clone(),
                asset_id: request.proposed_asset_id.clone(),
                display_name: request.display_name,
                hostname: request.hostname,
                lifecycle_state: AssetLifecycleState::Active,
                aliases: request.aliases,
                predecessor_asset_id: None,
                authority_inheritance: AuthorityInheritancePolicy::NeverInherit,
                quarantine_reason: None,
                created_at_unix: request.observed_at_unix,
                updated_at_unix: request.observed_at_unix,
                last_seen_unix: Some(request.observed_at_unix),
                last_full_inventory_unix: None,
            };
            state
                .alias_observed_at
                .insert(asset.asset_id.clone(), alias_timestamps);
            state.assets.insert(asset.asset_id.clone(), asset);
            state.record_history(
                &request.proposed_asset_id,
                IdentityHistoryAction::Created,
                request.actor,
                request.observed_at_unix,
                "registered weak-identifier-only asset without auto-merge".to_owned(),
                BTreeSet::new(),
            )?;
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::AssetObserved,
                Some(request.proposed_asset_id.clone()),
                request.observed_at_unix,
                "weak-identifier-only asset created".to_owned(),
            )?;
            return Ok(CorrelationOutcome::WeakIdentifierOnlyNew {
                asset_id: request.proposed_asset_id,
            });
        }

        // Authoritative observation: match against existing active or quarantined assets with
        // active authoritative aliases.
        let mut matched_assets = BTreeSet::new();
        let mut multi_match_key: Option<AliasCollisionKey> = None;
        let mut first_key: Option<AliasCollisionKey> = None;

        for auth_key in &active_auth_keys {
            let mut key_hits = BTreeSet::new();
            for existing in state.assets.values() {
                if !matches!(
                    existing.lifecycle_state,
                    AssetLifecycleState::Active | AssetLifecycleState::Quarantined
                ) {
                    continue;
                }
                let has_match = existing.aliases.iter().any(|alias| {
                    Self::is_authoritative_verified(alias)
                        && alias.is_active_at(request.observed_at_unix)
                        && alias.collision_key() == *auth_key
                });
                if has_match {
                    key_hits.insert(existing.asset_id.clone());
                }
            }
            if !key_hits.is_empty() && first_key.is_none() {
                first_key = Some(auth_key.clone());
            }
            if key_hits.len() > 1 && multi_match_key.is_none() {
                multi_match_key = Some(auth_key.clone());
            }
            matched_assets.extend(key_hits);
        }

        if matched_assets.len() > 1 {
            let (reason, collision_key) = if let Some(key) = multi_match_key {
                (AmbiguityReason::AliasCollisionAcrossAssets, key)
            } else if let Some(key) = first_key {
                (AmbiguityReason::ConflictingAuthoritativeAliases, key)
            } else {
                return Err(InventoryError::AdjudicationConflict(
                    "ambiguous correlation without collision key",
                ));
            };
            let seq_needed =
                u64::try_from(matched_assets.len().saturating_mul(2)).map_err(|_| {
                    InventoryError::LimitExceeded {
                        limit: "tenant.event_seq",
                        max: usize::MAX,
                        found: usize::MAX,
                    }
                })?;
            state.check_seq_capacity(seq_needed)?;
            state.check_outbox_capacity(matched_assets.len())?;
            for asset_id in &matched_assets {
                state.check_history_capacity(asset_id, 1)?;
            }

            let detail = format!("quarantined due to {} ({collision_key})", reason.as_str());
            for asset_id in &matched_assets {
                if let Some(asset) = state.assets.get_mut(asset_id) {
                    asset.lifecycle_state = AssetLifecycleState::Quarantined;
                    asset.quarantine_reason = Some(detail.clone());
                    asset.updated_at_unix = asset.updated_at_unix.max(request.observed_at_unix);
                }
                let mut related = matched_assets.clone();
                related.remove(asset_id);
                state
                    .quarantine_peers
                    .entry(asset_id.clone())
                    .or_default()
                    .extend(related.iter().cloned());
                state.record_history(
                    asset_id,
                    IdentityHistoryAction::Quarantined,
                    request.actor.clone(),
                    request.observed_at_unix,
                    detail.clone(),
                    related,
                )?;
                state.emit_event(
                    &request.tenant_id,
                    InventoryDomainEventKind::AssetQuarantined,
                    Some(asset_id.clone()),
                    request.observed_at_unix,
                    detail.clone(),
                )?;
            }
            return Ok(CorrelationOutcome::QuarantinedAmbiguous {
                asset_ids: matched_assets,
                collision_key,
                reason,
            });
        }

        if let Some(existing_id) = matched_assets.into_iter().next() {
            let Some(existing_ref) = state.assets.get(&existing_id) else {
                return Err(InventoryError::AssetNotFound(existing_id.to_string()));
            };
            if existing_ref.lifecycle_state == AssetLifecycleState::Quarantined {
                return Err(InventoryError::AssetQuarantined(existing_id.to_string()));
            }
            let stored_watermark = existing_ref
                .updated_at_unix
                .max(existing_ref.last_seen_unix.unwrap_or(0))
                .max(existing_ref.last_full_inventory_unix.unwrap_or(0));
            let mut merged_by_key: BTreeMap<AliasCollisionKey, VerifiedExternalIdAlias> =
                existing_ref
                    .aliases
                    .iter()
                    .map(|a| (a.collision_key(), a.clone()))
                    .collect();
            let mut merged_alias_ts: BTreeMap<AliasCollisionKey, u64> = state
                .alias_observed_at
                .get(&existing_id)
                .cloned()
                .unwrap_or_else(|| {
                    existing_ref
                        .aliases
                        .iter()
                        .map(|a| (a.collision_key(), existing_ref.updated_at_unix))
                        .collect()
                });
            let mut changed_keys = BTreeSet::new();
            for incoming in request.aliases {
                Self::merge_observed_alias(
                    &mut merged_by_key,
                    &mut merged_alias_ts,
                    incoming,
                    request.observed_at_unix,
                    stored_watermark,
                    &mut changed_keys,
                )?;
            }
            if merged_by_key.len() > MAX_ALIASES_PER_ASSET {
                return Err(InventoryError::LimitExceeded {
                    limit: "asset.aliases",
                    max: MAX_ALIASES_PER_ASSET,
                    found: merged_by_key.len(),
                });
            }
            let record_alias_history = !changed_keys.is_empty();
            state.check_outbox_capacity(1)?;
            if record_alias_history {
                state.check_history_capacity(&existing_id, 1)?;
                state.check_seq_capacity(2)?;
            } else {
                state.check_seq_capacity(1)?;
            }

            if let Some(existing) = state.assets.get_mut(&existing_id) {
                existing.aliases = merged_by_key.into_values().collect();
                if request.observed_at_unix >= stored_watermark {
                    existing.display_name = request.display_name;
                    if request.hostname.is_some() {
                        existing.hostname = request.hostname;
                    }
                }
                existing.updated_at_unix = existing.updated_at_unix.max(request.observed_at_unix);
                existing.last_seen_unix = Some(
                    existing
                        .last_seen_unix
                        .map_or(request.observed_at_unix, |prev| {
                            prev.max(request.observed_at_unix)
                        }),
                );
            }
            state
                .alias_observed_at
                .insert(existing_id.clone(), merged_alias_ts);

            if record_alias_history {
                let keys_summary = changed_keys
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                state.record_history(
                    &existing_id,
                    IdentityHistoryAction::AliasesUpdated,
                    request.actor,
                    request.observed_at_unix,
                    format!("updated aliases on matched asset: {keys_summary}"),
                    BTreeSet::new(),
                )?;
            }
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::AssetObserved,
                Some(existing_id.clone()),
                request.observed_at_unix,
                "authoritative identity matched existing active asset".to_owned(),
            )?;
            return Ok(CorrelationOutcome::MatchedExisting {
                asset_id: existing_id,
            });
        }

        // No existing authoritative asset matched: register a brand new authoritative asset.
        if state.assets.contains_key(&request.proposed_asset_id) {
            return Err(InventoryError::DuplicateEntity {
                kind: "asset",
                id: request.proposed_asset_id.to_string(),
            });
        }
        state.check_asset_capacity(1)?;
        state.check_history_capacity(&request.proposed_asset_id, 1)?;
        state.check_outbox_capacity(1)?;
        state.check_seq_capacity(2)?;
        let alias_timestamps: BTreeMap<AliasCollisionKey, u64> = request
            .aliases
            .iter()
            .map(|a| (a.collision_key(), request.observed_at_unix))
            .collect();
        let asset = Asset {
            tenant_id: request.tenant_id.clone(),
            asset_id: request.proposed_asset_id.clone(),
            display_name: request.display_name,
            hostname: request.hostname,
            lifecycle_state: AssetLifecycleState::Active,
            aliases: request.aliases,
            predecessor_asset_id: None,
            authority_inheritance: AuthorityInheritancePolicy::NeverInherit,
            quarantine_reason: None,
            created_at_unix: request.observed_at_unix,
            updated_at_unix: request.observed_at_unix,
            last_seen_unix: Some(request.observed_at_unix),
            last_full_inventory_unix: None,
        };
        state
            .alias_observed_at
            .insert(asset.asset_id.clone(), alias_timestamps);
        state.assets.insert(asset.asset_id.clone(), asset);
        state.record_history(
            &request.proposed_asset_id,
            IdentityHistoryAction::Created,
            request.actor,
            request.observed_at_unix,
            "registered new authoritative asset".to_owned(),
            BTreeSet::new(),
        )?;
        state.emit_event(
            &request.tenant_id,
            InventoryDomainEventKind::AssetObserved,
            Some(request.proposed_asset_id.clone()),
            request.observed_at_unix,
            "authoritative asset created".to_owned(),
        )?;
        Ok(CorrelationOutcome::CreatedNew {
            asset_id: request.proposed_asset_id,
        })
    }

    fn reconcile_lifecycle_event(
        &mut self,
        request: LifecycleReconciliationRequest,
    ) -> Result<Asset, InventoryError> {
        Self::require_non_nil_tenant(&request.tenant_id)?;
        validate_printable_bounded(
            &request.successor_display_name,
            "lifecycle.successor_display_name",
        )?;
        if let Some(hostname) = &request.successor_hostname {
            validate_printable_bounded(hostname, "lifecycle.successor_hostname")?;
        }
        validate_printable_bounded(&request.reason, "lifecycle.reason")?;
        if request.predecessor_asset_id == request.successor_asset_id {
            return Err(InventoryError::AdjudicationConflict(
                "successor asset id must differ from predecessor asset id",
            ));
        }
        let (active_auth_keys, _active_weak_keys) = Self::validate_aliases(
            &request.tenant_id,
            &request.successor_aliases,
            request.occurred_at_unix,
        )?;

        let Some(state) = self.tenants.get_mut(&request.tenant_id) else {
            return Err(InventoryError::AssetNotFound(
                request.predecessor_asset_id.to_string(),
            ));
        };
        if state.assets.contains_key(&request.successor_asset_id) {
            return Err(InventoryError::DuplicateEntity {
                kind: "asset",
                id: request.successor_asset_id.to_string(),
            });
        }
        let Some(predecessor) = state.assets.get(&request.predecessor_asset_id) else {
            return Err(InventoryError::AssetNotFound(
                request.predecessor_asset_id.to_string(),
            ));
        };
        match predecessor.lifecycle_state {
            AssetLifecycleState::Active => {}
            AssetLifecycleState::Quarantined => {
                return Err(InventoryError::AssetQuarantined(
                    request.predecessor_asset_id.to_string(),
                ));
            }
            AssetLifecycleState::Retired
            | AssetLifecycleState::Cloned
            | AssetLifecycleState::Reimaged => {
                return Err(InventoryError::AssetInactive(
                    request.predecessor_asset_id.to_string(),
                ));
            }
        }
        let auth_key_set: BTreeSet<AliasCollisionKey> = active_auth_keys.into_iter().collect();
        let mut excluded = BTreeSet::new();
        if request.kind.predecessor_next_state() != AssetLifecycleState::Active {
            excluded.insert(request.predecessor_asset_id.clone());
        }
        if !state
            .live_authoritative_alias_collisions(&auth_key_set, request.occurred_at_unix, &excluded)
            .is_empty()
        {
            return Err(InventoryError::AdjudicationConflict(
                "successor authoritative alias collides with an existing active or quarantined asset",
            ));
        }
        state.check_asset_capacity(1)?;
        state.check_history_capacity(&request.predecessor_asset_id, 1)?;
        state.check_history_capacity(&request.successor_asset_id, 1)?;
        state.check_outbox_capacity(1)?;
        state.check_seq_capacity(3)?;

        if let Some(predecessor_mut) = state.assets.get_mut(&request.predecessor_asset_id) {
            predecessor_mut.lifecycle_state = request.kind.predecessor_next_state();
            predecessor_mut.updated_at_unix = predecessor_mut
                .updated_at_unix
                .max(request.occurred_at_unix);
        }

        let successor_alias_ts: BTreeMap<AliasCollisionKey, u64> = request
            .successor_aliases
            .iter()
            .map(|a| (a.collision_key(), request.occurred_at_unix))
            .collect();
        let successor = Asset {
            tenant_id: request.tenant_id.clone(),
            asset_id: request.successor_asset_id.clone(),
            display_name: request.successor_display_name,
            hostname: request.successor_hostname,
            lifecycle_state: AssetLifecycleState::Active,
            aliases: request.successor_aliases,
            predecessor_asset_id: Some(request.predecessor_asset_id.clone()),
            authority_inheritance: AuthorityInheritancePolicy::NeverInherit,
            quarantine_reason: None,
            created_at_unix: request.occurred_at_unix,
            updated_at_unix: request.occurred_at_unix,
            last_seen_unix: Some(request.occurred_at_unix),
            last_full_inventory_unix: None,
        };
        state
            .alias_observed_at
            .insert(successor.asset_id.clone(), successor_alias_ts);
        state
            .assets
            .insert(successor.asset_id.clone(), successor.clone());

        let detail = format!("lifecycle {}: {}", request.kind.as_str(), request.reason);
        let mut pred_related = BTreeSet::new();
        pred_related.insert(request.successor_asset_id.clone());
        state.record_history(
            &request.predecessor_asset_id,
            IdentityHistoryAction::LifecycleReconciled,
            request.actor.clone(),
            request.occurred_at_unix,
            detail.clone(),
            pred_related,
        )?;
        let mut succ_related = BTreeSet::new();
        succ_related.insert(request.predecessor_asset_id);
        state.record_history(
            &request.successor_asset_id,
            IdentityHistoryAction::LifecycleReconciled,
            request.actor,
            request.occurred_at_unix,
            detail.clone(),
            succ_related,
        )?;
        state.emit_event(
            &request.tenant_id,
            InventoryDomainEventKind::AssetObserved,
            Some(request.successor_asset_id),
            request.occurred_at_unix,
            detail,
        )?;
        Ok(successor)
    }

    fn adjudicate_merge(
        &mut self,
        request: MergeAdjudicationRequest,
    ) -> Result<Asset, InventoryError> {
        Self::require_non_nil_tenant(&request.tenant_id)?;
        validate_printable_bounded(&request.reason, "merge.reason")?;
        if request.retired_asset_ids.is_empty() {
            return Err(InventoryError::AdjudicationConflict(
                "merge requires at least one retired asset",
            ));
        }
        if request
            .retired_asset_ids
            .contains(&request.survivor_asset_id)
        {
            return Err(InventoryError::AdjudicationConflict(
                "survivor asset cannot also be in retired_asset_ids",
            ));
        }

        let Some(state) = self.tenants.get_mut(&request.tenant_id) else {
            return Err(InventoryError::AssetNotFound(
                request.survivor_asset_id.to_string(),
            ));
        };
        let Some(survivor_ref) = state.assets.get(&request.survivor_asset_id) else {
            return Err(InventoryError::AssetNotFound(
                request.survivor_asset_id.to_string(),
            ));
        };
        if !matches!(
            survivor_ref.lifecycle_state,
            AssetLifecycleState::Active | AssetLifecycleState::Quarantined
        ) {
            return Err(InventoryError::AdjudicationConflict(
                "merge survivor asset must be active or quarantined",
            ));
        }
        let survivor_was_quarantined =
            survivor_ref.lifecycle_state == AssetLifecycleState::Quarantined;
        for retired_id in &request.retired_asset_ids {
            let Some(retired) = state.assets.get(retired_id) else {
                return Err(InventoryError::AssetNotFound(retired_id.to_string()));
            };
            if !matches!(
                retired.lifecycle_state,
                AssetLifecycleState::Active | AssetLifecycleState::Quarantined
            ) {
                return Err(InventoryError::AdjudicationConflict(
                    "merge retired asset must be active or quarantined",
                ));
            }
        }

        let mut carried_aliases: BTreeMap<AliasCollisionKey, VerifiedExternalIdAlias> =
            survivor_ref
                .aliases
                .iter()
                .map(|al| (al.collision_key(), al.clone()))
                .collect();
        let mut carried_alias_ts: BTreeMap<AliasCollisionKey, u64> = state
            .alias_observed_at
            .get(&request.survivor_asset_id)
            .cloned()
            .unwrap_or_else(|| {
                survivor_ref
                    .aliases
                    .iter()
                    .map(|al| (al.collision_key(), survivor_ref.updated_at_unix))
                    .collect()
            });

        if request.carry_aliases {
            for retired_id in &request.retired_asset_ids {
                if let Some(retired) = state.assets.get(retired_id) {
                    let retired_ts_map = state.alias_observed_at.get(retired_id);
                    for alias in &retired.aliases {
                        let key = alias.collision_key();
                        let retired_ts = retired_ts_map
                            .and_then(|m| m.get(&key).copied())
                            .unwrap_or(retired.updated_at_unix)
                            .max(request.occurred_at_unix);
                        if let Some(existing) = carried_aliases.get(&key) {
                            if !Self::is_authoritative_verified(existing)
                                && Self::is_authoritative_verified(alias)
                            {
                                carried_aliases.insert(key.clone(), alias.clone());
                                carried_alias_ts.insert(key, retired_ts);
                            }
                        } else {
                            carried_aliases.insert(key.clone(), alias.clone());
                            carried_alias_ts.insert(key, retired_ts);
                        }
                    }
                }
            }
            if carried_aliases.len() > MAX_ALIASES_PER_ASSET {
                return Err(InventoryError::LimitExceeded {
                    limit: "asset.aliases",
                    max: MAX_ALIASES_PER_ASSET,
                    found: carried_aliases.len(),
                });
            }
        }

        let final_survivor_aliases: Vec<VerifiedExternalIdAlias> = if request.carry_aliases {
            carried_aliases.into_values().collect()
        } else {
            survivor_ref.aliases.clone()
        };

        // Determine whether any unresolved quarantine peer or colliding active authoritative alias
        // remains after retiring `request.retired_asset_ids`.
        let has_unresolved_peers = state.has_unresolved_quarantine_peers(
            &request.survivor_asset_id,
            &request.retired_asset_ids,
        );
        let survivor_auth_keys: BTreeSet<AliasCollisionKey> = final_survivor_aliases
            .iter()
            .filter(|al| {
                Self::is_authoritative_verified(al) && al.is_active_at(request.occurred_at_unix)
            })
            .map(VerifiedExternalIdAlias::collision_key)
            .collect();
        let mut excluded = request.retired_asset_ids.clone();
        excluded.insert(request.survivor_asset_id.clone());
        let conflicting_peers = state.live_authoritative_alias_collisions(
            &survivor_auth_keys,
            request.occurred_at_unix,
            &excluded,
        );

        let should_quarantine_survivor =
            (survivor_was_quarantined && has_unresolved_peers) || !conflicting_peers.is_empty();
        let survivor_newly_quarantined = !survivor_was_quarantined && should_quarantine_survivor;
        let newly_quarantined_peers: Vec<AssetId> = conflicting_peers
            .iter()
            .filter(|peer_id| {
                state
                    .assets
                    .get(*peer_id)
                    .is_some_and(|peer| peer.lifecycle_state == AssetLifecycleState::Active)
            })
            .cloned()
            .collect();

        // Enforce fail-closed safety-profile reconciliation before committing merge mutations.
        let reconciled_profile_update: Option<(DeviceSafetyProfile, String)> = if let Some(
            reconciliation,
        ) =
            request.safety_reconciliation
        {
            reconciliation.reconciled_profile.validate()?;
            if reconciliation.reconciled_profile.tenant_id != request.tenant_id {
                return Err(InventoryError::TenantMismatch);
            }
            if reconciliation.reconciled_profile.asset_id != request.survivor_asset_id {
                return Err(InventoryError::InvalidField {
                    field: "merge.safety_reconciliation.reconciled_profile.asset_id",
                    detail: "reconciled profile asset_id must match survivor_asset_id",
                });
            }
            let reconciled_digest = reconciliation.reconciled_profile.canonical_digest()?;
            let mut involved_assets = request.retired_asset_ids.clone();
            involved_assets.insert(request.survivor_asset_id.clone());

            let mut adjudicated_assets = BTreeSet::new();
            let mut approver_summary = Vec::new();
            for verified in &reconciliation.adjudications {
                let adj = verified.adjudication();
                if !involved_assets.contains(&adj.asset_id) {
                    return Err(InventoryError::AdjudicationConflict(
                        "merge safety adjudication references an asset not involved in the merge",
                    ));
                }
                if !adjudicated_assets.insert(adj.asset_id.clone()) {
                    return Err(InventoryError::AdjudicationConflict(
                        "duplicate safety profile adjudication for the same asset in merge reconciliation",
                    ));
                }
                let existing = state.safety_profiles.get(&adj.asset_id);
                state.validate_verified_profile_adjudication(
                    &request.tenant_id,
                    &adj.asset_id,
                    existing,
                    reconciliation.reconciled_profile.criticality,
                    reconciled_digest,
                    &request.actor,
                    verified,
                )?;
                approver_summary.push(format!("{}={}", adj.asset_id, adj.approver));
            }
            for asset_id in &involved_assets {
                let existing = state.safety_profiles.get(asset_id);
                if safety_profile_update_requires_adjudication(
                    existing,
                    &reconciliation.reconciled_profile,
                ) && !adjudicated_assets.contains(asset_id)
                {
                    return Err(InventoryError::AdjudicationConflict(
                        "merge safety reconciliation requires verified adjudication for every involved asset whose safety posture is initialized or relaxed",
                    ));
                }
            }
            let old_survivor_crit = state
                .safety_profiles
                .get(&request.survivor_asset_id)
                .map_or(DeviceCriticality::Unknown, |p| p.criticality);
            let detail = if approver_summary.is_empty() {
                format!(
                    "merge safety profile reconciled {} -> {} by {}: {}",
                    old_survivor_crit.as_str(),
                    reconciliation.reconciled_profile.criticality.as_str(),
                    request.actor,
                    request.reason
                )
            } else {
                format!(
                    "merge safety profile reconciled {} -> {} by {} (adjudications: {}): {}",
                    old_survivor_crit.as_str(),
                    reconciliation.reconciled_profile.criticality.as_str(),
                    request.actor,
                    approver_summary.join(", "),
                    request.reason
                )
            };
            Some((reconciliation.reconciled_profile, detail))
        } else {
            let survivor_profile = state.safety_profiles.get(&request.survivor_asset_id);
            for retired_id in &request.retired_asset_ids {
                let retired_profile = state.safety_profiles.get(retired_id);
                match (survivor_profile, retired_profile) {
                    (None, None) => {}
                    (Some(_), None) | (None, Some(_)) => {
                        return Err(InventoryError::AdjudicationConflict(
                            "merging profiled and unprofiled assets requires explicit safety_reconciliation",
                        ));
                    }
                    (Some(surv), Some(ret)) => {
                        if safety_profile_update_requires_adjudication(Some(ret), surv) {
                            return Err(InventoryError::AdjudicationConflict(
                                "merge survivor safety profile does not strictly dominate retired asset safety profile; explicit safety_reconciliation required",
                            ));
                        }
                    }
                }
            }
            None
        };

        let has_safety_reconciliation = reconciled_profile_update.is_some();
        let quarantine_events =
            usize::from(survivor_newly_quarantined).saturating_add(newly_quarantined_peers.len());
        let outbox_needed = 1usize
            .saturating_add(quarantine_events)
            .saturating_add(usize::from(has_safety_reconciliation));
        let seq_needed = u64::try_from(
            request
                .retired_asset_ids
                .len()
                .saturating_add(2)
                .saturating_add(quarantine_events.saturating_mul(2))
                .saturating_add(usize::from(has_safety_reconciliation).saturating_mul(2)),
        )
        .map_err(|_| InventoryError::LimitExceeded {
            limit: "tenant.event_seq",
            max: usize::MAX,
            found: usize::MAX,
        })?;
        state.check_seq_capacity(seq_needed)?;
        state.check_outbox_capacity(outbox_needed)?;
        state.check_history_capacity(
            &request.survivor_asset_id,
            1usize
                .saturating_add(usize::from(survivor_newly_quarantined))
                .saturating_add(usize::from(has_safety_reconciliation)),
        )?;
        for retired_id in &request.retired_asset_ids {
            state.check_history_capacity(retired_id, 1)?;
        }
        for peer_id in &newly_quarantined_peers {
            state.check_history_capacity(peer_id, 1)?;
        }

        for retired_id in &request.retired_asset_ids {
            if let Some(retired) = state.assets.get_mut(retired_id) {
                retired.lifecycle_state = AssetLifecycleState::Retired;
                retired.quarantine_reason = None;
                retired.updated_at_unix = retired.updated_at_unix.max(request.occurred_at_unix);
            }
            state.remove_quarantine_peer(retired_id);
            let mut rel = BTreeSet::new();
            rel.insert(request.survivor_asset_id.clone());
            state.record_history(
                retired_id,
                IdentityHistoryAction::Merged,
                request.actor.clone(),
                request.occurred_at_unix,
                format!(
                    "merged into {}: {}",
                    request.survivor_asset_id, request.reason
                ),
                rel,
            )?;
        }

        let conflict_detail =
            "quarantined after merge due to live authoritative alias collision".to_owned();
        if !should_quarantine_survivor {
            state.remove_quarantine_peer(&request.survivor_asset_id);
        } else {
            for peer_id in &conflicting_peers {
                state
                    .quarantine_peers
                    .entry(request.survivor_asset_id.clone())
                    .or_default()
                    .insert(peer_id.clone());
                state
                    .quarantine_peers
                    .entry(peer_id.clone())
                    .or_default()
                    .insert(request.survivor_asset_id.clone());
            }
        }

        let survivor_clone = {
            let Some(survivor) = state.assets.get_mut(&request.survivor_asset_id) else {
                return Err(InventoryError::AssetNotFound(
                    request.survivor_asset_id.to_string(),
                ));
            };
            if request.carry_aliases {
                survivor.aliases = final_survivor_aliases;
            }
            if should_quarantine_survivor {
                survivor.lifecycle_state = AssetLifecycleState::Quarantined;
                if !conflicting_peers.is_empty() || survivor.quarantine_reason.is_none() {
                    survivor.quarantine_reason = Some(conflict_detail.clone());
                }
            } else {
                survivor.lifecycle_state = AssetLifecycleState::Active;
                survivor.quarantine_reason = None;
            }
            survivor.updated_at_unix = survivor.updated_at_unix.max(request.occurred_at_unix);
            survivor.clone()
        };
        if request.carry_aliases {
            state
                .alias_observed_at
                .insert(request.survivor_asset_id.clone(), carried_alias_ts);
        }

        for peer_id in &newly_quarantined_peers {
            if let Some(peer) = state.assets.get_mut(peer_id) {
                peer.lifecycle_state = AssetLifecycleState::Quarantined;
                peer.quarantine_reason = Some(conflict_detail.clone());
                peer.updated_at_unix = peer.updated_at_unix.max(request.occurred_at_unix);
            }
            let mut rel = BTreeSet::new();
            rel.insert(request.survivor_asset_id.clone());
            state.record_history(
                peer_id,
                IdentityHistoryAction::Quarantined,
                request.actor.clone(),
                request.occurred_at_unix,
                conflict_detail.clone(),
                rel,
            )?;
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::AssetQuarantined,
                Some(peer_id.clone()),
                request.occurred_at_unix,
                conflict_detail.clone(),
            )?;
        }

        state.record_history(
            &request.survivor_asset_id,
            IdentityHistoryAction::Merged,
            request.actor.clone(),
            request.occurred_at_unix,
            request.reason.clone(),
            request.retired_asset_ids,
        )?;
        if let Some((reconciled_profile, safety_detail)) = reconciled_profile_update {
            state
                .safety_profiles
                .insert(request.survivor_asset_id.clone(), reconciled_profile);
            state.record_history(
                &request.survivor_asset_id,
                IdentityHistoryAction::SafetyProfileUpdated,
                request.actor.clone(),
                request.occurred_at_unix,
                safety_detail.clone(),
                BTreeSet::new(),
            )?;
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::SafetyProfileChanged,
                Some(request.survivor_asset_id.clone()),
                request.occurred_at_unix,
                safety_detail,
            )?;
        }
        if survivor_newly_quarantined {
            state.record_history(
                &request.survivor_asset_id,
                IdentityHistoryAction::Quarantined,
                request.actor,
                request.occurred_at_unix,
                conflict_detail.clone(),
                conflicting_peers,
            )?;
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::AssetQuarantined,
                Some(request.survivor_asset_id.clone()),
                request.occurred_at_unix,
                conflict_detail,
            )?;
        }
        state.emit_event(
            &request.tenant_id,
            InventoryDomainEventKind::AssetIdentityMerged,
            Some(request.survivor_asset_id),
            request.occurred_at_unix,
            request.reason,
        )?;
        Ok(survivor_clone)
    }

    fn adjudicate_split(
        &mut self,
        request: SplitAdjudicationRequest,
    ) -> Result<Asset, InventoryError> {
        Self::require_non_nil_tenant(&request.tenant_id)?;
        validate_printable_bounded(&request.new_display_name, "split.new_display_name")?;
        if let Some(hostname) = &request.new_hostname {
            validate_printable_bounded(hostname, "split.new_hostname")?;
        }
        validate_printable_bounded(&request.reason, "split.reason")?;
        if request.source_asset_id == request.new_asset_id {
            return Err(InventoryError::AdjudicationConflict(
                "new split asset id must differ from source asset id",
            ));
        }
        if request.moved_alias_keys.is_empty() {
            return Err(InventoryError::AdjudicationConflict(
                "split requires at least one moved alias key",
            ));
        }

        let Some(state) = self.tenants.get_mut(&request.tenant_id) else {
            return Err(InventoryError::AssetNotFound(
                request.source_asset_id.to_string(),
            ));
        };
        if state.assets.contains_key(&request.new_asset_id) {
            return Err(InventoryError::DuplicateEntity {
                kind: "asset",
                id: request.new_asset_id.to_string(),
            });
        }
        let Some(source) = state.assets.get(&request.source_asset_id) else {
            return Err(InventoryError::AssetNotFound(
                request.source_asset_id.to_string(),
            ));
        };
        if !matches!(
            source.lifecycle_state,
            AssetLifecycleState::Active | AssetLifecycleState::Quarantined
        ) {
            return Err(InventoryError::AdjudicationConflict(
                "split requires an active or quarantined source asset",
            ));
        }

        let source_is_quarantined = source.lifecycle_state == AssetLifecycleState::Quarantined;
        let source_quarantine_reason = source.quarantine_reason.clone();

        let mut remaining = Vec::new();
        let mut moved = Vec::new();
        let mut matched_keys = BTreeSet::new();
        for alias in &source.aliases {
            let key = alias.collision_key();
            if request.moved_alias_keys.contains(&key) {
                matched_keys.insert(key);
                moved.push(alias.clone());
            } else {
                remaining.push(alias.clone());
            }
        }
        if matched_keys.len() != request.moved_alias_keys.len() {
            return Err(InventoryError::AdjudicationConflict(
                "one or more requested moved_alias_keys were not present on source asset",
            ));
        }
        if remaining.is_empty() {
            return Err(InventoryError::AdjudicationConflict(
                "split must leave at least one alias on source asset",
            ));
        }

        let moved_auth_keys: BTreeSet<AliasCollisionKey> = moved
            .iter()
            .filter(|al| {
                Self::is_authoritative_verified(al) && al.is_active_at(request.occurred_at_unix)
            })
            .map(VerifiedExternalIdAlias::collision_key)
            .collect();
        let excluded = BTreeSet::from([request.source_asset_id.clone()]);
        let moved_conflicting_peers = state.live_authoritative_alias_collisions(
            &moved_auth_keys,
            request.occurred_at_unix,
            &excluded,
        );
        let mut inherited_peers = if source_is_quarantined {
            state.live_quarantine_peers(&request.source_asset_id)
        } else {
            BTreeSet::new()
        };
        inherited_peers.extend(moved_conflicting_peers.iter().cloned());

        let new_asset_quarantined = source_is_quarantined || !moved_conflicting_peers.is_empty();
        let newly_quarantined_peers: Vec<AssetId> = moved_conflicting_peers
            .iter()
            .filter(|peer_id| {
                state
                    .assets
                    .get(*peer_id)
                    .is_some_and(|peer| peer.lifecycle_state == AssetLifecycleState::Active)
            })
            .cloned()
            .collect();

        let quarantine_events =
            usize::from(new_asset_quarantined).saturating_add(newly_quarantined_peers.len());
        let outbox_needed = 1usize.saturating_add(quarantine_events);
        let seq_needed = u64::try_from(3usize.saturating_add(quarantine_events.saturating_mul(2)))
            .map_err(|_| InventoryError::LimitExceeded {
                limit: "tenant.event_seq",
                max: usize::MAX,
                found: usize::MAX,
            })?;
        state.check_asset_capacity(1)?;
        state.check_history_capacity(&request.source_asset_id, 1)?;
        state.check_history_capacity(
            &request.new_asset_id,
            1usize.saturating_add(usize::from(new_asset_quarantined)),
        )?;
        for peer_id in &newly_quarantined_peers {
            state.check_history_capacity(peer_id, 1)?;
        }
        state.check_outbox_capacity(outbox_needed)?;
        state.check_seq_capacity(seq_needed)?;

        let source_updated = state
            .assets
            .get(&request.source_asset_id)
            .map_or(request.occurred_at_unix, |a| a.updated_at_unix);
        let source_ts_map = state
            .alias_observed_at
            .get(&request.source_asset_id)
            .cloned()
            .unwrap_or_default();
        let mut remaining_ts = BTreeMap::new();
        for al in &remaining {
            let key = al.collision_key();
            let ts = source_ts_map.get(&key).copied().unwrap_or(source_updated);
            remaining_ts.insert(key, ts);
        }
        let mut moved_ts = BTreeMap::new();
        for al in &moved {
            let key = al.collision_key();
            let ts = source_ts_map
                .get(&key)
                .copied()
                .unwrap_or(source_updated)
                .max(request.occurred_at_unix);
            moved_ts.insert(key, ts);
        }

        if let Some(source_mut) = state.assets.get_mut(&request.source_asset_id) {
            source_mut.aliases = remaining;
            source_mut.updated_at_unix = source_mut.updated_at_unix.max(request.occurred_at_unix);
        }
        state
            .alias_observed_at
            .insert(request.source_asset_id.clone(), remaining_ts);

        let new_quarantine_detail = if !moved_conflicting_peers.is_empty() {
            "quarantined after split due to live authoritative alias collision".to_owned()
        } else {
            source_quarantine_reason.unwrap_or_else(|| {
                "quarantined after split from quarantined source asset".to_owned()
            })
        };

        let new_asset = Asset {
            tenant_id: request.tenant_id.clone(),
            asset_id: request.new_asset_id.clone(),
            display_name: request.new_display_name,
            hostname: request.new_hostname,
            lifecycle_state: if new_asset_quarantined {
                AssetLifecycleState::Quarantined
            } else {
                AssetLifecycleState::Active
            },
            aliases: moved,
            predecessor_asset_id: Some(request.source_asset_id.clone()),
            authority_inheritance: AuthorityInheritancePolicy::NeverInherit,
            quarantine_reason: new_asset_quarantined.then(|| new_quarantine_detail.clone()),
            created_at_unix: request.occurred_at_unix,
            updated_at_unix: request.occurred_at_unix,
            last_seen_unix: None,
            last_full_inventory_unix: None,
        };
        state
            .alias_observed_at
            .insert(new_asset.asset_id.clone(), moved_ts);
        state
            .assets
            .insert(new_asset.asset_id.clone(), new_asset.clone());

        for peer_id in &inherited_peers {
            state
                .quarantine_peers
                .entry(request.new_asset_id.clone())
                .or_default()
                .insert(peer_id.clone());
            state
                .quarantine_peers
                .entry(peer_id.clone())
                .or_default()
                .insert(request.new_asset_id.clone());
        }

        for peer_id in &newly_quarantined_peers {
            if let Some(peer) = state.assets.get_mut(peer_id) {
                peer.lifecycle_state = AssetLifecycleState::Quarantined;
                peer.quarantine_reason = Some(new_quarantine_detail.clone());
                peer.updated_at_unix = peer.updated_at_unix.max(request.occurred_at_unix);
            }
            let mut rel = BTreeSet::new();
            rel.insert(request.new_asset_id.clone());
            state.record_history(
                peer_id,
                IdentityHistoryAction::Quarantined,
                request.actor.clone(),
                request.occurred_at_unix,
                new_quarantine_detail.clone(),
                rel,
            )?;
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::AssetQuarantined,
                Some(peer_id.clone()),
                request.occurred_at_unix,
                new_quarantine_detail.clone(),
            )?;
        }

        let mut src_rel = BTreeSet::new();
        src_rel.insert(request.new_asset_id.clone());
        state.record_history(
            &request.source_asset_id,
            IdentityHistoryAction::Split,
            request.actor.clone(),
            request.occurred_at_unix,
            request.reason.clone(),
            src_rel,
        )?;
        let mut new_rel = BTreeSet::new();
        new_rel.insert(request.source_asset_id);
        state.record_history(
            &request.new_asset_id,
            IdentityHistoryAction::Split,
            request.actor.clone(),
            request.occurred_at_unix,
            request.reason.clone(),
            new_rel,
        )?;
        if new_asset_quarantined {
            state.record_history(
                &request.new_asset_id,
                IdentityHistoryAction::Quarantined,
                request.actor,
                request.occurred_at_unix,
                new_quarantine_detail.clone(),
                inherited_peers,
            )?;
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::AssetQuarantined,
                Some(request.new_asset_id.clone()),
                request.occurred_at_unix,
                new_quarantine_detail,
            )?;
        }
        state.emit_event(
            &request.tenant_id,
            InventoryDomainEventKind::AssetIdentitySplit,
            Some(request.new_asset_id),
            request.occurred_at_unix,
            request.reason,
        )?;
        Ok(new_asset)
    }

    fn clear_quarantine(
        &mut self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        actor: PrincipalId,
        occurred_at_unix: u64,
        reason: String,
    ) -> Result<Asset, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        validate_printable_bounded(&reason, "clear_quarantine.reason")?;
        let Some(state) = self.tenants.get_mut(tenant_id) else {
            return Err(InventoryError::AssetNotFound(asset_id.to_string()));
        };
        let Some(asset) = state.assets.get(asset_id) else {
            return Err(InventoryError::AssetNotFound(asset_id.to_string()));
        };
        if asset.lifecycle_state != AssetLifecycleState::Quarantined {
            return Err(InventoryError::AdjudicationConflict(
                "asset is not currently quarantined",
            ));
        }
        let active_auth_keys: BTreeSet<AliasCollisionKey> = asset
            .aliases
            .iter()
            .filter(|al| Self::is_authoritative_verified(al) && al.is_active_at(occurred_at_unix))
            .map(VerifiedExternalIdAlias::collision_key)
            .collect();
        let excluded = BTreeSet::from([asset_id.clone()]);
        if !state
            .live_authoritative_alias_collisions(&active_auth_keys, occurred_at_unix, &excluded)
            .is_empty()
        {
            return Err(InventoryError::AdjudicationConflict(
                "cannot clear quarantine while an active authoritative alias collides with another live asset",
            ));
        }
        state.check_history_capacity(asset_id, 1)?;
        state.check_outbox_capacity(1)?;
        state.check_seq_capacity(2)?;

        let updated = {
            let Some(asset_mut) = state.assets.get_mut(asset_id) else {
                return Err(InventoryError::AssetNotFound(asset_id.to_string()));
            };
            asset_mut.lifecycle_state = AssetLifecycleState::Active;
            asset_mut.quarantine_reason = None;
            asset_mut.updated_at_unix = asset_mut.updated_at_unix.max(occurred_at_unix);
            asset_mut.clone()
        };
        state.remove_quarantine_peer(asset_id);
        state.record_history(
            asset_id,
            IdentityHistoryAction::QuarantineCleared,
            actor,
            occurred_at_unix,
            reason.clone(),
            BTreeSet::new(),
        )?;
        state.emit_event(
            tenant_id,
            InventoryDomainEventKind::AssetQuarantineCleared,
            Some(asset_id.clone()),
            occurred_at_unix,
            reason,
        )?;
        Ok(updated)
    }

    fn get_asset(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<Asset>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .and_then(|state| state.assets.get(asset_id).cloned()))
    }

    fn list_assets(&self, tenant_id: &TenantId) -> Result<Vec<Asset>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .map(|state| state.assets.values().cloned().collect())
            .unwrap_or_default())
    }

    fn ingest_snapshot(
        &mut self,
        snapshot: AuthenticatedSnapshot,
        now_unix: u64,
    ) -> Result<(), InventoryError> {
        snapshot.snapshot().validate_at(now_unix)?;
        let snapshot = snapshot.into_snapshot();
        let Some(state) = self.tenants.get_mut(&snapshot.tenant_id) else {
            return Err(InventoryError::AssetNotFound(snapshot.asset_id.to_string()));
        };
        let Some(asset) = state.assets.get(&snapshot.asset_id) else {
            return Err(InventoryError::AssetNotFound(snapshot.asset_id.to_string()));
        };
        match asset.lifecycle_state {
            AssetLifecycleState::Active => {}
            AssetLifecycleState::Quarantined => {
                return Err(InventoryError::AssetQuarantined(
                    snapshot.asset_id.to_string(),
                ));
            }
            AssetLifecycleState::Retired
            | AssetLifecycleState::Cloned
            | AssetLifecycleState::Reimaged => {
                return Err(InventoryError::AssetInactive(snapshot.asset_id.to_string()));
            }
        }
        state.check_outbox_capacity(1)?;
        state.check_seq_capacity(1)?;

        if let Some((floor_ts, floor_id)) = state.snapshot_evicted_floor.get(&snapshot.asset_id)
            && (snapshot.collected_at_unix, snapshot.snapshot_id.as_str())
                <= (*floor_ts, floor_id.as_str())
        {
            return Err(InventoryError::AdjudicationConflict(
                "snapshot is at or older than evicted retention floor",
            ));
        }

        if let Some(history) = state.snapshots.get(&snapshot.asset_id) {
            if history
                .iter()
                .any(|s| s.snapshot_id == snapshot.snapshot_id)
            {
                return Err(InventoryError::DuplicateEntity {
                    kind: "snapshot",
                    id: snapshot.snapshot_id,
                });
            }
            if history.len() == MAX_SNAPSHOT_HISTORY_PER_ASSET
                && let Some(oldest) = history.first()
                && (snapshot.collected_at_unix, snapshot.snapshot_id.as_str())
                    <= (oldest.collected_at_unix, oldest.snapshot_id.as_str())
            {
                return Err(InventoryError::AdjudicationConflict(
                    "snapshot is older than retained history window",
                ));
            }
        }

        let collected_at = snapshot.collected_at_unix;
        let snapshot_id = snapshot.snapshot_id.clone();
        let asset_id = snapshot.asset_id.clone();
        let tenant_id = snapshot.tenant_id.clone();

        let history = state.snapshots.entry(asset_id.clone()).or_default();
        let insert_idx = history.partition_point(|existing| {
            (existing.collected_at_unix, existing.snapshot_id.as_str())
                <= (snapshot.collected_at_unix, snapshot.snapshot_id.as_str())
        });
        history.insert(insert_idx, snapshot);
        if history.len() > MAX_SNAPSHOT_HISTORY_PER_ASSET {
            let evicted = history.remove(0);
            state.snapshot_evicted_floor.insert(
                asset_id.clone(),
                (evicted.collected_at_unix, evicted.snapshot_id),
            );
        }
        let newest_collected_at = history.last().map(|s| s.collected_at_unix);

        if let Some(asset_mut) = state.assets.get_mut(&asset_id) {
            asset_mut.last_seen_unix = Some(
                asset_mut
                    .last_seen_unix
                    .map_or(collected_at, |prev| prev.max(collected_at)),
            );
            asset_mut.last_full_inventory_unix = newest_collected_at;
            asset_mut.updated_at_unix = asset_mut.updated_at_unix.max(collected_at);
        }

        state.emit_event(
            &tenant_id,
            InventoryDomainEventKind::InventoryChanged,
            Some(asset_id),
            collected_at,
            format!("ingested snapshot {snapshot_id}"),
        )?;
        Ok(())
    }

    fn latest_snapshot(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<InventorySnapshot>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .and_then(|state| state.snapshots.get(asset_id))
            .and_then(|history| history.last().cloned()))
    }

    fn snapshot_history(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Vec<InventorySnapshot>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .and_then(|state| state.snapshots.get(asset_id).cloned())
            .unwrap_or_default())
    }

    fn set_tenant_safety_authorities(
        &mut self,
        tenant_id: &TenantId,
        authorities: BTreeSet<PrincipalId>,
    ) -> Result<(), InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        if authorities.len() > MAX_TENANT_SAFETY_AUTHORITIES {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.safety_authorities",
                max: MAX_TENANT_SAFETY_AUTHORITIES,
                found: authorities.len(),
            });
        }
        if authorities.is_empty() {
            if let Some(state) = self.tenants.get_mut(tenant_id) {
                state.tenant_safety_authorities.clear();
            }
            return Ok(());
        }
        let state = self.get_or_create_tenant_mut(tenant_id)?;
        state.tenant_safety_authorities = authorities;
        Ok(())
    }

    fn tenant_safety_authorities(
        &self,
        tenant_id: &TenantId,
    ) -> Result<BTreeSet<PrincipalId>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .map(|state| state.tenant_safety_authorities.clone())
            .unwrap_or_default())
    }

    fn upsert_safety_profile(
        &mut self,
        request: SafetyProfileUpdateRequest,
    ) -> Result<(), InventoryError> {
        request.profile.validate()?;
        validate_printable_bounded(&request.reason, "safety_profile_update.reason")?;
        let proposed_digest = request.profile.canonical_digest()?;
        let Some(state) = self.tenants.get_mut(&request.profile.tenant_id) else {
            return Err(InventoryError::AssetNotFound(
                request.profile.asset_id.to_string(),
            ));
        };
        let Some(asset) = state.assets.get(&request.profile.asset_id) else {
            return Err(InventoryError::AssetNotFound(
                request.profile.asset_id.to_string(),
            ));
        };
        match asset.lifecycle_state {
            AssetLifecycleState::Active => {}
            AssetLifecycleState::Quarantined => {
                return Err(InventoryError::AssetQuarantined(
                    request.profile.asset_id.to_string(),
                ));
            }
            AssetLifecycleState::Retired
            | AssetLifecycleState::Cloned
            | AssetLifecycleState::Reimaged => {
                return Err(InventoryError::AssetInactive(
                    request.profile.asset_id.to_string(),
                ));
            }
        }

        let existing_profile = state.safety_profiles.get(&request.profile.asset_id);
        let old_criticality =
            existing_profile.map_or(DeviceCriticality::Unknown, |p| p.criticality);
        let new_criticality = request.profile.criticality;

        if let Some(verified) = &request.adjudication {
            state.validate_verified_profile_adjudication(
                &request.profile.tenant_id,
                &request.profile.asset_id,
                existing_profile,
                new_criticality,
                proposed_digest,
                &request.actor,
                verified,
            )?;
        }

        let requires_adjudication =
            safety_profile_update_requires_adjudication(existing_profile, &request.profile);
        if requires_adjudication && request.adjudication.is_none() {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile initialization or safety-relaxing transition requires verified independent adjudication",
            ));
        }

        state.check_history_capacity(&request.profile.asset_id, 1)?;
        state.check_outbox_capacity(1)?;
        state.check_seq_capacity(2)?;

        let asset_id = request.profile.asset_id.clone();
        let tenant_id = request.profile.tenant_id.clone();
        let detail = if let Some(verified) = &request.adjudication {
            let adj = verified.adjudication();
            format!(
                "safety profile criticality {} -> {} by {} (adjudicated by {} [{}]: {}): {}",
                old_criticality.as_str(),
                new_criticality.as_str(),
                request.actor,
                adj.approver,
                verified.auth_evidence_ref(),
                adj.justification,
                request.reason
            )
        } else {
            format!(
                "safety profile criticality {} -> {} by {}: {}",
                old_criticality.as_str(),
                new_criticality.as_str(),
                request.actor,
                request.reason
            )
        };

        state
            .safety_profiles
            .insert(asset_id.clone(), request.profile);
        if let Some(asset_mut) = state.assets.get_mut(&asset_id) {
            asset_mut.updated_at_unix = asset_mut.updated_at_unix.max(request.occurred_at_unix);
        }
        state.record_history(
            &asset_id,
            IdentityHistoryAction::SafetyProfileUpdated,
            request.actor,
            request.occurred_at_unix,
            detail.clone(),
            BTreeSet::new(),
        )?;
        state.emit_event(
            &tenant_id,
            InventoryDomainEventKind::SafetyProfileChanged,
            Some(asset_id),
            request.occurred_at_unix,
            detail,
        )?;
        Ok(())
    }

    fn get_safety_profile(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<DeviceSafetyProfile>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .and_then(|state| state.safety_profiles.get(asset_id).cloned()))
    }

    fn evaluate_asset_safety(
        &self,
        request: &SafetyEvaluationRequest<'_>,
    ) -> Result<SafetyDecision, InventoryError> {
        Self::require_non_nil_tenant(request.tenant_id)?;
        validate_canonical_token(request.action_id, "safety_request.action_id")?;
        let Some(state) = self.tenants.get(request.tenant_id) else {
            return Err(InventoryError::AssetNotFound(request.asset_id.to_string()));
        };
        let Some(asset) = state.assets.get(request.asset_id) else {
            return Err(InventoryError::AssetNotFound(request.asset_id.to_string()));
        };
        match asset.lifecycle_state {
            AssetLifecycleState::Active => {}
            AssetLifecycleState::Quarantined => {
                return Err(InventoryError::AssetQuarantined(
                    request.asset_id.to_string(),
                ));
            }
            AssetLifecycleState::Retired
            | AssetLifecycleState::Cloned
            | AssetLifecycleState::Reimaged => {
                return Err(InventoryError::AssetInactive(request.asset_id.to_string()));
            }
        }
        if let Some(profile) = state.safety_profiles.get(request.asset_id) {
            evaluate_profile_safety(profile, request)
        } else {
            // Unprofiled assets fail closed as Unknown (passive-only default).
            let input = SafetyEvaluationInput {
                criticality: DeviceCriticality::Unknown,
                intrusion: request.intrusion,
                target_selection: request.target_selection,
                vendor_action_supported: request.intrusion == ActionIntrusion::PassiveObserve,
                override_present: request.override_grant.is_some(),
                override_valid_and_in_scope: false,
                active_use: SafetyValue::Unknown,
                patient_in_care: SafetyValue::Unknown,
                service_health: SafetyValue::Unknown,
                redundancy: SafetyValue::Unknown,
                redundancy_reservation_leaves_healthy_member: request
                    .redundancy_reservation_leaves_healthy_member,
                additional_sources_verified: false,
                execution_gates_satisfied: request.execution_gates_satisfied,
            };
            Ok(evaluate_device_safety(&input))
        }
    }

    fn add_relationship(&mut self, edge: Relationship) -> Result<(), InventoryError> {
        edge.validate()?;
        let has_asset_endpoint =
            edge.source.as_asset_id().is_some() || edge.target.as_asset_id().is_some();
        let state = if has_asset_endpoint {
            let Some(existing_state) = self.tenants.get_mut(&edge.tenant_id) else {
                let missing = edge
                    .source
                    .as_asset_id()
                    .or_else(|| edge.target.as_asset_id())
                    .map_or_else(|| edge.edge_id.clone(), AssetId::to_string);
                return Err(InventoryError::AssetNotFound(missing));
            };
            for endpoint in [&edge.source, &edge.target] {
                if let Some(asset_id) = endpoint.as_asset_id()
                    && !existing_state.assets.contains_key(asset_id)
                {
                    return Err(InventoryError::AssetNotFound(asset_id.to_string()));
                }
            }
            existing_state
        } else {
            self.get_or_create_tenant_mut(&edge.tenant_id)?
        };
        if state.relationships.contains_key(&edge.edge_id) {
            return Err(InventoryError::DuplicateEntity {
                kind: "relationship",
                id: edge.edge_id,
            });
        }
        state.check_relationship_capacity(1)?;
        state.relationships.insert(edge.edge_id.clone(), edge);
        Ok(())
    }

    fn list_relationships(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Vec<Relationship>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .map(|state| state.relationships.values().cloned().collect())
            .unwrap_or_default())
    }

    fn export_tenant_opengraph(&self, tenant_id: &TenantId) -> Result<String, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        let (nodes, edges) = if let Some(state) = self.tenants.get(tenant_id) {
            (
                state.build_opengraph_nodes().into_values().collect(),
                state.relationships.values().cloned().collect(),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let doc = OpenGraphDocument {
            tenant_id: tenant_id.clone(),
            nodes,
            edges,
        };
        export_opengraph_json(&doc)
    }

    fn export_tenant_opengraph_page(
        &self,
        tenant_id: &TenantId,
        request: &OpenGraphPageRequest,
    ) -> Result<OpenGraphExportPage, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        request.validate()?;

        let Some(state) = self.tenants.get(tenant_id) else {
            let empty_doc = OpenGraphDocument {
                tenant_id: tenant_id.clone(),
                nodes: Vec::new(),
                edges: Vec::new(),
            };
            let json = export_opengraph_json(&empty_doc)?;
            return Ok(OpenGraphExportPage {
                json,
                node_count: 0,
                edge_count: 0,
                next_node_cursor: OpenGraphPageCursor::Exhausted,
                next_edge_cursor: OpenGraphPageCursor::Exhausted,
                has_more: false,
            });
        };

        let all_nodes = state.build_opengraph_nodes();
        let node_iter: Option<Box<dyn Iterator<Item = (&String, &OpenGraphNode)>>> = match &request
            .node_cursor
        {
            OpenGraphPageCursor::Start => Some(Box::new(all_nodes.iter())),
            OpenGraphPageCursor::After(after_id) => Some(Box::new(
                all_nodes.range::<str, _>((Bound::Excluded(after_id.as_str()), Bound::Unbounded)),
            )),
            OpenGraphPageCursor::Exhausted => None,
        };
        if let Some(mut iter) = node_iter {
            let mut page_nodes = Vec::new();
            let mut last_node_id = None;
            for (node_id, node) in iter.by_ref().take(request.max_nodes) {
                page_nodes.push(node.clone());
                last_node_id = Some(node_id.clone());
            }
            let has_more_nodes = iter.next().is_some();

            let next_node_cursor = if has_more_nodes {
                match last_node_id {
                    Some(id) => OpenGraphPageCursor::After(id),
                    None => OpenGraphPageCursor::Exhausted,
                }
            } else {
                OpenGraphPageCursor::Exhausted
            };
            let next_edge_cursor = if has_more_nodes {
                request.edge_cursor.clone()
            } else if request.edge_cursor == OpenGraphPageCursor::Exhausted
                || state.relationships.is_empty()
            {
                OpenGraphPageCursor::Exhausted
            } else {
                OpenGraphPageCursor::Start
            };
            let has_more = next_node_cursor != OpenGraphPageCursor::Exhausted
                || next_edge_cursor != OpenGraphPageCursor::Exhausted;
            let node_count = page_nodes.len();
            let doc = OpenGraphDocument {
                tenant_id: tenant_id.clone(),
                nodes: page_nodes,
                edges: Vec::new(),
            };
            let json = export_opengraph_json(&doc)?;
            return Ok(OpenGraphExportPage {
                json,
                node_count,
                edge_count: 0,
                next_node_cursor,
                next_edge_cursor,
                has_more,
            });
        }

        if request.edge_cursor == OpenGraphPageCursor::Exhausted {
            let empty_doc = OpenGraphDocument {
                tenant_id: tenant_id.clone(),
                nodes: Vec::new(),
                edges: Vec::new(),
            };
            let json = export_opengraph_json(&empty_doc)?;
            return Ok(OpenGraphExportPage {
                json,
                node_count: 0,
                edge_count: 0,
                next_node_cursor: OpenGraphPageCursor::Exhausted,
                next_edge_cursor: OpenGraphPageCursor::Exhausted,
                has_more: false,
            });
        }

        let iter: Box<dyn Iterator<Item = (&String, &Relationship)>> = match &request.edge_cursor {
            OpenGraphPageCursor::Start => Box::new(state.relationships.iter()),
            OpenGraphPageCursor::After(after_edge) => Box::new(
                state
                    .relationships
                    .range::<str, _>((Bound::Excluded(after_edge.as_str()), Bound::Unbounded)),
            ),
            OpenGraphPageCursor::Exhausted => Box::new(std::iter::empty()),
        };

        let mut page_nodes: BTreeMap<String, OpenGraphNode> = BTreeMap::new();
        let mut page_edges: Vec<Relationship> = Vec::new();
        let mut last_edge_id: Option<String> = None;
        let mut has_more_edges = false;

        for (edge_id, edge) in iter {
            if page_edges.len() >= request.max_edges {
                has_more_edges = true;
                break;
            }
            let src_wire = edge.source.to_wire_id();
            let dst_wire = edge.target.to_wire_id();
            let needed = usize::from(!page_nodes.contains_key(&src_wire))
                + usize::from(!page_nodes.contains_key(&dst_wire));
            if page_nodes.len().saturating_add(needed) > request.max_nodes {
                has_more_edges = true;
                break;
            }
            if let Some(node) = all_nodes.get(&src_wire) {
                page_nodes.entry(src_wire).or_insert_with(|| node.clone());
            }
            if let Some(node) = all_nodes.get(&dst_wire) {
                page_nodes.entry(dst_wire).or_insert_with(|| node.clone());
            }
            page_edges.push(edge.clone());
            last_edge_id = Some(edge_id.clone());
        }

        let next_edge_cursor = if has_more_edges {
            match last_edge_id {
                Some(id) => OpenGraphPageCursor::After(id),
                None => OpenGraphPageCursor::Exhausted,
            }
        } else {
            OpenGraphPageCursor::Exhausted
        };
        let node_count = page_nodes.len();
        let edge_count = page_edges.len();
        let doc = OpenGraphDocument {
            tenant_id: tenant_id.clone(),
            nodes: page_nodes.into_values().collect(),
            edges: page_edges,
        };
        let json = export_opengraph_json(&doc)?;
        Ok(OpenGraphExportPage {
            json,
            node_count,
            edge_count,
            next_node_cursor: OpenGraphPageCursor::Exhausted,
            next_edge_cursor,
            has_more: has_more_edges,
        })
    }

    fn run_saved_query(
        &mut self,
        query: &SavedQuery,
        now_unix: u64,
        max_stale_secs: u64,
    ) -> Result<QueryResult, InventoryError> {
        query.validate()?;
        let mut result = if let Some(state) = self.tenants.get(&query.tenant_id) {
            let rel_map = state.incident_relationship_kinds();
            let empty_rels = BTreeSet::new();
            let mut views = Vec::with_capacity(state.assets.len());
            for asset in state.assets.values() {
                views.push(AssetQueryView::new(
                    asset,
                    state.safety_profiles.get(&asset.asset_id),
                    state
                        .snapshots
                        .get(&asset.asset_id)
                        .and_then(|hist| hist.last()),
                    rel_map.get(&asset.asset_id).unwrap_or(&empty_rels),
                )?);
            }
            evaluate_saved_query(query, &views, now_unix, max_stale_secs)?
        } else {
            evaluate_saved_query(query, &[], now_unix, max_stale_secs)?
        };
        if let Some(state) = self.tenants.get_mut(&query.tenant_id)
            && state.check_outbox_capacity(1).is_ok()
            && state.check_seq_capacity(1).is_ok()
        {
            state.emit_event(
                &query.tenant_id,
                InventoryDomainEventKind::QueryResultAvailable,
                None,
                now_unix,
                format!(
                    "query {} matched {} assets",
                    query.query_id,
                    result.asset_ids.len()
                ),
            )?;
            result.outbox_event_emitted = true;
        }
        Ok(result)
    }

    fn evaluate_group(
        &self,
        group: &DynamicGroup,
        previous_members: &BTreeSet<AssetId>,
        now_unix: u64,
        max_stale_secs: u64,
    ) -> Result<DynamicGroupDiff, InventoryError> {
        if let Some(state) = self.tenants.get(&group.tenant_id) {
            let rel_map = state.incident_relationship_kinds();
            let empty_rels = BTreeSet::new();
            let mut views = Vec::with_capacity(state.assets.len());
            for asset in state.assets.values() {
                views.push(AssetQueryView::new(
                    asset,
                    state.safety_profiles.get(&asset.asset_id),
                    state
                        .snapshots
                        .get(&asset.asset_id)
                        .and_then(|hist| hist.last()),
                    rel_map.get(&asset.asset_id).unwrap_or(&empty_rels),
                )?);
            }
            evaluate_dynamic_group(group, &views, previous_members, now_unix, max_stale_secs)
        } else {
            evaluate_dynamic_group(group, &[], previous_members, now_unix, max_stale_secs)
        }
    }

    fn identity_history(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Vec<IdentityHistoryEntry>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .and_then(|state| state.history.get(asset_id).cloned())
            .unwrap_or_default())
    }

    fn drain_outbox(
        &mut self,
        tenant_id: &TenantId,
    ) -> Result<Vec<InventoryDomainEvent>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get_mut(tenant_id)
            .map(|state| std::mem::take(&mut state.outbox))
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod capacity_unit_tests {
    use super::*;

    #[test]
    fn tenant_state_capacity_guards_enforce_hard_bounds() -> Result<(), InventoryError> {
        let mut state = TenantInventoryState::default();
        let asset = AssetId::parse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")?;

        state.next_seq = u64::MAX - 1;
        state.check_seq_capacity(1)?;
        state.next_seq = u64::MAX;
        assert!(matches!(
            state.check_seq_capacity(1),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.event_seq",
                ..
            })
        ));
        assert!(matches!(
            state.next_sequence(),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.event_seq",
                ..
            })
        ));
        state.check_asset_capacity(MAX_ASSETS_PER_TENANT)?;
        assert!(matches!(
            state.check_asset_capacity(MAX_ASSETS_PER_TENANT + 1),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.assets",
                ..
            })
        ));
        state.check_relationship_capacity(MAX_RELATIONSHIPS_PER_TENANT)?;
        assert!(matches!(
            state.check_relationship_capacity(MAX_RELATIONSHIPS_PER_TENANT + 1),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.relationships",
                ..
            })
        ));
        state.check_history_capacity(&asset, MAX_HISTORY_PER_ASSET)?;
        assert!(matches!(
            state.check_history_capacity(&asset, MAX_HISTORY_PER_ASSET + 1),
            Err(InventoryError::LimitExceeded {
                limit: "asset.history",
                ..
            })
        ));
        state.check_outbox_capacity(MAX_OUTBOX_EVENTS_PER_TENANT)?;
        assert!(matches!(
            state.check_outbox_capacity(MAX_OUTBOX_EVENTS_PER_TENANT + 1),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.outbox",
                ..
            })
        ));

        // Verify remove_quarantine_peer prunes empty peer sets while preserving non-empty peer sets
        let peer_a = AssetId::parse("11111111-1111-4111-8111-111111111111")?;
        let peer_b = AssetId::parse("22222222-2222-4222-8222-222222222222")?;
        let peer_c = AssetId::parse("33333333-3333-4333-8333-333333333333")?;
        state.quarantine_peers.insert(
            peer_a.clone(),
            BTreeSet::from([peer_b.clone(), peer_c.clone()]),
        );
        state
            .quarantine_peers
            .insert(peer_b.clone(), BTreeSet::from([peer_a.clone()]));
        state.remove_quarantine_peer(&peer_b);
        assert!(!state.quarantine_peers.contains_key(&peer_b));
        assert_eq!(
            state.quarantine_peers.get(&peer_a),
            Some(&BTreeSet::from([peer_c.clone()]))
        );
        state.remove_quarantine_peer(&peer_c);
        assert!(!state.quarantine_peers.contains_key(&peer_a));
        Ok(())
    }
}

//! Inventory repository port, outbox domain events, and deterministic in-memory store
//! enforcing tenant isolation, collision quarantine, non-displacing weak identifiers, explicit
//! merge/split adjudication, lifecycle reconciliation, and safety gate evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use munio_contracts::ids::{PrincipalId, TenantId};
use munio_kernel::device_safety::{
    ActionIntrusion, DeviceCriticality, SafetyDecision, SafetyEvaluationInput, SafetyValue,
    evaluate_device_safety,
};

use crate::error::InventoryError;
use crate::graph::{
    AssetQueryView, DynamicGroup, DynamicGroupDiff, OpenGraphDocument, OpenGraphNode, QueryResult,
    Relationship, RelationshipKind, SavedQuery, evaluate_dynamic_group, evaluate_saved_query,
    export_opengraph_json,
};
use crate::identity::{
    AliasAuthority, AmbiguityReason, Asset, AssetId, AssetLifecycleState,
    AuthorityInheritancePolicy, CorrelationOutcome, ExternalIdAlias, IdentityHistoryAction,
    IdentityHistoryEntry, LifecycleReconciliationKind, MAX_ALIASES_PER_ASSET,
    validate_canonical_token, validate_printable_bounded,
};
use crate::safety::{DeviceSafetyProfile, SafetyEvaluationRequest, evaluate_profile_safety};
use crate::snapshot::{InventorySnapshot, MAX_SNAPSHOT_HISTORY_PER_ASSET};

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
    /// Authenticated inventory snapshot updated an asset's observed state.
    InventoryChanged,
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
            Self::InventoryChanged => "inventory.changed",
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
    /// Issuer-qualified identity aliases observed for this asset.
    pub aliases: Vec<ExternalIdAlias>,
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
    /// Fresh issuer-qualified aliases bound to the successor asset.
    pub successor_aliases: Vec<ExternalIdAlias>,
    /// Operator or enrolment principal recording the reconciliation.
    pub actor: PrincipalId,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded justification recorded in identity history.
    pub reason: String,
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
    /// Collision keys of aliases transferred from `source_asset_id` to `new_asset_id`.
    pub moved_alias_keys: BTreeSet<String>,
    /// Adjudicating principal.
    pub actor: PrincipalId,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded operator justification.
    pub reason: String,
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

    /// Ingest an authenticated point-in-time inventory snapshot for an active asset.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if unauthenticated, asset missing/quarantined/inactive, or
    /// validation fails.
    fn ingest_snapshot(&mut self, snapshot: InventorySnapshot) -> Result<(), InventoryError>;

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

    /// Insert or replace the [`DeviceSafetyProfile`] for an existing tenant-scoped asset.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if profile validation fails or the asset does not exist.
    fn upsert_safety_profile(&mut self, profile: DeviceSafetyProfile)
    -> Result<(), InventoryError>;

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

    /// Export the tenant's assets and relationship graph as canonical OpenGraph JSON.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if tenant is nil or graph bounds are exceeded.
    fn export_tenant_opengraph(&self, tenant_id: &TenantId) -> Result<String, InventoryError>;

    /// Execute a governor-bounded read-only [`SavedQuery`] and emit [`InventoryDomainEventKind::QueryResultAvailable`].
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
    snapshots: BTreeMap<AssetId, Vec<InventorySnapshot>>,
    safety_profiles: BTreeMap<AssetId, DeviceSafetyProfile>,
    relationships: BTreeMap<String, Relationship>,
    history: BTreeMap<AssetId, Vec<IdentityHistoryEntry>>,
    outbox: Vec<InventoryDomainEvent>,
}

impl TenantInventoryState {
    fn next_sequence(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn record_history(
        &mut self,
        asset_id: &AssetId,
        action: IdentityHistoryAction,
        actor: PrincipalId,
        occurred_at_unix: u64,
        detail: String,
        related_assets: BTreeSet<AssetId>,
    ) {
        let seq = self.next_sequence();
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
    }

    fn emit_event(
        &mut self,
        tenant_id: &TenantId,
        kind: InventoryDomainEventKind,
        asset_id: Option<AssetId>,
        occurred_at_unix: u64,
        detail: String,
    ) {
        let seq = self.next_sequence();
        self.outbox.push(InventoryDomainEvent {
            event_seq: seq,
            tenant_id: tenant_id.clone(),
            kind,
            asset_id,
            occurred_at_unix,
            detail,
        });
    }

    fn incident_relationship_kinds(&self) -> BTreeMap<AssetId, BTreeSet<RelationshipKind>> {
        let mut by_asset: BTreeMap<AssetId, BTreeSet<RelationshipKind>> = BTreeMap::new();
        for edge in self.relationships.values() {
            if let Ok(src_id) = AssetId::parse(&edge.source_id) {
                by_asset.entry(src_id).or_default().insert(edge.kind);
            }
            if let Ok(dst_id) = AssetId::parse(&edge.target_id) {
                by_asset.entry(dst_id).or_default().insert(edge.kind);
            }
        }
        by_asset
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

    fn require_non_nil_tenant(tenant_id: &TenantId) -> Result<(), InventoryError> {
        if tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        Ok(())
    }

    fn validate_aliases(
        aliases: &[ExternalIdAlias],
        now_unix: u64,
    ) -> Result<(Vec<String>, Vec<String>), InventoryError> {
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
            alias.validate()?;
            let key = alias.collision_key();
            if !seen_keys.insert(key.clone()) {
                return Err(InventoryError::DuplicateEntity {
                    kind: "alias",
                    id: key,
                });
            }
            if alias.is_active_at(now_unix) {
                match alias.authority {
                    AliasAuthority::AuthoritativeEnrolled => active_auth_keys.push(key),
                    AliasAuthority::WeakIdentifier => active_weak_keys.push(key),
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
        let (active_auth_keys, _active_weak_keys) =
            Self::validate_aliases(&request.aliases, request.observed_at_unix)?;

        let state = self.tenants.entry(request.tenant_id.clone()).or_default();

        // Weak-identifier-only observations NEVER auto-merge into or displace any existing asset.
        if active_auth_keys.is_empty() {
            if state.assets.contains_key(&request.proposed_asset_id) {
                return Err(InventoryError::DuplicateEntity {
                    kind: "asset",
                    id: request.proposed_asset_id.to_string(),
                });
            }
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
            state.assets.insert(asset.asset_id.clone(), asset);
            state.record_history(
                &request.proposed_asset_id,
                IdentityHistoryAction::Created,
                request.actor,
                request.observed_at_unix,
                "registered weak-identifier-only asset without auto-merge".to_owned(),
                BTreeSet::new(),
            );
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::AssetObserved,
                Some(request.proposed_asset_id.clone()),
                request.observed_at_unix,
                "weak-identifier-only asset created".to_owned(),
            );
            return Ok(CorrelationOutcome::WeakIdentifierOnlyNew {
                asset_id: request.proposed_asset_id,
            });
        }

        // Authoritative observation: match against existing active or quarantined assets with
        // active authoritative aliases.
        let mut matched_assets = BTreeSet::new();
        let mut multi_match_key: Option<String> = None;
        let mut first_key: Option<String> = None;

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
                    alias.authority == AliasAuthority::AuthoritativeEnrolled
                        && alias.cryptographically_verified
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
            } else {
                (
                    AmbiguityReason::ConflictingAuthoritativeAliases,
                    first_key.unwrap_or_default(),
                )
            };
            let detail = format!("quarantined due to {} ({collision_key})", reason.as_str());
            for asset_id in &matched_assets {
                if let Some(asset) = state.assets.get_mut(asset_id) {
                    asset.lifecycle_state = AssetLifecycleState::Quarantined;
                    asset.quarantine_reason = Some(detail.clone());
                    asset.updated_at_unix = request.observed_at_unix;
                }
                let mut related = matched_assets.clone();
                related.remove(asset_id);
                state.record_history(
                    asset_id,
                    IdentityHistoryAction::Quarantined,
                    request.actor.clone(),
                    request.observed_at_unix,
                    detail.clone(),
                    related,
                );
                state.emit_event(
                    &request.tenant_id,
                    InventoryDomainEventKind::AssetQuarantined,
                    Some(asset_id.clone()),
                    request.observed_at_unix,
                    detail.clone(),
                );
            }
            return Ok(CorrelationOutcome::QuarantinedAmbiguous {
                asset_ids: matched_assets,
                collision_key,
                reason,
            });
        }

        if let Some(existing_id) = matched_assets.into_iter().next() {
            let Some(existing) = state.assets.get_mut(&existing_id) else {
                return Err(InventoryError::AssetNotFound(existing_id.to_string()));
            };
            if existing.lifecycle_state == AssetLifecycleState::Quarantined {
                return Err(InventoryError::AssetQuarantined(existing_id.to_string()));
            }
            let mut merged_by_key: BTreeMap<String, ExternalIdAlias> = existing
                .aliases
                .iter()
                .map(|a| (a.collision_key(), a.clone()))
                .collect();
            for incoming in request.aliases {
                merged_by_key.insert(incoming.collision_key(), incoming);
            }
            if merged_by_key.len() > MAX_ALIASES_PER_ASSET {
                return Err(InventoryError::LimitExceeded {
                    limit: "asset.aliases",
                    max: MAX_ALIASES_PER_ASSET,
                    found: merged_by_key.len(),
                });
            }
            existing.aliases = merged_by_key.into_values().collect();
            existing.display_name = request.display_name;
            if request.hostname.is_some() {
                existing.hostname = request.hostname;
            }
            existing.updated_at_unix = request.observed_at_unix;
            existing.last_seen_unix = Some(request.observed_at_unix);
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::AssetObserved,
                Some(existing_id.clone()),
                request.observed_at_unix,
                "authoritative identity matched existing active asset".to_owned(),
            );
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
        state.assets.insert(asset.asset_id.clone(), asset);
        state.record_history(
            &request.proposed_asset_id,
            IdentityHistoryAction::Created,
            request.actor,
            request.observed_at_unix,
            "registered new authoritative asset".to_owned(),
            BTreeSet::new(),
        );
        state.emit_event(
            &request.tenant_id,
            InventoryDomainEventKind::AssetObserved,
            Some(request.proposed_asset_id.clone()),
            request.observed_at_unix,
            "authoritative asset created".to_owned(),
        );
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
        Self::validate_aliases(&request.successor_aliases, request.occurred_at_unix)?;

        let state = self.tenants.entry(request.tenant_id.clone()).or_default();
        if state.assets.contains_key(&request.successor_asset_id) {
            return Err(InventoryError::DuplicateEntity {
                kind: "asset",
                id: request.successor_asset_id.to_string(),
            });
        }
        let Some(predecessor) = state.assets.get_mut(&request.predecessor_asset_id) else {
            return Err(InventoryError::AssetNotFound(
                request.predecessor_asset_id.to_string(),
            ));
        };
        if predecessor.lifecycle_state == AssetLifecycleState::Quarantined {
            return Err(InventoryError::AssetQuarantined(
                request.predecessor_asset_id.to_string(),
            ));
        }
        predecessor.lifecycle_state = request.kind.predecessor_next_state();
        predecessor.updated_at_unix = request.occurred_at_unix;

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
        );
        let mut succ_related = BTreeSet::new();
        succ_related.insert(request.predecessor_asset_id);
        state.record_history(
            &request.successor_asset_id,
            IdentityHistoryAction::LifecycleReconciled,
            request.actor,
            request.occurred_at_unix,
            detail.clone(),
            succ_related,
        );
        state.emit_event(
            &request.tenant_id,
            InventoryDomainEventKind::AssetObserved,
            Some(request.successor_asset_id),
            request.occurred_at_unix,
            detail,
        );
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
        if !state.assets.contains_key(&request.survivor_asset_id) {
            return Err(InventoryError::AssetNotFound(
                request.survivor_asset_id.to_string(),
            ));
        }
        for retired_id in &request.retired_asset_ids {
            if !state.assets.contains_key(retired_id) {
                return Err(InventoryError::AssetNotFound(retired_id.to_string()));
            }
        }

        let mut carried_aliases: BTreeMap<String, ExternalIdAlias> = state
            .assets
            .get(&request.survivor_asset_id)
            .map(|a| {
                a.aliases
                    .iter()
                    .map(|al| (al.collision_key(), al.clone()))
                    .collect()
            })
            .unwrap_or_default();

        if request.carry_aliases {
            for retired_id in &request.retired_asset_ids {
                if let Some(retired) = state.assets.get(retired_id) {
                    for alias in &retired.aliases {
                        carried_aliases
                            .entry(alias.collision_key())
                            .or_insert_with(|| alias.clone());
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

        for retired_id in &request.retired_asset_ids {
            if let Some(retired) = state.assets.get_mut(retired_id) {
                retired.lifecycle_state = AssetLifecycleState::Retired;
                retired.quarantine_reason = None;
                retired.updated_at_unix = request.occurred_at_unix;
            }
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
            );
        }

        let survivor_clone = {
            let Some(survivor) = state.assets.get_mut(&request.survivor_asset_id) else {
                return Err(InventoryError::AssetNotFound(
                    request.survivor_asset_id.to_string(),
                ));
            };
            if request.carry_aliases {
                survivor.aliases = carried_aliases.into_values().collect();
            }
            survivor.lifecycle_state = AssetLifecycleState::Active;
            survivor.quarantine_reason = None;
            survivor.updated_at_unix = request.occurred_at_unix;
            survivor.clone()
        };

        state.record_history(
            &request.survivor_asset_id,
            IdentityHistoryAction::Merged,
            request.actor,
            request.occurred_at_unix,
            request.reason.clone(),
            request.retired_asset_ids,
        );
        state.emit_event(
            &request.tenant_id,
            InventoryDomainEventKind::AssetIdentityMerged,
            Some(request.survivor_asset_id),
            request.occurred_at_unix,
            request.reason,
        );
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

        if let Some(source_mut) = state.assets.get_mut(&request.source_asset_id) {
            source_mut.aliases = remaining;
            source_mut.updated_at_unix = request.occurred_at_unix;
        }

        let new_asset = Asset {
            tenant_id: request.tenant_id.clone(),
            asset_id: request.new_asset_id.clone(),
            display_name: request.new_display_name,
            hostname: request.new_hostname,
            lifecycle_state: AssetLifecycleState::Active,
            aliases: moved,
            predecessor_asset_id: Some(request.source_asset_id.clone()),
            authority_inheritance: AuthorityInheritancePolicy::NeverInherit,
            quarantine_reason: None,
            created_at_unix: request.occurred_at_unix,
            updated_at_unix: request.occurred_at_unix,
            last_seen_unix: None,
            last_full_inventory_unix: None,
        };
        state
            .assets
            .insert(new_asset.asset_id.clone(), new_asset.clone());

        let mut src_rel = BTreeSet::new();
        src_rel.insert(request.new_asset_id.clone());
        state.record_history(
            &request.source_asset_id,
            IdentityHistoryAction::Split,
            request.actor.clone(),
            request.occurred_at_unix,
            request.reason.clone(),
            src_rel,
        );
        let mut new_rel = BTreeSet::new();
        new_rel.insert(request.source_asset_id);
        state.record_history(
            &request.new_asset_id,
            IdentityHistoryAction::Split,
            request.actor,
            request.occurred_at_unix,
            request.reason.clone(),
            new_rel,
        );
        state.emit_event(
            &request.tenant_id,
            InventoryDomainEventKind::AssetIdentitySplit,
            Some(request.new_asset_id),
            request.occurred_at_unix,
            request.reason,
        );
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
        let Some(asset) = state.assets.get_mut(asset_id) else {
            return Err(InventoryError::AssetNotFound(asset_id.to_string()));
        };
        if asset.lifecycle_state != AssetLifecycleState::Quarantined {
            return Err(InventoryError::AdjudicationConflict(
                "asset is not currently quarantined",
            ));
        }
        asset.lifecycle_state = AssetLifecycleState::Active;
        asset.quarantine_reason = None;
        asset.updated_at_unix = occurred_at_unix;
        let updated = asset.clone();
        state.record_history(
            asset_id,
            IdentityHistoryAction::QuarantineCleared,
            actor,
            occurred_at_unix,
            reason,
            BTreeSet::new(),
        );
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

    fn ingest_snapshot(&mut self, snapshot: InventorySnapshot) -> Result<(), InventoryError> {
        snapshot.validate()?;
        let Some(state) = self.tenants.get_mut(&snapshot.tenant_id) else {
            return Err(InventoryError::AssetNotFound(snapshot.asset_id.to_string()));
        };
        let Some(asset) = state.assets.get_mut(&snapshot.asset_id) else {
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
        let history = state
            .snapshots
            .entry(snapshot.asset_id.clone())
            .or_default();
        if history
            .iter()
            .any(|s| s.snapshot_id == snapshot.snapshot_id)
        {
            return Err(InventoryError::DuplicateEntity {
                kind: "snapshot",
                id: snapshot.snapshot_id,
            });
        }
        if history.len() == MAX_SNAPSHOT_HISTORY_PER_ASSET {
            history.remove(0);
        }
        let collected_at = snapshot.collected_at_unix;
        let snapshot_id = snapshot.snapshot_id.clone();
        let asset_id = snapshot.asset_id.clone();
        let tenant_id = snapshot.tenant_id.clone();
        history.push(snapshot);

        asset.last_seen_unix = Some(
            asset
                .last_seen_unix
                .map_or(collected_at, |prev| prev.max(collected_at)),
        );
        asset.last_full_inventory_unix = Some(
            asset
                .last_full_inventory_unix
                .map_or(collected_at, |prev| prev.max(collected_at)),
        );
        asset.updated_at_unix = asset.updated_at_unix.max(collected_at);

        state.emit_event(
            &tenant_id,
            InventoryDomainEventKind::InventoryChanged,
            Some(asset_id),
            collected_at,
            format!("ingested snapshot {snapshot_id}"),
        );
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

    fn upsert_safety_profile(
        &mut self,
        profile: DeviceSafetyProfile,
    ) -> Result<(), InventoryError> {
        profile.validate()?;
        let Some(state) = self.tenants.get_mut(&profile.tenant_id) else {
            return Err(InventoryError::AssetNotFound(profile.asset_id.to_string()));
        };
        if !state.assets.contains_key(&profile.asset_id) {
            return Err(InventoryError::AssetNotFound(profile.asset_id.to_string()));
        }
        state
            .safety_profiles
            .insert(profile.asset_id.clone(), profile);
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
        let state = self.tenants.entry(edge.tenant_id.clone()).or_default();
        if state.relationships.contains_key(&edge.edge_id) {
            return Err(InventoryError::DuplicateEntity {
                kind: "relationship",
                id: edge.edge_id,
            });
        }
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
        let mut nodes_by_id: BTreeMap<String, OpenGraphNode> = BTreeMap::new();
        let mut edges = Vec::new();
        if let Some(state) = self.tenants.get(tenant_id) {
            for asset in state.assets.values() {
                let mut kinds = BTreeSet::new();
                kinds.insert("asset".to_owned());
                let mut properties = BTreeMap::new();
                properties.insert("display_name".to_owned(), asset.display_name.clone());
                properties.insert(
                    "lifecycle_state".to_owned(),
                    asset.lifecycle_state.as_str().to_owned(),
                );
                let criticality = state
                    .safety_profiles
                    .get(&asset.asset_id)
                    .map_or(DeviceCriticality::Unknown, |p| p.criticality);
                properties.insert("criticality".to_owned(), criticality.as_str().to_owned());
                if let Some(hostname) = &asset.hostname {
                    properties.insert("hostname".to_owned(), hostname.clone());
                }
                nodes_by_id.insert(
                    asset.asset_id.as_str().to_owned(),
                    OpenGraphNode {
                        id: asset.asset_id.as_str().to_owned(),
                        kinds,
                        properties,
                    },
                );
            }
            for edge in state.relationships.values() {
                for endpoint in [&edge.source_id, &edge.target_id] {
                    nodes_by_id.entry(endpoint.clone()).or_insert_with(|| {
                        let mut kinds = BTreeSet::new();
                        kinds.insert("entity".to_owned());
                        OpenGraphNode {
                            id: endpoint.clone(),
                            kinds,
                            properties: BTreeMap::new(),
                        }
                    });
                }
                edges.push(edge.clone());
            }
        }
        let doc = OpenGraphDocument {
            tenant_id: tenant_id.clone(),
            nodes: nodes_by_id.into_values().collect(),
            edges,
        };
        export_opengraph_json(&doc)
    }

    fn run_saved_query(
        &mut self,
        query: &SavedQuery,
        now_unix: u64,
        max_stale_secs: u64,
    ) -> Result<QueryResult, InventoryError> {
        query.validate()?;
        let result = if let Some(state) = self.tenants.get(&query.tenant_id) {
            let rel_map = state.incident_relationship_kinds();
            let empty_rels = BTreeSet::new();
            let views: Vec<AssetQueryView<'_>> = state
                .assets
                .values()
                .map(|asset| AssetQueryView {
                    asset,
                    safety_profile: state.safety_profiles.get(&asset.asset_id),
                    latest_snapshot: state
                        .snapshots
                        .get(&asset.asset_id)
                        .and_then(|hist| hist.last()),
                    relationship_kinds: rel_map.get(&asset.asset_id).unwrap_or(&empty_rels),
                })
                .collect();
            evaluate_saved_query(query, &views, now_unix, max_stale_secs)?
        } else {
            evaluate_saved_query(query, &[], now_unix, max_stale_secs)?
        };
        let state = self.tenants.entry(query.tenant_id.clone()).or_default();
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
        );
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
            let views: Vec<AssetQueryView<'_>> = state
                .assets
                .values()
                .map(|asset| AssetQueryView {
                    asset,
                    safety_profile: state.safety_profiles.get(&asset.asset_id),
                    latest_snapshot: state
                        .snapshots
                        .get(&asset.asset_id)
                        .and_then(|hist| hist.last()),
                    relationship_kinds: rel_map.get(&asset.asset_id).unwrap_or(&empty_rels),
                })
                .collect();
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

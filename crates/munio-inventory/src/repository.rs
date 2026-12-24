//! Inventory repository port, outbox domain events, and deterministic in-memory store
//! enforcing tenant isolation, collision quarantine, non-displacing weak identifiers, explicit
//! merge/split adjudication, lifecycle reconciliation, and safety gate evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_evidence::ocsf::OcsfProjection;
use munio_evidence::verifier::{AuthoritySource, EvidenceSignatureVerifier};
use munio_kernel::device_safety::{
    ActionIntrusion, DeviceCriticality, SafetyDecision, SafetyEvaluationInput, SafetyProperty,
    SafetyValue, evaluate_device_safety,
};

use crate::error::InventoryError;
use crate::graph::{
    AssetQueryView, DynamicGroup, DynamicGroupDiff, MAX_EVIDENCE_REFS_PER_EDGE, OpenGraphDocument,
    OpenGraphExportPage, OpenGraphNode, OpenGraphPageCursor, OpenGraphPageRequest, QueryResult,
    Relationship, RelationshipEndpoint, RelationshipKind, SavedQuery,
    evaluate_dynamic_group_iter_with_clock, evaluate_saved_query_iter_with_clock,
    export_opengraph_json, opengraph_edge_mcj1_cost, opengraph_envelope_mcj1_cost,
    opengraph_node_mcj1_cost,
};
use crate::identity::{
    AliasCollisionKey, AmbiguityReason, Asset, AssetId, AssetLifecycleState,
    AuthorityInheritancePolicy, CorrelationOutcome, IdentityHistoryAction, IdentityHistoryEntry,
    LifecycleReconciliationKind, MAX_ALIASES_PER_ASSET, StoredAssetView, VerifiedExternalIdAlias,
    validate_canonical_token, validate_printable_bounded,
};
use crate::safety::{
    AuthenticatedRequester, DeviceSafetyProfile, MAX_SAFETY_ASSERTION_TTL_SECS, SafetyAssertion,
    SafetyEvaluationRequest, VerifiedMergeAdjudication, VerifiedQuarantineClearanceAdjudication,
    VerifiedSafetyAssertion, VerifiedSafetyAssertionClearanceAdjudication,
    VerifiedSafetyProfileAdjudication, VerifiedTenantSafetyAuthorityAdjudication,
    adjudication_window_valid, canonical_safety_authorities_digest,
    evaluate_profile_safety_with_assertions, safety_profile_update_requires_adjudication,
    safety_profile_update_requires_tenant_authority,
};
pub use crate::safety::{
    MergeAdjudication, QuarantineClearanceAdjudication, SafetyAssertionClearanceAdjudication,
    SafetyProfileAdjudication, TenantSafetyAuthorityAdjudication,
};
use crate::snapshot::{
    AuthenticatedSnapshot, InventoryEvidenceSignature, InventorySnapshot,
    MAX_SNAPSHOT_CLOCK_SKEW_SECS, MAX_SNAPSHOT_HISTORY_PER_ASSET, build_inventory_evidence_record,
    project_snapshot_to_ocsf,
};
use crate::verifier::{InventoryVerifierContext, VerifierContextId};

/// Maximum number of distinct tenants permitted in the in-memory store.
pub const MAX_TENANTS: usize = 1_024;
/// Maximum number of asset records permitted per tenant in the in-memory store.
pub const MAX_ASSETS_PER_TENANT: usize = 10_000;
/// Maximum number of directed relationship edges permitted per tenant in the in-memory store.
pub const MAX_RELATIONSHIPS_PER_TENANT: usize = 50_000;
/// Maximum number of identity history entries retained per asset in the in-memory store.
pub const MAX_HISTORY_PER_ASSET: usize = 1_024;
/// Maximum number of undrained mutation outbox domain events permitted per tenant in memory.
pub const MAX_OUTBOX_EVENTS_PER_TENANT: usize = 10_000;
/// Maximum number of undrained read-only query outbox events permitted per tenant in memory.
///
/// Kept separate from [`MAX_OUTBOX_EVENTS_PER_TENANT`] so high-volume read-only queries can
/// never starve state-changing mutations.
pub const MAX_QUERY_OUTBOX_EVENTS_PER_TENANT: usize = 1_024;
/// Maximum number of tenant-level safety authorities authorized to adjudicate device safety
/// profile creation and governance transitions.
pub const MAX_TENANT_SAFETY_AUTHORITIES: usize = 64;
/// Maximum number of tenant safety-authority audit history entries retained per tenant.
pub const MAX_SAFETY_AUTHORITY_HISTORY_PER_TENANT: usize = 1_024;
/// Maximum number of consumed one-shot adjudication identifiers retained per tenant for replay
/// prevention.
pub const MAX_CONSUMED_ADJUDICATIONS_PER_TENANT: usize = 65_536;
/// Maximum number of retained verified safety assertions per asset in memory.
pub const MAX_SAFETY_ASSERTIONS_PER_ASSET: usize = 256;
/// Maximum number of distinct `(property, issuer, source_id)` safety assertion keys retained per
/// authorized issuer on a single asset so no single issuer can monopolize asset capacity.
pub const MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET: usize = 32;
/// Maximum number of per-asset `(property, issuer, source_id)` safety assertion supersession and
/// clearance watermarks retained in memory.
pub const MAX_SAFETY_ASSERTION_WATERMARKS_PER_ASSET: usize = 1_024;
/// Maximum number of per-issuer `(property, issuer, source_id)` safety assertion supersession and
/// clearance watermarks retained on a single asset.
pub const MAX_SAFETY_ASSERTION_WATERMARKS_PER_ISSUER_PER_ASSET: usize = 128;
/// Maximum number of consumed one-shot safety override identifiers retained per tenant for replay
/// prevention.
pub const MAX_CONSUMED_OVERRIDES_PER_TENANT: usize = 65_536;
/// Maximum backward age (in seconds) permitted for an incoming observation or lifecycle event
/// relative to the repository's trusted clock (24 hours).
pub const MAX_OBSERVATION_AGE_SECS: u64 = 86_400;

type SafetyAssertionKey = (SafetyProperty, PrincipalId, String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SafetyAssertionWatermark {
    latest_observed_at_unix: u64,
    latest_strictness: u8,
    latest_expires_at_unix: u64,
    protect_against_replay: bool,
    cleared_through_observed_at_unix: Option<u64>,
    retain_until_unix: u64,
}

impl SafetyAssertionWatermark {
    const fn retention_horizon(observed_at_unix: u64) -> u64 {
        observed_at_unix.saturating_add(MAX_SAFETY_ASSERTION_TTL_SECS)
    }

    const fn from_assertion(assertion: &SafetyAssertion) -> Self {
        Self {
            latest_observed_at_unix: assertion.observed_at_unix,
            latest_strictness: safety_value_strictness(assertion.value),
            latest_expires_at_unix: assertion.expires_at_unix,
            protect_against_replay: !matches!(assertion.value, SafetyValue::Safe),
            cleared_through_observed_at_unix: None,
            retain_until_unix: Self::retention_horizon(assertion.observed_at_unix),
        }
    }

    fn check_candidate(
        &self,
        candidate: &VerifiedSafetyAssertion,
        live_existing: Option<&VerifiedSafetyAssertion>,
    ) -> Result<(), &'static str> {
        let inner = candidate.assertion();
        if self
            .cleared_through_observed_at_unix
            .is_some_and(|cleared_at| inner.observed_at_unix <= cleared_at)
        {
            return Err(
                "safety assertion was retired by a cleared veto for the same property, issuer, and source",
            );
        }
        if inner.observed_at_unix < self.latest_observed_at_unix {
            return Err(
                "safety assertion is older than the latest observed reading for the same property, issuer, and source",
            );
        }
        if inner.observed_at_unix == self.latest_observed_at_unix {
            if live_existing == Some(candidate) {
                return Ok(());
            }
            let cand_strict = safety_value_strictness(inner.value);
            if cand_strict < self.latest_strictness
                || (cand_strict == self.latest_strictness
                    && inner.expires_at_unix < self.latest_expires_at_unix)
            {
                return Err(
                    "conflicting same-timestamp safety assertion cannot weaken or shorten an existing or retired reading",
                );
            }
        }
        Ok(())
    }

    fn record_ingested(&mut self, assertion: &SafetyAssertion) {
        let strictness = safety_value_strictness(assertion.value);
        if assertion.observed_at_unix > self.latest_observed_at_unix {
            self.latest_observed_at_unix = assertion.observed_at_unix;
            self.latest_strictness = strictness;
            self.latest_expires_at_unix = assertion.expires_at_unix;
        } else if assertion.observed_at_unix == self.latest_observed_at_unix {
            if strictness > self.latest_strictness {
                self.latest_strictness = strictness;
                self.latest_expires_at_unix = assertion.expires_at_unix;
            } else if strictness == self.latest_strictness {
                self.latest_expires_at_unix =
                    self.latest_expires_at_unix.max(assertion.expires_at_unix);
            }
        }
        if !matches!(assertion.value, SafetyValue::Safe) {
            self.protect_against_replay = true;
        }
        self.retain_until_unix = self
            .retain_until_unix
            .max(Self::retention_horizon(assertion.observed_at_unix));
    }

    fn record_cleared(&mut self, observed_at_unix: u64) {
        self.protect_against_replay = true;
        self.cleared_through_observed_at_unix = Some(
            self.cleared_through_observed_at_unix
                .map_or(observed_at_unix, |prev| prev.max(observed_at_unix)),
        );
    }
}

const fn safety_value_strictness(value: SafetyValue) -> u8 {
    match value {
        SafetyValue::Safe => 0,
        SafetyValue::Unknown => 1,
        SafetyValue::Unsafe => 2,
    }
}

/// Compare the OpenGraph wire identifier `format!("asset:{asset_id}")` against `other_wire`
/// without heap allocation.
fn cmp_asset_wire(asset_id: &str, other_wire: &str) -> std::cmp::Ordering {
    match other_wire.strip_prefix("asset:") {
        Some(other_asset) => asset_id.cmp(other_asset),
        None => "asset:".cmp(other_wire),
    }
}

/// Trusted control-plane clock used by inventory repositories to enforce freshness, adjudication
/// validity windows, and forward clock-skew ceilings without trusting caller-supplied clocks.
pub trait TrustedInventoryClock: fmt::Debug + Send + Sync {
    /// Return the current trusted Unix timestamp in seconds.
    fn now_unix(&self) -> u64;
}

/// Wall-clock [`TrustedInventoryClock`] backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTrustedClock;

impl TrustedInventoryClock for SystemTrustedClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// Deterministic [`TrustedInventoryClock`] backed by an atomic Unix timestamp for controlled
/// testing and reproducible replay.
#[derive(Debug)]
pub struct FixedTrustedClock {
    now_unix: AtomicU64,
}

impl FixedTrustedClock {
    /// Construct a fixed clock initialized at `now_unix` seconds since Unix epoch.
    #[must_use]
    pub const fn new(now_unix: u64) -> Self {
        Self {
            now_unix: AtomicU64::new(now_unix),
        }
    }

    /// Set the current trusted Unix timestamp in seconds.
    pub fn set(&self, now_unix: u64) {
        self.now_unix.store(now_unix, Ordering::Relaxed);
    }

    /// Advance the trusted Unix timestamp by `delta_secs` using saturating addition.
    pub fn advance(&self, delta_secs: u64) {
        let _ = self
            .now_unix
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_add(delta_secs))
            });
    }
}

impl TrustedInventoryClock for FixedTrustedClock {
    fn now_unix(&self) -> u64 {
        self.now_unix.load(Ordering::Relaxed)
    }
}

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
    /// Retained safety veto assertion was cleared via independent governance adjudication.
    SafetyAssertionCleared,
    /// Tenant-level safety-authority set was bootstrapped or updated.
    SafetyAuthoritiesChanged,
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
            Self::SafetyAssertionCleared => "safety_assertion.cleared",
            Self::SafetyAuthoritiesChanged => "safety_authorities.changed",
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
    /// Cryptographically authenticated principal submitting or attesting the observation
    /// (tenant must match `tenant_id`).
    pub actor: AuthenticatedRequester,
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
    /// Cryptographically authenticated operator or enrolment requester recording the
    /// reconciliation (tenant must match `tenant_id`).
    pub actor: AuthenticatedRequester,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded justification recorded in identity history.
    pub reason: String,
}

/// Explicit safety-profile reconciliation supplied when merging assets with differing,
/// unprofiled, or stricter safety postures.
///
/// Intentionally does not implement `Clone` because verified adjudications are single-use.
#[derive(Debug, PartialEq, Eq)]
pub struct MergeSafetyReconciliation {
    /// Target [`DeviceSafetyProfile`] applied to the surviving asset (`asset_id` must match
    /// `survivor_asset_id`).
    pub reconciled_profile: DeviceSafetyProfile,
    /// Verified safety-profile adjudications covering every involved asset (survivor and retired)
    /// whose safety posture is initialized or relaxed by `reconciled_profile`.
    pub adjudications: Vec<VerifiedSafetyProfileAdjudication>,
}

/// Request payload for explicit operator merge adjudication.
#[derive(Debug, PartialEq, Eq)]
pub struct MergeAdjudicationRequest {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical surviving asset identifier.
    pub survivor_asset_id: AssetId,
    /// Non-empty set of retired asset identifiers merged into the survivor.
    pub retired_asset_ids: BTreeSet<AssetId>,
    /// Whether non-duplicate aliases from retired assets are carried onto the survivor.
    pub carry_aliases: bool,
    /// Cryptographically authenticated adjudicating requester (tenant must match `tenant_id`).
    pub actor: AuthenticatedRequester,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded operator justification.
    pub reason: String,
    /// Cryptographically verified one-shot merge adjudication required whenever the survivor or
    /// any retired asset is currently [`AssetLifecycleState::Quarantined`].
    pub merge_adjudication: Option<VerifiedMergeAdjudication>,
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
    /// Cryptographically authenticated adjudicating requester (tenant must match `tenant_id`).
    pub actor: AuthenticatedRequester,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded operator justification.
    pub reason: String,
}

/// Attributed request payload for clearing quarantine on a quarantined asset after independent
/// investigation and approval.
///
/// Intentionally does not implement `Clone` because verified adjudications are single-use.
#[derive(Debug, PartialEq, Eq)]
pub struct ClearQuarantineRequest {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Quarantined asset identifier to restore to [`AssetLifecycleState::Active`].
    pub asset_id: AssetId,
    /// Cryptographically authenticated requester initiating quarantine clearance (tenant must
    /// match `tenant_id` and principal must match `adjudication.requested_by`).
    pub actor: AuthenticatedRequester,
    /// Clearance timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded operator justification recorded in history and outbox.
    pub reason: String,
    /// Cryptographically verified one-shot adjudication approved by a current tenant safety
    /// authority distinct from `actor`, explicitly acknowledging every live quarantine peer.
    pub adjudication: VerifiedQuarantineClearanceAdjudication,
}

/// Attributed request payload for clearing one retained `Unsafe` or `Unknown` safety veto
/// assertion after independent hazard resolution and governance adjudication.
///
/// Clearing removes only the matched retained veto without fabricating a `Safe` reading: the
/// property remains unattested (`Unknown`) until fresh authorized `Safe` evidence is ingested.
///
/// Intentionally does not implement `Clone` because verified adjudications are single-use.
#[derive(Debug, PartialEq, Eq)]
pub struct ClearSafetyAssertionRequest {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target asset identifier holding the retained veto assertion.
    pub asset_id: AssetId,
    /// Cryptographically authenticated requester initiating veto clearance (tenant must match
    /// `tenant_id` and principal must match `adjudication.requested_by`).
    pub actor: AuthenticatedRequester,
    /// Clearance timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded operator justification recorded in history and outbox.
    pub reason: String,
    /// Cryptographically verified one-shot adjudication approved by a current tenant safety
    /// authority distinct from `actor`, binding the exact assertion key, expected veto value,
    /// observed timestamp, and hazard-resolved evidence reference.
    pub adjudication: VerifiedSafetyAssertionClearanceAdjudication,
}

/// Immutable audit record capturing a bootstrap or adjudicated update to a tenant's
/// safety-authority set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSafetyAuthorityHistoryEntry {
    /// Monotonic per-tenant event sequence number.
    pub event_seq: u64,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Resulting monotonic safety-authority set revision (`1` for initial bootstrap).
    pub revision: u64,
    /// Principal initiating the authority update.
    pub actor: PrincipalId,
    /// Independent approving authority (platform bootstrap authority for initial bootstrap,
    /// current tenant safety authority for subsequent updates).
    pub approver: PrincipalId,
    /// Verification evidence reference recorded by the adjudication verifier.
    pub auth_evidence_ref: String,
    /// Update timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Resulting set of tenant safety authorities.
    pub authorities: BTreeSet<PrincipalId>,
    /// Bounded operator justification.
    pub reason: String,
}

/// Attributed request payload for bootstrapping or updating a tenant's authorized
/// safety-authority principal set.
///
/// Both initial bootstrap (`revision == 0`) and post-bootstrap rotations (`revision > 0`) require
/// a verified, single-use [`VerifiedTenantSafetyAuthorityAdjudication`]. Initial bootstrap must be
/// approved by an out-of-band platform bootstrap authority distinct from `actor`; subsequent
/// rotations must be approved by a current tenant safety authority distinct from `actor`.
#[derive(Debug, PartialEq, Eq)]
pub struct TenantSafetyAuthoritiesUpdateRequest {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target set of tenant safety authorities.
    pub authorities: BTreeSet<PrincipalId>,
    /// Cryptographically authenticated requester initiating the change (tenant must match
    /// `tenant_id` and principal must match `adjudication.requested_by`).
    pub actor: AuthenticatedRequester,
    /// Event timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded operator justification recorded in audit history and outbox.
    pub reason: String,
    /// Verified one-shot adjudication required for both initial bootstrap and post-bootstrap
    /// authority rotations.
    pub adjudication: VerifiedTenantSafetyAuthorityAdjudication,
}

/// Attributed request payload for creating or updating an asset's [`DeviceSafetyProfile`].
///
/// Intentionally does not implement `Clone` because verified adjudications are single-use.
#[derive(Debug, PartialEq, Eq)]
pub struct SafetyProfileUpdateRequest {
    /// Validated device safety profile to persist.
    pub profile: DeviceSafetyProfile,
    /// Cryptographically authenticated requester initiating the profile creation or update
    /// (tenant must match `profile.tenant_id`, and principal must match `adjudication.requested_by`
    /// when an adjudication is supplied).
    pub actor: AuthenticatedRequester,
    /// Update timestamp (Unix seconds).
    pub occurred_at_unix: u64,
    /// Bounded operator justification recorded in history and domain outbox.
    pub reason: String,
    /// Cryptographically verified one-shot independent adjudication required for initial profile
    /// creation and any safety-relaxing transition.
    pub adjudication: Option<VerifiedSafetyProfileAdjudication>,
}

/// Storage and query port for the tenant-scoped inventory bounded context.
pub trait InventoryRepository {
    /// Explicitly provision a tenant partition before governance or non-asset graph operations.
    ///
    /// Idempotent for an already-provisioned tenant.
    ///
    /// # Tenant Admission Contract
    ///
    /// Application boundaries MUST authenticate callers and authorize tenant admission before
    /// routing requests into [`Self::provision_tenant`] or [`Self::correlate_or_register_asset`]
    /// so untrusted callers cannot exhaust [`MAX_TENANTS`].
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil, or
    /// [`InventoryError::LimitExceeded`] if tenant capacity is reached.
    fn provision_tenant(&mut self, tenant_id: &TenantId) -> Result<(), InventoryError>;

    /// Atomically provision a tenant partition and bootstrap its initial safety-authority set
    /// using an out-of-band verified platform bootstrap adjudication.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if validation, bootstrap authority authorization, replay checks,
    /// or capacity limits fail, or if the tenant's safety authorities were already bootstrapped.
    fn provision_tenant_with_safety_authorities(
        &mut self,
        request: TenantSafetyAuthoritiesUpdateRequest,
    ) -> Result<(), InventoryError>;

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

    /// Explicitly clear quarantine on a quarantined asset after independent investigation and
    /// verified single-use adjudication by a current tenant safety authority.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if the asset is not found or not currently quarantined, if an
    /// authoritative alias still overlaps another live asset, or if adjudication validation fails.
    fn clear_quarantine(
        &mut self,
        request: ClearQuarantineRequest,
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

    /// Fetch a repository-constructed [`StoredAssetView`] proving the asset was retrieved from
    /// repository storage for use in query evaluation and OCSF evidence projection.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn get_asset_view(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<StoredAssetView>, InventoryError>;

    /// List all assets belonging to `tenant_id` in deterministic `AssetId` order.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn list_assets(&self, tenant_id: &TenantId) -> Result<Vec<Asset>, InventoryError>;

    /// Ingest an authenticated point-in-time inventory snapshot for an active asset, checking
    /// freshness skew against the repository's trusted clock and monotonic eviction ordering.
    ///
    /// # Retention Rollover & Label Reuse
    ///
    /// Within the active retention window ([`MAX_SNAPSHOT_HISTORY_PER_ASSET`]), duplicate
    /// `snapshot_id` labels are rejected with [`InventoryError::DuplicateEntity`], and any
    /// snapshot at or older than the evicted retention floor is rejected with
    /// [`InventoryError::AdjudicationConflict`]. Once a historical snapshot has aged past the
    /// retention floor, reusing its `snapshot_id` label with a strictly newer `collected_at_unix`
    /// is admitted as a new observation; downstream Evidence 0.2 `record_id` and OCSF
    /// `metadata.uid` values bind `(tenant_id, asset_id, snapshot_id, snapshot_digest)` via
    /// [`crate::snapshot::derive_inventory_evidence_record_id`], guaranteeing distinct evidence
    /// identities for distinct snapshot content across retention rollovers.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if asset is missing/quarantined/inactive, skew/replay checks
    /// fail, or snapshot validation fails.
    fn ingest_snapshot(&mut self, snapshot: AuthenticatedSnapshot) -> Result<(), InventoryError>;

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

    /// Fetch the latest ingested [`AuthenticatedSnapshot`] preserving its boundary authentication
    /// proof for query evaluation and OCSF evidence projection.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn latest_authenticated_snapshot(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<AuthenticatedSnapshot>, InventoryError>;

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

    /// Build an Evidence 0.2 `inventory-observation` JSON object for the asset's **current live**
    /// repository state and latest admitted [`AuthenticatedSnapshot`], revalidating the snapshot
    /// against the repository's trusted clock.
    ///
    /// Unlike the standalone historical helper [`crate::snapshot::build_inventory_evidence_record`],
    /// this method always reads the live repository lifecycle state (rejecting assets quarantined
    /// or retired after an earlier [`StoredAssetView`] was fetched) and enforces repository clock
    /// skew bounds.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::AssetNotFound`],
    /// [`InventoryError::AssetQuarantined`], [`InventoryError::AssetInactive`],
    /// [`InventoryError::InvalidField`] (when no snapshot exists or clock skew fails), or
    /// [`InventoryError::EvidenceProjection`].
    fn build_live_inventory_evidence_record(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        authority_source: AuthoritySource,
        signature: &InventoryEvidenceSignature,
    ) -> Result<JsonValue, InventoryError>;

    /// Project an asset's **current live** repository state and latest admitted
    /// [`AuthenticatedSnapshot`] into a pinned OCSF 1.10.0 Device Inventory Info (class `5001`)
    /// projection after revalidating against the repository's trusted clock and verifying the
    /// Evidence 0.2 signature via `verifier`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::AssetNotFound`],
    /// [`InventoryError::AssetQuarantined`], [`InventoryError::AssetInactive`],
    /// [`InventoryError::InvalidField`], or [`InventoryError::EvidenceProjection`].
    fn project_live_snapshot_to_ocsf(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        authority_source: AuthoritySource,
        signature: &InventoryEvidenceSignature,
        verifier: &dyn EvidenceSignatureVerifier,
    ) -> Result<OcsfProjection, InventoryError>;

    /// Bootstrap or update the tenant-level safety authorities authorized to adjudicate initial
    /// [`DeviceSafetyProfile`] creation, criticality changes, quarantine clearance, and governance
    /// principal changes.
    ///
    /// Initial bootstrap (`revision == 0`) requires `request.tenant_id` to have been explicitly
    /// provisioned via [`Self::provision_tenant`] (implicit ingestion-created tenants are rejected)
    /// and requires a verified single-use adjudication approved by a configured out-of-band
    /// platform bootstrap authority. Post-bootstrap rotations (`revision > 0`) require a verified
    /// single-use adjudication approved by a current tenant safety authority distinct from `actor`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::TenantNotFound`],
    /// [`InventoryError::AdjudicationConflict`], [`InventoryError::LimitExceeded`], or
    /// [`InventoryError::InvalidField`] if validation, authorization, replay, or capacity checks
    /// fail.
    fn set_tenant_safety_authorities(
        &mut self,
        request: TenantSafetyAuthoritiesUpdateRequest,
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

    /// Return the monotonic revision of `tenant_id`'s safety-authority set (`0` if unbootstrapped).
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn tenant_safety_authorities_revision(
        &self,
        tenant_id: &TenantId,
    ) -> Result<u64, InventoryError>;

    /// Return the immutable audit history of tenant safety-authority changes for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn tenant_safety_authority_history(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Vec<TenantSafetyAuthorityHistoryEntry>, InventoryError>;

    /// Insert or replace the [`DeviceSafetyProfile`] for an existing tenant-scoped asset with
    /// full actor attribution, audit history, outbox emission, and separation-of-duties
    /// adjudication on safety-sensitive transitions.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if profile or request validation fails, the asset is missing or
    /// non-active, required adjudication is absent/expired/replayed/unauthorized, or
    /// history/outbox capacity is exceeded.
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

    /// Return the current monotonic safety-profile revision for `(tenant_id, asset_id)` (`0` if
    /// unprofiled).
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn safety_profile_revision(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<u64, InventoryError>;

    /// Persist a cryptographically verified [`VerifiedSafetyAssertion`] for an active asset.
    ///
    /// The issuer must be authorized for the target asset/property (via the asset's
    /// [`DeviceSafetyProfile`] property/additional-source issuers or the tenant's safety
    /// authorities). Assertions are keyed per asset by `(property, issuer, source_id)` within
    /// [`MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET`] per issuer and
    /// [`MAX_SAFETY_ASSERTIONS_PER_ASSET`] overall. A strictly newer verified assertion from the
    /// exact same `(property, issuer, source_id)` supersedes the prior reading from that source;
    /// neither age pruning nor capacity pressure ever evicts an unexpired veto (`Unsafe` or
    /// `Unknown`). The repository also retains per-asset, per-`(property, issuer, source_id)`
    /// supersession and clearance watermarks (bounded by
    /// [`MAX_SAFETY_ASSERTION_WATERMARKS_PER_ISSUER_PER_ASSET`] and
    /// [`MAX_SAFETY_ASSERTION_WATERMARKS_PER_ASSET`]) through the maximum validity horizon of any
    /// retired reading so older or weaker witnesses cannot be re-ingested after veto expiry or
    /// governed clearance. During [`Self::evaluate_asset_safety`], all retained assertions for the
    /// asset are automatically reconciled alongside any additive assertions supplied on the
    /// request, while retired request assertions are rejected fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if the asset is missing, quarantined, or inactive, if the
    /// issuer is unauthorized for the asset/property, if the assertion is expired, future-skewed,
    /// retired by a newer or cleared reading for the same `(property, issuer, source_id)`,
    /// attempts to weaken a same-timestamp reading, or if per-issuer or asset-wide assertion or
    /// protected watermark capacity is saturated.
    fn ingest_safety_assertion(
        &mut self,
        assertion: VerifiedSafetyAssertion,
    ) -> Result<(), InventoryError>;

    /// Clear one retained `Unsafe` or `Unknown` safety veto assertion via independently
    /// authorized, single-use governance adjudication bound to the tenant, asset, assertion key,
    /// observed timestamp, expected veto value, and hazard-resolved evidence reference.
    ///
    /// Clearing removes only the matched retained veto, advances the key's clearance watermark so
    /// no reading at `observed_at_unix <= cleared_observed_at_unix` can be replayed via either
    /// [`Self::ingest_safety_assertion`] or [`Self::evaluate_asset_safety`], and never fabricates
    /// a `Safe` reading; the property remains unattested (`Unknown`) until strictly newer
    /// authorized `Safe` evidence is provided. Emits
    /// [`InventoryDomainEventKind::SafetyAssertionCleared`].
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if tenant/actor validation fails, the asset is missing or
    /// inactive, the adjudication is expired/replayed/unauthorized, or no live retained veto
    /// matches the adjudicated `(property, issuer, source_id, expected_observed_at_unix,
    /// expected_value)` tuple.
    fn clear_safety_assertion(
        &mut self,
        request: ClearSafetyAssertionRequest,
    ) -> Result<VerifiedSafetyAssertion, InventoryError>;

    /// Return all currently retained unexpired [`VerifiedSafetyAssertion`] records for a
    /// tenant-scoped asset in deterministic `(property, issuer, source_id)` order.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn safety_assertions(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Vec<VerifiedSafetyAssertion>, InventoryError>;

    /// Evaluate the positive-allow clinical/OT device safety gate for an asset.
    ///
    /// Unprofiled active assets fail closed as [`DeviceCriticality::Unknown`]. Persisted
    /// [`VerifiedSafetyAssertion`] records stored via [`Self::ingest_safety_assertion`] are
    /// merged automatically with `request.assertions` so omitted vetoes cannot be bypassed.
    /// Every assertion in `request.assertions` targeting this asset is validated against both the
    /// repository's per-`(property, issuer, source_id)` supersession/clearance watermarks and
    /// intra-request supersession so previously superseded or cleared readings (including older
    /// `Safe` witnesses still within their age and expiry bounds after veto clearance or expiry)
    /// are rejected fail-closed with [`InventoryError::AdjudicationConflict`] without consuming
    /// any presented override. Any presented one-shot [`crate::safety::VerifiedSafetyOverride`]
    /// is checked against per-tenant replay sets and atomically consumed (both `override_id` and
    /// `auth_evidence_ref`) only when the override is actually required and used to authorize
    /// [`SafetyDecision::Allow`] (intrusive action on a passive-only-default criticality).
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if the asset is missing, quarantined, or inactive, if
    /// requester tenant binding or request validation fails, if `request.assertions` contains a
    /// superseded, weakened, or cleared reading for this asset, if a presented override or its
    /// authentication reference was already consumed, or if replay-tracking capacity is full.
    fn evaluate_asset_safety(
        &mut self,
        request: SafetyEvaluationRequest<'_>,
    ) -> Result<SafetyDecision, InventoryError>;

    /// Insert a validated directed relationship edge into the tenant's inventory graph.
    ///
    /// Relationship identity is keyed by `edge.edge_id`; duplicate `edge_id` values are rejected
    /// with [`InventoryError::DuplicateEntity`]. Multiple distinct `edge_id` records MAY share the
    /// same `(kind, source, target)` semantic triple (for example, independent observation batches
    /// or when combined evidence references would exceed [`MAX_EVIDENCE_REFS_PER_EDGE`]).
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

    /// Execute a governor-bounded read-only [`SavedQuery`] using the repository's trusted clock.
    ///
    /// Never allocates state for an unknown tenant and never consumes mutation outbox capacity;
    /// sets [`QueryResult::outbox_event_emitted`] to `true` only when a
    /// [`InventoryDomainEventKind::QueryResultAvailable`] event was appended to the dedicated
    /// query outbox.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if query validation or governor ceilings fail.
    fn run_saved_query(
        &mut self,
        query: &SavedQuery,
        max_stale_secs: u64,
    ) -> Result<QueryResult, InventoryError>;

    /// Evaluate a [`DynamicGroup`] incrementally against `previous_members` using the
    /// repository's trusted clock.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if group validation or governor ceilings fail.
    fn evaluate_group(
        &self,
        group: &DynamicGroup,
        previous_members: &BTreeSet<AssetId>,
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

    /// Return the highest evicted identity history `event_seq` watermark for `(tenant_id, asset_id)`
    /// once the per-asset [`MAX_HISTORY_PER_ASSET`] ring buffer wraps, or `None` if no entries have
    /// been evicted.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn identity_history_evicted_floor(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<u64>, InventoryError>;

    /// Return the highest evicted mutation outbox `event_seq` watermark for `tenant_id` when
    /// safety-critical events had to reclaim capacity from a full outbox, or `None` if no outbox
    /// event has been evicted.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil.
    fn outbox_evicted_floor(&self, tenant_id: &TenantId) -> Result<Option<u64>, InventoryError>;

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
struct MergeAdjudicationReplayBatch {
    seen_ids: BTreeSet<String>,
    seen_refs: BTreeSet<String>,
    to_consume: Vec<(String, String, u64)>,
}

#[derive(Debug, Default)]
struct TenantInventoryState {
    explicitly_provisioned: bool,
    next_seq: u64,
    assets: BTreeMap<AssetId, StoredAssetView>,
    authoritative_alias_index: BTreeMap<AliasCollisionKey, BTreeSet<AssetId>>,
    alias_observed_at: BTreeMap<AssetId, BTreeMap<AliasCollisionKey, u64>>,
    snapshots: BTreeMap<AssetId, Vec<AuthenticatedSnapshot>>,
    snapshot_evicted_floor: BTreeMap<AssetId, (u64, String)>,
    quarantine_peers: BTreeMap<AssetId, BTreeSet<AssetId>>,
    tenant_safety_authorities: BTreeSet<PrincipalId>,
    tenant_safety_authorities_revision: u64,
    safety_authority_history: Vec<TenantSafetyAuthorityHistoryEntry>,
    safety_profiles: BTreeMap<AssetId, DeviceSafetyProfile>,
    safety_profile_revisions: BTreeMap<AssetId, u64>,
    safety_assertions: BTreeMap<AssetId, BTreeMap<SafetyAssertionKey, VerifiedSafetyAssertion>>,
    safety_assertion_watermarks:
        BTreeMap<AssetId, BTreeMap<SafetyAssertionKey, SafetyAssertionWatermark>>,
    consumed_adjudication_ids: BTreeMap<String, u64>,
    consumed_adjudication_auth_refs: BTreeMap<String, u64>,
    consumed_override_ids: BTreeMap<String, u64>,
    consumed_override_auth_refs: BTreeMap<String, u64>,
    relationships: BTreeMap<String, Relationship>,
    relationship_endpoint_refs: BTreeMap<String, (RelationshipEndpoint, usize)>,
    asset_relationship_kind_counts: BTreeMap<AssetId, BTreeMap<RelationshipKind, usize>>,
    asset_relationship_kinds: BTreeMap<AssetId, BTreeSet<RelationshipKind>>,
    history: BTreeMap<AssetId, Vec<IdentityHistoryEntry>>,
    history_evicted_floor: BTreeMap<AssetId, u64>,
    outbox: Vec<InventoryDomainEvent>,
    outbox_evicted_floor: Option<u64>,
    query_outbox: Vec<InventoryDomainEvent>,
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

    fn check_safety_outbox_capacity(&self, adding: usize) -> Result<(), InventoryError> {
        let safety_count = self
            .outbox
            .iter()
            .filter(|ev| !Self::is_routine_telemetry_event(ev.kind))
            .count();
        let found = safety_count.saturating_add(adding);
        if found > MAX_OUTBOX_EVENTS_PER_TENANT {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.outbox.safety_events",
                max: MAX_OUTBOX_EVENTS_PER_TENANT,
                found,
            });
        }
        Ok(())
    }

    fn has_live_veto(&self, asset_id: &AssetId, trusted_now: u64) -> bool {
        self.safety_assertions.get(asset_id).is_some_and(|map| {
            map.values().any(|stored| {
                let assertion = stored.assertion();
                assertion.expires_at_unix > trusted_now && assertion.value != SafetyValue::Safe
            })
        })
    }

    fn prune_expired_safety_state(&mut self, asset_id: &AssetId, trusted_now: u64) {
        if let Some(entries) = self.safety_assertions.get_mut(asset_id) {
            entries.retain(|_, stored| stored.assertion().expires_at_unix > trusted_now);
        }
        if let Some(watermarks) = self.safety_assertion_watermarks.get_mut(asset_id) {
            watermarks.retain(|_, wm| wm.retain_until_unix > trusted_now);
        }
    }

    fn plan_safety_watermark_eviction(
        &self,
        asset_id: &AssetId,
        key: &SafetyAssertionKey,
        issuer: &PrincipalId,
    ) -> Result<Option<SafetyAssertionKey>, InventoryError> {
        let live_entries = self.safety_assertions.get(asset_id);
        let Some(watermarks) = self.safety_assertion_watermarks.get(asset_id) else {
            return Ok(None);
        };
        if watermarks.contains_key(key) {
            return Ok(None);
        }

        let issuer_count = watermarks
            .keys()
            .filter(|(_, existing_issuer, _)| existing_issuer == issuer)
            .count();
        if issuer_count >= MAX_SAFETY_ASSERTION_WATERMARKS_PER_ISSUER_PER_ASSET {
            let evict_key = watermarks
                .iter()
                .filter(|(k, wm)| {
                    &k.1 == issuer
                        && !wm.protect_against_replay
                        && !live_entries.is_some_and(|entries| entries.contains_key(*k))
                })
                .min_by_key(|(k, wm)| (wm.retain_until_unix, *k))
                .map(|(k, _)| k.clone());
            let Some(evict_key) = evict_key else {
                return Err(InventoryError::LimitExceeded {
                    limit: "asset.safety_assertion_watermarks_per_issuer",
                    max: MAX_SAFETY_ASSERTION_WATERMARKS_PER_ISSUER_PER_ASSET,
                    found: issuer_count.saturating_add(1),
                });
            };
            return Ok(Some(evict_key));
        }

        if watermarks.len() >= MAX_SAFETY_ASSERTION_WATERMARKS_PER_ASSET {
            let evict_key = watermarks
                .iter()
                .filter(|(k, wm)| {
                    !wm.protect_against_replay
                        && !live_entries.is_some_and(|entries| entries.contains_key(*k))
                })
                .min_by_key(|(k, wm)| (wm.retain_until_unix, *k))
                .map(|(k, _)| k.clone());
            let Some(evict_key) = evict_key else {
                return Err(InventoryError::LimitExceeded {
                    limit: "asset.safety_assertion_watermarks",
                    max: MAX_SAFETY_ASSERTION_WATERMARKS_PER_ASSET,
                    found: watermarks.len().saturating_add(1),
                });
            };
            return Ok(Some(evict_key));
        }
        Ok(None)
    }

    fn record_ingested_safety_watermark(
        &mut self,
        asset_id: AssetId,
        key: SafetyAssertionKey,
        assertion: &SafetyAssertion,
        evict_key: Option<SafetyAssertionKey>,
    ) {
        let watermarks = self
            .safety_assertion_watermarks
            .entry(asset_id)
            .or_default();
        if let Some(evict) = evict_key {
            watermarks.remove(&evict);
        }
        watermarks
            .entry(key)
            .and_modify(|wm| wm.record_ingested(assertion))
            .or_insert_with(|| SafetyAssertionWatermark::from_assertion(assertion));
    }

    fn record_cleared_safety_watermark(
        &mut self,
        asset_id: &AssetId,
        key: &SafetyAssertionKey,
        observed_at_unix: u64,
    ) {
        if let Some(wm) = self
            .safety_assertion_watermarks
            .get_mut(asset_id)
            .and_then(|map| map.get_mut(key))
        {
            wm.record_cleared(observed_at_unix);
        }
    }

    fn validate_request_safety_assertions(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        request_assertions: &[VerifiedSafetyAssertion],
    ) -> Result<(), InventoryError> {
        let live_entries = self.safety_assertions.get(asset_id);
        let persisted_watermarks = self.safety_assertion_watermarks.get(asset_id);
        let mut target_assertions: Vec<(SafetyAssertionKey, &VerifiedSafetyAssertion)> = Vec::new();
        let mut request_watermarks: BTreeMap<SafetyAssertionKey, SafetyAssertionWatermark> =
            BTreeMap::new();

        for candidate in request_assertions {
            let inner = candidate.assertion();
            if &inner.tenant_id != tenant_id || &inner.asset_id != asset_id {
                continue;
            }
            let key: SafetyAssertionKey = (
                inner.property,
                inner.issuer.clone(),
                inner.source_id.clone(),
            );
            if let Some(wm) = persisted_watermarks.and_then(|map| map.get(&key)) {
                let live_existing = live_entries.and_then(|map| map.get(&key));
                wm.check_candidate(candidate, live_existing)
                    .map_err(InventoryError::AdjudicationConflict)?;
            }
            request_watermarks
                .entry(key.clone())
                .and_modify(|wm| wm.record_ingested(inner))
                .or_insert_with(|| SafetyAssertionWatermark::from_assertion(inner));
            target_assertions.push((key, candidate));
        }

        for (key, candidate) in target_assertions {
            if let Some(req_wm) = request_watermarks.get(&key) {
                req_wm
                    .check_candidate(candidate, None)
                    .map_err(InventoryError::AdjudicationConflict)?;
            }
        }
        Ok(())
    }

    fn check_query_outbox_capacity(&self, adding: usize) -> Result<(), InventoryError> {
        let found = self.query_outbox.len().saturating_add(adding);
        if found > MAX_QUERY_OUTBOX_EVENTS_PER_TENANT {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.query_outbox",
                max: MAX_QUERY_OUTBOX_EVENTS_PER_TENANT,
                found,
            });
        }
        Ok(())
    }

    fn check_safety_authority_history_capacity(&self, adding: usize) -> Result<(), InventoryError> {
        let found = self.safety_authority_history.len().saturating_add(adding);
        if found > MAX_SAFETY_AUTHORITY_HISTORY_PER_TENANT {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.safety_authority_history",
                max: MAX_SAFETY_AUTHORITY_HISTORY_PER_TENANT,
                found,
            });
        }
        Ok(())
    }

    fn prune_expired_adjudications(&mut self, trusted_now_unix: u64) {
        self.consumed_adjudication_ids
            .retain(|_, expires_at| *expires_at > trusted_now_unix);
        self.consumed_adjudication_auth_refs
            .retain(|_, expires_at| *expires_at > trusted_now_unix);
    }

    fn check_consumed_adjudications_capacity(&self, adding: usize) -> Result<(), InventoryError> {
        let found_ids = self.consumed_adjudication_ids.len().saturating_add(adding);
        if found_ids > MAX_CONSUMED_ADJUDICATIONS_PER_TENANT {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.consumed_adjudications",
                max: MAX_CONSUMED_ADJUDICATIONS_PER_TENANT,
                found: found_ids,
            });
        }
        let found_refs = self
            .consumed_adjudication_auth_refs
            .len()
            .saturating_add(adding);
        if found_refs > MAX_CONSUMED_ADJUDICATIONS_PER_TENANT {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.consumed_adjudications",
                max: MAX_CONSUMED_ADJUDICATIONS_PER_TENANT,
                found: found_refs,
            });
        }
        Ok(())
    }

    fn consume_adjudication(
        &mut self,
        approval_id: &str,
        auth_evidence_ref: &str,
        expires_at_unix: u64,
    ) {
        self.consumed_adjudication_ids
            .insert(approval_id.to_owned(), expires_at_unix);
        self.consumed_adjudication_auth_refs
            .insert(auth_evidence_ref.to_owned(), expires_at_unix);
    }

    fn prune_expired_overrides(&mut self, trusted_now_unix: u64) {
        self.consumed_override_ids
            .retain(|_, expires_at| *expires_at > trusted_now_unix);
        self.consumed_override_auth_refs
            .retain(|_, expires_at| *expires_at > trusted_now_unix);
    }

    fn check_consumed_overrides_capacity(&self, adding: usize) -> Result<(), InventoryError> {
        let found_ids = self.consumed_override_ids.len().saturating_add(adding);
        if found_ids > MAX_CONSUMED_OVERRIDES_PER_TENANT {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.consumed_overrides",
                max: MAX_CONSUMED_OVERRIDES_PER_TENANT,
                found: found_ids,
            });
        }
        let found_refs = self
            .consumed_override_auth_refs
            .len()
            .saturating_add(adding);
        if found_refs > MAX_CONSUMED_OVERRIDES_PER_TENANT {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.consumed_overrides",
                max: MAX_CONSUMED_OVERRIDES_PER_TENANT,
                found: found_refs,
            });
        }
        Ok(())
    }

    fn consume_override(
        &mut self,
        override_id: &str,
        auth_evidence_ref: &str,
        expires_at_unix: u64,
    ) {
        self.consumed_override_ids
            .insert(override_id.to_owned(), expires_at_unix);
        self.consumed_override_auth_refs
            .insert(auth_evidence_ref.to_owned(), expires_at_unix);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "adjudication validation binds tenant, asset, prior profile/revision, proposed profile/digest, actor, clock, batch replay sets, and verified proof"
    )]
    fn validate_verified_profile_adjudication(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        existing_profile: Option<&DeviceSafetyProfile>,
        existing_revision: u64,
        proposed_profile: &DeviceSafetyProfile,
        proposed_digest: Sha256Digest,
        actor: &PrincipalId,
        trusted_now_unix: u64,
        batch_seen_ids: &BTreeSet<String>,
        batch_seen_refs: &BTreeSet<String>,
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
        if adj.previous_profile_revision != existing_revision {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication previous_profile_revision does not match current profile revision",
            ));
        }
        let expected_previous_digest = existing_profile
            .map(DeviceSafetyProfile::canonical_digest)
            .transpose()?;
        if adj.previous_profile_digest != expected_previous_digest {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication previous_profile_digest does not match current safety profile",
            ));
        }
        let old_criticality =
            existing_profile.map_or(DeviceCriticality::Unknown, |p| p.criticality);
        if adj.previous_criticality != old_criticality {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication previous_criticality does not match current asset criticality",
            ));
        }
        if adj.proposed_criticality != proposed_profile.criticality {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication proposed_criticality does not match proposed profile",
            ));
        }
        if adj.proposed_profile_digest != proposed_digest {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication digest does not match proposed safety profile",
            ));
        }
        if !adjudication_window_valid(adj.issued_at_unix, adj.expires_at_unix, trusted_now_unix) {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication is outside its valid time window",
            ));
        }
        if self
            .consumed_adjudication_ids
            .contains_key(&adj.approval_id)
            || batch_seen_ids.contains(&adj.approval_id)
        {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication approval_id was already consumed",
            ));
        }
        if self
            .consumed_adjudication_auth_refs
            .contains_key(verified.auth_evidence_ref())
            || batch_seen_refs.contains(verified.auth_evidence_ref())
        {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication auth_evidence_ref was already consumed",
            ));
        }
        if &adj.requested_by != actor {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication requested_by does not match authenticated actor",
            ));
        }
        if &adj.approver == actor {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication approver must differ from actor",
            ));
        }
        let requires_tenant_authority =
            safety_profile_update_requires_tenant_authority(existing_profile, proposed_profile);
        let authorized = if requires_tenant_authority {
            self.tenant_safety_authorities.contains(&adj.approver)
        } else {
            match existing_profile {
                Some(prev) => {
                    prev.is_authorized_override_approver(&adj.approver)
                        || self.tenant_safety_authorities.contains(&adj.approver)
                }
                None => self.tenant_safety_authorities.contains(&adj.approver),
            }
        };
        if !authorized {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication approver is not authorized for this transition",
            ));
        }
        Ok(())
    }

    fn validate_merge_participants(
        &self,
        survivor_asset_id: &AssetId,
        retired_asset_ids: &BTreeSet<AssetId>,
        trusted_now: u64,
    ) -> Result<(bool, BTreeSet<AssetId>), InventoryError> {
        let Some(survivor_view) = self.assets.get(survivor_asset_id) else {
            return Err(InventoryError::AssetNotFound(survivor_asset_id.to_string()));
        };
        let survivor_ref = survivor_view.asset();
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
        let mut involved_quarantined_assets = BTreeSet::new();
        if survivor_was_quarantined {
            involved_quarantined_assets.insert(survivor_asset_id.clone());
        }
        for retired_id in retired_asset_ids {
            let Some(retired) = self.assets.get(retired_id) else {
                return Err(InventoryError::AssetNotFound(retired_id.to_string()));
            };
            match retired.lifecycle_state() {
                AssetLifecycleState::Active => {}
                AssetLifecycleState::Quarantined => {
                    involved_quarantined_assets.insert(retired_id.clone());
                }
                AssetLifecycleState::Retired
                | AssetLifecycleState::Cloned
                | AssetLifecycleState::Reimaged => {
                    return Err(InventoryError::AdjudicationConflict(
                        "merge retired asset must be active or quarantined",
                    ));
                }
            }
            // Refuse to retire an identity while it carries any unexpired non-safe safety veto
            // so retiring the asset can never drop active clinical/OT protection.
            if self.has_live_veto(retired_id, trusted_now) {
                return Err(InventoryError::AdjudicationConflict(
                    "cannot merge retired asset while it holds an unexpired non-safe safety veto",
                ));
            }
        }
        Ok((survivor_was_quarantined, involved_quarantined_assets))
    }

    fn compute_merged_aliases(
        &self,
        survivor_asset_id: &AssetId,
        retired_asset_ids: &BTreeSet<AssetId>,
        carry_aliases: bool,
        occurred_at_unix: u64,
    ) -> Result<
        (
            Vec<VerifiedExternalIdAlias>,
            BTreeMap<AliasCollisionKey, u64>,
        ),
        InventoryError,
    > {
        let Some(survivor_view) = self.assets.get(survivor_asset_id) else {
            return Err(InventoryError::AssetNotFound(survivor_asset_id.to_string()));
        };
        let survivor_ref = survivor_view.asset();
        let mut carried_aliases: BTreeMap<AliasCollisionKey, VerifiedExternalIdAlias> =
            survivor_ref
                .aliases
                .iter()
                .map(|al| (al.collision_key(), al.clone()))
                .collect();
        let mut carried_alias_ts: BTreeMap<AliasCollisionKey, u64> = self
            .alias_observed_at
            .get(survivor_asset_id)
            .cloned()
            .unwrap_or_else(|| {
                survivor_ref
                    .aliases
                    .iter()
                    .map(|al| (al.collision_key(), survivor_ref.updated_at_unix))
                    .collect()
            });

        if !carry_aliases {
            return Ok((survivor_ref.aliases.clone(), carried_alias_ts));
        }

        for retired_id in retired_asset_ids {
            if let Some(retired_view) = self.assets.get(retired_id) {
                let retired = retired_view.asset();
                let retired_ts_map = self.alias_observed_at.get(retired_id);
                for alias in &retired.aliases {
                    let key = alias.collision_key();
                    let retired_ts = retired_ts_map
                        .and_then(|m| m.get(&key).copied())
                        .unwrap_or(retired.updated_at_unix)
                        .max(occurred_at_unix);
                    if let Some(existing) = carried_aliases.get(&key) {
                        if !InMemoryInventoryStore::is_authoritative_verified(existing)
                            && InMemoryInventoryStore::is_authoritative_verified(alias)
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
        Ok((carried_aliases.into_values().collect(), carried_alias_ts))
    }

    fn rewrite_merge_relationships(
        &self,
        survivor_asset_id: &AssetId,
        retired_asset_ids: &BTreeSet<AssetId>,
    ) -> BTreeMap<String, Relationship> {
        // Pre-compute rewritten relationship graph in O(E log E): leave edges unrelated to retired
        // assets untouched; index existing `(kind, source, target)` triples to ordered candidate
        // edge IDs so affected edges coalesce deterministically without scanning unrelated edges.
        let mut rewritten_relationships: BTreeMap<String, Relationship> = BTreeMap::new();
        let mut triple_index: BTreeMap<
            (RelationshipKind, RelationshipEndpoint, RelationshipEndpoint),
            BTreeSet<String>,
        > = BTreeMap::new();
        let mut affected_edges: Vec<&Relationship> = Vec::new();
        for (edge_id, edge) in &self.relationships {
            let touches_retired = edge
                .source
                .as_asset_id()
                .is_some_and(|id| retired_asset_ids.contains(id))
                || edge
                    .target
                    .as_asset_id()
                    .is_some_and(|id| retired_asset_ids.contains(id));
            if touches_retired {
                affected_edges.push(edge);
            } else {
                triple_index
                    .entry((edge.kind, edge.source.clone(), edge.target.clone()))
                    .or_default()
                    .insert(edge_id.clone());
                rewritten_relationships.insert(edge_id.clone(), edge.clone());
            }
        }
        for edge in affected_edges {
            let rewritten_source = match edge.source.as_asset_id() {
                Some(asset_id) if retired_asset_ids.contains(asset_id) => {
                    RelationshipEndpoint::Asset(survivor_asset_id.clone())
                }
                _ => edge.source.clone(),
            };
            let rewritten_target = match edge.target.as_asset_id() {
                Some(asset_id) if retired_asset_ids.contains(asset_id) => {
                    RelationshipEndpoint::Asset(survivor_asset_id.clone())
                }
                _ => edge.target.clone(),
            };
            if rewritten_source == rewritten_target {
                continue;
            }
            let triple = (edge.kind, rewritten_source, rewritten_target);
            let coalesce_target = triple_index.get(&triple).and_then(|candidate_ids| {
                candidate_ids.iter().find_map(|candidate_id| {
                    let existing = rewritten_relationships.get(candidate_id)?;
                    let additional = edge
                        .evidence_refs
                        .iter()
                        .filter(|ev| !existing.evidence_refs.contains(*ev))
                        .count();
                    (existing.evidence_refs.len().saturating_add(additional)
                        <= MAX_EVIDENCE_REFS_PER_EDGE)
                        .then(|| candidate_id.clone())
                })
            });
            match coalesce_target {
                Some(target_edge_id) => {
                    if let Some(existing) = rewritten_relationships.get_mut(&target_edge_id) {
                        existing
                            .evidence_refs
                            .extend(edge.evidence_refs.iter().cloned());
                        existing.observed_at_unix =
                            existing.observed_at_unix.max(edge.observed_at_unix);
                    }
                }
                None => {
                    triple_index
                        .entry(triple.clone())
                        .or_default()
                        .insert(edge.edge_id.clone());
                    let (kind, source, target) = triple;
                    rewritten_relationships.insert(
                        edge.edge_id.clone(),
                        Relationship {
                            tenant_id: edge.tenant_id.clone(),
                            edge_id: edge.edge_id.clone(),
                            kind,
                            source,
                            target,
                            evidence_refs: edge.evidence_refs.clone(),
                            observed_at_unix: edge.observed_at_unix,
                        },
                    );
                }
            }
        }
        rewritten_relationships
    }

    fn validate_merge_quarantine_adjudication(
        &self,
        request: &MergeAdjudicationRequest,
        actor_principal: &PrincipalId,
        involved_quarantined_assets: &BTreeSet<AssetId>,
        trusted_now: u64,
        replay_batch: &mut MergeAdjudicationReplayBatch,
    ) -> Result<(), InventoryError> {
        let mut involved_quarantine_peers = BTreeSet::new();
        for q_asset_id in involved_quarantined_assets {
            involved_quarantine_peers.extend(self.live_quarantine_peers(q_asset_id));
        }
        if !involved_quarantined_assets.is_empty() && request.merge_adjudication.is_none() {
            return Err(InventoryError::AdjudicationConflict(
                "merging quarantined assets requires a verified merge adjudication",
            ));
        }
        if let Some(verified_merge) = &request.merge_adjudication {
            let adj = verified_merge.adjudication();
            if adj.tenant_id != request.tenant_id {
                return Err(InventoryError::TenantMismatch);
            }
            if adj.survivor_asset_id != request.survivor_asset_id {
                return Err(InventoryError::AdjudicationConflict(
                    "merge adjudication survivor_asset_id does not match request",
                ));
            }
            if adj.retired_asset_ids != request.retired_asset_ids {
                return Err(InventoryError::AdjudicationConflict(
                    "merge adjudication retired_asset_ids does not match request",
                ));
            }
            if &adj.acknowledged_quarantined_assets != involved_quarantined_assets {
                return Err(InventoryError::AdjudicationConflict(
                    "merge adjudication acknowledged_quarantined_assets does not match involved quarantined assets",
                ));
            }
            if adj.acknowledged_quarantine_peers != involved_quarantine_peers {
                return Err(InventoryError::AdjudicationConflict(
                    "merge adjudication acknowledged_quarantine_peers does not match live quarantine peers",
                ));
            }
            if !adjudication_window_valid(adj.issued_at_unix, adj.expires_at_unix, trusted_now) {
                return Err(InventoryError::AdjudicationConflict(
                    "merge adjudication is outside its valid time window",
                ));
            }
            if self
                .consumed_adjudication_ids
                .contains_key(&adj.approval_id)
            {
                return Err(InventoryError::AdjudicationConflict(
                    "merge adjudication approval_id was already consumed",
                ));
            }
            if self
                .consumed_adjudication_auth_refs
                .contains_key(verified_merge.auth_evidence_ref())
            {
                return Err(InventoryError::AdjudicationConflict(
                    "merge adjudication auth_evidence_ref was already consumed",
                ));
            }
            if &adj.requested_by != actor_principal {
                return Err(InventoryError::AdjudicationConflict(
                    "merge adjudication requested_by does not match authenticated actor",
                ));
            }
            if &adj.approver == actor_principal {
                return Err(InventoryError::AdjudicationConflict(
                    "merge adjudication approver must differ from actor",
                ));
            }
            if !self.tenant_safety_authorities.contains(&adj.approver) {
                return Err(InventoryError::AdjudicationConflict(
                    "merge adjudication approver is not a current tenant safety authority",
                ));
            }
            replay_batch.seen_ids.insert(adj.approval_id.clone());
            replay_batch
                .seen_refs
                .insert(verified_merge.auth_evidence_ref().to_owned());
            replay_batch.to_consume.push((
                adj.approval_id.clone(),
                verified_merge.auth_evidence_ref().to_owned(),
                adj.expires_at_unix,
            ));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "merge safety reconciliation binds tenant, participants, actor, clock, reason, reconciliation payload, and batch replay trackers"
    )]
    fn prepare_merge_safety_reconciliation(
        &self,
        tenant_id: &TenantId,
        survivor_asset_id: &AssetId,
        retired_asset_ids: &BTreeSet<AssetId>,
        actor_principal: &PrincipalId,
        trusted_now: u64,
        reason: &str,
        safety_reconciliation: Option<MergeSafetyReconciliation>,
        batch_seen_ids: &mut BTreeSet<String>,
        batch_seen_refs: &mut BTreeSet<String>,
        adjudications_to_consume: &mut Vec<(String, String, u64)>,
    ) -> Result<Option<(DeviceSafetyProfile, u64, String)>, InventoryError> {
        let Some(reconciliation) = safety_reconciliation else {
            let survivor_profile = self.safety_profiles.get(survivor_asset_id);
            for retired_id in retired_asset_ids {
                let retired_profile = self.safety_profiles.get(retired_id);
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
            return Ok(None);
        };

        reconciliation.reconciled_profile.validate()?;
        if &reconciliation.reconciled_profile.tenant_id != tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        if &reconciliation.reconciled_profile.asset_id != survivor_asset_id {
            return Err(InventoryError::InvalidField {
                field: "merge.safety_reconciliation.reconciled_profile.asset_id",
                detail: "reconciled profile asset_id must match survivor_asset_id",
            });
        }
        let reconciled_digest = reconciliation.reconciled_profile.canonical_digest()?;
        let mut involved_assets = retired_asset_ids.clone();
        involved_assets.insert(survivor_asset_id.clone());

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
            let existing = self.safety_profiles.get(&adj.asset_id);
            let existing_rev = self
                .safety_profile_revisions
                .get(&adj.asset_id)
                .copied()
                .unwrap_or(0);
            self.validate_verified_profile_adjudication(
                tenant_id,
                &adj.asset_id,
                existing,
                existing_rev,
                &reconciliation.reconciled_profile,
                reconciled_digest,
                actor_principal,
                trusted_now,
                batch_seen_ids,
                batch_seen_refs,
                verified,
            )?;
            batch_seen_ids.insert(adj.approval_id.clone());
            batch_seen_refs.insert(verified.auth_evidence_ref().to_owned());
            adjudications_to_consume.push((
                adj.approval_id.clone(),
                verified.auth_evidence_ref().to_owned(),
                adj.expires_at_unix,
            ));
            approver_summary.push(format!("{}={}", adj.asset_id, adj.approver));
        }
        for asset_id in &involved_assets {
            let existing = self.safety_profiles.get(asset_id);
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
        let current_survivor_rev = self
            .safety_profile_revisions
            .get(survivor_asset_id)
            .copied()
            .unwrap_or(0);
        let bumped_rev =
            current_survivor_rev
                .checked_add(1)
                .ok_or(InventoryError::LimitExceeded {
                    limit: "asset.safety_profile_revision",
                    max: usize::MAX,
                    found: usize::MAX,
                })?;

        let old_survivor_crit = self
            .safety_profiles
            .get(survivor_asset_id)
            .map_or(DeviceCriticality::Unknown, |p| p.criticality);
        let detail = if approver_summary.is_empty() {
            format!(
                "merge safety profile reconciled {} -> {} by {actor_principal}: {reason}",
                old_survivor_crit.as_str(),
                reconciliation.reconciled_profile.criticality.as_str(),
            )
        } else {
            format!(
                "merge safety profile reconciled {} -> {} by {actor_principal} (adjudications: {}): {reason}",
                old_survivor_crit.as_str(),
                reconciliation.reconciled_profile.criticality.as_str(),
                approver_summary.join(", "),
            )
        };
        Ok(Some((
            reconciliation.reconciled_profile,
            bumped_rev,
            detail,
        )))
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
        let seq = self.next_sequence()?;
        let entries = self.history.entry(asset_id.clone()).or_default();
        if entries.len() >= MAX_HISTORY_PER_ASSET {
            let evicted = entries.remove(0);
            self.history_evicted_floor
                .entry(asset_id.clone())
                .and_modify(|floor| *floor = (*floor).max(evicted.event_seq))
                .or_insert(evicted.event_seq);
        }
        entries.push(IdentityHistoryEntry {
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

    const fn is_routine_telemetry_event(kind: InventoryDomainEventKind) -> bool {
        matches!(
            kind,
            InventoryDomainEventKind::AssetObserved
                | InventoryDomainEventKind::InventoryChanged
                | InventoryDomainEventKind::QueryResultAvailable
        )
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

    fn emit_event_safety_bounded(
        &mut self,
        tenant_id: &TenantId,
        kind: InventoryDomainEventKind,
        asset_id: Option<AssetId>,
        occurred_at_unix: u64,
        detail: String,
    ) -> Result<(), InventoryError> {
        self.check_safety_outbox_capacity(1)?;
        if self.outbox.len() >= MAX_OUTBOX_EVENTS_PER_TENANT {
            let Some(evict_idx) = self
                .outbox
                .iter()
                .position(|ev| Self::is_routine_telemetry_event(ev.kind))
            else {
                return Err(InventoryError::LimitExceeded {
                    limit: "tenant.outbox.safety_events",
                    max: MAX_OUTBOX_EVENTS_PER_TENANT,
                    found: self.outbox.len().saturating_add(1),
                });
            };
            let evicted = self.outbox.remove(evict_idx);
            self.outbox_evicted_floor = Some(
                self.outbox_evicted_floor
                    .map_or(evicted.event_seq, |prev| prev.max(evicted.event_seq)),
            );
        }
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

    fn emit_query_event(
        &mut self,
        tenant_id: &TenantId,
        occurred_at_unix: u64,
        detail: String,
    ) -> Result<(), InventoryError> {
        self.check_query_outbox_capacity(1)?;
        let seq = self.next_sequence()?;
        self.query_outbox.push(InventoryDomainEvent {
            event_seq: seq,
            tenant_id: tenant_id.clone(),
            kind: InventoryDomainEventKind::QueryResultAvailable,
            asset_id: None,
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
                        peer.lifecycle_state(),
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
                                peer.lifecycle_state(),
                                AssetLifecycleState::Active | AssetLifecycleState::Quarantined
                            )
                        })
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn index_asset_authoritative_aliases(&mut self, asset: &Asset) {
        if !matches!(
            asset.lifecycle_state,
            AssetLifecycleState::Active | AssetLifecycleState::Quarantined
        ) {
            return;
        }
        for alias in &asset.aliases {
            if InMemoryInventoryStore::is_authoritative_verified(alias) {
                self.authoritative_alias_index
                    .entry(alias.collision_key())
                    .or_default()
                    .insert(asset.asset_id.clone());
            }
        }
    }

    fn deindex_asset_authoritative_aliases(
        &mut self,
        asset_id: &AssetId,
        aliases: &[VerifiedExternalIdAlias],
    ) {
        for alias in aliases {
            if InMemoryInventoryStore::is_authoritative_verified(alias) {
                let key = alias.collision_key();
                if let Some(holders) = self.authoritative_alias_index.get_mut(&key) {
                    holders.remove(asset_id);
                    if holders.is_empty() {
                        self.authoritative_alias_index.remove(&key);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    fn rebuild_authoritative_alias_index(&mut self) {
        self.authoritative_alias_index.clear();
        let live_assets: Vec<Asset> = self
            .assets
            .values()
            .filter(|v| {
                matches!(
                    v.lifecycle_state(),
                    AssetLifecycleState::Active | AssetLifecycleState::Quarantined
                )
            })
            .map(|v| v.asset().clone())
            .collect();
        for asset in &live_assets {
            self.index_asset_authoritative_aliases(asset);
        }
    }

    fn overlapping_authoritative_alias_collisions(
        &self,
        candidates: &[VerifiedExternalIdAlias],
        excluded_assets: &BTreeSet<AssetId>,
    ) -> BTreeSet<AssetId> {
        let auth_candidates: Vec<(AliasCollisionKey, &VerifiedExternalIdAlias)> = candidates
            .iter()
            .filter(|alias| InMemoryInventoryStore::is_authoritative_verified(alias))
            .map(|alias| (alias.collision_key(), alias))
            .collect();
        if auth_candidates.is_empty() {
            return BTreeSet::new();
        }
        let mut hits = BTreeSet::new();
        for (cand_key, cand) in &auth_candidates {
            let Some(indexed_assets) = self.authoritative_alias_index.get(cand_key) else {
                continue;
            };
            for existing_id in indexed_assets {
                if excluded_assets.contains(existing_id) || hits.contains(existing_id) {
                    continue;
                }
                let Some(existing_view) = self.assets.get(existing_id) else {
                    continue;
                };
                let existing = existing_view.asset();
                if !matches!(
                    existing.lifecycle_state,
                    AssetLifecycleState::Active | AssetLifecycleState::Quarantined
                ) {
                    continue;
                }
                let collides = existing.aliases.iter().any(|ex_alias| {
                    InMemoryInventoryStore::is_authoritative_verified(ex_alias)
                        && ex_alias.collision_key() == *cand_key
                        && cand.intervals_overlap(ex_alias)
                });
                if collides {
                    hits.insert(existing.asset_id.clone());
                }
            }
        }
        hits
    }

    fn index_relationship(&mut self, edge: &Relationship) {
        for endpoint in [&edge.source, &edge.target] {
            let wire_id = endpoint.to_wire_id();
            self.relationship_endpoint_refs
                .entry(wire_id)
                .and_modify(|(_, count)| *count = count.saturating_add(1))
                .or_insert_with(|| (endpoint.clone(), 1));
            if let Some(asset_id) = endpoint.as_asset_id() {
                let kind_counts = self
                    .asset_relationship_kind_counts
                    .entry(asset_id.clone())
                    .or_default();
                let count = kind_counts.entry(edge.kind).or_insert(0);
                *count = count.saturating_add(1);
                self.asset_relationship_kinds
                    .entry(asset_id.clone())
                    .or_default()
                    .insert(edge.kind);
            }
        }
    }

    fn rebuild_relationship_index(&mut self) {
        self.relationship_endpoint_refs.clear();
        self.asset_relationship_kind_counts.clear();
        self.asset_relationship_kinds.clear();
        let edges: Vec<Relationship> = self.relationships.values().cloned().collect();
        for edge in &edges {
            self.index_relationship(edge);
        }
    }

    fn build_opengraph_asset_node(&self, asset: &Asset) -> OpenGraphNode {
        let wire_id = RelationshipEndpoint::Asset(asset.asset_id.clone()).to_wire_id();
        let mut kinds = BTreeSet::new();
        kinds.insert("asset".to_owned());
        let mut properties = BTreeMap::new();
        properties.insert("export.display_name".to_owned(), asset.display_name.clone());
        properties.insert(
            "export.lifecycle_state".to_owned(),
            asset.lifecycle_state.as_str().to_owned(),
        );
        let criticality = self
            .safety_profiles
            .get(&asset.asset_id)
            .map_or(DeviceCriticality::Unknown, |p| p.criticality);
        properties.insert(
            "export.criticality".to_owned(),
            criticality.as_str().to_owned(),
        );
        if let Some(hostname) = &asset.hostname {
            properties.insert("export.hostname".to_owned(), hostname.clone());
        }
        OpenGraphNode {
            id: wire_id,
            kinds,
            properties,
        }
    }

    fn build_opengraph_node_for_endpoint(
        &self,
        wire_id: &str,
        endpoint: &RelationshipEndpoint,
    ) -> OpenGraphNode {
        if let Some(asset_id) = endpoint.as_asset_id()
            && let Some(asset_view) = self.assets.get(asset_id)
        {
            return self.build_opengraph_asset_node(asset_view.asset());
        }
        let mut kinds = BTreeSet::new();
        kinds.insert(endpoint.node_kind().to_owned());
        OpenGraphNode {
            id: wire_id.to_owned(),
            kinds,
            properties: BTreeMap::new(),
        }
    }

    fn build_opengraph_nodes(&self) -> BTreeMap<String, OpenGraphNode> {
        let mut nodes_by_id: BTreeMap<String, OpenGraphNode> = BTreeMap::new();
        for asset_view in self.assets.values() {
            let node = self.build_opengraph_asset_node(asset_view.asset());
            nodes_by_id.insert(node.id.clone(), node);
        }
        for (wire_id, (endpoint, _)) in &self.relationship_endpoint_refs {
            nodes_by_id
                .entry(wire_id.clone())
                .or_insert_with(|| self.build_opengraph_node_for_endpoint(wire_id, endpoint));
        }
        nodes_by_id
    }
}

/// Deterministic in-memory implementation of [`InventoryRepository`] enforcing strict tenant
/// isolation, trusted-clock freshness, collision quarantine, non-displacing weak identifiers,
/// explicit merge/split adjudication, lifecycle reconciliation, and safety gate evaluation.
#[derive(Debug)]
pub struct InMemoryInventoryStore {
    tenants: BTreeMap<TenantId, TenantInventoryState>,
    clock: Arc<dyn TrustedInventoryClock>,
    platform_bootstrap_authorities: BTreeSet<PrincipalId>,
    verifier_context: InventoryVerifierContext,
}

impl InMemoryInventoryStore {
    /// Create an empty in-memory inventory store backed by [`SystemTrustedClock`] and a
    /// composition-root [`InventoryVerifierContext`] with an empty platform bootstrap authority
    /// set (initial tenant safety authority bootstrap fails closed until configured via
    /// [`Self::new_with_bootstrap_authorities`] or [`Self::with_bootstrap_authorities`]).
    #[must_use]
    pub fn new(verifier_context: InventoryVerifierContext) -> Self {
        Self::with_clock(Arc::new(SystemTrustedClock), verifier_context)
    }

    /// Create an empty in-memory inventory store backed by an explicit [`TrustedInventoryClock`]
    /// and a composition-root [`InventoryVerifierContext`] with an empty platform bootstrap
    /// authority set.
    #[must_use]
    pub fn with_clock(
        clock: Arc<dyn TrustedInventoryClock>,
        verifier_context: InventoryVerifierContext,
    ) -> Self {
        Self::with_bootstrap_authorities(clock, BTreeSet::new(), verifier_context)
    }

    /// Create an empty in-memory inventory store backed by [`SystemTrustedClock`], an
    /// out-of-band set of platform bootstrap authorities authorized to sign initial tenant safety
    /// authority sets, and a composition-root [`InventoryVerifierContext`].
    #[must_use]
    pub fn new_with_bootstrap_authorities(
        platform_bootstrap_authorities: BTreeSet<PrincipalId>,
        verifier_context: InventoryVerifierContext,
    ) -> Self {
        Self::with_bootstrap_authorities(
            Arc::new(SystemTrustedClock),
            platform_bootstrap_authorities,
            verifier_context,
        )
    }

    /// Create an empty in-memory inventory store backed by an explicit [`TrustedInventoryClock`],
    /// an out-of-band set of platform bootstrap authorities authorized to sign initial tenant
    /// safety authority sets, and a composition-root [`InventoryVerifierContext`].
    #[must_use]
    pub fn with_bootstrap_authorities(
        clock: Arc<dyn TrustedInventoryClock>,
        platform_bootstrap_authorities: BTreeSet<PrincipalId>,
        verifier_context: InventoryVerifierContext,
    ) -> Self {
        Self {
            tenants: BTreeMap::new(),
            clock,
            platform_bootstrap_authorities,
            verifier_context,
        }
    }

    /// Return the composition-root [`InventoryVerifierContext`] bound to this store.
    #[must_use]
    pub const fn verifier_context(&self) -> &InventoryVerifierContext {
        &self.verifier_context
    }

    fn require_verifier_context(&self, id: VerifierContextId) -> Result<(), InventoryError> {
        if id != self.verifier_context.id() {
            return Err(InventoryError::UnauthenticatedIngest);
        }
        Ok(())
    }

    fn require_alias_verifier_contexts(
        &self,
        aliases: &[VerifiedExternalIdAlias],
    ) -> Result<(), InventoryError> {
        for alias in aliases {
            if let Some(id) = alias.verifier_context_id() {
                self.require_verifier_context(id)?;
            }
        }
        Ok(())
    }

    /// Return the configured out-of-band platform bootstrap authorities.
    #[must_use]
    pub const fn platform_bootstrap_authorities(&self) -> &BTreeSet<PrincipalId> {
        &self.platform_bootstrap_authorities
    }

    /// Return the current trusted Unix timestamp in seconds from the configured clock.
    #[must_use]
    pub fn trusted_now_unix(&self) -> u64 {
        self.clock.now_unix()
    }

    fn validate_not_future_skewed(
        &self,
        timestamp_unix: u64,
        field: &'static str,
    ) -> Result<(), InventoryError> {
        let max_allowed = self
            .clock
            .now_unix()
            .saturating_add(MAX_SNAPSHOT_CLOCK_SKEW_SECS);
        if timestamp_unix > max_allowed {
            return Err(InventoryError::InvalidField {
                field,
                detail: "timestamp exceeds maximum future clock skew relative to trusted clock",
            });
        }
        Ok(())
    }

    fn validate_observation_timestamp(
        &self,
        timestamp_unix: u64,
        field: &'static str,
    ) -> Result<u64, InventoryError> {
        let trusted_now = self.clock.now_unix();
        let max_allowed = trusted_now.saturating_add(MAX_SNAPSHOT_CLOCK_SKEW_SECS);
        if timestamp_unix > max_allowed {
            return Err(InventoryError::InvalidField {
                field,
                detail: "timestamp exceeds maximum future clock skew relative to trusted clock",
            });
        }
        let min_allowed = trusted_now.saturating_sub(MAX_OBSERVATION_AGE_SECS);
        if timestamp_unix < min_allowed {
            return Err(InventoryError::InvalidField {
                field,
                detail: "timestamp is older than maximum observation age relative to trusted clock",
            });
        }
        Ok(trusted_now)
    }

    /// Execute a governor-bounded read-only [`SavedQuery`] using the store's trusted clock and a
    /// crate-internal elapsed-time meter for deterministic budget testing.
    pub(crate) fn run_saved_query_with_clock(
        &mut self,
        query: &SavedQuery,
        max_stale_secs: u64,
        elapsed: impl FnMut() -> Duration,
    ) -> Result<QueryResult, InventoryError> {
        query.validate()?;
        let trusted_now = self.clock.now_unix();
        let mut result = if let Some(state) = self.tenants.get(&query.tenant_id) {
            let empty_rels = BTreeSet::new();
            let views = state.assets.values().map(|asset_view| {
                let asset_id = asset_view.asset_id();
                AssetQueryView::new(
                    asset_view,
                    state.safety_profiles.get(asset_id),
                    state.snapshots.get(asset_id).and_then(|hist| hist.last()),
                    state
                        .asset_relationship_kinds
                        .get(asset_id)
                        .unwrap_or(&empty_rels),
                )
            });
            evaluate_saved_query_iter_with_clock(
                query,
                views,
                trusted_now,
                max_stale_secs,
                elapsed,
            )?
        } else {
            evaluate_saved_query_iter_with_clock(
                query,
                std::iter::empty(),
                trusted_now,
                max_stale_secs,
                elapsed,
            )?
        };
        if let Some(state) = self.tenants.get_mut(&query.tenant_id)
            && state.check_query_outbox_capacity(1).is_ok()
            && state.check_seq_capacity(1).is_ok()
        {
            state.emit_query_event(
                &query.tenant_id,
                trusted_now,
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

    /// Evaluate a [`DynamicGroup`] incrementally against `previous_members` using the store's
    /// trusted clock and a crate-internal elapsed-time meter for deterministic budget testing.
    pub(crate) fn evaluate_group_with_clock(
        &self,
        group: &DynamicGroup,
        previous_members: &BTreeSet<AssetId>,
        max_stale_secs: u64,
        elapsed: impl FnMut() -> Duration,
    ) -> Result<DynamicGroupDiff, InventoryError> {
        let trusted_now = self.clock.now_unix();
        if let Some(state) = self.tenants.get(&group.tenant_id) {
            let empty_rels = BTreeSet::new();
            let views = state.assets.values().map(|asset_view| {
                let asset_id = asset_view.asset_id();
                AssetQueryView::new(
                    asset_view,
                    state.safety_profiles.get(asset_id),
                    state.snapshots.get(asset_id).and_then(|hist| hist.last()),
                    state
                        .asset_relationship_kinds
                        .get(asset_id)
                        .unwrap_or(&empty_rels),
                )
            });
            evaluate_dynamic_group_iter_with_clock(
                group,
                views,
                previous_members,
                trusted_now,
                max_stale_secs,
                elapsed,
            )
        } else {
            evaluate_dynamic_group_iter_with_clock(
                group,
                std::iter::empty(),
                previous_members,
                trusted_now,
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
        observed_at_unix: u64,
        trusted_now_unix: u64,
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
            if alias.is_active_at(observed_at_unix) && alias.is_active_at(trusted_now_unix) {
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
                detail: "at least one alias must be active at both observation time and trusted clock",
            });
        }
        Ok((active_auth_keys, active_weak_keys))
    }
}

impl InventoryRepository for InMemoryInventoryStore {
    fn provision_tenant(&mut self, tenant_id: &TenantId) -> Result<(), InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        let state = self.get_or_create_tenant_mut(tenant_id)?;
        state.explicitly_provisioned = true;
        Ok(())
    }

    fn provision_tenant_with_safety_authorities(
        &mut self,
        request: TenantSafetyAuthoritiesUpdateRequest,
    ) -> Result<(), InventoryError> {
        self.require_verifier_context(request.actor.verifier_context_id())?;
        self.require_verifier_context(request.adjudication.verifier_context_id())?;
        Self::require_non_nil_tenant(&request.tenant_id)?;
        if request.actor.tenant_id() != &request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        let actor_principal = request.actor.principal();
        validate_printable_bounded(&request.reason, "tenant_safety_authorities.reason")?;
        self.validate_not_future_skewed(
            request.occurred_at_unix,
            "tenant_safety_authorities.occurred_at_unix",
        )?;
        if request.authorities.is_empty() {
            return Err(InventoryError::InvalidField {
                field: "tenant_safety_authorities.authorities",
                detail: "at least one tenant safety authority is required",
            });
        }
        if request.authorities.len() > MAX_TENANT_SAFETY_AUTHORITIES {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.safety_authorities",
                max: MAX_TENANT_SAFETY_AUTHORITIES,
                found: request.authorities.len(),
            });
        }

        let trusted_now = self.clock.now_unix();
        let verified = &request.adjudication;
        let adj = verified.adjudication();
        if adj.tenant_id != request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        if adj.previous_authorities_revision != 0 {
            return Err(InventoryError::AdjudicationConflict(
                "initial tenant safety authority bootstrap must target revision 0",
            ));
        }
        let empty_digest =
            canonical_safety_authorities_digest(&request.tenant_id, &BTreeSet::new())?;
        let proposed_digest =
            canonical_safety_authorities_digest(&request.tenant_id, &request.authorities)?;
        if adj.previous_authorities_digest != empty_digest {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication previous_authorities_digest does not match empty bootstrap state",
            ));
        }
        if adj.proposed_authorities_digest != proposed_digest {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication proposed_authorities_digest does not match proposed authorities",
            ));
        }
        if !adjudication_window_valid(adj.issued_at_unix, adj.expires_at_unix, trusted_now) {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication is outside its valid time window",
            ));
        }
        if &adj.requested_by != actor_principal {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication requested_by does not match authenticated actor",
            ));
        }
        if &adj.approver == actor_principal {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication approver must differ from actor",
            ));
        }
        if !self.platform_bootstrap_authorities.contains(&adj.approver) {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority bootstrap approver is not a configured platform bootstrap authority",
            ));
        }

        if let Some(existing) = self.tenants.get_mut(&request.tenant_id) {
            if existing.tenant_safety_authorities_revision != 0 {
                return Err(InventoryError::AdjudicationConflict(
                    "tenant safety authorities are already bootstrapped",
                ));
            }
            existing.prune_expired_adjudications(trusted_now);
            if existing
                .consumed_adjudication_ids
                .contains_key(&adj.approval_id)
            {
                return Err(InventoryError::AdjudicationConflict(
                    "tenant safety authority adjudication approval_id was already consumed",
                ));
            }
            if existing
                .consumed_adjudication_auth_refs
                .contains_key(verified.auth_evidence_ref())
            {
                return Err(InventoryError::AdjudicationConflict(
                    "tenant safety authority adjudication auth_evidence_ref was already consumed",
                ));
            }
            existing.check_consumed_adjudications_capacity(1)?;
            existing.check_safety_authority_history_capacity(1)?;
            existing.check_safety_outbox_capacity(1)?;
            existing.check_seq_capacity(2)?;
        } else if self.tenants.len() >= MAX_TENANTS {
            return Err(InventoryError::LimitExceeded {
                limit: "store.tenants",
                max: MAX_TENANTS,
                found: self.tenants.len().saturating_add(1),
            });
        }

        let approver = adj.approver.clone();
        let approval_id = adj.approval_id.clone();
        let expires_at_unix = adj.expires_at_unix;
        let auth_evidence_ref = verified.auth_evidence_ref().to_owned();

        let state = self.tenants.entry(request.tenant_id.clone()).or_default();
        state.explicitly_provisioned = true;
        state.consume_adjudication(&approval_id, &auth_evidence_ref, expires_at_unix);
        state.tenant_safety_authorities = request.authorities.clone();
        state.tenant_safety_authorities_revision = 1;

        let history_seq = state.next_sequence()?;
        state
            .safety_authority_history
            .push(TenantSafetyAuthorityHistoryEntry {
                event_seq: history_seq,
                tenant_id: request.tenant_id.clone(),
                revision: 1,
                actor: request.actor.principal().clone(),
                approver: approver.clone(),
                auth_evidence_ref: auth_evidence_ref.clone(),
                occurred_at_unix: request.occurred_at_unix,
                authorities: request.authorities,
                reason: request.reason.clone(),
            });

        let detail = format!(
            "tenant safety authorities provisioned at rev 1 by {} (adjudicated by {approver} [{auth_evidence_ref}]): {}",
            request.actor.principal(),
            request.reason
        );
        state.emit_event_safety_bounded(
            &request.tenant_id,
            InventoryDomainEventKind::SafetyAuthoritiesChanged,
            None,
            request.occurred_at_unix,
            detail,
        )?;
        Ok(())
    }

    fn correlate_or_register_asset(
        &mut self,
        request: AssetObservationRequest,
    ) -> Result<CorrelationOutcome, InventoryError> {
        self.require_verifier_context(request.actor.verifier_context_id())?;
        self.require_alias_verifier_contexts(&request.aliases)?;
        Self::require_non_nil_tenant(&request.tenant_id)?;
        if request.actor.tenant_id() != &request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        let actor_principal = request.actor.principal().clone();
        validate_printable_bounded(&request.display_name, "observation.display_name")?;
        if let Some(hostname) = &request.hostname {
            validate_printable_bounded(hostname, "observation.hostname")?;
        }
        let trusted_now = self.validate_observation_timestamp(
            request.observed_at_unix,
            "observation.observed_at_unix",
        )?;
        let effective_observed_at = request.observed_at_unix.min(trusted_now);
        let (active_auth_keys, _active_weak_keys) = Self::validate_aliases(
            &request.tenant_id,
            &request.aliases,
            request.observed_at_unix,
            trusted_now,
        )?;

        let state = self.get_or_create_tenant_mut(&request.tenant_id)?;

        // Weak-identifier-only observations NEVER auto-merge into or displace any existing asset,
        // and any attached authoritative alias must not overlap another live asset's window.
        if active_auth_keys.is_empty() {
            if state.assets.contains_key(&request.proposed_asset_id) {
                return Err(InventoryError::DuplicateEntity {
                    kind: "asset",
                    id: request.proposed_asset_id.to_string(),
                });
            }
            if !state
                .overlapping_authoritative_alias_collisions(&request.aliases, &BTreeSet::new())
                .is_empty()
            {
                return Err(InventoryError::AdjudicationConflict(
                    "authoritative alias validity window overlaps an existing live asset",
                ));
            }
            state.check_asset_capacity(1)?;
            state.check_outbox_capacity(1)?;
            state.check_seq_capacity(2)?;
            let alias_timestamps: BTreeMap<AliasCollisionKey, u64> = request
                .aliases
                .iter()
                .map(|a| (a.collision_key(), effective_observed_at))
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
                created_at_unix: effective_observed_at,
                updated_at_unix: effective_observed_at,
                last_seen_unix: Some(effective_observed_at),
                last_full_inventory_unix: None,
            };
            state.index_asset_authoritative_aliases(&asset);
            state
                .alias_observed_at
                .insert(asset.asset_id.clone(), alias_timestamps);
            state
                .assets
                .insert(asset.asset_id.clone(), StoredAssetView::from_stored(asset));
            state.record_history(
                &request.proposed_asset_id,
                IdentityHistoryAction::Created,
                actor_principal,
                effective_observed_at,
                "registered weak-identifier-only asset without auto-merge".to_owned(),
                BTreeSet::new(),
            )?;
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::AssetObserved,
                Some(request.proposed_asset_id.clone()),
                effective_observed_at,
                "weak-identifier-only asset created".to_owned(),
            )?;
            return Ok(CorrelationOutcome::WeakIdentifierOnlyNew {
                asset_id: request.proposed_asset_id,
            });
        }

        // Authoritative observation: match against existing active or quarantined assets with
        // active authoritative aliases via the tenant-scoped collision index.
        let mut matched_assets = BTreeSet::new();
        let mut multi_match_key: Option<AliasCollisionKey> = None;
        let mut first_key: Option<AliasCollisionKey> = None;

        for auth_key in &active_auth_keys {
            let mut key_hits = BTreeSet::new();
            if let Some(indexed_assets) = state.authoritative_alias_index.get(auth_key) {
                for existing_id in indexed_assets {
                    let Some(existing_view) = state.assets.get(existing_id) else {
                        continue;
                    };
                    let existing = existing_view.asset();
                    if !matches!(
                        existing.lifecycle_state,
                        AssetLifecycleState::Active | AssetLifecycleState::Quarantined
                    ) {
                        continue;
                    }
                    let has_match = existing.aliases.iter().any(|alias| {
                        Self::is_authoritative_verified(alias)
                            && alias.is_active_at(request.observed_at_unix)
                            && alias.is_active_at(trusted_now)
                            && alias.collision_key() == *auth_key
                    });
                    if has_match {
                        key_hits.insert(existing.asset_id.clone());
                    }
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
            state.check_safety_outbox_capacity(matched_assets.len())?;
            state.check_seq_capacity(seq_needed)?;

            let detail = format!("quarantined due to {} ({collision_key})", reason.as_str());
            for asset_id in &matched_assets {
                if let Some(asset_view) = state.assets.get_mut(asset_id) {
                    let asset = asset_view.asset_mut();
                    asset.lifecycle_state = AssetLifecycleState::Quarantined;
                    asset.quarantine_reason = Some(detail.clone());
                    asset.updated_at_unix = asset.updated_at_unix.max(effective_observed_at);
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
                    actor_principal.clone(),
                    effective_observed_at,
                    detail.clone(),
                    related,
                )?;
                state.emit_event_safety_bounded(
                    &request.tenant_id,
                    InventoryDomainEventKind::AssetQuarantined,
                    Some(asset_id.clone()),
                    effective_observed_at,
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
            let Some(existing_view) = state.assets.get(&existing_id) else {
                return Err(InventoryError::AssetNotFound(existing_id.to_string()));
            };
            let existing_ref = existing_view.asset();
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
                    effective_observed_at,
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
            let merged_aliases: Vec<VerifiedExternalIdAlias> =
                merged_by_key.into_values().collect();
            let excluded = BTreeSet::from([existing_id.clone()]);
            if !state
                .overlapping_authoritative_alias_collisions(&merged_aliases, &excluded)
                .is_empty()
            {
                return Err(InventoryError::AdjudicationConflict(
                    "merged authoritative alias validity window overlaps another live asset",
                ));
            }
            let record_alias_history = !changed_keys.is_empty();
            state.check_outbox_capacity(1)?;
            if record_alias_history {
                state.check_seq_capacity(2)?;
            } else {
                state.check_seq_capacity(1)?;
            }

            let old_aliases = state
                .assets
                .get(&existing_id)
                .map(|view| view.asset().aliases.clone())
                .unwrap_or_default();
            state.deindex_asset_authoritative_aliases(&existing_id, &old_aliases);
            if let Some(existing_view) = state.assets.get_mut(&existing_id) {
                let existing = existing_view.asset_mut();
                existing.aliases = merged_aliases;
                if effective_observed_at >= stored_watermark {
                    existing.display_name = request.display_name;
                    if request.hostname.is_some() {
                        existing.hostname = request.hostname;
                    }
                }
                existing.updated_at_unix = existing.updated_at_unix.max(effective_observed_at);
                existing.last_seen_unix = Some(
                    existing
                        .last_seen_unix
                        .map_or(effective_observed_at, |prev| {
                            prev.max(effective_observed_at)
                        }),
                );
            }
            if let Some(updated_asset) = state
                .assets
                .get(&existing_id)
                .map(|view| view.asset().clone())
            {
                state.index_asset_authoritative_aliases(&updated_asset);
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
                    actor_principal,
                    effective_observed_at,
                    format!("updated aliases on matched asset: {keys_summary}"),
                    BTreeSet::new(),
                )?;
            }
            state.emit_event(
                &request.tenant_id,
                InventoryDomainEventKind::AssetObserved,
                Some(existing_id.clone()),
                effective_observed_at,
                "authoritative identity matched existing active asset".to_owned(),
            )?;
            return Ok(CorrelationOutcome::MatchedExisting {
                asset_id: existing_id,
            });
        }

        // No existing authoritative asset matched: register a brand new authoritative asset after
        // verifying that none of its authoritative alias validity windows overlap any live asset.
        if state.assets.contains_key(&request.proposed_asset_id) {
            return Err(InventoryError::DuplicateEntity {
                kind: "asset",
                id: request.proposed_asset_id.to_string(),
            });
        }
        if !state
            .overlapping_authoritative_alias_collisions(&request.aliases, &BTreeSet::new())
            .is_empty()
        {
            return Err(InventoryError::AdjudicationConflict(
                "authoritative alias validity window overlaps an existing live asset",
            ));
        }
        state.check_asset_capacity(1)?;
        state.check_outbox_capacity(1)?;
        state.check_seq_capacity(2)?;
        let alias_timestamps: BTreeMap<AliasCollisionKey, u64> = request
            .aliases
            .iter()
            .map(|a| (a.collision_key(), effective_observed_at))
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
            created_at_unix: effective_observed_at,
            updated_at_unix: effective_observed_at,
            last_seen_unix: Some(effective_observed_at),
            last_full_inventory_unix: None,
        };
        state.index_asset_authoritative_aliases(&asset);
        state
            .alias_observed_at
            .insert(asset.asset_id.clone(), alias_timestamps);
        state
            .assets
            .insert(asset.asset_id.clone(), StoredAssetView::from_stored(asset));
        state.record_history(
            &request.proposed_asset_id,
            IdentityHistoryAction::Created,
            actor_principal,
            effective_observed_at,
            "registered new authoritative asset".to_owned(),
            BTreeSet::new(),
        )?;
        state.emit_event(
            &request.tenant_id,
            InventoryDomainEventKind::AssetObserved,
            Some(request.proposed_asset_id.clone()),
            effective_observed_at,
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
        self.require_verifier_context(request.actor.verifier_context_id())?;
        self.require_alias_verifier_contexts(&request.successor_aliases)?;
        Self::require_non_nil_tenant(&request.tenant_id)?;
        if request.actor.tenant_id() != &request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        let actor_principal = request.actor.principal().clone();
        validate_printable_bounded(
            &request.successor_display_name,
            "lifecycle.successor_display_name",
        )?;
        if let Some(hostname) = &request.successor_hostname {
            validate_printable_bounded(hostname, "lifecycle.successor_hostname")?;
        }
        validate_printable_bounded(&request.reason, "lifecycle.reason")?;
        let trusted_now = self.validate_observation_timestamp(
            request.occurred_at_unix,
            "lifecycle.occurred_at_unix",
        )?;
        let effective_occurred_at = request.occurred_at_unix.min(trusted_now);
        if request.predecessor_asset_id == request.successor_asset_id {
            return Err(InventoryError::AdjudicationConflict(
                "successor asset id must differ from predecessor asset id",
            ));
        }
        let (_active_auth_keys, _active_weak_keys) = Self::validate_aliases(
            &request.tenant_id,
            &request.successor_aliases,
            request.occurred_at_unix,
            trusted_now,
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
        match predecessor.lifecycle_state() {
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
        if request.kind.predecessor_next_state() != AssetLifecycleState::Active
            && state.has_live_veto(&request.predecessor_asset_id, trusted_now)
        {
            return Err(InventoryError::AdjudicationConflict(
                "cannot reconcile predecessor out of active state while it holds an unexpired non-safe safety veto",
            ));
        }
        let mut excluded = BTreeSet::new();
        if request.kind.predecessor_next_state() != AssetLifecycleState::Active {
            excluded.insert(request.predecessor_asset_id.clone());
        }
        if !state
            .overlapping_authoritative_alias_collisions(&request.successor_aliases, &excluded)
            .is_empty()
        {
            return Err(InventoryError::AdjudicationConflict(
                "successor authoritative alias overlaps an existing active or quarantined asset",
            ));
        }
        state.check_asset_capacity(1)?;
        state.check_outbox_capacity(1)?;
        state.check_seq_capacity(3)?;

        let predecessor_old_aliases =
            if request.kind.predecessor_next_state() != AssetLifecycleState::Active {
                state
                    .assets
                    .get(&request.predecessor_asset_id)
                    .map(|view| view.asset().aliases.clone())
            } else {
                None
            };
        if let Some(predecessor_view) = state.assets.get_mut(&request.predecessor_asset_id) {
            let predecessor_mut = predecessor_view.asset_mut();
            predecessor_mut.lifecycle_state = request.kind.predecessor_next_state();
            predecessor_mut.updated_at_unix =
                predecessor_mut.updated_at_unix.max(effective_occurred_at);
        }
        if let Some(old_aliases) = predecessor_old_aliases {
            state.deindex_asset_authoritative_aliases(&request.predecessor_asset_id, &old_aliases);
        }

        let successor_alias_ts: BTreeMap<AliasCollisionKey, u64> = request
            .successor_aliases
            .iter()
            .map(|a| (a.collision_key(), effective_occurred_at))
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
            created_at_unix: effective_occurred_at,
            updated_at_unix: effective_occurred_at,
            last_seen_unix: Some(effective_occurred_at),
            last_full_inventory_unix: None,
        };
        state.index_asset_authoritative_aliases(&successor);
        state
            .alias_observed_at
            .insert(successor.asset_id.clone(), successor_alias_ts);
        state.assets.insert(
            successor.asset_id.clone(),
            StoredAssetView::from_stored(successor.clone()),
        );

        let detail = format!("lifecycle {}: {}", request.kind.as_str(), request.reason);
        let mut pred_related = BTreeSet::new();
        pred_related.insert(request.successor_asset_id.clone());
        state.record_history(
            &request.predecessor_asset_id,
            IdentityHistoryAction::LifecycleReconciled,
            actor_principal.clone(),
            effective_occurred_at,
            detail.clone(),
            pred_related,
        )?;
        let mut succ_related = BTreeSet::new();
        succ_related.insert(request.predecessor_asset_id);
        state.record_history(
            &request.successor_asset_id,
            IdentityHistoryAction::LifecycleReconciled,
            actor_principal,
            effective_occurred_at,
            detail.clone(),
            succ_related,
        )?;
        state.emit_event(
            &request.tenant_id,
            InventoryDomainEventKind::AssetObserved,
            Some(request.successor_asset_id),
            effective_occurred_at,
            detail,
        )?;
        Ok(successor)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "merge adjudication atomically validates aliases, relationships, safety reconciliations, replay protection, and quarantine invariants before committing state"
    )]
    fn adjudicate_merge(
        &mut self,
        request: MergeAdjudicationRequest,
    ) -> Result<Asset, InventoryError> {
        self.require_verifier_context(request.actor.verifier_context_id())?;
        if let Some(merge_adj) = &request.merge_adjudication {
            self.require_verifier_context(merge_adj.verifier_context_id())?;
        }
        if let Some(reconciliation) = &request.safety_reconciliation {
            for adj in &reconciliation.adjudications {
                self.require_verifier_context(adj.verifier_context_id())?;
            }
        }
        Self::require_non_nil_tenant(&request.tenant_id)?;
        if request.actor.tenant_id() != &request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        let actor_principal = request.actor.principal().clone();
        validate_printable_bounded(&request.reason, "merge.reason")?;
        self.validate_not_future_skewed(request.occurred_at_unix, "merge.occurred_at_unix")?;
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

        let trusted_now = self.clock.now_unix();
        let Some(state) = self.tenants.get_mut(&request.tenant_id) else {
            return Err(InventoryError::AssetNotFound(
                request.survivor_asset_id.to_string(),
            ));
        };
        let (survivor_was_quarantined, involved_quarantined_assets) = state
            .validate_merge_participants(
                &request.survivor_asset_id,
                &request.retired_asset_ids,
                trusted_now,
            )?;
        let (final_survivor_aliases, carried_alias_ts) = state.compute_merged_aliases(
            &request.survivor_asset_id,
            &request.retired_asset_ids,
            request.carry_aliases,
            request.occurred_at_unix,
        )?;
        let rewritten_relationships = state
            .rewrite_merge_relationships(&request.survivor_asset_id, &request.retired_asset_ids);

        // Determine whether any unresolved quarantine peer or overlapping authoritative alias
        // remains after retiring `request.retired_asset_ids`.
        let has_unresolved_peers = state.has_unresolved_quarantine_peers(
            &request.survivor_asset_id,
            &request.retired_asset_ids,
        );
        let mut excluded = request.retired_asset_ids.clone();
        excluded.insert(request.survivor_asset_id.clone());
        let conflicting_peers =
            state.overlapping_authoritative_alias_collisions(&final_survivor_aliases, &excluded);

        let should_quarantine_survivor =
            (survivor_was_quarantined && has_unresolved_peers) || !conflicting_peers.is_empty();
        let survivor_newly_quarantined = !survivor_was_quarantined && should_quarantine_survivor;
        let newly_quarantined_peers: Vec<AssetId> = conflicting_peers
            .iter()
            .filter(|peer_id| {
                state
                    .assets
                    .get(*peer_id)
                    .is_some_and(|peer| peer.lifecycle_state() == AssetLifecycleState::Active)
            })
            .cloned()
            .collect();

        // Enforce verified merge adjudication whenever any involved asset is quarantined, and
        // enforce fail-closed safety-profile reconciliation before committing merge mutations.
        state.prune_expired_adjudications(trusted_now);
        let mut replay_batch = MergeAdjudicationReplayBatch::default();
        state.validate_merge_quarantine_adjudication(
            &request,
            &actor_principal,
            &involved_quarantined_assets,
            trusted_now,
            &mut replay_batch,
        )?;
        let reconciled_profile_update = state.prepare_merge_safety_reconciliation(
            &request.tenant_id,
            &request.survivor_asset_id,
            &request.retired_asset_ids,
            &actor_principal,
            trusted_now,
            &request.reason,
            request.safety_reconciliation,
            &mut replay_batch.seen_ids,
            &mut replay_batch.seen_refs,
            &mut replay_batch.to_consume,
        )?;
        let adjudications_to_consume = replay_batch.to_consume;

        state.check_consumed_adjudications_capacity(adjudications_to_consume.len())?;

        let has_safety_reconciliation = reconciled_profile_update.is_some();
        let quarantine_events =
            usize::from(survivor_newly_quarantined).saturating_add(newly_quarantined_peers.len());
        let safety_events_needed = 1usize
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
        state.check_safety_outbox_capacity(safety_events_needed)?;
        state.check_seq_capacity(seq_needed)?;

        // Commit rewritten relationships and refresh the incremental relationship index.
        state.relationships = rewritten_relationships;
        state.rebuild_relationship_index();

        for (approval_id, auth_ref, expires_at_unix) in &adjudications_to_consume {
            state.consume_adjudication(approval_id, auth_ref, *expires_at_unix);
        }

        for retired_id in &request.retired_asset_ids {
            let retired_aliases = state
                .assets
                .get(retired_id)
                .map(|view| view.asset().aliases.clone())
                .unwrap_or_default();
            state.deindex_asset_authoritative_aliases(retired_id, &retired_aliases);
            if let Some(retired_view) = state.assets.get_mut(retired_id) {
                let retired = retired_view.asset_mut();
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
                actor_principal.clone(),
                request.occurred_at_unix,
                format!(
                    "merged into {}: {}",
                    request.survivor_asset_id, request.reason
                ),
                rel,
            )?;
        }

        let conflict_detail =
            "quarantined after merge due to overlapping authoritative alias collision".to_owned();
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

        let survivor_old_aliases = if request.carry_aliases {
            state
                .assets
                .get(&request.survivor_asset_id)
                .map(|view| view.asset().aliases.clone())
        } else {
            None
        };
        let survivor_clone = {
            let Some(survivor_view) = state.assets.get_mut(&request.survivor_asset_id) else {
                return Err(InventoryError::AssetNotFound(
                    request.survivor_asset_id.to_string(),
                ));
            };
            let survivor = survivor_view.asset_mut();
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
        if let Some(old_aliases) = survivor_old_aliases {
            state.deindex_asset_authoritative_aliases(&request.survivor_asset_id, &old_aliases);
            state.index_asset_authoritative_aliases(&survivor_clone);
        }
        if request.carry_aliases {
            state
                .alias_observed_at
                .insert(request.survivor_asset_id.clone(), carried_alias_ts);
        }

        for peer_id in &newly_quarantined_peers {
            if let Some(peer_view) = state.assets.get_mut(peer_id) {
                let peer = peer_view.asset_mut();
                peer.lifecycle_state = AssetLifecycleState::Quarantined;
                peer.quarantine_reason = Some(conflict_detail.clone());
                peer.updated_at_unix = peer.updated_at_unix.max(request.occurred_at_unix);
            }
            let mut rel = BTreeSet::new();
            rel.insert(request.survivor_asset_id.clone());
            state.record_history(
                peer_id,
                IdentityHistoryAction::Quarantined,
                actor_principal.clone(),
                request.occurred_at_unix,
                conflict_detail.clone(),
                rel,
            )?;
            state.emit_event_safety_bounded(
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
            actor_principal.clone(),
            request.occurred_at_unix,
            request.reason.clone(),
            request.retired_asset_ids,
        )?;
        if let Some((reconciled_profile, bumped_rev, safety_detail)) = reconciled_profile_update {
            state
                .safety_profiles
                .insert(request.survivor_asset_id.clone(), reconciled_profile);
            state
                .safety_profile_revisions
                .insert(request.survivor_asset_id.clone(), bumped_rev);
            state.record_history(
                &request.survivor_asset_id,
                IdentityHistoryAction::SafetyProfileUpdated,
                actor_principal.clone(),
                request.occurred_at_unix,
                safety_detail.clone(),
                BTreeSet::new(),
            )?;
            state.emit_event_safety_bounded(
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
                actor_principal,
                request.occurred_at_unix,
                conflict_detail.clone(),
                conflicting_peers,
            )?;
            state.emit_event_safety_bounded(
                &request.tenant_id,
                InventoryDomainEventKind::AssetQuarantined,
                Some(request.survivor_asset_id.clone()),
                request.occurred_at_unix,
                conflict_detail,
            )?;
        }
        state.emit_event_safety_bounded(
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
        self.require_verifier_context(request.actor.verifier_context_id())?;
        Self::require_non_nil_tenant(&request.tenant_id)?;
        if request.actor.tenant_id() != &request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        let actor_principal = request.actor.principal().clone();
        validate_printable_bounded(&request.new_display_name, "split.new_display_name")?;
        if let Some(hostname) = &request.new_hostname {
            validate_printable_bounded(hostname, "split.new_hostname")?;
        }
        validate_printable_bounded(&request.reason, "split.reason")?;
        self.validate_not_future_skewed(request.occurred_at_unix, "split.occurred_at_unix")?;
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

        let trusted_now = self.clock.now_unix();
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
        let Some(source_view) = state.assets.get(&request.source_asset_id) else {
            return Err(InventoryError::AssetNotFound(
                request.source_asset_id.to_string(),
            ));
        };
        let source = source_view.asset();
        if !matches!(
            source.lifecycle_state,
            AssetLifecycleState::Active | AssetLifecycleState::Quarantined
        ) {
            return Err(InventoryError::AdjudicationConflict(
                "split requires an active or quarantined source asset",
            ));
        }
        if state.has_live_veto(&request.source_asset_id, trusted_now) {
            return Err(InventoryError::AdjudicationConflict(
                "cannot split source asset while it holds an unexpired non-safe safety veto",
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

        let excluded = BTreeSet::from([request.source_asset_id.clone()]);
        let moved_conflicting_peers =
            state.overlapping_authoritative_alias_collisions(&moved, &excluded);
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
                    .is_some_and(|peer| peer.lifecycle_state() == AssetLifecycleState::Active)
            })
            .cloned()
            .collect();

        let quarantine_events =
            usize::from(new_asset_quarantined).saturating_add(newly_quarantined_peers.len());
        let safety_events_needed = 1usize.saturating_add(quarantine_events);
        let seq_needed = u64::try_from(3usize.saturating_add(quarantine_events.saturating_mul(2)))
            .map_err(|_| InventoryError::LimitExceeded {
                limit: "tenant.event_seq",
                max: usize::MAX,
                found: usize::MAX,
            })?;
        state.check_asset_capacity(1)?;
        state.check_safety_outbox_capacity(safety_events_needed)?;
        state.check_seq_capacity(seq_needed)?;

        let source_updated = state
            .assets
            .get(&request.source_asset_id)
            .map_or(request.occurred_at_unix, |a| a.asset().updated_at_unix);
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

        let source_old_aliases = state
            .assets
            .get(&request.source_asset_id)
            .map(|view| view.asset().aliases.clone())
            .unwrap_or_default();
        state.deindex_asset_authoritative_aliases(&request.source_asset_id, &source_old_aliases);
        if let Some(source_view_mut) = state.assets.get_mut(&request.source_asset_id) {
            let source_mut = source_view_mut.asset_mut();
            source_mut.aliases = remaining;
            source_mut.updated_at_unix = source_mut.updated_at_unix.max(request.occurred_at_unix);
        }
        if let Some(updated_source) = state
            .assets
            .get(&request.source_asset_id)
            .map(|view| view.asset().clone())
        {
            state.index_asset_authoritative_aliases(&updated_source);
        }
        state
            .alias_observed_at
            .insert(request.source_asset_id.clone(), remaining_ts);

        let new_quarantine_detail = if !moved_conflicting_peers.is_empty() {
            "quarantined after split due to overlapping authoritative alias collision".to_owned()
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
        state.index_asset_authoritative_aliases(&new_asset);
        state
            .alias_observed_at
            .insert(new_asset.asset_id.clone(), moved_ts);
        state.assets.insert(
            new_asset.asset_id.clone(),
            StoredAssetView::from_stored(new_asset.clone()),
        );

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
            if let Some(peer_view) = state.assets.get_mut(peer_id) {
                let peer = peer_view.asset_mut();
                peer.lifecycle_state = AssetLifecycleState::Quarantined;
                peer.quarantine_reason = Some(new_quarantine_detail.clone());
                peer.updated_at_unix = peer.updated_at_unix.max(request.occurred_at_unix);
            }
            let mut rel = BTreeSet::new();
            rel.insert(request.new_asset_id.clone());
            state.record_history(
                peer_id,
                IdentityHistoryAction::Quarantined,
                actor_principal.clone(),
                request.occurred_at_unix,
                new_quarantine_detail.clone(),
                rel,
            )?;
            state.emit_event_safety_bounded(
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
            actor_principal.clone(),
            request.occurred_at_unix,
            request.reason.clone(),
            src_rel,
        )?;
        let mut new_rel = BTreeSet::new();
        new_rel.insert(request.source_asset_id);
        state.record_history(
            &request.new_asset_id,
            IdentityHistoryAction::Split,
            actor_principal.clone(),
            request.occurred_at_unix,
            request.reason.clone(),
            new_rel,
        )?;
        if new_asset_quarantined {
            state.record_history(
                &request.new_asset_id,
                IdentityHistoryAction::Quarantined,
                actor_principal,
                request.occurred_at_unix,
                new_quarantine_detail.clone(),
                inherited_peers,
            )?;
            state.emit_event_safety_bounded(
                &request.tenant_id,
                InventoryDomainEventKind::AssetQuarantined,
                Some(request.new_asset_id.clone()),
                request.occurred_at_unix,
                new_quarantine_detail,
            )?;
        }
        state.emit_event_safety_bounded(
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
        request: ClearQuarantineRequest,
    ) -> Result<Asset, InventoryError> {
        self.require_verifier_context(request.actor.verifier_context_id())?;
        self.require_verifier_context(request.adjudication.verifier_context_id())?;
        Self::require_non_nil_tenant(&request.tenant_id)?;
        if request.actor.tenant_id() != &request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        let actor_principal = request.actor.principal().clone();
        validate_printable_bounded(&request.reason, "clear_quarantine.reason")?;
        self.validate_not_future_skewed(
            request.occurred_at_unix,
            "clear_quarantine.occurred_at_unix",
        )?;
        let trusted_now = self.clock.now_unix();
        let Some(state) = self.tenants.get_mut(&request.tenant_id) else {
            return Err(InventoryError::AssetNotFound(request.asset_id.to_string()));
        };
        let Some(asset_view) = state.assets.get(&request.asset_id) else {
            return Err(InventoryError::AssetNotFound(request.asset_id.to_string()));
        };
        if asset_view.lifecycle_state() != AssetLifecycleState::Quarantined {
            return Err(InventoryError::AdjudicationConflict(
                "asset is not currently quarantined",
            ));
        }
        let excluded = BTreeSet::from([request.asset_id.clone()]);
        if !state
            .overlapping_authoritative_alias_collisions(&asset_view.asset().aliases, &excluded)
            .is_empty()
        {
            return Err(InventoryError::AdjudicationConflict(
                "cannot clear quarantine while an authoritative alias overlaps another live asset",
            ));
        }
        state.prune_expired_adjudications(trusted_now);

        let verified = &request.adjudication;
        let adj = verified.adjudication();
        if adj.tenant_id != request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        if adj.asset_id != request.asset_id {
            return Err(InventoryError::AdjudicationConflict(
                "quarantine clearance adjudication asset_id does not match target asset",
            ));
        }
        if !adjudication_window_valid(adj.issued_at_unix, adj.expires_at_unix, trusted_now) {
            return Err(InventoryError::AdjudicationConflict(
                "quarantine clearance adjudication is outside its valid time window",
            ));
        }
        if state
            .consumed_adjudication_ids
            .contains_key(&adj.approval_id)
        {
            return Err(InventoryError::AdjudicationConflict(
                "quarantine clearance adjudication approval_id was already consumed",
            ));
        }
        if state
            .consumed_adjudication_auth_refs
            .contains_key(verified.auth_evidence_ref())
        {
            return Err(InventoryError::AdjudicationConflict(
                "quarantine clearance adjudication auth_evidence_ref was already consumed",
            ));
        }
        if adj.requested_by != actor_principal {
            return Err(InventoryError::AdjudicationConflict(
                "quarantine clearance adjudication requested_by does not match authenticated actor",
            ));
        }
        if adj.approver == actor_principal {
            return Err(InventoryError::AdjudicationConflict(
                "quarantine clearance adjudication approver must differ from actor",
            ));
        }
        if !state.tenant_safety_authorities.contains(&adj.approver) {
            return Err(InventoryError::AdjudicationConflict(
                "quarantine clearance adjudication approver is not a current tenant safety authority",
            ));
        }
        let live_peers = state.live_quarantine_peers(&request.asset_id);
        if adj.acknowledged_quarantine_peers != live_peers {
            return Err(InventoryError::AdjudicationConflict(
                "quarantine clearance adjudication acknowledged_quarantine_peers does not match current live quarantine peers",
            ));
        }

        state.check_consumed_adjudications_capacity(1)?;
        state.check_safety_outbox_capacity(1)?;
        state.check_seq_capacity(2)?;

        let detail = format!(
            "quarantine cleared by {actor_principal} (adjudicated by {} [{}]: {}): {}",
            adj.approver,
            verified.auth_evidence_ref(),
            adj.justification,
            request.reason
        );
        state.consume_adjudication(
            &adj.approval_id,
            verified.auth_evidence_ref(),
            adj.expires_at_unix,
        );

        let updated = {
            let Some(asset_view_mut) = state.assets.get_mut(&request.asset_id) else {
                return Err(InventoryError::AssetNotFound(request.asset_id.to_string()));
            };
            let asset_mut = asset_view_mut.asset_mut();
            asset_mut.lifecycle_state = AssetLifecycleState::Active;
            asset_mut.quarantine_reason = None;
            asset_mut.updated_at_unix = asset_mut.updated_at_unix.max(request.occurred_at_unix);
            asset_mut.clone()
        };
        state.remove_quarantine_peer(&request.asset_id);
        state.record_history(
            &request.asset_id,
            IdentityHistoryAction::QuarantineCleared,
            actor_principal,
            request.occurred_at_unix,
            detail.clone(),
            live_peers,
        )?;
        state.emit_event_safety_bounded(
            &request.tenant_id,
            InventoryDomainEventKind::AssetQuarantineCleared,
            Some(request.asset_id),
            request.occurred_at_unix,
            detail,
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
            .and_then(|state| state.assets.get(asset_id).map(|v| v.asset().clone())))
    }

    fn get_asset_view(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<StoredAssetView>, InventoryError> {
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
            .map(|state| state.assets.values().map(|v| v.asset().clone()).collect())
            .unwrap_or_default())
    }

    fn ingest_snapshot(&mut self, snapshot: AuthenticatedSnapshot) -> Result<(), InventoryError> {
        self.require_verifier_context(snapshot.verifier_context_id())?;
        let trusted_now = self.clock.now_unix();
        snapshot.snapshot().validate_at(trusted_now)?;
        let inner = snapshot.snapshot();
        let Some(state) = self.tenants.get_mut(&inner.tenant_id) else {
            return Err(InventoryError::AssetNotFound(inner.asset_id.to_string()));
        };
        let Some(asset_view) = state.assets.get(&inner.asset_id) else {
            return Err(InventoryError::AssetNotFound(inner.asset_id.to_string()));
        };
        match asset_view.lifecycle_state() {
            AssetLifecycleState::Active => {}
            AssetLifecycleState::Quarantined => {
                return Err(InventoryError::AssetQuarantined(inner.asset_id.to_string()));
            }
            AssetLifecycleState::Retired
            | AssetLifecycleState::Cloned
            | AssetLifecycleState::Reimaged => {
                return Err(InventoryError::AssetInactive(inner.asset_id.to_string()));
            }
        }
        state.check_outbox_capacity(1)?;
        state.check_seq_capacity(1)?;

        if let Some((floor_ts, floor_id)) = state.snapshot_evicted_floor.get(&inner.asset_id)
            && (inner.collected_at_unix, inner.snapshot_id.as_str())
                <= (*floor_ts, floor_id.as_str())
        {
            return Err(InventoryError::AdjudicationConflict(
                "snapshot is at or older than evicted retention floor",
            ));
        }

        if let Some(history) = state.snapshots.get(&inner.asset_id) {
            if history
                .iter()
                .any(|s| s.snapshot().snapshot_id == inner.snapshot_id)
            {
                return Err(InventoryError::DuplicateEntity {
                    kind: "snapshot",
                    id: inner.snapshot_id.clone(),
                });
            }
            if history.len() == MAX_SNAPSHOT_HISTORY_PER_ASSET
                && let Some(oldest) = history.first()
                && (inner.collected_at_unix, inner.snapshot_id.as_str())
                    <= (
                        oldest.snapshot().collected_at_unix,
                        oldest.snapshot().snapshot_id.as_str(),
                    )
            {
                return Err(InventoryError::AdjudicationConflict(
                    "snapshot is older than retained history window",
                ));
            }
        }

        let collected_at = inner.collected_at_unix;
        let snapshot_id = inner.snapshot_id.clone();
        let asset_id = inner.asset_id.clone();
        let tenant_id = inner.tenant_id.clone();

        let history = state.snapshots.entry(asset_id.clone()).or_default();
        let insert_idx = history.partition_point(|existing| {
            let ex = existing.snapshot();
            (ex.collected_at_unix, ex.snapshot_id.as_str()) <= (collected_at, snapshot_id.as_str())
        });
        history.insert(insert_idx, snapshot);
        if history.len() > MAX_SNAPSHOT_HISTORY_PER_ASSET {
            let evicted = history.remove(0);
            let evicted_inner = evicted.snapshot();
            state.snapshot_evicted_floor.insert(
                asset_id.clone(),
                (
                    evicted_inner.collected_at_unix,
                    evicted_inner.snapshot_id.clone(),
                ),
            );
        }
        let newest_collected_at = history.last().map(|s| s.snapshot().collected_at_unix);
        let clamped_collected_at = collected_at.min(trusted_now);
        let clamped_newest_collected_at = newest_collected_at.map(|ts| ts.min(trusted_now));

        if let Some(asset_view_mut) = state.assets.get_mut(&asset_id) {
            let asset_mut = asset_view_mut.asset_mut();
            asset_mut.last_seen_unix = Some(
                asset_mut
                    .last_seen_unix
                    .map_or(clamped_collected_at, |prev| prev.max(clamped_collected_at)),
            );
            asset_mut.last_full_inventory_unix = clamped_newest_collected_at;
            asset_mut.updated_at_unix = asset_mut.updated_at_unix.max(clamped_collected_at);
        }

        state.emit_event(
            &tenant_id,
            InventoryDomainEventKind::InventoryChanged,
            Some(asset_id),
            clamped_collected_at,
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
            .and_then(|history| history.last().map(|s| s.snapshot().clone())))
    }

    fn latest_authenticated_snapshot(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<AuthenticatedSnapshot>, InventoryError> {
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
            .and_then(|state| state.snapshots.get(asset_id))
            .map(|history| history.iter().map(|s| s.snapshot().clone()).collect())
            .unwrap_or_default())
    }

    fn build_live_inventory_evidence_record(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        authority_source: AuthoritySource,
        signature: &InventoryEvidenceSignature,
    ) -> Result<JsonValue, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        let Some(state) = self.tenants.get(tenant_id) else {
            return Err(InventoryError::AssetNotFound(asset_id.to_string()));
        };
        let Some(asset_view) = state.assets.get(asset_id) else {
            return Err(InventoryError::AssetNotFound(asset_id.to_string()));
        };
        match asset_view.lifecycle_state() {
            AssetLifecycleState::Active => {}
            AssetLifecycleState::Quarantined => {
                return Err(InventoryError::AssetQuarantined(asset_id.to_string()));
            }
            AssetLifecycleState::Retired
            | AssetLifecycleState::Cloned
            | AssetLifecycleState::Reimaged => {
                return Err(InventoryError::AssetInactive(asset_id.to_string()));
            }
        }
        let Some(snapshot) = state.snapshots.get(asset_id).and_then(|h| h.last()) else {
            return Err(InventoryError::InvalidField {
                field: "snapshot",
                detail: "no admitted authenticated snapshot exists for asset",
            });
        };
        snapshot.snapshot().validate_at(self.clock.now_unix())?;
        build_inventory_evidence_record(asset_view, snapshot, authority_source, signature)
    }

    fn project_live_snapshot_to_ocsf(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        authority_source: AuthoritySource,
        signature: &InventoryEvidenceSignature,
        verifier: &dyn EvidenceSignatureVerifier,
    ) -> Result<OcsfProjection, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        let Some(state) = self.tenants.get(tenant_id) else {
            return Err(InventoryError::AssetNotFound(asset_id.to_string()));
        };
        let Some(asset_view) = state.assets.get(asset_id) else {
            return Err(InventoryError::AssetNotFound(asset_id.to_string()));
        };
        match asset_view.lifecycle_state() {
            AssetLifecycleState::Active => {}
            AssetLifecycleState::Quarantined => {
                return Err(InventoryError::AssetQuarantined(asset_id.to_string()));
            }
            AssetLifecycleState::Retired
            | AssetLifecycleState::Cloned
            | AssetLifecycleState::Reimaged => {
                return Err(InventoryError::AssetInactive(asset_id.to_string()));
            }
        }
        let Some(snapshot) = state.snapshots.get(asset_id).and_then(|h| h.last()) else {
            return Err(InventoryError::InvalidField {
                field: "snapshot",
                detail: "no admitted authenticated snapshot exists for asset",
            });
        };
        snapshot.snapshot().validate_at(self.clock.now_unix())?;
        project_snapshot_to_ocsf(asset_view, snapshot, authority_source, signature, verifier)
    }

    fn set_tenant_safety_authorities(
        &mut self,
        request: TenantSafetyAuthoritiesUpdateRequest,
    ) -> Result<(), InventoryError> {
        self.require_verifier_context(request.actor.verifier_context_id())?;
        self.require_verifier_context(request.adjudication.verifier_context_id())?;
        Self::require_non_nil_tenant(&request.tenant_id)?;
        if request.actor.tenant_id() != &request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        let actor_principal = request.actor.principal().clone();
        validate_printable_bounded(&request.reason, "tenant_safety_authorities.reason")?;
        self.validate_not_future_skewed(
            request.occurred_at_unix,
            "tenant_safety_authorities.occurred_at_unix",
        )?;
        if request.authorities.is_empty() {
            return Err(InventoryError::InvalidField {
                field: "tenant_safety_authorities.authorities",
                detail: "at least one tenant safety authority is required",
            });
        }
        if request.authorities.len() > MAX_TENANT_SAFETY_AUTHORITIES {
            return Err(InventoryError::LimitExceeded {
                limit: "tenant.safety_authorities",
                max: MAX_TENANT_SAFETY_AUTHORITIES,
                found: request.authorities.len(),
            });
        }
        let trusted_now = self.clock.now_unix();
        let Some(state) = self.tenants.get_mut(&request.tenant_id) else {
            return Err(InventoryError::TenantNotFound(
                request.tenant_id.to_string(),
            ));
        };
        let current_rev = state.tenant_safety_authorities_revision;
        if current_rev == 0 && !state.explicitly_provisioned {
            return Err(InventoryError::AdjudicationConflict(
                "tenant must be explicitly provisioned before bootstrapping safety authorities",
            ));
        }
        if state.tenant_safety_authorities == request.authorities {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority update is a no-op",
            ));
        }
        let next_rev = current_rev
            .checked_add(1)
            .ok_or(InventoryError::LimitExceeded {
                limit: "tenant.safety_authorities_revision",
                max: usize::MAX,
                found: usize::MAX,
            })?;

        state.prune_expired_adjudications(trusted_now);

        let verified = &request.adjudication;
        let adj = verified.adjudication();
        if adj.tenant_id != request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        if adj.previous_authorities_revision != current_rev {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication previous_authorities_revision does not match current revision",
            ));
        }
        let current_digest = canonical_safety_authorities_digest(
            &request.tenant_id,
            &state.tenant_safety_authorities,
        )?;
        let proposed_digest =
            canonical_safety_authorities_digest(&request.tenant_id, &request.authorities)?;
        if adj.previous_authorities_digest != current_digest {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication previous_authorities_digest does not match current authorities",
            ));
        }
        if adj.proposed_authorities_digest != proposed_digest {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication proposed_authorities_digest does not match proposed authorities",
            ));
        }
        if !adjudication_window_valid(adj.issued_at_unix, adj.expires_at_unix, trusted_now) {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication is outside its valid time window",
            ));
        }
        if state
            .consumed_adjudication_ids
            .contains_key(&adj.approval_id)
        {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication approval_id was already consumed",
            ));
        }
        if state
            .consumed_adjudication_auth_refs
            .contains_key(verified.auth_evidence_ref())
        {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication auth_evidence_ref was already consumed",
            ));
        }
        if adj.requested_by != actor_principal {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication requested_by does not match authenticated actor",
            ));
        }
        if adj.approver == actor_principal {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication approver must differ from actor",
            ));
        }
        if current_rev == 0 {
            if !self.platform_bootstrap_authorities.contains(&adj.approver) {
                return Err(InventoryError::AdjudicationConflict(
                    "tenant safety authority bootstrap approver is not a configured platform bootstrap authority",
                ));
            }
        } else if !state.tenant_safety_authorities.contains(&adj.approver) {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication approver is not a current tenant safety authority",
            ));
        }
        state.check_consumed_adjudications_capacity(1)?;
        state.check_safety_authority_history_capacity(1)?;
        state.check_safety_outbox_capacity(1)?;
        state.check_seq_capacity(2)?;

        let approver = adj.approver.clone();
        let auth_evidence_ref = verified.auth_evidence_ref().to_owned();
        state.consume_adjudication(&adj.approval_id, &auth_evidence_ref, adj.expires_at_unix);
        state.tenant_safety_authorities = request.authorities.clone();
        state.tenant_safety_authorities_revision = next_rev;

        let history_seq = state.next_sequence()?;
        state
            .safety_authority_history
            .push(TenantSafetyAuthorityHistoryEntry {
                event_seq: history_seq,
                tenant_id: request.tenant_id.clone(),
                revision: next_rev,
                actor: actor_principal.clone(),
                approver: approver.clone(),
                auth_evidence_ref: auth_evidence_ref.clone(),
                occurred_at_unix: request.occurred_at_unix,
                authorities: request.authorities,
                reason: request.reason.clone(),
            });

        let detail = if current_rev == 0 {
            format!(
                "tenant safety authorities bootstrapped at rev {next_rev} by {actor_principal} (adjudicated by {approver} [{auth_evidence_ref}]): {}",
                request.reason
            )
        } else {
            format!(
                "tenant safety authorities updated to rev {next_rev} by {actor_principal} (adjudicated by {approver} [{auth_evidence_ref}]): {}",
                request.reason
            )
        };
        state.emit_event_safety_bounded(
            &request.tenant_id,
            InventoryDomainEventKind::SafetyAuthoritiesChanged,
            None,
            request.occurred_at_unix,
            detail,
        )?;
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

    fn tenant_safety_authorities_revision(
        &self,
        tenant_id: &TenantId,
    ) -> Result<u64, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .map_or(0, |state| state.tenant_safety_authorities_revision))
    }

    fn tenant_safety_authority_history(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Vec<TenantSafetyAuthorityHistoryEntry>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .map(|state| state.safety_authority_history.clone())
            .unwrap_or_default())
    }

    fn upsert_safety_profile(
        &mut self,
        request: SafetyProfileUpdateRequest,
    ) -> Result<(), InventoryError> {
        self.require_verifier_context(request.actor.verifier_context_id())?;
        if let Some(adj) = &request.adjudication {
            self.require_verifier_context(adj.verifier_context_id())?;
        }
        request.profile.validate()?;
        if request.actor.tenant_id() != &request.profile.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        let actor_principal = request.actor.principal().clone();
        validate_printable_bounded(&request.reason, "safety_profile_update.reason")?;
        self.validate_not_future_skewed(
            request.occurred_at_unix,
            "safety_profile_update.occurred_at_unix",
        )?;
        let proposed_digest = request.profile.canonical_digest()?;
        let trusted_now = self.clock.now_unix();
        let Some(state) = self.tenants.get_mut(&request.profile.tenant_id) else {
            return Err(InventoryError::AssetNotFound(
                request.profile.asset_id.to_string(),
            ));
        };
        let Some(asset_view) = state.assets.get(&request.profile.asset_id) else {
            return Err(InventoryError::AssetNotFound(
                request.profile.asset_id.to_string(),
            ));
        };
        match asset_view.lifecycle_state() {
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

        let existing_digest = state
            .safety_profiles
            .get(&request.profile.asset_id)
            .map(DeviceSafetyProfile::canonical_digest)
            .transpose()?;
        if existing_digest == Some(proposed_digest) {
            if request.adjudication.is_some() {
                return Err(InventoryError::AdjudicationConflict(
                    "safety profile update is a no-op and must not carry an adjudication",
                ));
            }
            return Ok(());
        }

        state.prune_expired_adjudications(trusted_now);

        let existing_profile = state.safety_profiles.get(&request.profile.asset_id);
        let existing_revision = state
            .safety_profile_revisions
            .get(&request.profile.asset_id)
            .copied()
            .unwrap_or(0);
        let next_revision =
            existing_revision
                .checked_add(1)
                .ok_or(InventoryError::LimitExceeded {
                    limit: "asset.safety_profile_revision",
                    max: usize::MAX,
                    found: usize::MAX,
                })?;
        let old_criticality =
            existing_profile.map_or(DeviceCriticality::Unknown, |p| p.criticality);
        let new_criticality = request.profile.criticality;

        if let Some(verified) = &request.adjudication {
            let empty_batch = BTreeSet::new();
            state.validate_verified_profile_adjudication(
                &request.profile.tenant_id,
                &request.profile.asset_id,
                existing_profile,
                existing_revision,
                &request.profile,
                proposed_digest,
                &actor_principal,
                trusted_now,
                &empty_batch,
                &empty_batch,
                verified,
            )?;
            state.check_consumed_adjudications_capacity(1)?;
        }

        let requires_adjudication =
            safety_profile_update_requires_adjudication(existing_profile, &request.profile);
        if requires_adjudication && request.adjudication.is_none() {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile initialization or safety-relaxing transition requires verified independent adjudication",
            ));
        }

        state.check_safety_outbox_capacity(1)?;
        state.check_seq_capacity(2)?;

        let asset_id = request.profile.asset_id.clone();
        let tenant_id = request.profile.tenant_id.clone();
        let detail = if let Some(verified) = &request.adjudication {
            let adj = verified.adjudication();
            state.consume_adjudication(
                &adj.approval_id,
                verified.auth_evidence_ref(),
                adj.expires_at_unix,
            );
            format!(
                "safety profile criticality {} -> {} by {actor_principal} (adjudicated by {} [{}]: {}): {}",
                old_criticality.as_str(),
                new_criticality.as_str(),
                adj.approver,
                verified.auth_evidence_ref(),
                adj.justification,
                request.reason
            )
        } else {
            format!(
                "safety profile criticality {} -> {} by {actor_principal}: {}",
                old_criticality.as_str(),
                new_criticality.as_str(),
                request.reason
            )
        };

        state
            .safety_profiles
            .insert(asset_id.clone(), request.profile);
        state
            .safety_profile_revisions
            .insert(asset_id.clone(), next_revision);
        if let Some(asset_view_mut) = state.assets.get_mut(&asset_id) {
            let asset_mut = asset_view_mut.asset_mut();
            asset_mut.updated_at_unix = asset_mut.updated_at_unix.max(request.occurred_at_unix);
        }
        state.record_history(
            &asset_id,
            IdentityHistoryAction::SafetyProfileUpdated,
            actor_principal,
            request.occurred_at_unix,
            detail.clone(),
            BTreeSet::new(),
        )?;
        state.emit_event_safety_bounded(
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

    fn safety_profile_revision(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<u64, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .and_then(|state| state.safety_profile_revisions.get(asset_id).copied())
            .unwrap_or(0))
    }

    fn ingest_safety_assertion(
        &mut self,
        assertion: VerifiedSafetyAssertion,
    ) -> Result<(), InventoryError> {
        self.require_verifier_context(assertion.verifier_context_id())?;
        let trusted_now = self.clock.now_unix();
        let inner = assertion.assertion();
        Self::require_non_nil_tenant(&inner.tenant_id)?;
        self.validate_not_future_skewed(
            inner.observed_at_unix,
            "safety_assertion.observed_at_unix",
        )?;
        if inner.expires_at_unix <= trusted_now {
            return Err(InventoryError::InvalidField {
                field: "safety_assertion.expires_at_unix",
                detail: "safety assertion is already expired at trusted clock",
            });
        }

        let Some(state) = self.tenants.get_mut(&inner.tenant_id) else {
            return Err(InventoryError::AssetNotFound(inner.asset_id.to_string()));
        };
        let Some(asset_view) = state.assets.get(&inner.asset_id) else {
            return Err(InventoryError::AssetNotFound(inner.asset_id.to_string()));
        };
        match asset_view.lifecycle_state() {
            AssetLifecycleState::Active => {}
            AssetLifecycleState::Quarantined => {
                return Err(InventoryError::AssetQuarantined(inner.asset_id.to_string()));
            }
            AssetLifecycleState::Retired
            | AssetLifecycleState::Cloned
            | AssetLifecycleState::Reimaged => {
                return Err(InventoryError::AssetInactive(inner.asset_id.to_string()));
            }
        }

        let issuer_authorized = if let Some(profile) = state.safety_profiles.get(&inner.asset_id) {
            profile.is_authorized_property_issuer(inner.property, &inner.issuer)
                || profile
                    .required_additional_sources
                    .get(&inner.source_id)
                    .is_some_and(|policy| {
                        policy.authorized_issuers.contains(&inner.issuer)
                            && policy.permitted_properties.contains(&inner.property)
                    })
                || state.tenant_safety_authorities.contains(&inner.issuer)
        } else {
            state.tenant_safety_authorities.contains(&inner.issuer)
        };
        if !issuer_authorized {
            return Err(InventoryError::AdjudicationConflict(
                "safety assertion issuer is not authorized for this asset or property",
            ));
        }

        let asset_id = inner.asset_id.clone();
        let issuer = inner.issuer.clone();
        let key: SafetyAssertionKey = (inner.property, issuer.clone(), inner.source_id.clone());
        let max_age_secs = state
            .safety_profiles
            .get(&asset_id)
            .map(|profile| profile.max_assertion_age_secs);
        state.prune_expired_safety_state(&asset_id, trusted_now);

        let existing_live = state
            .safety_assertions
            .get(&asset_id)
            .and_then(|entries| entries.get(&key));
        if let Some(wm) = state
            .safety_assertion_watermarks
            .get(&asset_id)
            .and_then(|map| map.get(&key))
        {
            wm.check_candidate(&assertion, existing_live)
                .map_err(InventoryError::AdjudicationConflict)?;
        }

        if let Some(existing) = existing_live {
            if existing == &assertion {
                return Ok(());
            }
            let assertion_inner = assertion.assertion().clone();
            if let Some(entries) = state.safety_assertions.get_mut(&asset_id) {
                entries.insert(key.clone(), assertion);
            }
            state.record_ingested_safety_watermark(asset_id, key, &assertion_inner, None);
            return Ok(());
        }

        let watermark_evict_key = state.plan_safety_watermark_eviction(&asset_id, &key, &issuer)?;

        let entries = state.safety_assertions.entry(asset_id.clone()).or_default();
        let issuer_count = entries
            .keys()
            .filter(|(_, existing_issuer, _)| existing_issuer == &issuer)
            .count();
        if issuer_count >= MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET {
            if let Some(max_age) = max_age_secs {
                entries.retain(|(_, existing_issuer, _), stored| {
                    existing_issuer != &issuer
                        || stored.assertion().value != SafetyValue::Safe
                        || trusted_now.saturating_sub(stored.assertion().observed_at_unix)
                            <= max_age
                });
            }
            let remaining_issuer_count = entries
                .keys()
                .filter(|(_, existing_issuer, _)| existing_issuer == &issuer)
                .count();
            if remaining_issuer_count >= MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET {
                let oldest_issuer_safe_key = entries
                    .iter()
                    .filter(|((_, existing_issuer, _), stored)| {
                        existing_issuer == &issuer && stored.assertion().value == SafetyValue::Safe
                    })
                    .min_by_key(|(k, stored)| (stored.assertion().observed_at_unix, *k))
                    .map(|(k, _)| k.clone());
                let Some(evict_key) = oldest_issuer_safe_key else {
                    return Err(InventoryError::LimitExceeded {
                        limit: "asset.safety_assertions_per_issuer",
                        max: MAX_SAFETY_ASSERTIONS_PER_ISSUER_PER_ASSET,
                        found: remaining_issuer_count.saturating_add(1),
                    });
                };
                entries.remove(&evict_key);
            }
        }

        if entries.len() >= MAX_SAFETY_ASSERTIONS_PER_ASSET {
            if let Some(max_age) = max_age_secs {
                entries.retain(|_, stored| {
                    stored.assertion().value != SafetyValue::Safe
                        || trusted_now.saturating_sub(stored.assertion().observed_at_unix)
                            <= max_age
                });
            }
            if entries.len() >= MAX_SAFETY_ASSERTIONS_PER_ASSET {
                // Never evict an active Unsafe or Unknown veto to admit another assertion;
                // reclaim only the oldest Safe entry when capacity is saturated.
                let oldest_safe_key = entries
                    .iter()
                    .filter(|(_, stored)| stored.assertion().value == SafetyValue::Safe)
                    .min_by_key(|(k, stored)| (stored.assertion().observed_at_unix, *k))
                    .map(|(k, _)| k.clone());
                let Some(evict_key) = oldest_safe_key else {
                    return Err(InventoryError::LimitExceeded {
                        limit: "asset.safety_assertions",
                        max: MAX_SAFETY_ASSERTIONS_PER_ASSET,
                        found: entries.len().saturating_add(1),
                    });
                };
                entries.remove(&evict_key);
            }
        }

        let assertion_inner = assertion.assertion().clone();
        entries.insert(key.clone(), assertion);
        state.record_ingested_safety_watermark(
            asset_id,
            key,
            &assertion_inner,
            watermark_evict_key,
        );
        Ok(())
    }

    fn clear_safety_assertion(
        &mut self,
        request: ClearSafetyAssertionRequest,
    ) -> Result<VerifiedSafetyAssertion, InventoryError> {
        self.require_verifier_context(request.actor.verifier_context_id())?;
        self.require_verifier_context(request.adjudication.verifier_context_id())?;
        Self::require_non_nil_tenant(&request.tenant_id)?;
        if request.actor.tenant_id() != &request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        let actor_principal = request.actor.principal().clone();
        validate_printable_bounded(&request.reason, "clear_safety_assertion.reason")?;
        self.validate_not_future_skewed(
            request.occurred_at_unix,
            "clear_safety_assertion.occurred_at_unix",
        )?;
        let trusted_now = self.clock.now_unix();
        let Some(state) = self.tenants.get_mut(&request.tenant_id) else {
            return Err(InventoryError::AssetNotFound(request.asset_id.to_string()));
        };
        let Some(asset_view) = state.assets.get(&request.asset_id) else {
            return Err(InventoryError::AssetNotFound(request.asset_id.to_string()));
        };
        match asset_view.lifecycle_state() {
            AssetLifecycleState::Active | AssetLifecycleState::Quarantined => {}
            AssetLifecycleState::Retired
            | AssetLifecycleState::Cloned
            | AssetLifecycleState::Reimaged => {
                return Err(InventoryError::AssetInactive(request.asset_id.to_string()));
            }
        }
        state.prune_expired_adjudications(trusted_now);

        let verified = &request.adjudication;
        let adj = verified.adjudication();
        if adj.tenant_id != request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        if adj.asset_id != request.asset_id {
            return Err(InventoryError::AdjudicationConflict(
                "safety assertion clearance adjudication asset_id does not match target asset",
            ));
        }
        if !adjudication_window_valid(adj.issued_at_unix, adj.expires_at_unix, trusted_now) {
            return Err(InventoryError::AdjudicationConflict(
                "safety assertion clearance adjudication is outside its valid time window",
            ));
        }
        if state
            .consumed_adjudication_ids
            .contains_key(&adj.approval_id)
        {
            return Err(InventoryError::AdjudicationConflict(
                "safety assertion clearance adjudication approval_id was already consumed",
            ));
        }
        if state
            .consumed_adjudication_auth_refs
            .contains_key(verified.auth_evidence_ref())
        {
            return Err(InventoryError::AdjudicationConflict(
                "safety assertion clearance adjudication auth_evidence_ref was already consumed",
            ));
        }
        if adj.requested_by != actor_principal {
            return Err(InventoryError::AdjudicationConflict(
                "safety assertion clearance adjudication requested_by does not match authenticated actor",
            ));
        }
        if !state.tenant_safety_authorities.contains(&adj.approver) {
            return Err(InventoryError::AdjudicationConflict(
                "safety assertion clearance adjudication approver is not a current tenant safety authority",
            ));
        }

        let key: SafetyAssertionKey = (adj.property, adj.issuer.clone(), adj.source_id.clone());
        let Some(stored) = state
            .safety_assertions
            .get(&request.asset_id)
            .and_then(|entries| entries.get(&key))
        else {
            return Err(InventoryError::AdjudicationConflict(
                "no retained safety veto matches the adjudicated assertion key",
            ));
        };
        let stored_inner = stored.assertion();
        if stored_inner.expires_at_unix <= trusted_now {
            return Err(InventoryError::AdjudicationConflict(
                "retained safety assertion is already expired at trusted clock",
            ));
        }
        if stored_inner.value != adj.expected_value
            || stored_inner.observed_at_unix != adj.expected_observed_at_unix
        {
            return Err(InventoryError::AdjudicationConflict(
                "retained safety assertion does not match adjudicated value or observed_at_unix",
            ));
        }
        let removed = stored.clone();

        state.check_consumed_adjudications_capacity(1)?;
        state.check_safety_outbox_capacity(1)?;
        state.check_seq_capacity(2)?;

        let detail = format!(
            "safety assertion veto cleared for ({}, {}, {}) by {actor_principal} (adjudicated by {} [{}], hazard_resolved={}: {}): {}",
            adj.property.as_str(),
            adj.issuer,
            adj.source_id,
            adj.approver,
            verified.auth_evidence_ref(),
            adj.hazard_resolved_evidence_ref,
            adj.justification,
            request.reason
        );
        state.consume_adjudication(
            &adj.approval_id,
            verified.auth_evidence_ref(),
            adj.expires_at_unix,
        );
        if let Some(entries) = state.safety_assertions.get_mut(&request.asset_id) {
            entries.remove(&key);
        }
        state.record_cleared_safety_watermark(
            &request.asset_id,
            &key,
            removed.assertion().observed_at_unix,
        );
        state.record_history(
            &request.asset_id,
            IdentityHistoryAction::SafetyAssertionCleared,
            actor_principal,
            request.occurred_at_unix,
            detail.clone(),
            BTreeSet::new(),
        )?;
        state.emit_event_safety_bounded(
            &request.tenant_id,
            InventoryDomainEventKind::SafetyAssertionCleared,
            Some(request.asset_id),
            request.occurred_at_unix,
            detail,
        )?;
        Ok(removed)
    }

    fn safety_assertions(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Vec<VerifiedSafetyAssertion>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        let trusted_now = self.clock.now_unix();
        Ok(self
            .tenants
            .get(tenant_id)
            .and_then(|state| state.safety_assertions.get(asset_id))
            .map(|entries| {
                entries
                    .values()
                    .filter(|stored| stored.assertion().expires_at_unix > trusted_now)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default())
    }

    fn evaluate_asset_safety(
        &mut self,
        request: SafetyEvaluationRequest<'_>,
    ) -> Result<SafetyDecision, InventoryError> {
        self.require_verifier_context(request.requester.verifier_context_id())?;
        for assertion in request.assertions {
            self.require_verifier_context(assertion.verifier_context_id())?;
        }
        if let Some(grant) = request.override_grant.as_ref() {
            self.require_verifier_context(grant.verifier_context_id())?;
        }
        if let Some(reservation) = request.redundancy_reservation {
            self.require_verifier_context(reservation.verifier_context_id())?;
        }
        if let Some(gates) = request.execution_gates {
            self.require_verifier_context(gates.verifier_context_id())?;
        }
        Self::require_non_nil_tenant(request.tenant_id)?;
        if request.requester.tenant_id() != request.tenant_id {
            return Err(InventoryError::TenantMismatch);
        }
        validate_canonical_token(request.action_id, "safety_request.action_id")?;
        let trusted_now = self.clock.now_unix();
        let Some(state) = self.tenants.get_mut(request.tenant_id) else {
            return Err(InventoryError::AssetNotFound(request.asset_id.to_string()));
        };
        let Some(asset_view) = state.assets.get(request.asset_id) else {
            return Err(InventoryError::AssetNotFound(request.asset_id.to_string()));
        };
        match asset_view.lifecycle_state() {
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

        state.prune_expired_overrides(trusted_now);
        state.prune_expired_safety_state(request.asset_id, trusted_now);
        state.validate_request_safety_assertions(
            request.tenant_id,
            request.asset_id,
            request.assertions,
        )?;
        let override_may_be_used = request.intrusion == ActionIntrusion::Intrusive
            && state
                .safety_profiles
                .get(request.asset_id)
                .is_some_and(|profile| profile.criticality.is_passive_only_default());
        if let Some(grant) = request.override_grant.as_ref() {
            if state
                .consumed_override_ids
                .contains_key(&grant.override_grant().override_id)
            {
                return Err(InventoryError::AdjudicationConflict(
                    "safety override identifier has already been consumed",
                ));
            }
            if state
                .consumed_override_auth_refs
                .contains_key(grant.auth_evidence_ref())
            {
                return Err(InventoryError::AdjudicationConflict(
                    "safety override authentication evidence reference has already been consumed",
                ));
            }
            if override_may_be_used {
                state.check_consumed_overrides_capacity(1)?;
            }
        }

        let decision = if let Some(profile) = state.safety_profiles.get(request.asset_id) {
            let mut merged_assertions: Vec<VerifiedSafetyAssertion> = state
                .safety_assertions
                .get(request.asset_id)
                .map(|entries| entries.values().cloned().collect())
                .unwrap_or_default();
            merged_assertions.extend(request.assertions.iter().cloned());
            evaluate_profile_safety_with_assertions(
                profile,
                &request,
                &merged_assertions,
                trusted_now,
            )?
        } else {
            // Unprofiled assets fail closed as Unknown (passive-only default).
            let redundancy_reservation_leaves_healthy_member =
                request.redundancy_reservation.is_some_and(|witness| {
                    witness.is_valid_for(
                        request.tenant_id,
                        request.asset_id,
                        request.action_id,
                        trusted_now,
                    )
                });
            let execution_gates_satisfied = request.execution_gates.is_some_and(|witness| {
                witness.is_valid_for(
                    request.tenant_id,
                    request.asset_id,
                    request.requester.principal(),
                    request.action_id,
                    trusted_now,
                )
            });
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
                redundancy_reservation_leaves_healthy_member,
                additional_sources_verified: false,
                execution_gates_satisfied,
            };
            evaluate_device_safety(&input)
        };

        if decision == SafetyDecision::Allow
            && override_may_be_used
            && let Some(grant) = request.override_grant
        {
            state.consume_override(
                &grant.override_grant().override_id,
                grant.auth_evidence_ref(),
                grant.override_grant().expires_at_unix,
            );
        }

        Ok(decision)
    }

    fn add_relationship(&mut self, edge: Relationship) -> Result<(), InventoryError> {
        edge.validate()?;
        self.validate_not_future_skewed(edge.observed_at_unix, "relationship.observed_at_unix")?;
        let has_asset_endpoint =
            edge.source.as_asset_id().is_some() || edge.target.as_asset_id().is_some();
        let Some(state) = self.tenants.get_mut(&edge.tenant_id) else {
            if has_asset_endpoint {
                let missing = edge
                    .source
                    .as_asset_id()
                    .or_else(|| edge.target.as_asset_id())
                    .map_or_else(|| edge.edge_id.clone(), AssetId::to_string);
                return Err(InventoryError::AssetNotFound(missing));
            }
            return Err(InventoryError::TenantNotFound(edge.tenant_id.to_string()));
        };
        for endpoint in [&edge.source, &edge.target] {
            if let Some(asset_id) = endpoint.as_asset_id() {
                let Some(asset_view) = state.assets.get(asset_id) else {
                    return Err(InventoryError::AssetNotFound(asset_id.to_string()));
                };
                match asset_view.lifecycle_state() {
                    AssetLifecycleState::Active => {}
                    AssetLifecycleState::Quarantined => {
                        return Err(InventoryError::AssetQuarantined(asset_id.to_string()));
                    }
                    AssetLifecycleState::Retired
                    | AssetLifecycleState::Cloned
                    | AssetLifecycleState::Reimaged => {
                        return Err(InventoryError::AssetInactive(asset_id.to_string()));
                    }
                }
            }
        }
        if state.relationships.contains_key(&edge.edge_id) {
            return Err(InventoryError::DuplicateEntity {
                kind: "relationship",
                id: edge.edge_id,
            });
        }
        state.check_relationship_capacity(1)?;
        state.index_relationship(&edge);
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

        let envelope_cost = opengraph_envelope_mcj1_cost(tenant_id);
        if request.node_cursor != OpenGraphPageCursor::Exhausted {
            let mut assets_iter: Box<dyn Iterator<Item = (&AssetId, &StoredAssetView)>> =
                match &request.node_cursor {
                    OpenGraphPageCursor::Start => Box::new(state.assets.iter()),
                    OpenGraphPageCursor::After(after_id) => {
                        if let Some(after_asset) = after_id.strip_prefix("asset:") {
                            Box::new(
                                state.assets.range::<str, _>((
                                    Bound::Excluded(after_asset),
                                    Bound::Unbounded,
                                )),
                            )
                        } else if after_id.as_str().cmp("asset:") == std::cmp::Ordering::Less {
                            Box::new(state.assets.iter())
                        } else {
                            Box::new(std::iter::empty())
                        }
                    }
                    OpenGraphPageCursor::Exhausted => Box::new(std::iter::empty()),
                };
            let mut endpoints_iter: Box<
                dyn Iterator<Item = (&String, &(RelationshipEndpoint, usize))>,
            > = match &request.node_cursor {
                OpenGraphPageCursor::Start => Box::new(state.relationship_endpoint_refs.iter()),
                OpenGraphPageCursor::After(after_id) => Box::new(
                    state
                        .relationship_endpoint_refs
                        .range::<str, _>((Bound::Excluded(after_id.as_str()), Bound::Unbounded)),
                ),
                OpenGraphPageCursor::Exhausted => Box::new(std::iter::empty()),
            };
            let mut assets_peekable = assets_iter.by_ref().peekable();
            let mut endpoints_peekable = endpoints_iter
                .by_ref()
                .filter(|(_, (endpoint, _))| {
                    !endpoint
                        .as_asset_id()
                        .is_some_and(|id| state.assets.contains_key(id))
                })
                .peekable();

            let mut page_nodes = Vec::new();
            let mut last_node_id = None;
            let mut has_more_nodes = false;
            let mut running_cost = envelope_cost;
            loop {
                let next_item: Option<(String, OpenGraphNode)> =
                    match (assets_peekable.peek(), endpoints_peekable.peek()) {
                        (Some((asset_id, _)), Some((ep_wire, _))) => {
                            if cmp_asset_wire(asset_id.as_str(), ep_wire.as_str())
                                != std::cmp::Ordering::Greater
                            {
                                assets_peekable.next().map(|(_, asset_view)| {
                                    let node = state.build_opengraph_asset_node(asset_view.asset());
                                    let id = node.id.clone();
                                    (id, node)
                                })
                            } else {
                                endpoints_peekable.next().map(|(wire, (endpoint, _))| {
                                    let node =
                                        state.build_opengraph_node_for_endpoint(wire, endpoint);
                                    (wire.clone(), node)
                                })
                            }
                        }
                        (Some(_), None) => assets_peekable.next().map(|(_, asset_view)| {
                            let node = state.build_opengraph_asset_node(asset_view.asset());
                            let id = node.id.clone();
                            (id, node)
                        }),
                        (None, Some(_)) => {
                            endpoints_peekable.next().map(|(wire, (endpoint, _))| {
                                let node = state.build_opengraph_node_for_endpoint(wire, endpoint);
                                (wire.clone(), node)
                            })
                        }
                        (None, None) => None,
                    };
                let Some((node_id, node)) = next_item else {
                    break;
                };
                if page_nodes.len() >= request.max_nodes {
                    has_more_nodes = true;
                    break;
                }
                let next_cost = running_cost.add(opengraph_node_mcj1_cost(&node));
                if !next_cost.fits_mcj1() {
                    if page_nodes.is_empty() {
                        return Err(InventoryError::GraphFormat(
                            "single OpenGraph node exceeds MCJ-1 canonical serialization budget",
                        ));
                    }
                    has_more_nodes = true;
                    break;
                }
                running_cost = next_cost;
                page_nodes.push(node);
                last_node_id = Some(node_id);
            }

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
        let mut running_cost = envelope_cost;

        for (edge_id, edge) in iter {
            if page_edges.len() >= request.max_edges {
                has_more_edges = true;
                break;
            }
            let src_wire = edge.source.to_wire_id();
            let dst_wire = edge.target.to_wire_id();
            let need_src = !page_nodes.contains_key(&src_wire);
            let need_dst = src_wire != dst_wire && !page_nodes.contains_key(&dst_wire);
            let needed = usize::from(need_src) + usize::from(need_dst);
            if page_nodes.len().saturating_add(needed) > request.max_nodes {
                if page_edges.is_empty() {
                    return Err(InventoryError::GraphFormat(
                        "edge requires more endpoint nodes than OpenGraph page max_nodes budget",
                    ));
                }
                has_more_edges = true;
                break;
            }
            let src_node =
                need_src.then(|| state.build_opengraph_node_for_endpoint(&src_wire, &edge.source));
            let dst_node =
                need_dst.then(|| state.build_opengraph_node_for_endpoint(&dst_wire, &edge.target));
            let mut delta_cost = opengraph_edge_mcj1_cost(edge);
            if let Some(node) = &src_node {
                delta_cost = delta_cost.add(opengraph_node_mcj1_cost(node));
            }
            if let Some(node) = &dst_node {
                delta_cost = delta_cost.add(opengraph_node_mcj1_cost(node));
            }
            let next_cost = running_cost.add(delta_cost);
            if !next_cost.fits_mcj1() {
                if page_edges.is_empty() {
                    return Err(InventoryError::GraphFormat(
                        "single OpenGraph edge and its endpoints exceed MCJ-1 canonical serialization budget",
                    ));
                }
                has_more_edges = true;
                break;
            }
            running_cost = next_cost;
            if let Some(node) = src_node {
                page_nodes.insert(src_wire, node);
            }
            if let Some(node) = dst_node {
                page_nodes.insert(dst_wire, node);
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
        max_stale_secs: u64,
    ) -> Result<QueryResult, InventoryError> {
        let started = Instant::now();
        self.run_saved_query_with_clock(query, max_stale_secs, || started.elapsed())
    }

    fn evaluate_group(
        &self,
        group: &DynamicGroup,
        previous_members: &BTreeSet<AssetId>,
        max_stale_secs: u64,
    ) -> Result<DynamicGroupDiff, InventoryError> {
        let started = Instant::now();
        self.evaluate_group_with_clock(group, previous_members, max_stale_secs, || {
            started.elapsed()
        })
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

    fn identity_history_evicted_floor(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
    ) -> Result<Option<u64>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .and_then(|state| state.history_evicted_floor.get(asset_id).copied()))
    }

    fn outbox_evicted_floor(&self, tenant_id: &TenantId) -> Result<Option<u64>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get(tenant_id)
            .and_then(|state| state.outbox_evicted_floor))
    }

    fn drain_outbox(
        &mut self,
        tenant_id: &TenantId,
    ) -> Result<Vec<InventoryDomainEvent>, InventoryError> {
        Self::require_non_nil_tenant(tenant_id)?;
        Ok(self
            .tenants
            .get_mut(tenant_id)
            .map(|state| {
                let mut events = std::mem::take(&mut state.outbox);
                events.extend(std::mem::take(&mut state.query_outbox));
                events.sort_by_key(|ev| ev.event_seq);
                events
            })
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod capacity_unit_tests {
    use super::*;
    use crate::safety::{QuarantineClearanceAdjudicationVerifier, SafetyRequesterAuthenticator};

    #[test]
    fn tenant_state_capacity_guards_enforce_hard_bounds() -> Result<(), InventoryError> {
        let mut state = TenantInventoryState {
            next_seq: u64::MAX - 1,
            ..Default::default()
        };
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
        state.check_outbox_capacity(MAX_OUTBOX_EVENTS_PER_TENANT)?;
        assert!(matches!(
            state.check_outbox_capacity(MAX_OUTBOX_EVENTS_PER_TENANT + 1),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.outbox",
                ..
            })
        ));
        state.check_query_outbox_capacity(MAX_QUERY_OUTBOX_EVENTS_PER_TENANT)?;
        assert!(matches!(
            state.check_query_outbox_capacity(MAX_QUERY_OUTBOX_EVENTS_PER_TENANT + 1),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.query_outbox",
                ..
            })
        ));
        state.check_safety_authority_history_capacity(MAX_SAFETY_AUTHORITY_HISTORY_PER_TENANT)?;
        assert!(matches!(
            state.check_safety_authority_history_capacity(
                MAX_SAFETY_AUTHORITY_HISTORY_PER_TENANT + 1
            ),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.safety_authority_history",
                ..
            })
        ));
        state.check_consumed_adjudications_capacity(MAX_CONSUMED_ADJUDICATIONS_PER_TENANT)?;
        assert!(matches!(
            state.check_consumed_adjudications_capacity(MAX_CONSUMED_ADJUDICATIONS_PER_TENANT + 1),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.consumed_adjudications",
                ..
            })
        ));

        // Verify TTL pruning reclaims expired consumed adjudication records while keeping active ones
        state.consume_adjudication("adj-expired", "ref-expired", 1_000);
        state.consume_adjudication("adj-boundary", "ref-boundary", 1_500);
        state.consume_adjudication("adj-active", "ref-active", 2_000);
        state.prune_expired_adjudications(1_500);
        assert!(!state.consumed_adjudication_ids.contains_key("adj-expired"));
        assert!(!state.consumed_adjudication_ids.contains_key("adj-boundary"));
        assert!(state.consumed_adjudication_ids.contains_key("adj-active"));
        assert!(
            !state
                .consumed_adjudication_auth_refs
                .contains_key("ref-boundary")
        );
        assert!(
            state
                .consumed_adjudication_auth_refs
                .contains_key("ref-active")
        );

        // Verify consumed overrides capacity bounds (both id map and auth-ref map) and boundary pruning.
        state.check_consumed_overrides_capacity(MAX_CONSUMED_OVERRIDES_PER_TENANT)?;
        assert!(matches!(
            state.check_consumed_overrides_capacity(MAX_CONSUMED_OVERRIDES_PER_TENANT + 1),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.consumed_overrides",
                max: MAX_CONSUMED_OVERRIDES_PER_TENANT,
                found,
            }) if found == MAX_CONSUMED_OVERRIDES_PER_TENANT + 1
        ));
        assert!(matches!(
            state.check_consumed_overrides_capacity(MAX_CONSUMED_OVERRIDES_PER_TENANT + 2),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.consumed_overrides",
                max: MAX_CONSUMED_OVERRIDES_PER_TENANT,
                found,
            }) if found == MAX_CONSUMED_OVERRIDES_PER_TENANT + 2
        ));
        // Populate auth-ref map ahead of id map so the second capacity guard fires independently.
        state
            .consumed_override_auth_refs
            .insert("ov-orphan-ref-1".to_owned(), 2_000);
        state
            .consumed_override_auth_refs
            .insert("ov-orphan-ref-2".to_owned(), 2_000);
        state.check_consumed_overrides_capacity(MAX_CONSUMED_OVERRIDES_PER_TENANT - 2)?;
        assert!(matches!(
            state.check_consumed_overrides_capacity(MAX_CONSUMED_OVERRIDES_PER_TENANT - 1),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.consumed_overrides",
                max: MAX_CONSUMED_OVERRIDES_PER_TENANT,
                found,
            }) if found == MAX_CONSUMED_OVERRIDES_PER_TENANT + 1
        ));
        assert!(matches!(
            state.check_consumed_overrides_capacity(MAX_CONSUMED_OVERRIDES_PER_TENANT),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.consumed_overrides",
                max: MAX_CONSUMED_OVERRIDES_PER_TENANT,
                found,
            }) if found == MAX_CONSUMED_OVERRIDES_PER_TENANT + 2
        ));
        state.consumed_override_auth_refs.clear();

        state.consume_override("ov-expired", "ov-ref-expired", 1_000);
        state.consume_override("ov-boundary", "ov-ref-boundary", 1_500);
        state.consume_override("ov-active", "ov-ref-active", 2_000);
        state.prune_expired_overrides(1_500);
        assert!(!state.consumed_override_ids.contains_key("ov-expired"));
        assert!(!state.consumed_override_ids.contains_key("ov-boundary"));
        assert!(state.consumed_override_ids.contains_key("ov-active"));
        assert!(
            !state
                .consumed_override_auth_refs
                .contains_key("ov-ref-expired")
        );
        assert!(
            !state
                .consumed_override_auth_refs
                .contains_key("ov-ref-boundary")
        );
        assert!(
            state
                .consumed_override_auth_refs
                .contains_key("ov-ref-active")
        );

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

        // Verify emit_event_safety_bounded evicts routine telemetry before safety-critical events,
        // and fails closed with LimitExceeded when the outbox contains exclusively safety events.
        let tenant = TenantId::parse("11111111-1111-4111-8111-111111111111")
            .map_err(|_| InventoryError::NilTenant)?;
        let mut outbox_state = TenantInventoryState::default();
        outbox_state.emit_event_safety_bounded(
            &tenant,
            InventoryDomainEventKind::SafetyProfileChanged,
            Some(peer_a.clone()),
            1_000,
            "initial safety".to_owned(),
        )?;
        for idx in 1..MAX_OUTBOX_EVENTS_PER_TENANT {
            let kind = if idx == 2 {
                InventoryDomainEventKind::AssetObserved
            } else {
                InventoryDomainEventKind::SafetyProfileChanged
            };
            outbox_state.emit_event_safety_bounded(
                &tenant,
                kind,
                Some(peer_a.clone()),
                1_000,
                format!("ev-{idx}"),
            )?;
        }
        assert_eq!(outbox_state.outbox.len(), MAX_OUTBOX_EVENTS_PER_TENANT);
        assert_eq!(outbox_state.outbox_evicted_floor, None);
        // Routine event at index 2 (event_seq == 3) must be evicted before safety event at index 0 (event_seq == 1)
        outbox_state.emit_event_safety_bounded(
            &tenant,
            InventoryDomainEventKind::AssetQuarantined,
            Some(peer_a.clone()),
            1_001,
            "quarantine".to_owned(),
        )?;
        assert_eq!(outbox_state.outbox.len(), MAX_OUTBOX_EVENTS_PER_TENANT);
        assert_eq!(outbox_state.outbox_evicted_floor, Some(3));
        assert_eq!(outbox_state.outbox[0].event_seq, 1);
        assert_eq!(
            outbox_state.outbox[0].kind,
            InventoryDomainEventKind::SafetyProfileChanged
        );
        // Now outbox has exclusively safety-critical events; next safety emit MUST fail closed
        // without evicting any safety event or advancing next_seq.
        let seq_before = outbox_state.next_seq;
        assert!(matches!(
            outbox_state.emit_event_safety_bounded(
                &tenant,
                InventoryDomainEventKind::AssetQuarantineCleared,
                Some(peer_a),
                1_002,
                "cleared".to_owned(),
            ),
            Err(InventoryError::LimitExceeded {
                limit: "tenant.outbox.safety_events",
                max: MAX_OUTBOX_EVENTS_PER_TENANT,
                ..
            })
        ));
        assert_eq!(outbox_state.next_seq, seq_before);
        assert_eq!(outbox_state.outbox.len(), MAX_OUTBOX_EVENTS_PER_TENANT);
        assert_eq!(outbox_state.outbox[0].event_seq, 1);
        assert_eq!(outbox_state.outbox_evicted_floor, Some(3));
        Ok(())
    }

    #[test]
    fn defense_in_depth_overlapping_live_aliases_quarantine_across_correlation_merge_and_split()
    -> Result<(), Box<dyn std::error::Error>> {
        let clock = Arc::new(FixedTrustedClock::new(1_797_070_000));
        let tenant = TenantId::parse("11111111-1111-4111-8111-111111111111")?;
        let actor = PrincipalId::parse("collector@hospital.example")?;
        let approver = PrincipalId::parse("safety-authority@hospital.example")?;
        let now = clock.now_unix();

        struct AcceptAll;
        impl crate::identity::AliasAttestationVerifier for AcceptAll {
            fn verify_external_id_alias(
                &self,
                _tenant_id: &TenantId,
                _alias: &crate::identity::ExternalIdAlias,
                _auth_evidence_ref: &str,
            ) -> Result<(), InventoryError> {
                Ok(())
            }
        }
        impl QuarantineClearanceAdjudicationVerifier for AcceptAll {
            fn verify_quarantine_clearance_adjudication(
                &self,
                _adjudication: &QuarantineClearanceAdjudication,
                _auth_evidence_ref: &str,
            ) -> Result<(), InventoryError> {
                Ok(())
            }
        }
        impl crate::MergeAdjudicationVerifier for AcceptAll {
            fn verify_merge_adjudication(
                &self,
                _adjudication: &MergeAdjudication,
                _auth_evidence_ref: &str,
            ) -> Result<(), InventoryError> {
                Ok(())
            }
        }
        impl SafetyRequesterAuthenticator for AcceptAll {
            fn authenticate_safety_requester(
                &self,
                _tenant_id: &TenantId,
                _principal: &PrincipalId,
                _auth_evidence_ref: &str,
            ) -> Result<(), InventoryError> {
                Ok(())
            }
        }
        let verifiers = InventoryVerifierContext::builder()
            .with_alias_verifier(Arc::new(AcceptAll))
            .with_quarantine_clearance_adjudication_verifier(Arc::new(AcceptAll))
            .with_merge_adjudication_verifier(Arc::new(AcceptAll))
            .with_safety_requester_authenticator(Arc::new(AcceptAll))
            .build();
        let mut store = InMemoryInventoryStore::with_clock(clock.clone(), verifiers.clone());
        let auth_actor = |proof: &str| {
            AuthenticatedRequester::authenticate(tenant.clone(), actor.clone(), proof, &verifiers)
        };

        let make_alias = |value: &str, from: u64, until: Option<u64>| {
            VerifiedExternalIdAlias::verify_authoritative(
                &tenant,
                crate::identity::ExternalIdAlias {
                    issuer: "munio-ca".to_owned(),
                    realm: "hospital".to_owned(),
                    namespace: "device-cert".to_owned(),
                    value: value.to_owned(),
                    uniqueness_scope: crate::identity::AliasUniquenessScope::TenantWide,
                    authority: crate::identity::AliasAuthority::AuthoritativeEnrolled,
                    confidence_bps: 10_000,
                    valid_from_unix: from,
                    valid_until_unix: until,
                },
                "enroll-proof",
                &verifiers,
            )
        };

        let a1 = AssetId::parse("22222222-2222-4222-8222-222222222201")?;
        let a2 = AssetId::parse("22222222-2222-4222-8222-222222222202")?;
        let a_probe = AssetId::parse("22222222-2222-4222-8222-222222222203")?;
        let shared_corr = make_alias("cert-seeded-corr", now - 100, None)?;

        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: a1.clone(),
            display_name: "Seeded-A1".to_owned(),
            hostname: None,
            aliases: vec![
                make_alias("cert-a1-own", now - 100, None)?,
                shared_corr.clone(),
            ],
            actor: auth_actor("obs-a1-proof")?,
            observed_at_unix: now,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: a2.clone(),
            display_name: "Seeded-A2".to_owned(),
            hostname: None,
            aliases: vec![make_alias("cert-a2-own", now - 100, None)?],
            actor: auth_actor("obs-a2-proof")?,
            observed_at_unix: now,
        })?;

        // Directly seed overlapping authoritative alias into a2 to exercise defense-in-depth
        // quarantine paths even if storage ever loaded pre-existing colliding records.
        if let Some(st) = store.tenants.get_mut(&tenant) {
            if let Some(asset_a2) = st.assets.get_mut(&a2) {
                asset_a2.asset_mut().aliases.push(shared_corr.clone());
            }
            st.rebuild_authoritative_alias_index();
        }

        let corr_outcome = store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: a_probe,
            display_name: "Probe".to_owned(),
            hostname: None,
            aliases: vec![shared_corr],
            actor: auth_actor("obs-probe-proof")?,
            observed_at_unix: now + 5,
        })?;
        assert!(matches!(
            corr_outcome,
            CorrelationOutcome::QuarantinedAmbiguous {
                reason: AmbiguityReason::AliasCollisionAcrossAssets,
                ..
            }
        ));
        // clear_quarantine rejects while overlapping alias still collides across a1 and a2
        let clear_adj = VerifiedQuarantineClearanceAdjudication::verify(
            QuarantineClearanceAdjudication {
                approval_id: "clear-seeded-1".to_owned(),
                tenant_id: tenant.clone(),
                asset_id: a1.clone(),
                acknowledged_quarantine_peers: BTreeSet::from([a2]),
                requested_by: actor.clone(),
                approver: approver.clone(),
                issued_at_unix: now,
                expires_at_unix: now + 3_600,
                justification: "attempt clearance while alias still collides".to_owned(),
            },
            "clear-seeded-proof-1",
            &verifiers,
        )?;
        assert!(matches!(
            store.clear_quarantine(ClearQuarantineRequest {
                tenant_id: tenant.clone(),
                asset_id: a1,
                actor: auth_actor("clear-actor-proof-1")?,
                occurred_at_unix: now + 10,
                reason: "still colliding".to_owned(),
                adjudication: clear_adj,
            }),
            Err(InventoryError::AdjudicationConflict(_))
        ));

        // Seed a fresh trio for merge collision quarantine defense-in-depth
        let m_surv = AssetId::parse("22222222-2222-4222-8222-222222222211")?;
        let m_ret = AssetId::parse("22222222-2222-4222-8222-222222222212")?;
        let m_peer = AssetId::parse("22222222-2222-4222-8222-222222222213")?;
        let m_shared = make_alias("cert-seeded-merge", now + 20, Some(now + 200))?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: m_surv.clone(),
            display_name: "MergeSurv".to_owned(),
            hostname: None,
            aliases: vec![make_alias("cert-msurv", now - 10, None)?],
            actor: auth_actor("obs-msurv-proof")?,
            observed_at_unix: now,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: m_ret.clone(),
            display_name: "MergeRet".to_owned(),
            hostname: None,
            aliases: vec![make_alias("cert-mret", now - 10, None)?, m_shared],
            actor: auth_actor("obs-mret-proof")?,
            observed_at_unix: now,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: m_peer.clone(),
            display_name: "MergePeer".to_owned(),
            hostname: None,
            aliases: vec![make_alias("cert-mpeer", now - 10, None)?],
            actor: auth_actor("obs-mpeer-proof")?,
            observed_at_unix: now,
        })?;
        if let Some(st) = store.tenants.get_mut(&tenant) {
            if let Some(peer) = st.assets.get_mut(&m_peer) {
                peer.asset_mut()
                    .aliases
                    .push(make_alias("cert-seeded-merge", now - 10, None)?);
            }
            st.rebuild_authoritative_alias_index();
        }
        clock.set(now + 30);
        let merged = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: tenant.clone(),
            survivor_asset_id: m_surv.clone(),
            retired_asset_ids: BTreeSet::from([m_ret]),
            carry_aliases: true,
            actor: auth_actor("merge-actor-proof-1")?,
            occurred_at_unix: now + 30,
            reason: "merge seeded collision".to_owned(),
            merge_adjudication: None,
            safety_reconciliation: None,
        })?;
        assert_eq!(merged.lifecycle_state, AssetLifecycleState::Quarantined);
        assert_eq!(
            merged.quarantine_reason.as_deref(),
            Some("quarantined after merge due to overlapping authoritative alias collision")
        );
        let peer_after_merge = store.get_asset(&tenant, &m_peer)?;
        assert_eq!(
            peer_after_merge.map(|a| a.lifecycle_state),
            Some(AssetLifecycleState::Quarantined)
        );

        // Pre-quarantined survivor with an existing Some(reason) colliding with a new peer on merge
        // must update quarantine_reason to the merge collision detail (covering `!conflicting_peers.is_empty()`
        // independently of `survivor.quarantine_reason.is_none()`).
        let m_ret2 = AssetId::parse("22222222-2222-4222-8222-222222222214")?;
        let m_peer2 = AssetId::parse("22222222-2222-4222-8222-222222222215")?;
        let m_shared2 = make_alias("cert-seeded-merge-2", now + 20, Some(now + 300))?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: m_ret2.clone(),
            display_name: "MergeRet2".to_owned(),
            hostname: None,
            aliases: vec![make_alias("cert-mret2", now - 10, None)?, m_shared2],
            actor: auth_actor("obs-mret2-proof")?,
            observed_at_unix: now + 30,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: m_peer2.clone(),
            display_name: "MergePeer2".to_owned(),
            hostname: None,
            aliases: vec![make_alias("cert-mpeer2", now - 10, None)?],
            actor: auth_actor("obs-mpeer2-proof")?,
            observed_at_unix: now + 30,
        })?;
        if let Some(st) = store.tenants.get_mut(&tenant) {
            st.tenant_safety_authorities.insert(approver.clone());
            if let Some(surv) = st.assets.get_mut(&m_surv) {
                surv.asset_mut().quarantine_reason =
                    Some("pre-existing quarantine reason".to_owned());
            }
            if let Some(peer2) = st.assets.get_mut(&m_peer2) {
                peer2
                    .asset_mut()
                    .aliases
                    .push(make_alias("cert-seeded-merge-2", now - 10, None)?);
            }
            st.rebuild_authoritative_alias_index();
        }
        let merge2_adj = VerifiedMergeAdjudication::verify(
            MergeAdjudication {
                tenant_id: tenant.clone(),
                survivor_asset_id: m_surv.clone(),
                retired_asset_ids: BTreeSet::from([m_ret2.clone()]),
                approval_id: "merge-seeded-preq-1".to_owned(),
                acknowledged_quarantined_assets: BTreeSet::from([m_surv.clone()]),
                acknowledged_quarantine_peers: BTreeSet::from([m_peer]),
                requested_by: actor.clone(),
                approver,
                issued_at_unix: now + 30,
                expires_at_unix: now + 3_630,
                justification: "merge into already-quarantined survivor with new alias collision"
                    .to_owned(),
            },
            "merge-seeded-preq-proof-1",
            &verifiers,
        )?;
        let merged2 = store.adjudicate_merge(MergeAdjudicationRequest {
            tenant_id: tenant.clone(),
            survivor_asset_id: m_surv,
            retired_asset_ids: BTreeSet::from([m_ret2]),
            carry_aliases: true,
            actor: auth_actor("merge-actor-proof-2")?,
            occurred_at_unix: now + 30,
            reason: "merge seeded collision on already-quarantined survivor".to_owned(),
            merge_adjudication: Some(merge2_adj),
            safety_reconciliation: None,
        })?;
        assert_eq!(merged2.lifecycle_state, AssetLifecycleState::Quarantined);
        assert_eq!(
            merged2.quarantine_reason.as_deref(),
            Some("quarantined after merge due to overlapping authoritative alias collision")
        );

        // Seed a fresh pair for split collision quarantine defense-in-depth
        let s_src = AssetId::parse("22222222-2222-4222-8222-222222222221")?;
        let s_peer = AssetId::parse("22222222-2222-4222-8222-222222222222")?;
        let s_child = AssetId::parse("22222222-2222-4222-8222-222222222223")?;
        let s_shared = make_alias("cert-seeded-split", now + 100, Some(now + 500))?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: s_src.clone(),
            display_name: "SplitSrc".to_owned(),
            hostname: None,
            aliases: vec![make_alias("cert-ssrc", now - 10, None)?, s_shared.clone()],
            actor: auth_actor("obs-ssrc-proof")?,
            observed_at_unix: now + 30,
        })?;
        store.correlate_or_register_asset(AssetObservationRequest {
            tenant_id: tenant.clone(),
            proposed_asset_id: s_peer.clone(),
            display_name: "SplitPeer".to_owned(),
            hostname: None,
            aliases: vec![make_alias("cert-speer", now - 10, None)?],
            actor: auth_actor("obs-speer-proof")?,
            observed_at_unix: now + 30,
        })?;
        if let Some(st) = store.tenants.get_mut(&tenant) {
            if let Some(peer) = st.assets.get_mut(&s_peer) {
                peer.asset_mut().aliases.push(make_alias(
                    "cert-seeded-split",
                    now - 10,
                    Some(now + 500),
                )?);
            }
            st.rebuild_authoritative_alias_index();
        }
        clock.set(now + 200);
        let split_new = store.adjudicate_split(SplitAdjudicationRequest {
            tenant_id: tenant.clone(),
            source_asset_id: s_src,
            new_asset_id: s_child,
            new_display_name: "SplitChild".to_owned(),
            new_hostname: None,
            moved_alias_keys: BTreeSet::from([s_shared.collision_key()]),
            actor: auth_actor("split-actor-proof-1")?,
            occurred_at_unix: now + 200,
            reason: "split seeded collision".to_owned(),
        })?;
        assert_eq!(split_new.lifecycle_state, AssetLifecycleState::Quarantined);
        assert_eq!(
            split_new.quarantine_reason.as_deref(),
            Some("quarantined after split due to overlapping authoritative alias collision")
        );
        let s_peer_after = store.get_asset(&tenant, &s_peer)?;
        assert_eq!(
            s_peer_after.map(|a| a.lifecycle_state),
            Some(AssetLifecycleState::Quarantined)
        );
        Ok(())
    }
}

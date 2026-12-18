//! Retired campaign high-water mark archives, durable floor anchors, checkpoint
//! digests, and restart-persistent marker export/restore continuity.

#[cfg(any(test, feature = "test-support"))]
use std::collections::VecDeque;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(test, feature = "test-support"))]
use std::sync::RwLock;
use std::sync::{Arc, Mutex};

use munio_contracts::digest::{
    DOMAIN_PATCH_FLOOR_ANCHOR_HISTORY_SHA256_TAG, DOMAIN_PATCH_FLOOR_ANCHOR_STATE_SHA256_TAG,
    Sha256Digest,
};
use munio_contracts::ids::TenantId;
use munio_crypto::digest::Sha256DomainHasher;

use crate::error::PatchError;

use super::ledger::EndpointExecutionLedger;
use super::{update_len_prefixed_chunk, validate_campaign_id};

type TenantFloorBaselines = BTreeMap<TenantId, BTreeMap<String, u64>>;
type AnchorTransferOutput = (
    BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
    TenantFloorBaselines,
);

/// Durable snapshot entry representing a retired campaign revision high-water mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredCampaignMarker {
    /// Tenant owning the retired campaign.
    pub tenant_id: TenantId,
    /// Campaign identifier.
    pub campaign_id: String,
    /// Highest retired campaign revision (`>= 1`) blocked from re-entering execution.
    pub retired_high_water_mark: u64,
}

/// Maximum byte length permitted for [`DurableRetiredFloorAnchor`] identifiers.
pub const MAX_FLOOR_ANCHOR_ID_BYTES: usize = 128;

/// Maximum number of `(campaign_id, floor)` pairs sealed per batch during offloading or explicit
/// anchor migration.
pub const MAX_FLOOR_ANCHOR_MIGRATION_BATCH: usize = 256;

/// Default maximum total `(tenant_id, campaign_id)` floors stored by the non-durable test-support
/// anchor implementation.
#[cfg(any(test, feature = "test-support"))]
pub const DEFAULT_MAX_IN_MEMORY_ANCHOR_FLOORS: usize = 4_096;

/// Maximum number of `(campaign_id, floor)` entries accepted in a single seal call by the
/// non-durable test-support anchor implementation.
#[cfg(any(test, feature = "test-support"))]
pub const MAX_IN_MEMORY_ANCHOR_SEAL_BATCH: usize = 256;

/// Maximum number of historical checkpoints retained per tenant by the non-durable test-support
/// anchor implementation for continuity proofs.
#[cfg(any(test, feature = "test-support"))]
pub const MAX_IN_MEMORY_ANCHOR_CHECKPOINT_HISTORY_PER_TENANT: usize = 1_024;

/// Validate that a [`DurableRetiredFloorAnchor`] identifier is non-empty, within
/// [`MAX_FLOOR_ANCHOR_ID_BYTES`], and composed solely of canonical ASCII token characters
/// (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `:`, `/`).
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] (`field: "anchor_id"`) if validation fails.
pub fn validate_floor_anchor_id(anchor_id: &str) -> Result<(), PatchError> {
    if anchor_id.is_empty()
        || anchor_id.len() > MAX_FLOOR_ANCHOR_ID_BYTES
        || !anchor_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(PatchError::InvalidField { field: "anchor_id" });
    }
    Ok(())
}

/// Cryptographically chained checkpoint committing a [`DurableRetiredFloorAnchor`]'s identity,
/// monotonic per-tenant generation, cumulative history digest, and complete tenant floor-map state
/// digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableFloorAnchorCheckpoint {
    /// Stable unique identifier of the durable anchor instance producing this checkpoint.
    pub anchor_id: String,
    /// Strictly positive monotonic per-tenant checkpoint generation (`>= 1`).
    pub generation: u64,
    /// Domain-separated cumulative hash chain digest linking this checkpoint to all prior
    /// checkpoints sealed by `anchor_id` for the tenant.
    pub history_digest: Sha256Digest,
    /// Domain-separated digest over the complete sorted `(campaign_id, floor)` map sealed for the
    /// tenant at `generation`.
    pub floors_state_digest: Sha256Digest,
}

impl DurableFloorAnchorCheckpoint {
    /// Validate structural invariants of this checkpoint (`anchor_id` syntax and `generation >= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `anchor_id` is invalid or `generation == 0`.
    pub fn validate(&self) -> Result<(), PatchError> {
        validate_floor_anchor_id(&self.anchor_id)?;
        if self.generation == 0 {
            return Err(PatchError::InvalidField {
                field: "durable_floor_anchor_checkpoints",
            });
        }
        Ok(())
    }
}

/// Compute the deterministic domain-separated state digest committing a tenant's complete sorted
/// `(campaign_id, floor)` map in a [`DurableRetiredFloorAnchor`].
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] if any campaign identifier is invalid or any floor is `0`,
/// or [`PatchError::Digest`] on hashing failure.
pub fn compute_floor_anchor_state_digest(
    tenant_id: &TenantId,
    floors: &BTreeMap<String, u64>,
) -> Result<Sha256Digest, PatchError> {
    let mut hasher = Sha256DomainHasher::try_new(DOMAIN_PATCH_FLOOR_ANCHOR_STATE_SHA256_TAG)?;
    update_len_prefixed_chunk(&mut hasher, b"munio.patch.floor-anchor-state.v1")?;
    update_len_prefixed_chunk(&mut hasher, tenant_id.as_str().as_bytes())?;
    let count = u64::try_from(floors.len()).map_err(|_| PatchError::InvalidField {
        field: "reclaimed_watermarks",
    })?;
    hasher.try_update(&count.to_be_bytes())?;
    for (campaign_id, &floor) in floors {
        validate_campaign_id(campaign_id)?;
        if floor == 0 {
            return Err(PatchError::InvalidField { field: "revision" });
        }
        update_len_prefixed_chunk(&mut hasher, campaign_id.as_bytes())?;
        hasher.try_update(&floor.to_be_bytes())?;
    }
    Ok(hasher.try_finalize()?)
}

/// Compute the deterministic domain-separated cumulative history digest linking `generation` on
/// `(anchor_id, tenant_id)` to `previous_history_digest` and `floors_state_digest`.
///
/// Genesis checkpoints (`generation == 1`) require `previous_history_digest.is_none()`, whereas
/// successor checkpoints (`generation > 1`) require `previous_history_digest.is_some()`.
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] if `anchor_id` is invalid, `generation == 0`, or the
/// genesis/successor presence of `previous_history_digest` is inconsistent, or
/// [`PatchError::Digest`] on hashing failure.
pub fn compute_floor_anchor_history_digest(
    anchor_id: &str,
    tenant_id: &TenantId,
    generation: u64,
    previous_history_digest: Option<&Sha256Digest>,
    floors_state_digest: &Sha256Digest,
) -> Result<Sha256Digest, PatchError> {
    validate_floor_anchor_id(anchor_id)?;
    if generation == 0
        || (generation == 1 && previous_history_digest.is_some())
        || (generation > 1 && previous_history_digest.is_none())
    {
        return Err(PatchError::InvalidField {
            field: "durable_floor_anchor_checkpoints",
        });
    }
    let mut hasher = Sha256DomainHasher::try_new(DOMAIN_PATCH_FLOOR_ANCHOR_HISTORY_SHA256_TAG)?;
    update_len_prefixed_chunk(&mut hasher, b"munio.patch.floor-anchor-history.v1")?;
    update_len_prefixed_chunk(&mut hasher, anchor_id.as_bytes())?;
    update_len_prefixed_chunk(&mut hasher, tenant_id.as_str().as_bytes())?;
    hasher.try_update(&generation.to_be_bytes())?;
    if let Some(prev) = previous_history_digest {
        hasher.try_update(&[1u8])?;
        hasher.try_update(prev.as_bytes())?;
    } else {
        hasher.try_update(&[0u8])?;
    }
    hasher.try_update(floors_state_digest.as_bytes())?;
    Ok(hasher.try_finalize()?)
}

/// Outcome of attempting to retain an observed [`RetiredCampaignArchive`] high-water mark as a
/// local continuity floor during an [`EndpointExecutionLedger`] authority commit.
///
/// Safety stops (`pause_in_ledger`, `halt_in_ledger`, gate halts) and terminal delivery reports
/// always commit even when local `reclaimed_watermarks` capacity is full, the durable floor
/// anchor is temporarily unreachable, or the retired-campaign archive faults or regresses; callers
/// inspect [`EndpointExecutionLedger::last_watermark_persistence_outcome`] and
/// [`EndpointExecutionLedger::deferred_watermark_observations`] to detect deferred continuity
/// evidence and schedule anchor offloading or backend remediation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatermarkPersistenceOutcome {
    /// No archive high-water mark was observed during the operation.
    NotApplicable,
    /// The observed floor was persisted (or monotonically raised) in local `reclaimed_watermarks`.
    PersistedLocally,
    /// Querying the configured [`DurableRetiredFloorAnchor`] failed, so the floor was persisted
    /// locally in `reclaimed_watermarks` as a fallback.
    PersistedLocallyAfterAnchorError,
    /// A verified [`DurableRetiredFloorAnchor`] already covers `>= observed_hwm` for this key.
    CoveredByDurableAnchor,
    /// Local `reclaimed_watermarks` capacity was exhausted, so the safety stop or terminal commit
    /// succeeded without retaining a local floor for this observation.
    DeferredCapacityExhausted,
    /// Querying [`DurableRetiredFloorAnchor`] failed and no local floor could be persisted (either
    /// because local `reclaimed_watermarks` capacity was exhausted or no archive high-water mark
    /// was observed), so the safety stop or terminal commit succeeded while surfacing the anchor
    /// outage.
    DeferredAnchorLookupFailed,
    /// Querying the configured [`RetiredCampaignArchive`] failed during a safety stop or terminal
    /// delivery report, so the commit succeeded while surfacing the archive outage.
    DeferredArchiveLookupFailed,
    /// The configured [`RetiredCampaignArchive`] reported an invalid zero watermark or regressed
    /// below a confirmed continuity floor during a safety stop or terminal delivery report, so the
    /// commit succeeded while surfacing the archive regression.
    DeferredArchiveRegressionObserved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SafetyStopRetirementCheck {
    Verified { observed_hwm: Option<u64> },
    AnchorLookupFailed { observed_hwm: Option<u64> },
    ArchiveLookupFailed,
    ArchiveRegressionObserved,
}

impl SafetyStopRetirementCheck {
    pub(super) const fn observed_hwm(self) -> Option<u64> {
        match self {
            Self::Verified { observed_hwm } | Self::AnchorLookupFailed { observed_hwm } => {
                observed_hwm
            }
            Self::ArchiveLookupFailed | Self::ArchiveRegressionObserved => None,
        }
    }
}

/// Deterministic snapshot of in-memory retired campaign high-water marks, confirmed
/// reclaimed-watermark continuity floors, and per-tenant cryptographic durable floor-anchor
/// checkpoints for persistence across process restarts.
///
/// # Persistence Trust Boundary
///
/// `RetiredMarkersSnapshot` is a structural state-transfer record without built-in cryptographic
/// signatures or completeness proofs. Production deployments must persist exported snapshots in
/// an authenticated, atomic, monotonic latest-state store so an older authentic snapshot cannot
/// be replayed across restarts, and must attach the configured [`RetiredCampaignArchive`] and
/// [`DurableRetiredFloorAnchor`] before calling [`EndpointExecutionLedger::restore_retired_markers`]
/// when backend continuity verification is required.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetiredMarkersSnapshot {
    /// Active in-memory retired campaign high-water marks.
    pub retired_markers: Vec<RetiredCampaignMarker>,
    /// Confirmed durable-archive continuity floors for previously reclaimed keys retained locally.
    pub reclaimed_watermarks: Vec<RetiredCampaignMarker>,
    /// Per-tenant cryptographic checkpoints sealed into an external [`DurableRetiredFloorAnchor`].
    pub durable_floor_anchor_checkpoints: BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
}
/// External durable archive consulted for retired-campaign revision high-water marks offloaded
/// from in-memory [`EndpointExecutionLedger`] capacity.
pub trait RetiredCampaignArchive: Send + Sync {
    /// Return the durable retired revision high-water mark for `(tenant_id, campaign_id)`, if
    /// archived.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if the durable archive cannot be queried; callers fail closed.
    fn archived_high_water_mark(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<Option<u64>, PatchError>;
}

/// Exported durable retired-floor anchor checkpoint paired with its tenant floor map.
pub type ExportedTenantFloors = (DurableFloorAnchorCheckpoint, BTreeMap<String, u64>);

/// Source-wide migration fence state of a [`DurableRetiredFloorAnchor`].
///
/// During [`EndpointExecutionLedger::migrate_durable_floor_anchor`], the source anchor acquires
/// an exclusive [`Self::Migrating`] fence before enumerating sealed tenants, rejecting all
/// concurrent [`DurableRetiredFloorAnchor::seal_reclaimed_floors`] calls for both existing and
/// newly introduced tenants until migration either aborts back to [`Self::Active`] or commits
/// permanently to [`Self::Migrated`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorAnchorMigrationState {
    /// Anchor accepts normal [`DurableRetiredFloorAnchor::seal_reclaimed_floors`] mutations and
    /// may begin a migration fence.
    Active,
    /// Anchor is exclusively fenced for an in-flight migration to `destination_anchor_id`.
    /// All [`DurableRetiredFloorAnchor::seal_reclaimed_floors`] and competing
    /// [`DurableRetiredFloorAnchor::begin_migration_fence`] calls must fail closed.
    Migrating {
        /// Validated identity of the migration destination anchor.
        destination_anchor_id: String,
        /// Strictly positive monotonic epoch identifying this migration attempt.
        migration_epoch: u64,
    },
    /// Anchor has been permanently cut over to `destination_anchor_id`.
    /// All subsequent [`DurableRetiredFloorAnchor::seal_reclaimed_floors`] and
    /// [`DurableRetiredFloorAnchor::begin_migration_fence`] calls must fail closed permanently.
    Migrated {
        /// Validated identity of the successor anchor.
        destination_anchor_id: String,
        /// Strictly positive monotonic epoch of the committed migration.
        migration_epoch: u64,
    },
}

impl FloorAnchorMigrationState {
    /// Validate structural invariants of this migration fence state.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if a destination anchor identifier is invalid or a
    /// non-active migration epoch is zero.
    pub fn validate(&self) -> Result<(), PatchError> {
        match self {
            Self::Active => Ok(()),
            Self::Migrating {
                destination_anchor_id,
                migration_epoch,
            }
            | Self::Migrated {
                destination_anchor_id,
                migration_epoch,
            } => {
                validate_floor_anchor_id(destination_anchor_id)?;
                if *migration_epoch == 0 {
                    return Err(PatchError::InvalidField { field: "epoch" });
                }
                Ok(())
            }
        }
    }
}

/// Exclusive migration fence token returned by [`DurableRetiredFloorAnchor::begin_migration_fence`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorAnchorMigrationFence {
    /// Validated identity of the fenced source anchor.
    pub source_anchor_id: String,
    /// Validated identity of the migration destination anchor.
    pub destination_anchor_id: String,
    /// Strictly positive monotonic migration epoch identifying this fence.
    pub migration_epoch: u64,
}

impl FloorAnchorMigrationFence {
    /// Validate structural invariants of this migration fence token.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if either anchor identifier is invalid, both
    /// identifiers match, or `migration_epoch` is zero.
    pub fn validate(&self) -> Result<(), PatchError> {
        validate_floor_anchor_id(&self.source_anchor_id)?;
        validate_floor_anchor_id(&self.destination_anchor_id)?;
        if self.source_anchor_id == self.destination_anchor_id {
            return Err(PatchError::InvalidField { field: "anchor_id" });
        }
        if self.migration_epoch == 0 {
            return Err(PatchError::InvalidField { field: "epoch" });
        }
        Ok(())
    }
}

/// External monotonic durable floor anchor storing confirmed reclaimed-watermark continuity
/// floors offloaded from bounded in-memory [`EndpointExecutionLedger`] capacity while preserving
/// cryptographic checkpoint continuity and archive regression detection within configured
/// per-tenant verified floor bounds ([`EndpointExecutionLedger::max_anchor_floors_per_tenant`]).
///
/// Implementations must persist sealed floors, monotonic per-tenant generations, and cumulative
/// hash-chained [`DurableFloorAnchorCheckpoint`] history in durable transactional storage so
/// restarts and anchor replacements fail closed against unrelated, stale, or tampered backends.
///
/// # Verification and Trust Boundary
///
/// [`EndpointExecutionLedger`] independently verifies anchor identity, structural validity,
/// monotonic generation progression, genesis (`generation == 1`) and immediate-successor
/// (`generation == prev + 1`) cumulative `history_digest` recomputation via
/// [`compute_floor_anchor_history_digest`], complete exported floor-map digests via
/// [`compute_floor_anchor_state_digest`], and exact agreement between runtime
/// [`Self::anchored_floor`] responses and the digest-verified exported tenant floor map.
///
/// When concurrent external seals advance a tenant by more than one generation
/// (`generation > prev + 1`), continuity across the skipped intermediate generations relies on
/// [`Self::verify_checkpoint_continuity`] backed by an authenticated, durable, append-only
/// transactional anchor store (an unauthenticated hash chain alone cannot defeat a malicious
/// backend that rewrites both its checkpoint head and exported map simultaneously).
pub trait DurableRetiredFloorAnchor: Send + Sync {
    /// Stable unique identifier of this durable anchor instance.
    fn anchor_id(&self) -> &str;

    /// Return the current cryptographic checkpoint for `tenant_id`, or `None` if nothing has been
    /// sealed yet for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if the anchor cannot be queried; callers fail closed.
    fn anchor_checkpoint(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError>;

    /// Verify that `expected` is an authentic ancestor (or the exact current head) on this
    /// anchor's hash-chained checkpoint history for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if the anchor cannot be queried; callers fail closed.
    fn verify_checkpoint_continuity(
        &self,
        tenant_id: &TenantId,
        expected: &DurableFloorAnchorCheckpoint,
    ) -> Result<bool, PatchError>;

    /// Return the durably sealed continuity floor for `(tenant_id, campaign_id)`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if the anchor cannot be queried; callers fail closed.
    fn anchored_floor(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<Option<u64>, PatchError>;

    /// Atomically export the current [`DurableFloorAnchorCheckpoint`] together with the complete
    /// sorted `(campaign_id, floor)` map for `tenant_id`, or `None` if nothing has been sealed yet.
    ///
    /// Callers recompute [`compute_floor_anchor_state_digest`] over the returned map and verify it
    /// against `checkpoint.floors_state_digest` before accepting anchor replacement or migration.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if the anchor cannot be queried; callers fail closed.
    fn export_tenant_floors(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<ExportedTenantFloors>, PatchError>;

    /// Return the set of all tenants currently sealed in this durable floor anchor.
    ///
    /// Used during [`EndpointExecutionLedger::migrate_durable_floor_anchor`] so tenants sealed by
    /// external instances or not yet observed locally are also exported, verified, and migrated
    /// before cutover.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if the anchor cannot be queried; callers fail closed.
    fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError>;

    /// Atomically seal `(campaign_id, floor)` continuity floors for `tenant_id` (taking
    /// `max(existing, floor)` per key) and return the strictly incremented, hash-chained
    /// [`DurableFloorAnchorCheckpoint`].
    ///
    /// Implementations must reject all seals fail-closed whenever [`Self::migration_fence_state`]
    /// is [`FloorAnchorMigrationState::Migrating`] or [`FloorAnchorMigrationState::Migrated`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if validation fails, capacity or generation bounds are exceeded,
    /// the anchor is fenced or migrated, or durable persistence fails.
    fn seal_reclaimed_floors(
        &self,
        tenant_id: &TenantId,
        entries: &[(String, u64)],
    ) -> Result<DurableFloorAnchorCheckpoint, PatchError>;

    /// Return the current durable source-wide [`FloorAnchorMigrationState`] of this anchor.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if the anchor cannot be queried; callers fail closed.
    fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError>;

    /// Atomically acquire an exclusive source-wide migration fence targeting
    /// `destination_anchor_id`, blocking all concurrent [`Self::seal_reclaimed_floors`] mutations
    /// across all tenants (existing and newly introduced) and any competing migration attempt.
    ///
    /// Implementations must persist this fence durably and advance `migration_epoch` monotonically
    /// across attempts so aborted fence tokens cannot be replayed.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if `destination_anchor_id` is invalid or matches [`Self::anchor_id`],
    /// the anchor is already fenced or migrated, the migration epoch is exhausted, or durable
    /// persistence fails.
    fn begin_migration_fence(
        &self,
        destination_anchor_id: &str,
    ) -> Result<FloorAnchorMigrationFence, PatchError>;

    /// Atomically commit an active migration fence matching `fence`, permanently transitioning
    /// this anchor to [`FloorAnchorMigrationState::Migrated`] so stale holders can never
    /// acknowledge uncovered writes after cutover.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if `fence` is invalid, does not match the active migration fence,
    /// or durable persistence fails.
    fn commit_migration_fence(&self, fence: &FloorAnchorMigrationFence) -> Result<(), PatchError>;

    /// Atomically release an uncommitted migration fence matching `fence`, returning this anchor
    /// to [`FloorAnchorMigrationState::Active`] after a failed migration attempt before cutover.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if `fence` is invalid, does not match an uncommitted active fence,
    /// or durable persistence fails.
    fn abort_migration_fence(&self, fence: &FloorAnchorMigrationFence) -> Result<(), PatchError>;
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
struct InMemoryFloorAnchorState {
    anchor_id: String,
    max_floors: usize,
    max_history_per_tenant: usize,
    checkpoints: BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
    history: BTreeMap<TenantId, VecDeque<DurableFloorAnchorCheckpoint>>,
    floors: BTreeMap<(TenantId, String), u64>,
    migration_state: FloorAnchorMigrationState,
    next_migration_epoch: u64,
}

/// Non-durable, bounded in-memory test-support implementation of [`DurableRetiredFloorAnchor`].
///
/// **Not for production use:** all sealed floors and checkpoints reside strictly in process memory
/// and are lost on restart. Production deployments must implement [`DurableRetiredFloorAnchor`]
/// backed by durable transactional storage.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct InMemoryDurableRetiredFloorAnchor {
    anchor_id: String,
    state: RwLock<InMemoryFloorAnchorState>,
}

#[cfg(any(test, feature = "test-support"))]
impl Default for InMemoryDurableRetiredFloorAnchor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl InMemoryDurableRetiredFloorAnchor {
    /// Construct an empty non-durable test-support anchor with default identity
    /// `"in-memory-test-anchor"`, capacity [`DEFAULT_MAX_IN_MEMORY_ANCHOR_FLOORS`], and
    /// per-tenant checkpoint history bound [`MAX_IN_MEMORY_ANCHOR_CHECKPOINT_HISTORY_PER_TENANT`].
    #[must_use]
    pub fn new() -> Self {
        let anchor_id = String::from("in-memory-test-anchor");
        Self {
            anchor_id: anchor_id.clone(),
            state: RwLock::new(InMemoryFloorAnchorState {
                anchor_id,
                max_floors: DEFAULT_MAX_IN_MEMORY_ANCHOR_FLOORS,
                max_history_per_tenant: MAX_IN_MEMORY_ANCHOR_CHECKPOINT_HISTORY_PER_TENANT,
                checkpoints: BTreeMap::new(),
                history: BTreeMap::new(),
                floors: BTreeMap::new(),
                migration_state: FloorAnchorMigrationState::Active,
                next_migration_epoch: 1,
            }),
        }
    }

    /// Construct an empty non-durable test-support anchor with an explicit validated `anchor_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `anchor_id` fails [`validate_floor_anchor_id`].
    pub fn with_anchor_id(anchor_id: impl Into<String>) -> Result<Self, PatchError> {
        Self::with_limits(
            anchor_id,
            DEFAULT_MAX_IN_MEMORY_ANCHOR_FLOORS,
            MAX_IN_MEMORY_ANCHOR_CHECKPOINT_HISTORY_PER_TENANT,
        )
    }

    /// Construct an empty non-durable test-support anchor with explicit identity, total floor
    /// capacity, and per-tenant checkpoint history depth bounds.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `anchor_id` is invalid or either bound is zero.
    pub fn with_limits(
        anchor_id: impl Into<String>,
        max_floors: usize,
        max_history_per_tenant: usize,
    ) -> Result<Self, PatchError> {
        let anchor_id = anchor_id.into();
        validate_floor_anchor_id(&anchor_id)?;
        if max_floors == 0 || max_history_per_tenant == 0 {
            return Err(PatchError::InvalidField {
                field: "max_entries",
            });
        }
        Ok(Self {
            anchor_id: anchor_id.clone(),
            state: RwLock::new(InMemoryFloorAnchorState {
                anchor_id,
                max_floors,
                max_history_per_tenant,
                checkpoints: BTreeMap::new(),
                history: BTreeMap::new(),
                floors: BTreeMap::new(),
                migration_state: FloorAnchorMigrationState::Active,
                next_migration_epoch: 1,
            }),
        })
    }

    /// Return the total number of distinct `(tenant_id, campaign_id)` floors currently sealed.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RetiredCampaignArchiveFailed`] if the internal lock is poisoned.
    pub fn floor_count(&self) -> Result<usize, PatchError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor lock poisoned",
            })?;
        Ok(guard.floors.len())
    }
}

#[cfg(any(test, feature = "test-support"))]
impl DurableRetiredFloorAnchor for InMemoryDurableRetiredFloorAnchor {
    fn anchor_id(&self) -> &str {
        &self.anchor_id
    }

    fn anchor_checkpoint(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor lock poisoned",
            })?;
        Ok(guard.checkpoints.get(tenant_id).cloned())
    }

    fn verify_checkpoint_continuity(
        &self,
        tenant_id: &TenantId,
        expected: &DurableFloorAnchorCheckpoint,
    ) -> Result<bool, PatchError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor lock poisoned",
            })?;
        Ok(guard
            .history
            .get(tenant_id)
            .is_some_and(|entries| entries.iter().any(|cp| cp == expected)))
    }

    fn anchored_floor(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<Option<u64>, PatchError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor lock poisoned",
            })?;
        Ok(guard
            .floors
            .get(&(tenant_id.clone(), campaign_id.to_owned()))
            .copied())
    }

    fn export_tenant_floors(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<ExportedTenantFloors>, PatchError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor lock poisoned",
            })?;
        let Some(cp) = guard.checkpoints.get(tenant_id).cloned() else {
            return Ok(None);
        };
        let mut tenant_floors = BTreeMap::new();
        for ((t, cid), &floor) in &guard.floors {
            if t == tenant_id {
                tenant_floors.insert(cid.clone(), floor);
            }
        }
        Ok(Some((cp, tenant_floors)))
    }

    fn list_sealed_tenants(&self) -> Result<BTreeSet<TenantId>, PatchError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor lock poisoned",
            })?;
        Ok(guard.checkpoints.keys().cloned().collect())
    }

    fn seal_reclaimed_floors(
        &self,
        tenant_id: &TenantId,
        entries: &[(String, u64)],
    ) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
        if entries.is_empty() {
            return Err(PatchError::InvalidField {
                field: "reclaimed_watermarks",
            });
        }
        if entries.len() > MAX_IN_MEMORY_ANCHOR_SEAL_BATCH {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: MAX_IN_MEMORY_ANCHOR_SEAL_BATCH,
            });
        }
        let mut coalesced: BTreeMap<String, u64> = BTreeMap::new();
        for (campaign_id, floor) in entries {
            validate_campaign_id(campaign_id)?;
            if *floor == 0 {
                return Err(PatchError::InvalidField { field: "revision" });
            }
            coalesced
                .entry(campaign_id.clone())
                .and_modify(|existing| *existing = (*existing).max(*floor))
                .or_insert(*floor);
        }
        let mut guard =
            self.state
                .write()
                .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor lock poisoned",
                })?;
        match &guard.migration_state {
            FloorAnchorMigrationState::Active => {}
            FloorAnchorMigrationState::Migrating { .. } => {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor is fenced for migration",
                });
            }
            FloorAnchorMigrationState::Migrated { .. } => {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor has been migrated to a successor anchor",
                });
            }
        }
        let new_keys = coalesced
            .keys()
            .filter(|cid| {
                !guard
                    .floors
                    .contains_key(&(tenant_id.clone(), (*cid).clone()))
            })
            .count();
        if guard.floors.len().saturating_add(new_keys) > guard.max_floors {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: guard.max_floors,
            });
        }

        let prev_cp = guard.checkpoints.get(tenant_id).cloned();
        let current_gen = prev_cp.as_ref().map_or(0, |cp| cp.generation);
        let next_gen =
            current_gen
                .checked_add(1)
                .ok_or(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor generation exhausted",
                })?;

        let mut candidate_tenant_floors = BTreeMap::new();
        for ((t, cid), &floor) in &guard.floors {
            if t == tenant_id {
                candidate_tenant_floors.insert(cid.clone(), floor);
            }
        }
        for (campaign_id, &floor) in &coalesced {
            candidate_tenant_floors
                .entry(campaign_id.clone())
                .and_modify(|existing| *existing = (*existing).max(floor))
                .or_insert(floor);
        }
        let floors_state_digest =
            compute_floor_anchor_state_digest(tenant_id, &candidate_tenant_floors)?;
        let history_digest = compute_floor_anchor_history_digest(
            &guard.anchor_id,
            tenant_id,
            next_gen,
            prev_cp.as_ref().map(|cp| &cp.history_digest),
            &floors_state_digest,
        )?;
        let next_cp = DurableFloorAnchorCheckpoint {
            anchor_id: guard.anchor_id.clone(),
            generation: next_gen,
            history_digest,
            floors_state_digest,
        };

        for (campaign_id, floor) in coalesced {
            let key = (tenant_id.clone(), campaign_id);
            guard
                .floors
                .entry(key)
                .and_modify(|existing| *existing = (*existing).max(floor))
                .or_insert(floor);
        }
        guard.checkpoints.insert(tenant_id.clone(), next_cp.clone());
        let max_history = guard.max_history_per_tenant;
        let hist = guard.history.entry(tenant_id.clone()).or_default();
        if hist.len() >= max_history {
            let _ = hist.pop_front();
        }
        hist.push_back(next_cp.clone());
        Ok(next_cp)
    }

    fn migration_fence_state(&self) -> Result<FloorAnchorMigrationState, PatchError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor lock poisoned",
            })?;
        Ok(guard.migration_state.clone())
    }

    fn begin_migration_fence(
        &self,
        destination_anchor_id: &str,
    ) -> Result<FloorAnchorMigrationFence, PatchError> {
        validate_floor_anchor_id(destination_anchor_id)?;
        if destination_anchor_id == self.anchor_id {
            return Err(PatchError::InvalidField { field: "anchor_id" });
        }
        let mut guard =
            self.state
                .write()
                .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor lock poisoned",
                })?;
        match &guard.migration_state {
            FloorAnchorMigrationState::Active => {}
            FloorAnchorMigrationState::Migrating { .. } => {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor is already fenced for migration",
                });
            }
            FloorAnchorMigrationState::Migrated { .. } => {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor has already been migrated",
                });
            }
        }
        let epoch = guard.next_migration_epoch;
        guard.next_migration_epoch =
            epoch
                .checked_add(1)
                .ok_or(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor migration epoch exhausted",
                })?;
        guard.migration_state = FloorAnchorMigrationState::Migrating {
            destination_anchor_id: destination_anchor_id.to_owned(),
            migration_epoch: epoch,
        };
        Ok(FloorAnchorMigrationFence {
            source_anchor_id: guard.anchor_id.clone(),
            destination_anchor_id: destination_anchor_id.to_owned(),
            migration_epoch: epoch,
        })
    }

    fn commit_migration_fence(&self, fence: &FloorAnchorMigrationFence) -> Result<(), PatchError> {
        fence.validate()?;
        let mut guard =
            self.state
                .write()
                .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor lock poisoned",
                })?;
        if fence.source_anchor_id != guard.anchor_id {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor migration fence source mismatch",
            });
        }
        match &guard.migration_state {
            FloorAnchorMigrationState::Migrating {
                destination_anchor_id,
                migration_epoch,
            } if *destination_anchor_id == fence.destination_anchor_id
                && *migration_epoch == fence.migration_epoch =>
            {
                guard.migration_state = FloorAnchorMigrationState::Migrated {
                    destination_anchor_id: fence.destination_anchor_id.clone(),
                    migration_epoch: fence.migration_epoch,
                };
                Ok(())
            }
            _ => Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor migration fence mismatch on commit",
            }),
        }
    }

    fn abort_migration_fence(&self, fence: &FloorAnchorMigrationFence) -> Result<(), PatchError> {
        fence.validate()?;
        let mut guard =
            self.state
                .write()
                .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor lock poisoned",
                })?;
        if fence.source_anchor_id != guard.anchor_id {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor migration fence source mismatch",
            });
        }
        match &guard.migration_state {
            FloorAnchorMigrationState::Migrating {
                destination_anchor_id,
                migration_epoch,
            } if *destination_anchor_id == fence.destination_anchor_id
                && *migration_epoch == fence.migration_epoch =>
            {
                guard.migration_state = FloorAnchorMigrationState::Active;
                Ok(())
            }
            _ => Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor migration fence mismatch on abort",
            }),
        }
    }
}

struct ActiveMigrationFenceGuard<'a> {
    source_anchor: &'a dyn DurableRetiredFloorAnchor,
    fence: Option<FloorAnchorMigrationFence>,
}

impl<'a> ActiveMigrationFenceGuard<'a> {
    fn acquire(
        source_anchor: &'a dyn DurableRetiredFloorAnchor,
        destination_anchor_id: &str,
    ) -> Result<Self, PatchError> {
        let fence = source_anchor
            .begin_migration_fence(destination_anchor_id)
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor failed to acquire migration fence",
            })?;
        if fence.validate().is_err()
            || fence.source_anchor_id != source_anchor.anchor_id()
            || fence.destination_anchor_id != destination_anchor_id
        {
            let abort_ok = source_anchor.abort_migration_fence(&fence).is_ok()
                || source_anchor
                    .migration_fence_state()
                    .is_ok_and(|state| state == FloorAnchorMigrationState::Active);
            if !abort_ok {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "source durable retired floor anchor returned invalid migration fence and abort cleanup failed",
                });
            }
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor returned invalid migration fence",
            });
        }
        let guard = Self {
            source_anchor,
            fence: Some(fence),
        };
        if let Err(err) = guard.verify_still_fenced() {
            let abort_ok = guard.abort_explicit().is_ok()
                || source_anchor
                    .migration_fence_state()
                    .is_ok_and(|state| state == FloorAnchorMigrationState::Active);
            if !abort_ok {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "source durable retired floor anchor failed migration fence verification and abort cleanup failed",
                });
            }
            return Err(err);
        }
        Ok(guard)
    }

    fn resume(
        source_anchor: &'a dyn DurableRetiredFloorAnchor,
        destination_anchor_id: String,
        migration_epoch: u64,
    ) -> Result<Self, PatchError> {
        let fence = FloorAnchorMigrationFence {
            source_anchor_id: source_anchor.anchor_id().to_owned(),
            destination_anchor_id,
            migration_epoch,
        };
        if fence.validate().is_err() {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor reported invalid migration fence for recovery",
            });
        }
        let guard = Self {
            source_anchor,
            fence: Some(fence),
        };
        guard.verify_still_fenced()?;
        Ok(guard)
    }

    fn verify_still_fenced(&self) -> Result<(), PatchError> {
        let Some(fence) = self.fence.as_ref() else {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor migration fence already released",
            });
        };
        let state = self.source_anchor.migration_fence_state().map_err(|_| {
            PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor migration state lookup failed",
            }
        })?;
        let expected = FloorAnchorMigrationState::Migrating {
            destination_anchor_id: fence.destination_anchor_id.clone(),
            migration_epoch: fence.migration_epoch,
        };
        if state != expected {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor did not enforce active migration fence",
            });
        }
        Ok(())
    }

    fn abort_explicit(mut self) -> Result<(), PatchError> {
        let Some(fence) = self.fence.take() else {
            return Ok(());
        };
        self.source_anchor
            .abort_migration_fence(&fence)
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor failed to abort migration fence",
            })?;
        let post_abort_state = self.source_anchor.migration_fence_state().map_err(|_| {
            PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor migration state lookup failed after abort",
            }
        })?;
        if post_abort_state != FloorAnchorMigrationState::Active {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor did not return to active state after migration abort",
            });
        }
        Ok(())
    }

    fn commit(mut self) -> Result<(), PatchError> {
        if let Err(err) = self.verify_still_fenced() {
            if self.abort_explicit().is_err() {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "source durable retired floor anchor failed pre-commit fence check and abort cleanup failed",
                });
            }
            return Err(err);
        }
        let Some(fence) = self.fence.take() else {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor migration fence missing on commit",
            });
        };
        if self.source_anchor.commit_migration_fence(&fence).is_err() {
            let abort_ok = self.source_anchor.abort_migration_fence(&fence).is_ok()
                && self
                    .source_anchor
                    .migration_fence_state()
                    .is_ok_and(|state| state == FloorAnchorMigrationState::Active);
            if !abort_ok {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "source durable retired floor anchor failed to commit migration fence and abort cleanup failed",
                });
            }
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor failed to commit migration fence",
            });
        }
        let committed_state = self.source_anchor.migration_fence_state().map_err(|_| {
            PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor migration state lookup failed after commit",
            }
        })?;
        let expected = FloorAnchorMigrationState::Migrated {
            destination_anchor_id: fence.destination_anchor_id,
            migration_epoch: fence.migration_epoch,
        };
        if committed_state != expected {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor did not persist migrated fence state",
            });
        }
        Ok(())
    }
}

impl Drop for ActiveMigrationFenceGuard<'_> {
    fn drop(&mut self) {
        if let Some(fence) = self.fence.take() {
            // Best-effort panic-unwind cleanup only; normal error paths call `abort_explicit()`.
            let _ = self.source_anchor.abort_migration_fence(&fence);
        }
    }
}

fn verify_checkpoint_step_digest(
    tenant_id: &TenantId,
    previous: Option<&DurableFloorAnchorCheckpoint>,
    candidate: &DurableFloorAnchorCheckpoint,
) -> Result<(), PatchError> {
    if candidate.validate().is_err() {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor reported invalid checkpoint",
        });
    }
    if candidate.generation == 1 {
        let expected_history = compute_floor_anchor_history_digest(
            &candidate.anchor_id,
            tenant_id,
            1,
            None,
            &candidate.floors_state_digest,
        )
        .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor genesis history digest computation failed",
        })?;
        if candidate.history_digest != expected_history {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor genesis history digest mismatch",
            });
        }
        return Ok(());
    }
    if let Some(prev) = previous {
        let Some(expected_next_gen) = prev.generation.checked_add(1) else {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor generation overflow",
            });
        };
        if candidate.generation == expected_next_gen {
            let expected_history = compute_floor_anchor_history_digest(
                &candidate.anchor_id,
                tenant_id,
                expected_next_gen,
                Some(&prev.history_digest),
                &candidate.floors_state_digest,
            )
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor successor history digest computation failed",
            })?;
            if candidate.history_digest != expected_history {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor successor history digest mismatch",
                });
            }
        }
    }
    Ok(())
}

fn verify_anchor_against_expected_checkpoint(
    anchor: &dyn DurableRetiredFloorAnchor,
    tenant_id: &TenantId,
    expected: &DurableFloorAnchorCheckpoint,
) -> Result<DurableFloorAnchorCheckpoint, PatchError> {
    let anchor_id = anchor.anchor_id();
    if validate_floor_anchor_id(anchor_id).is_err() {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor reported invalid anchor identity",
        });
    }
    if anchor_id != expected.anchor_id {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor identity mismatch; use explicit migration",
        });
    }
    let actual_opt = anchor.anchor_checkpoint(tenant_id).map_err(|_| {
        PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor checkpoint lookup failed",
        }
    })?;
    let Some(actual) = actual_opt else {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor missing expected tenant checkpoint",
        });
    };
    if actual.validate().is_err() || actual.anchor_id != expected.anchor_id {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor reported invalid or mismatched checkpoint",
        });
    }
    if actual.generation < expected.generation {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor regressed below sealed generation",
        });
    }
    if actual.generation == expected.generation && actual != *expected {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor checkpoint digest mismatch at sealed generation",
        });
    }
    verify_checkpoint_step_digest(tenant_id, Some(expected), &actual)?;
    let continuous = anchor
        .verify_checkpoint_continuity(tenant_id, expected)
        .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor continuity verification failed",
        })?;
    if !continuous {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor failed checkpoint continuity proof",
        });
    }
    Ok(actual)
}

fn verify_exported_tenant_floors(
    anchor: &dyn DurableRetiredFloorAnchor,
    tenant_id: &TenantId,
    expected_cp: &DurableFloorAnchorCheckpoint,
    max_floors_per_tenant: usize,
) -> Result<ExportedTenantFloors, PatchError> {
    let exported_opt = anchor.export_tenant_floors(tenant_id).map_err(|_| {
        PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor export failed",
        }
    })?;
    let Some((exported_cp, floors)) = exported_opt else {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor missing exported floors for sealed tenant",
        });
    };
    if exported_cp.validate().is_err() || exported_cp.anchor_id != expected_cp.anchor_id {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor exported invalid or mismatched checkpoint",
        });
    }
    if exported_cp.generation < expected_cp.generation {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor exported checkpoint regressed below sealed generation",
        });
    }
    if exported_cp.generation == expected_cp.generation && exported_cp != *expected_cp {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor exported checkpoint digest mismatch",
        });
    }
    verify_checkpoint_step_digest(tenant_id, Some(expected_cp), &exported_cp)?;
    let continuous = anchor
        .verify_checkpoint_continuity(tenant_id, expected_cp)
        .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor export continuity verification failed",
        })?;
    if !continuous {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor exported state failed checkpoint continuity proof",
        });
    }
    if floors.len() > max_floors_per_tenant {
        return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
            max_entries_per_tenant: max_floors_per_tenant,
        });
    }
    let computed_state_digest =
        compute_floor_anchor_state_digest(tenant_id, &floors).map_err(|_| {
            PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor exported invalid floor entries",
            }
        })?;
    if computed_state_digest != exported_cp.floors_state_digest {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor exported floor state digest mismatch",
        });
    }
    Ok((exported_cp, floors))
}

#[derive(Debug, Clone)]
pub(super) struct VerifiedAnchorFloorCacheEntry {
    checkpoint: DurableFloorAnchorCheckpoint,
    floors: BTreeMap<String, u64>,
}

pub(super) fn merge_expected_anchor_checkpoint(
    pinned: Option<&DurableFloorAnchorCheckpoint>,
    observed: Option<&DurableFloorAnchorCheckpoint>,
) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
    match (pinned, observed) {
        (None, None) => Ok(None),
        (Some(cp), None) | (None, Some(cp)) => Ok(Some(cp.clone())),
        (Some(a), Some(b)) => {
            if a.anchor_id != b.anchor_id {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor identity mismatch between pinned and observed checkpoints",
                });
            }
            match a.generation.cmp(&b.generation) {
                core::cmp::Ordering::Equal if a != b => {
                    Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "durable retired floor anchor checkpoint diverged between pinned and observed state",
                    })
                }
                core::cmp::Ordering::Equal | core::cmp::Ordering::Greater => Ok(Some(a.clone())),
                core::cmp::Ordering::Less => Ok(Some(b.clone())),
            }
        }
    }
}

fn validate_checkpoint_not_regressed(
    existing: &DurableFloorAnchorCheckpoint,
    incoming: &DurableFloorAnchorCheckpoint,
) -> Result<(), PatchError> {
    if existing.anchor_id != incoming.anchor_id {
        return Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor identity mismatch against tracked checkpoint",
        });
    }
    match incoming.generation.cmp(&existing.generation) {
        core::cmp::Ordering::Less => Err(PatchError::RetiredCampaignArchiveFailed {
            reason: "durable retired floor anchor checkpoint regressed below tracked generation",
        }),
        core::cmp::Ordering::Equal if existing != incoming => {
            Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor checkpoint diverged at equal generation",
            })
        }
        core::cmp::Ordering::Equal | core::cmp::Ordering::Greater => Ok(()),
    }
}

fn union_tenant_count(
    pinned: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
    observed: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
    extra: &[&TenantId],
) -> usize {
    let observed_only = observed
        .keys()
        .filter(|tenant_id| !pinned.contains_key(*tenant_id))
        .count();
    let mut extra_unique = BTreeSet::new();
    for &tenant_id in extra {
        if !pinned.contains_key(tenant_id) && !observed.contains_key(tenant_id) {
            extra_unique.insert(tenant_id);
        }
    }
    pinned
        .len()
        .saturating_add(observed_only)
        .saturating_add(extra_unique.len())
}

/// Thread-safe, bounded cache of cryptographically verified tenant floor exports, persistent
/// monotonic per-key floor baselines, and monotonic read-observed anchor checkpoints keyed by
/// [`TenantId`].
///
/// Every retirement check still obtains and validates the anchor's live checkpoint and live
/// per-key floor; a cached floor map is consulted **only** when the live checkpoint equals the
/// exact cached [`DurableFloorAnchorCheckpoint`] across all fields (`anchor_id`, `generation`,
/// `floors_state_digest`, and `history_digest`) and the live point-read agrees with the verified
/// floor committed by `floors_state_digest`.
///
/// Monotonic `observed_checkpoints` share a single unified tenant-cardinality ceiling
/// (`|keys(pinned) ∪ keys(observed)| <= max_anchored_tenants`) with pinned checkpoints, never
/// evict or silently drop observed tenants under capacity pressure (failing closed instead), and
/// fail closed on any mutex poisoning across reads and writes.
///
/// `verified_floor_baselines` retains the highest previously verified floor for every
/// `(tenant_id, campaign_id)` observed from the attached anchor so a malicious or corrupted anchor
/// that advances `generation` with a valid checkpoint chain while silently dropping or lowering a
/// previously verified continuity floor is rejected fail-closed.
pub(super) struct VerifiedAnchorFloorCache {
    observed_checkpoints: Mutex<BTreeMap<TenantId, DurableFloorAnchorCheckpoint>>,
    verified_floor_baselines: Mutex<BTreeMap<TenantId, BTreeMap<String, u64>>>,
    entries: Mutex<BTreeMap<TenantId, VerifiedAnchorFloorCacheEntry>>,
}

fn check_floors_against_baseline(
    existing_baseline: &BTreeMap<String, u64>,
    candidate_floors: &BTreeMap<String, u64>,
) -> Result<(), PatchError> {
    for (campaign_id, &prev_floor) in existing_baseline {
        if !candidate_floors
            .get(campaign_id)
            .is_some_and(|&new_floor| new_floor >= prev_floor)
        {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor dropped or regressed a previously verified continuity floor across generations",
            });
        }
    }
    Ok(())
}

fn merge_floors_into_baseline(
    target: &mut BTreeMap<String, u64>,
    verified_floors: &BTreeMap<String, u64>,
) {
    for (campaign_id, &floor) in verified_floors {
        target
            .entry(campaign_id.clone())
            .and_modify(|existing| *existing = (*existing).max(floor))
            .or_insert(floor);
    }
}

fn merged_baseline_len(
    existing: Option<&BTreeMap<String, u64>>,
    incoming: &BTreeMap<String, u64>,
) -> usize {
    match existing {
        None => incoming.len(),
        Some(base) => base.len().saturating_add(
            incoming
                .keys()
                .filter(|campaign_id| !base.contains_key(*campaign_id))
                .count(),
        ),
    }
}

impl VerifiedAnchorFloorCache {
    pub(super) const fn new() -> Self {
        Self {
            observed_checkpoints: Mutex::new(BTreeMap::new()),
            verified_floor_baselines: Mutex::new(BTreeMap::new()),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn clear_floor_entries(&self) -> Result<(), PatchError> {
        let mut guard = self.lock_entries()?;
        guard.clear();
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn clear_all(&self) -> Result<(), PatchError> {
        let mut observed_guard = self.lock_observed()?;
        let mut baselines_guard = self.lock_baselines()?;
        let mut entries_guard = self.lock_entries()?;
        entries_guard.clear();
        baselines_guard.clear();
        observed_guard.clear();
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn observed_len(&self) -> Result<usize, PatchError> {
        let guard = self.lock_observed()?;
        Ok(guard.len())
    }

    #[cfg(test)]
    pub(super) fn baseline_len_for_tenant(
        &self,
        tenant_id: &TenantId,
    ) -> Result<usize, PatchError> {
        let guard = self.lock_baselines()?;
        Ok(guard.get(tenant_id).map_or(0, BTreeMap::len))
    }

    #[cfg(test)]
    pub(super) fn cached_floor_len_for_tenant(
        &self,
        tenant_id: &TenantId,
    ) -> Result<usize, PatchError> {
        let guard = self.lock_entries()?;
        Ok(guard.get(tenant_id).map_or(0, |entry| entry.floors.len()))
    }

    #[cfg(test)]
    pub(super) fn try_snapshot(&self) -> Result<Self, PatchError> {
        let observed_guard = self.lock_observed()?;
        let baselines_guard = self.lock_baselines()?;
        let _entries_guard = self.lock_entries()?;
        Ok(Self {
            observed_checkpoints: Mutex::new(observed_guard.clone()),
            verified_floor_baselines: Mutex::new(baselines_guard.clone()),
            entries: Mutex::new(BTreeMap::new()),
        })
    }

    #[cfg(test)]
    pub(super) const fn observed_checkpoints_for_test(
        &self,
    ) -> &Mutex<BTreeMap<TenantId, DurableFloorAnchorCheckpoint>> {
        &self.observed_checkpoints
    }

    #[cfg(test)]
    pub(super) const fn verified_floor_baselines_for_test(
        &self,
    ) -> &Mutex<BTreeMap<TenantId, BTreeMap<String, u64>>> {
        &self.verified_floor_baselines
    }

    #[cfg(test)]
    pub(super) const fn entries_for_test(
        &self,
    ) -> &Mutex<BTreeMap<TenantId, VerifiedAnchorFloorCacheEntry>> {
        &self.entries
    }

    fn lock_observed(
        &self,
    ) -> Result<
        std::sync::MutexGuard<'_, BTreeMap<TenantId, DurableFloorAnchorCheckpoint>>,
        PatchError,
    > {
        self.observed_checkpoints
            .lock()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "verified anchor floor cache lock poisoned",
            })
    }

    fn lock_baselines(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, TenantFloorBaselines>, PatchError> {
        self.verified_floor_baselines
            .lock()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "verified anchor floor cache lock poisoned",
            })
    }

    fn lock_entries(
        &self,
    ) -> Result<
        std::sync::MutexGuard<'_, BTreeMap<TenantId, VerifiedAnchorFloorCacheEntry>>,
        PatchError,
    > {
        self.entries
            .lock()
            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                reason: "verified anchor floor cache lock poisoned",
            })
    }

    pub(super) fn tracked_tenant_count(
        &self,
        pinned: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
    ) -> Result<usize, PatchError> {
        let guard = self.lock_observed()?;
        Ok(union_tenant_count(pinned, &guard, &[]))
    }

    pub(super) fn tracked_tenant_count_with_extra(
        &self,
        pinned: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
        extra: &[&TenantId],
    ) -> Result<usize, PatchError> {
        let guard = self.lock_observed()?;
        Ok(union_tenant_count(pinned, &guard, extra))
    }

    pub(super) fn max_tracked_floors_per_tenant(&self) -> Result<usize, PatchError> {
        let baselines_guard = self.lock_baselines()?;
        Ok(baselines_guard
            .values()
            .map(BTreeMap::len)
            .max()
            .unwrap_or(0))
    }

    pub(super) fn projected_tenant_floor_count(
        &self,
        tenant_id: &TenantId,
        incoming: &BTreeMap<String, u64>,
    ) -> Result<usize, PatchError> {
        let baselines_guard = self.lock_baselines()?;
        Ok(merged_baseline_len(
            baselines_guard.get(tenant_id),
            incoming,
        ))
    }

    pub(super) fn observed_checkpoint(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<DurableFloorAnchorCheckpoint>, PatchError> {
        let guard = self.lock_observed()?;
        Ok(guard.get(tenant_id).cloned())
    }

    pub(super) fn all_observed_checkpoints(
        &self,
    ) -> Result<BTreeMap<TenantId, DurableFloorAnchorCheckpoint>, PatchError> {
        let guard = self.lock_observed()?;
        Ok(guard.clone())
    }

    pub(super) fn verify_floor_baselines(
        &self,
        tenant_id: &TenantId,
        candidate_floors: &BTreeMap<String, u64>,
    ) -> Result<(), PatchError> {
        let baselines_guard = self.lock_baselines()?;
        if let Some(existing) = baselines_guard.get(tenant_id) {
            check_floors_against_baseline(existing, candidate_floors)?;
        }
        Ok(())
    }

    pub(super) fn verify_and_record_floor_baselines_batch(
        &self,
        batch: &BTreeMap<TenantId, BTreeMap<String, u64>>,
        max_floors_per_tenant: usize,
    ) -> Result<(), PatchError> {
        let mut baselines_guard = self.lock_baselines()?;
        for (tenant_id, candidate_floors) in batch {
            if candidate_floors.len() > max_floors_per_tenant {
                return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                    max_entries_per_tenant: max_floors_per_tenant,
                });
            }
            if let Some(existing) = baselines_guard.get(tenant_id) {
                check_floors_against_baseline(existing, candidate_floors)?;
            }
        }
        for (tenant_id, verified_floors) in batch {
            let entry = baselines_guard.entry(tenant_id.clone()).or_default();
            merge_floors_into_baseline(entry, verified_floors);
        }
        Ok(())
    }

    pub(super) fn observe_verified_checkpoint(
        &self,
        tenant_id: &TenantId,
        checkpoint: DurableFloorAnchorCheckpoint,
        pinned: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
        max_entries: usize,
    ) -> Result<(), PatchError> {
        let mut guard = self.lock_observed()?;
        if let Some(pinned_cp) = pinned.get(tenant_id) {
            validate_checkpoint_not_regressed(pinned_cp, &checkpoint)?;
        }
        if let Some(existing) = guard.get(tenant_id) {
            validate_checkpoint_not_regressed(existing, &checkpoint)?;
        }
        let tracked = union_tenant_count(pinned, &guard, &[tenant_id]);
        if max_entries == 0 || tracked > max_entries {
            return Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries });
        }
        guard.insert(tenant_id.clone(), checkpoint);
        Ok(())
    }

    pub(super) fn observe_verified_checkpoint_batch(
        &self,
        updates: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
        pinned: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
        max_entries: usize,
    ) -> Result<(), PatchError> {
        if updates.is_empty() {
            return Ok(());
        }
        let mut guard = self.lock_observed()?;
        let extra_tenants: Vec<&TenantId> = updates.keys().collect();
        let tracked = union_tenant_count(pinned, &guard, &extra_tenants);
        if max_entries == 0 || tracked > max_entries {
            return Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries });
        }
        for (tenant_id, checkpoint) in updates {
            if let Some(pinned_cp) = pinned.get(tenant_id) {
                validate_checkpoint_not_regressed(pinned_cp, checkpoint)?;
            }
            if let Some(existing) = guard.get(tenant_id) {
                validate_checkpoint_not_regressed(existing, checkpoint)?;
            }
        }
        for (tenant_id, checkpoint) in updates {
            guard.insert(tenant_id.clone(), checkpoint.clone());
        }
        Ok(())
    }

    pub(super) fn replace_observed_checkpoints_and_baselines(
        &self,
        next_checkpoints: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
        next_baselines: &BTreeMap<TenantId, BTreeMap<String, u64>>,
        max_entries: usize,
        max_floors_per_tenant: usize,
    ) -> Result<(), PatchError> {
        if next_checkpoints.len() > max_entries {
            return Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries });
        }
        if next_baselines
            .values()
            .any(|floors| floors.len() > max_floors_per_tenant)
        {
            return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                max_entries_per_tenant: max_floors_per_tenant,
            });
        }
        let mut observed_guard = self.lock_observed()?;
        let mut baselines_guard = self.lock_baselines()?;
        let mut entries_guard = self.lock_entries()?;
        entries_guard.clear();
        *baselines_guard = next_baselines.clone();
        *observed_guard = next_checkpoints.clone();
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn replace_observed_checkpoints(
        &self,
        next: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
        max_entries: usize,
    ) -> Result<(), PatchError> {
        self.replace_observed_checkpoints_and_baselines(
            next,
            &BTreeMap::new(),
            max_entries,
            super::DEFAULT_MAX_ANCHOR_FLOORS_PER_TENANT,
        )
    }

    pub(super) fn lookup_verified_floor(
        &self,
        tenant_id: &TenantId,
        live_cp: &DurableFloorAnchorCheckpoint,
        campaign_id: &str,
    ) -> Result<Option<Option<u64>>, PatchError> {
        let guard = self.lock_entries()?;
        let Some(entry) = guard.get(tenant_id) else {
            return Ok(None);
        };
        if entry.checkpoint == *live_cp {
            return Ok(Some(entry.floors.get(campaign_id).copied()));
        }
        if entry.checkpoint.anchor_id == live_cp.anchor_id
            && live_cp.generation <= entry.checkpoint.generation
        {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor checkpoint regressed or diverged relative to verified cached checkpoint",
            });
        }
        Ok(None)
    }

    pub(super) fn insert_verified(
        &self,
        tenant_id: &TenantId,
        checkpoint: DurableFloorAnchorCheckpoint,
        floors: BTreeMap<String, u64>,
        pinned: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
        max_entries: usize,
        max_floors_per_tenant: usize,
    ) -> Result<(), PatchError> {
        let mut observed_guard = self.lock_observed()?;
        if let Some(pinned_cp) = pinned.get(tenant_id) {
            validate_checkpoint_not_regressed(pinned_cp, &checkpoint)?;
        }
        if let Some(existing) = observed_guard.get(tenant_id) {
            validate_checkpoint_not_regressed(existing, &checkpoint)?;
        }
        let tracked = union_tenant_count(pinned, &observed_guard, &[tenant_id]);
        if max_entries == 0 || tracked > max_entries {
            return Err(PatchError::ExecutionLedgerCapacityExceeded { max_entries });
        }
        if floors.len() > max_floors_per_tenant {
            return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                max_entries_per_tenant: max_floors_per_tenant,
            });
        }
        let mut baselines_guard = self.lock_baselines()?;
        if let Some(existing_baseline) = baselines_guard.get(tenant_id) {
            check_floors_against_baseline(existing_baseline, &floors)?;
        }
        let mut entries_guard = self.lock_entries()?;

        observed_guard.insert(tenant_id.clone(), checkpoint.clone());
        let baseline_entry = baselines_guard.entry(tenant_id.clone()).or_default();
        merge_floors_into_baseline(baseline_entry, &floors);
        entries_guard.insert(
            tenant_id.clone(),
            VerifiedAnchorFloorCacheEntry { checkpoint, floors },
        );
        Ok(())
    }
}

pub(super) struct ReclaimedWatermarkPreflightState<'a> {
    pub(super) reclaimed_watermarks: &'a BTreeMap<(TenantId, String), u64>,
    pub(super) reclaimed_tenant_counts: &'a BTreeMap<TenantId, usize>,
    pub(super) durable_floor_anchor: Option<&'a Arc<dyn DurableRetiredFloorAnchor>>,
    pub(super) durable_floor_anchor_checkpoints:
        &'a BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
    pub(super) verified_anchor_floor_cache: &'a VerifiedAnchorFloorCache,
    pub(super) max_anchored_tenants: usize,
    pub(super) max_anchor_floors_per_tenant: usize,
    pub(super) max_reclaimed_watermarks_global: usize,
    pub(super) max_reclaimed_watermarks_per_tenant: usize,
}

impl EndpointExecutionLedger {
    /// Attach or replace the durable [`RetiredCampaignArchive`] consulted fail-closed alongside
    /// in-memory retired high-water marks so markers reclaimed from RAM retain full replay
    /// protection.
    ///
    /// If any markers have already been reclaimed, replacement succeeds **only** after verifying
    /// that `archive` reports a durable high-water mark `>= floor` for every previously reclaimed
    /// `(tenant_id, campaign_id)` key.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RetiredCampaignArchiveFailed`] if `archive` errors or lacks
    /// continuity for any previously reclaimed watermark.
    pub fn with_retired_campaign_archive(
        mut self,
        archive: Arc<dyn RetiredCampaignArchive>,
    ) -> Result<Self, PatchError> {
        self.set_retired_campaign_archive(archive)?;
        Ok(self)
    }

    fn effective_anchor_checkpoints(
        &self,
    ) -> Result<BTreeMap<TenantId, DurableFloorAnchorCheckpoint>, PatchError> {
        let mut merged = self.durable_floor_anchor_checkpoints.clone();
        for (tenant_id, obs_cp) in self
            .verified_anchor_floor_cache
            .all_observed_checkpoints()?
        {
            if let Some(effective) =
                merge_expected_anchor_checkpoint(merged.get(&tenant_id), Some(&obs_cp))?
            {
                merged.insert(tenant_id, effective);
            }
        }
        Ok(merged)
    }

    /// Attach or replace the durable [`RetiredCampaignArchive`] in place, verifying continuity
    /// across every previously reclaimed watermark before mutating the configured archive.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RetiredCampaignArchiveFailed`] without modifying the currently
    /// configured archive if `archive` errors or lacks a high-water mark `>= floor` for any
    /// previously reclaimed key.
    pub fn set_retired_campaign_archive(
        &mut self,
        archive: Arc<dyn RetiredCampaignArchive>,
    ) -> Result<(), PatchError> {
        let effective_checkpoints = self.effective_anchor_checkpoints()?;
        for (tenant_id, expected_cp) in &effective_checkpoints {
            self.check_durable_floor_anchor_checkpoint(tenant_id)?;
            if let Some(anchor) = self.durable_floor_anchor.as_ref() {
                let (_, anchored_floors) = verify_exported_tenant_floors(
                    anchor.as_ref(),
                    tenant_id,
                    expected_cp,
                    self.max_anchor_floors_per_tenant,
                )?;
                for (campaign_id, floor) in &anchored_floors {
                    let archived_hwm = archive
                        .archived_high_water_mark(tenant_id, campaign_id)
                        .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                            reason: "replacement retired campaign archive verification failed",
                        })?;
                    if !archived_hwm.is_some_and(|v| v >= *floor) {
                        return Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "replacement retired campaign archive lacks continuity for durably anchored high-water marks",
                        });
                    }
                }
            }
        }
        let mut confirmed_floors = Vec::with_capacity(self.reclaimed_watermarks.len());
        for ((tenant_id, campaign_id), &floor) in &self.reclaimed_watermarks {
            let archived_hwm = archive
                .archived_high_water_mark(tenant_id, campaign_id)
                .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                    reason: "replacement retired campaign archive verification failed",
                })?;
            let Some(hwm) = archived_hwm.filter(|&v| v >= floor) else {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "replacement retired campaign archive lacks continuity for reclaimed high-water marks",
                });
            };
            confirmed_floors.push(((tenant_id.clone(), campaign_id.clone()), hwm));
        }
        for (key, hwm) in confirmed_floors {
            self.reclaimed_watermarks.insert(key, hwm);
        }
        self.retired_archive = Some(archive);
        Ok(())
    }

    /// Attach a durable [`DurableRetiredFloorAnchor`] to offload reclaimed-watermark continuity
    /// floors out of bounded in-memory capacity while preserving cryptographic checkpoint
    /// continuity and archive regression detection within the configured per-tenant verified floor
    /// bound ([`Self::max_anchor_floors_per_tenant`]).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `anchor.anchor_id()` is invalid, or
    /// [`PatchError::RetiredCampaignArchiveFailed`] if `anchor` errors, has a mismatched identity
    /// for already-sealed tenants, regresses below any recorded checkpoint, fails continuity
    /// proof, or drops/regresses any floor relative to the currently attached anchor.
    pub fn with_durable_floor_anchor(
        mut self,
        anchor: Arc<dyn DurableRetiredFloorAnchor>,
    ) -> Result<Self, PatchError> {
        self.set_durable_floor_anchor(anchor)?;
        Ok(self)
    }

    /// Attach or replace the durable [`DurableRetiredFloorAnchor`] in place for the same anchor
    /// identity, verifying cryptographic checkpoint continuity, exported floor-state digests, and
    /// monotonic per-key floor coverage before mutating the configured anchor.
    ///
    /// To transition sealed tenants to a new anchor with a distinct `anchor_id`, use
    /// [`Self::migrate_durable_floor_anchor`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `anchor.anchor_id()` is invalid, or
    /// [`PatchError::RetiredCampaignArchiveFailed`] without modifying the currently configured
    /// anchor if identity, checkpoint continuity, exported state digest, or per-key floor
    /// monotonicity verification fails.
    pub fn set_durable_floor_anchor(
        &mut self,
        anchor: Arc<dyn DurableRetiredFloorAnchor>,
    ) -> Result<(), PatchError> {
        validate_floor_anchor_id(anchor.anchor_id())?;
        let effective_checkpoints = self.effective_anchor_checkpoints()?;
        let fence_state = anchor.migration_fence_state().map_err(|_| {
            PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor migration state lookup failed",
            }
        })?;
        if fence_state.validate().is_err() {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor reported invalid migration state",
            });
        }
        match fence_state {
            FloorAnchorMigrationState::Active => {}
            FloorAnchorMigrationState::Migrating { .. } => {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "cannot attach durable retired floor anchor fenced for migration",
                });
            }
            FloorAnchorMigrationState::Migrated { .. } => {
                if effective_checkpoints.is_empty() {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "cannot attach migrated durable retired floor anchor without prior checkpoints",
                    });
                }
            }
        }
        let mut confirmed_checkpoints: BTreeMap<TenantId, DurableFloorAnchorCheckpoint> =
            BTreeMap::new();
        let mut confirmed_floors: BTreeMap<TenantId, BTreeMap<String, u64>> = BTreeMap::new();
        for (tenant_id, expected_cp) in &effective_checkpoints {
            let verified_cp =
                verify_anchor_against_expected_checkpoint(anchor.as_ref(), tenant_id, expected_cp)?;
            let (exported_cp, new_floors) = verify_exported_tenant_floors(
                anchor.as_ref(),
                tenant_id,
                &verified_cp,
                self.max_anchor_floors_per_tenant,
            )?;
            if let Some(current_anchor) = self.durable_floor_anchor.as_ref() {
                let (_, cur_floors) = verify_exported_tenant_floors(
                    current_anchor.as_ref(),
                    tenant_id,
                    expected_cp,
                    self.max_anchor_floors_per_tenant,
                )?;
                for (campaign_id, &cur_floor) in &cur_floors {
                    if !new_floors
                        .get(campaign_id)
                        .is_some_and(|&new_floor| new_floor >= cur_floor)
                    {
                        return Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "replacement durable retired floor anchor dropped or regressed a sealed floor",
                        });
                    }
                }
            }
            self.verified_anchor_floor_cache
                .verify_floor_baselines(tenant_id, &new_floors)?;
            confirmed_checkpoints.insert(tenant_id.clone(), exported_cp);
            confirmed_floors.insert(tenant_id.clone(), new_floors);
        }
        self.verified_anchor_floor_cache
            .observe_verified_checkpoint_batch(
                &confirmed_checkpoints,
                &self.durable_floor_anchor_checkpoints,
                self.max_anchored_tenants,
            )?;
        self.verified_anchor_floor_cache
            .verify_and_record_floor_baselines_batch(
                &confirmed_floors,
                self.max_anchor_floors_per_tenant,
            )?;
        self.verified_anchor_floor_cache.clear_floor_entries()?;
        for (tenant_id, exported_cp) in confirmed_checkpoints {
            if self
                .durable_floor_anchor_checkpoints
                .contains_key(&tenant_id)
            {
                self.durable_floor_anchor_checkpoints
                    .insert(tenant_id, exported_cp);
            }
        }
        self.durable_floor_anchor = Some(anchor);
        Ok(())
    }

    /// Explicitly migrate all sealed tenant continuity floors from the currently attached
    /// [`DurableRetiredFloorAnchor`] (including both locally tracked/observed tenants and every
    /// additional tenant reported by [`DurableRetiredFloorAnchor::list_sealed_tenants`]) to
    /// `new_anchor` (which must carry a distinct `anchor_id`).
    ///
    /// Before enumerating source tenants, this protocol acquires an exclusive source-wide
    /// migration fence ([`DurableRetiredFloorAnchor::begin_migration_fence`]) that rejects all
    /// concurrent source seals (for both existing and newly introduced tenants) across every
    /// handle sharing the source store. It exports and verifies source floor state digests, seals
    /// them in bounded batches into `new_anchor`, verifies destination state digests and complete
    /// per-key floor coverage, commits the source fence permanently to
    /// [`FloorAnchorMigrationState::Migrated`] so stale source holders can never acknowledge
    /// uncovered writes after publication, and only then switches this ledger atomically to
    /// `new_anchor`. If any step fails prior to fence commit, the uncommitted fence is aborted
    /// cleanly so the source remains usable.
    ///
    /// If the source anchor is already permanently [`FloorAnchorMigrationState::Migrated`] to
    /// `new_anchor.anchor_id()`, a stale ledger catch-up verifies that `new_anchor` already covers
    /// every frozen source floor before cutting over without modifying `new_anchor` or reopening
    /// the retired source.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `new_anchor.anchor_id()` is invalid or matches the
    /// current anchor's or an already-recorded checkpoint's `anchor_id`, or
    /// [`PatchError::RetiredCampaignArchiveFailed`] without modifying this ledger if `new_anchor`
    /// is not [`FloorAnchorMigrationState::Active`], no source anchor is attached for sealed
    /// tenants, source fence acquisition/verification/commit fails, source tenant enumeration or
    /// export/continuity verification fails, sealing into `new_anchor` fails, or post-migration
    /// destination verification fails.
    pub fn migrate_durable_floor_anchor(
        &mut self,
        new_anchor: Arc<dyn DurableRetiredFloorAnchor>,
    ) -> Result<(), PatchError> {
        self.execute_durable_floor_anchor_migration(new_anchor, None)
    }

    /// Explicitly resume an interrupted durable floor anchor migration whose source anchor remains
    /// in [`FloorAnchorMigrationState::Migrating`] for `new_anchor.anchor_id()` at
    /// `expected_migration_epoch`.
    ///
    /// Requiring `expected_migration_epoch` prevents accidental interference with an unrelated
    /// concurrent migration while allowing operators to complete a previously interrupted migration
    /// without permanently wedging the source anchor.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `expected_migration_epoch == 0` or
    /// `new_anchor.anchor_id()` is invalid or matches the source anchor, or
    /// [`PatchError::RetiredCampaignArchiveFailed`] if no source anchor is attached, the source
    /// anchor is not in [`FloorAnchorMigrationState::Migrating`] matching both
    /// `new_anchor.anchor_id()` and `expected_migration_epoch`, or migration transfer, verification,
    /// commit, or abort cleanup fails.
    pub fn resume_durable_floor_anchor_migration(
        &mut self,
        new_anchor: Arc<dyn DurableRetiredFloorAnchor>,
        expected_migration_epoch: u64,
    ) -> Result<(), PatchError> {
        if expected_migration_epoch == 0 {
            return Err(PatchError::InvalidField {
                field: "migration_epoch",
            });
        }
        self.execute_durable_floor_anchor_migration(new_anchor, Some(expected_migration_epoch))
    }

    /// Explicitly abort an interrupted [`FloorAnchorMigrationState::Migrating`] fence on the
    /// currently attached [`DurableRetiredFloorAnchor`] and verify that the source anchor returns
    /// to [`FloorAnchorMigrationState::Active`].
    ///
    /// Returns `Ok(true)` if an active migration fence was aborted and the anchor returned to
    /// `Active`, or `Ok(false)` if the attached anchor was already `Active`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RetiredCampaignArchiveFailed`] if no durable floor anchor is
    /// attached, the anchor is already permanently [`FloorAnchorMigrationState::Migrated`], the
    /// anchor reports an invalid or unreadable migration state, or aborting the fence fails.
    pub fn abort_interrupted_floor_anchor_migration(&mut self) -> Result<bool, PatchError> {
        let Some(current_anchor) = self.durable_floor_anchor.as_ref().map(Arc::clone) else {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "no durable retired floor anchor configured",
            });
        };
        let src_fence_state = current_anchor.migration_fence_state().map_err(|_| {
            PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor migration state lookup failed",
            }
        })?;
        if src_fence_state.validate().is_err() {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor reported invalid migration state",
            });
        }
        match src_fence_state {
            FloorAnchorMigrationState::Active => Ok(false),
            FloorAnchorMigrationState::Migrating {
                destination_anchor_id,
                migration_epoch,
            } => {
                let guard = ActiveMigrationFenceGuard::resume(
                    current_anchor.as_ref(),
                    destination_anchor_id,
                    migration_epoch,
                )?;
                guard.abort_explicit()?;
                Ok(true)
            }
            FloorAnchorMigrationState::Migrated { .. } => {
                Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "cannot abort already-committed durable retired floor anchor migration",
                })
            }
        }
    }

    fn execute_durable_floor_anchor_migration(
        &mut self,
        new_anchor: Arc<dyn DurableRetiredFloorAnchor>,
        resume_migration_epoch: Option<u64>,
    ) -> Result<(), PatchError> {
        validate_floor_anchor_id(new_anchor.anchor_id())?;
        let dst_fence_state = new_anchor.migration_fence_state().map_err(|_| {
            PatchError::RetiredCampaignArchiveFailed {
                reason: "destination durable retired floor anchor migration state lookup failed",
            }
        })?;
        if dst_fence_state != FloorAnchorMigrationState::Active {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "destination durable retired floor anchor is not active for migration",
            });
        }
        let effective_checkpoints = self.effective_anchor_checkpoints()?;
        if effective_checkpoints.len() > self.max_anchored_tenants {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: self.max_anchored_tenants,
            });
        }
        let Some(current_anchor) = self.durable_floor_anchor.as_ref().map(Arc::clone) else {
            if resume_migration_epoch.is_some() {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "current durable retired floor anchor required before resuming migration",
                });
            }
            if effective_checkpoints.is_empty() {
                self.verified_anchor_floor_cache
                    .replace_observed_checkpoints_and_baselines(
                        &BTreeMap::new(),
                        &BTreeMap::new(),
                        self.max_anchored_tenants,
                        self.max_anchor_floors_per_tenant,
                    )?;
                self.durable_floor_anchor = Some(new_anchor);
                return Ok(());
            }
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "current durable retired floor anchor required before migration",
            });
        };
        if new_anchor.anchor_id() == current_anchor.anchor_id() {
            return Err(PatchError::InvalidField { field: "anchor_id" });
        }

        // Acquire (or explicitly resume) an exclusive source-wide migration fence BEFORE
        // enumerating tenants so no concurrent or stale writer can seal existing or new tenants
        // during or after cutover.
        let src_fence_state = current_anchor.migration_fence_state().map_err(|_| {
            PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor migration state lookup failed",
            }
        })?;
        if src_fence_state.validate().is_err() {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "source durable retired floor anchor reported invalid migration state",
            });
        }
        let (fence_guard, already_migrated) = match (src_fence_state, resume_migration_epoch) {
            (FloorAnchorMigrationState::Active, None) => (
                Some(ActiveMigrationFenceGuard::acquire(
                    current_anchor.as_ref(),
                    new_anchor.anchor_id(),
                )?),
                false,
            ),
            (FloorAnchorMigrationState::Active, Some(_)) => {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "source durable retired floor anchor is not fenced for migration recovery",
                });
            }
            (
                FloorAnchorMigrationState::Migrating {
                    destination_anchor_id,
                    migration_epoch,
                },
                Some(expected_epoch),
            ) => {
                if destination_anchor_id != new_anchor.anchor_id()
                    || migration_epoch != expected_epoch
                {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "source durable retired floor anchor migration fence does not match requested recovery destination or epoch",
                    });
                }
                (
                    Some(ActiveMigrationFenceGuard::resume(
                        current_anchor.as_ref(),
                        destination_anchor_id,
                        migration_epoch,
                    )?),
                    false,
                )
            }
            (FloorAnchorMigrationState::Migrating { .. }, None) => {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "source durable retired floor anchor is already fenced for migration",
                });
            }
            (
                FloorAnchorMigrationState::Migrated {
                    destination_anchor_id,
                    ..
                },
                _,
            ) => {
                if destination_anchor_id != new_anchor.anchor_id() {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "source durable retired floor anchor was already migrated to a different successor anchor",
                    });
                }
                (None, true)
            }
        };

        let transfer_result: Result<AnchorTransferOutput, PatchError> = (|| {
            let source_tenants = current_anchor.list_sealed_tenants().map_err(|_| {
                PatchError::RetiredCampaignArchiveFailed {
                    reason: "source durable retired floor anchor tenant listing failed",
                }
            })?;
            let mut all_tenants: BTreeSet<TenantId> =
                effective_checkpoints.keys().cloned().collect();
            all_tenants.extend(source_tenants);
            if all_tenants.is_empty() {
                return Ok((BTreeMap::new(), BTreeMap::new()));
            }

            struct TenantMigrationPlan {
                tenant_id: TenantId,
                src_floors: BTreeMap<String, u64>,
                existing_dst_cp: Option<DurableFloorAnchorCheckpoint>,
                locally_tracked: bool,
            }

            // Export and verify every sealed tenant (locally tracked or externally sealed on the
            // fenced source anchor) without mutating this ledger.
            let mut source_plan: Vec<TenantMigrationPlan> = Vec::with_capacity(all_tenants.len());
            for tenant_id in all_tenants {
                let (verified_src_cp, locally_tracked) = if let Some(expected_cp) =
                    effective_checkpoints.get(&tenant_id)
                {
                    if new_anchor.anchor_id() == expected_cp.anchor_id {
                        return Err(PatchError::InvalidField { field: "anchor_id" });
                    }
                    let cp = verify_anchor_against_expected_checkpoint(
                        current_anchor.as_ref(),
                        &tenant_id,
                        expected_cp,
                    )?;
                    (cp, true)
                } else {
                    let actual_opt = current_anchor.anchor_checkpoint(&tenant_id).map_err(
                        |_| PatchError::RetiredCampaignArchiveFailed {
                            reason: "source durable retired floor anchor checkpoint lookup failed",
                        },
                    )?;
                    let Some(actual_cp) = actual_opt else {
                        return Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "source durable retired floor anchor omitted checkpoint for listed sealed tenant",
                        });
                    };
                    if actual_cp.validate().is_err()
                        || actual_cp.anchor_id != current_anchor.anchor_id()
                    {
                        return Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "source durable retired floor anchor reported invalid checkpoint",
                        });
                    }
                    verify_checkpoint_step_digest(&tenant_id, None, &actual_cp)?;
                    (actual_cp, false)
                };
                let (_, src_floors) = verify_exported_tenant_floors(
                    current_anchor.as_ref(),
                    &tenant_id,
                    &verified_src_cp,
                    self.max_anchor_floors_per_tenant,
                )?;
                if src_floors.is_empty() {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "source durable retired floor anchor exported empty floor map for sealed tenant",
                    });
                }
                if locally_tracked {
                    self.verified_anchor_floor_cache
                        .verify_floor_baselines(&tenant_id, &src_floors)?;
                }
                let existing_dst_cp = new_anchor.anchor_checkpoint(&tenant_id).map_err(|_| {
                    PatchError::RetiredCampaignArchiveFailed {
                        reason: "destination durable retired floor anchor checkpoint lookup failed",
                    }
                })?;
                if let Some(ref dst_cp) = existing_dst_cp {
                    if dst_cp.validate().is_err() || dst_cp.anchor_id != new_anchor.anchor_id() {
                        return Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "destination durable retired floor anchor reported invalid checkpoint",
                        });
                    }
                    verify_checkpoint_step_digest(&tenant_id, None, dst_cp)?;
                }
                source_plan.push(TenantMigrationPlan {
                    tenant_id,
                    src_floors,
                    existing_dst_cp,
                    locally_tracked,
                });
            }

            // Seal into destination in bounded chunks (or verify already-migrated destination
            // coverage during stale-ledger catch-up) and verify complete post-seal state.
            let mut migrated_checkpoints: BTreeMap<TenantId, DurableFloorAnchorCheckpoint> =
                BTreeMap::new();
            let mut migrated_baselines: BTreeMap<TenantId, BTreeMap<String, u64>> = BTreeMap::new();
            for TenantMigrationPlan {
                tenant_id,
                src_floors,
                existing_dst_cp: mut running_cp,
                locally_tracked,
            } in source_plan
            {
                if !already_migrated {
                    let entries: Vec<(String, u64)> = src_floors
                        .iter()
                        .map(|(cid, &floor)| (cid.clone(), floor))
                        .collect();
                    for chunk in entries.chunks(MAX_FLOOR_ANCHOR_MIGRATION_BATCH) {
                        let prev_gen = running_cp.as_ref().map_or(0, |cp| cp.generation);
                        let min_next_gen = prev_gen.checked_add(1).ok_or(
                            PatchError::RetiredCampaignArchiveFailed {
                                reason: "destination durable retired floor anchor generation exhausted during migration",
                            },
                        )?;
                        let sealed_cp = new_anchor
                            .seal_reclaimed_floors(&tenant_id, chunk)
                            .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                                reason: "destination durable retired floor anchor seal failed during migration",
                            })?;
                        if sealed_cp.validate().is_err()
                            || sealed_cp.anchor_id != new_anchor.anchor_id()
                            || sealed_cp.generation < min_next_gen
                        {
                            return Err(PatchError::RetiredCampaignArchiveFailed {
                                reason: "destination durable retired floor anchor failed to advance checkpoint monotonically",
                            });
                        }
                        verify_checkpoint_step_digest(&tenant_id, running_cp.as_ref(), &sealed_cp)?;
                        if let Some(ref prev) = running_cp {
                            let continuous = new_anchor
                                .verify_checkpoint_continuity(&tenant_id, prev)
                                .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                                    reason: "destination durable retired floor anchor continuity check failed during migration",
                                })?;
                            if !continuous {
                                return Err(PatchError::RetiredCampaignArchiveFailed {
                                    reason: "destination durable retired floor anchor broke checkpoint continuity during migration",
                                });
                            }
                        }
                        running_cp = Some(sealed_cp);
                    }
                }
                let Some(last_cp) = running_cp else {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "destination durable retired floor anchor produced no checkpoint during migration",
                    });
                };
                let confirmed_cp = verify_anchor_against_expected_checkpoint(
                    new_anchor.as_ref(),
                    &tenant_id,
                    &last_cp,
                )?;
                let (exported_cp, dst_floors) = verify_exported_tenant_floors(
                    new_anchor.as_ref(),
                    &tenant_id,
                    &confirmed_cp,
                    self.max_anchor_floors_per_tenant,
                )?;
                for (campaign_id, &src_floor) in &src_floors {
                    if !dst_floors
                        .get(campaign_id)
                        .is_some_and(|&dst_floor| dst_floor >= src_floor)
                    {
                        return Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "destination durable retired floor anchor missing migrated continuity floor",
                        });
                    }
                }
                if locally_tracked {
                    migrated_checkpoints.insert(tenant_id.clone(), exported_cp);
                    migrated_baselines.insert(tenant_id, dst_floors);
                }
            }

            if migrated_checkpoints.len() > self.max_anchored_tenants {
                return Err(PatchError::ExecutionLedgerCapacityExceeded {
                    max_entries: self.max_anchored_tenants,
                });
            }
            Ok((migrated_checkpoints, migrated_baselines))
        })();

        let (migrated_checkpoints, migrated_baselines) = match transfer_result {
            Ok(data) => data,
            Err(primary_err) => {
                if let Some(guard) = fence_guard
                    && guard.abort_explicit().is_err()
                {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "durable retired floor anchor migration failed and aborting source migration fence also failed",
                    });
                }
                return Err(primary_err);
            }
        };

        if let Some(guard) = fence_guard {
            guard.commit()?;
        } else {
            let final_src_state = current_anchor.migration_fence_state().map_err(|_| {
                PatchError::RetiredCampaignArchiveFailed {
                    reason: "source durable retired floor anchor migration state lookup failed",
                }
            })?;
            match final_src_state {
                FloorAnchorMigrationState::Migrated {
                    destination_anchor_id,
                    ..
                } if destination_anchor_id == new_anchor.anchor_id() => {}
                _ => {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "source durable retired floor anchor exited migrated state during catch-up",
                    });
                }
            }
        }

        // Cut over ledger state atomically after permanent source fence commit.
        self.verified_anchor_floor_cache
            .replace_observed_checkpoints_and_baselines(
                &migrated_checkpoints,
                &migrated_baselines,
                self.max_anchored_tenants,
                self.max_anchor_floors_per_tenant,
            )?;
        self.durable_floor_anchor_checkpoints = migrated_checkpoints;
        self.durable_floor_anchor = Some(new_anchor);
        Ok(())
    }

    /// Return the sealed cryptographic [`DurableFloorAnchorCheckpoint`] recorded for `tenant_id`,
    /// if any floors have been offloaded for `tenant_id`.
    #[must_use]
    pub fn durable_floor_anchor_checkpoint(
        &self,
        tenant_id: &TenantId,
    ) -> Option<&DurableFloorAnchorCheckpoint> {
        self.durable_floor_anchor_checkpoints.get(tenant_id)
    }

    /// Return the sealed monotonic [`DurableRetiredFloorAnchor`] generation recorded for
    /// `tenant_id` (`0` if no floors have been offloaded for `tenant_id`).
    #[must_use]
    pub fn durable_floor_anchor_generation(&self, tenant_id: &TenantId) -> u64 {
        self.durable_floor_anchor_checkpoints
            .get(tenant_id)
            .map_or(0, |cp| cp.generation)
    }

    /// Offload in-memory reclaimed-watermark continuity floors for `keys` into the configured
    /// [`DurableRetiredFloorAnchor`], freeing in-memory `reclaimed_watermarks` quota only after
    /// the anchor confirms strict monotonic checkpoint advancement, cryptographic continuity, and
    /// readable floors `>= floor` for every sealed key.
    ///
    /// Offloading commits tenant by tenant in deterministic [`TenantId`] order after pre-verifying
    /// all involved tenants' existing checkpoints and capacity bounds. If an error occurs on a
    /// subsequent tenant after an earlier tenant has already been sealed and post-verified on the
    /// durable anchor, the earlier tenant's sealed checkpoint and reclaimed-watermark removals
    /// remain durably committed while the failing tenant and all remaining tenants keep their
    /// local `reclaimed_watermarks` entries untouched, making retries idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::ExecutionLedgerCapacityExceeded`] if tracking the involved tenants
    /// would exceed [`Self::max_anchored_tenants`], or [`PatchError::RetiredCampaignArchiveFailed`]
    /// if no durable floor anchor is configured, if anchor checkpoint verification fails, if
    /// sealing fails or does not strictly advance checkpoint generation, or if post-seal
    /// verification fails. On multi-tenant failures after one or more tenants have already
    /// committed, callers can safely retry with the same `keys` (already-offloaded keys are skipped
    /// as no-ops).
    pub fn offload_reclaimed_watermarks_to_durable_anchor(
        &mut self,
        keys: &[(TenantId, String)],
    ) -> Result<usize, PatchError> {
        let Some(anchor) = self.durable_floor_anchor.as_ref().map(Arc::clone) else {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "no durable retired floor anchor configured",
            });
        };
        if validate_floor_anchor_id(anchor.anchor_id()).is_err() {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor reported invalid anchor identity",
            });
        }

        let mut by_tenant: BTreeMap<TenantId, BTreeMap<String, u64>> = BTreeMap::new();
        for (tenant_id, campaign_id) in keys {
            let key = (tenant_id.clone(), campaign_id.clone());
            let Some(&floor) = self.reclaimed_watermarks.get(&key) else {
                continue;
            };
            by_tenant
                .entry(tenant_id.clone())
                .or_default()
                .insert(campaign_id.clone(), floor);
        }
        if by_tenant.is_empty() {
            return Ok(0);
        }

        let extra_tenants: Vec<&TenantId> = by_tenant.keys().collect();
        if self
            .verified_anchor_floor_cache
            .tracked_tenant_count_with_extra(
                &self.durable_floor_anchor_checkpoints,
                &extra_tenants,
            )?
            > self.max_anchored_tenants
        {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: self.max_anchored_tenants,
            });
        }

        // Pre-verify anchor checkpoint continuity and per-tenant verified floor bounds for every
        // involved tenant before mutating.
        let mut expected_cps: BTreeMap<TenantId, Option<DurableFloorAnchorCheckpoint>> =
            BTreeMap::new();
        for (tenant_id, entries_map) in &by_tenant {
            if self
                .verified_anchor_floor_cache
                .projected_tenant_floor_count(tenant_id, entries_map)?
                > self.max_anchor_floors_per_tenant
            {
                return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                    max_entries_per_tenant: self.max_anchor_floors_per_tenant,
                });
            }
            let observed_cp = self
                .verified_anchor_floor_cache
                .observed_checkpoint(tenant_id)?;
            let merged_expected = merge_expected_anchor_checkpoint(
                self.durable_floor_anchor_checkpoints.get(tenant_id),
                observed_cp.as_ref(),
            )?;
            let current_cp = if let Some(ref expected_cp) = merged_expected {
                Some(verify_anchor_against_expected_checkpoint(
                    anchor.as_ref(),
                    tenant_id,
                    expected_cp,
                )?)
            } else {
                let existing_opt = anchor.anchor_checkpoint(tenant_id).map_err(|_| {
                    PatchError::RetiredCampaignArchiveFailed {
                        reason: "durable retired floor anchor checkpoint lookup failed",
                    }
                })?;
                if let Some(ref cp) = existing_opt {
                    if cp.validate().is_err() || cp.anchor_id != anchor.anchor_id() {
                        return Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "durable retired floor anchor reported invalid or mismatched checkpoint",
                        });
                    }
                    verify_checkpoint_step_digest(tenant_id, None, cp)?;
                }
                existing_opt
            };
            expected_cps.insert(tenant_id.clone(), current_cp);
        }

        let mut offloaded = 0usize;
        for (tenant_id, entries_map) in by_tenant {
            let mut running_cp = expected_cps.remove(&tenant_id).flatten();
            let entries: Vec<(String, u64)> = entries_map
                .iter()
                .map(|(campaign_id, &floor)| (campaign_id.clone(), floor))
                .collect();
            for chunk in entries.chunks(MAX_FLOOR_ANCHOR_MIGRATION_BATCH) {
                let prev_gen = running_cp.as_ref().map_or(0, |cp| cp.generation);
                let min_next_gen =
                    prev_gen
                        .checked_add(1)
                        .ok_or(PatchError::RetiredCampaignArchiveFailed {
                            reason: "durable retired floor anchor generation exhausted",
                        })?;
                let new_cp = anchor
                    .seal_reclaimed_floors(&tenant_id, chunk)
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "durable retired floor anchor seal failed",
                    })?;
                if new_cp.validate().is_err()
                    || new_cp.anchor_id != anchor.anchor_id()
                    || new_cp.generation < min_next_gen
                {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "durable retired floor anchor failed to advance tenant checkpoint monotonically",
                    });
                }
                verify_checkpoint_step_digest(&tenant_id, running_cp.as_ref(), &new_cp)?;
                if let Some(ref prev) = running_cp {
                    let continuous = anchor
                        .verify_checkpoint_continuity(&tenant_id, prev)
                        .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                            reason: "durable retired floor anchor post-seal continuity check failed",
                        })?;
                    if !continuous {
                        return Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "durable retired floor anchor broke checkpoint continuity after seal",
                        });
                    }
                }
                running_cp = Some(new_cp);
            }
            let Some(last_cp) = running_cp else {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor produced no checkpoint",
                });
            };
            let confirmed_cp =
                verify_anchor_against_expected_checkpoint(anchor.as_ref(), &tenant_id, &last_cp)?;
            let (mut exported_cp, mut exported_floors) = verify_exported_tenant_floors(
                anchor.as_ref(),
                &tenant_id,
                &confirmed_cp,
                self.max_anchor_floors_per_tenant,
            )?;
            for (campaign_id, floor) in &entries {
                let exported_floor = exported_floors.get(campaign_id).copied();
                if !exported_floor.is_some_and(|v| v >= *floor) {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "durable retired floor anchor exported state lacks sealed continuity floor after seal",
                    });
                }
                let anchored = anchor
                    .anchored_floor(&tenant_id, campaign_id)
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "durable retired floor anchor post-seal floor check failed",
                    })?;
                if anchored != exported_floor {
                    let (refreshed_cp, refreshed_floors) = verify_exported_tenant_floors(
                        anchor.as_ref(),
                        &tenant_id,
                        &exported_cp,
                        self.max_anchor_floors_per_tenant,
                    )?;
                    let refreshed_floor = refreshed_floors.get(campaign_id).copied();
                    let consistent_advance = refreshed_cp != exported_cp
                        && anchored.is_some_and(|a| {
                            exported_floor.is_some_and(|prev| a >= prev)
                                && refreshed_floor.is_some_and(|next| next >= a)
                        });
                    if !consistent_advance {
                        return Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "durable retired floor anchor floor lookup disagreed with verified exported state",
                        });
                    }
                    exported_cp = refreshed_cp;
                    exported_floors = refreshed_floors;
                }
            }
            self.verified_anchor_floor_cache.insert_verified(
                &tenant_id,
                exported_cp.clone(),
                exported_floors,
                &self.durable_floor_anchor_checkpoints,
                self.max_anchored_tenants,
                self.max_anchor_floors_per_tenant,
            )?;
            self.durable_floor_anchor_checkpoints
                .insert(tenant_id.clone(), exported_cp);
            for (campaign_id, _) in entries {
                let key = (tenant_id.clone(), campaign_id);
                if self.reclaimed_watermarks.remove(&key).is_some() {
                    offloaded = offloaded.saturating_add(1);
                    if let Some(count) = self.reclaimed_tenant_counts.get_mut(&tenant_id) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            self.reclaimed_tenant_counts.remove(&tenant_id);
                        }
                    }
                }
            }
        }
        Ok(offloaded)
    }

    pub(super) fn check_durable_floor_anchor_checkpoint_in(
        durable_floor_anchor: Option<&Arc<dyn DurableRetiredFloorAnchor>>,
        durable_floor_anchor_checkpoints: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
        verified_anchor_floor_cache: &VerifiedAnchorFloorCache,
        max_anchored_tenants: usize,
        tenant_id: &TenantId,
    ) -> Result<(), PatchError> {
        let observed_cp = verified_anchor_floor_cache.observed_checkpoint(tenant_id)?;
        let Some(expected_cp) = merge_expected_anchor_checkpoint(
            durable_floor_anchor_checkpoints.get(tenant_id),
            observed_cp.as_ref(),
        )?
        else {
            return Ok(());
        };
        let Some(anchor) = durable_floor_anchor else {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor required for previously offloaded tenant continuity floors",
            });
        };
        let verified_cp =
            verify_anchor_against_expected_checkpoint(anchor.as_ref(), tenant_id, &expected_cp)?;
        verified_anchor_floor_cache.observe_verified_checkpoint(
            tenant_id,
            verified_cp,
            durable_floor_anchor_checkpoints,
            max_anchored_tenants,
        )?;
        Ok(())
    }

    pub(super) fn check_durable_floor_anchor_checkpoint(
        &self,
        tenant_id: &TenantId,
    ) -> Result<(), PatchError> {
        Self::check_durable_floor_anchor_checkpoint_in(
            self.durable_floor_anchor.as_ref(),
            &self.durable_floor_anchor_checkpoints,
            &self.verified_anchor_floor_cache,
            self.max_anchored_tenants,
            tenant_id,
        )
    }

    pub(super) fn read_durable_anchored_floor_with_checkpoint_in(
        durable_floor_anchor: Option<&Arc<dyn DurableRetiredFloorAnchor>>,
        durable_floor_anchor_checkpoints: &BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
        verified_anchor_floor_cache: &VerifiedAnchorFloorCache,
        max_anchored_tenants: usize,
        max_anchor_floors_per_tenant: usize,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<Option<(u64, DurableFloorAnchorCheckpoint)>, PatchError> {
        let observed_cp = verified_anchor_floor_cache.observed_checkpoint(tenant_id)?;
        let expected_cp = merge_expected_anchor_checkpoint(
            durable_floor_anchor_checkpoints.get(tenant_id),
            observed_cp.as_ref(),
        )?;
        let Some(anchor) = durable_floor_anchor else {
            if expected_cp.is_some() {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor required for previously offloaded tenant continuity floors",
                });
            }
            return Ok(None);
        };
        if validate_floor_anchor_id(anchor.anchor_id()).is_err() {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor reported invalid anchor identity",
            });
        }
        let verified_cp = if let Some(ref expected) = expected_cp {
            Some(verify_anchor_against_expected_checkpoint(
                anchor.as_ref(),
                tenant_id,
                expected,
            )?)
        } else {
            let actual_opt = anchor.anchor_checkpoint(tenant_id).map_err(|_| {
                PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor checkpoint lookup failed",
                }
            })?;
            if let Some(ref actual_cp) = actual_opt {
                if actual_cp.validate().is_err() || actual_cp.anchor_id != anchor.anchor_id() {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "durable retired floor anchor reported invalid or mismatched checkpoint",
                    });
                }
                verify_checkpoint_step_digest(tenant_id, None, actual_cp)?;
            }
            actual_opt
        };

        let anchored = anchor.anchored_floor(tenant_id, campaign_id).map_err(|_| {
            PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor lookup failed",
            }
        })?;
        if anchored == Some(0) {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor reported invalid zero floor",
            });
        }
        let cp = if let Some(cp) = verified_cp {
            cp
        } else {
            if anchored.is_none() {
                return Ok(None);
            }
            // A concurrent peer may have performed the tenant's first seal between
            // `anchor_checkpoint` and `anchored_floor`; re-query the checkpoint once before
            // failing closed.
            let rechecked_opt = anchor.anchor_checkpoint(tenant_id).map_err(|_| {
                PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor checkpoint lookup failed",
                }
            })?;
            let Some(rechecked_cp) = rechecked_opt else {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor reported floor without a tenant checkpoint",
                });
            };
            if rechecked_cp.validate().is_err() || rechecked_cp.anchor_id != anchor.anchor_id() {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired floor anchor reported invalid or mismatched checkpoint",
                });
            }
            verify_checkpoint_step_digest(tenant_id, None, &rechecked_cp)?;
            rechecked_cp
        };
        if let Some(expected_floor) =
            verified_anchor_floor_cache.lookup_verified_floor(tenant_id, &cp, campaign_id)?
            && anchored == expected_floor
        {
            verified_anchor_floor_cache.observe_verified_checkpoint(
                tenant_id,
                cp.clone(),
                durable_floor_anchor_checkpoints,
                max_anchored_tenants,
            )?;
            return Ok(anchored.map(|floor| (floor, cp)));
        }
        let (exported_cp, exported_floors) = verify_exported_tenant_floors(
            anchor.as_ref(),
            tenant_id,
            &cp,
            max_anchor_floors_per_tenant,
        )?;
        let expected_floor = exported_floors.get(campaign_id).copied();
        let floor_consistent = if exported_cp == cp {
            anchored == expected_floor
        } else {
            !anchored.is_some_and(|a| !expected_floor.is_some_and(|e| e >= a))
        };
        if !floor_consistent {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired floor anchor floor lookup disagreed with verified exported state",
            });
        }
        verified_anchor_floor_cache.insert_verified(
            tenant_id,
            exported_cp.clone(),
            exported_floors,
            durable_floor_anchor_checkpoints,
            max_anchored_tenants,
            max_anchor_floors_per_tenant,
        )?;
        Ok(expected_floor.map(|floor| (floor, exported_cp)))
    }

    pub(super) fn read_durable_anchored_floor_with_checkpoint(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<Option<(u64, DurableFloorAnchorCheckpoint)>, PatchError> {
        Self::read_durable_anchored_floor_with_checkpoint_in(
            self.durable_floor_anchor.as_ref(),
            &self.durable_floor_anchor_checkpoints,
            &self.verified_anchor_floor_cache,
            self.max_anchored_tenants,
            self.max_anchor_floors_per_tenant,
            tenant_id,
            campaign_id,
        )
    }

    pub(super) fn read_durable_anchored_floor(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<Option<u64>, PatchError> {
        Ok(self
            .read_durable_anchored_floor_with_checkpoint(tenant_id, campaign_id)?
            .map(|(floor, _)| floor))
    }

    fn pin_verified_anchor_checkpoint(
        &mut self,
        tenant_id: &TenantId,
        cp: DurableFloorAnchorCheckpoint,
    ) -> Result<(), PatchError> {
        self.verified_anchor_floor_cache
            .observe_verified_checkpoint(
                tenant_id,
                cp.clone(),
                &self.durable_floor_anchor_checkpoints,
                self.max_anchored_tenants,
            )?;
        self.durable_floor_anchor_checkpoints
            .insert(tenant_id.clone(), cp);
        Ok(())
    }

    pub(super) fn preflight_reclaimed_watermark_capacity_in(
        state: &ReclaimedWatermarkPreflightState<'_>,
        tenant_id: &TenantId,
        campaign_id: &str,
        observed_hwm: Option<u64>,
    ) -> Result<(), PatchError> {
        let Some(hwm) = observed_hwm else {
            return Ok(());
        };
        let key = (tenant_id.clone(), campaign_id.to_owned());
        if state.reclaimed_watermarks.contains_key(&key) {
            return Ok(());
        }
        if let Some((anchored, _)) = Self::read_durable_anchored_floor_with_checkpoint_in(
            state.durable_floor_anchor,
            state.durable_floor_anchor_checkpoints,
            state.verified_anchor_floor_cache,
            state.max_anchored_tenants,
            state.max_anchor_floors_per_tenant,
            tenant_id,
            campaign_id,
        )? && anchored >= hwm
        {
            return Ok(());
        }
        let tenant_count = state
            .reclaimed_tenant_counts
            .get(tenant_id)
            .copied()
            .unwrap_or(0);
        if tenant_count >= state.max_reclaimed_watermarks_per_tenant {
            return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                max_entries_per_tenant: state.max_reclaimed_watermarks_per_tenant,
            });
        }
        if state.reclaimed_watermarks.len() >= state.max_reclaimed_watermarks_global {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: state.max_reclaimed_watermarks_global,
            });
        }
        Ok(())
    }

    pub(super) fn preflight_reclaimed_watermark_capacity(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
        observed_hwm: Option<u64>,
    ) -> Result<(), PatchError> {
        let state = ReclaimedWatermarkPreflightState {
            reclaimed_watermarks: &self.reclaimed_watermarks,
            reclaimed_tenant_counts: &self.reclaimed_tenant_counts,
            durable_floor_anchor: self.durable_floor_anchor.as_ref(),
            durable_floor_anchor_checkpoints: &self.durable_floor_anchor_checkpoints,
            verified_anchor_floor_cache: &self.verified_anchor_floor_cache,
            max_anchored_tenants: self.max_anchored_tenants,
            max_anchor_floors_per_tenant: self.max_anchor_floors_per_tenant,
            max_reclaimed_watermarks_global: self.max_reclaimed_watermarks_global,
            max_reclaimed_watermarks_per_tenant: self.max_reclaimed_watermarks_per_tenant,
        };
        Self::preflight_reclaimed_watermark_capacity_in(
            &state,
            tenant_id,
            campaign_id,
            observed_hwm,
        )
    }

    /// Configured global maximum number of active campaign authority entries retained in memory.
    #[must_use]
    pub const fn campaign_authority_limit(&self) -> usize {
        self.max_campaign_authorities_global
    }

    /// Configured per-tenant maximum number of active campaign authority entries retained in
    /// memory.
    #[must_use]
    pub const fn per_tenant_campaign_authority_limit(&self) -> usize {
        self.max_campaign_authorities_per_tenant
    }

    /// Current total number of active campaign authority entries retained in memory across all
    /// tenants.
    #[must_use]
    pub fn campaign_authority_count(&self) -> usize {
        self.campaign_authority.len()
    }

    /// Current number of active campaign authority entries retained in memory for `tenant_id`.
    #[must_use]
    pub fn tenant_campaign_authority_count(&self, tenant_id: &TenantId) -> usize {
        self.authority_tenant_counts
            .get(tenant_id)
            .copied()
            .unwrap_or(0)
    }

    /// Configured global maximum number of distinct retired campaign high-water-mark entries.
    #[must_use]
    pub const fn retired_campaign_limit(&self) -> usize {
        self.max_retired_campaigns_global
    }

    /// Configured per-tenant maximum number of distinct retired campaign high-water-mark entries.
    #[must_use]
    pub const fn per_tenant_retired_campaign_limit(&self) -> usize {
        self.max_retired_campaigns_per_tenant
    }

    /// Current total number of distinct retired campaign high-water-mark entries retained in
    /// memory across all tenants.
    #[must_use]
    pub fn retired_campaign_count(&self) -> usize {
        self.retired_high_water_marks.len()
    }

    /// Configured global maximum number of reclaimed-watermark continuity floor entries.
    #[must_use]
    pub const fn reclaimed_watermark_limit(&self) -> usize {
        self.max_reclaimed_watermarks_global
    }

    /// Configured per-tenant maximum number of reclaimed-watermark continuity floor entries.
    #[must_use]
    pub const fn per_tenant_reclaimed_watermark_limit(&self) -> usize {
        self.max_reclaimed_watermarks_per_tenant
    }

    /// Current number of reclaimed-watermark continuity floor entries tracked by this ledger.
    #[must_use]
    pub fn reclaimed_watermark_count(&self) -> usize {
        self.reclaimed_watermarks.len()
    }

    /// Current number of reclaimed-watermark continuity floor entries tracked for `tenant_id`.
    #[must_use]
    pub fn tenant_reclaimed_watermark_count(&self, tenant_id: &TenantId) -> usize {
        self.reclaimed_tenant_counts
            .get(tenant_id)
            .copied()
            .unwrap_or(0)
    }

    /// Configured global maximum number of distinct tenants tracked across pinned and
    /// read-observed [`DurableFloorAnchorCheckpoint`] entries.
    #[must_use]
    pub const fn max_anchored_tenants(&self) -> usize {
        self.max_anchored_tenants
    }

    /// Configured maximum number of distinct verified campaign continuity floors cached per
    /// tenant across durable-anchor baselines and verified snapshots.
    #[must_use]
    pub const fn max_anchor_floors_per_tenant(&self) -> usize {
        self.max_anchor_floors_per_tenant
    }

    /// Current number of distinct tenants with pinned [`DurableFloorAnchorCheckpoint`] entries.
    #[must_use]
    pub fn anchored_tenant_count(&self) -> usize {
        self.durable_floor_anchor_checkpoints.len()
    }

    /// Current number of distinct tenants tracked across the union of pinned and read-observed
    /// [`DurableFloorAnchorCheckpoint`] entries (bounded by [`Self::max_anchored_tenants`]).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RetiredCampaignArchiveFailed`] if the internal verified anchor floor
    /// cache lock is poisoned.
    pub fn tracked_anchored_tenant_count(&self) -> Result<usize, PatchError> {
        self.verified_anchor_floor_cache
            .tracked_tenant_count(&self.durable_floor_anchor_checkpoints)
    }

    /// Number of observed archive continuity floors that could not be persisted locally during
    /// non-preflighted safety-stop or terminal commits because local `reclaimed_watermarks`
    /// capacity was exhausted (or the durable floor anchor lookup failed while capacity was full).
    #[must_use]
    pub const fn deferred_watermark_observations(&self) -> usize {
        self.deferred_watermark_observations
    }

    /// Persistence outcome recorded by the most recent authority commit that inspected an archive
    /// high-water mark observation.
    #[must_use]
    pub const fn last_watermark_persistence_outcome(&self) -> WatermarkPersistenceOutcome {
        self.last_watermark_persistence_outcome
    }

    /// Return the highest retired revision high-water mark currently retained in memory for
    /// `(tenant_id, campaign_id)`, if any.
    #[must_use]
    pub fn retired_revision_high_water_mark(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Option<u64> {
        self.retired_high_water_marks
            .get(&(tenant_id.clone(), campaign_id.to_owned()))
            .copied()
    }

    pub(super) fn check_not_retired_for_safety_stop(
        &self,
        campaign: &super::revision::CampaignRevision,
    ) -> Result<SafetyStopRetirementCheck, PatchError> {
        let tenant_id = campaign.tenant_id();
        let campaign_id = campaign.campaign_id();
        let key = (tenant_id.clone(), campaign_id.to_owned());
        let in_memory = self.retired_high_water_marks.get(&key).copied();
        let reclaimed_floor = self.reclaimed_watermarks.get(&key).copied();
        let local_hwm = match (in_memory, reclaimed_floor) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        if let Some(hwm) = local_hwm
            && campaign.revision() <= hwm
        {
            return Err(PatchError::CampaignRevisionRetired {
                campaign_id: campaign_id.to_owned(),
                presented_revision: campaign.revision(),
                retired_high_water_mark: hwm,
            });
        }
        let (anchored_floor, anchor_failed) =
            match self.read_durable_anchored_floor(tenant_id, campaign_id) {
                Ok(floor) => (floor, false),
                Err(_) => (None, true),
            };
        if let Some(hwm) = anchored_floor
            && campaign.revision() <= hwm
        {
            return Err(PatchError::CampaignRevisionRetired {
                campaign_id: campaign_id.to_owned(),
                presented_revision: campaign.revision(),
                retired_high_water_mark: hwm,
            });
        }
        let required_floor = match (reclaimed_floor, anchored_floor) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let archived = if let Some(archive) = &self.retired_archive {
            match archive.archived_high_water_mark(tenant_id, campaign_id) {
                Ok(hwm) => hwm,
                Err(_) => return Ok(SafetyStopRetirementCheck::ArchiveLookupFailed),
            }
        } else {
            None
        };
        if archived == Some(0) {
            return Ok(SafetyStopRetirementCheck::ArchiveRegressionObserved);
        }
        if let Some(hwm) = archived
            && campaign.revision() <= hwm
        {
            return Err(PatchError::CampaignRevisionRetired {
                campaign_id: campaign_id.to_owned(),
                presented_revision: campaign.revision(),
                retired_high_water_mark: hwm,
            });
        }
        if let Some(floor) = required_floor
            && !archived.is_some_and(|hwm| hwm >= floor)
        {
            return Ok(SafetyStopRetirementCheck::ArchiveRegressionObserved);
        }
        if anchor_failed {
            return Ok(SafetyStopRetirementCheck::AnchorLookupFailed {
                observed_hwm: archived,
            });
        }
        Ok(SafetyStopRetirementCheck::Verified {
            observed_hwm: archived,
        })
    }

    /// Observe archive and durable-anchor retirement state while draining a terminal transition
    /// or idempotent terminal replay for an execution key already tracked in `self.records` or
    /// `self.terminal_tombstones`.
    ///
    /// Unlike [`Self::check_not_retired_for_safety_stop`], this never rejects an already-tracked
    /// execution with [`PatchError::CampaignRevisionRetired`] when an external archive or floor
    /// anchor overtakes `campaign.revision()`, ensuring in-flight endpoint executions can always
    /// report their terminal state, release `active_by_campaign_endpoint`, and unblock
    /// [`Self::reclaim_covered_retired_revisions`] and subsequent campaign revisions.
    pub(super) fn observe_retirement_for_existing_terminal_delivery(
        &self,
        campaign: &super::revision::CampaignRevision,
    ) -> SafetyStopRetirementCheck {
        let tenant_id = campaign.tenant_id();
        let campaign_id = campaign.campaign_id();
        let key = (tenant_id.clone(), campaign_id.to_owned());
        let reclaimed_floor = self.reclaimed_watermarks.get(&key).copied();
        let (anchored_floor, anchor_failed) =
            match self.read_durable_anchored_floor(tenant_id, campaign_id) {
                Ok(floor) => (floor, false),
                Err(_) => (None, true),
            };
        let required_floor = match (reclaimed_floor, anchored_floor) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let archived = if let Some(archive) = &self.retired_archive {
            match archive.archived_high_water_mark(tenant_id, campaign_id) {
                Ok(hwm) => hwm,
                Err(_) => return SafetyStopRetirementCheck::ArchiveLookupFailed,
            }
        } else {
            None
        };
        if archived == Some(0) {
            return SafetyStopRetirementCheck::ArchiveRegressionObserved;
        }
        if let Some(floor) = required_floor
            && !archived.is_some_and(|hwm| hwm >= floor)
        {
            return SafetyStopRetirementCheck::ArchiveRegressionObserved;
        }
        if anchor_failed {
            return SafetyStopRetirementCheck::AnchorLookupFailed {
                observed_hwm: archived,
            };
        }
        SafetyStopRetirementCheck::Verified {
            observed_hwm: archived,
        }
    }

    pub(super) fn read_effective_retired_high_water_mark(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<(Option<u64>, Option<u64>), PatchError> {
        let key = (tenant_id.clone(), campaign_id.to_owned());
        let in_memory = self.retired_high_water_marks.get(&key).copied();
        let reclaimed_floor = self.reclaimed_watermarks.get(&key).copied();
        let anchored_floor = self.read_durable_anchored_floor(tenant_id, campaign_id)?;
        let required_floor = match (reclaimed_floor, anchored_floor) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let archived = if let Some(archive) = &self.retired_archive {
            archive
                .archived_high_water_mark(tenant_id, campaign_id)
                .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired campaign archive lookup failed",
                })?
        } else {
            None
        };
        if archived == Some(0) {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired campaign archive reported invalid zero high-water mark",
            });
        }
        if let Some(floor) = required_floor
            && !archived.is_some_and(|hwm| hwm >= floor)
        {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "durable retired campaign archive regressed below confirmed reclaimed high-water mark",
            });
        }
        let effective = match (in_memory, archived) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        Ok((effective, archived))
    }

    pub(super) fn persist_reclaimed_watermark_strict(
        &mut self,
        tenant_id: &TenantId,
        campaign_id: &str,
        observed_hwm: u64,
    ) -> Result<(), PatchError> {
        let key = (tenant_id.clone(), campaign_id.to_owned());
        if let Some(floor) = self.reclaimed_watermarks.get_mut(&key) {
            *floor = (*floor).max(observed_hwm);
            self.last_watermark_persistence_outcome = WatermarkPersistenceOutcome::PersistedLocally;
            return Ok(());
        }
        if let Some((anchored, cp)) =
            self.read_durable_anchored_floor_with_checkpoint(tenant_id, campaign_id)?
            && anchored >= observed_hwm
        {
            self.pin_verified_anchor_checkpoint(tenant_id, cp)?;
            self.last_watermark_persistence_outcome =
                WatermarkPersistenceOutcome::CoveredByDurableAnchor;
            return Ok(());
        }
        validate_campaign_id(campaign_id)?;
        let tenant_count = self
            .reclaimed_tenant_counts
            .get(tenant_id)
            .copied()
            .unwrap_or(0);
        if tenant_count >= self.max_reclaimed_watermarks_per_tenant {
            return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                max_entries_per_tenant: self.max_reclaimed_watermarks_per_tenant,
            });
        }
        if self.reclaimed_watermarks.len() >= self.max_reclaimed_watermarks_global {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: self.max_reclaimed_watermarks_global,
            });
        }
        self.reclaimed_watermarks.insert(key, observed_hwm);
        *self
            .reclaimed_tenant_counts
            .entry(tenant_id.clone())
            .or_insert(0) += 1;
        self.last_watermark_persistence_outcome = WatermarkPersistenceOutcome::PersistedLocally;
        Ok(())
    }

    pub(super) fn persist_reclaimed_watermark_if_room(
        &mut self,
        tenant_id: &TenantId,
        campaign_id: &str,
        observed_hwm: Option<u64>,
    ) -> WatermarkPersistenceOutcome {
        let Some(hwm) = observed_hwm else {
            self.last_watermark_persistence_outcome = WatermarkPersistenceOutcome::NotApplicable;
            return WatermarkPersistenceOutcome::NotApplicable;
        };
        let key = (tenant_id.clone(), campaign_id.to_owned());
        if let Some(floor) = self.reclaimed_watermarks.get_mut(&key) {
            *floor = (*floor).max(hwm);
            self.last_watermark_persistence_outcome = WatermarkPersistenceOutcome::PersistedLocally;
            return WatermarkPersistenceOutcome::PersistedLocally;
        }
        let anchor_failed =
            match self.read_durable_anchored_floor_with_checkpoint(tenant_id, campaign_id) {
                Ok(Some((anchored, cp))) if anchored >= hwm => {
                    if self.pin_verified_anchor_checkpoint(tenant_id, cp).is_ok() {
                        self.last_watermark_persistence_outcome =
                            WatermarkPersistenceOutcome::CoveredByDurableAnchor;
                        return WatermarkPersistenceOutcome::CoveredByDurableAnchor;
                    }
                    true
                }
                Ok(_) => false,
                Err(_) => true,
            };
        let tenant_count = self
            .reclaimed_tenant_counts
            .get(tenant_id)
            .copied()
            .unwrap_or(0);
        let outcome = if tenant_count < self.max_reclaimed_watermarks_per_tenant
            && self.reclaimed_watermarks.len() < self.max_reclaimed_watermarks_global
        {
            self.reclaimed_watermarks.insert(key, hwm);
            *self
                .reclaimed_tenant_counts
                .entry(tenant_id.clone())
                .or_insert(0) += 1;
            if anchor_failed {
                WatermarkPersistenceOutcome::PersistedLocallyAfterAnchorError
            } else {
                WatermarkPersistenceOutcome::PersistedLocally
            }
        } else {
            self.deferred_watermark_observations =
                self.deferred_watermark_observations.saturating_add(1);
            if anchor_failed {
                WatermarkPersistenceOutcome::DeferredAnchorLookupFailed
            } else {
                WatermarkPersistenceOutcome::DeferredCapacityExhausted
            }
        };
        self.last_watermark_persistence_outcome = outcome;
        outcome
    }

    /// Return the effective retired revision high-water mark for `(tenant_id, campaign_id)`
    /// across both in-memory markers and the configured [`RetiredCampaignArchive`], retaining
    /// every successful archive observation as a monotonic continuity floor
    /// (`max(previous_floor, observed_hwm)`) before returning and failing closed if the archive
    /// lookup fails, reports zero, regresses below a previously observed floor, or would exceed
    /// per-tenant or global floor quotas for a newly tracked key.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RetiredCampaignArchiveFailed`] if the configured durable archive
    /// returns an error, reports a zero watermark, or reports a watermark missing or lower than a
    /// previously confirmed continuity floor, [`PatchError::InvalidField`] if an archived key
    /// carries an invalid `campaign_id`, [`PatchError::TenantExecutionLedgerQuotaExceeded`] if
    /// tracking a newly observed floor would exceed the per-tenant reclaimed-watermark bound, or
    /// [`PatchError::ExecutionLedgerCapacityExceeded`] if tracking a newly observed floor would
    /// exceed the global reclaimed-watermark bound.
    pub fn effective_retired_revision_high_water_mark(
        &mut self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<Option<u64>, PatchError> {
        let (effective, archived) =
            self.read_effective_retired_high_water_mark(tenant_id, campaign_id)?;
        if let Some(observed_hwm) = archived {
            self.persist_reclaimed_watermark_strict(tenant_id, campaign_id, observed_hwm)?;
        }
        Ok(effective)
    }

    /// Export a deterministic snapshot of all in-memory retired campaign high-water marks and
    /// confirmed reclaimed-watermark continuity floors so operators can persist both across
    /// process restarts without losing archive regression detection.
    ///
    /// # Persistence Trust Boundary
    ///
    /// Callers must persist the returned [`RetiredMarkersSnapshot`] in an authenticated, atomic,
    /// monotonic latest-state store; replaying an older authentic snapshot onto a fresh ledger
    /// omits newer retired markers and checkpoints unless independently checked against an
    /// attached [`DurableRetiredFloorAnchor`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RetiredCampaignArchiveFailed`] if the internal verified anchor floor
    /// cache lock is poisoned.
    pub fn export_retired_markers(&self) -> Result<RetiredMarkersSnapshot, PatchError> {
        let retired_markers = self
            .retired_high_water_marks
            .iter()
            .map(
                |((tenant_id, campaign_id), &retired_high_water_mark)| RetiredCampaignMarker {
                    tenant_id: tenant_id.clone(),
                    campaign_id: campaign_id.clone(),
                    retired_high_water_mark,
                },
            )
            .collect();
        let reclaimed_watermarks = self
            .reclaimed_watermarks
            .iter()
            .map(
                |((tenant_id, campaign_id), &retired_high_water_mark)| RetiredCampaignMarker {
                    tenant_id: tenant_id.clone(),
                    campaign_id: campaign_id.clone(),
                    retired_high_water_mark,
                },
            )
            .collect();
        let mut exported_checkpoints = self.durable_floor_anchor_checkpoints.clone();
        for (tenant_id, obs_cp) in self
            .verified_anchor_floor_cache
            .all_observed_checkpoints()?
        {
            if let Some(existing) = exported_checkpoints.get_mut(&tenant_id) {
                if existing.anchor_id == obs_cp.anchor_id && obs_cp.generation > existing.generation
                {
                    *existing = obs_cp;
                }
            } else {
                exported_checkpoints.insert(tenant_id, obs_cp);
            }
        }
        Ok(RetiredMarkersSnapshot {
            retired_markers,
            reclaimed_watermarks,
            durable_floor_anchor_checkpoints: exported_checkpoints,
        })
    }

    /// Reclaim in-memory retired campaign markers for `keys` **only after** verifying against
    /// this ledger's configured [`RetiredCampaignArchive`] that every requested present marker is
    /// durably persisted at an equal or higher high-water mark.
    ///
    /// The configured archive is the sole authority for both reclamation and subsequent lookup;
    /// reclamation fails closed if no archive is configured. Every confirmed reclaimed watermark
    /// is recorded as a monotonic continuity floor bounded both per-tenant and globally, and
    /// enforced on subsequent lookups and archive replacements. Validation runs in full before
    /// any in-memory marker is removed so partial failures leave all replay-protection markers
    /// intact.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RetiredCampaignArchiveFailed`] if no archive is configured, if the
    /// configured archive returns an error, or if it lacks a durable high-water mark
    /// `>= max(in_memory_hwm, prior_reclaimed_floor)` for any present key in `keys`,
    /// [`PatchError::TenantExecutionLedgerQuotaExceeded`] if tracking new reclaimed watermark
    /// floors would exceed the per-tenant reclaimed-watermark bound, or
    /// [`PatchError::ExecutionLedgerCapacityExceeded`] if tracking new reclaimed watermark floors
    /// would exceed the configured global reclaimed-watermark bound.
    pub fn reclaim_archived_retired_markers(
        &mut self,
        keys: &[(TenantId, String)],
    ) -> Result<usize, PatchError> {
        let Some(archive) = self.retired_archive.as_ref() else {
            return Err(PatchError::RetiredCampaignArchiveFailed {
                reason: "no durable retired campaign archive configured",
            });
        };

        let mut to_reclaim: BTreeMap<(TenantId, String), Option<u64>> = BTreeMap::new();
        let mut pending_anchor_pins: BTreeMap<TenantId, DurableFloorAnchorCheckpoint> =
            BTreeMap::new();
        let mut new_reclaimed_by_tenant: BTreeMap<TenantId, usize> = BTreeMap::new();
        let mut new_reclaimed_keys = 0usize;
        for (tenant_id, campaign_id) in keys {
            let key = (tenant_id.clone(), campaign_id.clone());
            let Some(&in_mem_hwm) = self.retired_high_water_marks.get(&key) else {
                continue;
            };
            if to_reclaim.contains_key(&key) {
                continue;
            }
            let existing_floor = self.reclaimed_watermarks.get(&key).copied().unwrap_or(0);
            let anchored_with_cp =
                self.read_durable_anchored_floor_with_checkpoint(tenant_id, campaign_id)?;
            let anchored_floor = anchored_with_cp.as_ref().map_or(0, |(floor, _)| *floor);
            let required_hwm = in_mem_hwm.max(existing_floor).max(anchored_floor);
            let archived_hwm = archive
                .archived_high_water_mark(tenant_id, campaign_id)
                .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                    reason: "durable retired campaign archive verification failed before reclaim",
                })?;
            let Some(archived) = archived_hwm.filter(|&v| v >= required_hwm) else {
                return Err(PatchError::RetiredCampaignArchiveFailed {
                    reason: "archived retired campaign high-water mark is missing or behind in-memory marker",
                });
            };
            let covered_by_anchor = if existing_floor == 0
                && let Some((_, cp)) = anchored_with_cp
                && anchored_floor >= archived
            {
                pending_anchor_pins.insert(tenant_id.clone(), cp);
                true
            } else {
                false
            };
            if existing_floor == 0 && !covered_by_anchor {
                let base_tenant = self
                    .reclaimed_tenant_counts
                    .get(tenant_id)
                    .copied()
                    .unwrap_or(0);
                let tenant_total = new_reclaimed_by_tenant
                    .entry(tenant_id.clone())
                    .or_insert(base_tenant);
                *tenant_total = tenant_total.saturating_add(1);
                if *tenant_total > self.max_reclaimed_watermarks_per_tenant {
                    return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                        max_entries_per_tenant: self.max_reclaimed_watermarks_per_tenant,
                    });
                }
                new_reclaimed_keys = new_reclaimed_keys.saturating_add(1);
            }
            to_reclaim.insert(key, (!covered_by_anchor).then_some(archived));
        }

        if self
            .reclaimed_watermarks
            .len()
            .saturating_add(new_reclaimed_keys)
            > self.max_reclaimed_watermarks_global
        {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: self.max_reclaimed_watermarks_global,
            });
        }

        // Persist newly relied-upon anchor checkpoints before discarding any local continuity
        // state so anchor rollback, replacement, or archive regression can never slip past.
        self.verified_anchor_floor_cache
            .observe_verified_checkpoint_batch(
                &pending_anchor_pins,
                &self.durable_floor_anchor_checkpoints,
                self.max_anchored_tenants,
            )?;
        for (tenant_id, cp) in pending_anchor_pins {
            self.durable_floor_anchor_checkpoints.insert(tenant_id, cp);
        }

        let reclaimed = to_reclaim.len();
        for (key, maybe_confirmed_floor) in to_reclaim {
            let tenant_id = key.0.clone();
            self.retired_high_water_marks.remove(&key);
            if let Some(count) = self.retired_tenant_counts.get_mut(&tenant_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.retired_tenant_counts.remove(&tenant_id);
                }
            }
            if let Some(confirmed_floor) = maybe_confirmed_floor {
                if let Some(floor) = self.reclaimed_watermarks.get_mut(&key) {
                    *floor = (*floor).max(confirmed_floor);
                } else {
                    self.reclaimed_watermarks.insert(key, confirmed_floor);
                    *self.reclaimed_tenant_counts.entry(tenant_id).or_insert(0) += 1;
                }
            }
        }
        Ok(reclaimed)
    }

    /// Atomically restore a [`RetiredMarkersSnapshot`] (both in-memory retired high-water marks
    /// and confirmed reclaimed-watermark continuity floors, for example on process restart),
    /// failing closed without partial mutation if any entry is invalid, conflicts with an active
    /// execution, violates continuity with a configured archive, or would exceed per-tenant or
    /// global capacity limits.
    ///
    /// # Persistence Trust Boundary
    ///
    /// Restore validates and monotonically merges supplied entries into existing ledger state;
    /// omitting an entry never deletes markers or checkpoints already held in memory. On a fresh
    /// empty ledger, however, completeness and freshness depend on loading the latest snapshot
    /// from an authenticated, atomic, monotonic store (authentication alone must not allow
    /// replaying an older authentic snapshot). Attach the [`RetiredCampaignArchive`] and
    /// [`DurableRetiredFloorAnchor`] prior to restore whenever backend continuity must be proven
    /// immediately; any genesis (`generation == 1`) checkpoint digest is still verified
    /// independently even without an attached anchor.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`], [`PatchError::InvalidCampaignState`],
    /// [`PatchError::RetiredCampaignArchiveFailed`],
    /// [`PatchError::TenantExecutionLedgerQuotaExceeded`], or
    /// [`PatchError::ExecutionLedgerCapacityExceeded`].
    pub fn restore_retired_markers(
        &mut self,
        snapshot: &RetiredMarkersSnapshot,
    ) -> Result<usize, PatchError> {
        let mut coalesced_retired: BTreeMap<(TenantId, String), u64> = BTreeMap::new();
        for marker in &snapshot.retired_markers {
            validate_campaign_id(&marker.campaign_id)?;
            if marker.retired_high_water_mark == 0 {
                return Err(PatchError::InvalidField { field: "revision" });
            }
            let key = (marker.tenant_id.clone(), marker.campaign_id.clone());
            coalesced_retired
                .entry(key)
                .and_modify(|hwm| *hwm = (*hwm).max(marker.retired_high_water_mark))
                .or_insert(marker.retired_high_water_mark);
        }

        let mut coalesced_reclaimed: BTreeMap<(TenantId, String), u64> = BTreeMap::new();
        for marker in &snapshot.reclaimed_watermarks {
            validate_campaign_id(&marker.campaign_id)?;
            if marker.retired_high_water_mark == 0 {
                return Err(PatchError::InvalidField { field: "revision" });
            }
            let key = (marker.tenant_id.clone(), marker.campaign_id.clone());
            coalesced_reclaimed
                .entry(key)
                .and_modify(|hwm| *hwm = (*hwm).max(marker.retired_high_water_mark))
                .or_insert(marker.retired_high_water_mark);
        }

        let mut new_retired_global = self.retired_high_water_marks.len();
        let mut new_retired_per_tenant: BTreeMap<TenantId, usize> = BTreeMap::new();
        for ((tenant_id, campaign_id), &revision) in &coalesced_retired {
            if self.has_active_executions_at_or_below(tenant_id, campaign_id, revision) {
                return Err(PatchError::InvalidCampaignState {
                    reason: "cannot restore retired campaign high-water mark while non-terminal endpoint executions remain active at or below the retired revision",
                });
            }
            if !self
                .retired_high_water_marks
                .contains_key(&(tenant_id.clone(), campaign_id.clone()))
            {
                let base_tenant = self
                    .retired_tenant_counts
                    .get(tenant_id)
                    .copied()
                    .unwrap_or(0);
                let tenant_total = new_retired_per_tenant
                    .entry(tenant_id.clone())
                    .or_insert(base_tenant);
                *tenant_total = tenant_total.saturating_add(1);
                if *tenant_total > self.max_retired_campaigns_per_tenant {
                    return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                        max_entries_per_tenant: self.max_retired_campaigns_per_tenant,
                    });
                }
                new_retired_global = new_retired_global.saturating_add(1);
                if new_retired_global > self.max_retired_campaigns_global {
                    return Err(PatchError::ExecutionLedgerCapacityExceeded {
                        max_entries: self.max_retired_campaigns_global,
                    });
                }
            }
        }

        let mut new_reclaimed_global = self.reclaimed_watermarks.len();
        let mut new_reclaimed_per_tenant: BTreeMap<TenantId, usize> = BTreeMap::new();
        let mut confirmed_reclaimed: Vec<((TenantId, String), u64)> =
            Vec::with_capacity(coalesced_reclaimed.len());
        for ((tenant_id, campaign_id), &floor) in &coalesced_reclaimed {
            let key = (tenant_id.clone(), campaign_id.clone());
            let existing_floor = self.reclaimed_watermarks.get(&key).copied().unwrap_or(0);
            let required_floor = floor.max(existing_floor);
            if self.has_active_executions_at_or_below(tenant_id, campaign_id, required_floor) {
                return Err(PatchError::InvalidCampaignState {
                    reason: "cannot restore reclaimed watermark floor while non-terminal endpoint executions remain active at or below the retired revision",
                });
            }
            let effective_floor = if let Some(archive) = &self.retired_archive {
                let archived_hwm = archive
                    .archived_high_water_mark(tenant_id, campaign_id)
                    .map_err(|_| PatchError::RetiredCampaignArchiveFailed {
                        reason: "durable retired campaign archive verification failed during restore",
                    })?;
                let Some(hwm) = archived_hwm.filter(|&v| v >= required_floor) else {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "configured retired campaign archive lacks continuity for restored reclaimed high-water marks",
                    });
                };
                if self.has_active_executions_at_or_below(tenant_id, campaign_id, hwm) {
                    return Err(PatchError::InvalidCampaignState {
                        reason: "cannot restore reclaimed watermark floor while non-terminal endpoint executions remain active at or below the retired revision",
                    });
                }
                hwm
            } else {
                required_floor
            };
            if !self.reclaimed_watermarks.contains_key(&key) {
                let base_tenant = self
                    .reclaimed_tenant_counts
                    .get(tenant_id)
                    .copied()
                    .unwrap_or(0);
                let tenant_total = new_reclaimed_per_tenant
                    .entry(tenant_id.clone())
                    .or_insert(base_tenant);
                *tenant_total = tenant_total.saturating_add(1);
                if *tenant_total > self.max_reclaimed_watermarks_per_tenant {
                    return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                        max_entries_per_tenant: self.max_reclaimed_watermarks_per_tenant,
                    });
                }
                new_reclaimed_global = new_reclaimed_global.saturating_add(1);
                if new_reclaimed_global > self.max_reclaimed_watermarks_global {
                    return Err(PatchError::ExecutionLedgerCapacityExceeded {
                        max_entries: self.max_reclaimed_watermarks_global,
                    });
                }
            }
            confirmed_reclaimed.push(((tenant_id.clone(), campaign_id.clone()), effective_floor));
        }

        let extra_tenants: Vec<&TenantId> =
            snapshot.durable_floor_anchor_checkpoints.keys().collect();
        if self
            .verified_anchor_floor_cache
            .tracked_tenant_count_with_extra(
                &self.durable_floor_anchor_checkpoints,
                &extra_tenants,
            )?
            > self.max_anchored_tenants
        {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: self.max_anchored_tenants,
            });
        }

        let mut confirmed_anchor_cps: BTreeMap<TenantId, DurableFloorAnchorCheckpoint> =
            BTreeMap::new();
        for (tenant_id, snap_cp) in &snapshot.durable_floor_anchor_checkpoints {
            if snap_cp.validate().is_err() {
                return Err(PatchError::InvalidField {
                    field: "durable_floor_anchor_checkpoints",
                });
            }
            verify_checkpoint_step_digest(tenant_id, None, snap_cp)?;
            let observed_cp = self
                .verified_anchor_floor_cache
                .observed_checkpoint(tenant_id)?;
            let existing_cp = merge_expected_anchor_checkpoint(
                self.durable_floor_anchor_checkpoints.get(tenant_id),
                observed_cp.as_ref(),
            )?;
            if let Some(ref existing) = existing_cp {
                if existing.anchor_id != snap_cp.anchor_id {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "restored durable retired floor anchor identity conflicts with existing ledger checkpoint",
                    });
                }
                match snap_cp.generation.cmp(&existing.generation) {
                    core::cmp::Ordering::Equal if existing != snap_cp => {
                        return Err(PatchError::RetiredCampaignArchiveFailed {
                            reason: "restored durable retired floor anchor checkpoint diverges at equal generation",
                        });
                    }
                    core::cmp::Ordering::Greater => {
                        verify_checkpoint_step_digest(tenant_id, Some(existing), snap_cp)?;
                    }
                    core::cmp::Ordering::Equal | core::cmp::Ordering::Less => {}
                }
            }
            let effective_cp = if let Some(anchor) = &self.durable_floor_anchor {
                let actual_from_snap =
                    verify_anchor_against_expected_checkpoint(anchor.as_ref(), tenant_id, snap_cp)?;
                if let Some(ref existing) = existing_cp {
                    let _ = verify_anchor_against_expected_checkpoint(
                        anchor.as_ref(),
                        tenant_id,
                        existing,
                    )?;
                }
                actual_from_snap
            } else if let Some(existing) = existing_cp {
                if existing != *snap_cp {
                    return Err(PatchError::RetiredCampaignArchiveFailed {
                        reason: "cannot reconcile distinct durable retired floor anchor checkpoints without an attached anchor",
                    });
                }
                existing
            } else {
                snap_cp.clone()
            };
            confirmed_anchor_cps.insert(tenant_id.clone(), effective_cp);
        }

        self.verified_anchor_floor_cache
            .observe_verified_checkpoint_batch(
                &confirmed_anchor_cps,
                &self.durable_floor_anchor_checkpoints,
                self.max_anchored_tenants,
            )?;
        self.verified_anchor_floor_cache.clear_floor_entries()?;

        let restored = coalesced_retired
            .len()
            .saturating_add(confirmed_reclaimed.len());
        for (key, revision) in coalesced_retired {
            let tenant_id = key.0.clone();
            if let Some(existing) = self.retired_high_water_marks.get_mut(&key) {
                *existing = (*existing).max(revision);
            } else {
                self.retired_high_water_marks.insert(key, revision);
                *self.retired_tenant_counts.entry(tenant_id).or_insert(0) += 1;
            }
        }
        for (key, floor) in confirmed_reclaimed {
            let tenant_id = key.0.clone();
            if let Some(existing) = self.reclaimed_watermarks.get_mut(&key) {
                *existing = (*existing).max(floor);
            } else {
                self.reclaimed_watermarks.insert(key, floor);
                *self.reclaimed_tenant_counts.entry(tenant_id).or_insert(0) += 1;
            }
        }
        for (tenant_id, effective_cp) in confirmed_anchor_cps {
            self.durable_floor_anchor_checkpoints
                .insert(tenant_id, effective_cp);
        }
        Ok(restored)
    }

    /// Seed or restore a durable retired-campaign high-water mark across process restarts so
    /// previously pruned campaign revisions remain blocked from re-entering execution.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `campaign_id` fails [`validate_campaign_id`] or
    /// `retired_revision == 0`, [`PatchError::InvalidCampaignState`] if any non-terminal endpoint
    /// execution for `(tenant_id, campaign_id)` at revision `<= retired_revision` is still active
    /// across any content digest, [`PatchError::TenantExecutionLedgerQuotaExceeded`] if the
    /// per-tenant retired registry capacity bound would be exceeded for a new
    /// `(tenant_id, campaign_id)` key, or [`PatchError::ExecutionLedgerCapacityExceeded`] if the
    /// global retired registry capacity bound would be exceeded for a new key.
    pub fn record_retired_revision_high_water_mark(
        &mut self,
        tenant_id: TenantId,
        campaign_id: impl Into<String>,
        retired_revision: u64,
    ) -> Result<(), PatchError> {
        let campaign_id = campaign_id.into();
        validate_campaign_id(&campaign_id)?;
        if retired_revision == 0 {
            return Err(PatchError::InvalidField { field: "revision" });
        }
        self.upsert_retired_high_water_mark(&tenant_id, &campaign_id, retired_revision)
    }

    pub(super) fn has_active_executions_at_or_below(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
        revision: u64,
    ) -> bool {
        let start = (tenant_id.clone(), campaign_id.to_owned(), String::new());
        self.active_by_campaign_endpoint
            .range(start..)
            .take_while(|((t, c, _), _)| t == tenant_id && c == campaign_id)
            .any(|(_, (active_rev, _, _))| *active_rev <= revision)
    }

    pub(super) fn upsert_retired_high_water_mark(
        &mut self,
        tenant_id: &TenantId,
        campaign_id: &str,
        revision: u64,
    ) -> Result<(), PatchError> {
        if self.has_active_executions_at_or_below(tenant_id, campaign_id, revision) {
            return Err(PatchError::InvalidCampaignState {
                reason: "cannot advance retired campaign high-water mark while non-terminal endpoint executions remain active at or below the retired revision",
            });
        }
        let hwm_key = (tenant_id.clone(), campaign_id.to_owned());
        if let Some(existing) = self.retired_high_water_marks.get_mut(&hwm_key) {
            *existing = (*existing).max(revision);
            return Ok(());
        }
        let retired_count = self
            .retired_tenant_counts
            .get(tenant_id)
            .copied()
            .unwrap_or(0);
        if retired_count >= self.max_retired_campaigns_per_tenant {
            return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                max_entries_per_tenant: self.max_retired_campaigns_per_tenant,
            });
        }
        if self.retired_high_water_marks.len() >= self.max_retired_campaigns_global {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: self.max_retired_campaigns_global,
            });
        }
        self.retired_high_water_marks.insert(hwm_key, revision);
        *self
            .retired_tenant_counts
            .entry(tenant_id.clone())
            .or_insert(0) += 1;
        Ok(())
    }
}

#[cfg(test)]
mod archive_guard_tests {
    use super::*;

    #[test]
    fn active_migration_fence_guard_drop_aborts_uncommitted_fence() -> Result<(), PatchError> {
        let src = InMemoryDurableRetiredFloorAnchor::with_anchor_id("drop-guard-src")?;
        {
            let _guard = ActiveMigrationFenceGuard::acquire(&src, "drop-guard-dst")?;
            assert_eq!(
                src.migration_fence_state()?,
                FloorAnchorMigrationState::Migrating {
                    destination_anchor_id: String::from("drop-guard-dst"),
                    migration_epoch: 1,
                }
            );
        }
        assert_eq!(
            src.migration_fence_state()?,
            FloorAnchorMigrationState::Active
        );
        Ok(())
    }
}

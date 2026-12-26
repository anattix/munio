//! Release channels, monotonic sequence anchoring, promotion, cascading revocation,
//! and revocation-epoch rotation.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(test, feature = "test-support"))]
use std::sync::Mutex;

use munio_contracts::digest::{
    DOMAIN_PATCH_REVOCATION_ARCHIVE_HISTORY_SHA256_TAG,
    DOMAIN_PATCH_REVOCATION_ARCHIVE_STATE_SHA256_TAG, Sha256Digest,
};
use munio_contracts::ids::TenantId;
use munio_crypto::digest::Sha256DomainHasher;

use crate::error::PatchError;

use super::is_valid_catalog_id;
use super::snapshot::{
    CatalogSnapshot, MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS, MAX_CHANNEL_REVOKED_ARTIFACTS,
    MAX_CHANNEL_REVOKED_CONTENT_DIGESTS, MAX_PENDING_QUARANTINE_REVOCATIONS,
    REVOCATION_CAPACITY_WARNING_PERCENT, VerifiedCatalogSnapshot,
};
use super::waiver::{
    ReleaseAgeGateInput, VerifiedEmergencyAgeWaiver, enforce_release_age_gate,
    index_verified_waivers,
};

/// Authenticated checkpoint pinned on a [`ReleaseChannel`] committing the full historical set of
/// revoked artifact IDs and content digests persisted in a [`DurableRevocationArchive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationArchiveCheckpoint {
    /// Stable identifier of the durable revocation archive store.
    pub archive_id: String,
    /// Tenant owning the archived revocations.
    pub tenant_id: TenantId,
    /// Channel identifier owning the archived revocations.
    pub channel_id: String,
    /// Strictly increasing monotonic archive commit generation (`>= 1`).
    pub generation: u64,
    /// Exact count of revoked artifact IDs committed in `state_digest`.
    pub artifact_count: u64,
    /// Exact count of revoked payload content digests committed in `state_digest`.
    pub digest_count: u64,
    /// Domain-separated SHA-256 digest committing `(tenant_id, channel_id, revoked_artifacts,
    /// revoked_content_digests)`.
    pub state_digest: Sha256Digest,
    /// Domain-separated SHA-256 history chain digest linking this generation to the previous
    /// generation's `history_digest`.
    pub history_digest: Sha256Digest,
}

impl RevocationArchiveCheckpoint {
    /// Validate checkpoint identity, tenant/channel binding, and generation monotonicity (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::TenantMismatch`] on cross-tenant mismatch or
    /// [`PatchError::RevocationArchiveFailed`] on malformed identifier, channel mismatch, or zero
    /// generation.
    pub fn validate(
        &self,
        expected_tenant: &TenantId,
        expected_channel_id: &str,
    ) -> Result<(), PatchError> {
        if self.tenant_id != *expected_tenant {
            return Err(PatchError::TenantMismatch);
        }
        if !is_valid_catalog_id(&self.archive_id) {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "revocation archive checkpoint has invalid archive_id",
            });
        }
        if !is_valid_catalog_id(&self.channel_id) || self.channel_id != expected_channel_id {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "revocation archive checkpoint channel_id mismatch",
            });
        }
        if self.generation == 0 {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "revocation archive checkpoint generation must be >= 1",
            });
        }
        Ok(())
    }
}

/// Complete exported revocation snapshot returned by [`DurableRevocationArchive::export_revocations`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationArchiveSnapshot {
    /// Authenticated checkpoint committing the exported revocation sets.
    pub checkpoint: RevocationArchiveCheckpoint,
    /// Complete set of archived revoked artifact IDs.
    pub revoked_artifacts: BTreeSet<String>,
    /// Complete set of archived revoked payload content digests.
    pub revoked_content_digests: BTreeSet<Sha256Digest>,
}

fn len_to_u64(len: usize, reason: &'static str) -> Result<u64, PatchError> {
    u64::try_from(len).map_err(|_| PatchError::RevocationArchiveFailed { reason })
}

/// Compute the canonical domain-separated SHA-256 state digest committing a channel's archived
/// revoked artifact IDs and payload content digests.
///
/// # Errors
///
/// Returns [`PatchError::RevocationArchiveFailed`] if `channel_id` or any artifact ID is invalid
/// or exceeds bounds, or [`PatchError::Digest`] if hashing fails.
pub fn compute_revocation_archive_state_digest(
    tenant_id: &TenantId,
    channel_id: &str,
    artifacts: &BTreeSet<String>,
    digests: &BTreeSet<Sha256Digest>,
) -> Result<Sha256Digest, PatchError> {
    if !is_valid_catalog_id(channel_id) {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive state channel_id is invalid",
        });
    }
    let mut hasher = Sha256DomainHasher::try_new(DOMAIN_PATCH_REVOCATION_ARCHIVE_STATE_SHA256_TAG)?;
    hasher.try_update(tenant_id.as_bytes())?;
    let channel_len = len_to_u64(
        channel_id.len(),
        "revocation archive channel_id length overflow",
    )?;
    hasher.try_update(&channel_len.to_be_bytes())?;
    hasher.try_update(channel_id.as_bytes())?;

    let artifact_count = len_to_u64(
        artifacts.len(),
        "revocation archive artifact count overflow",
    )?;
    hasher.try_update(&artifact_count.to_be_bytes())?;
    for artifact_id in artifacts {
        if !is_valid_catalog_id(artifact_id) {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "revocation archive contains invalid artifact_id",
            });
        }
        let id_len = len_to_u64(
            artifact_id.len(),
            "revocation archive artifact_id length overflow",
        )?;
        hasher.try_update(&id_len.to_be_bytes())?;
        hasher.try_update(artifact_id.as_bytes())?;
    }

    let digest_count = len_to_u64(digests.len(), "revocation archive digest count overflow")?;
    hasher.try_update(&digest_count.to_be_bytes())?;
    for digest in digests {
        hasher.try_update(digest.as_bytes())?;
    }
    Ok(hasher.try_finalize()?)
}

/// Compute the domain-separated SHA-256 history-chain digest binding a [`RevocationArchiveCheckpoint`]
/// generation to its predecessor.
///
/// # Errors
///
/// Returns [`PatchError::RevocationArchiveFailed`] if identifiers or generation/predecessor
/// invariants are invalid, or [`PatchError::Digest`] if hashing fails.
#[expect(
    clippy::too_many_arguments,
    reason = "history digest binds all eight immutable checkpoint header fields explicitly"
)]
pub fn compute_revocation_archive_history_digest(
    archive_id: &str,
    tenant_id: &TenantId,
    channel_id: &str,
    generation: u64,
    previous_history_digest: Option<Sha256Digest>,
    artifact_count: u64,
    digest_count: u64,
    state_digest: Sha256Digest,
) -> Result<Sha256Digest, PatchError> {
    if !is_valid_catalog_id(archive_id) || !is_valid_catalog_id(channel_id) {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive history digest identifiers are invalid",
        });
    }
    if generation == 0 || (generation == 1) != previous_history_digest.is_none() {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive generation and predecessor linkage are inconsistent",
        });
    }
    let mut hasher =
        Sha256DomainHasher::try_new(DOMAIN_PATCH_REVOCATION_ARCHIVE_HISTORY_SHA256_TAG)?;
    let archive_id_len = len_to_u64(archive_id.len(), "revocation archive_id length overflow")?;
    hasher.try_update(&archive_id_len.to_be_bytes())?;
    hasher.try_update(archive_id.as_bytes())?;
    hasher.try_update(tenant_id.as_bytes())?;
    let channel_len = len_to_u64(
        channel_id.len(),
        "revocation archive channel_id length overflow",
    )?;
    hasher.try_update(&channel_len.to_be_bytes())?;
    hasher.try_update(channel_id.as_bytes())?;
    hasher.try_update(&generation.to_be_bytes())?;
    if let Some(prev) = previous_history_digest {
        hasher.try_update(&[1u8])?;
        hasher.try_update(prev.as_bytes())?;
    } else {
        hasher.try_update(&[0u8])?;
    }
    hasher.try_update(&artifact_count.to_be_bytes())?;
    hasher.try_update(&digest_count.to_be_bytes())?;
    hasher.try_update(state_digest.as_bytes())?;
    Ok(hasher.try_finalize()?)
}

/// Authenticated durable revocation archive consulted during revocation-epoch rotation, channel
/// promotion, offline bundle import, patch eligibility, SLA evaluation, and anchored restoration.
///
/// Enables overflowed or saturated channels (`> MAX_CHANNEL_REVOKED_ARTIFACTS` or
/// `> MAX_CHANNEL_REVOKED_CONTENT_DIGESTS`) to commit and cryptographically verify coverage of all
/// historical and pending revocations in durable storage before compacting their in-memory working
/// set and atomically clearing revocation quarantine.
pub trait DurableRevocationArchive {
    /// Stable identifier of this durable revocation archive store.
    fn archive_id(&self) -> &str;

    /// Read the current authenticated [`RevocationArchiveCheckpoint`] for `(tenant_id, channel_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RevocationArchiveFailed`] if the backing store cannot be read.
    fn checkpoint(
        &self,
        tenant_id: &TenantId,
        channel_id: &str,
    ) -> Result<Option<RevocationArchiveCheckpoint>, PatchError>;

    /// Atomically commit the monotonic union of `artifacts` and `digests` for
    /// `(tenant_id, channel_id)`, chained strictly from `expected_previous`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RevocationArchiveFailed`] on predecessor mismatch, invalid inputs, or
    /// persistence failure, or [`PatchError::EpochExhausted`] on generation overflow.
    fn commit_revocations(
        &self,
        tenant_id: &TenantId,
        channel_id: &str,
        expected_previous: Option<&RevocationArchiveCheckpoint>,
        artifacts: &BTreeSet<String>,
        digests: &BTreeSet<Sha256Digest>,
    ) -> Result<RevocationArchiveCheckpoint, PatchError>;

    /// Export the complete archived revocation snapshot and matching checkpoint for
    /// `(tenant_id, channel_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RevocationArchiveFailed`] if the backing store cannot be exported.
    fn export_revocations(
        &self,
        tenant_id: &TenantId,
        channel_id: &str,
    ) -> Result<Option<RevocationArchiveSnapshot>, PatchError>;

    /// Export the historical archived revocation snapshot and matching checkpoint committed at
    /// `generation` for `(tenant_id, channel_id)`, if retained by the archive.
    ///
    /// Interrupted revocation-epoch rotation reconciliation queries this method at the channel's
    /// pinned generation to verify that the successor generation is a superset of the prior
    /// archived revocation set. Implementations that do not retain historical generation snapshots
    /// return `Ok(None)`, causing automatic interrupted-rotation reconciliation to fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RevocationArchiveFailed`] if the backing store cannot be queried.
    fn export_revocations_at_generation(
        &self,
        _tenant_id: &TenantId,
        _channel_id: &str,
        _generation: u64,
    ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
        Ok(None)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
struct InMemoryRevocationArchiveState {
    latest: BTreeMap<(TenantId, String), RevocationArchiveSnapshot>,
    history: BTreeMap<(TenantId, String, u64), RevocationArchiveSnapshot>,
}

/// Test-only in-memory [`DurableRevocationArchive`] implementation.
///
/// **Do not use in production.** Production deployments must back [`DurableRevocationArchive`]
/// with durable replicated storage; the `test-support` feature is prohibited on non-dev workspace
/// dependencies by `cargo xtask policy-check`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct InMemoryDurableRevocationArchive {
    archive_id: String,
    state: Mutex<InMemoryRevocationArchiveState>,
}

#[cfg(any(test, feature = "test-support"))]
impl InMemoryDurableRevocationArchive {
    /// Construct a new empty in-memory revocation archive with identifier `archive_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `archive_id` is not a valid canonical catalog ID.
    pub fn new(archive_id: impl Into<String>) -> Result<Self, PatchError> {
        let archive_id = archive_id.into();
        if !is_valid_catalog_id(&archive_id) {
            return Err(PatchError::InvalidField {
                field: "archive_id",
            });
        }
        Ok(Self {
            archive_id,
            state: Mutex::new(InMemoryRevocationArchiveState::default()),
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
impl DurableRevocationArchive for InMemoryDurableRevocationArchive {
    fn archive_id(&self) -> &str {
        &self.archive_id
    }

    fn checkpoint(
        &self,
        tenant_id: &TenantId,
        channel_id: &str,
    ) -> Result<Option<RevocationArchiveCheckpoint>, PatchError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| PatchError::RevocationArchiveFailed {
                reason: "in-memory revocation archive lock poisoned",
            })?;
        Ok(guard
            .latest
            .get(&(tenant_id.clone(), channel_id.to_owned()))
            .map(|snap| snap.checkpoint.clone()))
    }

    fn commit_revocations(
        &self,
        tenant_id: &TenantId,
        channel_id: &str,
        expected_previous: Option<&RevocationArchiveCheckpoint>,
        artifacts: &BTreeSet<String>,
        digests: &BTreeSet<Sha256Digest>,
    ) -> Result<RevocationArchiveCheckpoint, PatchError> {
        if !is_valid_catalog_id(channel_id) {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "revocation archive commit channel_id is invalid",
            });
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PatchError::RevocationArchiveFailed {
                reason: "in-memory revocation archive lock poisoned",
            })?;
        let key = (tenant_id.clone(), channel_id.to_owned());
        let existing = guard.latest.get(&key);
        match (existing, expected_previous) {
            (Some(curr), Some(prev)) if curr.checkpoint == *prev => {}
            (None, None) => {}
            _ => {
                return Err(PatchError::RevocationArchiveFailed {
                    reason: "revocation archive expected previous checkpoint mismatch",
                });
            }
        }
        let mut merged_artifacts =
            existing.map_or_else(BTreeSet::new, |curr| curr.revoked_artifacts.clone());
        merged_artifacts.extend(artifacts.iter().cloned());
        let mut merged_digests =
            existing.map_or_else(BTreeSet::new, |curr| curr.revoked_content_digests.clone());
        merged_digests.extend(digests.iter().copied());

        let generation = match expected_previous {
            Some(prev) => prev
                .generation
                .checked_add(1)
                .ok_or(PatchError::EpochExhausted)?,
            None => 1,
        };
        let artifact_count = len_to_u64(
            merged_artifacts.len(),
            "revocation archive artifact count overflow",
        )?;
        let digest_count = len_to_u64(
            merged_digests.len(),
            "revocation archive digest count overflow",
        )?;
        let state_digest = compute_revocation_archive_state_digest(
            tenant_id,
            channel_id,
            &merged_artifacts,
            &merged_digests,
        )?;
        let history_digest = compute_revocation_archive_history_digest(
            &self.archive_id,
            tenant_id,
            channel_id,
            generation,
            expected_previous.map(|prev| prev.history_digest),
            artifact_count,
            digest_count,
            state_digest,
        )?;
        let checkpoint = RevocationArchiveCheckpoint {
            archive_id: self.archive_id.clone(),
            tenant_id: tenant_id.clone(),
            channel_id: channel_id.to_owned(),
            generation,
            artifact_count,
            digest_count,
            state_digest,
            history_digest,
        };
        let snapshot = RevocationArchiveSnapshot {
            checkpoint: checkpoint.clone(),
            revoked_artifacts: merged_artifacts,
            revoked_content_digests: merged_digests,
        };
        guard.history.insert(
            (tenant_id.clone(), channel_id.to_owned(), generation),
            snapshot.clone(),
        );
        guard.latest.insert(key, snapshot);
        Ok(checkpoint)
    }

    fn export_revocations(
        &self,
        tenant_id: &TenantId,
        channel_id: &str,
    ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| PatchError::RevocationArchiveFailed {
                reason: "in-memory revocation archive lock poisoned",
            })?;
        Ok(guard
            .latest
            .get(&(tenant_id.clone(), channel_id.to_owned()))
            .cloned())
    }

    fn export_revocations_at_generation(
        &self,
        tenant_id: &TenantId,
        channel_id: &str,
        generation: u64,
    ) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| PatchError::RevocationArchiveFailed {
                reason: "in-memory revocation archive lock poisoned",
            })?;
        Ok(guard
            .history
            .get(&(tenant_id.clone(), channel_id.to_owned(), generation))
            .cloned())
    }
}

/// Capacity telemetry for a [`ReleaseChannel`]'s bounded revocation sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationCapacityStatus {
    /// Channel identifier.
    pub channel_id: String,
    /// Current number of retained revoked artifact IDs.
    pub artifact_count: usize,
    /// Configured upper bound on retained revoked artifact IDs.
    pub artifact_limit: usize,
    /// Current number of retained revoked payload content digests.
    pub digest_count: usize,
    /// Configured upper bound on retained revoked payload content digests.
    pub digest_limit: usize,
    /// True when retained revoked artifact IDs meet or exceed
    /// [`REVOCATION_CAPACITY_WARNING_PERCENT`] percent of [`Self::artifact_limit`].
    pub artifact_warning: bool,
    /// True when retained revoked content digests meet or exceed
    /// [`REVOCATION_CAPACITY_WARNING_PERCENT`] percent of [`Self::digest_limit`].
    pub digest_warning: bool,
    /// True when the channel is quarantined due to revocation capacity saturation.
    pub quarantined: bool,
}

impl RevocationCapacityStatus {
    /// Return `true` when either revocation set is at or above the warning threshold or the
    /// channel is already quarantined.
    #[must_use]
    pub const fn approaching_capacity(&self) -> bool {
        self.artifact_warning || self.digest_warning || self.quarantined
    }
}

/// Outcome of an emergency revocation cascade across a channel hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyRevocationOutcome {
    /// Sorted channel IDs where the revocation entry was recorded directly.
    pub revoked_channels: Vec<String>,
    /// Sorted channel IDs whose revocation set was already at capacity and were therefore
    /// quarantined fail-closed (blocking promotion, import, and eligibility for themselves and
    /// all descendants until revocation-epoch rotation).
    pub quarantined_channels: Vec<String>,
}

/// Durable state snapshot of a [`ReleaseChannel`] for persistence and restart restoration.
///
/// Persist this snapshot whenever [`promote_channel_pointer`],
/// [`super::import_and_promote_offline_catalog_bundle`], or [`cascade_revocation`] mutates a channel, and
/// reconstruct the channel across restarts via [`ReleaseChannel::restore_anchored`] (or
/// [`ReleaseChannel::restore`] when backed by an atomic linearizable latest-state store) so
/// anti-rollback sequence ceilings, pinned catalog digests, and channel revocations survive
/// process restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseChannelState {
    /// Unique channel identifier.
    pub channel_id: String,
    /// Tenant owning the channel.
    pub tenant_id: TenantId,
    /// Currently pinned catalog snapshot identifier (empty iff `pinned_catalog_sequence == 0`).
    pub pinned_snapshot_id: String,
    /// Currently pinned catalog snapshot SHA-256 content digest (`None` iff unpromoted).
    pub pinned_catalog_digest: Option<Sha256Digest>,
    /// Currently pinned monotonic catalog sequence number (`0` iff unpromoted).
    pub pinned_catalog_sequence: u64,
    /// Monotonic catalog sequence floor inherited from upstream parent promotions (`0` if none).
    pub inherited_sequence_floor: u64,
    /// Catalog SHA-256 digest bound to `inherited_sequence_floor` (`None` iff
    /// `inherited_sequence_floor == 0`).
    pub inherited_sequence_floor_digest: Option<Sha256Digest>,
    /// Channel-level minimum release age in seconds.
    pub min_release_age_secs: u64,
    /// Optional upstream parent channel identifier from which revocations and sequence floors
    /// cascade.
    pub parent_channel_id: Option<String>,
    /// Artifact IDs explicitly revoked in this channel (including inherited parent revocations).
    pub revoked_artifacts: BTreeSet<String>,
    /// Payload SHA-256 content digests explicitly revoked in this channel (including inherited
    /// parent digest revocations), preventing republication under a fresh `artifact_id`.
    pub revoked_content_digests: BTreeSet<Sha256Digest>,
    /// Monotonic revocation-epoch counter incremented by [`rotate_channel_revocation_epoch`].
    pub revocation_epoch: u64,
    /// Whether this channel is quarantined fail-closed after revocation set saturation.
    pub revocation_quarantined: bool,
    /// Overflowing emergency artifact ID revocations persisted while this channel is quarantined so
    /// [`rotate_channel_revocation_epoch`] cannot clear quarantine without preserving them.
    pub pending_quarantined_artifacts: BTreeSet<String>,
    /// Overflowing emergency payload content-digest revocations persisted while this channel is
    /// quarantined so [`rotate_channel_revocation_epoch`] cannot clear quarantine without
    /// preserving them.
    pub pending_quarantined_digests: BTreeSet<Sha256Digest>,
    /// Bounded append-only history of `(catalog_sequence, catalog_digest)` bindings observed by
    /// this channel so historical tenant-wide sequence equivocation remains detectable even after
    /// live pins advance.
    pub observed_sequence_digests: BTreeMap<u64, Sha256Digest>,
    /// Highest historical catalog sequence evicted from [`Self::observed_sequence_digests`] when
    /// the bounded sliding window aged out entries below the effective floor (`0` if no sequence
    /// has ever been evicted).
    pub observed_sequence_evicted_through: u64,
    /// Optional authenticated checkpoint pinning this channel's durable archived revocations inside
    /// a [`DurableRevocationArchive`].
    pub revocation_archive_checkpoint: Option<RevocationArchiveCheckpoint>,
}

/// Externally anchored monotonic watermark used by [`ReleaseChannel::restore_anchored`] and
/// [`ReleaseChannel::restore_anchored_with_archive`] to reject stale or rolled-back durable
/// channel snapshots during recovery from untrusted or replicated storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelMonotonicAnchor {
    /// Minimum permitted [`ReleaseChannel::effective_sequence_floor`] upon restoration.
    pub min_sequence_floor: u64,
    /// Optional catalog SHA-256 digest expected when the restored effective sequence floor equals
    /// `min_sequence_floor`, rejecting equal-sequence digest equivocation across restarts.
    pub min_sequence_floor_digest: Option<Sha256Digest>,
    /// Minimum permitted [`ReleaseChannel::pinned_catalog_sequence`] upon restoration (`0` when no
    /// own-pin floor is anchored yet). Enforced independently of any inherited parent floor so a
    /// child channel whose own pin advanced beneath a higher inherited floor cannot be rolled back
    /// to an older catalog snapshot.
    pub min_own_catalog_sequence: u64,
    /// Optional catalog SHA-256 digest expected when the restored channel's own
    /// [`ReleaseChannel::pinned_catalog_sequence`] equals `min_own_catalog_sequence`, rejecting
    /// equal-sequence digest equivocation independently of any inherited parent floor.
    pub min_own_catalog_digest: Option<Sha256Digest>,
    /// Minimum permitted [`ReleaseChannel::revocation_epoch`] upon restoration.
    pub min_revocation_epoch: u64,
    /// Artifact IDs known to have been revoked that must remain enforced (in memory, pending
    /// quarantine, or verified durable archive) upon restoration.
    pub required_revoked_artifacts: BTreeSet<String>,
    /// Artifact payload SHA-256 content digests known to have been revoked that must remain
    /// enforced (in memory, pending quarantine, or verified durable archive) upon restoration.
    pub required_revoked_content_digests: BTreeSet<Sha256Digest>,
    /// Historical `(catalog_sequence, catalog_digest)` bindings that must remain intact in
    /// [`ReleaseChannel::observed_sequence_digests`] upon restoration so restarts cannot erase
    /// prior equivocation evidence.
    pub required_sequence_digests: BTreeMap<u64, Sha256Digest>,
    /// Optional externally trusted exclusive lower bound (`>= 1`) for historical sequences that
    /// have legitimately aged out of the bounded sliding window
    /// (`MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS`).
    ///
    /// When `None` (fail-closed default), every entry in `required_sequence_digests` must be
    /// present with a matching digest in the restored history map. When `Some(evicted_below)`, a
    /// missing required sequence `seq` is excused only when `seq < evicted_below`, the restored
    /// window is full, `seq < restored.effective_sequence_floor()`, and `seq` is strictly below
    /// the minimum retained sequence.
    pub trusted_evicted_below_sequence: Option<u64>,
    /// Optional minimum [`RevocationArchiveCheckpoint`] that must be preserved upon restoration.
    pub min_revocation_archive_checkpoint: Option<RevocationArchiveCheckpoint>,
    /// Optional trusted expected [`ReleaseChannel::parent_channel_id`] binding upon restoration.
    ///
    /// - `None`: parent linkage is not pinned by this anchor.
    /// - `Some(None)`: the restored channel must be a root channel (`parent_channel_id == None`).
    /// - `Some(Some(parent_id))`: the restored channel must remain linked to `parent_id`,
    ///   preventing attacker reparenting or detachment across restarts.
    pub expected_parent_channel_id: Option<Option<String>>,
    /// When `true`, restoration requires `restored.is_revocation_quarantined() == true`, preventing
    /// tampered durable snapshots from clearing quarantine without an authorized anchor update.
    pub require_revocation_quarantined: bool,
}

/// Named release channel pointing to an immutable [`CatalogSnapshot`].
///
/// Channel pointers, sequence floors, parent linkage, and revocation sets are private so promotion
/// and revocation cascades are enforced exclusively through [`promote_channel_pointer`],
/// [`super::promote_imported_offline_catalog`], [`super::import_and_promote_offline_catalog_bundle`],
/// [`cascade_revocation`], [`cascade_content_digest_revocation`],
/// [`emergency_cascade_artifact_revocation`], [`emergency_cascade_content_digest_revocation`],
/// and [`rotate_channel_revocation_epoch`]. Child channels are constructed via
/// [`ReleaseChannel::new_child`], which atomically inherits the parent's tenant, revocations
/// (artifact IDs and payload digests), revocation epoch/quarantine posture, and effective sequence
/// floor/digest binding. Use [`ReleaseChannel::snapshot_state`] paired with
/// [`ReleaseChannel::restore_anchored`] (or [`ReleaseChannel::restore`]) to persist and restore
/// anti-rollback and revocation state across restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseChannel {
    pub(super) channel_id: String,
    pub(super) tenant_id: TenantId,
    pub(super) pinned_snapshot_id: String,
    pub(super) pinned_catalog_digest: Option<Sha256Digest>,
    pub(super) pinned_catalog_sequence: u64,
    pub(super) inherited_sequence_floor: u64,
    pub(super) inherited_sequence_floor_digest: Option<Sha256Digest>,
    pub(super) min_release_age_secs: u64,
    pub(super) parent_channel_id: Option<String>,
    pub(super) revoked_artifacts: BTreeSet<String>,
    pub(super) revoked_content_digests: BTreeSet<Sha256Digest>,
    pub(super) revocation_epoch: u64,
    pub(super) revocation_quarantined: bool,
    pub(super) pending_quarantined_artifacts: BTreeSet<String>,
    pub(super) pending_quarantined_digests: BTreeSet<Sha256Digest>,
    pub(super) observed_sequence_digests: BTreeMap<u64, Sha256Digest>,
    pub(super) observed_sequence_evicted_through: u64,
    pub(super) revocation_archive_checkpoint: Option<RevocationArchiveCheckpoint>,
}

impl ReleaseChannel {
    /// Construct a new unpromoted root [`ReleaseChannel`] (with no parent channel) after
    /// validating `channel_id`.
    ///
    /// # Persistence Trust Boundary
    ///
    /// This constructor creates a fresh unpromoted root channel at sequence `0`. Do **not** call
    /// `new` to reconstruct an existing persisted channel across restarts; load persisted channel
    /// state from an atomic latest-state store via [`Self::restore_anchored`] (or [`Self::restore`]
    /// when backed by a linearizable latest-state store).
    ///
    /// To create a descendant channel linked to an existing upstream channel, use
    /// [`Self::new_child`], which atomically inherits the parent's tenant, revocations, and
    /// effective sequence floor.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `channel_id` is invalid or exceeds
    /// [`super::MAX_CATALOG_ID_BYTES`].
    pub fn new(
        channel_id: impl Into<String>,
        tenant_id: TenantId,
        min_release_age_secs: u64,
    ) -> Result<Self, PatchError> {
        let channel_id = channel_id.into();
        if !is_valid_catalog_id(&channel_id) {
            return Err(PatchError::InvalidField {
                field: "channel_id",
            });
        }
        Ok(Self {
            channel_id,
            tenant_id,
            pinned_snapshot_id: String::new(),
            pinned_catalog_digest: None,
            pinned_catalog_sequence: 0,
            inherited_sequence_floor: 0,
            inherited_sequence_floor_digest: None,
            min_release_age_secs,
            parent_channel_id: None,
            revoked_artifacts: BTreeSet::new(),
            revoked_content_digests: BTreeSet::new(),
            revocation_epoch: 0,
            revocation_quarantined: false,
            pending_quarantined_artifacts: BTreeSet::new(),
            pending_quarantined_digests: BTreeSet::new(),
            observed_sequence_digests: BTreeMap::new(),
            observed_sequence_evicted_through: 0,
            revocation_archive_checkpoint: None,
        })
    }

    /// Construct a new unpromoted child [`ReleaseChannel`] linked to `parent`, immediately
    /// inheriting `parent.tenant_id()`, all `parent.revoked_artifacts()`,
    /// `parent.revoked_content_digests()`, and pending quarantine revocations, revocation epoch
    /// and quarantine posture, and `parent.effective_sequence_floor()` together with its bound
    /// catalog digest so newly created child channels can never bypass prior parent revocations or
    /// equivocate at/behind the parent's sequence watermark.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `channel_id` is invalid, exceeds
    /// [`super::MAX_CATALOG_ID_BYTES`], or equals `parent.channel_id()`.
    pub fn new_child(
        channel_id: impl Into<String>,
        parent: &Self,
        min_release_age_secs: u64,
    ) -> Result<Self, PatchError> {
        let channel_id = channel_id.into();
        if !is_valid_catalog_id(&channel_id) || channel_id == parent.channel_id {
            return Err(PatchError::InvalidField {
                field: "channel_id",
            });
        }
        Ok(Self {
            channel_id,
            tenant_id: parent.tenant_id.clone(),
            pinned_snapshot_id: String::new(),
            pinned_catalog_digest: None,
            pinned_catalog_sequence: 0,
            inherited_sequence_floor: parent.effective_sequence_floor(),
            inherited_sequence_floor_digest: parent.effective_sequence_floor_digest(),
            min_release_age_secs,
            parent_channel_id: Some(parent.channel_id.clone()),
            revoked_artifacts: parent.revoked_artifacts.clone(),
            revoked_content_digests: parent.revoked_content_digests.clone(),
            revocation_epoch: parent.revocation_epoch,
            revocation_quarantined: parent.revocation_quarantined,
            pending_quarantined_artifacts: parent.pending_quarantined_artifacts.clone(),
            pending_quarantined_digests: parent.pending_quarantined_digests.clone(),
            observed_sequence_digests: parent.observed_sequence_digests.clone(),
            observed_sequence_evicted_through: parent.observed_sequence_evicted_through,
            revocation_archive_checkpoint: None,
        })
    }

    /// Unique channel identifier.
    #[must_use]
    pub fn channel_id(&self) -> &str {
        &self.channel_id
    }

    /// Tenant owning the channel.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Currently pinned catalog snapshot identifier (empty before initial promotion).
    #[must_use]
    pub fn pinned_snapshot_id(&self) -> &str {
        &self.pinned_snapshot_id
    }

    /// Currently pinned catalog snapshot SHA-256 content digest (`None` before initial promotion).
    #[must_use]
    pub const fn pinned_catalog_digest(&self) -> Option<Sha256Digest> {
        self.pinned_catalog_digest
    }

    /// Currently pinned monotonic catalog sequence number (`0` before initial promotion).
    #[must_use]
    pub const fn pinned_catalog_sequence(&self) -> u64 {
        self.pinned_catalog_sequence
    }

    /// Monotonic catalog sequence floor inherited from upstream parent channels (`0` if none).
    #[must_use]
    pub const fn inherited_sequence_floor(&self) -> u64 {
        self.inherited_sequence_floor
    }

    /// Catalog SHA-256 digest bound to [`Self::inherited_sequence_floor`] (`None` when floor is
    /// `0`).
    #[must_use]
    pub const fn inherited_sequence_floor_digest(&self) -> Option<Sha256Digest> {
        self.inherited_sequence_floor_digest
    }

    /// Effective monotonic sequence watermark (`max(pinned_catalog_sequence,
    /// inherited_sequence_floor)`).
    #[must_use]
    pub const fn effective_sequence_floor(&self) -> u64 {
        if self.pinned_catalog_sequence >= self.inherited_sequence_floor {
            self.pinned_catalog_sequence
        } else {
            self.inherited_sequence_floor
        }
    }

    /// Catalog SHA-256 digest bound to [`Self::effective_sequence_floor`] (`None` when floor is
    /// `0`).
    #[must_use]
    pub const fn effective_sequence_floor_digest(&self) -> Option<Sha256Digest> {
        if self.pinned_catalog_sequence >= self.inherited_sequence_floor {
            self.pinned_catalog_digest
        } else {
            self.inherited_sequence_floor_digest
        }
    }

    /// Channel-level minimum release age in seconds.
    #[must_use]
    pub const fn min_release_age_secs(&self) -> u64 {
        self.min_release_age_secs
    }

    /// Optional upstream parent channel identifier from which revocations and sequence floors
    /// cascade.
    #[must_use]
    pub fn parent_channel_id(&self) -> Option<&str> {
        self.parent_channel_id.as_deref()
    }

    /// Artifact IDs explicitly revoked in this channel.
    #[must_use]
    pub const fn revoked_artifacts(&self) -> &BTreeSet<String> {
        &self.revoked_artifacts
    }

    /// Payload SHA-256 content digests explicitly revoked in this channel.
    #[must_use]
    pub const fn revoked_content_digests(&self) -> &BTreeSet<Sha256Digest> {
        &self.revoked_content_digests
    }

    /// Current monotonic revocation-epoch counter for this channel.
    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    /// Returns `true` if this channel is quarantined fail-closed due to revocation capacity
    /// saturation.
    #[must_use]
    pub const fn is_revocation_quarantined(&self) -> bool {
        self.revocation_quarantined
    }

    /// Overflowing emergency artifact ID revocations recorded while quarantined.
    #[must_use]
    pub const fn pending_quarantined_artifacts(&self) -> &BTreeSet<String> {
        &self.pending_quarantined_artifacts
    }

    /// Overflowing emergency payload content-digest revocations recorded while quarantined.
    #[must_use]
    pub const fn pending_quarantined_digests(&self) -> &BTreeSet<Sha256Digest> {
        &self.pending_quarantined_digests
    }

    /// Historical `(catalog_sequence, catalog_digest)` bindings observed by this channel.
    #[must_use]
    pub const fn observed_sequence_digests(&self) -> &BTreeMap<u64, Sha256Digest> {
        &self.observed_sequence_digests
    }

    /// Highest historical catalog sequence evicted from [`Self::observed_sequence_digests`]
    /// (`0` if no sequence has been evicted).
    #[must_use]
    pub const fn observed_sequence_evicted_through(&self) -> u64 {
        self.observed_sequence_evicted_through
    }

    /// Optional authenticated [`RevocationArchiveCheckpoint`] pinned on this channel.
    #[must_use]
    pub const fn revocation_archive_checkpoint(&self) -> Option<&RevocationArchiveCheckpoint> {
        self.revocation_archive_checkpoint.as_ref()
    }

    /// Report current revocation-set utilization, approaching-capacity warning flags, and
    /// quarantine status for this channel.
    #[must_use]
    pub fn revocation_capacity_status(&self) -> RevocationCapacityStatus {
        let artifact_count = self.revoked_artifacts.len();
        let digest_count = self.revoked_content_digests.len();
        let artifact_warning = artifact_count.saturating_mul(100)
            >= MAX_CHANNEL_REVOKED_ARTIFACTS.saturating_mul(REVOCATION_CAPACITY_WARNING_PERCENT);
        let digest_warning = digest_count.saturating_mul(100)
            >= MAX_CHANNEL_REVOKED_CONTENT_DIGESTS
                .saturating_mul(REVOCATION_CAPACITY_WARNING_PERCENT);
        RevocationCapacityStatus {
            channel_id: self.channel_id.clone(),
            artifact_count,
            artifact_limit: MAX_CHANNEL_REVOKED_ARTIFACTS,
            digest_count,
            digest_limit: MAX_CHANNEL_REVOKED_CONTENT_DIGESTS,
            artifact_warning,
            digest_warning,
            quarantined: self.revocation_quarantined,
        }
    }

    /// Export a durable [`ReleaseChannelState`] snapshot of this channel's current pinned catalog
    /// pointer, monotonic sequence floor and digest binding, parent linkage, revocation epoch,
    /// quarantine posture, and revocation sets.
    #[must_use]
    pub fn snapshot_state(&self) -> ReleaseChannelState {
        ReleaseChannelState {
            channel_id: self.channel_id.clone(),
            tenant_id: self.tenant_id.clone(),
            pinned_snapshot_id: self.pinned_snapshot_id.clone(),
            pinned_catalog_digest: self.pinned_catalog_digest,
            pinned_catalog_sequence: self.pinned_catalog_sequence,
            inherited_sequence_floor: self.inherited_sequence_floor,
            inherited_sequence_floor_digest: self.inherited_sequence_floor_digest,
            min_release_age_secs: self.min_release_age_secs,
            parent_channel_id: self.parent_channel_id.clone(),
            revoked_artifacts: self.revoked_artifacts.clone(),
            revoked_content_digests: self.revoked_content_digests.clone(),
            revocation_epoch: self.revocation_epoch,
            revocation_quarantined: self.revocation_quarantined,
            pending_quarantined_artifacts: self.pending_quarantined_artifacts.clone(),
            pending_quarantined_digests: self.pending_quarantined_digests.clone(),
            observed_sequence_digests: self.observed_sequence_digests.clone(),
            observed_sequence_evicted_through: self.observed_sequence_evicted_through,
            revocation_archive_checkpoint: self.revocation_archive_checkpoint.clone(),
        }
    }

    /// Restore a [`ReleaseChannel`] from durable [`ReleaseChannelState`], enforcing tenant
    /// isolation, identifier validity, promoted-vs-unpromoted pointer consistency, inherited floor
    /// digest consistency, and non-empty revocation entries.
    ///
    /// # Storage Freshness Assumption
    ///
    /// This method validates only the internal structural integrity of `state`; it cannot detect
    /// replay of an older persisted snapshot on its own. Callers must load `state` from an atomic,
    /// linearizable latest-state store, or call [`Self::restore_anchored`] with an externally
    /// attested [`ChannelMonotonicAnchor`] to fail closed on stale-snapshot or revocation-dropping
    /// rollbacks.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::TenantMismatch`] if `state.tenant_id != *expected_tenant_id`,
    /// [`PatchError::SequenceDigestEquivocation`] if `pinned_catalog_sequence` and
    /// `inherited_sequence_floor` are equal and non-zero with conflicting digests, or
    /// [`PatchError::InvalidField`] if `channel_id`, `parent_channel_id`, pinned/inherited
    /// sequence-digest consistency, or any entry in `revoked_artifacts` is invalid.
    pub fn restore(
        state: ReleaseChannelState,
        expected_tenant_id: &TenantId,
    ) -> Result<Self, PatchError> {
        if state.tenant_id != *expected_tenant_id {
            return Err(PatchError::TenantMismatch);
        }
        if !is_valid_catalog_id(&state.channel_id) {
            return Err(PatchError::InvalidField {
                field: "channel_id",
            });
        }
        if let Some(parent) = &state.parent_channel_id
            && (!is_valid_catalog_id(parent) || parent == &state.channel_id)
        {
            return Err(PatchError::InvalidField {
                field: "parent_channel_id",
            });
        }
        if state.pinned_catalog_sequence == 0 {
            if !state.pinned_snapshot_id.is_empty() || state.pinned_catalog_digest.is_some() {
                return Err(PatchError::InvalidField {
                    field: "pinned_catalog_sequence",
                });
            }
        } else if !is_valid_catalog_id(&state.pinned_snapshot_id)
            || state.pinned_catalog_digest.is_none()
        {
            return Err(PatchError::InvalidField {
                field: "pinned_catalog_sequence",
            });
        }
        if (state.inherited_sequence_floor == 0) != state.inherited_sequence_floor_digest.is_none()
        {
            return Err(PatchError::InvalidField {
                field: "inherited_sequence_floor",
            });
        }
        if state.pinned_catalog_sequence == state.inherited_sequence_floor
            && state.pinned_catalog_digest != state.inherited_sequence_floor_digest
        {
            return Err(PatchError::SequenceDigestEquivocation);
        }
        if state.revoked_artifacts.len() > MAX_CHANNEL_REVOKED_ARTIFACTS
            || state
                .revoked_artifacts
                .iter()
                .any(|artifact_id| !is_valid_catalog_id(artifact_id))
        {
            return Err(PatchError::InvalidField {
                field: "revoked_artifacts",
            });
        }
        if state.revoked_content_digests.len() > MAX_CHANNEL_REVOKED_CONTENT_DIGESTS {
            return Err(PatchError::InvalidField {
                field: "revoked_content_digests",
            });
        }
        if state.pending_quarantined_artifacts.len() > MAX_PENDING_QUARANTINE_REVOCATIONS
            || state
                .pending_quarantined_artifacts
                .iter()
                .any(|artifact_id| !is_valid_catalog_id(artifact_id))
        {
            return Err(PatchError::InvalidField {
                field: "pending_quarantined_artifacts",
            });
        }
        if state.pending_quarantined_digests.len() > MAX_PENDING_QUARANTINE_REVOCATIONS {
            return Err(PatchError::InvalidField {
                field: "pending_quarantined_digests",
            });
        }
        if (!state.pending_quarantined_artifacts.is_empty()
            || !state.pending_quarantined_digests.is_empty())
            && !state.revocation_quarantined
        {
            return Err(PatchError::InvalidField {
                field: "revocation_quarantined",
            });
        }
        let effective_floor = state
            .pinned_catalog_sequence
            .max(state.inherited_sequence_floor);
        if state.observed_sequence_digests.len() > MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS
            || state
                .observed_sequence_digests
                .keys()
                .any(|&seq| seq == 0 || seq > effective_floor)
        {
            return Err(PatchError::InvalidField {
                field: "observed_sequence_digests",
            });
        }
        if let Some(cp) = &state.revocation_archive_checkpoint {
            cp.validate(&state.tenant_id, &state.channel_id)?;
        }
        let mut observed_sequence_digests = state.observed_sequence_digests;
        let mut observed_sequence_evicted_through = state.observed_sequence_evicted_through;
        if observed_sequence_evicted_through > 0
            && (observed_sequence_evicted_through >= effective_floor
                || observed_sequence_digests
                    .keys()
                    .next()
                    .is_some_and(|&min_s| observed_sequence_evicted_through >= min_s))
        {
            return Err(PatchError::InvalidField {
                field: "observed_sequence_evicted_through",
            });
        }
        record_sequence_digest_sliding(
            &mut observed_sequence_digests,
            &mut observed_sequence_evicted_through,
            state.pinned_catalog_sequence,
            state.pinned_catalog_digest,
            effective_floor,
        )?;
        record_sequence_digest_sliding(
            &mut observed_sequence_digests,
            &mut observed_sequence_evicted_through,
            state.inherited_sequence_floor,
            state.inherited_sequence_floor_digest,
            effective_floor,
        )?;
        if observed_sequence_evicted_through > 0
            && observed_sequence_digests.len() < MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS
        {
            return Err(PatchError::InvalidField {
                field: "observed_sequence_evicted_through",
            });
        }
        Ok(Self {
            channel_id: state.channel_id,
            tenant_id: state.tenant_id,
            pinned_snapshot_id: state.pinned_snapshot_id,
            pinned_catalog_digest: state.pinned_catalog_digest,
            pinned_catalog_sequence: state.pinned_catalog_sequence,
            inherited_sequence_floor: state.inherited_sequence_floor,
            inherited_sequence_floor_digest: state.inherited_sequence_floor_digest,
            min_release_age_secs: state.min_release_age_secs,
            parent_channel_id: state.parent_channel_id,
            revoked_artifacts: state.revoked_artifacts,
            revoked_content_digests: state.revoked_content_digests,
            revocation_epoch: state.revocation_epoch,
            revocation_quarantined: state.revocation_quarantined,
            pending_quarantined_artifacts: state.pending_quarantined_artifacts,
            pending_quarantined_digests: state.pending_quarantined_digests,
            observed_sequence_digests,
            observed_sequence_evicted_through,
            revocation_archive_checkpoint: state.revocation_archive_checkpoint,
        })
    }

    /// Restore a [`ReleaseChannel`] from durable [`ReleaseChannelState`] while enforcing an
    /// external [`ChannelMonotonicAnchor`] against stale-snapshot sequence rollback,
    /// equal-sequence digest equivocation, historical sequence-digest erasure, revocation-epoch
    /// rollback, and dropped artifact or content-digest revocations.
    ///
    /// Fails closed if `state` or `anchor` pins a [`RevocationArchiveCheckpoint`]; use
    /// [`Self::restore_anchored_with_archive`] when backed by a [`DurableRevocationArchive`].
    ///
    /// # Errors
    ///
    /// Returns any error from [`Self::restore_anchored_with_archive`].
    pub fn restore_anchored(
        state: ReleaseChannelState,
        expected_tenant_id: &TenantId,
        anchor: &ChannelMonotonicAnchor,
    ) -> Result<Self, PatchError> {
        Self::restore_anchored_with_archive(state, expected_tenant_id, anchor, None)
    }

    /// Restore a [`ReleaseChannel`] from durable [`ReleaseChannelState`] while enforcing an
    /// external [`ChannelMonotonicAnchor`] and verifying any pinned [`RevocationArchiveCheckpoint`]
    /// against `revocation_archive`.
    ///
    /// # Errors
    ///
    /// Returns any error from [`Self::restore`], [`PatchError::InvalidField`] if anchor fields are
    /// structurally inconsistent (e.g. a non-empty digest at sequence `0` or
    /// `min_own_catalog_sequence > min_sequence_floor`), [`PatchError::CatalogSequenceRollback`] if
    /// `effective_sequence_floor() < anchor.min_sequence_floor` or
    /// `pinned_catalog_sequence() < anchor.min_own_catalog_sequence`,
    /// [`PatchError::SequenceDigestEquivocation`] if `effective_sequence_floor() ==
    /// anchor.min_sequence_floor` and `anchor.min_sequence_floor_digest` disagrees, if
    /// `pinned_catalog_sequence() == anchor.min_own_catalog_sequence` and
    /// `anchor.min_own_catalog_digest` disagrees, or if any entry in
    /// `anchor.required_sequence_digests` is missing or altered,
    /// [`PatchError::ChannelHierarchyInvalid`] if `revocation_epoch() <
    /// anchor.min_revocation_epoch`, [`PatchError::RevocationArchiveFailed`] if the archive
    /// checkpoint regresses or the archive cannot prove coverage, [`PatchError::ArtifactRevoked`]
    /// if any required revoked artifact ID in `anchor` is absent from in-memory, pending, and
    /// archived sets, or [`PatchError::RevokedContentDigestMissing`] if any required revoked
    /// content digest in `anchor` is absent.
    pub fn restore_anchored_with_archive(
        state: ReleaseChannelState,
        expected_tenant_id: &TenantId,
        anchor: &ChannelMonotonicAnchor,
        revocation_archive: Option<&dyn DurableRevocationArchive>,
    ) -> Result<Self, PatchError> {
        let restored = Self::restore(state, expected_tenant_id)?;
        if anchor.min_sequence_floor == 0 && anchor.min_sequence_floor_digest.is_some() {
            return Err(PatchError::InvalidField {
                field: "min_sequence_floor_digest",
            });
        }
        if anchor.min_own_catalog_sequence == 0 && anchor.min_own_catalog_digest.is_some() {
            return Err(PatchError::InvalidField {
                field: "min_own_catalog_digest",
            });
        }
        if anchor.min_own_catalog_sequence > anchor.min_sequence_floor {
            return Err(PatchError::InvalidField {
                field: "min_own_catalog_sequence",
            });
        }
        if anchor.min_own_catalog_sequence == anchor.min_sequence_floor
            && let (Some(own_digest), Some(floor_digest)) = (
                anchor.min_own_catalog_digest,
                anchor.min_sequence_floor_digest,
            )
            && own_digest != floor_digest
        {
            return Err(PatchError::SequenceDigestEquivocation);
        }
        let restored_floor = restored.effective_sequence_floor();
        if restored_floor < anchor.min_sequence_floor {
            return Err(PatchError::CatalogSequenceRollback {
                current_sequence: anchor.min_sequence_floor,
                candidate_sequence: restored_floor,
            });
        }
        if restored_floor == anchor.min_sequence_floor
            && let Some(expected_digest) = anchor.min_sequence_floor_digest
            && restored.effective_sequence_floor_digest() != Some(expected_digest)
        {
            return Err(PatchError::SequenceDigestEquivocation);
        }
        let restored_own_seq = restored.pinned_catalog_sequence();
        if restored_own_seq < anchor.min_own_catalog_sequence {
            return Err(PatchError::CatalogSequenceRollback {
                current_sequence: anchor.min_own_catalog_sequence,
                candidate_sequence: restored_own_seq,
            });
        }
        if restored_own_seq == anchor.min_own_catalog_sequence
            && let Some(expected_own_digest) = anchor.min_own_catalog_digest
            && restored.pinned_catalog_digest() != Some(expected_own_digest)
        {
            return Err(PatchError::SequenceDigestEquivocation);
        }
        if anchor.trusted_evicted_below_sequence == Some(0) {
            return Err(PatchError::InvalidField {
                field: "trusted_evicted_below_sequence",
            });
        }
        let min_retained_seq = restored.observed_sequence_digests.keys().next().copied();
        let window_full =
            restored.observed_sequence_digests.len() >= MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS;
        for (&seq, &expected_digest) in &anchor.required_sequence_digests {
            if seq == 0 {
                return Err(PatchError::InvalidField {
                    field: "required_sequence_digests",
                });
            }
            match restored.observed_sequence_digests.get(&seq) {
                Some(&actual_digest) => {
                    if actual_digest != expected_digest {
                        return Err(PatchError::SequenceDigestEquivocation);
                    }
                }
                None => {
                    let evicted_below_window = window_full
                        && seq <= restored.observed_sequence_evicted_through
                        && anchor
                            .trusted_evicted_below_sequence
                            .is_some_and(|evicted_below| {
                                min_retained_seq.is_some_and(|min_s| evicted_below <= min_s)
                                    && seq < evicted_below
                            });
                    if !evicted_below_window {
                        return Err(PatchError::SequenceDigestEquivocation);
                    }
                }
            }
        }
        if restored.revocation_epoch < anchor.min_revocation_epoch {
            return Err(PatchError::ChannelHierarchyInvalid {
                reason: "restored revocation epoch regresses below monotonic anchor",
            });
        }
        if let Some(expected_parent) = &anchor.expected_parent_channel_id {
            if let Some(parent_id) = expected_parent
                && (!is_valid_catalog_id(parent_id) || parent_id == &restored.channel_id)
            {
                return Err(PatchError::InvalidField {
                    field: "expected_parent_channel_id",
                });
            }
            if restored.parent_channel_id != *expected_parent {
                return Err(PatchError::ChannelHierarchyInvalid {
                    reason: "restored channel parent linkage disagrees with monotonic anchor",
                });
            }
        }
        if anchor.require_revocation_quarantined && !restored.revocation_quarantined {
            return Err(PatchError::ChannelHierarchyInvalid {
                reason: "restored channel cleared required revocation quarantine",
            });
        }
        if let Some(min_cp) = &anchor.min_revocation_archive_checkpoint {
            min_cp.validate(expected_tenant_id, &restored.channel_id)?;
            let Some(restored_cp) = &restored.revocation_archive_checkpoint else {
                return Err(PatchError::RevocationArchiveFailed {
                    reason: "restored channel dropped pinned revocation archive checkpoint",
                });
            };
            verify_revocation_checkpoint_monotonicity(min_cp, restored_cp)?;
        }
        let archived = load_verified_archived_revocations(&restored, revocation_archive)?;
        for required_revoked in &anchor.required_revoked_artifacts {
            let in_archive = archived
                .as_ref()
                .is_some_and(|snap| snap.revoked_artifacts.contains(required_revoked));
            if !restored.revoked_artifacts.contains(required_revoked)
                && !restored
                    .pending_quarantined_artifacts
                    .contains(required_revoked)
                && !in_archive
            {
                return Err(PatchError::ArtifactRevoked {
                    artifact_id: required_revoked.clone(),
                });
            }
        }
        for required_digest in &anchor.required_revoked_content_digests {
            let in_archive = archived
                .as_ref()
                .is_some_and(|snap| snap.revoked_content_digests.contains(required_digest));
            if !restored.revoked_content_digests.contains(required_digest)
                && !restored
                    .pending_quarantined_digests
                    .contains(required_digest)
                && !in_archive
            {
                return Err(PatchError::RevokedContentDigestMissing {
                    content_digest: *required_digest,
                });
            }
        }
        Ok(restored)
    }
}

pub(super) struct ResolvedChannelAncestry {
    pub(super) effective_revoked: BTreeSet<String>,
    pub(super) effective_revoked_digests: BTreeSet<Sha256Digest>,
    pub(super) in_memory_propagated_revoked: BTreeSet<String>,
    pub(super) in_memory_propagated_revoked_digests: BTreeSet<Sha256Digest>,
    pub(super) ancestor_in_memory_revoked: BTreeSet<String>,
    pub(super) ancestor_in_memory_revoked_digests: BTreeSet<Sha256Digest>,
    pub(super) ancestor_sequence_floor: u64,
    pub(super) ancestor_sequence_floor_digest: Option<Sha256Digest>,
    pub(super) ancestor_sequence_digests: BTreeMap<u64, Sha256Digest>,
    pub(super) ancestor_quarantined: Option<String>,
    pub(super) effective_quarantined: bool,
}

fn verify_revocation_checkpoint_monotonicity(
    pinned: &RevocationArchiveCheckpoint,
    candidate: &RevocationArchiveCheckpoint,
) -> Result<(), PatchError> {
    if candidate.archive_id != pinned.archive_id {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive identifier changed unexpectedly",
        });
    }
    if candidate.tenant_id != pinned.tenant_id {
        return Err(PatchError::TenantMismatch);
    }
    if candidate.channel_id != pinned.channel_id {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive checkpoint channel_id mismatch",
        });
    }
    if candidate.generation < pinned.generation {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive checkpoint generation regressed",
        });
    }
    if candidate.generation == pinned.generation && candidate != pinned {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive checkpoint mutated at unchanged generation",
        });
    }
    if candidate.artifact_count < pinned.artifact_count
        || candidate.digest_count < pinned.digest_count
    {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive checkpoint entry count regressed",
        });
    }
    if pinned.generation.checked_add(1) == Some(candidate.generation) {
        let expected_history = compute_revocation_archive_history_digest(
            &candidate.archive_id,
            &candidate.tenant_id,
            &candidate.channel_id,
            candidate.generation,
            Some(pinned.history_digest),
            candidate.artifact_count,
            candidate.digest_count,
            candidate.state_digest,
        )?;
        if candidate.history_digest != expected_history {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "revocation archive checkpoint history chain verification failed",
            });
        }
    }
    Ok(())
}

fn verify_exported_revocation_snapshot(
    tenant_id: &TenantId,
    channel_id: &str,
    expected_cp: &RevocationArchiveCheckpoint,
    expected_prev_history: Option<Sha256Digest>,
    exported: &RevocationArchiveSnapshot,
) -> Result<(), PatchError> {
    if exported.checkpoint != *expected_cp {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "exported revocation snapshot checkpoint disagrees with expected checkpoint",
        });
    }
    let exported_artifacts_u64 = len_to_u64(
        exported.revoked_artifacts.len(),
        "exported revocation artifact count overflow",
    )?;
    let exported_digests_u64 = len_to_u64(
        exported.revoked_content_digests.len(),
        "exported revocation digest count overflow",
    )?;
    if exported_artifacts_u64 != expected_cp.artifact_count
        || exported_digests_u64 != expected_cp.digest_count
    {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "exported revocation counts disagree with authenticated checkpoint",
        });
    }
    let recomputed_state = compute_revocation_archive_state_digest(
        tenant_id,
        channel_id,
        &exported.revoked_artifacts,
        &exported.revoked_content_digests,
    )?;
    if recomputed_state != expected_cp.state_digest {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "exported revocation state digest disagrees with authenticated checkpoint",
        });
    }
    if expected_cp.generation == 1 || expected_prev_history.is_some() {
        let prev = if expected_cp.generation == 1 {
            None
        } else {
            expected_prev_history
        };
        let recomputed_history = compute_revocation_archive_history_digest(
            &expected_cp.archive_id,
            &expected_cp.tenant_id,
            &expected_cp.channel_id,
            expected_cp.generation,
            prev,
            expected_cp.artifact_count,
            expected_cp.digest_count,
            recomputed_state,
        )?;
        if recomputed_history != expected_cp.history_digest {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "revocation archive history digest verification failed",
            });
        }
    }
    Ok(())
}

fn load_verified_archived_revocations(
    channel: &ReleaseChannel,
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<Option<RevocationArchiveSnapshot>, PatchError> {
    let Some(pinned_cp) = &channel.revocation_archive_checkpoint else {
        return Ok(None);
    };
    pinned_cp.validate(&channel.tenant_id, &channel.channel_id)?;
    let Some(archive) = revocation_archive else {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "channel pins a durable revocation archive checkpoint but no archive was supplied",
        });
    };
    if archive.archive_id() != pinned_cp.archive_id {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "supplied revocation archive identifier does not match channel pinned checkpoint",
        });
    }
    let Some(live_cp) = archive.checkpoint(&channel.tenant_id, &channel.channel_id)? else {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "durable revocation archive is missing checkpoint for pinned channel",
        });
    };
    live_cp.validate(&channel.tenant_id, &channel.channel_id)?;
    if live_cp.archive_id != pinned_cp.archive_id {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive identifier changed unexpectedly",
        });
    }
    if live_cp.tenant_id != pinned_cp.tenant_id {
        return Err(PatchError::TenantMismatch);
    }
    if live_cp.channel_id != pinned_cp.channel_id {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "revocation archive checkpoint channel_id mismatch",
        });
    }
    if live_cp != *pinned_cp {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "live revocation archive checkpoint disagrees with channel pinned checkpoint",
        });
    }

    let Some(exported) = archive.export_revocations(&channel.tenant_id, &channel.channel_id)?
    else {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "durable revocation archive is missing exported snapshot for pinned channel",
        });
    };
    verify_exported_revocation_snapshot(
        &channel.tenant_id,
        &channel.channel_id,
        pinned_cp,
        None,
        &exported,
    )?;
    Ok(Some(exported))
}

fn load_verified_target_revocations_for_rotation(
    channel: &ReleaseChannel,
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<
    (
        Option<RevocationArchiveSnapshot>,
        Option<RevocationArchiveSnapshot>,
    ),
    PatchError,
> {
    let Some(archive) = revocation_archive else {
        return Ok((load_verified_archived_revocations(channel, None)?, None));
    };
    if !is_valid_catalog_id(archive.archive_id()) {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "durable revocation archive identifier is invalid",
        });
    }
    if let Some(pinned_cp) = &channel.revocation_archive_checkpoint {
        pinned_cp.validate(&channel.tenant_id, &channel.channel_id)?;
        if archive.archive_id() != pinned_cp.archive_id {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "durable revocation archive identifier disagrees with channel checkpoint",
            });
        }
        let Some(live_cp) = archive.checkpoint(&channel.tenant_id, &channel.channel_id)? else {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "durable revocation archive is missing checkpoint for pinned channel",
            });
        };
        live_cp.validate(&channel.tenant_id, &channel.channel_id)?;
        verify_revocation_checkpoint_monotonicity(pinned_cp, &live_cp)?;
        if live_cp == *pinned_cp {
            let exported = load_verified_archived_revocations(channel, Some(archive))?;
            return Ok((exported, None));
        }
        let expected_next_gen = pinned_cp
            .generation
            .checked_add(1)
            .ok_or(PatchError::EpochExhausted)?;
        if live_cp.generation != expected_next_gen {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "live revocation archive checkpoint cannot be reconciled with channel pinned checkpoint",
            });
        }
        let Some(prior_exported) = archive.export_revocations_at_generation(
            &channel.tenant_id,
            &channel.channel_id,
            pinned_cp.generation,
        )?
        else {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "durable revocation archive is missing prior generation snapshot required to verify interrupted rotation",
            });
        };
        verify_exported_revocation_snapshot(
            &channel.tenant_id,
            &channel.channel_id,
            pinned_cp,
            None,
            &prior_exported,
        )?;
        let Some(exported) = archive.export_revocations(&channel.tenant_id, &channel.channel_id)?
        else {
            return Err(PatchError::RevocationArchiveFailed {
                reason: "durable revocation archive is missing exported snapshot for interrupted rotation",
            });
        };
        verify_exported_revocation_snapshot(
            &channel.tenant_id,
            &channel.channel_id,
            &live_cp,
            Some(pinned_cp.history_digest),
            &exported,
        )?;
        // Subset coverage of `prior_exported` (together with local, ancestor, retained, and
        // newly-revoked sets) is enforced by `rotate_channel_revocation_epoch_with_archive` via
        // `forbidden_artifacts.is_subset(&reconciled.revoked_artifacts)` and
        // `forbidden_digests.is_subset(&reconciled.revoked_content_digests)`.
        return Ok((Some(prior_exported), Some(exported)));
    }

    let Some(live_cp) = archive.checkpoint(&channel.tenant_id, &channel.channel_id)? else {
        return Ok((None, None));
    };
    live_cp.validate(&channel.tenant_id, &channel.channel_id)?;
    if live_cp.archive_id != archive.archive_id() || live_cp.generation != 1 {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "unpinned channel cannot reconcile non-genesis revocation archive checkpoint",
        });
    }
    let Some(exported) = archive.export_revocations(&channel.tenant_id, &channel.channel_id)?
    else {
        return Err(PatchError::RevocationArchiveFailed {
            reason: "durable revocation archive is missing exported snapshot for interrupted genesis rotation",
        });
    };
    verify_exported_revocation_snapshot(
        &channel.tenant_id,
        &channel.channel_id,
        &live_cp,
        None,
        &exported,
    )?;
    Ok((Some(exported.clone()), Some(exported)))
}

pub(super) fn validate_channel_map_keys(
    channels: &BTreeMap<String, ReleaseChannel>,
) -> Result<(), PatchError> {
    for (map_key, ch) in channels {
        if map_key != &ch.channel_id {
            return Err(PatchError::ChannelMapInconsistent {
                map_key: map_key.clone(),
                channel_id: ch.channel_id.clone(),
            });
        }
    }
    Ok(())
}

fn record_sequence_digest(
    map: &mut BTreeMap<u64, Sha256Digest>,
    sequence: u64,
    digest: Option<Sha256Digest>,
) -> Result<(), PatchError> {
    if sequence == 0 {
        return Ok(());
    }
    let Some(digest) = digest else {
        return Err(PatchError::SequenceDigestEquivocation);
    };
    if let Some(existing) = map.insert(sequence, digest)
        && existing != digest
    {
        return Err(PatchError::SequenceDigestEquivocation);
    }
    Ok(())
}

pub(super) fn record_sequence_digest_sliding(
    map: &mut BTreeMap<u64, Sha256Digest>,
    evicted_through: &mut u64,
    sequence: u64,
    digest: Option<Sha256Digest>,
    effective_floor: u64,
) -> Result<(), PatchError> {
    if sequence == 0 {
        return Ok(());
    }
    let Some(digest) = digest else {
        return Err(PatchError::SequenceDigestEquivocation);
    };
    if let Some(&existing) = map.get(&sequence) {
        if existing != digest {
            return Err(PatchError::SequenceDigestEquivocation);
        }
        return Ok(());
    }
    if sequence <= *evicted_through {
        return Err(PatchError::SequenceDigestEquivocation);
    }
    while map.len() >= MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS {
        let Some((&oldest_seq, _)) = map.first_key_value() else {
            break;
        };
        if oldest_seq < effective_floor {
            let _ = map.pop_first();
            *evicted_through = (*evicted_through).max(oldest_seq);
        } else {
            break;
        }
    }
    if map.len() >= MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS {
        return Err(PatchError::InvalidField {
            field: "observed_sequence_digests",
        });
    }
    map.insert(sequence, digest);
    Ok(())
}

struct PreparedObservedSequenceDigests {
    target: BTreeMap<u64, Sha256Digest>,
    target_evicted_through: u64,
    descendants: BTreeMap<String, (BTreeMap<u64, Sha256Digest>, u64)>,
}

fn prepare_observed_sequence_digests(
    channels: &BTreeMap<String, ReleaseChannel>,
    target: &ReleaseChannel,
    descendants: &[String],
    ancestor_sequence_floor: u64,
    sequence: u64,
    digest: Sha256Digest,
) -> Result<PreparedObservedSequenceDigests, PatchError> {
    let target_next_floor = sequence.max(ancestor_sequence_floor);
    let mut prepared_target = target.observed_sequence_digests.clone();
    let mut target_evicted_through = target.observed_sequence_evicted_through;
    record_sequence_digest_sliding(
        &mut prepared_target,
        &mut target_evicted_through,
        sequence,
        Some(digest),
        target_next_floor,
    )?;

    let mut prepared_descendants = BTreeMap::new();
    for desc_id in descendants {
        if let Some(desc_ch) = channels.get(desc_id) {
            let desc_next_floor = desc_ch.effective_sequence_floor().max(sequence);
            let mut desc_map = desc_ch.observed_sequence_digests.clone();
            let mut desc_evicted_through = desc_ch.observed_sequence_evicted_through;
            record_sequence_digest_sliding(
                &mut desc_map,
                &mut desc_evicted_through,
                sequence,
                Some(digest),
                desc_next_floor,
            )?;
            prepared_descendants.insert(desc_id.clone(), (desc_map, desc_evicted_through));
        }
    }

    Ok(PreparedObservedSequenceDigests {
        target: prepared_target,
        target_evicted_through,
        descendants: prepared_descendants,
    })
}

pub(super) fn resolve_channel_ancestry_with_archive(
    channels: &BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<ResolvedChannelAncestry, PatchError> {
    let (ancestry, _) =
        resolve_channel_ancestry_inner(channels, channel_id, revocation_archive, false)?;
    Ok(ancestry)
}

fn resolve_channel_ancestry_inner(
    channels: &BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    revocation_archive: Option<&dyn DurableRevocationArchive>,
    allow_target_rotation_reconciliation: bool,
) -> Result<(ResolvedChannelAncestry, Option<RevocationArchiveSnapshot>), PatchError> {
    validate_channel_map_keys(channels)?;
    let Some(target) = channels.get(channel_id) else {
        return Err(PatchError::ChannelNotFound {
            channel_id: channel_id.to_owned(),
        });
    };

    let mut in_memory_propagated_revoked = target.revoked_artifacts.clone();
    in_memory_propagated_revoked.extend(target.pending_quarantined_artifacts.iter().cloned());
    let mut in_memory_propagated_revoked_digests = target.revoked_content_digests.clone();
    in_memory_propagated_revoked_digests.extend(target.pending_quarantined_digests.iter().copied());

    let mut effective_revoked = in_memory_propagated_revoked.clone();
    let mut effective_revoked_digests = in_memory_propagated_revoked_digests.clone();
    let (target_archived, reconciled_target_archive) = if allow_target_rotation_reconciliation {
        load_verified_target_revocations_for_rotation(target, revocation_archive)?
    } else {
        (
            load_verified_archived_revocations(target, revocation_archive)?,
            None,
        )
    };
    if let Some(target_archived) = target_archived {
        effective_revoked.extend(target_archived.revoked_artifacts);
        effective_revoked_digests.extend(target_archived.revoked_content_digests);
    }

    let mut ancestor_in_memory_revoked = BTreeSet::new();
    let mut ancestor_in_memory_revoked_digests = BTreeSet::new();
    let mut ancestor_quarantined: Option<String> = None;
    let mut effective_quarantined = target.revocation_quarantined;
    let mut ancestor_sequence_digests = BTreeMap::new();
    let mut ancestor_floor_candidates = BTreeMap::new();
    record_sequence_digest(
        &mut ancestor_sequence_digests,
        target.inherited_sequence_floor,
        target.inherited_sequence_floor_digest,
    )?;
    record_sequence_digest(
        &mut ancestor_floor_candidates,
        target.inherited_sequence_floor,
        target.inherited_sequence_floor_digest,
    )?;

    let mut visited = BTreeSet::new();
    visited.insert(target.channel_id.as_str());

    let mut cursor = target;
    while let Some(parent_id) = cursor.parent_channel_id.as_deref() {
        if !visited.insert(parent_id) {
            return Err(PatchError::ChannelHierarchyInvalid {
                reason: "channel parent hierarchy contains a cycle",
            });
        }
        let Some(parent) = channels.get(parent_id) else {
            return Err(PatchError::ChannelHierarchyInvalid {
                reason: "parent channel is missing from channel map",
            });
        };
        if parent.tenant_id != target.tenant_id {
            return Err(PatchError::TenantMismatch);
        }
        if parent.revocation_quarantined {
            effective_quarantined = true;
            if ancestor_quarantined.is_none() {
                ancestor_quarantined = Some(parent.channel_id.clone());
            }
        }
        ancestor_in_memory_revoked.extend(parent.revoked_artifacts.iter().cloned());
        ancestor_in_memory_revoked.extend(parent.pending_quarantined_artifacts.iter().cloned());
        ancestor_in_memory_revoked_digests.extend(parent.revoked_content_digests.iter().copied());
        ancestor_in_memory_revoked_digests
            .extend(parent.pending_quarantined_digests.iter().copied());
        in_memory_propagated_revoked.extend(parent.revoked_artifacts.iter().cloned());
        in_memory_propagated_revoked.extend(parent.pending_quarantined_artifacts.iter().cloned());
        in_memory_propagated_revoked_digests.extend(parent.revoked_content_digests.iter().copied());
        in_memory_propagated_revoked_digests
            .extend(parent.pending_quarantined_digests.iter().copied());
        effective_revoked.extend(parent.revoked_artifacts.iter().cloned());
        effective_revoked.extend(parent.pending_quarantined_artifacts.iter().cloned());
        effective_revoked_digests.extend(parent.revoked_content_digests.iter().copied());
        effective_revoked_digests.extend(parent.pending_quarantined_digests.iter().copied());
        if let Some(parent_archived) =
            load_verified_archived_revocations(parent, revocation_archive)?
        {
            effective_revoked.extend(parent_archived.revoked_artifacts);
            effective_revoked_digests.extend(parent_archived.revoked_content_digests);
        }
        record_sequence_digest(
            &mut ancestor_sequence_digests,
            parent.pinned_catalog_sequence,
            parent.pinned_catalog_digest,
        )?;
        record_sequence_digest(
            &mut ancestor_sequence_digests,
            parent.inherited_sequence_floor,
            parent.inherited_sequence_floor_digest,
        )?;
        for (&seq, &digest) in &parent.observed_sequence_digests {
            record_sequence_digest(&mut ancestor_sequence_digests, seq, Some(digest))?;
        }
        record_sequence_digest(
            &mut ancestor_floor_candidates,
            parent.pinned_catalog_sequence,
            parent.pinned_catalog_digest,
        )?;
        record_sequence_digest(
            &mut ancestor_floor_candidates,
            parent.inherited_sequence_floor,
            parent.inherited_sequence_floor_digest,
        )?;
        cursor = parent;
    }

    let (ancestor_sequence_floor, ancestor_sequence_floor_digest) = ancestor_floor_candidates
        .last_key_value()
        .map_or((0, None), |(&seq, &digest)| (seq, Some(digest)));

    Ok((
        ResolvedChannelAncestry {
            effective_revoked,
            effective_revoked_digests,
            in_memory_propagated_revoked,
            in_memory_propagated_revoked_digests,
            ancestor_in_memory_revoked,
            ancestor_in_memory_revoked_digests,
            ancestor_sequence_floor,
            ancestor_sequence_floor_digest,
            ancestor_sequence_digests,
            ancestor_quarantined,
            effective_quarantined,
        },
        reconciled_target_archive,
    ))
}
/// Inspect all channels in `channels` and return capacity telemetry for every channel that has
/// reached [`REVOCATION_CAPACITY_WARNING_PERCENT`] percent of either revocation set bound or is
/// currently quarantined.
///
/// # Errors
///
/// Returns [`PatchError::ChannelMapInconsistent`] if any map key disagrees with its stored
/// `channel_id`.
pub fn check_revocation_capacity_warnings(
    channels: &BTreeMap<String, ReleaseChannel>,
) -> Result<Vec<RevocationCapacityStatus>, PatchError> {
    validate_channel_map_keys(channels)?;
    let mut warnings = Vec::new();
    for channel in channels.values() {
        let status = channel.revocation_capacity_status();
        if status.approaching_capacity() {
            warnings.push(status);
        }
    }
    Ok(warnings)
}

struct PreparedDescendantRevocations {
    primary_artifacts: Vec<String>,
    pending_artifacts: Vec<String>,
    primary_digests: Vec<Sha256Digest>,
    pending_digests: Vec<Sha256Digest>,
    quarantined: bool,
}

fn prepare_descendant_revocation_update(
    desc_ch: &ReleaseChannel,
    extra_artifacts: &BTreeSet<String>,
    extra_digests: &BTreeSet<Sha256Digest>,
) -> Result<PreparedDescendantRevocations, PatchError> {
    let mut avail_art =
        MAX_CHANNEL_REVOKED_ARTIFACTS.saturating_sub(desc_ch.revoked_artifacts.len());
    let mut avail_pending_art = MAX_PENDING_QUARANTINE_REVOCATIONS
        .saturating_sub(desc_ch.pending_quarantined_artifacts.len());
    let mut primary_artifacts = Vec::new();
    let mut pending_artifacts = Vec::new();
    let mut overflowed = false;
    for artifact_id in extra_artifacts {
        if desc_ch.revoked_artifacts.contains(artifact_id.as_str()) {
            continue;
        }
        if avail_art > 0 {
            primary_artifacts.push(artifact_id.clone());
            avail_art -= 1;
        } else {
            overflowed = true;
            if !desc_ch
                .pending_quarantined_artifacts
                .contains(artifact_id.as_str())
            {
                if avail_pending_art == 0 {
                    return Err(PatchError::InvalidField {
                        field: "pending_quarantined_artifacts",
                    });
                }
                pending_artifacts.push(artifact_id.clone());
                avail_pending_art -= 1;
            }
        }
    }

    let mut avail_dig =
        MAX_CHANNEL_REVOKED_CONTENT_DIGESTS.saturating_sub(desc_ch.revoked_content_digests.len());
    let mut avail_pending_dig = MAX_PENDING_QUARANTINE_REVOCATIONS
        .saturating_sub(desc_ch.pending_quarantined_digests.len());
    let mut primary_digests = Vec::new();
    let mut pending_digests = Vec::new();
    for digest in extra_digests {
        if desc_ch.revoked_content_digests.contains(digest) {
            continue;
        }
        if avail_dig > 0 {
            primary_digests.push(*digest);
            avail_dig -= 1;
        } else {
            overflowed = true;
            if !desc_ch.pending_quarantined_digests.contains(digest) {
                if avail_pending_dig == 0 {
                    return Err(PatchError::InvalidField {
                        field: "pending_quarantined_digests",
                    });
                }
                pending_digests.push(*digest);
                avail_pending_dig -= 1;
            }
        }
    }

    Ok(PreparedDescendantRevocations {
        primary_artifacts,
        pending_artifacts,
        primary_digests,
        pending_digests,
        quarantined: overflowed,
    })
}

fn check_revocation_union_bounds(
    existing_artifacts: &BTreeSet<String>,
    extra_artifacts: &BTreeSet<String>,
    existing_digests: &BTreeSet<Sha256Digest>,
    extra_digests: &BTreeSet<Sha256Digest>,
) -> Result<(), PatchError> {
    let added_artifacts = extra_artifacts
        .iter()
        .filter(|id| !existing_artifacts.contains(id.as_str()))
        .count();
    if existing_artifacts.len().saturating_add(added_artifacts) > MAX_CHANNEL_REVOKED_ARTIFACTS {
        return Err(PatchError::InvalidField {
            field: "revoked_artifacts",
        });
    }
    let added_digests = extra_digests
        .iter()
        .filter(|digest| !existing_digests.contains(digest))
        .count();
    if existing_digests.len().saturating_add(added_digests) > MAX_CHANNEL_REVOKED_CONTENT_DIGESTS {
        return Err(PatchError::InvalidField {
            field: "revoked_content_digests",
        });
    }
    Ok(())
}

pub(super) fn check_tenant_sequence_digest_consistency(
    channels: &BTreeMap<String, ReleaseChannel>,
    tenant_id: &TenantId,
    candidate_sequence: u64,
    candidate_digest: Sha256Digest,
) -> Result<(), PatchError> {
    let mut tenant_sequence_digests = BTreeMap::new();
    let mut tenant_evicted_through = 0u64;
    for ch in channels.values() {
        if ch.tenant_id != *tenant_id {
            continue;
        }
        tenant_evicted_through = tenant_evicted_through.max(ch.observed_sequence_evicted_through);
        record_sequence_digest(
            &mut tenant_sequence_digests,
            ch.pinned_catalog_sequence,
            ch.pinned_catalog_digest,
        )?;
        record_sequence_digest(
            &mut tenant_sequence_digests,
            ch.inherited_sequence_floor,
            ch.inherited_sequence_floor_digest,
        )?;
        for (&seq, &digest) in &ch.observed_sequence_digests {
            record_sequence_digest(&mut tenant_sequence_digests, seq, Some(digest))?;
        }
    }
    if let Some(&existing) = tenant_sequence_digests.get(&candidate_sequence) {
        if existing != candidate_digest {
            return Err(PatchError::SequenceDigestEquivocation);
        }
        return Ok(());
    }
    if candidate_sequence <= tenant_evicted_through {
        return Err(PatchError::SequenceHistoryEvicted {
            candidate_sequence,
            evicted_through: tenant_evicted_through,
        });
    }
    Ok(())
}

pub(super) fn check_sequence_digest_binding(
    ancestry: &ResolvedChannelAncestry,
    sequence: u64,
    digest: Sha256Digest,
) -> Result<(), PatchError> {
    if let Some(&bound_digest) = ancestry.ancestor_sequence_digests.get(&sequence)
        && bound_digest != digest
    {
        return Err(PatchError::SequenceDigestEquivocation);
    }
    Ok(())
}

pub(super) fn collect_snapshot_revoked_digests(
    snap: &CatalogSnapshot,
    ancestry_digests: &BTreeSet<Sha256Digest>,
) -> BTreeSet<Sha256Digest> {
    let mut combined = ancestry_digests.clone();
    for artifact in snap.artifacts.values() {
        if artifact.revoked {
            combined.insert(artifact.content_digest);
        }
    }
    combined
}

fn collect_descendants_fail_closed(
    channels: &BTreeMap<String, ReleaseChannel>,
    root_channel_id: &str,
) -> Result<Vec<String>, PatchError> {
    let Some(root_tenant) = channels.get(root_channel_id).map(|c| &c.tenant_id) else {
        return Err(PatchError::ChannelNotFound {
            channel_id: root_channel_id.to_owned(),
        });
    };

    let mut queue = vec![root_channel_id.to_owned()];
    let mut visited = BTreeSet::from([root_channel_id.to_owned()]);
    let mut descendants = Vec::new();

    while let Some(current_id) = queue.pop() {
        for candidate in channels.values() {
            if candidate.parent_channel_id.as_deref() != Some(current_id.as_str()) {
                continue;
            }
            if &candidate.tenant_id != root_tenant {
                return Err(PatchError::TenantMismatch);
            }
            if !visited.insert(candidate.channel_id.clone()) {
                return Err(PatchError::ChannelHierarchyInvalid {
                    reason: "channel descendant hierarchy contains a cycle",
                });
            }
            descendants.push(candidate.channel_id.clone());
            queue.push(candidate.channel_id.clone());
        }
    }

    descendants.sort();
    Ok(descendants)
}

/// Promote `channel_id` inside `channels` to `target_snapshot` after verifying channel map
/// consistency, authoritative parent ancestry (rejecting missing parents, parent cycles, and
/// cross-tenant parent/descendant links), tenant isolation, snapshot freshness, strictly
/// increasing monotonic sequence (`target > channel.pinned_catalog_sequence()` and
/// `target >= effective ancestor sequence floor`), revocation monotonicity across the entire
/// ancestry chain (admitting signed `artifact.revoked == true` tombstones while rejecting any
/// attempted un-revocation of an artifact revoked in this channel or any ancestor), and the
/// release-age gate on every non-revoked artifact in the verified snapshot (supporting distinct
/// per-artifact emergency age waivers in `waivers`).
///
/// On success, every artifact marked `revoked == true` in `target_snapshot` (together with all
/// inherited ancestor revocations) and the promoted sequence watermark are atomically propagated
/// to `channel_id` and all descendant channels in `channels`. Returns the sorted list of updated
/// channel IDs (`channel_id` plus its descendants).
///
/// # Security & Authorization Boundary
///
/// This function enforces **catalog and channel integrity** only (tenant isolation, channel
/// hierarchy consistency, snapshot freshness, monotonic sequence & equivocation checks,
/// revocation monotonicity, and release-age / dual-approver waiver gating) against an already
/// cryptographically verified [`VerifiedCatalogSnapshot`].
///
/// It does **not** enforce **channel-promotion authorization**: a [`VerifiedCatalogSnapshot`]
/// proves that a tenant-authorized [`super::SignerPurpose::CatalogSnapshot`] signer attested to
/// the snapshot payload, not that any particular operator or workflow is permitted to advance
/// `channel_id` (and its descendant channels) to that snapshot. Callers (such as control-plane
/// admission handlers) MUST independently authenticate the acting principal and verify tenant
/// RBAC/ABAC authorization to promote `channel_id` before invoking this function.
///
/// # Errors
///
/// Returns [`PatchError`] if `channels` has inconsistent keys, `channel_id` is absent, parent or
/// descendant hierarchy links are missing, cyclic, or cross-tenant, tenant IDs mismatch,
/// `target_snapshot` is future-dated or expired, `target_snapshot.catalog_sequence` regresses
/// against the channel's pinned sequence or ancestor floor, `waivers` contains duplicate waivers,
/// any already-revoked artifact is presented as un-revoked (`artifact.revoked == false`), any
/// artifact has a future publication timestamp, or any non-revoked artifact fails
/// [`enforce_release_age_gate`].
pub fn promote_channel_pointer(
    channels: &mut BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    target_snapshot: &VerifiedCatalogSnapshot,
    now_secs: i64,
    waivers: &[VerifiedEmergencyAgeWaiver],
) -> Result<Vec<String>, PatchError> {
    promote_channel_pointer_with_archive(
        channels,
        channel_id,
        target_snapshot,
        now_secs,
        waivers,
        None,
    )
}

/// Archive-aware variant of [`promote_channel_pointer`] consulting an optional
/// [`DurableRevocationArchive`] whenever `channel_id` or any ancestor pins an archived revocation
/// checkpoint.
///
/// # Security & Authorization Boundary
///
/// Like [`promote_channel_pointer`], this function enforces catalog, archive, and channel
/// integrity invariants only; callers MUST enforce actor authentication and channel-promotion
/// authorization for `channel_id` before calling it.
///
/// # Errors
///
/// Returns [`PatchError`] atomically without mutating `channels` on any validation, archive,
/// hierarchy, sequence, equivocation, revocation, or release-age failure.
pub fn promote_channel_pointer_with_archive(
    channels: &mut BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    target_snapshot: &VerifiedCatalogSnapshot,
    now_secs: i64,
    waivers: &[VerifiedEmergencyAgeWaiver],
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<Vec<String>, PatchError> {
    let (ancestry, _) =
        resolve_channel_ancestry_inner(channels, channel_id, revocation_archive, false)?;
    let descendants = collect_descendants_fail_closed(channels, channel_id)?;

    let snap = target_snapshot.snapshot();
    let Some(channel) = channels.get(channel_id) else {
        return Err(PatchError::ChannelNotFound {
            channel_id: channel_id.to_owned(),
        });
    };
    if channel.tenant_id != snap.tenant_id {
        return Err(PatchError::TenantMismatch);
    }
    if ancestry.effective_quarantined {
        return Err(PatchError::ChannelRevocationQuarantined {
            channel_id: channel_id.to_owned(),
        });
    }
    snap.validate_freshness(now_secs)?;
    if snap.catalog_sequence == 0
        || snap.catalog_sequence <= channel.pinned_catalog_sequence
        || snap.catalog_sequence < ancestry.ancestor_sequence_floor
    {
        return Err(PatchError::CatalogSequenceRollback {
            current_sequence: channel
                .pinned_catalog_sequence
                .max(ancestry.ancestor_sequence_floor),
            candidate_sequence: snap.catalog_sequence,
        });
    }
    check_sequence_digest_binding(&ancestry, snap.catalog_sequence, snap.catalog_digest)?;
    check_tenant_sequence_digest_consistency(
        channels,
        &channel.tenant_id,
        snap.catalog_sequence,
        snap.catalog_digest,
    )?;
    let mut prepared_observed = prepare_observed_sequence_digests(
        channels,
        channel,
        &descendants,
        ancestry.ancestor_sequence_floor,
        snap.catalog_sequence,
        snap.catalog_digest,
    )?;
    let waiver_index = index_verified_waivers(
        waivers,
        &channel.tenant_id,
        &channel.channel_id,
        &snap.snapshot_id,
        &snap.catalog_digest,
        now_secs,
    )?;

    let mut newly_revoked = Vec::new();
    let mut newly_revoked_digests = BTreeSet::new();
    for artifact in snap.artifacts.values() {
        if artifact.revoked {
            if artifact.published_at_secs > now_secs {
                return Err(PatchError::FuturePublicationTimestamp {
                    artifact_id: artifact.artifact_id.clone(),
                });
            }
            newly_revoked.push(artifact.artifact_id.clone());
            newly_revoked_digests.insert(artifact.content_digest);
        }
    }

    let mut effective_revoked_digests = ancestry.effective_revoked_digests;
    effective_revoked_digests.extend(newly_revoked_digests.iter().copied());

    for artifact in snap.artifacts.values() {
        if artifact.revoked {
            continue;
        }
        if ancestry.effective_revoked.contains(&artifact.artifact_id)
            || effective_revoked_digests.contains(&artifact.content_digest)
        {
            return Err(PatchError::ArtifactRevoked {
                artifact_id: artifact.artifact_id.clone(),
            });
        }
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &channel.tenant_id,
            channel_id: &channel.channel_id,
            snapshot_id: &snap.snapshot_id,
            catalog_digest: &snap.catalog_digest,
            artifact,
            channel_min_age_secs: channel.min_release_age_secs,
            now_secs,
            waiver: waiver_index.get(artifact.artifact_id.as_str()).copied(),
        })?;
    }

    let mut propagated_revoked = ancestry.in_memory_propagated_revoked;
    for artifact_id in newly_revoked {
        propagated_revoked.insert(artifact_id);
    }
    let mut propagated_revoked_digests = ancestry.in_memory_propagated_revoked_digests;
    propagated_revoked_digests.extend(newly_revoked_digests);
    check_revocation_union_bounds(
        &channel.revoked_artifacts,
        &propagated_revoked,
        &channel.revoked_content_digests,
        &propagated_revoked_digests,
    )?;
    let mut prepared_descendants: BTreeMap<String, PreparedDescendantRevocations> = BTreeMap::new();
    for desc_id in &descendants {
        if let Some(desc_ch) = channels.get(desc_id) {
            let prepared = prepare_descendant_revocation_update(
                desc_ch,
                &propagated_revoked,
                &propagated_revoked_digests,
            )?;
            prepared_descendants.insert(desc_id.clone(), prepared);
        }
    }
    let promoted_floor = snap.catalog_sequence;

    if let Some(target_ch) = channels.get_mut(channel_id) {
        target_ch
            .revoked_artifacts
            .extend(propagated_revoked.iter().cloned());
        target_ch
            .revoked_content_digests
            .extend(propagated_revoked_digests.iter().copied());
        target_ch.inherited_sequence_floor = ancestry.ancestor_sequence_floor;
        target_ch.inherited_sequence_floor_digest = ancestry.ancestor_sequence_floor_digest;
        target_ch.pinned_snapshot_id = snap.snapshot_id.clone();
        target_ch.pinned_catalog_digest = Some(snap.catalog_digest);
        target_ch.pinned_catalog_sequence = snap.catalog_sequence;
        target_ch.observed_sequence_digests = prepared_observed.target;
        target_ch.observed_sequence_evicted_through = prepared_observed.target_evicted_through;
    }

    let mut affected = Vec::with_capacity(1 + descendants.len());
    affected.push(channel_id.to_owned());
    for desc_id in descendants {
        if let Some(desc_ch) = channels.get_mut(&desc_id) {
            if let Some(prepared) = prepared_descendants.remove(&desc_id) {
                desc_ch.revoked_artifacts.extend(prepared.primary_artifacts);
                desc_ch
                    .pending_quarantined_artifacts
                    .extend(prepared.pending_artifacts);
                desc_ch
                    .revoked_content_digests
                    .extend(prepared.primary_digests);
                desc_ch
                    .pending_quarantined_digests
                    .extend(prepared.pending_digests);
                if prepared.quarantined {
                    desc_ch.revocation_quarantined = true;
                }
            }
            let (next_floor, next_digest) = core::cmp::max_by_key(
                (
                    desc_ch.inherited_sequence_floor,
                    desc_ch.inherited_sequence_floor_digest,
                ),
                (promoted_floor, Some(snap.catalog_digest)),
                |(seq, _)| *seq,
            );
            desc_ch.inherited_sequence_floor = next_floor;
            desc_ch.inherited_sequence_floor_digest = next_digest;
            if let Some((next_observed, next_evicted_through)) =
                prepared_observed.descendants.remove(&desc_id)
            {
                desc_ch.observed_sequence_digests = next_observed;
                desc_ch.observed_sequence_evicted_through = next_evicted_through;
            }
            affected.push(desc_id);
        }
    }
    affected.sort();
    Ok(affected)
}

/// Cascade an artifact revocation from `root_channel_id` down through all descendant channels
/// within the same tenant, returning the sorted list of channel IDs marked revoked.
///
/// Validates map-key consistency (`key == channel.channel_id()`) and descendant hierarchy
/// integrity across `channels` before mutation so mismatched keys, cyclic parent pointers, or
/// cross-tenant child pointers fail closed atomically without partial mutation.
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] if `artifact_id` is empty,
/// [`PatchError::ChannelMapInconsistent`] if any map key disagrees with its stored `channel_id`,
/// [`PatchError::ChannelNotFound`] if `root_channel_id` does not exist,
/// [`PatchError::TenantMismatch`] if a descendant channel owned by another tenant references this
/// hierarchy, or [`PatchError::ChannelHierarchyInvalid`] if descendant parent links form a cycle.
pub fn cascade_revocation(
    channels: &mut BTreeMap<String, ReleaseChannel>,
    root_channel_id: &str,
    artifact_id: &str,
) -> Result<Vec<String>, PatchError> {
    if !is_valid_catalog_id(artifact_id) {
        return Err(PatchError::InvalidField {
            field: "artifact_id",
        });
    }
    validate_channel_map_keys(channels)?;
    let descendants = collect_descendants_fail_closed(channels, root_channel_id)?;

    if let Some(root_ch) = channels.get(root_channel_id)
        && !root_ch.revoked_artifacts.contains(artifact_id)
        && root_ch.revoked_artifacts.len() >= MAX_CHANNEL_REVOKED_ARTIFACTS
    {
        return Err(PatchError::InvalidField {
            field: "revoked_artifacts",
        });
    }
    for desc_id in &descendants {
        if let Some(desc_ch) = channels.get(desc_id)
            && !desc_ch.revoked_artifacts.contains(artifact_id)
            && desc_ch.revoked_artifacts.len() >= MAX_CHANNEL_REVOKED_ARTIFACTS
        {
            return Err(PatchError::InvalidField {
                field: "revoked_artifacts",
            });
        }
    }

    let mut affected = Vec::with_capacity(1 + descendants.len());
    if let Some(root_ch) = channels.get_mut(root_channel_id) {
        root_ch.revoked_artifacts.insert(artifact_id.to_owned());
        affected.push(root_channel_id.to_owned());
    }
    for desc_id in descendants {
        if let Some(desc_ch) = channels.get_mut(&desc_id) {
            desc_ch.revoked_artifacts.insert(artifact_id.to_owned());
            affected.push(desc_id);
        }
    }

    affected.sort();
    Ok(affected)
}

/// Cascade a payload content-digest revocation from `root_channel_id` down through all descendant
/// channels within the same tenant, preventing republication or eligibility of `content_digest`
/// even under a fresh `artifact_id`.
///
/// Returns the sorted list of updated channel IDs.
///
/// # Errors
///
/// Returns [`PatchError::ChannelMapInconsistent`], [`PatchError::ChannelNotFound`],
/// [`PatchError::TenantMismatch`], or [`PatchError::ChannelHierarchyInvalid`] without mutating
/// `channels` on failure.
pub fn cascade_content_digest_revocation(
    channels: &mut BTreeMap<String, ReleaseChannel>,
    root_channel_id: &str,
    content_digest: Sha256Digest,
) -> Result<Vec<String>, PatchError> {
    validate_channel_map_keys(channels)?;
    let descendants = collect_descendants_fail_closed(channels, root_channel_id)?;

    if let Some(root_ch) = channels.get(root_channel_id)
        && !root_ch.revoked_content_digests.contains(&content_digest)
        && root_ch.revoked_content_digests.len() >= MAX_CHANNEL_REVOKED_CONTENT_DIGESTS
    {
        return Err(PatchError::InvalidField {
            field: "revoked_content_digests",
        });
    }
    for desc_id in &descendants {
        if let Some(desc_ch) = channels.get(desc_id)
            && !desc_ch.revoked_content_digests.contains(&content_digest)
            && desc_ch.revoked_content_digests.len() >= MAX_CHANNEL_REVOKED_CONTENT_DIGESTS
        {
            return Err(PatchError::InvalidField {
                field: "revoked_content_digests",
            });
        }
    }

    let mut affected = Vec::with_capacity(1 + descendants.len());
    if let Some(root_ch) = channels.get_mut(root_channel_id) {
        root_ch.revoked_content_digests.insert(content_digest);
        affected.push(root_channel_id.to_owned());
    }
    for desc_id in descendants {
        if let Some(desc_ch) = channels.get_mut(&desc_id) {
            desc_ch.revoked_content_digests.insert(content_digest);
            affected.push(desc_id);
        }
    }

    affected.sort();
    Ok(affected)
}

/// Emergency artifact-ID revocation cascade that can never refuse to block a newly revoked
/// artifact due to revocation-set saturation.
///
/// For `root_channel_id` and every descendant channel in the same tenant, records `artifact_id`
/// directly whenever capacity permits (or it is already present). Any channel whose
/// `revoked_artifacts` set is already at [`MAX_CHANNEL_REVOKED_ARTIFACTS`] without containing
/// `artifact_id` is transitioned into fail-closed revocation quarantine
/// (`is_revocation_quarantined() == true`), blocking promotion, offline import, and eligibility
/// evaluation on that channel and all of its descendants until [`rotate_channel_revocation_epoch`]
/// advances onto a verified clean snapshot.
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] if `artifact_id` is not a valid canonical catalog ID,
/// [`PatchError::ChannelMapInconsistent`] if any map key disagrees with its stored `channel_id`,
/// [`PatchError::ChannelNotFound`] if `root_channel_id` does not exist,
/// [`PatchError::TenantMismatch`] if a descendant belongs to another tenant, or
/// [`PatchError::ChannelHierarchyInvalid`] if descendant parent links form a cycle.
pub fn emergency_cascade_artifact_revocation(
    channels: &mut BTreeMap<String, ReleaseChannel>,
    root_channel_id: &str,
    artifact_id: &str,
) -> Result<EmergencyRevocationOutcome, PatchError> {
    if !is_valid_catalog_id(artifact_id) {
        return Err(PatchError::InvalidField {
            field: "artifact_id",
        });
    }
    validate_channel_map_keys(channels)?;
    let descendants = collect_descendants_fail_closed(channels, root_channel_id)?;

    // Preflight pending-quarantine capacity before mutating any channel so an overflowed emergency
    // revocation is never silently dropped.
    for ch_id in core::iter::once(root_channel_id).chain(descendants.iter().map(String::as_str)) {
        if let Some(ch) = channels.get(ch_id) {
            let fits_primary = ch.revoked_artifacts.contains(artifact_id)
                || ch.revoked_artifacts.len() < MAX_CHANNEL_REVOKED_ARTIFACTS;
            let fits_pending = ch.pending_quarantined_artifacts.contains(artifact_id)
                || ch.pending_quarantined_artifacts.len() < MAX_PENDING_QUARANTINE_REVOCATIONS;
            if !fits_primary && !fits_pending {
                return Err(PatchError::InvalidField {
                    field: "pending_quarantined_artifacts",
                });
            }
        }
    }

    let mut revoked_channels = Vec::new();
    let mut quarantined_channels = Vec::new();
    for ch_id in core::iter::once(root_channel_id.to_owned()).chain(descendants) {
        if let Some(ch) = channels.get_mut(&ch_id) {
            if ch.revoked_artifacts.contains(artifact_id)
                || ch.revoked_artifacts.len() < MAX_CHANNEL_REVOKED_ARTIFACTS
            {
                ch.revoked_artifacts.insert(artifact_id.to_owned());
                revoked_channels.push(ch_id);
            } else {
                ch.pending_quarantined_artifacts
                    .insert(artifact_id.to_owned());
                ch.revocation_quarantined = true;
                quarantined_channels.push(ch_id);
            }
        }
    }
    revoked_channels.sort();
    quarantined_channels.sort();
    Ok(EmergencyRevocationOutcome {
        revoked_channels,
        quarantined_channels,
    })
}

/// Emergency payload content-digest revocation cascade that persists overflowing revocations in
/// bounded quarantine storage instead of silently dropping them.
///
/// For `root_channel_id` and every descendant channel in the same tenant, records `content_digest`
/// directly whenever capacity permits (or it is already present). Any channel whose
/// `revoked_content_digests` set is already at [`MAX_CHANNEL_REVOKED_CONTENT_DIGESTS`] without
/// containing `content_digest` persists `content_digest` in its bounded pending quarantine set
/// (`pending_quarantined_digests`) and transitions into fail-closed revocation quarantine
/// (`is_revocation_quarantined() == true`), blocking promotion, offline import, and eligibility
/// evaluation on that channel and all of its descendants until [`rotate_channel_revocation_epoch`]
/// proves every own and pending revocation is retained.
///
/// # Errors
///
/// Returns [`PatchError::ChannelMapInconsistent`], [`PatchError::ChannelNotFound`],
/// [`PatchError::TenantMismatch`], [`PatchError::ChannelHierarchyInvalid`], or
/// [`PatchError::InvalidField`] (`field: "pending_quarantined_digests"`) if a saturated channel's
/// pending quarantine buffer is also full, without mutating `channels` on failure.
pub fn emergency_cascade_content_digest_revocation(
    channels: &mut BTreeMap<String, ReleaseChannel>,
    root_channel_id: &str,
    content_digest: Sha256Digest,
) -> Result<EmergencyRevocationOutcome, PatchError> {
    validate_channel_map_keys(channels)?;
    let descendants = collect_descendants_fail_closed(channels, root_channel_id)?;

    // Preflight pending-quarantine capacity before mutating any channel so an overflowed digest
    // revocation is never silently dropped.
    for ch_id in core::iter::once(root_channel_id).chain(descendants.iter().map(String::as_str)) {
        if let Some(ch) = channels.get(ch_id) {
            let fits_primary = ch.revoked_content_digests.contains(&content_digest)
                || ch.revoked_content_digests.len() < MAX_CHANNEL_REVOKED_CONTENT_DIGESTS;
            let fits_pending = ch.pending_quarantined_digests.contains(&content_digest)
                || ch.pending_quarantined_digests.len() < MAX_PENDING_QUARANTINE_REVOCATIONS;
            if !fits_primary && !fits_pending {
                return Err(PatchError::InvalidField {
                    field: "pending_quarantined_digests",
                });
            }
        }
    }

    let mut revoked_channels = Vec::new();
    let mut quarantined_channels = Vec::new();
    for ch_id in core::iter::once(root_channel_id.to_owned()).chain(descendants) {
        if let Some(ch) = channels.get_mut(&ch_id) {
            if ch.revoked_content_digests.contains(&content_digest)
                || ch.revoked_content_digests.len() < MAX_CHANNEL_REVOKED_CONTENT_DIGESTS
            {
                ch.revoked_content_digests.insert(content_digest);
                revoked_channels.push(ch_id);
            } else {
                ch.pending_quarantined_digests.insert(content_digest);
                ch.revocation_quarantined = true;
                quarantined_channels.push(ch_id);
            }
        }
    }
    revoked_channels.sort();
    quarantined_channels.sort();
    Ok(EmergencyRevocationOutcome {
        revoked_channels,
        quarantined_channels,
    })
}

/// Rotate the revocation epoch of `channel_id` onto a clean superseding `target_snapshot`,
/// preserving revocation enforcement while advancing the monotonic epoch and clearing revocation
/// quarantine on `channel_id` only once every own and pending revocation is retained.
///
/// Soundness invariant:
/// - `target_snapshot` must strictly advance past `channel_id`'s pinned catalog sequence (and meet
///   or exceed its ancestor sequence floor), so no pre-rotation snapshot can ever be re-promoted.
/// - Every non-revoked artifact in `target_snapshot` is verified against the full union of prior
///   revocations (`ancestry.effective_revoked` / `ancestry.effective_revoked_digests`, which
///   includes own and pending quarantine revocations) AND `retained_emergency_artifacts` /
///   `retained_emergency_digests` AND `target_snapshot`'s own tombstones, rejecting any attempt to
///   reintroduce a previously revoked artifact or digest.
/// - The resulting compacted sets (unrotated ancestor revocations ∪ `retained_emergency_*` ∪
///   `target_snapshot` tombstones) MUST cover every own revocation AND every
///   `pending_quarantined_*` entry on `channel_id` while remaining within
///   [`MAX_CHANNEL_REVOKED_ARTIFACTS`] / [`MAX_CHANNEL_REVOKED_CONTENT_DIGESTS`]. Omitting any own
///   or pending revocation fails closed without mutating `channels` or clearing quarantine.
/// - Once preservation is proven, `channel_id`'s revocation sets are updated, pending quarantine
///   sets are cleared, `revocation_epoch` is incremented monotonically, and
///   `revocation_quarantined` is cleared on `channel_id`.
/// - Every descendant channel — whether unpromoted, lagging, or already at/ahead of
///   `target_snapshot.catalog_sequence` — strictly preserves all of its own existing revocation
///   entries and quarantine posture: ancestor rotation unions `channel_id`'s compacted sets into
///   each descendant's existing sets (transitioning the descendant to `revocation_quarantined` if
///   the union would exceed capacity bounds) and advances the descendant's inherited sequence floor
///   and `revocation_epoch`. To compact a descendant's own revocation entries or clear a
///   descendant's quarantine, call [`rotate_channel_revocation_epoch`] targeting that descendant
///   directly.
///
/// # Errors
///
/// Returns [`PatchError`] atomically without mutating `channels` if hierarchy/tenant/freshness/
/// sequence/equivocation/waiver/release-age checks fail, an upstream ancestor is still
/// quarantined, `retained_emergency_artifacts` contains an invalid ID, any non-revoked artifact in
/// `target_snapshot` matches a prior or retained revocation, any own or pending revocation on
/// `channel_id` is omitted from the compacted result (`PatchError::ArtifactRevoked` /
/// `PatchError::RevokedContentDigestMissing`), the compacted revocation set still exceeds capacity
/// bounds, or `revocation_epoch` would overflow `u64::MAX`.
pub fn rotate_channel_revocation_epoch(
    channels: &mut BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    target_snapshot: &VerifiedCatalogSnapshot,
    now_secs: i64,
    waivers: &[VerifiedEmergencyAgeWaiver],
    retained_emergency_artifacts: &BTreeSet<String>,
    retained_emergency_digests: &BTreeSet<Sha256Digest>,
) -> Result<Vec<String>, PatchError> {
    rotate_channel_revocation_epoch_with_archive(
        channels,
        channel_id,
        target_snapshot,
        now_secs,
        waivers,
        retained_emergency_artifacts,
        retained_emergency_digests,
        None,
    )
}

/// Rotate the revocation epoch of `channel_id` onto a clean superseding `target_snapshot`,
/// optionally persisting and cryptographically verifying full historical + own + pending
/// revocation coverage inside `revocation_archive` before bounding the in-memory working sets and
/// atomically clearing revocation quarantine.
///
/// When `revocation_archive` is `Some(archive)`, channels quarantined due to true capacity
/// overflow (`> MAX_CHANNEL_REVOKED_ARTIFACTS` or `> MAX_CHANNEL_REVOKED_CONTENT_DIGESTS`) recover
/// cleanly without dropping any revocation: the complete union of prior archived, ancestor, own,
/// pending quarantine, retained emergency, and snapshot tombstone revocations is atomically
/// committed to `archive`, re-read and verified by state and history-chain digest, pinned on
/// `channel_id`'s [`RevocationArchiveCheckpoint`], and subsequently enforced by every archive-aware
/// promotion, offline import, eligibility, SLA, and anchored restore operation.
///
/// # Errors
///
/// Returns [`PatchError`] atomically without mutating `channels` if hierarchy/tenant/freshness/
/// sequence/equivocation/waiver/release-age/archive checks fail, an upstream ancestor is still
/// quarantined, `retained_emergency_artifacts` contains an invalid ID, any non-revoked artifact in
/// `target_snapshot` matches a prior or retained revocation, any required revocation is omitted
/// when rotating without an archive, the compacted working set exceeds capacity bounds, or
/// `revocation_epoch` / archive generation would overflow `u64::MAX`.
#[expect(
    clippy::too_many_arguments,
    reason = "archive-aware rotation mirrors rotate_channel_revocation_epoch with one optional archive handle"
)]
pub fn rotate_channel_revocation_epoch_with_archive(
    channels: &mut BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    target_snapshot: &VerifiedCatalogSnapshot,
    now_secs: i64,
    waivers: &[VerifiedEmergencyAgeWaiver],
    retained_emergency_artifacts: &BTreeSet<String>,
    retained_emergency_digests: &BTreeSet<Sha256Digest>,
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<Vec<String>, PatchError> {
    let (ancestry, reconciled_target_archive) =
        resolve_channel_ancestry_inner(channels, channel_id, revocation_archive, true)?;
    let descendants = collect_descendants_fail_closed(channels, channel_id)?;
    if let Some(quarantined_ancestor) = ancestry.ancestor_quarantined {
        return Err(PatchError::ChannelRevocationQuarantined {
            channel_id: quarantined_ancestor,
        });
    }
    if retained_emergency_artifacts
        .iter()
        .any(|id| !is_valid_catalog_id(id))
    {
        return Err(PatchError::InvalidField {
            field: "revoked_artifacts",
        });
    }

    let snap = target_snapshot.snapshot();
    let Some(channel) = channels.get(channel_id) else {
        return Err(PatchError::ChannelNotFound {
            channel_id: channel_id.to_owned(),
        });
    };
    if channel.tenant_id != snap.tenant_id {
        return Err(PatchError::TenantMismatch);
    }
    snap.validate_freshness(now_secs)?;
    let root_unpromoted_rollback = channel.pinned_catalog_sequence == 0
        && channel.parent_channel_id.is_none()
        && snap.catalog_sequence <= channel.inherited_sequence_floor;
    if snap.catalog_sequence <= channel.pinned_catalog_sequence
        || snap.catalog_sequence < ancestry.ancestor_sequence_floor
        || root_unpromoted_rollback
    {
        return Err(PatchError::CatalogSequenceRollback {
            current_sequence: channel
                .pinned_catalog_sequence
                .max(ancestry.ancestor_sequence_floor)
                .max(channel.inherited_sequence_floor),
            candidate_sequence: snap.catalog_sequence,
        });
    }
    check_sequence_digest_binding(&ancestry, snap.catalog_sequence, snap.catalog_digest)?;
    check_tenant_sequence_digest_consistency(
        channels,
        &channel.tenant_id,
        snap.catalog_sequence,
        snap.catalog_digest,
    )?;
    let mut prepared_observed = prepare_observed_sequence_digests(
        channels,
        channel,
        &descendants,
        ancestry.ancestor_sequence_floor,
        snap.catalog_sequence,
        snap.catalog_digest,
    )?;
    let waiver_index = index_verified_waivers(
        waivers,
        &channel.tenant_id,
        &channel.channel_id,
        &snap.snapshot_id,
        &snap.catalog_digest,
        now_secs,
    )?;

    let mut newly_revoked = BTreeSet::new();
    let mut newly_revoked_digests = BTreeSet::new();
    for artifact in snap.artifacts.values() {
        if artifact.revoked {
            if artifact.published_at_secs > now_secs {
                return Err(PatchError::FuturePublicationTimestamp {
                    artifact_id: artifact.artifact_id.clone(),
                });
            }
            newly_revoked.insert(artifact.artifact_id.clone());
            newly_revoked_digests.insert(artifact.content_digest);
        }
    }

    let mut forbidden_artifacts = ancestry.effective_revoked;
    forbidden_artifacts.extend(retained_emergency_artifacts.iter().cloned());
    forbidden_artifacts.extend(newly_revoked.iter().cloned());
    let mut forbidden_digests = ancestry.effective_revoked_digests;
    forbidden_digests.extend(retained_emergency_digests.iter().copied());
    forbidden_digests.extend(newly_revoked_digests.iter().copied());

    for artifact in snap.artifacts.values() {
        if artifact.revoked {
            continue;
        }
        if forbidden_artifacts.contains(&artifact.artifact_id)
            || forbidden_digests.contains(&artifact.content_digest)
        {
            return Err(PatchError::ArtifactRevoked {
                artifact_id: artifact.artifact_id.clone(),
            });
        }
        enforce_release_age_gate(&ReleaseAgeGateInput {
            tenant_id: &channel.tenant_id,
            channel_id: &channel.channel_id,
            snapshot_id: &snap.snapshot_id,
            catalog_digest: &snap.catalog_digest,
            artifact,
            channel_min_age_secs: channel.min_release_age_secs,
            now_secs,
            waiver: waiver_index.get(artifact.artifact_id.as_str()).copied(),
        })?;
    }

    let next_epoch = channel
        .revocation_epoch
        .checked_add(1)
        .ok_or(PatchError::EpochExhausted)?;

    let (compacted_artifacts, compacted_digests, next_archive_checkpoint, mut prepared_descendants) =
        if let Some(archive) = revocation_archive {
            let mut working_artifacts = retained_emergency_artifacts.clone();
            working_artifacts.extend(newly_revoked);
            if working_artifacts.len() > MAX_CHANNEL_REVOKED_ARTIFACTS {
                return Err(PatchError::InvalidField {
                    field: "revoked_artifacts",
                });
            }
            let mut working_digests = retained_emergency_digests.clone();
            working_digests.extend(newly_revoked_digests);
            if working_digests.len() > MAX_CHANNEL_REVOKED_CONTENT_DIGESTS {
                return Err(PatchError::InvalidField {
                    field: "revoked_content_digests",
                });
            }

            let mut prepared_descendants: BTreeMap<String, PreparedDescendantRevocations> =
                BTreeMap::new();
            for desc_id in &descendants {
                if let Some(desc_ch) = channels.get(desc_id) {
                    let prepared = prepare_descendant_revocation_update(
                        desc_ch,
                        &working_artifacts,
                        &working_digests,
                    )?;
                    prepared_descendants.insert(desc_id.clone(), prepared);
                }
            }

            if !is_valid_catalog_id(archive.archive_id()) {
                return Err(PatchError::RevocationArchiveFailed {
                    reason: "durable revocation archive identifier is invalid",
                });
            }
            let expected_prev = channel.revocation_archive_checkpoint.as_ref();
            if let Some(prev) = expected_prev
                && prev.archive_id != archive.archive_id()
            {
                return Err(PatchError::RevocationArchiveFailed {
                    reason: "durable revocation archive identifier disagrees with channel checkpoint",
                });
            }
            let expected_generation = match expected_prev {
                Some(prev) => prev
                    .generation
                    .checked_add(1)
                    .ok_or(PatchError::EpochExhausted)?,
                None => 1,
            };

            let committed_cp = if let Some(reconciled) = reconciled_target_archive {
                if !forbidden_artifacts.is_subset(&reconciled.revoked_artifacts)
                    || !forbidden_digests.is_subset(&reconciled.revoked_content_digests)
                {
                    return Err(PatchError::RevocationArchiveFailed {
                        reason: "interrupted revocation archive checkpoint does not cover all required revocations",
                    });
                }
                reconciled.checkpoint
            } else {
                let committed_cp = archive.commit_revocations(
                    &channel.tenant_id,
                    &channel.channel_id,
                    expected_prev,
                    &forbidden_artifacts,
                    &forbidden_digests,
                )?;
                committed_cp.validate(&channel.tenant_id, &channel.channel_id)?;
                if committed_cp.archive_id != archive.archive_id()
                    || committed_cp.generation != expected_generation
                {
                    return Err(PatchError::RevocationArchiveFailed {
                        reason: "committed revocation archive checkpoint identity or generation mismatch",
                    });
                }
                let Some(live_cp) = archive.checkpoint(&channel.tenant_id, &channel.channel_id)?
                else {
                    return Err(PatchError::RevocationArchiveFailed {
                        reason: "revocation archive checkpoint missing immediately after commit",
                    });
                };
                if live_cp != committed_cp {
                    return Err(PatchError::RevocationArchiveFailed {
                        reason: "live revocation archive checkpoint disagrees with committed checkpoint",
                    });
                }
                let Some(exported) =
                    archive.export_revocations(&channel.tenant_id, &channel.channel_id)?
                else {
                    return Err(PatchError::RevocationArchiveFailed {
                        reason: "revocation archive export missing immediately after commit",
                    });
                };
                verify_exported_revocation_snapshot(
                    &channel.tenant_id,
                    &channel.channel_id,
                    &committed_cp,
                    expected_prev.map(|prev| prev.history_digest),
                    &exported,
                )?;
                if !forbidden_artifacts.is_subset(&exported.revoked_artifacts)
                    || !forbidden_digests.is_subset(&exported.revoked_content_digests)
                {
                    return Err(PatchError::RevocationArchiveFailed {
                        reason: "revocation archive export does not prove complete historical coverage",
                    });
                }
                committed_cp
            };
            (
                working_artifacts,
                working_digests,
                Some(committed_cp),
                prepared_descendants,
            )
        } else {
            let mut in_mem_artifacts = ancestry.ancestor_in_memory_revoked;
            in_mem_artifacts.extend(retained_emergency_artifacts.iter().cloned());
            in_mem_artifacts.extend(newly_revoked);
            for required_art in channel
                .revoked_artifacts
                .iter()
                .chain(channel.pending_quarantined_artifacts.iter())
            {
                if !in_mem_artifacts.contains(required_art) {
                    return Err(PatchError::ArtifactRevoked {
                        artifact_id: required_art.clone(),
                    });
                }
            }
            if in_mem_artifacts.len() > MAX_CHANNEL_REVOKED_ARTIFACTS {
                return Err(PatchError::InvalidField {
                    field: "revoked_artifacts",
                });
            }

            let mut in_mem_digests = ancestry.ancestor_in_memory_revoked_digests;
            in_mem_digests.extend(retained_emergency_digests.iter().copied());
            in_mem_digests.extend(newly_revoked_digests);
            for required_dig in channel
                .revoked_content_digests
                .iter()
                .chain(channel.pending_quarantined_digests.iter())
            {
                if !in_mem_digests.contains(required_dig) {
                    return Err(PatchError::RevokedContentDigestMissing {
                        content_digest: *required_dig,
                    });
                }
            }
            if in_mem_digests.len() > MAX_CHANNEL_REVOKED_CONTENT_DIGESTS {
                return Err(PatchError::InvalidField {
                    field: "revoked_content_digests",
                });
            }
            let mut prepared_descendants: BTreeMap<String, PreparedDescendantRevocations> =
                BTreeMap::new();
            for desc_id in &descendants {
                if let Some(desc_ch) = channels.get(desc_id) {
                    let prepared = prepare_descendant_revocation_update(
                        desc_ch,
                        &in_mem_artifacts,
                        &in_mem_digests,
                    )?;
                    prepared_descendants.insert(desc_id.clone(), prepared);
                }
            }
            (
                in_mem_artifacts,
                in_mem_digests,
                channel.revocation_archive_checkpoint.clone(),
                prepared_descendants,
            )
        };

    let promoted_floor = snap.catalog_sequence;

    if let Some(target_ch) = channels.get_mut(channel_id) {
        target_ch.revoked_artifacts = compacted_artifacts;
        target_ch.revoked_content_digests = compacted_digests;
        target_ch.pending_quarantined_artifacts.clear();
        target_ch.pending_quarantined_digests.clear();
        target_ch.revocation_archive_checkpoint = next_archive_checkpoint;
        target_ch.revocation_epoch = next_epoch;
        target_ch.revocation_quarantined = false;
        target_ch.inherited_sequence_floor = ancestry.ancestor_sequence_floor;
        target_ch.inherited_sequence_floor_digest = ancestry.ancestor_sequence_floor_digest;
        target_ch.pinned_snapshot_id = snap.snapshot_id.clone();
        target_ch.pinned_catalog_digest = Some(snap.catalog_digest);
        target_ch.pinned_catalog_sequence = snap.catalog_sequence;
        target_ch.observed_sequence_digests = prepared_observed.target;
        target_ch.observed_sequence_evicted_through = prepared_observed.target_evicted_through;
    }

    let mut affected = Vec::with_capacity(1 + descendants.len());
    affected.push(channel_id.to_owned());
    for desc_id in descendants {
        if let Some(desc_ch) = channels.get_mut(&desc_id) {
            let (next_floor, next_digest) = core::cmp::max_by_key(
                (
                    desc_ch.inherited_sequence_floor,
                    desc_ch.inherited_sequence_floor_digest,
                ),
                (promoted_floor, Some(snap.catalog_digest)),
                |(seq, _)| *seq,
            );
            desc_ch.inherited_sequence_floor = next_floor;
            desc_ch.inherited_sequence_floor_digest = next_digest;
            desc_ch.revocation_epoch = desc_ch.revocation_epoch.max(next_epoch);
            if let Some((next_observed, next_evicted_through)) =
                prepared_observed.descendants.remove(&desc_id)
            {
                desc_ch.observed_sequence_digests = next_observed;
                desc_ch.observed_sequence_evicted_through = next_evicted_through;
            }

            if let Some(prepared) = prepared_descendants.remove(&desc_id) {
                desc_ch.revoked_artifacts.extend(prepared.primary_artifacts);
                desc_ch
                    .pending_quarantined_artifacts
                    .extend(prepared.pending_artifacts);
                desc_ch
                    .revoked_content_digests
                    .extend(prepared.primary_digests);
                desc_ch
                    .pending_quarantined_digests
                    .extend(prepared.pending_digests);
                if prepared.quarantined {
                    desc_ch.revocation_quarantined = true;
                }
            }
            affected.push(desc_id);
        }
    }
    affected.sort();
    Ok(affected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_descendant_revocation_update_respects_pending_quarantine_remaining_budget()
    -> Result<(), PatchError> {
        let mut ch = ReleaseChannel::new("chan-desc-budget", TenantId::from_bytes([0x61; 16]), 0)?;
        for idx in 0..MAX_CHANNEL_REVOKED_ARTIFACTS {
            let _ = ch.revoked_artifacts.insert(format!("rev-art-{idx}"));
        }
        for idx in 0..(MAX_PENDING_QUARANTINE_REVOCATIONS - 1) {
            let _ = ch
                .pending_quarantined_artifacts
                .insert(format!("pend-art-{idx}"));
        }
        for idx in 0..MAX_CHANNEL_REVOKED_CONTENT_DIGESTS {
            let mut bytes = [0u8; 32];
            bytes[0..8].copy_from_slice(&(idx as u64).to_be_bytes());
            bytes[31] = 0x01;
            let _ = ch
                .revoked_content_digests
                .insert(Sha256Digest::from_bytes(bytes));
        }
        for idx in 0..(MAX_PENDING_QUARANTINE_REVOCATIONS - 1) {
            let mut bytes = [0u8; 32];
            bytes[0..8].copy_from_slice(&(idx as u64).to_be_bytes());
            bytes[31] = 0x02;
            let _ = ch
                .pending_quarantined_digests
                .insert(Sha256Digest::from_bytes(bytes));
        }

        let extra_artifacts = BTreeSet::from([
            String::from("overflow-art-1"),
            String::from("overflow-art-2"),
        ]);
        let extra_digests = BTreeSet::from([
            Sha256Digest::from_bytes([0xAA; 32]),
            Sha256Digest::from_bytes([0xBB; 32]),
        ]);

        // Overflowing pending quarantine budget must fail closed instead of dropping entries.
        assert_eq!(
            prepare_descendant_revocation_update(&ch, &extra_artifacts, &BTreeSet::new()).err(),
            Some(PatchError::InvalidField {
                field: "pending_quarantined_artifacts",
            })
        );
        assert_eq!(
            prepare_descendant_revocation_update(&ch, &BTreeSet::new(), &extra_digests).err(),
            Some(PatchError::InvalidField {
                field: "pending_quarantined_digests",
            })
        );

        // Exactly fitting within the remaining pending quarantine slot succeeds and flags quarantine.
        let fitting_artifacts = BTreeSet::from([String::from("overflow-art-1")]);
        let fitting_digests = BTreeSet::from([Sha256Digest::from_bytes([0xAA; 32])]);
        let prepared =
            prepare_descendant_revocation_update(&ch, &fitting_artifacts, &fitting_digests)?;
        assert!(prepared.quarantined);
        assert!(prepared.primary_artifacts.is_empty());
        assert!(prepared.primary_digests.is_empty());
        assert_eq!(prepared.pending_artifacts.len(), 1);
        assert_eq!(prepared.pending_digests.len(), 1);
        Ok(())
    }

    #[test]
    fn record_sequence_digest_sliding_never_evicts_entry_at_effective_floor()
    -> Result<(), PatchError> {
        let mut map = BTreeMap::new();
        for seq in 1..=(MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS as u64) {
            let mut bytes = [0u8; 32];
            bytes[0..8].copy_from_slice(&seq.to_be_bytes());
            let _ = map.insert(seq, Sha256Digest::from_bytes(bytes));
        }
        let mut evicted_through = 0u64;
        let next_seq = (MAX_CHANNEL_OBSERVED_SEQUENCE_DIGESTS as u64) + 1;
        let next_digest = Sha256Digest::from_bytes([0xEE; 32]);

        // When oldest_seq == effective_floor (1 == 1), eviction MUST NOT occur; the call must
        // fail closed at capacity rather than evicting the active floor sequence.
        assert_eq!(
            record_sequence_digest_sliding(
                &mut map,
                &mut evicted_through,
                next_seq,
                Some(next_digest),
                1
            ),
            Err(PatchError::InvalidField {
                field: "observed_sequence_digests",
            })
        );
        assert_eq!(evicted_through, 0);
        assert!(map.contains_key(&1));
        assert!(!map.contains_key(&next_seq));

        // Once effective_floor strictly exceeds oldest_seq (1 < 2), sequence 1 is evicted and
        // the new sequence is recorded cleanly.
        record_sequence_digest_sliding(
            &mut map,
            &mut evicted_through,
            next_seq,
            Some(next_digest),
            2,
        )?;
        assert_eq!(evicted_through, 1);
        assert!(!map.contains_key(&1));
        assert_eq!(map.get(&next_seq), Some(&next_digest));
        Ok(())
    }
}

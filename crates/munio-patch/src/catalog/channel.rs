//! Release channels, monotonic sequence anchoring, promotion, cascading revocation,
//! and revocation-epoch rotation.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::TenantId;

use crate::error::PatchError;

use super::is_valid_catalog_id;
use super::snapshot::{
    CatalogSnapshot, MAX_CHANNEL_REVOKED_ARTIFACTS, MAX_CHANNEL_REVOKED_CONTENT_DIGESTS,
    MAX_PENDING_QUARANTINE_REVOCATIONS, REVOCATION_CAPACITY_WARNING_PERCENT,
    VerifiedCatalogSnapshot,
};
use super::waiver::{
    ReleaseAgeGateInput, VerifiedEmergencyAgeWaiver, enforce_release_age_gate,
    index_verified_waivers,
};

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
}

/// Externally anchored monotonic watermark used by [`ReleaseChannel::restore_anchored`] to reject
/// stale or rolled-back durable channel snapshots during recovery from untrusted or replicated
/// storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelMonotonicAnchor {
    /// Minimum permitted [`ReleaseChannel::effective_sequence_floor`] upon restoration.
    pub min_sequence_floor: u64,
    /// Optional catalog SHA-256 digest expected when the restored effective sequence floor equals
    /// `min_sequence_floor`, rejecting equal-sequence digest equivocation across restarts.
    pub min_sequence_floor_digest: Option<Sha256Digest>,
    /// Minimum permitted [`ReleaseChannel::revocation_epoch`] upon restoration.
    pub min_revocation_epoch: u64,
    /// Artifact IDs known to have been revoked that must remain present in
    /// [`ReleaseChannel::revoked_artifacts`] upon restoration.
    pub required_revoked_artifacts: BTreeSet<String>,
    /// Artifact payload SHA-256 content digests known to have been revoked that must remain
    /// present in [`ReleaseChannel::revoked_content_digests`] upon restoration.
    pub required_revoked_content_digests: BTreeSet<Sha256Digest>,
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
        })
    }

    /// Restore a [`ReleaseChannel`] from durable [`ReleaseChannelState`] while enforcing an
    /// external [`ChannelMonotonicAnchor`] against stale-snapshot sequence rollback,
    /// equal-sequence digest equivocation, revocation-epoch rollback, and dropped artifact or
    /// content-digest revocations.
    ///
    /// # Errors
    ///
    /// Returns any error from [`Self::restore`], [`PatchError::CatalogSequenceRollback`] if
    /// `effective_sequence_floor() < anchor.min_sequence_floor`,
    /// [`PatchError::SequenceDigestEquivocation`] if `effective_sequence_floor() ==
    /// anchor.min_sequence_floor` and `anchor.min_sequence_floor_digest` disagrees with the
    /// restored digest, [`PatchError::ChannelHierarchyInvalid`] if `revocation_epoch() <
    /// anchor.min_revocation_epoch`, [`PatchError::ArtifactRevoked`] if any required revoked
    /// artifact ID in `anchor` is absent from `state`, or
    /// [`PatchError::RevokedContentDigestMissing`] if any required revoked content digest in
    /// `anchor` is absent from `state`.
    pub fn restore_anchored(
        state: ReleaseChannelState,
        expected_tenant_id: &TenantId,
        anchor: &ChannelMonotonicAnchor,
    ) -> Result<Self, PatchError> {
        let restored = Self::restore(state, expected_tenant_id)?;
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
        if restored.revocation_epoch < anchor.min_revocation_epoch {
            return Err(PatchError::ChannelHierarchyInvalid {
                reason: "restored revocation epoch regresses below monotonic anchor",
            });
        }
        for required_revoked in &anchor.required_revoked_artifacts {
            if !restored.revoked_artifacts.contains(required_revoked)
                && !restored
                    .pending_quarantined_artifacts
                    .contains(required_revoked)
            {
                return Err(PatchError::ArtifactRevoked {
                    artifact_id: required_revoked.clone(),
                });
            }
        }
        for required_digest in &anchor.required_revoked_content_digests {
            if !restored.revoked_content_digests.contains(required_digest)
                && !restored
                    .pending_quarantined_digests
                    .contains(required_digest)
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
    pub(super) ancestor_revoked: BTreeSet<String>,
    pub(super) ancestor_revoked_digests: BTreeSet<Sha256Digest>,
    pub(super) ancestor_sequence_floor: u64,
    pub(super) ancestor_sequence_floor_digest: Option<Sha256Digest>,
    pub(super) ancestor_sequence_digests: BTreeMap<u64, Sha256Digest>,
    pub(super) ancestor_quarantined: Option<String>,
    pub(super) effective_quarantined: bool,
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

pub(super) fn resolve_channel_ancestry(
    channels: &BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
) -> Result<ResolvedChannelAncestry, PatchError> {
    validate_channel_map_keys(channels)?;
    let Some(target) = channels.get(channel_id) else {
        return Err(PatchError::ChannelNotFound {
            channel_id: channel_id.to_owned(),
        });
    };

    let mut effective_revoked = target.revoked_artifacts.clone();
    effective_revoked.extend(target.pending_quarantined_artifacts.iter().cloned());
    let mut effective_revoked_digests = target.revoked_content_digests.clone();
    effective_revoked_digests.extend(target.pending_quarantined_digests.iter().copied());
    let mut ancestor_revoked = BTreeSet::new();
    let mut ancestor_revoked_digests = BTreeSet::new();
    let mut ancestor_quarantined: Option<String> = None;
    let mut effective_quarantined = target.revocation_quarantined;
    let mut ancestor_sequence_digests = BTreeMap::new();
    record_sequence_digest(
        &mut ancestor_sequence_digests,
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
        ancestor_revoked.extend(parent.revoked_artifacts.iter().cloned());
        ancestor_revoked.extend(parent.pending_quarantined_artifacts.iter().cloned());
        ancestor_revoked_digests.extend(parent.revoked_content_digests.iter().copied());
        ancestor_revoked_digests.extend(parent.pending_quarantined_digests.iter().copied());
        effective_revoked.extend(parent.revoked_artifacts.iter().cloned());
        effective_revoked.extend(parent.pending_quarantined_artifacts.iter().cloned());
        effective_revoked_digests.extend(parent.revoked_content_digests.iter().copied());
        effective_revoked_digests.extend(parent.pending_quarantined_digests.iter().copied());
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
        cursor = parent;
    }

    let (ancestor_sequence_floor, ancestor_sequence_floor_digest) = ancestor_sequence_digests
        .last_key_value()
        .map_or((0, None), |(&seq, &digest)| (seq, Some(digest)));

    Ok(ResolvedChannelAncestry {
        effective_revoked,
        effective_revoked_digests,
        ancestor_revoked,
        ancestor_revoked_digests,
        ancestor_sequence_floor,
        ancestor_sequence_floor_digest,
        ancestor_sequence_digests,
        ancestor_quarantined,
        effective_quarantined,
    })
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
    for ch in channels.values() {
        if ch.tenant_id != *tenant_id {
            continue;
        }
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
    }
    record_sequence_digest(
        &mut tenant_sequence_digests,
        candidate_sequence,
        Some(candidate_digest),
    )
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
    let ancestry = resolve_channel_ancestry(channels, channel_id)?;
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
    effective_revoked_digests.extend(newly_revoked_digests);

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

    let mut merged_revoked = ancestry.effective_revoked;
    for artifact_id in newly_revoked {
        merged_revoked.insert(artifact_id);
    }
    check_revocation_union_bounds(
        &channel.revoked_artifacts,
        &merged_revoked,
        &channel.revoked_content_digests,
        &effective_revoked_digests,
    )?;
    for desc_id in &descendants {
        if let Some(desc_ch) = channels.get(desc_id) {
            check_revocation_union_bounds(
                &desc_ch.revoked_artifacts,
                &merged_revoked,
                &desc_ch.revoked_content_digests,
                &effective_revoked_digests,
            )?;
        }
    }
    let promoted_floor = snap.catalog_sequence;

    if let Some(target_ch) = channels.get_mut(channel_id) {
        target_ch
            .revoked_artifacts
            .extend(merged_revoked.iter().cloned());
        target_ch
            .revoked_content_digests
            .extend(effective_revoked_digests.iter().copied());
        target_ch.inherited_sequence_floor = ancestry.ancestor_sequence_floor;
        target_ch.inherited_sequence_floor_digest = ancestry.ancestor_sequence_floor_digest;
        target_ch.pinned_snapshot_id = snap.snapshot_id.clone();
        target_ch.pinned_catalog_digest = Some(snap.catalog_digest);
        target_ch.pinned_catalog_sequence = snap.catalog_sequence;
    }

    let mut affected = Vec::with_capacity(1 + descendants.len());
    affected.push(channel_id.to_owned());
    for desc_id in descendants {
        if let Some(desc_ch) = channels.get_mut(&desc_id) {
            desc_ch
                .revoked_artifacts
                .extend(merged_revoked.iter().cloned());
            desc_ch
                .revoked_content_digests
                .extend(effective_revoked_digests.iter().copied());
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
    let ancestry = resolve_channel_ancestry(channels, channel_id)?;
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

    let mut compacted_artifacts = ancestry.ancestor_revoked;
    compacted_artifacts.extend(retained_emergency_artifacts.iter().cloned());
    compacted_artifacts.extend(newly_revoked);
    for required_art in channel
        .revoked_artifacts
        .iter()
        .chain(channel.pending_quarantined_artifacts.iter())
    {
        if !compacted_artifacts.contains(required_art) {
            return Err(PatchError::ArtifactRevoked {
                artifact_id: required_art.clone(),
            });
        }
    }
    if compacted_artifacts.len() > MAX_CHANNEL_REVOKED_ARTIFACTS {
        return Err(PatchError::InvalidField {
            field: "revoked_artifacts",
        });
    }

    let mut compacted_digests = ancestry.ancestor_revoked_digests;
    compacted_digests.extend(retained_emergency_digests.iter().copied());
    compacted_digests.extend(newly_revoked_digests);
    for required_dig in channel
        .revoked_content_digests
        .iter()
        .chain(channel.pending_quarantined_digests.iter())
    {
        if !compacted_digests.contains(required_dig) {
            return Err(PatchError::RevokedContentDigestMissing {
                content_digest: *required_dig,
            });
        }
    }
    if compacted_digests.len() > MAX_CHANNEL_REVOKED_CONTENT_DIGESTS {
        return Err(PatchError::InvalidField {
            field: "revoked_content_digests",
        });
    }

    let next_epoch = channel
        .revocation_epoch
        .checked_add(1)
        .ok_or(PatchError::EpochExhausted)?;
    let promoted_floor = snap.catalog_sequence;

    if let Some(target_ch) = channels.get_mut(channel_id) {
        target_ch.revoked_artifacts = compacted_artifacts.clone();
        target_ch.revoked_content_digests = compacted_digests.clone();
        target_ch.pending_quarantined_artifacts.clear();
        target_ch.pending_quarantined_digests.clear();
        target_ch.revocation_epoch = next_epoch;
        target_ch.revocation_quarantined = false;
        target_ch.inherited_sequence_floor = ancestry.ancestor_sequence_floor;
        target_ch.inherited_sequence_floor_digest = ancestry.ancestor_sequence_floor_digest;
        target_ch.pinned_snapshot_id = snap.snapshot_id.clone();
        target_ch.pinned_catalog_digest = Some(snap.catalog_digest);
        target_ch.pinned_catalog_sequence = snap.catalog_sequence;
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

            if check_revocation_union_bounds(
                &desc_ch.revoked_artifacts,
                &compacted_artifacts,
                &desc_ch.revoked_content_digests,
                &compacted_digests,
            )
            .is_ok()
            {
                desc_ch
                    .revoked_artifacts
                    .extend(compacted_artifacts.iter().cloned());
                desc_ch
                    .revoked_content_digests
                    .extend(compacted_digests.iter().copied());
            } else {
                desc_ch.revocation_quarantined = true;
            }
            affected.push(desc_id);
        }
    }
    affected.sort();
    Ok(affected)
}

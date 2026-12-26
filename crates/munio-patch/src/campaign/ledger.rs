//! Bounded campaign-authoritative endpoint execution ledger, delivery deduplication,
//! per-tenant capacity quotas, and multi-revision retirement pruning.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::TenantId;
use munio_kernel::gate::{CohortCounts, SoakClock};
use munio_kernel::window::WindowInterval;

use crate::error::PatchError;

use super::admission::EndpointAdmissionTicket;

use super::archive::{
    DurableFloorAnchorCheckpoint, DurableRetiredFloorAnchor, ReclaimedWatermarkPreflightState,
    RetiredCampaignArchive, SafetyStopRetirementCheck, VerifiedAnchorFloorCache,
    WatermarkPersistenceOutcome,
};
use super::revision::{CampaignRevision, CampaignState};
use super::{
    DEFAULT_MAX_ANCHOR_FLOORS_PER_TENANT, DEFAULT_MAX_ANCHORED_TENANTS,
    DEFAULT_MAX_CAMPAIGN_AUTHORITIES_GLOBAL, DEFAULT_MAX_CAMPAIGN_AUTHORITIES_PER_TENANT,
    DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES, DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT,
    DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL, DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT,
    MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES, MAX_RETAINED_CHALLENGE_NONCES,
    is_valid_campaign_endpoint_id, validate_campaign_id,
};

/// Terminal or in-progress status of an endpoint patch execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointExecutionState {
    /// Queued for dispatch.
    Queued,
    /// Dispatched to endpoint with an active lease.
    Dispatched,
    /// Endpoint is applying the update payload.
    Applying,
    /// Payload applied; awaiting host reboot for postcondition verification.
    RebootPending,
    /// Postcondition verification passed (counts toward gate numerator).
    VerifiedSucceeded,
    /// Execution failed terminally (counts as failed).
    FailedTerminal,
    /// Execution failed and subsequently rolled back or recovered (remains counted as failed).
    RecoveredAfterFailure,
}

impl EndpointExecutionState {
    /// Return `true` iff this state is terminal for execution-concurrency tracking and eviction.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::VerifiedSucceeded | Self::FailedTerminal | Self::RecoveredAfterFailure
        )
    }

    /// Return `true` iff this state represents a forward dispatch transition (`Queued`,
    /// `Dispatched`, or `Applying`) that requires an [`EndpointAdmissionTicket`] and active
    /// campaign dispatch authority.
    #[must_use]
    pub const fn is_forward_dispatch_state(self) -> bool {
        matches!(self, Self::Queued | Self::Dispatched | Self::Applying)
    }
}

/// Deduplicated endpoint execution record tracked by [`EndpointExecutionLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointExecutionRecord {
    /// Tenant owning the execution.
    pub tenant_id: TenantId,
    /// Campaign identifier.
    pub campaign_id: String,
    /// Campaign revision number (`>= 1`) bound to this execution.
    pub campaign_revision: u64,
    /// Campaign content digest bound to this execution.
    pub content_digest: Sha256Digest,
    /// Endpoint identifier.
    pub endpoint_id: String,
    /// Idempotency key preventing duplicate execution under at-least-once delivery.
    pub idempotency_key: String,
    /// Campaign epoch bound to this execution.
    pub campaign_epoch: u64,
    /// Monotonic per-endpoint execution ordinal (`>= 1`) assigned across distinct
    /// `idempotency_key` deliveries for the same `(tenant_id, campaign_id, campaign_revision,
    /// content_digest, endpoint_id)`.
    pub retry_ordinal: u32,
    /// Monotonic attempt counter (`>= 1`) incremented on state transitions within this execution.
    pub attempt: u32,
    /// Effective maintenance window admitted for this execution.
    pub admitted_window: WindowInterval,
    /// Maintenance window revision identifier pinned when this execution was admitted.
    pub admitted_window_revision_id: String,
    /// Maintenance window registry digest pinned when this execution was admitted.
    pub admitted_window_registry_digest: Sha256Digest,
    /// Current execution state.
    pub state: EndpointExecutionState,
}

/// Result of recording an at-least-once delivery attempt into [`EndpointExecutionLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// First delivery accepted and persisted.
    AcceptedNew,
    /// Duplicate delivery with the same idempotency key, epoch, and state was deduplicated.
    Deduplicated,
    /// Existing record transitioned to a new state.
    Transitioned,
}

/// Composite key guaranteeing tenant-, revision-, and content-scoped execution deduplication.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ExecutionKey {
    tenant_id: TenantId,
    campaign_id: String,
    campaign_revision: u64,
    content_digest: Sha256Digest,
    endpoint_id: String,
    idempotency_key: String,
}

/// Endpoint target identity independent of caller-supplied `idempotency_key`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct EndpointTargetKey {
    tenant_id: TenantId,
    campaign_id: String,
    campaign_revision: u64,
    content_digest: Sha256Digest,
    endpoint_id: String,
}

/// Unstarted endpoint disposition used when deriving authoritative [`CohortCounts`] from
/// [`EndpointExecutionLedger`] for pinned-cohort members without any recorded execution yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnstartedEndpointStatus {
    /// Reachable endpoint awaiting dispatch (`pending`).
    Pending,
    /// Unreachable endpoint (`offline`).
    Offline,
    /// Endpoint explicitly skipped by policy (`skipped`).
    Skipped,
    /// Endpoint posture is unknown (`unknown`).
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct CampaignIdentityKey {
    pub(super) tenant_id: TenantId,
    pub(super) campaign_id: String,
    pub(super) campaign_revision: u64,
    pub(super) content_digest: Sha256Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TerminalTombstone {
    state: EndpointExecutionState,
    campaign_epoch: u64,
    attempt: u32,
    retry_ordinal: u32,
    admitted_window: WindowInterval,
    admitted_window_revision_id: String,
    admitted_window_registry_digest: Sha256Digest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StoredAdmissionBinding<'a> {
    window: WindowInterval,
    window_revision_id: &'a str,
    window_registry_digest: Sha256Digest,
}

struct AdmissionTicketCheck<'a> {
    campaign: &'a CampaignRevision,
    endpoint_id: &'a str,
    idempotency_key: &'a str,
    presented_epoch: u64,
    now_secs: i64,
    expected_binding: Option<StoredAdmissionBinding<'a>>,
    require_active_forward_window: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthorityTransition {
    Observe,
    Activate,
    Pause,
    Halt,
    GateEvaluation,
}

/// Authoritative per-campaign ledger state, including a bounded retained challenge-nonce history
/// (`MAX_RETAINED_CHALLENGE_NONCES`) paired with monotonic `max_epoch` binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CampaignAuthorityState {
    pub(super) activated: bool,
    pub(super) max_epoch: u64,
    pub(super) paused: bool,
    pub(super) paused_at_secs: Option<i64>,
    pub(super) pause_challenge_nonce: Option<String>,
    pub(super) halted: bool,
    pub(super) completed: bool,
    pub(super) progress_generation: u64,
    pub(super) active_ring_index: usize,
    pub(super) active_wave_index: usize,
    pub(super) soak_clock: Option<SoakClock>,
    pub(super) evaluation_version: u64,
    pub(super) used_challenge_nonces: BTreeSet<String>,
    pub(super) used_challenge_nonce_queue: VecDeque<(String, u64)>,
}

impl CampaignAuthorityState {
    pub(super) const fn progress_tuple(&self) -> (u64, usize, usize) {
        (
            self.progress_generation,
            self.active_ring_index,
            self.active_wave_index,
        )
    }

    fn from_campaign_base(campaign: &CampaignRevision) -> Self {
        Self {
            activated: campaign.state() != CampaignState::Draft,
            max_epoch: campaign.epoch(),
            paused: campaign.state() == CampaignState::Paused,
            paused_at_secs: campaign.paused_at_secs(),
            pause_challenge_nonce: campaign.pause_challenge_nonce().map(str::to_owned),
            halted: campaign.state() == CampaignState::Halted,
            completed: campaign.state() == CampaignState::Completed,
            progress_generation: campaign.progress_generation(),
            active_ring_index: campaign.active_ring_index(),
            active_wave_index: campaign.active_wave_index(),
            soak_clock: campaign.active_ring_soak_clock(),
            evaluation_version: campaign.evaluation_version(),
            used_challenge_nonces: BTreeSet::new(),
            used_challenge_nonce_queue: VecDeque::new(),
        }
    }

    fn try_merge_challenge_nonces(
        &self,
        campaign: &CampaignRevision,
        effective_epoch: u64,
    ) -> Result<Self, PatchError> {
        let mut next = self.clone();
        for (nonce, nonce_epoch) in &campaign.used_challenge_nonce_queue {
            if next.used_challenge_nonces.contains(nonce) {
                for (stored_nonce, stored_epoch) in &mut next.used_challenge_nonce_queue {
                    if stored_nonce == nonce {
                        *stored_epoch = (*stored_epoch).max(*nonce_epoch);
                        break;
                    }
                }
                continue;
            }
            if next.used_challenge_nonce_queue.len() >= MAX_RETAINED_CHALLENGE_NONCES {
                let Some(evict_pos) = next
                    .used_challenge_nonce_queue
                    .iter()
                    .position(|(_, entry_epoch)| *entry_epoch < effective_epoch)
                else {
                    return Err(PatchError::ExecutionLedgerCapacityExceeded {
                        max_entries: MAX_RETAINED_CHALLENGE_NONCES,
                    });
                };
                if let Some((evicted_nonce, _)) = next.used_challenge_nonce_queue.remove(evict_pos)
                {
                    next.used_challenge_nonces.remove(&evicted_nonce);
                }
            }
            next.used_challenge_nonces.insert(nonce.clone());
            next.used_challenge_nonce_queue
                .push_back((nonce.clone(), *nonce_epoch));
        }
        Ok(next)
    }

    /// Build a candidate next authority state without mutating `self`.
    ///
    /// Only explicit lifecycle transitions (`Activate`, `Pause`, `Halt`, `GateEvaluation`) may
    /// update authoritative epoch, pause/halt state, progress, or soak clock; `Observe` leaves an
    /// existing authoritative entry unmodified so delivery recording and pre-admission can never
    /// advance `max_epoch` or clear a pause.
    fn try_transition(
        &self,
        campaign: &CampaignRevision,
        transition: AuthorityTransition,
    ) -> Result<Self, PatchError> {
        match transition {
            AuthorityTransition::Observe => Ok(self.clone()),
            AuthorityTransition::Activate => {
                let mut next = self.clone();
                next.activated = true;
                next.paused = false;
                next.paused_at_secs = None;
                next.pause_challenge_nonce = None;
                Ok(next)
            }
            AuthorityTransition::Pause => {
                let mut next = self.clone();
                next.activated = true;
                next.max_epoch = campaign.epoch();
                next.halted = campaign.state() == CampaignState::Halted;
                next.paused = campaign.state() == CampaignState::Paused;
                next.paused_at_secs = campaign.paused_at_secs();
                next.pause_challenge_nonce = campaign.pause_challenge_nonce().map(str::to_owned);
                next.soak_clock = None;
                next.try_merge_challenge_nonces(campaign, next.max_epoch)
            }
            AuthorityTransition::Halt => {
                let mut next = self.clone();
                next.activated = true;
                next.max_epoch = campaign.epoch();
                next.halted = true;
                next.paused = false;
                next.paused_at_secs = campaign.paused_at_secs();
                next.pause_challenge_nonce = campaign.pause_challenge_nonce().map(str::to_owned);
                next.soak_clock = None;
                next.try_merge_challenge_nonces(campaign, next.max_epoch)
            }
            AuthorityTransition::GateEvaluation => {
                let mut next = self.clone();
                next.activated = true;
                next.evaluation_version = campaign.evaluation_version();
                next.soak_clock = campaign.active_ring_soak_clock();
                next.progress_generation = campaign.progress_generation();
                next.active_ring_index = campaign.active_ring_index();
                next.active_wave_index = campaign.active_wave_index();
                next.completed = campaign.state() == CampaignState::Completed;
                if campaign.state() == CampaignState::Halted {
                    next.max_epoch = campaign.epoch();
                    next.halted = true;
                    next.paused = false;
                    next.paused_at_secs = campaign.paused_at_secs();
                    next.pause_challenge_nonce =
                        campaign.pause_challenge_nonce().map(str::to_owned);
                    next.soak_clock = None;
                    return next.try_merge_challenge_nonces(campaign, next.max_epoch);
                }
                Ok(next)
            }
        }
    }

    #[cfg(test)]
    fn sync_from_campaign(&self, campaign: &CampaignRevision) -> Result<Self, PatchError> {
        let mut next = self.clone();
        next.activated |= campaign.state() != CampaignState::Draft;
        let effective_epoch = next.max_epoch.max(campaign.epoch());
        next.max_epoch = effective_epoch;
        next.halted |= campaign.state() == CampaignState::Halted;
        next.completed |= campaign.state() == CampaignState::Completed;
        if next.halted {
            next.paused = false;
            next.soak_clock = None;
            if campaign.state() == CampaignState::Halted && campaign.epoch() == effective_epoch {
                next.paused_at_secs = campaign.paused_at_secs();
                next.pause_challenge_nonce = campaign.pause_challenge_nonce().map(str::to_owned);
            }
        } else if campaign.state() == CampaignState::Paused
            && (!next.paused || campaign.epoch() > self.max_epoch)
        {
            next.paused = true;
            next.paused_at_secs = campaign.paused_at_secs();
            next.pause_challenge_nonce = campaign.pause_challenge_nonce().map(str::to_owned);
            next.soak_clock = None;
        }
        let (next_generation, next_ring_index, next_wave_index) =
            campaign.progress_tuple().max(next.progress_tuple());
        next.progress_generation = next_generation;
        next.active_ring_index = next_ring_index;
        next.active_wave_index = next_wave_index;
        if campaign.evaluation_version() > next.evaluation_version {
            next.evaluation_version = campaign.evaluation_version();
            next.soak_clock = campaign.active_ring_soak_clock();
        }
        next.try_merge_challenge_nonces(campaign, effective_epoch)
    }
}

const fn derive_fair_share_per_tenant(
    global_limit: usize,
    max_entries: usize,
    max_entries_per_tenant: usize,
    default_per_tenant: usize,
) -> usize {
    let implied_tenants = max_entries / max_entries_per_tenant;
    let share = global_limit / implied_tenants;
    let clamped_low = if share == 0 { 1 } else { share };
    match clamped_low.checked_sub(default_per_tenant) {
        Some(_) => default_per_tenant,
        None => clamped_low,
    }
}

#[derive(Default)]
pub(super) struct EndpointRollup {
    has_failed_terminal: bool,
    has_recovered: bool,
    has_verified_succeeded: bool,
    has_reboot_pending: bool,
    has_in_progress: bool,
}

pub(super) fn cohort_counts_from_rollups(
    rollups: &BTreeMap<&str, EndpointRollup>,
    members: &BTreeSet<String>,
    unstarted_dispositions: Option<&BTreeMap<String, UnstartedEndpointStatus>>,
) -> Result<CohortCounts, PatchError> {
    if let Some(dispositions) = unstarted_dispositions {
        for ep in dispositions.keys() {
            if !members.contains(ep) {
                return Err(PatchError::EndpointNotInActiveCohort {
                    endpoint_id: ep.clone(),
                });
            }
        }
    }

    let mut counts = CohortCounts::default();
    let inc = |slot: &mut u32| -> Result<(), PatchError> {
        *slot = slot.checked_add(1).ok_or(PatchError::InvalidField {
            field: "pinned_cohort",
        })?;
        Ok(())
    };

    for ep in members {
        match rollups.get(ep.as_str()) {
            None => match unstarted_dispositions
                .and_then(|map| map.get(ep).copied())
                .unwrap_or(UnstartedEndpointStatus::Pending)
            {
                UnstartedEndpointStatus::Pending => inc(&mut counts.pending)?,
                UnstartedEndpointStatus::Offline => inc(&mut counts.offline)?,
                UnstartedEndpointStatus::Skipped => inc(&mut counts.skipped)?,
                UnstartedEndpointStatus::Unknown => inc(&mut counts.unknown)?,
            },
            Some(r) => {
                if r.has_failed_terminal {
                    if r.has_verified_succeeded {
                        inc(&mut counts.recovered_after_failure)?;
                    } else {
                        inc(&mut counts.failed_terminal)?;
                    }
                } else if r.has_recovered {
                    inc(&mut counts.recovered_after_failure)?;
                } else if r.has_verified_succeeded {
                    inc(&mut counts.verified_succeeded)?;
                } else if r.has_reboot_pending {
                    inc(&mut counts.reboot_pending)?;
                } else if r.has_in_progress {
                    inc(&mut counts.pending)?;
                }
            }
        }
    }

    Ok(counts)
}

/// Bounded in-memory at-least-once deduplication ledger for endpoint patch executions.
///
/// Enforces cross-revision per-endpoint concurrency exclusion independent of `idempotency_key`,
/// single authoritative `content_digest` binding per `(tenant_id, campaign_id, campaign_revision)`,
/// active-cohort membership on new deliveries, durable deduplication across all terminal outcomes
/// (`VerifiedSucceeded`, `FailedTerminal`, and `RecoveredAfterFailure`), globally and per-tenant
/// bounded capacity across both full records and compacted tombstones, pre-admission campaign
/// capacity validation and slot reservation via [`Self::validate_campaign_capacity`] and
/// [`Self::admit_campaign`], multi-tenant fair-share allocation via [`Self::with_fair_share`] and
/// [`Self::with_retired_campaign_fair_share`], authoritative retirement pruning via
/// [`Self::prune_retired_campaign`] backed by a bounded retired-revision high-water-mark guard
/// with fail-closed archival/reclamation/restoration via [`RetiredCampaignArchive`], and campaign
/// lease-state binding on all forward dispatch transitions.
///
/// `EndpointExecutionLedger` intentionally does **not** implement [`Clone`] so callers cannot
/// fork an authoritative ledger with divergent pause, lease, or verified anchor-checkpoint state:
///
/// ```compile_fail
/// use munio_patch::campaign::EndpointExecutionLedger;
///
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<EndpointExecutionLedger>();
/// ```
pub struct EndpointExecutionLedger {
    pub(super) records: BTreeMap<ExecutionKey, EndpointExecutionRecord>,
    pub(super) terminal_tombstones: BTreeMap<ExecutionKey, TerminalTombstone>,
    pub(super) active_by_campaign_endpoint:
        BTreeMap<(TenantId, String, String), (u64, Sha256Digest, String)>,
    pub(super) revision_digests: BTreeMap<(TenantId, String, u64), (Sha256Digest, Sha256Digest)>,
    pub(super) campaign_authority: BTreeMap<(TenantId, String, u64), CampaignAuthorityState>,
    pub(super) deferred_retirement_authority_keys: BTreeSet<(TenantId, String, u64)>,
    pub(super) authority_tenant_counts: BTreeMap<TenantId, usize>,
    pub(super) durable_succeeded: BTreeSet<EndpointTargetKey>,
    pub(super) endpoint_execution_ordinals: BTreeMap<EndpointTargetKey, u32>,
    pub(super) endpoint_max_lease_expiry_secs: BTreeMap<EndpointTargetKey, i64>,
    pub(super) lease_tenant_counts: BTreeMap<TenantId, usize>,
    pub(super) tenant_counts: BTreeMap<TenantId, usize>,
    pub(super) campaign_counts: BTreeMap<CampaignIdentityKey, usize>,
    pub(super) reserved_campaigns: BTreeMap<CampaignIdentityKey, usize>,
    pub(super) admitted_max_attempts_per_endpoint: BTreeMap<CampaignIdentityKey, usize>,
    pub(super) unfilled_by_tenant: BTreeMap<TenantId, usize>,
    pub(super) unfilled_global: usize,
    pub(super) retired_high_water_marks: BTreeMap<(TenantId, String), u64>,
    pub(super) retired_tenant_counts: BTreeMap<TenantId, usize>,
    pub(super) reclaimed_watermarks: BTreeMap<(TenantId, String), u64>,
    pub(super) reclaimed_tenant_counts: BTreeMap<TenantId, usize>,
    pub(super) retired_archive: Option<Arc<dyn RetiredCampaignArchive>>,
    pub(super) durable_floor_anchor: Option<Arc<dyn DurableRetiredFloorAnchor>>,
    pub(super) durable_floor_anchor_checkpoints: BTreeMap<TenantId, DurableFloorAnchorCheckpoint>,
    pub(super) verified_anchor_floor_cache: VerifiedAnchorFloorCache,
    pub(super) max_entries: usize,
    pub(super) max_entries_per_tenant: usize,
    pub(super) max_campaign_authorities_global: usize,
    pub(super) max_campaign_authorities_per_tenant: usize,
    pub(super) max_retired_campaigns_global: usize,
    pub(super) max_retired_campaigns_per_tenant: usize,
    pub(super) max_reclaimed_watermarks_global: usize,
    pub(super) max_reclaimed_watermarks_per_tenant: usize,
    pub(super) max_anchored_tenants: usize,
    pub(super) max_anchor_floors_per_tenant: usize,
    pub(super) deferred_watermark_observations: usize,
    pub(super) last_watermark_persistence_outcome: super::archive::WatermarkPersistenceOutcome,
}

impl fmt::Debug for EndpointExecutionLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointExecutionLedger")
            .field("records_len", &self.records.len())
            .field("terminal_tombstones_len", &self.terminal_tombstones.len())
            .field(
                "active_by_campaign_endpoint_len",
                &self.active_by_campaign_endpoint.len(),
            )
            .field("revision_digests_len", &self.revision_digests.len())
            .field("campaign_authority_len", &self.campaign_authority.len())
            .field(
                "deferred_retirement_authority_keys_len",
                &self.deferred_retirement_authority_keys.len(),
            )
            .field(
                "endpoint_max_lease_expiry_secs_len",
                &self.endpoint_max_lease_expiry_secs.len(),
            )
            .field(
                "admitted_max_attempts_per_endpoint_len",
                &self.admitted_max_attempts_per_endpoint.len(),
            )
            .field(
                "retired_campaigns_len",
                &self.retired_high_water_marks.len(),
            )
            .field("reclaimed_watermarks_len", &self.reclaimed_watermarks.len())
            .field(
                "retired_archive_configured",
                &self.retired_archive.is_some(),
            )
            .field(
                "durable_floor_anchor_configured",
                &self.durable_floor_anchor.is_some(),
            )
            .field(
                "durable_floor_anchor_tenants",
                &self.durable_floor_anchor_checkpoints.len(),
            )
            .field("max_entries", &self.max_entries)
            .field("max_entries_per_tenant", &self.max_entries_per_tenant)
            .field(
                "max_campaign_authorities_global",
                &self.max_campaign_authorities_global,
            )
            .field(
                "max_campaign_authorities_per_tenant",
                &self.max_campaign_authorities_per_tenant,
            )
            .field(
                "max_retired_campaigns_global",
                &self.max_retired_campaigns_global,
            )
            .field(
                "max_retired_campaigns_per_tenant",
                &self.max_retired_campaigns_per_tenant,
            )
            .field(
                "max_reclaimed_watermarks_global",
                &self.max_reclaimed_watermarks_global,
            )
            .field(
                "max_reclaimed_watermarks_per_tenant",
                &self.max_reclaimed_watermarks_per_tenant,
            )
            .field("max_anchored_tenants", &self.max_anchored_tenants)
            .field(
                "max_anchor_floors_per_tenant",
                &self.max_anchor_floors_per_tenant,
            )
            .field(
                "deferred_watermark_observations",
                &self.deferred_watermark_observations,
            )
            .field(
                "last_watermark_persistence_outcome",
                &self.last_watermark_persistence_outcome,
            )
            .finish()
    }
}

impl Default for EndpointExecutionLedger {
    fn default() -> Self {
        let derived_retired_per_tenant = derive_fair_share_per_tenant(
            DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL,
            DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES,
            DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT,
            DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT,
        );
        let derived_authority_per_tenant = derive_fair_share_per_tenant(
            DEFAULT_MAX_CAMPAIGN_AUTHORITIES_GLOBAL,
            DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES,
            DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT,
            DEFAULT_MAX_CAMPAIGN_AUTHORITIES_PER_TENANT,
        );
        Self {
            records: BTreeMap::new(),
            terminal_tombstones: BTreeMap::new(),
            active_by_campaign_endpoint: BTreeMap::new(),
            revision_digests: BTreeMap::new(),
            campaign_authority: BTreeMap::new(),
            deferred_retirement_authority_keys: BTreeSet::new(),
            authority_tenant_counts: BTreeMap::new(),
            durable_succeeded: BTreeSet::new(),
            endpoint_execution_ordinals: BTreeMap::new(),
            endpoint_max_lease_expiry_secs: BTreeMap::new(),
            lease_tenant_counts: BTreeMap::new(),
            tenant_counts: BTreeMap::new(),
            campaign_counts: BTreeMap::new(),
            reserved_campaigns: BTreeMap::new(),
            admitted_max_attempts_per_endpoint: BTreeMap::new(),
            unfilled_by_tenant: BTreeMap::new(),
            unfilled_global: 0,
            retired_high_water_marks: BTreeMap::new(),
            retired_tenant_counts: BTreeMap::new(),
            reclaimed_watermarks: BTreeMap::new(),
            reclaimed_tenant_counts: BTreeMap::new(),
            retired_archive: None,
            durable_floor_anchor: None,
            durable_floor_anchor_checkpoints: BTreeMap::new(),
            verified_anchor_floor_cache: VerifiedAnchorFloorCache::new(),
            max_entries: DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES,
            max_entries_per_tenant: DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT,
            max_campaign_authorities_global: DEFAULT_MAX_CAMPAIGN_AUTHORITIES_GLOBAL,
            max_campaign_authorities_per_tenant: derived_authority_per_tenant,
            max_retired_campaigns_global: DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL,
            max_retired_campaigns_per_tenant: derived_retired_per_tenant,
            max_reclaimed_watermarks_global: DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL,
            max_reclaimed_watermarks_per_tenant: derived_retired_per_tenant,
            max_anchored_tenants: DEFAULT_MAX_ANCHORED_TENANTS,
            max_anchor_floors_per_tenant: DEFAULT_MAX_ANCHOR_FLOORS_PER_TENANT,
            deferred_watermark_observations: 0,
            last_watermark_persistence_outcome:
                super::archive::WatermarkPersistenceOutcome::NotApplicable,
        }
    }
}

impl EndpointExecutionLedger {
    /// Snapshot this ledger in crate-internal unit tests, failing closed if the internal anchor
    /// floor cache lock is poisoned. Public callers cannot clone [`EndpointExecutionLedger`]
    /// because duplicating execution-ledger state would allow authority divergence across stale
    /// copies.
    #[cfg(test)]
    pub(crate) fn try_clone_for_test(&self) -> Result<Self, PatchError> {
        Ok(Self {
            records: self.records.clone(),
            terminal_tombstones: self.terminal_tombstones.clone(),
            active_by_campaign_endpoint: self.active_by_campaign_endpoint.clone(),
            revision_digests: self.revision_digests.clone(),
            campaign_authority: self.campaign_authority.clone(),
            deferred_retirement_authority_keys: self.deferred_retirement_authority_keys.clone(),
            authority_tenant_counts: self.authority_tenant_counts.clone(),
            durable_succeeded: self.durable_succeeded.clone(),
            endpoint_execution_ordinals: self.endpoint_execution_ordinals.clone(),
            endpoint_max_lease_expiry_secs: self.endpoint_max_lease_expiry_secs.clone(),
            lease_tenant_counts: self.lease_tenant_counts.clone(),
            tenant_counts: self.tenant_counts.clone(),
            campaign_counts: self.campaign_counts.clone(),
            reserved_campaigns: self.reserved_campaigns.clone(),
            admitted_max_attempts_per_endpoint: self.admitted_max_attempts_per_endpoint.clone(),
            unfilled_by_tenant: self.unfilled_by_tenant.clone(),
            unfilled_global: self.unfilled_global,
            retired_high_water_marks: self.retired_high_water_marks.clone(),
            retired_tenant_counts: self.retired_tenant_counts.clone(),
            reclaimed_watermarks: self.reclaimed_watermarks.clone(),
            reclaimed_tenant_counts: self.reclaimed_tenant_counts.clone(),
            retired_archive: self.retired_archive.clone(),
            durable_floor_anchor: self.durable_floor_anchor.clone(),
            durable_floor_anchor_checkpoints: self.durable_floor_anchor_checkpoints.clone(),
            verified_anchor_floor_cache: self.verified_anchor_floor_cache.try_snapshot()?,
            max_entries: self.max_entries,
            max_entries_per_tenant: self.max_entries_per_tenant,
            max_campaign_authorities_global: self.max_campaign_authorities_global,
            max_campaign_authorities_per_tenant: self.max_campaign_authorities_per_tenant,
            max_retired_campaigns_global: self.max_retired_campaigns_global,
            max_retired_campaigns_per_tenant: self.max_retired_campaigns_per_tenant,
            max_reclaimed_watermarks_global: self.max_reclaimed_watermarks_global,
            max_reclaimed_watermarks_per_tenant: self.max_reclaimed_watermarks_per_tenant,
            max_anchored_tenants: self.max_anchored_tenants,
            max_anchor_floors_per_tenant: self.max_anchor_floors_per_tenant,
            deferred_watermark_observations: self.deferred_watermark_observations,
            last_watermark_persistence_outcome: self.last_watermark_persistence_outcome,
        })
    }

    /// Construct an empty execution ledger bounded by [`DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES`]
    /// and [`DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an empty execution ledger with an explicit positive global capacity limit and
    /// a two-tenant fair-share per-tenant quota reserving headroom for a second tenant when
    /// `max_entries > 1`
    /// (`min((max_entries / 2).max(1), DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT)`).
    ///
    /// Multi-tenant deployments that must guarantee isolation across `N > 2` concurrent tenants
    /// should call [`Self::with_fair_share`] so any `N - 1` tenants filling their per-tenant
    /// quotas still leave a full per-tenant share for the `N`-th tenant. Single-tenant
    /// deployments that intentionally want one tenant to consume the entire global capacity
    /// should call [`Self::with_capacity_limits`] explicitly.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `max_entries == 0`.
    pub fn with_capacity_limit(max_entries: usize) -> Result<Self, PatchError> {
        let fair_share = (max_entries / 2).max(1);
        let per_tenant = fair_share.min(DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT);
        Self::with_capacity_limits(max_entries, per_tenant)
    }

    /// Construct an empty execution ledger guaranteeing non-starving fair-share headroom across at
    /// least `min_concurrent_tenants` tenants for both active execution entries
    /// (`per_tenant = min(max_entries / min_concurrent_tenants,
    /// DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT)`) and retired-campaign replay markers
    /// (`retired_per_tenant = min((DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL /
    /// min_concurrent_tenants).max(1), DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT)`).
    ///
    /// Under this contract, any `min_concurrent_tenants - 1` tenants filling their full
    /// per-tenant quota always leave at least one full per-tenant share available for the
    /// `min_concurrent_tenants`-th tenant.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `max_entries == 0`, `min_concurrent_tenants == 0`,
    /// or `min_concurrent_tenants > max_entries`.
    pub fn with_fair_share(
        max_entries: usize,
        min_concurrent_tenants: usize,
    ) -> Result<Self, PatchError> {
        if max_entries == 0 {
            return Err(PatchError::InvalidField {
                field: "max_entries",
            });
        }
        if min_concurrent_tenants == 0 || min_concurrent_tenants > max_entries {
            return Err(PatchError::InvalidField {
                field: "min_concurrent_tenants",
            });
        }
        let per_tenant = (max_entries / min_concurrent_tenants)
            .min(DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT);
        let retired_per_tenant = (DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL / min_concurrent_tenants)
            .clamp(1, DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT);
        let authority_per_tenant = (DEFAULT_MAX_CAMPAIGN_AUTHORITIES_GLOBAL
            / min_concurrent_tenants)
            .clamp(1, DEFAULT_MAX_CAMPAIGN_AUTHORITIES_PER_TENANT);
        Self::with_capacity_limits(max_entries, per_tenant)?
            .with_campaign_authority_limits(
                DEFAULT_MAX_CAMPAIGN_AUTHORITIES_GLOBAL,
                authority_per_tenant,
            )?
            .with_retired_campaign_limits(DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL, retired_per_tenant)?
            .with_reclaimed_watermark_limits(
                DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL,
                retired_per_tenant,
            )
    }

    /// Construct an empty execution ledger with explicit positive global and per-tenant limits,
    /// automatically deriving per-tenant authority-table, retired-marker, and reclaimed-watermark
    /// bounds from the active tenant ratio (`max_entries / max_entries_per_tenant`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `max_entries == 0`, `max_entries_per_tenant == 0`,
    /// or `max_entries_per_tenant > max_entries`.
    pub const fn with_capacity_limits(
        max_entries: usize,
        max_entries_per_tenant: usize,
    ) -> Result<Self, PatchError> {
        if max_entries == 0 {
            return Err(PatchError::InvalidField {
                field: "max_entries",
            });
        }
        if max_entries_per_tenant == 0 || max_entries_per_tenant > max_entries {
            return Err(PatchError::InvalidField {
                field: "max_entries_per_tenant",
            });
        }
        let derived_retired_per_tenant = derive_fair_share_per_tenant(
            DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL,
            max_entries,
            max_entries_per_tenant,
            DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT,
        );
        let derived_authority_per_tenant = derive_fair_share_per_tenant(
            DEFAULT_MAX_CAMPAIGN_AUTHORITIES_GLOBAL,
            max_entries,
            max_entries_per_tenant,
            DEFAULT_MAX_CAMPAIGN_AUTHORITIES_PER_TENANT,
        );
        Ok(Self {
            records: BTreeMap::new(),
            terminal_tombstones: BTreeMap::new(),
            active_by_campaign_endpoint: BTreeMap::new(),
            revision_digests: BTreeMap::new(),
            campaign_authority: BTreeMap::new(),
            deferred_retirement_authority_keys: BTreeSet::new(),
            authority_tenant_counts: BTreeMap::new(),
            durable_succeeded: BTreeSet::new(),
            endpoint_execution_ordinals: BTreeMap::new(),
            endpoint_max_lease_expiry_secs: BTreeMap::new(),
            lease_tenant_counts: BTreeMap::new(),
            tenant_counts: BTreeMap::new(),
            campaign_counts: BTreeMap::new(),
            reserved_campaigns: BTreeMap::new(),
            admitted_max_attempts_per_endpoint: BTreeMap::new(),
            unfilled_by_tenant: BTreeMap::new(),
            unfilled_global: 0,
            retired_high_water_marks: BTreeMap::new(),
            retired_tenant_counts: BTreeMap::new(),
            reclaimed_watermarks: BTreeMap::new(),
            reclaimed_tenant_counts: BTreeMap::new(),
            retired_archive: None,
            durable_floor_anchor: None,
            durable_floor_anchor_checkpoints: BTreeMap::new(),
            verified_anchor_floor_cache: VerifiedAnchorFloorCache::new(),
            max_entries,
            max_entries_per_tenant,
            max_campaign_authorities_global: DEFAULT_MAX_CAMPAIGN_AUTHORITIES_GLOBAL,
            max_campaign_authorities_per_tenant: derived_authority_per_tenant,
            max_retired_campaigns_global: DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL,
            max_retired_campaigns_per_tenant: derived_retired_per_tenant,
            max_reclaimed_watermarks_global: DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL,
            max_reclaimed_watermarks_per_tenant: derived_retired_per_tenant,
            max_anchored_tenants: DEFAULT_MAX_ANCHORED_TENANTS,
            max_anchor_floors_per_tenant: DEFAULT_MAX_ANCHOR_FLOORS_PER_TENANT,
            deferred_watermark_observations: 0,
            last_watermark_persistence_outcome:
                super::archive::WatermarkPersistenceOutcome::NotApplicable,
        })
    }

    /// Configure explicit positive global and per-tenant limits for active campaign authority and
    /// revision-digest bindings tracked by this ledger.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if either limit is zero, `max_per_tenant > max_global`,
    /// or either limit is smaller than the currently stored campaign authority counts.
    pub fn with_campaign_authority_limits(
        mut self,
        max_global: usize,
        max_per_tenant: usize,
    ) -> Result<Self, PatchError> {
        if max_global == 0 || max_global < self.campaign_authority.len() {
            return Err(PatchError::InvalidField {
                field: "max_campaign_authorities_global",
            });
        }
        if max_per_tenant == 0
            || max_per_tenant > max_global
            || self
                .authority_tenant_counts
                .values()
                .any(|&count| count > max_per_tenant)
        {
            return Err(PatchError::InvalidField {
                field: "max_campaign_authorities_per_tenant",
            });
        }
        self.max_campaign_authorities_global = max_global;
        self.max_campaign_authorities_per_tenant = max_per_tenant;
        Ok(self)
    }

    /// Configure fair-share campaign authority capacity guaranteeing headroom across at least
    /// `min_concurrent_tenants` tenants (`per_tenant = min(max_global / min_concurrent_tenants,
    /// DEFAULT_MAX_CAMPAIGN_AUTHORITIES_PER_TENANT)`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `max_global == 0`, `min_concurrent_tenants == 0`,
    /// `min_concurrent_tenants > max_global`, or existing stored authorities exceed the computed
    /// caps.
    pub fn with_campaign_authority_fair_share(
        self,
        max_global: usize,
        min_concurrent_tenants: usize,
    ) -> Result<Self, PatchError> {
        if max_global == 0 {
            return Err(PatchError::InvalidField {
                field: "max_campaign_authorities_global",
            });
        }
        if min_concurrent_tenants == 0 || min_concurrent_tenants > max_global {
            return Err(PatchError::InvalidField {
                field: "min_concurrent_tenants",
            });
        }
        let per_tenant =
            (max_global / min_concurrent_tenants).min(DEFAULT_MAX_CAMPAIGN_AUTHORITIES_PER_TENANT);
        self.with_campaign_authority_limits(max_global, per_tenant)
    }

    /// Configure explicit positive global and per-tenant limits for the retired-campaign
    /// high-water-mark registry.
    ///
    /// Replay-protection markers are never silently evicted when capacity is reached; callers
    /// hitting these bounds fail closed and must persist or archive retired markers externally via
    /// [`Self::export_retired_markers`] and [`Self::reclaim_archived_retired_markers`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if either limit is zero, `max_per_tenant > max_global`,
    /// or either limit is smaller than the currently stored retired-marker counts.
    pub fn with_retired_campaign_limits(
        mut self,
        max_global: usize,
        max_per_tenant: usize,
    ) -> Result<Self, PatchError> {
        if max_global == 0 || max_global < self.retired_high_water_marks.len() {
            return Err(PatchError::InvalidField {
                field: "max_retired_campaigns_global",
            });
        }
        if max_per_tenant == 0
            || max_per_tenant > max_global
            || self
                .retired_tenant_counts
                .values()
                .any(|&count| count > max_per_tenant)
        {
            return Err(PatchError::InvalidField {
                field: "max_retired_campaigns_per_tenant",
            });
        }
        self.max_retired_campaigns_global = max_global;
        self.max_retired_campaigns_per_tenant = max_per_tenant;
        Ok(self)
    }

    /// Configure fair-share retired-campaign capacity guaranteeing headroom across at least
    /// `min_concurrent_tenants` tenants (`per_tenant = min(max_global / min_concurrent_tenants,
    /// DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT)`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `max_global == 0`, `min_concurrent_tenants == 0`,
    /// `min_concurrent_tenants > max_global`, or existing stored markers exceed the computed caps.
    pub fn with_retired_campaign_fair_share(
        self,
        max_global: usize,
        min_concurrent_tenants: usize,
    ) -> Result<Self, PatchError> {
        if max_global == 0 {
            return Err(PatchError::InvalidField {
                field: "max_retired_campaigns_global",
            });
        }
        if min_concurrent_tenants == 0 || min_concurrent_tenants > max_global {
            return Err(PatchError::InvalidField {
                field: "min_concurrent_tenants",
            });
        }
        let per_tenant =
            (max_global / min_concurrent_tenants).min(DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT);
        self.with_retired_campaign_limits(max_global, per_tenant)
    }

    /// Configure an explicit positive global bound for reclaimed-watermark continuity floor
    /// entries tracked across [`Self::reclaim_archived_retired_markers`], deriving a two-tenant
    /// fair-share per-tenant cap (`min((max_global / 2).max(1),
    /// DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT)`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `max_global == 0`, `max_global` is smaller than
    /// the number of reclaimed watermark floors already tracked, or any tenant already exceeds
    /// the derived per-tenant cap.
    pub fn with_reclaimed_watermark_limit(self, max_global: usize) -> Result<Self, PatchError> {
        let fair_share = (max_global / 2).max(1);
        let per_tenant = fair_share.min(DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT);
        self.with_reclaimed_watermark_limits(max_global, per_tenant)
    }

    /// Configure explicit positive global and per-tenant limits for reclaimed-watermark
    /// continuity floor entries tracked across [`Self::reclaim_archived_retired_markers`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if either limit is zero, `max_per_tenant > max_global`,
    /// or either limit is smaller than the currently stored reclaimed-watermark counts.
    pub fn with_reclaimed_watermark_limits(
        mut self,
        max_global: usize,
        max_per_tenant: usize,
    ) -> Result<Self, PatchError> {
        if max_global == 0 || max_global < self.reclaimed_watermarks.len() {
            return Err(PatchError::InvalidField {
                field: "max_reclaimed_watermarks_global",
            });
        }
        if max_per_tenant == 0
            || max_per_tenant > max_global
            || self
                .reclaimed_tenant_counts
                .values()
                .any(|&count| count > max_per_tenant)
        {
            return Err(PatchError::InvalidField {
                field: "max_reclaimed_watermarks_per_tenant",
            });
        }
        self.max_reclaimed_watermarks_global = max_global;
        self.max_reclaimed_watermarks_per_tenant = max_per_tenant;
        Ok(self)
    }

    /// Configure fair-share reclaimed-watermark capacity guaranteeing headroom across at least
    /// `min_concurrent_tenants` tenants (`per_tenant = min(max_global / min_concurrent_tenants,
    /// DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT)`).
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `max_global == 0`, `min_concurrent_tenants == 0`,
    /// `min_concurrent_tenants > max_global`, or existing stored floors exceed the computed caps.
    pub fn with_reclaimed_watermark_fair_share(
        self,
        max_global: usize,
        min_concurrent_tenants: usize,
    ) -> Result<Self, PatchError> {
        if max_global == 0 {
            return Err(PatchError::InvalidField {
                field: "max_reclaimed_watermarks_global",
            });
        }
        if min_concurrent_tenants == 0 || min_concurrent_tenants > max_global {
            return Err(PatchError::InvalidField {
                field: "min_concurrent_tenants",
            });
        }
        let per_tenant =
            (max_global / min_concurrent_tenants).min(DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT);
        self.with_reclaimed_watermark_limits(max_global, per_tenant)
    }

    /// Configure an explicit positive maximum number of distinct tenants whose
    /// [`DurableFloorAnchorCheckpoint`] entries may be pinned, observed, or restored in this
    /// ledger.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `max_anchored_tenants == 0` or is smaller than the
    /// unified number of distinct tenants tracked across pinned and read-observed anchor
    /// checkpoints in this ledger, or [`PatchError::RetiredCampaignArchiveFailed`] if the anchor
    /// cache lock is poisoned.
    pub fn with_max_anchored_tenants(
        mut self,
        max_anchored_tenants: usize,
    ) -> Result<Self, PatchError> {
        let tracked = self
            .verified_anchor_floor_cache
            .tracked_tenant_count(&self.durable_floor_anchor_checkpoints)?;
        if max_anchored_tenants == 0 || max_anchored_tenants < tracked {
            return Err(PatchError::InvalidField {
                field: "max_anchored_tenants",
            });
        }
        self.max_anchored_tenants = max_anchored_tenants;
        Ok(self)
    }

    /// Configure an explicit positive maximum number of distinct verified campaign continuity
    /// floors retained per tenant inside this ledger's durable-anchor verification cache and
    /// floor baselines.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `max_anchor_floors_per_tenant == 0` or is smaller
    /// than the maximum number of verified floors already tracked for any tenant in this ledger,
    /// or [`PatchError::RetiredCampaignArchiveFailed`] if the anchor cache lock is poisoned.
    pub fn with_max_anchor_floors_per_tenant(
        mut self,
        max_anchor_floors_per_tenant: usize,
    ) -> Result<Self, PatchError> {
        let tracked = self
            .verified_anchor_floor_cache
            .max_tracked_floors_per_tenant()?;
        if max_anchor_floors_per_tenant == 0 || max_anchor_floors_per_tenant < tracked {
            return Err(PatchError::InvalidField {
                field: "max_anchor_floors_per_tenant",
            });
        }
        self.max_anchor_floors_per_tenant = max_anchor_floors_per_tenant;
        Ok(self)
    }

    pub(super) fn check_not_retired(
        &self,
        campaign: &CampaignRevision,
    ) -> Result<Option<u64>, PatchError> {
        let (effective, archived) = self
            .read_effective_retired_high_water_mark(campaign.tenant_id(), campaign.campaign_id())?;
        if let Some(hwm) = effective
            && campaign.revision() <= hwm
        {
            return Err(PatchError::CampaignRevisionRetired {
                campaign_id: campaign.campaign_id().to_owned(),
                presented_revision: campaign.revision(),
                retired_high_water_mark: hwm,
            });
        }
        Ok(archived)
    }

    pub(super) fn check_revision_digest(
        &self,
        campaign: &CampaignRevision,
    ) -> Result<(), PatchError> {
        let rev_key = (
            campaign.tenant_id().clone(),
            campaign.campaign_id().to_owned(),
            campaign.revision(),
        );
        if let Some(&(existing_content_digest, existing_structural_digest)) =
            self.revision_digests.get(&rev_key)
            && (existing_content_digest != campaign.content_digest()
                || existing_structural_digest != campaign.structural_digest())
        {
            return Err(PatchError::ConflictingCampaignRevisionDigest {
                campaign_id: campaign.campaign_id().to_owned(),
                campaign_revision: campaign.revision(),
            });
        }
        Ok(())
    }

    pub(super) fn campaign_authority_for(
        &self,
        campaign: &CampaignRevision,
    ) -> Option<&CampaignAuthorityState> {
        self.campaign_authority.get(&(
            campaign.tenant_id().clone(),
            campaign.campaign_id().to_owned(),
            campaign.revision(),
        ))
    }

    pub(super) fn check_campaign_authority_capacity(
        &self,
        campaign: &CampaignRevision,
    ) -> Result<(), PatchError> {
        let rev_key = (
            campaign.tenant_id().clone(),
            campaign.campaign_id().to_owned(),
            campaign.revision(),
        );
        if self.campaign_authority.contains_key(&rev_key) {
            return Ok(());
        }
        if self.tenant_campaign_authority_count(campaign.tenant_id())
            >= self.max_campaign_authorities_per_tenant
        {
            return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                max_entries_per_tenant: self.max_campaign_authorities_per_tenant,
            });
        }
        if self.campaign_authority.len() >= self.max_campaign_authorities_global {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: self.max_campaign_authorities_global,
            });
        }
        Ok(())
    }

    pub(super) fn check_challenge_nonce_unused(
        &self,
        campaign: &CampaignRevision,
        nonce: &str,
    ) -> Result<(), PatchError> {
        if self
            .campaign_authority_for(campaign)
            .is_some_and(|auth| auth.used_challenge_nonces.contains(nonce))
        {
            return Err(PatchError::ChallengeNonceReused);
        }
        Ok(())
    }

    pub(super) fn check_campaign_authority_active(
        &self,
        campaign: &CampaignRevision,
    ) -> Result<(), PatchError> {
        if let Some(auth) = self.campaign_authority_for(campaign) {
            if auth.halted {
                return Err(PatchError::InvalidCampaignState {
                    reason: "campaign revision is authoritatively halted in execution ledger",
                });
            }
            if auth.completed {
                return Err(PatchError::InvalidCampaignState {
                    reason: "campaign revision is authoritatively completed in execution ledger",
                });
            }
            if campaign.epoch() != auth.max_epoch {
                return Err(PatchError::StaleCampaignEpoch {
                    current_epoch: auth.max_epoch,
                    presented_epoch: campaign.epoch(),
                });
            }
            if auth.paused {
                return Err(PatchError::InvalidCampaignState {
                    reason: "campaign revision is authoritatively paused in execution ledger",
                });
            }
            if campaign.progress_tuple() != auth.progress_tuple() {
                return Err(PatchError::InvalidCampaignState {
                    reason: "campaign revision progress state is stale relative to execution ledger",
                });
            }
            if campaign.evaluation_version() != auth.evaluation_version {
                return Err(PatchError::InvalidCampaignState {
                    reason: "campaign revision gate evaluation version is stale relative to execution ledger",
                });
            }
        }
        Ok(())
    }

    pub(super) fn check_forward_dispatch_authority(
        campaign: &CampaignRevision,
        authority: &ForwardDispatchAuthoritySnapshot,
    ) -> Result<(), PatchError> {
        if authority.authoritative_halted {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign revision is authoritatively halted in execution ledger",
            });
        }
        if authority.authoritative_completed {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign revision is authoritatively completed in execution ledger",
            });
        }
        if authority.presented_epoch != authority.authoritative_epoch {
            return Err(PatchError::StaleCampaignEpoch {
                current_epoch: authority.authoritative_epoch,
                presented_epoch: authority.presented_epoch,
            });
        }
        if campaign.epoch() != authority.authoritative_epoch {
            return Err(PatchError::StaleCampaignEpoch {
                current_epoch: authority.authoritative_epoch,
                presented_epoch: campaign.epoch(),
            });
        }
        if authority.authoritative_paused {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign revision is authoritatively paused in execution ledger",
            });
        }
        if authority.stale_progress {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign revision progress state is stale relative to execution ledger",
            });
        }
        if authority.stale_evaluation {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign revision gate evaluation version is stale relative to execution ledger",
            });
        }
        if !campaign.can_issue_or_renew_lease(authority.presented_epoch) {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign cannot issue or renew execution leases",
            });
        }
        Ok(())
    }

    pub(super) fn prepare_campaign_authority_in(
        campaign_authority: &BTreeMap<(TenantId, String, u64), CampaignAuthorityState>,
        campaign: &CampaignRevision,
        transition: AuthorityTransition,
    ) -> Result<CampaignAuthorityState, PatchError> {
        let key = (
            campaign.tenant_id().clone(),
            campaign.campaign_id().to_owned(),
            campaign.revision(),
        );
        match campaign_authority.get(&key) {
            Some(existing) => existing.try_transition(campaign, transition),
            None => {
                let base = CampaignAuthorityState::from_campaign_base(campaign);
                base.try_merge_challenge_nonces(campaign, base.max_epoch)
            }
        }
    }

    pub(super) fn prepare_campaign_authority(
        &self,
        campaign: &CampaignRevision,
        transition: AuthorityTransition,
    ) -> Result<CampaignAuthorityState, PatchError> {
        Self::prepare_campaign_authority_in(&self.campaign_authority, campaign, transition)
    }

    pub(super) fn commit_campaign_authority(
        &mut self,
        campaign: &CampaignRevision,
        next_authority: CampaignAuthorityState,
        observed_hwm: Option<u64>,
    ) {
        self.commit_campaign_authority_with_retirement_check(
            campaign,
            next_authority,
            SafetyStopRetirementCheck::Verified { observed_hwm },
        );
    }

    pub(super) fn commit_campaign_authority_with_retirement_check(
        &mut self,
        campaign: &CampaignRevision,
        next_authority: CampaignAuthorityState,
        check: SafetyStopRetirementCheck,
    ) {
        let tenant_id = campaign.tenant_id().clone();
        let key = (
            tenant_id.clone(),
            campaign.campaign_id().to_owned(),
            campaign.revision(),
        );
        self.revision_digests
            .entry(key.clone())
            .or_insert((campaign.content_digest(), campaign.structural_digest()));
        let inserted_new = self
            .campaign_authority
            .insert(key.clone(), next_authority)
            .is_none();
        if inserted_new {
            *self
                .authority_tenant_counts
                .entry(tenant_id.clone())
                .or_insert(0) += 1;
        }
        match check {
            SafetyStopRetirementCheck::Verified { observed_hwm } => {
                self.deferred_retirement_authority_keys.remove(&key);
                let _ = self.persist_reclaimed_watermark_if_room(
                    &tenant_id,
                    campaign.campaign_id(),
                    observed_hwm,
                );
            }
            SafetyStopRetirementCheck::AnchorLookupFailed {
                observed_hwm: Some(hwm),
            } => {
                if inserted_new {
                    self.deferred_retirement_authority_keys.insert(key);
                }
                let outcome = self.persist_reclaimed_watermark_if_room(
                    &tenant_id,
                    campaign.campaign_id(),
                    Some(hwm),
                );
                if outcome == WatermarkPersistenceOutcome::PersistedLocally {
                    self.last_watermark_persistence_outcome =
                        WatermarkPersistenceOutcome::PersistedLocallyAfterAnchorError;
                }
            }
            SafetyStopRetirementCheck::AnchorLookupFailed { observed_hwm: None } => {
                if inserted_new {
                    self.deferred_retirement_authority_keys.insert(key);
                }
                self.deferred_watermark_observations =
                    self.deferred_watermark_observations.saturating_add(1);
                self.last_watermark_persistence_outcome =
                    WatermarkPersistenceOutcome::DeferredAnchorLookupFailed;
            }
            SafetyStopRetirementCheck::ArchiveLookupFailed => {
                if inserted_new {
                    self.deferred_retirement_authority_keys.insert(key);
                }
                self.deferred_watermark_observations =
                    self.deferred_watermark_observations.saturating_add(1);
                self.last_watermark_persistence_outcome =
                    WatermarkPersistenceOutcome::DeferredArchiveLookupFailed;
            }
            SafetyStopRetirementCheck::ArchiveRegressionObserved => {
                if inserted_new {
                    self.deferred_retirement_authority_keys.insert(key);
                }
                self.deferred_watermark_observations =
                    self.deferred_watermark_observations.saturating_add(1);
                self.last_watermark_persistence_outcome =
                    WatermarkPersistenceOutcome::DeferredArchiveRegressionObserved;
            }
        }
    }

    /// Number of campaign-authority bindings admitted during degraded archive or durable-anchor
    /// safety-stop execution that are still awaiting post-recovery retirement reconciliation via
    /// [`Self::reconcile_deferred_safety_stop_bindings`].
    #[must_use]
    pub fn deferred_safety_stop_binding_count(&self) -> usize {
        self.deferred_retirement_authority_keys.len()
    }

    /// Reconcile campaign-authority bindings inserted while a safety-stop (`pause_in_ledger` or
    /// `halt_in_ledger`) operated through a retired-campaign archive or durable-anchor outage.
    ///
    /// Queries the effective retired high-water mark (local markers, durable floor anchor, and
    /// retired campaign archive) for every pending deferred binding before mutating any state.
    /// Bindings whose revision is confirmed retired (`revision <= effective_hwm`) are evicted from
    /// `campaign_authority` (restoring per-tenant authority quota and removing their
    /// `revision_digests` entry), while bindings confirmed active (`revision > effective_hwm` or
    /// no retirement recorded) remain enforced as safety-stop bindings and are cleared from the
    /// deferred queue. Returns the number of retired bindings evicted.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::RetiredCampaignArchiveFailed`] without modifying any binding if the
    /// retired-campaign archive or durable floor anchor still fails verification or reports a
    /// regression.
    pub fn reconcile_deferred_safety_stop_bindings(&mut self) -> Result<usize, PatchError> {
        if self.deferred_retirement_authority_keys.is_empty() {
            return Ok(0);
        }
        struct DeferredReconciliationDecision {
            key: (TenantId, String, u64),
            is_retired: bool,
            archived_hwm: Option<u64>,
        }

        let mut decisions: Vec<DeferredReconciliationDecision> =
            Vec::with_capacity(self.deferred_retirement_authority_keys.len());
        for key in &self.deferred_retirement_authority_keys {
            let (tenant_id, campaign_id, revision) = key;
            let (effective_hwm, archived_hwm) =
                self.read_effective_retired_high_water_mark(tenant_id, campaign_id)?;
            let is_retired = effective_hwm.is_some_and(|hwm| *revision <= hwm);
            decisions.push(DeferredReconciliationDecision {
                key: key.clone(),
                is_retired,
                archived_hwm,
            });
        }

        let mut evicted = 0usize;
        for DeferredReconciliationDecision {
            key,
            is_retired,
            archived_hwm,
        } in decisions
        {
            let (tenant_id, campaign_id, _revision) = &key;
            let _ = self.persist_reclaimed_watermark_if_room(tenant_id, campaign_id, archived_hwm);
            self.deferred_retirement_authority_keys.remove(&key);
            if is_retired {
                if self.campaign_authority.remove(&key).is_some() {
                    evicted = evicted.saturating_add(1);
                    if let Some(count) = self.authority_tenant_counts.get_mut(tenant_id) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            self.authority_tenant_counts.remove(tenant_id);
                        }
                    }
                }
                // Keys only enter `deferred_retirement_authority_keys` when newly inserted into
                // `campaign_authority` without prior records/reservations, and any subsequent
                // verified delivery or admission clears the deferred flag. Therefore a confirmed
                // retired deferred key cannot be referenced by execution records, tombstones, or
                // campaign reservations, so its `revision_digests` entry is safe to evict directly.
                self.revision_digests.remove(&key);
            }
        }
        Ok(evicted)
    }

    /// Monotonically synchronize `campaign`'s authoritative epoch, progress generation, active
    /// ring/wave indices, terminal completion/halt status, and consumed challenge nonces into this
    /// ledger. Restricted to crate-internal tests so external callers can only mutate ledger
    /// authority through `activate_in_ledger`, `pause_in_ledger`, `halt_in_ledger`, and
    /// `evaluate_active_ring_gate_from_ledger`.
    #[cfg(test)]
    pub(crate) fn sync_campaign_authority(
        &mut self,
        campaign: &CampaignRevision,
    ) -> Result<(), PatchError> {
        let observed_hwm = self.check_not_retired(campaign)?;
        self.check_revision_digest(campaign)?;
        self.check_campaign_authority_capacity(campaign)?;
        let key = (
            campaign.tenant_id().clone(),
            campaign.campaign_id().to_owned(),
            campaign.revision(),
        );
        let next_authority = match self.campaign_authority.get(&key) {
            Some(existing) => existing.sync_from_campaign(campaign)?,
            None => {
                let base = CampaignAuthorityState::from_campaign_base(campaign);
                base.try_merge_challenge_nonces(campaign, base.max_epoch)?
            }
        };
        self.commit_campaign_authority(campaign, next_authority, observed_hwm);
        Ok(())
    }

    pub(super) fn campaign_entry_count(&self, camp_key: &CampaignIdentityKey) -> usize {
        self.campaign_counts.get(camp_key).copied().unwrap_or(0)
    }

    fn unfilled_reservation_for_campaign(&self, camp_key: &CampaignIdentityKey) -> usize {
        let Some(&reserved) = self.reserved_campaigns.get(camp_key) else {
            return 0;
        };
        reserved.saturating_sub(self.campaign_entry_count(camp_key))
    }

    fn committed_tenant_entries(&self, tenant_id: &TenantId) -> usize {
        let actual = self.tenant_entry_count(tenant_id);
        let unfilled = self.unfilled_by_tenant.get(tenant_id).copied().unwrap_or(0);
        actual.saturating_add(unfilled)
    }

    fn committed_global_entries(&self) -> usize {
        self.len().saturating_add(self.unfilled_global)
    }

    fn decrease_unfilled_counters(&mut self, tenant_id: &TenantId, delta: usize) {
        if delta == 0 {
            return;
        }
        self.unfilled_global = self.unfilled_global.saturating_sub(delta);
        if let Some(tenant_unfilled) = self.unfilled_by_tenant.get_mut(tenant_id) {
            *tenant_unfilled = tenant_unfilled.saturating_sub(delta);
            if *tenant_unfilled == 0 {
                self.unfilled_by_tenant.remove(tenant_id);
            }
        }
    }

    /// Remaining uncommitted global ledger capacity available for new entries or campaign
    /// reservations.
    #[must_use]
    pub fn remaining_global_capacity(&self) -> usize {
        self.max_entries
            .saturating_sub(self.committed_global_entries())
    }

    /// Remaining uncommitted ledger capacity available to `tenant_id` (bounded by both per-tenant
    /// quota and global remaining capacity).
    #[must_use]
    pub fn remaining_tenant_capacity(&self, tenant_id: &TenantId) -> usize {
        self.max_entries_per_tenant
            .saturating_sub(self.committed_tenant_entries(tenant_id))
            .min(self.remaining_global_capacity())
    }

    /// Validate whether `campaign` can fit within this ledger's remaining per-tenant and global
    /// capacity for `max_attempts_per_endpoint` distinct execution keys per pinned cohort
    /// endpoint, failing closed before any endpoint execution is queued.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `max_attempts_per_endpoint == 0`,
    /// [`PatchError::CampaignRevisionRetired`] if `campaign` is at or below a retired revision
    /// high-water mark, [`PatchError::TenantExecutionLedgerQuotaExceeded`] if remaining per-tenant
    /// quota is insufficient, or [`PatchError::ExecutionLedgerCapacityExceeded`] if global
    /// capacity is insufficient or the slot calculation overflows.
    pub fn validate_campaign_capacity(
        &self,
        campaign: &CampaignRevision,
        max_attempts_per_endpoint: usize,
    ) -> Result<usize, PatchError> {
        if max_attempts_per_endpoint == 0 {
            return Err(PatchError::InvalidField {
                field: "max_attempts_per_endpoint",
            });
        }
        let observed_hwm = self.check_not_retired(campaign)?;
        self.preflight_reclaimed_watermark_capacity(
            campaign.tenant_id(),
            campaign.campaign_id(),
            observed_hwm,
        )?;
        self.check_revision_digest(campaign)?;
        self.check_campaign_authority_active(campaign)?;
        self.check_campaign_authority_capacity(campaign)?;
        let required = campaign
            .total_cohort_endpoints()
            .checked_mul(max_attempts_per_endpoint)
            .ok_or(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: self.max_entries,
            })?;
        let camp_key = CampaignIdentityKey {
            tenant_id: campaign.tenant_id().clone(),
            campaign_id: campaign.campaign_id().to_owned(),
            campaign_revision: campaign.revision(),
            content_digest: campaign.content_digest(),
        };
        let existing_for_campaign = self.campaign_entry_count(&camp_key);
        let existing_unfilled = self.unfilled_reservation_for_campaign(&camp_key);
        let additional = required
            .saturating_sub(existing_for_campaign)
            .saturating_sub(existing_unfilled);

        let tenant_committed = self.committed_tenant_entries(campaign.tenant_id());
        if tenant_committed
            .checked_add(additional)
            .is_none_or(|total| total > self.max_entries_per_tenant)
        {
            return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                max_entries_per_tenant: self.max_entries_per_tenant,
            });
        }
        let global_committed = self.committed_global_entries();
        if global_committed
            .checked_add(additional)
            .is_none_or(|total| total > self.max_entries)
        {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: self.max_entries,
            });
        }
        Ok(required)
    }

    /// Pre-admit `campaign` and reserve its full execution-key budget
    /// (`total_cohort_endpoints * max_attempts_per_endpoint`) inside this ledger so oversized
    /// campaigns fail closed before queuing their first endpoint and concurrent tenants cannot
    /// starve an admitted campaign before completion.
    ///
    /// Reserved slots are consumed as `record_delivery` inserts entries for `campaign` and any
    /// unused retry headroom is released automatically by [`Self::prune_retired_campaign`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidCampaignState`] if `campaign` is not `Draft` or `Active`, or
    /// any error from [`Self::validate_campaign_capacity`].
    pub fn admit_campaign(
        &mut self,
        campaign: &CampaignRevision,
        max_attempts_per_endpoint: usize,
    ) -> Result<usize, PatchError> {
        if !matches!(
            campaign.state(),
            CampaignState::Draft | CampaignState::Active
        ) {
            return Err(PatchError::InvalidCampaignState {
                reason: "only Draft or Active campaigns can reserve execution ledger capacity",
            });
        }
        let observed_hwm = self.check_not_retired(campaign)?;
        let required = self.validate_campaign_capacity(campaign, max_attempts_per_endpoint)?;
        let camp_key = CampaignIdentityKey {
            tenant_id: campaign.tenant_id().clone(),
            campaign_id: campaign.campaign_id().to_owned(),
            campaign_revision: campaign.revision(),
            content_digest: campaign.content_digest(),
        };
        let old_unfilled = self.unfilled_reservation_for_campaign(&camp_key);
        let existing_count = self.campaign_entry_count(&camp_key);
        let new_reserved = self
            .reserved_campaigns
            .get(&camp_key)
            .copied()
            .unwrap_or(0)
            .max(required);
        let new_unfilled = new_reserved.saturating_sub(existing_count);
        let delta = new_unfilled.saturating_sub(old_unfilled);
        let next_authority =
            self.prepare_campaign_authority(campaign, AuthorityTransition::Observe)?;
        let new_max_attempts = self
            .admitted_max_attempts_per_endpoint
            .get(&camp_key)
            .copied()
            .unwrap_or(0)
            .max(max_attempts_per_endpoint);
        self.reserved_campaigns
            .insert(camp_key.clone(), new_reserved);
        self.admitted_max_attempts_per_endpoint
            .insert(camp_key, new_max_attempts);
        self.commit_campaign_authority(campaign, next_authority, observed_hwm);
        if delta != 0 {
            *self
                .unfilled_by_tenant
                .entry(campaign.tenant_id().clone())
                .or_insert(0) += delta;
            self.unfilled_global = self.unfilled_global.saturating_add(delta);
        }
        Ok(required)
    }

    /// Total number of tracked execution entries (full records plus compacted terminal tombstones)
    /// currently occupying ledger capacity.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records
            .len()
            .saturating_add(self.terminal_tombstones.len())
    }

    /// Number of compacted terminal deduplication tombstones currently retained by this ledger.
    #[must_use]
    pub fn tombstone_count(&self) -> usize {
        self.terminal_tombstones.len()
    }

    /// Return `true` iff no execution records or terminal tombstones are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty() && self.terminal_tombstones.is_empty()
    }

    #[cfg(test)]
    #[must_use]
    pub(super) fn retained_execution_ordinal_count(&self) -> usize {
        self.endpoint_execution_ordinals.len()
    }

    /// Configured maximum number of distinct execution entries retained by this ledger.
    #[must_use]
    pub const fn capacity_limit(&self) -> usize {
        self.max_entries
    }

    /// Configured maximum number of entries retained for a single tenant.
    #[must_use]
    pub const fn per_tenant_capacity_limit(&self) -> usize {
        self.max_entries_per_tenant
    }

    /// Number of entries (full records plus compacted terminal tombstones) currently occupying
    /// quota for `tenant_id`.
    #[must_use]
    pub fn tenant_entry_count(&self, tenant_id: &TenantId) -> usize {
        self.tenant_counts.get(tenant_id).copied().unwrap_or(0)
    }

    /// Compact full terminal execution records belonging to `tenant_id` into lightweight
    /// deduplication tombstones while preserving full replay protection for `VerifiedSucceeded`,
    /// `FailedTerminal`, and `RecoveredAfterFailure` keys (including late
    /// `FailedTerminal -> RecoveredAfterFailure` recovery transitions and target-level
    /// `VerifiedSucceeded` blocking).
    ///
    /// Compacted tombstones remain counted against [`Self::len`] and [`Self::tenant_entry_count`]
    /// so retained deduplication state can never exceed configured global or per-tenant bounds.
    /// To reclaim capacity once a campaign is finished, call [`Self::prune_retired_campaign`].
    pub fn compact_terminal_records_for_tenant(&mut self, tenant_id: &TenantId) -> usize {
        let keys_to_compact: Vec<ExecutionKey> = self
            .records
            .iter()
            .filter_map(|(key, rec)| {
                (rec.tenant_id == *tenant_id && rec.state.is_terminal()).then_some(key.clone())
            })
            .collect();
        let compacted = keys_to_compact.len();
        for key in keys_to_compact {
            if let Some(rec) = self.records.remove(&key) {
                self.terminal_tombstones.insert(
                    key,
                    TerminalTombstone {
                        state: rec.state,
                        campaign_epoch: rec.campaign_epoch,
                        attempt: rec.attempt,
                        retry_ordinal: rec.retry_ordinal,
                        admitted_window: rec.admitted_window,
                        admitted_window_revision_id: rec.admitted_window_revision_id,
                        admitted_window_registry_digest: rec.admitted_window_registry_digest,
                    },
                );
            }
        }
        compacted
    }

    fn reclaim_revisions_up_to(
        &mut self,
        tenant_id: &TenantId,
        campaign_id: &str,
        up_to_revision: u64,
    ) -> usize {
        let rev_start = (tenant_id.clone(), campaign_id.to_owned(), 0u64);
        let rev_end = (tenant_id.clone(), campaign_id.to_owned(), up_to_revision);

        let digest_keys: Vec<(TenantId, String, u64)> = self
            .revision_digests
            .range(rev_start.clone()..=rev_end.clone())
            .map(|(k, _)| k.clone())
            .collect();
        for key in digest_keys {
            self.revision_digests.remove(&key);
        }

        let auth_keys: Vec<(TenantId, String, u64)> = self
            .campaign_authority
            .range(rev_start.clone()..=rev_end.clone())
            .map(|(k, _)| k.clone())
            .collect();
        let removed_auth = auth_keys.len();
        for key in auth_keys {
            self.campaign_authority.remove(&key);
        }
        let deferred_keys: Vec<(TenantId, String, u64)> = self
            .deferred_retirement_authority_keys
            .range(rev_start..=rev_end)
            .cloned()
            .collect();
        for key in deferred_keys {
            self.deferred_retirement_authority_keys.remove(&key);
        }
        if removed_auth != 0
            && let Some(count) = self.authority_tenant_counts.get_mut(tenant_id)
        {
            *count = count.saturating_sub(removed_auth);
            if *count == 0 {
                self.authority_tenant_counts.remove(tenant_id);
            }
        }

        let matches_exec = |key: &ExecutionKey| {
            key.tenant_id == *tenant_id
                && key.campaign_id == campaign_id
                && key.campaign_revision <= up_to_revision
        };
        let exec_start = ExecutionKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign_id.to_owned(),
            campaign_revision: 0,
            content_digest: Sha256Digest::from_bytes([0u8; 32]),
            endpoint_id: String::new(),
            idempotency_key: String::new(),
        };
        let record_keys: Vec<ExecutionKey> = self
            .records
            .range(exec_start.clone()..)
            .take_while(|(key, _)| matches_exec(key))
            .map(|(key, _)| key.clone())
            .collect();
        let removed_records = record_keys.len();
        for key in record_keys {
            self.records.remove(&key);
        }

        let tombstone_keys: Vec<ExecutionKey> = self
            .terminal_tombstones
            .range(exec_start..)
            .take_while(|(key, _)| matches_exec(key))
            .map(|(key, _)| key.clone())
            .collect();
        let removed_tombstones = tombstone_keys.len();
        for key in tombstone_keys {
            self.terminal_tombstones.remove(&key);
        }

        let target_start = EndpointTargetKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign_id.to_owned(),
            campaign_revision: 0,
            content_digest: Sha256Digest::from_bytes([0u8; 32]),
            endpoint_id: String::new(),
        };
        let succeeded_keys: Vec<EndpointTargetKey> = self
            .durable_succeeded
            .range(target_start.clone()..)
            .take_while(|target| {
                target.tenant_id == *tenant_id
                    && target.campaign_id == campaign_id
                    && target.campaign_revision <= up_to_revision
            })
            .cloned()
            .collect();
        for key in succeeded_keys {
            self.durable_succeeded.remove(&key);
        }
        let ordinal_keys: Vec<EndpointTargetKey> = self
            .endpoint_execution_ordinals
            .range(target_start.clone()..)
            .take_while(|(target, _)| {
                target.tenant_id == *tenant_id
                    && target.campaign_id == campaign_id
                    && target.campaign_revision <= up_to_revision
            })
            .map(|(target, _)| target.clone())
            .collect();
        for key in ordinal_keys {
            self.endpoint_execution_ordinals.remove(&key);
        }
        let lease_keys: Vec<EndpointTargetKey> = self
            .endpoint_max_lease_expiry_secs
            .range(target_start..)
            .take_while(|(target, _)| {
                target.tenant_id == *tenant_id
                    && target.campaign_id == campaign_id
                    && target.campaign_revision <= up_to_revision
            })
            .map(|(target, _)| target.clone())
            .collect();
        let removed_leases = lease_keys.len();
        for key in lease_keys {
            self.endpoint_max_lease_expiry_secs.remove(&key);
        }
        if removed_leases != 0
            && let Some(count) = self.lease_tenant_counts.get_mut(tenant_id)
        {
            *count = count.saturating_sub(removed_leases);
            if *count == 0 {
                self.lease_tenant_counts.remove(tenant_id);
            }
        }

        let camp_start = CampaignIdentityKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign_id.to_owned(),
            campaign_revision: 0,
            content_digest: Sha256Digest::from_bytes([0u8; 32]),
        };
        let matches_camp = |key: &CampaignIdentityKey| {
            key.tenant_id == *tenant_id
                && key.campaign_id == campaign_id
                && key.campaign_revision <= up_to_revision
        };
        let mut camp_keys: BTreeSet<CampaignIdentityKey> = self
            .reserved_campaigns
            .range(camp_start.clone()..)
            .take_while(|(key, _)| matches_camp(key))
            .map(|(key, _)| key.clone())
            .collect();
        camp_keys.extend(
            self.admitted_max_attempts_per_endpoint
                .range(camp_start.clone()..)
                .take_while(|(key, _)| matches_camp(key))
                .map(|(key, _)| key.clone()),
        );
        camp_keys.extend(
            self.campaign_counts
                .range(camp_start..)
                .take_while(|(key, _)| matches_camp(key))
                .map(|(key, _)| key.clone()),
        );
        for camp_key in camp_keys {
            let old_unfilled = self.unfilled_reservation_for_campaign(&camp_key);
            self.reserved_campaigns.remove(&camp_key);
            self.admitted_max_attempts_per_endpoint.remove(&camp_key);
            self.campaign_counts.remove(&camp_key);
            self.decrease_unfilled_counters(tenant_id, old_unfilled);
        }

        let total_removed = removed_records.saturating_add(removed_tombstones);
        if let Some(count) = self.tenant_counts.get_mut(tenant_id) {
            *count = count.saturating_sub(total_removed);
            if *count == 0 {
                self.tenant_counts.remove(tenant_id);
            }
        }
        total_removed
    }

    /// Reclaim all ledger entries, compacted terminal tombstones, durable completion locks,
    /// reservations, revision-digest bindings, and authority slots belonging to a retired
    /// (`Completed` or `Halted`) campaign revision — together with any superseded earlier
    /// revisions (`<= campaign.revision()`) of the same `(tenant_id, campaign_id)` — once no
    /// active non-terminal endpoint executions remain at or below that revision.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidCampaignState`] if `campaign` is not `Completed` or `Halted`,
    /// or if any non-terminal execution at or below `campaign.revision()` is still active.
    pub fn prune_retired_campaign(
        &mut self,
        campaign: &CampaignRevision,
    ) -> Result<usize, PatchError> {
        if !matches!(
            campaign.state(),
            CampaignState::Completed | CampaignState::Halted
        ) {
            return Err(PatchError::InvalidCampaignState {
                reason: "only Completed or Halted campaigns can be pruned from the execution ledger",
            });
        }
        let tenant_id = campaign.tenant_id();
        let campaign_id = campaign.campaign_id();
        let revision = campaign.revision();
        self.check_revision_digest(campaign)?;
        if let Some(auth) = self.campaign_authority_for(campaign)
            && !auth.halted
            && !auth.completed
        {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign revision is not authoritatively halted or completed in execution ledger",
            });
        }

        // Persist a bounded retired-revision high-water mark before reclaiming entries so a
        // reconstructed copy of this (or any earlier) campaign revision can never re-enter
        // execution after pruning, and fail closed if ANY non-terminal execution for
        // `(tenant_id, campaign_id)` at revision `<= revision` (across any content digest)
        // remains active.
        self.upsert_retired_high_water_mark(tenant_id, campaign_id, revision)?;
        Ok(self.reclaim_revisions_up_to(tenant_id, campaign_id, revision))
    }

    /// Reclaim all residual ledger records, tombstones, durable completion locks, reservations,
    /// revision-digest bindings, and authority slots for `(tenant_id, campaign_id)` covered by its
    /// effective retired revision high-water mark (across in-memory markers and any configured
    /// [`RetiredCampaignArchive`]).
    ///
    /// Whenever the effective high-water mark comes from an external [`RetiredCampaignArchive`],
    /// this method persists that observed floor into `reclaimed_watermarks` (unless already
    /// covered by a verified [`DurableRetiredFloorAnchor`]) **before** removing completion locks
    /// and execution records, failing closed on floor-quota exhaustion without mutating ledger
    /// state.
    ///
    /// Useful when a retired high-water mark was recorded directly via
    /// [`Self::record_retired_revision_high_water_mark`] or restored via
    /// [`Self::restore_retired_markers`] while superseded revisions' entries remained in memory.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `campaign_id` is invalid,
    /// [`PatchError::RetiredCampaignArchiveFailed`] if archive or durable-anchor verification
    /// fails, [`PatchError::InvalidCampaignState`] if any non-terminal execution remains active
    /// at or below the effective retired high-water mark,
    /// [`PatchError::TenantExecutionLedgerQuotaExceeded`] if retaining a newly observed archive
    /// continuity floor would exceed the per-tenant reclaimed-watermark bound, or
    /// [`PatchError::ExecutionLedgerCapacityExceeded`] if retaining a newly observed archive
    /// continuity floor would exceed the global reclaimed-watermark bound.
    pub fn reclaim_covered_retired_revisions(
        &mut self,
        tenant_id: &TenantId,
        campaign_id: &str,
    ) -> Result<usize, PatchError> {
        validate_campaign_id(campaign_id)?;
        let (effective, archived) =
            self.read_effective_retired_high_water_mark(tenant_id, campaign_id)?;
        let Some(hwm) = effective else {
            return Ok(0);
        };
        if self.has_active_executions_at_or_below(tenant_id, campaign_id, hwm) {
            return Err(PatchError::InvalidCampaignState {
                reason: "cannot reclaim retired campaign revisions while non-terminal endpoint executions remain active at or below the retired high-water mark",
            });
        }
        if let Some(observed_hwm) = archived {
            self.persist_reclaimed_watermark_strict(tenant_id, campaign_id, observed_hwm)?;
        }
        Ok(self.reclaim_revisions_up_to(tenant_id, campaign_id, hwm))
    }

    /// Derive authoritative [`CohortCounts`] for `campaign`'s active wave directly from recorded
    /// executions and compacted terminal tombstones.
    ///
    /// Every endpoint in the active wave's pinned cohort contributes exactly `1` to the returned
    /// counts. Endpoints without any recorded execution use `unstarted_dispositions` (defaulting
    /// to [`UnstartedEndpointStatus::Pending`]). Any endpoint that recorded a failure
    /// (`FailedTerminal` or `RecoveredAfterFailure`) in this campaign revision and subsequently
    /// succeeded on an authorized retry is classified under `recovered_after_failure` so retries
    /// never hide failures from the promotion gate circuit breaker.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidCampaignState`] if `campaign` has no active wave,
    /// [`PatchError::EndpointNotInActiveCohort`] if `unstarted_dispositions` references an
    /// endpoint outside the active wave's pinned cohort, or [`PatchError::InvalidField`] if
    /// cohort counts overflow `u32`.
    pub fn derive_active_wave_cohort_counts(
        &self,
        campaign: &CampaignRevision,
        unstarted_dispositions: &BTreeMap<String, UnstartedEndpointStatus>,
    ) -> Result<CohortCounts, PatchError> {
        let active_wave = campaign
            .active_wave()
            .ok_or(PatchError::InvalidCampaignState {
                reason: "campaign has no active wave",
            })?;
        let rollups = self.build_campaign_endpoint_rollups(campaign);
        cohort_counts_from_rollups(
            &rollups,
            &active_wave.pinned_cohort,
            Some(unstarted_dispositions),
        )
    }

    pub(super) fn build_campaign_endpoint_rollups(
        &self,
        campaign: &CampaignRevision,
    ) -> BTreeMap<&str, EndpointRollup> {
        let tenant_id = campaign.tenant_id();
        let campaign_id = campaign.campaign_id();
        let revision = campaign.revision();
        let content_digest = campaign.content_digest();

        let prefix_start = ExecutionKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign_id.to_owned(),
            campaign_revision: revision,
            content_digest,
            endpoint_id: String::new(),
            idempotency_key: String::new(),
        };
        let matches_prefix = |key: &ExecutionKey| {
            key.tenant_id == *tenant_id
                && key.campaign_id == campaign_id
                && key.campaign_revision == revision
                && key.content_digest == content_digest
        };

        let mut rollups: BTreeMap<&str, EndpointRollup> = BTreeMap::new();
        for (key, state) in self
            .records
            .range(prefix_start.clone()..)
            .take_while(|(k, _)| matches_prefix(k))
            .map(|(k, rec)| (k, rec.state))
            .chain(
                self.terminal_tombstones
                    .range(prefix_start..)
                    .take_while(|(k, _)| matches_prefix(k))
                    .map(|(k, tomb)| (k, tomb.state)),
            )
        {
            let entry = rollups.entry(key.endpoint_id.as_str()).or_default();
            match state {
                EndpointExecutionState::VerifiedSucceeded => entry.has_verified_succeeded = true,
                EndpointExecutionState::FailedTerminal => entry.has_failed_terminal = true,
                EndpointExecutionState::RecoveredAfterFailure => entry.has_recovered = true,
                EndpointExecutionState::RebootPending => entry.has_reboot_pending = true,
                EndpointExecutionState::Queued
                | EndpointExecutionState::Dispatched
                | EndpointExecutionState::Applying => entry.has_in_progress = true,
            }
        }
        rollups
    }

    /// Validate that `ticket` binds to `campaign`, `endpoint_id`, `idempotency_key`,
    /// `presented_epoch`, valid ticket temporal bounds, active-wave window revision/digest and
    /// trusted delivery clock (when `require_active_forward_window` is set), and any previously
    /// recorded `expected_binding` (window interval, window revision ID, and registry digest).
    fn verify_admission_ticket(
        ticket: &EndpointAdmissionTicket,
        check: &AdmissionTicketCheck<'_>,
    ) -> Result<(), PatchError> {
        if ticket.tenant_id != *check.campaign.tenant_id() {
            return Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket tenant does not match campaign tenant",
            });
        }
        if ticket.campaign_id != check.campaign.campaign_id() {
            return Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket campaign_id does not match campaign",
            });
        }
        if ticket.campaign_revision != check.campaign.revision() {
            return Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket revision does not match campaign revision",
            });
        }
        if ticket.content_digest != check.campaign.content_digest() {
            return Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket content_digest does not match campaign content digest",
            });
        }
        if ticket.endpoint_id != check.endpoint_id {
            return Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket endpoint_id does not match target endpoint",
            });
        }
        if ticket.idempotency_key != check.idempotency_key {
            return Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket idempotency_key does not match execution key",
            });
        }
        if ticket.campaign_epoch != check.presented_epoch {
            return Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket epoch does not match presented campaign epoch",
            });
        }
        if ticket.window.start_utc >= ticket.window.end_utc {
            return Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket window interval is invalid",
            });
        }
        if ticket.issued_at_secs > ticket.not_before_secs
            || ticket.not_before_secs < ticket.window.start_utc
            || ticket.not_before_secs > ticket.not_after_secs
            || ticket.not_after_secs >= ticket.window.end_utc
        {
            return Err(PatchError::InvalidAdmissionTicket {
                reason: "admission ticket validity bounds are invalid",
            });
        }
        if check.require_active_forward_window {
            let Some(active_wave) = check.campaign.active_wave() else {
                return Err(PatchError::InvalidCampaignState {
                    reason: "active wave index out of bounds",
                });
            };
            if ticket.window_revision_id != active_wave.window_revision_id() {
                return Err(PatchError::InvalidAdmissionTicket {
                    reason: "admission ticket window revision does not match active wave",
                });
            }
            if ticket.window_registry_digest != active_wave.window_registry_digest() {
                return Err(PatchError::InvalidAdmissionTicket {
                    reason: "admission ticket window registry digest does not match active wave",
                });
            }
            if check.now_secs < ticket.issued_at_secs {
                return Err(PatchError::InvalidAdmissionTicket {
                    reason: "admission ticket cannot be consumed before issuance",
                });
            }
            if check.now_secs < ticket.not_before_secs {
                return Err(PatchError::InvalidAdmissionTicket {
                    reason: "admission ticket cannot be consumed before admitted execution start",
                });
            }
            if check.now_secs >= ticket.window.end_utc {
                return Err(PatchError::InvalidAdmissionTicket {
                    reason: "admission ticket maintenance window has closed",
                });
            }
            if check.now_secs > ticket.not_after_secs {
                return Err(PatchError::InvalidAdmissionTicket {
                    reason: "admission ticket has expired past latest fit start",
                });
            }
        }
        if let Some(binding) = check.expected_binding {
            if ticket.window != binding.window {
                return Err(PatchError::InvalidAdmissionTicket {
                    reason: "admission ticket window does not match recorded execution window",
                });
            }
            if ticket.window_revision_id != binding.window_revision_id {
                return Err(PatchError::InvalidAdmissionTicket {
                    reason: "admission ticket window revision does not match recorded execution binding",
                });
            }
            if ticket.window_registry_digest != binding.window_registry_digest {
                return Err(PatchError::InvalidAdmissionTicket {
                    reason: "admission ticket window registry digest does not match recorded execution binding",
                });
            }
        }
        Ok(())
    }

    /// Record an at-least-once delivery for `(campaign, endpoint_id, idempotency_key)` at trusted
    /// UTC timestamp `now_secs`.
    ///
    /// New executions (`Queued`) and forward dispatch state advances (`Queued -> Dispatched`,
    /// `Dispatched -> Applying`) MUST consume a fresh, matching [`EndpointAdmissionTicket`] minted
    /// by [`CampaignRevision::admit_endpoint_execution_in_ledger`] whose validity bounds cover
    /// `now_secs`. Exact same-state, same-epoch replays (`DeliveryOutcome::Deduplicated`) and
    /// post-dispatch or terminal reporting states (`RebootPending`, `VerifiedSucceeded`,
    /// `FailedTerminal`, `RecoveredAfterFailure`) may pass `None` or an optional matching ticket,
    /// which is still validated fail-closed against the stored original admission binding if
    /// supplied.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`], [`PatchError::InvalidAdmissionTicket`],
    /// [`PatchError::StaleCampaignEpoch`], [`PatchError::ExecutionEpochRebind`],
    /// [`PatchError::InvalidCampaignState`], [`PatchError::EndpointNotInActiveCohort`],
    /// [`PatchError::ConcurrentEndpointExecution`],
    /// [`PatchError::EndpointExecutionAlreadyCompleted`],
    /// [`PatchError::EndpointAttemptLimitExceeded`],
    /// [`PatchError::TenantExecutionLedgerQuotaExceeded`], or
    /// [`PatchError::ExecutionLedgerCapacityExceeded`].
    #[expect(
        clippy::too_many_arguments,
        reason = "record_delivery binds campaign, target key, epoch, trusted clock, next state, and linear admission ticket explicitly"
    )]
    pub fn record_delivery(
        &mut self,
        campaign: &CampaignRevision,
        endpoint_id: &str,
        idempotency_key: &str,
        presented_epoch: u64,
        now_secs: i64,
        next_state: EndpointExecutionState,
        admission_ticket: Option<EndpointAdmissionTicket>,
    ) -> Result<DeliveryOutcome, PatchError> {
        if !is_valid_campaign_endpoint_id(endpoint_id)
            || idempotency_key.trim().is_empty()
            || idempotency_key.len() > MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES
        {
            return Err(PatchError::InvalidField {
                field: "execution_key",
            });
        }
        let current_epoch = campaign.epoch();
        if presented_epoch == 0 {
            return Err(PatchError::StaleCampaignEpoch {
                current_epoch,
                presented_epoch,
            });
        }
        let tenant_id = campaign.tenant_id().clone();
        let campaign_id = campaign.campaign_id().to_owned();
        let campaign_revision = campaign.revision();
        let content_digest = campaign.content_digest();
        let campaign_endpoint_key = (
            tenant_id.clone(),
            campaign_id.clone(),
            endpoint_id.to_owned(),
        );

        let key = ExecutionKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign_id.clone(),
            campaign_revision,
            content_digest,
            endpoint_id: endpoint_id.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
        };
        let existing_known_execution =
            self.records.contains_key(&key) || self.terminal_tombstones.contains_key(&key);
        let retirement_check = if next_state.is_terminal() && existing_known_execution {
            self.observe_retirement_for_existing_terminal_delivery(campaign)
        } else if next_state.is_terminal() {
            self.check_not_retired_for_safety_stop(campaign)?
        } else {
            SafetyStopRetirementCheck::Verified {
                observed_hwm: self.check_not_retired(campaign)?,
            }
        };
        let observed_hwm = retirement_check.observed_hwm();
        self.check_revision_digest(campaign)?;
        self.check_campaign_authority_capacity(campaign)?;
        let (
            authoritative_epoch,
            authoritative_halted,
            authoritative_completed,
            authoritative_paused,
            stale_progress,
            stale_evaluation,
        ) = {
            let authority = self.campaign_authority_for(campaign);
            (
                authority.map_or(current_epoch, |auth| auth.max_epoch),
                authority.is_some_and(|auth| auth.halted)
                    || campaign.state() == CampaignState::Halted,
                authority.is_some_and(|auth| auth.completed)
                    || campaign.state() == CampaignState::Completed,
                authority.is_some_and(|auth| auth.paused)
                    || campaign.state() == CampaignState::Paused,
                authority.is_some_and(|auth| campaign.progress_tuple() != auth.progress_tuple()),
                authority
                    .is_some_and(|auth| campaign.evaluation_version() != auth.evaluation_version),
            )
        };

        let target = EndpointTargetKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign_id.clone(),
            campaign_revision,
            content_digest,
            endpoint_id: endpoint_id.to_owned(),
        };

        if let Some(existing) = self.records.get_mut(&key) {
            let stored_binding = StoredAdmissionBinding {
                window: existing.admitted_window,
                window_revision_id: existing.admitted_window_revision_id.as_str(),
                window_registry_digest: existing.admitted_window_registry_digest,
            };
            if existing.state == next_state {
                if existing.campaign_epoch != presented_epoch {
                    return Err(PatchError::ExecutionEpochRebind {
                        stored_epoch: existing.campaign_epoch,
                        requested_epoch: presented_epoch,
                    });
                }
                if next_state.is_forward_dispatch_state() {
                    let dispatch_authority = ForwardDispatchAuthoritySnapshot {
                        presented_epoch,
                        authoritative_epoch,
                        authoritative_halted,
                        authoritative_completed,
                        authoritative_paused,
                        stale_progress,
                        stale_evaluation,
                    };
                    Self::check_forward_dispatch_authority(campaign, &dispatch_authority)?;
                    if let Some(ticket) = admission_ticket.as_ref() {
                        Self::verify_admission_ticket(
                            ticket,
                            &AdmissionTicketCheck {
                                campaign,
                                endpoint_id,
                                idempotency_key,
                                presented_epoch,
                                now_secs,
                                expected_binding: Some(stored_binding),
                                require_active_forward_window: false,
                            },
                        )?;
                    }
                    let preflight_state = ReclaimedWatermarkPreflightState {
                        reclaimed_watermarks: &self.reclaimed_watermarks,
                        reclaimed_tenant_counts: &self.reclaimed_tenant_counts,
                        durable_floor_anchor: self.durable_floor_anchor.as_ref(),
                        durable_floor_anchor_checkpoints: &self.durable_floor_anchor_checkpoints,
                        verified_anchor_floor_cache: &self.verified_anchor_floor_cache,
                        max_anchored_tenants: self.max_anchored_tenants,
                        max_anchor_floors_per_tenant: self.max_anchor_floors_per_tenant,
                        max_reclaimed_watermarks_global: self.max_reclaimed_watermarks_global,
                        max_reclaimed_watermarks_per_tenant: self
                            .max_reclaimed_watermarks_per_tenant,
                    };
                    Self::preflight_reclaimed_watermark_capacity_in(
                        &preflight_state,
                        &tenant_id,
                        &campaign_id,
                        observed_hwm,
                    )?;
                } else if let Some(ticket) = admission_ticket.as_ref() {
                    Self::verify_admission_ticket(
                        ticket,
                        &AdmissionTicketCheck {
                            campaign,
                            endpoint_id,
                            idempotency_key,
                            presented_epoch,
                            now_secs,
                            expected_binding: Some(stored_binding),
                            require_active_forward_window: false,
                        },
                    )?;
                }
                let next_authority = Self::prepare_campaign_authority_in(
                    &self.campaign_authority,
                    campaign,
                    AuthorityTransition::Observe,
                )?;
                self.commit_campaign_authority_with_retirement_check(
                    campaign,
                    next_authority,
                    retirement_check,
                );
                return Ok(DeliveryOutcome::Deduplicated);
            }
            if !is_valid_execution_transition(existing.state, next_state) {
                return Err(PatchError::InvalidCampaignState {
                    reason: "illegal endpoint execution state transition",
                });
            }
            if next_state.is_forward_dispatch_state() {
                let dispatch_authority = ForwardDispatchAuthoritySnapshot {
                    presented_epoch,
                    authoritative_epoch,
                    authoritative_halted,
                    authoritative_completed,
                    authoritative_paused,
                    stale_progress,
                    stale_evaluation,
                };
                Self::check_forward_dispatch_authority(campaign, &dispatch_authority)?;
                let in_active_cohort = campaign
                    .active_wave()
                    .is_some_and(|wave| wave.pinned_cohort.contains(endpoint_id));
                if !in_active_cohort {
                    return Err(PatchError::EndpointNotInActiveCohort {
                        endpoint_id: endpoint_id.to_owned(),
                    });
                }
                let Some(ticket) = admission_ticket.as_ref() else {
                    return Err(PatchError::InvalidAdmissionTicket {
                        reason: "forward dispatch requires an admission ticket",
                    });
                };
                Self::verify_admission_ticket(
                    ticket,
                    &AdmissionTicketCheck {
                        campaign,
                        endpoint_id,
                        idempotency_key,
                        presented_epoch,
                        now_secs,
                        expected_binding: Some(stored_binding),
                        require_active_forward_window: true,
                    },
                )?;
                let preflight_state = ReclaimedWatermarkPreflightState {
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
                    &preflight_state,
                    &tenant_id,
                    &campaign_id,
                    observed_hwm,
                )?;
            } else if presented_epoch > authoritative_epoch {
                return Err(PatchError::StaleCampaignEpoch {
                    current_epoch: authoritative_epoch,
                    presented_epoch,
                });
            }
            if presented_epoch < existing.campaign_epoch {
                return Err(PatchError::StaleCampaignEpoch {
                    current_epoch: existing.campaign_epoch,
                    presented_epoch,
                });
            }
            if !next_state.is_forward_dispatch_state()
                && let Some(ticket) = admission_ticket.as_ref()
            {
                Self::verify_admission_ticket(
                    ticket,
                    &AdmissionTicketCheck {
                        campaign,
                        endpoint_id,
                        idempotency_key,
                        presented_epoch,
                        now_secs,
                        expected_binding: Some(stored_binding),
                        require_active_forward_window: false,
                    },
                )?;
            }
            let next_authority = Self::prepare_campaign_authority_in(
                &self.campaign_authority,
                campaign,
                AuthorityTransition::Observe,
            )?;
            existing.state = next_state;
            existing.campaign_epoch = presented_epoch;
            existing.attempt = existing.attempt.saturating_add(1);
            if next_state.is_terminal() {
                if self
                    .active_by_campaign_endpoint
                    .get(&campaign_endpoint_key)
                    .is_some_and(|(active_rev, active_digest, active_key)| {
                        *active_rev == campaign_revision
                            && *active_digest == content_digest
                            && active_key == idempotency_key
                    })
                {
                    self.active_by_campaign_endpoint
                        .remove(&campaign_endpoint_key);
                }
                if next_state == EndpointExecutionState::VerifiedSucceeded {
                    self.durable_succeeded.insert(target);
                }
            }
            self.commit_campaign_authority_with_retirement_check(
                campaign,
                next_authority,
                retirement_check,
            );
            return Ok(DeliveryOutcome::Transitioned);
        }

        if let Some(tombstone) = self.terminal_tombstones.get_mut(&key) {
            let stored_binding = StoredAdmissionBinding {
                window: tombstone.admitted_window,
                window_revision_id: tombstone.admitted_window_revision_id.as_str(),
                window_registry_digest: tombstone.admitted_window_registry_digest,
            };
            if tombstone.state == next_state {
                if tombstone.campaign_epoch != presented_epoch {
                    return Err(PatchError::ExecutionEpochRebind {
                        stored_epoch: tombstone.campaign_epoch,
                        requested_epoch: presented_epoch,
                    });
                }
                if let Some(ticket) = admission_ticket.as_ref() {
                    Self::verify_admission_ticket(
                        ticket,
                        &AdmissionTicketCheck {
                            campaign,
                            endpoint_id,
                            idempotency_key,
                            presented_epoch,
                            now_secs,
                            expected_binding: Some(stored_binding),
                            require_active_forward_window: false,
                        },
                    )?;
                }
                let next_authority = Self::prepare_campaign_authority_in(
                    &self.campaign_authority,
                    campaign,
                    AuthorityTransition::Observe,
                )?;
                self.commit_campaign_authority_with_retirement_check(
                    campaign,
                    next_authority,
                    retirement_check,
                );
                return Ok(DeliveryOutcome::Deduplicated);
            }
            if !is_valid_execution_transition(tombstone.state, next_state) {
                return Err(PatchError::InvalidCampaignState {
                    reason: "illegal endpoint execution state transition",
                });
            }
            if presented_epoch > authoritative_epoch {
                return Err(PatchError::StaleCampaignEpoch {
                    current_epoch: authoritative_epoch,
                    presented_epoch,
                });
            }
            if presented_epoch < tombstone.campaign_epoch {
                return Err(PatchError::StaleCampaignEpoch {
                    current_epoch: tombstone.campaign_epoch,
                    presented_epoch,
                });
            }
            if let Some(ticket) = admission_ticket.as_ref() {
                Self::verify_admission_ticket(
                    ticket,
                    &AdmissionTicketCheck {
                        campaign,
                        endpoint_id,
                        idempotency_key,
                        presented_epoch,
                        now_secs,
                        expected_binding: Some(stored_binding),
                        require_active_forward_window: false,
                    },
                )?;
            }
            let next_authority = Self::prepare_campaign_authority_in(
                &self.campaign_authority,
                campaign,
                AuthorityTransition::Observe,
            )?;
            tombstone.state = next_state;
            tombstone.campaign_epoch = presented_epoch;
            tombstone.attempt = tombstone.attempt.saturating_add(1);
            self.commit_campaign_authority_with_retirement_check(
                campaign,
                next_authority,
                retirement_check,
            );
            return Ok(DeliveryOutcome::Transitioned);
        }

        if next_state != EndpointExecutionState::Queued {
            return Err(PatchError::InvalidCampaignState {
                reason: "new endpoint execution record must start in Queued state",
            });
        }
        Self::check_forward_dispatch_authority(
            campaign,
            &ForwardDispatchAuthoritySnapshot {
                presented_epoch,
                authoritative_epoch,
                authoritative_halted,
                authoritative_completed,
                authoritative_paused,
                stale_progress,
                stale_evaluation,
            },
        )?;
        let in_active_cohort = campaign
            .active_wave()
            .is_some_and(|wave| wave.pinned_cohort.contains(endpoint_id));
        if !in_active_cohort {
            return Err(PatchError::EndpointNotInActiveCohort {
                endpoint_id: endpoint_id.to_owned(),
            });
        }
        let Some(ticket) = admission_ticket else {
            return Err(PatchError::InvalidAdmissionTicket {
                reason: "forward dispatch requires an admission ticket",
            });
        };
        Self::verify_admission_ticket(
            &ticket,
            &AdmissionTicketCheck {
                campaign,
                endpoint_id,
                idempotency_key,
                presented_epoch,
                now_secs,
                expected_binding: None,
                require_active_forward_window: true,
            },
        )?;
        let admitted_window = ticket.window;
        let admitted_window_revision_id = ticket.window_revision_id;
        let admitted_window_registry_digest = ticket.window_registry_digest;
        self.preflight_reclaimed_watermark_capacity(&tenant_id, &campaign_id, observed_hwm)?;
        if self.durable_succeeded.contains(&target) {
            return Err(PatchError::EndpointExecutionAlreadyCompleted {
                endpoint_id: endpoint_id.to_owned(),
            });
        }
        if self
            .active_by_campaign_endpoint
            .contains_key(&campaign_endpoint_key)
        {
            return Err(PatchError::ConcurrentEndpointExecution {
                endpoint_id: endpoint_id.to_owned(),
            });
        }
        let camp_key = CampaignIdentityKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign_id.clone(),
            campaign_revision,
            content_digest,
        };
        let prior_attempts = self
            .endpoint_execution_ordinals
            .get(&target)
            .copied()
            .unwrap_or(0);
        if let Some(&max_attempts) = self.admitted_max_attempts_per_endpoint.get(&camp_key)
            && !usize::try_from(prior_attempts).is_ok_and(|n| n < max_attempts)
        {
            return Err(PatchError::EndpointAttemptLimitExceeded {
                endpoint_id: endpoint_id.to_owned(),
                max_attempts,
            });
        }
        if let Some(&reserved) = self.reserved_campaigns.get(&camp_key)
            && self.campaign_entry_count(&camp_key) >= reserved
        {
            return Err(PatchError::ExecutionLedgerCapacityExceeded {
                max_entries: reserved,
            });
        }
        let had_unfilled = self.unfilled_reservation_for_campaign(&camp_key) > 0;
        if !had_unfilled {
            if self.committed_tenant_entries(&tenant_id) >= self.max_entries_per_tenant {
                return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                    max_entries_per_tenant: self.max_entries_per_tenant,
                });
            }
            if self.committed_global_entries() >= self.max_entries {
                return Err(PatchError::ExecutionLedgerCapacityExceeded {
                    max_entries: self.max_entries,
                });
            }
        }

        let next_authority =
            self.prepare_campaign_authority(campaign, AuthorityTransition::Observe)?;
        self.commit_campaign_authority(campaign, next_authority, observed_hwm);
        let retry_ordinal = prior_attempts.saturating_add(1);
        self.endpoint_execution_ordinals
            .insert(target, retry_ordinal);
        self.records.insert(
            key,
            EndpointExecutionRecord {
                tenant_id: tenant_id.clone(),
                campaign_id,
                campaign_revision,
                content_digest,
                endpoint_id: endpoint_id.to_owned(),
                idempotency_key: idempotency_key.to_owned(),
                campaign_epoch: presented_epoch,
                retry_ordinal,
                attempt: 1,
                admitted_window,
                admitted_window_revision_id,
                admitted_window_registry_digest,
                state: next_state,
            },
        );
        self.active_by_campaign_endpoint.insert(
            campaign_endpoint_key,
            (
                campaign_revision,
                content_digest,
                idempotency_key.to_owned(),
            ),
        );
        *self.tenant_counts.entry(tenant_id.clone()).or_insert(0) += 1;
        *self.campaign_counts.entry(camp_key).or_insert(0) += 1;
        if had_unfilled {
            self.decrease_unfilled_counters(&tenant_id, 1);
        }
        Ok(DeliveryOutcome::AcceptedNew)
    }

    /// Return the highest execution-lease expiration timestamp (UTC seconds) authoritatively
    /// recorded in this ledger for `(campaign, endpoint_id)`, if any lease was issued or renewed.
    #[must_use]
    pub fn max_issued_lease_expiry_secs(
        &self,
        campaign: &CampaignRevision,
        endpoint_id: &str,
    ) -> Option<i64> {
        let target = EndpointTargetKey {
            tenant_id: campaign.tenant_id().clone(),
            campaign_id: campaign.campaign_id().to_owned(),
            campaign_revision: campaign.revision(),
            content_digest: campaign.content_digest(),
            endpoint_id: endpoint_id.to_owned(),
        };
        self.endpoint_max_lease_expiry_secs.get(&target).copied()
    }

    pub(super) fn record_issued_lease_expiry(
        &mut self,
        campaign: &CampaignRevision,
        endpoint_id: &str,
        presented_epoch: u64,
        lease_expires_at_secs: i64,
    ) -> Result<i64, PatchError> {
        if !is_valid_campaign_endpoint_id(endpoint_id) {
            return Err(PatchError::InvalidField {
                field: "endpoint_id",
            });
        }
        let current_epoch = campaign.epoch();
        if presented_epoch == 0 {
            return Err(PatchError::StaleCampaignEpoch {
                current_epoch,
                presented_epoch,
            });
        }
        let observed_hwm = self.check_not_retired(campaign)?;
        self.preflight_reclaimed_watermark_capacity(
            campaign.tenant_id(),
            campaign.campaign_id(),
            observed_hwm,
        )?;
        self.check_revision_digest(campaign)?;
        self.check_campaign_authority_capacity(campaign)?;
        let dispatch_authority = {
            let authority = self.campaign_authority_for(campaign);
            ForwardDispatchAuthoritySnapshot {
                presented_epoch,
                authoritative_epoch: authority.map_or(current_epoch, |auth| auth.max_epoch),
                authoritative_halted: authority.is_some_and(|auth| auth.halted)
                    || campaign.state() == CampaignState::Halted,
                authoritative_completed: authority.is_some_and(|auth| auth.completed)
                    || campaign.state() == CampaignState::Completed,
                authoritative_paused: authority.is_some_and(|auth| auth.paused)
                    || campaign.state() == CampaignState::Paused,
                stale_progress: authority
                    .is_some_and(|auth| campaign.progress_tuple() != auth.progress_tuple()),
                stale_evaluation: authority
                    .is_some_and(|auth| campaign.evaluation_version() != auth.evaluation_version),
            }
        };
        Self::check_forward_dispatch_authority(campaign, &dispatch_authority)?;
        let in_active_cohort = campaign
            .active_wave()
            .is_some_and(|wave| wave.pinned_cohort.contains(endpoint_id));
        if !in_active_cohort {
            return Err(PatchError::EndpointNotInActiveCohort {
                endpoint_id: endpoint_id.to_owned(),
            });
        }
        let tenant_id = campaign.tenant_id().clone();
        let target = EndpointTargetKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign.campaign_id().to_owned(),
            campaign_revision: campaign.revision(),
            content_digest: campaign.content_digest(),
            endpoint_id: endpoint_id.to_owned(),
        };
        if self.durable_succeeded.contains(&target) {
            return Err(PatchError::EndpointExecutionAlreadyCompleted {
                endpoint_id: endpoint_id.to_owned(),
            });
        }
        let is_new_target = !self.endpoint_max_lease_expiry_secs.contains_key(&target);
        if is_new_target {
            let tenant_leases = self
                .lease_tenant_counts
                .get(&tenant_id)
                .copied()
                .unwrap_or(0);
            if tenant_leases >= self.max_entries_per_tenant {
                return Err(PatchError::TenantExecutionLedgerQuotaExceeded {
                    max_entries_per_tenant: self.max_entries_per_tenant,
                });
            }
            if self.endpoint_max_lease_expiry_secs.len() >= self.max_entries {
                return Err(PatchError::ExecutionLedgerCapacityExceeded {
                    max_entries: self.max_entries,
                });
            }
        }
        let next_authority =
            self.prepare_campaign_authority(campaign, AuthorityTransition::Observe)?;
        self.commit_campaign_authority(campaign, next_authority, observed_hwm);
        let effective_expiry = self
            .endpoint_max_lease_expiry_secs
            .get(&target)
            .copied()
            .map_or(lease_expires_at_secs, |prev| {
                prev.max(lease_expires_at_secs)
            });
        self.endpoint_max_lease_expiry_secs
            .insert(target, effective_expiry);
        if is_new_target {
            *self.lease_tenant_counts.entry(tenant_id).or_insert(0) += 1;
        }
        Ok(effective_expiry)
    }

    /// Look up a live recorded execution by composite key.
    ///
    /// Reads active (non-compacted) entries in `records` only and returns `None` for terminal
    /// records that have been compacted into tombstones via
    /// [`Self::compact_terminal_records_for_tenant`], even though those tombstones continue to
    /// participate in deduplication, [`Self::len`], [`Self::tombstone_count`],
    /// [`Self::derive_active_wave_cohort_counts`], and
    /// [`super::emit_patch_compliance_evidence_from_ledger`].
    #[must_use]
    pub fn get(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
        campaign_revision: u64,
        content_digest: Sha256Digest,
        endpoint_id: &str,
        idempotency_key: &str,
    ) -> Option<&EndpointExecutionRecord> {
        let key = ExecutionKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign_id.to_owned(),
            campaign_revision,
            content_digest,
            endpoint_id: endpoint_id.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
        };
        self.records.get(&key)
    }

    pub(super) fn get_evidence_outcome(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
        campaign_revision: u64,
        content_digest: Sha256Digest,
        endpoint_id: &str,
        idempotency_key: &str,
    ) -> Option<(
        EndpointExecutionState,
        u64,
        u32,
        u32,
        WindowInterval,
        String,
        Sha256Digest,
    )> {
        let key = ExecutionKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign_id.to_owned(),
            campaign_revision,
            content_digest,
            endpoint_id: endpoint_id.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
        };
        if let Some(rec) = self.records.get(&key) {
            return Some((
                rec.state,
                rec.campaign_epoch,
                rec.attempt,
                rec.retry_ordinal,
                rec.admitted_window,
                rec.admitted_window_revision_id.clone(),
                rec.admitted_window_registry_digest,
            ));
        }
        self.terminal_tombstones.get(&key).map(|tomb| {
            (
                tomb.state,
                tomb.campaign_epoch,
                tomb.attempt,
                tomb.retry_ordinal,
                tomb.admitted_window,
                tomb.admitted_window_revision_id.clone(),
                tomb.admitted_window_registry_digest,
            )
        })
    }

    pub(super) fn get_endpoint_rollup_evidence_outcome(
        &self,
        tenant_id: &TenantId,
        campaign_id: &str,
        campaign_revision: u64,
        content_digest: Sha256Digest,
        endpoint_id: &str,
    ) -> Option<(EndpointExecutionState, u64, u32)> {
        let prefix_start = ExecutionKey {
            tenant_id: tenant_id.clone(),
            campaign_id: campaign_id.to_owned(),
            campaign_revision,
            content_digest,
            endpoint_id: endpoint_id.to_owned(),
            idempotency_key: String::new(),
        };
        let matches_endpoint = |key: &ExecutionKey| {
            key.tenant_id == *tenant_id
                && key.campaign_id == campaign_id
                && key.campaign_revision == campaign_revision
                && key.content_digest == content_digest
                && key.endpoint_id == endpoint_id
        };

        let mut rollup = EndpointRollup::default();
        let mut max_epoch = 0u64;
        let mut execution_count = 0u32;

        for (state, epoch) in self
            .records
            .range(prefix_start.clone()..)
            .take_while(|(k, _)| matches_endpoint(k))
            .map(|(_, rec)| (rec.state, rec.campaign_epoch))
            .chain(
                self.terminal_tombstones
                    .range(prefix_start..)
                    .take_while(|(k, _)| matches_endpoint(k))
                    .map(|(_, tomb)| (tomb.state, tomb.campaign_epoch)),
            )
        {
            execution_count = execution_count.saturating_add(1);
            max_epoch = max_epoch.max(epoch);
            match state {
                EndpointExecutionState::VerifiedSucceeded => rollup.has_verified_succeeded = true,
                EndpointExecutionState::FailedTerminal => rollup.has_failed_terminal = true,
                EndpointExecutionState::RecoveredAfterFailure => rollup.has_recovered = true,
                EndpointExecutionState::RebootPending => rollup.has_reboot_pending = true,
                EndpointExecutionState::Queued
                | EndpointExecutionState::Dispatched
                | EndpointExecutionState::Applying => rollup.has_in_progress = true,
            }
        }

        if execution_count == 0 {
            return None;
        }

        let effective_state = if rollup.has_failed_terminal {
            if rollup.has_verified_succeeded {
                EndpointExecutionState::RecoveredAfterFailure
            } else {
                EndpointExecutionState::FailedTerminal
            }
        } else if rollup.has_recovered {
            EndpointExecutionState::RecoveredAfterFailure
        } else if rollup.has_verified_succeeded {
            EndpointExecutionState::VerifiedSucceeded
        } else if rollup.has_reboot_pending {
            EndpointExecutionState::RebootPending
        } else {
            EndpointExecutionState::Queued
        };

        Some((effective_state, max_epoch, execution_count))
    }
}

const fn is_valid_execution_transition(
    from: EndpointExecutionState,
    to: EndpointExecutionState,
) -> bool {
    use EndpointExecutionState as S;
    matches!(
        (from, to),
        (S::Queued, S::Dispatched | S::FailedTerminal)
            | (S::Dispatched, S::Applying | S::FailedTerminal)
            | (
                S::Applying,
                S::RebootPending | S::VerifiedSucceeded | S::FailedTerminal
            )
            | (S::RebootPending, S::VerifiedSucceeded | S::FailedTerminal)
            | (S::FailedTerminal, S::RecoveredAfterFailure)
    )
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ForwardDispatchAuthoritySnapshot {
    presented_epoch: u64,
    authoritative_epoch: u64,
    authoritative_halted: bool,
    authoritative_completed: bool,
    authoritative_paused: bool,
    stale_progress: bool,
    stale_evaluation: bool,
}

//! Patch campaign revision aggregate, nested ordered rings and waves, promotion gate
//! evaluation, pause/halt epoch management, and structural digest calculation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use munio_contracts::digest::{DOMAIN_PATCH_CAMPAIGN_STRUCTURE_SHA256_TAG, Sha256Digest};
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::Sha256DomainHasher;
use munio_kernel::device_safety::{ActionIntrusion, SafetyDecision, evaluate_device_safety};
use munio_kernel::gate::{
    CohortCounts, CohortSummary, GateDecision, GateEvaluation, GateHaltReason, GateObservation,
    GatePolicy, HealthSignalObservation, SoakClock, denominator, evaluate_promotion_gate,
};
use munio_kernel::window::{
    WindowError, WindowInterval, evaluate_overlapping_windows, fit_checked,
};

use crate::error::PatchError;
use crate::recovery::{RecoveryPlan, ensure_unchanged_recovery};

use super::admission::{EndpointAdmissionRequest, EndpointAdmissionTicket, check_power_wake_guard};
use super::ledger::{
    AuthorityTransition, EndpointExecutionLedger, UnstartedEndpointStatus,
    cohort_counts_from_rollups,
};
use super::pause::{AuthoritativePauseWindow, EffectivePauseStatus, PauseConfirmationInput};
use super::{
    MAX_ADMISSION_START_BACKDATE_SKEW_SECS, MAX_CAMPAIGN_RINGS, MAX_ENDPOINTS_PER_CAMPAIGN,
    MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES, MAX_RETAINED_CHALLENGE_NONCES, MAX_TOTAL_CAMPAIGN_WAVES,
    MAX_WAVES_PER_RING, MAX_WINDOW_REGISTRY_ENDPOINTS, MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT,
    MAX_WINDOW_REVISION_ID_BYTES, compute_cohort_digest, compute_window_registry_digest,
    is_valid_campaign_endpoint_id, update_len_prefixed_chunk, update_mcj1_chunk,
    validate_campaign_id, validate_challenge_nonce,
};

/// Reusable ring template copied **by value** when instantiating a [`CampaignRevision`].
///
/// Mutating a template after campaign creation never mutates already-instantiated revisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingTemplate {
    /// Human-readable ring name (e.g., `"canary"`, `"early"`, `"broad"`).
    pub name: String,
    /// Promotion gate policy copied into the ring.
    pub gate_policy: GatePolicy,
    /// Maintenance window revision identifier copied into each wave.
    pub default_window_revision_id: String,
    /// Pinned canonical SHA-256 digest of the tenant maintenance window registry snapshot
    /// computed via [`compute_window_registry_digest`].
    pub default_window_registry_digest: Sha256Digest,
}

/// Ordered execution wave nested inside a [`CampaignRing`].
///
/// All invariant-bearing fields are private so callers cannot mutate pinned cohorts or
/// window/cohort digests after validated construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignWave {
    wave_index: u32,
    pub(super) pinned_cohort: BTreeSet<String>,
    cohort_digest: Sha256Digest,
    window_revision_id: String,
    window_registry_digest: Sha256Digest,
}

impl CampaignWave {
    /// Position of this wave within the parent ring.
    #[must_use]
    pub const fn wave_index(&self) -> u32 {
        self.wave_index
    }

    /// Pinned endpoint cohort for this wave.
    #[must_use]
    pub const fn pinned_cohort(&self) -> &BTreeSet<String> {
        &self.pinned_cohort
    }

    /// Canonical SHA-256 digest computed over `pinned_cohort`.
    #[must_use]
    pub const fn cohort_digest(&self) -> Sha256Digest {
        self.cohort_digest
    }

    /// Window revision identifier pinned by value.
    #[must_use]
    pub fn window_revision_id(&self) -> &str {
        &self.window_revision_id
    }

    /// Canonical SHA-256 digest of the pinned maintenance window registry snapshot.
    #[must_use]
    pub const fn window_registry_digest(&self) -> Sha256Digest {
        self.window_registry_digest
    }
}

/// Lifecycle state of an individual [`CampaignRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingState {
    /// Waiting for preceding rings to promote.
    Pending,
    /// Actively deploying and collecting execution outcomes.
    Active,
    /// All gate predicates met; waiting for soak timer to complete.
    Soaking,
    /// Promotion gate passed across all waves in this ring; next ring unlocked.
    Promoted,
    /// Paused by operator action.
    Paused,
    /// Halted by circuit breaker or failed health predicate.
    Halted,
}

/// Ordered campaign ring owned by value inside a [`CampaignRevision`].
///
/// All invariant-bearing fields are private to prevent external state-machine or gate-policy
/// tampering after validated construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignRing {
    ring_index: u32,
    name: String,
    waves: Vec<CampaignWave>,
    active_wave_index: usize,
    gate_policy: GatePolicy,
    soak_clock: Option<SoakClock>,
    state: RingState,
}

impl CampaignRing {
    /// Zero-based ring index.
    #[must_use]
    pub const fn ring_index(&self) -> u32 {
        self.ring_index
    }

    /// Ring name copied from its template.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Ordered waves inside this ring.
    #[must_use]
    pub fn waves(&self) -> &[CampaignWave] {
        &self.waves
    }

    /// Index of the currently active wave within `waves`.
    #[must_use]
    pub const fn active_wave_index(&self) -> usize {
        self.active_wave_index
    }

    /// Borrow the currently active wave within this ring.
    #[must_use]
    pub fn active_wave(&self) -> Option<&CampaignWave> {
        self.waves.get(self.active_wave_index)
    }

    /// Promotion gate policy copied by value.
    #[must_use]
    pub const fn gate_policy(&self) -> &GatePolicy {
        &self.gate_policy
    }

    /// Current soak clock bound to the active wave's pinned cohort and content digest.
    #[must_use]
    pub const fn soak_clock(&self) -> Option<&SoakClock> {
        self.soak_clock.as_ref()
    }

    /// Current lifecycle state of this ring.
    #[must_use]
    pub const fn state(&self) -> RingState {
        self.state
    }
}

/// Lifecycle state of a [`CampaignRevision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CampaignState {
    /// Created and validated, not yet active.
    Draft,
    /// Actively issuing leases and evaluating wave/ring gates.
    Active,
    /// Operator paused campaign; epoch advanced and lease issuance/renewal stopped.
    Paused,
    /// Circuit breaker or operator halted campaign; epoch advanced and leases stopped.
    Halted,
    /// All waves across all rings have promoted and completed.
    Completed,
}
/// Patch campaign revision aggregate owning nested ordered rings, waves, pinned cohorts,
/// gate policies, recovery plan, and monotonic campaign epoch.
///
/// All invariant-bearing fields are private and exposed via read-only accessors so external
/// callers cannot bypass state transitions, epoch advancement, or recovery-plan immutability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignRevision {
    campaign_id: String,
    revision: u64,
    tenant_id: TenantId,
    pub(super) epoch: u64,
    progress_generation: u64,
    evaluation_version: u64,
    catalog_snapshot_id: String,
    artifact_ids: BTreeSet<String>,
    content_digest: Sha256Digest,
    structural_digest: Sha256Digest,
    recovery_plan: RecoveryPlan,
    rings: Vec<CampaignRing>,
    active_ring_index: usize,
    state: CampaignState,
    strict_stop: bool,
    paused_at_secs: Option<i64>,
    pause_challenge_nonce: Option<String>,
    pub(super) used_challenge_nonces: BTreeSet<String>,
    pub(super) used_challenge_nonce_queue: VecDeque<(String, u64)>,
}

/// Input specification for constructing a single ring from a [`RingTemplate`] by value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingBuildSpec {
    /// Template copied by value into the campaign ring.
    pub template: RingTemplate,
    /// Ordered pinned cohorts and expected cohort digests for each wave in the ring.
    pub wave_cohorts: Vec<(BTreeSet<String>, Sha256Digest)>,
}

/// Immutable specification for constructing a new [`CampaignRevision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignRevisionSpec {
    /// Unique campaign identifier within `tenant_id`.
    pub campaign_id: String,
    /// Strictly positive revision number (`>= 1`).
    pub revision: u64,
    /// Tenant owning this campaign revision.
    pub tenant_id: TenantId,
    /// Pinned catalog snapshot identifier.
    pub catalog_snapshot_id: String,
    /// Artifact identifiers targeted by this campaign revision.
    pub artifact_ids: BTreeSet<String>,
    /// Content digest bound to the recovery plan and execution records.
    pub content_digest: Sha256Digest,
    /// Verified recovery plan bound to `tenant_id` and `content_digest`.
    pub recovery_plan: RecoveryPlan,
    /// Ordered ring build specifications copied by value.
    pub ring_specs: Vec<RingBuildSpec>,
    /// When `true`, halt or pause immediately blocks all further progression.
    pub strict_stop: bool,
    /// Trusted current UTC timestamp in seconds used to validate recovery plan bounds.
    pub now_secs: i64,
}

impl CampaignRevision {
    /// Instantiate a new validated [`CampaignRevision`], copying every [`RingTemplate`] by value
    /// and verifying every wave's pinned cohort digest against [`compute_cohort_digest`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if required identifiers are empty, `revision == 0`, artifact list is
    /// empty, recovery plan is invalid or mismatched to `content_digest`, ring/wave structure is
    /// empty, any gate policy is invalid, or any wave's `cohort_digest` mismatches its
    /// `pinned_cohort`.
    pub fn new(spec: CampaignRevisionSpec) -> Result<Self, PatchError> {
        let CampaignRevisionSpec {
            campaign_id,
            revision,
            tenant_id,
            catalog_snapshot_id,
            artifact_ids,
            content_digest,
            recovery_plan,
            ring_specs,
            strict_stop,
            now_secs,
        } = spec;
        validate_campaign_id(&campaign_id)?;
        if revision == 0 {
            return Err(PatchError::InvalidField { field: "revision" });
        }
        if catalog_snapshot_id.trim().is_empty() {
            return Err(PatchError::InvalidField {
                field: "catalog_snapshot_id",
            });
        }
        if artifact_ids.is_empty() || artifact_ids.iter().any(|id| id.trim().is_empty()) {
            return Err(PatchError::InvalidField {
                field: "artifact_ids",
            });
        }
        recovery_plan.validate(&tenant_id, &content_digest, now_secs)?;
        if ring_specs.is_empty() {
            return Err(PatchError::EmptyCampaignStructure);
        }
        if ring_specs.len() > MAX_CAMPAIGN_RINGS {
            return Err(PatchError::CampaignBudgetExceeded {
                dimension: "rings",
                limit: MAX_CAMPAIGN_RINGS,
                observed: ring_specs.len(),
            });
        }

        let mut rings = Vec::with_capacity(ring_specs.len());
        let mut seen_endpoints = BTreeSet::new();
        let mut total_waves: usize = 0;
        for (ring_idx, ring_spec) in ring_specs.iter().enumerate() {
            if ring_spec.template.name.trim().is_empty()
                || ring_spec
                    .template
                    .default_window_revision_id
                    .trim()
                    .is_empty()
            {
                return Err(PatchError::InvalidField {
                    field: "ring_template",
                });
            }
            if ring_spec.template.default_window_revision_id.len() > MAX_WINDOW_REVISION_ID_BYTES {
                return Err(PatchError::WindowRegistryBudgetExceeded {
                    dimension: "window_revision_id_bytes",
                    limit: MAX_WINDOW_REVISION_ID_BYTES,
                    observed: ring_spec.template.default_window_revision_id.len(),
                });
            }
            ring_spec.template.gate_policy.validate()?;
            if ring_spec.wave_cohorts.is_empty() {
                return Err(PatchError::EmptyCampaignStructure);
            }
            if ring_spec.wave_cohorts.len() > MAX_WAVES_PER_RING {
                return Err(PatchError::CampaignBudgetExceeded {
                    dimension: "waves_per_ring",
                    limit: MAX_WAVES_PER_RING,
                    observed: ring_spec.wave_cohorts.len(),
                });
            }
            total_waves = total_waves.saturating_add(ring_spec.wave_cohorts.len());
            if total_waves > MAX_TOTAL_CAMPAIGN_WAVES {
                return Err(PatchError::CampaignBudgetExceeded {
                    dimension: "total_waves",
                    limit: MAX_TOTAL_CAMPAIGN_WAVES,
                    observed: total_waves,
                });
            }

            let mut waves = Vec::with_capacity(ring_spec.wave_cohorts.len());
            let mut ring_endpoint_count: usize = 0;
            for (wave_idx, (cohort, digest)) in ring_spec.wave_cohorts.iter().enumerate() {
                let computed = compute_cohort_digest(cohort)?;
                if computed != *digest {
                    return Err(PatchError::CohortDigestMismatch);
                }
                for endpoint_id in cohort {
                    if !seen_endpoints.insert(endpoint_id.clone()) {
                        return Err(PatchError::DuplicateEndpointAcrossCohorts {
                            endpoint_id: endpoint_id.clone(),
                        });
                    }
                    ring_endpoint_count = ring_endpoint_count.saturating_add(1);
                    if ring_endpoint_count > MAX_WINDOW_REGISTRY_ENDPOINTS {
                        return Err(PatchError::WindowRegistryBudgetExceeded {
                            dimension: "endpoint_scope_memberships",
                            limit: MAX_WINDOW_REGISTRY_ENDPOINTS,
                            observed: ring_endpoint_count,
                        });
                    }
                    if seen_endpoints.len() > MAX_ENDPOINTS_PER_CAMPAIGN {
                        return Err(PatchError::CampaignBudgetExceeded {
                            dimension: "endpoints",
                            limit: MAX_ENDPOINTS_PER_CAMPAIGN,
                            observed: seen_endpoints.len(),
                        });
                    }
                }
                let wave_index = u32::try_from(wave_idx).map_err(|_| PatchError::InvalidField {
                    field: "wave_index",
                })?;
                waves.push(CampaignWave {
                    wave_index,
                    pinned_cohort: cohort.clone(),
                    cohort_digest: *digest,
                    window_revision_id: ring_spec.template.default_window_revision_id.clone(),
                    window_registry_digest: ring_spec.template.default_window_registry_digest,
                });
            }

            let ring_index = u32::try_from(ring_idx).map_err(|_| PatchError::InvalidField {
                field: "ring_index",
            })?;
            rings.push(CampaignRing {
                ring_index,
                name: ring_spec.template.name.clone(),
                waves,
                active_wave_index: 0,
                gate_policy: ring_spec.template.gate_policy.clone(),
                soak_clock: None,
                state: RingState::Pending,
            });
        }

        let structural_digest =
            compute_campaign_structural_digest(&CampaignStructuralDigestInput {
                tenant_id: &tenant_id,
                campaign_id: &campaign_id,
                revision,
                catalog_snapshot_id: &catalog_snapshot_id,
                artifact_ids: &artifact_ids,
                content_digest,
                recovery_plan: &recovery_plan,
                strict_stop,
                rings: &rings,
            })?;

        Ok(Self {
            campaign_id,
            revision,
            tenant_id,
            epoch: 1,
            progress_generation: 0,
            evaluation_version: 0,
            catalog_snapshot_id,
            artifact_ids,
            content_digest,
            structural_digest,
            recovery_plan,
            rings,
            active_ring_index: 0,
            state: CampaignState::Draft,
            strict_stop,
            paused_at_secs: None,
            pause_challenge_nonce: None,
            used_challenge_nonces: BTreeSet::new(),
            used_challenge_nonce_queue: VecDeque::new(),
        })
    }

    /// Campaign identifier.
    #[must_use]
    pub fn campaign_id(&self) -> &str {
        &self.campaign_id
    }

    /// Immutable revision number (`>= 1`).
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Tenant owning this campaign.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Monotonic campaign epoch incremented on every pause or halt.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Monotonic progress generation incremented on every wave/ring promotion and completion.
    #[must_use]
    pub const fn progress_generation(&self) -> u64 {
        self.progress_generation
    }

    /// Monotonic promotion-gate evaluation version incremented on every ledger-authoritative gate
    /// evaluation (including soak starts, soak resets, promotions, and halts).
    #[must_use]
    pub const fn evaluation_version(&self) -> u64 {
        self.evaluation_version
    }

    pub(super) fn active_ring_soak_clock(&self) -> Option<SoakClock> {
        self.rings
            .get(self.active_ring_index)
            .and_then(|ring| ring.soak_clock.clone())
    }

    /// Index of the currently active wave within the currently active ring.
    #[must_use]
    pub fn active_wave_index(&self) -> usize {
        self.rings
            .get(self.active_ring_index)
            .map_or(0, |ring| ring.active_wave_index)
    }

    pub(super) fn progress_tuple(&self) -> (u64, usize, usize) {
        (
            self.progress_generation,
            self.active_ring_index,
            self.active_wave_index(),
        )
    }

    /// Pinned catalog snapshot identifier.
    #[must_use]
    pub fn catalog_snapshot_id(&self) -> &str {
        &self.catalog_snapshot_id
    }

    /// Pinned artifact identifiers deployed by this campaign.
    #[must_use]
    pub const fn artifact_ids(&self) -> &BTreeSet<String> {
        &self.artifact_ids
    }

    /// SHA-256 digest of the campaign content payload.
    #[must_use]
    pub const fn content_digest(&self) -> Sha256Digest {
        self.content_digest
    }

    /// Domain-separated SHA-256 digest binding the complete immutable rollout structure
    /// (tenant, campaign ID, revision, catalog snapshot, artifact IDs, content digest, recovery
    /// plan, strict-stop policy, ordered rings and gate policies, pinned cohort digests, and
    /// window pins).
    #[must_use]
    pub const fn structural_digest(&self) -> Sha256Digest {
        self.structural_digest
    }

    /// Validated class-qualified recovery plan.
    #[must_use]
    pub const fn recovery_plan(&self) -> &RecoveryPlan {
        &self.recovery_plan
    }

    /// Ordered nested rings copied by value.
    #[must_use]
    pub fn rings(&self) -> &[CampaignRing] {
        &self.rings
    }

    /// Index of the currently active ring.
    #[must_use]
    pub const fn active_ring_index(&self) -> usize {
        self.active_ring_index
    }

    /// Total number of distinct pinned endpoints across all rings and waves of this campaign
    /// revision.
    #[must_use]
    pub fn total_cohort_endpoints(&self) -> usize {
        self.rings
            .iter()
            .flat_map(|ring| ring.waves.iter())
            .fold(0usize, |acc, wave| {
                acc.saturating_add(wave.pinned_cohort.len())
            })
    }

    /// Current campaign lifecycle state.
    #[must_use]
    pub const fn state(&self) -> CampaignState {
        self.state
    }

    /// Whether offline starts without fresh control-plane contact are refused.
    #[must_use]
    pub const fn strict_stop(&self) -> bool {
        self.strict_stop
    }

    /// UTC timestamp in seconds when the current pause or halt transition occurred, if any.
    #[must_use]
    pub const fn paused_at_secs(&self) -> Option<i64> {
        self.paused_at_secs
    }

    /// Active pause/halt challenge nonce that endpoint pause receipts must bind, if any.
    #[must_use]
    pub fn pause_challenge_nonce(&self) -> Option<&str> {
        self.pause_challenge_nonce.as_deref()
    }

    /// Current number of consumed pause/halt challenge nonces retained in bounded FIFO memory.
    #[must_use]
    pub fn retained_challenge_nonce_count(&self) -> usize {
        self.used_challenge_nonces.len()
    }

    fn record_used_challenge_nonce(&mut self, nonce: String, current_epoch: u64) {
        while self.used_challenge_nonce_queue.len() >= MAX_RETAINED_CHALLENGE_NONCES {
            let Some(&(_, oldest_epoch)) = self.used_challenge_nonce_queue.front() else {
                break;
            };
            if oldest_epoch >= current_epoch {
                break;
            }
            if let Some((evicted_nonce, _)) = self.used_challenge_nonce_queue.pop_front() {
                self.used_challenge_nonces.remove(&evicted_nonce);
            }
        }
        if self.used_challenge_nonces.insert(nonce.clone()) {
            self.used_challenge_nonce_queue
                .push_back((nonce, current_epoch));
        }
    }

    /// Borrow the currently active wave of the currently active ring.
    #[must_use]
    pub fn active_wave(&self) -> Option<&CampaignWave> {
        let ring = self.rings.get(self.active_ring_index)?;
        CampaignRing::active_wave(ring)
    }

    #[cfg(test)]
    pub(crate) fn set_epoch_for_test(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    #[cfg(test)]
    pub(crate) fn set_ring_state_for_test(&mut self, ring_index: usize, state: RingState) {
        if let Some(ring) = self.rings.get_mut(ring_index) {
            ring.state = state;
        }
    }

    #[cfg(test)]
    pub(crate) fn set_evaluation_version_for_test(&mut self, evaluation_version: u64) {
        self.evaluation_version = evaluation_version;
    }

    /// Activate a `Draft` or `Paused` campaign locally, unlocking the current active ring.
    ///
    /// External callers must use [`Self::activate_in_ledger`] so resumption is atomically
    /// verified and published into [`EndpointExecutionLedger`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidCampaignState`] if the campaign is already `Active`,
    /// `Halted`, or `Completed`.
    pub(crate) fn activate(&mut self) -> Result<(), PatchError> {
        match self.state {
            CampaignState::Draft | CampaignState::Paused => {
                self.state = CampaignState::Active;
                self.paused_at_secs = None;
                self.pause_challenge_nonce = None;
                if let Some(ring) = self.rings.get_mut(self.active_ring_index) {
                    ring.state = RingState::Active;
                }
                Ok(())
            }
            CampaignState::Active | CampaignState::Halted | CampaignState::Completed => {
                Err(PatchError::InvalidCampaignState {
                    reason: "campaign can only be activated from Draft or Paused state",
                })
            }
        }
    }

    /// Activate a `Draft` campaign or authoritatively resume a `Paused` campaign in `ledger`.
    ///
    /// This is the sole public transition that clears the ledger-authoritative paused flag set by
    /// [`Self::pause_in_ledger`], preventing stale pre-pause clones from resuming dispatch while a
    /// pause remains in force. Authority-table capacity and exact ledger freshness (epoch,
    /// progress generation, evaluation version, and non-terminal state) are validated before any
    /// mutation so rejection leaves both `self` and `ledger` unmodified.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::CampaignRevisionRetired`],
    /// [`PatchError::ConflictingCampaignRevisionDigest`], [`PatchError::InvalidCampaignState`],
    /// [`PatchError::StaleCampaignEpoch`], [`PatchError::TenantExecutionLedgerQuotaExceeded`], or
    /// [`PatchError::ExecutionLedgerCapacityExceeded`].
    pub fn activate_in_ledger(
        &mut self,
        ledger: &mut EndpointExecutionLedger,
    ) -> Result<(), PatchError> {
        let observed_hwm = ledger.check_not_retired(self)?;
        ledger.preflight_reclaimed_watermark_capacity(
            self.tenant_id(),
            self.campaign_id(),
            observed_hwm,
        )?;
        ledger.check_revision_digest(self)?;
        ledger.check_campaign_authority_capacity(self)?;
        if let Some(auth) = ledger.campaign_authority_for(self) {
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
            if self.state == CampaignState::Draft && auth.activated {
                return Err(PatchError::InvalidCampaignState {
                    reason: "draft campaign cannot activate over an already-activated ledger authority",
                });
            }
            if self.epoch != auth.max_epoch {
                return Err(PatchError::StaleCampaignEpoch {
                    current_epoch: auth.max_epoch,
                    presented_epoch: self.epoch,
                });
            }
            if self.progress_tuple() != auth.progress_tuple() {
                return Err(PatchError::InvalidCampaignState {
                    reason: "campaign revision progress state is stale relative to execution ledger",
                });
            }
            if self.evaluation_version != auth.evaluation_version {
                return Err(PatchError::InvalidCampaignState {
                    reason: "campaign revision gate evaluation version is stale relative to execution ledger",
                });
            }
            if self.state == CampaignState::Paused && !auth.paused {
                return Err(PatchError::InvalidCampaignState {
                    reason: "campaign revision is not authoritatively paused in execution ledger",
                });
            }
        }
        let mut candidate = self.clone();
        candidate.activate()?;
        let next_authority =
            ledger.prepare_campaign_authority(&candidate, AuthorityTransition::Activate)?;
        *self = candidate;
        ledger.commit_campaign_authority(self, next_authority, observed_hwm);
        Ok(())
    }

    /// Pause the campaign locally, stopping lease issuance/renewal, recording the pause
    /// timestamp and caller-supplied, CSPRNG-generated challenge nonce, and advancing `epoch`.
    ///
    /// If `epoch == u64::MAX`, transitions the campaign and active ring fail-closed to terminal
    /// [`CampaignState::Halted`] / [`RingState::Halted`] (so [`Self::activate_in_ledger`] can
    /// never resume without a fresh epoch) before returning [`PatchError::EpochExhausted`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::WeakChallengeNonce`] if `pause_challenge_nonce` fails structural
    /// nonce validation (see [`validate_challenge_nonce`]),
    /// [`PatchError::ChallengeNonceReused`] if the nonce appears in this campaign's bounded
    /// retained challenge-nonce history (up to [`MAX_RETAINED_CHALLENGE_NONCES`] most recent
    /// nonces, paired with monotonic epoch binding on pause receipts so evicted older-epoch
    /// nonces cannot replay),
    /// [`PatchError::InvalidCampaignState`] if not `Active`, or [`PatchError::EpochExhausted`]
    /// if `epoch == u64::MAX`.
    pub(crate) fn pause(
        &mut self,
        paused_at_secs: i64,
        pause_challenge_nonce: String,
    ) -> Result<u64, PatchError> {
        validate_challenge_nonce(&pause_challenge_nonce)?;
        if self.used_challenge_nonces.contains(&pause_challenge_nonce) {
            return Err(PatchError::ChallengeNonceReused);
        }
        if self.state != CampaignState::Active {
            return Err(PatchError::InvalidCampaignState {
                reason: "only an Active campaign can be paused",
            });
        }
        self.paused_at_secs = Some(paused_at_secs);
        self.pause_challenge_nonce = Some(pause_challenge_nonce.clone());
        let Some(next_epoch) = self.epoch.checked_add(1) else {
            self.record_used_challenge_nonce(pause_challenge_nonce, self.epoch);
            self.state = CampaignState::Halted;
            if let Some(ring) = self.rings.get_mut(self.active_ring_index) {
                ring.state = RingState::Halted;
                ring.soak_clock = None;
            }
            return Err(PatchError::EpochExhausted);
        };
        self.epoch = next_epoch;
        self.record_used_challenge_nonce(pause_challenge_nonce, next_epoch);
        self.state = CampaignState::Paused;
        if let Some(ring) = self.rings.get_mut(self.active_ring_index) {
            ring.state = RingState::Paused;
            ring.soak_clock = None;
        }
        Ok(self.epoch)
    }

    /// Halt the campaign permanently in local state, stopping all leases, recording the halt
    /// timestamp and caller-supplied, CSPRNG-generated challenge nonce, and advancing `epoch`.
    ///
    /// If `epoch == u64::MAX`, transitions the campaign and active ring to `Halted` fail-closed
    /// before returning [`PatchError::EpochExhausted`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::WeakChallengeNonce`] if `halt_challenge_nonce` fails structural
    /// nonce validation (see [`validate_challenge_nonce`]),
    /// [`PatchError::ChallengeNonceReused`] if the nonce appears in this campaign's bounded
    /// retained challenge-nonce history (up to [`MAX_RETAINED_CHALLENGE_NONCES`] most recent
    /// nonces, paired with monotonic epoch binding so evicted older-epoch nonces cannot replay),
    /// [`PatchError::InvalidCampaignState`] if already `Halted` or `Completed`, or
    /// [`PatchError::EpochExhausted`] if `epoch == u64::MAX`.
    pub(crate) fn halt(
        &mut self,
        halted_at_secs: i64,
        halt_challenge_nonce: String,
    ) -> Result<u64, PatchError> {
        validate_challenge_nonce(&halt_challenge_nonce)?;
        if self.used_challenge_nonces.contains(&halt_challenge_nonce) {
            return Err(PatchError::ChallengeNonceReused);
        }
        if matches!(self.state, CampaignState::Halted | CampaignState::Completed) {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign is already Halted or Completed",
            });
        }
        self.state = CampaignState::Halted;
        self.paused_at_secs = Some(halted_at_secs);
        self.pause_challenge_nonce = Some(halt_challenge_nonce.clone());
        if let Some(ring) = self.rings.get_mut(self.active_ring_index) {
            ring.state = RingState::Halted;
            ring.soak_clock = None;
        }
        let Some(next_epoch) = self.epoch.checked_add(1) else {
            self.record_used_challenge_nonce(halt_challenge_nonce, self.epoch);
            return Err(PatchError::EpochExhausted);
        };
        self.epoch = next_epoch;
        self.record_used_challenge_nonce(halt_challenge_nonce, next_epoch);
        Ok(self.epoch)
    }

    /// Pause the campaign and atomically publish the resulting authoritative paused flag, pause
    /// timestamp, challenge nonce, and epoch (or terminal halt on [`PatchError::EpochExhausted`])
    /// into `ledger` so stale pre-pause clones can never issue new deliveries or renew forward
    /// leases.
    ///
    /// Authority-table capacity and bounded retained challenge-nonce uniqueness (up to
    /// [`MAX_RETAINED_CHALLENGE_NONCES`] most recent nonces, paired with monotonic epoch binding)
    /// are validated before any state transition so rejection leaves both `self` and `ledger`
    /// unmodified.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::CampaignRevisionRetired`],
    /// [`PatchError::ConflictingCampaignRevisionDigest`], [`PatchError::InvalidCampaignState`],
    /// [`PatchError::StaleCampaignEpoch`], [`PatchError::TenantExecutionLedgerQuotaExceeded`],
    /// [`PatchError::ExecutionLedgerCapacityExceeded`], [`PatchError::WeakChallengeNonce`],
    /// [`PatchError::ChallengeNonceReused`], or [`PatchError::EpochExhausted`].
    pub fn pause_in_ledger(
        &mut self,
        ledger: &mut EndpointExecutionLedger,
        paused_at_secs: i64,
        pause_challenge_nonce: String,
    ) -> Result<u64, PatchError> {
        let retirement_check = ledger.check_not_retired_for_safety_stop(self)?;
        ledger.check_revision_digest(self)?;
        ledger.check_campaign_authority_active(self)?;
        ledger.check_campaign_authority_capacity(self)?;
        ledger.check_challenge_nonce_unused(self, &pause_challenge_nonce)?;
        let mut candidate = self.clone();
        let result = candidate.pause(paused_at_secs, pause_challenge_nonce);
        if matches!(result, Ok(_) | Err(PatchError::EpochExhausted)) {
            let next_authority =
                ledger.prepare_campaign_authority(&candidate, AuthorityTransition::Pause)?;
            *self = candidate;
            ledger.commit_campaign_authority_with_retirement_check(
                self,
                next_authority,
                retirement_check,
            );
        }
        result
    }

    /// Halt the campaign permanently and atomically publish the terminal halt and advanced epoch
    /// into `ledger` so pre-halt clones can never queue or advance forward deliveries.
    ///
    /// If `self` holds a stale pre-pause local epoch while the revision is not yet authoritatively
    /// halted in `ledger`, `self.epoch` is reconciled to `max(self.epoch, ledger_max_epoch)`
    /// before checked epoch advancement so the resulting halt epoch is strictly greater than any
    /// previously issued pause epoch. If the reconciled epoch is already `u64::MAX`, both `self`
    /// and `ledger` still transition fail-closed to terminal `Halted` before returning
    /// [`PatchError::EpochExhausted`].
    ///
    /// Authority-table capacity, authoritative halt state, and bounded retained challenge-nonce
    /// uniqueness (up to [`MAX_RETAINED_CHALLENGE_NONCES`] most recent nonces, paired with
    /// monotonic epoch binding) are validated before any mutation so rejection leaves both `self`
    /// and `ledger` unmodified.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::CampaignRevisionRetired`],
    /// [`PatchError::ConflictingCampaignRevisionDigest`],
    /// [`PatchError::TenantExecutionLedgerQuotaExceeded`],
    /// [`PatchError::ExecutionLedgerCapacityExceeded`], [`PatchError::WeakChallengeNonce`],
    /// [`PatchError::ChallengeNonceReused`], [`PatchError::InvalidCampaignState`], or
    /// [`PatchError::EpochExhausted`].
    pub fn halt_in_ledger(
        &mut self,
        ledger: &mut EndpointExecutionLedger,
        halted_at_secs: i64,
        halt_challenge_nonce: String,
    ) -> Result<u64, PatchError> {
        let retirement_check = ledger.check_not_retired_for_safety_stop(self)?;
        ledger.check_revision_digest(self)?;
        ledger.check_campaign_authority_capacity(self)?;
        validate_challenge_nonce(&halt_challenge_nonce)?;
        if self.used_challenge_nonces.contains(&halt_challenge_nonce) {
            return Err(PatchError::ChallengeNonceReused);
        }
        ledger.check_challenge_nonce_unused(self, &halt_challenge_nonce)?;
        if matches!(self.state, CampaignState::Halted | CampaignState::Completed) {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign is already Halted or Completed",
            });
        }
        let mut candidate = self.clone();
        if let Some(auth) = ledger.campaign_authority_for(&candidate) {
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
            candidate.epoch = candidate.epoch.max(auth.max_epoch);
        }
        let result = candidate.halt(halted_at_secs, halt_challenge_nonce);
        if matches!(result, Ok(_) | Err(PatchError::EpochExhausted)) {
            let next_authority =
                ledger.prepare_campaign_authority(&candidate, AuthorityTransition::Halt)?;
            *self = candidate;
            ledger.commit_campaign_authority_with_retirement_check(
                self,
                next_authority,
                retirement_check,
            );
        }
        result
    }

    /// Return `true` iff this local campaign snapshot and its active ring allow issuing or
    /// renewing execution leases for `presented_epoch`.
    #[must_use]
    pub(crate) fn can_issue_or_renew_lease(&self, presented_epoch: u64) -> bool {
        matches!(self.state, CampaignState::Active)
            && matches!(
                self.rings.get(self.active_ring_index).map(|r| r.state),
                Some(RingState::Active | RingState::Soaking)
            )
            && presented_epoch == self.epoch
    }

    /// Return `true` iff this campaign revision is authoritatively active in `ledger` (not
    /// retired, digest-consistent, not paused/halted/completed, matching authoritative progress
    /// and gate evaluation version) and `presented_epoch` matches both `self.epoch()` and the
    /// ledger's authoritative epoch exactly.
    #[must_use]
    pub fn can_issue_or_renew_lease_in_ledger(
        &self,
        ledger: &EndpointExecutionLedger,
        presented_epoch: u64,
    ) -> bool {
        self.can_issue_or_renew_lease(presented_epoch)
            && ledger.check_not_retired(self).is_ok()
            && ledger.check_revision_digest(self).is_ok()
            && ledger.check_campaign_authority_active(self).is_ok()
    }

    /// Authoritatively issue or renew an execution lease for `endpoint_id` in `ledger`,
    /// monotonically recording the maximum issued `lease_expires_at_secs` so subsequent
    /// [`Self::effective_pause_status_in_ledger`] evaluations cannot be tricked by an understated
    /// caller-supplied lease expiry.
    ///
    /// Enforces campaign retirement, revision-digest integrity, active ledger authority, exact
    /// epoch equality (`presented_epoch == auth.max_epoch == self.epoch()`), active-cohort
    /// membership, durable completion exclusion, and bounded per-tenant/global ledger capacity.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`], [`PatchError::StaleCampaignEpoch`],
    /// [`PatchError::CampaignRevisionRetired`], [`PatchError::ConflictingCampaignRevisionDigest`],
    /// [`PatchError::InvalidCampaignState`], [`PatchError::EndpointNotInActiveCohort`],
    /// [`PatchError::EndpointExecutionAlreadyCompleted`],
    /// [`PatchError::TenantExecutionLedgerQuotaExceeded`],
    /// [`PatchError::ExecutionLedgerCapacityExceeded`], or
    /// [`PatchError::RetiredCampaignArchiveFailed`].
    pub fn issue_or_renew_lease_in_ledger(
        &self,
        ledger: &mut EndpointExecutionLedger,
        endpoint_id: &str,
        presented_epoch: u64,
        lease_expires_at_secs: i64,
    ) -> Result<i64, PatchError> {
        ledger.record_issued_lease_expiry(self, endpoint_id, presented_epoch, lease_expires_at_secs)
    }

    fn evaluate_pause_confirmation(
        &self,
        pause: AuthoritativePauseWindow<'_>,
        input: &PauseConfirmationInput<'_>,
    ) -> Result<EffectivePauseStatus, PatchError> {
        if let (Some(verified), Some(paused_at), Some(expected_nonce)) = (
            input.receipt,
            pause.paused_at_secs,
            pause.pause_challenge_nonce,
        ) {
            let r = verified.receipt();
            if r.tenant_id == self.tenant_id
                && r.campaign_id == self.campaign_id
                && r.campaign_revision == self.revision
                && r.content_digest == self.content_digest
                && r.endpoint_id == input.endpoint_id
                && r.signer_id == *input.expected_endpoint_signer
                && r.campaign_epoch == pause.epoch
                && r.nonce == expected_nonce
                && r.issued_at_secs >= paused_at
                && r.issued_at_secs <= input.now_secs
            {
                return Ok(EffectivePauseStatus::ConfirmedByReceipt);
            }
        }

        let uncertainty_i64 = i64::try_from(input.clock_uncertainty_secs)
            .map_err(|_| PatchError::TimestampOverflow)?;
        let provable_expiry = input
            .lease_expires_at_secs
            .checked_add(uncertainty_i64)
            .ok_or(PatchError::TimestampOverflow)?;

        if input.now_secs >= provable_expiry {
            Ok(EffectivePauseStatus::ConfirmedByLeaseExpiry)
        } else {
            Ok(EffectivePauseStatus::PendingDisconnectConfirmation)
        }
    }

    /// Evaluate whether a pause or halt has provably taken effect on an endpoint using only local
    /// snapshot state.
    pub(crate) fn effective_pause_status(
        &self,
        input: &PauseConfirmationInput<'_>,
    ) -> Result<EffectivePauseStatus, PatchError> {
        if !matches!(self.state, CampaignState::Paused | CampaignState::Halted) {
            return Ok(EffectivePauseStatus::NotPaused);
        }
        self.evaluate_pause_confirmation(
            AuthoritativePauseWindow {
                epoch: self.epoch,
                paused_at_secs: self.paused_at_secs,
                pause_challenge_nonce: self.pause_challenge_nonce.as_deref(),
            },
            input,
        )
    }

    /// Evaluate whether a ledger-authoritative pause or halt has provably taken effect on an
    /// endpoint, including disconnected endpoints.
    ///
    /// Consults `ledger` for retirement, revision-digest integrity, authoritative paused/halted
    /// status, epoch, pause timestamp, challenge nonce, and the highest ledger-recorded execution
    /// lease expiry for `input.endpoint_id` (taking
    /// `max(tracked_lease_expiry, input.lease_expires_at_secs)`) so neither stale clones nor
    /// understated caller-supplied lease timestamps can falsely report pause confirmation.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::CampaignRevisionRetired`],
    /// [`PatchError::ConflictingCampaignRevisionDigest`],
    /// [`PatchError::RetiredCampaignArchiveFailed`], or [`PatchError::TimestampOverflow`].
    pub fn effective_pause_status_in_ledger(
        &self,
        ledger: &EndpointExecutionLedger,
        input: &PauseConfirmationInput<'_>,
    ) -> Result<EffectivePauseStatus, PatchError> {
        ledger.check_not_retired(self)?;
        ledger.check_revision_digest(self)?;
        let effective_lease_expires_at_secs = ledger
            .max_issued_lease_expiry_secs(self, input.endpoint_id)
            .map_or(input.lease_expires_at_secs, |tracked| {
                tracked.max(input.lease_expires_at_secs)
            });
        let effective_input = PauseConfirmationInput {
            lease_expires_at_secs: effective_lease_expires_at_secs,
            ..*input
        };
        if let Some(auth) = ledger.campaign_authority_for(self) {
            if !(auth.paused || auth.halted) {
                return Ok(EffectivePauseStatus::NotPaused);
            }
            return self.evaluate_pause_confirmation(
                AuthoritativePauseWindow {
                    epoch: auth.max_epoch,
                    paused_at_secs: auth.paused_at_secs,
                    pause_challenge_nonce: auth.pause_challenge_nonce.as_deref(),
                },
                &effective_input,
            );
        }
        self.effective_pause_status(&effective_input)
    }

    /// Internal promotion-gate evaluator invoked exclusively by
    /// [`Self::evaluate_active_ring_gate_from_ledger`] (and unit tests) after authoritative
    /// ledger counts and prior-cohort late-failure checks have been derived.
    pub(super) fn evaluate_active_ring_gate(
        &mut self,
        observation: &GateObservation<'_>,
        halt_challenge_nonce: &str,
    ) -> Result<GateEvaluation, PatchError> {
        validate_challenge_nonce(halt_challenge_nonce)?;
        if self.used_challenge_nonces.contains(halt_challenge_nonce) {
            return Err(PatchError::ChallengeNonceReused);
        }
        if self.state != CampaignState::Active {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign must be Active to evaluate ring promotion gates",
            });
        }
        if observation.content_digest != self.content_digest {
            return Err(PatchError::CampaignContentDigestMismatch);
        }

        let ring =
            self.rings
                .get_mut(self.active_ring_index)
                .ok_or(PatchError::InvalidCampaignState {
                    reason: "active ring index out of bounds",
                })?;
        let active_wave =
            ring.waves
                .get(ring.active_wave_index)
                .ok_or(PatchError::InvalidCampaignState {
                    reason: "active wave index out of bounds",
                })?;
        if compute_cohort_digest(&active_wave.pinned_cohort)? != active_wave.cohort_digest {
            return Err(PatchError::CohortDigestMismatch);
        }
        if observation.cohort_digest != active_wave.cohort_digest {
            return Err(PatchError::CohortDigestMismatch);
        }
        let expected_cohort_size =
            u64::try_from(active_wave.pinned_cohort.len()).map_err(|_| {
                PatchError::InvalidField {
                    field: "pinned_cohort",
                }
            })?;
        let observed_denominator = denominator(&observation.counts).denominator;
        if observed_denominator != expected_cohort_size {
            return Err(PatchError::CohortCountMismatch {
                expected: expected_cohort_size,
                observed: observed_denominator,
            });
        }

        let eval =
            evaluate_promotion_gate(&ring.gate_policy, observation, ring.soak_clock.as_ref())?;
        ring.soak_clock = eval.next_soak.clone();

        match eval.decision {
            GateDecision::Promote { .. } => {
                if ring.active_wave_index + 1 < ring.waves.len() {
                    ring.active_wave_index += 1;
                    ring.soak_clock = None;
                    ring.state = RingState::Active;
                } else {
                    ring.state = RingState::Promoted;
                    ring.soak_clock = None;
                    if self.active_ring_index + 1 < self.rings.len() {
                        self.active_ring_index += 1;
                        if let Some(next_ring) = self.rings.get_mut(self.active_ring_index) {
                            next_ring.active_wave_index = 0;
                            next_ring.soak_clock = None;
                            next_ring.state = RingState::Active;
                        }
                    } else {
                        self.state = CampaignState::Completed;
                    }
                }
                self.progress_generation += 1;
            }
            GateDecision::Halted { .. } => {
                ring.state = RingState::Halted;
                ring.soak_clock = None;
                self.state = CampaignState::Halted;
                self.paused_at_secs = Some(observation.now_secs);
                self.pause_challenge_nonce = Some(halt_challenge_nonce.to_owned());
                let Some(next_epoch) = self.epoch.checked_add(1) else {
                    self.record_used_challenge_nonce(halt_challenge_nonce.to_owned(), self.epoch);
                    return Err(PatchError::EpochExhausted);
                };
                self.epoch = next_epoch;
                self.record_used_challenge_nonce(halt_challenge_nonce.to_owned(), next_epoch);
            }
            GateDecision::Soaking { .. } => {
                ring.state = RingState::Soaking;
            }
            GateDecision::EmptyCohortBlocked
            | GateDecision::Unknown
            | GateDecision::InsufficientEvidence { .. }
            | GateDecision::SuccessThresholdNotMet => {
                ring.state = RingState::Active;
            }
        }

        Ok(eval)
    }

    /// Evaluate the active wave's promotion gate by deriving authoritative [`CohortCounts`]
    /// directly from `ledger` (including compacted terminal tombstones) rather than trusting
    /// caller-supplied counts.
    ///
    /// This is the sole public promotion-gate entry point so caller-supplied counts can never
    /// bypass prior-cohort late-failure detection or cumulative circuit-breaker enforcement.
    ///
    /// Endpoints in the active wave's `pinned_cohort` that have not yet recorded an execution in
    /// `ledger` are classified according to `unstarted_dispositions` (defaulting to
    /// [`UnstartedEndpointStatus::Pending`]). Any endpoint that previously experienced a failure
    /// in this campaign revision and subsequently succeeded on an authorized retry remains counted
    /// in `recovered_after_failure` so retries cannot mask failures from the circuit breaker.
    ///
    /// Late failures arriving on earlier promoted waves or rings of this same campaign revision
    /// remain visible to the circuit breaker: a single `O(log N + K)` prefix scan over `ledger`
    /// derives per-endpoint rollups once, re-evaluates every earlier started wave against its
    /// ring's `max_failure_rate`, and checks the cumulative revision counts across all started
    /// waves up through the active wave against the active ring's `max_failure_rate`, halting
    /// immediately if either ceiling is exceeded.
    ///
    /// Safety halts (`FailureThresholdExceeded` and `HealthPredicateFailed`) always take
    /// precedence over clock regression (`GateError::ClockRegression`) and implausible forward
    /// jumps (`GateError::ClockForwardJump`) so a skewed wall clock can never suppress halting or
    /// persisting `CampaignState::Halted` in `ledger`. Non-halting evaluations exceeding
    /// [`munio_kernel::gate::MAX_SOAK_FORWARD_JUMP_SECS`] fail closed with
    /// [`munio_kernel::gate::GateError::ClockForwardJump`] without poisoning `soak_clock`. If an
    /// initial soak timestamp was persisted from a skewed future clock, operators recover by
    /// calling [`Self::pause_in_ledger`] followed by [`Self::activate_in_ledger`], which atomically
    /// clears `soak_clock` on both the campaign and ledger authority.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError`] if `unstarted_dispositions` references an endpoint outside the
    /// active wave's pinned cohort, the campaign is not `Active`, is retired, conflicts with a
    /// previously bound revision digest or authoritative ledger halt/epoch, `halt_challenge_nonce`
    /// is weak or reused, digest verification fails, or the kernel gate returns an error.
    pub fn evaluate_active_ring_gate_from_ledger(
        &mut self,
        ledger: &mut EndpointExecutionLedger,
        now_secs: i64,
        health_signals: &[HealthSignalObservation<'_>],
        unstarted_dispositions: &BTreeMap<String, UnstartedEndpointStatus>,
        halt_challenge_nonce: &str,
    ) -> Result<GateEvaluation, PatchError> {
        validate_challenge_nonce(halt_challenge_nonce)?;
        if self.used_challenge_nonces.contains(halt_challenge_nonce) {
            return Err(PatchError::ChallengeNonceReused);
        }
        if self.state != CampaignState::Active {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign must be Active to evaluate ring promotion gates",
            });
        }
        let (retirement_check, deferred_strict_err) = match ledger.check_not_retired(self) {
            Ok(observed_hwm) => (
                super::archive::SafetyStopRetirementCheck::Verified { observed_hwm },
                None,
            ),
            Err(err @ PatchError::CampaignRevisionRetired { .. }) => return Err(err),
            Err(strict_err) => (
                ledger.check_not_retired_for_safety_stop(self)?,
                Some(strict_err),
            ),
        };
        ledger.check_revision_digest(self)?;
        ledger.check_campaign_authority_active(self)?;
        ledger.check_campaign_authority_capacity(self)?;
        ledger.check_challenge_nonce_unused(self, halt_challenge_nonce)?;
        let next_evaluation_version =
            self.evaluation_version
                .checked_add(1)
                .ok_or(PatchError::InvalidCampaignState {
                    reason: "campaign gate evaluation version exhausted",
                })?;
        let active_ring_idx = self.active_ring_index;
        let active_ring =
            self.rings
                .get(active_ring_idx)
                .ok_or(PatchError::InvalidCampaignState {
                    reason: "active ring index out of bounds",
                })?;
        active_ring.gate_policy.validate()?;
        let active_wave_idx = active_ring.active_wave_index;
        let active_wave =
            active_ring
                .waves
                .get(active_wave_idx)
                .ok_or(PatchError::InvalidCampaignState {
                    reason: "active wave index out of bounds",
                })?;
        if compute_cohort_digest(&active_wave.pinned_cohort)? != active_wave.cohort_digest {
            return Err(PatchError::CohortDigestMismatch);
        }
        let cohort_digest = active_wave.cohort_digest;

        // Build per-endpoint rollups ONCE via an O(log N + K) BTreeMap range scan over this
        // campaign revision's prefix, then reuse them for both the active wave and every earlier
        // started wave without rescanning the ledger.
        let rollups = ledger.build_campaign_endpoint_rollups(self);
        let active_counts = cohort_counts_from_rollups(
            &rollups,
            &active_wave.pinned_cohort,
            Some(unstarted_dispositions),
        )?;

        // Check all earlier started/promoted waves of this campaign revision so late terminal
        // failures from previously promoted cohorts can never hide from the circuit breaker.
        let mut cumulative_counts = active_counts;
        let mut breaching_summary: Option<CohortSummary> = None;

        'prior_scan: for (r_idx, ring) in self.rings.iter().enumerate() {
            if r_idx > active_ring_idx {
                break;
            }
            let wave_limit = if r_idx < active_ring_idx {
                ring.waves.len()
            } else {
                active_wave_idx
            };
            for wave in &ring.waves[..wave_limit] {
                let prior_counts = cohort_counts_from_rollups(&rollups, &wave.pinned_cohort, None)?;
                let prior_summary = denominator(&prior_counts);
                if failure_threshold_breached(prior_summary, &ring.gate_policy) {
                    breaching_summary = Some(prior_summary);
                    break 'prior_scan;
                }
                cumulative_counts = add_cohort_counts(cumulative_counts, prior_counts)?;
            }
        }

        if breaching_summary.is_none() {
            let cumulative_summary = denominator(&cumulative_counts);
            if failure_threshold_breached(cumulative_summary, &active_ring.gate_policy) {
                breaching_summary = Some(cumulative_summary);
            }
        }

        if let Some(summary) = breaching_summary {
            let mut candidate = self.clone();
            candidate.evaluation_version = next_evaluation_version;
            if let Some(ring) = candidate.rings.get_mut(active_ring_idx) {
                ring.state = RingState::Halted;
                ring.soak_clock = None;
            }
            candidate.state = CampaignState::Halted;
            candidate.paused_at_secs = Some(now_secs);
            candidate.pause_challenge_nonce = Some(halt_challenge_nonce.to_owned());
            let Some(next_epoch) = candidate.epoch.checked_add(1) else {
                candidate
                    .record_used_challenge_nonce(halt_challenge_nonce.to_owned(), candidate.epoch);
                let next_authority = ledger
                    .prepare_campaign_authority(&candidate, AuthorityTransition::GateEvaluation)?;
                *self = candidate;
                ledger.commit_campaign_authority_with_retirement_check(
                    self,
                    next_authority,
                    retirement_check,
                );
                return Err(PatchError::EpochExhausted);
            };
            candidate.epoch = next_epoch;
            candidate.record_used_challenge_nonce(halt_challenge_nonce.to_owned(), next_epoch);
            let next_authority = ledger
                .prepare_campaign_authority(&candidate, AuthorityTransition::GateEvaluation)?;
            *self = candidate;
            ledger.commit_campaign_authority_with_retirement_check(
                self,
                next_authority,
                retirement_check,
            );
            return Ok(GateEvaluation {
                decision: GateDecision::Halted {
                    reason: GateHaltReason::FailureThresholdExceeded,
                },
                summary,
                next_soak: None,
            });
        }

        let observation = GateObservation {
            now_secs,
            cohort_digest,
            content_digest: self.content_digest,
            counts: active_counts,
            health_signals,
        };
        let mut candidate = self.clone();
        if let Some(auth) = ledger.campaign_authority_for(&candidate)
            && let Some(ring) = candidate.rings.get_mut(active_ring_idx)
        {
            ring.soak_clock.clone_from(&auth.soak_clock);
        }
        let result = candidate.evaluate_active_ring_gate(&observation, halt_challenge_nonce);
        if matches!(result, Ok(_) | Err(PatchError::EpochExhausted)) {
            let is_halt = matches!(
                result,
                Ok(GateEvaluation {
                    decision: GateDecision::Halted { .. },
                    ..
                }) | Err(PatchError::EpochExhausted)
            );
            if !is_halt {
                if let Some(strict_err) = deferred_strict_err {
                    return Err(strict_err);
                }
                if matches!(
                    result,
                    Ok(GateEvaluation {
                        decision: GateDecision::Promote { .. },
                        ..
                    })
                ) {
                    ledger.preflight_reclaimed_watermark_capacity(
                        self.tenant_id(),
                        self.campaign_id(),
                        retirement_check.observed_hwm(),
                    )?;
                }
            }
            candidate.evaluation_version = next_evaluation_version;
            let next_authority = ledger
                .prepare_campaign_authority(&candidate, AuthorityTransition::GateEvaluation)?;
            *self = candidate;
            ledger.commit_campaign_authority_with_retirement_check(
                self,
                next_authority,
                retirement_check,
            );
        }
        result
    }

    /// Enforce all endpoint admission gates against both local campaign structure and the
    /// authoritative [`EndpointExecutionLedger`] state (retirement high-water marks, revision
    /// digest binding, paused/halted/completed authority flags, exact campaign epoch, progress
    /// generation, and gate evaluation version).
    ///
    /// # Errors
    ///
    /// Returns the first failing typed [`PatchError`] (fail-closed).
    pub fn admit_endpoint_execution_in_ledger(
        &self,
        ledger: &EndpointExecutionLedger,
        req: &EndpointAdmissionRequest<'_>,
    ) -> Result<EndpointAdmissionTicket, PatchError> {
        ledger.check_not_retired(self)?;
        ledger.check_revision_digest(self)?;
        ledger.check_campaign_authority_active(self)?;
        self.admit_endpoint_execution(req)
    }

    /// Enforce all local endpoint admission gates prior to executing a patch on a target endpoint.
    ///
    /// External callers must use [`Self::admit_endpoint_execution_in_ledger`] so ledger
    /// retirement, pause, halt, and epoch authority are enforced fail-closed.
    ///
    /// # Errors
    ///
    /// Returns the first failing typed [`PatchError`] (fail-closed).
    pub(crate) fn admit_endpoint_execution(
        &self,
        req: &EndpointAdmissionRequest<'_>,
    ) -> Result<EndpointAdmissionTicket, PatchError> {
        if req.tenant_id != self.tenant_id {
            return Err(PatchError::TenantMismatch);
        }
        if !is_valid_campaign_endpoint_id(req.endpoint_id) {
            return Err(PatchError::InvalidField {
                field: "endpoint_id",
            });
        }
        if req.idempotency_key.trim().is_empty()
            || req.idempotency_key.len() > MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES
        {
            return Err(PatchError::InvalidField {
                field: "idempotency_key",
            });
        }
        if self.state != CampaignState::Active {
            return Err(PatchError::InvalidCampaignState {
                reason: "campaign is not Active",
            });
        }
        if req.lease_revision != self.revision {
            return Err(PatchError::CampaignRevisionMismatch {
                expected_revision: self.revision,
                presented_revision: req.lease_revision,
            });
        }
        if req.lease_content_digest != self.content_digest {
            return Err(PatchError::CampaignContentDigestMismatch);
        }
        if req.lease_epoch != self.epoch {
            return Err(PatchError::StaleCampaignEpoch {
                current_epoch: self.epoch,
                presented_epoch: req.lease_epoch,
            });
        }

        let active_ring =
            self.rings
                .get(self.active_ring_index)
                .ok_or(PatchError::InvalidCampaignState {
                    reason: "active ring index out of bounds",
                })?;
        if !matches!(active_ring.state, RingState::Active | RingState::Soaking) {
            return Err(PatchError::InvalidCampaignState {
                reason: "active ring is not Active or Soaking",
            });
        }
        let active_wave = active_ring
            .active_wave()
            .ok_or(PatchError::InvalidCampaignState {
                reason: "active wave index out of bounds",
            })?;
        if compute_cohort_digest(&active_wave.pinned_cohort)? != active_wave.cohort_digest {
            return Err(PatchError::CohortDigestMismatch);
        }
        if !active_wave.pinned_cohort.contains(req.endpoint_id) {
            return Err(PatchError::EndpointNotInActiveCohort {
                endpoint_id: req.endpoint_id.to_owned(),
            });
        }

        if self.strict_stop && !req.endpoint_online {
            return Err(PatchError::StrictStopOfflineStartRefused);
        }
        if req.max_duration_secs < 0 || req.safe_stop_margin_secs < 0 {
            return Err(PatchError::Window(WindowError::NegativeDuration));
        }
        let min_allowed_start_utc_secs = req
            .now_secs
            .saturating_sub(MAX_ADMISSION_START_BACKDATE_SKEW_SECS);
        if req.start_utc_secs < min_allowed_start_utc_secs {
            return Err(PatchError::BackdatedAdmissionStart {
                start_utc_secs: req.start_utc_secs,
                min_allowed_start_utc_secs,
            });
        }
        let effective_start_secs = req.now_secs.max(req.start_utc_secs);
        let completion_utc_secs = effective_start_secs
            .checked_add(req.max_duration_secs)
            .and_then(|t| t.checked_add(req.safe_stop_margin_secs))
            .ok_or(PatchError::TimestampOverflow)?;

        ensure_unchanged_recovery(
            &self.tenant_id,
            &self.content_digest,
            &self.recovery_plan,
            req.candidate_recovery_plan,
            effective_start_secs,
        )?;
        ensure_unchanged_recovery(
            &self.tenant_id,
            &self.content_digest,
            &self.recovery_plan,
            req.candidate_recovery_plan,
            completion_utc_secs,
        )?;
        req.environment.check_patch_preconditions()?;
        check_power_wake_guard(req.power_policy, req.power_state)?;

        if req.endpoint_scopes.is_empty() || req.endpoint_scopes.iter().any(|s| s.trim().is_empty())
        {
            return Err(PatchError::InvalidField {
                field: "endpoint_scopes",
            });
        }
        if req.endpoint_scopes.len() > MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT {
            return Err(PatchError::WindowRegistryBudgetExceeded {
                dimension: "scopes_per_endpoint",
                limit: MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT,
                observed: req.endpoint_scopes.len(),
            });
        }
        if req.window_registry.tenant_id != self.tenant_id {
            return Err(PatchError::TenantMismatch);
        }
        if req.window_registry.window_revision_id != active_wave.window_revision_id {
            return Err(PatchError::WindowRevisionMismatch);
        }
        if compute_window_registry_digest(req.window_registry)?
            != active_wave.window_registry_digest
        {
            return Err(PatchError::WindowRegistryDigestMismatch);
        }
        if req
            .window_registry
            .endpoint_scope_memberships
            .get(req.endpoint_id)
            != Some(req.endpoint_scopes)
        {
            return Err(PatchError::EndpointScopeMembershipMismatch);
        }

        // Automatically include tenant-wide and device-specific scopes from the digest-pinned
        // registry so callers cannot omit a tenant or device blackout window.
        let mut effective_scopes = req.endpoint_scopes.clone();
        effective_scopes.insert(String::from("*"));
        effective_scopes.insert(format!("tenant:{}", self.tenant_id.as_str()));
        effective_scopes.insert(req.endpoint_id.to_owned());
        effective_scopes.insert(format!("device:{}", req.endpoint_id));

        let mut scoped_windows = Vec::new();
        for win in &req.window_registry.windows {
            if effective_scopes.contains(&win.scope.target_scope) {
                scoped_windows.push(win.clone());
            }
        }
        if scoped_windows.is_empty() {
            return Err(PatchError::OutsideMaintenanceWindow);
        }

        let effective_windows = evaluate_overlapping_windows(&scoped_windows)?;
        let mut matched_window: Option<WindowInterval> = None;
        for win in effective_windows {
            // Since `effective_start_secs = req.now_secs.max(req.start_utc_secs) >= req.now_secs`,
            // `effective_start_secs < win.end_utc` guarantees both that execution starts strictly
            // inside the half-open window and that the window has not already expired at `now_secs`.
            if req.start_utc_secs >= win.start_utc
                && effective_start_secs < win.end_utc
                && fit_checked(
                    effective_start_secs,
                    req.max_duration_secs,
                    req.safe_stop_margin_secs,
                    win.end_utc,
                )?
            {
                matched_window = Some(win);
                break;
            }
        }
        let Some(admitted_window) = matched_window else {
            return Err(PatchError::OutsideMaintenanceWindow);
        };

        if req.safety_input.intrusion != ActionIntrusion::Intrusive {
            return Err(PatchError::NonIntrusiveSafetyClassificationRefused);
        }
        let safety_decision = evaluate_device_safety(req.safety_input);
        if safety_decision != SafetyDecision::Allow {
            return Err(PatchError::DeviceSafetyDenied {
                decision: safety_decision,
            });
        }

        let required_budget = req
            .max_duration_secs
            .checked_add(req.safe_stop_margin_secs)
            .ok_or(PatchError::TimestampOverflow)?;
        let latest_fit_start_secs = admitted_window
            .end_utc
            .checked_sub(required_budget)
            .ok_or(PatchError::TimestampOverflow)?;
        let last_open_instant_secs = admitted_window
            .end_utc
            .checked_sub(1)
            .ok_or(PatchError::TimestampOverflow)?;
        let mut not_after_secs = latest_fit_start_secs.min(last_open_instant_secs);
        if let Some(max_recovery_completion_secs) = self.recovery_plan.max_valid_completion_secs() {
            let latest_recovery_start_secs = max_recovery_completion_secs
                .checked_sub(required_budget)
                .ok_or(PatchError::TimestampOverflow)?;
            not_after_secs = not_after_secs.min(latest_recovery_start_secs);
        }

        Ok(EndpointAdmissionTicket {
            tenant_id: self.tenant_id.clone(),
            campaign_id: self.campaign_id.clone(),
            campaign_revision: self.revision,
            content_digest: self.content_digest,
            endpoint_id: req.endpoint_id.to_owned(),
            idempotency_key: req.idempotency_key.to_owned(),
            campaign_epoch: self.epoch,
            window_revision_id: active_wave.window_revision_id.clone(),
            window_registry_digest: active_wave.window_registry_digest,
            window: admitted_window,
            issued_at_secs: req.now_secs,
            not_before_secs: effective_start_secs,
            not_after_secs,
        })
    }
}
struct CampaignStructuralDigestInput<'a> {
    tenant_id: &'a TenantId,
    campaign_id: &'a str,
    revision: u64,
    catalog_snapshot_id: &'a str,
    artifact_ids: &'a BTreeSet<String>,
    content_digest: Sha256Digest,
    recovery_plan: &'a RecoveryPlan,
    strict_stop: bool,
    rings: &'a [CampaignRing],
}

fn compute_campaign_structural_digest(
    input: &CampaignStructuralDigestInput<'_>,
) -> Result<Sha256Digest, PatchError> {
    let CampaignStructuralDigestInput {
        tenant_id,
        campaign_id,
        revision,
        catalog_snapshot_id,
        artifact_ids,
        content_digest,
        recovery_plan,
        strict_stop,
        rings,
    } = *input;
    let mut hasher = Sha256DomainHasher::try_new(DOMAIN_PATCH_CAMPAIGN_STRUCTURE_SHA256_TAG)?;

    let mut recovery_obj = BTreeMap::new();
    recovery_obj.insert(
        String::from("class"),
        JsonValue::String(recovery_plan.class.as_str().to_owned()),
    );
    recovery_obj.insert(
        String::from("mechanism"),
        JsonValue::String(recovery_plan.mechanism.as_str().to_owned()),
    );
    recovery_obj.insert(
        String::from("support_profile_id"),
        JsonValue::String(recovery_plan.support_profile_id.clone()),
    );
    recovery_obj.insert(
        String::from("max_fixture_age_secs"),
        recovery_plan
            .max_fixture_age_secs
            .map_or(JsonValue::Null, |v| JsonValue::String(v.to_string())),
    );
    recovery_obj.insert(
        String::from("uninstall_window_expires_at_secs"),
        recovery_plan
            .uninstall_window_expires_at_secs
            .map_or(JsonValue::Null, |v| JsonValue::String(v.to_string())),
    );
    recovery_obj.insert(
        String::from("operator_instructions"),
        JsonValue::String(recovery_plan.operator_instructions.clone()),
    );
    recovery_obj.insert(
        String::from("reversal_fixture"),
        match &recovery_plan.reversal_fixture {
            None => JsonValue::Null,
            Some(verified) => {
                let att = verified.attestation();
                let mut fobj = BTreeMap::new();
                fobj.insert(
                    String::from("fixture_id"),
                    JsonValue::String(att.fixture_id.clone()),
                );
                fobj.insert(
                    String::from("fixture_digest"),
                    JsonValue::String(att.fixture_digest.to_hex()),
                );
                fobj.insert(
                    String::from("content_digest"),
                    JsonValue::String(att.content_digest.to_hex()),
                );
                fobj.insert(
                    String::from("mechanism"),
                    JsonValue::String(att.mechanism.as_str().to_owned()),
                );
                fobj.insert(
                    String::from("support_profile_id"),
                    JsonValue::String(att.support_profile_id.clone()),
                );
                fobj.insert(
                    String::from("signer_id"),
                    JsonValue::String(att.signer_id.as_str().to_owned()),
                );
                fobj.insert(
                    String::from("verified_at_secs"),
                    JsonValue::String(att.verified_at_secs.to_string()),
                );
                JsonValue::Object(fobj)
            }
        },
    );

    let mut header = BTreeMap::new();
    header.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.campaign-structure.v1")),
    );
    header.insert(
        String::from("tenant_id"),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    header.insert(
        String::from("campaign_id"),
        JsonValue::String(campaign_id.to_owned()),
    );
    header.insert(
        String::from("revision"),
        JsonValue::String(revision.to_string()),
    );
    header.insert(
        String::from("catalog_snapshot_id"),
        JsonValue::String(catalog_snapshot_id.to_owned()),
    );
    header.insert(
        String::from("content_digest"),
        JsonValue::String(content_digest.to_hex()),
    );
    header.insert(String::from("strict_stop"), JsonValue::Bool(strict_stop));
    header.insert(
        String::from("artifact_count"),
        JsonValue::String(artifact_ids.len().to_string()),
    );
    header.insert(
        String::from("ring_count"),
        JsonValue::String(rings.len().to_string()),
    );
    header.insert(
        String::from("recovery_plan"),
        JsonValue::Object(recovery_obj),
    );
    update_mcj1_chunk(&mut hasher, header)?;

    for artifact_id in artifact_ids {
        update_len_prefixed_chunk(&mut hasher, artifact_id.as_bytes())?;
    }

    for ring in rings {
        let gp = &ring.gate_policy;
        let mut ring_header = BTreeMap::new();
        ring_header.insert(
            String::from("ring_index"),
            JsonValue::String(ring.ring_index.to_string()),
        );
        ring_header.insert(String::from("name"), JsonValue::String(ring.name.clone()));
        ring_header.insert(
            String::from("wave_count"),
            JsonValue::String(ring.waves.len().to_string()),
        );
        ring_header.insert(
            String::from("min_success_numerator"),
            JsonValue::String(gp.min_success_rate.numerator.to_string()),
        );
        ring_header.insert(
            String::from("min_success_denominator"),
            JsonValue::String(gp.min_success_rate.denominator.to_string()),
        );
        ring_header.insert(
            String::from("max_failure_numerator"),
            gp.max_failure_rate.map_or(JsonValue::Null, |r| {
                JsonValue::String(r.numerator.to_string())
            }),
        );
        ring_header.insert(
            String::from("max_failure_denominator"),
            gp.max_failure_rate.map_or(JsonValue::Null, |r| {
                JsonValue::String(r.denominator.to_string())
            }),
        );
        ring_header.insert(
            String::from("minimum_sample"),
            JsonValue::String(gp.minimum_sample.to_string()),
        );
        ring_header.insert(
            String::from("required_soak_secs"),
            JsonValue::String(gp.required_soak_secs.to_string()),
        );
        ring_header.insert(
            String::from("max_evaluation_gap_secs"),
            JsonValue::String(gp.max_evaluation_gap_secs.to_string()),
        );
        ring_header.insert(
            String::from("default_signal_max_age_secs"),
            JsonValue::String(gp.default_signal_max_age_secs.to_string()),
        );
        ring_header.insert(
            String::from("required_signal_count"),
            JsonValue::String(gp.required_signals.len().to_string()),
        );
        update_mcj1_chunk(&mut hasher, ring_header)?;

        for req_sig in &gp.required_signals {
            let mut sig_obj = BTreeMap::new();
            sig_obj.insert(
                String::from("signal_id"),
                JsonValue::String(req_sig.signal_id.clone()),
            );
            sig_obj.insert(
                String::from("max_age_secs"),
                JsonValue::String(req_sig.max_age_secs.to_string()),
            );
            update_mcj1_chunk(&mut hasher, sig_obj)?;
        }

        for wave in &ring.waves {
            let mut wave_obj = BTreeMap::new();
            wave_obj.insert(
                String::from("wave_index"),
                JsonValue::String(wave.wave_index.to_string()),
            );
            wave_obj.insert(
                String::from("cohort_digest"),
                JsonValue::String(wave.cohort_digest.to_hex()),
            );
            wave_obj.insert(
                String::from("window_revision_id"),
                JsonValue::String(wave.window_revision_id.clone()),
            );
            wave_obj.insert(
                String::from("window_registry_digest"),
                JsonValue::String(wave.window_registry_digest.to_hex()),
            );
            update_mcj1_chunk(&mut hasher, wave_obj)?;
        }
    }

    Ok(hasher.try_finalize()?)
}

/// Evaluate whether `summary` breaches `policy.max_failure_rate` under either the full-cohort
/// ratio (always active on non-empty cohorts) or the completed-sample ratio (active once
/// `summary.completed_sample >= policy.minimum_sample`).
pub(super) fn failure_threshold_breached(summary: CohortSummary, policy: &GatePolicy) -> bool {
    let Some(max_fail) = policy.max_failure_rate else {
        return false;
    };
    if summary.denominator == 0 {
        return false;
    }
    let full_breached = u128::from(summary.total_failures) * u128::from(max_fail.denominator)
        > u128::from(max_fail.numerator) * u128::from(summary.denominator);
    let sample_breached = summary.completed_sample >= policy.minimum_sample
        && u128::from(summary.total_failures) * u128::from(max_fail.denominator)
            > u128::from(max_fail.numerator) * u128::from(summary.completed_sample);
    full_breached || sample_breached
}

fn add_cohort_counts(a: CohortCounts, b: CohortCounts) -> Result<CohortCounts, PatchError> {
    let add = |x: u32, y: u32| -> Result<u32, PatchError> {
        x.checked_add(y).ok_or(PatchError::InvalidField {
            field: "pinned_cohort",
        })
    };
    Ok(CohortCounts {
        verified_succeeded: add(a.verified_succeeded, b.verified_succeeded)?,
        failed_terminal: add(a.failed_terminal, b.failed_terminal)?,
        recovered_after_failure: add(a.recovered_after_failure, b.recovered_after_failure)?,
        offline: add(a.offline, b.offline)?,
        skipped: add(a.skipped, b.skipped)?,
        pending: add(a.pending, b.pending)?,
        reboot_pending: add(a.reboot_pending, b.reboot_pending)?,
        unknown: add(a.unknown, b.unknown)?,
    })
}

//! Two-phase anchor-first coordinator and local floor-intent store contract.

use core::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{AnchorAckRecord, AnchorAckState, FloorCheckpoint, PendingAdvance};
use munio_kernel::trust::{AdvanceOutcome, RestoreDecision, commit_advance, evaluate_trust_floor};

use super::nonce::{CsprngNonceProvider, NonceProvider, NonceTracker, OsRngNonceProvider};
#[cfg(doc)]
use super::nonce::{DEFAULT_MAX_TRACKED_NONCES, MAX_TRACKED_NONCES_CEILING};
use super::transport_client::{
    AnchorPinScope, SigningEpochFloorScope, SigningEpochFloorStore, map_transport_to_anchor_error,
};
#[cfg(doc)]
use super::verify::AnchorCryptoPolicy;
use super::verify::{AnchorVerifier, CheckpointTrustPolicy};
use super::{AnchorTransport, AnchorTransportError, RestoreReplayEvidence};
use crate::error::TrustAnchorError;
use crate::model::{
    AnchorHeadPayload, AnchorId, AnchorNonce, AnchoredFloorRecord, GENESIS_PREV_DIGEST,
    IssuedAnchorChallenge, SignedCheckpointEntry, SignedFreshHead,
};
#[cfg(doc)]
use munio_kernel::trust::AssertedReplayChain;

pub(super) struct AnchoredHeadBounds<'a> {
    pub(super) expected_tenant: &'a TenantId,
    pub(super) head_anchor_id: AnchorId,
    pub(super) latest_sequence: u64,
    pub(super) earliest_retained_sequence: u64,
    pub(super) latest_checkpoint_digest: &'a Sha512Digest,
}

pub(super) struct LiveRestoreQuery<'a> {
    pub(super) expected_tenant: &'a TenantId,
    pub(super) backup_tenant: &'a TenantId,
    pub(super) backup_epoch: u64,
    pub(super) backup_digest: &'a Sha512Digest,
    pub(super) local_epoch: u64,
}

/// Typed input bundle for [`AnchorVerifier::evaluate_restore_admission`] and
/// [`AnchorVerifier::to_restore_anchor_read`].
pub struct RestoreAdmissionInput<'a> {
    /// Single-use freshness challenge binding the expected tenant and nonce to `head_result`.
    pub challenge: IssuedAnchorChallenge,
    /// Checkpoint policy coordinate scope `(trust_root_id, role_id)` used to enforce and ratchet
    /// durable per-tenant signing-epoch floors and persisted anchor-identity pins.
    pub anchor_pin_scope: AnchorPinScope,
    /// Durable client signing-epoch floor and anchor-pin store enforced fail-closed during
    /// fresh-head verification.
    pub signing_epoch_floor_store: &'a dyn SigningEpochFloorStore,
    /// Tenant identifier embedded in the backup archive.
    pub backup_tenant: &'a TenantId,
    /// Monotonic checkpoint epoch of the backup archive.
    pub backup_epoch: u64,
    /// Checkpoint digest recorded in the backup archive.
    pub backup_digest: &'a Sha512Digest,
    /// Current local floor epoch before restore.
    pub local_epoch: u64,
    /// Raw transport outcome of querying the independent freshness anchor head.
    pub head_result: Result<SignedFreshHead, AnchorTransportError>,
    /// Typed replay evidence covering `backup_epoch..=anchor_epoch` or a compaction boundary.
    pub replay_evidence: RestoreReplayEvidence<'a>,
}

impl fmt::Debug for RestoreAdmissionInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreAdmissionInput")
            .field("challenge", &self.challenge)
            .field("anchor_pin_scope", &self.anchor_pin_scope)
            .field("backup_tenant", &self.backup_tenant)
            .field("backup_epoch", &self.backup_epoch)
            .field("backup_digest", &self.backup_digest)
            .field("local_epoch", &self.local_epoch)
            .field("head_result", &self.head_result)
            .field("replay_evidence", &self.replay_evidence)
            .finish_non_exhaustive()
    }
}

/// Typed audited outcome of [`AnchorFirstCoordinator::recover_superseded_pending_intent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingIntentRecoveryOutcome {
    /// No pending advance intent existed for the tenant.
    NoPendingIntent,
    /// The pending intent was cleared because BOTH the committed local floor and a
    /// cryptographically verified fresh anchor head strictly exceed the pending sequence
    /// (`anchor_latest_sequence >= local_floor_epoch > superseded_sequence`).
    ClearedSuperseded {
        /// Sequence number of the cleared obsolete pending intent.
        superseded_sequence: u64,
        /// Committed local floor epoch strictly exceeding `superseded_sequence`.
        local_floor_epoch: u64,
        /// Cryptographically verified fresh anchor head sequence (`>= local_floor_epoch`).
        anchor_latest_sequence: u64,
    },
    /// The pending intent was cleared because a cryptographically verified fresh anchor head
    /// strictly exceeds the pending sequence AND the anchor confirmed compaction past
    /// `superseded_sequence`, corroborated by a cryptographically verified checkpoint entry at
    /// `earliest_retained`.
    ClearedCompacted {
        /// Sequence number of the cleared obsolete pending intent.
        superseded_sequence: u64,
        /// Earliest sequence retained by the compacted anchor log (`> superseded_sequence`).
        earliest_retained: u64,
        /// Cryptographically verified fresh anchor head sequence (`>= earliest_retained`).
        anchor_latest_sequence: u64,
    },
    /// The pending intent was cleared because a cryptographically verified fresh anchor head
    /// strictly exceeds `anchored_sequence` AND the anchor's signed checkpoint at
    /// `anchored_sequence` matches the pending record identically (confirming the pending advance
    /// was already anchored before a concurrent writer moved the anchor ahead).
    ClearedAnchoredAhead {
        /// Sequence number of the cleared pending intent that was already anchored.
        anchored_sequence: u64,
        /// Cryptographically verified fresh anchor head sequence (`> anchored_sequence`).
        anchor_latest_sequence: u64,
    },
    /// The pending intent was cleared because a cryptographically verified fresh anchor head
    /// strictly exceeds `superseded_sequence` AND the anchor's signed checkpoint at
    /// `superseded_sequence` records a different checkpoint (proving the pending intent lost the
    /// sequence race and can never commit).
    ClearedConflicting {
        /// Sequence number of the cleared conflicting pending intent.
        superseded_sequence: u64,
        /// Cryptographically verified fresh anchor head sequence (`> superseded_sequence`).
        anchor_latest_sequence: u64,
    },
}

/// Decoupled local-store intent port used by [`AnchorFirstCoordinator`] so `munio-trust-anchor`
/// never depends on `munio-store-local` or `munio-store-pg` (planned).
pub trait LocalFloorIntentStore {
    /// Storage-adapter error type.
    type Error;

    /// Read the currently committed local floor checkpoint for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the local store cannot be read.
    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error>;

    /// Durably record a pending advance intent BEFORE contacting the independent freshness anchor.
    ///
    /// [`AnchorFirstCoordinator`] checks [`Self::pending_intent`] and refuses to start a new
    /// advance while an unresolved intent exists; implementations SHOULD also reject silent
    /// replacement of an unresolved intent as defense-in-depth.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the pending intent cannot be durably written.
    fn record_pending_intent(
        &mut self,
        record: &AnchoredFloorRecord,
        pending: &PendingAdvance,
    ) -> Result<(), Self::Error>;

    /// Load an uncompleted pending advance intent for `tenant_id`, if any.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the local store cannot be read.
    fn pending_intent(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<(AnchoredFloorRecord, PendingAdvance)>, Self::Error>;

    /// Commit the local compare-and-advance floor transition ONLY after a verified anchor
    /// acknowledgement has been accepted by [`commit_advance`].
    ///
    /// Implementations MUST enforce compare-and-swap against `expected_prior` and strict
    /// monotonicity so stale or reordered commits can never regress local floor state.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the local commit or compare-and-swap check fails.
    fn commit_anchored_advance(
        &mut self,
        expected_prior: Option<&FloorCheckpoint>,
        checkpoint: FloorCheckpoint,
        verified_ack: &AnchorAckRecord,
    ) -> Result<(), Self::Error>;

    /// Clear a resolved pending intent after local commit or confirmed terminal conflict.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if clearing fails.
    fn clear_pending_intent(&mut self, tenant_id: &TenantId) -> Result<(), Self::Error>;

    /// Read the highest previously accepted `signing_key_set_epoch` persisted for `scope`, if any.
    ///
    /// [`AnchorFirstCoordinator`] enforces this persisted scoped ratchet as a supplementary lower
    /// bound alongside [`AnchorCryptoPolicy::min_signing_key_set_epoch`] across fresh heads,
    /// acknowledgements, and compaction rollover markers, scoping floors by
    /// `(anchor_id, tenant_id, trust_root_id, role_id)` so multi-anchor or multi-policy stores
    /// never bleed across trust boundaries.
    ///
    /// # Security Boundary
    ///
    /// This persisted ratchet **supplements** but does **not** replace an independently trusted
    /// [`AnchorCryptoPolicy::min_signing_key_set_epoch`] floor provisioned outside the
    /// rollbackable local store: rolling back the local store also rolls back this ratchet,
    /// whereas an independently provisioned policy floor cannot be regressed by local-store
    /// rollback.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the local store cannot be read.
    fn min_signing_key_set_epoch(
        &self,
        scope: &SigningEpochFloorScope,
    ) -> Result<Option<u64>, Self::Error>;

    /// Atomically compare and durably ratchet (monotonically advance) the highest accepted
    /// `signing_key_set_epoch` for `scope` against the current durable floor.
    ///
    /// Implementations MUST perform the floor comparison and monotonic update atomically against
    /// the current durable floor for `scope`—even when `signing_key_set_epoch` equals a floor the
    /// caller previously observed—so a concurrent writer that advances the floor between a read
    /// and admission causes this method to fail closed. Equal-to-current and greater-than-current
    /// candidates are valid, and any floor advance MUST be persisted durably before returning
    /// `Ok(())`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if persistence fails or if `signing_key_set_epoch` is strictly below
    /// the current durable floor for `scope`.
    fn ratchet_min_signing_key_set_epoch(
        &mut self,
        scope: &SigningEpochFloorScope,
        signing_key_set_epoch: u64,
    ) -> Result<(), Self::Error>;

    /// Read the persisted first-use pinned [`AnchorId`] for `scope`, if one has been recorded.
    ///
    /// [`AnchorFirstCoordinator`] loads this persisted pin across restarts whenever
    /// `expected_anchor_id` was not configured up front (`bootstrap-first-use-discovery`), so a
    /// replacement coordinator sharing the same store refuses responses from any other anchor
    /// identity with [`TrustAnchorError::CoordinateMismatch`].
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the local store cannot be read.
    fn load_pinned_anchor_id(
        &self,
        scope: &AnchorPinScope,
    ) -> Result<Option<AnchorId>, Self::Error>;

    /// Durably persist `anchor_id` as the pinned authority identity for `scope`, or verify that
    /// an already-persisted pin matches `anchor_id`.
    ///
    /// Implementations MUST fail closed if `scope` is already pinned to a different [`AnchorId`]
    /// and persist the new pin durably before returning `Ok(())`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if `scope` is already pinned to a different [`AnchorId`] or if
    /// persistence fails.
    fn pin_or_verify_anchor_id(
        &mut self,
        scope: &AnchorPinScope,
        anchor_id: AnchorId,
    ) -> Result<(), Self::Error>;
}

/// Error returned by [`AnchorFirstCoordinator`] when pre-checks or local persistence fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorError<E> {
    /// Pure kernel trust-floor admission refused the candidate transition before anchor submission.
    FloorAdmissionDenied(munio_kernel::KernelError),
    /// Anchor protocol or cryptographic pre-check failed (any pending intent was retained unless
    /// non-commitment was cryptographically proven).
    Anchor(TrustAnchorError),
    /// The anchor rejected the pending advance and authenticated evidence proved the pending
    /// checkpoint was NOT committed, so the local pending intent was safely cleared.
    AnchorRejectedCleared(TrustAnchorError),
    /// Local intent or floor persistence failed.
    LocalStore(E),
}

impl<E: fmt::Display> fmt::Display for CoordinatorError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FloorAdmissionDenied(err) => write!(f, "trust-floor admission denied: {err}"),
            Self::Anchor(err) => write!(f, "anchor coordinator error: {err}"),
            Self::AnchorRejectedCleared(err) => {
                write!(
                    f,
                    "anchor coordinator rejected and cleared pending intent: {err}"
                )
            }
            Self::LocalStore(err) => write!(f, "local floor intent store error: {err}"),
        }
    }
}

pub(super) enum RejectionResolution {
    ProvenNotCommitted,
    ProvenCommitted(AnchorAckRecord),
    Unresolved,
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for CoordinatorError<E> {}

pub(super) fn validate_candidate_against_head(
    record: &AnchoredFloorRecord,
    head: &AnchorHeadPayload,
    allow_same_sequence_conflict: bool,
) -> Result<(), (TrustAnchorError, bool)> {
    match head {
        AnchorHeadPayload::Empty { .. } => {
            if record.sequence != 1 {
                return Err((
                    TrustAnchorError::SequenceJump {
                        expected: 1,
                        candidate: record.sequence,
                    },
                    false,
                ));
            }
            if record.prev_checkpoint_digest != GENESIS_PREV_DIGEST {
                return Err((
                    TrustAnchorError::ChainBroken {
                        sequence: record.sequence,
                    },
                    true,
                ));
            }
            Ok(())
        }
        AnchorHeadPayload::Anchored {
            trust_root_id,
            role_id,
            latest_sequence,
            latest_checkpoint_digest,
            latest_floors,
            latest_key_set_epoch,
            ..
        } => match record.sequence.cmp(latest_sequence) {
            std::cmp::Ordering::Less => Err((
                TrustAnchorError::SequenceRegression {
                    current: *latest_sequence,
                    candidate: record.sequence,
                },
                false,
            )),
            std::cmp::Ordering::Equal => {
                if !allow_same_sequence_conflict
                    && !crate::authority::is_monotonic_successor(
                        *latest_floors,
                        *latest_key_set_epoch,
                        record.floors,
                        record.key_set_epoch,
                    )
                {
                    return Err((
                        TrustAnchorError::SequenceRegression {
                            current: *latest_sequence,
                            candidate: record.sequence,
                        },
                        false,
                    ));
                }
                Ok(())
            }
            std::cmp::Ordering::Greater => {
                let expected = latest_sequence
                    .checked_add(1)
                    .ok_or((TrustAnchorError::EpochExhausted, true))?;
                if expected == u64::MAX {
                    return Err((TrustAnchorError::EpochExhausted, true));
                }
                if record.sequence != expected {
                    return Err((
                        TrustAnchorError::SequenceJump {
                            expected,
                            candidate: record.sequence,
                        },
                        false,
                    ));
                }
                if record.trust_root_id != *trust_root_id || record.role_id != *role_id {
                    return Err((TrustAnchorError::CoordinateMismatch, true));
                }
                if record.prev_checkpoint_digest != *latest_checkpoint_digest {
                    return Err((
                        TrustAnchorError::ChainBroken {
                            sequence: record.sequence,
                        },
                        true,
                    ));
                }
                if !crate::authority::is_monotonic_successor(
                    *latest_floors,
                    *latest_key_set_epoch,
                    record.floors,
                    record.key_set_epoch,
                ) {
                    return Err((
                        TrustAnchorError::SequenceRegression {
                            current: *latest_sequence,
                            candidate: record.sequence,
                        },
                        true,
                    ));
                }
                Ok(())
            }
        },
    }
}

pub(super) fn check_anchor_id_slot(
    slot: Option<AnchorId>,
    anchor_id: AnchorId,
) -> Result<(), TrustAnchorError> {
    match slot {
        Some(expected) if expected != anchor_id => Err(TrustAnchorError::CoordinateMismatch),
        Some(_) | None => Ok(()),
    }
}

pub(super) fn pin_or_verify_anchor_id_slot(
    slot: &mut Option<AnchorId>,
    anchor_id: AnchorId,
) -> Result<(), TrustAnchorError> {
    check_anchor_id_slot(*slot, anchor_id)?;
    if slot.is_none() {
        *slot = Some(anchor_id);
    }
    Ok(())
}

pub(super) fn enforce_persisted_signing_epoch<L: LocalFloorIntentStore>(
    local: &L,
    scope: &SigningEpochFloorScope,
    signing_key_set_epoch: u64,
) -> Result<(), CoordinatorError<L::Error>> {
    let persisted = local
        .min_signing_key_set_epoch(scope)
        .map_err(CoordinatorError::LocalStore)?;
    if let Some(min_epoch) = persisted
        && signing_key_set_epoch < min_epoch
    {
        return Err(CoordinatorError::Anchor(
            TrustAnchorError::VerificationFailed(
                "signing_key_set_epoch regressed below persisted tenant signing-epoch floor",
            ),
        ));
    }
    Ok(())
}

pub(super) fn ratchet_persisted_signing_epoch<L: LocalFloorIntentStore>(
    local: &mut L,
    scope: &SigningEpochFloorScope,
    signing_key_set_epoch: u64,
) -> Result<(), CoordinatorError<L::Error>> {
    local
        .ratchet_min_signing_key_set_epoch(scope, signing_key_set_epoch)
        .map_err(CoordinatorError::LocalStore)
}

pub(super) fn enforce_and_ratchet_signing_epoch<L: LocalFloorIntentStore>(
    local: &mut L,
    scope: &SigningEpochFloorScope,
    signing_key_set_epoch: u64,
) -> Result<(), CoordinatorError<L::Error>> {
    enforce_persisted_signing_epoch(local, scope, signing_key_set_epoch)?;
    ratchet_persisted_signing_epoch(local, scope, signing_key_set_epoch)
}

/// Two-phase anchor-first coordinator enforcing the non-negotiable write order:
/// `evaluate_trust_floor` -> `record_pending_intent` -> `anchor.append_checkpoint` ->
/// `verify_ack` -> `commit_advance` -> `local.commit_anchored_advance`.
pub struct AnchorFirstCoordinator<'a, T: AnchorTransport, N: NonceProvider> {
    pub(super) transport: &'a mut T,
    verifier: AnchorVerifier<'a>,
    nonces: N,
    pub(super) nonce_tracker: NonceTracker,
    pub(super) pinned_anchor_id: Option<AnchorId>,
}

impl<'a, T: AnchorTransport, N: NonceProvider> AnchorFirstCoordinator<'a, T, N> {
    /// Test-only constructor over an arbitrary [`NonceProvider`] with strict lifetime nonce quota
    /// ([`DEFAULT_MAX_TRACKED_NONCES`]).
    ///
    /// Available only under `cfg(test)` or the dev-only `test-support` feature. Production callers
    /// MUST use [`Self::with_os_rng`] or [`Self::new`] with a vetted [`CsprngNonceProvider`].
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn new_with_test_nonce_provider(
        transport: &'a mut T,
        verifier: AnchorVerifier<'a>,
        nonces: N,
    ) -> Self {
        let pinned_anchor_id = verifier.policy.expected_anchor_id;
        Self {
            transport,
            verifier,
            nonces,
            nonce_tracker: NonceTracker::new(),
            pinned_anchor_id,
        }
    }

    const fn coordinator_trust_coords(&self) -> (u64, u64) {
        match self.verifier.policy.checkpoint_trust_policy {
            Some(CheckpointTrustPolicy::Pinned(binding)) => {
                (binding.trust_root_id, binding.role_id)
            }
            Some(CheckpointTrustPolicy::ConsistentChainOnly) | None => (0, 0),
        }
    }

    const fn anchor_pin_scope(&self) -> AnchorPinScope {
        let (trust_root_id, role_id) = self.coordinator_trust_coords();
        AnchorPinScope {
            trust_root_id,
            role_id,
        }
    }

    fn signing_epoch_scope(
        &self,
        anchor_id: AnchorId,
        tenant_id: &TenantId,
    ) -> SigningEpochFloorScope {
        let (trust_root_id, role_id) = self.coordinator_trust_coords();
        SigningEpochFloorScope {
            anchor_id,
            tenant_id: tenant_id.clone(),
            trust_root_id,
            role_id,
        }
    }

    fn check_anchor_id_against_pin<L: LocalFloorIntentStore>(
        &self,
        local: &L,
        anchor_id: AnchorId,
    ) -> Result<(), CoordinatorError<L::Error>> {
        check_anchor_id_slot(self.pinned_anchor_id, anchor_id).map_err(CoordinatorError::Anchor)?;
        if self.pinned_anchor_id.is_none()
            && let Some(persisted) = local
                .load_pinned_anchor_id(&self.anchor_pin_scope())
                .map_err(CoordinatorError::LocalStore)?
            && persisted != anchor_id
        {
            return Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch,
            ));
        }
        Ok(())
    }

    pub(super) fn persist_and_pin_anchor_id<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        anchor_id: AnchorId,
    ) -> Result<(), CoordinatorError<L::Error>> {
        self.check_anchor_id_against_pin(local, anchor_id)?;
        if self.pinned_anchor_id.is_none() {
            local
                .pin_or_verify_anchor_id(&self.anchor_pin_scope(), anchor_id)
                .map_err(CoordinatorError::LocalStore)?;
            pin_or_verify_anchor_id_slot(&mut self.pinned_anchor_id, anchor_id)
                .map_err(CoordinatorError::Anchor)?;
        }
        Ok(())
    }

    /// Admit a verified head's `(anchor_id, signing_key_set_epoch)` atomically with respect to
    /// first-use pinning: verifies compatibility with any already-pinned or durably persisted
    /// anchor identity before enforcing and ratcheting the persisted scoped signing-epoch floor,
    /// and persists/commits a previously unpinned anchor identity ONLY after the signing-epoch
    /// check and ratchet succeed.
    fn admit_head_anchor_and_signing_epoch<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        tenant_id: &TenantId,
        anchor_id: AnchorId,
        signing_key_set_epoch: u64,
    ) -> Result<(), CoordinatorError<L::Error>> {
        self.check_anchor_id_against_pin(local, anchor_id)?;
        let scope = self.signing_epoch_scope(anchor_id, tenant_id);
        enforce_and_ratchet_signing_epoch(local, &scope, signing_key_set_epoch)?;
        self.persist_and_pin_anchor_id(local, anchor_id)?;
        Ok(())
    }

    /// Configure the maximum number of challenge nonces retained for in-process deduplication
    /// (evicting the oldest entry under CSPRNG sliding-window mode, or failing closed with
    /// [`TrustAnchorError::NonceQuotaExhausted`] under strict lifetime tracking).
    ///
    /// Previously issued nonces are never silently evicted for arbitrary [`NonceProvider`]
    /// implementations (`new_with_test_nonce_provider`). Vetted [`CsprngNonceProvider`]
    /// constructors (`new`, `new_allow_first_use_discovery`, `with_os_rng`,
    /// `with_os_rng_allow_first_use_discovery`) default to bounded sliding-window deduplication
    /// and also support explicit rotation via [`Self::rotate_csprng_nonce_tracker`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `max_tracked_nonces == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`].
    pub fn with_max_tracked_nonces(
        mut self,
        max_tracked_nonces: usize,
    ) -> Result<Self, TrustAnchorError> {
        self.nonce_tracker.set_max_tracked(max_tracked_nonces)?;
        Ok(self)
    }

    pub(super) fn next_unique_nonce(&mut self) -> Result<AnchorNonce, TrustAnchorError> {
        let nonce = self.nonces.next_nonce()?;
        self.nonce_tracker.record(nonce)?;
        Ok(nonce)
    }

    /// Perform live, nonce-owned epoch-fenced restore admission against the independent freshness
    /// anchor while enforcing and ratcheting the persisted scoped signing-epoch floor and
    /// first-use anchor identity pin in `local`.
    ///
    /// Generates a fresh unique challenge nonce internally, queries the anchor head, enforces
    /// `signing_key_set_epoch >= local.min_signing_key_set_epoch(&scope)` (failing closed as
    /// [`RestoreDecision::Refused`] on any signing-epoch regression or persisted anchor-identity
    /// mismatch, and ratcheting `local` upward on valid verified heads), fetches the contiguous
    /// replay chain when `0 < backup_epoch <= anchor_epoch` (mapping
    /// [`TrustAnchorError::HistoryCompacted`] cleanly to [`AssertedReplayChain::Incomplete`]),
    /// and evaluates [`munio_kernel::trust::restore_admission`].
    ///
    /// # Errors
    ///
    /// Returns [`CoordinatorError::Anchor`] if nonce generation fails, the nonce provider repeats
    /// a challenge, or the tracked nonce capacity is reached, or [`CoordinatorError::LocalStore`]
    /// if reading or persisting the anchor-identity pin or scoped signing-epoch floor fails.
    /// Transport and cryptographic verification failures fail closed as
    /// [`RestoreDecision::Refused`].
    pub fn evaluate_restore_admission_live<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        expected_tenant: &TenantId,
        backup_tenant: &TenantId,
        backup_epoch: u64,
        backup_digest: &Sha512Digest,
        local_epoch: u64,
    ) -> Result<RestoreDecision, CoordinatorError<L::Error>> {
        let pin_scope = self.anchor_pin_scope();
        let (trust_root_id, role_id) = self.coordinator_trust_coords();
        let persisted_pin = if self.pinned_anchor_id.is_none() {
            local
                .load_pinned_anchor_id(&pin_scope)
                .map_err(CoordinatorError::LocalStore)?
        } else {
            None
        };
        let challenge = IssuedAnchorChallenge::new_issued(
            expected_tenant.clone(),
            self.next_unique_nonce().map_err(CoordinatorError::Anchor)?,
        );
        let mut local_store_err: Option<L::Error> = None;
        let mut head_admission_guard = |head: &AnchorHeadPayload| {
            let anchor_id = head.anchor_id();
            let signing_key_set_epoch = head.signing_key_set_epoch();
            check_anchor_id_slot(self.pinned_anchor_id, anchor_id)?;
            check_anchor_id_slot(persisted_pin, anchor_id)?;
            let scope = SigningEpochFloorScope {
                anchor_id,
                tenant_id: expected_tenant.clone(),
                trust_root_id,
                role_id,
            };
            let persisted_floor = match local.min_signing_key_set_epoch(&scope) {
                Ok(floor) => floor,
                Err(err) => {
                    local_store_err = Some(err);
                    return Err(TrustAnchorError::VerificationFailed(
                        "failed to read persisted tenant signing-epoch floor",
                    ));
                }
            };
            if let Some(min_epoch) = persisted_floor
                && signing_key_set_epoch < min_epoch
            {
                return Err(TrustAnchorError::VerificationFailed(
                    "signing_key_set_epoch regressed below persisted tenant signing-epoch floor",
                ));
            }
            if let Err(err) = local.ratchet_min_signing_key_set_epoch(&scope, signing_key_set_epoch)
            {
                local_store_err = Some(err);
                return Err(TrustAnchorError::VerificationFailed(
                    "failed to persist ratcheted tenant signing-epoch floor",
                ));
            }
            if self.pinned_anchor_id.is_none() {
                if let Err(err) = local.pin_or_verify_anchor_id(&pin_scope, anchor_id) {
                    local_store_err = Some(err);
                    return Err(TrustAnchorError::VerificationFailed(
                        "failed to persist first-use anchor identity pin",
                    ));
                }
                pin_or_verify_anchor_id_slot(&mut self.pinned_anchor_id, anchor_id)?;
            }
            Ok(())
        };
        let decision = self.verifier.evaluate_restore_admission_from_transport(
            self.transport,
            challenge,
            &LiveRestoreQuery {
                expected_tenant,
                backup_tenant,
                backup_epoch,
                backup_digest,
                local_epoch,
            },
            &mut head_admission_guard,
        );
        if let Some(err) = local_store_err {
            return Err(CoordinatorError::LocalStore(err));
        }
        Ok(decision)
    }

    /// Execute the full 4-step anchor-first floor advance protocol for `record`.
    ///
    /// Guarantees that `local.commit_anchored_advance` is NEVER called unless the independent
    /// anchor returned a cryptographically verified acknowledgement matching every field of
    /// `PendingAdvance`, that an unresolved pending intent for `record.tenant_id` is never
    /// silently overwritten, and that [`AdvanceOutcome::Committed`] is returned ONLY after local
    /// commit succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`CoordinatorError`] if an unresolved pending intent already exists for the tenant,
    /// kernel floor evaluation refuses `record`, nonce generation fails or hits capacity/replay,
    /// anchor verification or protocol checks fail, local pending intent persistence fails, or
    /// local commit after verified acknowledgement fails.
    pub fn advance_floor<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        record: AnchoredFloorRecord,
    ) -> Result<AdvanceOutcome, CoordinatorError<L::Error>> {
        if local
            .pending_intent(&record.tenant_id)
            .map_err(CoordinatorError::LocalStore)?
            .is_some()
        {
            return Err(CoordinatorError::Anchor(TrustAnchorError::InvalidInput(
                "unresolved pending advance intent exists for tenant",
            )));
        }

        // Enforce the client verifier's pinned trust-coordinate and key-set-epoch policy before
        // contacting the anchor or persisting any local pending intent so a stricter client never
        // writes an un-verifiable record to a permissive authority.
        self.verifier
            .validate_candidate_policy(record.trust_root_id, record.role_id, record.key_set_epoch)
            .map_err(CoordinatorError::Anchor)?;

        let current = local
            .current_floor(&record.tenant_id)
            .map_err(CoordinatorError::LocalStore)?;
        let candidate_cp = record.to_floor_checkpoint();
        // Always enforce local monotonicity before contacting the anchor or persisting a pending
        // intent so an unreachable anchor can never queue a stale or regressing candidate.
        evaluate_trust_floor(current.as_ref(), None, &candidate_cp)
            .map_err(CoordinatorError::FloorAdmissionDenied)?;

        let head_challenge = IssuedAnchorChallenge::new_issued(
            record.tenant_id.clone(),
            self.next_unique_nonce().map_err(CoordinatorError::Anchor)?,
        );
        let verified_head = match self
            .transport
            .read_fresh_head(head_challenge.tenant_id(), head_challenge.nonce())
        {
            Ok(signed_head) => self
                .verifier
                .verify_fresh_head_signature_only(
                    &signed_head,
                    head_challenge.tenant_id(),
                    head_challenge.nonce(),
                )
                .map_err(CoordinatorError::Anchor)?,
            Err(
                AnchorTransportError::Unavailable(_)
                | AnchorTransportError::TimeoutUncertain(_)
                | AnchorTransportError::LockContention(_),
            ) => {
                // Anchor is unreachable or lock-contended: fail closed without mutating local
                // floor state so the caller can retry idempotently.
                let pending = record
                    .to_pending_advance()
                    .map_err(CoordinatorError::Anchor)?;
                local
                    .record_pending_intent(&record, &pending)
                    .map_err(CoordinatorError::LocalStore)?;
                return Ok(AdvanceOutcome::Pending);
            }
            Err(
                AnchorTransportError::PreCommitRejected(err) | AnchorTransportError::Protocol(err),
            ) => {
                return Err(CoordinatorError::Anchor(err));
            }
        };

        self.admit_head_anchor_and_signing_epoch(
            local,
            &record.tenant_id,
            verified_head.anchor_id(),
            verified_head.signing_key_set_epoch(),
        )?;

        let anchor_checkpoint = verified_head.to_floor_checkpoint();
        evaluate_trust_floor(current.as_ref(), anchor_checkpoint.as_ref(), &candidate_cp)
            .map_err(CoordinatorError::FloorAdmissionDenied)?;
        validate_candidate_against_head(&record, &verified_head, false)
            .map_err(|(err, _)| CoordinatorError::Anchor(err))?;

        let pending = record
            .to_pending_advance()
            .map_err(CoordinatorError::Anchor)?;
        local
            .record_pending_intent(&record, &pending)
            .map_err(CoordinatorError::LocalStore)?;

        self.submit_and_finalize(local, record, &pending, Some(&verified_head))
    }

    /// Retry a previously recorded pending intent idempotently after a crash or uncertain anchor
    /// timeout.
    ///
    /// Verifies that the stored `record` belongs to `tenant_id`, recomputes
    /// `record.to_pending_advance()` against the stored `pending` coordinate, and reads a fresh
    /// nonce-bound anchor head so stale intents below the current anchor head fail closed with
    /// [`TrustAnchorError::SequenceRegression`]. Returns `Ok(None)` if no pending intent exists
    /// for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CoordinatorError`] if reading or committing local store state fails, if the
    /// stored record and pending coordinate diverge, if the pending intent is now stale relative
    /// to either the committed local floor or the verified anchor head, or if anchor verification
    /// or protocol validation fails.
    pub fn retry_pending_advance<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        tenant_id: &TenantId,
    ) -> Result<Option<AdvanceOutcome>, CoordinatorError<L::Error>> {
        let Some((record, pending)) = local
            .pending_intent(tenant_id)
            .map_err(CoordinatorError::LocalStore)?
        else {
            return Ok(None);
        };
        let recomputed = record
            .to_pending_advance()
            .map_err(CoordinatorError::Anchor)?;
        if record.tenant_id != *tenant_id || recomputed != pending {
            return Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch,
            ));
        }
        let outcome = self.submit_and_finalize(local, record, &pending, None)?;
        Ok(Some(outcome))
    }

    /// Audited recovery for an obsolete pending advance intent that can no longer be resolved by
    /// [`Self::retry_pending_advance`] because one of the following holds:
    ///
    /// 1. Both the committed local floor AND a cryptographically verified fresh anchor head have
    ///    strictly moved past `record.sequence` (`anchor_latest_sequence >= local_floor_epoch >
    ///    record.sequence`), or
    /// 2. A cryptographically verified fresh anchor head has strictly moved past
    ///    `record.sequence`, the anchor reports [`TrustAnchorError::HistoryCompacted`] at
    ///    `record.sequence` with `earliest_retained > record.sequence`, AND `earliest_retained` is
    ///    corroborated by a cryptographically verified rollover marker and checkpoint entry at
    ///    `earliest_retained`, or
    /// 3. A cryptographically verified fresh anchor head has strictly moved past
    ///    `record.sequence` AND the anchor still retains a cryptographically verified checkpoint
    ///    entry at `record.sequence` (clearing as [`PendingIntentRecoveryOutcome::ClearedAnchoredAhead`]
    ///    if the retained checkpoint matches `record` identically, or
    ///    [`PendingIntentRecoveryOutcome::ClearedConflicting`] if another record won that
    ///    sequence).
    ///
    /// Never clears an uncertain or still-active pending intent: if the anchor is unreachable,
    /// empty, at or below `record.sequence`, or fails cryptographic verification of the retained
    /// entry or compaction boundary, this method fails closed without mutating `local`.
    ///
    /// # Errors
    ///
    /// Returns [`CoordinatorError`] if local state fails, stored `(record, pending)` diverges,
    /// fresh-head or checkpoint verification fails, or verified supersession/compaction
    /// preconditions are not met.
    pub fn recover_superseded_pending_intent<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        tenant_id: &TenantId,
    ) -> Result<PendingIntentRecoveryOutcome, CoordinatorError<L::Error>> {
        let Some((record, pending)) = local
            .pending_intent(tenant_id)
            .map_err(CoordinatorError::LocalStore)?
        else {
            return Ok(PendingIntentRecoveryOutcome::NoPendingIntent);
        };
        let recomputed = record
            .to_pending_advance()
            .map_err(CoordinatorError::Anchor)?;
        if record.tenant_id != *tenant_id || recomputed != pending {
            return Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch,
            ));
        }

        let head_nonce = self.next_unique_nonce().map_err(CoordinatorError::Anchor)?;
        let head_challenge = IssuedAnchorChallenge::new_issued(tenant_id.clone(), head_nonce);
        let signed_head = self
            .transport
            .read_fresh_head(head_challenge.tenant_id(), head_challenge.nonce())
            .map_err(map_transport_to_anchor_error)
            .map_err(CoordinatorError::Anchor)?;
        let verified_head = self
            .verifier
            .verify_fresh_head_signature_only(
                &signed_head,
                head_challenge.tenant_id(),
                head_challenge.nonce(),
            )
            .map_err(CoordinatorError::Anchor)?;
        self.admit_head_anchor_and_signing_epoch(
            local,
            tenant_id,
            verified_head.anchor_id(),
            verified_head.signing_key_set_epoch(),
        )?;
        let AnchorHeadPayload::Anchored {
            anchor_id: head_anchor_id,
            latest_sequence,
            latest_checkpoint_digest,
            earliest_retained_sequence,
            earliest_retained_checkpoint_digest,
            retired_head_digest,
            ..
        } = verified_head
        else {
            return Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "cannot abandon pending intent: anchor head is empty",
                ),
            ));
        };
        if latest_sequence <= record.sequence {
            return Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "cannot abandon pending intent: anchor head has not superseded pending sequence",
                ),
            ));
        }

        let current = local
            .current_floor(tenant_id)
            .map_err(CoordinatorError::LocalStore)?;
        if let Some(floor) = current
            && floor.epoch > record.sequence
        {
            if latest_sequence < floor.epoch {
                return Err(CoordinatorError::Anchor(
                    TrustAnchorError::VerificationFailed(
                        "cannot abandon pending intent: verified anchor head trails local floor",
                    ),
                ));
            }
            local
                .clear_pending_intent(tenant_id)
                .map_err(CoordinatorError::LocalStore)?;
            return Ok(PendingIntentRecoveryOutcome::ClearedSuperseded {
                superseded_sequence: record.sequence,
                local_floor_epoch: floor.epoch,
                anchor_latest_sequence: latest_sequence,
            });
        }

        let replay_limit = if record.sequence < earliest_retained_sequence {
            1
        } else {
            self.verifier
                .checked_replay_span(record.sequence, latest_sequence)
                .map_err(CoordinatorError::Anchor)?
        };
        match self
            .transport
            .replay_range(tenant_id, record.sequence, replay_limit)
        {
            Err(AnchorTransportError::Protocol(TrustAnchorError::HistoryCompacted {
                earliest_retained,
                requested,
            })) => {
                // Authenticate the compaction boundary cryptographically against BOTH the signed
                // fresh head's retention-boundary fields AND the co-signed rollover marker +
                // first retained checkpoint entry; never trust an unsigned `HistoryCompacted`
                // transport error alone. `record.to_pending_advance()` already proved
                // `record.sequence >= 1`, and `verify_fresh_head` already proved
                // `1 <= earliest_retained_sequence <= latest_sequence` and
                // `(earliest_retained_sequence == 1) == (retired_head_digest == GENESIS_PREV_DIGEST)`.
                if requested != record.sequence
                    || earliest_retained <= record.sequence
                    || earliest_retained != earliest_retained_sequence
                {
                    return Err(CoordinatorError::Anchor(
                        TrustAnchorError::VerificationFailed(
                            "cannot abandon pending intent: inconsistent compaction bounds",
                        ),
                    ));
                }
                let Some(marker) = self
                    .transport
                    .read_rollover_marker(tenant_id)
                    .map_err(map_transport_to_anchor_error)
                    .map_err(CoordinatorError::Anchor)?
                else {
                    return Err(CoordinatorError::Anchor(
                        TrustAnchorError::VerificationFailed(
                            "cannot abandon pending intent: missing signed rollover marker",
                        ),
                    ));
                };
                self.verifier
                    .verify_rollover_marker_signature_only(&marker, tenant_id)
                    .map_err(CoordinatorError::Anchor)?;
                if marker.payload.anchor_id != head_anchor_id
                    || marker.payload.first_retained_sequence != earliest_retained
                    || marker.payload.retired_head_digest != retired_head_digest
                {
                    return Err(CoordinatorError::Anchor(
                        TrustAnchorError::VerificationFailed(
                            "cannot abandon pending intent: signed rollover marker disagrees with fresh head retention boundary",
                        ),
                    ));
                }
                let rollover_scope = self.signing_epoch_scope(head_anchor_id, tenant_id);
                enforce_and_ratchet_signing_epoch(
                    local,
                    &rollover_scope,
                    marker.payload.signing_key_set_epoch,
                )?;
                let retained_entries = self
                    .transport
                    .replay_range(tenant_id, earliest_retained, 1)
                    .map_err(map_transport_to_anchor_error)
                    .map_err(CoordinatorError::Anchor)?;
                let Some(first_retained) = retained_entries.first() else {
                    return Err(CoordinatorError::Anchor(
                        TrustAnchorError::VerificationFailed(
                            "cannot abandon pending intent: missing signed checkpoint at earliest_retained",
                        ),
                    ));
                };
                if first_retained.anchor_id != head_anchor_id
                    || first_retained.record.tenant_id != *tenant_id
                    || first_retained.record.sequence != earliest_retained
                    || first_retained.record.trust_root_id
                        != marker.payload.retired_head_trust_root_id
                    || first_retained.record.role_id != marker.payload.retired_head_role_id
                    || first_retained.record.prev_checkpoint_digest
                        != marker.payload.retired_head_digest
                    || first_retained.checkpoint_digest != earliest_retained_checkpoint_digest
                    || !crate::authority::is_monotonic_successor(
                        marker.payload.retired_head_floors,
                        marker.payload.retired_head_key_set_epoch,
                        first_retained.record.floors,
                        first_retained.record.key_set_epoch,
                    )
                {
                    return Err(CoordinatorError::Anchor(
                        TrustAnchorError::VerificationFailed(
                            "cannot abandon pending intent: earliest_retained checkpoint coordinate mismatch",
                        ),
                    ));
                }
                self.verifier
                    .verify_checkpoint_entry(first_retained)
                    .map_err(CoordinatorError::Anchor)?;
                local
                    .clear_pending_intent(tenant_id)
                    .map_err(CoordinatorError::LocalStore)?;
                Ok(PendingIntentRecoveryOutcome::ClearedCompacted {
                    superseded_sequence: record.sequence,
                    earliest_retained,
                    anchor_latest_sequence: latest_sequence,
                })
            }
            Ok(mut entries) => {
                if record.sequence < earliest_retained_sequence {
                    return Err(CoordinatorError::Anchor(
                        TrustAnchorError::VerificationFailed(
                            "cannot abandon pending intent: anchor returned retained replay below fresh head earliest_retained",
                        ),
                    ));
                }
                entries.truncate(replay_limit);
                let existing = self
                    .verify_linked_replay_entries(
                        &entries,
                        tenant_id,
                        head_anchor_id,
                        record.sequence,
                        latest_sequence,
                        &latest_checkpoint_digest,
                    )
                    .map_err(CoordinatorError::Anchor)?;
                local
                    .clear_pending_intent(tenant_id)
                    .map_err(CoordinatorError::LocalStore)?;
                if existing.record == record {
                    Ok(PendingIntentRecoveryOutcome::ClearedAnchoredAhead {
                        anchored_sequence: record.sequence,
                        anchor_latest_sequence: latest_sequence,
                    })
                } else {
                    Ok(PendingIntentRecoveryOutcome::ClearedConflicting {
                        superseded_sequence: record.sequence,
                        anchor_latest_sequence: latest_sequence,
                    })
                }
            }
            Err(err) => Err(CoordinatorError::Anchor(map_transport_to_anchor_error(err))),
        }
    }

    fn verify_linked_replay_entries(
        &self,
        entries: &[SignedCheckpointEntry],
        tenant_id: &TenantId,
        head_anchor_id: AnchorId,
        target_sequence: u64,
        latest_sequence: u64,
        latest_checkpoint_digest: &Sha512Digest,
    ) -> Result<SignedCheckpointEntry, TrustAnchorError> {
        self.verifier.verify_replay_chain(
            tenant_id,
            entries,
            target_sequence,
            latest_sequence,
            latest_checkpoint_digest,
        )?;
        let Some(existing) = entries.first() else {
            return Err(TrustAnchorError::VerificationFailed(
                "linked replay chain missing target checkpoint entry",
            ));
        };
        if existing.anchor_id != head_anchor_id {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        Ok(existing.clone())
    }

    fn fetch_and_verify_retained_entry_linked_to_head(
        &self,
        tenant_id: &TenantId,
        head_anchor_id: AnchorId,
        target_sequence: u64,
        latest_sequence: u64,
        latest_checkpoint_digest: &Sha512Digest,
    ) -> Result<SignedCheckpointEntry, TrustAnchorError> {
        let expected_span = self
            .verifier
            .checked_replay_span(target_sequence, latest_sequence)?;
        let mut entries = self
            .transport
            .replay_range(tenant_id, target_sequence, expected_span)
            .map_err(map_transport_to_anchor_error)?;
        entries.truncate(expected_span);
        self.verify_linked_replay_entries(
            &entries,
            tenant_id,
            head_anchor_id,
            target_sequence,
            latest_sequence,
            latest_checkpoint_digest,
        )
    }

    pub(super) fn verify_signed_conflict<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        record: &AnchoredFloorRecord,
        expected_anchor_id: Option<AnchorId>,
    ) -> Result<(), CoordinatorError<L::Error>> {
        let expected_digest = record
            .checkpoint_digest()
            .map_err(CoordinatorError::Anchor)?;
        let head_nonce = self.next_unique_nonce().map_err(CoordinatorError::Anchor)?;
        let head_challenge =
            IssuedAnchorChallenge::new_issued(record.tenant_id.clone(), head_nonce);
        let signed_head = self
            .transport
            .read_fresh_head(head_challenge.tenant_id(), head_challenge.nonce())
            .map_err(map_transport_to_anchor_error)
            .map_err(CoordinatorError::Anchor)?;
        let verified_head = self
            .verifier
            .verify_fresh_head_signature_only(
                &signed_head,
                head_challenge.tenant_id(),
                head_challenge.nonce(),
            )
            .map_err(CoordinatorError::Anchor)?;
        if expected_anchor_id.is_some_and(|expected| verified_head.anchor_id() != expected) {
            return Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch,
            ));
        }
        self.admit_head_anchor_and_signing_epoch(
            local,
            &record.tenant_id,
            verified_head.anchor_id(),
            verified_head.signing_key_set_epoch(),
        )?;
        let AnchorHeadPayload::Anchored {
            anchor_id: head_anchor_id,
            latest_sequence,
            latest_checkpoint_digest,
            ..
        } = verified_head
        else {
            return Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "conflict response contradicted by empty anchor head",
                ),
            ));
        };
        if latest_sequence < record.sequence {
            return Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "conflict response ahead of verified anchor head",
                ),
            ));
        }
        let existing = self
            .fetch_and_verify_retained_entry_linked_to_head(
                &record.tenant_id,
                head_anchor_id,
                record.sequence,
                latest_sequence,
                &latest_checkpoint_digest,
            )
            .map_err(CoordinatorError::Anchor)?;
        if existing.checkpoint_digest == expected_digest {
            return Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "conflict response contradicted by matching anchored checkpoint",
                ),
            ));
        }
        Ok(())
    }

    pub(super) fn resolve_protocol_rejection<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        record: &AnchoredFloorRecord,
        expected_anchor_id: Option<AnchorId>,
    ) -> Result<RejectionResolution, CoordinatorError<L::Error>> {
        let expected_digest = record
            .checkpoint_digest()
            .map_err(CoordinatorError::Anchor)?;
        let head_nonce = self.next_unique_nonce().map_err(CoordinatorError::Anchor)?;
        let head_challenge =
            IssuedAnchorChallenge::new_issued(record.tenant_id.clone(), head_nonce);
        let Ok(signed_head) = self
            .transport
            .read_fresh_head(head_challenge.tenant_id(), head_challenge.nonce())
        else {
            return Ok(RejectionResolution::Unresolved);
        };
        let Ok(verified_head) = self.verifier.verify_fresh_head_signature_only(
            &signed_head,
            head_challenge.tenant_id(),
            head_challenge.nonce(),
        ) else {
            return Ok(RejectionResolution::Unresolved);
        };
        if expected_anchor_id.is_some_and(|expected| verified_head.anchor_id() != expected) {
            return Ok(RejectionResolution::Unresolved);
        }
        match self.admit_head_anchor_and_signing_epoch(
            local,
            &record.tenant_id,
            verified_head.anchor_id(),
            verified_head.signing_key_set_epoch(),
        ) {
            Ok(()) => {}
            Err(CoordinatorError::Anchor(_)) => return Ok(RejectionResolution::Unresolved),
            Err(err) => return Err(err),
        }
        match verified_head {
            AnchorHeadPayload::Empty { .. } => Ok(RejectionResolution::Unresolved),
            AnchorHeadPayload::Anchored {
                anchor_id: head_anchor_id,
                latest_sequence,
                latest_checkpoint_digest,
                ..
            } => {
                if record.sequence > latest_sequence {
                    return Ok(RejectionResolution::Unresolved);
                }
                if record.sequence == latest_sequence && latest_checkpoint_digest != expected_digest
                {
                    return Ok(RejectionResolution::ProvenNotCommitted);
                }
                let Ok(existing) = self.fetch_and_verify_retained_entry_linked_to_head(
                    &record.tenant_id,
                    head_anchor_id,
                    record.sequence,
                    latest_sequence,
                    &latest_checkpoint_digest,
                ) else {
                    return Ok(RejectionResolution::Unresolved);
                };
                if existing.checkpoint_digest != expected_digest {
                    return Ok(RejectionResolution::ProvenNotCommitted);
                }
                if record.sequence < latest_sequence {
                    return Ok(RejectionResolution::Unresolved);
                }
                if existing.record != *record {
                    return Ok(RejectionResolution::Unresolved);
                }
                Ok(RejectionResolution::ProvenCommitted(
                    AnchorAckRecord::asserted_verified(
                        existing.record.tenant_id.clone(),
                        existing.record.trust_root_id,
                        existing.record.role_id,
                        existing.record.sequence,
                        existing.checkpoint_digest,
                    ),
                ))
            }
        }
    }

    fn submit_and_finalize<L: LocalFloorIntentStore>(
        &mut self,
        local: &mut L,
        record: AnchoredFloorRecord,
        pending: &PendingAdvance,
        verified_head: Option<&AnchorHeadPayload>,
    ) -> Result<AdvanceOutcome, CoordinatorError<L::Error>> {
        self.verifier
            .validate_candidate_policy(record.trust_root_id, record.role_id, record.key_set_epoch)
            .map_err(CoordinatorError::Anchor)?;
        let candidate_cp = record.to_floor_checkpoint();
        let current = local
            .current_floor(&record.tenant_id)
            .map_err(CoordinatorError::LocalStore)?;
        if current.as_ref() != Some(&candidate_cp) {
            evaluate_trust_floor(current.as_ref(), None, &candidate_cp)
                .map_err(CoordinatorError::FloorAdmissionDenied)?;
        }
        let fresh_head = match verified_head {
            Some(_) => None,
            None => {
                let head_challenge = IssuedAnchorChallenge::new_issued(
                    record.tenant_id.clone(),
                    self.next_unique_nonce().map_err(CoordinatorError::Anchor)?,
                );
                match self
                    .transport
                    .read_fresh_head(head_challenge.tenant_id(), head_challenge.nonce())
                {
                    Ok(signed_head) => Some(
                        self.verifier
                            .verify_fresh_head_signature_only(
                                &signed_head,
                                head_challenge.tenant_id(),
                                head_challenge.nonce(),
                            )
                            .map_err(CoordinatorError::Anchor)?,
                    ),
                    Err(
                        AnchorTransportError::Unavailable(_)
                        | AnchorTransportError::TimeoutUncertain(_)
                        | AnchorTransportError::LockContention(_),
                    ) => return Ok(AdvanceOutcome::Pending),
                    Err(
                        AnchorTransportError::PreCommitRejected(err)
                        | AnchorTransportError::Protocol(err),
                    ) => {
                        return Err(CoordinatorError::Anchor(err));
                    }
                }
            }
        };
        let active_head = verified_head.or(fresh_head.as_ref());
        if let Some(head) = fresh_head.as_ref() {
            self.admit_head_anchor_and_signing_epoch(
                local,
                &record.tenant_id,
                head.anchor_id(),
                head.signing_key_set_epoch(),
            )?;
        } else if let Some(head) = verified_head {
            self.persist_and_pin_anchor_id(local, head.anchor_id())?;
        }
        if current.as_ref() == Some(&candidate_cp) {
            match active_head {
                Some(AnchorHeadPayload::Anchored {
                    anchor_id: head_anchor_id,
                    latest_sequence,
                    latest_checkpoint_digest,
                    ..
                }) => {
                    if *latest_sequence < record.sequence {
                        return Err(CoordinatorError::Anchor(
                            TrustAnchorError::VerificationFailed(
                                "local floor matches pending candidate ahead of verified anchor head",
                            ),
                        ));
                    }
                    if record.sequence == *latest_sequence
                        && *latest_checkpoint_digest != pending.checkpoint_digest
                    {
                        return Err(CoordinatorError::Anchor(TrustAnchorError::Conflict {
                            sequence: record.sequence,
                        }));
                    }
                    let existing = self
                        .fetch_and_verify_retained_entry_linked_to_head(
                            &record.tenant_id,
                            *head_anchor_id,
                            record.sequence,
                            *latest_sequence,
                            latest_checkpoint_digest,
                        )
                        .map_err(CoordinatorError::Anchor)?;
                    if existing.record != record {
                        return Err(CoordinatorError::Anchor(
                            TrustAnchorError::CoordinateMismatch,
                        ));
                    }
                    local
                        .clear_pending_intent(&record.tenant_id)
                        .map_err(CoordinatorError::LocalStore)?;
                    return Ok(AdvanceOutcome::Committed);
                }
                Some(AnchorHeadPayload::Empty { .. }) | None => {
                    return Err(CoordinatorError::Anchor(
                        TrustAnchorError::VerificationFailed(
                            "local floor matches pending candidate without an anchored head",
                        ),
                    ));
                }
            }
        }
        if let Some(head) = active_head
            && let Err((err, proven_not_committed)) =
                validate_candidate_against_head(&record, head, true)
        {
            // When the verified fresh head strictly trails `record.sequence` (or is empty), it
            // cryptographically proves `record` was never committed on the anchor; clear the
            // uncommittable pending intent just like `resolve_protocol_rejection` so callers are
            // not permanently wedged after an offline submission with a stale/broken successor.
            if proven_not_committed {
                local
                    .clear_pending_intent(&record.tenant_id)
                    .map_err(CoordinatorError::LocalStore)?;
                return Err(CoordinatorError::AnchorRejectedCleared(err));
            }
            return Err(CoordinatorError::Anchor(err));
        }

        let mut ack_signing_epoch_to_ratchet: Option<(SigningEpochFloorScope, u64)> = None;
        let mut ack_anchor_to_pin: Option<AnchorId> = None;
        let (ack_state, verified_record) = match self.transport.append_checkpoint(record.clone()) {
            Ok(signed_ack) => {
                let (ack_anchor_id, ack_rec) = self
                    .verifier
                    .verify_ack_with_anchor_id_signature_only(&signed_ack)
                    .map_err(CoordinatorError::Anchor)?;
                if active_head.is_some_and(|head| ack_anchor_id != head.anchor_id()) {
                    return Err(CoordinatorError::Anchor(
                        TrustAnchorError::CoordinateMismatch,
                    ));
                }
                self.check_anchor_id_against_pin(local, ack_anchor_id)?;
                if *ack_rec.tenant_id() == record.tenant_id {
                    let ack_scope = self.signing_epoch_scope(ack_anchor_id, &record.tenant_id);
                    enforce_persisted_signing_epoch(
                        local,
                        &ack_scope,
                        signed_ack.signing_key_set_epoch,
                    )?;
                    ack_signing_epoch_to_ratchet =
                        Some((ack_scope, signed_ack.signing_key_set_epoch));
                }
                ack_anchor_to_pin = Some(ack_anchor_id);
                (
                    AnchorAckState::asserted_verified(ack_rec.clone()),
                    Some(ack_rec),
                )
            }
            Err(AnchorTransportError::TimeoutUncertain(_)) => (AnchorAckState::uncertain(), None),
            Err(AnchorTransportError::Unavailable(_) | AnchorTransportError::LockContention(_)) => {
                (AnchorAckState::absent(), None)
            }
            Err(
                AnchorTransportError::PreCommitRejected(TrustAnchorError::Conflict { .. })
                | AnchorTransportError::Protocol(TrustAnchorError::Conflict { .. }),
            ) => {
                // Only clear the pending intent after cryptographically verifying that the same
                // anchor holds a fresh head (at or above the active signing-key-set epoch floor)
                // hash-chain linked to a differing co-signed checkpoint at `(tenant_id, sequence)`.
                self.verify_signed_conflict(
                    local,
                    &record,
                    active_head.map(AnchorHeadPayload::anchor_id),
                )?;
                local
                    .clear_pending_intent(&record.tenant_id)
                    .map_err(CoordinatorError::LocalStore)?;
                return Ok(AdvanceOutcome::Conflict);
            }
            Err(
                AnchorTransportError::PreCommitRejected(
                    err @ (TrustAnchorError::ChainBroken { .. }
                    | TrustAnchorError::SequenceJump { .. }
                    | TrustAnchorError::SequenceRegression { .. }
                    | TrustAnchorError::HistoryCompacted { .. }),
                )
                | AnchorTransportError::Protocol(
                    err @ (TrustAnchorError::ChainBroken { .. }
                    | TrustAnchorError::SequenceJump { .. }
                    | TrustAnchorError::SequenceRegression { .. }
                    | TrustAnchorError::HistoryCompacted { .. }),
                ),
            ) => match self.resolve_protocol_rejection(
                local,
                &record,
                active_head.map(AnchorHeadPayload::anchor_id),
            ) {
                Ok(RejectionResolution::ProvenNotCommitted) => {
                    local
                        .clear_pending_intent(&record.tenant_id)
                        .map_err(CoordinatorError::LocalStore)?;
                    return Err(CoordinatorError::AnchorRejectedCleared(err));
                }
                Ok(RejectionResolution::ProvenCommitted(ack_rec)) => (
                    AnchorAckState::asserted_verified(ack_rec.clone()),
                    Some(ack_rec),
                ),
                Ok(RejectionResolution::Unresolved) => {
                    return Err(CoordinatorError::Anchor(err));
                }
                Err(resolution_err) => {
                    return Err(resolution_err);
                }
            },
            Err(
                AnchorTransportError::PreCommitRejected(err) | AnchorTransportError::Protocol(err),
            ) => {
                return Err(CoordinatorError::Anchor(err));
            }
        };

        let outcome = commit_advance(pending, &ack_state);
        match outcome {
            AdvanceOutcome::Committed => {
                if let Some((ack_scope, ack_signing_epoch)) = ack_signing_epoch_to_ratchet {
                    ratchet_persisted_signing_epoch(local, &ack_scope, ack_signing_epoch)?;
                }
                if let Some(ack_anchor_id) = ack_anchor_to_pin {
                    self.persist_and_pin_anchor_id(local, ack_anchor_id)?;
                }
                if let Some(ack_rec) = verified_record {
                    let latest_current = local
                        .current_floor(&record.tenant_id)
                        .map_err(CoordinatorError::LocalStore)?;
                    if latest_current.as_ref() != Some(&candidate_cp) {
                        evaluate_trust_floor(latest_current.as_ref(), None, &candidate_cp)
                            .map_err(CoordinatorError::FloorAdmissionDenied)?;
                        local
                            .commit_anchored_advance(
                                latest_current.as_ref(),
                                candidate_cp,
                                &ack_rec,
                            )
                            .map_err(CoordinatorError::LocalStore)?;
                    }
                    local
                        .clear_pending_intent(&record.tenant_id)
                        .map_err(CoordinatorError::LocalStore)?;
                }
                Ok(AdvanceOutcome::Committed)
            }
            AdvanceOutcome::Conflict => {
                local
                    .clear_pending_intent(&record.tenant_id)
                    .map_err(CoordinatorError::LocalStore)?;
                Ok(AdvanceOutcome::Conflict)
            }
            AdvanceOutcome::Mismatch => Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch,
            )),
            AdvanceOutcome::Pending | AdvanceOutcome::Unknown => Ok(outcome),
        }
    }
}

impl<'a, T: AnchorTransport> AnchorFirstCoordinator<'a, T, OsRngNonceProvider> {
    /// Construct a long-lived coordinator backed by [`OsRngNonceProvider`] with bounded
    /// sliding-window nonce deduplication ([`DEFAULT_MAX_TRACKED_NONCES`]) enabled by default.
    ///
    /// Production callers must pin `verifier.policy.expected_anchor_id` up front and supply an
    /// explicit [`AnchorCryptoPolicy::min_signing_key_set_epoch`] whenever
    /// [`AnchorCryptoPolicy::key_set_epoch_policy`] is a multi-epoch range (`min_epoch < max_epoch`).
    /// For explicit initial bootstrap discovery before an anchor identity or signing-epoch floor
    /// is provisioned, enable the opt-in `bootstrap-first-use-discovery` feature and call
    /// `Self::with_os_rng_allow_first_use_discovery`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `verifier.policy.expected_anchor_id` is
    /// `None` or if a multi-epoch range policy omits `min_signing_key_set_epoch`.
    pub fn with_os_rng(
        transport: &'a mut T,
        verifier: AnchorVerifier<'a>,
    ) -> Result<Self, TrustAnchorError> {
        let Some(anchor_id) = verifier.policy.expected_anchor_id else {
            return Err(TrustAnchorError::InvalidInput(
                "anchor coordinator requires expected_anchor_id pinning; use with_os_rng_allow_first_use_discovery for explicit bootstrap",
            ));
        };
        verifier.policy.validate_production_signing_epoch_floor()?;
        Ok(Self {
            transport,
            verifier,
            nonces: OsRngNonceProvider,
            nonce_tracker: NonceTracker::new_sliding_window(),
            pinned_anchor_id: Some(anchor_id),
        })
    }

    /// Construct a long-lived bootstrap coordinator backed by [`OsRngNonceProvider`] that permits
    /// trust-on-first-use discovery when `verifier.policy.expected_anchor_id` is `None`.
    ///
    /// Once the first verified anchor response is observed, this instance persists that
    /// `anchor_id` in [`LocalFloorIntentStore`] under [`AnchorPinScope`] and pins it for its
    /// remaining lifetime; replacement coordinators sharing that store reload and enforce the
    /// persisted pin across restarts, rejecting responses from any other anchor identity with
    /// [`TrustAnchorError::CoordinateMismatch`].
    #[cfg(feature = "bootstrap-first-use-discovery")]
    #[must_use]
    pub fn with_os_rng_allow_first_use_discovery(
        transport: &'a mut T,
        verifier: AnchorVerifier<'a>,
    ) -> Self {
        let pinned_anchor_id =
            resolve_first_use_discovery_coordinator_pin(verifier.policy.expected_anchor_id);
        Self {
            transport,
            verifier,
            nonces: OsRngNonceProvider,
            nonce_tracker: NonceTracker::new_sliding_window(),
            pinned_anchor_id,
        }
    }
}

impl<'a, T: AnchorTransport, N: CsprngNonceProvider> AnchorFirstCoordinator<'a, T, N> {
    /// Construct a long-lived coordinator over an independent [`AnchorTransport`],
    /// [`AnchorVerifier`], and vetted 256-bit [`CsprngNonceProvider`] with bounded sliding-window
    /// nonce deduplication ([`DEFAULT_MAX_TRACKED_NONCES`]) enabled by default.
    ///
    /// Production callers must pin `verifier.policy.expected_anchor_id` up front and supply an
    /// explicit [`AnchorCryptoPolicy::min_signing_key_set_epoch`] whenever
    /// [`AnchorCryptoPolicy::key_set_epoch_policy`] is a multi-epoch range (`min_epoch < max_epoch`).
    /// For explicit initial bootstrap discovery before an anchor identity or signing-epoch floor
    /// is provisioned, enable the opt-in `bootstrap-first-use-discovery` feature and call
    /// `Self::new_allow_first_use_discovery`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `verifier.policy.expected_anchor_id` is
    /// `None` or if a multi-epoch range policy omits `min_signing_key_set_epoch`.
    pub fn new(
        transport: &'a mut T,
        verifier: AnchorVerifier<'a>,
        nonces: N,
    ) -> Result<Self, TrustAnchorError> {
        let Some(anchor_id) = verifier.policy.expected_anchor_id else {
            return Err(TrustAnchorError::InvalidInput(
                "anchor coordinator requires expected_anchor_id pinning; use new_allow_first_use_discovery for explicit bootstrap",
            ));
        };
        verifier.policy.validate_production_signing_epoch_floor()?;
        Ok(Self {
            transport,
            verifier,
            nonces,
            nonce_tracker: NonceTracker::new_sliding_window(),
            pinned_anchor_id: Some(anchor_id),
        })
    }

    /// Construct a long-lived bootstrap coordinator over a vetted 256-bit [`CsprngNonceProvider`]
    /// with bounded sliding-window nonce deduplication ([`DEFAULT_MAX_TRACKED_NONCES`]) that
    /// permits trust-on-first-use discovery when `verifier.policy.expected_anchor_id` is `None`.
    ///
    /// Once the first verified anchor response is observed, this instance persists that
    /// `anchor_id` in [`LocalFloorIntentStore`] under [`AnchorPinScope`] and pins it for its
    /// remaining lifetime; replacement coordinators sharing that store reload and enforce the
    /// persisted pin across restarts, rejecting responses from any other anchor identity with
    /// [`TrustAnchorError::CoordinateMismatch`].
    #[cfg(feature = "bootstrap-first-use-discovery")]
    #[must_use]
    pub fn new_allow_first_use_discovery(
        transport: &'a mut T,
        verifier: AnchorVerifier<'a>,
        nonces: N,
    ) -> Self {
        let pinned_anchor_id =
            resolve_first_use_discovery_coordinator_pin(verifier.policy.expected_anchor_id);
        Self {
            transport,
            verifier,
            nonces,
            nonce_tracker: NonceTracker::new_sliding_window(),
            pinned_anchor_id,
        }
    }

    /// Enable bounded sliding-window nonce deduplication for a long-lived coordinator backed by a
    /// vetted 256-bit [`CsprngNonceProvider`].
    ///
    /// Duplicates within the most recent `window_size` challenges still fail closed with
    /// [`TrustAnchorError::StaleNonce`], while the oldest challenge is evicted once the window is
    /// full so long-lived CSPRNG coordinators never stall after [`DEFAULT_MAX_TRACKED_NONCES`]
    /// requests (including challenges consumed by failed transport calls).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `window_size == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`].
    pub fn with_csprng_sliding_window(
        mut self,
        window_size: usize,
    ) -> Result<Self, TrustAnchorError> {
        self.nonce_tracker.enable_sliding_window(window_size)?;
        Ok(self)
    }

    /// Explicitly rotate (clear) the in-process deduplication set for a coordinator backed by a
    /// vetted 256-bit [`CsprngNonceProvider`].
    ///
    /// Safe exclusively for [`CsprngNonceProvider`] implementations whose 256-bit random
    /// challenges are unpredictable and collision-resistant across rotations and restarts.
    pub fn rotate_csprng_nonce_tracker(&mut self) {
        self.nonce_tracker.rotate();
    }
}

#[cfg(feature = "bootstrap-first-use-discovery")]
pub(super) fn resolve_first_use_discovery_coordinator_pin(
    expected_anchor_id: Option<AnchorId>,
) -> Option<AnchorId> {
    expected_anchor_id
}

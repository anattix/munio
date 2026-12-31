//! Verified `FreshnessAnchor` client adapter over an `AnchorTransport`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{
    AnchorAckRecord, AnchorAckState, AssertedAnchorCheckpoint, FloorCheckpoint, FreshnessAnchor,
    PendingAdvance,
};
use munio_kernel::trust::{AdvanceOutcome, FloorVector, RestoreDecision, commit_advance};

#[cfg(doc)]
use super::coordinator::AnchorFirstCoordinator;
use super::coordinator::LiveRestoreQuery;
use super::nonce::{CsprngNonceProvider, NonceProvider, NonceTracker, OsRngNonceProvider};
#[cfg(doc)]
use super::nonce::{DEFAULT_MAX_TRACKED_NONCES, MAX_TRACKED_NONCES_CEILING};
#[cfg(doc)]
use super::verify::AnchorCryptoPolicy;
use super::verify::AnchorVerifier;
use super::{AnchorTransport, AnchorTransportError};
use crate::error::TrustAnchorError;
use crate::model::{
    AnchorHeadPayload, AnchorId, AnchorNonce, AnchoredFloorRecord, GENESIS_PREV_DIGEST,
    IssuedAnchorChallenge,
};
#[cfg(doc)]
use munio_kernel::trust::AssertedReplayChain;

enum SigningEpochCheckError {
    Regressed(&'static str),
    StoreFailed(TrustAnchorError),
}

impl SigningEpochCheckError {
    fn into_anchor_error(self) -> TrustAnchorError {
        match self {
            Self::Regressed(msg) => TrustAnchorError::VerificationFailed(msg),
            Self::StoreFailed(err) => err,
        }
    }
}

/// Scope binding a persisted observed `signing_key_set_epoch` floor to an exact authority
/// identity, tenant, and checkpoint policy coordinates.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SigningEpochFloorScope {
    /// Pinned identity of the independent freshness-anchor authority.
    pub anchor_id: AnchorId,
    /// Tenant identifier whose observed fresh-signature floor is tracked.
    pub tenant_id: TenantId,
    /// Checkpoint trust-root coordinate.
    pub trust_root_id: u64,
    /// Checkpoint role coordinate.
    pub role_id: u64,
}

/// Scope binding a persisted first-use pinned [`AnchorId`] to a client's checkpoint policy
/// coordinates so `bootstrap-first-use-discovery` pinning survives process restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AnchorPinScope {
    /// Checkpoint trust-root coordinate.
    pub trust_root_id: u64,
    /// Checkpoint role coordinate.
    pub role_id: u64,
}

/// Durable monotonic store for the highest accepted `signing_key_set_epoch` observed by a
/// [`VerifiedFreshnessAnchorClient`] for each [`SigningEpochFloorScope`], and for first-use
/// discovered anchor-identity pins scoped to [`AnchorPinScope`].
///
/// # Security Boundary
///
/// Implementations MUST durably persist advances before returning `Ok(())`, reject regressions
/// below an already-persisted higher floor, reject conflicting anchor-identity pins for an
/// already-pinned [`AnchorPinScope`] with [`TrustAnchorError::CoordinateMismatch`], and scope
/// persisted floors to [`SigningEpochFloorScope`]. This persisted ratchet **supplements** but does
/// **not** replace an independently trusted [`AnchorCryptoPolicy::min_signing_key_set_epoch`]
/// floor provisioned outside the rollbackable local store.
pub trait SigningEpochFloorStore: Send + Sync {
    /// Read the highest previously accepted `signing_key_set_epoch` persisted for `scope`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the durable store cannot be read.
    fn load_min_signing_epoch(
        &self,
        scope: &SigningEpochFloorScope,
    ) -> Result<Option<u64>, TrustAnchorError>;

    /// Atomically compare and durably ratchet (monotonically advance) the highest accepted
    /// `signing_key_set_epoch` for `scope` against the current durable floor.
    ///
    /// Implementations MUST perform the floor comparison and monotonic update atomically against
    /// the current durable floor for `scope`—even when `signing_key_set_epoch` equals a floor the
    /// caller previously observed—so a concurrent writer advancing the floor between a read and
    /// admission fails closed with [`TrustAnchorError::VerificationFailed`]. Equal-to-current and
    /// greater-than-current candidates are valid, and any floor advance MUST be persisted durably
    /// before returning `Ok(())`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::VerificationFailed`] if `signing_key_set_epoch` is strictly
    /// below the current durable floor for `scope`, or another [`TrustAnchorError`] if durable
    /// persistence fails.
    fn ratchet_min_signing_epoch(
        &self,
        scope: &SigningEpochFloorScope,
        signing_key_set_epoch: u64,
    ) -> Result<(), TrustAnchorError>;

    /// Read the persisted first-use pinned [`AnchorId`] for `scope`, if one has been recorded.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the durable store cannot be read.
    fn load_pinned_anchor_id(
        &self,
        scope: &AnchorPinScope,
    ) -> Result<Option<AnchorId>, TrustAnchorError>;

    /// Durably persist `anchor_id` as the pinned authority identity for `scope`, or verify that
    /// an already-persisted pin matches `anchor_id`.
    ///
    /// Implementations MUST fail closed with [`TrustAnchorError::CoordinateMismatch`] if `scope`
    /// is already pinned to a different [`AnchorId`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::CoordinateMismatch`] if `scope` is already pinned to a
    /// different [`AnchorId`], or another [`TrustAnchorError`] if persistence fails.
    fn pin_or_verify_anchor_id(
        &self,
        scope: &AnchorPinScope,
        anchor_id: AnchorId,
    ) -> Result<(), TrustAnchorError>;
}

/// Test-only in-memory [`SigningEpochFloorStore`] that does **not** survive process restarts.
///
/// Available only under `cfg(test)` or the dev-only `test-support` feature. Production callers
/// MUST supply a durable [`SigningEpochFloorStore`] backed by persistent storage.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub struct InMemorySigningEpochFloorStore {
    floors: Mutex<BTreeMap<SigningEpochFloorScope, u64>>,
    pins: Mutex<BTreeMap<AnchorPinScope, AnchorId>>,
}

#[cfg(any(test, feature = "test-support"))]
impl InMemorySigningEpochFloorStore {
    /// Create an empty in-memory signing-epoch floor store for tests.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            floors: Mutex::new(BTreeMap::new()),
            pins: Mutex::new(BTreeMap::new()),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SigningEpochFloorStore for InMemorySigningEpochFloorStore {
    fn load_min_signing_epoch(
        &self,
        scope: &SigningEpochFloorScope,
    ) -> Result<Option<u64>, TrustAnchorError> {
        let guard = self
            .floors
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("signing epoch floor lock poisoned")))?;
        Ok(guard.get(scope).copied())
    }

    fn ratchet_min_signing_epoch(
        &self,
        scope: &SigningEpochFloorScope,
        signing_key_set_epoch: u64,
    ) -> Result<(), TrustAnchorError> {
        let mut guard = self
            .floors
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("signing epoch floor lock poisoned")))?;
        if let Some(&prev) = guard.get(scope)
            && signing_key_set_epoch < prev
        {
            return Err(TrustAnchorError::VerificationFailed(
                "signing_key_set_epoch regressed below persisted signing-epoch floor",
            ));
        }
        let next = guard
            .get(scope)
            .copied()
            .unwrap_or(0)
            .max(signing_key_set_epoch);
        let _ = guard.insert(scope.clone(), next);
        Ok(())
    }

    fn load_pinned_anchor_id(
        &self,
        scope: &AnchorPinScope,
    ) -> Result<Option<AnchorId>, TrustAnchorError> {
        let guard = self
            .pins
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("anchor pin store lock poisoned")))?;
        Ok(guard.get(scope).copied())
    }

    fn pin_or_verify_anchor_id(
        &self,
        scope: &AnchorPinScope,
        anchor_id: AnchorId,
    ) -> Result<(), TrustAnchorError> {
        let mut guard = self
            .pins
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("anchor pin store lock poisoned")))?;
        match guard.get(scope).copied() {
            Some(existing) if existing != anchor_id => Err(TrustAnchorError::CoordinateMismatch),
            Some(_) => Ok(()),
            None => {
                let _ = guard.insert(*scope, anchor_id);
                Ok(())
            }
        }
    }
}

/// Verified [`FreshnessAnchor`] adapter backed by an [`AnchorTransport`] and [`AnchorVerifier`].
///
/// Wraps every head read in challenge-nonce freshness verification and composite co-signature
/// validation, and appends monotonic checkpoints with hash-chain linkage derived from the latest
/// verified head.
///
/// ## `PendingAdvance` to `FloorVector` and Record-Digest Mapping Contract
///
/// The [`FreshnessAnchor`] port carries a [`PendingAdvance`] whose `checkpoint_digest` is the
/// application state digest (`AnchoredFloorRecord::state_digest`). When
/// [`FreshnessAnchor::acknowledge_pending`] constructs an [`AnchoredFloorRecord`]:
/// - **Genesis append (empty anchor head):** uses [`Self::with_genesis_floors`] (defaulting to
///   zeroed floors) with `trust_floor = genesis_floors.trust_floor.max(pending.sequence)` and
///   `revocation_epoch`, `profile_epoch`, `recovery_generation` taken verbatim from
///   `genesis_floors`.
/// - **Successor append (`pending.sequence > latest_sequence`):** carries the anchor head's
///   `revocation_epoch`, `profile_epoch`, and `recovery_generation` forward unchanged and sets
///   `trust_floor = latest_floors.trust_floor.max(pending.sequence)`.
/// - **Idempotent retry at head (`pending.sequence == latest_sequence`):** replays and verifies
///   the existing head record against `latest_checkpoint_digest` so retries preserve the exact
///   original floor vector, while differing coordinates, `state_digest`, or head digest fail
///   closed with [`TrustAnchorError::Conflict`].
/// - **Regressing sequence (`pending.sequence < latest_sequence`):** queries and cryptographically
///   verifies the historical anchor entry at `pending.sequence`. Only an authenticated same-anchor
///   entry proving a different coordinate or `state_digest` committed at `pending.sequence` fails
///   closed with [`TrustAnchorError::SequenceRegression`] (`ConfirmedRefusal`); if history proves
///   the exact pending candidate already committed (and was since superseded by `latest_sequence`)
///   or if historical evidence cannot be read/authenticated (for example due to history compaction
///   or transport error), the client fails closed with [`TrustAnchorError::OutcomeUncertain`]
///   (mapped to [`AnchorAckState::uncertain`] by [`FreshnessAnchor::acknowledge_pending`]) so
///   callers neither commit stale state nor withdraw an already-committed pending intent.
///
/// Inside [`Self::acknowledge_record`], the signed anchor acknowledgement binds the canonical
/// digest of the submitted [`AnchoredFloorRecord`] (which cryptographically commits to
/// `record.state_digest` == `pending.checkpoint_digest`). Any signed acknowledgement carrying a
/// different record digest fails closed immediately at this adapter boundary with
/// [`TrustAnchorError::Conflict`] before returning to callers; only after that exact digest match
/// and co-signature verification succeed does [`FreshnessAnchor::acknowledge_pending`] return
/// a verified [`AnchorAckState`] carrying the authenticated `record.state_digest`.
///
/// Callers that need to advance `revocation_epoch`, `profile_epoch`, or `recovery_generation`
/// independently MUST call [`Self::acknowledge_record`] (or use [`AnchorFirstCoordinator`]) with
/// an explicit [`AnchoredFloorRecord`] carrying the full [`FloorVector`].
pub struct VerifiedFreshnessAnchorClient<'a, T: AnchorTransport, N: NonceProvider> {
    pub(super) transport: T,
    verifier: AnchorVerifier<'a>,
    nonces: N,
    pub(super) nonce_tracker: Mutex<NonceTracker>,
    #[cfg(test)]
    pub(super) pinned_anchor_id: Mutex<Option<AnchorId>>,
    #[cfg(not(test))]
    pinned_anchor_id: Mutex<Option<AnchorId>>,
    #[cfg(test)]
    pub(super) signing_epoch_floor_store: Arc<dyn SigningEpochFloorStore>,
    #[cfg(not(test))]
    signing_epoch_floor_store: Arc<dyn SigningEpochFloorStore>,
    min_observed_signing_epochs: Mutex<BTreeMap<SigningEpochFloorScope, u64>>,
    pub(super) trust_root_id: u64,
    pub(super) role_id: u64,
    key_set_epoch: u64,
    genesis_floors: FloorVector,
}

impl<'a, T: AnchorTransport, N: NonceProvider> VerifiedFreshnessAnchorClient<'a, T, N> {
    /// Test-only constructor accepting an arbitrary [`NonceProvider`] with strict lifetime nonce
    /// quota ([`DEFAULT_MAX_TRACKED_NONCES`]) and an in-memory [`InMemorySigningEpochFloorStore`].
    ///
    /// Available only under `cfg(test)` or the dev-only `test-support` feature. Production callers
    /// MUST use [`Self::with_os_rng`] or [`Self::new`] with a vetted [`CsprngNonceProvider`] and
    /// durable [`SigningEpochFloorStore`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::CoordinateMismatch`] or
    /// [`TrustAnchorError::VerificationFailed`] when `(trust_root_id, role_id)` or `key_set_epoch`
    /// violates `verifier`'s configured [`AnchorCryptoPolicy`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_test_nonce_provider(
        transport: T,
        verifier: AnchorVerifier<'a>,
        nonces: N,
        trust_root_id: u64,
        role_id: u64,
        key_set_epoch: u64,
    ) -> Result<Self, TrustAnchorError> {
        verifier.validate_candidate_policy(trust_root_id, role_id, key_set_epoch)?;
        let pinned_anchor_id = verifier.policy.expected_anchor_id;
        Ok(Self {
            transport,
            verifier,
            nonces,
            nonce_tracker: Mutex::new(NonceTracker::new()),
            pinned_anchor_id: Mutex::new(pinned_anchor_id),
            signing_epoch_floor_store: Arc::new(InMemorySigningEpochFloorStore::new()),
            min_observed_signing_epochs: Mutex::new(BTreeMap::new()),
            trust_root_id,
            role_id,
            key_set_epoch,
            genesis_floors: FloorVector {
                trust_floor: 0,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
        })
    }

    /// Configure the explicit genesis [`FloorVector`] applied when
    /// [`FreshnessAnchor::acknowledge_pending`] initializes an empty tenant log.
    #[must_use]
    pub const fn with_genesis_floors(mut self, genesis_floors: FloorVector) -> Self {
        self.genesis_floors = genesis_floors;
        self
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
    /// [`MAX_TRACKED_NONCES_CEILING`], or [`TrustAnchorError::Io`] if the internal nonce tracker
    /// mutex is poisoned.
    pub fn with_max_tracked_nonces(
        mut self,
        max_tracked_nonces: usize,
    ) -> Result<Self, TrustAnchorError> {
        let tracker = self
            .nonce_tracker
            .get_mut()
            .map_err(|_| TrustAnchorError::Io(String::from("nonce tracker lock poisoned")))?;
        tracker.set_max_tracked(max_tracked_nonces)?;
        Ok(self)
    }

    pub(super) fn next_unique_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
        let nonce = self.nonces.next_nonce()?;
        let mut guard = self
            .nonce_tracker
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("nonce tracker lock poisoned")))?;
        guard.record(nonce)?;
        Ok(nonce)
    }

    const fn anchor_pin_scope(&self) -> AnchorPinScope {
        AnchorPinScope {
            trust_root_id: self.trust_root_id,
            role_id: self.role_id,
        }
    }

    fn verify_head_coordinates(&self, head: &AnchorHeadPayload) -> Result<(), TrustAnchorError> {
        if let AnchorHeadPayload::Anchored {
            trust_root_id,
            role_id,
            ..
        } = *head
            && (trust_root_id != self.trust_root_id || role_id != self.role_id)
        {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        Ok(())
    }

    const fn verify_record_coordinates(
        &self,
        record: &AnchoredFloorRecord,
    ) -> Result<(), TrustAnchorError> {
        if record.trust_root_id != self.trust_root_id || record.role_id != self.role_id {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        Ok(())
    }

    /// Admit an authenticated anchor head response atomically under the anchor-pin mutex:
    /// verify any existing in-memory or durable first-use pin, enforce and ratchet the
    /// signing-epoch floor, and persist/commit first-use anchor pinning ONLY after signing-epoch
    /// admission succeeds.
    fn admit_anchor_and_signing_epoch(
        &self,
        anchor_id: AnchorId,
        tenant_id: &TenantId,
        signing_key_set_epoch: u64,
    ) -> Result<(), TrustAnchorError> {
        let mut pin_guard = self
            .pinned_anchor_id
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("anchor pin lock poisoned")))?;
        match *pin_guard {
            Some(expected) if expected != anchor_id => {
                return Err(TrustAnchorError::CoordinateMismatch);
            }
            Some(_) => {}
            None => {
                if let Some(persisted) = self
                    .signing_epoch_floor_store
                    .load_pinned_anchor_id(&self.anchor_pin_scope())?
                    && persisted != anchor_id
                {
                    return Err(TrustAnchorError::CoordinateMismatch);
                }
            }
        }
        self.enforce_and_ratchet_signing_epoch(anchor_id, tenant_id, signing_key_set_epoch)?;
        if pin_guard.is_none() {
            self.signing_epoch_floor_store
                .pin_or_verify_anchor_id(&self.anchor_pin_scope(), anchor_id)?;
            *pin_guard = Some(anchor_id);
        }
        Ok(())
    }

    fn require_pinned_anchor_id(&self) -> Result<AnchorId, TrustAnchorError> {
        let guard = self
            .pinned_anchor_id
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("anchor pin lock poisoned")))?;
        guard.ok_or(TrustAnchorError::VerificationFailed(
            "acknowledge_record requires a pinned anchor identity (configure AnchorCryptoPolicy::with_expected_anchor_id or verify a fresh head first)",
        ))
    }

    fn enforce_and_ratchet_signing_epoch_inner(
        &self,
        anchor_id: AnchorId,
        tenant_id: &TenantId,
        signing_key_set_epoch: u64,
    ) -> Result<(), SigningEpochCheckError> {
        let scope = SigningEpochFloorScope {
            anchor_id,
            tenant_id: tenant_id.clone(),
            trust_root_id: self.trust_root_id,
            role_id: self.role_id,
        };
        let mut guard = self.min_observed_signing_epochs.lock().map_err(|_| {
            SigningEpochCheckError::StoreFailed(TrustAnchorError::Io(String::from(
                "signing epoch lock poisoned",
            )))
        })?;
        let persisted = self
            .signing_epoch_floor_store
            .load_min_signing_epoch(&scope)
            .map_err(SigningEpochCheckError::StoreFailed)?;
        let cached = guard.get(&scope).copied();
        let policy_min = self.verifier.policy.min_signing_key_set_epoch;
        let effective_floor = [policy_min, persisted, cached].into_iter().flatten().max();
        if let Some(min_epoch) = effective_floor
            && signing_key_set_epoch < min_epoch
        {
            return Err(SigningEpochCheckError::Regressed(
                "signing_key_set_epoch regressed below observed client signing-epoch floor",
            ));
        }
        self.signing_epoch_floor_store
            .ratchet_min_signing_epoch(&scope, signing_key_set_epoch)
            .map_err(|err| match err {
                TrustAnchorError::VerificationFailed(msg) => SigningEpochCheckError::Regressed(msg),
                other => SigningEpochCheckError::StoreFailed(other),
            })?;
        let _ = guard.insert(scope, signing_key_set_epoch);
        Ok(())
    }

    fn enforce_and_ratchet_signing_epoch(
        &self,
        anchor_id: AnchorId,
        tenant_id: &TenantId,
        signing_key_set_epoch: u64,
    ) -> Result<(), TrustAnchorError> {
        self.enforce_and_ratchet_signing_epoch_inner(anchor_id, tenant_id, signing_key_set_epoch)
            .map_err(SigningEpochCheckError::into_anchor_error)
    }

    /// Append and cryptographically verify an explicit [`AnchoredFloorRecord`] carrying a full
    /// caller-chosen [`FloorVector`], returning the verified [`AnchorAckRecord`].
    ///
    /// Use this method instead of [`FreshnessAnchor::acknowledge_pending`] whenever
    /// `revocation_epoch`, `profile_epoch`, or `recovery_generation` advance independently of
    /// `checkpoint.epoch`.
    ///
    /// Enforces the client's bound checkpoint trust coordinates (`record.trust_root_id` and
    /// `record.role_id` MUST equal the client's configured `(trust_root_id, role_id)`) before
    /// candidate-policy validation, pending-advance construction, transport submission, or floor
    /// mutation. `record.key_set_epoch` may be any epoch authorized by the verifier's
    /// `KeySetEpochPolicy`, permitting policy-approved epoch rotations and idempotent retries.
    ///
    /// Requires a pinned [`AnchorId`] — either configured up front via
    /// [`AnchorCryptoPolicy::with_expected_anchor_id`] or established by an earlier verified fresh
    /// head read (`latest_anchor` / `acknowledge_pending`) — so acknowledgements from a different
    /// anchor sharing the same signing keys fail closed with
    /// [`TrustAnchorError::CoordinateMismatch`].
    ///
    /// Verifies the signed anchor acknowledgement against the canonical record digest of `record`
    /// (which commits to `record.state_digest` and the full [`FloorVector`]), rejecting any
    /// conflicting signed acknowledgement at this adapter boundary with
    /// [`TrustAnchorError::Conflict`]. Any post-append acknowledgement verification failure that
    /// would otherwise classify as a confirmed refusal or unauthenticated conflict (for example,
    /// an oversized or malformed `canonical_subject`) is mapped to
    /// [`TrustAnchorError::OutcomeUncertain`] so callers preserve durable pending intents.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::CoordinateMismatch`] if `record.trust_root_id` or
    /// `record.role_id` differs from the client's bound coordinates or if the acknowledgement's
    /// coordinates/anchor identity diverge, [`TrustAnchorError::OutcomeUncertain`] if a
    /// post-append response fails structural or unauthenticated verification after transport
    /// submission, or another [`TrustAnchorError`] if no anchor identity is pinned, or if policy
    /// validation, encoding, transport submission, or co-signature verification fails.
    pub fn acknowledge_record(
        &mut self,
        record: AnchoredFloorRecord,
    ) -> Result<AnchorAckRecord, TrustAnchorError> {
        crate::authority::ensure_non_nil_tenant(&record.tenant_id)?;
        self.verify_record_coordinates(&record)?;
        self.verifier.validate_candidate_policy(
            record.trust_root_id,
            record.role_id,
            record.key_set_epoch,
        )?;
        let expected_anchor_id = self.require_pinned_anchor_id()?;
        let pending = record.to_pending_advance()?;
        let ack = self
            .transport
            .append_checkpoint(record)
            .map_err(map_append_transport_to_anchor_error)?;
        let (ack_anchor_id, verified_ack) = self
            .verifier
            .verify_ack_with_anchor_id_signature_only(&ack)
            .map_err(|err| map_post_append_ack_verification_to_uncertain(err, pending.sequence))?;
        if ack_anchor_id != expected_anchor_id {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        match commit_advance(
            &pending,
            &AnchorAckState::asserted_verified(verified_ack.clone()),
        ) {
            AdvanceOutcome::Committed => {
                if let Err(err) = self.enforce_and_ratchet_signing_epoch_inner(
                    ack_anchor_id,
                    &pending.tenant_id,
                    ack.signing_key_set_epoch,
                ) {
                    return Err(match err {
                        SigningEpochCheckError::Regressed(msg) => {
                            TrustAnchorError::VerificationFailed(msg)
                        }
                        SigningEpochCheckError::StoreFailed(store_err) => {
                            TrustAnchorError::OutcomeUncertain(format!(
                                "anchor committed acknowledgement at sequence {}, but local signing-epoch floor persistence failed: {store_err}",
                                pending.sequence
                            ))
                        }
                    });
                }
                Ok(verified_ack)
            }
            AdvanceOutcome::Conflict => Err(TrustAnchorError::Conflict {
                sequence: pending.sequence,
            }),
            AdvanceOutcome::Mismatch => Err(TrustAnchorError::CoordinateMismatch),
            AdvanceOutcome::Pending | AdvanceOutcome::Unknown => {
                Err(TrustAnchorError::VerificationFailed(
                    "anchor acknowledgement did not satisfy pending advance",
                ))
            }
        }
    }

    /// Perform live, nonce-owned epoch-fenced restore admission against the independent freshness
    /// anchor.
    ///
    /// Generates a fresh unique challenge nonce internally, queries the anchor head, fetches the
    /// contiguous replay chain when `0 < backup_epoch <= anchor_epoch` (mapping
    /// [`TrustAnchorError::HistoryCompacted`] cleanly to [`AssertedReplayChain::Incomplete`]),
    /// and evaluates [`munio_kernel::trust::restore_admission`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if nonce generation fails, the nonce provider repeats a
    /// challenge, or the tracked nonce capacity is reached. Transport and verification failures
    /// fail closed as [`RestoreDecision::Refused`].
    pub fn evaluate_restore_admission_live(
        &self,
        expected_tenant: &TenantId,
        backup_tenant: &TenantId,
        backup_epoch: u64,
        backup_digest: &Sha512Digest,
        local_epoch: u64,
    ) -> Result<RestoreDecision, TrustAnchorError> {
        crate::authority::ensure_non_nil_tenant(expected_tenant)?;
        crate::authority::ensure_non_nil_tenant(backup_tenant)?;
        let challenge =
            IssuedAnchorChallenge::new_issued(expected_tenant.clone(), self.next_unique_nonce()?);
        let mut head_admission_guard = |head: &AnchorHeadPayload| {
            self.verify_head_coordinates(head)?;
            self.admit_anchor_and_signing_epoch(
                head.anchor_id(),
                expected_tenant,
                head.signing_key_set_epoch(),
            )
        };
        Ok(self.verifier.evaluate_restore_admission_from_transport(
            &self.transport,
            challenge,
            &LiveRestoreQuery {
                expected_tenant,
                backup_tenant,
                backup_epoch,
                backup_digest,
                local_epoch,
            },
            &mut head_admission_guard,
        ))
    }
}

impl<'a, T: AnchorTransport> VerifiedFreshnessAnchorClient<'a, T, OsRngNonceProvider> {
    /// Construct a long-lived verified [`FreshnessAnchor`] client bound to checkpoint trust
    /// coordinates `(trust_root_id, role_id)`, with default checkpoint `key_set_epoch` for newly
    /// constructed [`FreshnessAnchor::acknowledge_pending`] records, backed by
    /// [`OsRngNonceProvider`] with
    /// bounded sliding-window nonce deduplication ([`DEFAULT_MAX_TRACKED_NONCES`]) enabled by
    /// default.
    ///
    /// All client operations enforce exact `(trust_root_id, role_id)` matching, whereas explicit
    /// [`Self::acknowledge_record`] calls and idempotent retries admit any `record.key_set_epoch`
    /// authorized by `verifier`'s `KeySetEpochPolicy`.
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
    /// `None` or if a multi-epoch range policy omits `min_signing_key_set_epoch`, or
    /// [`TrustAnchorError::CoordinateMismatch`] / [`TrustAnchorError::VerificationFailed`] when
    /// `(trust_root_id, role_id)` or `key_set_epoch` violates `verifier`'s configured
    /// [`AnchorCryptoPolicy`].
    pub fn with_os_rng(
        transport: T,
        verifier: AnchorVerifier<'a>,
        signing_epoch_floor_store: Arc<dyn SigningEpochFloorStore>,
        trust_root_id: u64,
        role_id: u64,
        key_set_epoch: u64,
    ) -> Result<Self, TrustAnchorError> {
        let Some(anchor_id) = verifier.policy.expected_anchor_id else {
            return Err(TrustAnchorError::InvalidInput(
                "anchor client requires expected_anchor_id pinning; use with_os_rng_allow_first_use_discovery for explicit bootstrap",
            ));
        };
        verifier.policy.validate_production_signing_epoch_floor()?;
        verifier.validate_candidate_policy(trust_root_id, role_id, key_set_epoch)?;
        Ok(Self {
            transport,
            verifier,
            nonces: OsRngNonceProvider,
            nonce_tracker: Mutex::new(NonceTracker::new_sliding_window()),
            pinned_anchor_id: Mutex::new(Some(anchor_id)),
            signing_epoch_floor_store,
            min_observed_signing_epochs: Mutex::new(BTreeMap::new()),
            trust_root_id,
            role_id,
            key_set_epoch,
            genesis_floors: FloorVector {
                trust_floor: 0,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
        })
    }

    /// Construct a long-lived bootstrap [`FreshnessAnchor`] client backed by
    /// [`OsRngNonceProvider`] that permits trust-on-first-use discovery when
    /// `verifier.policy.expected_anchor_id` is `None`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::CoordinateMismatch`] or
    /// [`TrustAnchorError::VerificationFailed`] when `(trust_root_id, role_id)` or `key_set_epoch`
    /// violates `verifier`'s configured [`AnchorCryptoPolicy`].
    #[cfg(feature = "bootstrap-first-use-discovery")]
    pub fn with_os_rng_allow_first_use_discovery(
        transport: T,
        verifier: AnchorVerifier<'a>,
        signing_epoch_floor_store: Arc<dyn SigningEpochFloorStore>,
        trust_root_id: u64,
        role_id: u64,
        key_set_epoch: u64,
    ) -> Result<Self, TrustAnchorError> {
        let pinned_anchor_id = validate_first_use_discovery_client_pin(
            &verifier,
            signing_epoch_floor_store.as_ref(),
            trust_root_id,
            role_id,
            key_set_epoch,
        )?;
        Ok(Self {
            transport,
            verifier,
            nonces: OsRngNonceProvider,
            nonce_tracker: Mutex::new(NonceTracker::new_sliding_window()),
            pinned_anchor_id: Mutex::new(pinned_anchor_id),
            signing_epoch_floor_store,
            min_observed_signing_epochs: Mutex::new(BTreeMap::new()),
            trust_root_id,
            role_id,
            key_set_epoch,
            genesis_floors: FloorVector {
                trust_floor: 0,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
        })
    }
}

impl<'a, T: AnchorTransport, N: CsprngNonceProvider> VerifiedFreshnessAnchorClient<'a, T, N> {
    /// Construct a long-lived verified [`FreshnessAnchor`] client bound to checkpoint trust
    /// coordinates `(trust_root_id, role_id)`, with default checkpoint `key_set_epoch` for newly
    /// constructed [`FreshnessAnchor::acknowledge_pending`] records, a vetted 256-bit
    /// [`CsprngNonceProvider`], a durable [`SigningEpochFloorStore`], zeroed default genesis
    /// floors, and bounded sliding-window nonce deduplication ([`DEFAULT_MAX_TRACKED_NONCES`])
    /// enabled by default.
    ///
    /// All client operations enforce exact `(trust_root_id, role_id)` matching, whereas explicit
    /// [`Self::acknowledge_record`] calls and idempotent retries admit any `record.key_set_epoch`
    /// authorized by `verifier`'s `KeySetEpochPolicy`.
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
    /// `None` or if a multi-epoch range policy omits `min_signing_key_set_epoch`, or
    /// [`TrustAnchorError::CoordinateMismatch`] / [`TrustAnchorError::VerificationFailed`] when
    /// `(trust_root_id, role_id)` or `key_set_epoch` violates `verifier`'s configured
    /// [`AnchorCryptoPolicy`].
    pub fn new(
        transport: T,
        verifier: AnchorVerifier<'a>,
        nonces: N,
        signing_epoch_floor_store: Arc<dyn SigningEpochFloorStore>,
        trust_root_id: u64,
        role_id: u64,
        key_set_epoch: u64,
    ) -> Result<Self, TrustAnchorError> {
        let Some(anchor_id) = verifier.policy.expected_anchor_id else {
            return Err(TrustAnchorError::InvalidInput(
                "anchor client requires expected_anchor_id pinning; use new_allow_first_use_discovery for explicit bootstrap",
            ));
        };
        verifier.policy.validate_production_signing_epoch_floor()?;
        verifier.validate_candidate_policy(trust_root_id, role_id, key_set_epoch)?;
        Ok(Self {
            transport,
            verifier,
            nonces,
            nonce_tracker: Mutex::new(NonceTracker::new_sliding_window()),
            pinned_anchor_id: Mutex::new(Some(anchor_id)),
            signing_epoch_floor_store,
            min_observed_signing_epochs: Mutex::new(BTreeMap::new()),
            trust_root_id,
            role_id,
            key_set_epoch,
            genesis_floors: FloorVector {
                trust_floor: 0,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
        })
    }

    /// Construct a long-lived bootstrap [`FreshnessAnchor`] client over a vetted 256-bit
    /// [`CsprngNonceProvider`] with bounded sliding-window nonce deduplication
    /// ([`DEFAULT_MAX_TRACKED_NONCES`]) that permits trust-on-first-use discovery when
    /// `verifier.policy.expected_anchor_id` is `None`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::CoordinateMismatch`] or
    /// [`TrustAnchorError::VerificationFailed`] when `(trust_root_id, role_id)` or `key_set_epoch`
    /// violates `verifier`'s configured [`AnchorCryptoPolicy`].
    #[cfg(feature = "bootstrap-first-use-discovery")]
    pub fn new_allow_first_use_discovery(
        transport: T,
        verifier: AnchorVerifier<'a>,
        nonces: N,
        signing_epoch_floor_store: Arc<dyn SigningEpochFloorStore>,
        trust_root_id: u64,
        role_id: u64,
        key_set_epoch: u64,
    ) -> Result<Self, TrustAnchorError> {
        let pinned_anchor_id = validate_first_use_discovery_client_pin(
            &verifier,
            signing_epoch_floor_store.as_ref(),
            trust_root_id,
            role_id,
            key_set_epoch,
        )?;
        Ok(Self {
            transport,
            verifier,
            nonces,
            nonce_tracker: Mutex::new(NonceTracker::new_sliding_window()),
            pinned_anchor_id: Mutex::new(pinned_anchor_id),
            signing_epoch_floor_store,
            min_observed_signing_epochs: Mutex::new(BTreeMap::new()),
            trust_root_id,
            role_id,
            key_set_epoch,
            genesis_floors: FloorVector {
                trust_floor: 0,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
        })
    }

    /// Enable bounded sliding-window nonce deduplication for a long-lived client backed by a
    /// vetted 256-bit [`CsprngNonceProvider`].
    ///
    /// Duplicates within the most recent `window_size` challenges still fail closed with
    /// [`TrustAnchorError::StaleNonce`], while the oldest challenge is evicted once the window is
    /// full so long-lived CSPRNG clients never stall after [`DEFAULT_MAX_TRACKED_NONCES`]
    /// requests (including challenges consumed by failed transport calls).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `window_size == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`], or [`TrustAnchorError::Io`] if the internal nonce tracker
    /// mutex is poisoned.
    pub fn with_csprng_sliding_window(
        mut self,
        window_size: usize,
    ) -> Result<Self, TrustAnchorError> {
        let tracker = self
            .nonce_tracker
            .get_mut()
            .map_err(|_| TrustAnchorError::Io(String::from("nonce tracker lock poisoned")))?;
        tracker.enable_sliding_window(window_size)?;
        Ok(self)
    }

    /// Explicitly rotate (clear) the in-process deduplication set for a client backed by a vetted
    /// 256-bit [`CsprngNonceProvider`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::Io`] if the internal nonce tracker mutex is poisoned.
    pub fn rotate_csprng_nonce_tracker(&self) -> Result<(), TrustAnchorError> {
        let mut guard = self
            .nonce_tracker
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("nonce tracker lock poisoned")))?;
        guard.rotate();
        Ok(())
    }
}

impl<T: AnchorTransport, N: NonceProvider> VerifiedFreshnessAnchorClient<'_, T, N> {
    fn acknowledge_checkpoint_inner(
        &mut self,
        checkpoint: FloorCheckpoint,
    ) -> Result<(Sha512Digest, AnchorAckRecord), TrustAnchorError> {
        crate::authority::ensure_non_nil_tenant(&checkpoint.tenant_id)?;
        if checkpoint.epoch == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "checkpoint epoch must be >= 1",
            ));
        }
        if checkpoint.epoch == u64::MAX {
            return Err(TrustAnchorError::EpochExhausted);
        }
        let challenge = IssuedAnchorChallenge::new_issued(
            checkpoint.tenant_id.clone(),
            self.next_unique_nonce()?,
        );
        let head = self
            .transport
            .read_fresh_head(challenge.tenant_id(), challenge.nonce())
            .map_err(map_recovery_read_transport_to_anchor_error)?;
        let verified_head = self
            .verifier
            .verify_fresh_head_signature_only(&head, challenge.tenant_id(), challenge.nonce())
            .map_err(map_unauthenticated_read_verification_to_uncertain)?;
        self.verify_head_coordinates(&verified_head)?;
        self.admit_anchor_and_signing_epoch(
            verified_head.anchor_id(),
            &checkpoint.tenant_id,
            verified_head.signing_key_set_epoch(),
        )
        .map_err(map_unauthenticated_read_verification_to_uncertain)?;

        let (record, is_verified_existing_commit) = match verified_head {
            AnchorHeadPayload::Empty { .. } => {
                if checkpoint.epoch != 1 {
                    return Err(TrustAnchorError::SequenceJump {
                        expected: 1,
                        candidate: checkpoint.epoch,
                    });
                }
                (
                    AnchoredFloorRecord {
                        tenant_id: checkpoint.tenant_id,
                        trust_root_id: self.trust_root_id,
                        role_id: self.role_id,
                        sequence: checkpoint.epoch,
                        floors: FloorVector {
                            trust_floor: self.genesis_floors.trust_floor.max(checkpoint.epoch),
                            revocation_epoch: self.genesis_floors.revocation_epoch,
                            profile_epoch: self.genesis_floors.profile_epoch,
                            recovery_generation: self.genesis_floors.recovery_generation,
                        },
                        key_set_epoch: self.key_set_epoch,
                        state_digest: checkpoint.state_digest,
                        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
                    },
                    false,
                )
            }
            AnchorHeadPayload::Anchored {
                anchor_id: head_anchor_id,
                latest_sequence,
                ..
            } if checkpoint.epoch < latest_sequence => {
                // A later authenticated head alone does not prove whether `checkpoint` committed
                // at `checkpoint.epoch` before being superseded. Inspect authenticated history at
                // `checkpoint.epoch`:
                // - Authenticated entry proving a DIFFERENT checkpoint committed -> safe
                //   `SequenceRegression` (`ConfirmedRefusal`).
                // - Authenticated entry proving THIS candidate committed (now superseded) OR any
                //   missing/compacted/unauthenticated/failing replay -> `OutcomeUncertain` so
                //   callers never commit stale state and never withdraw a possibly-committed
                //   pending intent.
                let entries = self
                    .transport
                    .replay_range(&checkpoint.tenant_id, checkpoint.epoch, 1)
                    .map_err(map_recovery_read_transport_to_anchor_error)?;
                let Some(existing) = entries.first() else {
                    return Err(TrustAnchorError::OutcomeUncertain(String::from(
                        "replay omitted historical checkpoint below current anchor head",
                    )));
                };
                if existing.record.sequence != checkpoint.epoch {
                    return Err(TrustAnchorError::OutcomeUncertain(String::from(
                        "replay returned mismatched sequence for historical checkpoint below current anchor head",
                    )));
                }
                self.verifier
                    .verify_checkpoint_entry(existing)
                    .map_err(map_unauthenticated_read_verification_to_uncertain)?;
                if existing.anchor_id != head_anchor_id {
                    return Err(TrustAnchorError::CoordinateMismatch);
                }
                if (
                    &existing.record.tenant_id,
                    existing.record.trust_root_id,
                    existing.record.role_id,
                    existing.record.state_digest,
                ) != (
                    &checkpoint.tenant_id,
                    self.trust_root_id,
                    self.role_id,
                    checkpoint.state_digest,
                ) {
                    return Err(TrustAnchorError::SequenceRegression {
                        current: latest_sequence,
                        candidate: checkpoint.epoch,
                    });
                }
                return Err(TrustAnchorError::OutcomeUncertain(format!(
                    "pending checkpoint at sequence {} already committed and is superseded by anchor head {}",
                    checkpoint.epoch, latest_sequence
                )));
            }
            AnchorHeadPayload::Anchored {
                anchor_id: head_anchor_id,
                latest_sequence,
                latest_checkpoint_digest,
                ..
            } if checkpoint.epoch == latest_sequence => {
                // Idempotent retry at the exact current anchor head: replay and cryptographically
                // authenticate the committed head record so retries preserve the exact original
                // `prev_checkpoint_digest` and floor vector. An empty or head-disagreeing replay
                // is an unauthenticated/inconsistent log observation (`CorruptLog`, classified as
                // `Uncertain`) so callers preserve pending intents; only a cryptographically
                // verified same-anchor head entry with differing coordinates or `state_digest`
                // proves a `Conflict`.
                let entries = self
                    .transport
                    .replay_range(&checkpoint.tenant_id, checkpoint.epoch, 1)
                    .map_err(map_recovery_read_transport_to_anchor_error)?;
                let Some(existing) = entries.first() else {
                    return Err(TrustAnchorError::CorruptLog(
                        "replay omitted attested current head checkpoint",
                    ));
                };
                if existing.record.sequence != checkpoint.epoch
                    || existing.checkpoint_digest != latest_checkpoint_digest
                {
                    return Err(TrustAnchorError::CorruptLog(
                        "replay head entry disagrees with attested current head checkpoint",
                    ));
                }
                self.verifier
                    .verify_checkpoint_entry(existing)
                    .map_err(map_unauthenticated_read_verification_to_uncertain)?;
                if existing.anchor_id != head_anchor_id {
                    return Err(TrustAnchorError::CoordinateMismatch);
                }
                if (
                    &existing.record.tenant_id,
                    existing.record.trust_root_id,
                    existing.record.role_id,
                    existing.record.state_digest,
                ) != (
                    &checkpoint.tenant_id,
                    self.trust_root_id,
                    self.role_id,
                    checkpoint.state_digest,
                ) {
                    return Err(TrustAnchorError::Conflict {
                        sequence: checkpoint.epoch,
                    });
                }
                (existing.record.clone(), true)
            }
            AnchorHeadPayload::Anchored {
                latest_sequence,
                latest_checkpoint_digest,
                latest_floors,
                latest_key_set_epoch,
                ..
            } => {
                let expected = latest_sequence
                    .checked_add(1)
                    .ok_or(TrustAnchorError::EpochExhausted)?;
                if expected == u64::MAX {
                    return Err(TrustAnchorError::EpochExhausted);
                }
                if checkpoint.epoch != expected {
                    return Err(TrustAnchorError::SequenceJump {
                        expected,
                        candidate: checkpoint.epoch,
                    });
                }
                if self.key_set_epoch < latest_key_set_epoch {
                    return Err(TrustAnchorError::SequenceRegression {
                        current: latest_sequence,
                        candidate: checkpoint.epoch,
                    });
                }
                (
                    AnchoredFloorRecord {
                        tenant_id: checkpoint.tenant_id,
                        trust_root_id: self.trust_root_id,
                        role_id: self.role_id,
                        sequence: checkpoint.epoch,
                        floors: FloorVector {
                            trust_floor: latest_floors.trust_floor.max(checkpoint.epoch),
                            revocation_epoch: latest_floors.revocation_epoch,
                            profile_epoch: latest_floors.profile_epoch,
                            recovery_generation: latest_floors.recovery_generation,
                        },
                        key_set_epoch: self.key_set_epoch,
                        state_digest: checkpoint.state_digest,
                        prev_checkpoint_digest: latest_checkpoint_digest,
                    },
                    false,
                )
            }
        };
        let verified_state_digest = record.state_digest;
        let verified_ack = match self.acknowledge_record(record) {
            Ok(ack) => ack,
            Err(err) if is_verified_existing_commit => {
                return Err(map_unauthenticated_read_verification_to_uncertain(err));
            }
            Err(err) => return Err(err),
        };
        Ok((verified_state_digest, verified_ack))
    }
}

fn map_recovery_read_transport_to_anchor_error(err: AnchorTransportError) -> TrustAnchorError {
    use munio_contracts::ports::{FreshnessAnchorError, FreshnessAnchorErrorKind};

    match err {
        AnchorTransportError::PreCommitRejected(inner) => TrustAnchorError::OutcomeUncertain(
            format!("anchor recovery read failed without authenticated refusal proof: {inner}"),
        ),
        AnchorTransportError::Protocol(inner) => match inner.kind() {
            FreshnessAnchorErrorKind::Uncertain => inner,
            FreshnessAnchorErrorKind::ConfirmedRefusal | FreshnessAnchorErrorKind::Conflict => {
                TrustAnchorError::OutcomeUncertain(format!(
                    "anchor recovery read protocol error without authenticated refusal proof: {inner}"
                ))
            }
        },
        AnchorTransportError::LockContention(_) => TrustAnchorError::LockContention,
        AnchorTransportError::TimeoutUncertain(msg) => TrustAnchorError::OutcomeUncertain(msg),
        AnchorTransportError::Unavailable(msg) => TrustAnchorError::Io(msg),
    }
}

fn map_unauthenticated_read_verification_to_uncertain(err: TrustAnchorError) -> TrustAnchorError {
    use munio_contracts::ports::{FreshnessAnchorError, FreshnessAnchorErrorKind};

    match err.kind() {
        FreshnessAnchorErrorKind::Uncertain => err,
        FreshnessAnchorErrorKind::ConfirmedRefusal | FreshnessAnchorErrorKind::Conflict => {
            TrustAnchorError::OutcomeUncertain(format!(
                "unauthenticated anchor recovery evidence rejected: {err}"
            ))
        }
    }
}

pub(super) fn map_post_append_ack_verification_to_uncertain(
    err: TrustAnchorError,
    sequence: u64,
) -> TrustAnchorError {
    use munio_contracts::ports::{FreshnessAnchorError, FreshnessAnchorErrorKind};

    match err.kind() {
        FreshnessAnchorErrorKind::Uncertain => err,
        FreshnessAnchorErrorKind::ConfirmedRefusal | FreshnessAnchorErrorKind::Conflict => {
            TrustAnchorError::OutcomeUncertain(format!(
                "post-append anchor acknowledgement at sequence {sequence} failed verification: {err}"
            ))
        }
    }
}

pub(super) fn map_transport_to_anchor_error(err: AnchorTransportError) -> TrustAnchorError {
    match err {
        AnchorTransportError::PreCommitRejected(inner) | AnchorTransportError::Protocol(inner) => {
            inner
        }
        AnchorTransportError::LockContention(_) => TrustAnchorError::LockContention,
        AnchorTransportError::TimeoutUncertain(msg) => TrustAnchorError::OutcomeUncertain(msg),
        AnchorTransportError::Unavailable(msg) => TrustAnchorError::Io(msg),
    }
}

pub(super) fn map_append_transport_to_anchor_error(err: AnchorTransportError) -> TrustAnchorError {
    use munio_contracts::ports::{FreshnessAnchorError, FreshnessAnchorErrorKind};

    match err {
        AnchorTransportError::PreCommitRejected(inner) => match inner.kind() {
            FreshnessAnchorErrorKind::ConfirmedRefusal | FreshnessAnchorErrorKind::Conflict => {
                inner
            }
            FreshnessAnchorErrorKind::Uncertain => TrustAnchorError::OutcomeUncertain(format!(
                "anchor transport reported pre-commit rejection with uncertain error: {inner}"
            )),
        },
        AnchorTransportError::Protocol(inner) => TrustAnchorError::OutcomeUncertain(format!(
            "ambiguous anchor append protocol error without pre-commit confirmation: {inner}"
        )),
        AnchorTransportError::LockContention(_) => TrustAnchorError::LockContention,
        AnchorTransportError::TimeoutUncertain(msg) => TrustAnchorError::OutcomeUncertain(msg),
        AnchorTransportError::Unavailable(msg) => TrustAnchorError::Io(msg),
    }
}

impl<T: AnchorTransport, N: NonceProvider> FreshnessAnchor
    for VerifiedFreshnessAnchorClient<'_, T, N>
{
    type Error = TrustAnchorError;

    fn latest_anchor(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<AssertedAnchorCheckpoint>, Self::Error> {
        crate::authority::ensure_non_nil_tenant(tenant_id)?;
        let challenge =
            IssuedAnchorChallenge::new_issued(tenant_id.clone(), self.next_unique_nonce()?);
        let head = self
            .transport
            .read_fresh_head(challenge.tenant_id(), challenge.nonce())
            .map_err(map_transport_to_anchor_error)?;
        let verified = self.verifier.verify_fresh_head_signature_only(
            &head,
            challenge.tenant_id(),
            challenge.nonce(),
        )?;
        self.verify_head_coordinates(&verified)?;
        self.admit_anchor_and_signing_epoch(
            verified.anchor_id(),
            tenant_id,
            verified.signing_key_set_epoch(),
        )?;
        verified
            .to_floor_checkpoint()
            .map(|cp| {
                AssertedAnchorCheckpoint::asserted_verified(cp).map_err(|_| {
                    TrustAnchorError::VerificationFailed(
                        "verified anchor head epoch outside admissible floor bounds",
                    )
                })
            })
            .transpose()
    }

    fn acknowledge_pending(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<AnchorAckState, Self::Error> {
        if pending.trust_root_id != self.trust_root_id || pending.role_id != self.role_id {
            return Err(TrustAnchorError::PendingCoordinateRefused);
        }
        let checkpoint = FloorCheckpoint {
            tenant_id: pending.tenant_id.clone(),
            epoch: pending.sequence,
            state_digest: pending.checkpoint_digest,
        };
        match self.acknowledge_checkpoint_inner(checkpoint) {
            Ok((verified_state_digest, verified_ack)) => Ok(AnchorAckState::asserted_verified(
                AnchorAckRecord::asserted_verified(
                    verified_ack.tenant_id().clone(),
                    verified_ack.trust_root_id(),
                    verified_ack.role_id(),
                    verified_ack.sequence(),
                    verified_state_digest,
                ),
            )),
            Err(TrustAnchorError::OutcomeUncertain(_)) => Ok(AnchorAckState::uncertain()),
            Err(err) => Err(err),
        }
    }
}

#[cfg(feature = "bootstrap-first-use-discovery")]
pub(super) fn validate_first_use_discovery_client_pin(
    verifier: &AnchorVerifier<'_>,
    signing_epoch_floor_store: &dyn SigningEpochFloorStore,
    trust_root_id: u64,
    role_id: u64,
    key_set_epoch: u64,
) -> Result<Option<AnchorId>, TrustAnchorError> {
    verifier.validate_candidate_policy(trust_root_id, role_id, key_set_epoch)?;
    if let Some(expected) = verifier.policy.expected_anchor_id {
        return Ok(Some(expected));
    }
    let scope = AnchorPinScope {
        trust_root_id,
        role_id,
    };
    signing_epoch_floor_store.load_pinned_anchor_id(&scope)
}

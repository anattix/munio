//! Monotonic trust-floor admission and independent freshness-anchor reconciliation.

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{FloorCheckpoint, MonotonicFloorStore};

use crate::KernelError;

/// Result of a monotonic trust-floor admission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FloorAdmission {
    /// Candidate checkpoint strictly advances the floor and satisfies the freshness anchor.
    Accepted {
        /// New accepted monotonic epoch.
        new_epoch: u64,
    },
}

/// Pure core trust-floor decision over tenant-equality flags, epochs, and digest equality.
///
/// Bounded epoch progression rules:
/// 1. `u64::MAX` is a reserved sentinel and is always refused (`EpochExhausted`).
/// 2. Any present `current` or `anchor` checkpoint must belong to the same tenant (`TenantMismatch`).
/// 3. If `current` is present, `candidate_epoch` must strictly exceed `current.epoch`
///    (`TrustFloorDowngrade`). If neither `current` nor `anchor` is present, epoch `0` is rejected
///    (`TrustFloorDowngrade`).
/// 4. If `anchor` is present:
///    - `candidate_epoch < anchor.epoch` is rejected (`AnchorEpochAhead`).
///    - `candidate_epoch == anchor.epoch` is admitted as crash-recovery ONLY when `same_digest`
///      holds (`AnchorDigestMismatch` otherwise); combined with rule 3, any present `current` still
///      strictly advances locally.
/// 5. For all non-recovery advances (`anchor` absent, or `candidate_epoch > anchor.epoch`):
///    - Let `max_trusted = max(current.epoch.unwrap_or(0), anchor.epoch.unwrap_or(0))`.
///    - The only admissible normal update is `expected = max_trusted.checked_add(1)` with
///      `expected < u64::MAX`.
///    - If `max_trusted >= u64::MAX - 1`, no normal successor exists (`EpochExhausted`); legitimate
///      exhaustion requires an out-of-band authenticated key/epoch migration protocol.
///    - Any `candidate_epoch != expected` is rejected (`EpochJumpNotPermitted`).
fn evaluate_trust_floor_core(
    current: Option<(bool, u64)>,
    anchor: Option<(bool, u64, bool)>,
    candidate_epoch: u64,
) -> Result<FloorAdmission, KernelError> {
    if candidate_epoch == u64::MAX
        || current.is_some_and(|(_, e)| e == u64::MAX)
        || anchor.is_some_and(|(_, e, _)| e == u64::MAX)
    {
        return Err(KernelError::EpochExhausted);
    }
    if let Some((same_tenant, current_epoch)) = current {
        if !same_tenant {
            return Err(KernelError::TenantMismatch);
        }
        if candidate_epoch <= current_epoch {
            return Err(KernelError::TrustFloorDowngrade {
                current: current_epoch,
                candidate: candidate_epoch,
            });
        }
    }
    if let Some((same_tenant, anchor_epoch, same_digest)) = anchor {
        if !same_tenant {
            return Err(KernelError::TenantMismatch);
        }
        if candidate_epoch < anchor_epoch {
            return Err(KernelError::AnchorEpochAhead {
                anchor: anchor_epoch,
                candidate: candidate_epoch,
            });
        }
        if candidate_epoch == 0 {
            return Err(KernelError::TrustFloorDowngrade {
                current: 0,
                candidate: 0,
            });
        }
        if candidate_epoch == anchor_epoch {
            if !same_digest {
                return Err(KernelError::AnchorDigestMismatch);
            }
            return Ok(FloorAdmission::Accepted {
                new_epoch: candidate_epoch,
            });
        }
    } else if candidate_epoch == 0 {
        return Err(KernelError::TrustFloorDowngrade {
            current: 0,
            candidate: 0,
        });
    }

    // By the guards above, `max_trusted < candidate_epoch < u64::MAX`, so `max_trusted <= u64::MAX - 2`
    // and `expected = max_trusted + 1` is guaranteed not to overflow or reach `u64::MAX`.
    let current_epoch = current.map_or(0, |(_, e)| e);
    let anchor_epoch = anchor.map_or(0, |(_, e, _)| e);
    let max_trusted = current_epoch.max(anchor_epoch);
    let expected = max_trusted + 1;
    if candidate_epoch != expected {
        return Err(KernelError::EpochJumpNotPermitted {
            expected,
            candidate: candidate_epoch,
        });
    }

    Ok(FloorAdmission::Accepted {
        new_epoch: candidate_epoch,
    })
}

/// Evaluate whether `candidate` may advance the trust floor given the local `current` checkpoint
/// and the independent `anchor` checkpoint.
///
/// Epoch progression is strictly bounded to prevent unanchored near-maximum jumps from freezing
/// future trust-floor advances or revocations:
/// - Fresh tenants initialize at epoch `1`.
/// - Normal updates are admitted only at the checked successor `max(current, anchor) + 1`, refusing
///   `u64::MAX` and exhausted successors (`EpochExhausted`, which requires an authenticated
///   epoch-migration protocol).
/// - Crash recovery at `candidate.epoch == anchor.epoch` is permitted only when `tenant_id` and
///   `state_digest` match `anchor` (and `candidate.epoch > current.epoch` whenever `current` is
///   present).
///
/// # Errors
///
/// Returns [`KernelError::EpochExhausted`] if any epoch equals `u64::MAX` or no normal successor
/// below `u64::MAX` exists, [`KernelError::TenantMismatch`] if `current` or `anchor` belongs to a
/// different tenant, [`KernelError::TrustFloorDowngrade`] if `candidate.epoch <= current.epoch`
/// (or `0` on initialization), [`KernelError::AnchorEpochAhead`] if `candidate.epoch < anchor.epoch`,
/// [`KernelError::AnchorDigestMismatch`] if `candidate.epoch == anchor.epoch` with a differing
/// `state_digest`, or [`KernelError::EpochJumpNotPermitted`] if a normal advance skips past the
/// single checked successor epoch.
pub fn evaluate_trust_floor(
    current: Option<&FloorCheckpoint>,
    anchor: Option<&FloorCheckpoint>,
    candidate: &FloorCheckpoint,
) -> Result<FloorAdmission, KernelError> {
    let current_view = current.map(|c| (c.tenant_id == candidate.tenant_id, c.epoch));
    let anchor_view = anchor.map(|a| {
        (
            a.tenant_id == candidate.tenant_id,
            a.epoch,
            a.state_digest == candidate.state_digest,
        )
    });
    evaluate_trust_floor_core(current_view, anchor_view, candidate.epoch)
}

/// Pure core check for profile-selection reference admission.
///
/// A `None` envelope reference is admitted only at genesis (`trusted_profile_epoch == 0`)
/// when no current trusted selection exists. At any epoch `> 0`, both references must be
/// present and equal.
#[must_use]
const fn selection_ref_admissible_core(
    trusted_profile_epoch: u64,
    has_current: bool,
    has_envelope: bool,
    digests_equal: bool,
) -> bool {
    if trusted_profile_epoch == 0 {
        if has_current {
            has_envelope && digests_equal
        } else {
            !has_envelope
        }
    } else {
        has_current && has_envelope && digests_equal
    }
}

/// Evaluate whether `envelope_selection_ref` is admissible at `trusted_profile_epoch`
/// against `current_selection_ref`.
///
/// Enforces genesis-only null admission and exact digest binding at all non-zero epochs.
#[must_use]
pub fn selection_ref_admissible(
    trusted_profile_epoch: u64,
    current_selection_ref: Option<&Sha512Digest>,
    envelope_selection_ref: Option<&Sha512Digest>,
) -> bool {
    let digests_equal = match (current_selection_ref, envelope_selection_ref) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    selection_ref_admissible_core(
        trusted_profile_epoch,
        current_selection_ref.is_some(),
        envelope_selection_ref.is_some(),
        digests_equal,
    )
}

/// Pending anchor-first floor advance awaiting independent anchor acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAdvance {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Stable trust-root identifier index.
    pub trust_root_id: u64,
    /// Stable role identifier index.
    pub role_id: u64,
    /// Strictly increasing checkpoint sequence number.
    pub sequence: u64,
    /// Canonical SHA-512 digest of the checkpoint payload.
    pub checkpoint_digest: Sha512Digest,
}

/// Acknowledgement record asserted to have been returned by the independent freshness anchor.
///
/// `munio-kernel` is pure and cryptography-free: this record is a caller/adapter assertion
/// constructed only after an upstream cryptographic verification boundary has validated the
/// anchor's signature, freshness binding, and canonical payload framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorAckRecord {
    /// Tenant identifier acknowledged by the anchor.
    pub tenant_id: TenantId,
    /// Trust-root identifier acknowledged by the anchor.
    pub trust_root_id: u64,
    /// Role identifier acknowledged by the anchor.
    pub role_id: u64,
    /// Checkpoint sequence number acknowledged by the anchor.
    pub sequence: u64,
    /// Checkpoint digest acknowledged by the anchor.
    pub checkpoint_digest: Sha512Digest,
}

/// State of the anchor acknowledgement for a pending floor advance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorAckState {
    /// Caller/adapter assertion that the independent anchor returned a cryptographically
    /// verified acknowledgement record.
    AssertedVerified(AnchorAckRecord),
    /// Anchor RPC outcome is uncertain (timeout or transport break after send).
    Uncertain,
    /// No anchor acknowledgement has been received yet.
    Absent,
}

/// Two-phase commit outcome for an anchor-first floor advance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvanceOutcome {
    /// Anchor acknowledgement matched every pending field; local compare-and-advance may commit.
    Committed,
    /// No anchor acknowledgement has been received yet; must not report success.
    Pending,
    /// Verified anchor acknowledgement matched `(tenant_id, trust_root_id, role_id, sequence)`
    /// with a conflicting `checkpoint_digest`; must not report success or retry blindly.
    Conflict,
    /// Verified anchor acknowledgement did not match `(tenant_id, trust_root_id, role_id, sequence)`;
    /// must not report success.
    Mismatch,
    /// Anchor acknowledgement state is uncertain; caller must retry idempotently.
    Unknown,
}

impl AdvanceOutcome {
    /// Returns `true` if and only if the advance is [`AdvanceOutcome::Committed`].
    #[must_use]
    pub const fn is_success_response(self) -> bool {
        matches!(self, Self::Committed)
    }
}

/// Decide whether a pending floor advance may commit locally given `ack`.
///
/// Yields [`AdvanceOutcome::Committed`] if and only if `ack` is
/// [`AnchorAckState::AssertedVerified`] and matches `pending` on `tenant_id`, `trust_root_id`,
/// `role_id`, `sequence`, and `checkpoint_digest`. An asserted-verified acknowledgement for the
/// same coordinate with a different `checkpoint_digest` returns [`AdvanceOutcome::Conflict`]; an
/// asserted-verified acknowledgement for a different `(tenant_id, trust_root_id, role_id,
/// sequence)` coordinate returns [`AdvanceOutcome::Mismatch`].
#[must_use]
pub fn commit_advance(pending: &PendingAdvance, ack: &AnchorAckState) -> AdvanceOutcome {
    match ack {
        AnchorAckState::AssertedVerified(record) => {
            let same_coord = record.tenant_id == pending.tenant_id
                && record.trust_root_id == pending.trust_root_id
                && record.role_id == pending.role_id
                && record.sequence == pending.sequence;
            if !same_coord {
                AdvanceOutcome::Mismatch
            } else if record.checkpoint_digest == pending.checkpoint_digest {
                AdvanceOutcome::Committed
            } else {
                AdvanceOutcome::Conflict
            }
        }
        AnchorAckState::Uncertain => AdvanceOutcome::Unknown,
        AnchorAckState::Absent => AdvanceOutcome::Pending,
    }
}

/// Storage-neutral port for anchor-first two-phase monotonic trust-floor persistence.
///
/// Extends [`MonotonicFloorStore`] with durable pending-intent recording prior to anchor
/// submission and anchored two-phase commit after independent anchor verification, enabling
/// application workflows to drive write-ahead-logged production floor stores without depending on
/// concrete storage adapters or bypassing anchor-first durability.
pub trait AnchoredFloorStore: MonotonicFloorStore {
    /// Durably persist `pending` before submitting the advance to the independent freshness
    /// anchor.
    ///
    /// Implementations should treat recording an identical already-pending intent idempotently so
    /// interrupted-commit recovery can retry safely.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if `pending` is invalid, conflicts with an incompatible pending
    /// intent, or cannot be durably persisted.
    fn record_pending_intent(&mut self, pending: &PendingAdvance) -> Result<(), Self::Error>;

    /// Atomically commit `next` locally using a previously recorded `pending` intent, an
    /// independently verified `ack`, and an optional latest external anchor observation.
    ///
    /// Implementations must enforce that `next` matches `pending`,
    /// `commit_advance(pending, ack) == AdvanceOutcome::Committed`, a matching durable pending
    /// intent exists, and `evaluate_trust_floor(current, latest_anchor, &next)` admits `next`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the pending intent is missing, acknowledgement validation fails,
    /// monotonicity or freshness checks fail, or durable commit fails.
    fn commit_anchored_advance(
        &mut self,
        pending: &PendingAdvance,
        ack: &AnchorAckState,
        next: FloorCheckpoint,
        latest_anchor: Option<&FloorCheckpoint>,
    ) -> Result<(), Self::Error>;
}

/// Independent freshness-anchor authority port carrying complete `(tenant_id, trust_root_id,
/// role_id, sequence, checkpoint_digest)` coordinates.
///
/// Unlike [`munio_contracts::ports::FreshnessAnchor`], this port accepts the full
/// [`PendingAdvance`] coordinate and returns an independently authenticated [`AnchorAckState`]
/// whose coordinate and digest fields originate from the anchor verification boundary rather than
/// being echoed from the caller's request.
pub trait AuthenticatedFreshnessAnchor {
    /// Adapter-specific anchor error type.
    type Error;

    /// Read the latest authenticated anchor floor checkpoint for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the anchor cannot be queried or verified.
    fn latest_anchor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error>;

    /// Submit `pending` to the independent freshness anchor and return the independently
    /// authenticated acknowledgement state.
    ///
    /// Implementations must verify anchor signatures, freshness, and coordinate binding before
    /// returning [`AnchorAckState::AssertedVerified`], and must return
    /// [`AnchorAckState::Uncertain`] when a transport outcome is uncertain after send.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` on coordinate mismatch, verification or protocol failure, conflict,
    /// or unavailable transport.
    fn acknowledge_pending(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<AnchorAckState, Self::Error>;
}

/// Maximum admissible reconciled value for any floor vector component (`u64::MAX - 2`).
///
/// Leaving strictly positive headroom below `u64::MAX - 1` and the reserved `u64::MAX` sentinel
/// guarantees that ordinary checked-successor advances (`max_trusted + 1 < u64::MAX`) remain
/// possible after reconciliation without prematurely exhausting the epoch space.
pub const MAX_RECONCILABLE_FLOOR: u64 = u64::MAX - 2;

/// Maximum caller-supplied `max_receipt_advance` permitted by [`reconcile`].
///
/// Bounding `max_receipt_advance` prevents misconfigured callers (for example passing `u64::MAX`)
/// from collapsing the anchor-advance fence (`anchor.saturating_add(max_receipt_advance)`) into a
/// vacuous no-op that allows arbitrary jumps toward [`MAX_RECONCILABLE_FLOOR`].
pub const MAX_RECONCILE_ADVANCE: u64 = 1_000_000;

/// Four-component monotonic floor vector reconciled across restored state, anchor, and receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorVector {
    /// Trust-root floor version.
    pub trust_floor: u64,
    /// Revocation epoch floor.
    pub revocation_epoch: u64,
    /// Cryptographic profile selection epoch floor.
    pub profile_epoch: u64,
    /// Monotonic recovery generation counter.
    pub recovery_generation: u64,
}

/// Restored floor snapshot observation supplied by the upstream verification boundary.
///
/// `munio-kernel` does not execute cryptography itself: adapters must construct
/// [`RestoredFloorObservation::AssertedVerified`] only after validating the restored snapshot's
/// authenticity and tenant binding, and must map any failed or absent verification to
/// [`RestoredFloorObservation::Unverified`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoredFloorObservation {
    /// Upstream verification boundary asserted that the restored snapshot passed cryptographic
    /// verification for `tenant_id`.
    AssertedVerified {
        /// Tenant identifier bound to the restored floor snapshot.
        tenant_id: TenantId,
        /// Restored monotonic floor vector.
        floors: FloorVector,
    },
    /// Restored snapshot failed cryptographic verification or was not authenticated.
    Unverified,
}

/// Endpoint floor-receipt observation supplied by the upstream verification boundary.
///
/// Adapters must construct [`FloorReceiptObservation::AssertedVerified`] only after verifying
/// the endpoint receipt signature, tenant binding, and trust chain, and must map any failed or
/// absent verification to [`FloorReceiptObservation::Unverified`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorReceiptObservation {
    /// Upstream verification boundary asserted that the endpoint receipt passed cryptographic
    /// verification for `tenant_id`.
    AssertedVerified {
        /// Tenant identifier bound to the endpoint receipt.
        tenant_id: TenantId,
        /// Monotonic floor vector observed in the receipt.
        floors: FloorVector,
    },
    /// Endpoint receipt failed cryptographic verification or was not authenticated.
    Unverified,
}

/// Freshness-anchor observation used during floor reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorRead {
    /// Upstream verification boundary asserted that the anchor returned a fresh,
    /// cryptographically verified checkpoint whose challenge nonce matched the current request.
    AssertedFreshVerified {
        /// Tenant identifier bound to the anchored checkpoint.
        tenant_id: TenantId,
        /// Anchored monotonic floor vector.
        floors: FloorVector,
    },
    /// Independent anchor response was stale (challenge nonce mismatch).
    Stale,
    /// Independent anchor is unreachable or absent.
    Missing,
    /// Independent anchor response failed cryptographic verification.
    Unverifiable,
}

/// Outcome of reconciling restored floors against the freshness anchor and endpoint receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// Reconciled monotonic floor vector with a strictly higher recovery generation.
    Reconciled(FloorVector),
    /// Anchor or input verification failed, tenant mismatch occurred, an input exceeded the
    /// allowed advance relative to the fresh anchor, or a floor component lacks headroom below
    /// [`MAX_RECONCILABLE_FLOOR`].
    RecoveryRequired,
}

const fn vector_within_anchor_bound(
    candidate: &FloorVector,
    anchor: &FloorVector,
    max_advance: u64,
) -> bool {
    candidate.trust_floor <= anchor.trust_floor.saturating_add(max_advance)
        && candidate.revocation_epoch <= anchor.revocation_epoch.saturating_add(max_advance)
        && candidate.profile_epoch <= anchor.profile_epoch.saturating_add(max_advance)
        && candidate.recovery_generation <= anchor.recovery_generation.saturating_add(max_advance)
}

#[derive(Debug, Clone, Copy)]
struct CheckedFloorInput {
    same_tenant: bool,
    verified: bool,
    floors: FloorVector,
}

fn reconcile_iter<I>(
    restored: CheckedFloorInput,
    anchor: Option<(bool, bool, FloorVector)>,
    receipts: I,
    max_receipt_advance: u64,
) -> ReconcileOutcome
where
    I: IntoIterator<Item = CheckedFloorInput>,
{
    if max_receipt_advance > MAX_RECONCILE_ADVANCE {
        return ReconcileOutcome::RecoveryRequired;
    }

    let Some((true, true, anchor_floors)) = anchor else {
        return ReconcileOutcome::RecoveryRequired;
    };

    if !restored.verified
        || !restored.same_tenant
        || !vector_within_anchor_bound(&restored.floors, &anchor_floors, max_receipt_advance)
    {
        return ReconcileOutcome::RecoveryRequired;
    }

    let mut trust_floor = restored.floors.trust_floor.max(anchor_floors.trust_floor);
    let mut revocation_epoch = restored
        .floors
        .revocation_epoch
        .max(anchor_floors.revocation_epoch);
    let mut profile_epoch = restored
        .floors
        .profile_epoch
        .max(anchor_floors.profile_epoch);
    let mut max_gen = restored
        .floors
        .recovery_generation
        .max(anchor_floors.recovery_generation);

    for receipt in receipts {
        if !receipt.verified
            || !receipt.same_tenant
            || !vector_within_anchor_bound(&receipt.floors, &anchor_floors, max_receipt_advance)
        {
            return ReconcileOutcome::RecoveryRequired;
        }
        trust_floor = trust_floor.max(receipt.floors.trust_floor);
        revocation_epoch = revocation_epoch.max(receipt.floors.revocation_epoch);
        profile_epoch = profile_epoch.max(receipt.floors.profile_epoch);
        max_gen = max_gen.max(receipt.floors.recovery_generation);
    }

    if trust_floor > MAX_RECONCILABLE_FLOOR
        || revocation_epoch > MAX_RECONCILABLE_FLOOR
        || profile_epoch > MAX_RECONCILABLE_FLOOR
        || max_gen >= MAX_RECONCILABLE_FLOOR
    {
        return ReconcileOutcome::RecoveryRequired;
    }

    ReconcileOutcome::Reconciled(FloorVector {
        trust_floor,
        revocation_epoch,
        profile_epoch,
        recovery_generation: max_gen + 1,
    })
}

/// Reconcile tenant-bound, verified `restored` floors with `anchor` and endpoint `receipts`.
///
/// Returns [`ReconcileOutcome::RecoveryRequired`] whenever:
/// - `max_receipt_advance` exceeds [`MAX_RECONCILE_ADVANCE`] (preventing vacuous advance bounds
///   such as `u64::MAX`);
/// - `anchor` is missing, stale, unverifiable, or bound to a different tenant than
///   `expected_tenant`;
/// - `restored` or any entry in `receipts` is `Unverified` or bound to a `tenant_id` different
///   from `expected_tenant`;
/// - any component of `restored` or any receipt exceeds the corresponding component of the
///   fresh anchor by more than `max_receipt_advance` (preventing an unbounded receipt or stale
///   snapshot from jumping floors near `u64::MAX`);
/// - any reconciled floor component exceeds [`MAX_RECONCILABLE_FLOOR`] (`u64::MAX - 2`), or the
///   maximum observed `recovery_generation` cannot be incremented strictly to a value
///   `<= MAX_RECONCILABLE_FLOOR`.
#[must_use]
pub fn reconcile(
    expected_tenant: &TenantId,
    restored: &RestoredFloorObservation,
    anchor: &AnchorRead,
    receipts: &[FloorReceiptObservation],
    max_receipt_advance: u64,
) -> ReconcileOutcome {
    let anchor_view = match anchor {
        AnchorRead::AssertedFreshVerified { tenant_id, floors } => {
            Some((tenant_id == expected_tenant, true, *floors))
        }
        AnchorRead::Stale | AnchorRead::Missing | AnchorRead::Unverifiable => None,
    };

    let restored_input = match restored {
        RestoredFloorObservation::AssertedVerified { tenant_id, floors } => CheckedFloorInput {
            same_tenant: tenant_id == expected_tenant,
            verified: true,
            floors: *floors,
        },
        RestoredFloorObservation::Unverified => CheckedFloorInput {
            same_tenant: false,
            verified: false,
            floors: FloorVector {
                trust_floor: 0,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
        },
    };

    reconcile_iter(
        restored_input,
        anchor_view,
        receipts.iter().map(|r| match r {
            FloorReceiptObservation::AssertedVerified { tenant_id, floors } => CheckedFloorInput {
                same_tenant: tenant_id == expected_tenant,
                verified: true,
                floors: *floors,
            },
            FloorReceiptObservation::Unverified => CheckedFloorInput {
                same_tenant: false,
                verified: false,
                floors: FloorVector {
                    trust_floor: 0,
                    revocation_epoch: 0,
                    profile_epoch: 0,
                    recovery_generation: 0,
                },
            },
        }),
        max_receipt_advance,
    )
}

/// Anchored historical checkpoint binding a trailing backup epoch to its verified digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchoredCheckpoint {
    /// Epoch of the anchored historical checkpoint.
    pub epoch: u64,
    /// Canonical SHA-512 checkpoint digest committed by the anchor at `epoch`.
    pub digest: Sha512Digest,
}

/// Caller/adapter assertion describing whether a complete, verified anchored checkpoint chain
/// connects a trailing backup origin checkpoint to the current fresh anchor checkpoint.
///
/// `munio-kernel` is pure and cryptography-free: adapters must construct
/// [`AssertedReplayChain::AssertedComplete`] only after cryptographically validating the full
/// checkpoint chain from `origin` to `(anchor_epoch, anchor_digest)` and verifying that `origin`
/// is anchored at `(origin.epoch, origin.digest)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertedReplayChain {
    /// Upstream verification boundary asserted that a complete, verified anchored checkpoint chain
    /// connects `origin` to `(anchor_epoch, anchor_digest)`.
    AssertedComplete {
        /// Anchored historical checkpoint at the start of the verified replay chain.
        origin: AnchoredCheckpoint,
    },
    /// No complete verified replay chain is available.
    Incomplete,
}

/// Freshness-anchor observation used during restore admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreAnchorRead {
    /// Caller/adapter assertion that the anchor returned a cryptographically verified fresh
    /// tenant-bound epoch, latest checkpoint digest, and asserted replay-chain state.
    AssertedFreshVerified {
        /// Tenant identifier authenticated on the anchor observation.
        tenant_id: TenantId,
        /// Latest epoch acknowledged by the independent anchor.
        anchor_epoch: u64,
        /// Canonical SHA-512 checkpoint digest committed by the anchor at `anchor_epoch`.
        anchor_digest: Sha512Digest,
        /// Caller/adapter assertion of whether a complete verified replay chain connects a
        /// historical origin checkpoint to `(anchor_epoch, anchor_digest)`.
        ///
        /// Replay is authorized only when `replay_chain` is
        /// [`AssertedReplayChain::AssertedComplete`] with
        /// `origin.epoch == backup_epoch && origin.digest == *backup_digest`.
        replay_chain: AssertedReplayChain,
    },
    /// Anchor response was stale (nonce mismatch).
    Stale,
    /// Anchor is missing or unreachable.
    Missing,
    /// Anchor signature or integrity check failed.
    Unverifiable,
}

/// Epoch-fenced, tenant-bound, digest-bound restore admission decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreDecision {
    /// Backup and anchor match `expected_tenant`, `backup_epoch == anchor_epoch`,
    /// `local_epoch <= anchor_epoch`, and `backup_digest` matches `anchor_digest`; safe to admit.
    Admit,
    /// Backup and anchor match `expected_tenant` and `local_epoch <= anchor_epoch`, but
    /// `backup_digest` does not match the anchored checkpoint digest for `backup_epoch`
    /// (either same-epoch equivocation against `anchor_digest` or trailing-epoch mismatch against
    /// `origin.digest` in [`AssertedReplayChain::AssertedComplete`]).
    DigestMismatch,
    /// Backup and anchor match `expected_tenant`, backup trails `anchor_epoch`,
    /// `local_epoch <= anchor_epoch`, and `replay_chain` is
    /// [`AssertedReplayChain::AssertedComplete`] with `origin` matching
    /// `(backup_epoch, backup_digest)`.
    ReplayRequired,
    /// Backup and anchor match `expected_tenant`, and either `backup_epoch` or `local_epoch`
    /// exceeds `anchor_epoch`; refuse before any replay or admission to prevent unanchored forks
    /// or forged-epoch admission.
    AheadOfAnchor,
    /// Tenant mismatch, missing/stale/unverifiable anchor, misaligned replay origin,
    /// or [`AssertedReplayChain::Incomplete`]; stay fenced.
    Refused,
}

/// Decide whether a tenant-bound backup at `(backup_tenant, backup_epoch, backup_digest)` may be
/// admitted as authoritative for `expected_tenant` given `local_epoch` and `anchor_read`.
///
/// Admission rules:
/// - Tenant binding is enforced first: if `backup_tenant != expected_tenant`, or if `anchor_read`
///   is not [`RestoreAnchorRead::AssertedFreshVerified`], or if `anchor.tenant_id != expected_tenant`,
///   returns [`RestoreDecision::Refused`] before evaluating any epoch or digest.
/// - If `backup_epoch > anchor_epoch || local_epoch > anchor_epoch`, returns
///   [`RestoreDecision::AheadOfAnchor`] unconditionally (even if `replay_chain` is complete or
///   `backup_digest == anchor_digest`).
/// - If `backup_epoch == anchor_epoch` (and hence `local_epoch <= anchor_epoch`), returns
///   [`RestoreDecision::Admit`] if and only if `backup_digest == anchor_digest`, otherwise
///   [`RestoreDecision::DigestMismatch`].
/// - If `backup_epoch < anchor_epoch` (and `local_epoch <= anchor_epoch`), requires
///   `replay_chain == AssertedReplayChain::AssertedComplete { origin }` with
///   `origin.epoch == backup_epoch`: returns [`RestoreDecision::ReplayRequired`] if and only if
///   `origin.digest == *backup_digest`, [`RestoreDecision::DigestMismatch`] when the epoch matches
///   but `origin.digest != *backup_digest`, and [`RestoreDecision::Refused`] when `replay_chain`
///   is [`AssertedReplayChain::Incomplete`] or `origin.epoch != backup_epoch`.
#[must_use]
pub fn restore_admission(
    expected_tenant: &TenantId,
    backup_tenant: &TenantId,
    backup_epoch: u64,
    backup_digest: &Sha512Digest,
    local_epoch: u64,
    anchor_read: &RestoreAnchorRead,
) -> RestoreDecision {
    if backup_tenant != expected_tenant {
        return RestoreDecision::Refused;
    }
    let RestoreAnchorRead::AssertedFreshVerified {
        tenant_id,
        anchor_epoch,
        anchor_digest,
        replay_chain,
    } = anchor_read
    else {
        return RestoreDecision::Refused;
    };
    if tenant_id != expected_tenant {
        return RestoreDecision::Refused;
    }

    if backup_epoch > *anchor_epoch || local_epoch > *anchor_epoch {
        RestoreDecision::AheadOfAnchor
    } else if backup_epoch == *anchor_epoch {
        if backup_digest == anchor_digest {
            RestoreDecision::Admit
        } else {
            RestoreDecision::DigestMismatch
        }
    } else {
        match replay_chain {
            AssertedReplayChain::AssertedComplete { origin } if origin.epoch == backup_epoch => {
                if origin.digest == *backup_digest {
                    RestoreDecision::ReplayRequired
                } else {
                    RestoreDecision::DigestMismatch
                }
            }
            AssertedReplayChain::AssertedComplete { .. } | AssertedReplayChain::Incomplete => {
                RestoreDecision::Refused
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn trust_floor_is_strictly_monotonic_never_freezes_and_binds_anchor_digest() {
        let current: Option<(bool, u64)> = kani::any();
        let anchor: Option<(bool, u64, bool)> = kani::any();
        let candidate_epoch: u64 = kani::any();

        let result = evaluate_trust_floor_core(current, anchor, candidate_epoch);
        if let Ok(FloorAdmission::Accepted { new_epoch }) = result {
            assert_eq!(new_epoch, candidate_epoch);
            assert!(new_epoch >= 1 && new_epoch < u64::MAX);
            if let Some((same_tenant, c)) = current {
                assert!(same_tenant);
                assert!(new_epoch > c);
            }
            let mut is_anchor_recovery = false;
            if let Some((same_tenant, a, same_digest)) = anchor {
                assert!(same_tenant);
                assert!(new_epoch >= a);
                if new_epoch == a {
                    assert!(same_digest);
                    is_anchor_recovery = true;
                }
            }
            if !is_anchor_recovery {
                let max_trusted = current
                    .map_or(0, |(_, c)| c)
                    .max(anchor.map_or(0, |(_, a, _)| a));
                assert!(max_trusted < u64::MAX - 1);
                assert_eq!(new_epoch, max_trusted + 1);
            }
        }
        kani::cover!(matches!(result, Ok(FloorAdmission::Accepted { .. })));
        kani::cover!(result.is_err());
    }

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_profile_selection_genesis_only_null() {
        let epoch: u64 = kani::any();
        let has_current: bool = kani::any();
        let has_envelope: bool = kani::any();
        let digests_equal: bool = kani::any();

        let ok = selection_ref_admissible_core(epoch, has_current, has_envelope, digests_equal);
        if !has_envelope {
            assert_eq!(ok, epoch == 0 && !has_current);
        }
        if epoch > 0 {
            assert_eq!(ok, has_current && has_envelope && digests_equal);
        }
        kani::cover!(ok && epoch == 0 && !has_envelope);
        kani::cover!(ok && epoch > 0);
        kani::cover!(!ok);
    }

    fn tenant_id_by_variant(choice: u8) -> TenantId {
        let raw = match choice {
            0 => "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            // Differs at the first character (index 0: '0' vs '1').
            1 => "1193a8b2-7c4d-7e01-8a9b-0123456789ab",
            // Differs at a middle character (index 17: '1' vs '2').
            2 => "0193a8b2-7c4d-7e02-8a9b-0123456789ab",
            // Differs at the last character (index 35: 'b' vs 'c').
            _ => "0193a8b2-7c4d-7e01-8a9b-0123456789ac",
        };
        let Ok(id) = TenantId::parse(raw) else {
            unreachable!();
        };
        id
    }

    fn symbolic_tenant_id() -> TenantId {
        let choice: u8 = kani::any();
        kani::assume(choice < 4);
        tenant_id_by_variant(choice)
    }

    #[kani::proof]
    #[kani::unwind(66)]
    #[kani::solver(cadical)]
    fn kani_floor_commit_requires_anchor_ack() {
        let pending = PendingAdvance {
            tenant_id: symbolic_tenant_id(),
            trust_root_id: kani::any(),
            role_id: kani::any(),
            sequence: kani::any(),
            checkpoint_digest: Sha512Digest::from_bytes(kani::any()),
        };
        let ack_kind: u8 = kani::any();
        let ack = match ack_kind {
            1 => AnchorAckState::AssertedVerified(AnchorAckRecord {
                tenant_id: symbolic_tenant_id(),
                trust_root_id: kani::any(),
                role_id: kani::any(),
                sequence: kani::any(),
                checkpoint_digest: Sha512Digest::from_bytes(kani::any()),
            }),
            2 => AnchorAckState::Uncertain,
            _ => AnchorAckState::Absent,
        };

        let outcome = commit_advance(&pending, &ack);
        match &ack {
            AnchorAckState::AssertedVerified(record) => {
                let same_coord = record.tenant_id == pending.tenant_id
                    && record.trust_root_id == pending.trust_root_id
                    && record.role_id == pending.role_id
                    && record.sequence == pending.sequence;
                if same_coord && record.checkpoint_digest == pending.checkpoint_digest {
                    assert_eq!(outcome, AdvanceOutcome::Committed);
                    assert!(outcome.is_success_response());
                } else if same_coord {
                    assert_eq!(outcome, AdvanceOutcome::Conflict);
                    assert!(!outcome.is_success_response());
                } else {
                    assert_eq!(outcome, AdvanceOutcome::Mismatch);
                    assert!(!outcome.is_success_response());
                }
            }
            AnchorAckState::Uncertain => {
                assert_eq!(outcome, AdvanceOutcome::Unknown);
                assert!(!outcome.is_success_response());
            }
            AnchorAckState::Absent => {
                assert_eq!(outcome, AdvanceOutcome::Pending);
                assert!(!outcome.is_success_response());
            }
        }
        // Independent post-condition: success response implies asserted-verified exact match.
        if outcome.is_success_response() {
            assert_eq!(outcome, AdvanceOutcome::Committed);
            assert!(matches!(ack, AnchorAckState::AssertedVerified(_)));
        }
        kani::cover!(outcome == AdvanceOutcome::Committed);
        kani::cover!(outcome == AdvanceOutcome::Conflict);
        kani::cover!(outcome == AdvanceOutcome::Mismatch);
        kani::cover!(outcome == AdvanceOutcome::Unknown);
        kani::cover!(outcome == AdvanceOutcome::Pending);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_floor_anchor_reconcile() {
        let restored = CheckedFloorInput {
            same_tenant: kani::any(),
            verified: kani::any(),
            floors: FloorVector {
                trust_floor: kani::any(),
                revocation_epoch: kani::any(),
                profile_epoch: kani::any(),
                recovery_generation: kani::any(),
            },
        };
        let anchor_same_tenant: bool = kani::any();
        let nonce_matches: bool = kani::any();
        let anchor_floors = FloorVector {
            trust_floor: kani::any(),
            revocation_epoch: kani::any(),
            profile_epoch: kani::any(),
            recovery_generation: kani::any(),
        };
        let anchor_present: bool = kani::any();
        let anchor = if anchor_present {
            Some((anchor_same_tenant, nonce_matches, anchor_floors))
        } else {
            None
        };
        let r0 = CheckedFloorInput {
            same_tenant: kani::any(),
            verified: kani::any(),
            floors: FloorVector {
                trust_floor: kani::any(),
                revocation_epoch: kani::any(),
                profile_epoch: kani::any(),
                recovery_generation: kani::any(),
            },
        };
        let r1 = CheckedFloorInput {
            same_tenant: kani::any(),
            verified: kani::any(),
            floors: FloorVector {
                trust_floor: kani::any(),
                revocation_epoch: kani::any(),
                profile_epoch: kani::any(),
                recovery_generation: kani::any(),
            },
        };
        let receipts = [r0, r1];
        let count: usize = kani::any();
        kani::assume(count <= 2);
        let max_receipt_advance: u64 = kani::any();
        let res = reconcile_iter(
            restored,
            anchor,
            receipts[..count].iter().copied(),
            max_receipt_advance,
        );

        if max_receipt_advance > MAX_RECONCILE_ADVANCE
            || !anchor_present
            || !nonce_matches
            || !anchor_same_tenant
            || !restored.verified
            || !restored.same_tenant
        {
            assert_eq!(res, ReconcileOutcome::RecoveryRequired);
        } else if let ReconcileOutcome::Reconciled(out) = res {
            // Independent safety invariants on every reconciled output.
            assert!(max_receipt_advance <= MAX_RECONCILE_ADVANCE);
            assert!(out.trust_floor <= MAX_RECONCILABLE_FLOOR);
            assert!(out.revocation_epoch <= MAX_RECONCILABLE_FLOOR);
            assert!(out.profile_epoch <= MAX_RECONCILABLE_FLOOR);
            assert!(out.recovery_generation <= MAX_RECONCILABLE_FLOOR);
            assert!(out.trust_floor >= restored.floors.trust_floor);
            assert!(out.trust_floor >= anchor_floors.trust_floor);
            assert!(out.revocation_epoch >= restored.floors.revocation_epoch);
            assert!(out.revocation_epoch >= anchor_floors.revocation_epoch);
            assert!(out.profile_epoch >= restored.floors.profile_epoch);
            assert!(out.profile_epoch >= anchor_floors.profile_epoch);
            assert!(out.recovery_generation > restored.floors.recovery_generation);
            assert!(out.recovery_generation > anchor_floors.recovery_generation);
            assert!(
                out.trust_floor
                    <= anchor_floors
                        .trust_floor
                        .saturating_add(max_receipt_advance)
            );
            assert!(
                out.revocation_epoch
                    <= anchor_floors
                        .revocation_epoch
                        .saturating_add(max_receipt_advance)
            );
            assert!(
                out.profile_epoch
                    <= anchor_floors
                        .profile_epoch
                        .saturating_add(max_receipt_advance)
            );
            assert!(
                out.recovery_generation - 1
                    <= anchor_floors
                        .recovery_generation
                        .saturating_add(max_receipt_advance)
            );
            if count >= 1 {
                assert!(r0.verified && r0.same_tenant);
                assert!(out.trust_floor >= r0.floors.trust_floor);
                assert!(out.revocation_epoch >= r0.floors.revocation_epoch);
                assert!(out.profile_epoch >= r0.floors.profile_epoch);
                assert!(out.recovery_generation > r0.floors.recovery_generation);
            }
            if count == 2 {
                assert!(r1.verified && r1.same_tenant);
                assert!(out.trust_floor >= r1.floors.trust_floor);
                assert!(out.revocation_epoch >= r1.floors.revocation_epoch);
                assert!(out.profile_epoch >= r1.floors.profile_epoch);
                assert!(out.recovery_generation > r1.floors.recovery_generation);
            }
        }
        kani::cover!(matches!(res, ReconcileOutcome::Reconciled(_)));
        kani::cover!(res == ReconcileOutcome::RecoveryRequired);
    }

    #[kani::proof]
    #[kani::unwind(66)]
    #[kani::solver(cadical)]
    fn kani_restore_epoch_fence() {
        let expected_tenant = symbolic_tenant_id();
        let backup_tenant = symbolic_tenant_id();
        let anchor_tenant = symbolic_tenant_id();
        let backup_epoch: u64 = kani::any();
        let backup_digest = Sha512Digest::from_bytes(kani::any());
        let local_epoch: u64 = kani::any();
        let anchor_epoch: u64 = kani::any();
        let anchor_digest = Sha512Digest::from_bytes(kani::any());
        let chain_complete: bool = kani::any();
        let origin_epoch: u64 = kani::any();
        let origin_digest = Sha512Digest::from_bytes(kani::any());
        let replay_chain = if chain_complete {
            AssertedReplayChain::AssertedComplete {
                origin: AnchoredCheckpoint {
                    epoch: origin_epoch,
                    digest: origin_digest,
                },
            }
        } else {
            AssertedReplayChain::Incomplete
        };
        let kind: u8 = kani::any();
        let anchor = match kind {
            0 => RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: anchor_tenant.clone(),
                anchor_epoch,
                anchor_digest,
                replay_chain,
            },
            1 => RestoreAnchorRead::Stale,
            2 => RestoreAnchorRead::Missing,
            _ => RestoreAnchorRead::Unverifiable,
        };

        let decision = restore_admission(
            &expected_tenant,
            &backup_tenant,
            backup_epoch,
            &backup_digest,
            local_epoch,
            &anchor,
        );

        // Independent tenant-binding, content-binding, and epoch-fencing safety invariants.
        if decision == RestoreDecision::Admit {
            assert_eq!(kind, 0);
            assert_eq!(backup_tenant, expected_tenant);
            assert_eq!(anchor_tenant, expected_tenant);
            assert_eq!(backup_epoch, anchor_epoch);
            assert!(local_epoch <= anchor_epoch);
            assert_eq!(backup_digest, anchor_digest);
        }
        if decision == RestoreDecision::ReplayRequired {
            assert_eq!(kind, 0);
            assert_eq!(backup_tenant, expected_tenant);
            assert_eq!(anchor_tenant, expected_tenant);
            assert!(backup_epoch < anchor_epoch);
            assert!(local_epoch <= anchor_epoch);
            assert!(chain_complete);
            assert_eq!(origin_epoch, backup_epoch);
            assert_eq!(origin_digest, backup_digest);
        }
        if backup_tenant != expected_tenant || kind != 0 || anchor_tenant != expected_tenant {
            assert_eq!(decision, RestoreDecision::Refused);
        } else if backup_epoch > anchor_epoch || local_epoch > anchor_epoch {
            assert_eq!(decision, RestoreDecision::AheadOfAnchor);
        } else if backup_epoch == anchor_epoch {
            if backup_digest == anchor_digest {
                assert_eq!(decision, RestoreDecision::Admit);
            } else {
                assert_eq!(decision, RestoreDecision::DigestMismatch);
            }
        } else if chain_complete && origin_epoch == backup_epoch {
            if origin_digest == backup_digest {
                assert_eq!(decision, RestoreDecision::ReplayRequired);
            } else {
                assert_eq!(decision, RestoreDecision::DigestMismatch);
            }
        } else {
            assert_eq!(decision, RestoreDecision::Refused);
        }
        kani::cover!(decision == RestoreDecision::Admit);
        kani::cover!(decision == RestoreDecision::ReplayRequired);
        kani::cover!(decision == RestoreDecision::AheadOfAnchor);
        kani::cover!(decision == RestoreDecision::DigestMismatch);
        kani::cover!(decision == RestoreDecision::Refused);
    }

    /// Bounded typed wrapper proof verifying `evaluate_trust_floor` against
    /// `evaluate_trust_floor_core`.
    ///
    /// Scope:
    /// - Tenant identity selects from four fixed valid `TenantId` values: a baseline `t0`
    ///   used by `candidate` and three mismatched values differing at the first, middle, and
    ///   last character positions (`current` and `anchor` independently choose any of the four).
    /// - Anchor/candidate digest equality uses one symbolic 64-byte anchor `Sha512Digest`, with
    ///   `candidate` either matching it or flipping the least-significant bit (`^= 1u8`) at one
    ///   symbolic byte index `< 64`.
    #[kani::proof]
    #[kani::unwind(66)]
    #[kani::solver(cadical)]
    fn kani_evaluate_trust_floor_typed_mapping() {
        let t0 = tenant_id_by_variant(0);
        let current_present: bool = kani::any();
        let current_tenant_choice: u8 = kani::any();
        kani::assume(current_tenant_choice < 4);
        let current_same_tenant = current_tenant_choice == 0;
        let current_cp = current_present.then(|| FloorCheckpoint {
            tenant_id: tenant_id_by_variant(current_tenant_choice),
            epoch: kani::any(),
            state_digest: Sha512Digest::from_bytes([0u8; 64]),
        });

        let anchor_present: bool = kani::any();
        let anchor_tenant_choice: u8 = kani::any();
        kani::assume(anchor_tenant_choice < 4);
        let anchor_same_tenant = anchor_tenant_choice == 0;
        let anchor_digest_bytes: [u8; 64] = kani::any();
        let mut candidate_digest_bytes = anchor_digest_bytes;
        let anchor_same_digest: bool = kani::any();
        if !anchor_same_digest {
            let diff_byte_idx: usize = kani::any();
            kani::assume(diff_byte_idx < 64);
            candidate_digest_bytes[diff_byte_idx] ^= 1u8;
        }
        let anchor_cp = anchor_present.then(|| FloorCheckpoint {
            tenant_id: tenant_id_by_variant(anchor_tenant_choice),
            epoch: kani::any(),
            state_digest: Sha512Digest::from_bytes(anchor_digest_bytes),
        });

        let candidate = FloorCheckpoint {
            tenant_id: t0,
            epoch: kani::any(),
            state_digest: Sha512Digest::from_bytes(candidate_digest_bytes),
        };

        let current = current_cp.as_ref();
        let anchor = anchor_cp.as_ref();
        let result = evaluate_trust_floor(current, anchor, &candidate);

        let expected = evaluate_trust_floor_core(
            current.map(|c| (current_same_tenant, c.epoch)),
            anchor.map(|a| (anchor_same_tenant, a.epoch, anchor_same_digest)),
            candidate.epoch,
        );
        // Compare exact trust-floor variants directly instead of invoking derived
        // `PartialEq`/`Debug` across unrelated `KernelError` string-bearing variants.
        let outcomes_equal = match (&result, &expected) {
            (
                Ok(FloorAdmission::Accepted { new_epoch: a }),
                Ok(FloorAdmission::Accepted { new_epoch: b }),
            ) => a == b,
            (Err(KernelError::EpochExhausted), Err(KernelError::EpochExhausted))
            | (Err(KernelError::TenantMismatch), Err(KernelError::TenantMismatch))
            | (Err(KernelError::AnchorDigestMismatch), Err(KernelError::AnchorDigestMismatch)) => {
                true
            }
            (
                Err(KernelError::TrustFloorDowngrade {
                    current: c1,
                    candidate: k1,
                }),
                Err(KernelError::TrustFloorDowngrade {
                    current: c2,
                    candidate: k2,
                }),
            ) => c1 == c2 && k1 == k2,
            (
                Err(KernelError::AnchorEpochAhead {
                    anchor: a1,
                    candidate: k1,
                }),
                Err(KernelError::AnchorEpochAhead {
                    anchor: a2,
                    candidate: k2,
                }),
            ) => a1 == a2 && k1 == k2,
            (
                Err(KernelError::EpochJumpNotPermitted {
                    expected: e1,
                    candidate: k1,
                }),
                Err(KernelError::EpochJumpNotPermitted {
                    expected: e2,
                    candidate: k2,
                }),
            ) => e1 == e2 && k1 == k2,
            _ => false,
        };
        assert!(outcomes_equal);

        // Independent typed post-conditions on every accepted checkpoint.
        if let Ok(FloorAdmission::Accepted { new_epoch }) = result {
            assert!(new_epoch == candidate.epoch);
            assert!(new_epoch >= 1 && new_epoch < u64::MAX);
            if let Some(c) = current {
                assert!(current_same_tenant);
                assert!(candidate.epoch > c.epoch);
            }
            if let Some(a) = anchor {
                assert!(anchor_same_tenant);
                assert!(candidate.epoch >= a.epoch);
                if candidate.epoch == a.epoch {
                    assert!(anchor_same_digest);
                }
            }
        }
        // Independent typed rejection invariants for cross-tenant and equal-epoch digest mismatch.
        let exhausted = candidate.epoch == u64::MAX
            || current.is_some_and(|c| c.epoch == u64::MAX)
            || anchor.is_some_and(|a| a.epoch == u64::MAX);
        if !exhausted {
            if current.is_some() && !current_same_tenant {
                assert!(matches!(result, Err(KernelError::TenantMismatch)));
            }
            if let Some(a) = anchor
                && current.is_none_or(|c| current_same_tenant && candidate.epoch > c.epoch)
            {
                if !anchor_same_tenant {
                    assert!(matches!(result, Err(KernelError::TenantMismatch)));
                } else if candidate.epoch == a.epoch && candidate.epoch > 0 && !anchor_same_digest {
                    assert!(matches!(result, Err(KernelError::AnchorDigestMismatch)));
                }
            }
        }

        kani::cover!(matches!(result, Ok(FloorAdmission::Accepted { .. })));
        kani::cover!(
            matches!(result, Ok(FloorAdmission::Accepted { .. }))
                && anchor.is_some_and(|a| a.epoch == candidate.epoch)
        );
        kani::cover!(matches!(result, Err(KernelError::EpochExhausted)));
        kani::cover!(matches!(result, Err(KernelError::TenantMismatch)));
        kani::cover!(
            current.is_some()
                && current_tenant_choice == 1
                && matches!(result, Err(KernelError::TenantMismatch))
        );
        kani::cover!(
            current.is_some()
                && current_tenant_choice == 2
                && matches!(result, Err(KernelError::TenantMismatch))
        );
        kani::cover!(
            current.is_some()
                && current_tenant_choice == 3
                && matches!(result, Err(KernelError::TenantMismatch))
        );
        kani::cover!(
            anchor.is_some()
                && anchor_tenant_choice == 1
                && current.is_none_or(|_| current_same_tenant)
                && matches!(result, Err(KernelError::TenantMismatch))
        );
        kani::cover!(
            anchor.is_some()
                && anchor_tenant_choice == 2
                && current.is_none_or(|_| current_same_tenant)
                && matches!(result, Err(KernelError::TenantMismatch))
        );
        kani::cover!(
            anchor.is_some()
                && anchor_tenant_choice == 3
                && current.is_none_or(|_| current_same_tenant)
                && matches!(result, Err(KernelError::TenantMismatch))
        );
        kani::cover!(matches!(
            result,
            Err(KernelError::TrustFloorDowngrade { .. })
        ));
        kani::cover!(matches!(result, Err(KernelError::AnchorDigestMismatch)));
        kani::cover!(matches!(result, Err(KernelError::AnchorEpochAhead { .. })));
        kani::cover!(matches!(
            result,
            Err(KernelError::EpochJumpNotPermitted { .. })
        ));
    }
}

#[cfg(test)]
mod tests {
    use munio_contracts::digest::Sha512Digest;
    use munio_contracts::ids::{TenantId, TenantIdError};

    use super::*;

    fn checkpoint(tenant: &TenantId, epoch: u64, fill: u8) -> FloorCheckpoint {
        FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch,
            state_digest: Sha512Digest::from_bytes([fill; 64]),
        }
    }

    #[test]
    fn enforces_strict_monotonic_advance_anchor_digest_binding_and_sentinel_guard()
    -> Result<(), TenantIdError> {
        let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let t2_first = TenantId::parse("1193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let t2_mid = TenantId::parse("0193a8b2-7c4d-7e02-8a9b-0123456789ab")?;
        let t2_last = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;

        let c0 = checkpoint(&t1, 0, 0x00);
        let c1 = checkpoint(&t1, 1, 0x01);
        let c4 = checkpoint(&t1, 4, 0x04);
        let c5 = checkpoint(&t1, 5, 0x05);
        let c6_a = checkpoint(&t1, 6, 0x6A);
        let c6_b = checkpoint(&t1, 6, 0x6B);
        let c7 = checkpoint(&t1, 7, 0x07);
        let c8 = checkpoint(&t1, 8, 0x08);
        let c_near_max = checkpoint(&t1, u64::MAX - 1, 0xFE);
        let c_max = checkpoint(&t1, u64::MAX, 0xFF);
        let mismatched_tenants = [t2_first, t2_mid, t2_last];

        // Fresh tenant initializes strictly at epoch 1.
        assert_eq!(
            evaluate_trust_floor(None, None, &c1),
            Ok(FloorAdmission::Accepted { new_epoch: 1 })
        );
        assert_eq!(
            evaluate_trust_floor(None, None, &c0),
            Err(KernelError::TrustFloorDowngrade {
                current: 0,
                candidate: 0,
            })
        );
        // Zero-epoch equal-anchor recovery must also be rejected so new_epoch >= 1 always holds.
        assert_eq!(
            evaluate_trust_floor(None, Some(&c0), &c0),
            Err(KernelError::TrustFloorDowngrade {
                current: 0,
                candidate: 0,
            })
        );
        assert_eq!(
            evaluate_trust_floor(None, None, &c_near_max),
            Err(KernelError::EpochJumpNotPermitted {
                expected: 1,
                candidate: u64::MAX - 1,
            })
        );
        // Unanchored jump from epoch 1 to u64::MAX - 1 is rejected.
        assert_eq!(
            evaluate_trust_floor(Some(&c1), None, &c_near_max),
            Err(KernelError::EpochJumpNotPermitted {
                expected: 2,
                candidate: u64::MAX - 1,
            })
        );
        // Normal checked-successor advance from current/anchor.
        assert_eq!(
            evaluate_trust_floor(Some(&c5), Some(&c5), &c6_a),
            Ok(FloorAdmission::Accepted { new_epoch: 6 })
        );
        assert_eq!(
            evaluate_trust_floor(Some(&c5), Some(&c6_a), &c7),
            Ok(FloorAdmission::Accepted { new_epoch: 7 })
        );
        assert_eq!(
            evaluate_trust_floor(Some(&c5), Some(&c6_a), &c8),
            Err(KernelError::EpochJumpNotPermitted {
                expected: 7,
                candidate: 8,
            })
        );
        // Equal epoch to anchor succeeds when tenant and digest match (crash-recovery path).
        assert_eq!(
            evaluate_trust_floor(Some(&c5), Some(&c6_a), &c6_a),
            Ok(FloorAdmission::Accepted { new_epoch: 6 })
        );
        assert_eq!(
            evaluate_trust_floor(None, Some(&c6_a), &c6_a),
            Ok(FloorAdmission::Accepted { new_epoch: 6 })
        );
        // Equivocation/fork at the anchor's epoch with a differing digest is rejected.
        assert_eq!(
            evaluate_trust_floor(Some(&c5), Some(&c6_a), &c6_b),
            Err(KernelError::AnchorDigestMismatch)
        );
        assert_eq!(
            evaluate_trust_floor(None, Some(&c6_a), &c6_b),
            Err(KernelError::AnchorDigestMismatch)
        );
        // Cross-tenant current or anchor mismatch is rejected across first, middle, and last
        // character differences.
        for other_tenant in &mismatched_tenants {
            let c_other_tenant = checkpoint(other_tenant, 6, 0x6A);
            assert_eq!(
                evaluate_trust_floor(Some(&c5), None, &c_other_tenant),
                Err(KernelError::TenantMismatch)
            );
            assert_eq!(
                evaluate_trust_floor(None, Some(&c6_a), &c_other_tenant),
                Err(KernelError::TenantMismatch)
            );
            let c_other_current = checkpoint(other_tenant, 5, 0x05);
            assert_eq!(
                evaluate_trust_floor(Some(&c_other_current), None, &c6_a),
                Err(KernelError::TenantMismatch)
            );
            let c_other_anchor = checkpoint(other_tenant, 6, 0x6A);
            assert_eq!(
                evaluate_trust_floor(Some(&c5), Some(&c_other_anchor), &c6_a),
                Err(KernelError::TenantMismatch)
            );
        }
        // Downgrade and anchor-ahead checks.
        assert_eq!(
            evaluate_trust_floor(Some(&c5), None, &c5),
            Err(KernelError::TrustFloorDowngrade {
                current: 5,
                candidate: 5,
            })
        );
        assert_eq!(
            evaluate_trust_floor(Some(&c5), None, &c4),
            Err(KernelError::TrustFloorDowngrade {
                current: 5,
                candidate: 4,
            })
        );
        assert_eq!(
            evaluate_trust_floor(Some(&c4), Some(&c7), &c6_a),
            Err(KernelError::AnchorEpochAhead {
                anchor: 7,
                candidate: 6,
            })
        );
        // Exhausted successor (from u64::MAX - 1) and sentinel u64::MAX refusal.
        assert_eq!(
            evaluate_trust_floor(Some(&c5), Some(&c_near_max), &c_near_max),
            Ok(FloorAdmission::Accepted {
                new_epoch: u64::MAX - 1,
            })
        );
        assert_eq!(
            evaluate_trust_floor(Some(&c_near_max), None, &c_max),
            Err(KernelError::EpochExhausted)
        );
        assert_eq!(
            evaluate_trust_floor(Some(&c5), None, &c_max),
            Err(KernelError::EpochExhausted)
        );
        assert_eq!(
            evaluate_trust_floor(Some(&c_max), None, &c7),
            Err(KernelError::EpochExhausted)
        );
        assert_eq!(
            evaluate_trust_floor(Some(&c5), Some(&c_max), &c7),
            Err(KernelError::EpochExhausted)
        );
        Ok(())
    }

    #[test]
    fn selection_ref_admissible_enforces_genesis_only_null_and_digest_match() {
        let d1 = Sha512Digest::from_bytes([0x11; 64]);
        let d2 = Sha512Digest::from_bytes([0x22; 64]);

        // Genesis (epoch 0): None/None allowed; Some/Some matching allowed; mismatches rejected.
        assert!(selection_ref_admissible(0, None, None));
        assert!(!selection_ref_admissible(0, None, Some(&d1)));
        assert!(!selection_ref_admissible(0, Some(&d1), None));
        assert!(selection_ref_admissible(0, Some(&d1), Some(&d1)));
        assert!(!selection_ref_admissible(0, Some(&d1), Some(&d2)));

        // Non-zero epoch: null is never admissible; both must exist and match.
        assert!(!selection_ref_admissible(1, None, None));
        assert!(!selection_ref_admissible(1, Some(&d1), None));
        assert!(!selection_ref_admissible(1, None, Some(&d1)));
        assert!(!selection_ref_admissible(1, Some(&d1), Some(&d2)));
        assert!(selection_ref_admissible(1, Some(&d1), Some(&d1)));
    }

    #[test]
    fn commit_advance_requires_exact_matching_verified_anchor_ack() -> Result<(), TenantIdError> {
        let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        let d1 = Sha512Digest::from_bytes([0x33; 64]);
        let d2 = Sha512Digest::from_bytes([0x44; 64]);

        let pending = PendingAdvance {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 2,
            sequence: 10,
            checkpoint_digest: d1,
        };
        let matching = AnchorAckRecord {
            tenant_id: t1.clone(),
            trust_root_id: 1,
            role_id: 2,
            sequence: 10,
            checkpoint_digest: d1,
        };

        let committed = commit_advance(
            &pending,
            &AnchorAckState::AssertedVerified(matching.clone()),
        );
        assert_eq!(committed, AdvanceOutcome::Committed);
        assert!(committed.is_success_response());

        assert_eq!(
            commit_advance(&pending, &AnchorAckState::Uncertain),
            AdvanceOutcome::Unknown
        );
        assert!(!AdvanceOutcome::Unknown.is_success_response());
        assert_eq!(
            commit_advance(&pending, &AnchorAckState::Absent),
            AdvanceOutcome::Pending
        );
        assert!(!AdvanceOutcome::Pending.is_success_response());

        // Each coordinate mismatch yields Mismatch (distinct from Absent -> Pending).
        let coord_mismatches = [
            AnchorAckRecord {
                tenant_id: t2,
                ..matching.clone()
            },
            AnchorAckRecord {
                trust_root_id: 99,
                ..matching.clone()
            },
            AnchorAckRecord {
                role_id: 99,
                ..matching.clone()
            },
            AnchorAckRecord {
                sequence: 11,
                ..matching.clone()
            },
        ];
        for bad in coord_mismatches {
            let outcome = commit_advance(&pending, &AnchorAckState::AssertedVerified(bad));
            assert_eq!(outcome, AdvanceOutcome::Mismatch);
            assert!(!outcome.is_success_response());
        }
        // Same coordinate with a differing checkpoint digest yields Conflict (equivocation).
        let conflict = commit_advance(
            &pending,
            &AnchorAckState::AssertedVerified(AnchorAckRecord {
                checkpoint_digest: d2,
                ..matching
            }),
        );
        assert_eq!(conflict, AdvanceOutcome::Conflict);
        assert!(!conflict.is_success_response());
        Ok(())
    }

    #[test]
    fn reconcile_and_restore_admission_enforce_anchor_freshness_and_epoch_fence()
    -> Result<(), TenantIdError> {
        let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        let d_match = Sha512Digest::from_bytes([0xAA; 64]);
        let d_fork = Sha512Digest::from_bytes([0xBB; 64]);

        let restored_vec = FloorVector {
            trust_floor: 5,
            revocation_epoch: 10,
            profile_epoch: 2,
            recovery_generation: 3,
        };
        let restored = RestoredFloorObservation::AssertedVerified {
            tenant_id: t1.clone(),
            floors: restored_vec,
        };
        let anchor_floors = FloorVector {
            trust_floor: 7,
            revocation_epoch: 8,
            profile_epoch: 4,
            recovery_generation: 6,
        };
        let anchor = AnchorRead::AssertedFreshVerified {
            tenant_id: t1.clone(),
            floors: anchor_floors,
        };
        let receipt = FloorReceiptObservation::AssertedVerified {
            tenant_id: t1.clone(),
            floors: FloorVector {
                trust_floor: 6,
                revocation_epoch: 12,
                profile_epoch: 3,
                recovery_generation: 9,
            },
        };

        assert_eq!(
            reconcile(&t1, &restored, &anchor, core::slice::from_ref(&receipt), 4),
            ReconcileOutcome::Reconciled(FloorVector {
                trust_floor: 7,
                revocation_epoch: 12,
                profile_epoch: 4,
                recovery_generation: 10,
            })
        );
        // Exact boundary of max_receipt_advance (= 4 on revocation_epoch: 8 + 4 == 12) succeeds;
        // max_receipt_advance = 3 rejects the receipt (12 > 8 + 3).
        assert_eq!(
            reconcile(&t1, &restored, &anchor, core::slice::from_ref(&receipt), 3),
            ReconcileOutcome::RecoveryRequired
        );
        // Caller-supplied max_receipt_advance is bounded by MAX_RECONCILE_ADVANCE so vacuous
        // bounds such as u64::MAX fail closed.
        assert_eq!(
            reconcile(
                &t1,
                &restored,
                &anchor,
                core::slice::from_ref(&receipt),
                MAX_RECONCILE_ADVANCE,
            ),
            ReconcileOutcome::Reconciled(FloorVector {
                trust_floor: 7,
                revocation_epoch: 12,
                profile_epoch: 4,
                recovery_generation: 10,
            })
        );
        for over_advance in [MAX_RECONCILE_ADVANCE + 1, u64::MAX] {
            assert_eq!(
                reconcile(
                    &t1,
                    &restored,
                    &anchor,
                    core::slice::from_ref(&receipt),
                    over_advance,
                ),
                ReconcileOutcome::RecoveryRequired
            );
        }
        // Each individual component exceeding anchor + max_receipt_advance is rejected on restored
        // and on receipts.
        for over_vec in [
            FloorVector {
                trust_floor: anchor_floors.trust_floor + 5,
                ..anchor_floors
            },
            FloorVector {
                revocation_epoch: anchor_floors.revocation_epoch + 5,
                ..anchor_floors
            },
            FloorVector {
                profile_epoch: anchor_floors.profile_epoch + 5,
                ..anchor_floors
            },
            FloorVector {
                recovery_generation: anchor_floors.recovery_generation + 5,
                ..anchor_floors
            },
        ] {
            let over_restored = RestoredFloorObservation::AssertedVerified {
                tenant_id: t1.clone(),
                floors: over_vec,
            };
            assert_eq!(
                reconcile(&t1, &over_restored, &anchor, &[], 4),
                ReconcileOutcome::RecoveryRequired
            );
            let over_receipt = FloorReceiptObservation::AssertedVerified {
                tenant_id: t1.clone(),
                floors: over_vec,
            };
            assert_eq!(
                reconcile(&t1, &restored, &anchor, &[over_receipt], 4),
                ReconcileOutcome::RecoveryRequired
            );
        }
        // Unverified or cross-tenant restored state, anchor, or receipts yield RecoveryRequired.
        assert_eq!(
            reconcile(
                &t1,
                &RestoredFloorObservation::Unverified,
                &anchor,
                &[],
                100,
            ),
            ReconcileOutcome::RecoveryRequired
        );
        assert_eq!(
            reconcile(
                &t1,
                &RestoredFloorObservation::AssertedVerified {
                    tenant_id: t2.clone(),
                    floors: restored_vec,
                },
                &anchor,
                &[],
                100,
            ),
            ReconcileOutcome::RecoveryRequired
        );
        assert_eq!(
            reconcile(
                &t1,
                &restored,
                &AnchorRead::AssertedFreshVerified {
                    tenant_id: t2.clone(),
                    floors: anchor_floors,
                },
                &[],
                100,
            ),
            ReconcileOutcome::RecoveryRequired
        );
        assert_eq!(
            reconcile(
                &t1,
                &restored,
                &anchor,
                &[FloorReceiptObservation::Unverified],
                100,
            ),
            ReconcileOutcome::RecoveryRequired
        );
        assert_eq!(
            reconcile(
                &t1,
                &restored,
                &anchor,
                &[FloorReceiptObservation::AssertedVerified {
                    tenant_id: t2.clone(),
                    floors: anchor_floors,
                }],
                100,
            ),
            ReconcileOutcome::RecoveryRequired
        );
        // Stale, missing, or unverifiable anchor yields RecoveryRequired.
        assert_eq!(
            reconcile(&t1, &restored, &AnchorRead::Stale, &[], 100),
            ReconcileOutcome::RecoveryRequired
        );
        assert_eq!(
            reconcile(&t1, &restored, &AnchorRead::Missing, &[], 100),
            ReconcileOutcome::RecoveryRequired
        );
        assert_eq!(
            reconcile(&t1, &restored, &AnchorRead::Unverifiable, &[], 100),
            ReconcileOutcome::RecoveryRequired
        );
        // Ceiling checks: all components capped at MAX_RECONCILABLE_FLOOR (u64::MAX - 2),
        // leaving successor headroom below u64::MAX - 1 / u64::MAX.
        assert_eq!(MAX_RECONCILABLE_FLOOR, u64::MAX - 2);
        let at_ceiling = FloorVector {
            trust_floor: u64::MAX - 2,
            revocation_epoch: u64::MAX - 2,
            profile_epoch: u64::MAX - 2,
            recovery_generation: u64::MAX - 3,
        };
        assert_eq!(
            reconcile(
                &t1,
                &RestoredFloorObservation::AssertedVerified {
                    tenant_id: t1.clone(),
                    floors: at_ceiling,
                },
                &AnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    floors: at_ceiling,
                },
                &[],
                0,
            ),
            ReconcileOutcome::Reconciled(FloorVector {
                trust_floor: MAX_RECONCILABLE_FLOOR,
                revocation_epoch: MAX_RECONCILABLE_FLOOR,
                profile_epoch: MAX_RECONCILABLE_FLOOR,
                recovery_generation: MAX_RECONCILABLE_FLOOR,
            })
        );
        for exhausted in [
            FloorVector {
                trust_floor: MAX_RECONCILABLE_FLOOR + 1,
                ..at_ceiling
            },
            FloorVector {
                revocation_epoch: MAX_RECONCILABLE_FLOOR + 1,
                ..at_ceiling
            },
            FloorVector {
                profile_epoch: MAX_RECONCILABLE_FLOOR + 1,
                ..at_ceiling
            },
            FloorVector {
                recovery_generation: MAX_RECONCILABLE_FLOOR,
                ..at_ceiling
            },
        ] {
            assert_eq!(
                reconcile(
                    &t1,
                    &RestoredFloorObservation::AssertedVerified {
                        tenant_id: t1.clone(),
                        floors: exhausted,
                    },
                    &AnchorRead::AssertedFreshVerified {
                        tenant_id: t1.clone(),
                        floors: exhausted,
                    },
                    &[],
                    0,
                ),
                ReconcileOutcome::RecoveryRequired
            );
        }

        // Restore admission fence with anchor checkpoint digest binding.
        let d_origin = Sha512Digest::from_bytes([0xCC; 64]);
        let complete_origin =
            |epoch: u64, digest: Sha512Digest| AssertedReplayChain::AssertedComplete {
                origin: AnchoredCheckpoint { epoch, digest },
            };
        // Backup equals fresh anchor, tenant & digest match, local <= anchor -> Admit.
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                10,
                &d_match,
                10,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 10,
                    anchor_digest: d_match,
                    replay_chain: AssertedReplayChain::Incomplete,
                }
            ),
            RestoreDecision::Admit
        );
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                10,
                &d_match,
                8,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 10,
                    anchor_digest: d_match,
                    replay_chain: AssertedReplayChain::Incomplete,
                }
            ),
            RestoreDecision::Admit
        );
        // Cross-tenant backup or anchor mismatch -> Refused before evaluating epochs.
        assert_eq!(
            restore_admission(
                &t1,
                &t2,
                10,
                &d_match,
                10,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 10,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(10, d_match),
                }
            ),
            RestoreDecision::Refused
        );
        assert_eq!(
            restore_admission(
                &t1,
                &t2,
                99,
                &d_match,
                99,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 10,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(10, d_match),
                }
            ),
            RestoreDecision::Refused
        );
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                10,
                &d_match,
                10,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t2.clone(),
                    anchor_epoch: 10,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(10, d_match),
                }
            ),
            RestoreDecision::Refused
        );
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                99,
                &d_match,
                99,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t2.clone(),
                    anchor_epoch: 10,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(10, d_match),
                }
            ),
            RestoreDecision::Refused
        );
        // Same-epoch fork (backup_epoch == anchor_epoch, differing digest) -> DigestMismatch.
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                10,
                &d_fork,
                10,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 10,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(10, d_match),
                }
            ),
            RestoreDecision::DigestMismatch
        );
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                10,
                &d_fork,
                8,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 10,
                    anchor_digest: d_match,
                    replay_chain: AssertedReplayChain::Incomplete,
                }
            ),
            RestoreDecision::DigestMismatch
        );
        // Backup ahead of anchor (forged or unanchored epoch) -> AheadOfAnchor even without replay.
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                1000,
                &d_match,
                5,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 5,
                    anchor_digest: d_match,
                    replay_chain: AssertedReplayChain::Incomplete,
                }
            ),
            RestoreDecision::AheadOfAnchor
        );
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                11,
                &d_match,
                10,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 10,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(10, d_match),
                }
            ),
            RestoreDecision::AheadOfAnchor
        );
        // Local ahead of anchor -> AheadOfAnchor unconditionally (even if digest matches).
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                10,
                &d_match,
                11,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 10,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(10, d_match),
                }
            ),
            RestoreDecision::AheadOfAnchor
        );
        // Trailing backup requires AssertedComplete chain with origin matching (epoch, digest).
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                10,
                &d_origin,
                10,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 11,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(10, d_origin),
                }
            ),
            RestoreDecision::ReplayRequired
        );
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                8,
                &d_origin,
                9,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 11,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(8, d_origin),
                }
            ),
            RestoreDecision::ReplayRequired
        );
        // Trailing backup with matching origin epoch but forged digest -> DigestMismatch.
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                10,
                &d_fork,
                10,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 11,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(10, d_origin),
                }
            ),
            RestoreDecision::DigestMismatch
        );
        // Trailing backup with wrong origin epoch -> Refused.
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                10,
                &d_origin,
                10,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 11,
                    anchor_digest: d_match,
                    replay_chain: complete_origin(9, d_origin),
                }
            ),
            RestoreDecision::Refused
        );
        // Incomplete chain -> Refused.
        assert_eq!(
            restore_admission(
                &t1,
                &t1,
                10,
                &d_origin,
                10,
                &RestoreAnchorRead::AssertedFreshVerified {
                    tenant_id: t1.clone(),
                    anchor_epoch: 11,
                    anchor_digest: d_match,
                    replay_chain: AssertedReplayChain::Incomplete,
                }
            ),
            RestoreDecision::Refused
        );
        for bad in [
            RestoreAnchorRead::Stale,
            RestoreAnchorRead::Missing,
            RestoreAnchorRead::Unverifiable,
        ] {
            assert_eq!(
                restore_admission(&t1, &t1, 100, &d_match, 0, &bad),
                RestoreDecision::Refused
            );
        }
        Ok(())
    }
}

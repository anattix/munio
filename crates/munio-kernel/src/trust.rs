//! Monotonic trust-floor admission and independent freshness-anchor reconciliation.

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::FloorCheckpoint;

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

/// Verified acknowledgement record returned by the independent freshness anchor.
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
    /// Independent anchor returned a cryptographically verified acknowledgement record.
    Verified(AnchorAckRecord),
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
    /// Advance is not yet acknowledged by a matching anchor record; must not report success.
    Pending,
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
/// Yields [`AdvanceOutcome::Committed`] if and only if `ack` is [`AnchorAckState::Verified`]
/// and matches `pending` on `tenant_id`, `trust_root_id`, `role_id`, `sequence`, and
/// `checkpoint_digest`.
#[must_use]
pub fn commit_advance(pending: &PendingAdvance, ack: &AnchorAckState) -> AdvanceOutcome {
    match ack {
        AnchorAckState::Verified(record) => {
            let matches = record.tenant_id == pending.tenant_id
                && record.trust_root_id == pending.trust_root_id
                && record.role_id == pending.role_id
                && record.sequence == pending.sequence
                && record.checkpoint_digest == pending.checkpoint_digest;
            if matches {
                AdvanceOutcome::Committed
            } else {
                AdvanceOutcome::Pending
            }
        }
        AnchorAckState::Uncertain => AdvanceOutcome::Unknown,
        AnchorAckState::Absent => AdvanceOutcome::Pending,
    }
}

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

/// Freshness-anchor observation used during floor reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorRead {
    /// Anchor returned a verified checkpoint; `nonce_matches` proves freshness.
    FreshVerified {
        /// Whether the challenge nonce matches the current reconciliation request.
        nonce_matches: bool,
        /// Anchored monotonic floor vector.
        floors: FloorVector,
    },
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
    /// Anchor was missing, stale, unverifiable, or recovery generation is exhausted.
    RecoveryRequired,
}

/// Reconcile `restored` floors with `anchor` and endpoint `receipts`.
///
/// Returns [`ReconcileOutcome::RecoveryRequired`] whenever `anchor` is missing, stale
/// (`nonce_matches == false`), or unverifiable, or when the maximum observed
/// `recovery_generation` cannot be incremented strictly below `u64::MAX`.
#[must_use]
pub fn reconcile(
    restored: &FloorVector,
    anchor: &AnchorRead,
    receipts: &[FloorVector],
) -> ReconcileOutcome {
    let AnchorRead::FreshVerified {
        nonce_matches: true,
        floors: anchor_floors,
    } = *anchor
    else {
        return ReconcileOutcome::RecoveryRequired;
    };

    let mut trust_floor = restored.trust_floor.max(anchor_floors.trust_floor);
    let mut revocation_epoch = restored
        .revocation_epoch
        .max(anchor_floors.revocation_epoch);
    let mut profile_epoch = restored.profile_epoch.max(anchor_floors.profile_epoch);
    let mut max_gen = restored
        .recovery_generation
        .max(anchor_floors.recovery_generation);

    for receipt in receipts {
        trust_floor = trust_floor.max(receipt.trust_floor);
        revocation_epoch = revocation_epoch.max(receipt.revocation_epoch);
        profile_epoch = profile_epoch.max(receipt.profile_epoch);
        max_gen = max_gen.max(receipt.recovery_generation);
    }

    if max_gen >= u64::MAX - 1 {
        return ReconcileOutcome::RecoveryRequired;
    }

    ReconcileOutcome::Reconciled(FloorVector {
        trust_floor,
        revocation_epoch,
        profile_epoch,
        recovery_generation: max_gen + 1,
    })
}

/// Freshness-anchor observation used during restore admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreAnchorRead {
    /// Freshly verified anchor epoch and anchored replay-chain completeness flag.
    FreshVerified {
        /// Latest epoch acknowledged by the independent anchor.
        anchor_epoch: u64,
        /// Whether the anchored checkpoint chain from `backup_epoch` to `anchor_epoch` is complete.
        chain_complete: bool,
    },
    /// Anchor response was stale (nonce mismatch).
    Stale,
    /// Anchor is missing or unreachable.
    Missing,
    /// Anchor signature or integrity check failed.
    Unverifiable,
}

/// Epoch-fenced restore admission decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreDecision {
    /// Backup epoch equals the fresh anchor epoch and is at or ahead of local state; safe to admit.
    Admit,
    /// Backup trails the fresh anchor epoch, local does not exceed the anchor, and the anchored
    /// replay chain is complete.
    ReplayRequired,
    /// Either the backup epoch or the local epoch exceeds the fresh anchor epoch; refuse before
    /// any replay or admission to prevent unanchored forks or forged-epoch admission.
    AheadOfAnchor,
    /// Anchor is missing/stale/unverifiable or the replay chain is incomplete; stay fenced.
    Refused,
}

/// Decide whether a backup at `backup_epoch` may be admitted as authoritative given
/// `local_epoch` and `anchor_read`.
///
/// Admission rules under a fresh verified anchor:
/// - If `backup_epoch > anchor_epoch || local_epoch > anchor_epoch`, returns
///   [`RestoreDecision::AheadOfAnchor`] unconditionally (even if `chain_complete == true`).
/// - If `backup_epoch == anchor_epoch` (and hence `local_epoch <= anchor_epoch`), returns
///   [`RestoreDecision::Admit`].
/// - If `backup_epoch < anchor_epoch` (and `local_epoch <= anchor_epoch`), returns
///   [`RestoreDecision::ReplayRequired`] when `chain_complete` is `true`, otherwise
///   [`RestoreDecision::Refused`].
/// - If the freshness anchor is missing, stale, or unverifiable, returns
///   [`RestoreDecision::Refused`].
#[must_use]
pub const fn restore_admission(
    backup_epoch: u64,
    local_epoch: u64,
    anchor_read: &RestoreAnchorRead,
) -> RestoreDecision {
    let RestoreAnchorRead::FreshVerified {
        anchor_epoch,
        chain_complete,
    } = *anchor_read
    else {
        return RestoreDecision::Refused;
    };

    if backup_epoch > anchor_epoch || local_epoch > anchor_epoch {
        RestoreDecision::AheadOfAnchor
    } else if backup_epoch == anchor_epoch {
        RestoreDecision::Admit
    } else if chain_complete {
        RestoreDecision::ReplayRequired
    } else {
        RestoreDecision::Refused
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
    }

    fn symbolic_tenant_id() -> TenantId {
        let Ok(t0) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab") else {
            unreachable!();
        };
        let Ok(t1) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac") else {
            unreachable!();
        };
        if kani::any() { t0 } else { t1 }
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
            1 => AnchorAckState::Verified(AnchorAckRecord {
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
            AnchorAckState::Verified(record) => {
                let exact_match = record.tenant_id == pending.tenant_id
                    && record.trust_root_id == pending.trust_root_id
                    && record.role_id == pending.role_id
                    && record.sequence == pending.sequence
                    && record.checkpoint_digest == pending.checkpoint_digest;
                if exact_match {
                    assert_eq!(outcome, AdvanceOutcome::Committed);
                    assert!(outcome.is_success_response());
                } else {
                    assert_eq!(outcome, AdvanceOutcome::Pending);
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
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_floor_anchor_reconcile() {
        let restored = FloorVector {
            trust_floor: kani::any(),
            revocation_epoch: kani::any(),
            profile_epoch: kani::any(),
            recovery_generation: kani::any(),
        };
        let anchor_floors = FloorVector {
            trust_floor: kani::any(),
            revocation_epoch: kani::any(),
            profile_epoch: kani::any(),
            recovery_generation: kani::any(),
        };
        let anchor_kind: u8 = kani::any();
        let nonce_matches: bool = kani::any();
        let anchor = match anchor_kind {
            0 => AnchorRead::FreshVerified {
                nonce_matches,
                floors: anchor_floors,
            },
            1 => AnchorRead::Missing,
            _ => AnchorRead::Unverifiable,
        };
        let r0 = FloorVector {
            trust_floor: kani::any(),
            revocation_epoch: kani::any(),
            profile_epoch: kani::any(),
            recovery_generation: kani::any(),
        };
        let receipts = [r0];
        let count: usize = kani::any();
        kani::assume(count <= 1);
        let res = reconcile(&restored, &anchor, &receipts[..count]);

        if anchor_kind != 0 || !nonce_matches {
            assert_eq!(res, ReconcileOutcome::RecoveryRequired);
        } else if let ReconcileOutcome::Reconciled(out) = res {
            assert!(out.trust_floor >= restored.trust_floor);
            assert!(out.trust_floor >= anchor_floors.trust_floor);
            assert!(out.revocation_epoch >= restored.revocation_epoch);
            assert!(out.revocation_epoch >= anchor_floors.revocation_epoch);
            assert!(out.profile_epoch >= restored.profile_epoch);
            assert!(out.profile_epoch >= anchor_floors.profile_epoch);
            assert!(out.recovery_generation > restored.recovery_generation);
            assert!(out.recovery_generation > anchor_floors.recovery_generation);
            if count == 1 {
                assert!(out.trust_floor >= r0.trust_floor);
                assert!(out.revocation_epoch >= r0.revocation_epoch);
                assert!(out.profile_epoch >= r0.profile_epoch);
                assert!(out.recovery_generation > r0.recovery_generation);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_restore_epoch_fence() {
        let backup_epoch: u64 = kani::any();
        let local_epoch: u64 = kani::any();
        let anchor_epoch: u64 = kani::any();
        let chain_complete: bool = kani::any();
        let kind: u8 = kani::any();
        let anchor = match kind {
            0 => RestoreAnchorRead::FreshVerified {
                anchor_epoch,
                chain_complete,
            },
            1 => RestoreAnchorRead::Stale,
            2 => RestoreAnchorRead::Missing,
            _ => RestoreAnchorRead::Unverifiable,
        };

        let decision = restore_admission(backup_epoch, local_epoch, &anchor);
        if kind != 0 {
            assert_eq!(decision, RestoreDecision::Refused);
        } else if backup_epoch > anchor_epoch || local_epoch > anchor_epoch {
            assert_eq!(decision, RestoreDecision::AheadOfAnchor);
        } else if backup_epoch == anchor_epoch {
            assert_eq!(decision, RestoreDecision::Admit);
        } else if chain_complete {
            assert_eq!(decision, RestoreDecision::ReplayRequired);
        } else {
            assert_eq!(decision, RestoreDecision::Refused);
        }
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
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;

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
        let c_other_tenant = checkpoint(&t2, 6, 0x6A);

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
        // Cross-tenant current or anchor mismatch is rejected.
        assert_eq!(
            evaluate_trust_floor(Some(&c5), None, &c_other_tenant),
            Err(KernelError::TenantMismatch)
        );
        assert_eq!(
            evaluate_trust_floor(None, Some(&c6_a), &c_other_tenant),
            Err(KernelError::TenantMismatch)
        );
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

        let committed = commit_advance(&pending, &AnchorAckState::Verified(matching.clone()));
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

        // Each single-field mismatch stays Pending.
        let mismatches = [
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
            AnchorAckRecord {
                checkpoint_digest: d2,
                ..matching
            },
        ];
        for bad in mismatches {
            assert_eq!(
                commit_advance(&pending, &AnchorAckState::Verified(bad)),
                AdvanceOutcome::Pending
            );
        }
        Ok(())
    }

    #[test]
    fn reconcile_and_restore_admission_enforce_anchor_freshness_and_epoch_fence() {
        let restored = FloorVector {
            trust_floor: 5,
            revocation_epoch: 10,
            profile_epoch: 2,
            recovery_generation: 3,
        };
        let anchor_floors = FloorVector {
            trust_floor: 7,
            revocation_epoch: 8,
            profile_epoch: 4,
            recovery_generation: 6,
        };
        let receipt = FloorVector {
            trust_floor: 6,
            revocation_epoch: 12,
            profile_epoch: 3,
            recovery_generation: 9,
        };

        assert_eq!(
            reconcile(
                &restored,
                &AnchorRead::FreshVerified {
                    nonce_matches: true,
                    floors: anchor_floors,
                },
                &[receipt],
            ),
            ReconcileOutcome::Reconciled(FloorVector {
                trust_floor: 7,
                revocation_epoch: 12,
                profile_epoch: 4,
                recovery_generation: 10,
            })
        );
        // Stale, missing, unverifiable, or near-max generation all yield RecoveryRequired.
        assert_eq!(
            reconcile(
                &restored,
                &AnchorRead::FreshVerified {
                    nonce_matches: false,
                    floors: anchor_floors,
                },
                &[],
            ),
            ReconcileOutcome::RecoveryRequired
        );
        assert_eq!(
            reconcile(&restored, &AnchorRead::Missing, &[]),
            ReconcileOutcome::RecoveryRequired
        );
        assert_eq!(
            reconcile(&restored, &AnchorRead::Unverifiable, &[]),
            ReconcileOutcome::RecoveryRequired
        );
        let near_max = FloorVector {
            recovery_generation: u64::MAX - 1,
            ..restored
        };
        assert_eq!(
            reconcile(
                &near_max,
                &AnchorRead::FreshVerified {
                    nonce_matches: true,
                    floors: anchor_floors,
                },
                &[],
            ),
            ReconcileOutcome::RecoveryRequired
        );
        let ok_below_max = FloorVector {
            recovery_generation: u64::MAX - 2,
            ..restored
        };
        assert_eq!(
            reconcile(
                &ok_below_max,
                &AnchorRead::FreshVerified {
                    nonce_matches: true,
                    floors: anchor_floors,
                },
                &[],
            ),
            ReconcileOutcome::Reconciled(FloorVector {
                trust_floor: 7,
                revocation_epoch: 10,
                profile_epoch: 4,
                recovery_generation: u64::MAX - 1,
            })
        );

        // Restore admission fence.
        // Backup equals fresh anchor and local <= anchor -> Admit.
        assert_eq!(
            restore_admission(
                10,
                10,
                &RestoreAnchorRead::FreshVerified {
                    anchor_epoch: 10,
                    chain_complete: false,
                }
            ),
            RestoreDecision::Admit
        );
        assert_eq!(
            restore_admission(
                10,
                8,
                &RestoreAnchorRead::FreshVerified {
                    anchor_epoch: 10,
                    chain_complete: false,
                }
            ),
            RestoreDecision::Admit
        );
        // Backup ahead of anchor (forged or unanchored epoch) -> AheadOfAnchor even without replay.
        assert_eq!(
            restore_admission(
                1000,
                5,
                &RestoreAnchorRead::FreshVerified {
                    anchor_epoch: 5,
                    chain_complete: false,
                }
            ),
            RestoreDecision::AheadOfAnchor
        );
        assert_eq!(
            restore_admission(
                11,
                10,
                &RestoreAnchorRead::FreshVerified {
                    anchor_epoch: 10,
                    chain_complete: true,
                }
            ),
            RestoreDecision::AheadOfAnchor
        );
        // Local ahead of anchor -> AheadOfAnchor unconditionally (even if chain_complete == true).
        assert_eq!(
            restore_admission(
                10,
                11,
                &RestoreAnchorRead::FreshVerified {
                    anchor_epoch: 10,
                    chain_complete: true,
                }
            ),
            RestoreDecision::AheadOfAnchor
        );
        // Backup trails anchor with local <= anchor -> ReplayRequired iff chain_complete, else Refused.
        assert_eq!(
            restore_admission(
                10,
                10,
                &RestoreAnchorRead::FreshVerified {
                    anchor_epoch: 11,
                    chain_complete: true,
                }
            ),
            RestoreDecision::ReplayRequired
        );
        assert_eq!(
            restore_admission(
                8,
                9,
                &RestoreAnchorRead::FreshVerified {
                    anchor_epoch: 11,
                    chain_complete: true,
                }
            ),
            RestoreDecision::ReplayRequired
        );
        assert_eq!(
            restore_admission(
                10,
                10,
                &RestoreAnchorRead::FreshVerified {
                    anchor_epoch: 11,
                    chain_complete: false,
                }
            ),
            RestoreDecision::Refused
        );
        for bad in [
            RestoreAnchorRead::Stale,
            RestoreAnchorRead::Missing,
            RestoreAnchorRead::Unverifiable,
        ] {
            assert_eq!(restore_admission(100, 0, &bad), RestoreDecision::Refused);
        }
    }
}

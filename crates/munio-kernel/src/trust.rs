//! Monotonic trust-floor admission and independent freshness-anchor reconciliation.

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
}

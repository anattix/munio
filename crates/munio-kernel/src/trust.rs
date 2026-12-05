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
        if candidate_epoch == anchor_epoch && !same_digest {
            return Err(KernelError::AnchorDigestMismatch);
        }
    }
    Ok(FloorAdmission::Accepted {
        new_epoch: candidate_epoch,
    })
}

/// Evaluate whether `candidate` may advance the trust floor given the local `current` checkpoint
/// and the independent `anchor` checkpoint.
///
/// The sentinel value `u64::MAX` is reserved and refused for candidate, current, and anchor epochs
/// so the trust floor can never be permanently frozen against future revocations. When
/// `candidate.epoch == anchor.epoch` (for example after a crash between anchor acknowledgement and
/// local commit), `candidate.tenant_id` and `candidate.state_digest` must match `anchor` to
/// prevent equivocation or forked checkpoints.
///
/// # Errors
///
/// Returns [`KernelError::EpochExhausted`] if any epoch equals `u64::MAX`,
/// [`KernelError::TenantMismatch`] if `current` or `anchor` belongs to a different tenant,
/// [`KernelError::TrustFloorDowngrade`] if `candidate.epoch <= current.epoch`,
/// [`KernelError::AnchorEpochAhead`] if `candidate.epoch < anchor.epoch`, or
/// [`KernelError::AnchorDigestMismatch`] if `candidate.epoch == anchor.epoch` with a differing
/// `state_digest`.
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
            assert!(new_epoch < u64::MAX);
            if let Some((same_tenant, c)) = current {
                assert!(same_tenant);
                assert!(new_epoch > c);
            }
            if let Some((same_tenant, a, same_digest)) = anchor {
                assert!(same_tenant);
                assert!(new_epoch >= a);
                if new_epoch == a {
                    assert!(same_digest);
                }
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

        let c1 = checkpoint(&t1, 1, 0x01);
        let c4 = checkpoint(&t1, 4, 0x04);
        let c5 = checkpoint(&t1, 5, 0x05);
        let c6_a = checkpoint(&t1, 6, 0x6A);
        let c6_b = checkpoint(&t1, 6, 0x6B);
        let c7 = checkpoint(&t1, 7, 0x07);
        let c_max = checkpoint(&t1, u64::MAX, 0xFF);
        let c_other_tenant = checkpoint(&t2, 6, 0x6A);

        assert_eq!(
            evaluate_trust_floor(None, None, &c1),
            Ok(FloorAdmission::Accepted { new_epoch: 1 })
        );
        assert_eq!(
            evaluate_trust_floor(Some(&c5), Some(&c5), &c6_a),
            Ok(FloorAdmission::Accepted { new_epoch: 6 })
        );
        // Equal epoch to anchor succeeds when tenant and digest match (crash-recovery path).
        assert_eq!(
            evaluate_trust_floor(Some(&c5), Some(&c6_a), &c6_a),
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
        // Sentinel u64::MAX refusal on candidate, current, and anchor.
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

//! Monotonic trust-floor admission and independent freshness-anchor reconciliation.

use crate::KernelError;

/// Result of a monotonic trust-floor admission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorAdmission {
    /// Candidate epoch strictly advances the floor and satisfies the freshness anchor.
    Accepted {
        /// New accepted monotonic epoch.
        new_epoch: u64,
    },
}

/// Evaluate whether `candidate_epoch` may advance the trust floor given the local `current_epoch`
/// and the independent `anchor_epoch`.
///
/// # Errors
///
/// Returns [`KernelError::TrustFloorDowngrade`] if `candidate_epoch <= current_epoch`, or
/// [`KernelError::AnchorEpochAhead`] if `candidate_epoch < anchor_epoch`.
pub fn evaluate_trust_floor(
    current_epoch: Option<u64>,
    anchor_epoch: Option<u64>,
    candidate_epoch: u64,
) -> Result<FloorAdmission, KernelError> {
    if let Some(current) = current_epoch
        && candidate_epoch <= current
    {
        return Err(KernelError::TrustFloorDowngrade {
            current,
            candidate: candidate_epoch,
        });
    }
    if let Some(anchor) = anchor_epoch
        && candidate_epoch < anchor
    {
        return Err(KernelError::AnchorEpochAhead {
            anchor,
            candidate: candidate_epoch,
        });
    }
    Ok(FloorAdmission::Accepted {
        new_epoch: candidate_epoch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_monotonic_advance_and_anchor_floor() {
        assert_eq!(
            evaluate_trust_floor(None, None, 1),
            Ok(FloorAdmission::Accepted { new_epoch: 1 })
        );
        assert_eq!(
            evaluate_trust_floor(Some(5), Some(5), 6),
            Ok(FloorAdmission::Accepted { new_epoch: 6 })
        );
        assert_eq!(
            evaluate_trust_floor(Some(5), Some(6), 6),
            Ok(FloorAdmission::Accepted { new_epoch: 6 })
        );
        assert_eq!(
            evaluate_trust_floor(Some(5), None, 5),
            Err(KernelError::TrustFloorDowngrade {
                current: 5,
                candidate: 5,
            })
        );
        assert_eq!(
            evaluate_trust_floor(Some(5), None, 4),
            Err(KernelError::TrustFloorDowngrade {
                current: 5,
                candidate: 4,
            })
        );
        assert_eq!(
            evaluate_trust_floor(Some(3), Some(7), 6),
            Err(KernelError::AnchorEpochAhead {
                anchor: 7,
                candidate: 6,
            })
        );
    }
}

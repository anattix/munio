//! Distinct-human quorum counting for high-impact authorization decisions.

use alloc::collections::BTreeSet;

use munio_contracts::ids::PrincipalId;

use crate::KernelError;

/// Outcome of a distinct-human quorum evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuorumDecision {
    /// Distinct canonical approvers met or exceeded the required threshold.
    Met {
        /// Number of unique valid approvers counted.
        distinct_approvers: usize,
    },
}

/// Evaluate whether `approver_ids` contains at least `required` distinct canonical principals.
///
/// Callers must parse each approver into a canonical [`PrincipalId`] before calling this function
/// so case variants, whitespace, control characters, and zero-width code points cannot inflate
/// the distinct approver count. Duplicate entries for the same principal are collapsed so a single
/// human cannot satisfy a multi-person quorum.
///
/// # Errors
///
/// Returns [`KernelError::InvalidQuorumThreshold`] if `required == 0`, or
/// [`KernelError::QuorumNotMet`] if fewer than `required` distinct principals approved.
pub fn evaluate_quorum(
    required: usize,
    approver_ids: &[PrincipalId],
) -> Result<QuorumDecision, KernelError> {
    if required == 0 {
        return Err(KernelError::InvalidQuorumThreshold);
    }
    let mut distinct: BTreeSet<&PrincipalId> = BTreeSet::new();
    for principal in approver_ids {
        distinct.insert(principal);
    }
    if distinct.len() >= required {
        Ok(QuorumDecision::Met {
            distinct_approvers: distinct.len(),
        })
    } else {
        Err(KernelError::QuorumNotMet {
            required,
            distinct: distinct.len(),
        })
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn quorum_rejects_zero_threshold_and_bounds_distinct_count() {
        let required: usize = kani::any();
        kani::assume(required <= 4);
        let a_choice: bool = kani::any();
        let b_choice: bool = kani::any();
        let p0 = match PrincipalId::parse(if a_choice { "alice" } else { "bob" }) {
            Ok(p) => p,
            Err(_) => return,
        };
        let p1 = match PrincipalId::parse(if b_choice { "alice" } else { "bob" }) {
            Ok(p) => p,
            Err(_) => return,
        };
        let approvers = [p0, p1];
        let res = evaluate_quorum(required, &approvers);
        if required == 0 {
            assert_eq!(res, Err(KernelError::InvalidQuorumThreshold));
        } else if let Ok(QuorumDecision::Met { distinct_approvers }) = res {
            assert!(distinct_approvers >= required);
            assert!(distinct_approvers <= approvers.len());
        } else if let Err(KernelError::QuorumNotMet {
            required: r,
            distinct,
        }) = res
        {
            assert_eq!(r, required);
            assert!(distinct < required);
        }
    }
}

#[cfg(test)]
mod tests {
    use munio_contracts::ids::PrincipalIdError;

    use super::*;

    #[test]
    fn counts_distinct_principals_and_rejects_duplicate_self_quorum() -> Result<(), PrincipalIdError>
    {
        let alice = PrincipalId::parse("alice")?;
        let bob = PrincipalId::parse("bob")?;

        assert_eq!(
            evaluate_quorum(0, core::slice::from_ref(&alice)),
            Err(KernelError::InvalidQuorumThreshold)
        );
        assert_eq!(
            evaluate_quorum(2, &[alice.clone(), alice.clone()]),
            Err(KernelError::QuorumNotMet {
                required: 2,
                distinct: 1,
            })
        );
        assert_eq!(
            evaluate_quorum(2, &[alice.clone(), bob, alice]),
            Ok(QuorumDecision::Met {
                distinct_approvers: 2,
            })
        );
        Ok(())
    }

    #[test]
    fn cosmetic_principal_variants_are_rejected_before_quorum() {
        for bad in ["Alice", "alice ", " alice", "alice\u{200b}", "\u{ff41}lice"] {
            assert_eq!(
                PrincipalId::parse(bad),
                Err(PrincipalIdError::InvalidFormat)
            );
        }
    }
}

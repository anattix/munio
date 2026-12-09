//! Distinct-principal quorum counting for high-impact authorization decisions.

use munio_contracts::ids::PrincipalId;

use crate::KernelError;

/// Maximum number of approver entries accepted in a single quorum evaluation.
///
/// Bounding the input slice guarantees deterministic sub-millisecond evaluation without heap
/// allocation and prevents quadratic CPU exhaustion from untrusted approver lists.
pub const MAX_QUORUM_APPROVERS: usize = 1024;

/// Outcome of a distinct-principal quorum evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuorumDecision {
    /// Distinct canonical approvers met or exceeded the required threshold.
    Met {
        /// Number of unique valid approvers counted.
        distinct_approvers: usize,
    },
}

/// Count distinct elements in `items` without heap allocation.
fn count_distinct<K: Eq>(items: &[K]) -> usize {
    let mut distinct: usize = 0;
    for (idx, candidate) in items.iter().enumerate() {
        if !items[..idx].iter().any(|prev| prev == candidate) {
            distinct = distinct.saturating_add(1);
        }
    }
    distinct
}

/// Evaluate whether `approver_ids` contains at least `required` distinct keys.
///
/// # Errors
///
/// Returns [`KernelError::InvalidQuorumThreshold`] if `required == 0`,
/// [`KernelError::TooManyQuorumApprovers`] if `approver_ids.len() > MAX_QUORUM_APPROVERS`, or
/// [`KernelError::QuorumNotMet`] if fewer than `required` distinct keys approved.
pub fn evaluate_quorum_keys<K: Eq>(
    required: usize,
    approver_ids: &[K],
) -> Result<QuorumDecision, KernelError> {
    if required == 0 {
        return Err(KernelError::InvalidQuorumThreshold);
    }
    if approver_ids.len() > MAX_QUORUM_APPROVERS {
        return Err(KernelError::TooManyQuorumApprovers {
            max: MAX_QUORUM_APPROVERS,
            found: approver_ids.len(),
        });
    }
    let distinct = count_distinct(approver_ids);
    if distinct >= required {
        Ok(QuorumDecision::Met {
            distinct_approvers: distinct,
        })
    } else {
        Err(KernelError::QuorumNotMet { required, distinct })
    }
}

/// Evaluate whether `approver_ids` contains at least `required` distinct canonical principals.
///
/// Callers must parse each approver into a canonical [`PrincipalId`] before calling this function
/// so case variants, whitespace, control characters, and zero-width code points cannot inflate
/// the distinct approver count. Duplicate entries for the same canonical principal are collapsed.
/// Binding each [`PrincipalId`] to an authenticated distinct human subject (and preventing alias
/// or service-identity substitution) is enforced by the upstream authentication and authorization
/// layer before invoking this pure decision function.
///
/// # Errors
///
/// Returns [`KernelError::InvalidQuorumThreshold`] if `required == 0`,
/// [`KernelError::TooManyQuorumApprovers`] if `approver_ids.len() > MAX_QUORUM_APPROVERS`, or
/// [`KernelError::QuorumNotMet`] if fewer than `required` distinct principals approved.
pub fn evaluate_quorum(
    required: usize,
    approver_ids: &[PrincipalId],
) -> Result<QuorumDecision, KernelError> {
    evaluate_quorum_keys(required, approver_ids)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn quorum_rejects_zero_threshold_and_bounds_distinct_count() {
        let required: usize = kani::any();
        kani::assume(required <= 4);
        let approvers: [u8; 3] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 3);
        let [a, b, c] = approvers;
        let expected_distinct = match len {
            0 => 0,
            1 => 1,
            2 => 1 + usize::from(b != a),
            _ => 1 + usize::from(b != a) + usize::from(c != a && c != b),
        };
        let slice = &approvers[..len];
        let res = evaluate_quorum_keys(required, slice);
        let expected = if required == 0 {
            Err(KernelError::InvalidQuorumThreshold)
        } else if expected_distinct >= required {
            Ok(QuorumDecision::Met {
                distinct_approvers: expected_distinct,
            })
        } else {
            Err(KernelError::QuorumNotMet {
                required,
                distinct: expected_distinct,
            })
        };
        assert_eq!(res, expected);
        if let Ok(QuorumDecision::Met { distinct_approvers }) = res {
            assert!(distinct_approvers >= required);
            assert!(distinct_approvers <= slice.len());
        }
        kani::cover!(matches!(res, Ok(QuorumDecision::Met { .. })));
        kani::cover!(matches!(res, Err(KernelError::QuorumNotMet { .. })));
        kani::cover!(res == Err(KernelError::InvalidQuorumThreshold));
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

    #[test]
    fn enforces_maximum_approver_slice_bound() {
        let exact = [7u8; MAX_QUORUM_APPROVERS];
        assert_eq!(
            evaluate_quorum_keys(1, &exact),
            Ok(QuorumDecision::Met {
                distinct_approvers: 1,
            })
        );

        let too_many = [7u8; MAX_QUORUM_APPROVERS + 1];
        assert_eq!(
            evaluate_quorum_keys(1, &too_many),
            Err(KernelError::TooManyQuorumApprovers {
                max: MAX_QUORUM_APPROVERS,
                found: MAX_QUORUM_APPROVERS + 1,
            })
        );
    }
}

//! Distinct-human quorum counting for high-impact authorization decisions.

use alloc::collections::BTreeSet;

use crate::KernelError;

/// Outcome of a distinct-human quorum evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuorumDecision {
    /// Distinct non-empty approvers met or exceeded the required threshold.
    Met {
        /// Number of unique valid approvers counted.
        distinct_approvers: usize,
    },
}

/// Evaluate whether `approver_ids` contains at least `required` distinct non-empty principals.
///
/// Duplicate entries for the same principal are collapsed so a single human cannot satisfy
/// a multi-person quorum.
///
/// # Errors
///
/// Returns [`KernelError::InvalidQuorumThreshold`] if `required == 0`, or
/// [`KernelError::QuorumNotMet`] if fewer than `required` distinct principals approved.
pub fn evaluate_quorum(
    required: usize,
    approver_ids: &[&str],
) -> Result<QuorumDecision, KernelError> {
    if required == 0 {
        return Err(KernelError::InvalidQuorumThreshold);
    }
    let mut distinct: BTreeSet<&str> = BTreeSet::new();
    for raw in approver_ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            distinct.insert(trimmed);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_distinct_principals_and_rejects_duplicate_self_quorum() {
        assert_eq!(
            evaluate_quorum(0, &["alice"]),
            Err(KernelError::InvalidQuorumThreshold)
        );
        assert_eq!(
            evaluate_quorum(2, &["alice", "alice", "   "]),
            Err(KernelError::QuorumNotMet {
                required: 2,
                distinct: 1,
            })
        );
        assert_eq!(
            evaluate_quorum(2, &["alice", "bob", "alice"]),
            Ok(QuorumDecision::Met {
                distinct_approvers: 2,
            })
        );
    }
}

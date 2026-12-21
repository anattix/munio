//! Typed error taxonomy for the independent freshness-anchor authority and client boundary.

use core::fmt;

/// Typed failure returned by freshness-anchor encoding, persistence, signing, verification, and
/// anchor-first coordination operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustAnchorError {
    /// Caller supplied malformed or out-of-contract input.
    InvalidInput(&'static str),
    /// Cryptographic co-signature signing failed inside the custody boundary.
    SigningFailed,
    /// Cryptographic co-signature, digest, or subject framing verification failed.
    VerificationFailed(&'static str),
    /// Fresh-head challenge nonce did not match the caller's request nonce.
    StaleNonce,
    /// Checkpoint, acknowledgement, or head payload belonged to a different tenant.
    TenantMismatch,
    /// Acknowledgement or replay coordinate did not match the expected checkpoint coordinate.
    CoordinateMismatch,
    /// Candidate checkpoint regressed sequence, floor vector, or key-set epoch.
    SequenceRegression {
        /// Latest committed anchor sequence.
        current: u64,
        /// Rejected candidate sequence.
        candidate: u64,
    },
    /// Candidate checkpoint skipped past the single checked successor sequence.
    SequenceJump {
        /// Expected next monotonic sequence.
        expected: u64,
        /// Rejected candidate sequence.
        candidate: u64,
    },
    /// Independent anchor already committed a different checkpoint digest at `sequence`.
    Conflict {
        /// Conflicting checkpoint sequence number.
        sequence: u64,
    },
    /// Monotonic sequence counter reached or exceeded the reserved exhaustion ceiling.
    EpochExhausted,
    /// Checkpoint hash chain (`prev_checkpoint_digest`) did not match the prior entry or genesis.
    ChainBroken {
        /// Sequence number at which hash-chain continuity failed.
        sequence: u64,
    },
    /// Anchor directory lock is currently held by another writer or reader.
    LockContention,
    /// Persisted anchor log or kind marker failed structural or integrity validation.
    CorruptLog(&'static str),
    /// An ancestor directory along a custody path has unsafe ownership or permissions.
    UnsafeAncestorPermissions(&'static str),
    /// A hard-linked entry (`nlink != 1`) was refused inside an isolated custody directory.
    HardLinkedEntry(&'static str),
    /// A non-empty tenant log has no matching persisted rollback record in its paired high-water
    /// store.
    MissingHighWaterRecord,
    /// Configured isolated high-water store directory does not exist on disk.
    HighWaterStoreMissing,
    /// Anchor log reached its configured entry or byte capacity bound.
    CapacityExceeded(&'static str),
    /// Requested replay verification span exceeds the verifier's configured `max_replay_entries`
    /// limit. Compact the anchor log within budget or raise
    /// [`crate::AnchorVerifier::with_max_replay_entries`].
    ReplaySpanExceedsLimit {
        /// Inclusive number of checkpoints required to bridge the replay span.
        required_span: u64,
        /// Configured verifier `max_replay_entries` ceiling.
        max_replay_entries: usize,
    },
    /// Strict in-process challenge nonce tracking quota was exhausted.
    NonceQuotaExhausted,
    /// Requested replay sequence precedes the earliest entry retained after authenticated rollover.
    HistoryCompacted {
        /// Earliest sequence retained in the active compacted anchor log.
        earliest_retained: u64,
        /// Rejected earlier sequence requested by the caller.
        requested: u64,
    },
    /// Host operating system does not support the required descriptor-anchored filesystem
    /// isolation primitives.
    UnsupportedPlatform(&'static str),
    /// Append failure rollback (truncation or fsync) also failed.
    ///
    /// **Commit ambiguity:** the signed record may already be durably persisted on storage and
    /// will be adopted on the next load or reopen. Callers must reconcile against the anchor or
    /// idempotently retry the identical record rather than assuming the append did not commit.
    RollbackFailed {
        /// Primary write or sync error that triggered rollback.
        primary: String,
        /// Secondary rollback truncation or sync failure.
        rollback: String,
    },
    /// Atomic commit succeeded at the filesystem rename boundary, but post-rename durability sync
    /// or verification failed; the committed target was preserved untouched.
    ///
    /// **Commit ambiguity:** the committed target may already be durable and visible on the next
    /// load or reopen. Callers must reconcile or idempotently retry the identical operation rather
    /// than assuming the mutation did not commit.
    PostCommitSyncFailed(String),
    /// Transport timed out or disconnected after submitting a mutation, leaving commit status
    /// uncertain; callers must reconcile via fresh head or replay rather than assuming failure.
    OutcomeUncertain(String),
    /// Underlying filesystem IO failure.
    Io(String),
}

impl fmt::Display for TrustAnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(reason) => write!(f, "invalid trust-anchor input: {reason}"),
            Self::SigningFailed => f.write_str("trust-anchor co-signature signing failed"),
            Self::VerificationFailed(reason) => {
                write!(f, "trust-anchor verification failed: {reason}")
            }
            Self::StaleNonce => f.write_str("trust-anchor fresh-head nonce mismatch"),
            Self::TenantMismatch => f.write_str("trust-anchor tenant mismatch"),
            Self::CoordinateMismatch => f.write_str("trust-anchor checkpoint coordinate mismatch"),
            Self::SequenceRegression { current, candidate } => write!(
                f,
                "trust-anchor sequence regression: candidate {candidate} behind current {current}"
            ),
            Self::SequenceJump {
                expected,
                candidate,
            } => write!(
                f,
                "trust-anchor sequence jump: expected {expected}, got {candidate}"
            ),
            Self::Conflict { sequence } => {
                write!(
                    f,
                    "trust-anchor conflicting checkpoint at sequence {sequence}"
                )
            }
            Self::EpochExhausted => f.write_str("trust-anchor sequence space exhausted"),
            Self::ChainBroken { sequence } => {
                write!(f, "trust-anchor hash chain broken at sequence {sequence}")
            }
            Self::LockContention => f.write_str("trust-anchor lock contention"),
            Self::CorruptLog(reason) => write!(f, "corrupt trust-anchor log: {reason}"),
            Self::UnsafeAncestorPermissions(reason) => {
                write!(f, "unsafe trust-anchor ancestor permissions: {reason}")
            }
            Self::HardLinkedEntry(reason) => {
                write!(f, "hard-linked trust-anchor entry refused: {reason}")
            }
            Self::MissingHighWaterRecord => {
                f.write_str("non-empty trust-anchor log missing paired high-water record")
            }
            Self::HighWaterStoreMissing => f.write_str("high-water store directory does not exist"),
            Self::CapacityExceeded(reason) => {
                write!(f, "trust-anchor capacity exceeded: {reason}")
            }
            Self::ReplaySpanExceedsLimit {
                required_span,
                max_replay_entries,
            } => write!(
                f,
                "trust-anchor replay span {required_span} exceeds verifier max_replay_entries {max_replay_entries} (compact the anchor log within budget or raise max_replay_entries)"
            ),
            Self::NonceQuotaExhausted => {
                f.write_str("trust-anchor challenge nonce quota exhausted")
            }
            Self::HistoryCompacted {
                earliest_retained,
                requested,
            } => write!(
                f,
                "trust-anchor history compacted: requested sequence {requested} before earliest retained {earliest_retained}"
            ),
            Self::UnsupportedPlatform(detail) => {
                write!(f, "trust-anchor unsupported platform: {detail}")
            }
            Self::RollbackFailed { primary, rollback } => write!(
                f,
                "trust-anchor append failed ({primary}) and rollback also failed ({rollback})"
            ),
            Self::PostCommitSyncFailed(detail) => {
                write!(f, "trust-anchor post-commit sync failed: {detail}")
            }
            Self::OutcomeUncertain(detail) => {
                write!(f, "trust-anchor outcome uncertain: {detail}")
            }
            Self::Io(detail) => write!(f, "trust-anchor io error: {detail}"),
        }
    }
}

impl std::error::Error for TrustAnchorError {}

#[cfg(test)]
mod tests {
    use super::TrustAnchorError;

    #[test]
    fn error_display_covers_every_variant() {
        let cases: [(TrustAnchorError, &str); 26] = [
            (
                TrustAnchorError::InvalidInput("bad"),
                "invalid trust-anchor input: bad",
            ),
            (
                TrustAnchorError::SigningFailed,
                "trust-anchor co-signature signing failed",
            ),
            (
                TrustAnchorError::VerificationFailed("sig"),
                "trust-anchor verification failed: sig",
            ),
            (
                TrustAnchorError::StaleNonce,
                "trust-anchor fresh-head nonce mismatch",
            ),
            (
                TrustAnchorError::TenantMismatch,
                "trust-anchor tenant mismatch",
            ),
            (
                TrustAnchorError::CoordinateMismatch,
                "trust-anchor checkpoint coordinate mismatch",
            ),
            (
                TrustAnchorError::SequenceRegression {
                    current: 5,
                    candidate: 4,
                },
                "trust-anchor sequence regression: candidate 4 behind current 5",
            ),
            (
                TrustAnchorError::SequenceJump {
                    expected: 2,
                    candidate: 9,
                },
                "trust-anchor sequence jump: expected 2, got 9",
            ),
            (
                TrustAnchorError::Conflict { sequence: 3 },
                "trust-anchor conflicting checkpoint at sequence 3",
            ),
            (
                TrustAnchorError::EpochExhausted,
                "trust-anchor sequence space exhausted",
            ),
            (
                TrustAnchorError::ChainBroken { sequence: 2 },
                "trust-anchor hash chain broken at sequence 2",
            ),
            (
                TrustAnchorError::LockContention,
                "trust-anchor lock contention",
            ),
            (
                TrustAnchorError::CorruptLog("truncated"),
                "corrupt trust-anchor log: truncated",
            ),
            (
                TrustAnchorError::UnsafeAncestorPermissions("group-writable"),
                "unsafe trust-anchor ancestor permissions: group-writable",
            ),
            (
                TrustAnchorError::HardLinkedEntry("nlink > 1"),
                "hard-linked trust-anchor entry refused: nlink > 1",
            ),
            (
                TrustAnchorError::MissingHighWaterRecord,
                "non-empty trust-anchor log missing paired high-water record",
            ),
            (
                TrustAnchorError::HighWaterStoreMissing,
                "high-water store directory does not exist",
            ),
            (
                TrustAnchorError::CapacityExceeded("max entries"),
                "trust-anchor capacity exceeded: max entries",
            ),
            (
                TrustAnchorError::ReplaySpanExceedsLimit {
                    required_span: 6,
                    max_replay_entries: 3,
                },
                "trust-anchor replay span 6 exceeds verifier max_replay_entries 3 (compact the anchor log within budget or raise max_replay_entries)",
            ),
            (
                TrustAnchorError::NonceQuotaExhausted,
                "trust-anchor challenge nonce quota exhausted",
            ),
            (
                TrustAnchorError::HistoryCompacted {
                    earliest_retained: 10,
                    requested: 3,
                },
                "trust-anchor history compacted: requested sequence 3 before earliest retained 10",
            ),
            (
                TrustAnchorError::UnsupportedPlatform("unix-only"),
                "trust-anchor unsupported platform: unix-only",
            ),
            (
                TrustAnchorError::RollbackFailed {
                    primary: String::from("write failed"),
                    rollback: String::from("truncate failed"),
                },
                "trust-anchor append failed (write failed) and rollback also failed (truncate failed)",
            ),
            (
                TrustAnchorError::PostCommitSyncFailed(String::from("dir fsync failed")),
                "trust-anchor post-commit sync failed: dir fsync failed",
            ),
            (
                TrustAnchorError::OutcomeUncertain(String::from("ack timed out")),
                "trust-anchor outcome uncertain: ack timed out",
            ),
            (
                TrustAnchorError::Io(String::from("disk full")),
                "trust-anchor io error: disk full",
            ),
        ];

        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected);
            let _: &dyn std::error::Error = &err;
        }
    }
}

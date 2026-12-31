//! Typed error taxonomy for the independent freshness-anchor authority and client boundary.

use core::fmt;

use munio_contracts::ports::{FreshnessAnchorError, FreshnessAnchorErrorKind};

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
    /// Pending advance trust-root or role coordinate did not match the client's bound anchor
    /// coordinates before transport submission.
    PendingCoordinateRefused,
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
            Self::PendingCoordinateRefused => {
                f.write_str("trust-anchor pending coordinate refused before submission")
            }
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

impl FreshnessAnchorError for TrustAnchorError {
    fn kind(&self) -> FreshnessAnchorErrorKind {
        match self {
            Self::Conflict { .. } => FreshnessAnchorErrorKind::Conflict,
            Self::InvalidInput(_)
            | Self::TenantMismatch
            | Self::PendingCoordinateRefused
            | Self::SequenceRegression { .. }
            | Self::SequenceJump { .. }
            | Self::EpochExhausted
            | Self::ChainBroken { .. }
            | Self::CapacityExceeded(_)
            | Self::ReplaySpanExceedsLimit { .. }
            | Self::NonceQuotaExhausted
            | Self::HistoryCompacted { .. }
            | Self::UnsupportedPlatform(_)
            | Self::UnsafeAncestorPermissions(_)
            | Self::HardLinkedEntry(_)
            | Self::MissingHighWaterRecord
            | Self::HighWaterStoreMissing => FreshnessAnchorErrorKind::ConfirmedRefusal,
            Self::SigningFailed
            | Self::VerificationFailed(_)
            | Self::StaleNonce
            | Self::CoordinateMismatch
            | Self::LockContention
            | Self::CorruptLog(_)
            | Self::RollbackFailed { .. }
            | Self::PostCommitSyncFailed(_)
            | Self::OutcomeUncertain(_)
            | Self::Io(_) => FreshnessAnchorErrorKind::Uncertain,
        }
    }
}

#[cfg(test)]
mod tests {
    use munio_contracts::ports::{FreshnessAnchorError, FreshnessAnchorErrorKind};

    use super::TrustAnchorError;

    #[test]
    fn error_display_and_kind_cover_every_variant() {
        let cases: [(TrustAnchorError, &str, FreshnessAnchorErrorKind); 27] = [
            (
                TrustAnchorError::InvalidInput("bad"),
                "invalid trust-anchor input: bad",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::SigningFailed,
                "trust-anchor co-signature signing failed",
                FreshnessAnchorErrorKind::Uncertain,
            ),
            (
                TrustAnchorError::VerificationFailed("sig"),
                "trust-anchor verification failed: sig",
                FreshnessAnchorErrorKind::Uncertain,
            ),
            (
                TrustAnchorError::StaleNonce,
                "trust-anchor fresh-head nonce mismatch",
                FreshnessAnchorErrorKind::Uncertain,
            ),
            (
                TrustAnchorError::TenantMismatch,
                "trust-anchor tenant mismatch",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::CoordinateMismatch,
                "trust-anchor checkpoint coordinate mismatch",
                FreshnessAnchorErrorKind::Uncertain,
            ),
            (
                TrustAnchorError::PendingCoordinateRefused,
                "trust-anchor pending coordinate refused before submission",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::SequenceRegression {
                    current: 5,
                    candidate: 4,
                },
                "trust-anchor sequence regression: candidate 4 behind current 5",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::SequenceJump {
                    expected: 2,
                    candidate: 9,
                },
                "trust-anchor sequence jump: expected 2, got 9",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::Conflict { sequence: 3 },
                "trust-anchor conflicting checkpoint at sequence 3",
                FreshnessAnchorErrorKind::Conflict,
            ),
            (
                TrustAnchorError::EpochExhausted,
                "trust-anchor sequence space exhausted",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::ChainBroken { sequence: 2 },
                "trust-anchor hash chain broken at sequence 2",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::LockContention,
                "trust-anchor lock contention",
                FreshnessAnchorErrorKind::Uncertain,
            ),
            (
                TrustAnchorError::CorruptLog("truncated"),
                "corrupt trust-anchor log: truncated",
                FreshnessAnchorErrorKind::Uncertain,
            ),
            (
                TrustAnchorError::UnsafeAncestorPermissions("group-writable"),
                "unsafe trust-anchor ancestor permissions: group-writable",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::HardLinkedEntry("nlink > 1"),
                "hard-linked trust-anchor entry refused: nlink > 1",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::MissingHighWaterRecord,
                "non-empty trust-anchor log missing paired high-water record",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::HighWaterStoreMissing,
                "high-water store directory does not exist",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::CapacityExceeded("max entries"),
                "trust-anchor capacity exceeded: max entries",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::ReplaySpanExceedsLimit {
                    required_span: 6,
                    max_replay_entries: 3,
                },
                "trust-anchor replay span 6 exceeds verifier max_replay_entries 3 (compact the anchor log within budget or raise max_replay_entries)",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::NonceQuotaExhausted,
                "trust-anchor challenge nonce quota exhausted",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::HistoryCompacted {
                    earliest_retained: 10,
                    requested: 3,
                },
                "trust-anchor history compacted: requested sequence 3 before earliest retained 10",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::UnsupportedPlatform("unix-only"),
                "trust-anchor unsupported platform: unix-only",
                FreshnessAnchorErrorKind::ConfirmedRefusal,
            ),
            (
                TrustAnchorError::RollbackFailed {
                    primary: String::from("write failed"),
                    rollback: String::from("truncate failed"),
                },
                "trust-anchor append failed (write failed) and rollback also failed (truncate failed)",
                FreshnessAnchorErrorKind::Uncertain,
            ),
            (
                TrustAnchorError::PostCommitSyncFailed(String::from("dir fsync failed")),
                "trust-anchor post-commit sync failed: dir fsync failed",
                FreshnessAnchorErrorKind::Uncertain,
            ),
            (
                TrustAnchorError::OutcomeUncertain(String::from("ack timed out")),
                "trust-anchor outcome uncertain: ack timed out",
                FreshnessAnchorErrorKind::Uncertain,
            ),
            (
                TrustAnchorError::Io(String::from("disk full")),
                "trust-anchor io error: disk full",
                FreshnessAnchorErrorKind::Uncertain,
            ),
        ];

        for (err, expected_msg, expected_kind) in cases {
            assert_eq!(err.to_string(), expected_msg);
            assert_eq!(err.kind(), expected_kind);
            let _: &dyn std::error::Error = &err;
        }
    }
}

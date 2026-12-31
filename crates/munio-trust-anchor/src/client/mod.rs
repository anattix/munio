//! Anchor signature verification, replay-chain validation, two-phase anchor-first coordination,
//! and `FreshnessAnchor` port integration.

use core::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{FreshnessAnchorError, FreshnessAnchorErrorKind};
use munio_custody::sign::SignatureSigner;

use crate::authority::FileAnchorAuthority;
use crate::error::TrustAnchorError;
use crate::model::{
    AnchorNonce, AnchoredFloorRecord, SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead,
    SignedRolloverMarker,
};

mod coordinator;
mod nonce;
mod transport_client;
mod verify;

pub use coordinator::{
    AnchorFirstCoordinator, CoordinatorError, LocalFloorIntentStore, PendingIntentRecoveryOutcome,
    RestoreAdmissionInput,
};
pub use nonce::{
    AnchorChallengeIssuer, CsprngNonceProvider, DEFAULT_MAX_TRACKED_NONCES,
    MAX_TRACKED_NONCES_CEILING, NonceProvider, OsRngNonceProvider,
};
#[cfg(any(test, feature = "test-support"))]
pub use transport_client::InMemorySigningEpochFloorStore;
pub use transport_client::{
    AnchorPinScope, SigningEpochFloorScope, SigningEpochFloorStore, VerifiedFreshnessAnchorClient,
};
pub use verify::{
    AnchorCryptoPolicy, AnchorVerifier, CheckpointTrustBinding, CheckpointTrustPolicy,
    EpochTrustedKeys, HistoricalReplayVerifier, KeySetEpochPolicy,
};

/// Default maximum number of checkpoint entries accepted in a single client replay-chain
/// verification before failing closed.
pub const DEFAULT_MAX_CLIENT_REPLAY_ENTRIES: usize = 4_096;

/// Hard upper bound accepted by [`AnchorVerifier::with_max_replay_entries`] so callers cannot
/// accidentally disable client replay-chain memory and CPU bounds.
pub const MAX_REPLAY_ENTRIES_CEILING: usize = 65_536;

/// Typed replay evidence supplied to [`AnchorVerifier::to_restore_anchor_read`] and
/// [`AnchorVerifier::evaluate_restore_admission`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreReplayEvidence<'a> {
    /// No replay chain was fetched or supplied.
    NotProvided,
    /// Contiguous signed checkpoint entries covering `backup_epoch..=anchor_epoch`.
    Entries(&'a [SignedCheckpointEntry]),
    /// The anchor compacted history past `backup_epoch`, retaining entries from
    /// `earliest_retained` onward.
    Compacted {
        /// Earliest retained checkpoint sequence in the compacted anchor log.
        earliest_retained: u64,
    },
}

/// Transport-level failure when talking to an independent freshness anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorTransportError {
    /// Anchor endpoint could not be reached before submission.
    Unavailable(String),
    /// Request may have reached the anchor, but the acknowledgement outcome is unknown.
    TimeoutUncertain(String),
    /// Anchor lock was contended past the bounded wait deadline; caller may safely retry.
    LockContention(String),
    /// Anchor positively confirmed that a mutation was rejected **before** any durable commit
    /// occurred (for example sequence regression/jump, chain break, invalid input, or conflict
    /// with an already-committed different digest).
    PreCommitRejected(TrustAnchorError),
    /// Anchor responded with a typed protocol error without an explicit pre-commit guarantee.
    Protocol(TrustAnchorError),
}

impl AnchorTransportError {
    /// Return `true` when this transport failure is transient and safe for the caller to retry
    /// idempotently.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Unavailable(_) | Self::TimeoutUncertain(_) | Self::LockContention(_)
        )
    }
}

impl fmt::Display for AnchorTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "freshness anchor unavailable: {msg}"),
            Self::TimeoutUncertain(msg) => {
                write!(f, "freshness anchor acknowledgement uncertain: {msg}")
            }
            Self::LockContention(msg) => {
                write!(f, "freshness anchor lock contended (retryable): {msg}")
            }
            Self::PreCommitRejected(err) => {
                write!(f, "freshness anchor pre-commit rejection: {err}")
            }
            Self::Protocol(err) => write!(f, "freshness anchor protocol error: {err}"),
        }
    }
}

impl std::error::Error for AnchorTransportError {}

/// Transport boundary decoupling anchor clients from the hosting process or network protocol.
pub trait AnchorTransport {
    /// Append `record` to the independent anchor and return its co-signed acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn append_checkpoint(
        &mut self,
        record: AnchoredFloorRecord,
    ) -> Result<SignedAnchorAck, AnchorTransportError>;

    /// Query a fresh challenge-nonce-bound head for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn read_fresh_head(
        &self,
        tenant_id: &TenantId,
        nonce: AnchorNonce,
    ) -> Result<SignedFreshHead, AnchorTransportError>;

    /// Look up a persisted anchored checkpoint by `checkpoint_digest` within `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn lookup_by_digest(
        &self,
        tenant_id: &TenantId,
        checkpoint_digest: &Sha512Digest,
    ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError>;

    /// Fetch the contiguous anchor replay chain starting at `from_sequence_inclusive`.
    ///
    /// Transport implementations SHOULD enforce response-size and entry-count budgets before
    /// allocating unbounded checkpoint vectors.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn replay_from(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
    ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError>;

    /// Fetch at most `max_entries` contiguous anchor checkpoint entries starting at
    /// `from_sequence_inclusive`.
    ///
    /// Implementations MUST bound disk reads, network responses, and signature verification to
    /// `max_entries` before materializing the returned vector so single-sequence verification and
    /// bounded restore spans never materialize an unbounded log tail.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn replay_range(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
        max_entries: usize,
    ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError>;

    /// Fetch the co-signed [`SignedRolloverMarker`] for `tenant_id`, or `Ok(None)` if the tenant
    /// log has not been compacted.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorTransportError`] if unreachable, timed out, or rejected by the anchor.
    fn read_rollover_marker(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError>;
}

pub(super) fn map_authority_error(err: TrustAnchorError) -> AnchorTransportError {
    match err {
        TrustAnchorError::LockContention => {
            AnchorTransportError::LockContention(String::from("anchor directory lock contended"))
        }
        other => AnchorTransportError::Protocol(other),
    }
}

impl<S: SignatureSigner> AnchorTransport for FileAnchorAuthority<S> {
    fn append_checkpoint(
        &mut self,
        record: AnchoredFloorRecord,
    ) -> Result<SignedAnchorAck, AnchorTransportError> {
        self.append_checkpoint_classified(record)
            .map_err(|(err, confirmed_pre_commit)| match err {
                TrustAnchorError::LockContention => AnchorTransportError::LockContention(
                    String::from("anchor directory lock contended"),
                ),
                other
                    if confirmed_pre_commit
                        && matches!(
                            other.kind(),
                            FreshnessAnchorErrorKind::ConfirmedRefusal
                                | FreshnessAnchorErrorKind::Conflict
                        ) =>
                {
                    AnchorTransportError::PreCommitRejected(other)
                }
                other => AnchorTransportError::Protocol(other),
            })
    }

    fn read_fresh_head(
        &self,
        tenant_id: &TenantId,
        nonce: AnchorNonce,
    ) -> Result<SignedFreshHead, AnchorTransportError> {
        self.read_fresh_head(tenant_id, nonce)
            .map_err(map_authority_error)
    }

    fn lookup_by_digest(
        &self,
        tenant_id: &TenantId,
        checkpoint_digest: &Sha512Digest,
    ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
        self.lookup_by_digest(tenant_id, checkpoint_digest)
            .map_err(map_authority_error)
    }

    fn replay_from(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
    ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
        self.replay_from(tenant_id, from_sequence_inclusive)
            .map_err(map_authority_error)
    }

    fn replay_range(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
        max_entries: usize,
    ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
        self.replay_range(tenant_id, from_sequence_inclusive, max_entries)
            .map_err(map_authority_error)
    }

    fn read_rollover_marker(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
        self.read_rollover_marker(tenant_id)
            .map_err(map_authority_error)
    }
}

#[cfg(all(test, unix))]
mod tests;

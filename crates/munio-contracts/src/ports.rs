//! IO-free cross-context storage and freshness-anchor port traits.

use crate::digest::Sha512Digest;
use crate::ids::TenantId;

/// Monotonic trust-floor checkpoint record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorCheckpoint {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Strictly monotonic epoch counter.
    pub epoch: u64,
    /// Canonical SHA-512 digest binding the trust state at this epoch.
    pub state_digest: Sha512Digest,
}

/// Cross-context port for persisting monotonic trust floors (zero IO in `munio-contracts`).
pub trait MonotonicFloorStore {
    /// Adapter-specific storage error type.
    type Error;

    /// Read the currently persisted floor checkpoint for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the underlying store cannot be read.
    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error>;

    /// Atomically advance the floor if and only if `next.epoch > current.epoch`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` on downgrade attempt, conflict, or storage failure.
    fn compare_and_advance(&mut self, next: FloorCheckpoint) -> Result<(), Self::Error>;
}

/// Independent freshness-anchor authority port outside backup rollback domains.
pub trait FreshnessAnchor {
    /// Adapter-specific anchor error type.
    type Error;

    /// Read the latest acknowledged anchor epoch for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the anchor cannot be queried.
    fn latest_anchor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error>;

    /// Acknowledge and append a monotonic floor checkpoint before local commit.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the checkpoint regresses or cannot be appended.
    fn acknowledge(&mut self, checkpoint: FloorCheckpoint) -> Result<(), Self::Error>;
}

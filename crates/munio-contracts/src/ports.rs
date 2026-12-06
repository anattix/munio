//! IO-free cross-context storage and freshness-anchor port traits.

use alloc::string::String;
use alloc::vec::Vec;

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

/// Durable execution or import receipt persisted for idempotent replay deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptRecord {
    /// Canonical receipt identifier (non-empty printable ASCII without `|`, `\r`, or `\n`).
    pub receipt_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Monotonic floor epoch observed when the receipt was produced.
    pub floor_epoch: u64,
    /// Canonical SHA-512 digest of the receipt payload.
    pub payload_digest: Sha512Digest,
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

/// Cross-context port for durable idempotent receipt journaling (zero IO in `munio-contracts`).
pub trait DurableReceiptStore {
    /// Adapter-specific storage error type.
    type Error;

    /// Durably append `receipt` if its `receipt_id` has not yet been recorded.
    ///
    /// Returns `Ok(true)` when newly appended, `Ok(false)` when an identical receipt was already
    /// recorded (idempotent replay), and `Err(Self::Error)` if the same `receipt_id` conflicts
    /// with a previously recorded payload or if persistence fails.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` on conflicting duplicate receipt, invalid record, or storage failure.
    fn append_idempotent(&mut self, receipt: ReceiptRecord) -> Result<bool, Self::Error>;

    /// Return whether a receipt with `receipt_id` is durably recorded.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the underlying store cannot be read.
    fn contains(&self, receipt_id: &str) -> Result<bool, Self::Error>;

    /// Return all durably recorded receipts in append order.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the underlying store cannot be read.
    fn list_receipts(&self) -> Result<Vec<ReceiptRecord>, Self::Error>;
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

//! IO-free cross-context storage and freshness-anchor port traits.

use alloc::string::String;
use alloc::vec::Vec;

use crate::digest::Sha512Digest;
use crate::ids::TenantId;

/// Maximum byte length of a canonical receipt identifier (`128` bytes).
pub const MAX_RECEIPT_ID_LEN: usize = 128;

/// Validate that `id` conforms to the canonical receipt identifier grammar:
/// `1..=128` bytes of non-whitespace printable ASCII (`0x21..=0x7E`) excluding `|`.
#[must_use]
pub fn is_valid_receipt_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_RECEIPT_ID_LEN {
        return false;
    }
    id.bytes().all(|b| (0x21..=0x7E).contains(&b) && b != b'|')
}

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

/// Durable execution or import receipt persisted for tenant-scoped idempotent replay deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptRecord {
    /// Canonical receipt identifier (`1..=128` bytes of non-whitespace printable ASCII
    /// `0x21..=0x7E` excluding `|`; validated by [`is_valid_receipt_id`]).
    pub receipt_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Monotonic floor epoch observed when the receipt was produced.
    pub floor_epoch: u64,
    /// Canonical SHA-512 digest of the receipt payload.
    pub payload_digest: Sha512Digest,
}

/// Cross-context port for persisting monotonic trust floors (zero IO in `munio-contracts`).
///
/// Adapters backed by non-blocking OS file locks may return transient contention errors from both
/// reads and writes. Callers must treat lock contention as a retryable error (for example via
/// bounded backoff or serialized access) and must never interpret a contention error as absence of
/// a persisted floor checkpoint.
///
/// Crash-durability guarantees depend on the concrete storage adapter and host platform (for
/// example, Unix local-filesystem adapters flush both file descriptors and parent directories,
/// whereas platforms without stdlib directory-handle `fsync` provide weaker rename power-loss
/// guarantees unless backed by a reviewed platform-specific durability implementation).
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
    /// Adapters enforcing anchor-first two-phase commits fail closed here and require callers to
    /// commit through an anchor-verified transition path.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` on missing anchor admission, downgrade attempt, conflict, or storage
    /// failure.
    fn compare_and_advance(&mut self, next: FloorCheckpoint) -> Result<(), Self::Error>;
}

/// Cross-context port for tenant-scoped durable idempotent receipt journaling (zero IO in
/// `munio-contracts`).
///
/// Adapters backed by non-blocking OS file locks may return transient contention errors from both
/// reads and writes. Callers must treat lock contention as a retryable error (for example via
/// bounded backoff or serialized access) and must never interpret a contention error as absence of
/// a persisted receipt.
///
/// Crash-durability guarantees depend on the concrete storage adapter and host platform (for
/// example, Unix local-filesystem adapters flush both file descriptors and parent directories,
/// whereas platforms without stdlib directory-handle `fsync` provide weaker rename power-loss
/// guarantees unless backed by a reviewed platform-specific durability implementation).
pub trait DurableReceiptStore {
    /// Adapter-specific storage error type.
    type Error;

    /// Durably append `receipt` if `(receipt.tenant_id, receipt.receipt_id)` has not yet been
    /// recorded.
    ///
    /// Deduplication and conflict detection are strictly tenant-scoped: distinct tenants may
    /// independently record the same `receipt_id` without cross-tenant interference. Returns
    /// `Ok(true)` when newly appended, `Ok(false)` when an identical receipt for the same tenant
    /// was already recorded (idempotent replay), and `Err(Self::Error)` if the same
    /// `(tenant_id, receipt_id)` conflicts with a previously recorded payload or if persistence
    /// fails.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` on conflicting duplicate receipt within the same tenant, invalid
    /// record, or storage failure.
    fn append_idempotent(&mut self, receipt: ReceiptRecord) -> Result<bool, Self::Error>;

    /// Return whether `receipt_id` is durably recorded for `tenant_id`.
    ///
    /// Strictly scoped to `tenant_id` so callers cannot probe receipt existence across tenants.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the underlying store cannot be read.
    fn contains(&self, tenant_id: &TenantId, receipt_id: &str) -> Result<bool, Self::Error>;

    /// Return all durably recorded receipts belonging to `tenant_id` in append order.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the underlying store cannot be read.
    fn list_receipts(&self, tenant_id: &TenantId) -> Result<Vec<ReceiptRecord>, Self::Error>;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_id_grammar_matches_canonical_spec() {
        assert!(is_valid_receipt_id("r"));
        assert!(is_valid_receipt_id("rcpt-001_a.b:c/d"));
        assert!(is_valid_receipt_id(&"x".repeat(MAX_RECEIPT_ID_LEN)));
        assert!(is_valid_receipt_id("!~"));

        assert!(!is_valid_receipt_id(""));
        assert!(!is_valid_receipt_id(&"x".repeat(MAX_RECEIPT_ID_LEN + 1)));
        assert!(!is_valid_receipt_id("a|b"));
        assert!(!is_valid_receipt_id("a b"));
        assert!(!is_valid_receipt_id("a\tb"));
        assert!(!is_valid_receipt_id("a\nb"));
        assert!(!is_valid_receipt_id("a\rb"));
        assert!(!is_valid_receipt_id("a\x7fb"));
        assert!(!is_valid_receipt_id("a\u{00e9}b"));
    }
}

//! IO-free cross-context storage and freshness-anchor port traits.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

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

/// Canonical validated receipt identifier (`1..=128` bytes of non-whitespace printable ASCII
/// `0x21..=0x7E` excluding `|`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceiptId(String);

/// Error returned when parsing a [`ReceiptId`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceiptIdError {
    /// Input was empty, exceeded [`MAX_RECEIPT_ID_LEN`], or contained whitespace, control bytes,
    /// non-ASCII bytes, or `|`.
    InvalidFormat,
}

impl fmt::Display for ReceiptIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("receipt id must be 1..=128 non-whitespace printable ASCII bytes excluding `|`")
    }
}

impl core::error::Error for ReceiptIdError {}

impl ReceiptId {
    /// Parse a canonical receipt identifier without trimming or normalization.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptIdError::InvalidFormat`] if `raw` does not satisfy [`is_valid_receipt_id`].
    pub fn parse(raw: &str) -> Result<Self, ReceiptIdError> {
        if !is_valid_receipt_id(raw) {
            return Err(ReceiptIdError::InvalidFormat);
        }
        Ok(Self(String::from(raw)))
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ReceiptId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ReceiptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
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
#[non_exhaustive]
pub struct ReceiptRecord {
    /// Validated canonical receipt identifier.
    pub receipt_id: ReceiptId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Monotonic floor epoch observed when the receipt was produced.
    pub floor_epoch: u64,
    /// Canonical SHA-512 digest of the receipt payload.
    pub payload_digest: Sha512Digest,
}

impl ReceiptRecord {
    /// Construct a [`ReceiptRecord`] from validated domain components.
    #[must_use]
    pub const fn new(
        receipt_id: ReceiptId,
        tenant_id: TenantId,
        floor_epoch: u64,
        payload_digest: Sha512Digest,
    ) -> Self {
        Self {
            receipt_id,
            tenant_id,
            floor_epoch,
            payload_digest,
        }
    }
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

/// Structured error classification for [`DurableReceiptStore`] adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptStoreErrorKind {
    /// A receipt with the same `(tenant_id, receipt_id)` was already recorded with a conflicting
    /// `floor_epoch` or `payload_digest`.
    Conflict,
    /// Storage, locking, integrity, capacity, or input failure unrelated to receipt conflict.
    Storage,
}

/// Error classification trait implemented by [`DurableReceiptStore::Error`] adapters so
/// storage-neutral callers can distinguish conflicting duplicate receipts from general storage
/// failures without coupling to a concrete adapter error type.
pub trait ReceiptStoreError {
    /// Classify this error as a conflicting duplicate receipt or a storage failure.
    fn kind(&self) -> ReceiptStoreErrorKind;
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
    /// Adapter-specific storage error type carrying structured conflict classification.
    type Error: ReceiptStoreError;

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
    fn contains(&self, tenant_id: &TenantId, receipt_id: &ReceiptId) -> Result<bool, Self::Error>;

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
    use alloc::format;

    use super::*;

    #[test]
    fn receipt_id_grammar_matches_canonical_spec() -> Result<(), ReceiptIdError> {
        assert!(is_valid_receipt_id("r"));
        assert!(is_valid_receipt_id("rcpt-001_a.b:c/d"));
        assert!(is_valid_receipt_id(&"x".repeat(MAX_RECEIPT_ID_LEN)));
        assert!(is_valid_receipt_id("!~"));

        let parsed = ReceiptId::parse("rcpt-001_a.b:c/d")?;
        assert_eq!(parsed.as_str(), "rcpt-001_a.b:c/d");
        assert_eq!(parsed.as_ref(), "rcpt-001_a.b:c/d");
        assert_eq!(format!("{parsed}"), "rcpt-001_a.b:c/d");

        let max_raw = "x".repeat(MAX_RECEIPT_ID_LEN);
        assert_eq!(ReceiptId::parse(&max_raw)?.as_str(), max_raw);

        for invalid in [
            "",
            &"x".repeat(MAX_RECEIPT_ID_LEN + 1),
            "a|b",
            "a b",
            "a\tb",
            "a\nb",
            "a\rb",
            "a\x7fb",
            "a\u{00e9}b",
        ] {
            assert!(!is_valid_receipt_id(invalid));
            assert_eq!(
                ReceiptId::parse(invalid),
                Err(ReceiptIdError::InvalidFormat)
            );
        }
        assert_eq!(
            format!("{}", ReceiptIdError::InvalidFormat),
            "receipt id must be 1..=128 non-whitespace printable ASCII bytes excluding `|`"
        );

        let Ok(tenant_id) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab") else {
            return Err(ReceiptIdError::InvalidFormat);
        };
        let digest = Sha512Digest::from_bytes([0x42; 64]);
        let record = ReceiptRecord::new(parsed.clone(), tenant_id.clone(), 7, digest);
        assert_eq!(record.receipt_id, parsed);
        assert_eq!(record.tenant_id, tenant_id);
        assert_eq!(record.floor_epoch, 7);
        assert_eq!(record.payload_digest, digest);

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum SampleErr {
            Conflict,
            Io,
        }
        impl ReceiptStoreError for SampleErr {
            fn kind(&self) -> ReceiptStoreErrorKind {
                match self {
                    Self::Conflict => ReceiptStoreErrorKind::Conflict,
                    Self::Io => ReceiptStoreErrorKind::Storage,
                }
            }
        }
        assert_eq!(SampleErr::Conflict.kind(), ReceiptStoreErrorKind::Conflict);
        assert_eq!(SampleErr::Io.kind(), ReceiptStoreErrorKind::Storage);
        Ok(())
    }
}

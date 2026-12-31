//! Typed error surface for `munio-store-local`.

use std::fmt;

use munio_contracts::ports::{ReceiptStoreError, ReceiptStoreErrorKind};
use munio_crypto::digest::DigestError;
use munio_kernel::KernelError;
use munio_kernel::trust::AdvanceOutcome;

/// Failure reasons returned by local repository, trust-floor, and receipt journal operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum LocalStoreError {
    /// Kernel trust-floor or invariant admission rejected the operation.
    Kernel(KernelError),
    /// Anchor-first two-phase commit could not proceed because acknowledgement is not verified.
    AnchorNotCommitted(AdvanceOutcome),
    /// An anchored floor commit was attempted without a matching durably recorded pending intent.
    PendingIntentRequired,
    /// Target store directory or `.munio-store-kind` marker does not exist (for example, when an
    /// explicit repair operation is invoked on a missing or uninitialized path).
    StoreNotFound,
    /// Store directory belongs to a different local store kind.
    ///
    /// [`fmt::Display`] escapes control characters in `found` via [`str::escape_debug`] so
    /// untrusted disk contents cannot inject newlines or terminal escape sequences into logs.
    StoreKindMismatch {
        /// Store kind expected by the opener.
        expected: &'static str,
        /// Store kind marker or conflicting layout discovered on disk.
        found: String,
    },
    /// Invalid file name, identifier, or record encoding supplied by caller.
    InvalidInput(&'static str),
    /// Configured journal or sealed deduplication index byte capacity was exceeded.
    CapacityExceeded(&'static str),
    /// Append-only journal ends with an unterminated trailing record (for example, after a
    /// mid-write crash); callers must invoke the explicit evidence-preserving repair routine.
    TornJournalTail(&'static str),
    /// Persisted floor file, WAL entry, or journal record failed integrity or format validation.
    CorruptedRecord(&'static str),
    /// Conflicting duplicate receipt recorded under the same `(tenant_id, receipt_id)`.
    ConflictingReceipt,
    /// Exclusive OS file lock is already held by another writer.
    LockContended,
    /// Internal in-process synchronization state was poisoned by a prior panic.
    PoisonedState(&'static str),
    /// Cryptographic digest computation rejected an input violating algorithm bounds.
    Digest(DigestError),
    /// Underlying filesystem IO failure.
    Io(std::io::Error),
    /// Append bytes were written to the target file, but the subsequent file or directory
    /// durability sync failed. Those bytes may remain visible on disk and later become durable, so
    /// callers must reconcile state (for example via fresh-inode verification or rewrite) before
    /// retrying the append.
    AppendSyncUncertain {
        /// Durability barrier stage that failed (`"file_sync"` or `"dir_sync"`).
        stage: &'static str,
        /// Underlying OS I/O error returned by the failed sync barrier.
        source: std::io::Error,
    },
    /// Atomic file replacement succeeded at the filesystem rename boundary, but the subsequent
    /// directory durability sync failed. The replaced target file is already visible on disk and
    /// may become durable across a crash, so callers must reconcile state or idempotently retry
    /// rather than assuming the replacement did not commit.
    PostRenameSyncUncertain {
        /// Underlying OS I/O error returned by the failed post-rename directory sync barrier.
        source: std::io::Error,
    },
    /// A write or partial append failed AND the subsequent best-effort rollback or temporary-file
    /// cleanup also failed, leaving on-disk state requiring explicit reconciliation before retry.
    RollbackFailed {
        /// Diagnostic from the primary write failure.
        primary: String,
        /// Diagnostic from the failed rollback or cleanup attempt.
        rollback: String,
    },
    /// Filesystem permissions prevented verifying store boundary or ancestor invariants.
    PermissionDenied(&'static str),
}

impl fmt::Display for LocalStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(err) => write!(f, "kernel rejected trust-floor transition: {err}"),
            Self::AnchorNotCommitted(outcome) => {
                write!(f, "anchor-first commit not verified: {outcome:?}")
            }
            Self::PendingIntentRequired => f.write_str(
                "anchor-first floor commit requires a matching durably recorded pending intent",
            ),
            Self::StoreNotFound => {
                f.write_str("local store directory or store-kind marker does not exist")
            }
            Self::StoreKindMismatch { expected, found } => write!(
                f,
                "local store directory kind mismatch: expected `{expected}`, found `{}`",
                found.escape_debug()
            ),
            Self::InvalidInput(msg) => write!(f, "invalid local store input: {msg}"),
            Self::CapacityExceeded(msg) => write!(f, "local store capacity exceeded: {msg}"),
            Self::TornJournalTail(msg) => write!(f, "torn local journal tail: {msg}"),
            Self::CorruptedRecord(msg) => write!(f, "corrupted local store record: {msg}"),
            Self::ConflictingReceipt => {
                f.write_str("conflicting payload for already recorded tenant receipt_id")
            }
            Self::LockContended => f.write_str("local store exclusive lock is already held"),
            Self::PoisonedState(msg) => {
                write!(
                    f,
                    "local store internal synchronization state poisoned: {msg}"
                )
            }
            Self::Digest(err) => write!(f, "local store digest error: {err}"),
            Self::Io(err) => write!(f, "local store IO error: {err}"),
            Self::AppendSyncUncertain { stage, source } => write!(
                f,
                "local store append durability uncertain after write ({stage} failed; reconciliation required before retry): {source}"
            ),
            Self::PostRenameSyncUncertain { source } => write!(
                f,
                "local store post-rename directory durability uncertain (reconciliation required before retry): {source}"
            ),
            Self::RollbackFailed { primary, rollback } => write!(
                f,
                "local store operation failed ({primary}) and rollback also failed ({rollback})"
            ),
            Self::PermissionDenied(msg) => write!(f, "local store permission denied: {msg}"),
        }
    }
}

impl std::error::Error for LocalStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Kernel(err) => Some(err),
            Self::Digest(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::AppendSyncUncertain { source, .. } | Self::PostRenameSyncUncertain { source } => {
                Some(source)
            }
            Self::AnchorNotCommitted(_)
            | Self::PendingIntentRequired
            | Self::StoreNotFound
            | Self::StoreKindMismatch { .. }
            | Self::InvalidInput(_)
            | Self::CapacityExceeded(_)
            | Self::TornJournalTail(_)
            | Self::CorruptedRecord(_)
            | Self::ConflictingReceipt
            | Self::LockContended
            | Self::PoisonedState(_)
            | Self::RollbackFailed { .. }
            | Self::PermissionDenied(_) => None,
        }
    }
}

impl From<KernelError> for LocalStoreError {
    fn from(err: KernelError) -> Self {
        Self::Kernel(err)
    }
}

impl From<DigestError> for LocalStoreError {
    fn from(err: DigestError) -> Self {
        Self::Digest(err)
    }
}

impl From<std::io::Error> for LocalStoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl ReceiptStoreError for LocalStoreError {
    fn kind(&self) -> ReceiptStoreErrorKind {
        match self {
            Self::ConflictingReceipt => ReceiptStoreErrorKind::Conflict,
            Self::Kernel(_)
            | Self::AnchorNotCommitted(_)
            | Self::PendingIntentRequired
            | Self::StoreNotFound
            | Self::StoreKindMismatch { .. }
            | Self::InvalidInput(_)
            | Self::CapacityExceeded(_)
            | Self::TornJournalTail(_)
            | Self::CorruptedRecord(_)
            | Self::LockContended
            | Self::PoisonedState(_)
            | Self::Digest(_)
            | Self::Io(_)
            | Self::AppendSyncUncertain { .. }
            | Self::PostRenameSyncUncertain { .. }
            | Self::RollbackFailed { .. }
            | Self::PermissionDenied(_) => ReceiptStoreErrorKind::Storage,
        }
    }
}

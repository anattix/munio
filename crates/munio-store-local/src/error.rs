//! Typed error surface for `munio-store-local`.

use std::fmt;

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
    /// Invalid file name, identifier, or record encoding supplied by caller.
    InvalidInput(&'static str),
    /// Persisted floor file or journal record failed integrity or format validation.
    CorruptedRecord(&'static str),
    /// Conflicting duplicate receipt recorded under the same `receipt_id`.
    ConflictingReceipt,
    /// Exclusive lock file is already held by another writer.
    LockContended,
    /// Underlying filesystem IO failure.
    Io(std::io::Error),
}

impl fmt::Display for LocalStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(err) => write!(f, "kernel rejected trust-floor transition: {err}"),
            Self::AnchorNotCommitted(outcome) => {
                write!(f, "anchor-first commit not verified: {outcome:?}")
            }
            Self::InvalidInput(msg) => write!(f, "invalid local store input: {msg}"),
            Self::CorruptedRecord(msg) => write!(f, "corrupted local store record: {msg}"),
            Self::ConflictingReceipt => {
                f.write_str("conflicting payload for already recorded receipt_id")
            }
            Self::LockContended => f.write_str("local store exclusive lock is already held"),
            Self::Io(err) => write!(f, "local store IO error: {err}"),
        }
    }
}

impl std::error::Error for LocalStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Kernel(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::AnchorNotCommitted(_)
            | Self::InvalidInput(_)
            | Self::CorruptedRecord(_)
            | Self::ConflictingReceipt
            | Self::LockContended => None,
        }
    }
}

impl From<KernelError> for LocalStoreError {
    fn from(err: KernelError) -> Self {
        Self::Kernel(err)
    }
}

impl From<std::io::Error> for LocalStoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

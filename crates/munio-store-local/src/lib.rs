//! Local filesystem persistence adapter for Munio self-mode repositories and endpoint state.
//!
//! Provides:
//! - [`floor_store::LocalFloorStore`]: atomic, fsynced monotonic trust-floor persistence
//!   implementing [`munio_contracts::ports::MonotonicFloorStore`] with kernel admission and
//!   anchor-first two-phase commit enforcement.
//! - [`receipt_journal::DurableReceiptJournal`]: append-only, fsynced receipt journal
//!   implementing [`munio_contracts::ports::DurableReceiptStore`] with idempotent replay
//!   deduplication and conflict detection.
//! - [`staging::LocalStagingStore`]: atomic staged file writer (`write -> sync_all -> rename ->
//!   sync_dir`) and exclusive directory lock without any `unsafe` code or SQLite dependency.

#![forbid(unsafe_code)]

pub mod error;
pub mod floor_store;
pub mod receipt_journal;
pub mod staging;

pub use error::LocalStoreError;
pub use floor_store::LocalFloorStore;
pub use receipt_journal::DurableReceiptJournal;
pub use staging::{ExclusiveDirLock, LocalStagingStore};

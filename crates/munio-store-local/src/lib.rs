//! Local filesystem persistence adapter for Munio self-mode repositories and endpoint state.
//!
//! Provides three isolated, store-kind-validated persistence engines with zero `unsafe` code and
//! zero external database dependencies:
//! - [`floor_store::LocalFloorStore`]: write-ahead-logged, crash-recoverable monotonic trust-floor
//!   store implementing [`munio_contracts::ports::MonotonicFloorStore`] with strict anchor-first
//!   two-phase commit enforcement, durable pending-intent tracking, and evidence-preserving
//!   torn-journal-tail repair.
//! - [`receipt_journal::DurableReceiptJournal`]: tenant-scoped, append-only, fsynced receipt
//!   journal implementing [`munio_contracts::ports::DurableReceiptStore`] with incremental tail
//!   synchronization, idempotent replay deduplication, conflict detection, and torn-tail repair.
//! - [`staging::LocalStagingStore`]: confined atomic staged file store (`write -> sync_all ->
//!   rename -> sync_dir`) with OS-backed exclusive directory locks (`File::try_lock`) that
//!   automatically release on abrupt process termination.
//!
//! # Platform Durability and Identity Guarantees
//!
//! - **Unix (`cfg(unix)`):** [`staging::sync_dir`] opens the parent directory and calls
//!   `sync_all` to flush directory-entry durability after atomic renames and creations, and
//!   file-identity checks verify `(dev, ino)` equality between `symlink_metadata` and open file
//!   descriptors (as well as incremental journal tail continuity).
//! - **Non-Unix (for example, Windows):** file contents are flushed with `File::sync_all()` and
//!   replaced with `fs::rename`, and open handles are verified to be regular files; however,
//!   directory-handle `fsync` and Unix `(dev, ino)` inode identity checks are unavailable in
//!   `#![forbid(unsafe_code)]` Rust stdlib and are documented as platform no-ops/full-reload
//!   fallbacks.

#![forbid(unsafe_code)]

pub mod error;
pub mod floor_store;
pub mod receipt_journal;
pub mod staging;

pub use error::LocalStoreError;
pub use floor_store::{FloorJournalCompaction, FloorJournalRepair, LocalFloorStore};
pub use receipt_journal::{DurableReceiptJournal, ReceiptJournalRotation};
pub use staging::{ExclusiveDirLock, LocalStagingStore};

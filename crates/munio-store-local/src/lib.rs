//! Local filesystem persistence adapter for Munio self-mode repositories and endpoint state.
//!
//! Provides three isolated, store-kind-validated persistence engines with zero `unsafe` code and
//! zero external database dependencies:
//! - [`floor_store::LocalFloorStore`]: write-ahead-logged, crash-recoverable monotonic trust-floor
//!   store implementing [`munio_contracts::ports::MonotonicFloorStore`] with strict anchor-first
//!   two-phase commit enforcement, durable pending-intent tracking, and evidence-preserving
//!   torn-journal-tail repair.
//! - [`receipt_journal::DurableReceiptJournal`]: tenant-scoped, append-only, fsynced receipt
//!   journal implementing [`munio_contracts::ports::DurableReceiptStore`] with prefix-verified
//!   synchronization, idempotent replay deduplication, conflict detection, and torn-tail repair.
//! - [`staging::LocalStagingStore`]: confined atomic staged file store (`write -> sync_all ->
//!   rename -> sync_dir`) with OS-backed exclusive directory locks (`File::try_lock`) that
//!   automatically release on abrupt process termination.
//!
//! # Platform Durability and Identity Guarantees
//!
//! - **Unix (`cfg(unix)`):** store opens walk and flush the canonicalized same-filesystem ancestor
//!   chain bottom-up via `File::sync_all` (stopping at mount boundaries), and mutations flush
//!   parent directories after atomic renames and creations; file opens use
//!   `O_NOFOLLOW | O_NONBLOCK`; file-identity checks verify `(dev, ino)` equality between
//!   `symlink_metadata` and open file descriptors (as well as active journal prefix continuity);
//!   and read/duplicate durability checks sync existing descriptors in place without rewriting
//!   evidence-preserving files unless recovering from a prior sync I/O error.
//! - **Windows (`cfg(windows)`):** file contents are flushed with `File::sync_all()` and replaced
//!   with `fs::rename`; reads, sync-opens, and appends pre-check `symlink_metadata` against
//!   symlinks and reparse points, open with `FILE_FLAG_OPEN_REPARSE_POINT`, and validate the
//!   opened handle as a non-reparse regular file; however, directory-handle `fsync` and Unix
//!   `(dev, ino)` inode identity checks are unavailable in `#![forbid(unsafe_code)]` Rust stdlib
//!   and are documented as platform no-ops/full-reload fallbacks.
//! - **Other targets:** unsupported targets fail to compile rather than silently dropping
//!   no-follow or non-blocking open semantics.
//!
//! # Deployment Prerequisites
//!
//! Because Unix store initialization (`LocalFloorStore::open`, `DurableReceiptJournal::open`,
//! `LocalStagingStore::open`) canonicalizes the store root and flushes every same-filesystem
//! ancestor directory bottom-up to preserve crash-recovery durability across process restarts,
//! the process must hold directory read/open permission on ancestor directories up to the store's
//! filesystem mount point (or mount the store directory on a dedicated filesystem whose mount
//! root the process can open).
//!
//! # CI Platform Verification Scope
//!
//! - `x86_64-unknown-linux-gnu`: executes the full runtime test suite (including `O_NOFOLLOW |
//!   O_NONBLOCK` symlink/FIFO rejection, directory-handle fsync, and `(dev, ino)` checks),
//!   coverage, mutation testing, and formal verification in CI.
//! - `x86_64-pc-windows-msvc`: verified via cross-target compile checks (`cargo check
//!   --all-targets`) in CI; native Windows runtime execution (including junction/reparse-point
//!   tests) and `aarch64-unknown-linux-gnu` / `aarch64-apple-darwin` runtime runners are tracked
//!   as planned targets in `ci/matrix.toml`.

#![forbid(unsafe_code)]

pub mod error;
pub mod floor_store;
pub mod receipt_journal;
pub mod staging;

pub use error::LocalStoreError;
pub use floor_store::{
    DEFAULT_MAX_PENDING_INTENTS_PER_TENANT, FloorJournalCompaction, FloorJournalRepair,
    LocalFloorStore, PendingIntentWithdrawal,
};
pub use receipt_journal::{
    DEFAULT_MAX_SEALED_INDEX_BYTES, DurableReceiptJournal, ReceiptJournalRotation,
};
pub use staging::{ExclusiveDirLock, LocalStagingStore};

//! Local filesystem persistence adapter for Munio self-mode repositories and endpoint state.
//!
//! Provides three isolated, store-kind-validated persistence engines with zero `unsafe` code and
//! zero external database dependencies:
//! - [`floor_store::LocalFloorStore`]: write-ahead-logged, crash-recoverable monotonic trust-floor
//!   store implementing [`munio_contracts::ports::FloorReader`] and
//!   [`munio_contracts::ports::AnchoredFloorStore`] with strict anchor-first
//!   two-phase commit enforcement, durable pending-intent tracking, proactive compaction status
//!   plus automatic compaction fallback when `floors.journal` reaches capacity with reclaimable
//!   history, configurable generation archive retention with explicit pruning and automatic
//!   rotation at cap during automatic compaction and pending withdrawal, shared-lock verified
//!   reads, pinned root and `floors/` directory identity and store-kind re-validation across every
//!   mutation, explicit quarantine recovery for unrelated dot-prefixed clutter, and
//!   capacity-bounded torn-journal-tail and corrupt-WAL repair.
//! - [`receipt_journal::DurableReceiptJournal`]: tenant-scoped, append-only, fsynced receipt
//!   journal implementing [`munio_contracts::ports::DurableReceiptStore`] with bounded-I/O
//!   chunked prefix verification across both `receipts.journal` and `receipts.sealed.index`,
//!   transactional `rotation.wal` recovery committed with domain-separated SHA-256 digests,
//!   in-process shared durability witnesses across peer handles, fail-closed sealed-index
//!   completeness enforcement against live handles and contiguous retained generation archives,
//!   shared-lock verified reads, pinned root directory identity and store-kind re-validation
//!   across every mutation, per-tenant non-oversubscribed capacity reservation, idempotent replay
//!   deduplication, conflict detection, and explicit torn-tail, corrupt/unreplayable rotation-WAL,
//!   combined corrupt-WAL-plus-rebuild, and policy-controlled sealed-index rebuild repair APIs
//!   ([`receipt_journal::SealedIndexRebuildPolicy`]).
//! - [`staging::LocalStagingStore`]: confined atomic staged file store (`write -> sync_all ->
//!   rename -> sync_dir_identity`) with pinned root directory identity and store-kind re-validation and
//!   OS-backed shared (`File::try_lock_shared`) and exclusive (`File::try_lock`) directory locks
//!   that automatically release on abrupt process termination.
//!
//! # Platform Durability and Identity Guarantees
//!
//! - **Unix (`cfg(unix)`):** crash-durability guarantees with directory-flush barriers apply on
//!   Unix (subject to underlying filesystem and storage-device flush semantics). Store opens
//!   verify once per process that `O_NOFOLLOW | O_NONBLOCK` rejects a temporary symlink with
//!   `ELOOP`, walk and flush the same-filesystem ancestor chain bottom-up via descriptor-relative
//!   `openat("..")` and `File::sync_all` (stopping at mount boundaries), and pin the store root (and
//!   `floors/` subdirectory for floor stores) via open `O_NOFOLLOW | O_NONBLOCK` directory descriptors.
//!   Every pinned store directory—whether newly created or pre-existing—is validated to be owned
//!   by the effective user with owner-only permissions (`(mode & 0o077) == 0`). Once a directory
//!   identity is pinned, steady-state and initialization directory flushes (`sync_dir_identity`
//!   and descriptor-relative `openat("..")` ancestor walks), directory enumeration
//!   (`for_each_dir_entry_name_verified` / `read_dir_entry_names_verified`), and child-entry
//!   operations (staging reads and writes,
//!   renames, unlinks, subdirectory creation, lock files, marker writes, and orphan reclamation)
//!   execute relative to pinned directory descriptors (`openat`, `renameat`, `unlinkat`, `mkdirat`,
//!   `statat`, `Dir::read_from`) rather than reopening by path. Newly
//!   created Unix store directories are created with mode `0o700` and newly created mutable,
//!   temporary, marker, lock, journal, archive, and quarantine files are created with mode `0o600`
//!   (masked by process umask); file opens use `O_NOFOLLOW | O_NONBLOCK`; file-identity checks
//!   verify `(dev, ino)` equality between `symlink_metadata` and open file descriptors (as well as
//!   active journal prefix continuity); verified in-process handles share content-bound durability
//!   witnesses keyed by directory identity so peer handles reuse verified files without inode
//!   churn, while any unverified journal or sealed index observed across process restarts or
//!   external mutations is durably re-established onto a fresh inode (preserving exact validated
//!   raw bytes verbatim) before acknowledging reads or writes.
//! - **Windows (`cfg(windows)`):** file contents are flushed with `File::sync_all()` and replaced
//!   with `fs::rename`; store opens run a once-per-process reparse-point capability check (full
//!   symlink round-trip when the process holds symlink privileges, falling back to regular-file
//!   attribute verification under `ERROR_PRIVILEGE_NOT_HELD`); reads and appends pre-check
//!   `symlink_metadata` against symlinks and reparse points, open with
//!   `FILE_FLAG_OPEN_REPARSE_POINT`, and validate the opened handle as a non-reparse regular file;
//!   steady-state journal and pending-intent handles retain verified durability across unchanged
//!   files via length + domain-separated SHA-256 content-fingerprint checks (avoiding full-file
//!   rewrites on unchanged reads and appends; because pure-std Windows lacks Unix `(dev, ino)`
//!   identity, an external same-length, identical-byte replacement also matches the cached content
//!   fingerprint and takes the no-op path without reloading or re-syncing, whereas any length or
//!   content change invalidates the witness; cross-handle peer growth falls back to a full
//!   verified reload rather than Unix incremental tail sync). Write-and-seek append handles open
//!   with `FILE_SHARE_READ` to block concurrent writers and delete/rename replacement while active.
//!   However, directory-handle `fsync` (`sync_dir_identity`), Unix `(dev, ino)`
//!   inode identity checks, descriptor-relative child operations, and owner-only ACL enforcement
//!   are unavailable in `#![forbid(unsafe_code)]` Rust stdlib on Windows, so directory-flush
//!   rename power-loss durability and descriptor-relative custody confinement are **not**
//!   guaranteed on Windows and require a reviewed OS-specific implementation and native crash
//!   testing. This accepted platform boundary is explicitly tracked
//!   under `windows-pure-std-local-store-durability-and-identity` in `governance/exceptions.toml`.
//! - **Other targets:** unsupported targets fail to compile rather than silently dropping
//!   no-follow or non-blocking open semantics.
//!
//! # Deployment Prerequisites and Trust Boundary
//!
//! - Because Unix store initialization (`LocalFloorStore::open`, `DurableReceiptJournal::open`,
//!   `LocalStagingStore::open`) walks descriptor-relative parent inodes (`openat("..")`) and flushes
//!   every same-filesystem ancestor directory bottom-up to preserve crash-recovery durability across
//!   process restarts, the process must hold directory read/open permission on ancestor directories
//!   up to the store's filesystem mount point (or mount the store directory on a dedicated
//!   filesystem whose mount root the process can open).
//! - Pre-existing store ancestors are assumed to be trusted: store directories and their
//!   pre-existing ancestor directories must not be writable by untrusted principals (or, where an
//!   ancestor is shared, must rely on trusted ownership and OS restrictions such as the sticky bit
//!   so untrusted principals cannot rename or replace an ancestor). Pinned directory handles protect
//!   directory identity continuity within the lifetime of an open handle and do not prevent
//!   ancestor replacement across reopens by a principal with permission to modify an ancestor.
//!   Open handles pin the store root's directory identity immediately after creation
//!   and re-verify it across locking and initialization; `rotation.wal` state transitions as well
//!   as cached journal whole-prefix and `4 KiB` rolling-chunk fingerprints use domain-separated
//!   SHA-256 digests (`munio-crypto`) for defense in depth against same-length rewrites. Even with
//!   cryptographic fingerprints, rolling chunk verification checks one `4 KiB` chunk per unchanged
//!   read and is not a substitute for OS filesystem access controls on the store directory and its
//!   ancestors.
//! - **Unix permissions and pre-existing roots:** Munio creates newly created store directories
//!   (including missing directories created along the store root path and `floors/`) with Unix
//!   mode `0o700` and newly created store files (`.munio.lock`, `.munio-store-kind`, temporary
//!   staging files, journals, sealed indexes, generation archives, WAL files, and quarantine
//!   artifacts) with Unix mode `0o600`. Munio intentionally never calls `chmod` on pre-existing
//!   directories or unrelated ancestor paths; when an operator pre-provisions an existing store
//!   root directory before opening a store, Munio enforces at pin time that the root is owned by
//!   the effective user with owner-only permissions (`(mode & 0o077) == 0`) and fails closed
//!   with `LocalStoreError::PermissionDenied` otherwise. The operator remains responsible for
//!   restricting access to parent directories.
//!
//! # CI Platform Verification Scope
//!
//! - `x86_64-unknown-linux-gnu`: executes the full runtime test suite (including mandatory
//!   `O_NOFOLLOW | O_NONBLOCK` symlink and bounded-timeout FIFO rejection, directory-handle
//!   fsync, and `(dev, ino)` checks), coverage, mutation testing, and bounded Kani proofs with
//!   enforced `kani::cover!` reachability and unreachable user-assertion rejection for pure
//!   parser, confinement, temp-name, and WAL framing helpers (`staging::kani_proofs` and
//!   `floor_store::kani_proofs`) in CI. Filesystem syscalls and crash-durability paths are
//!   verified by runtime, fault-injection, and mutation tests rather than Kani.
//! - `aarch64-unknown-linux-gnu` (`ubuntu-24.04-arm`), `x86_64-pc-windows-msvc` (`windows-2022`),
//!   and `aarch64-apple-darwin` (`macos-15`): active native CI matrix targets declared in
//!   `ci/matrix.toml` executing workspace `cargo nextest` and doctests (default and
//!   `--all-features`) on every pull request and `main` push under the required
//!   `Governance & Rust Checks` aggregate check. On `x86_64-pc-windows-msvc`, native CI
//!   additionally sets `MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE=1` so the live file-symlink
//!   reparse-point capability probe and NTFS directory-junction rejection tests run and fail
//!   closed (in addition to Linux cross-target `cargo check` and `cargo clippy -D warnings`);
//!   Windows directory-flush rename power-loss durability remains explicitly unguaranteed in
//!   `#![forbid(unsafe_code)]` Rust stdlib as documented above.

#![forbid(unsafe_code)]

pub mod error;
pub mod floor_store;
pub mod receipt_journal;
pub mod staging;
#[cfg(not(unix))]
mod staging_portable;
#[cfg(windows)]
mod windows_probe;

pub use error::LocalStoreError;
pub use floor_store::{
    DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT, DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES,
    DEFAULT_MAX_PENDING_GENERATION_ARCHIVES, DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
    FloorDirQuarantine, FloorJournalCompaction, FloorJournalRepair, FloorJournalStatus,
    LocalFloorStore, MAX_ANCHORED_EPOCH_ADVANCE, MAX_COMMIT_WAL_BYTES, MAX_COMMIT_WAL_RECORD_BYTES,
    MAX_FLOOR_RECORD_BYTES, MAX_PENDING_RECORD_BYTES, PendingIntentWithdrawal,
};
pub use receipt_journal::{
    DEFAULT_MAX_RECEIPTS_PER_TENANT, DEFAULT_MAX_SEALED_INDEX_BYTES, DurableReceiptJournal,
    MAX_JOURNAL_FILE_BYTES, MAX_RECEIPT_RECORD_BYTES, ReceiptJournalRotation,
    SealedIndexRebuildPolicy,
};
pub use staging::{ExclusiveDirLock, LocalStagingStore, SharedDirLock};

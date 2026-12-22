//! Tenant-scoped, append-only, fsynced durable receipt journal with prefix-verified tail sync,
//! idempotent replay deduplication, sealed generation rotation, and torn-tail quarantine repair.
//!
//! # Capacity Bounds and Rotation Lifecycle
//!
//! By default, the active receipt journal (`receipts.journal`) is bounded to
//! [`MAX_STAGED_FILE_BYTES`] (`16 MiB`), the sealed deduplication index
//! (`receipts.sealed.index`) is bounded to [`DEFAULT_MAX_SEALED_INDEX_BYTES`] (`64 MiB`), and
//! each admitted tenant is bounded to [`DEFAULT_MAX_RECEIPTS_PER_TENANT`] (`256` retained
//! unique receipts across sealed and active generations, at most [`MAX_RECEIPT_RECORD_BYTES`] =
//! `324` bytes/record). Aggregate multi-tenant isolation is enforced by bounding the admitted
//! tenant population (`max_tenants`, automatically derived from
//! `min(max_active_bytes, max_sealed_bytes) / (max_receipts_per_tenant * MAX_RECEIPT_RECORD_BYTES)`
//! — `202` tenants under default bounds — or configured explicitly via
//! [`DurableReceiptJournal::open_with_tenant_limits`]) and reserving
//! a dedicated per-tenant byte partition so sibling tenants filling worst-case receipts cannot
//! exhaust another admitted tenant's active or sealed capacity. Callers needing different explicit
//! bounds can open or repair stores with [`DurableReceiptJournal::open_with_bounds`],
//! [`DurableReceiptJournal::open_with_limits`],
//! [`DurableReceiptJournal::open_with_tenant_limits`], and
//! [`DurableReceiptJournal::repair_torn_journal_tail_with_bounds`].
//!
//! Appending beyond the active byte bound or per-tenant receipt quota fails closed with
//! [`LocalStoreError::CapacityExceeded`]. Callers reclaim active journal byte capacity via
//! [`DurableReceiptJournal::rotate_journal`], which verifies that the combined sealed index fits
//! within `max_sealed_bytes` (failing closed with [`LocalStoreError::CapacityExceeded`] before
//! creating any generation archive if the sealed index bound would be exceeded), archives the
//! active journal into an immutable sequential generation (`receipts.journal.gen.*`), persists all
//! prior receipts in `receipts.sealed.index`, and resets `receipts.journal` atomically so
//! historical receipts remain deduplicated and conflict-checked across rotations.
//!
//! Because sealed receipts are retained for non-expiring replay deduplication and conflict
//! detection, [`DurableReceiptJournal::rotate_journal`] intentionally does **not** discard sealed
//! receipts or reset a tenant's `max_receipts_per_tenant` count. When a tenant reaches its
//! retained-receipt quota (or `receipts.sealed.index` reaches `max_sealed_bytes`), existing
//! receipts remain readable, idempotently replayable (`Ok(false)`), and conflict-checked
//! (`Err(LocalStoreError::ConflictingReceipt)`). To admit further unique receipts without expiring
//! replay protection, operators either reopen the local store with explicitly raised limits via
//! [`DurableReceiptJournal::open_with_limits`] or export retained receipts via
//! [`DurableReceiptStore::list_receipts`] and migrate to a server-backed
//! [`DurableReceiptStore`] with external index retention.
//!
//! # Internal Module Layout
//!
//! - `witness`: in-process content-bound durability witness registry shared across peer handles.
//! - `wal`: transactional `rotation.wal` framing, generation metadata, archive loading, and
//!   idempotent rotation crash recovery.
//! - `state`: receipt wire codec and `JournalState` bounded-I/O chunked prefix verification and
//!   incremental sync.
//! - `repair`: torn-tail repair, corrupt rotation-WAL quarantine, and policy-controlled sealed
//!   index rebuild from archived generations.

#[cfg(not(unix))]
mod portable_state;
mod repair;
mod state;
mod wal;
mod witness;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use munio_contracts::digest::{
    DOMAIN_ROTATION_WAL_ACTIVE_SHA256_TAG, DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG,
    DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256_TAG,
};
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{DurableReceiptStore, ReceiptId, ReceiptRecord};
use munio_crypto::digest::try_sha256_domain;

use crate::LocalStoreError;
pub use crate::staging::MAX_JOURNAL_FILE_BYTES;
use crate::staging::{
    ChunkedPrefixDigest, DirIdentity, MAX_STAGED_FILE_BYTES, RECEIPT_STORE_KIND, VerifiedEntryMeta,
    append_line_and_sync_in_verified_dir, atomic_write_raw_in_verified_dir,
    lock_existing_store_exclusive, lock_existing_store_shared, next_generation_file_name_verified,
    open_and_initialize_store_root, open_regular_file_read_in_verified_dir,
    preflight_append_target_in_verified_dir, read_bounded_from_file,
    read_regular_file_in_verified_dir, reclaim_orphan_temp_files_verified,
    stat_entry_exists_nofollow_in_verified_dir, stat_regular_entry_nofollow_in_verified_dir,
};

#[cfg(test)]
use state::decode_receipt;
use state::{JournalState, encode_receipt, encode_receipt_list};
use wal::{
    RotationWalEntry, apply_rotation_wal_locked, encode_rotation_wal, has_pending_rotation_wal,
    parse_rotation_generation_number, recover_rotation_wal_locked,
};
#[cfg(test)]
use wal::{decode_generations_meta, decode_rotation_wal, encode_generations_meta};
use witness::{
    JournalFileKind, SharedDirWitnessHandle, invalidate_shared_witness, matches_shared_witness,
    record_shared_witness,
};
#[cfg(test)]
use witness::{
    clear_shared_witnesses_for_dir, has_live_shared_witness_for_dir,
    has_shared_witness_registry_entry_for_dir,
};

/// Maximum encoded byte length of a single canonical receipt journal line (`324` bytes):
/// `rcpt-v1|` (8) + 128-byte `receipt_id` + `|` (1) + 36-byte UUID `tenant_id` + `|` (1) +
/// 20-digit `u64` epoch + `|` (1) + 128-char hex SHA-512 digest + `\n` (1).
pub const MAX_RECEIPT_RECORD_BYTES: u64 = 324;

/// Default maximum permitted byte length of the cumulative sealed deduplication index
/// (`receipts.sealed.index`, `64 MiB`, roughly `320,000` unique receipts).
pub const DEFAULT_MAX_SEALED_INDEX_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum number of retained unique receipts permitted per tenant across sealed and
/// active generations (`256`, yielding `202` non-oversubscribed tenants by default under
/// [`MAX_STAGED_FILE_BYTES`] and [`DEFAULT_MAX_SEALED_INDEX_BYTES`]).
///
/// Paired with the bounded admitted-tenant population (`max_tenants`, automatically derived or
/// set explicitly via [`DurableReceiptJournal::open_with_tenant_limits`]), each admitted tenant
/// receives a dedicated reserved byte budget in both active and sealed storage calculated from
/// [`MAX_RECEIPT_RECORD_BYTES`] (`324` bytes/record).
///
/// # Progression Lifecycle at Quota
///
/// [`DurableReceiptJournal::rotate_journal`] reclaims active-journal byte capacity while retaining
/// all sealed receipts for non-expiring replay deduplication and conflict detection, so rotation
/// does not reset a tenant's retained-receipt count. Once a tenant reaches
/// `max_receipts_per_tenant`:
/// - Existing receipts for that tenant continue to succeed on idempotent replay (`Ok(false)`) and
///   fail closed on conflicting payloads (`Err(LocalStoreError::ConflictingReceipt)`).
/// - New unique receipts for that tenant fail closed with [`LocalStoreError::CapacityExceeded`].
/// - To admit additional unique receipts without expiring replay protection, reopen the store with
///   a higher `max_receipts_per_tenant` (and `max_sealed_bytes` if required) via
///   [`DurableReceiptJournal::open_with_limits`] or
///   [`DurableReceiptJournal::open_with_tenant_limits`], or export retained receipts via
///   [`DurableReceiptStore::list_receipts`] and migrate the tenant to a server-backed
///   [`DurableReceiptStore`] with external index retention.
pub const DEFAULT_MAX_RECEIPTS_PER_TENANT: usize = 256;

const RECEIPT_RECORD_VERSION: &str = "rcpt-v1";
const RECEIPTS_JOURNAL_FILE: &str = "receipts.journal";
const RECEIPTS_SEALED_INDEX_FILE: &str = "receipts.sealed.index";
const RECEIPTS_GENERATIONS_META_FILE: &str = "receipts.generations.meta";
const RECEIPTS_GENERATIONS_META_VERSION: &str = "gen-meta-v1";
const MAX_GENERATIONS_META_BYTES: u64 = 128;
const ROTATION_WAL_FILE: &str = "rotation.wal";
const ROTATION_WAL_VERSION: &str = "rot-v2";
const MAX_ROTATION_WAL_BYTES: u64 = 4096;

/// Policy governing how sealed-index archive rebuilds handle generation-metadata mismatches and
/// existing `receipts.sealed.index` records or undecodable bytes that cannot be proved preserved
/// by the surviving `receipts.journal.gen.*` archive files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedIndexRebuildPolicy {
    /// Fail closed with [`LocalStoreError::CorruptedRecord`] if `receipts.generations.meta` is
    /// missing, corrupt, or disagrees with the surviving contiguous `1..=N` archive generations,
    /// if an existing `receipts.sealed.index` contains any recoverable record not preserved
    /// identically by those archives, or if an existing `receipts.sealed.index` contains
    /// undecodable/non-canonical bytes that cannot be proved to be a subset of the archives.
    PreserveExisting,
    /// Explicitly authorize rebuilding `receipts.sealed.index` (and reconciling
    /// `receipts.generations.meta`) from the surviving contiguous `1..=N` archive generations even
    /// when tail archives were lost or an existing `receipts.sealed.index` contains additional,
    /// differing, or undecodable bytes (quarantining replaced files before overwrite). Intended
    /// only for explicit operator recovery after acknowledged tail archive loss or sealed-index
    /// tampering.
    AcceptReceiptLoss,
}

/// Summary of an explicit lock-guarded [`DurableReceiptJournal::rotate_journal`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptJournalRotation {
    /// Name of the immutable archived generation file (for example,
    /// `receipts.journal.gen.00000001`), or `None` when `receipts.journal` was absent or empty.
    pub archived_generation: Option<String>,
    /// Number of active receipts folded into the sealed deduplication index during this rotation.
    pub rotated_records: usize,
    /// Total number of unique receipts preserved in the sealed deduplication index after rotation.
    pub total_sealed_records: usize,
}

/// Tenant-scoped, append-only durable receipt journal backed by an fsynced active file plus an
/// optional sealed deduplication index across rotated generations.
///
/// # Platform Durability Qualification
///
/// Directory-flush crash durability (`write -> sync_all -> rename -> sync_dir_identity`) applies on
/// Unix (`cfg(unix)`), subject to underlying filesystem and storage-device flush semantics. On
/// Windows (`cfg(windows)`), file payloads are flushed via `File::sync_all()` and replaced via
/// `fs::rename`, while directory-handle `fsync` (`sync_dir_identity`) and Unix `(dev, ino)` pinning
/// are no-ops in safe Rust stdlib; stronger Windows crash-durability guarantees require a reviewed
/// OS-specific implementation and native crash testing.
///
/// # Cache Invalidation and Integrity Contract
///
/// Maintains a `(dev, ino, mtime, ctime)` + byte-offset + streaming `4 KiB` chunked
/// domain-separated SHA-256 fingerprint cache on Unix:
/// - **Unchanged reads (`contains`, `list_receipts`)** with verified durability acquire a
///   non-blocking [`crate::SharedDirLock`] (allowing concurrent readers without contention) and
///   verify one rolling `<= 4 KiB` chunk per call on both `receipts.sealed.index` and
///   `receipts.journal` (`O(1)` I/O regardless of journal size). Files `<= 4 KiB` verify 100% of
///   their bytes on every read; larger files scrub all chunks within `ceil(len / 4096)` reads,
///   preserving accidental same-length in-place rewrite detection even within coarse timestamp
///   ticks.
/// - **External appends** on the same inode verify the full prior domain-separated SHA-256 prefix
///   digest before parsing only newly appended bytes.
/// - **In-process shared durability witnesses:** verified handles publish content-bound durability
///   witnesses keyed by directory identity into a bounded process-local registry (invalidated
///   immediately prior to every write, rotation, or repair), so peer handles in the same process
///   syncing after another handle's durable write adopt verified durability in `O(delta)` without
///   rewriting inodes or triggering full-file reloads.
/// - **Any stamp change, truncation, replacement, or chunk/prefix mismatch** triggers a full
///   fail-closed reload. Every full sealed reload verifies monotonic superset retention against
///   the live handle's previously observed sealed receipts and exact archive-union completeness
///   against retained `receipts.journal.gen.*` generations before mutating cached state; missing,
///   emptied, truncated, or replaced `receipts.sealed.index` files fail closed with
///   [`LocalStoreError::CorruptedRecord`] and are restored via
///   [`DurableReceiptJournal::rebuild_sealed_index_from_archives`] (or
///   [`DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index`] when a
///   corrupt `rotation.wal` is also present).
/// - **Cryptographic cache fingerprints and filesystem trust boundary**: both the rolling prefix
///   and `4 KiB` chunk fingerprints and `rotation.wal` commitments use domain-separated SHA-256
///   digests with dedicated registered domain tags, preventing stale cached state from being
///   reused across distinct rewritten bytes when checked. Adversaries with direct write
///   permissions on the store root or its parent directory remain outside the local filesystem
///   trust boundary; OS filesystem access controls are still required.
/// - **Durability re-establishment** (when an external writer or process restart left unverified
///   bytes on disk) drops the shared lock and upgrades to [`crate::ExclusiveDirLock`] before
///   performing any fresh-inode rewrite, so read locks never mutate files.
///
/// # Concurrency and Lock Contention
///
/// Verified read queries acquire [`crate::SharedDirLock`]; writes, rotations, and durability
/// repairs acquire [`crate::ExclusiveDirLock`]. Root directory identity is captured immediately
/// after store-root creation/open and re-verified under lock and on every subsequent operation
/// without recreating a deleted store root (assuming a trusted non-hostile parent directory path
/// at open time). Both lock modes surface [`LocalStoreError::LockContended`] under exclusive
/// contention; callers must treat [`LocalStoreError::LockContended`] as retryable and must never
/// interpret lock contention as absence of a receipt.
#[derive(Debug)]
pub struct DurableReceiptJournal {
    root: PathBuf,
    root_id: DirIdentity,
    max_bytes: u64,
    max_sealed_bytes: u64,
    max_receipts_per_tenant: usize,
    max_tenants: usize,
    state: Mutex<JournalState>,
    _shared_witnesses: SharedDirWitnessHandle,
}

fn validate_journal_byte_bounds(
    max_active_bytes: u64,
    max_sealed_bytes: u64,
) -> Result<(), LocalStoreError> {
    if max_active_bytes == 0 || max_sealed_bytes == 0 {
        return Err(LocalStoreError::InvalidInput(
            "journal byte bounds must be non-zero",
        ));
    }
    if max_active_bytes > MAX_JOURNAL_FILE_BYTES || max_sealed_bytes > MAX_JOURNAL_FILE_BYTES {
        return Err(LocalStoreError::InvalidInput(
            "journal byte bounds exceed MAX_JOURNAL_FILE_BYTES",
        ));
    }
    Ok(())
}

fn derive_max_receipt_tenants(
    max_active_bytes: u64,
    max_sealed_bytes: u64,
    max_receipts_per_tenant: usize,
) -> Result<usize, LocalStoreError> {
    if max_active_bytes == 0 || max_sealed_bytes == 0 || max_receipts_per_tenant == 0 {
        return Err(LocalStoreError::InvalidInput(
            "journal capacity bounds must be non-zero",
        ));
    }
    validate_journal_byte_bounds(max_active_bytes, max_sealed_bytes)?;
    let worst_per_tenant = u64::try_from(max_receipts_per_tenant)
        .ok()
        .and_then(|r| r.checked_mul(MAX_RECEIPT_RECORD_BYTES))
        .ok_or(LocalStoreError::InvalidInput(
            "tenant receipt reservation overflows u64",
        ))?;
    let capacity_floor = max_active_bytes.min(max_sealed_bytes);
    let count = capacity_floor / worst_per_tenant;
    if count == 0 {
        return Err(LocalStoreError::InvalidInput(
            "configured per-tenant receipt limit exceeds active or sealed byte capacity",
        ));
    }
    Ok(usize::try_from(count).unwrap_or(usize::MAX))
}

impl DurableReceiptJournal {
    #[cfg(test)]
    fn open_with_max_bytes(
        root: impl Into<PathBuf>,
        max_bytes: u64,
    ) -> Result<Self, LocalStoreError> {
        validate_journal_byte_bounds(max_bytes, DEFAULT_MAX_SEALED_INDEX_BYTES)?;
        Self::open_internal(
            root.into(),
            max_bytes,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            DEFAULT_MAX_RECEIPTS_PER_TENANT,
            1,
        )
    }

    fn open_internal(
        root: PathBuf,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
        max_receipts_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<Self, LocalStoreError> {
        validate_journal_byte_bounds(max_active_bytes, max_sealed_bytes)?;
        let (root_id, _lock) = open_and_initialize_store_root(
            &root,
            RECEIPT_STORE_KIND,
            &[
                "floors",
                "floors.journal",
                "floors.generations.meta",
                "pending.journal",
                "pending.generations.meta",
                "commit.wal",
            ],
        )?;
        let _ = reclaim_orphan_temp_files_verified(&root, &root_id)?;
        let shared_witnesses = SharedDirWitnessHandle::acquire(&root_id, &root)?;
        let _ = recover_rotation_wal_locked(&root_id, &root, max_active_bytes, max_sealed_bytes)?;
        let mut state = JournalState::default();
        state.sync_from_root(&root_id, &root, max_active_bytes, max_sealed_bytes)?;
        if state.admitted_tenant_count() > max_tenants {
            return Err(LocalStoreError::CapacityExceeded(
                "existing admitted tenants exceed configured max_tenants limit",
            ));
        }
        if state.any_tenant_exceeds_quota(max_receipts_per_tenant) {
            return Err(LocalStoreError::CapacityExceeded(
                "existing tenant receipts exceed configured max_receipts_per_tenant limit",
            ));
        }
        Ok(Self {
            root,
            root_id,
            max_bytes: max_active_bytes,
            max_sealed_bytes,
            max_receipts_per_tenant,
            max_tenants,
            state: Mutex::new(state),
            _shared_witnesses: shared_witnesses,
        })
    }

    /// Open or initialize a durable receipt journal rooted at `root` with explicit active byte,
    /// sealed-index byte, per-tenant receipt quota, and admitted-tenant population bounds.
    ///
    /// Fails closed with [`LocalStoreError::InvalidInput`] if any bound is zero, if either byte
    /// bound exceeds [`MAX_JOURNAL_FILE_BYTES`], or if
    /// `max_tenants * max_receipts_per_tenant * MAX_RECEIPT_RECORD_BYTES` exceeds
    /// `min(max_active_bytes, max_sealed_bytes)`, guaranteeing every admitted tenant a dedicated
    /// reserved byte capacity in both active and sealed storage. Also fails closed with
    /// [`LocalStoreError::CapacityExceeded`] when reopening a store whose already-admitted tenant
    /// count exceeds `max_tenants` or where any already-admitted tenant holds more retained
    /// receipts (across sealed and active generations) than `max_receipts_per_tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn open_with_tenant_limits(
        root: impl Into<PathBuf>,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
        max_receipts_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<Self, LocalStoreError> {
        if max_active_bytes == 0
            || max_sealed_bytes == 0
            || max_receipts_per_tenant == 0
            || max_tenants == 0
        {
            return Err(LocalStoreError::InvalidInput(
                "journal capacity bounds must be non-zero",
            ));
        }
        validate_journal_byte_bounds(max_active_bytes, max_sealed_bytes)?;
        let required_bytes = u64::try_from(max_tenants)
            .ok()
            .and_then(|t| {
                u64::try_from(max_receipts_per_tenant)
                    .ok()
                    .and_then(|r| t.checked_mul(r))
            })
            .and_then(|records| records.checked_mul(MAX_RECEIPT_RECORD_BYTES))
            .ok_or(LocalStoreError::InvalidInput(
                "tenant receipt reservation overflows u64",
            ))?;
        if required_bytes > max_active_bytes || required_bytes > max_sealed_bytes {
            return Err(LocalStoreError::InvalidInput(
                "configured tenant limits exceed reserved active or sealed byte capacity",
            ));
        }
        Self::open_internal(
            root.into(),
            max_active_bytes,
            max_sealed_bytes,
            max_receipts_per_tenant,
            max_tenants,
        )
    }

    /// Open or initialize a durable receipt journal rooted at `root` with explicit active byte,
    /// sealed-index byte, and per-tenant receipt capacity limits, automatically bounding the
    /// admitted tenant population to
    /// `min(max_active_bytes, max_sealed_bytes) / (max_receipts_per_tenant * MAX_RECEIPT_RECORD_BYTES)`
    /// so each admitted tenant has guaranteed worst-case byte capacity (inspectable via
    /// [`Self::max_tenants`]).
    ///
    /// Fails closed with [`LocalStoreError::InvalidInput`] if any bound is zero, if either byte
    /// bound exceeds [`MAX_JOURNAL_FILE_BYTES`], or if
    /// `max_receipts_per_tenant * MAX_RECEIPT_RECORD_BYTES` overflows `u64` or exceeds
    /// `min(max_active_bytes, max_sealed_bytes)` (meaning not even a single tenant's worst-case
    /// quota could fit), and fails closed with [`LocalStoreError::CapacityExceeded`] if existing
    /// admitted tenants already exceed the derived `max_tenants`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::ConflictingReceipt`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::InvalidInput`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn open_with_limits(
        root: impl Into<PathBuf>,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
        max_receipts_per_tenant: usize,
    ) -> Result<Self, LocalStoreError> {
        let max_tenants = derive_max_receipt_tenants(
            max_active_bytes,
            max_sealed_bytes,
            max_receipts_per_tenant,
        )?;
        Self::open_internal(
            root.into(),
            max_active_bytes,
            max_sealed_bytes,
            max_receipts_per_tenant,
            max_tenants,
        )
    }

    /// Open or initialize a durable receipt journal rooted at `root` with explicit active and
    /// sealed-index byte capacity bounds and the default per-tenant receipt quota
    /// ([`DEFAULT_MAX_RECEIPTS_PER_TENANT`] = `256`), automatically deriving [`Self::max_tenants`]
    /// from `min(max_active_bytes, max_sealed_bytes) / (256 * MAX_RECEIPT_RECORD_BYTES)`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::ConflictingReceipt`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::InvalidInput`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn open_with_bounds(
        root: impl Into<PathBuf>,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
    ) -> Result<Self, LocalStoreError> {
        Self::open_with_limits(
            root,
            max_active_bytes,
            max_sealed_bytes,
            DEFAULT_MAX_RECEIPTS_PER_TENANT,
        )
    }

    /// Open or initialize a durable receipt journal rooted at `root` with default bounds
    /// ([`MAX_STAGED_FILE_BYTES`] active, [`DEFAULT_MAX_SEALED_INDEX_BYTES`] sealed index,
    /// [`DEFAULT_MAX_RECEIPTS_PER_TENANT`] = `256` per tenant, yielding `202` admitted tenants
    /// via [`Self::max_tenants`]).
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::ConflictingReceipt`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::InvalidInput`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, LocalStoreError> {
        Self::open_with_limits(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            DEFAULT_MAX_RECEIPTS_PER_TENANT,
        )
    }

    fn ensure_sealed_durable_locked(
        &self,
        state: &mut JournalState,
    ) -> Result<(), LocalStoreError> {
        if state.is_sealed_durable_in_dir(&self.root, &self.root_id)? {
            return Ok(());
        }
        state.invalidate_sealed_durability();
        let Some((file, fmeta)) = open_regular_file_read_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_SEALED_INDEX_FILE,
        )?
        else {
            return Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index disappeared during locked sync",
            ));
        };
        let fmeta_entry = VerifiedEntryMeta::from_metadata(&fmeta);
        let raw_bytes =
            read_bounded_from_file(file, self.max_sealed_bytes).map_err(|err| match err {
                LocalStoreError::InvalidInput(_) => LocalStoreError::CapacityExceeded(
                    "sealed receipt index exceeds configured capacity bound",
                ),
                other => other,
            })?;
        let digest = ChunkedPrefixDigest::try_from_bytes(&raw_bytes)?;
        if matches_shared_witness(
            &self.root_id,
            &self.root,
            JournalFileKind::SealedIndex,
            fmeta_entry,
            digest.try_full_hash()?,
        )? {
            state.sealed_synced_len = fmeta_entry.len();
            state.sealed_digest = digest;
            state.mark_sealed_durable(fmeta_entry);
            #[cfg(not(unix))]
            state.set_sealed_durable_fingerprint(&raw_bytes)?;
            #[cfg(unix)]
            {
                state.sealed_synced_stamp = Some(fmeta_entry.stamp());
            }
            return Ok(());
        }
        // Unverified sealed index (fresh process reopen or externally replaced file):
        // conservatively move exact validated raw bytes (preserving any redundant evidence lines
        // verbatim) onto a fresh durable inode instead of trusting a no-op fsync.
        invalidate_shared_witness(&self.root_id, &self.root, JournalFileKind::SealedIndex)?;
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_SEALED_INDEX_FILE,
            &raw_bytes,
            self.max_sealed_bytes,
        )?;
        let sealed_meta = stat_regular_entry_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_SEALED_INDEX_FILE,
        )?
        .ok_or(LocalStoreError::CorruptedRecord(
            "sealed receipt index disappeared after durable write",
        ))?;
        state.sealed_synced_len = sealed_meta.len();
        state.sealed_digest = digest;
        state.mark_sealed_durable(sealed_meta);
        #[cfg(not(unix))]
        state.set_sealed_durable_fingerprint(&raw_bytes)?;
        #[cfg(unix)]
        {
            state.sealed_synced_stamp = Some(sealed_meta.stamp());
        }
        record_shared_witness(
            &self.root_id,
            &self.root,
            JournalFileKind::SealedIndex,
            sealed_meta,
            state.sealed_digest.try_full_hash()?,
        )?;
        Ok(())
    }

    fn ensure_active_durable_locked(
        &self,
        state: &mut JournalState,
    ) -> Result<(), LocalStoreError> {
        if state.is_active_durable_in_dir(&self.root, &self.root_id)? {
            return Ok(());
        }
        state.invalidate_active_durability();
        let Some((file, fmeta)) = open_regular_file_read_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_JOURNAL_FILE,
        )?
        else {
            return Err(LocalStoreError::CorruptedRecord(
                "active receipt journal disappeared during locked sync",
            ));
        };
        let fmeta_entry = VerifiedEntryMeta::from_metadata(&fmeta);
        let raw_bytes = read_bounded_from_file(file, self.max_bytes).map_err(|err| match err {
            LocalStoreError::InvalidInput(_) => LocalStoreError::CapacityExceeded(
                "active receipt journal exceeds configured capacity bound",
            ),
            other => other,
        })?;
        let digest = ChunkedPrefixDigest::try_from_bytes(&raw_bytes)?;
        if matches_shared_witness(
            &self.root_id,
            &self.root,
            JournalFileKind::ActiveJournal,
            fmeta_entry,
            digest.try_full_hash()?,
        )? {
            state.active_synced_offset = fmeta_entry.len();
            state.active_digest = digest;
            state.mark_active_durable(fmeta_entry);
            #[cfg(not(unix))]
            state.set_active_durable_fingerprint(fmeta_entry.len())?;
            #[cfg(unix)]
            {
                state.active_synced_stamp = Some(fmeta_entry.stamp());
            }
            return Ok(());
        }
        // Unverified active journal (fresh process reopen or externally grown after another
        // writer's failed sync): conservatively move exact validated raw bytes (preserving any
        // redundant evidence lines verbatim) onto a fresh durable inode instead of trusting a
        // no-op fsync on an inode whose prior writeback error may already have been consumed.
        invalidate_shared_witness(&self.root_id, &self.root, JournalFileKind::ActiveJournal)?;
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_JOURNAL_FILE,
            &raw_bytes,
            self.max_bytes,
        )?;
        let meta = stat_regular_entry_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_JOURNAL_FILE,
        )?
        .ok_or(LocalStoreError::CorruptedRecord(
            "active receipt journal disappeared after durable write",
        ))?;
        state.active_synced_offset = meta.len();
        state.active_digest = digest;
        state.mark_active_durable(meta);
        #[cfg(not(unix))]
        state.set_active_durable_fingerprint(meta.len())?;
        #[cfg(unix)]
        {
            state.active_synced_stamp = Some(meta.stamp());
        }
        record_shared_witness(
            &self.root_id,
            &self.root,
            JournalFileKind::ActiveJournal,
            meta,
            state.active_digest.try_full_hash()?,
        )?;
        Ok(())
    }

    fn ensure_existing_files_durable_locked(
        &self,
        state: &mut JournalState,
    ) -> Result<(), LocalStoreError> {
        if stat_entry_exists_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_SEALED_INDEX_FILE,
        )? {
            self.ensure_sealed_durable_locked(state)?;
        }
        if stat_entry_exists_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_JOURNAL_FILE,
        )? {
            self.ensure_active_durable_locked(state)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn sync_stats(&self) -> (usize, usize, usize, usize) {
        let guard = self.lock_state_for_test();
        (
            guard.sealed_reloads,
            guard.active_noop_syncs,
            guard.active_incremental_syncs,
            guard.active_full_reloads,
        )
    }

    #[cfg(test)]
    fn last_sync_bytes_read(&self) -> u64 {
        self.lock_state_for_test().last_sync_bytes_read
    }

    fn update_state_after_rotation(
        &self,
        state: &mut JournalState,
        combined_sealed: Vec<ReceiptRecord>,
        sealed_bytes: &[u8],
    ) -> Result<(), LocalStoreError> {
        let sealed_meta = stat_regular_entry_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_SEALED_INDEX_FILE,
        )?
        .ok_or(LocalStoreError::CorruptedRecord(
            "sealed receipt index disappeared after rotation",
        ))?;
        let active_meta = stat_regular_entry_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_JOURNAL_FILE,
        )?
        .ok_or(LocalStoreError::CorruptedRecord(
            "active receipt journal disappeared after rotation",
        ))?;

        let mut new_sealed_index = BTreeMap::new();
        let mut new_sealed_tenant_counts: BTreeMap<TenantId, usize> = BTreeMap::new();
        for (idx, record) in combined_sealed.iter().enumerate() {
            *new_sealed_tenant_counts
                .entry(record.tenant_id.clone())
                .or_insert(0) += 1;
            new_sealed_index.insert((record.tenant_id.clone(), record.receipt_id.clone()), idx);
        }
        state.sealed_entries = combined_sealed;
        state.sealed_index = new_sealed_index;
        state.sealed_tenant_counts = new_sealed_tenant_counts;
        state.sealed_synced_len = sealed_meta.len();
        state.sealed_digest = ChunkedPrefixDigest::try_from_bytes(sealed_bytes)?;
        state.mark_sealed_durable(sealed_meta);
        #[cfg(not(unix))]
        state.set_sealed_durable_fingerprint(sealed_bytes)?;
        #[cfg(unix)]
        {
            state.sealed_synced_stamp = Some(sealed_meta.stamp());
        }

        state.clear_active();
        state.mark_active_durable(active_meta);
        #[cfg(not(unix))]
        state.set_active_durable_fingerprint(active_meta.len())?;
        #[cfg(unix)]
        {
            state.active_synced_stamp = Some(active_meta.stamp());
        }
        Ok(())
    }

    /// Rotate the active `receipts.journal` under the exclusive store lock while preserving
    /// historical deduplication and conflict detection across generations.
    ///
    /// Synchronizes state from disk, validates that the resulting combined `receipts.sealed.index`
    /// fits within the configured sealed-index capacity bound (failing closed with
    /// [`LocalStoreError::CapacityExceeded`] before creating any generation archive if it would
    /// overflow), writes a durable transactional `rotation.wal` before mutating generation or
    /// index files, archives the non-empty `receipts.journal` bytes into a newly created immutable
    /// `receipts.journal.gen.<08u>` file, atomically updates the durable `receipts.sealed.index`
    /// with all prior receipts, atomically resets `receipts.journal` to empty, and removes
    /// `rotation.wal`. Any interrupted rotation recovers idempotently on reopen, read, append,
    /// retry, or torn-tail repair.
    ///
    /// Because sealed receipts are preserved for non-expiring replay deduplication and conflict
    /// detection, rotating does **not** reset a tenant's `max_receipts_per_tenant` quota; see
    /// [`DEFAULT_MAX_RECEIPTS_PER_TENANT`] for the supported quota-progression lifecycle.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::InvalidInput`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn rotate_journal(&mut self) -> Result<ReceiptJournalRotation, LocalStoreError> {
        let _lock = lock_existing_store_exclusive(&self.root, RECEIPT_STORE_KIND, &self.root_id)?;
        let mut state = self.lock_state()?;
        if let Some(applied) = recover_rotation_wal_locked(
            &self.root_id,
            &self.root,
            self.max_bytes,
            self.max_sealed_bytes,
        )? {
            self.update_state_after_rotation(
                &mut state,
                applied.sealed_records,
                &applied.sealed_bytes,
            )?;
            return Ok(applied.summary);
        }
        state.sync_from_root(
            &self.root_id,
            &self.root,
            self.max_bytes,
            self.max_sealed_bytes,
        )?;

        let raw_active = read_regular_file_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_JOURNAL_FILE,
            self.max_bytes,
        )?
        .unwrap_or_default();
        if raw_active.is_empty() {
            return Ok(ReceiptJournalRotation {
                archived_generation: None,
                rotated_records: 0,
                total_sealed_records: state.sealed_entries.len(),
            });
        }

        let rotated_records = state.active_entries.len();
        let mut combined_sealed =
            Vec::with_capacity(state.sealed_entries.len() + state.active_entries.len());
        combined_sealed.extend(state.sealed_entries.iter().cloned());
        combined_sealed.extend(state.active_entries.iter().cloned());
        let sealed_body = encode_receipt_list(&combined_sealed);
        if (sealed_body.len() as u64) > self.max_sealed_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "sealed receipt index would exceed configured capacity bound",
            ));
        }

        let sealed_prev = read_regular_file_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_SEALED_INDEX_FILE,
            self.max_sealed_bytes,
        )?;
        let sealed_prev_bytes = sealed_prev.as_deref().unwrap_or(&[]);
        let sealed_prev_len = sealed_prev_bytes.len() as u64;
        let sealed_prev_digest = try_sha256_domain(
            DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256_TAG,
            sealed_prev_bytes,
        )?;
        let generation =
            next_generation_file_name_verified(&self.root, &self.root_id, RECEIPTS_JOURNAL_FILE)?;
        let generation_number = parse_rotation_generation_number(&generation)?;
        let wal = RotationWalEntry {
            generation,
            generation_number,
            active_len: raw_active.len() as u64,
            active_digest: try_sha256_domain(DOMAIN_ROTATION_WAL_ACTIVE_SHA256_TAG, &raw_active)?,
            sealed_prev_len,
            sealed_prev_digest,
            sealed_next_len: sealed_body.len() as u64,
            sealed_next_digest: try_sha256_domain(
                DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG,
                sealed_body.as_bytes(),
            )?,
            rotated_records,
            total_sealed_records: combined_sealed.len(),
        };
        let wal_encoded = encode_rotation_wal(&wal);
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            ROTATION_WAL_FILE,
            wal_encoded.as_bytes(),
            MAX_ROTATION_WAL_BYTES,
        )?;

        let applied = apply_rotation_wal_locked(
            &self.root_id,
            &self.root,
            &wal,
            self.max_bytes,
            self.max_sealed_bytes,
        )?;
        self.update_state_after_rotation(
            &mut state,
            applied.sealed_records,
            &applied.sealed_bytes,
        )?;
        Ok(applied.summary)
    }

    /// Return the root directory of this receipt journal.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the effective maximum number of distinct tenants admitted by this journal handle.
    #[must_use]
    pub fn max_tenants(&self) -> usize {
        self.max_tenants
    }

    /// Return the total number of unique `(tenant_id, receipt_id)` entries observed during the
    /// last synchronization across sealed and active generations for all tenants.
    ///
    /// Restricted to crate-internal diagnostics and tests; external callers must use
    /// [`DurableReceiptStore::list_receipts`] for a synchronized, tenant-scoped view.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        let state = self.lock_state_for_test();
        state.sealed_entries.len() + state.active_entries.len()
    }

    /// Return `true` when no receipts were observed during the last synchronization.
    ///
    /// Restricted to crate-internal diagnostics and tests; external callers must use
    /// [`DurableReceiptStore::list_receipts`] for a synchronized, tenant-scoped view.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        let state = self.lock_state_for_test();
        state.sealed_entries.is_empty() && state.active_entries.is_empty()
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, JournalState>, LocalStoreError> {
        self.state
            .lock()
            .map_err(|_| LocalStoreError::PoisonedState("receipt journal state mutex is poisoned"))
    }

    #[cfg(test)]
    #[expect(
        clippy::expect_used,
        reason = "test helper expects unpoisoned journal state mutex"
    )]
    fn lock_state_for_test(&self) -> std::sync::MutexGuard<'_, JournalState> {
        self.lock_state()
            .expect("journal state mutex should not be poisoned in test")
    }
}

impl DurableReceiptStore for DurableReceiptJournal {
    type Error = LocalStoreError;

    fn append_idempotent(&mut self, receipt: ReceiptRecord) -> Result<bool, Self::Error> {
        let _lock = lock_existing_store_exclusive(&self.root, RECEIPT_STORE_KIND, &self.root_id)?;
        let mut state = self.lock_state()?;
        let _ = recover_rotation_wal_locked(
            &self.root_id,
            &self.root,
            self.max_bytes,
            self.max_sealed_bytes,
        )?;
        state.sync_from_root(
            &self.root_id,
            &self.root,
            self.max_bytes,
            self.max_sealed_bytes,
        )?;

        let key = (receipt.tenant_id.clone(), receipt.receipt_id.clone());
        if let Some(&sealed_idx) = state.sealed_index.get(&key) {
            let existing =
                state
                    .sealed_entries
                    .get(sealed_idx)
                    .ok_or(LocalStoreError::CorruptedRecord(
                        "receipt index out of sync",
                    ))?;
            if *existing != receipt {
                return Err(LocalStoreError::ConflictingReceipt);
            }
            self.ensure_sealed_durable_locked(&mut state)?;
            return Ok(false);
        }

        if let Some(&active_idx) = state.active_index.get(&key) {
            let existing =
                state
                    .active_entries
                    .get(active_idx)
                    .ok_or(LocalStoreError::CorruptedRecord(
                        "receipt index out of sync",
                    ))?;
            if *existing != receipt {
                return Err(LocalStoreError::ConflictingReceipt);
            }
            self.ensure_active_durable_locked(&mut state)?;
            return Ok(false);
        }

        if state.admitted_tenant_count() > self.max_tenants
            || (!state.is_tenant_admitted(&receipt.tenant_id)
                && state.admitted_tenant_count() >= self.max_tenants)
        {
            return Err(LocalStoreError::CapacityExceeded(
                "maximum admitted tenant capacity reached",
            ));
        }

        if state.any_tenant_exceeds_quota(self.max_receipts_per_tenant) {
            return Err(LocalStoreError::CapacityExceeded(
                "existing tenant receipts exceed configured max_receipts_per_tenant limit",
            ));
        }

        if state.tenant_receipt_count(&receipt.tenant_id) >= self.max_receipts_per_tenant {
            return Err(LocalStoreError::CapacityExceeded(
                "tenant exceeded maximum retained receipts",
            ));
        }

        let line = encode_receipt(&receipt);
        let line_len = line.len() as u64;

        let was_verified = state.is_active_durable_in_dir(&self.root, &self.root_id)?;
        state.invalidate_active_durability();
        invalidate_shared_witness(&self.root_id, &self.root, JournalFileKind::ActiveJournal)?;
        let existing_lmeta = preflight_append_target_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_JOURNAL_FILE,
            line_len,
            self.max_bytes,
        )?;
        if existing_lmeta.is_none() || was_verified {
            append_line_and_sync_in_verified_dir(
                &self.root,
                &self.root_id,
                RECEIPTS_JOURNAL_FILE,
                &line,
                self.max_bytes,
            )?;
        } else {
            let mut combined = read_regular_file_in_verified_dir(
                &self.root,
                &self.root_id,
                RECEIPTS_JOURNAL_FILE,
                self.max_bytes,
            )?
            .unwrap_or_default();
            combined.extend_from_slice(line.as_bytes());
            let _ = atomic_write_raw_in_verified_dir(
                &self.root,
                &self.root_id,
                RECEIPTS_JOURNAL_FILE,
                &combined,
                self.max_bytes,
            )?;
        }

        let meta = stat_regular_entry_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            RECEIPTS_JOURNAL_FILE,
        )?
        .ok_or(LocalStoreError::CorruptedRecord(
            "active receipt journal disappeared after append",
        ))?;
        state.active_digest.try_update(line.as_bytes())?;
        state.active_synced_offset = meta.len();
        state.mark_active_durable(meta);
        #[cfg(not(unix))]
        state.set_active_durable_fingerprint(meta.len())?;
        #[cfg(unix)]
        {
            state.active_synced_stamp = Some(meta.stamp());
        }
        record_shared_witness(
            &self.root_id,
            &self.root,
            JournalFileKind::ActiveJournal,
            meta,
            state.active_digest.try_full_hash()?,
        )?;
        let idx = state.active_entries.len();
        *state
            .active_tenant_counts
            .entry(receipt.tenant_id.clone())
            .or_insert(0) += 1;
        state.active_index.insert(key, idx);
        state.active_entries.push(receipt);
        Ok(true)
    }

    fn contains(&self, tenant_id: &TenantId, receipt_id: &ReceiptId) -> Result<bool, Self::Error> {
        let key = (tenant_id.clone(), receipt_id.clone());
        {
            let _shared =
                lock_existing_store_shared(&self.root, RECEIPT_STORE_KIND, &self.root_id)?;
            let mut state = self.lock_state()?;
            if !has_pending_rotation_wal(&self.root, &self.root_id)?
                && state.can_serve_read_shared(&self.root, &self.root_id)?
            {
                state.sync_from_root(
                    &self.root_id,
                    &self.root,
                    self.max_bytes,
                    self.max_sealed_bytes,
                )?;
                if state.can_serve_read_shared(&self.root, &self.root_id)? {
                    return Ok(state.sealed_index.contains_key(&key)
                        || state.active_index.contains_key(&key));
                }
            }
        }
        // Durability is unverified or rotation WAL recovery is pending; upgrade to exclusive lock.
        let _lock = lock_existing_store_exclusive(&self.root, RECEIPT_STORE_KIND, &self.root_id)?;
        let mut state = self.lock_state()?;
        let _ = recover_rotation_wal_locked(
            &self.root_id,
            &self.root,
            self.max_bytes,
            self.max_sealed_bytes,
        )?;
        state.sync_from_root(
            &self.root_id,
            &self.root,
            self.max_bytes,
            self.max_sealed_bytes,
        )?;
        self.ensure_existing_files_durable_locked(&mut state)?;
        Ok(state.sealed_index.contains_key(&key) || state.active_index.contains_key(&key))
    }

    fn list_receipts(&self, tenant_id: &TenantId) -> Result<Vec<ReceiptRecord>, Self::Error> {
        {
            let _shared =
                lock_existing_store_shared(&self.root, RECEIPT_STORE_KIND, &self.root_id)?;
            let mut state = self.lock_state()?;
            if !has_pending_rotation_wal(&self.root, &self.root_id)?
                && state.can_serve_read_shared(&self.root, &self.root_id)?
            {
                state.sync_from_root(
                    &self.root_id,
                    &self.root,
                    self.max_bytes,
                    self.max_sealed_bytes,
                )?;
                if state.can_serve_read_shared(&self.root, &self.root_id)? {
                    return Ok(state
                        .sealed_entries
                        .iter()
                        .chain(state.active_entries.iter())
                        .filter(|entry| entry.tenant_id == *tenant_id)
                        .cloned()
                        .collect());
                }
            }
        }
        // Durability is unverified or rotation WAL recovery is pending; upgrade to exclusive lock.
        let _lock = lock_existing_store_exclusive(&self.root, RECEIPT_STORE_KIND, &self.root_id)?;
        let mut state = self.lock_state()?;
        let _ = recover_rotation_wal_locked(
            &self.root_id,
            &self.root,
            self.max_bytes,
            self.max_sealed_bytes,
        )?;
        state.sync_from_root(
            &self.root_id,
            &self.root,
            self.max_bytes,
            self.max_sealed_bytes,
        )?;
        self.ensure_existing_files_durable_locked(&mut state)?;
        Ok(state
            .sealed_entries
            .iter()
            .chain(state.active_entries.iter())
            .filter(|entry| entry.tenant_id == *tenant_id)
            .cloned()
            .collect())
    }
}

#[cfg(test)]
mod tests;

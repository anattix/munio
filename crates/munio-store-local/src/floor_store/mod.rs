//! Crash-recoverable, write-ahead-logged local monotonic trust-floor store.
//!
//! Enforces `munio_kernel::trust::evaluate_trust_floor` and
//! `munio_kernel::trust::commit_advance` before persisting any checkpoint. Every floor advance
//! requires a durably recorded pending intent (`pending.journal`) and verified anchor
//! acknowledgement ([`AnchorAckState`]), and commits through a durable
//! write-ahead log (`commit.wal`) under an OS-backed exclusive directory lock so crashes between
//! active-floor publication and `floors.journal` append recover idempotently on reopen.
//!
//! # Internal Module Layout
//!
//! - `wal`: commit-WAL, floor-checkpoint, and pending-intent wire codecs, monotonic fold
//!   validation, and idempotent `commit.wal` crash recovery.
//! - `pending`: durable pending-intent recording, withdrawal, recovery, and durability tracking.
//! - `compaction`: floor journal utilization status, atomic compaction, and generation archive
//!   retention and pruning.
//! - `repair`: active-floor/journal consistency verification, torn-tail and corrupt-WAL repair,
//!   and unrelated dot-entry quarantine.

mod compaction;
mod pending;
mod repair;
mod wal;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use munio_contracts::ids::TenantId;
use munio_contracts::ports::{
    AnchorAckState, AnchoredFloorStore, AssertedAnchorCheckpoint, FloorCheckpoint, FloorReader,
    MAX_ADMITTED_FLOOR_EPOCH, PendingAdvance,
};
use munio_kernel::trust::{
    AdvanceOutcome, MAX_RECONCILE_ADVANCE, commit_advance, evaluate_trust_floor,
};

use crate::LocalStoreError;
#[cfg(unix)]
use crate::staging::FileStamp;
use crate::staging::{
    ChunkedPrefixDigest, DirIdentity, ExclusiveDirLock, FLOOR_STORE_KIND, MAX_STAGED_FILE_BYTES,
    SharedDirLock, atomic_write_raw_in_verified_dir, ensure_confined_subdir_durable,
    for_each_dir_entry_name_verified, hash_file_prefix, is_munio_orphan_temp_name,
    lock_existing_store_exclusive, lock_existing_store_shared, lock_existing_store_shared_readonly,
    open_and_initialize_store_root, open_existing_store_root_shared,
    open_regular_file_read_in_verified_dir, preflight_append_target_in_verified_dir,
    read_bounded_from_file, read_regular_utf8_in_verified_dir, reclaim_orphan_temp_files_verified,
    split_lf_lines, verify_existing_plain_dir_with_identity,
    verify_optional_plain_subdir_in_verified_dir,
};

use compaction::read_floor_generations_meta;
#[cfg(test)]
use compaction::{decode_floor_generations_meta, encode_floor_generations_meta};
use pending::PendingDurability;
#[cfg(test)]
use repair::is_quarantinable_unrelated_dot_entry;
use repair::verify_floors_and_journal_consistent;
use wal::{
    CommitWalEntry, decode_checkpoint, encode_checkpoint, encode_wal, fold_monotonic_floor_entries,
    latest_journal_entry_for_tenant, parse_floor_journal_lines,
};
#[cfg(kani)]
use wal::{WalFieldRanges, split_wal_field_ranges};
#[cfg(test)]
use wal::{decode_pending, decode_wal, encode_pending, parse_pending_journal_lines};

/// Default maximum number of concurrent distinct pending advance sequences permitted per tenant
/// in `pending.journal`.
///
/// Paired with the bounded admitted-tenant population (`max_tenants`, automatically derived or
/// set explicitly via [`LocalFloorStore::open_with_tenant_limits`]), each admitted tenant receives
/// a dedicated reserved byte budget in `pending.journal` calculated from
/// [`MAX_PENDING_RECORD_BYTES`] (`240` bytes/record).
pub const DEFAULT_MAX_PENDING_INTENTS_PER_TENANT: usize = 64;

/// Maximum encoded byte length of a single canonical pending advance intent line (`240` bytes):
/// `pending-v1|` (11) + 36-byte UUID `tenant_id` + `|` + 20-digit `trust_root_id` + `|` +
/// 20-digit `role_id` + `|` + 20-digit `sequence` + `|` + 128-char hex SHA-512 digest + `\n` (1).
pub const MAX_PENDING_RECORD_BYTES: u64 = 240;

/// Maximum encoded byte length of a single canonical floor checkpoint line (`190` bytes):
/// `v1|` (3) + 36-byte UUID `tenant_id` + `|` + 20-digit `epoch` + `|` + 128-char hex SHA-512
/// digest + `\n` (1).
pub const MAX_FLOOR_RECORD_BYTES: u64 = 190;

/// Maximum encoded byte length of a single canonical `commit.wal` line (`430` bytes):
/// `wal-v2|` (7) + 36-byte UUID `tenant_id` + `|` + 20-digit `trust_root_id` + `|` +
/// 20-digit `role_id` + `|` + 20-digit `sequence` + `|` + 128-char hex SHA-512 digest +
/// `|anchor|` (8) + 36-byte UUID `anchor.tenant_id` + `|` + 20-digit `anchor.epoch` + `|` +
/// 128-char hex SHA-512 digest + `\n` (1).
pub const MAX_COMMIT_WAL_RECORD_BYTES: u64 = 430;

/// Dedicated bounded I/O cap (`4 KiB`) for `commit.wal` writes and reads, independent of the
/// configured journal capacity bound (`max_bytes`) so tight tenant limits such as
/// `max_bytes == MAX_PENDING_RECORD_BYTES` (`240` bytes) can still commit and recover full
/// `wal-v2` transitions.
pub const MAX_COMMIT_WAL_BYTES: u64 = 4_096;

/// Default high-water utilization percentage (`80%`) of `floors.journal` capacity at which
/// [`LocalFloorStore::journal_status`] recommends proactive compaction via
/// [`LocalFloorStore::compact_if_needed`] or [`LocalFloorStore::compact_floor_journal`].
pub const DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT: u64 = 80;

/// Default maximum number of retained `floors.journal.gen.<08u>` compaction archives.
///
/// Explicit [`LocalFloorStore::compact_floor_journal`] and [`LocalFloorStore::compact_if_needed`]
/// fail closed with [`LocalStoreError::CapacityExceeded`] when this retention limit is reached
/// until older archives are pruned via [`LocalFloorStore::prune_floor_generation_archives`].
/// Automatic multi-tenant safety-net compaction inside
/// [`LocalFloorStore::commit_anchored_advance`] rotates oldest archives automatically so a busy
/// tenant cannot stall sibling tenants at the retention cap. Override per handle via
/// [`LocalFloorStore::with_archive_limits`].
pub const DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES: usize = 64;

/// Default maximum number of retained `pending.journal.gen.<08u>` withdrawal archives.
///
/// When [`LocalFloorStore::withdraw_pending_intent`] runs at or above this limit, it
/// automatically rotates (prunes) the oldest pending generation archive(s) under the exclusive
/// store lock before writing the new archive so pending cleanup and recovery remain bounded
/// without stalling. Override per handle via [`LocalFloorStore::with_archive_limits`].
pub const DEFAULT_MAX_PENDING_GENERATION_ARCHIVES: usize = 64;

/// Maximum single-step epoch jump (`1_000_000`, matching
/// [`munio_kernel::trust::MAX_RECONCILE_ADVANCE`]) permitted by [`LocalFloorStore::record_pending_intent`]
/// and [`LocalFloorStore::commit_anchored_advance`] above the tenant's current active floor
/// (`0` when no active floor exists yet).
pub const MAX_ANCHORED_EPOCH_ADVANCE: u64 = MAX_RECONCILE_ADVANCE;

const FLOOR_RECORD_VERSION: &str = "v1";
const PENDING_RECORD_VERSION: &str = "pending-v1";
const WAL_RECORD_VERSION: &str = "wal-v2";
const WAL_ANCHOR_NONE_TAG: &str = "none";
const WAL_ANCHOR_SOME_TAG: &str = "anchor";
const FLOORS_JOURNAL_FILE: &str = "floors.journal";
const PENDING_JOURNAL_FILE: &str = "pending.journal";
const FLOORS_GENERATIONS_META_FILE: &str = "floors.generations.meta";
const PENDING_GENERATIONS_META_FILE: &str = "pending.generations.meta";
const FLOOR_GENERATIONS_META_VERSION: &str = "gen-meta-v1";
const MAX_FLOOR_GENERATIONS_META_BYTES: u64 = 128;
const COMMIT_WAL_FILE: &str = "commit.wal";
const FLOOR_FORBIDDEN_ENTRIES: &[&str] = &[
    "receipts.journal",
    "receipts.sealed.index",
    "receipts.generations.meta",
    "rotation.wal",
];

fn validate_anchored_epoch_ceiling_and_step(
    current_epoch: u64,
    candidate_epoch: u64,
) -> Result<(), LocalStoreError> {
    if candidate_epoch > MAX_ADMITTED_FLOOR_EPOCH {
        return Err(LocalStoreError::InvalidInput(
            "candidate floor epoch exceeds MAX_ADMITTED_FLOOR_EPOCH",
        ));
    }
    if candidate_epoch > current_epoch.saturating_add(MAX_ANCHORED_EPOCH_ADVANCE) {
        return Err(LocalStoreError::InvalidInput(
            "candidate floor advance exceeds MAX_ANCHORED_EPOCH_ADVANCE",
        ));
    }
    Ok(())
}

fn floor_file_name(tenant_id: &TenantId) -> String {
    format!("{}.floor", tenant_id.as_str())
}

/// Evidence-preserving result of [`LocalFloorStore::repair_torn_journal_tail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorJournalRepair {
    /// Quarantined unterminated trailing bytes from `floors.journal`, if any.
    pub floors_torn_bytes: Option<Vec<u8>>,
    /// Quarantined unterminated trailing bytes from `pending.journal`, if any.
    pub pending_torn_bytes: Option<Vec<u8>>,
}

/// Summary of an explicit lock-guarded [`LocalFloorStore::compact_floor_journal`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorJournalCompaction {
    /// Name of the immutable prior-generation archive file (for example,
    /// `floors.journal.gen.00000001`), or `None` when `floors.journal` was absent or empty.
    pub archived_generation: Option<String>,
    /// Number of historical journal entries present before compaction.
    pub previous_entries: usize,
    /// Number of active per-tenant floor checkpoints written into the compacted journal.
    pub retained_entries: usize,
}

/// Summary of an explicit lock-guarded [`LocalFloorStore::withdraw_pending_intent`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingIntentWithdrawal {
    /// Name of the immutable archived generation file (for example,
    /// `pending.journal.gen.00000001`), or `None` when no matching pending intent existed.
    pub archived_generation: Option<String>,
    /// Number of matching pending intent entries removed from `pending.journal`.
    pub removed_entries: usize,
    /// Number of unresolved pending intent entries remaining in `pending.journal`.
    pub remaining_entries: usize,
}

/// Summary of an explicit [`LocalFloorStore::quarantine_unrelated_floor_entries`] operator
/// recovery action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorDirQuarantine {
    /// Sorted filenames of unrelated dot-prefixed regular files (such as `.DS_Store`) moved out
    /// of `floors/` into durable `floors.unrelated.quarantine.<pid>.<seq>` files at the store root.
    pub quarantined_names: Vec<String>,
}

/// Capacity and maintenance status of `floors.journal` reported by
/// [`LocalFloorStore::journal_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorJournalStatus {
    /// Current byte size of `floors.journal` on disk.
    pub active_bytes: u64,
    /// Configured maximum byte capacity of `floors.journal`.
    pub max_bytes: u64,
    /// Early-warning compaction threshold (`DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT`% of
    /// `max_bytes`).
    pub high_water_bytes: u64,
    /// Number of active tenants with committed floor checkpoints.
    pub tenant_count: usize,
    /// Byte size required to retain only the latest active floor checkpoint per tenant after
    /// compaction.
    pub retained_bytes: u64,
    /// Historical journal bytes that compaction can reclaim (`active_bytes - retained_bytes`).
    pub reclaimable_bytes: u64,
    /// `true` when `active_bytes >= high_water_bytes` and compaction can reclaim historical bytes
    /// (`reclaimable_bytes > 0`).
    pub compaction_recommended: bool,
    /// `true` when the latest per-tenant checkpoints alone (`retained_bytes`) already meet or
    /// exceed `high_water_bytes`, signalling that operators must raise `max_bytes` or shard
    /// tenants rather than relying on compaction alone.
    pub retained_exceeds_high_water: bool,
    /// Current number of retained `floors.journal.gen.<08u>` compaction archive files on disk.
    pub floor_archive_count: usize,
    /// Remaining `floors.journal.gen.<08u>` archive slots before reaching this handle's
    /// `max_floor_generation_archives` cap (`0` when at or above cap).
    pub floor_archive_headroom: usize,
    /// Current number of retained `pending.journal.gen.<08u>` withdrawal archive files on disk.
    pub pending_archive_count: usize,
    /// Remaining `pending.journal.gen.<08u>` archive slots before reaching this handle's
    /// `max_pending_generation_archives` cap (`0` when at or above cap).
    pub pending_archive_headroom: usize,
}

fn validate_floor_tenant_limits(
    max_bytes: u64,
    max_pending_intents_per_tenant: usize,
    max_tenants: usize,
) -> Result<(), LocalStoreError> {
    if max_bytes == 0 || max_pending_intents_per_tenant == 0 || max_tenants == 0 {
        return Err(LocalStoreError::InvalidInput(
            "floor store capacity bounds must be non-zero",
        ));
    }
    let max_tenants_u64 = u64::try_from(max_tenants)
        .map_err(|_| LocalStoreError::InvalidInput("tenant pending reservation overflows u64"))?;
    let required_pending = u64::try_from(max_pending_intents_per_tenant)
        .ok()
        .and_then(|p| max_tenants_u64.checked_mul(p))
        .and_then(|n| n.checked_mul(MAX_PENDING_RECORD_BYTES))
        .ok_or(LocalStoreError::InvalidInput(
            "tenant pending reservation overflows u64",
        ))?;
    // `floors.journal` must hold both the retained latest checkpoint snapshot for all admitted
    // tenants (`max_tenants * MAX_FLOOR_RECORD_BYTES`) and at least one additional worst-case
    // floor checkpoint record (`+ MAX_FLOOR_RECORD_BYTES`) so any admitted tenant can advance
    // without stalling before or after compaction.
    let required_floor = max_tenants_u64
        .saturating_add(1)
        .saturating_mul(MAX_FLOOR_RECORD_BYTES);
    if required_pending > max_bytes || required_floor > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "configured tenant limits exceed reserved floor or pending byte capacity",
        ));
    }
    Ok(())
}

#[derive(Debug, Default)]
struct FloorJournalCache {
    latest_by_tenant: BTreeMap<TenantId, FloorCheckpoint>,
    synced_len: u64,
    digest: ChunkedPrefixDigest,
    #[cfg(unix)]
    synced_stamp: Option<FileStamp>,
    #[cfg(test)]
    last_sync_bytes_read: u64,
    #[cfg(test)]
    noop_syncs: usize,
    #[cfg(test)]
    incremental_syncs: usize,
    #[cfg(test)]
    full_reloads: usize,
}

impl FloorJournalCache {
    fn clear(&mut self) {
        self.latest_by_tenant.clear();
        self.synced_len = 0;
        self.digest = ChunkedPrefixDigest::default();
        #[cfg(unix)]
        {
            self.synced_stamp = None;
        }
    }
}

const _: () = {
    assert!(MAX_PENDING_RECORD_BYTES >= MAX_FLOOR_RECORD_BYTES);
};

fn derive_max_floor_tenants(
    max_bytes: u64,
    max_pending_intents_per_tenant: usize,
) -> Result<usize, LocalStoreError> {
    if max_bytes == 0 || max_pending_intents_per_tenant == 0 {
        return Err(LocalStoreError::InvalidInput(
            "floor store capacity bounds must be non-zero",
        ));
    }
    let per_tenant_pending = u64::try_from(max_pending_intents_per_tenant)
        .ok()
        .and_then(|n| n.checked_mul(MAX_PENDING_RECORD_BYTES))
        .ok_or(LocalStoreError::InvalidInput(
            "floor store pending reservation overflows u64",
        ))?;
    let pending_tenants = max_bytes / per_tenant_pending;
    let floor_tenants = (max_bytes / MAX_FLOOR_RECORD_BYTES).saturating_sub(1);
    let count = pending_tenants.min(floor_tenants);
    if count == 0 {
        return Err(LocalStoreError::InvalidInput(
            "floor store byte capacity cannot fit a single tenant's worst-case reservation",
        ));
    }
    Ok(usize::try_from(count.min(1_024)).unwrap_or(1_024))
}

/// Local filesystem implementation of [`FloorReader`] and [`AnchoredFloorStore`] with strict
/// anchor-first two-phase commits and crash-safe write-ahead recovery.
///
/// Callers must persist an intent with [`Self::record_pending_intent`] and commit with
/// [`Self::commit_anchored_advance`].
///
/// # Tenant-Wide Epoch Sequencing and Capacity Maintenance
///
/// Active floors are stored per tenant (`floors/<tenant_id>.floor`) in accordance with
/// [`FloorReader`]. Sequence numbers (`PendingAdvance::sequence`) therefore share a
/// single strictly monotonic tenant-wide epoch space across all `(trust_root_id, role_id)` pairs
/// for that tenant:
/// - [`Self::record_pending_intent`] rejects any sequence `<= current_floor.epoch` with
///   [`munio_kernel::KernelError::TrustFloorDowngrade`], and rejects conflicting pending intents targeting the
///   same `(tenant_id, sequence)`.
/// - Committing a tenant checkpoint at `epoch` automatically purges all pending intents for that
///   tenant whose `sequence <= epoch`.
/// - Operators should monitor [`Self::journal_status`] and run [`Self::compact_if_needed`] (or
///   [`Self::compact_floor_journal`]) whenever `compaction_recommended` becomes `true` (at
///   [`DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT`]% utilization) for proactive compaction. As a
///   multi-tenant safety net, if `floors.journal` reaches `max_bytes` during
///   [`Self::commit_anchored_advance`] while historical entries are reclaimable, the commit
///   automatically compacts `floors.journal` under the already-held exclusive lock (preserving
///   history in `floors.journal.gen.<08u>` and rotating oldest archives if the retention cap is
///   reached) before writing the WAL so one active tenant cannot stall sibling tenants. Likewise,
///   [`Self::withdraw_pending_intent`] rotates oldest `pending.journal.gen.<08u>` archives when
///   the pending retention cap is reached so abandoned intents can always be cleaned up.
/// - If OS metadata files (such as macOS `.DS_Store`) appear inside `floors/`, normal store
///   operations intentionally fail closed; operators can explicitly move only unrelated
///   dot-prefixed regular files into durable root quarantine via
///   [`Self::quarantine_unrelated_floor_entries`].
///
/// # Cache Invalidation, Concurrency, and Lock Contention
///
/// When no `commit.wal` recovery is pending, read-only queries ([`Self::current_floor`],
/// [`Self::read_journal`], [`Self::journal_status`]) acquire a non-blocking [`crate::SharedDirLock`]
/// (allowing concurrent readers without contention). Every post-open operation re-verifies root
/// directory identity and `.munio-store-kind` without recreating a deleted store root. On Unix,
/// [`Self::current_floor`] caches the validated latest checkpoint map for `floors.journal` keyed
/// by `(dev, ino, mtime, ctime, len)` and verifies one rolling `<= 4 KiB` chunk per unchanged read
/// (`O(1)` I/O regardless of journal size, scrubbing all chunks within `ceil(len / 4096)` reads).
/// Whenever `commit.wal` is present, reads drop the shared lock and upgrade to
/// [`crate::ExclusiveDirLock`] before replaying recovery so shared locks never mutate files.
/// Callers must treat [`LocalStoreError::LockContended`] as retryable and must never interpret
/// lock contention as absence of a persisted floor checkpoint.
///
/// Directory-flush crash durability applies on Unix (subject to underlying filesystem flush
/// guarantees); on Windows, directory-handle flushes (`sync_dir_identity`) are no-ops and stronger
/// power-loss rename guarantees require a reviewed OS-specific implementation and native crash
/// testing.
///
/// The store's parent directory must not be writable by untrusted principals.
#[derive(Debug)]
pub struct LocalFloorStore {
    root: PathBuf,
    root_id: DirIdentity,
    floors_id: DirIdentity,
    max_bytes: u64,
    max_pending_intents_per_tenant: usize,
    max_tenants: usize,
    max_floor_generation_archives: usize,
    max_pending_generation_archives: usize,
    read_only: bool,
    pending_durability: Mutex<PendingDurability>,
    floor_cache: Mutex<FloorJournalCache>,
}

impl Clone for LocalFloorStore {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            root_id: self.root_id.clone(),
            floors_id: self.floors_id.clone(),
            max_bytes: self.max_bytes,
            max_pending_intents_per_tenant: self.max_pending_intents_per_tenant,
            max_tenants: self.max_tenants,
            max_floor_generation_archives: self.max_floor_generation_archives,
            max_pending_generation_archives: self.max_pending_generation_archives,
            read_only: self.read_only,
            pending_durability: Mutex::new(PendingDurability::default()),
            floor_cache: Mutex::new(FloorJournalCache::default()),
        }
    }
}

impl LocalFloorStore {
    fn validate_loaded_state_locked(&self) -> Result<(), LocalStoreError> {
        let _ =
            read_floor_generations_meta(&self.root, &self.root_id, FLOORS_GENERATIONS_META_FILE)?;
        let _ =
            read_floor_generations_meta(&self.root, &self.root_id, PENDING_GENERATIONS_META_FILE)?;
        let journal = self.read_journal_unlocked()?;
        let active_floors = self.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &journal)?;
        self.refresh_floor_cache_from_disk_locked()?;
        let pending_entries = self.read_pending_unlocked()?;
        let mut admitted_tenants: BTreeSet<TenantId> = active_floors.keys().cloned().collect();
        let mut pending_sequences_by_tenant: BTreeMap<TenantId, BTreeSet<u64>> = BTreeMap::new();
        for item in &pending_entries {
            let _ = admitted_tenants.insert(item.tenant_id.clone());
            let _ = pending_sequences_by_tenant
                .entry(item.tenant_id.clone())
                .or_default()
                .insert(item.sequence);
        }
        if admitted_tenants.len() > self.max_tenants {
            return Err(LocalStoreError::CapacityExceeded(
                "existing admitted tenants exceed configured max_tenants limit",
            ));
        }
        if pending_sequences_by_tenant
            .values()
            .any(|seqs| seqs.len() > self.max_pending_intents_per_tenant)
        {
            return Err(LocalStoreError::CapacityExceeded(
                "existing tenant pending intents exceed configured per-tenant limit",
            ));
        }
        Ok(())
    }

    fn open_internal(
        root: PathBuf,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<Self, LocalStoreError> {
        let (root_id, _lock) =
            open_and_initialize_store_root(&root, FLOOR_STORE_KIND, FLOOR_FORBIDDEN_ENTRIES)?;
        let floors_dir = root.join("floors");
        let floors_id = ensure_confined_subdir_durable(&root, &root_id, "floors")?;
        let _ = reclaim_orphan_temp_files_verified(&root, &root_id)?;
        let _ = reclaim_orphan_temp_files_verified(&floors_dir, &floors_id)?;
        let store = Self {
            root,
            root_id,
            floors_id,
            max_bytes,
            max_pending_intents_per_tenant,
            max_tenants,
            max_floor_generation_archives: DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES,
            max_pending_generation_archives: DEFAULT_MAX_PENDING_GENERATION_ARCHIVES,
            read_only: false,
            pending_durability: Mutex::new(PendingDurability::default()),
            floor_cache: Mutex::new(FloorJournalCache::default()),
        };
        store.recover_wal_locked()?;
        store.validate_loaded_state_locked()?;
        Ok(store)
    }

    fn open_existing_internal(
        root: PathBuf,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<Self, LocalStoreError> {
        let (root_id, _lock) =
            open_existing_store_root_shared(&root, FLOOR_STORE_KIND, FLOOR_FORBIDDEN_ENTRIES)?;
        let Some(floors_id) =
            verify_optional_plain_subdir_in_verified_dir(&root, &root_id, "floors")?
        else {
            return Err(LocalStoreError::StoreNotFound);
        };
        let store = Self {
            root,
            root_id,
            floors_id,
            max_bytes,
            max_pending_intents_per_tenant,
            max_tenants,
            max_floor_generation_archives: DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES,
            max_pending_generation_archives: DEFAULT_MAX_PENDING_GENERATION_ARCHIVES,
            read_only: true,
            pending_durability: Mutex::new(PendingDurability::default()),
            floor_cache: Mutex::new(FloorJournalCache::default()),
        };
        if !store.wal_absent_checked()? {
            return Err(LocalStoreError::CorruptedRecord(
                "unrecovered commit.wal present; open with LocalFloorStore::open to replay recovery",
            ));
        }
        store.validate_loaded_state_locked()?;
        Ok(store)
    }

    /// Open or initialize a local floor store rooted at `root` with explicit file byte,
    /// per-tenant pending-intent, and admitted-tenant population bounds.
    ///
    /// Fails closed with [`LocalStoreError::InvalidInput`] if any bound is zero or if
    /// `max_tenants * max_pending_intents_per_tenant * MAX_PENDING_RECORD_BYTES` or
    /// `(max_tenants + 1) * MAX_FLOOR_RECORD_BYTES` exceeds `max_bytes`, guaranteeing every
    /// admitted tenant a dedicated reserved byte budget in `pending.journal` plus retained
    /// snapshot space and at least one additional worst-case checkpoint record in `floors.journal`
    /// so advances can always progress and compact cleanly. Also fails closed with
    /// [`LocalStoreError::CapacityExceeded`] if the existing store on disk already contains more
    /// distinct admitted tenants than `max_tenants` or any tenant with more pending intents than
    /// `max_pending_intents_per_tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn open_with_tenant_limits(
        root: impl Into<PathBuf>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<Self, LocalStoreError> {
        validate_floor_tenant_limits(max_bytes, max_pending_intents_per_tenant, max_tenants)?;
        Self::open_internal(
            root.into(),
            max_bytes,
            max_pending_intents_per_tenant,
            max_tenants,
        )
    }

    /// Open or initialize a local floor store rooted at `root` with explicit file byte and
    /// per-tenant pending-intent capacity bounds, automatically bounding the admitted tenant
    /// population to
    /// `min(max_bytes / (max_pending_intents_per_tenant * MAX_PENDING_RECORD_BYTES), (max_bytes / MAX_FLOOR_RECORD_BYTES).saturating_sub(1), 1024)`
    /// (inspectable via [`Self::max_tenants`]) so each admitted tenant has guaranteed worst-case
    /// pending-intent byte capacity and `floors.journal` always has room for the retained snapshot
    /// plus at least one next worst-case floor advance.
    ///
    /// Fails closed with [`LocalStoreError::InvalidInput`] if either bound is zero, if the
    /// per-tenant reservation overflows `u64`, or if `max_bytes` cannot fit at least one tenant's
    /// worst-case reservation, and with [`LocalStoreError::CapacityExceeded`] if existing
    /// admitted tenants on disk exceed the derived `max_tenants` or any existing tenant exceeds
    /// `max_pending_intents_per_tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if bounds are invalid or undersized,
    /// [`LocalStoreError::CapacityExceeded`] if existing tenants exceed derived `max_tenants`, or
    /// [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn open_with_limits(
        root: impl Into<PathBuf>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
    ) -> Result<Self, LocalStoreError> {
        let max_tenants = derive_max_floor_tenants(max_bytes, max_pending_intents_per_tenant)?;
        Self::open_internal(
            root.into(),
            max_bytes,
            max_pending_intents_per_tenant,
            max_tenants,
        )
    }

    #[cfg(test)]
    fn open_with_max_bytes_and_tenants(
        root: impl Into<PathBuf>,
        max_bytes: u64,
        max_tenants: usize,
    ) -> Result<Self, LocalStoreError> {
        if max_bytes == 0 || max_tenants == 0 {
            return Err(LocalStoreError::InvalidInput(
                "floor store capacity bounds must be non-zero",
            ));
        }
        Self::open_internal(
            root.into(),
            max_bytes,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            max_tenants,
        )
    }

    #[cfg(test)]
    fn open_with_max_bytes(
        root: impl Into<PathBuf>,
        max_bytes: u64,
    ) -> Result<Self, LocalStoreError> {
        Self::open_with_max_bytes_and_tenants(root, max_bytes, 1)
    }

    /// Open or initialize a local floor store rooted at `root` with default bounds
    /// ([`MAX_STAGED_FILE_BYTES`] per file, [`DEFAULT_MAX_PENDING_INTENTS_PER_TENANT`] = `64`
    /// pending intents per tenant, yielding `1,024` admitted tenants via [`Self::max_tenants`]).
    ///
    /// Acquires the exclusive store lock, verifies store-kind isolation (`.munio-store-kind`)
    /// before creating `floors/`, reclaims orphaned `.tmp.*` staging files, replays any
    /// interrupted `commit.wal` transition idempotently, and validates both `floors.journal` and
    /// `pending.journal` fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, LocalStoreError> {
        Self::open_with_limits(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
        )
    }

    /// Open an already-initialized local floor store rooted at `root` for non-initializing
    /// read-only inspection with explicit file byte, per-tenant pending-intent, and admitted-tenant
    /// population bounds.
    ///
    /// Performs zero filesystem mutations: never creates missing directories, `.munio-store-kind`
    /// markers, `.munio.lock` files, or `floors/` subdirectories, never reclaims orphan temporary
    /// files, and never replays `commit.wal`. The returned handle enforces read-only access on
    /// subsequent operations (mutating calls fail closed with [`LocalStoreError::PermissionDenied`]
    /// and reads fail closed with [`LocalStoreError::CorruptedRecord`] if an unrecovered
    /// `commit.wal` appears).
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`] if `root`, `.munio-store-kind`, or `floors/`
    /// does not exist, [`LocalStoreError::StoreKindMismatch`] if `.munio-store-kind` identifies a
    /// different store kind or conflicting layout entries exist, [`LocalStoreError::InvalidInput`]
    /// on invalid bounds or symlink/traversal paths, [`LocalStoreError::CapacityExceeded`] if
    /// on-disk entries exceed the configured bounds, [`LocalStoreError::TornJournalTail`] or
    /// [`LocalStoreError::CorruptedRecord`] on unrecovered `commit.wal`, missing `.munio.lock`, or
    /// corrupted/inconsistent journals, [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::PermissionDenied`], or [`LocalStoreError::Io`].
    pub fn open_existing_with_tenant_limits(
        root: impl Into<PathBuf>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<Self, LocalStoreError> {
        validate_floor_tenant_limits(max_bytes, max_pending_intents_per_tenant, max_tenants)?;
        Self::open_existing_internal(
            root.into(),
            max_bytes,
            max_pending_intents_per_tenant,
            max_tenants,
        )
    }

    /// Open an already-initialized local floor store rooted at `root` for non-initializing
    /// read-only inspection with explicit file byte and per-tenant pending-intent capacity bounds,
    /// deriving `max_tenants` with the same formula as [`Self::open_with_limits`].
    ///
    /// Performs zero filesystem mutations; see [`Self::open_existing_with_tenant_limits`] for the
    /// full fail-closed contract.
    ///
    /// # Errors
    ///
    /// Returns the same fail-closed errors as [`Self::open_existing_with_tenant_limits`].
    pub fn open_existing_with_limits(
        root: impl Into<PathBuf>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
    ) -> Result<Self, LocalStoreError> {
        let max_tenants = derive_max_floor_tenants(max_bytes, max_pending_intents_per_tenant)?;
        Self::open_existing_internal(
            root.into(),
            max_bytes,
            max_pending_intents_per_tenant,
            max_tenants,
        )
    }

    /// Open an already-initialized local floor store rooted at `root` for non-initializing
    /// read-only inspection with default bounds ([`MAX_STAGED_FILE_BYTES`] and
    /// [`DEFAULT_MAX_PENDING_INTENTS_PER_TENANT`]).
    ///
    /// Performs zero filesystem mutations; see [`Self::open_existing_with_tenant_limits`] for the
    /// full fail-closed contract.
    ///
    /// # Errors
    ///
    /// Returns the same fail-closed errors as [`Self::open_existing_with_tenant_limits`].
    pub fn open_existing(root: impl Into<PathBuf>) -> Result<Self, LocalStoreError> {
        Self::open_existing_with_limits(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
        )
    }

    /// Return `true` if this handle was opened read-only via [`Self::open_existing`] (or one of
    /// its bounded variants).
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Return the root directory of this floor store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the effective maximum number of distinct tenants admitted by this floor store handle.
    #[must_use]
    pub fn max_tenants(&self) -> usize {
        self.max_tenants
    }

    /// Return the maximum number of retained `floors.journal.gen.<08u>` compaction archives for
    /// this handle.
    #[must_use]
    pub fn max_floor_generation_archives(&self) -> usize {
        self.max_floor_generation_archives
    }

    /// Return the maximum number of retained `pending.journal.gen.<08u>` withdrawal archives for
    /// this handle.
    #[must_use]
    pub fn max_pending_generation_archives(&self) -> usize {
        self.max_pending_generation_archives
    }

    /// Configure explicit non-zero retention limits for `floors.journal.gen.<08u>` compaction
    /// archives and `pending.journal.gen.<08u>` withdrawal archives on this handle.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if either retention limit is zero.
    pub fn with_archive_limits(
        mut self,
        max_floor_generation_archives: usize,
        max_pending_generation_archives: usize,
    ) -> Result<Self, LocalStoreError> {
        if max_floor_generation_archives == 0 || max_pending_generation_archives == 0 {
            return Err(LocalStoreError::InvalidInput(
                "floor and pending generation archive limits must be non-zero",
            ));
        }
        self.max_floor_generation_archives = max_floor_generation_archives;
        self.max_pending_generation_archives = max_pending_generation_archives;
        Ok(self)
    }

    fn floors_dir(&self) -> PathBuf {
        self.root.join("floors")
    }

    fn verify_floors_dir_locked(&self) -> Result<(), LocalStoreError> {
        let _ = verify_existing_plain_dir_with_identity(&self.floors_dir(), Some(&self.floors_id))?;
        Ok(())
    }

    pub(super) fn fail_if_read_only_wal_present(&self) -> Result<(), LocalStoreError> {
        if self.read_only {
            return Err(LocalStoreError::CorruptedRecord(
                "unrecovered commit.wal present; open with LocalFloorStore::open to replay recovery",
            ));
        }
        Ok(())
    }

    fn lock_exclusive_verified(&self) -> Result<ExclusiveDirLock, LocalStoreError> {
        if self.read_only {
            return Err(LocalStoreError::PermissionDenied(
                "cannot mutate floor store opened read-only via open_existing",
            ));
        }
        let lock = lock_existing_store_exclusive(&self.root, FLOOR_STORE_KIND, &self.root_id)?;
        self.verify_floors_dir_locked()?;
        Ok(lock)
    }

    fn lock_shared_verified(&self) -> Result<SharedDirLock, LocalStoreError> {
        let lock = if self.read_only {
            lock_existing_store_shared_readonly(&self.root, FLOOR_STORE_KIND, &self.root_id)?
        } else {
            lock_existing_store_shared(&self.root, FLOOR_STORE_KIND, &self.root_id)?
        };
        self.verify_floors_dir_locked()?;
        Ok(lock)
    }

    fn lock_pending_durability(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, PendingDurability>, LocalStoreError> {
        self.pending_durability.lock().map_err(|_| {
            LocalStoreError::PoisonedState("floor store pending durability state mutex is poisoned")
        })
    }

    fn lock_floor_cache(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, FloorJournalCache>, LocalStoreError> {
        self.floor_cache.lock().map_err(|_| {
            LocalStoreError::PoisonedState("floor store journal cache mutex is poisoned")
        })
    }

    fn invalidate_floor_cache(&self) -> Result<(), LocalStoreError> {
        self.lock_floor_cache()?.clear();
        Ok(())
    }

    #[cfg(test)]
    fn last_floor_sync_bytes_read(&self) -> Result<u64, LocalStoreError> {
        Ok(self.lock_floor_cache()?.last_sync_bytes_read)
    }

    #[cfg(test)]
    fn floor_sync_stats(&self) -> Result<(usize, usize, usize), LocalStoreError> {
        let cache = self.lock_floor_cache()?;
        Ok((
            cache.noop_syncs,
            cache.incremental_syncs,
            cache.full_reloads,
        ))
    }

    fn refresh_floor_cache_from_disk_locked(&self) -> Result<(), LocalStoreError> {
        let mut cache = self.lock_floor_cache()?;
        cache.clear();
        #[cfg(test)]
        crate::staging::fault_injection::maybe_fail_floor_cache_refresh()?;
        let Some((file, fmeta)) =
            open_regular_file_read_in_verified_dir(&self.root, &self.root_id, FLOORS_JOURNAL_FILE)?
        else {
            return Ok(());
        };
        let file_len = fmeta.len();
        if file_len > self.max_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "floor journal exceeds configured capacity bound",
            ));
        }
        let buf = read_bounded_from_file(file, self.max_bytes)?;
        let text = String::from_utf8(buf.clone())
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let entries = parse_floor_journal_lines(&text)?;
        let mut latest = BTreeMap::new();
        fold_monotonic_floor_entries(&mut latest, &entries)?;
        cache.latest_by_tenant = latest;
        cache.synced_len = file_len;
        cache.digest = ChunkedPrefixDigest::try_from_bytes(&buf)?;
        #[cfg(unix)]
        {
            cache.synced_stamp = Some(FileStamp::from_meta(&fmeta));
        }
        Ok(())
    }

    fn sync_cached_journal_latest_for_tenant_locked(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
        let mut cache = self.lock_floor_cache()?;
        #[cfg(test)]
        {
            cache.last_sync_bytes_read = 0;
        }
        let Some((mut file, fmeta)) =
            open_regular_file_read_in_verified_dir(&self.root, &self.root_id, FLOORS_JOURNAL_FILE)?
        else {
            cache.clear();
            return Ok(None);
        };
        let file_len = fmeta.len();
        if file_len > self.max_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "floor journal exceeds configured capacity bound",
            ));
        }
        #[cfg(unix)]
        let current_stamp = FileStamp::from_meta(&fmeta);

        // Fast path 1 (Unix): unchanged stamp & length; verify one <= 4 KiB rolling chunk (`O(1)`).
        #[cfg(unix)]
        if cache.synced_stamp == Some(current_stamp) && file_len == cache.synced_len {
            let (matched, bytes_read) = cache.digest.verify_next_chunk(&mut file)?;
            #[cfg(test)]
            {
                cache.last_sync_bytes_read = bytes_read;
            }
            #[cfg(not(test))]
            let _ = bytes_read;
            if matched {
                #[cfg(test)]
                {
                    cache.noop_syncs += 1;
                }
                return Ok(cache.latest_by_tenant.get(tenant_id).cloned());
            }
            cache.clear();
            let _ = file.seek(SeekFrom::Start(0))?;
        }

        // Fast path 2 (Unix): incremental append on the same inode; verify prior prefix hash,
        // then parse only newly appended bytes.
        #[cfg(unix)]
        let try_incremental = file_len > cache.synced_len
            && cache
                .synced_stamp
                .is_some_and(|prev| (prev.dev, prev.ino) == (current_stamp.dev, current_stamp.ino));
        #[cfg(not(unix))]
        let try_incremental = false;

        if try_incremental {
            if hash_file_prefix(&file, cache.synced_len)? == Some(cache.digest.try_full_hash()?) {
                let delta = file_len - cache.synced_len;
                let mut buf =
                    Vec::with_capacity(usize::try_from(delta).unwrap_or(0).min(64 * 1024));
                let _ = (&file)
                    .take(delta.saturating_add(1))
                    .read_to_end(&mut buf)?;
                #[cfg(test)]
                {
                    cache.last_sync_bytes_read = cache.synced_len.saturating_add(buf.len() as u64);
                }
                if (buf.len() as u64) != delta {
                    return Err(LocalStoreError::InvalidInput(
                        "floor journal size changed concurrently during locked read",
                    ));
                }
                let text = String::from_utf8(buf).map_err(|_| {
                    LocalStoreError::CorruptedRecord("stored file is not valid utf-8")
                })?;
                let delta_entries = parse_floor_journal_lines(&text)?;
                let mut staged = cache.latest_by_tenant.clone();
                fold_monotonic_floor_entries(&mut staged, &delta_entries)?;
                cache.latest_by_tenant = staged;
                cache.digest.try_update(text.as_bytes())?;
                cache.synced_len = file_len;
                #[cfg(unix)]
                {
                    cache.synced_stamp = Some(current_stamp);
                }
                #[cfg(test)]
                {
                    cache.incremental_syncs += 1;
                }
                return Ok(cache.latest_by_tenant.get(tenant_id).cloned());
            }
            cache.clear();
            let _ = file.seek(SeekFrom::Start(0))?;
        }

        let buf = read_bounded_from_file(file, self.max_bytes)?;
        #[cfg(test)]
        {
            cache.last_sync_bytes_read = buf.len() as u64;
            cache.full_reloads += 1;
        }
        let text = String::from_utf8(buf.clone())
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let entries = parse_floor_journal_lines(&text)?;
        let mut rebuilt = BTreeMap::new();
        fold_monotonic_floor_entries(&mut rebuilt, &entries)?;
        cache.latest_by_tenant = rebuilt;
        cache.synced_len = file_len;
        cache.digest = ChunkedPrefixDigest::try_from_bytes(&buf)?;
        #[cfg(unix)]
        {
            cache.synced_stamp = Some(current_stamp);
        }
        Ok(cache.latest_by_tenant.get(tenant_id).cloned())
    }

    fn read_verified_floor_cached_locked(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
        let latest_journal = self.sync_cached_journal_latest_for_tenant_locked(tenant_id)?;
        let active = self.read_floor_unlocked(tenant_id)?;
        match (active, latest_journal) {
            (None, None) => Ok(None),
            (Some(active_cp), Some(journal_cp)) if active_cp == journal_cp => Ok(Some(active_cp)),
            (None, Some(_)) => Err(LocalStoreError::CorruptedRecord(
                "floor journal references tenant without active floor file",
            )),
            (Some(_), None) => Err(LocalStoreError::CorruptedRecord(
                "active floor file is missing from floor journal",
            )),
            (Some(active_cp), Some(journal_cp)) => {
                if journal_cp.epoch > active_cp.epoch {
                    Err(LocalStoreError::CorruptedRecord(
                        "floor journal epoch exceeds active floor file",
                    ))
                } else if journal_cp.epoch == active_cp.epoch {
                    Err(LocalStoreError::CorruptedRecord(
                        "floor journal digest diverges from active floor file",
                    ))
                } else {
                    Err(LocalStoreError::CorruptedRecord(
                        "active floor file does not match latest floor journal entry",
                    ))
                }
            }
        }
    }

    fn read_verified_floor_unlocked(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
        let journal = self.read_journal_unlocked()?;
        let latest_journal = latest_journal_entry_for_tenant(&journal, tenant_id)?;
        let active = self.read_floor_unlocked(tenant_id)?;
        match (active, latest_journal) {
            (None, None) => Ok(None),
            (Some(active_cp), Some(journal_cp)) if active_cp == journal_cp => Ok(Some(active_cp)),
            (None, Some(_)) => Err(LocalStoreError::CorruptedRecord(
                "floor journal references tenant without active floor file",
            )),
            (Some(_), None) => Err(LocalStoreError::CorruptedRecord(
                "active floor file is missing from floor journal",
            )),
            (Some(active_cp), Some(journal_cp)) => {
                if journal_cp.epoch > active_cp.epoch {
                    Err(LocalStoreError::CorruptedRecord(
                        "floor journal epoch exceeds active floor file",
                    ))
                } else if journal_cp.epoch == active_cp.epoch {
                    Err(LocalStoreError::CorruptedRecord(
                        "floor journal digest diverges from active floor file",
                    ))
                } else {
                    Err(LocalStoreError::CorruptedRecord(
                        "active floor file does not match latest floor journal entry",
                    ))
                }
            }
        }
    }

    fn read_floor_unlocked(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
        let file_name = floor_file_name(tenant_id);
        let Some(raw) = read_regular_utf8_in_verified_dir(
            &self.floors_dir(),
            &self.floors_id,
            &file_name,
            MAX_FLOOR_RECORD_BYTES,
        )?
        else {
            return Ok(None);
        };
        let lines = split_lf_lines(&raw, "non-canonical floor record")?;
        let [line] = lines.as_slice() else {
            return Err(LocalStoreError::CorruptedRecord(
                "floor file must contain exactly one line",
            ));
        };
        let checkpoint = decode_checkpoint(line)?;
        if checkpoint.tenant_id != *tenant_id {
            return Err(LocalStoreError::CorruptedRecord(
                "floor file tenant_id does not match requested tenant",
            ));
        }
        Ok(Some(checkpoint))
    }

    fn read_all_active_floors_unlocked(
        &self,
    ) -> Result<BTreeMap<TenantId, FloorCheckpoint>, LocalStoreError> {
        let floors_dir = self.floors_dir();
        self.verify_floors_dir_locked()?;
        let mut active = BTreeMap::new();
        for_each_dir_entry_name_verified(&floors_dir, &self.floors_id, |name| {
            let Some(name_str) = name.to_str() else {
                return Err(LocalStoreError::CorruptedRecord(
                    "non-utf8 entry in floors directory",
                ));
            };
            if is_munio_orphan_temp_name(name_str) {
                return Ok(true);
            }
            let Some(stem) = name_str.strip_suffix(".floor") else {
                return Err(LocalStoreError::CorruptedRecord(
                    "unexpected file in floors directory",
                ));
            };
            let tenant_id = TenantId::parse(stem).map_err(|_| {
                LocalStoreError::CorruptedRecord("invalid tenant_id in floor filename")
            })?;
            if active.len() >= self.max_tenants {
                return Err(LocalStoreError::CapacityExceeded(
                    "existing admitted tenants exceed configured max_tenants limit",
                ));
            }
            let Some(checkpoint) = self.read_floor_unlocked(&tenant_id)? else {
                return Err(LocalStoreError::CorruptedRecord(
                    "active floor file disappeared during locked scan",
                ));
            };
            let _ = active.insert(tenant_id, checkpoint);
            Ok(true)
        })?;
        self.verify_floors_dir_locked()?;
        Ok(active)
    }

    fn read_journal_unlocked(&self) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
        let Some(raw) = read_regular_utf8_in_verified_dir(
            &self.root,
            &self.root_id,
            FLOORS_JOURNAL_FILE,
            self.max_bytes,
        )?
        else {
            return Ok(Vec::new());
        };
        parse_floor_journal_lines(&raw)
    }

    /// Execute an anchor-first two-phase floor commit backed by a durable write-ahead log.
    ///
    /// Commits `next` to disk if and only if:
    /// 1. `next` matches `pending` (`tenant_id`, `epoch == sequence`, `state_digest`).
    /// 2. `munio_kernel::trust::commit_advance(pending, ack)` yields [`AdvanceOutcome::Committed`].
    /// 3. A matching unresolved pending intent exists in `pending.journal`.
    /// 4. `munio_kernel::trust::evaluate_trust_floor(current, anchor, &next)` admits the advance.
    /// 5. `floors.journal` passes pre-append integrity and capacity validation (automatically
    ///    compacting reclaimable historical entries into `floors.journal.gen.<08u>` under the
    ///    already-held exclusive lock if `floors.journal` is full so one active tenant cannot
    ///    stall sibling tenants).
    ///
    /// Writes `commit.wal` atomically before updating the active floor or `floors.journal`, then
    /// refreshes the in-memory journal cache, purges all resolved or superseded intents
    /// (`sequence <= next.epoch`) for `next.tenant_id` out of `pending.journal`, and removes
    /// `commit.wal`. Because `commit.wal` is the durable commit point, any `Err` returned after
    /// `commit.wal` becomes durable (including I/O failures during active-floor rewrite, journal
    /// append, cache refresh, pending compaction, or WAL cleanup) may leave the transition
    /// committed on disk and pending idempotent WAL replay; callers must never assume an error
    /// means the advance did not commit and should re-read [`Self::current_floor`] to observe
    /// reconciled state.
    ///
    /// # Anchor Freshness Policy
    ///
    /// - `ack` MUST always be a verified [`AnchorAckState`] carrying an [`AnchorAckRecord`](munio_contracts::ports::AnchorAckRecord)
    ///   matching every coordinate and digest of `pending`; passing `anchor: None` never bypasses
    ///   acknowledgement validation or local monotonic successor admission.
    /// - Passing `anchor: Some(latest)` (wrapped as an [`AssertedAnchorCheckpoint`]) additionally
    ///   enforces freshness against an independently obtained latest external anchor checkpoint
    ///   (`AnchorEpochAhead` and `AnchorDigestMismatch` checks in [`evaluate_trust_floor`]).
    /// - Passing `anchor: None` omits that external latest-checkpoint comparison and is valid only
    ///   when no external latest checkpoint is consulted (for example, offline local succession
    ///   from a single acknowledged transition). Callers whose policy requires rejecting stale
    ///   acknowledgements when an external anchor has moved ahead MUST fetch and validate the
    ///   latest external checkpoint explicitly rather than deriving it from an old acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::AnchorNotCommitted`], [`LocalStoreError::PendingIntentRequired`],
    /// [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::Kernel`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn commit_anchored_advance(
        &mut self,
        pending: &PendingAdvance,
        ack: &AnchorAckState,
        next: FloorCheckpoint,
        anchor: Option<&AssertedAnchorCheckpoint>,
    ) -> Result<(), LocalStoreError> {
        if next.tenant_id != pending.tenant_id
            || next.epoch != pending.sequence
            || next.state_digest != pending.checkpoint_digest
        {
            return Err(LocalStoreError::InvalidInput(
                "candidate checkpoint does not match pending advance",
            ));
        }
        let outcome = commit_advance(pending, ack);
        if outcome != AdvanceOutcome::Committed {
            return Err(LocalStoreError::AnchorNotCommitted(outcome));
        }

        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;

        let current = self.read_verified_floor_unlocked(&next.tenant_id)?;
        let pending_entries = self.read_pending_unlocked()?;
        if !pending_entries.iter().any(|item| item == pending) {
            return Err(LocalStoreError::PendingIntentRequired);
        }
        let anchor_cp = anchor.map(AssertedAnchorCheckpoint::checkpoint);
        let _ = evaluate_trust_floor(current.as_ref(), anchor_cp, &next)?;
        validate_anchored_epoch_ceiling_and_step(
            current.as_ref().map_or(0, |cp| cp.epoch),
            next.epoch,
        )?;
        self.ensure_pending_durable_locked(&pending_entries)?;

        let encoded = encode_checkpoint(&next);
        if let Err(err) = preflight_append_target_in_verified_dir(
            &self.root,
            &self.root_id,
            FLOORS_JOURNAL_FILE,
            encoded.len() as u64,
            self.max_bytes,
        ) {
            if matches!(err, LocalStoreError::CapacityExceeded(_)) {
                let status = self.compute_journal_status_locked()?;
                if status.reclaimable_bytes > 0 {
                    let _ = self.compact_floor_journal_locked(true)?;
                    let _ = preflight_append_target_in_verified_dir(
                        &self.root,
                        &self.root_id,
                        FLOORS_JOURNAL_FILE,
                        encoded.len() as u64,
                        self.max_bytes,
                    )?;
                } else {
                    return Err(err);
                }
            } else {
                return Err(err);
            }
        }

        let wal_entry = CommitWalEntry {
            pending: pending.clone(),
            anchor: anchor_cp.cloned(),
        };
        let wal_encoded = encode_wal(&wal_entry);
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            COMMIT_WAL_FILE,
            wal_encoded.as_bytes(),
            MAX_COMMIT_WAL_BYTES,
        )?;
        self.apply_wal_locked(&wal_entry)
    }

    /// Read and validate all committed floor transitions from the append-only journal.
    ///
    /// Uses [`crate::SharedDirLock`] when no `commit.wal` recovery is pending, and upgrades to
    /// [`ExclusiveDirLock`] to complete any interrupted `commit.wal` transition before reading so
    /// callers observe crash-reconciled history.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::InvalidInput`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn read_journal(&self) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
        {
            let _shared = self.lock_shared_verified()?;
            if self.wal_absent_checked()? {
                let journal = self.read_journal_unlocked()?;
                let active_floors = self.read_all_active_floors_unlocked()?;
                verify_floors_and_journal_consistent(&active_floors, &journal)?;
                return Ok(journal);
            }
        }
        self.fail_if_read_only_wal_present()?;
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let journal = self.read_journal_unlocked()?;
        let active_floors = self.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &journal)?;
        Ok(journal)
    }
}

impl FloorReader for LocalFloorStore {
    type Error = LocalStoreError;

    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        {
            let _shared = self.lock_shared_verified()?;
            if self.wal_absent_checked()? {
                return self.read_verified_floor_cached_locked(tenant_id);
            }
        }
        self.fail_if_read_only_wal_present()?;
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        self.read_verified_floor_cached_locked(tenant_id)
    }
}

impl AnchoredFloorStore for LocalFloorStore {
    fn record_pending_intent(&mut self, pending: &PendingAdvance) -> Result<(), Self::Error> {
        Self::record_pending_intent(self, pending)
    }

    fn withdraw_pending_intent(&mut self, pending: &PendingAdvance) -> Result<bool, Self::Error> {
        let withdrawal = Self::withdraw_exact_pending_intent(self, pending)?;
        Ok(withdrawal.removed_entries > 0)
    }

    fn commit_anchored_advance(
        &mut self,
        pending: &PendingAdvance,
        ack: &AnchorAckState,
        next: FloorCheckpoint,
        latest_anchor: Option<&AssertedAnchorCheckpoint>,
    ) -> Result<(), Self::Error> {
        Self::commit_anchored_advance(self, pending, ack, next, latest_anchor)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(32)]
    #[kani::solver(cadical)]
    fn kani_wal_frame_roundtrip_and_framing_rejection() {
        // Valid `none` and `anchor` WAL v2 frames with arbitrary single-byte non-delimiter
        // payloads always roundtrip through `split_wal_field_ranges`, and mutating their
        // trailing LF to missing LF or CRLF always fails closed.
        let mut p = [0u8; 5];
        let mut i = 0;
        while i < 5 {
            let b: u8 = kani::any();
            kani::assume(b != b'|' && b != b'\n' && b != b'\r');
            p[i] = b;
            i += 1;
        }
        let mut a = [0u8; 3];
        let mut j = 0;
        while j < 3 {
            let b: u8 = kani::any();
            kani::assume(b != b'|' && b != b'\n' && b != b'\r');
            a[j] = b;
            j += 1;
        }
        let mode: u8 = kani::any();
        kani::assume(mode < 5);

        let mut buf = [0u8; 30];
        let len: usize;
        if mode < 3 {
            let base = [
                b'w', b'a', b'l', b'-', b'v', b'2', b'|', p[0], b'|', p[1], b'|', p[2], b'|', p[3],
                b'|', p[4], b'|', b'n', b'o', b'n', b'e',
            ];
            let mut k = 0;
            while k < base.len() {
                buf[k] = base[k];
                k += 1;
            }
            if mode == 0 {
                buf[21] = b'\n';
                len = 22;
            } else if mode == 1 {
                len = 21;
            } else {
                buf[21] = b'\r';
                buf[22] = b'\n';
                len = 23;
            }
        } else {
            let base = [
                b'w', b'a', b'l', b'-', b'v', b'2', b'|', p[0], b'|', p[1], b'|', p[2], b'|', p[3],
                b'|', p[4], b'|', b'a', b'n', b'c', b'h', b'o', b'r', b'|', a[0], b'|', a[1], b'|',
                a[2],
            ];
            let mut k = 0;
            while k < base.len() {
                buf[k] = base[k];
                k += 1;
            }
            if mode == 3 {
                buf[29] = b'\n';
                len = 30;
            } else {
                len = 29;
            }
        }

        let parsed = split_wal_field_ranges(&buf[..len]);
        kani::cover!(
            matches!(parsed, Ok(WalFieldRanges::NoneAnchor(_))),
            "wal framing reaches none-anchor acceptance"
        );
        kani::cover!(
            matches!(parsed, Ok(WalFieldRanges::SomeAnchor(_, _))),
            "wal framing reaches anchored acceptance"
        );
        kani::cover!(parsed.is_err(), "wal framing reaches rejection");
        match mode {
            0 => match parsed {
                Ok(WalFieldRanges::NoneAnchor(r)) => {
                    assert_eq!(&buf[r[0].0..r[0].1], &[p[0]]);
                    assert_eq!(&buf[r[1].0..r[1].1], &[p[1]]);
                    assert_eq!(&buf[r[2].0..r[2].1], &[p[2]]);
                    assert_eq!(&buf[r[3].0..r[3].1], &[p[3]]);
                    assert_eq!(&buf[r[4].0..r[4].1], &[p[4]]);
                }
                _ => unreachable!(),
            },
            3 => match parsed {
                Ok(WalFieldRanges::SomeAnchor(pr, ar)) => {
                    assert_eq!(&buf[pr[0].0..pr[0].1], &[p[0]]);
                    assert_eq!(&buf[pr[4].0..pr[4].1], &[p[4]]);
                    assert_eq!(&buf[ar[0].0..ar[0].1], &[a[0]]);
                    assert_eq!(&buf[ar[1].0..ar[1].1], &[a[1]]);
                    assert_eq!(&buf[ar[2].0..ar[2].1], &[a[2]]);
                }
                _ => unreachable!(),
            },
            _ => {
                assert!(parsed.is_err());
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(26)]
    #[kani::solver(cadical)]
    fn kani_wal_frame_arbitrary_input_strict_grammar() {
        // Arbitrary byte slices up to 24 bytes cover both the shortest valid `NoneAnchor`
        // (17 bytes: `wal-v2||||||none\n`) and `SomeAnchor` (22 bytes: `wal-v2||||||anchor|||\n`)
        // frames plus non-empty field bytes, and can only be accepted if they strictly match
        // single-line LF framing, version `wal-v2|`, and exact pipe/tag arity.
        let mut raw = [0u8; 24];
        let mut m = 0;
        while m < raw.len() {
            raw[m] = kani::any();
            m += 1;
        }
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let mut accepted_none_anchor = false;
        let mut accepted_some_anchor = false;
        let mut rejected = false;
        if let Ok(parsed) = split_wal_field_ranges(&raw[..len]) {
            assert!(len >= 17);
            assert_eq!(raw[len - 1], b'\n');
            assert_eq!(&raw[..7], b"wal-v2|");
            let mut pipes = 0usize;
            let mut n = 0;
            while n + 1 < len {
                assert!(raw[n] != b'\r' && raw[n] != b'\n');
                if raw[n] == b'|' {
                    pipes += 1;
                }
                n += 1;
            }
            match parsed {
                WalFieldRanges::NoneAnchor(_) => {
                    assert_eq!(pipes, 6);
                    accepted_none_anchor = true;
                }
                WalFieldRanges::SomeAnchor(_, _) => {
                    assert!(len >= 22);
                    assert_eq!(pipes, 9);
                    accepted_some_anchor = true;
                }
            }
        } else {
            rejected = true;
        }
        kani::cover!(
            accepted_none_anchor,
            "arbitrary WAL input reaches NoneAnchor acceptance"
        );
        kani::cover!(
            accepted_some_anchor,
            "arbitrary WAL input reaches SomeAnchor acceptance"
        );
        kani::cover!(rejected, "arbitrary WAL input reaches grammar rejection");
    }
}

#[cfg(test)]
mod tests;

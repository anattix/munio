//! Floor journal utilization metrics, atomic compaction, and generation archive retention.
//!
//! # Invariants
//!
//! - Compaction preserves the latest monotonic checkpoint per tenant in `floors.journal` while
//!   archiving prior history into sequentially numbered `floors.journal.gen.<08u>` files whose
//!   high-water generation is persisted in `floors.generations.meta` so pruning never reuses
//!   generation numbers.
//! - Explicit compaction fails closed at `max_floor_generation_archives`; automatic safety-net
//!   compaction during anchored commits rotates the oldest archives under the exclusive lock so
//!   one active tenant cannot stall sibling tenants.

use std::path::Path;

use munio_contracts::ports::FloorCheckpoint;

use crate::LocalStoreError;
use crate::staging::{
    DirIdentity, atomic_write_raw_in_verified_dir, check_plain_regular_entry_in_verified_dir,
    list_generation_files_verified, max_generation_number_verified,
    open_regular_file_read_in_verified_dir, parse_canonical_u64, read_bounded_from_file,
    read_regular_utf8_in_verified_dir, remove_file_in_verified_dir, split_lf_lines,
    sync_dir_identity, write_next_generation_file_with_floor_in_verified_dir,
};

use super::repair::verify_floors_and_journal_consistent;
use super::wal::{encode_checkpoint, parse_floor_journal_lines};
use super::{
    DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT, FLOOR_GENERATIONS_META_VERSION,
    FLOORS_GENERATIONS_META_FILE, FLOORS_JOURNAL_FILE, FloorJournalCompaction, FloorJournalStatus,
    LocalFloorStore, MAX_FLOOR_GENERATIONS_META_BYTES, PENDING_GENERATIONS_META_FILE,
    PENDING_JOURNAL_FILE,
};

pub(super) fn encode_floor_generations_meta(highest_generation: u64) -> String {
    format!("{FLOOR_GENERATIONS_META_VERSION}|{highest_generation}\n")
}

pub(super) fn decode_floor_generations_meta(raw: &str) -> Result<u64, LocalStoreError> {
    let lines = split_lf_lines(raw, "non-canonical generations metadata")?;
    let [line] = lines.as_slice() else {
        return Err(LocalStoreError::CorruptedRecord(
            "generations metadata must contain exactly one line",
        ));
    };
    let mut parts = line.split('|');
    let (Some(version), Some(gen_str), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(LocalStoreError::CorruptedRecord(
            "invalid generations metadata format",
        ));
    };
    if version != FLOOR_GENERATIONS_META_VERSION {
        return Err(LocalStoreError::CorruptedRecord(
            "invalid generations metadata version",
        ));
    }
    let highest_gen = parse_canonical_u64(gen_str, "invalid generations metadata count")?;
    if highest_gen == 0 {
        return Err(LocalStoreError::CorruptedRecord(
            "generations metadata count must be non-zero",
        ));
    }
    Ok(highest_gen)
}

pub(super) fn read_floor_generations_meta(
    root: &Path,
    root_id: &DirIdentity,
    meta_file: &str,
) -> Result<u64, LocalStoreError> {
    let Some((file, _fmeta)) = open_regular_file_read_in_verified_dir(root, root_id, meta_file)?
    else {
        return Ok(0);
    };
    let bytes =
        read_bounded_from_file(file, MAX_FLOOR_GENERATIONS_META_BYTES).map_err(
            |err| match err {
                LocalStoreError::InvalidInput(_) => LocalStoreError::CorruptedRecord(
                    "generations metadata exceeds maximum permitted size",
                ),
                other => other,
            },
        )?;
    let text = String::from_utf8(bytes)
        .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
    decode_floor_generations_meta(&text)
}

impl LocalFloorStore {
    pub(super) fn compute_journal_status_locked(
        &self,
    ) -> Result<FloorJournalStatus, LocalStoreError> {
        let existing_raw = read_regular_utf8_in_verified_dir(
            &self.root,
            &self.root_id,
            FLOORS_JOURNAL_FILE,
            self.max_bytes,
        )?
        .unwrap_or_default();
        let existing_journal = parse_floor_journal_lines(&existing_raw)?;
        let active_floors = self.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &existing_journal)?;

        let active_bytes = existing_raw.len() as u64;
        let retained_bytes = active_floors.values().fold(0u64, |acc, cp| {
            acc.saturating_add(encode_checkpoint(cp).len() as u64)
        });
        let reclaimable_bytes = active_bytes.saturating_sub(retained_bytes);
        let high_water_bytes = ((u128::from(self.max_bytes)
            * u128::from(DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT))
            / 100) as u64;
        let high_water_bytes = high_water_bytes.max(1);
        let retained_exceeds_high_water = retained_bytes >= high_water_bytes;
        let compaction_recommended = active_bytes >= high_water_bytes && reclaimable_bytes > 0;
        let floor_archive_count =
            list_generation_files_verified(&self.root, &self.root_id, FLOORS_JOURNAL_FILE)?.len();
        let floor_archive_headroom = self
            .max_floor_generation_archives
            .saturating_sub(floor_archive_count);
        let pending_archive_count =
            list_generation_files_verified(&self.root, &self.root_id, PENDING_JOURNAL_FILE)?.len();
        let pending_archive_headroom = self
            .max_pending_generation_archives
            .saturating_sub(pending_archive_count);
        Ok(FloorJournalStatus {
            active_bytes,
            max_bytes: self.max_bytes,
            high_water_bytes,
            tenant_count: active_floors.len(),
            retained_bytes,
            reclaimable_bytes,
            compaction_recommended,
            retained_exceeds_high_water,
            floor_archive_count,
            floor_archive_headroom,
            pending_archive_count,
            pending_archive_headroom,
        })
    }

    /// Inspect the current byte utilization, retained snapshot size, reclaimable historical bytes,
    /// and early-warning compaction recommendation for `floors.journal`.
    ///
    /// Uses [`crate::SharedDirLock`] when no `commit.wal` recovery is pending and upgrades to
    /// [`crate::ExclusiveDirLock`] if WAL replay is required.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::Kernel`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn journal_status(&self) -> Result<FloorJournalStatus, LocalStoreError> {
        {
            let _shared = self.lock_shared_verified()?;
            if self.wal_absent_checked()? {
                return self.compute_journal_status_locked();
            }
        }
        self.fail_if_read_only_wal_present()?;
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        self.compute_journal_status_locked()
    }

    pub(super) fn compact_floor_journal_locked(
        &self,
        auto_prune_oldest: bool,
    ) -> Result<FloorJournalCompaction, LocalStoreError> {
        let existing_raw = read_regular_utf8_in_verified_dir(
            &self.root,
            &self.root_id,
            FLOORS_JOURNAL_FILE,
            self.max_bytes,
        )?
        .unwrap_or_default();
        let existing_journal = parse_floor_journal_lines(&existing_raw)?;
        let active_floors = self.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &existing_journal)?;

        let previous_entries = existing_journal.len();
        let retained: Vec<FloorCheckpoint> = active_floors.into_values().collect();
        let retained_entries = retained.len();
        if retained.is_empty() {
            return Ok(FloorJournalCompaction {
                archived_generation: None,
                previous_entries: 0,
                retained_entries: 0,
            });
        }

        let mut retained_body = String::new();
        for entry in &retained {
            retained_body.push_str(&encode_checkpoint(entry));
        }
        if (retained_body.len() as u64) > self.max_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "compacted floor journal exceeds configured capacity bound",
            ));
        }
        if existing_raw == retained_body {
            return Ok(FloorJournalCompaction {
                archived_generation: None,
                previous_entries,
                retained_entries,
            });
        }
        let existing_archives =
            list_generation_files_verified(&self.root, &self.root_id, FLOORS_JOURNAL_FILE)?;
        let floor_gen =
            max_generation_number_verified(&self.root, &self.root_id, FLOORS_JOURNAL_FILE)?.max(
                read_floor_generations_meta(
                    &self.root,
                    &self.root_id,
                    FLOORS_GENERATIONS_META_FILE,
                )?,
            );
        if existing_archives.len() >= self.max_floor_generation_archives {
            if auto_prune_oldest {
                let _ = self.prune_generation_archives_locked(
                    FLOORS_JOURNAL_FILE,
                    FLOORS_GENERATIONS_META_FILE,
                    self.max_floor_generation_archives.saturating_sub(1),
                )?;
            } else {
                return Err(LocalStoreError::CapacityExceeded(
                    "maximum retained floor generation archive count reached; prune old archives before compacting",
                ));
            }
        }

        let (gen_name, next_gen) = write_next_generation_file_with_floor_in_verified_dir(
            &self.root,
            &self.root_id,
            FLOORS_JOURNAL_FILE,
            floor_gen,
            existing_raw.as_bytes(),
            self.max_bytes,
        )?;
        self.write_floor_generations_meta_locked(FLOORS_GENERATIONS_META_FILE, next_gen)?;
        let archived_generation = Some(gen_name);
        self.invalidate_floor_cache()?;
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            FLOORS_JOURNAL_FILE,
            retained_body.as_bytes(),
            self.max_bytes,
        )?;
        self.refresh_floor_cache_from_disk_locked()?;
        Ok(FloorJournalCompaction {
            archived_generation,
            previous_entries,
            retained_entries,
        })
    }

    pub(super) fn write_floor_generations_meta_locked(
        &self,
        meta_file: &str,
        highest_generation: u64,
    ) -> Result<(), LocalStoreError> {
        let body = encode_floor_generations_meta(highest_generation);
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            meta_file,
            body.as_bytes(),
            MAX_FLOOR_GENERATIONS_META_BYTES,
        )?;
        Ok(())
    }

    pub(super) fn prune_generation_archives_locked(
        &self,
        base_name: &str,
        meta_file: &str,
        retain_latest: usize,
    ) -> Result<usize, LocalStoreError> {
        let archives = list_generation_files_verified(&self.root, &self.root_id, base_name)?;
        let remove_count = archives.len().saturating_sub(retain_latest);
        if remove_count == 0 {
            return Ok(0);
        }
        let on_disk_max = max_generation_number_verified(&self.root, &self.root_id, base_name)?;
        let meta_max = read_floor_generations_meta(&self.root, &self.root_id, meta_file)?;
        let highest_gen = on_disk_max.max(meta_max);
        self.write_floor_generations_meta_locked(meta_file, highest_gen)?;
        for name in archives.iter().take(remove_count) {
            check_plain_regular_entry_in_verified_dir(&self.root, &self.root_id, name)?;
            remove_file_in_verified_dir(&self.root, &self.root_id, name)?;
        }
        sync_dir_identity(&self.root, &self.root_id)?;
        Ok(remove_count)
    }

    /// Prune the oldest `floors.journal.gen.<08u>` compaction archives under the exclusive store
    /// lock, retaining the newest `retain_latest` archives and syncing the store root directory.
    ///
    /// Persists the highest seen generation number in `floors.generations.meta` before unlinking
    /// archives so subsequent compactions always allocate strictly monotonic generation numbers
    /// even after pruning all archives (`retain_latest == 0`) across process restarts.
    ///
    /// Returns the number of archive files removed. Calling this with `retain_latest` greater than
    /// or equal to the current archive count is a no-op returning `Ok(0)`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn prune_floor_generation_archives(
        &mut self,
        retain_latest: usize,
    ) -> Result<usize, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        self.prune_generation_archives_locked(
            FLOORS_JOURNAL_FILE,
            FLOORS_GENERATIONS_META_FILE,
            retain_latest,
        )
    }

    /// Prune the oldest `pending.journal.gen.<08u>` withdrawal archives under the exclusive store
    /// lock, retaining the newest `retain_latest` archives and syncing the store root directory.
    ///
    /// Persists the highest seen generation number in `pending.generations.meta` before unlinking
    /// archives so subsequent withdrawals always allocate strictly monotonic generation numbers
    /// even after pruning all archives (`retain_latest == 0`) across process restarts.
    ///
    /// Returns the number of archive files removed. Calling this with `retain_latest` greater than
    /// or equal to the current archive count is a no-op returning `Ok(0)`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn prune_pending_generation_archives(
        &mut self,
        retain_latest: usize,
    ) -> Result<usize, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        self.prune_generation_archives_locked(
            PENDING_JOURNAL_FILE,
            PENDING_GENERATIONS_META_FILE,
            retain_latest,
        )
    }

    /// Compact `floors.journal` under the exclusive store lock while preserving full history in an
    /// immutable sibling generation archive (`floors.journal.gen.<08u>`).
    ///
    /// Replays any in-flight `commit.wal` first, validates consistency between all active
    /// `floors/<tenant_id>.floor` files and `floors.journal`, checks that the retained snapshot
    /// fits within `max_bytes` before archiving, writes the prior journal bytes to a newly
    /// allocated `create_new` generation archive, atomically replaces `floors.journal` with a
    /// deterministic snapshot containing the latest active floor checkpoint per tenant, and
    /// refreshes the in-memory journal cache from disk.
    ///
    /// If a post-compaction cache refresh fails with [`LocalStoreError::Io`], the compacted
    /// `floors.journal` and generation archive are already durable on disk and subsequent calls
    /// reload from disk safely.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::Kernel`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn compact_floor_journal(&mut self) -> Result<FloorJournalCompaction, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        self.compact_floor_journal_locked(false)
    }

    /// Proactively compact `floors.journal` if and only if [`Self::journal_status`] reports
    /// `compaction_recommended == true` (utilization at or above
    /// [`DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT`]% with reclaimable historical entries).
    ///
    /// Returns `Ok(None)` when `floors.journal` is below high-water or already compacted to latest
    /// per-tenant checkpoints (zero reclaimable bytes), avoiding unnecessary generation archives.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::Kernel`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn compact_if_needed(&mut self) -> Result<Option<FloorJournalCompaction>, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let status = self.compute_journal_status_locked()?;
        if !status.compaction_recommended {
            return Ok(None);
        }
        self.compact_floor_journal_locked(false).map(Some)
    }
}

//! Torn-tail quarantine, corrupt rotation-WAL repair, and sealed-index rebuilds.
//!
//! # Invariants
//!
//! - Every repair acquires the exclusive store lock, validates intact records before mutating on-disk
//!   files, quarantines corrupt or unterminated bytes onto durable sidecar files, and invalidates
//!   shared durability witnesses so peer handles observe repaired state cleanly.
//! - Sealed-index rebuilds honor [`SealedIndexRebuildPolicy`], failing closed under
//!   [`SealedIndexRebuildPolicy::PreserveExisting`] whenever existing sealed records or generation
//!   metadata would be lost.

use std::collections::BTreeMap;
use std::path::Path;

use munio_contracts::ids::TenantId;
use munio_contracts::ports::{ReceiptId, ReceiptRecord};

use crate::LocalStoreError;
use crate::staging::{
    ChunkedPrefixDigest, DirIdentity, MAX_STAGED_FILE_BYTES, RECEIPT_STORE_KIND,
    atomic_write_raw_in_verified_dir, prepare_existing_store_for_repair,
    quarantine_corrupt_wal_bytes_in_verified_dir, quarantine_torn_tail_bytes_in_verified_dir,
    read_regular_file_in_verified_dir, remove_file_in_verified_dir,
    stat_regular_entry_nofollow_in_verified_dir, sync_dir_identity,
};

use super::state::{JournalState, decode_receipt, encode_receipt_list, parse_receipt_chunk_into};
use super::wal::{
    decode_rotation_wal, encode_generations_meta, has_pending_rotation_wal,
    load_archived_generation_records, read_bounded_or_capacity, recover_rotation_wal_locked,
    validate_rotation_wal_locked,
};
use super::witness::{JournalFileKind, invalidate_shared_witness, record_shared_witness};
use super::{
    DEFAULT_MAX_SEALED_INDEX_BYTES, DurableReceiptJournal, MAX_GENERATIONS_META_BYTES,
    MAX_ROTATION_WAL_BYTES, RECEIPTS_GENERATIONS_META_FILE, RECEIPTS_JOURNAL_FILE,
    RECEIPTS_SEALED_INDEX_FILE, ROTATION_WAL_FILE, SealedIndexRebuildPolicy,
    validate_journal_byte_bounds,
};

impl DurableReceiptJournal {
    /// Explicitly repair a torn trailing line on `receipts.journal` using explicit active and
    /// sealed-index byte bounds without silently dropping evidence or committed receipts.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::ConflictingReceipt`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn repair_torn_journal_tail_with_bounds(
        root: impl AsRef<Path>,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
    ) -> Result<Option<Vec<u8>>, LocalStoreError> {
        validate_journal_byte_bounds(max_active_bytes, max_sealed_bytes)?;
        let root = root.as_ref().to_path_buf();
        let (root_id, _lock) = prepare_existing_store_for_repair(&root, RECEIPT_STORE_KIND)?;
        let _ = recover_rotation_wal_locked(&root_id, &root, max_active_bytes, max_sealed_bytes)?;
        let mut probe = JournalState::default();
        let _ = probe.sync_sealed_from_root(&root_id, &root, max_active_bytes, max_sealed_bytes)?;

        let Some(bytes) = read_regular_file_in_verified_dir(
            &root,
            &root_id,
            RECEIPTS_JOURNAL_FILE,
            max_active_bytes,
        )?
        else {
            return Ok(None);
        };
        if bytes.is_empty() || bytes.ends_with(b"\n") {
            let text = String::from_utf8(bytes)
                .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
            probe.ingest_active_lines(&text)?;
            return Ok(None);
        }

        let split_at = bytes
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |idx| idx + 1);
        let (prefix, tail) = bytes.split_at(split_at);
        let prefix_text = std::str::from_utf8(prefix).map_err(|_| {
            LocalStoreError::CorruptedRecord("receipt journal prefix is not valid utf-8")
        })?;
        probe.ingest_active_lines(prefix_text)?;

        invalidate_shared_witness(&root_id, &root, JournalFileKind::ActiveJournal)?;
        let quarantined = quarantine_torn_tail_bytes_in_verified_dir(
            &root,
            &root_id,
            RECEIPTS_JOURNAL_FILE,
            prefix,
            tail,
            max_active_bytes,
        )?;
        let active_meta =
            stat_regular_entry_nofollow_in_verified_dir(&root, &root_id, RECEIPTS_JOURNAL_FILE)?
                .ok_or(LocalStoreError::CorruptedRecord(
                    "active receipt journal disappeared after torn-tail repair",
                ))?;
        record_shared_witness(
            &root_id,
            &root,
            JournalFileKind::ActiveJournal,
            active_meta,
            ChunkedPrefixDigest::try_from_bytes(prefix)?.try_full_hash()?,
        )?;
        Ok(Some(quarantined))
    }

    /// Explicitly repair a torn trailing line on `receipts.journal` using default capacity bounds
    /// ([`MAX_STAGED_FILE_BYTES`] active, [`DEFAULT_MAX_SEALED_INDEX_BYTES`] sealed index).
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::ConflictingReceipt`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn repair_torn_journal_tail(
        root: impl AsRef<Path>,
    ) -> Result<Option<Vec<u8>>, LocalStoreError> {
        Self::repair_torn_journal_tail_with_bounds(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
        )
    }

    /// Explicitly quarantine an undecodable or unreplayable `rotation.wal` using explicit active
    /// and sealed-index byte bounds after verifying mutual consistency of `receipts.sealed.index`,
    /// `receipts.journal`, and retained `receipts.journal.gen.*` archives.
    ///
    /// Returns `Ok(None)` when no `rotation.wal` exists. Fails closed with
    /// [`LocalStoreError::InvalidInput`] if `rotation.wal` is valid and replayable (callers must
    /// recover replayable WALs via [`Self::open`] or [`Self::rotate_journal`]) or if any bound is
    /// zero, and fails closed with [`LocalStoreError::CorruptedRecord`] /
    /// [`LocalStoreError::TornJournalTail`] / [`LocalStoreError::ConflictingReceipt`] without
    /// deleting `rotation.wal` if the remaining store files are inconsistent (for example, if
    /// `receipts.sealed.index` is also missing or out of sync with retained archives, use
    /// [`Self::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_policy`]). A decodable
    /// `rotation.wal` whose commitments fail replay validation (such as mismatched digests or a
    /// missing payload) is eligible for quarantine once the remaining store state passes
    /// consistency validation. When valid for quarantine, writes the raw corrupt bytes to a unique
    /// `rotation.wal.corrupt.<pid>.<seq>` evidence file, removes `rotation.wal`, syncs the root
    /// directory, and returns the quarantined bytes.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_corrupt_rotation_wal_with_bounds(
        root: impl AsRef<Path>,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
    ) -> Result<Option<Vec<u8>>, LocalStoreError> {
        validate_journal_byte_bounds(max_active_bytes, max_sealed_bytes)?;
        let root = root.as_ref().to_path_buf();
        let (root_id, _lock) = prepare_existing_store_for_repair(&root, RECEIPT_STORE_KIND)?;
        let max_wal_read = max_active_bytes.max(MAX_ROTATION_WAL_BYTES);
        let Some(raw) = read_bounded_or_capacity(
            &root,
            &root_id,
            ROTATION_WAL_FILE,
            max_wal_read,
            "rotation WAL exceeds configured capacity bound",
        )?
        else {
            return Ok(None);
        };
        if (raw.len() as u64) <= MAX_ROTATION_WAL_BYTES
            && let Ok(text) = std::str::from_utf8(&raw)
            && let Ok(wal) = decode_rotation_wal(text)
        {
            match validate_rotation_wal_locked(
                &root,
                &root_id,
                &wal,
                max_active_bytes,
                max_sealed_bytes,
            ) {
                Ok(_) => {
                    return Err(LocalStoreError::InvalidInput(
                        "rotation WAL is valid and replayable; reopen or rotate_journal to recover it",
                    ));
                }
                Err(LocalStoreError::CorruptedRecord(_)) => {}
                Err(err) => return Err(err),
            }
        }
        let mut probe = JournalState::default();
        probe.sync_from_root(&root_id, &root, max_active_bytes, max_sealed_bytes)?;

        let _quarantined_path = quarantine_corrupt_wal_bytes_in_verified_dir(
            &root,
            &root_id,
            ROTATION_WAL_FILE,
            &raw,
            max_wal_read,
        )?;
        remove_file_in_verified_dir(&root, &root_id, ROTATION_WAL_FILE)?;
        sync_dir_identity(&root, &root_id)?;
        Ok(Some(raw))
    }

    /// Explicitly quarantine an undecodable or unreplayable `rotation.wal` using default capacity
    /// bounds ([`MAX_STAGED_FILE_BYTES`] active, [`DEFAULT_MAX_SEALED_INDEX_BYTES`] sealed index).
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_corrupt_rotation_wal(
        root: impl AsRef<Path>,
    ) -> Result<Option<Vec<u8>>, LocalStoreError> {
        Self::repair_corrupt_rotation_wal_with_bounds(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
        )
    }

    fn verify_existing_sealed_index_preserved(
        root: &Path,
        root_id: &DirIdentity,
        max_sealed_bytes: u64,
        archive_entries: &[ReceiptRecord],
        archive_index: &BTreeMap<(TenantId, ReceiptId), usize>,
    ) -> Result<(), LocalStoreError> {
        let Some(existing_bytes) = read_bounded_or_capacity(
            root,
            root_id,
            RECEIPTS_SEALED_INDEX_FILE,
            max_sealed_bytes,
            "sealed receipt index exceeds configured capacity bound",
        )?
        else {
            return Ok(());
        };
        if existing_bytes.is_empty() {
            return Ok(());
        }
        let mut saw_unparseable =
            !existing_bytes.ends_with(b"\n") || existing_bytes.contains(&b'\r');
        let slice = existing_bytes
            .strip_suffix(b"\n")
            .unwrap_or(&existing_bytes);
        for raw_line in slice.split(|&b| b == b'\n') {
            if raw_line.is_empty() {
                saw_unparseable = true;
                continue;
            }
            let Ok(line) = std::str::from_utf8(raw_line) else {
                saw_unparseable = true;
                continue;
            };
            let Ok(existing) = decode_receipt(line) else {
                saw_unparseable = true;
                continue;
            };
            let key = (existing.tenant_id.clone(), existing.receipt_id.clone());
            match archive_index.get(&key) {
                Some(&idx) if archive_entries.get(idx) == Some(&existing) => {}
                _ => {
                    return Err(LocalStoreError::CorruptedRecord(
                        "existing sealed receipt index contains records not preserved by archived generations",
                    ));
                }
            }
        }
        if saw_unparseable {
            return Err(LocalStoreError::CorruptedRecord(
                "existing sealed receipt index contains undecodable bytes; use AcceptReceiptLoss to overwrite",
            ));
        }
        Ok(())
    }

    fn validate_and_encode_rebuilt_sealed_index(
        root: &Path,
        root_id: &DirIdentity,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
        policy: SealedIndexRebuildPolicy,
    ) -> Result<(String, usize, u64), LocalStoreError> {
        let strict_meta = policy == SealedIndexRebuildPolicy::PreserveExisting;
        let Some((archive_entries, archive_index, highest_gen)) = load_archived_generation_records(
            root,
            root_id,
            max_active_bytes.max(max_sealed_bytes),
            strict_meta,
        )?
        else {
            return Err(LocalStoreError::InvalidInput(
                "no archived receipt generations exist to rebuild sealed index",
            ));
        };
        if strict_meta {
            Self::verify_existing_sealed_index_preserved(
                root,
                root_id,
                max_sealed_bytes,
                &archive_entries,
                &archive_index,
            )?;
        }
        let encoded = encode_receipt_list(&archive_entries);
        if (encoded.len() as u64) > max_sealed_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "rebuilt sealed receipt index exceeds configured capacity bound",
            ));
        }
        if let Some(active_bytes) = read_bounded_or_capacity(
            root,
            root_id,
            RECEIPTS_JOURNAL_FILE,
            max_active_bytes,
            "active receipt journal exceeds configured capacity bound",
        )? {
            let active_text = std::str::from_utf8(&active_bytes)
                .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
            let empty_entries: &[ReceiptRecord] = &[];
            let empty_index: BTreeMap<(TenantId, ReceiptId), usize> = BTreeMap::new();
            let _ = parse_receipt_chunk_into(
                active_text,
                &(&archive_entries, &archive_index),
                &(empty_entries, &empty_index),
            )?;
        }
        Ok((encoded, archive_entries.len(), highest_gen))
    }

    fn install_rebuilt_sealed_index_locked(
        root_id: &DirIdentity,
        root: &Path,
        encoded: &str,
        highest_gen: u64,
        max_sealed_bytes: u64,
    ) -> Result<(), LocalStoreError> {
        if let Some(existing_bytes) = read_bounded_or_capacity(
            root,
            root_id,
            RECEIPTS_SEALED_INDEX_FILE,
            max_sealed_bytes,
            "sealed receipt index exceeds configured capacity bound",
        )? && existing_bytes != encoded.as_bytes()
        {
            let _ = quarantine_corrupt_wal_bytes_in_verified_dir(
                root,
                root_id,
                RECEIPTS_SEALED_INDEX_FILE,
                &existing_bytes,
                max_sealed_bytes,
            )?;
        }
        let expected_meta = encode_generations_meta(highest_gen);
        let max_meta_read = max_sealed_bytes.max(MAX_GENERATIONS_META_BYTES);
        let existing_meta = read_bounded_or_capacity(
            root,
            root_id,
            RECEIPTS_GENERATIONS_META_FILE,
            max_meta_read,
            "generations metadata exceeds configured capacity bound",
        )?;
        let need_meta_write = existing_meta.as_deref() != Some(expected_meta.as_bytes());
        if let Some(existing_meta_bytes) = existing_meta
            && existing_meta_bytes != expected_meta.as_bytes()
        {
            let _ = quarantine_corrupt_wal_bytes_in_verified_dir(
                root,
                root_id,
                RECEIPTS_GENERATIONS_META_FILE,
                &existing_meta_bytes,
                max_meta_read,
            )?;
        }
        invalidate_shared_witness(root_id, root, JournalFileKind::SealedIndex)?;
        let _ = atomic_write_raw_in_verified_dir(
            root,
            root_id,
            RECEIPTS_SEALED_INDEX_FILE,
            encoded.as_bytes(),
            max_sealed_bytes,
        )?;
        if need_meta_write {
            let _ = atomic_write_raw_in_verified_dir(
                root,
                root_id,
                RECEIPTS_GENERATIONS_META_FILE,
                expected_meta.as_bytes(),
                MAX_GENERATIONS_META_BYTES,
            )?;
        }
        let sealed_meta =
            stat_regular_entry_nofollow_in_verified_dir(root, root_id, RECEIPTS_SEALED_INDEX_FILE)?
                .ok_or(LocalStoreError::CorruptedRecord(
                    "sealed receipt index disappeared after rebuild",
                ))?;
        record_shared_witness(
            root_id,
            root,
            JournalFileKind::SealedIndex,
            sealed_meta,
            ChunkedPrefixDigest::try_from_bytes(encoded.as_bytes())?.try_full_hash()?,
        )?;
        Ok(())
    }

    /// Explicitly recover from the simultaneous corrupt or unreplayable `rotation.wal` plus
    /// missing or archive-divergent `receipts.sealed.index` state under a single exclusive store
    /// lock, using explicit capacity bounds and [`SealedIndexRebuildPolicy`].
    ///
    /// Fails closed with [`LocalStoreError::InvalidInput`] if any bound is zero, if no
    /// `rotation.wal` exists, if `rotation.wal` is valid and replayable (recover via
    /// [`Self::open`] or [`Self::rotate_journal`]), or if no archived generations exist.
    /// Fails closed with [`LocalStoreError::CorruptedRecord`] if archive generations are not
    /// contiguous `1..=N`, or if `policy` is [`SealedIndexRebuildPolicy::PreserveExisting`] and
    /// an existing decodable `receipts.sealed.index` contains records not preserved by the
    /// surviving archives.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_policy(
        root: impl AsRef<Path>,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
        policy: SealedIndexRebuildPolicy,
    ) -> Result<(Vec<u8>, usize), LocalStoreError> {
        validate_journal_byte_bounds(max_active_bytes, max_sealed_bytes)?;
        let root = root.as_ref().to_path_buf();
        let (root_id, _lock) = prepare_existing_store_for_repair(&root, RECEIPT_STORE_KIND)?;
        let max_wal_read = max_active_bytes.max(MAX_ROTATION_WAL_BYTES);
        let Some(raw_wal) = read_bounded_or_capacity(
            &root,
            &root_id,
            ROTATION_WAL_FILE,
            max_wal_read,
            "rotation WAL exceeds configured capacity bound",
        )?
        else {
            return Err(LocalStoreError::InvalidInput(
                "no rotation WAL is present to repair; use rebuild_sealed_index_from_archives instead",
            ));
        };
        if (raw_wal.len() as u64) <= MAX_ROTATION_WAL_BYTES
            && let Ok(text) = std::str::from_utf8(&raw_wal)
            && let Ok(wal) = decode_rotation_wal(text)
        {
            match validate_rotation_wal_locked(
                &root,
                &root_id,
                &wal,
                max_active_bytes,
                max_sealed_bytes,
            ) {
                Ok(_) => {
                    return Err(LocalStoreError::InvalidInput(
                        "rotation WAL is valid and replayable; reopen or rotate_journal to recover it",
                    ));
                }
                Err(LocalStoreError::CorruptedRecord(_)) => {}
                Err(err) => return Err(err),
            }
        }
        let (encoded, rebuilt_count, highest_gen) = Self::validate_and_encode_rebuilt_sealed_index(
            &root,
            &root_id,
            max_active_bytes,
            max_sealed_bytes,
            policy,
        )?;
        let _quarantined_wal = quarantine_corrupt_wal_bytes_in_verified_dir(
            &root,
            &root_id,
            ROTATION_WAL_FILE,
            &raw_wal,
            max_wal_read,
        )?;
        Self::install_rebuilt_sealed_index_locked(
            &root_id,
            &root,
            &encoded,
            highest_gen,
            max_sealed_bytes,
        )?;
        remove_file_in_verified_dir(&root, &root_id, ROTATION_WAL_FILE)?;
        sync_dir_identity(&root, &root_id)?;
        Ok((raw_wal, rebuilt_count))
    }

    /// Explicitly recover from the simultaneous corrupt or unreplayable `rotation.wal` plus
    /// missing or archive-divergent `receipts.sealed.index` state under a single exclusive store
    /// lock using [`SealedIndexRebuildPolicy::PreserveExisting`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_bounds(
        root: impl AsRef<Path>,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
    ) -> Result<(Vec<u8>, usize), LocalStoreError> {
        Self::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_policy(
            root,
            max_active_bytes,
            max_sealed_bytes,
            SealedIndexRebuildPolicy::PreserveExisting,
        )
    }

    /// Explicitly recover from simultaneous corrupt `rotation.wal` plus missing or
    /// archive-divergent `receipts.sealed.index` using default capacity bounds
    /// ([`MAX_STAGED_FILE_BYTES`] active, [`DEFAULT_MAX_SEALED_INDEX_BYTES`] sealed index) and
    /// [`SealedIndexRebuildPolicy::PreserveExisting`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_corrupt_rotation_wal_and_rebuild_sealed_index(
        root: impl AsRef<Path>,
    ) -> Result<(Vec<u8>, usize), LocalStoreError> {
        Self::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_bounds(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
        )
    }

    /// Explicitly rebuild a missing, truncated, or damaged `receipts.sealed.index` from the
    /// retained immutable `receipts.journal.gen.*` archive generations using explicit active and
    /// sealed-index byte bounds and an explicit [`SealedIndexRebuildPolicy`].
    ///
    /// Fails closed if any bound is zero, if a pending `rotation.wal` exists (use
    /// [`Self::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_policy`] if the WAL is
    /// corrupt or unreplayable), if no archived generations exist, if archive generation numbers
    /// are not strictly contiguous `1..=N`, if `policy` is
    /// [`SealedIndexRebuildPolicy::PreserveExisting`] and a decodable existing
    /// `receipts.sealed.index` contains records not preserved by the archives, if any archive or
    /// active `receipts.journal` is corrupted or conflicting, or if the rebuilt sealed index
    /// exceeds `max_sealed_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn rebuild_sealed_index_from_archives_with_policy(
        root: impl AsRef<Path>,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
        policy: SealedIndexRebuildPolicy,
    ) -> Result<usize, LocalStoreError> {
        validate_journal_byte_bounds(max_active_bytes, max_sealed_bytes)?;
        let root = root.as_ref().to_path_buf();
        let (root_id, _lock) = prepare_existing_store_for_repair(&root, RECEIPT_STORE_KIND)?;
        if has_pending_rotation_wal(&root, &root_id)? {
            return Err(LocalStoreError::CorruptedRecord(
                "cannot rebuild sealed receipt index while rotation WAL is present",
            ));
        }
        let (encoded, rebuilt_count, highest_gen) = Self::validate_and_encode_rebuilt_sealed_index(
            &root,
            &root_id,
            max_active_bytes,
            max_sealed_bytes,
            policy,
        )?;
        Self::install_rebuilt_sealed_index_locked(
            &root_id,
            &root,
            &encoded,
            highest_gen,
            max_sealed_bytes,
        )?;
        Ok(rebuilt_count)
    }

    /// Explicitly rebuild a missing, truncated, or damaged `receipts.sealed.index` from the
    /// retained immutable `receipts.journal.gen.*` archive generations using explicit active and
    /// sealed-index byte bounds and [`SealedIndexRebuildPolicy::PreserveExisting`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn rebuild_sealed_index_from_archives_with_bounds(
        root: impl AsRef<Path>,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
    ) -> Result<usize, LocalStoreError> {
        Self::rebuild_sealed_index_from_archives_with_policy(
            root,
            max_active_bytes,
            max_sealed_bytes,
            SealedIndexRebuildPolicy::PreserveExisting,
        )
    }

    /// Explicitly rebuild a missing, truncated, or damaged `receipts.sealed.index` from the
    /// retained immutable `receipts.journal.gen.*` archives using default capacity bounds
    /// ([`MAX_STAGED_FILE_BYTES`] active, [`DEFAULT_MAX_SEALED_INDEX_BYTES`] sealed index).
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn rebuild_sealed_index_from_archives(
        root: impl AsRef<Path>,
    ) -> Result<usize, LocalStoreError> {
        Self::rebuild_sealed_index_from_archives_with_bounds(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
        )
    }
}

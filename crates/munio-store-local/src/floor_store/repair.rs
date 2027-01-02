//! Fail-closed consistency checks, torn-tail/WAL repair, and dot-entry quarantine.
//!
//! # Invariants
//!
//! - Repair operations acquire the exclusive store lock, validate every retained complete record
//!   before rewriting, quarantine corrupt or unterminated bytes onto durable sidecar files rather
//!   than silently discarding evidence, and replay valid in-flight `commit.wal` transitions before
//!   returning.
//! - Active per-tenant `.floor` files and `floors.journal` must agree on every tenant's highest
//!   committed monotonic checkpoint.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use munio_contracts::ids::TenantId;
use munio_contracts::ports::{FloorCheckpoint, PendingAdvance};

use crate::LocalStoreError;
use crate::staging::{
    DirIdentity, FLOOR_STORE_KIND, MAX_DIRECTORY_ENTRIES, MAX_STAGED_FILE_BYTES,
    atomic_write_raw_in_verified_dir, check_plain_regular_entry_in_verified_dir,
    ensure_confined_subdir_durable, for_each_dir_entry_name_verified, is_munio_orphan_temp_name,
    prepare_existing_store_for_repair, quarantine_corrupt_wal_bytes_in_verified_dir,
    quarantine_torn_tail_bytes_in_verified_dir, quarantine_unrelated_floor_bytes_in_verified_dir,
    read_regular_file_in_verified_dir, read_regular_utf8_in_verified_dir,
    remove_file_in_verified_dir, stat_entry_exists_nofollow_in_verified_dir, sync_dir_identity,
    verify_optional_plain_subdir_in_verified_dir,
};

use super::pending::PendingDurability;
use super::wal::{
    decode_wal, encode_pending, parse_floor_journal_lines, parse_pending_journal_lines,
};
use super::{
    COMMIT_WAL_FILE, DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES,
    DEFAULT_MAX_PENDING_GENERATION_ARCHIVES, DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
    FLOORS_JOURNAL_FILE, FloorDirQuarantine, FloorJournalCache, FloorJournalRepair,
    LocalFloorStore, MAX_COMMIT_WAL_BYTES, PENDING_JOURNAL_FILE, derive_max_floor_tenants,
    validate_floor_tenant_limits,
};

pub(super) fn is_quarantinable_unrelated_dot_entry(name: &str) -> bool {
    if !name.starts_with('.') || name == "." || name == ".." {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    !lower.ends_with(".floor") && !lower.starts_with(".tmp.") && !lower.starts_with(".munio")
}

pub(super) fn verify_floors_and_journal_consistent(
    active_floors: &BTreeMap<TenantId, FloorCheckpoint>,
    journal: &[FloorCheckpoint],
) -> Result<(), LocalStoreError> {
    let mut latest_by_tenant: BTreeMap<TenantId, FloorCheckpoint> = BTreeMap::new();
    for entry in journal {
        let Some(active) = active_floors.get(&entry.tenant_id) else {
            return Err(LocalStoreError::CorruptedRecord(
                "floor journal references tenant without active floor file",
            ));
        };
        if entry.epoch > active.epoch {
            return Err(LocalStoreError::CorruptedRecord(
                "floor journal epoch exceeds active floor file",
            ));
        }
        if entry.epoch == active.epoch && entry.state_digest != active.state_digest {
            return Err(LocalStoreError::CorruptedRecord(
                "floor journal digest diverges from active floor file",
            ));
        }
        if let Some(prev) = latest_by_tenant.get(&entry.tenant_id) {
            match entry.epoch.cmp(&prev.epoch) {
                std::cmp::Ordering::Greater => {
                    latest_by_tenant.insert(entry.tenant_id.clone(), entry.clone());
                }
                std::cmp::Ordering::Equal => {
                    if entry.state_digest != prev.state_digest {
                        return Err(LocalStoreError::CorruptedRecord(
                            "conflicting floor journal entries for same tenant epoch",
                        ));
                    }
                }
                std::cmp::Ordering::Less => {
                    return Err(LocalStoreError::CorruptedRecord(
                        "non-monotonic floor journal epoch regression",
                    ));
                }
            }
        } else {
            latest_by_tenant.insert(entry.tenant_id.clone(), entry.clone());
        }
    }
    for (tenant_id, active) in active_floors {
        match latest_by_tenant.get(tenant_id) {
            Some(latest) if latest == active => {}
            Some(_) => {
                return Err(LocalStoreError::CorruptedRecord(
                    "active floor file does not match latest floor journal entry",
                ));
            }
            None => {
                return Err(LocalStoreError::CorruptedRecord(
                    "active floor file is missing from floor journal",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn repair_single_journal_tail<T>(
    root: &Path,
    root_id: &DirIdentity,
    file_name: &str,
    max_bytes: u64,
    parse_fn: impl FnOnce(&str) -> Result<Vec<T>, LocalStoreError>,
) -> Result<Option<Vec<u8>>, LocalStoreError> {
    let Some(bytes) = read_regular_file_in_verified_dir(root, root_id, file_name, max_bytes)?
    else {
        return Ok(None);
    };
    if bytes.is_empty() || bytes.ends_with(b"\n") {
        let text = String::from_utf8(bytes)
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let _ = parse_fn(&text)?;
        return Ok(None);
    }
    let split_at = bytes
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |idx| idx + 1);
    let (prefix, tail) = bytes.split_at(split_at);
    let prefix_text = std::str::from_utf8(prefix)
        .map_err(|_| LocalStoreError::CorruptedRecord("journal prefix is not valid utf-8"))?;
    let _ = parse_fn(prefix_text)?;
    let quarantined = quarantine_torn_tail_bytes_in_verified_dir(
        root, root_id, file_name, prefix, tail, max_bytes,
    )?;
    Ok(Some(quarantined))
}

impl LocalFloorStore {
    /// Explicitly repair torn trailing lines on `floors.journal` and `pending.journal` without
    /// discarding evidence or committed state.
    ///
    /// Acquires the exclusive store lock, validates every complete `\n`-terminated line (failing
    /// closed on any mid-file corruption), copies any unterminated trailing bytes to durable
    /// `<journal>.torn.<pid>.<seq>` quarantine files, atomically rewrites the affected journals
    /// to their validated prefixes, and replays any pending `commit.wal` transition idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::Kernel`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    /// Explicitly repair torn trailing lines on `floors.journal` and `pending.journal` using
    /// explicit capacity bounds matching [`Self::open_with_tenant_limits`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_torn_journal_tail_with_limits(
        root: impl AsRef<Path>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<FloorJournalRepair, LocalStoreError> {
        validate_floor_tenant_limits(max_bytes, max_pending_intents_per_tenant, max_tenants)?;
        let root = root.as_ref().to_path_buf();
        let (root_id, _lock) = prepare_existing_store_for_repair(&root, FLOOR_STORE_KIND)?;
        let existing_floors_id =
            verify_optional_plain_subdir_in_verified_dir(&root, &root_id, "floors")?;
        let floors_torn_bytes = repair_single_journal_tail(
            &root,
            &root_id,
            FLOORS_JOURNAL_FILE,
            max_bytes,
            parse_floor_journal_lines,
        )?;
        let pending_torn_bytes = repair_single_journal_tail(
            &root,
            &root_id,
            PENDING_JOURNAL_FILE,
            max_bytes,
            parse_pending_journal_lines,
        )?;
        let wal_exists =
            stat_entry_exists_nofollow_in_verified_dir(&root, &root_id, COMMIT_WAL_FILE)?;
        if wal_exists {
            let floors_id = match existing_floors_id {
                Some(id) => id,
                None => ensure_confined_subdir_durable(&root, &root_id, "floors")?,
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
                read_only: false,
                pending_durability: Mutex::new(PendingDurability::default()),
                floor_cache: Mutex::new(FloorJournalCache::default()),
            };
            store.recover_wal_locked()?;
        }
        Ok(FloorJournalRepair {
            floors_torn_bytes,
            pending_torn_bytes,
        })
    }

    /// Explicitly repair torn trailing lines on `floors.journal` and `pending.journal` using
    /// default capacity bounds ([`MAX_STAGED_FILE_BYTES`] and
    /// [`DEFAULT_MAX_PENDING_INTENTS_PER_TENANT`]).
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn repair_torn_journal_tail(
        root: impl AsRef<Path>,
    ) -> Result<FloorJournalRepair, LocalStoreError> {
        Self::repair_torn_journal_tail_with_limits(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            derive_max_floor_tenants(
                MAX_STAGED_FILE_BYTES,
                DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            )?,
        )
    }

    /// Explicitly quarantine an undecodable `commit.wal` file using explicit capacity bounds
    /// matching [`Self::open_with_tenant_limits`], also compacting any pending intents already
    /// superseded by committed active floors (`sequence <= active_floor.epoch`) out of
    /// `pending.journal` before removing `commit.wal`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::InvalidInput`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_corrupt_wal_with_limits(
        root: impl AsRef<Path>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<Option<Vec<u8>>, LocalStoreError> {
        validate_floor_tenant_limits(max_bytes, max_pending_intents_per_tenant, max_tenants)?;
        let root = root.as_ref().to_path_buf();
        let (root_id, _lock) = prepare_existing_store_for_repair(&root, FLOOR_STORE_KIND)?;
        let max_wal_read = max_bytes.max(MAX_COMMIT_WAL_BYTES);
        let Some(raw_bytes) =
            read_regular_file_in_verified_dir(&root, &root_id, COMMIT_WAL_FILE, max_wal_read)?
        else {
            return Ok(None);
        };
        if (raw_bytes.len() as u64) <= MAX_COMMIT_WAL_BYTES
            && let Ok(text) = std::str::from_utf8(&raw_bytes)
            && decode_wal(text).is_ok()
        {
            return Err(LocalStoreError::InvalidInput(
                "commit.wal is decodable; recover via open instead of corrupt-WAL quarantine",
            ));
        }

        let floors_id = verify_optional_plain_subdir_in_verified_dir(&root, &root_id, "floors")?;
        let journal = match read_regular_utf8_in_verified_dir(
            &root,
            &root_id,
            FLOORS_JOURNAL_FILE,
            max_bytes,
        )? {
            Some(raw) => parse_floor_journal_lines(&raw)?,
            None => Vec::new(),
        };
        let pending_entries = match read_regular_utf8_in_verified_dir(
            &root,
            &root_id,
            PENDING_JOURNAL_FILE,
            max_bytes,
        )? {
            Some(raw) => parse_pending_journal_lines(&raw)?,
            None => Vec::new(),
        };
        let active_floors = if let Some(floors_id) = floors_id {
            let store = Self {
                root: root.clone(),
                root_id: root_id.clone(),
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
            store.read_all_active_floors_unlocked()?
        } else {
            BTreeMap::new()
        };
        verify_floors_and_journal_consistent(&active_floors, &journal)?;

        let retained_pending: Vec<PendingAdvance> = pending_entries
            .iter()
            .filter(|entry| {
                !active_floors
                    .get(&entry.tenant_id)
                    .is_some_and(|floor| entry.sequence <= floor.epoch)
            })
            .cloned()
            .collect();
        if retained_pending.len() != pending_entries.len() {
            let mut body = String::new();
            for item in &retained_pending {
                body.push_str(&encode_pending(item));
            }
            let _ = atomic_write_raw_in_verified_dir(
                &root,
                &root_id,
                PENDING_JOURNAL_FILE,
                body.as_bytes(),
                max_bytes,
            )?;
        }

        let _ = quarantine_corrupt_wal_bytes_in_verified_dir(
            &root,
            &root_id,
            COMMIT_WAL_FILE,
            &raw_bytes,
            max_wal_read,
        )?;
        remove_file_in_verified_dir(&root, &root_id, COMMIT_WAL_FILE)?;
        sync_dir_identity(&root, &root_id)?;
        Ok(Some(raw_bytes))
    }

    /// Explicitly quarantine an undecodable `commit.wal` file after verifying that `floors/`,
    /// `floors.journal`, and `pending.journal` parse cleanly and remain mutually consistent,
    /// compacting any pending intents already superseded by committed active floors.
    ///
    /// Returns `Ok(None)` when `commit.wal` is absent, or `Ok(Some(corrupt_bytes))` after
    /// purging any superseded pending intents, copying the undecodable WAL bytes to a durable
    /// `commit.wal.corrupt.<pid>.<seq>` quarantine file, removing `commit.wal`, and syncing the
    /// store directory.
    ///
    /// Fails closed without modifying `commit.wal` if `commit.wal` is actually decodable (use
    /// normal recovery via [`Self::open`] instead) or if active floor files and `floors.journal`
    /// are inconsistent or corrupted.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::InvalidInput`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_corrupt_wal(root: impl AsRef<Path>) -> Result<Option<Vec<u8>>, LocalStoreError> {
        Self::repair_corrupt_wal_with_limits(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            derive_max_floor_tenants(
                MAX_STAGED_FILE_BYTES,
                DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            )?,
        )
    }

    /// Explicitly quarantine unrelated dot-prefixed regular files inside `floors/` using explicit
    /// capacity bounds matching [`Self::open_with_tenant_limits`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn quarantine_unrelated_floor_entries_with_limits(
        root: impl AsRef<Path>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<FloorDirQuarantine, LocalStoreError> {
        Self::quarantine_unrelated_floor_entries_with_candidate_cap(
            root.as_ref(),
            max_bytes,
            max_pending_intents_per_tenant,
            max_tenants,
            MAX_DIRECTORY_ENTRIES,
        )
    }

    pub(super) fn quarantine_unrelated_floor_entries_with_candidate_cap(
        root: &Path,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
        max_candidates: usize,
    ) -> Result<FloorDirQuarantine, LocalStoreError> {
        validate_floor_tenant_limits(max_bytes, max_pending_intents_per_tenant, max_tenants)?;
        let root = root.to_path_buf();
        let (root_id, _lock) = prepare_existing_store_for_repair(&root, FLOOR_STORE_KIND)?;
        let floors_dir = root.join("floors");
        let Some(floors_id) =
            verify_optional_plain_subdir_in_verified_dir(&root, &root_id, "floors")?
        else {
            return Ok(FloorDirQuarantine {
                quarantined_names: Vec::new(),
            });
        };

        let mut candidates: Vec<String> = Vec::new();
        for_each_dir_entry_name_verified(&floors_dir, &floors_id, |name| {
            let Some(name_str) = name.to_str() else {
                return Err(LocalStoreError::CorruptedRecord(
                    "non-utf8 entry in floors directory",
                ));
            };
            if is_munio_orphan_temp_name(name_str) {
                return Ok(true);
            }
            if let Some(stem) = name_str.strip_suffix(".floor")
                && TenantId::parse(stem).is_ok()
            {
                return Ok(true);
            }
            if !is_quarantinable_unrelated_dot_entry(name_str) {
                return Err(LocalStoreError::CorruptedRecord(
                    "unexpected non-quarantinable entry in floors directory",
                ));
            }
            if check_plain_regular_entry_in_verified_dir(&floors_dir, &floors_id, name_str).is_err()
            {
                return Err(LocalStoreError::CorruptedRecord(
                    "non-regular unexpected entry in floors directory",
                ));
            }
            if candidates.len() >= max_candidates {
                return Err(LocalStoreError::CapacityExceeded(
                    "local store directory entry limit exceeded",
                ));
            }
            candidates.push(String::from(name_str));
            Ok(true)
        })?;

        if candidates.is_empty() {
            return Ok(FloorDirQuarantine {
                quarantined_names: Vec::new(),
            });
        }
        candidates.sort();
        let mut quarantined_names = Vec::with_capacity(candidates.len());
        for name in candidates {
            let Some(bytes) =
                read_regular_file_in_verified_dir(&floors_dir, &floors_id, &name, max_bytes)?
            else {
                continue;
            };
            let _ = quarantine_unrelated_floor_bytes_in_verified_dir(
                &root, &root_id, &bytes, max_bytes,
            )?;
            remove_file_in_verified_dir(&floors_dir, &floors_id, &name)?;
            quarantined_names.push(name);
        }
        sync_dir_identity(&floors_dir, &floors_id)?;
        sync_dir_identity(&root, &root_id)?;
        Ok(FloorDirQuarantine { quarantined_names })
    }

    /// Explicitly quarantine unrelated dot-prefixed regular files (for example, OS metadata files
    /// such as `.DS_Store`) found inside `floors/` into durable root-level quarantine files
    /// (`floors.unrelated.quarantine.<pid>.<seq>`) so normal store operations can resume safely.
    ///
    /// Normal store operations intentionally fail closed on **every** unexpected entry in
    /// `floors/`. This recovery routine validates every entry in `floors/` before mutating
    /// anything:
    /// - Canonical `<tenant_id>.floor` files and valid Munio orphan `.tmp.*` files are preserved.
    /// - Only plain regular dot-prefixed files that are not floor-like (`*.floor`), not staging
    ///   temps (`.tmp.*`), and not reserved Munio metadata (`.munio*`) are eligible for quarantine.
    /// - Any floor-like, ambiguous, non-dot, non-UTF-8, symlink, FIFO, or directory entry fails
    ///   closed with [`LocalStoreError::CorruptedRecord`] without modifying `floors/`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn quarantine_unrelated_floor_entries(
        root: impl AsRef<Path>,
    ) -> Result<FloorDirQuarantine, LocalStoreError> {
        Self::quarantine_unrelated_floor_entries_with_limits(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            derive_max_floor_tenants(
                MAX_STAGED_FILE_BYTES,
                DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            )?,
        )
    }
}

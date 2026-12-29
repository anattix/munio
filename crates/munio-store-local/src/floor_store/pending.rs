//! Durable pending-intent lifecycle and per-tenant pending quota enforcement.
//!
//! # Invariants
//!
//! - Every anchored advance must first record a durable pending intent in `pending.journal` with
//!   strictly increasing sequence (`> current_floor.epoch`), bounded single-step advance
//!   (`<= MAX_ANCHORED_EPOCH_ADVANCE`), and epoch ceiling (`<= MAX_ADMITTED_FLOOR_EPOCH`).
//! - Identical replays are idempotent; conflicting payloads for the same `(tenant_id, sequence)`
//!   fail closed.
//! - Unverified `pending.journal` files observed across restarts or external mutations are
//!   atomically re-established onto a fresh synced inode before acknowledging writes or recovery.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::ids::TenantId;
use munio_contracts::ports::PendingAdvance;
use munio_kernel::KernelError;

use crate::LocalStoreError;
use crate::staging::{
    append_line_and_sync_in_verified_dir, atomic_write_raw_in_verified_dir,
    list_generation_files_verified, max_generation_number_verified,
    open_regular_file_read_in_verified_dir, preflight_append_target_in_verified_dir,
    read_bounded_from_file, read_regular_file_in_verified_dir, read_regular_utf8_in_verified_dir,
    stat_regular_entry_nofollow_in_verified_dir,
    write_next_generation_file_with_floor_in_verified_dir,
};

use super::compaction::read_floor_generations_meta;
use super::wal::{encode_pending, parse_pending_journal_lines};
use super::{
    LocalFloorStore, PENDING_GENERATIONS_META_FILE, PENDING_JOURNAL_FILE, PendingIntentWithdrawal,
    validate_anchored_epoch_ceiling_and_step,
};

#[derive(Debug, Default)]
pub(super) struct PendingDurability {
    pub(super) len: Option<u64>,
    #[cfg(unix)]
    pub(super) file_id: Option<(u64, u64)>,
}

impl LocalFloorStore {
    pub(super) fn invalidate_pending_durability(&self) -> Result<(), LocalStoreError> {
        let mut dur = self.lock_pending_durability()?;
        dur.len = None;
        #[cfg(unix)]
        {
            dur.file_id = None;
        }
        Ok(())
    }

    pub(super) fn mark_pending_durable(&self) -> Result<(), LocalStoreError> {
        let meta = stat_regular_entry_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
        )?
        .ok_or(LocalStoreError::CorruptedRecord(
            "pending journal disappeared after durable write",
        ))?;
        let mut dur = self.lock_pending_durability()?;
        dur.len = Some(meta.len());
        #[cfg(unix)]
        {
            dur.file_id = Some(meta.file_id());
        }
        Ok(())
    }

    pub(super) fn is_pending_durably_verified(&self) -> Result<bool, LocalStoreError> {
        let dur = self.lock_pending_durability()?;
        let Some(expected_len) = dur.len else {
            return Ok(false);
        };
        let Some(meta) = stat_regular_entry_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
        )?
        else {
            return Ok(false);
        };
        #[cfg(unix)]
        {
            if dur.file_id != Some(meta.file_id()) {
                return Ok(false);
            }
        }
        Ok(meta.len() == expected_len)
    }

    pub(super) fn ensure_pending_durable_locked(
        &self,
        entries: &[PendingAdvance],
    ) -> Result<(), LocalStoreError> {
        if entries.is_empty() || self.is_pending_durably_verified()? {
            return Ok(());
        }
        self.invalidate_pending_durability()?;
        let Some((file, _fmeta)) = open_regular_file_read_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
        )?
        else {
            return Err(LocalStoreError::CorruptedRecord(
                "pending journal disappeared during locked sync",
            ));
        };
        // Unverified pending journal (fresh handle, clone, reopened handle, or externally grown
        // after another handle's failed sync): conservatively move exact validated raw bytes
        // (preserving any redundant lines verbatim) onto a fresh durable inode instead of trusting
        // a no-op fsync on an inode whose prior writeback error may already have been consumed.
        let raw_bytes = read_bounded_from_file(file, self.max_bytes).map_err(|err| match err {
            LocalStoreError::InvalidInput(_) => {
                LocalStoreError::CapacityExceeded("pending journal exceeds maximum permitted size")
            }
            other => other,
        })?;
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
            &raw_bytes,
            self.max_bytes,
        )?;
        self.mark_pending_durable()?;
        Ok(())
    }

    pub(super) fn read_pending_unlocked(&self) -> Result<Vec<PendingAdvance>, LocalStoreError> {
        let Some(raw) = read_regular_utf8_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
            self.max_bytes,
        )?
        else {
            return Ok(Vec::new());
        };
        parse_pending_journal_lines(&raw)
    }

    pub(super) fn write_pending_compacted_locked(
        &self,
        remaining: &[PendingAdvance],
    ) -> Result<(), LocalStoreError> {
        let mut body = String::new();
        for item in remaining {
            body.push_str(&encode_pending(item));
        }
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
            body.as_bytes(),
            self.max_bytes,
        )?;
        Ok(())
    }

    /// Durably record an unacknowledged pending advance intent without modifying the active floor.
    ///
    /// Replays any in-flight WAL first, rejects uncommittable `0` and out-of-range sequences above
    /// [`munio_contracts::ports::MAX_ADMITTED_FLOOR_EPOCH`] at intake, enforces tenant-wide monotonic sequence numbering
    /// (rejecting `pending.sequence <= current_floor.epoch` with
    /// [`KernelError::TrustFloorDowngrade`]) and bounded single-step advances
    /// (`<= current_floor.epoch + MAX_ANCHORED_EPOCH_ADVANCE`), deduplicates identical pending
    /// intents idempotently (re-establishing file and directory durability whenever prior
    /// durability is unverified), rejects conflicting intents for the same `(tenant_id, sequence)`,
    /// and enforces the per-tenant outstanding-intent quota (`max_pending_intents_per_tenant`,
    /// defaulting to [`super::DEFAULT_MAX_PENDING_INTENTS_PER_TENANT`]) so one tenant cannot exhaust
    /// shared `pending.journal` capacity for other tenants.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::Kernel`] on zero or stale sequence
    /// (`sequence <= current_floor.epoch`, treating an absent active floor as epoch `0`),
    /// [`LocalStoreError::CapacityExceeded`] when the tenant reaches its outstanding-intent quota
    /// or `pending.journal` reaches its byte bound,
    /// [`LocalStoreError::InvalidInput`] on over-ceiling (`> MAX_ADMITTED_FLOOR_EPOCH`),
    /// over-step (`> current + MAX_ANCHORED_EPOCH_ADVANCE`), or conflicting pending intents,
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn record_pending_intent(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<(), LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let current = self.read_verified_floor_unlocked(&pending.tenant_id)?;
        let current_epoch = current.as_ref().map_or(0, |cp| cp.epoch);
        if pending.sequence <= current_epoch {
            return Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: current_epoch,
                candidate: pending.sequence,
            }));
        }
        validate_anchored_epoch_ceiling_and_step(current_epoch, pending.sequence)?;
        let existing = self.read_pending_unlocked()?;
        let active_floors = self.read_all_active_floors_unlocked()?;
        let mut admitted_tenants: BTreeSet<TenantId> = active_floors.keys().cloned().collect();
        let mut exact_match = false;
        let mut pending_sequences_by_tenant: BTreeMap<TenantId, BTreeSet<u64>> = BTreeMap::new();
        let mut tenant_pending_bytes = 0u64;
        for item in &existing {
            let _ = admitted_tenants.insert(item.tenant_id.clone());
            let _ = pending_sequences_by_tenant
                .entry(item.tenant_id.clone())
                .or_default()
                .insert(item.sequence);
            if item.tenant_id == pending.tenant_id {
                tenant_pending_bytes =
                    tenant_pending_bytes.saturating_add(encode_pending(item).len() as u64);
            }
            if item == pending {
                exact_match = true;
                continue;
            }
            if item.tenant_id == pending.tenant_id && item.sequence == pending.sequence {
                return Err(LocalStoreError::InvalidInput(
                    "conflicting pending advance intent for same tenant sequence",
                ));
            }
        }
        if exact_match {
            self.ensure_pending_durable_locked(&existing)?;
            return Ok(());
        }
        if admitted_tenants.len() > self.max_tenants
            || (!admitted_tenants.contains(&pending.tenant_id)
                && admitted_tenants.len() >= self.max_tenants)
        {
            return Err(LocalStoreError::CapacityExceeded(
                "maximum admitted tenant capacity reached",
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
        if pending_sequences_by_tenant
            .get(&pending.tenant_id)
            .map_or(0, BTreeSet::len)
            >= self.max_pending_intents_per_tenant
        {
            return Err(LocalStoreError::CapacityExceeded(
                "tenant exceeded maximum outstanding pending advance intents",
            ));
        }
        let line = encode_pending(pending);
        let was_verified = self.is_pending_durably_verified()?;
        self.invalidate_pending_durability()?;
        let per_tenant_pending_bytes = self.max_bytes / (self.max_tenants as u64);
        if tenant_pending_bytes.saturating_add(line.len() as u64) > per_tenant_pending_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "tenant exceeded reserved pending journal byte capacity",
            ));
        }
        let existing_lmeta = preflight_append_target_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
            line.len() as u64,
            self.max_bytes,
        )?;
        if existing_lmeta.is_none() || was_verified {
            append_line_and_sync_in_verified_dir(
                &self.root,
                &self.root_id,
                PENDING_JOURNAL_FILE,
                &line,
                self.max_bytes,
            )?;
        } else {
            let mut combined = read_regular_file_in_verified_dir(
                &self.root,
                &self.root_id,
                PENDING_JOURNAL_FILE,
                self.max_bytes,
            )?
            .unwrap_or_default();
            combined.extend_from_slice(line.as_bytes());
            let _ = atomic_write_raw_in_verified_dir(
                &self.root,
                &self.root_id,
                PENDING_JOURNAL_FILE,
                &combined,
                self.max_bytes,
            )?;
        }
        self.mark_pending_durable()?;
        Ok(())
    }

    fn archive_and_replace_pending_locked(
        &self,
        existing_raw: &str,
        remaining: &[PendingAdvance],
        removed_entries: usize,
    ) -> Result<PendingIntentWithdrawal, LocalStoreError> {
        if removed_entries == 0 {
            return Ok(PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: remaining.len(),
            });
        }
        let existing_archives =
            list_generation_files_verified(&self.root, &self.root_id, PENDING_JOURNAL_FILE)?;
        let pending_gen =
            max_generation_number_verified(&self.root, &self.root_id, PENDING_JOURNAL_FILE)?.max(
                read_floor_generations_meta(
                    &self.root,
                    &self.root_id,
                    PENDING_GENERATIONS_META_FILE,
                )?,
            );
        if existing_archives.len() >= self.max_pending_generation_archives {
            let _ = self.prune_generation_archives_locked(
                PENDING_JOURNAL_FILE,
                PENDING_GENERATIONS_META_FILE,
                self.max_pending_generation_archives.saturating_sub(1),
            )?;
        }
        let (gen_name, next_gen) = write_next_generation_file_with_floor_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
            pending_gen,
            existing_raw.as_bytes(),
            self.max_bytes,
        )?;
        self.write_floor_generations_meta_locked(PENDING_GENERATIONS_META_FILE, next_gen)?;
        let archived_generation = Some(gen_name);
        self.invalidate_pending_durability()?;
        self.write_pending_compacted_locked(remaining)?;
        self.mark_pending_durable()?;
        Ok(PendingIntentWithdrawal {
            archived_generation,
            removed_entries,
            remaining_entries: remaining.len(),
        })
    }

    /// Explicitly withdraw an abandoned unacknowledged pending advance intent for
    /// `(tenant_id, sequence)` while archiving the pre-withdrawal `pending.journal` verbatim into
    /// an immutable sibling generation file (`pending.journal.gen.<08u>`).
    ///
    /// Replays any in-flight `commit.wal` first so committed transitions are never undermined,
    /// leaves active floor checkpoints and `floors.journal` untouched, rotates oldest
    /// `pending.journal.gen.<08u>` archive(s) automatically if the configured archive retention
    /// limit is reached so cleanup never stalls, and atomically replaces `pending.journal` with
    /// the remaining unresolved intents on a fresh durable inode.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::Kernel`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn withdraw_pending_intent(
        &mut self,
        tenant_id: &TenantId,
        sequence: u64,
    ) -> Result<PendingIntentWithdrawal, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let Some(existing_raw) = read_regular_utf8_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
            self.max_bytes,
        )?
        else {
            return Ok(PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: 0,
            });
        };
        let existing = parse_pending_journal_lines(&existing_raw)?;
        let mut remaining = Vec::with_capacity(existing.len());
        let mut removed_entries = 0usize;
        for item in existing {
            if item.tenant_id == *tenant_id && item.sequence == sequence {
                removed_entries += 1;
            } else {
                remaining.push(item);
            }
        }
        self.archive_and_replace_pending_locked(&existing_raw, &remaining, removed_entries)
    }

    /// Explicitly withdraw an exact unacknowledged [`PendingAdvance`] intent (matching all five
    /// fields: `tenant_id`, `trust_root_id`, `role_id`, `sequence`, and `checkpoint_digest`)
    /// while archiving the pre-withdrawal `pending.journal` verbatim into an immutable sibling
    /// generation file (`pending.journal.gen.<08u>`).
    ///
    /// Fails closed with [`LocalStoreError::InvalidInput`] if a different pending intent occupies
    /// `(pending.tenant_id, pending.sequence)`, ensuring a refused or conflicting caller can never
    /// accidentally remove another pending advance sharing the same sequence slot.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if a non-identical pending intent occupies
    /// `(pending.tenant_id, pending.sequence)`, or [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::Kernel`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn withdraw_exact_pending_intent(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<PendingIntentWithdrawal, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let Some(existing_raw) = read_regular_utf8_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
            self.max_bytes,
        )?
        else {
            return Ok(PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: 0,
            });
        };
        let existing = parse_pending_journal_lines(&existing_raw)?;
        let mut remaining = Vec::with_capacity(existing.len());
        let mut removed_entries = 0usize;
        for item in existing {
            if item == *pending {
                removed_entries += 1;
            } else if item.tenant_id == pending.tenant_id && item.sequence == pending.sequence {
                return Err(LocalStoreError::InvalidInput(
                    "conflicting pending advance intent occupies tenant sequence",
                ));
            } else {
                remaining.push(item);
            }
        }
        self.archive_and_replace_pending_locked(&existing_raw, &remaining, removed_entries)
    }

    /// Reconcile any interrupted `commit.wal` transition, verify durability of any non-empty
    /// `pending.journal` (re-establishing fresh-inode file and directory sync when unverified),
    /// and return all remaining unresolved pending advance intents.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn recover_pending(&self) -> Result<Vec<PendingAdvance>, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let entries = self.read_pending_unlocked()?;
        self.ensure_pending_durable_locked(&entries)?;
        Ok(entries)
    }
}

//! Commit-WAL and record wire codecs plus idempotent two-phase WAL replay.
//!
//! # Invariants
//!
//! - `commit.wal` (`wal-v2`) is the durable commit point for every anchored floor advance.
//! - Replaying a valid `commit.wal` entry under the exclusive store lock converges active per-tenant
//!   `.floor` files, `floors.journal`, and `pending.journal` idempotently regardless of which
//!   intermediate write failed prior to process crash.
//! - All record parsers enforce strict canonical ASCII/LF framing and fail closed on extra fields,
//!   leading/trailing whitespace, non-canonical integers, or malformed digests.

use std::collections::BTreeMap;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{AssertedAnchorCheckpoint, FloorCheckpoint, PendingAdvance};
use munio_kernel::trust::evaluate_trust_floor;

use crate::LocalStoreError;
use crate::staging::{
    append_line_and_sync_in_verified_dir, atomic_write_in_verified_dir,
    atomic_write_raw_in_verified_dir, find_ascii_byte, parse_canonical_u64,
    read_regular_utf8_in_verified_dir, remove_file_in_verified_dir, split_lf_lines,
    stat_entry_exists_nofollow_in_verified_dir, sync_dir_identity, validate_lf_framing_bytes,
};

use super::{
    COMMIT_WAL_FILE, FLOOR_RECORD_VERSION, FLOORS_JOURNAL_FILE, LocalFloorStore,
    MAX_COMMIT_WAL_BYTES, PENDING_JOURNAL_FILE, PENDING_RECORD_VERSION, WAL_ANCHOR_NONE_TAG,
    WAL_ANCHOR_SOME_TAG, WAL_RECORD_VERSION, floor_file_name,
    validate_anchored_epoch_ceiling_and_step,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CommitWalEntry {
    pub(super) pending: PendingAdvance,
    pub(super) anchor: Option<FloorCheckpoint>,
}

fn parse_checkpoint_fields(fields: &[&str]) -> Result<FloorCheckpoint, LocalStoreError> {
    let [tenant_raw, epoch_raw, digest_raw] = *fields else {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected floor record field count",
        ));
    };
    let tenant_id = TenantId::parse(tenant_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid tenant_id"))?;
    let epoch = parse_canonical_u64(epoch_raw, "invalid epoch integer")?;
    let state_digest = Sha512Digest::from_hex(digest_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid sha512 digest"))?;
    Ok(FloorCheckpoint {
        tenant_id,
        epoch,
        state_digest,
    })
}

pub(super) fn encode_checkpoint(cp: &FloorCheckpoint) -> String {
    format!(
        "{FLOOR_RECORD_VERSION}|{}|{}|{}\n",
        cp.tenant_id.as_str(),
        cp.epoch,
        cp.state_digest.to_hex()
    )
}

pub(super) fn decode_checkpoint(line: &str) -> Result<FloorCheckpoint, LocalStoreError> {
    if line.contains('\r') {
        return Err(LocalStoreError::CorruptedRecord(
            "non-canonical carriage return in floor record",
        ));
    }
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let fields: Vec<&str> = trimmed.split('|').collect();
    let Some((&version, rest)) = fields.split_first() else {
        return Err(LocalStoreError::CorruptedRecord("missing version field"));
    };
    if version != FLOOR_RECORD_VERSION {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected floor record version",
        ));
    }
    parse_checkpoint_fields(rest)
}

pub(super) fn encode_pending(pending: &PendingAdvance) -> String {
    format!(
        "{PENDING_RECORD_VERSION}|{}|{}|{}|{}|{}\n",
        pending.tenant_id,
        pending.trust_root_id,
        pending.role_id,
        pending.sequence,
        pending.checkpoint_digest.to_hex()
    )
}

fn parse_pending_fields(fields: &[&str]) -> Result<PendingAdvance, LocalStoreError> {
    let [
        tenant_raw,
        trust_root_raw,
        role_raw,
        sequence_raw,
        digest_raw,
    ] = *fields
    else {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected pending record field count",
        ));
    };
    let tenant_id = TenantId::parse(tenant_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid pending tenant_id"))?;
    let trust_root_id = parse_canonical_u64(trust_root_raw, "invalid pending trust_root_id")?;
    let role_id = parse_canonical_u64(role_raw, "invalid pending role_id")?;
    let sequence = parse_canonical_u64(sequence_raw, "invalid pending sequence")?;
    let checkpoint_digest = Sha512Digest::from_hex(digest_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid pending sha512 digest"))?;
    Ok(PendingAdvance {
        tenant_id,
        trust_root_id,
        role_id,
        sequence,
        checkpoint_digest,
    })
}

pub(super) fn decode_pending(line: &str) -> Result<PendingAdvance, LocalStoreError> {
    if line.contains('\r') {
        return Err(LocalStoreError::CorruptedRecord(
            "non-canonical carriage return in pending record",
        ));
    }
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let fields: Vec<&str> = trimmed.split('|').collect();
    let Some((&version, rest)) = fields.split_first() else {
        return Err(LocalStoreError::CorruptedRecord("missing pending version"));
    };
    if version != PENDING_RECORD_VERSION {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected pending record version",
        ));
    }
    parse_pending_fields(rest)
}

pub(super) fn encode_wal(entry: &CommitWalEntry) -> String {
    match &entry.anchor {
        None => format!(
            "{WAL_RECORD_VERSION}|{}|{}|{}|{}|{}|{WAL_ANCHOR_NONE_TAG}\n",
            entry.pending.tenant_id,
            entry.pending.trust_root_id,
            entry.pending.role_id,
            entry.pending.sequence,
            entry.pending.checkpoint_digest.to_hex()
        ),
        Some(anchor) => format!(
            "{WAL_RECORD_VERSION}|{}|{}|{}|{}|{}|{WAL_ANCHOR_SOME_TAG}|{}|{}|{}\n",
            entry.pending.tenant_id,
            entry.pending.trust_root_id,
            entry.pending.role_id,
            entry.pending.sequence,
            entry.pending.checkpoint_digest.to_hex(),
            anchor.tenant_id.as_str(),
            anchor.epoch,
            anchor.state_digest.to_hex()
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WalFieldRanges {
    NoneAnchor([(usize, usize); 5]),
    SomeAnchor([(usize, usize); 5], [(usize, usize); 3]),
}

pub(super) fn split_wal_field_ranges(bytes: &[u8]) -> Result<WalFieldRanges, LocalStoreError> {
    let Some(line) =
        validate_lf_framing_bytes(bytes, "unterminated or non-canonical commit WAL record")?
    else {
        return Err(LocalStoreError::CorruptedRecord(
            "commit WAL record must contain exactly one line",
        ));
    };
    if find_ascii_byte(line, b'\n').is_some() {
        return Err(LocalStoreError::CorruptedRecord(
            "commit WAL record must contain exactly one line",
        ));
    }
    let version_bytes = WAL_RECORD_VERSION.as_bytes();
    if line.len() <= version_bytes.len()
        || &line[..version_bytes.len()] != version_bytes
        || line[version_bytes.len()] != b'|'
    {
        return Err(LocalStoreError::CorruptedRecord(
            "invalid commit WAL record",
        ));
    }

    let base = version_bytes.len() + 1;
    let mut ranges = [(0usize, 0usize); 9];
    let mut count = 0usize;
    let mut start = base;
    #[expect(
        clippy::needless_range_loop,
        reason = "index loop keeps bounded Kani verification free of slice-iterator pointer overhead"
    )]
    for idx in base..line.len() {
        if line[idx] == b'|' {
            if count + 1 >= ranges.len() {
                return Err(LocalStoreError::CorruptedRecord(
                    "invalid commit WAL record",
                ));
            }
            ranges[count] = (start, idx);
            count += 1;
            start = idx + 1;
        }
    }
    ranges[count] = (start, line.len());
    count += 1;

    let (tag_start, tag_end) = ranges[5];
    let tag = &line[tag_start..tag_end];
    if count == 6 && tag == WAL_ANCHOR_NONE_TAG.as_bytes() {
        Ok(WalFieldRanges::NoneAnchor([
            ranges[0], ranges[1], ranges[2], ranges[3], ranges[4],
        ]))
    } else if count == 9 && tag == WAL_ANCHOR_SOME_TAG.as_bytes() {
        Ok(WalFieldRanges::SomeAnchor(
            [ranges[0], ranges[1], ranges[2], ranges[3], ranges[4]],
            [ranges[6], ranges[7], ranges[8]],
        ))
    } else {
        Err(LocalStoreError::CorruptedRecord(
            "invalid commit WAL record",
        ))
    }
}

pub(super) fn decode_wal(raw: &str) -> Result<CommitWalEntry, LocalStoreError> {
    let slice = |(start, end): (usize, usize)| &raw[start..end];
    match split_wal_field_ranges(raw.as_bytes())? {
        WalFieldRanges::NoneAnchor(p) => {
            let pending_fields = [
                slice(p[0]),
                slice(p[1]),
                slice(p[2]),
                slice(p[3]),
                slice(p[4]),
            ];
            let pending = parse_pending_fields(&pending_fields)?;
            Ok(CommitWalEntry {
                pending,
                anchor: None,
            })
        }
        WalFieldRanges::SomeAnchor(p, a) => {
            let pending_fields = [
                slice(p[0]),
                slice(p[1]),
                slice(p[2]),
                slice(p[3]),
                slice(p[4]),
            ];
            let anchor_fields = [slice(a[0]), slice(a[1]), slice(a[2])];
            let pending = parse_pending_fields(&pending_fields)?;
            let anchor = parse_checkpoint_fields(&anchor_fields)?;
            Ok(CommitWalEntry {
                pending,
                anchor: Some(anchor),
            })
        }
    }
}

pub(super) fn checkpoint_from_pending(pending: &PendingAdvance) -> FloorCheckpoint {
    FloorCheckpoint {
        tenant_id: pending.tenant_id.clone(),
        epoch: pending.sequence,
        state_digest: pending.checkpoint_digest,
    }
}

pub(super) fn parse_floor_journal_lines(
    raw: &str,
) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
    if !raw.is_empty() && !raw.ends_with('\n') {
        return Err(LocalStoreError::TornJournalTail(
            "unterminated trailing line in floor journal",
        ));
    }
    let mut out = Vec::new();
    for line in split_lf_lines(raw, "non-canonical line ending in floor journal")? {
        if line.is_empty() {
            return Err(LocalStoreError::CorruptedRecord(
                "blank line in floor journal",
            ));
        }
        out.push(decode_checkpoint(line)?);
    }
    Ok(out)
}

pub(super) fn parse_pending_journal_lines(
    raw: &str,
) -> Result<Vec<PendingAdvance>, LocalStoreError> {
    if !raw.is_empty() && !raw.ends_with('\n') {
        return Err(LocalStoreError::TornJournalTail(
            "unterminated trailing line in pending journal",
        ));
    }
    let mut out = Vec::new();
    for line in split_lf_lines(raw, "non-canonical line ending in pending journal")? {
        if line.is_empty() {
            return Err(LocalStoreError::CorruptedRecord(
                "blank line in pending journal",
            ));
        }
        out.push(decode_pending(line)?);
    }
    Ok(out)
}

pub(super) fn fold_monotonic_floor_entries(
    latest_by_tenant: &mut BTreeMap<TenantId, FloorCheckpoint>,
    entries: &[FloorCheckpoint],
) -> Result<(), LocalStoreError> {
    for entry in entries {
        if let Some(prev) = latest_by_tenant.get(&entry.tenant_id) {
            match entry.epoch.cmp(&prev.epoch) {
                std::cmp::Ordering::Greater => {
                    let _ = latest_by_tenant.insert(entry.tenant_id.clone(), entry.clone());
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
            let _ = latest_by_tenant.insert(entry.tenant_id.clone(), entry.clone());
        }
    }
    Ok(())
}

pub(super) fn latest_journal_entry_for_tenant(
    journal: &[FloorCheckpoint],
    tenant_id: &TenantId,
) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
    let mut latest: Option<FloorCheckpoint> = None;
    for entry in journal {
        if entry.tenant_id != *tenant_id {
            continue;
        }
        if let Some(prev) = &latest {
            match entry.epoch.cmp(&prev.epoch) {
                std::cmp::Ordering::Greater => {
                    latest = Some(entry.clone());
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
            latest = Some(entry.clone());
        }
    }
    Ok(latest)
}

impl LocalFloorStore {
    pub(super) fn wal_absent_checked(&self) -> Result<bool, LocalStoreError> {
        Ok(!stat_entry_exists_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            COMMIT_WAL_FILE,
        )?)
    }

    pub(super) fn write_floor_journal_atomic_locked(
        &self,
        entries: &[FloorCheckpoint],
    ) -> Result<(), LocalStoreError> {
        let mut body = String::new();
        for entry in entries {
            body.push_str(&encode_checkpoint(entry));
        }
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            FLOORS_JOURNAL_FILE,
            body.as_bytes(),
            self.max_bytes,
        )?;
        Ok(())
    }

    pub(super) fn apply_wal_locked(
        &self,
        wal_entry: &CommitWalEntry,
    ) -> Result<(), LocalStoreError> {
        let target = checkpoint_from_pending(&wal_entry.pending);
        let encoded = encode_checkpoint(&target);

        // 0. Validate `floors.journal` monotonicity and cross-check it against `current` and
        //    `target` BEFORE mutating the active floor file so WAL replay can never regress below
        //    a journaled epoch even if the active floor file was deleted or rewound.
        let journal = self.read_journal_unlocked()?;
        let latest_journal = latest_journal_entry_for_tenant(&journal, &target.tenant_id)?;
        let current = self.read_floor_unlocked(&target.tenant_id)?;

        // 1. Validate admission if the active floor does not yet equal `target`, then
        //    unconditionally rewrite and fsync the active floor file and `floors/` directory so
        //    even previously visible bytes after a failed sync establish fresh-inode durability.
        if current.as_ref() == Some(&target) {
            if let Some(ref latest) = latest_journal {
                if latest.epoch > target.epoch {
                    return Err(LocalStoreError::CorruptedRecord(
                        "floor journal epoch exceeds committed WAL checkpoint",
                    ));
                }
                if latest.epoch == target.epoch && latest.state_digest != target.state_digest {
                    return Err(LocalStoreError::CorruptedRecord(
                        "floor journal diverges from committed WAL checkpoint",
                    ));
                }
            }
        } else {
            if current.as_ref() != latest_journal.as_ref() {
                return Err(LocalStoreError::CorruptedRecord(
                    "active floor file does not match latest floor journal entry",
                ));
            }
            if let Some(ref anchor) = wal_entry.anchor {
                let _ =
                    AssertedAnchorCheckpoint::asserted_verified(anchor.clone()).map_err(|_| {
                        LocalStoreError::InvalidInput(
                            "asserted anchor epoch must be in 1..=MAX_ADMITTED_FLOOR_EPOCH",
                        )
                    })?;
            }
            let _ = evaluate_trust_floor(current.as_ref(), wal_entry.anchor.as_ref(), &target)?;
            validate_anchored_epoch_ceiling_and_step(
                current.as_ref().map_or(0, |cp| cp.epoch),
                target.epoch,
            )?;
        }
        let file_name = floor_file_name(&target.tenant_id);
        let _ = atomic_write_in_verified_dir(
            &self.floors_dir(),
            &self.floors_id,
            &file_name,
            encoded.as_bytes(),
            self.max_bytes,
        )?;

        // 2. Ensure `floors.journal` contains the exact committed transition and is durably
        //    flushed. When the entry is already visible (for example, after an interrupted append
        //    whose fsync failed with EIO), perform a validated atomic rewrite rather than trusting
        //    page-cache visibility or a no-op fsync on the old inode.
        self.invalidate_floor_cache()?;
        if latest_journal.as_ref() == Some(&target) {
            self.write_floor_journal_atomic_locked(&journal)?;
        } else {
            append_line_and_sync_in_verified_dir(
                &self.root,
                &self.root_id,
                FLOORS_JOURNAL_FILE,
                &encoded,
                self.max_bytes,
            )?;
        }
        self.refresh_floor_cache_from_disk_locked()?;

        // 3. Durably compact the resolved intent and any superseded intents (`sequence <= epoch`)
        //    for the committed tenant out of `pending.journal` before deleting `commit.wal`.
        let pending_entries = self.read_pending_unlocked()?;
        let remaining: Vec<PendingAdvance> = pending_entries
            .iter()
            .filter(|item| !(item.tenant_id == target.tenant_id && item.sequence <= target.epoch))
            .cloned()
            .collect();
        let pending_exists = stat_entry_exists_nofollow_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
        )?;
        if pending_exists {
            self.invalidate_pending_durability()?;
            self.write_pending_compacted_locked(&remaining)?;
            self.mark_pending_durable()?;
        }

        // 4. Remove `commit.wal` and flush parent directory entry deletion only after every
        //    preceding durability barrier succeeded.
        remove_file_in_verified_dir(&self.root, &self.root_id, COMMIT_WAL_FILE)?;
        sync_dir_identity(&self.root, &self.root_id)?;
        Ok(())
    }

    pub(super) fn recover_wal_locked(&self) -> Result<(), LocalStoreError> {
        let Some(raw) = read_regular_utf8_in_verified_dir(
            &self.root,
            &self.root_id,
            COMMIT_WAL_FILE,
            MAX_COMMIT_WAL_BYTES,
        )?
        else {
            return Ok(());
        };
        let wal_entry = decode_wal(&raw)?;
        self.apply_wal_locked(&wal_entry)
    }
}

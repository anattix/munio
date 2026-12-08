//! Crash-recoverable, write-ahead-logged local monotonic trust-floor store.
//!
//! Enforces `munio_kernel::trust::evaluate_trust_floor` and
//! `munio_kernel::trust::commit_advance` before persisting any checkpoint. Every floor advance
//! requires a durably recorded pending intent (`pending.journal`) and verified anchor
//! acknowledgement (`AnchorAckState::AssertedVerified`), and commits through a durable
//! write-ahead log (`commit.wal`) under an OS-backed exclusive directory lock so crashes between
//! active-floor publication and `floors.journal` append recover idempotently on reopen.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{FloorCheckpoint, MonotonicFloorStore};
use munio_kernel::KernelError;
use munio_kernel::trust::{
    AdvanceOutcome, AnchorAckState, PendingAdvance, commit_advance, evaluate_trust_floor,
};

use crate::LocalStoreError;
use crate::staging::{
    ExclusiveDirLock, FLOOR_STORE_KIND, MAX_STAGED_FILE_BYTES, append_line_and_sync_bounded,
    atomic_write_and_sync_bounded, atomic_write_raw_unchecked, ensure_dir_durable,
    ensure_store_kind, find_ascii_byte, is_munio_orphan_temp_name, open_regular_file_read,
    parse_canonical_u64, preflight_append_target, prepare_existing_store_for_repair,
    prepare_locked_store_root, quarantine_corrupt_wal_bytes, quarantine_torn_tail_bytes,
    read_bounded_from_file, read_regular_file_bounded, read_regular_utf8_bounded,
    reclaim_orphan_temp_files, split_lf_lines, sync_dir, validate_lf_framing_bytes,
    write_next_generation_file,
};

/// Default maximum number of concurrent distinct pending advance sequences permitted per tenant
/// in `pending.journal`.
///
/// Bounds single-tenant accumulation in the shared `pending.journal` so abandoned intents from
/// one tenant cannot exhaust capacity for other tenants.
pub const DEFAULT_MAX_PENDING_INTENTS_PER_TENANT: usize = 64;

const FLOOR_RECORD_VERSION: &str = "v1";
const PENDING_RECORD_VERSION: &str = "pending-v1";
const WAL_RECORD_VERSION: &str = "wal-v2";
const WAL_ANCHOR_NONE_TAG: &str = "none";
const WAL_ANCHOR_SOME_TAG: &str = "anchor";
const FLOORS_JOURNAL_FILE: &str = "floors.journal";
const PENDING_JOURNAL_FILE: &str = "pending.journal";
const COMMIT_WAL_FILE: &str = "commit.wal";

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommitWalEntry {
    pending: PendingAdvance,
    anchor: Option<FloorCheckpoint>,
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

fn encode_checkpoint(cp: &FloorCheckpoint) -> String {
    format!(
        "{FLOOR_RECORD_VERSION}|{}|{}|{}\n",
        cp.tenant_id.as_str(),
        cp.epoch,
        cp.state_digest.to_hex()
    )
}

fn decode_checkpoint(line: &str) -> Result<FloorCheckpoint, LocalStoreError> {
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

fn encode_pending(pending: &PendingAdvance) -> String {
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

fn decode_pending(line: &str) -> Result<PendingAdvance, LocalStoreError> {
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

fn encode_wal(entry: &CommitWalEntry) -> String {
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
enum WalFieldRanges {
    NoneAnchor([(usize, usize); 5]),
    SomeAnchor([(usize, usize); 5], [(usize, usize); 3]),
}

fn split_wal_field_ranges(bytes: &[u8]) -> Result<WalFieldRanges, LocalStoreError> {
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

fn decode_wal(raw: &str) -> Result<CommitWalEntry, LocalStoreError> {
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

fn checkpoint_from_pending(pending: &PendingAdvance) -> FloorCheckpoint {
    FloorCheckpoint {
        tenant_id: pending.tenant_id.clone(),
        epoch: pending.sequence,
        state_digest: pending.checkpoint_digest,
    }
}

fn floor_file_name(tenant_id: &TenantId) -> String {
    format!("{}.floor", tenant_id.as_str())
}

fn parse_floor_journal_lines(raw: &str) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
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

fn parse_pending_journal_lines(raw: &str) -> Result<Vec<PendingAdvance>, LocalStoreError> {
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

fn latest_journal_entry_for_tenant(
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

fn verify_floors_and_journal_consistent(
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

fn repair_single_journal_tail<T>(
    root: &Path,
    file_name: &str,
    parse_fn: impl FnOnce(&str) -> Result<Vec<T>, LocalStoreError>,
) -> Result<Option<Vec<u8>>, LocalStoreError> {
    let path = root.join(file_name);
    let Some(bytes) = read_regular_file_bounded(&path, MAX_STAGED_FILE_BYTES)? else {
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
    let quarantined = quarantine_torn_tail_bytes(root, file_name, prefix, tail)?;
    Ok(Some(quarantined))
}

#[derive(Debug, Default)]
struct PendingDurability {
    len: Option<u64>,
    #[cfg(unix)]
    file_id: Option<(u64, u64)>,
}

/// Local filesystem implementation of [`MonotonicFloorStore`] with strict anchor-first two-phase
/// commits and crash-safe write-ahead recovery.
///
/// Unanchored direct calls to [`MonotonicFloorStore::compare_and_advance`] fail closed with
/// [`LocalStoreError::UnsupportedOperation`]; callers must persist an intent with
/// [`Self::record_pending_intent`] and commit with [`Self::commit_anchored_advance`].
///
/// # Tenant-Wide Epoch Sequencing
///
/// Active floors are stored per tenant (`floors/<tenant_id>.floor`) in accordance with
/// [`MonotonicFloorStore`]. Sequence numbers (`PendingAdvance::sequence`) therefore share a
/// single strictly monotonic tenant-wide epoch space across all `(trust_root_id, role_id)` pairs
/// for that tenant:
/// - [`Self::record_pending_intent`] rejects any sequence `<= current_floor.epoch` with
///   [`KernelError::TrustFloorDowngrade`], and rejects conflicting pending intents targeting the
///   same `(tenant_id, sequence)`.
/// - Committing a tenant checkpoint at `epoch` automatically purges all pending intents for that
///   tenant whose `sequence <= epoch`.
///
/// # Concurrency and Lock Contention
///
/// Every synchronized method acquires a non-blocking [`ExclusiveDirLock`] and surfaces
/// [`LocalStoreError::LockContended`] when another writer or reader holds the directory lock.
/// Callers must treat [`LocalStoreError::LockContended`] as a retryable error (using bounded
/// backoff or external serialization) and must never interpret lock contention as absence of a
/// persisted floor checkpoint.
#[derive(Debug)]
pub struct LocalFloorStore {
    root: PathBuf,
    max_bytes: u64,
    max_pending_intents_per_tenant: usize,
    pending_durability: Mutex<PendingDurability>,
}

impl Clone for LocalFloorStore {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            max_bytes: self.max_bytes,
            max_pending_intents_per_tenant: self.max_pending_intents_per_tenant,
            pending_durability: Mutex::new(PendingDurability::default()),
        }
    }
}

impl LocalFloorStore {
    /// Open or initialize a local floor store rooted at `root` with explicit file byte and
    /// per-tenant pending-intent capacity bounds.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if either bound is zero, or
    /// [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn open_with_limits(
        root: impl Into<PathBuf>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
    ) -> Result<Self, LocalStoreError> {
        if max_bytes == 0 || max_pending_intents_per_tenant == 0 {
            return Err(LocalStoreError::InvalidInput(
                "floor store capacity bounds must be non-zero",
            ));
        }
        let root = root.into();
        ensure_dir_durable(&root)?;
        let _lock = ExclusiveDirLock::acquire(&root)?;
        prepare_locked_store_root(&root)?;
        ensure_store_kind(
            &root,
            FLOOR_STORE_KIND,
            &["receipts.journal", "receipts.sealed.index"],
        )?;
        let floors_dir = root.join("floors");
        ensure_dir_durable(&floors_dir)?;
        let _ = reclaim_orphan_temp_files(&root)?;
        let _ = reclaim_orphan_temp_files(&floors_dir)?;
        let store = Self {
            root,
            max_bytes,
            max_pending_intents_per_tenant,
            pending_durability: Mutex::new(PendingDurability::default()),
        };
        store.recover_wal_locked()?;
        let journal = store.read_journal_unlocked()?;
        let active_floors = store.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &journal)?;
        let _ = store.read_pending_unlocked()?;
        Ok(store)
    }

    #[cfg(test)]
    fn open_with_max_bytes(
        root: impl Into<PathBuf>,
        max_bytes: u64,
    ) -> Result<Self, LocalStoreError> {
        Self::open_with_limits(root, max_bytes, DEFAULT_MAX_PENDING_INTENTS_PER_TENANT)
    }

    /// Open or initialize a local floor store rooted at `root`.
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

    /// Return the root directory of this floor store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn floors_dir(&self) -> PathBuf {
        self.root.join("floors")
    }

    fn journal_path(&self) -> PathBuf {
        self.root.join(FLOORS_JOURNAL_FILE)
    }

    fn pending_journal_path(&self) -> PathBuf {
        self.root.join(PENDING_JOURNAL_FILE)
    }

    fn wal_path(&self) -> PathBuf {
        self.root.join(COMMIT_WAL_FILE)
    }

    fn lock_pending_durability(&self) -> std::sync::MutexGuard<'_, PendingDurability> {
        self.pending_durability
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn invalidate_pending_durability(&self) {
        let mut dur = self.lock_pending_durability();
        dur.len = None;
        #[cfg(unix)]
        {
            dur.file_id = None;
        }
    }

    fn mark_pending_durable(&self) -> Result<(), LocalStoreError> {
        let meta = fs::symlink_metadata(self.pending_journal_path())?;
        let mut dur = self.lock_pending_durability();
        dur.len = Some(meta.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            dur.file_id = Some((meta.dev(), meta.ino()));
        }
        Ok(())
    }

    fn is_pending_durably_verified(&self) -> Result<bool, LocalStoreError> {
        let dur = self.lock_pending_durability();
        let Some(expected_len) = dur.len else {
            return Ok(false);
        };
        let meta = match fs::symlink_metadata(self.pending_journal_path()) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(LocalStoreError::Io(err)),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if dur.file_id != Some((meta.dev(), meta.ino())) {
                return Ok(false);
            }
        }
        Ok(meta.len() == expected_len)
    }

    fn ensure_pending_durable_locked(
        &self,
        entries: &[PendingAdvance],
    ) -> Result<(), LocalStoreError> {
        if entries.is_empty() || self.is_pending_durably_verified()? {
            return Ok(());
        }
        self.invalidate_pending_durability();
        let pending_path = self.pending_journal_path();
        let Some((file, _fmeta)) = open_regular_file_read(&pending_path)? else {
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
        let _ = atomic_write_raw_unchecked(
            &self.root,
            PENDING_JOURNAL_FILE,
            &raw_bytes,
            self.max_bytes,
        )?;
        self.mark_pending_durable()?;
        Ok(())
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
        let path = self.floors_dir().join(floor_file_name(tenant_id));
        let Some(raw) = read_regular_utf8_bounded(&path, self.max_bytes)? else {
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
        let entries = match fs::read_dir(&floors_dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => return Err(LocalStoreError::Io(err)),
        };
        let mut active = BTreeMap::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                return Err(LocalStoreError::CorruptedRecord(
                    "non-utf8 entry in floors directory",
                ));
            };
            if is_munio_orphan_temp_name(name_str) {
                continue;
            }
            let Some(stem) = name_str.strip_suffix(".floor") else {
                return Err(LocalStoreError::CorruptedRecord(
                    "unexpected file in floors directory",
                ));
            };
            let tenant_id = TenantId::parse(stem).map_err(|_| {
                LocalStoreError::CorruptedRecord("invalid tenant_id in floor filename")
            })?;
            let Some(checkpoint) = self.read_floor_unlocked(&tenant_id)? else {
                return Err(LocalStoreError::CorruptedRecord(
                    "active floor file disappeared during locked scan",
                ));
            };
            let _ = active.insert(tenant_id, checkpoint);
        }
        Ok(active)
    }

    fn read_journal_unlocked(&self) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
        let Some(raw) = read_regular_utf8_bounded(&self.journal_path(), self.max_bytes)? else {
            return Ok(Vec::new());
        };
        parse_floor_journal_lines(&raw)
    }

    fn read_pending_unlocked(&self) -> Result<Vec<PendingAdvance>, LocalStoreError> {
        let Some(raw) = read_regular_utf8_bounded(&self.pending_journal_path(), self.max_bytes)?
        else {
            return Ok(Vec::new());
        };
        parse_pending_journal_lines(&raw)
    }

    fn write_pending_compacted_locked(
        &self,
        remaining: &[PendingAdvance],
    ) -> Result<(), LocalStoreError> {
        let mut body = String::new();
        for item in remaining {
            body.push_str(&encode_pending(item));
        }
        let _ = atomic_write_raw_unchecked(
            &self.root,
            PENDING_JOURNAL_FILE,
            body.as_bytes(),
            self.max_bytes,
        )?;
        Ok(())
    }

    fn write_floor_journal_atomic_locked(
        &self,
        entries: &[FloorCheckpoint],
    ) -> Result<(), LocalStoreError> {
        let mut body = String::new();
        for entry in entries {
            body.push_str(&encode_checkpoint(entry));
        }
        let _ = atomic_write_raw_unchecked(
            &self.root,
            FLOORS_JOURNAL_FILE,
            body.as_bytes(),
            self.max_bytes,
        )?;
        Ok(())
    }

    fn apply_wal_locked(&self, wal_entry: &CommitWalEntry) -> Result<(), LocalStoreError> {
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
            let _ = evaluate_trust_floor(current.as_ref(), wal_entry.anchor.as_ref(), &target)?;
        }
        let file_name = floor_file_name(&target.tenant_id);
        let _ = atomic_write_and_sync_bounded(
            &self.floors_dir(),
            &file_name,
            encoded.as_bytes(),
            self.max_bytes,
        )?;

        // 2. Ensure `floors.journal` contains the exact committed transition and is durably
        //    flushed. When the entry is already visible (for example, after an interrupted append
        //    whose fsync failed with EIO), perform a validated atomic rewrite rather than trusting
        //    page-cache visibility or a no-op fsync on the old inode.
        if latest_journal.as_ref() == Some(&target) {
            self.write_floor_journal_atomic_locked(&journal)?;
        } else {
            append_line_and_sync_bounded(&self.journal_path(), &encoded, self.max_bytes)?;
        }

        // 3. Durably compact the resolved intent and any superseded intents (`sequence <= epoch`)
        //    for the committed tenant out of `pending.journal` before deleting `commit.wal`.
        let pending_entries = self.read_pending_unlocked()?;
        let remaining: Vec<PendingAdvance> = pending_entries
            .iter()
            .filter(|item| !(item.tenant_id == target.tenant_id && item.sequence <= target.epoch))
            .cloned()
            .collect();
        if self.pending_journal_path().exists() {
            self.invalidate_pending_durability();
            self.write_pending_compacted_locked(&remaining)?;
            self.mark_pending_durable()?;
        }

        // 4. Remove `commit.wal` and flush parent directory entry deletion only after every
        //    preceding durability barrier succeeded.
        fs::remove_file(self.wal_path())?;
        sync_dir(&self.root)?;
        Ok(())
    }

    fn recover_wal_locked(&self) -> Result<(), LocalStoreError> {
        let Some(raw) = read_regular_utf8_bounded(&self.wal_path(), self.max_bytes)? else {
            return Ok(());
        };
        let wal_entry = decode_wal(&raw)?;
        self.apply_wal_locked(&wal_entry)
    }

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
    pub fn repair_torn_journal_tail(
        root: impl AsRef<Path>,
    ) -> Result<FloorJournalRepair, LocalStoreError> {
        let root = root.as_ref().to_path_buf();
        let _lock = prepare_existing_store_for_repair(&root, FLOOR_STORE_KIND)?;
        let floors_torn_bytes =
            repair_single_journal_tail(&root, FLOORS_JOURNAL_FILE, parse_floor_journal_lines)?;
        let pending_torn_bytes =
            repair_single_journal_tail(&root, PENDING_JOURNAL_FILE, parse_pending_journal_lines)?;
        let store = Self {
            root,
            max_bytes: MAX_STAGED_FILE_BYTES,
            max_pending_intents_per_tenant: DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            pending_durability: Mutex::new(PendingDurability::default()),
        };
        store.recover_wal_locked()?;
        Ok(FloorJournalRepair {
            floors_torn_bytes,
            pending_torn_bytes,
        })
    }

    /// Explicitly quarantine an undecodable `commit.wal` file after verifying that `floors/`,
    /// `floors.journal`, and `pending.journal` parse cleanly and remain mutually consistent.
    ///
    /// Returns `Ok(None)` when `commit.wal` is absent, or `Ok(Some(corrupt_bytes))` after copying
    /// the undecodable WAL bytes to a durable `commit.wal.corrupt.<pid>.<seq>` quarantine file,
    /// removing `commit.wal`, and syncing the store directory.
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
        let root = root.as_ref().to_path_buf();
        let _lock = prepare_existing_store_for_repair(&root, FLOOR_STORE_KIND)?;
        let wal_path = root.join(COMMIT_WAL_FILE);
        let Some(raw_bytes) = read_regular_file_bounded(&wal_path, MAX_STAGED_FILE_BYTES)? else {
            return Ok(None);
        };
        if let Ok(text) = std::str::from_utf8(&raw_bytes)
            && decode_wal(text).is_ok()
        {
            return Err(LocalStoreError::InvalidInput(
                "commit.wal is decodable; recover via open instead of corrupt-WAL quarantine",
            ));
        }

        let store = Self {
            root: root.clone(),
            max_bytes: MAX_STAGED_FILE_BYTES,
            max_pending_intents_per_tenant: DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            pending_durability: Mutex::new(PendingDurability::default()),
        };
        let journal = store.read_journal_unlocked()?;
        let _ = store.read_pending_unlocked()?;
        let active_floors = store.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &journal)?;

        let _ = quarantine_corrupt_wal_bytes(&root, COMMIT_WAL_FILE, &raw_bytes)?;
        fs::remove_file(&wal_path)?;
        sync_dir(&root)?;
        Ok(Some(raw_bytes))
    }

    /// Compact `floors.journal` under the exclusive store lock while preserving full history in an
    /// immutable sibling generation archive (`floors.journal.gen.<08u>`).
    ///
    /// Replays any in-flight `commit.wal` first, validates consistency between all active
    /// `floors/<tenant_id>.floor` files and `floors.journal`, writes the prior journal bytes to a
    /// newly allocated `create_new` generation archive, and atomically replaces `floors.journal`
    /// with a deterministic snapshot containing the latest active floor checkpoint per tenant.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::Kernel`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn compact_floor_journal(&mut self) -> Result<FloorJournalCompaction, LocalStoreError> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        self.recover_wal_locked()?;
        let existing_raw =
            read_regular_utf8_bounded(&self.journal_path(), self.max_bytes)?.unwrap_or_default();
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

        let archived_generation = Some(write_next_generation_file(
            &self.root,
            FLOORS_JOURNAL_FILE,
            existing_raw.as_bytes(),
            self.max_bytes,
        )?);
        self.write_floor_journal_atomic_locked(&retained)?;
        Ok(FloorJournalCompaction {
            archived_generation,
            previous_entries,
            retained_entries,
        })
    }

    /// Durably record an unacknowledged pending advance intent without modifying the active floor.
    ///
    /// Replays any in-flight WAL first, enforces tenant-wide monotonic sequence numbering
    /// (rejecting `pending.sequence <= current_floor.epoch` with
    /// [`KernelError::TrustFloorDowngrade`]), deduplicates identical pending intents idempotently
    /// (re-establishing file and directory durability whenever prior durability is unverified),
    /// rejects conflicting intents for the same `(tenant_id, sequence)`, and enforces the
    /// per-tenant outstanding-intent quota (`max_pending_intents_per_tenant`, defaulting to
    /// [`DEFAULT_MAX_PENDING_INTENTS_PER_TENANT`]) so one tenant cannot exhaust shared
    /// `pending.journal` capacity for other tenants.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::Kernel`] on stale sequence (`sequence <= current_floor.epoch`),
    /// [`LocalStoreError::CapacityExceeded`] when the tenant reaches its outstanding-intent quota
    /// or `pending.journal` reaches its byte bound,
    /// [`LocalStoreError::InvalidInput`] on conflicting pending intent,
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn record_pending_intent(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<(), LocalStoreError> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        self.recover_wal_locked()?;
        if let Some(current) = self.read_verified_floor_unlocked(&pending.tenant_id)?
            && pending.sequence <= current.epoch
        {
            return Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: current.epoch,
                candidate: pending.sequence,
            }));
        }
        let existing = self.read_pending_unlocked()?;
        let mut exact_match = false;
        let mut tenant_distinct_sequences = BTreeSet::new();
        for item in &existing {
            if item.tenant_id == pending.tenant_id {
                let _ = tenant_distinct_sequences.insert(item.sequence);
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
        if tenant_distinct_sequences.len() >= self.max_pending_intents_per_tenant {
            return Err(LocalStoreError::CapacityExceeded(
                "tenant exceeded maximum outstanding pending advance intents",
            ));
        }
        let was_verified = self.is_pending_durably_verified()?;
        let line = encode_pending(pending);
        self.invalidate_pending_durability();
        let existing_lmeta = preflight_append_target(
            &self.pending_journal_path(),
            line.len() as u64,
            self.max_bytes,
        )?;
        if existing_lmeta.is_none() || was_verified {
            append_line_and_sync_bounded(&self.pending_journal_path(), &line, self.max_bytes)?;
        } else {
            let mut combined =
                read_regular_file_bounded(&self.pending_journal_path(), self.max_bytes)?
                    .unwrap_or_default();
            combined.extend_from_slice(line.as_bytes());
            let _ = atomic_write_raw_unchecked(
                &self.root,
                PENDING_JOURNAL_FILE,
                &combined,
                self.max_bytes,
            )?;
        }
        self.mark_pending_durable()?;
        Ok(())
    }

    /// Explicitly withdraw an abandoned unacknowledged pending advance intent for
    /// `(tenant_id, sequence)` while archiving the pre-withdrawal `pending.journal` verbatim into
    /// an immutable sibling generation file (`pending.journal.gen.<08u>`).
    ///
    /// Replays any in-flight `commit.wal` first so committed transitions are never undermined,
    /// leaves active floor checkpoints and `floors.journal` untouched, and atomically replaces
    /// `pending.journal` with the remaining unresolved intents on a fresh durable inode.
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
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        self.recover_wal_locked()?;
        let Some(existing_raw) =
            read_regular_utf8_bounded(&self.pending_journal_path(), self.max_bytes)?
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
        if removed_entries == 0 {
            return Ok(PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: remaining.len(),
            });
        }
        let archived_generation = Some(write_next_generation_file(
            &self.root,
            PENDING_JOURNAL_FILE,
            existing_raw.as_bytes(),
            self.max_bytes,
        )?);
        self.invalidate_pending_durability();
        self.write_pending_compacted_locked(&remaining)?;
        self.mark_pending_durable()?;
        Ok(PendingIntentWithdrawal {
            archived_generation,
            removed_entries,
            remaining_entries: remaining.len(),
        })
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
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        self.recover_wal_locked()?;
        let entries = self.read_pending_unlocked()?;
        self.ensure_pending_durable_locked(&entries)?;
        Ok(entries)
    }

    /// Execute an anchor-first two-phase floor commit backed by a durable write-ahead log.
    ///
    /// Commits `next` to disk if and only if:
    /// 1. `next` matches `pending` (`tenant_id`, `epoch == sequence`, `state_digest`).
    /// 2. `munio_kernel::trust::commit_advance(pending, ack)` yields [`AdvanceOutcome::Committed`].
    /// 3. A matching unresolved pending intent exists in `pending.journal`.
    /// 4. `floors.journal` passes pre-append integrity and capacity validation.
    /// 5. `munio_kernel::trust::evaluate_trust_floor(current, anchor, &next)` admits the advance.
    ///
    /// Writes `commit.wal` atomically before updating the active floor or `floors.journal`, then
    /// purges all resolved or superseded intents (`sequence <= next.epoch`) for `next.tenant_id`
    /// out of `pending.journal` and removes `commit.wal`.
    ///
    /// # Anchor Freshness Policy
    ///
    /// - `ack` MUST always be [`AnchorAckState::AssertedVerified`] matching every coordinate and
    ///   digest of `pending`; passing `anchor: None` never bypasses acknowledgement validation or
    ///   local monotonic successor admission.
    /// - Passing `anchor: Some(latest)` additionally enforces freshness against an independently
    ///   obtained latest external anchor checkpoint (`AnchorEpochAhead` and `AnchorDigestMismatch`
    ///   checks in [`evaluate_trust_floor`]).
    /// - Passing `anchor: None` omits that external latest-checkpoint comparison and is valid only
    ///   when no external latest checkpoint is consulted (for example, offline local succession
    ///   from a single acknowledged transition). Callers whose policy requires rejecting stale
    ///   acknowledgements when an external anchor has moved ahead MUST fetch and validate the
    ///   latest external checkpoint explicitly rather than deriving it from an old acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::AnchorNotCommitted`], [`LocalStoreError::PendingIntentRequired`],
    /// [`LocalStoreError::Kernel`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn commit_anchored_advance(
        &mut self,
        pending: &PendingAdvance,
        ack: &AnchorAckState,
        next: FloorCheckpoint,
        anchor: Option<&FloorCheckpoint>,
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

        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        self.recover_wal_locked()?;

        let current = self.read_verified_floor_unlocked(&next.tenant_id)?;
        let pending_entries = self.read_pending_unlocked()?;
        if !pending_entries.iter().any(|item| item == pending) {
            return Err(LocalStoreError::PendingIntentRequired);
        }
        let encoded = encode_checkpoint(&next);
        let _ =
            preflight_append_target(&self.journal_path(), encoded.len() as u64, self.max_bytes)?;

        let _ = evaluate_trust_floor(current.as_ref(), anchor, &next)?;

        let wal_entry = CommitWalEntry {
            pending: pending.clone(),
            anchor: anchor.cloned(),
        };
        let wal_encoded = encode_wal(&wal_entry);
        let _ = atomic_write_raw_unchecked(
            &self.root,
            COMMIT_WAL_FILE,
            wal_encoded.as_bytes(),
            self.max_bytes,
        )?;
        self.apply_wal_locked(&wal_entry)
    }

    /// Read and validate all committed floor transitions from the append-only journal.
    ///
    /// Completes any interrupted `commit.wal` transition under lock before reading so callers
    /// observe crash-reconciled history.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::InvalidInput`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn read_journal(&self) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        self.recover_wal_locked()?;
        let journal = self.read_journal_unlocked()?;
        let active_floors = self.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &journal)?;
        Ok(journal)
    }
}

impl MonotonicFloorStore for LocalFloorStore {
    type Error = LocalStoreError;

    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        self.recover_wal_locked()?;
        self.read_verified_floor_unlocked(tenant_id)
    }

    fn compare_and_advance(&mut self, _next: FloorCheckpoint) -> Result<(), Self::Error> {
        Err(LocalStoreError::UnsupportedOperation(
            "unanchored compare_and_advance is disabled; use record_pending_intent and commit_anchored_advance",
        ))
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
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    use munio_kernel::KernelError;
    use munio_kernel::trust::AnchorAckRecord;

    use super::*;
    use crate::staging::{append_line_and_sync, fault_injection};
    use crate::{DurableReceiptJournal, LocalStagingStore};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("munio-store-local-{label}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn sample_tenant(suffix: &str) -> Result<TenantId, LocalStoreError> {
        TenantId::parse(&format!("11111111-2222-3333-4444-5555555555{suffix}"))
            .map_err(|_| LocalStoreError::InvalidInput("test tenant"))
    }

    fn digest(byte: u8) -> Sha512Digest {
        Sha512Digest::from_bytes([byte; 64])
    }

    fn make_pending_and_ack(
        tenant: &TenantId,
        seq: u64,
        byte: u8,
    ) -> (PendingAdvance, AnchorAckState, FloorCheckpoint) {
        let d = digest(byte);
        let pending = PendingAdvance {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: seq,
            checkpoint_digest: d,
        };
        let ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: seq,
            checkpoint_digest: d,
        });
        let cp = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: seq,
            state_digest: d,
        };
        (pending, ack, cp)
    }

    #[test]
    fn anchored_commits_enforce_monotonicity_pending_intent_and_fail_closed_unanchored_advance()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-monotonic");
        let tenant = sample_tenant("01")?;
        let mut store = LocalFloorStore::open(&dir)?;
        assert_eq!(store.root(), dir.as_path());
        assert_eq!(store.current_floor(&tenant)?, None);
        assert!(store.read_journal()?.is_empty());
        assert!(store.recover_pending()?.is_empty());

        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);

        // Unanchored MonotonicFloorStore::compare_and_advance fails closed with UnsupportedOperation.
        assert!(matches!(
            store.compare_and_advance(cp1.clone()),
            Err(LocalStoreError::UnsupportedOperation(_))
        ));
        // Commit without durable pending intent fails closed with PendingIntentRequired.
        assert!(matches!(
            store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&cp1)),
            Err(LocalStoreError::PendingIntentRequired)
        ));
        assert_eq!(store.current_floor(&tenant)?, None);

        // Record pending intent idempotently and reject conflicting digest for same sequence.
        store.record_pending_intent(&p1)?;
        store.record_pending_intent(&p1)?;
        assert_eq!(store.recover_pending()?, vec![p1.clone()]);
        let conflict_pending = PendingAdvance {
            checkpoint_digest: digest(0x99),
            ..p1.clone()
        };
        assert!(matches!(
            store.record_pending_intent(&conflict_pending),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Commit epoch 1 and verify pending intent is compacted cleanly.
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&cp1))?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp1.clone()));
        assert!(store.recover_pending()?.is_empty());
        assert!(!dir.join(COMMIT_WAL_FILE).exists());

        // Equal-epoch replay and downgrade are rejected fail-closed at `record_pending_intent`
        // (tenant-wide monotonic epoch rule), and non-contiguous epoch jumps are rejected on commit.
        assert!(matches!(
            store.record_pending_intent(&p1),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 1
            }))
        ));
        let (p0, ack0, cp0) = make_pending_and_ack(&tenant, 0, 0x00);
        assert!(matches!(
            store.record_pending_intent(&p0),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 0
            }))
        ));
        // Even if a stale intent was recorded prior to a floor advance, `commit_anchored_advance`
        // still enforces kernel monotonicity fail-closed.
        append_line_and_sync(&dir.join(PENDING_JOURNAL_FILE), &encode_pending(&p0))?;
        assert!(matches!(
            store.commit_anchored_advance(&p0, &ack0, cp0, None),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 0
            }))
        ));
        fs::write(dir.join(PENDING_JOURNAL_FILE), "")?;
        let (p3, ack3, cp3) = make_pending_and_ack(&tenant, 3, 0x33);
        store.record_pending_intent(&p3)?;
        assert!(matches!(
            store.commit_anchored_advance(&p3, &ack3, cp3, None),
            Err(LocalStoreError::Kernel(
                KernelError::EpochJumpNotPermitted {
                    expected: 2,
                    candidate: 3
                }
            ))
        ));

        let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&cp2))?;

        let reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.current_floor(&tenant)?, Some(cp2.clone()));
        assert_eq!(reopened.read_journal()?, vec![cp1, cp2]);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn anchored_two_phase_commit_validates_ack_and_pending_coordinates()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("anchored-commit");
        let tenant = sample_tenant("02")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let (pending, ack, cp1) = make_pending_and_ack(&tenant, 1, 0xAA);
        store.record_pending_intent(&pending)?;
        assert_eq!(store.current_floor(&tenant)?, None);

        assert!(matches!(
            store.commit_anchored_advance(&pending, &AnchorAckState::Absent, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Pending))
        ));
        assert!(matches!(
            store.commit_anchored_advance(&pending, &AnchorAckState::Uncertain, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Unknown))
        ));
        let conflict_ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: digest(0xBB),
        });
        assert!(matches!(
            store.commit_anchored_advance(&pending, &conflict_ack, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(
                AdvanceOutcome::Conflict
            ))
        ));
        let mismatch_ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 2,
            sequence: 1,
            checkpoint_digest: digest(0xAA),
        });
        assert!(matches!(
            store.commit_anchored_advance(&pending, &mismatch_ack, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(
                AdvanceOutcome::Mismatch
            ))
        ));
        let ahead_anchor = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 2,
            state_digest: digest(0xCC),
        };
        assert!(matches!(
            store.commit_anchored_advance(&pending, &ack, cp1.clone(), Some(&ahead_anchor)),
            Err(LocalStoreError::Kernel(KernelError::AnchorEpochAhead {
                anchor: 2,
                candidate: 1
            }))
        ));
        let other_tenant = sample_tenant("99")?;
        for mismatched in [
            FloorCheckpoint {
                tenant_id: other_tenant,
                epoch: 1,
                state_digest: digest(0xAA),
            },
            FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: 2,
                state_digest: digest(0xAA),
            },
            FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: 1,
                state_digest: digest(0xBB),
            },
        ] {
            assert!(matches!(
                store.commit_anchored_advance(&pending, &ack, mismatched, None),
                Err(LocalStoreError::InvalidInput(_))
            ));
        }
        assert_eq!(store.current_floor(&tenant)?, None);

        store.commit_anchored_advance(&pending, &ack, cp1.clone(), Some(&cp1))?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp1));
        assert!(store.recover_pending()?.is_empty());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    fn wal_entry(pending: &PendingAdvance, anchor: Option<&FloorCheckpoint>) -> CommitWalEntry {
        CommitWalEntry {
            pending: pending.clone(),
            anchor: anchor.cloned(),
        }
    }

    #[test]
    fn wal_recovery_reconciles_all_mid_commit_crash_points_and_torn_journal_tail()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("wal-recovery");
        let tenant = sample_tenant("0c")?;
        let mut store = LocalFloorStore::open(&dir)?;

        // Crash point 1: `commit.wal` persisted before active floor or journal written.
        let (p1, _, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        store.record_pending_intent(&p1)?;
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p1, None)))?;
        let reopened1 = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened1.current_floor(&tenant)?, Some(cp1.clone()));
        assert_eq!(reopened1.read_journal()?, vec![cp1.clone()]);
        assert!(reopened1.recover_pending()?.is_empty());
        assert!(!dir.join(COMMIT_WAL_FILE).exists());

        // Crash point 2: active floor updated to epoch 2, crash BEFORE `floors.journal` append.
        let (p2, _, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
        store.record_pending_intent(&p2)?;
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p2, None)))?;
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp2),
        )?;
        // Reading floor or reopening completes journal append and compacts pending idempotently.
        assert_eq!(store.current_floor(&tenant)?, Some(cp2.clone()));
        assert_eq!(store.read_journal()?, vec![cp1.clone(), cp2.clone()]);
        assert!(store.recover_pending()?.is_empty());
        assert!(!dir.join(COMMIT_WAL_FILE).exists());

        // Crash point 3: floor AND journal updated for epoch 3, crash BEFORE pending compaction/WAL delete.
        let (p3, _, cp3) = make_pending_and_ack(&tenant, 3, 0x33);
        store.record_pending_intent(&p3)?;
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p3, None)))?;
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp3),
        )?;
        append_line_and_sync(&dir.join(FLOORS_JOURNAL_FILE), &encode_checkpoint(&cp3))?;
        let reopened3 = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened3.current_floor(&tenant)?, Some(cp3.clone()));
        // Must NOT duplicate cp3 in `floors.journal`.
        assert_eq!(
            reopened3.read_journal()?,
            vec![cp1.clone(), cp2.clone(), cp3.clone()]
        );
        assert!(reopened3.recover_pending()?.is_empty());

        // Crash point 4: epoch 4 active floor written, `floors.journal` has a torn partial line
        // appended before crash -> open fails closed with `TornJournalTail`; explicit repair
        // quarantines torn bytes and replays `commit.wal` cleanly.
        let (p4, _, cp4) = make_pending_and_ack(&tenant, 4, 0x44);
        store.record_pending_intent(&p4)?;
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p4, None)))?;
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp4),
        )?;
        let partial_tail = "v1|11111111-2222-3333-4444-55555555550c|4|truncated";
        append_line_and_sync(&dir.join(FLOORS_JOURNAL_FILE), partial_tail)?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::TornJournalTail(_))
        ));
        let repair = LocalFloorStore::repair_torn_journal_tail(&dir)?;
        assert_eq!(
            repair,
            FloorJournalRepair {
                floors_torn_bytes: Some(partial_tail.as_bytes().to_vec()),
                pending_torn_bytes: None,
            }
        );
        // Repairing again when clean is a no-op returning None for both journals.
        assert_eq!(
            LocalFloorStore::repair_torn_journal_tail(&dir)?,
            FloorJournalRepair {
                floors_torn_bytes: None,
                pending_torn_bytes: None,
            }
        );

        let reopened4 = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened4.current_floor(&tenant)?, Some(cp4.clone()));
        assert_eq!(reopened4.read_journal()?, vec![cp1, cp2, cp3, cp4]);
        assert!(reopened4.recover_pending()?.is_empty());

        // Verify torn tail quarantine artifact was preserved on disk.
        let mut found_quarantine = false;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("floors.journal.torn.") {
                assert_eq!(fs::read(entry.path())?, partial_tail.as_bytes());
                found_quarantine = true;
            }
        }
        assert!(found_quarantine);

        // Torn `pending.journal` tail is also quarantined and recovered without losing committed state.
        let torn_pending = "pending-v1|11111111-2222-3333-4444-55555555550c|1|1|5|partial";
        append_line_and_sync(&dir.join(PENDING_JOURNAL_FILE), torn_pending)?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::TornJournalTail(_))
        ));
        let repair_pending = LocalFloorStore::repair_torn_journal_tail(&dir)?;
        assert_eq!(
            repair_pending,
            FloorJournalRepair {
                floors_torn_bytes: None,
                pending_torn_bytes: Some(torn_pending.as_bytes().to_vec()),
            }
        );
        assert!(LocalFloorStore::open(&dir)?.recover_pending()?.is_empty());

        // Legacy `wal-v1` records are rejected fail-closed as corrupted WAL records, and a
        // tampered anchorless `wal-v2|...|none` skipping an epoch (4 -> 6) fails closed via
        // kernel monotonicity.
        let (p6, _, _) = make_pending_and_ack(&tenant, 6, 0x66);
        let legacy_v1 = format!(
            "wal-v1|{}|{}|{}|{}|{}\n",
            p6.tenant_id.as_str(),
            p6.trust_root_id,
            p6.role_id,
            p6.sequence,
            p6.checkpoint_digest.to_hex()
        );
        fs::write(dir.join(COMMIT_WAL_FILE), legacy_v1)?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p6, None)))?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::Kernel(
                KernelError::EpochJumpNotPermitted {
                    expected: 5,
                    candidate: 6
                }
            ))
        ));
        fs::remove_file(dir.join(COMMIT_WAL_FILE))?;

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn anchored_recovery_and_advance_from_absent_or_lagging_floor_and_wal_replay()
    -> Result<(), LocalStoreError> {
        let tenant = sample_tenant("0d")?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        let (_, _, cp4) = make_pending_and_ack(&tenant, 4, 0x44);
        let (p5, ack5, cp5) = make_pending_and_ack(&tenant, 5, 0x55);

        // Scenarios: (label, seed_epoch_1, anchor_checkpoint, expected_journal)
        let scenarios: [(&str, bool, &FloorCheckpoint); 4] = [
            ("absent-exact-anchor", false, &cp5),
            ("absent-anchor-successor", false, &cp4),
            ("lagging-exact-anchor", true, &cp5),
            ("lagging-anchor-successor", true, &cp4),
        ];

        for (label, seed_first, anchor) in scenarios {
            // 1. Live `commit_anchored_advance` path.
            let dir = temp_dir(&format!("live-{label}"));
            let mut store = LocalFloorStore::open(&dir)?;
            let mut expected_journal = Vec::new();
            if seed_first {
                store.record_pending_intent(&p1)?;
                store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&cp1))?;
                expected_journal.push(cp1.clone());
            }
            store.record_pending_intent(&p5)?;
            store.commit_anchored_advance(&p5, &ack5, cp5.clone(), Some(anchor))?;
            expected_journal.push(cp5.clone());

            assert_eq!(store.current_floor(&tenant)?, Some(cp5.clone()));
            assert_eq!(store.read_journal()?, expected_journal);
            assert!(store.recover_pending()?.is_empty());
            assert!(!dir.join(COMMIT_WAL_FILE).exists());
            let reopened = LocalFloorStore::open(&dir)?;
            assert_eq!(reopened.current_floor(&tenant)?, Some(cp5.clone()));
            assert_eq!(reopened.read_journal()?, expected_journal);
            let _ = fs::remove_dir_all(&dir);

            // 2. Crash immediately after durable `commit.wal` write (before active floor update).
            let crash_dir = temp_dir(&format!("crash-{label}"));
            let mut crash_store = LocalFloorStore::open(&crash_dir)?;
            if seed_first {
                crash_store.record_pending_intent(&p1)?;
                crash_store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&cp1))?;
            }
            crash_store.record_pending_intent(&p5)?;
            fs::write(
                crash_dir.join(COMMIT_WAL_FILE),
                encode_wal(&wal_entry(&p5, Some(anchor))),
            )?;
            drop(crash_store);

            let recovered = LocalFloorStore::open(&crash_dir)?;
            assert_eq!(recovered.current_floor(&tenant)?, Some(cp5.clone()));
            assert_eq!(recovered.read_journal()?, expected_journal);
            assert!(recovered.recover_pending()?.is_empty());
            assert!(!crash_dir.join(COMMIT_WAL_FILE).exists());
            // Reopening again after recovery stays clean and consistent.
            let reopened_after = LocalFloorStore::open(&crash_dir)?;
            assert_eq!(reopened_after.current_floor(&tenant)?, Some(cp5.clone()));
            assert_eq!(reopened_after.read_journal()?, expected_journal);
            let _ = fs::remove_dir_all(&crash_dir);
        }

        Ok(())
    }

    #[test]
    fn commit_anchored_advance_and_wal_replay_match_kernel_decision_grid()
    -> Result<(), LocalStoreError> {
        let tenant = sample_tenant("0e")?;
        let other_tenant = sample_tenant("0f")?;
        let current_options: [Option<u64>; 4] = [None, Some(1), Some(2), Some(5)];
        // (anchor_epoch, same_digest_as_candidate, same_tenant_as_candidate)
        let anchor_options: [Option<(u64, bool, bool)>; 7] = [
            None,
            Some((1, true, true)),
            Some((4, true, true)),
            Some((5, true, true)),
            Some((5, false, true)),
            Some((6, true, true)),
            Some((5, true, false)),
        ];
        let candidate_epochs: [u64; 7] = [0, 1, 2, 3, 5, 6, 7];

        for current_opt in current_options {
            for anchor_opt in anchor_options {
                for candidate_epoch in candidate_epochs {
                    let current_cp = current_opt.map(|e| FloorCheckpoint {
                        tenant_id: tenant.clone(),
                        epoch: e,
                        state_digest: digest(0x10 + (e as u8)),
                    });
                    let (pending, ack, candidate_cp) = make_pending_and_ack(
                        &tenant,
                        candidate_epoch,
                        0x80 + (candidate_epoch as u8),
                    );
                    let anchor_cp =
                        anchor_opt.map(|(a_epoch, same_digest, same_tenant)| FloorCheckpoint {
                            tenant_id: if same_tenant {
                                tenant.clone()
                            } else {
                                other_tenant.clone()
                            },
                            epoch: a_epoch,
                            state_digest: if same_digest {
                                candidate_cp.state_digest
                            } else {
                                digest(0xFE)
                            },
                        });

                    let expected = evaluate_trust_floor(
                        current_cp.as_ref(),
                        anchor_cp.as_ref(),
                        &candidate_cp,
                    );

                    // 1. Live commit agreement with `evaluate_trust_floor`.
                    let dir = temp_dir("grid-live");
                    let mut store = LocalFloorStore::open(&dir)?;
                    if let Some(ref cur) = current_cp {
                        fs::write(
                            dir.join("floors").join(floor_file_name(&tenant)),
                            encode_checkpoint(cur),
                        )?;
                        fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(cur))?;
                    }
                    if current_cp
                        .as_ref()
                        .is_some_and(|cur| pending.sequence <= cur.epoch)
                    {
                        assert!(matches!(
                            store.record_pending_intent(&pending),
                            Err(LocalStoreError::Kernel(
                                KernelError::TrustFloorDowngrade { .. }
                            ))
                        ));
                        // Seed pending directly to verify `commit_anchored_advance` also matches
                        // the kernel decision grid if an older pending intent preceded an advance.
                        fs::write(dir.join(PENDING_JOURNAL_FILE), encode_pending(&pending))?;
                    } else {
                        store.record_pending_intent(&pending)?;
                    }
                    let live_res = store.commit_anchored_advance(
                        &pending,
                        &ack,
                        candidate_cp.clone(),
                        anchor_cp.as_ref(),
                    );
                    match (&expected, &live_res) {
                        (Ok(_), Ok(())) => {
                            assert_eq!(store.current_floor(&tenant)?, Some(candidate_cp.clone()));
                            assert!(store.recover_pending()?.is_empty());
                            assert!(!dir.join(COMMIT_WAL_FILE).exists());
                        }
                        (Err(exp_err), Err(LocalStoreError::Kernel(act_err))) => {
                            assert_eq!(act_err, exp_err);
                            assert!(!dir.join(COMMIT_WAL_FILE).exists());
                            assert_eq!(store.current_floor(&tenant)?, current_cp);
                        }
                        _ => {
                            return Err(LocalStoreError::InvalidInput(
                                "live commit diverged from kernel trust floor decision",
                            ));
                        }
                    }
                    let _ = fs::remove_dir_all(&dir);

                    // 2. WAL-only restart recovery agreement with `evaluate_trust_floor`.
                    let wal_dir = temp_dir("grid-wal");
                    let mut wal_store = LocalFloorStore::open(&wal_dir)?;
                    if let Some(ref cur) = current_cp {
                        fs::write(
                            wal_dir.join("floors").join(floor_file_name(&tenant)),
                            encode_checkpoint(cur),
                        )?;
                        fs::write(wal_dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(cur))?;
                    }
                    if current_cp
                        .as_ref()
                        .is_some_and(|cur| pending.sequence <= cur.epoch)
                    {
                        fs::write(wal_dir.join(PENDING_JOURNAL_FILE), encode_pending(&pending))?;
                    } else {
                        wal_store.record_pending_intent(&pending)?;
                    }
                    fs::write(
                        wal_dir.join(COMMIT_WAL_FILE),
                        encode_wal(&wal_entry(&pending, anchor_cp.as_ref())),
                    )?;
                    drop(wal_store);

                    let replay_res = LocalFloorStore::open(&wal_dir);
                    match (&expected, &replay_res) {
                        (Ok(_), Ok(reopened)) => {
                            assert_eq!(
                                reopened.current_floor(&tenant)?,
                                Some(candidate_cp.clone())
                            );
                            assert!(reopened.recover_pending()?.is_empty());
                            assert!(!wal_dir.join(COMMIT_WAL_FILE).exists());
                            assert_eq!(reopened.read_journal()?.last(), Some(&candidate_cp));
                        }
                        (Err(exp_err), Err(LocalStoreError::Kernel(act_err))) => {
                            assert_eq!(act_err, exp_err);
                        }
                        _ => {
                            return Err(LocalStoreError::InvalidInput(
                                "WAL replay diverged from kernel trust floor decision",
                            ));
                        }
                    }
                    let _ = fs::remove_dir_all(&wal_dir);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn detects_corrupted_records_store_kind_mismatches_and_reclaims_orphan_tmps()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-corrupt");
        let tenant_a = sample_tenant("0a")?;
        let tenant_b = sample_tenant("0b")?;
        let mut store = LocalFloorStore::open(&dir)?;

        // Opening another store kind on the same directory fails closed with StoreKindMismatch.
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-receipt-journal-v1",
                ..
            })
        ));
        assert!(matches!(
            LocalStagingStore::open(&dir),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-staging-store-v1",
                ..
            })
        ));

        // Only Munio-pattern orphan `.tmp.<confined>.<pid>.<seq>` regular files are reclaimed;
        // unrelated `.tmp.*` files in root are preserved, and unrelated `.tmp.*` files in
        // `floors/` fail closed instead of being silently ignored.
        fs::write(dir.join(".tmp.orphan.42.1"), b"junk")?;
        fs::write(dir.join(".tmp.unrelated"), b"keep")?;
        fs::write(dir.join("floors").join(".tmp.floor.42.2"), b"junk")?;
        let _ = LocalFloorStore::open(&dir)?;
        assert!(!dir.join(".tmp.orphan.42.1").exists());
        assert!(dir.join(".tmp.unrelated").exists());
        assert!(!dir.join("floors").join(".tmp.floor.42.2").exists());
        fs::remove_file(dir.join(".tmp.unrelated"))?;
        fs::write(dir.join("floors").join(".tmp.unrelated"), b"stray")?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(dir.join("floors").join(".tmp.unrelated"))?;

        // Tenant mismatch inside per-tenant floor file is rejected.
        let bad_owner = FloorCheckpoint {
            tenant_id: tenant_b,
            epoch: 1,
            state_digest: digest(0x44),
        };
        let path_a = dir.join("floors").join(floor_file_name(&tenant_a));
        fs::write(&path_a, encode_checkpoint(&bad_owner))?;
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(&path_a)?;

        // Malformed checkpoint and pending/WAL encodings are rejected.
        for bad in [
            "v2|11111111-2222-3333-4444-55555555550a|1|00\n",
            "v1|not-a-uuid|1|00\n",
            "v1|11111111-2222-3333-4444-55555555550a|notanint|00\n",
            "v1|11111111-2222-3333-4444-55555555550a|1|nothex\n",
            "v1|11111111-2222-3333-4444-55555555550a|1|00|extra\n",
            "v1|11111111-2222-3333-4444-55555555550a\n",
        ] {
            assert!(matches!(
                decode_checkpoint(bad),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }
        for bad_pending in [
            "pending-v2|11111111-2222-3333-4444-55555555550a|1|1|1|00\n",
            "pending-v1|bad|1|1|1|00\n",
            "pending-v1|11111111-2222-3333-4444-55555555550a|bad|1|1|00\n",
            "pending-v1|11111111-2222-3333-4444-55555555550a|1|bad|1|00\n",
            "pending-v1|11111111-2222-3333-4444-55555555550a|1|1|bad|00\n",
            "pending-v1|11111111-2222-3333-4444-55555555550a|1|1|1|badhex\n",
            "pending-v1|11111111-2222-3333-4444-55555555550a|1|1|1|00|extra\n",
        ] {
            assert!(matches!(
                decode_pending(bad_pending),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }
        let valid_hex = digest(0x11).to_hex();
        for bad_wal in [
            String::from("wal-v1|no-newline"),
            String::from("\n"),
            format!("wal-v1|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}\n"),
            format!("wal-v1|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|extra\n"),
            format!("wal-v3|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none\n"),
            format!("wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}\n"),
            format!("wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|bogus\n"),
            format!("wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none|extra\n"),
            format!(
                "wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|anchor|11111111-2222-3333-4444-55555555550a|1\n"
            ),
            format!(
                "wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|anchor|11111111-2222-3333-4444-55555555550a|1|{valid_hex}|extra\n"
            ),
            format!(
                "wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none\nwal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none\n"
            ),
        ] {
            assert!(matches!(
                decode_wal(&bad_wal),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }

        // Blank line in journal is CorruptedRecord; unterminated trailing line is TornJournalTail.
        fs::write(dir.join(FLOORS_JOURNAL_FILE), "\n")?;
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let unterminated = format!("v1|{}|1|{}", tenant_a.as_str(), digest(0x44).to_hex());
        fs::write(dir.join(FLOORS_JOURNAL_FILE), &unterminated)?;
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::TornJournalTail(_))
        ));
        fs::write(dir.join(FLOORS_JOURNAL_FILE), "")?;
        assert!(store.read_journal()?.is_empty());

        // Pending journal blank line / torn tail fail closed.
        fs::write(dir.join(PENDING_JOURNAL_FILE), "\n")?;
        assert!(matches!(
            store.recover_pending(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::write(dir.join(PENDING_JOURNAL_FILE), "pending-v1|partial")?;
        assert!(matches!(
            store.recover_pending(),
            Err(LocalStoreError::TornJournalTail(_))
        ));
        fs::write(dir.join(PENDING_JOURNAL_FILE), "")?;

        // Divergent active floor vs commit.wal fails closed on recovery.
        let (p_wal, _, _) = make_pending_and_ack(&tenant_a, 1, 0x11);
        let divergent = FloorCheckpoint {
            tenant_id: tenant_a.clone(),
            epoch: 1,
            state_digest: digest(0xEE),
        };
        fs::write(&path_a, encode_checkpoint(&divergent))?;
        fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(&divergent))?;
        fs::write(
            dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p_wal, None)),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::Kernel(_))
        ));
        fs::remove_file(dir.join(COMMIT_WAL_FILE))?;
        fs::remove_file(&path_a)?;
        fs::write(dir.join(FLOORS_JOURNAL_FILE), "")?;

        // Divergent journal entry vs commit.wal fails closed on recovery before mutating active floor.
        fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(&divergent))?;
        fs::write(
            dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p_wal, None)),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(dir.join(COMMIT_WAL_FILE))?;
        assert!(!path_a.exists());
        fs::write(dir.join(FLOORS_JOURNAL_FILE), "")?;

        // Unterminated floor file fails closed.
        let encoded_a = encode_checkpoint(&divergent);
        fs::write(&path_a, encoded_a.strip_suffix('\n').unwrap_or(&encoded_a))?;
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(&path_a)?;

        // Non-regular journal target fails preflight before mutating active floor.
        let (p_a, ack_a, cp_a) = make_pending_and_ack(&tenant_a, 1, 0x66);
        store.record_pending_intent(&p_a)?;
        let journal_dir = dir.join(FLOORS_JOURNAL_FILE);
        let _ = fs::remove_file(&journal_dir);
        fs::create_dir_all(&journal_dir)?;
        assert!(matches!(
            store.commit_anchored_advance(&p_a, &ack_a, cp_a, None),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::InvalidInput(_))
        ));
        fs::remove_dir(&journal_dir)?;
        assert_eq!(store.current_floor(&tenant_a)?, None);

        // Lock contention is surfaced cleanly.
        let _held = ExclusiveDirLock::acquire(&dir)?;
        assert!(matches!(
            store.record_pending_intent(&p_a),
            Err(LocalStoreError::LockContended)
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::LockContended)
        ));

        drop(_held);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    #[ignore = "subprocess helper"]
    fn os_lock_holder_helper_for_subprocess_crash_recovery() -> Result<(), LocalStoreError> {
        let lock_dir = std::env::var("MUNIO_TEST_LOCK_HOLDER_DIR")
            .map_err(|_| LocalStoreError::InvalidInput("missing lock holder dir env"))?;
        let _guard = ExclusiveDirLock::acquire(Path::new(&lock_dir))?;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(b"LOCKED\n")?;
        stdout.flush()?;
        // Hold lock until parent terminates this child abruptly (simulating SIGKILL / crash).
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        Ok(())
    }

    #[test]
    fn os_exclusive_lock_releases_automatically_after_abrupt_process_termination()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("lock-crash-recovery");
        fs::create_dir_all(&dir)?;

        let exe = std::env::current_exe()?;
        let mut child = Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "floor_store::tests::os_lock_holder_helper_for_subprocess_crash_recovery",
                "--nocapture",
            ])
            .env("MUNIO_TEST_LOCK_HOLDER_DIR", &dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;

        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(LocalStoreError::InvalidInput("missing child stdout"));
        };
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                let _ = child.kill();
                let _ = child.wait();
                return Err(LocalStoreError::InvalidInput(
                    "child exited before acquiring lock",
                ));
            }
            if line.trim() == "LOCKED" {
                break;
            }
        }

        // While child holds the OS lock, parent acquisition MUST fail with LockContended.
        assert!(matches!(
            ExclusiveDirLock::acquire(&dir),
            Err(LocalStoreError::LockContended)
        ));

        // Abruptly kill the child (Drop never runs); OS kernel releases the lock immediately.
        child.kill()?;
        let _ = child.wait()?;

        let reacquired = ExclusiveDirLock::acquire(&dir)?;
        drop(reacquired);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    #[ignore = "subprocess helper"]
    fn torn_quarantine_collision_helper_for_fresh_process() -> Result<(), LocalStoreError> {
        let store_dir = std::env::var("MUNIO_TEST_QUARANTINE_COLLISION_DIR")
            .map_err(|_| LocalStoreError::InvalidInput("missing quarantine collision dir env"))?;
        let dir = Path::new(&store_dir);
        let pid = std::process::id();
        let sentinel_path = dir.join(format!("floors.journal.torn.{pid}.0"));
        fs::write(&sentinel_path, b"prior-quarantine-sentinel")?;
        let repair = LocalFloorStore::repair_torn_journal_tail(dir)?;
        assert_eq!(
            repair.floors_torn_bytes.as_deref(),
            Some(b"v1|partial-tail-bytes".as_slice())
        );
        assert_eq!(fs::read(&sentinel_path)?, b"prior-quarantine-sentinel");
        let next_path = dir.join(format!("floors.journal.torn.{pid}.1"));
        assert_eq!(fs::read(&next_path)?, b"v1|partial-tail-bytes");
        Ok(())
    }

    #[test]
    fn public_repair_preserves_existing_quarantine_file_on_pid_seq_collision()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("public-quarantine-collision");
        let _store = LocalFloorStore::open(&dir)?;
        append_line_and_sync(&dir.join(FLOORS_JOURNAL_FILE), "v1|partial-tail-bytes")?;

        let exe = std::env::current_exe()?;
        let status = Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "floor_store::tests::torn_quarantine_collision_helper_for_fresh_process",
            ])
            .env("MUNIO_TEST_QUARANTINE_COLLISION_DIR", &dir)
            .status()?;
        assert!(status.success());

        let reopened = LocalFloorStore::open(&dir)?;
        assert!(reopened.read_journal()?.is_empty());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn fault_injection_durability_barriers_for_pending_intents_and_wal_recovery()
    -> Result<(), LocalStoreError> {
        let _guard = fault_injection::arm();
        let dir = temp_dir("floor-fault-durability");
        let tenant = sample_tenant("f1")?;
        let mut store = LocalFloorStore::open(&dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        let (p2, _, _) = make_pending_and_ack(&tenant, 2, 0x22);

        // 1. File-sync failure on `record_pending_intent`: bytes are visible on disk, but
        //    same-handle retry MUST NOT treat visible bytes as durable until file + dir sync pass.
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            store.record_pending_intent(&p1),
            Err(LocalStoreError::Io(_))
        ));
        assert!(dir.join(PENDING_JOURNAL_FILE).exists());

        // Same-handle retry with a directory-sync failure still fails closed.
        fault_injection::fail_next_dir_syncs(1);
        assert!(matches!(
            store.record_pending_intent(&p1),
            Err(LocalStoreError::Io(_))
        ));

        // Same-handle retry once I/O recovers performs a validated atomic rewrite + file & dir sync.
        fault_injection::reset_counts();
        store.record_pending_intent(&p1)?;
        assert!(fault_injection::file_sync_successes() >= 1);
        assert!(fault_injection::dir_sync_successes() >= 1);

        // 2. Reopen handle after file-sync failure on `p2`: fresh handle has unverified durability
        //    and MUST establish file + dir sync before acknowledging `p2`.
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            store.record_pending_intent(&p2),
            Err(LocalStoreError::Io(_))
        ));
        let mut reopened = LocalFloorStore::open(&dir)?;
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            reopened.record_pending_intent(&p2),
            Err(LocalStoreError::Io(_))
        ));
        fault_injection::reset_counts();
        reopened.record_pending_intent(&p2)?;
        assert!(fault_injection::file_sync_successes() >= 1);
        assert!(fault_injection::dir_sync_successes() >= 1);

        // Verified duplicate on the same handle takes the fast path without rewriting or syncing.
        fault_injection::reset_counts();
        reopened.record_pending_intent(&p2)?;
        assert_eq!(fault_injection::file_sync_successes(), 0);

        // External atomic replacement of `pending.journal` (same length, new inode) invalidates
        // handle durability and forces a durable rewrite on duplicate hit.
        let pending_bytes = fs::read(dir.join(PENDING_JOURNAL_FILE))?;
        let swap_path = dir.join(".swap-pending");
        fs::write(&swap_path, &pending_bytes)?;
        fs::rename(&swap_path, dir.join(PENDING_JOURNAL_FILE))?;
        fault_injection::reset_counts();
        reopened.record_pending_intent(&p2)?;
        assert!(fault_injection::file_sync_successes() >= 1);

        // External append to `pending.journal` (same inode, larger length) invalidates handle
        // durability and forces a durable rewrite on duplicate hit for `p2`.
        let (p3_ext, _, _) = make_pending_and_ack(&tenant, 3, 0x33);
        let mut pending_file = fs::OpenOptions::new()
            .append(true)
            .open(dir.join(PENDING_JOURNAL_FILE))?;
        use std::io::Write;
        pending_file.write_all(encode_pending(&p3_ext).as_bytes())?;
        drop(pending_file);
        fault_injection::reset_counts();
        reopened.record_pending_intent(&p2)?;
        assert!(fault_injection::file_sync_successes() >= 1);

        // Failed new append clears prior durability verification so `recover_pending` and
        // duplicate `record_pending_intent` both fail closed on ongoing sync errors and re-sync
        // durably once I/O recovers instead of trusting stale cached durability.
        let (p4_fail, _, _) = make_pending_and_ack(&tenant, 4, 0x44);
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            reopened.record_pending_intent(&p4_fail),
            Err(LocalStoreError::Io(_))
        ));
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            reopened.recover_pending(),
            Err(LocalStoreError::Io(_))
        ));
        fault_injection::fail_next_dir_syncs(1);
        assert!(matches!(
            reopened.recover_pending(),
            Err(LocalStoreError::Io(_))
        ));
        fault_injection::reset_counts();
        let recovered_intents = reopened.recover_pending()?;
        assert_eq!(recovered_intents.len(), 4);
        assert!(fault_injection::file_sync_successes() >= 1);
        assert!(fault_injection::dir_sync_successes() >= 1);

        // Once verified durable on this handle, subsequent `recover_pending` takes the fast path.
        fault_injection::reset_counts();
        assert_eq!(reopened.recover_pending()?.len(), 4);
        assert_eq!(fault_injection::file_sync_successes(), 0);

        // Another failed append invalidates durability again before a duplicate `record_pending_intent`.
        let (p5_fail, _, _) = make_pending_and_ack(&tenant, 5, 0x55);
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            reopened.record_pending_intent(&p5_fail),
            Err(LocalStoreError::Io(_))
        ));
        fault_injection::reset_counts();
        reopened.record_pending_intent(&p2)?;
        assert!(fault_injection::file_sync_successes() >= 1);

        // Remove `p3_ext` and `p4_fail` so `pending.journal` returns to `[p1, p2]` for WAL test.
        fs::write(
            dir.join(PENDING_JOURNAL_FILE),
            format!("{}{}", encode_pending(&p1), encode_pending(&p2)),
        )?;

        // 3. WAL recovery when active floor AND `floors.journal` bytes ALREADY match on disk:
        //    must unconditionally sync active floor, `floors/`, `floors.journal`, and compacted
        //    `pending.journal`, keeping `commit.wal` on any file-sync or directory-sync error.
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp1),
        )?;
        fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(&cp1))?;
        fs::write(
            dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p1, Some(&cp1))),
        )?;

        // Fail file sync during WAL replay (active floor rewrite) -> WAL must stay on disk.
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::Io(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Fail directory sync during WAL replay -> WAL must stay on disk.
        fault_injection::fail_next_dir_syncs(1);
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::Io(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Succeeding replay performs file syncs (floor + floors.journal + pending.journal) and
        // directory syncs (`floors/`, `floors.journal` dir, `pending.journal` dir, WAL unlink dir).
        fault_injection::reset_counts();
        let recovered = LocalFloorStore::open(&dir)?;
        assert!(fault_injection::file_sync_successes() >= 3);
        assert!(fault_injection::dir_sync_successes() >= 4);
        assert!(!dir.join(COMMIT_WAL_FILE).exists());
        assert_eq!(recovered.current_floor(&tenant)?, Some(cp1.clone()));
        assert_eq!(recovered.read_journal()?, vec![cp1.clone()]);
        // `p1` was compacted while `p2` (sequence 2 > epoch 1) remains pending.
        assert_eq!(recovered.recover_pending()?, vec![p2]);

        // Ensure normal commit on a clean store also still works cleanly.
        let mut clean = LocalFloorStore::open(&dir)?;
        assert!(matches!(
            clean.commit_anchored_advance(&p1, &ack1, checkpoint_from_pending(&p1), None),
            Err(LocalStoreError::PendingIntentRequired)
        ));

        // Direct WAL replay when `pending.journal` does not exist must not materialize an empty
        // `pending.journal` file.
        let no_pending_dir = temp_dir("wal-replay-no-pending");
        let _init = LocalFloorStore::open(&no_pending_dir)?;
        fs::write(
            no_pending_dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p1, Some(&cp1))),
        )?;
        let replayed = LocalFloorStore::open(&no_pending_dir)?;
        assert_eq!(replayed.current_floor(&tenant)?, Some(cp1));
        assert!(!no_pending_dir.join(PENDING_JOURNAL_FILE).exists());
        let _ = fs::remove_dir_all(&no_pending_dir);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn tenant_wide_sequences_interleave_across_roles_and_reject_stale_or_conflicting_intents()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("tenant-wide-roles");
        let tenant = sample_tenant("f3")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let make_role = |trust_root_id: u64, role_id: u64, seq: u64, byte: u8| {
            let d = digest(byte);
            let pending = PendingAdvance {
                tenant_id: tenant.clone(),
                trust_root_id,
                role_id,
                sequence: seq,
                checkpoint_digest: d,
            };
            let ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
                tenant_id: tenant.clone(),
                trust_root_id,
                role_id,
                sequence: seq,
                checkpoint_digest: d,
            });
            let cp = FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: seq,
                state_digest: d,
            };
            (pending, ack, cp)
        };

        // Interleave commits from role 1 (seq 1), role 2 (seq 2), role 1 (seq 3).
        let (r1_s1, a1_s1, cp1) = make_role(1, 1, 1, 0x11);
        store.record_pending_intent(&r1_s1)?;
        store.commit_anchored_advance(&r1_s1, &a1_s1, cp1.clone(), Some(&cp1))?;

        // Role 2 cannot record sequence <= current tenant floor (1).
        let (r2_stale, _, _) = make_role(1, 2, 1, 0x12);
        assert!(matches!(
            store.record_pending_intent(&r2_stale),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 1
            }))
        ));

        let (r2_s2, a2_s2, cp2) = make_role(1, 2, 2, 0x22);
        store.record_pending_intent(&r2_s2)?;
        // Role 1 cannot record a conflicting intent at the same tenant sequence (2).
        let (r1_conflict_s2, _, _) = make_role(1, 1, 2, 0x22);
        assert!(matches!(
            store.record_pending_intent(&r1_conflict_s2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        store.commit_anchored_advance(&r2_s2, &a2_s2, cp2.clone(), Some(&cp2))?;

        let (r1_s3, a1_s3, cp3) = make_role(2, 1, 3, 0x33);
        store.record_pending_intent(&r1_s3)?;
        store.commit_anchored_advance(&r1_s3, &a1_s3, cp3.clone(), Some(&cp3))?;

        assert_eq!(store.current_floor(&tenant)?, Some(cp3.clone()));
        assert_eq!(store.read_journal()?, vec![cp1, cp2, cp3]);
        assert!(store.recover_pending()?.is_empty());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_journal_compaction_and_pending_purge_recover_at_capacity()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-compaction-cap");
        let tenant = sample_tenant("f4")?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
        let (p3, ack3, cp3) = make_pending_and_ack(&tenant, 3, 0x33);

        // Size `max_bytes` to hold exactly 2 floor journal records (and 3 pending lines).
        let floor_line_len = encode_checkpoint(&cp1).len() as u64;
        let pending_line_len = encode_pending(&p1).len() as u64;
        let max_bytes = (floor_line_len * 2).max(pending_line_len * 2);
        let mut store = LocalFloorStore::open_with_max_bytes(&dir, max_bytes)?;

        // Compaction on an empty store is a clean no-op.
        assert_eq!(
            store.compact_floor_journal()?,
            FloorJournalCompaction {
                archived_generation: None,
                previous_entries: 0,
                retained_entries: 0,
            }
        );

        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&cp1))?;
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&cp2))?;

        // `floors.journal` is now at exact capacity (2 lines); committing epoch 3 fails closed.
        store.record_pending_intent(&p3)?;
        assert!(matches!(
            store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&cp3)),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        assert_eq!(store.current_floor(&tenant)?, Some(cp2.clone()));

        // Compact `floors.journal`: archives gen 1 with full history and retains `[cp2]`.
        let compaction = store.compact_floor_journal()?;
        assert_eq!(
            compaction,
            FloorJournalCompaction {
                archived_generation: Some(String::from("floors.journal.gen.00000001")),
                previous_entries: 2,
                retained_entries: 1,
            }
        );
        let archived = fs::read_to_string(dir.join("floors.journal.gen.00000001"))?;
        assert_eq!(
            parse_floor_journal_lines(&archived)?,
            vec![cp1, cp2.clone()]
        );
        assert_eq!(store.read_journal()?, vec![cp2.clone()]);

        // Epoch 3 commit now succeeds cleanly!
        store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&cp3))?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp3.clone()));
        assert_eq!(store.read_journal()?, vec![cp2, cp3]);

        // Pending journal superseded purge: fill pending capacity with abandoned seq 4 + seq 5,
        // commit seq 5 (with external anchor at 5), and verify BOTH seq 4 and seq 5 are purged so
        // new intents at seq 6 can be recorded without exhausting capacity.
        let (p4_abandoned, _, _) = make_pending_and_ack(&tenant, 4, 0x44);
        let (p5, ack5, cp5) = make_pending_and_ack(&tenant, 5, 0x55);
        let (p6, _, _) = make_pending_and_ack(&tenant, 6, 0x66);
        store.record_pending_intent(&p4_abandoned)?;
        store.record_pending_intent(&p5)?;
        assert!(matches!(
            store.record_pending_intent(&p6),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        // Compact floor journal so epoch 5 fits in `floors.journal`, then commit epoch 5.
        let compaction2 = store.compact_floor_journal()?;
        assert_eq!(
            compaction2.archived_generation.as_deref(),
            Some("floors.journal.gen.00000002")
        );
        store.commit_anchored_advance(&p5, &ack5, cp5.clone(), Some(&cp5))?;
        assert!(store.recover_pending()?.is_empty());
        // Capacity reclaimed in `pending.journal`: recording seq 6 now succeeds.
        store.record_pending_intent(&p6)?;
        assert_eq!(store.recover_pending()?, vec![p6]);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn commit_anchored_advance_freshness_policy_for_some_and_none_anchor()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("anchor-freshness-policy");
        let tenant = sample_tenant("f5")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        store.record_pending_intent(&p1)?;

        // With `anchor: Some(ahead)`, a stale verified ack is rejected with `AnchorEpochAhead`.
        let newer_external_anchor = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 4,
            state_digest: digest(0x44),
        };
        assert!(matches!(
            store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&newer_external_anchor)),
            Err(LocalStoreError::Kernel(KernelError::AnchorEpochAhead {
                anchor: 4,
                candidate: 1
            }))
        ));
        // With `anchor: Some(mismatched_digest)`, a verified ack is rejected with `AnchorDigestMismatch`.
        let mismatched_anchor = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 1,
            state_digest: digest(0xFF),
        };
        assert!(matches!(
            store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&mismatched_anchor)),
            Err(LocalStoreError::Kernel(KernelError::AnchorDigestMismatch))
        ));
        // With `anchor: None`, external latest-checkpoint comparison is omitted, while verified
        // `ack` validation and local monotonic succession remain strictly enforced.
        assert!(matches!(
            store.commit_anchored_advance(&p1, &AnchorAckState::Absent, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Pending))
        ));
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), None)?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp1));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn repair_corrupt_wal_quarantines_undecodable_wal_only_when_state_consistent()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("repair-corrupt-wal");
        let tenant = sample_tenant("f6")?;
        let mut store = LocalFloorStore::open(&dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&cp1))?;
        let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&cp2))?;

        // Fresh store with absent `floors/` directory: corrupt WAL quarantines cleanly.
        let fresh_dir = temp_dir("repair-corrupt-wal-fresh");
        let _fresh = LocalFloorStore::open(&fresh_dir)?;
        fs::remove_dir(fresh_dir.join("floors"))?;
        assert!(!fresh_dir.join("floors").exists());
        fs::write(fresh_dir.join(COMMIT_WAL_FILE), b"bad-wal-bytes")?;
        assert_eq!(
            LocalFloorStore::repair_corrupt_wal(&fresh_dir)?.as_deref(),
            Some(b"bad-wal-bytes".as_slice())
        );
        let _ = fs::remove_dir_all(&fresh_dir);

        // No WAL -> returns Ok(None).
        assert_eq!(LocalFloorStore::repair_corrupt_wal(&dir)?, None);

        // Decodable WAL -> fails closed with InvalidInput and leaves WAL intact.
        let (p3, _, cp3) = make_pending_and_ack(&tenant, 3, 0x33);
        let valid_wal = encode_wal(&wal_entry(&p3, Some(&cp3)));
        fs::write(dir.join(COMMIT_WAL_FILE), &valid_wal)?;
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Undecodable WAL with inconsistent active floor vs `floors.journal` fails closed without
        // removing `commit.wal`.
        let corrupt_wal = b"wal-v2|corrupted-truncated-bytes";
        fs::write(dir.join(COMMIT_WAL_FILE), corrupt_wal)?;
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp3),
        )?;
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Restore active floor to `cp2` (epoch 2). Conflicting duplicate of historical epoch 1 in
        // `floors.journal` (below active epoch 2) fails closed without removing WAL.
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp2),
        )?;
        let cp1_conflict = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 1,
            state_digest: digest(0xFE),
        };
        let orig_journal = fs::read_to_string(dir.join(FLOORS_JOURNAL_FILE))?;
        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!(
                "{}{}{}",
                encode_checkpoint(&cp1),
                encode_checkpoint(&cp1_conflict),
                encode_checkpoint(&cp2),
            ),
        )?;
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Non-monotonic epoch regression (`[cp1, cp2, cp1]`) also fails closed without removing WAL.
        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!("{orig_journal}{}", encode_checkpoint(&cp1)),
        )?;
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Idempotent duplicate of identical historical epoch (`[cp1, cp1, cp2]`) is consistent and
        // allows quarantine.
        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!(
                "{}{}{}",
                encode_checkpoint(&cp1),
                encode_checkpoint(&cp1),
                encode_checkpoint(&cp2),
            ),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let quarantined = LocalFloorStore::repair_corrupt_wal(&dir)?;
        assert_eq!(quarantined.as_deref(), Some(corrupt_wal.as_slice()));
        assert!(!dir.join(COMMIT_WAL_FILE).exists());
        // Restore canonical `[cp1, cp2]` journal for final assertion.
        fs::write(dir.join(FLOORS_JOURNAL_FILE), &orig_journal)?;

        // Verify quarantine evidence file exists and matches exact corrupt bytes.
        let mut found = false;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("commit.wal.corrupt.")
            {
                assert_eq!(fs::read(entry.path())?, corrupt_wal);
                found = true;
            }
        }
        assert!(found);

        let reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.current_floor(&tenant)?, Some(cp2.clone()));
        assert_eq!(reopened.read_journal()?, vec![cp1, cp2]);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_and_journal_cross_check_blocks_rollback_deletion_and_tampering()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-journal-cross-check");
        let tenant_a = sample_tenant("a1")?;
        let tenant_b = sample_tenant("b2")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let (p1, ack1, cp1) = make_pending_and_ack(&tenant_a, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&cp1))?;
        let (p2, ack2, cp2) = make_pending_and_ack(&tenant_a, 2, 0x22);
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&cp2))?;

        let floor_a_path = dir.join("floors").join(floor_file_name(&tenant_a));
        let (p3, ack3, cp3) = make_pending_and_ack(&tenant_a, 3, 0x33);
        let (p1_replay, _, _) = make_pending_and_ack(&tenant_a, 1, 0x99);

        // 1. Deleting `floors/<tenant>.floor` while `floors.journal` records epoch 2 MUST fail
        //    closed everywhere instead of resetting the floor to `None`.
        fs::remove_file(&floor_a_path)?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.record_pending_intent(&p1_replay),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.record_pending_intent(&p3),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&cp3)),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        // 2. Rewinding `floors/<tenant>.floor` back to epoch 1 while `floors.journal` records
        //    epoch 2 MUST fail closed everywhere with the rollback diagnostic.
        fs::write(&floor_a_path, encode_checkpoint(&cp1))?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(
                "floor journal epoch exceeds active floor file"
            ))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.record_pending_intent(&p2),
            Err(LocalStoreError::CorruptedRecord(
                "floor journal epoch exceeds active floor file"
            ))
        ));

        // 3. Tampering `floors/<tenant>.floor` digest at epoch 2 MUST fail closed everywhere with
        //    the digest-divergence diagnostic.
        let cp2_tampered = FloorCheckpoint {
            tenant_id: tenant_a.clone(),
            epoch: 2,
            state_digest: digest(0xFE),
        };
        fs::write(&floor_a_path, encode_checkpoint(&cp2_tampered))?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(
                "floor journal digest diverges from active floor file"
            ))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        // 3b. Advancing `floors/<tenant>.floor` ahead of `floors.journal` (epoch 3 vs journal
        //     epoch 2) MUST fail closed with the active-ahead diagnostic.
        fs::write(&floor_a_path, encode_checkpoint(&cp3))?;
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(
                "active floor file does not match latest floor journal entry"
            ))
        ));

        // Restore `floors/<tenant_a>.floor` to canonical `cp2`.
        fs::write(&floor_a_path, encode_checkpoint(&cp2))?;

        // 4. Planting an orphan `floors/<tenant_b>.floor` missing from `floors.journal` MUST fail
        //    closed on `open`, `current_floor`, and `read_journal`.
        let (_, _, cp_b1) = make_pending_and_ack(&tenant_b, 1, 0xB1);
        let floor_b_path = dir.join("floors").join(floor_file_name(&tenant_b));
        fs::write(&floor_b_path, encode_checkpoint(&cp_b1))?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_b),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(&floor_b_path)?;

        // 5. Non-monotonic `floors.journal` (`[cp1, cp2, cp1]`) fails closed on `open`,
        //    `current_floor`, and `read_journal`.
        let orig_journal = fs::read_to_string(dir.join(FLOORS_JOURNAL_FILE))?;
        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!("{orig_journal}{}", encode_checkpoint(&cp1)),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        // 5b. Duplicate equal-epoch journal entry with identical digest is accepted idempotently,
        //     while a duplicate equal-epoch entry with a conflicting digest fails closed.
        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!("{orig_journal}{}", encode_checkpoint(&cp2)),
        )?;
        assert_eq!(store.current_floor(&tenant_a)?, Some(cp2.clone()));

        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!("{orig_journal}{}", encode_checkpoint(&cp2_tampered)),
        )?;
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(
                "conflicting floor journal entries for same tenant epoch"
            ))
        ));

        // Restore canonical journal and verify normal operation and epoch 3 advance succeed.
        fs::write(dir.join(FLOORS_JOURNAL_FILE), &orig_journal)?;
        let mut reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.current_floor(&tenant_a)?, Some(cp2.clone()));
        assert_eq!(reopened.read_journal()?, vec![cp1, cp2]);
        reopened.record_pending_intent(&p3)?;
        reopened.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&cp3))?;
        assert_eq!(reopened.current_floor(&tenant_a)?, Some(cp3));

        // 6. A failed subsequent pending write invalidates cached durability so `recover_pending`
        //    must re-establish durability on disk rather than relying on the stale verified cache.
        let line_len = encode_pending(&p3).len() as u64;
        let bound_dir = temp_dir("pending-invalidate-on-err");
        let mut bounded = LocalFloorStore::open_with_max_bytes(&bound_dir, line_len + 8)?;
        let (pb1, _, _) = make_pending_and_ack(&tenant_b, 1, 0xA1);
        let (pb2, _, _) = make_pending_and_ack(&tenant_b, 2, 0xA2);
        bounded.record_pending_intent(&pb1)?;
        // Second append exceeds `max_bytes` AFTER `invalidate_pending_durability()` runs.
        assert!(matches!(
            bounded.record_pending_intent(&pb2),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        {
            let _guard = crate::staging::fault_injection::arm();
            crate::staging::fault_injection::fail_next_dir_syncs(1);
            assert!(matches!(
                bounded.recover_pending(),
                Err(LocalStoreError::Io(_))
            ));
        }
        assert_eq!(bounded.recover_pending()?, vec![pb1]);

        let _ = fs::remove_dir_all(&bound_dir);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pending_queries_preserve_bytes_and_inode_and_recover_fresh_inode_on_eio()
    -> Result<(), LocalStoreError> {
        let _guard = fault_injection::arm();
        let dir = temp_dir("pending-evidence-preserve");
        let tenant = sample_tenant("e7")?;
        let _init = LocalFloorStore::open(&dir)?;
        let (p1, _, _) = make_pending_and_ack(&tenant, 1, 0x11);
        let (p2, _, _) = make_pending_and_ack(&tenant, 2, 0x22);

        let raw_pending = format!(
            "{}{}{}",
            encode_pending(&p1),
            encode_pending(&p1),
            encode_pending(&p2)
        );
        let pending_path = dir.join(PENDING_JOURNAL_FILE);
        fs::write(&pending_path, raw_pending.as_bytes())?;

        #[cfg(unix)]
        let id_before = {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&pending_path)?;
            (meta.dev(), meta.ino())
        };

        // Fresh handle `recover_pending` conservatively establishes fresh-inode durability while
        // preserving exact raw bytes (including duplicate lines) verbatim; subsequent queries and
        // duplicate `record_pending_intent` on the verified handle keep that fresh inode with zero
        // extra syncs.
        let mut fresh = LocalFloorStore::open(&dir)?;
        fault_injection::reset_counts();
        let recovered = fresh.recover_pending()?;
        assert_eq!(recovered.len(), 3);
        assert!(fault_injection::file_sync_successes() >= 1);
        assert!(fault_injection::dir_sync_successes() >= 1);
        assert_eq!(fs::read(&pending_path)?, raw_pending.as_bytes());
        #[cfg(unix)]
        let id_after_verify = {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&pending_path)?;
            let id = (meta.dev(), meta.ino());
            assert_ne!(id, id_before);
            id
        };
        fault_injection::reset_counts();
        assert_eq!(fresh.recover_pending()?.len(), 3);
        fresh.record_pending_intent(&p1)?;
        assert_eq!(fault_injection::file_sync_successes(), 0);
        assert_eq!(fault_injection::dir_sync_successes(), 0);
        assert_eq!(fs::read(&pending_path)?, raw_pending.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&pending_path)?;
            assert_eq!((meta.dev(), meta.ino()), id_after_verify);
        }
        drop(fresh);

        // File-sync EIO on a fresh handle fails closed without marking durable; retry succeeds via
        // a fresh inode while preserving exact raw bytes (including duplicate lines) verbatim.
        let eio_handle = LocalFloorStore::open(&dir)?;
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            eio_handle.recover_pending(),
            Err(LocalStoreError::Io(_))
        ));
        assert_eq!(eio_handle.recover_pending()?.len(), 3);
        assert_eq!(fs::read(&pending_path)?, raw_pending.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&pending_path)?;
            assert_ne!((meta.dev(), meta.ino()), id_after_verify);
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_store_decoders_reject_non_canonical_line_endings_and_integers()
    -> Result<(), LocalStoreError> {
        let tenant = sample_tenant("f4")?;
        let digest = Sha512Digest::from_bytes([0x66; 64]).to_hex();

        // Canonical boundary integers (`"0"` and `"10"`) succeed.
        let cp0 = decode_checkpoint(&format!("v1|{}|0|{digest}\n", tenant.as_str()))?;
        assert_eq!(cp0.epoch, 0);
        let cp10 = decode_checkpoint(&format!("v1|{}|10|{digest}\n", tenant.as_str()))?;
        assert_eq!(cp10.epoch, 10);
        let p0 = decode_pending(&format!("pending-v1|{}|0|10|0|{digest}\n", tenant.as_str()))?;
        assert_eq!((p0.trust_root_id, p0.role_id, p0.sequence), (0, 10, 0));

        // Non-canonical integers (`+1`, `-1`, `00`, `01`, `001`) fail closed across floor, pending,
        // and WAL decoders.
        for bad_int in ["+1", "-1", "00", "01", "001", ""] {
            assert!(matches!(
                decode_checkpoint(&format!("v1|{}|{bad_int}|{digest}\n", tenant.as_str())),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
            assert!(matches!(
                decode_pending(&format!(
                    "pending-v1|{}|{bad_int}|1|1|{digest}\n",
                    tenant.as_str()
                )),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
            assert!(matches!(
                decode_pending(&format!(
                    "pending-v1|{}|1|{bad_int}|1|{digest}\n",
                    tenant.as_str()
                )),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
            assert!(matches!(
                decode_pending(&format!(
                    "pending-v1|{}|1|1|{bad_int}|{digest}\n",
                    tenant.as_str()
                )),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
            assert!(matches!(
                decode_wal(&format!(
                    "wal-v2|{}|1|1|2|{digest}|anchor|{}|{bad_int}|{digest}\n",
                    tenant.as_str(),
                    tenant.as_str()
                )),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }

        // CRLF (`\r\n`) endings fail closed across all decoders and journal parsers.
        let crlf_cp = format!("v1|{}|1|{digest}\r\n", tenant.as_str());
        assert!(matches!(
            decode_checkpoint(&crlf_cp),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            parse_floor_journal_lines(&crlf_cp),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let crlf_pending = format!("pending-v1|{}|1|1|1|{digest}\r\n", tenant.as_str());
        assert!(matches!(
            decode_pending(&crlf_pending),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            parse_pending_journal_lines(&crlf_pending),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let crlf_wal = format!("wal-v2|{}|1|1|1|{digest}|none\r\n", tenant.as_str());
        assert!(matches!(
            decode_wal(&crlf_wal),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let valid_none_wal = format!("wal-v2|{}|1|1|1|{digest}|none\n", tenant.as_str());
        for bad_wal in [
            String::new(),
            format!("{valid_none_wal}{valid_none_wal}"),
            String::from("wal-v2\n"),
            format!("wal-v1|{}|1|1|1|{digest}|none\n", tenant.as_str()),
            format!("wal-v2|{}|1|1|1|{digest}|other\n", tenant.as_str()),
            format!("wal-v2|{}|1|1|1|{digest}|nonx\n", tenant.as_str()),
            format!("wal-v2|{}|1|1|1|{digest}|anchor\n", tenant.as_str()),
            format!(
                "wal-v2|{}|1|1|1|{digest}|anchox|{}|1|{digest}\n",
                tenant.as_str(),
                tenant.as_str()
            ),
            format!(
                "wal-v2|{}|1|1|1|{digest}|none|{}|1|{digest}\n",
                tenant.as_str(),
                tenant.as_str()
            ),
            format!(
                "wal-v2|{}|1|1|1|{digest}|anchor|{}|1|{digest}|extra\n",
                tenant.as_str(),
                tenant.as_str()
            ),
        ] {
            assert!(matches!(
                decode_wal(&bad_wal),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }

        // Active `.floor` file rejects CRLF and multi-line content.
        let dir = temp_dir("floor-non-canonical");
        let _init = LocalFloorStore::open(&dir)?;
        let floor_path = dir.join("floors").join(floor_file_name(&tenant));
        let good_line = encode_checkpoint(&cp10);
        fs::write(&floor_path, crlf_cp.as_bytes())?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::write(&floor_path, format!("{good_line}{good_line}").as_bytes())?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn failed_pending_append_recovery_survives_intervening_successful_append_and_preserves_raw_bytes()
    -> Result<(), LocalStoreError> {
        let _guard = fault_injection::arm();
        let dir = temp_dir("pending-sticky-fresh-inode");
        let tenant = sample_tenant("e8")?;
        let (p0, _, _) = make_pending_and_ack(&tenant, 1, 0x10);
        let (p_a, _, _) = make_pending_and_ack(&tenant, 2, 0x20);
        let (p_b, _, _) = make_pending_and_ack(&tenant, 3, 0x30);
        let (p_c, _, _) = make_pending_and_ack(&tenant, 4, 0x40);
        let (p_d, _, _) = make_pending_and_ack(&tenant, 5, 0x50);
        let (p_e, _, _) = make_pending_and_ack(&tenant, 6, 0x60);

        let mut store = LocalFloorStore::open(&dir)?;
        let pending_path = dir.join(PENDING_JOURNAL_FILE);
        let seed_raw = format!("{}{}", encode_pending(&p0), encode_pending(&p0));
        fs::write(&pending_path, seed_raw.as_bytes())?;
        assert_eq!(store.recover_pending()?.len(), 2);

        #[cfg(unix)]
        let inode_before_a = {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&pending_path)?;
            (m.dev(), m.ino())
        };

        // 1. Pending append A writes bytes to the existing inode and fails at `sync_file`.
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            store.record_pending_intent(&p_a),
            Err(LocalStoreError::Io(_))
        ));

        // 2. Intervening successful append B MUST rewrite the validated raw prefix (including
        //    redundant `p0` lines and `p_a`) plus `p_b` onto a fresh inode BEFORE acknowledging B.
        fault_injection::reset_counts();
        store.record_pending_intent(&p_b)?;
        assert!(fault_injection::file_sync_successes() >= 1);
        assert!(fault_injection::dir_sync_successes() >= 1);
        let expected_after_b =
            format!("{seed_raw}{}{}", encode_pending(&p_a), encode_pending(&p_b));
        assert_eq!(fs::read(&pending_path)?, expected_after_b.as_bytes());
        #[cfg(unix)]
        let inode_after_b = {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&pending_path)?;
            let id = (m.dev(), m.ino());
            assert_ne!(id, inode_before_a);
            id
        };

        // Retrying A now observes the already-recovered fresh durable inode.
        store.record_pending_intent(&p_a)?;
        assert_eq!(fs::read(&pending_path)?, expected_after_b.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&pending_path)?;
            assert_eq!((m.dev(), m.ino()), inode_after_b);
        }

        // 3. Subsequent normal append C after recovery appends in place on the healthy fresh inode.
        store.record_pending_intent(&p_c)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&pending_path)?;
            assert_eq!((m.dev(), m.ino()), inode_after_b);
        }

        // 4. Failed D followed by failed E keeps the fresh-inode requirement sticky so retrying D
        //    replaces the inode.
        fault_injection::fail_next_file_syncs(2);
        assert!(matches!(
            store.record_pending_intent(&p_d),
            Err(LocalStoreError::Io(_))
        ));
        assert!(matches!(
            store.record_pending_intent(&p_e),
            Err(LocalStoreError::Io(_))
        ));
        store.record_pending_intent(&p_d)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&pending_path)?;
            assert_ne!((m.dev(), m.ino()), inode_after_b);
        }
        let recovered = store.recover_pending()?;
        assert!(recovered.contains(&p_d));
        assert!(!recovered.contains(&p_e));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pending_intent_per_tenant_quota_isolates_tenants_and_withdraw_archives_evidence()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("pending-quota-withdraw");
        // Zero capacity bounds fail closed.
        assert!(matches!(
            LocalFloorStore::open_with_limits(&dir, 0, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_limits(&dir, MAX_STAGED_FILE_BYTES, 0),
            Err(LocalStoreError::InvalidInput(_))
        ));

        let mut store = LocalFloorStore::open_with_limits(&dir, MAX_STAGED_FILE_BYTES, 2)?;
        let tenant_a = sample_tenant("a1")?;
        let tenant_b = sample_tenant("b1")?;

        // Withdrawing when `pending.journal` does not yet exist is a clean no-op.
        assert_eq!(
            store.withdraw_pending_intent(&tenant_a, 1)?,
            PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: 0,
            }
        );

        let (a1, a1_ack, a1_cp) = make_pending_and_ack(&tenant_a, 1, 0xA1);
        let (a2, _, _) = make_pending_and_ack(&tenant_a, 2, 0xA2);
        let (a3, _, _) = make_pending_and_ack(&tenant_a, 3, 0xA3);
        let (b1, _, _) = make_pending_and_ack(&tenant_b, 1, 0xB1);

        // Seed a redundant duplicate line for `a1` so we verify both distinct-sequence counting
        // and verbatim archive preservation on withdrawal.
        store.record_pending_intent(&a1)?;
        let pending_path = dir.join(PENDING_JOURNAL_FILE);
        let dup_raw = format!("{}{}", encode_pending(&a1), encode_pending(&a1));
        fs::write(&pending_path, dup_raw.as_bytes())?;

        // Tenant A fills its 2-intent quota (`a1`, `a2`); exact retry still succeeds, 3rd distinct
        // sequence fails closed with `CapacityExceeded`, while Tenant B remains completely
        // unaffected.
        store.record_pending_intent(&a2)?;
        store.record_pending_intent(&a1)?;
        assert!(matches!(
            store.record_pending_intent(&a3),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        store.record_pending_intent(&b1)?;

        // Withdrawing a non-matching `(tenant_a, 99)` or `(tenant_b, 2)` leaves state untouched
        // and creates no archive.
        assert_eq!(
            store.withdraw_pending_intent(&tenant_a, 99)?,
            PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: 4,
            }
        );
        assert_eq!(
            store.withdraw_pending_intent(&tenant_b, 2)?,
            PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: 4,
            }
        );

        let pre_withdraw_raw = fs::read(&pending_path)?;
        // Withdraw abandoned `(tenant_a, 1)` (removing both redundant lines while preserving
        // `(tenant_a, 2)` and `(tenant_b, 1)`).
        let withdrawal = store.withdraw_pending_intent(&tenant_a, 1)?;
        assert_eq!(
            withdrawal,
            PendingIntentWithdrawal {
                archived_generation: Some(String::from("pending.journal.gen.00000001")),
                removed_entries: 2,
                remaining_entries: 2,
            }
        );
        assert_eq!(
            fs::read(dir.join("pending.journal.gen.00000001"))?,
            pre_withdraw_raw
        );
        let remaining = store.recover_pending()?;
        assert_eq!(remaining, vec![a2.clone(), b1.clone()]);

        // Withdrawn intent cannot be committed without re-recording it, and freeing the slot
        // allows tenant A to record `a3`.
        assert!(matches!(
            store.commit_anchored_advance(&a1, &a1_ack, a1_cp, None),
            Err(LocalStoreError::PendingIntentRequired)
        ));
        store.record_pending_intent(&a3)?;
        assert!(store.recover_pending()?.contains(&a3));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pending_sync_failure_recovery_enforces_fresh_inode_across_reopen_clone_and_second_handle()
    -> Result<(), LocalStoreError> {
        let _guard = fault_injection::arm();
        let dir = temp_dir("pending-cross-handle-recovery");
        let tenant = sample_tenant("e6")?;
        let (p0, _, _) = make_pending_and_ack(&tenant, 1, 0x10);
        let (p1, _, _) = make_pending_and_ack(&tenant, 2, 0x20);
        let (p2, _, _) = make_pending_and_ack(&tenant, 3, 0x30);
        let (p3, _, _) = make_pending_and_ack(&tenant, 4, 0x40);
        let (p4, _, _) = make_pending_and_ack(&tenant, 5, 0x50);
        let (p5, _, _) = make_pending_and_ack(&tenant, 6, 0x60);
        let (p6, _, _) = make_pending_and_ack(&tenant, 7, 0x70);
        let (p7, _, _) = make_pending_and_ack(&tenant, 8, 0x80);

        let pending_path = dir.join(PENDING_JOURNAL_FILE);
        let mut primary = LocalFloorStore::open(&dir)?;
        let seed_raw = format!("{}{}", encode_pending(&p0), encode_pending(&p0));
        fs::write(&pending_path, seed_raw.as_bytes())?;
        assert_eq!(primary.recover_pending()?.len(), 2);

        // Helper closure to snapshot `(dev, ino)` on Unix.
        #[cfg(unix)]
        let inode_of = |path: &Path| -> Result<(u64, u64), LocalStoreError> {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(path)?;
            Ok((m.dev(), m.ino()))
        };

        // 1. Drop and reopen after failed in-place append -> `recover_pending` replaces inode
        //    and preserves raw duplicate-bearing bytes verbatim.
        #[cfg(unix)]
        let ino1 = inode_of(&pending_path)?;
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            primary.record_pending_intent(&p1),
            Err(LocalStoreError::Io(_))
        ));
        let expected1 = format!("{seed_raw}{}", encode_pending(&p1));
        drop(primary);
        let mut reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.recover_pending()?.len(), 3);
        assert_eq!(fs::read(&pending_path)?, expected1.as_bytes());
        #[cfg(unix)]
        let ino2 = {
            let id = inode_of(&pending_path)?;
            assert_ne!(id, ino1);
            id
        };

        // 2. Clone created BEFORE failure and clone created AFTER failure both enforce fresh inode:
        //    pre-cloned handle recovers via duplicate `record_pending_intent`; post-cloned handle
        //    recovers via new `record_pending_intent`.
        let mut clone_before = reopened.clone();
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            reopened.record_pending_intent(&p2),
            Err(LocalStoreError::Io(_))
        ));
        let expected2 = format!("{expected1}{}", encode_pending(&p2));
        let mut clone_after = reopened.clone();
        clone_before.record_pending_intent(&p2)?;
        assert_eq!(fs::read(&pending_path)?, expected2.as_bytes());
        #[cfg(unix)]
        let ino3 = {
            let id = inode_of(&pending_path)?;
            assert_ne!(id, ino2);
            id
        };

        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            clone_before.record_pending_intent(&p3),
            Err(LocalStoreError::Io(_))
        ));
        let expected3 = format!("{expected2}{}{}", encode_pending(&p3), encode_pending(&p4));
        clone_after.record_pending_intent(&p4)?;
        assert_eq!(fs::read(&pending_path)?, expected3.as_bytes());
        #[cfg(unix)]
        assert_ne!(inode_of(&pending_path)?, ino3);

        // 3. Pre-existing second handle (both unverified and pre-verified) observes another
        //    writer's failed in-place append (length growth `L1 -> L2` on the same inode) and
        //    recovers onto a fresh durable inode with raw bytes preserved verbatim.
        let dir2 = temp_dir("pending-pre-existing-handle");
        let mut h_writer = LocalFloorStore::open(&dir2)?;
        let h_reader_unverified = LocalFloorStore::open(&dir2)?;
        let p_path2 = dir2.join(PENDING_JOURNAL_FILE);
        h_writer.record_pending_intent(&p5)?;
        #[cfg(unix)]
        let ino_a = inode_of(&p_path2)?;
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            h_writer.record_pending_intent(&p6),
            Err(LocalStoreError::Io(_))
        ));
        let expected_dir2 = format!("{}{}", encode_pending(&p5), encode_pending(&p6));
        assert_eq!(h_reader_unverified.recover_pending()?.len(), 2);
        assert_eq!(fs::read(&p_path2)?, expected_dir2.as_bytes());
        #[cfg(unix)]
        let ino_b = {
            let id = inode_of(&p_path2)?;
            assert_ne!(id, ino_a);
            id
        };
        // `h_reader_unverified` is now verified at `(ino_b, expected_dir2.len())`. Simulate an
        // in-place append of `p7` on `ino_b` whose fsync failed (leaving `ino_b` longer without
        // replacing the inode): `h_reader_unverified` must detect `len` mismatch and rewrite onto
        // a fresh durable inode `ino_c != ino_b`.
        let mut raw_append = fs::OpenOptions::new().append(true).open(&p_path2)?;
        raw_append.write_all(encode_pending(&p7).as_bytes())?;
        drop(raw_append);
        let expected_dir2_after_p7 = format!("{expected_dir2}{}", encode_pending(&p7));
        assert_eq!(h_reader_unverified.recover_pending()?.len(), 3);
        assert_eq!(fs::read(&p_path2)?, expected_dir2_after_p7.as_bytes());
        #[cfg(unix)]
        let ino_c = {
            let id = inode_of(&p_path2)?;
            assert_ne!(id, ino_b);
            id
        };
        // Subsequent new append through `h_writer` (whose cached durability was invalidated) also
        // enforces a fresh inode on the first unverified write.
        let (p8, _, _) = make_pending_and_ack(&tenant, 9, 0x90);
        let expected_dir2_after_p8 = format!("{expected_dir2_after_p7}{}", encode_pending(&p8));
        h_writer.record_pending_intent(&p8)?;
        assert_eq!(fs::read(&p_path2)?, expected_dir2_after_p8.as_bytes());
        #[cfg(unix)]
        assert_ne!(inode_of(&p_path2)?, ino_c);

        // 4. Cross-handle deletion of `pending.journal` while `h_writer` still holds cached
        //    durability metadata treats `NotFound` as unverified (`Ok(false)`) rather than an I/O
        //    error so the next `record_pending_intent` cleanly recreates the file.
        let (p9, _, _) = make_pending_and_ack(&tenant, 10, 0xA0);
        fs::remove_file(&p_path2)?;
        assert!(!h_writer.is_pending_durably_verified()?);
        h_writer.record_pending_intent(&p9)?;
        assert_eq!(h_writer.recover_pending()?, vec![p9]);

        let _ = fs::remove_dir_all(&dir2);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn repair_requires_existing_initialized_floor_store_and_atomic_generation_archive()
    -> Result<(), LocalStoreError> {
        let _guard = fault_injection::arm();
        let missing = temp_dir("repair-missing-root");
        assert!(!missing.exists());
        assert!(matches!(
            LocalFloorStore::repair_torn_journal_tail(&missing),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&missing),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(!missing.exists());

        // Existing empty directory must fail closed with StoreNotFound without creating `.munio.lock`
        // or `.munio-store-kind`.
        let empty = temp_dir("repair-empty-root");
        fs::create_dir_all(&empty)?;
        assert!(matches!(
            LocalFloorStore::repair_torn_journal_tail(&empty),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&empty),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(!empty.join(".munio.lock").exists());
        assert!(!empty.join(crate::staging::STORE_KIND_FILE).exists());

        // Non-directory path (regular file) fails closed with InvalidInput.
        let file_path = empty.join("not-a-dir");
        fs::write(&file_path, b"x")?;
        assert!(matches!(
            LocalFloorStore::repair_torn_journal_tail(&file_path),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&file_path),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Symlink root must be rejected without following.
        #[cfg(unix)]
        {
            let target_dir = temp_dir("repair-symlink-target");
            let _store = LocalFloorStore::open(&target_dir)?;
            let symlink_root = empty.join("symlink-root");
            std::os::unix::fs::symlink(&target_dir, &symlink_root)?;
            assert!(matches!(
                LocalFloorStore::repair_torn_journal_tail(&symlink_root),
                Err(LocalStoreError::InvalidInput(_))
            ));
            assert!(matches!(
                LocalFloorStore::repair_corrupt_wal(&symlink_root),
                Err(LocalStoreError::InvalidInput(_))
            ));
            let _ = fs::remove_dir_all(&target_dir);
        }

        // Failed `sync_file` during `compact_floor_journal` generation archival must not leave a
        // truncated `.gen.00000001` archive or orphaned temp file behind.
        let compact_dir = temp_dir("atomic-gen-archive");
        let tenant = sample_tenant("f9")?;
        let mut store = LocalFloorStore::open(&compact_dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&cp1))?;
        let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&cp2))?;

        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            store.compact_floor_journal(),
            Err(LocalStoreError::Io(_))
        ));
        assert!(!compact_dir.join("floors.journal.gen.00000001").exists());
        for entry in fs::read_dir(&compact_dir)? {
            let name = entry?.file_name();
            let s = name.to_string_lossy();
            assert!(!s.starts_with(".tmp."), "leaked temp file {s}");
        }
        // Retry without fault publishes generation 1 cleanly.
        let compaction = store.compact_floor_journal()?;
        assert_eq!(
            compaction.archived_generation.as_deref(),
            Some("floors.journal.gen.00000001")
        );
        assert!(compact_dir.join("floors.journal.gen.00000001").exists());

        let _ = fs::remove_dir_all(&compact_dir);
        let _ = fs::remove_dir_all(&empty);
        Ok(())
    }
}

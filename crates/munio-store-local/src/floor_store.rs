//! Crash-recoverable, write-ahead-logged local monotonic trust-floor store.
//!
//! Enforces `munio_kernel::trust::evaluate_trust_floor` and
//! `munio_kernel::trust::commit_advance` before persisting any checkpoint. Every floor advance
//! requires a durably recorded pending intent (`pending.journal`) and verified anchor
//! acknowledgement (`AnchorAckState::AssertedVerified`), and commits through a durable
//! write-ahead log (`commit.wal`) under an OS-backed exclusive directory lock so crashes between
//! active-floor publication and `floors.journal` append recover idempotently on reopen.

use std::fs;
use std::path::{Path, PathBuf};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{FloorCheckpoint, MonotonicFloorStore};
use munio_kernel::trust::{
    AdvanceOutcome, AnchorAckState, PendingAdvance, commit_advance, evaluate_trust_floor,
};

use crate::LocalStoreError;
use crate::staging::{
    ExclusiveDirLock, FLOOR_STORE_KIND, MAX_STAGED_FILE_BYTES, append_line_and_sync,
    atomic_write_and_sync, atomic_write_raw_unchecked, create_dir_all_synced, ensure_store_kind,
    preflight_append_target, quarantine_torn_tail_bytes, read_regular_file_bounded,
    read_regular_utf8_bounded, reclaim_orphan_temp_files, sync_dir,
};

const FLOOR_RECORD_VERSION: &str = "v1";
const PENDING_RECORD_VERSION: &str = "pending-v1";
const WAL_V1_RECORD_VERSION: &str = "wal-v1";
const WAL_V2_RECORD_VERSION: &str = "wal-v2";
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
    let epoch = epoch_raw
        .parse::<u64>()
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid epoch integer"))?;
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

fn encode_pending_with_version(version: &str, pending: &PendingAdvance) -> String {
    format!(
        "{version}|{}|{}|{}|{}|{}\n",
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
    let trust_root_id = trust_root_raw
        .parse::<u64>()
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid pending trust_root_id"))?;
    let role_id = role_raw
        .parse::<u64>()
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid pending role_id"))?;
    let sequence = sequence_raw
        .parse::<u64>()
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid pending sequence"))?;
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

fn decode_pending_with_version(
    line: &str,
    expected_version: &str,
) -> Result<PendingAdvance, LocalStoreError> {
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let fields: Vec<&str> = trimmed.split('|').collect();
    let Some((&version, rest)) = fields.split_first() else {
        return Err(LocalStoreError::CorruptedRecord("missing pending version"));
    };
    if version != expected_version {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected pending record version",
        ));
    }
    parse_pending_fields(rest)
}

fn encode_pending(pending: &PendingAdvance) -> String {
    encode_pending_with_version(PENDING_RECORD_VERSION, pending)
}

fn decode_pending(line: &str) -> Result<PendingAdvance, LocalStoreError> {
    decode_pending_with_version(line, PENDING_RECORD_VERSION)
}

fn encode_wal(entry: &CommitWalEntry) -> String {
    match &entry.anchor {
        None => format!(
            "{WAL_V2_RECORD_VERSION}|{}|{}|{}|{}|{}|{WAL_ANCHOR_NONE_TAG}\n",
            entry.pending.tenant_id,
            entry.pending.trust_root_id,
            entry.pending.role_id,
            entry.pending.sequence,
            entry.pending.checkpoint_digest.to_hex()
        ),
        Some(anchor) => format!(
            "{WAL_V2_RECORD_VERSION}|{}|{}|{}|{}|{}|{WAL_ANCHOR_SOME_TAG}|{}|{}|{}\n",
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

fn decode_wal(raw: &str) -> Result<CommitWalEntry, LocalStoreError> {
    if !raw.ends_with('\n') {
        return Err(LocalStoreError::CorruptedRecord(
            "unterminated commit WAL record",
        ));
    }
    let mut lines = raw.lines();
    let first = lines
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("empty commit WAL record"))?;
    if lines.next().is_some() {
        return Err(LocalStoreError::CorruptedRecord(
            "multiple lines in commit WAL record",
        ));
    }
    let fields: Vec<&str> = first.split('|').collect();
    match fields.as_slice() {
        [WAL_V1_RECORD_VERSION, pending_fields @ ..] => {
            let pending = parse_pending_fields(pending_fields)?;
            Ok(CommitWalEntry {
                pending,
                anchor: None,
            })
        }
        [
            WAL_V2_RECORD_VERSION,
            tenant,
            trust_root,
            role,
            sequence,
            digest,
            WAL_ANCHOR_NONE_TAG,
        ] => {
            let pending = parse_pending_fields(&[tenant, trust_root, role, sequence, digest])?;
            Ok(CommitWalEntry {
                pending,
                anchor: None,
            })
        }
        [
            WAL_V2_RECORD_VERSION,
            tenant,
            trust_root,
            role,
            sequence,
            digest,
            WAL_ANCHOR_SOME_TAG,
            anchor_tenant,
            anchor_epoch,
            anchor_digest,
        ] => {
            let pending = parse_pending_fields(&[tenant, trust_root, role, sequence, digest])?;
            let anchor = parse_checkpoint_fields(&[anchor_tenant, anchor_epoch, anchor_digest])?;
            Ok(CommitWalEntry {
                pending,
                anchor: Some(anchor),
            })
        }
        _ => Err(LocalStoreError::CorruptedRecord(
            "invalid commit WAL record",
        )),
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
    for line in raw.lines() {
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
    for line in raw.lines() {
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

/// Local filesystem implementation of [`MonotonicFloorStore`] with strict anchor-first two-phase
/// commits and crash-safe write-ahead recovery.
///
/// Unanchored direct calls to [`MonotonicFloorStore::compare_and_advance`] fail closed with
/// [`LocalStoreError::UnsupportedOperation`]; callers must persist an intent with
/// [`Self::record_pending_intent`] and commit with [`Self::commit_anchored_advance`].
///
/// # Concurrency and Lock Contention
///
/// Every synchronized method acquires a non-blocking [`ExclusiveDirLock`] and surfaces
/// [`LocalStoreError::LockContended`] when another writer or reader holds the directory lock.
/// Callers must treat [`LocalStoreError::LockContended`] as a retryable error (using bounded
/// backoff or external serialization) and must never interpret lock contention as absence of a
/// persisted floor checkpoint.
#[derive(Debug, Clone)]
pub struct LocalFloorStore {
    root: PathBuf,
}

impl LocalFloorStore {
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
        let root = root.into();
        create_dir_all_synced(&root)?;
        let _lock = ExclusiveDirLock::acquire(&root)?;
        ensure_store_kind(&root, FLOOR_STORE_KIND, &["receipts.journal"])?;
        let floors_dir = root.join("floors");
        create_dir_all_synced(&floors_dir)?;
        let _ = reclaim_orphan_temp_files(&root)?;
        let _ = reclaim_orphan_temp_files(&floors_dir)?;
        let store = Self { root };
        store.recover_wal_locked()?;
        let _ = store.read_journal_unlocked()?;
        let _ = store.read_pending_unlocked()?;
        Ok(store)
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

    fn read_floor_unlocked(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
        let path = self.floors_dir().join(floor_file_name(tenant_id));
        let Some(raw) = read_regular_utf8_bounded(&path, MAX_STAGED_FILE_BYTES)? else {
            return Ok(None);
        };
        if !raw.ends_with('\n') {
            return Err(LocalStoreError::CorruptedRecord(
                "unterminated floor record",
            ));
        }
        let checkpoint = decode_checkpoint(&raw)?;
        if checkpoint.tenant_id != *tenant_id {
            return Err(LocalStoreError::CorruptedRecord(
                "floor file tenant_id does not match requested tenant",
            ));
        }
        Ok(Some(checkpoint))
    }

    fn read_journal_unlocked(&self) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
        let Some(raw) = read_regular_utf8_bounded(&self.journal_path(), MAX_STAGED_FILE_BYTES)?
        else {
            return Ok(Vec::new());
        };
        parse_floor_journal_lines(&raw)
    }

    fn read_pending_unlocked(&self) -> Result<Vec<PendingAdvance>, LocalStoreError> {
        let Some(raw) =
            read_regular_utf8_bounded(&self.pending_journal_path(), MAX_STAGED_FILE_BYTES)?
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
            MAX_STAGED_FILE_BYTES,
        )?;
        Ok(())
    }

    fn apply_wal_locked(&self, wal_entry: &CommitWalEntry) -> Result<(), LocalStoreError> {
        let target = checkpoint_from_pending(&wal_entry.pending);
        let encoded = encode_checkpoint(&target);

        // 1. Publish or verify active per-tenant floor file, enforcing kernel monotonicity with
        //    the exact anchor context recorded in the WAL entry.
        let current = self.read_floor_unlocked(&target.tenant_id)?;
        if current.as_ref() != Some(&target) {
            let _ = evaluate_trust_floor(current.as_ref(), wal_entry.anchor.as_ref(), &target)?;
            let file_name = floor_file_name(&target.tenant_id);
            let _ = atomic_write_and_sync(&self.floors_dir(), &file_name, encoded.as_bytes())?;
        }

        // 2. Ensure `floors.journal` contains the exact committed transition (idempotent).
        let journal = self.read_journal_unlocked()?;
        let mut already_journaled = false;
        for entry in &journal {
            if entry.tenant_id == target.tenant_id && entry.epoch == target.epoch {
                if entry.state_digest != target.state_digest {
                    return Err(LocalStoreError::CorruptedRecord(
                        "floor journal diverges from committed WAL checkpoint",
                    ));
                }
                already_journaled = true;
            }
        }
        if !already_journaled {
            append_line_and_sync(&self.journal_path(), &encoded)?;
        }

        // 3. Compact resolved pending intent from `pending.journal`.
        let pending_entries = self.read_pending_unlocked()?;
        if pending_entries
            .iter()
            .any(|item| item == &wal_entry.pending)
        {
            let remaining: Vec<PendingAdvance> = pending_entries
                .into_iter()
                .filter(|item| item != &wal_entry.pending)
                .collect();
            self.write_pending_compacted_locked(&remaining)?;
        }

        // 4. Remove `commit.wal` and flush parent directory entry deletion.
        fs::remove_file(self.wal_path())?;
        sync_dir(&self.root)?;
        Ok(())
    }

    fn recover_wal_locked(&self) -> Result<(), LocalStoreError> {
        let Some(raw) = read_regular_utf8_bounded(&self.wal_path(), MAX_STAGED_FILE_BYTES)? else {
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
    /// Returns [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::Kernel`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn repair_torn_journal_tail(
        root: impl AsRef<Path>,
    ) -> Result<FloorJournalRepair, LocalStoreError> {
        let root = root.as_ref().to_path_buf();
        let _lock = ExclusiveDirLock::acquire(&root)?;
        ensure_store_kind(&root, FLOOR_STORE_KIND, &["receipts.journal"])?;
        let floors_torn_bytes =
            repair_single_journal_tail(&root, FLOORS_JOURNAL_FILE, parse_floor_journal_lines)?;
        let pending_torn_bytes =
            repair_single_journal_tail(&root, PENDING_JOURNAL_FILE, parse_pending_journal_lines)?;
        let store = Self { root };
        store.recover_wal_locked()?;
        Ok(FloorJournalRepair {
            floors_torn_bytes,
            pending_torn_bytes,
        })
    }

    /// Durably record an unacknowledged pending advance intent without modifying the active floor.
    ///
    /// Replays any in-flight WAL first, deduplicates identical pending intents idempotently, and
    /// rejects conflicting digests for the same `(tenant_id, trust_root_id, role_id, sequence)`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] on conflicting pending intent,
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn record_pending_intent(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<(), LocalStoreError> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        self.recover_wal_locked()?;
        let existing = self.read_pending_unlocked()?;
        for item in &existing {
            if item == pending {
                return Ok(());
            }
            if item.tenant_id == pending.tenant_id
                && item.trust_root_id == pending.trust_root_id
                && item.role_id == pending.role_id
                && item.sequence == pending.sequence
            {
                return Err(LocalStoreError::InvalidInput(
                    "conflicting pending advance intent for same sequence",
                ));
            }
        }
        let line = encode_pending(pending);
        append_line_and_sync(&self.pending_journal_path(), &line)
    }

    /// Reconcile any interrupted `commit.wal` transition and return all remaining unresolved
    /// pending advance intents from `pending.journal`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn recover_pending(&self) -> Result<Vec<PendingAdvance>, LocalStoreError> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        self.recover_wal_locked()?;
        self.read_pending_unlocked()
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
    /// compacts the resolved intent out of `pending.journal` and removes `commit.wal`.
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

        let pending_entries = self.read_pending_unlocked()?;
        if !pending_entries.iter().any(|item| item == pending) {
            return Err(LocalStoreError::PendingIntentRequired);
        }

        let _ = self.read_journal_unlocked()?;
        let encoded = encode_checkpoint(&next);
        let _ = preflight_append_target(
            &self.journal_path(),
            encoded.len() as u64,
            MAX_STAGED_FILE_BYTES,
        )?;

        let current = self.read_floor_unlocked(&next.tenant_id)?;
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
            MAX_STAGED_FILE_BYTES,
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
        self.read_journal_unlocked()
    }
}

impl MonotonicFloorStore for LocalFloorStore {
    type Error = LocalStoreError;

    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        self.recover_wal_locked()?;
        self.read_floor_unlocked(tenant_id)
    }

    fn compare_and_advance(&mut self, _next: FloorCheckpoint) -> Result<(), Self::Error> {
        Err(LocalStoreError::UnsupportedOperation(
            "unanchored compare_and_advance is disabled; use record_pending_intent and commit_anchored_advance",
        ))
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

        // Equal-epoch replay, downgrade, and non-contiguous epoch jump are rejected by the kernel.
        store.record_pending_intent(&p1)?;
        assert!(matches!(
            store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&cp1)),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 1
            }))
        ));
        let (p0, ack0, cp0) = make_pending_and_ack(&tenant, 0, 0x00);
        store.record_pending_intent(&p0)?;
        assert!(matches!(
            store.commit_anchored_advance(&p0, &ack0, cp0, None),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 0
            }))
        ));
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

        // Crash point 1: legacy `wal-v1` persisted before active floor or journal written.
        let (p1, _, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        store.record_pending_intent(&p1)?;
        fs::write(
            dir.join(COMMIT_WAL_FILE),
            encode_pending_with_version(WAL_V1_RECORD_VERSION, &p1),
        )?;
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

        // Tampered anchorless `wal-v1` AND `wal-v2|...|none` skipping an epoch (4 -> 6) fail
        // closed via kernel monotonicity.
        let (p6, _, _) = make_pending_and_ack(&tenant, 6, 0x66);
        fs::write(
            dir.join(COMMIT_WAL_FILE),
            encode_pending_with_version(WAL_V1_RECORD_VERSION, &p6),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::Kernel(
                KernelError::EpochJumpNotPermitted {
                    expected: 5,
                    candidate: 6
                }
            ))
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
                    store.record_pending_intent(&pending)?;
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
                    wal_store.record_pending_intent(&pending)?;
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

        // Orphan `.tmp.*` regular files in root and `floors/` are reclaimed on open.
        fs::write(dir.join(".tmp.orphan.1"), b"junk")?;
        fs::write(dir.join("floors").join(".tmp.floor.2"), b"junk")?;
        let _ = LocalFloorStore::open(&dir)?;
        assert!(!dir.join(".tmp.orphan.1").exists());
        assert!(!dir.join("floors").join(".tmp.floor.2").exists());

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

        // Divergent journal entry vs commit.wal fails closed on recovery.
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
        fs::remove_file(&path_a)?;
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
        assert_eq!(store.current_floor(&tenant_a)?, None);
        fs::remove_dir(&journal_dir)?;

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
    fn os_lock_holder_helper_for_subprocess_crash_recovery() -> Result<(), LocalStoreError> {
        let Ok(lock_dir) = std::env::var("MUNIO_TEST_LOCK_HOLDER_DIR") else {
            return Ok(());
        };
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
    fn torn_quarantine_collision_helper_for_fresh_process() -> Result<(), LocalStoreError> {
        let Ok(store_dir) = std::env::var("MUNIO_TEST_QUARANTINE_COLLISION_DIR") else {
            return Ok(());
        };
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
}

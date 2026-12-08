//! Tenant-scoped, append-only, fsynced durable receipt journal with incremental tail sync,
//! idempotent replay deduplication, and torn-tail quarantine repair.
//!
//! # Capacity Bound
//!
//! A single local receipt journal is bounded to [`MAX_STAGED_FILE_BYTES`] (`16 MiB`, roughly
//! `80,000` records at ~200 bytes/record) and fails closed with [`LocalStoreError::InvalidInput`]
//! once full so local disk consumption remains strictly bounded; operators archive or rotate
//! sealed journals before reaching capacity.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{DurableReceiptStore, ReceiptRecord, is_valid_receipt_id};

use crate::LocalStoreError;
use crate::staging::{
    ExclusiveDirLock, MAX_STAGED_FILE_BYTES, RECEIPT_STORE_KIND, append_line_and_sync_bounded,
    create_dir_all_synced, ensure_store_kind, preflight_append_target, quarantine_torn_tail_bytes,
    read_regular_file_bounded, reclaim_orphan_temp_files, verify_same_regular_file,
};

const RECEIPT_RECORD_VERSION: &str = "rcpt-v1";
const RECEIPTS_JOURNAL_FILE: &str = "receipts.journal";

fn validate_receipt_id(id: &str) -> Result<(), LocalStoreError> {
    if !is_valid_receipt_id(id) {
        return Err(LocalStoreError::InvalidInput(
            "receipt_id must be 1..=128 bytes of printable ASCII without '|'",
        ));
    }
    Ok(())
}

fn encode_receipt(record: &ReceiptRecord) -> String {
    format!(
        "{RECEIPT_RECORD_VERSION}|{}|{}|{}|{}\n",
        record.receipt_id,
        record.tenant_id.as_str(),
        record.floor_epoch,
        record.payload_digest.to_hex()
    )
}

fn decode_receipt(line: &str) -> Result<ReceiptRecord, LocalStoreError> {
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let mut parts = trimmed.split('|');
    let version = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing receipt version"))?;
    if version != RECEIPT_RECORD_VERSION {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected receipt record version",
        ));
    }
    let receipt_id = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing receipt_id"))?;
    let tenant_raw = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing tenant_id"))?;
    let epoch_raw = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing floor_epoch"))?;
    let digest_raw = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing payload_digest"))?;
    if parts.next().is_some() {
        return Err(LocalStoreError::CorruptedRecord(
            "trailing fields in receipt record",
        ));
    }
    validate_receipt_id(receipt_id)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid receipt_id in journal"))?;
    let tenant_id = TenantId::parse(tenant_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid tenant_id in journal"))?;
    let floor_epoch = epoch_raw
        .parse::<u64>()
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid floor_epoch in journal"))?;
    let payload_digest = Sha512Digest::from_hex(digest_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid payload_digest in journal"))?;
    Ok(ReceiptRecord {
        receipt_id: String::from(receipt_id),
        tenant_id,
        floor_epoch,
        payload_digest,
    })
}

#[derive(Debug, Default)]
struct JournalState {
    entries: Vec<ReceiptRecord>,
    index: BTreeMap<(TenantId, String), usize>,
    synced_offset: u64,
    #[cfg(unix)]
    synced_file_id: Option<(u64, u64)>,
}

impl JournalState {
    fn clear(&mut self) {
        self.entries.clear();
        self.index.clear();
        self.synced_offset = 0;
        #[cfg(unix)]
        {
            self.synced_file_id = None;
        }
    }

    fn ingest_lines(&mut self, chunk: &str) -> Result<(), LocalStoreError> {
        if !chunk.is_empty() && !chunk.ends_with('\n') {
            return Err(LocalStoreError::TornJournalTail(
                "unterminated trailing line in receipt journal",
            ));
        }
        let mut staged: Vec<ReceiptRecord> = Vec::new();
        let mut staged_index: BTreeMap<(TenantId, String), usize> = BTreeMap::new();
        for line in chunk.lines() {
            if line.is_empty() {
                return Err(LocalStoreError::CorruptedRecord(
                    "blank line in receipt journal",
                ));
            }
            let record = decode_receipt(line)?;
            let key = (record.tenant_id.clone(), record.receipt_id.clone());
            if let Some(&existing_idx) = self.index.get(&key) {
                if self.entries[existing_idx] != record {
                    return Err(LocalStoreError::ConflictingReceipt);
                }
            } else if let Some(&staged_idx) = staged_index.get(&key) {
                if staged[staged_idx] != record {
                    return Err(LocalStoreError::ConflictingReceipt);
                }
            } else {
                let idx = staged.len();
                staged_index.insert(key, idx);
                staged.push(record);
            }
        }
        for record in staged {
            let key = (record.tenant_id.clone(), record.receipt_id.clone());
            let idx = self.entries.len();
            self.index.insert(key, idx);
            self.entries.push(record);
        }
        Ok(())
    }

    fn sync_from_path(&mut self, path: &Path, max_bytes: u64) -> Result<(), LocalStoreError> {
        let lmeta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.clear();
                return Ok(());
            }
            Err(err) => return Err(LocalStoreError::Io(err)),
        };
        if !lmeta.file_type().is_file() {
            return Err(LocalStoreError::InvalidInput("path must be a regular file"));
        }

        let mut file = File::open(path)?;
        let fmeta = file.metadata()?;
        verify_same_regular_file(&lmeta, &fmeta)?;

        let file_len = fmeta.len();
        if file_len > max_bytes {
            return Err(LocalStoreError::InvalidInput(
                "file exceeds maximum permitted size",
            ));
        }

        #[cfg(unix)]
        let file_id = {
            use std::os::unix::fs::MetadataExt;
            (fmeta.dev(), fmeta.ino())
        };

        #[cfg(unix)]
        let can_incremental =
            self.synced_file_id == Some(file_id) && file_len >= self.synced_offset;
        #[cfg(not(unix))]
        let can_incremental = false;

        if can_incremental {
            if file_len == self.synced_offset {
                return Ok(());
            }
            let delta = file_len - self.synced_offset;
            let _ = file.seek(SeekFrom::Start(self.synced_offset))?;
            let mut buf = Vec::with_capacity(usize::try_from(delta).unwrap_or(0));
            let _ = file.take(delta.saturating_add(1)).read_to_end(&mut buf)?;
            if (buf.len() as u64) != delta {
                return Err(LocalStoreError::InvalidInput(
                    "journal size changed concurrently during locked read",
                ));
            }
            let text = String::from_utf8(buf)
                .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
            self.ingest_lines(&text)?;
            self.synced_offset = file_len;
            return Ok(());
        }

        // Full fail-closed reload (first open, file replacement/new inode, truncation, or non-Unix).
        let mut buf = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
        let _ = file
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)?;
        if (buf.len() as u64) > max_bytes {
            return Err(LocalStoreError::InvalidInput(
                "file exceeds maximum permitted size",
            ));
        }
        let text = String::from_utf8(buf)
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let mut rebuilt = Self::default();
        rebuilt.ingest_lines(&text)?;
        rebuilt.synced_offset = file_len;
        #[cfg(unix)]
        {
            rebuilt.synced_file_id = Some(file_id);
        }
        *self = rebuilt;
        Ok(())
    }
}

/// Tenant-scoped, append-only durable receipt journal backed by a single fsynced file.
///
/// Maintains an incremental `(dev, ino)` + byte-offset cache on Unix so steady-state appends and
/// reads scan only newly appended bytes (`O(delta)`), while automatically falling back to a full
/// fail-closed reload whenever the backing file is replaced or truncated.
///
/// # Concurrency and Lock Contention
///
/// Every synchronized method acquires a non-blocking [`ExclusiveDirLock`] and surfaces
/// [`LocalStoreError::LockContended`] when another writer or reader holds the directory lock.
/// Callers must treat [`LocalStoreError::LockContended`] as a retryable error (using bounded
/// backoff or external serialization) and must never interpret lock contention as absence of a
/// receipt.
#[derive(Debug)]
pub struct DurableReceiptJournal {
    root: PathBuf,
    max_bytes: u64,
    state: Mutex<JournalState>,
}

impl DurableReceiptJournal {
    fn open_with_max_bytes(
        root: impl Into<PathBuf>,
        max_bytes: u64,
    ) -> Result<Self, LocalStoreError> {
        let root = root.into();
        create_dir_all_synced(&root)?;
        let _lock = ExclusiveDirLock::acquire(&root)?;
        ensure_store_kind(
            &root,
            RECEIPT_STORE_KIND,
            &["floors", "floors.journal", "pending.journal", "commit.wal"],
        )?;
        let _ = reclaim_orphan_temp_files(&root)?;
        let path = root.join(RECEIPTS_JOURNAL_FILE);
        let mut state = JournalState::default();
        state.sync_from_path(&path, max_bytes)?;
        Ok(Self {
            root,
            max_bytes,
            state: Mutex::new(state),
        })
    }

    /// Open or initialize a durable receipt journal rooted at `root`.
    ///
    /// Verifies store-kind isolation (`.munio-store-kind`), reclaims orphaned `.tmp.*` files, and
    /// replays every existing record from `receipts.journal`, failing closed on any corrupted
    /// line, torn trailing line, or conflicting duplicate `(tenant_id, receipt_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::ConflictingReceipt`],
    /// [`LocalStoreError::InvalidInput`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, LocalStoreError> {
        Self::open_with_max_bytes(root, MAX_STAGED_FILE_BYTES)
    }

    /// Explicitly repair a torn trailing line on `receipts.journal` without silently dropping
    /// evidence or committed receipts.
    ///
    /// Acquires the exclusive store lock, validates every complete `\n`-terminated line (failing
    /// closed on any mid-file corruption or conflicting duplicate), copies the unterminated tail
    /// to a durable `receipts.journal.torn.<pid>.<seq>` quarantine file, and atomically rewrites
    /// `receipts.journal` to the validated prefix.
    ///
    /// Returns `Ok(Some(torn_bytes))` when a torn tail was quarantined, or `Ok(None)` when
    /// `receipts.journal` was already clean.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::ConflictingReceipt`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn repair_torn_journal_tail(
        root: impl AsRef<Path>,
    ) -> Result<Option<Vec<u8>>, LocalStoreError> {
        let root = root.as_ref().to_path_buf();
        let _lock = ExclusiveDirLock::acquire(&root)?;
        ensure_store_kind(
            &root,
            RECEIPT_STORE_KIND,
            &["floors", "floors.journal", "pending.journal", "commit.wal"],
        )?;
        let path = root.join(RECEIPTS_JOURNAL_FILE);
        let Some(bytes) = read_regular_file_bounded(&path, MAX_STAGED_FILE_BYTES)? else {
            return Ok(None);
        };
        if bytes.is_empty() || bytes.ends_with(b"\n") {
            let text = String::from_utf8(bytes)
                .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
            let mut probe = JournalState::default();
            probe.ingest_lines(&text)?;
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
        let mut probe = JournalState::default();
        probe.ingest_lines(prefix_text)?;

        let quarantined = quarantine_torn_tail_bytes(&root, RECEIPTS_JOURNAL_FILE, prefix, tail)?;
        Ok(Some(quarantined))
    }

    /// Return the root directory of this receipt journal.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the total number of unique `(tenant_id, receipt_id)` entries observed during the
    /// last synchronization across all tenants in this journal.
    ///
    /// Restricted to crate-internal diagnostics and tests; external callers must use
    /// [`DurableReceiptStore::list_receipts`] for a synchronized, tenant-scoped view.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.lock_state().entries.len()
    }

    /// Return `true` when no receipts were observed during the last synchronization.
    ///
    /// Restricted to crate-internal diagnostics and tests; external callers must use
    /// [`DurableReceiptStore::list_receipts`] for a synchronized, tenant-scoped view.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.lock_state().entries.is_empty()
    }

    fn journal_path(&self) -> PathBuf {
        self.root.join(RECEIPTS_JOURNAL_FILE)
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, JournalState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl DurableReceiptStore for DurableReceiptJournal {
    type Error = LocalStoreError;

    fn append_idempotent(&mut self, receipt: ReceiptRecord) -> Result<bool, Self::Error> {
        validate_receipt_id(&receipt.receipt_id)?;
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        let path = self.journal_path();
        let mut state = self.lock_state();
        state.sync_from_path(&path, self.max_bytes)?;

        let key = (receipt.tenant_id.clone(), receipt.receipt_id.clone());
        if let Some(&existing_idx) = state.index.get(&key) {
            if state.entries[existing_idx] == receipt {
                return Ok(false);
            }
            return Err(LocalStoreError::ConflictingReceipt);
        }

        let line = encode_receipt(&receipt);
        let _ = preflight_append_target(&path, line.len() as u64, self.max_bytes)?;
        append_line_and_sync_bounded(&path, &line, self.max_bytes)?;

        let meta = fs::symlink_metadata(&path)?;
        state.synced_offset = meta.len();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            state.synced_file_id = Some((meta.dev(), meta.ino()));
        }
        let idx = state.entries.len();
        state.index.insert(key, idx);
        state.entries.push(receipt);
        Ok(true)
    }

    fn contains(&self, tenant_id: &TenantId, receipt_id: &str) -> Result<bool, Self::Error> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        let path = self.journal_path();
        let mut state = self.lock_state();
        state.sync_from_path(&path, self.max_bytes)?;
        Ok(state
            .index
            .contains_key(&(tenant_id.clone(), String::from(receipt_id))))
    }

    fn list_receipts(&self, tenant_id: &TenantId) -> Result<Vec<ReceiptRecord>, Self::Error> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        let path = self.journal_path();
        let mut state = self.lock_state();
        state.sync_from_path(&path, self.max_bytes)?;
        Ok(state
            .entries
            .iter()
            .filter(|entry| entry.tenant_id == *tenant_id)
            .cloned()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    use munio_contracts::ports::MAX_RECEIPT_ID_LEN;
    use munio_kernel::KernelError;
    use munio_kernel::trust::AdvanceOutcome;

    use super::*;
    use crate::{LocalFloorStore, LocalStagingStore};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("munio-receipt-journal-{label}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn tenant(suffix: &str) -> Result<TenantId, LocalStoreError> {
        TenantId::parse(&format!("11111111-2222-3333-4444-5555555555{suffix}"))
            .map_err(|_| LocalStoreError::InvalidInput("tenant"))
    }

    fn sample_receipt_for(tenant_id: &TenantId, id: &str, epoch: u64, fill: u8) -> ReceiptRecord {
        ReceiptRecord {
            receipt_id: String::from(id),
            tenant_id: tenant_id.clone(),
            floor_epoch: epoch,
            payload_digest: Sha512Digest::from_bytes([fill; 64]),
        }
    }

    #[test]
    fn receipt_journal_enforces_strict_tenant_isolation_and_idempotency()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("tenant-dedup");
        let tenant_a = tenant("01")?;
        let tenant_b = tenant("02")?;
        let mut journal = DurableReceiptJournal::open(&dir)?;
        assert_eq!(journal.root(), dir.as_path());
        assert!(journal.is_empty());
        assert_eq!(journal.len(), 0);

        // Tenant A records `rcpt-shared`.
        let a1 = sample_receipt_for(&tenant_a, "rcpt-shared", 1, 0x11);
        assert!(journal.append_idempotent(a1.clone())?);
        assert!(!journal.append_idempotent(a1.clone())?);
        assert!(journal.contains(&tenant_a, "rcpt-shared")?);
        // Tenant B cannot observe Tenant A's receipt (zero cross-tenant existence oracle).
        assert!(!journal.contains(&tenant_b, "rcpt-shared")?);
        assert!(journal.list_receipts(&tenant_b)?.is_empty());

        // Tenant B can independently record the SAME `receipt_id` with a different payload digest
        // without cross-tenant DoS or conflict.
        let b1 = sample_receipt_for(&tenant_b, "rcpt-shared", 4, 0xBB);
        assert!(journal.append_idempotent(b1.clone())?);
        assert!(!journal.append_idempotent(b1.clone())?);
        assert!(journal.contains(&tenant_b, "rcpt-shared")?);
        assert_eq!(journal.list_receipts(&tenant_a)?, vec![a1.clone()]);
        assert_eq!(journal.list_receipts(&tenant_b)?, vec![b1.clone()]);
        assert_eq!(journal.len(), 2);
        assert!(!journal.is_empty());

        // Same `(tenant_a, rcpt-shared)` with different digest is still rejected fail-closed.
        let a1_conflict = sample_receipt_for(&tenant_a, "rcpt-shared", 1, 0x22);
        assert!(matches!(
            journal.append_idempotent(a1_conflict),
            Err(LocalStoreError::ConflictingReceipt)
        ));

        // Exact 128-byte receipt_id succeeds; 129-byte and invalid ids are rejected.
        let max_id = "r".repeat(MAX_RECEIPT_ID_LEN);
        let r_max = sample_receipt_for(&tenant_a, &max_id, 2, 0x30);
        assert!(journal.append_idempotent(r_max.clone())?);
        for bad_id in ["", "a|b", "a b", &"x".repeat(MAX_RECEIPT_ID_LEN + 1)] {
            let bad = sample_receipt_for(&tenant_a, bad_id, 1, 0x33);
            assert!(matches!(
                journal.append_idempotent(bad),
                Err(LocalStoreError::InvalidInput(_))
            ));
        }

        // Cross-handle incremental tail synchronization detects external appends, replays, and conflicts.
        let mut second_handle = DurableReceiptJournal::open(&dir)?;
        assert_eq!(
            second_handle.list_receipts(&tenant_a)?,
            vec![a1.clone(), r_max.clone()]
        );
        let r_ext = sample_receipt_for(&tenant_a, "rcpt-external", 3, 0x44);
        assert!(second_handle.append_idempotent(r_ext.clone())?);
        assert!(journal.contains(&tenant_a, "rcpt-external")?);
        assert!(!journal.contains(&tenant_b, "rcpt-external")?);
        assert_eq!(
            journal.list_receipts(&tenant_a)?,
            vec![a1, r_max, r_ext.clone()]
        );
        assert!(!journal.append_idempotent(r_ext)?);
        let r_ext_conflict = sample_receipt_for(&tenant_a, "rcpt-external", 3, 0x55);
        assert!(matches!(
            journal.append_idempotent(r_ext_conflict),
            Err(LocalStoreError::ConflictingReceipt)
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn receipt_journal_incremental_sync_handles_many_appends_inode_replacement_and_capacity()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("incremental-capacity");
        let t = tenant("07")?;
        let mut journal = DurableReceiptJournal::open(&dir)?;

        // Append 250 receipts sequentially (O(1) steady-state per append on Unix).
        for idx in 0u64..250 {
            let rec = sample_receipt_for(&t, &format!("rcpt-{idx:04}"), idx, (idx % 251) as u8);
            assert!(journal.append_idempotent(rec)?);
        }
        assert_eq!(journal.len(), 250);
        assert!(journal.contains(&t, "rcpt-0249")?);
        assert_eq!(journal.list_receipts(&t)?.len(), 250);

        // Incremental tail sync accepts an identical duplicate of an already-synced receipt and
        // rejects a conflicting duplicate fail-closed without corrupting cached state.
        let dup_identical = sample_receipt_for(&t, "rcpt-0000", 0, 0);
        let mut f_dup = fs::OpenOptions::new()
            .append(true)
            .open(dir.join(RECEIPTS_JOURNAL_FILE))?;
        f_dup.write_all(encode_receipt(&dup_identical).as_bytes())?;
        drop(f_dup);
        assert_eq!(journal.list_receipts(&t)?.len(), 250);

        let dup_conflict = sample_receipt_for(&t, "rcpt-0000", 0, 0xEE);
        let mut f_conflict = fs::OpenOptions::new()
            .append(true)
            .open(dir.join(RECEIPTS_JOURNAL_FILE))?;
        f_conflict.write_all(encode_receipt(&dup_conflict).as_bytes())?;
        drop(f_conflict);
        assert!(matches!(
            journal.contains(&t, "rcpt-0000"),
            Err(LocalStoreError::ConflictingReceipt)
        ));
        assert_eq!(journal.len(), 250);

        // Replacing the journal file with a new inode (both smaller and larger than the prior
        // offset) forces a full fail-closed reload rather than an incremental tail seek.
        let replacement = sample_receipt_for(&t, "rcpt-fresh", 99, 0x77);
        let tmp = dir.join(".tmp.replace");
        fs::write(&tmp, encode_receipt(&replacement))?;
        fs::rename(&tmp, dir.join(RECEIPTS_JOURNAL_FILE))?;
        assert!(!journal.contains(&t, "rcpt-0000")?);
        assert!(journal.contains(&t, "rcpt-fresh")?);
        assert_eq!(journal.list_receipts(&t)?, vec![replacement]);

        let larger_a = sample_receipt_for(&t, "rcpt-larger-a", 100, 0x81);
        let larger_b = sample_receipt_for(&t, "rcpt-larger-b", 101, 0x82);
        let mut larger_payload = encode_receipt(&larger_a);
        larger_payload.push_str(&encode_receipt(&larger_b));
        let tmp_large = dir.join(".tmp.replace-large");
        fs::write(&tmp_large, &larger_payload)?;
        fs::rename(&tmp_large, dir.join(RECEIPTS_JOURNAL_FILE))?;
        assert!(!journal.contains(&t, "rcpt-fresh")?);
        assert_eq!(journal.list_receipts(&t)?, vec![larger_a.clone(), larger_b]);

        // In-place truncation on the same inode triggers a full reload instead of seeking past EOF.
        fs::write(dir.join(RECEIPTS_JOURNAL_FILE), encode_receipt(&larger_a))?;
        assert!(!journal.contains(&t, "rcpt-larger-b")?);
        assert_eq!(journal.list_receipts(&t)?, vec![larger_a]);

        // Removing the backing journal file clears cached in-memory state on the next sync.
        fs::remove_file(dir.join(RECEIPTS_JOURNAL_FILE))?;
        assert!(!journal.contains(&t, "rcpt-larger-a")?);
        assert!(journal.list_receipts(&t)?.is_empty());
        assert!(journal.is_empty());

        // Capacity ceiling fails closed without partial write, and reopening at exact `max_bytes`
        // succeeds while exceeding `max_bytes` by 1 byte fails closed.
        let cap_dir = temp_dir("capacity-ceiling");
        let r1 = sample_receipt_for(&t, "rcpt-cap-1", 1, 0x10);
        let line_len = encode_receipt(&r1).len() as u64;
        let mut bounded = DurableReceiptJournal::open_with_max_bytes(&cap_dir, line_len)?;
        assert!(bounded.append_idempotent(r1.clone())?);
        let r2 = sample_receipt_for(&t, "rcpt-cap-2", 2, 0x20);
        assert!(matches!(
            bounded.append_idempotent(r2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert_eq!(bounded.list_receipts(&t)?.len(), 1);
        let reopened_exact = DurableReceiptJournal::open_with_max_bytes(&cap_dir, line_len)?;
        assert_eq!(reopened_exact.list_receipts(&t)?, vec![r1]);
        assert!(matches!(
            DurableReceiptJournal::open_with_max_bytes(&cap_dir, line_len - 1),
            Err(LocalStoreError::InvalidInput(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&cap_dir);
        Ok(())
    }

    #[test]
    fn receipt_journal_detects_corrupted_lines_repairs_torn_tail_and_isolates_store_kind()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("corrupt");
        let t = tenant("99")?;
        let journal = DurableReceiptJournal::open(&dir)?;
        drop(journal);

        // Opening wrong store kind on a receipt journal directory fails closed without mutating
        // directory layout (e.g. `floors/` must NOT be created before store-kind validation).
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));
        assert!(!dir.join("floors").exists());
        assert!(matches!(
            LocalStagingStore::open(&dir),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-staging-store-v1",
                ..
            })
        ));

        // Blank line -> CorruptedRecord; non-UTF8 -> CorruptedRecord; unterminated -> TornJournalTail.
        fs::write(dir.join(RECEIPTS_JOURNAL_FILE), "\n")?;
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::write(dir.join(RECEIPTS_JOURNAL_FILE), [0xff, 0xfe])?;
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        // Valid prefix + torn tail fails closed with TornJournalTail, then explicit repair
        // quarantines torn bytes while keeping the valid committed prefix intact.
        let r_ok = sample_receipt_for(&t, "rcpt-ok", 1, 0x05);
        let torn = "rcpt-v1|rcpt-partial|11111111-2222-3333-4444-555555555599|2|half";
        fs::write(
            dir.join(RECEIPTS_JOURNAL_FILE),
            format!("{}{torn}", encode_receipt(&r_ok)),
        )?;
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::TornJournalTail(_))
        ));
        let quarantined = DurableReceiptJournal::repair_torn_journal_tail(&dir)?;
        assert_eq!(quarantined.as_deref(), Some(torn.as_bytes()));
        assert_eq!(DurableReceiptJournal::repair_torn_journal_tail(&dir)?, None);

        let reopened = DurableReceiptJournal::open(&dir)?;
        assert_eq!(reopened.list_receipts(&t)?, vec![r_ok]);

        // Empty journal opens cleanly.
        fs::write(dir.join(RECEIPTS_JOURNAL_FILE), "")?;
        assert!(DurableReceiptJournal::open(&dir)?.is_empty());

        // Malformed lines rejected.
        for bad in [
            "rcpt-v2|id|11111111-2222-3333-4444-555555555599|1|00\n",
            "rcpt-v1|id|not-uuid|1|00\n",
            "rcpt-v1|id|11111111-2222-3333-4444-555555555599|bad|00\n",
            "rcpt-v1|id|11111111-2222-3333-4444-555555555599|1|badhex\n",
            "rcpt-v1|id|11111111-2222-3333-4444-555555555599|1|00|extra\n",
            "rcpt-v1|id\n",
        ] {
            assert!(matches!(
                decode_receipt(bad),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }

        // Identical duplicate on disk is tolerated; conflicting duplicate on disk is rejected.
        let r1 = sample_receipt_for(&t, "rcpt-dup", 1, 0x10);
        let dup_line = format!("{}{}", encode_receipt(&r1), encode_receipt(&r1));
        fs::write(dir.join(RECEIPTS_JOURNAL_FILE), dup_line)?;
        let ok_reopen = DurableReceiptJournal::open(&dir)?;
        assert_eq!(ok_reopen.len(), 1);

        let r1_conflict = sample_receipt_for(&t, "rcpt-dup", 1, 0x20);
        let bad_lines = format!("{}{}", encode_receipt(&r1), encode_receipt(&r1_conflict));
        fs::write(dir.join(RECEIPTS_JOURNAL_FILE), bad_lines)?;
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::ConflictingReceipt)
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn staging_store_and_error_display_cover_all_variants() -> Result<(), LocalStoreError> {
        let dir = temp_dir("staging");
        fs::create_dir_all(&dir)?;
        // Orphan `.tmp.*` regular file is reclaimed during `LocalStagingStore::open`.
        fs::write(dir.join(".tmp.stale.99"), b"orphan")?;
        let store = LocalStagingStore::open(&dir)?;
        assert!(!dir.join(".tmp.stale.99").exists());

        assert_eq!(store.read("missing.bin")?, None);
        let written = store.write_atomic("snapshot_01.bin", b"payload-bytes")?;
        assert_eq!(written, dir.join("snapshot_01.bin"));
        assert_eq!(
            store.read("snapshot_01.bin")?,
            Some(b"payload-bytes".to_vec())
        );
        let exact_128 = "f".repeat(128);
        assert_eq!(store.write_atomic(&exact_128, b"ok")?, dir.join(&exact_128));
        assert_eq!(store.read(&exact_128)?, Some(b"ok".to_vec()));

        // Reserved internal store names and unsafe names are rejected by LocalStagingStore.
        for bad_name in [
            "",
            ".",
            "..",
            ".munio.lock",
            ".munio-store-kind",
            ".tmp.secret",
            "floors",
            "floors.journal",
            "FLOORS.JOURNAL",
            "pending.journal",
            "receipts.journal",
            "commit.wal",
            "floors.journal.torn.1.0",
            "FLOORS.JOURNAL.TORN.1.0",
            "pending.journal.torn.1.0",
            "receipts.journal.torn.1.0",
            "trailing.",
            "a.b.",
            "CON",
            "con.txt",
            "PRN",
            "prn.log",
            "AUX",
            "NUL",
            "nul.bin",
            "COM0",
            "COM1",
            "com9.bin",
            "LPT0",
            "LPT1",
            "lpt9.log",
            "a/b",
            "a\\b",
            "a b",
            &"a".repeat(129),
        ] {
            assert!(matches!(
                store.write_atomic(bad_name, b"x"),
                Err(LocalStoreError::InvalidInput(_))
            ));
            assert!(matches!(
                store.read(bad_name),
                Err(LocalStoreError::InvalidInput(_))
            ));
        }

        // Non-reserved stems that merely share prefixes remain valid.
        for ok_name in ["CON1.txt", "COM10.txt", "LPTX.txt", "AUXILIARY"] {
            let path = store.write_atomic(ok_name, b"ok")?;
            assert_eq!(path, dir.join(ok_name));
            assert_eq!(store.read(ok_name)?, Some(b"ok".to_vec()));
        }

        // Bounded atomic staging and append helpers enforce exact byte ceilings and regular files.
        assert!(matches!(
            crate::staging::atomic_write_and_sync_bounded(&dir, "bounded.bin", b"12345", 4),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert_eq!(
            crate::staging::atomic_write_and_sync_bounded(&dir, "bounded.bin", b"1234", 4)?,
            dir.join("bounded.bin")
        );
        let bounded_log = dir.join("bounded.log");
        assert!(matches!(
            crate::staging::append_line_and_sync_bounded(&bounded_log, "12345\n", 5),
            Err(LocalStoreError::InvalidInput(_))
        ));
        let exact_log = dir.join("exact.log");
        crate::staging::append_line_and_sync_bounded(&exact_log, "1234\n", 5)?;
        assert_eq!(fs::read_to_string(&exact_log)?, "1234\n");
        crate::staging::append_line_and_sync_bounded(&bounded_log, "1234\n", 8)?;
        assert!(matches!(
            crate::staging::append_line_and_sync_bounded(&bounded_log, "5678\n", 8),
            Err(LocalStoreError::InvalidInput(_))
        ));
        crate::staging::append_line_and_sync_bounded(&bounded_log, "56\n", 8)?;
        assert_eq!(fs::read_to_string(&bounded_log)?, "1234\n56\n");

        // Bounded regular-file reader and append helper reject directories, symlinks, and oversize files.
        fs::create_dir_all(dir.join("subdir"))?;
        assert!(matches!(
            store.read("subdir"),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            crate::staging::append_line_and_sync(&dir.join("subdir"), "x\n"),
            Err(LocalStoreError::InvalidInput(_))
        ));
        let m_snap = fs::symlink_metadata(dir.join("snapshot_01.bin"))?;
        let m_bounded = fs::symlink_metadata(&bounded_log)?;
        let m_subdir = fs::symlink_metadata(dir.join("subdir"))?;
        crate::staging::verify_same_regular_file(&m_snap, &m_snap)?;
        assert!(matches!(
            crate::staging::verify_same_regular_file(&m_snap, &m_subdir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        #[cfg(unix)]
        assert!(matches!(
            crate::staging::verify_same_regular_file(&m_snap, &m_bounded),
            Err(LocalStoreError::InvalidInput(_))
        ));
        #[cfg(not(unix))]
        let _ = m_bounded;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("snapshot_01.bin"), dir.join("link.bin"))?;
            assert!(matches!(
                store.read("link.bin"),
                Err(LocalStoreError::InvalidInput(_))
            ));
            assert!(matches!(
                crate::staging::append_line_and_sync(&dir.join("link.bin"), "x\n"),
                Err(LocalStoreError::InvalidInput(_))
            ));
        }
        assert_eq!(crate::staging::MAX_STAGED_FILE_BYTES, 16_777_216);
        let payload_len = b"payload-bytes".len() as u64;
        assert_eq!(
            crate::staging::read_regular_file_bounded(&dir.join("snapshot_01.bin"), payload_len)?,
            Some(b"payload-bytes".to_vec())
        );
        assert!(matches!(
            crate::staging::read_regular_file_bounded(
                &dir.join("snapshot_01.bin"),
                payload_len - 1
            ),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            crate::staging::read_regular_file_bounded(&dir.join("snapshot_01.bin"), 4),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Failed atomic rename cleans up its unique `.tmp.*` staging file.
        assert!(matches!(
            store.write_atomic("subdir", b"fail"),
            Err(LocalStoreError::Io(_))
        ));
        for entry in fs::read_dir(&dir)? {
            let name = entry?.file_name();
            assert!(
                !name.to_string_lossy().starts_with(".tmp."),
                "leaked staging file: {name:?}"
            );
        }

        // `read_regular_utf8_bounded` rejects invalid UTF-8 bytes fail-closed.
        fs::write(dir.join("invalid-utf8.bin"), [0xff, 0xfe])?;
        assert!(matches!(
            crate::staging::read_regular_utf8_bounded(&dir.join("invalid-utf8.bin"), 64),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        // `reclaim_orphan_temp_files` ignores absent directories and skips `.tmp.*` subdirectories.
        assert_eq!(
            crate::staging::reclaim_orphan_temp_files(&dir.join("nonexistent-dir"))?,
            0
        );
        fs::create_dir_all(dir.join(".tmp.keepdir"))?;
        fs::write(dir.join(".tmp.reclaim-me"), b"junk")?;
        assert_eq!(crate::staging::reclaim_orphan_temp_files(&dir)?, 1);
        assert!(dir.join(".tmp.keepdir").is_dir());
        assert!(!dir.join(".tmp.reclaim-me").exists());

        // Legacy directory without `.munio-store-kind` containing conflicting layout entry fails closed.
        let legacy_dir = temp_dir("legacy-conflict");
        fs::create_dir_all(&legacy_dir)?;
        fs::write(legacy_dir.join("receipts.journal"), b"")?;
        assert!(matches!(
            LocalStagingStore::open(&legacy_dir),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-staging-store-v1",
                ..
            })
        ));
        let _ = fs::remove_dir_all(&legacy_dir);

        // `ExclusiveDirLock::acquire` rejects non-regular `.munio.lock` (directory or symlink).
        let bad_lock_dir = temp_dir("bad-lock");
        fs::create_dir_all(bad_lock_dir.join(".munio.lock"))?;
        assert!(matches!(
            ExclusiveDirLock::acquire(&bad_lock_dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        let _ = fs::remove_dir_all(&bad_lock_dir);

        // Atomic `ingest_lines` leaves in-memory state untouched if a later line in a multi-line
        // incremental append is corrupted.
        let atomic_dir = temp_dir("atomic-ingest");
        let mut atomic_journal = DurableReceiptJournal::open(&atomic_dir)?;
        let t_atom = tenant("a1")?;
        let r_base = sample_receipt_for(&t_atom, "rcpt-base", 1, 0x11);
        assert!(atomic_journal.append_idempotent(r_base)?);
        let r_new = sample_receipt_for(&t_atom, "rcpt-new", 2, 0x22);
        let mut mixed_append = encode_receipt(&r_new);
        mixed_append.push_str("rcpt-v1|bad|line\n");
        crate::staging::append_line_and_sync(
            &atomic_dir.join(RECEIPTS_JOURNAL_FILE),
            &mixed_append,
        )?;
        assert!(matches!(
            atomic_journal.contains(&t_atom, "rcpt-new"),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert_eq!(atomic_journal.len(), 1);
        let _ = fs::remove_dir_all(&atomic_dir);

        // Error Display and Error::source coverage across every variant.
        let io_err = LocalStoreError::from(std::io::Error::other("disk"));
        assert!(io_err.source().is_some());
        assert!(!format!("{io_err}").is_empty());

        let kernel_err = LocalStoreError::from(KernelError::TenantMismatch);
        assert!(kernel_err.source().is_some());
        assert!(!format!("{kernel_err}").is_empty());

        for err in [
            LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Pending),
            LocalStoreError::UnsupportedOperation("unanchored"),
            LocalStoreError::PendingIntentRequired,
            LocalStoreError::StoreKindMismatch {
                expected: "a",
                found: String::from("b"),
            },
            LocalStoreError::InvalidInput("bad"),
            LocalStoreError::TornJournalTail("torn"),
            LocalStoreError::CorruptedRecord("corrupt"),
            LocalStoreError::ConflictingReceipt,
            LocalStoreError::LockContended,
        ] {
            assert!(err.source().is_none());
            assert!(!format!("{err}").is_empty());
        }

        // `plan_dirs_to_sync` and `create_dir_all_synced` handle empty, relative, existing, and
        // nested directories and fail on regular files colliding with directory paths.
        assert!(crate::staging::plan_dirs_to_sync(Path::new(""), |_| false).is_empty());
        assert!(crate::staging::plan_dirs_to_sync(Path::new("existing/dir"), |_| true).is_empty());
        assert_eq!(
            crate::staging::plan_dirs_to_sync(Path::new("root/a/b"), |p| p == Path::new("root")),
            vec![
                PathBuf::from("root/a/b"),
                PathBuf::from("root/a"),
                PathBuf::from("root"),
            ]
        );
        assert_eq!(
            crate::staging::plan_dirs_to_sync(Path::new("rel/child"), |_| false),
            vec![PathBuf::from("rel/child"), PathBuf::from("rel")]
        );
        crate::staging::create_dir_all_synced(Path::new(""))?;
        let nested_dir = dir.join("nested").join("leaf");
        crate::staging::create_dir_all_synced(&nested_dir)?;
        assert!(nested_dir.is_dir());
        crate::staging::create_dir_all_synced(&nested_dir)?;
        assert!(matches!(
            crate::staging::create_dir_all_synced(&dir.join("snapshot_01.bin")),
            Err(LocalStoreError::Io(_))
        ));

        // Torn-tail quarantine never overwrites pre-existing quarantine artifacts (even across
        // PID/sequence reuse) and leaves the journal untouched if allocation is exhausted.
        let q_dir = temp_dir("quarantine-collision");
        let q_journal = q_dir.join("receipts.journal");
        fs::create_dir_all(&q_dir)?;
        fs::write(&q_journal, b"ok-prefix\ntorn-bytes")?;
        let existing_q = q_dir.join(format!("receipts.journal.torn.{}.0", std::process::id()));
        fs::write(&existing_q, b"prior-evidence-do-not-overwrite")?;

        let exhausted_seq = AtomicU64::new(0);
        assert!(matches!(
            crate::staging::quarantine_torn_tail_bytes_with_seq(
                &q_dir,
                "receipts.journal",
                b"ok-prefix\n",
                b"torn-bytes",
                9,
                &exhausted_seq,
                4,
            ),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert_eq!(fs::read(&q_journal)?, b"ok-prefix\ntorn-bytes");
        assert!(matches!(
            crate::staging::quarantine_torn_tail_bytes_with_seq(
                &q_dir,
                "receipts.journal",
                b"ok-prefix\n",
                b"torn-bytes",
                64,
                &exhausted_seq,
                1,
            ),
            Err(LocalStoreError::Io(ref err)) if err.kind() == std::io::ErrorKind::AlreadyExists
        ));
        assert_eq!(fs::read(&existing_q)?, b"prior-evidence-do-not-overwrite");
        assert_eq!(fs::read(&q_journal)?, b"ok-prefix\ntorn-bytes");

        // Exact-ceiling boundary (`torn_tail.len() == max_bytes == 10`) succeeds and advances to seq 1.
        let retry_seq = AtomicU64::new(0);
        let quarantined = crate::staging::quarantine_torn_tail_bytes_with_seq(
            &q_dir,
            "receipts.journal",
            b"ok-prefix\n",
            b"torn-bytes",
            10,
            &retry_seq,
            4,
        )?;
        assert_eq!(quarantined, b"torn-bytes");
        assert_eq!(fs::read(&existing_q)?, b"prior-evidence-do-not-overwrite");
        let next_q = q_dir.join(format!("receipts.journal.torn.{}.1", std::process::id()));
        assert_eq!(fs::read(&next_q)?, b"torn-bytes");
        assert_eq!(fs::read(&q_journal)?, b"ok-prefix\n");

        // Opening LocalFloorStore on a LocalStagingStore directory fails closed without creating `floors/`.
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));
        assert!(!dir.join("floors").exists());

        let _ = fs::remove_dir_all(&q_dir);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

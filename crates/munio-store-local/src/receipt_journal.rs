//! Append-only, fsynced durable receipt journal with idempotent deduplication.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{DurableReceiptStore, ReceiptRecord};

use crate::LocalStoreError;
use crate::staging::{
    ExclusiveDirLock, MAX_STAGED_FILE_BYTES, append_line_and_sync, read_regular_utf8_bounded,
};

const RECEIPT_RECORD_VERSION: &str = "rcpt-v1";
const MAX_RECEIPT_ID_LEN: usize = 128;

fn validate_receipt_id(id: &str) -> Result<(), LocalStoreError> {
    if id.is_empty() || id.len() > MAX_RECEIPT_ID_LEN {
        return Err(LocalStoreError::InvalidInput(
            "receipt_id must be 1..=128 bytes",
        ));
    }
    for &b in id.as_bytes() {
        if !(0x21..=0x7E).contains(&b) || b == b'|' {
            return Err(LocalStoreError::InvalidInput(
                "receipt_id must be printable ASCII without '|'",
            ));
        }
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

/// Append-only durable receipt journal backed by a single fsynced file.
#[derive(Debug, Clone)]
pub struct DurableReceiptJournal {
    root: PathBuf,
    entries: Vec<ReceiptRecord>,
    index: BTreeMap<String, usize>,
}

impl DurableReceiptJournal {
    fn load_from_disk(
        path: &Path,
    ) -> Result<(Vec<ReceiptRecord>, BTreeMap<String, usize>), LocalStoreError> {
        let mut entries = Vec::new();
        let mut index = BTreeMap::new();

        let Some(raw) = read_regular_utf8_bounded(path, MAX_STAGED_FILE_BYTES)? else {
            return Ok((entries, index));
        };
        if !raw.is_empty() && !raw.ends_with('\n') {
            return Err(LocalStoreError::CorruptedRecord(
                "unterminated trailing line in receipt journal",
            ));
        }

        for line in raw.lines() {
            if line.is_empty() {
                return Err(LocalStoreError::CorruptedRecord(
                    "blank line in receipt journal",
                ));
            }
            let record = decode_receipt(line)?;
            if let Some(&existing_idx) = index.get(&record.receipt_id) {
                if entries[existing_idx] != record {
                    return Err(LocalStoreError::ConflictingReceipt);
                }
            } else {
                let idx = entries.len();
                index.insert(record.receipt_id.clone(), idx);
                entries.push(record);
            }
        }
        Ok((entries, index))
    }

    /// Open or initialize a durable receipt journal rooted at `root`.
    ///
    /// Replays and validates every existing record from `receipts.journal`, failing closed
    /// on any corrupted line, unterminated trailing line, or conflicting duplicate `receipt_id`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::ConflictingReceipt`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, LocalStoreError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        let path = root.join("receipts.journal");
        let (entries, index) = Self::load_from_disk(&path)?;
        Ok(Self {
            root,
            entries,
            index,
        })
    }

    /// Return the root directory of this receipt journal.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the number of unique durably recorded receipts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` when no receipts have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn journal_path(&self) -> PathBuf {
        self.root.join("receipts.journal")
    }
}

impl DurableReceiptStore for DurableReceiptJournal {
    type Error = LocalStoreError;

    fn append_idempotent(&mut self, receipt: ReceiptRecord) -> Result<bool, Self::Error> {
        validate_receipt_id(&receipt.receipt_id)?;
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        let (entries, index) = Self::load_from_disk(&self.journal_path())?;
        self.entries = entries;
        self.index = index;
        if let Some(&existing_idx) = self.index.get(&receipt.receipt_id) {
            if self.entries[existing_idx] == receipt {
                return Ok(false);
            }
            return Err(LocalStoreError::ConflictingReceipt);
        }
        let line = encode_receipt(&receipt);
        append_line_and_sync(&self.journal_path(), &line)?;
        let idx = self.entries.len();
        self.index.insert(receipt.receipt_id.clone(), idx);
        self.entries.push(receipt);
        Ok(true)
    }

    fn contains(&self, receipt_id: &str) -> Result<bool, Self::Error> {
        Ok(self.index.contains_key(receipt_id))
    }

    fn list_receipts(&self) -> Result<Vec<ReceiptRecord>, Self::Error> {
        Ok(self.entries.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::atomic::{AtomicU64, Ordering};

    use munio_kernel::KernelError;
    use munio_kernel::trust::AdvanceOutcome;

    use super::*;
    use crate::LocalStagingStore;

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

    fn sample_receipt(id: &str, epoch: u64, fill: u8) -> Result<ReceiptRecord, LocalStoreError> {
        let tenant_id = TenantId::parse("11111111-2222-3333-4444-555555555599")
            .map_err(|_| LocalStoreError::InvalidInput("tenant"))?;
        Ok(ReceiptRecord {
            receipt_id: String::from(id),
            tenant_id,
            floor_epoch: epoch,
            payload_digest: Sha512Digest::from_bytes([fill; 64]),
        })
    }

    #[test]
    fn receipt_journal_deduplicates_idempotently_and_rejects_conflicts()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("dedup");
        let mut journal = DurableReceiptJournal::open(&dir)?;
        assert_eq!(journal.root(), dir.as_path());
        assert!(journal.is_empty());
        assert_eq!(journal.len(), 0);

        let r1 = sample_receipt("rcpt-001", 1, 0x11)?;
        assert!(journal.append_idempotent(r1.clone())?);
        // Exact replay is a no-op returning Ok(false).
        assert!(!journal.append_idempotent(r1.clone())?);
        assert!(journal.contains("rcpt-001")?);
        assert!(!journal.contains("rcpt-002")?);
        assert_eq!(journal.len(), 1);
        assert!(!journal.is_empty());

        // Same receipt_id with different payload digest is rejected fail-closed.
        let conflict = sample_receipt("rcpt-001", 1, 0x22)?;
        assert!(matches!(
            journal.append_idempotent(conflict),
            Err(LocalStoreError::ConflictingReceipt)
        ));

        // Exact 128-byte receipt_id succeeds; 129-byte and invalid ids are rejected.
        let max_id = "r".repeat(MAX_RECEIPT_ID_LEN);
        let r_max = sample_receipt(&max_id, 2, 0x30)?;
        assert!(journal.append_idempotent(r_max.clone())?);
        for bad_id in ["", "a|b", "a b", &"x".repeat(MAX_RECEIPT_ID_LEN + 1)] {
            let bad = sample_receipt(bad_id, 1, 0x33)?;
            assert!(matches!(
                journal.append_idempotent(bad),
                Err(LocalStoreError::InvalidInput(_))
            ));
        }

        // Reopen from disk preserves exact records, and a second handle synchronizes inside the
        // exclusive lock to detect cross-handle replays and conflicts.
        let mut second_handle = DurableReceiptJournal::open(&dir)?;
        assert_eq!(
            second_handle.list_receipts()?,
            vec![r1.clone(), r_max.clone()]
        );
        let r_ext = sample_receipt("rcpt-external", 3, 0x44)?;
        assert!(second_handle.append_idempotent(r_ext.clone())?);
        // Stale first handle must see r_ext after synchronizing under ExclusiveDirLock.
        assert!(!journal.append_idempotent(r_ext)?);
        let r_ext_conflict = sample_receipt("rcpt-external", 3, 0x55)?;
        assert!(matches!(
            journal.append_idempotent(r_ext_conflict),
            Err(LocalStoreError::ConflictingReceipt)
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn receipt_journal_open_rejects_corrupted_lines_and_disk_conflicts()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("corrupt");
        fs::create_dir_all(&dir)?;

        // Blank line, unterminated trailing line, and non-UTF8 journal are rejected.
        fs::write(dir.join("receipts.journal"), "\n")?;
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let r_unterm = sample_receipt("rcpt-unterm", 1, 0x05)?;
        let stripped = encode_receipt(&r_unterm);
        fs::write(
            dir.join("receipts.journal"),
            stripped.strip_suffix('\n').unwrap_or(&stripped),
        )?;
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::write(dir.join("receipts.journal"), [0xff, 0xfe])?;
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        // Empty journal file opens cleanly.
        fs::write(dir.join("receipts.journal"), "")?;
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
        let r1 = sample_receipt("rcpt-dup", 1, 0x10)?;
        let dup_line = format!("{}{}", encode_receipt(&r1), encode_receipt(&r1));
        fs::write(dir.join("receipts.journal"), dup_line)?;
        let ok_reopen = DurableReceiptJournal::open(&dir)?;
        assert_eq!(ok_reopen.len(), 1);

        let r1_conflict = sample_receipt("rcpt-dup", 1, 0x20)?;
        let bad_lines = format!("{}{}", encode_receipt(&r1), encode_receipt(&r1_conflict));
        fs::write(dir.join("receipts.journal"), bad_lines)?;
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
        let store = LocalStagingStore::open(&dir)?;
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

        for bad_name in [
            "",
            ".",
            "..",
            ".munio.lock",
            ".tmp.secret",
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

        // Bounded regular-file reader rejects directories, symlinks, and oversize files.
        fs::create_dir_all(dir.join("subdir"))?;
        assert!(matches!(
            store.read("subdir"),
            Err(LocalStoreError::InvalidInput(_))
        ));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("snapshot_01.bin"), dir.join("link.bin"))?;
            assert!(matches!(
                store.read("link.bin"),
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
        // Failed atomic rename (target is a directory) cleans up `.tmp.<name>`.
        assert!(matches!(
            store.write_atomic("subdir", b"fail"),
            Err(LocalStoreError::Io(_))
        ));
        assert!(!dir.join(".tmp.subdir").exists());

        // Error Display and Error::source coverage.
        let io_err = LocalStoreError::from(std::io::Error::other("disk"));
        assert!(io_err.source().is_some());
        assert!(!format!("{io_err}").is_empty());

        for err in [
            LocalStoreError::from(KernelError::TenantMismatch),
            LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Pending),
            LocalStoreError::InvalidInput("bad"),
            LocalStoreError::CorruptedRecord("corrupt"),
            LocalStoreError::ConflictingReceipt,
            LocalStoreError::LockContended,
        ] {
            assert!(err.source().is_none());
            assert!(!format!("{err}").is_empty());
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

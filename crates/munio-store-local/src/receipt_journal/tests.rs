use std::error::Error;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::digest::{
    DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, Sha256Digest, Sha512Digest,
};
use munio_contracts::ports::MAX_RECEIPT_ID_LEN;
use munio_kernel::KernelError;
use munio_kernel::trust::AdvanceOutcome;

use super::*;
#[cfg(unix)]
use crate::staging::FileStamp;
use crate::staging::{fault_injection, hash_file_prefix};
use crate::{ExclusiveDirLock, LocalFloorStore, LocalStagingStore, SharedDirLock};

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

#[expect(
    clippy::expect_used,
    reason = "test fixture receipt_id is statically validated"
)]
fn rid(id: &str) -> ReceiptId {
    ReceiptId::parse(id).expect("valid test receipt_id")
}

fn sample_receipt_for(tenant_id: &TenantId, id: &str, epoch: u64, fill: u8) -> ReceiptRecord {
    ReceiptRecord::new(
        rid(id),
        tenant_id.clone(),
        epoch,
        Sha512Digest::from_bytes([fill; 64]),
    )
}

#[test]
fn receipt_journal_enforces_strict_tenant_isolation_and_idempotency() -> Result<(), LocalStoreError>
{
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
    assert!(journal.contains(&tenant_a, &rid("rcpt-shared"))?);
    // Tenant B cannot observe Tenant A's receipt (zero cross-tenant existence oracle).
    assert!(!journal.contains(&tenant_b, &rid("rcpt-shared"))?);
    assert!(journal.list_receipts(&tenant_b)?.is_empty());

    // Tenant B can independently record the SAME `receipt_id` with a different payload digest
    // without cross-tenant DoS or conflict.
    let b1 = sample_receipt_for(&tenant_b, "rcpt-shared", 4, 0xBB);
    assert!(journal.append_idempotent(b1.clone())?);
    assert!(!journal.append_idempotent(b1.clone())?);
    assert!(journal.contains(&tenant_b, &rid("rcpt-shared"))?);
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

    // Exact 128-byte receipt_id succeeds; 129-byte and invalid ids are rejected at parse time.
    let max_id = "r".repeat(MAX_RECEIPT_ID_LEN);
    let r_max = sample_receipt_for(&tenant_a, &max_id, 2, 0x30);
    assert!(journal.append_idempotent(r_max.clone())?);
    for bad_id in ["", "a|b", "a b", &"x".repeat(MAX_RECEIPT_ID_LEN + 1)] {
        assert!(ReceiptId::parse(bad_id).is_err());
    }

    // Cross-handle incremental tail synchronization detects external appends, replays, and conflicts.
    let mut second_handle = DurableReceiptJournal::open(&dir)?;
    assert_eq!(
        second_handle.list_receipts(&tenant_a)?,
        vec![a1.clone(), r_max.clone()]
    );
    let r_ext = sample_receipt_for(&tenant_a, "rcpt-external", 3, 0x44);
    assert!(second_handle.append_idempotent(r_ext.clone())?);
    assert!(journal.contains(&tenant_a, &rid("rcpt-external"))?);
    assert!(!journal.contains(&tenant_b, &rid("rcpt-external"))?);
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
    assert!(journal.contains(&t, &rid("rcpt-0249"))?);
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
        journal.contains(&t, &rid("rcpt-0000")),
        Err(LocalStoreError::ConflictingReceipt)
    ));
    assert_eq!(journal.len(), 250);

    // Replacing the journal file with a new inode that drops previously observed active
    // receipts MUST fail closed without mutating cached state (whether smaller or larger).
    let replacement = sample_receipt_for(&t, "rcpt-fresh", 99, 0x77);
    let tmp = dir.join(".tmp.replace");
    fs::write(&tmp, encode_receipt(&replacement))?;
    fs::rename(&tmp, dir.join(RECEIPTS_JOURNAL_FILE))?;
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-0000")),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal dropped or modified previously committed receipts"
        ))
    ));
    assert!(matches!(
        journal.list_receipts(&t),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal dropped or modified previously committed receipts"
        ))
    ));
    assert_eq!(journal.len(), 250);

    // Replacing the journal file on a new inode with a superset preserving all 250 committed
    // active receipts succeeds via full reload.
    let mut superset_payload = String::new();
    for idx in 0u64..250 {
        let rec = sample_receipt_for(&t, &format!("rcpt-{idx:04}"), idx, (idx % 251) as u8);
        superset_payload.push_str(&encode_receipt(&rec));
    }
    let extra_a = sample_receipt_for(&t, "rcpt-superset-a", 250, 0x81);
    superset_payload.push_str(&encode_receipt(&extra_a));
    let tmp_superset = dir.join(".tmp.replace-superset");
    fs::write(&tmp_superset, &superset_payload)?;
    fs::rename(&tmp_superset, dir.join(RECEIPTS_JOURNAL_FILE))?;
    assert!(journal.contains(&t, &rid("rcpt-0000"))?);
    assert!(journal.contains(&t, &rid("rcpt-superset-a"))?);
    assert_eq!(journal.list_receipts(&t)?.len(), 251);

    // In-place truncation on the same inode that drops committed active entries fails closed.
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), encode_receipt(&extra_a))?;
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-0000")),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal dropped or modified previously committed receipts"
        ))
    ));
    assert_eq!(journal.len(), 251);

    // Removing the backing journal file while unsealed active receipts exist fails closed
    // instead of silently clearing cached state.
    fs::remove_file(dir.join(RECEIPTS_JOURNAL_FILE))?;
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-0000")),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal dropped or modified previously committed receipts"
        ))
    ));
    assert!(matches!(
        journal.list_receipts(&t),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal dropped or modified previously committed receipts"
        ))
    ));
    assert_eq!(journal.len(), 251);

    // Restoring the superset payload allows rotation to seal all 251 receipts; once active is
    // empty, removing `receipts.journal` leaves sealed state intact and active empty.
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), &superset_payload)?;
    let _ = journal.rotate_journal()?;
    fs::remove_file(dir.join(RECEIPTS_JOURNAL_FILE))?;
    assert!(journal.contains(&t, &rid("rcpt-0000"))?);
    assert_eq!(journal.list_receipts(&t)?.len(), 251);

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
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert_eq!(bounded.list_receipts(&t)?.len(), 1);
    let reopened_exact = DurableReceiptJournal::open_with_max_bytes(&cap_dir, line_len)?;
    assert_eq!(reopened_exact.list_receipts(&t)?, vec![r1]);
    assert!(matches!(
        DurableReceiptJournal::open_with_max_bytes(&cap_dir, line_len - 1),
        Err(LocalStoreError::CapacityExceeded(_))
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
    // Initialize on an empty directory first; then verify only Munio-pattern orphan
    // `.tmp.<confined>.<pid>.<seq>` files are reclaimed on reopen while unrelated `.tmp.*`
    // files are preserved untouched.
    let _init = LocalStagingStore::open(&dir)?;
    fs::write(dir.join(".tmp.stale.1234.99"), b"orphan")?;
    fs::write(dir.join(".tmp.unrelated"), b"keep")?;
    let store = LocalStagingStore::open(&dir)?;
    assert!(!dir.join(".tmp.stale.1234.99").exists());
    assert!(dir.join(".tmp.unrelated").exists());
    fs::remove_file(dir.join(".tmp.unrelated"))?;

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
        "receipts.sealed.index",
        "commit.wal",
        "floors.journal.torn.1.0",
        "FLOORS.JOURNAL.TORN.1.0",
        "pending.journal.torn.1.0",
        "receipts.journal.torn.1.0",
        "floors.journal.gen.00000001",
        "pending.journal.gen.00000001",
        "receipts.journal.gen.00000001",
        "commit.wal.corrupt.1.0",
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
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    let exact_log = dir.join("exact.log");
    crate::staging::append_line_and_sync_bounded(&exact_log, "1234\n", 5)?;
    assert_eq!(fs::read_to_string(&exact_log)?, "1234\n");
    crate::staging::append_line_and_sync_bounded(&bounded_log, "1234\n", 8)?;
    assert!(matches!(
        crate::staging::append_line_and_sync_bounded(&bounded_log, "5678\n", 8),
        Err(LocalStoreError::CapacityExceeded(_))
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
    #[cfg(not(unix))]
    {
        crate::staging_portable::verify_same_regular_file(&m_snap, &m_snap)?;
        assert!(matches!(
            crate::staging_portable::verify_same_regular_file(&m_snap, &m_subdir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            crate::staging_portable::verify_same_regular_file(&m_subdir, &m_snap),
            Err(LocalStoreError::InvalidInput(_))
        ));
    }
    #[cfg(windows)]
    {
        assert!(!crate::staging::is_windows_reparse_point_attr(0));
        assert!(!crate::staging::is_windows_reparse_point_attr(0x0080));
        assert!(crate::staging::is_windows_reparse_point_attr(0x0400));
        assert!(crate::staging::is_windows_reparse_point_attr(0x0420));
    }
    let _ = (&m_snap, &m_bounded, &m_subdir);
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
    let dir_id = crate::staging::capture_dir_identity(&dir)?;
    let payload_len = b"payload-bytes".len() as u64;
    assert_eq!(
        crate::staging::read_regular_file_in_verified_dir(
            &dir,
            &dir_id,
            "snapshot_01.bin",
            payload_len
        )?,
        Some(b"payload-bytes".to_vec())
    );
    assert!(matches!(
        crate::staging::read_regular_file_in_verified_dir(
            &dir,
            &dir_id,
            "snapshot_01.bin",
            payload_len - 1
        ),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        crate::staging::read_regular_file_in_verified_dir(&dir, &dir_id, "snapshot_01.bin", 4),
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

    // `read_regular_utf8_in_verified_dir` rejects invalid UTF-8 bytes fail-closed.
    fs::write(dir.join("invalid-utf8.bin"), [0xff, 0xfe])?;
    assert!(matches!(
        crate::staging::read_regular_utf8_in_verified_dir(&dir, &dir_id, "invalid-utf8.bin", 64),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    // `reclaim_orphan_temp_files` ignores absent directories and skips `.tmp.*` subdirectories.
    assert_eq!(
        crate::staging::reclaim_orphan_temp_files(&dir.join("nonexistent-dir"))?,
        0
    );
    fs::create_dir_all(dir.join(".tmp.keepdir.42.1"))?;
    fs::write(dir.join(".tmp.keep-unrelated"), b"keep")?;
    fs::write(dir.join(".tmp.reclaim-me.42.7"), b"junk")?;
    assert_eq!(crate::staging::reclaim_orphan_temp_files(&dir)?, 1);
    assert!(dir.join(".tmp.keepdir.42.1").is_dir());
    assert!(dir.join(".tmp.keep-unrelated").exists());
    assert!(!dir.join(".tmp.reclaim-me.42.7").exists());

    // Legacy directory without `.munio-store-kind` containing conflicting layout entry fails closed.
    let legacy_dir = temp_dir("legacy-conflict");
    crate::staging::test_create_dir_all_owner_only(&legacy_dir)?;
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
    crate::staging::test_create_dir_all_owner_only(&bad_lock_dir)?;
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
    crate::staging::append_line_and_sync(&atomic_dir.join(RECEIPTS_JOURNAL_FILE), &mixed_append)?;
    assert!(matches!(
        atomic_journal.contains(&t_atom, &rid("rcpt-new")),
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

    let digest_err = LocalStoreError::from(munio_crypto::digest::DigestError::InputTooLong);
    assert!(digest_err.source().is_some());
    assert!(format!("{digest_err}").contains("digest"));

    for err in [
        LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Pending),
        LocalStoreError::UnsupportedOperation("unanchored"),
        LocalStoreError::PendingIntentRequired,
        LocalStoreError::StoreNotFound,
        LocalStoreError::StoreKindMismatch {
            expected: "a",
            found: String::from("b"),
        },
        LocalStoreError::CapacityExceeded("sealed index full"),
        LocalStoreError::InvalidInput("bad"),
        LocalStoreError::TornJournalTail("torn"),
        LocalStoreError::CorruptedRecord("corrupt"),
        LocalStoreError::ConflictingReceipt,
        LocalStoreError::LockContended,
        LocalStoreError::PoisonedState("state"),
    ] {
        assert!(err.source().is_none());
        assert!(!format!("{err}").is_empty());
    }

    assert_eq!(
        crate::staging::parent_dir_for_sync(Path::new("bare.journal")),
        Some(Path::new("."))
    );

    // Torn-tail quarantine never overwrites pre-existing quarantine artifacts (even across
    // PID/sequence reuse) and leaves the journal untouched if allocation is exhausted, exercising
    // the production single-pinned-identity quarantine composition.
    let q_dir = temp_dir("quarantine-collision");
    let q_journal = q_dir.join("receipts.journal");
    crate::staging::test_create_dir_all_owner_only(&q_dir)?;
    let q_dir_id = crate::staging::capture_dir_identity(&q_dir)?;
    fs::write(&q_journal, b"ok-prefix\ntorn-bytes")?;
    let existing_q = q_dir.join(format!("receipts.journal.torn.{}.0", std::process::id()));
    fs::write(&existing_q, b"prior-evidence-do-not-overwrite")?;

    let exhausted_seq = AtomicU64::new(0);
    assert!(matches!(
        crate::staging::quarantine_torn_tail_bytes_in_verified_dir_with_seq(
            (&q_dir, &q_dir_id),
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
        crate::staging::quarantine_torn_tail_bytes_in_verified_dir_with_seq(
            (&q_dir, &q_dir_id),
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
    let quarantined = crate::staging::quarantine_torn_tail_bytes_in_verified_dir_with_seq(
        (&q_dir, &q_dir_id),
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

    // On Unix, passing a mismatched pinned directory identity fails closed without mutating the
    // journal, creating any new quarantine artifact in either the decoy or real directory, or
    // advancing the candidate sequence counter.
    #[cfg(unix)]
    {
        let decoy_dir = temp_dir("quarantine-decoy");
        crate::staging::test_create_dir_all_owner_only(&decoy_dir)?;
        let q_dir_entries_before = fs::read_dir(&q_dir)?.count();
        let decoy_seq = AtomicU64::new(100);
        assert!(matches!(
            crate::staging::quarantine_torn_tail_bytes_in_verified_dir_with_seq(
                (&decoy_dir, &q_dir_id),
                "receipts.journal",
                b"replaced\n",
                b"tail",
                64,
                &decoy_seq,
                4,
            ),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert_eq!(fs::read_dir(&decoy_dir)?.count(), 0);
        assert_eq!(fs::read_dir(&q_dir)?.count(), q_dir_entries_before);
        assert_eq!(decoy_seq.load(Ordering::Relaxed), 100);
        assert_eq!(fs::read(&q_journal)?, b"ok-prefix\n");
        let _ = fs::remove_dir_all(&decoy_dir);
    }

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

#[test]
fn fault_injection_durability_barriers_for_receipt_idempotent_retry_and_reopen()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("receipt-fault-durability");
    let t = tenant("e1")?;
    let mut journal = DurableReceiptJournal::open(&dir)?;

    let r1 = sample_receipt_for(&t, "rcpt-eio-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-eio-2", 2, 0x22);

    // 1. File-sync failure writes bytes to page cache and returns Err(Io).
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        journal.append_idempotent(r1.clone()),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    assert!(dir.join(RECEIPTS_JOURNAL_FILE).exists());

    // Same-handle retry with a directory-sync failure MUST still fail closed (not return Ok(false)).
    fault_injection::fail_next_dir_syncs(1);
    assert!(matches!(
        journal.append_idempotent(r1.clone()),
        Err(LocalStoreError::PostRenameSyncUncertain { .. })
    ));

    // Same-handle retry once I/O succeeds performs a validated atomic rewrite + file & dir sync.
    fault_injection::reset_counts();
    assert!(!journal.append_idempotent(r1.clone())?);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);

    // 2. Reopen handle after file-sync failure on `r2`: fresh handle has unverified durability
    //    and MUST establish file + dir sync before acknowledging `r2` across `contains`,
    //    `list_receipts`, and `append_idempotent`.
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        journal.append_idempotent(r2.clone()),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    // `contains` and `list_receipts` on the same handle must NOT claim `r2` is durably stored
    // while file or directory syncs are still failing.
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-eio-2")),
        Err(LocalStoreError::Io(_))
    ));
    fault_injection::fail_next_dir_syncs(1);
    assert!(matches!(
        journal.list_receipts(&t),
        Err(LocalStoreError::PostRenameSyncUncertain { .. })
    ));
    // Fresh handle after failed sync also enforces durability on `contains`, `list_receipts`,
    // and `append_idempotent`.
    let reopened_for_read = DurableReceiptJournal::open(&dir)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        reopened_for_read.contains(&t, &rid("rcpt-eio-2")),
        Err(LocalStoreError::Io(_))
    ));
    fault_injection::reset_counts();
    assert!(reopened_for_read.contains(&t, &rid("rcpt-eio-2"))?);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);
    // Verified durable handle returns immediately on subsequent `contains` and `list_receipts`.
    fault_injection::reset_counts();
    assert!(reopened_for_read.contains(&t, &rid("rcpt-eio-2"))?);
    assert_eq!(reopened_for_read.list_receipts(&t)?.len(), 2);
    assert_eq!(fault_injection::file_sync_successes(), 0);
    drop(reopened_for_read);

    // Fresh handle calling `list_receipts` first after a simulated process restart also
    // establishes file + dir sync.
    clear_shared_witnesses_for_dir(&dir)?;
    let reopened_for_list = DurableReceiptJournal::open(&dir)?;
    fault_injection::fail_next_dir_syncs(1);
    assert!(matches!(
        reopened_for_list.list_receipts(&t),
        Err(LocalStoreError::PostRenameSyncUncertain { .. })
    ));
    fault_injection::reset_counts();
    assert_eq!(reopened_for_list.list_receipts(&t)?.len(), 2);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);
    drop(reopened_for_list);

    clear_shared_witnesses_for_dir(&dir)?;
    let mut reopened = DurableReceiptJournal::open(&dir)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        reopened.append_idempotent(r2.clone()),
        Err(LocalStoreError::Io(_))
    ));
    fault_injection::reset_counts();
    assert!(!reopened.append_idempotent(r2.clone())?);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);

    // Verified duplicate on the same handle takes the fast path without rewriting or syncing.
    fault_injection::reset_counts();
    assert!(!reopened.append_idempotent(r2.clone())?);
    assert_eq!(fault_injection::file_sync_successes(), 0);

    // External atomic replacement of `receipts.journal` (same length, new inode) preserves
    // idempotent duplicate handling on all platforms: on Unix `(dev, ino)` handle durability is
    // invalidated (forcing a durable rewrite on duplicate hit), whereas on non-Unix targets
    // where pure-std inode identity is absent, identical bytes retain the verified content
    // fingerprint without rewriting or syncing.
    let rcpt_bytes = fs::read(dir.join(RECEIPTS_JOURNAL_FILE))?;
    let swap_path = dir.join(".swap-rcpts");
    fs::write(&swap_path, &rcpt_bytes)?;
    fs::rename(&swap_path, dir.join(RECEIPTS_JOURNAL_FILE))?;
    fault_injection::reset_counts();
    assert!(!reopened.append_idempotent(r2.clone())?);
    #[cfg(unix)]
    assert!(fault_injection::file_sync_successes() >= 1);
    #[cfg(not(unix))]
    assert_eq!(fault_injection::file_sync_successes(), 0);

    // External append (same inode, larger length) invalidates handle durability and forces a
    // durable rewrite on duplicate hit for `r2`.
    let r3_ext = sample_receipt_for(&t, "rcpt-fi-3", 3, 0x33);
    let mut rcpt_file = fs::OpenOptions::new()
        .append(true)
        .open(dir.join(RECEIPTS_JOURNAL_FILE))?;
    rcpt_file.write_all(encode_receipt(&r3_ext).as_bytes())?;
    drop(rcpt_file);
    fault_injection::reset_counts();
    assert!(!reopened.append_idempotent(r2.clone())?);
    assert!(fault_injection::file_sync_successes() >= 1);

    // Same-inode, same-length in-place mutation of an already-committed receipt fails closed.
    let r2_in_place = sample_receipt_for(&t, "rcpt-eio-2", 2, 0xCC);
    let rcpt_path = dir.join(RECEIPTS_JOURNAL_FILE);
    let original_len = fs::metadata(&rcpt_path)?.len();
    let mutated_body = format!(
        "{}{}{}",
        encode_receipt(&r1),
        encode_receipt(&r2_in_place),
        encode_receipt(&r3_ext),
    );
    assert_eq!(mutated_body.len() as u64, original_len);
    let mut rw_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&rcpt_path)?;
    let _ = rw_file.seek(SeekFrom::Start(0))?;
    rw_file.write_all(mutated_body.as_bytes())?;
    drop(rw_file);
    assert!(matches!(
        reopened.append_idempotent(r2_in_place),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal dropped or modified previously committed receipts"
        ))
    ));

    // Same-inode, same-length in-place line-order rewrite preserving every committed receipt
    // invalidates handle durability on reload so a subsequent duplicate hit establishes
    // file + dir sync instead of trusting stale `(dev, ino, len)` cached durability.
    let reordered_body = format!(
        "{}{}{}",
        encode_receipt(&r2),
        encode_receipt(&r1),
        encode_receipt(&r3_ext),
    );
    assert_eq!(reordered_body.len() as u64, original_len);
    let mut rw_reorder = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&rcpt_path)?;
    let _ = rw_reorder.seek(SeekFrom::Start(0))?;
    rw_reorder.write_all(reordered_body.as_bytes())?;
    drop(rw_reorder);
    fault_injection::reset_counts();
    assert!(!reopened.append_idempotent(r2)?);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);

    // Failed new append invalidates prior handle durability so a subsequent duplicate hit on
    // `r1` performs a durable rewrite instead of trusting stale cached durability.
    let r4_fail = sample_receipt_for(&t, "rcpt-fi-4", 4, 0x44);
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        reopened.append_idempotent(r4_fail),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    fault_injection::reset_counts();
    assert!(!reopened.append_idempotent(r1.clone())?);
    assert!(fault_injection::file_sync_successes() >= 1);

    // 3. After rotation and simulated process restart, `contains`, `list_receipts`, and
    //    `append_idempotent` all verify sealed-index durability before claiming rotated
    //    receipts are durable.
    let _ = reopened.rotate_journal()?;
    clear_shared_witnesses_for_dir(&dir)?;
    let reopened_sealed_read = DurableReceiptJournal::open(&dir)?;
    fault_injection::fail_next_dir_syncs(1);
    assert!(matches!(
        reopened_sealed_read.contains(&t, &rid("rcpt-eio-1")),
        Err(LocalStoreError::PostRenameSyncUncertain { .. })
    ));
    fault_injection::reset_counts();
    assert!(reopened_sealed_read.contains(&t, &rid("rcpt-eio-1"))?);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);
    drop(reopened_sealed_read);

    clear_shared_witnesses_for_dir(&dir)?;
    let reopened_sealed_list = DurableReceiptJournal::open(&dir)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        reopened_sealed_list.list_receipts(&t),
        Err(LocalStoreError::Io(_))
    ));
    fault_injection::reset_counts();
    assert!(!reopened_sealed_list.list_receipts(&t)?.is_empty());
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);
    drop(reopened_sealed_list);

    clear_shared_witnesses_for_dir(&dir)?;
    let mut reopened_sealed = DurableReceiptJournal::open(&dir)?;
    fault_injection::fail_next_dir_syncs(1);
    assert!(matches!(
        reopened_sealed.append_idempotent(r1.clone()),
        Err(LocalStoreError::PostRenameSyncUncertain { .. })
    ));
    fault_injection::reset_counts();
    assert!(!reopened_sealed.append_idempotent(r1)?);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn receipt_journal_rotation_reclaims_capacity_while_preserving_dedup_and_conflicts()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("receipt-rotation-cap");
    let t = tenant("e4")?;
    let r1 = sample_receipt_for(&t, "rcpt-rot-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-rot-2", 2, 0x22);
    let r3 = sample_receipt_for(&t, "rcpt-rot-3", 3, 0x33);
    let r4 = sample_receipt_for(&t, "rcpt-rot-4", 4, 0x44);
    let r5 = sample_receipt_for(&t, "rcpt-rot-5", 5, 0x55);

    let line_len = encode_receipt(&r1).len() as u64;
    let mut journal = DurableReceiptJournal::open_with_max_bytes(&dir, line_len * 2)?;

    // Rotating an empty journal is a clean no-op.
    assert_eq!(
        journal.rotate_journal()?,
        ReceiptJournalRotation {
            archived_generation: None,
            rotated_records: 0,
            total_sealed_records: 0,
        }
    );

    assert!(journal.append_idempotent(r1.clone())?);
    assert!(journal.append_idempotent(r2.clone())?);
    assert!(matches!(
        journal.append_idempotent(r3.clone()),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Rotate generation 1: archives `r1, r2`, updates `receipts.sealed.index`, resets active.
    let rot1 = journal.rotate_journal()?;
    assert_eq!(
        rot1,
        ReceiptJournalRotation {
            archived_generation: Some(String::from("receipts.journal.gen.00000001")),
            rotated_records: 2,
            total_sealed_records: 2,
        }
    );
    assert_eq!(fs::metadata(dir.join(RECEIPTS_JOURNAL_FILE))?.len(), 0);
    assert_eq!(
        fs::read_to_string(dir.join("receipts.journal.gen.00000001"))?,
        format!("{}{}", encode_receipt(&r1), encode_receipt(&r2))
    );

    // Old receipts remain deduplicated and conflict-checked after rotation, and unchanged
    // `receipts.sealed.index` does not trigger redundant reloads.
    let (sealed_reloads_before, _, _, _) = journal.sync_stats();
    assert!(journal.contains(&t, &rid("rcpt-rot-1"))?);
    assert!(!journal.append_idempotent(r1.clone())?);
    let (sealed_reloads_after, _, _, _) = journal.sync_stats();
    assert_eq!(sealed_reloads_before, sealed_reloads_after);
    // External atomic replacement of `receipts.sealed.index` (same length, new inode)
    // preserves dedup/visibility on all platforms: Unix `(dev, ino)` stamps trigger a sealed
    // reload, whereas non-Unix targets without pure-std inode identity retain the matching
    // length+content fingerprint and take the noop path.
    let sealed_bytes = fs::read(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    let sealed_swap = dir.join(".swap-sealed");
    fs::write(&sealed_swap, &sealed_bytes)?;
    fs::rename(&sealed_swap, dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    let (sealed_reloads_before_swap, _, _, _) = journal.sync_stats();
    assert!(journal.contains(&t, &rid("rcpt-rot-1"))?);
    let (sealed_reloads_after_swap, _, _, _) = journal.sync_stats();
    #[cfg(unix)]
    assert_eq!(sealed_reloads_after_swap, sealed_reloads_before_swap + 1);
    #[cfg(not(unix))]
    assert_eq!(sealed_reloads_after_swap, sealed_reloads_before_swap);

    let r1_conflict = sample_receipt_for(&t, "rcpt-rot-1", 1, 0xEE);
    assert!(matches!(
        journal.append_idempotent(r1_conflict),
        Err(LocalStoreError::ConflictingReceipt)
    ));

    // Active capacity is reclaimed for `r3` and `r4`.
    assert!(journal.append_idempotent(r3.clone())?);
    assert!(journal.append_idempotent(r4.clone())?);
    assert_eq!(
        journal.list_receipts(&t)?,
        vec![r1.clone(), r2.clone(), r3.clone(), r4.clone()]
    );

    // Reopen preserves sealed + active state across handles, and a second rotation works.
    let mut reopened = DurableReceiptJournal::open_with_max_bytes(&dir, line_len * 2)?;
    assert_eq!(
        reopened.list_receipts(&t)?,
        vec![r1.clone(), r2.clone(), r3.clone(), r4.clone()]
    );
    let rot2 = reopened.rotate_journal()?;
    assert_eq!(
        rot2,
        ReceiptJournalRotation {
            archived_generation: Some(String::from("receipts.journal.gen.00000002")),
            rotated_records: 2,
            total_sealed_records: 4,
        }
    );
    assert!(reopened.append_idempotent(r5.clone())?);
    assert!(!reopened.append_idempotent(r2.clone())?);
    assert_eq!(
        reopened.list_receipts(&t)?,
        vec![r1.clone(), r2, r3, r4, r5]
    );

    // External removal or truncation of `receipts.sealed.index` when rotated history exists
    // MUST fail closed on both the live handle and fresh reopens rather than silently dropping
    // replay protection.
    let sealed_backup = fs::read(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    let conflict_with_sealed = sample_receipt_for(&t, "rcpt-rot-1", 1, 0xDD);
    fs::remove_file(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    assert!(matches!(
        reopened.contains(&t, &rid("rcpt-rot-1")),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));
    assert!(matches!(
        reopened.list_receipts(&t),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));
    assert!(matches!(
        reopened.append_idempotent(conflict_with_sealed.clone()),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_max_bytes(&dir, line_len * 2),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::repair_torn_journal_tail(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));
    // Truncating `receipts.sealed.index` to 0 bytes while rotated history exists also fails
    // closed.
    fs::write(dir.join(RECEIPTS_SEALED_INDEX_FILE), b"")?;
    assert!(matches!(
        reopened.contains(&t, &rid("rcpt-rot-1")),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is empty despite rotated receipt history"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_max_bytes(&dir, line_len * 2),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is empty despite rotated receipt history"
        ))
    ));
    // Even if the rotated `.gen.*` archive is also removed, an already-loaded handle with
    // non-empty `sealed_entries` still fails closed on empty or missing `receipts.sealed.index`.
    let gen_backup = fs::read(dir.join("receipts.journal.gen.00000001"))?;
    fs::remove_file(dir.join("receipts.journal.gen.00000001"))?;
    assert!(matches!(
        reopened.contains(&t, &rid("rcpt-rot-1")),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is empty despite rotated receipt history"
        ))
    ));
    fs::remove_file(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    assert!(matches!(
        reopened.contains(&t, &rid("rcpt-rot-1")),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));
    fs::write(dir.join("receipts.journal.gen.00000001"), &gen_backup)?;
    fs::write(dir.join(RECEIPTS_SEALED_INDEX_FILE), &sealed_backup)?;
    assert!(reopened.contains(&t, &rid("rcpt-rot-1"))?);

    // Conversely, an empty `receipts.sealed.index` on a fresh unrotated store (no `.gen.*`
    // archives and no previously loaded sealed entries) opens cleanly.
    let unrotated_dir = temp_dir("receipt-empty-sealed-unrotated");
    let _init_unrotated = DurableReceiptJournal::open(&unrotated_dir)?;
    fs::write(unrotated_dir.join(RECEIPTS_SEALED_INDEX_FILE), b"")?;
    let reopened_unrotated = DurableReceiptJournal::open(&unrotated_dir)?;
    assert!(reopened_unrotated.is_empty());
    let _ = fs::remove_dir_all(&unrotated_dir);

    // Torn-tail repair also validates against `receipts.sealed.index` (rejecting conflicts).
    fs::write(
        dir.join(RECEIPTS_JOURNAL_FILE),
        format!("{}partial-tail", encode_receipt(&conflict_with_sealed)),
    )?;
    assert!(matches!(
        DurableReceiptJournal::repair_torn_journal_tail(&dir),
        Err(LocalStoreError::ConflictingReceipt)
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn incremental_receipt_sync_detects_in_place_prefix_rewrite_at_same_and_larger_length()
-> Result<(), LocalStoreError> {
    // Direct domain-separated SHA-256 prefix fingerprint sensitivity, update-boundary
    // equivalence across every possible split point, chunk-boundary independence, and exact
    // `hash_file_prefix` boundary checks without allocating the full prefix.
    let sample = b"munio-prefix!";
    let h_base = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, sample)?;
    for split in 0..=sample.len() {
        let mut d_split = ChunkedPrefixDigest::default();
        d_split.try_update(&sample[..split])?;
        d_split.try_update(&sample[split..])?;
        assert_eq!(d_split.try_full_hash()?, h_base);
    }
    let multi_sample =
        b"rcpt-v1|rcpt-non-multiple-of-eight-length|11111111-2222-3333-4444-5555555555e9|1|00\n";
    assert_ne!(multi_sample.len() % 8, 0);
    let d_whole = ChunkedPrefixDigest::try_from_bytes(multi_sample)?;
    let h_whole = d_whole.try_full_hash()?;
    for step in [1usize, 2, 3, 5, 7, 8, 13, 29] {
        let mut d_chunked = ChunkedPrefixDigest::default();
        for chunk in multi_sample.chunks(step) {
            d_chunked.try_update(chunk)?;
        }
        assert_eq!(d_chunked.try_full_hash()?, h_whole);
    }
    let h_chunk_flip = try_sha256_domain(
        DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
        b"nunio-prefix!",
    )?;
    assert_ne!(h_base, h_chunk_flip);
    let h_rem_flip = try_sha256_domain(
        DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
        b"munio-prefix?",
    )?;
    assert_ne!(h_base, h_rem_flip);
    let h_zero_mask =
        try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &[0xFFu8; 13])?;
    let mut almost_ff = [0xFFu8; 13];
    almost_ff[0] = 0xFE;
    almost_ff[12] = 0xFE;
    let h_ones_flip = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &almost_ff)?;
    assert_ne!(h_zero_mask, h_ones_flip);
    let h_all_zero =
        try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &[0x00u8; 13])?;
    let mut almost_zero = [0x00u8; 13];
    almost_zero[0] = 0x01;
    almost_zero[12] = 0x01;
    let h_low_flip = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &almost_zero)?;
    assert_ne!(h_all_zero, h_low_flip);

    let dir = temp_dir("receipt-prefix-rewrite");
    let t = tenant("e9")?;
    let journal = DurableReceiptJournal::open(&dir)?;

    let sample_file_path = dir.join("prefix-probe.bin");
    fs::write(&sample_file_path, b"munio-prefix!")?;
    let empty_digest = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, b"")?;
    let probe = fs::File::open(&sample_file_path)?;
    assert_eq!(hash_file_prefix(&probe, 0)?, Some(empty_digest));
    let probe2 = fs::File::open(&sample_file_path)?;
    assert_eq!(hash_file_prefix(&probe2, 13)?, Some(h_base));
    let probe3 = fs::File::open(&sample_file_path)?;
    assert_eq!(hash_file_prefix(&probe3, 14)?, None);
    fs::remove_file(&sample_file_path)?;

    let r1 = sample_receipt_for(&t, "rcpt-01", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-02", 2, 0x22);
    let journal_path = dir.join(RECEIPTS_JOURNAL_FILE);

    // Empty active file: first read reloads (offset 0), second read hits noop fast path.
    fs::write(&journal_path, b"")?;
    assert!(journal.list_receipts(&t)?.is_empty());
    let (_, noop0, inc0, full0) = journal.sync_stats();
    assert!(journal.list_receipts(&t)?.is_empty());
    let (_, noop1, inc1, full1) = journal.sync_stats();
    assert_eq!(noop1, noop0 + 1);
    assert_eq!(inc1, inc0);
    assert_eq!(full1, full0);

    // Growing from empty (`active_synced_offset == 0`) takes a full reload (not incremental).
    let mut f_init = fs::OpenOptions::new().append(true).open(&journal_path)?;
    f_init.write_all(encode_receipt(&r1).as_bytes())?;
    drop(f_init);
    assert_eq!(journal.list_receipts(&t)?, vec![r1.clone()]);
    let (_, _, inc_after_first, full_after_first) = journal.sync_stats();
    assert_eq!(inc_after_first, inc1);
    assert_eq!(full_after_first, full1 + 1);

    // Unchanged non-empty file takes noop fast path.
    let (_, noop_before_same, _, full_before_same) = journal.sync_stats();
    assert_eq!(journal.list_receipts(&t)?, vec![r1.clone()]);
    let (_, noop_after_same, _, full_after_same) = journal.sync_stats();
    assert_eq!(noop_after_same, noop_before_same + 1);
    assert_eq!(full_after_same, full_before_same);

    // Same-length in-place rewrite and same-length atomic swap with identical bytes preserve
    // read consistency on all platforms: on Unix `(dev, ino, mtime, ctime)` stamps, both bypass
    // the noop fast path and perform a full reload rather than an incremental tail read; on
    // non-Unix targets without pure-std inode identity, identical length+content fingerprints
    // deterministically take the noop path without a full reload.
    std::thread::sleep(std::time::Duration::from_millis(10));
    let mut f_touch = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&journal_path)?;
    let _ = f_touch.seek(SeekFrom::Start(0))?;
    f_touch.write_all(encode_receipt(&r1).as_bytes())?;
    f_touch.sync_all()?;
    drop(f_touch);
    let (_, noop_before_touch, inc_before_touch, full_before_touch) = journal.sync_stats();
    assert_eq!(journal.list_receipts(&t)?, vec![r1.clone()]);
    let (_, noop_after_touch, inc_after_touch, full_after_touch) = journal.sync_stats();
    assert_eq!(inc_after_touch, inc_before_touch);
    #[cfg(unix)]
    {
        assert_eq!(noop_after_touch, noop_before_touch);
        assert_eq!(full_after_touch, full_before_touch + 1);
    }
    #[cfg(not(unix))]
    {
        assert_eq!(noop_after_touch, noop_before_touch + 1);
        assert_eq!(full_after_touch, full_before_touch);
    }

    let same_bytes = fs::read(&journal_path)?;
    let swap_same = dir.join(".swap-same");
    fs::write(&swap_same, &same_bytes)?;
    fs::rename(&swap_same, &journal_path)?;
    let (_, noop_before_same_swap, _, full_before_same_swap) = journal.sync_stats();
    assert_eq!(journal.list_receipts(&t)?, vec![r1.clone()]);
    let (_, noop_after_same_swap, _, full_after_same_swap) = journal.sync_stats();
    #[cfg(unix)]
    {
        assert_eq!(noop_after_same_swap, noop_before_same_swap);
        assert_eq!(full_after_same_swap, full_before_same_swap + 1);
    }
    #[cfg(not(unix))]
    {
        assert_eq!(noop_after_same_swap, noop_before_same_swap + 1);
        assert_eq!(full_after_same_swap, full_before_same_swap);
    }

    // External append takes incremental tail-sync fast path on Unix `(dev, ino)` platforms and
    // performs a full reload on non-Unix platforms (where pure-std inode identity is absent).
    let (_, _, inc_before_append, full_before_append) = journal.sync_stats();
    let mut f_app = fs::OpenOptions::new().append(true).open(&journal_path)?;
    f_app.write_all(encode_receipt(&r2).as_bytes())?;
    drop(f_app);
    assert_eq!(journal.list_receipts(&t)?, vec![r1.clone(), r2.clone()]);
    let (_, _, inc_after_append, full_after_append) = journal.sync_stats();
    #[cfg(unix)]
    {
        assert_eq!(inc_after_append, inc_before_append + 1);
        assert_eq!(full_after_append, full_before_append);
    }
    #[cfg(not(unix))]
    {
        assert_eq!(inc_after_append, inc_before_append);
        assert_eq!(full_after_append, full_before_append + 1);
    }

    // 1. Same-length in-place rewrite on the exact same inode (mutating record 1 digest)
    //    must trigger a full reload (never noop) and fail closed without altering cached state.
    let r1_rewritten = sample_receipt_for(&t, "rcpt-01", 1, 0xAA);
    let line1_rewritten = encode_receipt(&r1_rewritten);
    assert_eq!(line1_rewritten.len(), encode_receipt(&r1).len());
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&journal_path)?;
    let _ = f.seek(SeekFrom::Start(0))?;
    f.write_all(line1_rewritten.as_bytes())?;
    f.sync_all()?;
    drop(f);

    let (_, _, _, full_before_same_rewrite) = journal.sync_stats();
    assert!(matches!(
        journal.list_receipts(&t),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal dropped or modified previously committed receipts"
        ))
    ));
    let (_, _, _, full_after_same_rewrite) = journal.sync_stats();
    assert_eq!(full_after_same_rewrite, full_before_same_rewrite + 1);

    // 2. Larger-length in-place rewrite on the same inode: mutate record 1's earlier prefix
    //    AND append a new valid record `r3` at the end. Prefix-hash verification detects the
    //    earlier prefix rewrite, falls back to a full reload, and fails closed.
    let r1_rewritten_2 = sample_receipt_for(&t, "rcpt-01", 1, 0xBB);
    let r3 = sample_receipt_for(&t, "rcpt-03", 3, 0x33);
    let mut f2 = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&journal_path)?;
    let _ = f2.seek(SeekFrom::Start(0))?;
    f2.write_all(encode_receipt(&r1_rewritten_2).as_bytes())?;
    let _ = f2.seek(SeekFrom::End(0))?;
    f2.write_all(encode_receipt(&r3).as_bytes())?;
    f2.sync_all()?;
    drop(f2);

    let (_, _, inc_before_lg_rewrite, full_before_lg_rewrite) = journal.sync_stats();
    assert!(matches!(
        journal.list_receipts(&t),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal dropped or modified previously committed receipts"
        ))
    ));
    let (_, _, inc_after_lg_rewrite, full_after_lg_rewrite) = journal.sync_stats();
    assert_eq!(inc_after_lg_rewrite, inc_before_lg_rewrite);
    assert_eq!(full_after_lg_rewrite, full_before_lg_rewrite + 1);

    // 3. Atomic replacement with a larger superset file on a new inode preserving `r1` and `r2`
    //    forces full reload (not incremental tail sync) and succeeds.
    let r4 = sample_receipt_for(&t, "rcpt-04", 4, 0x44);
    let swap_lg = dir.join(".swap-larger");
    fs::write(
        &swap_lg,
        format!(
            "{}{}{}{}",
            encode_receipt(&r1),
            encode_receipt(&r2),
            encode_receipt(&r3),
            encode_receipt(&r4)
        ),
    )?;
    fs::rename(&swap_lg, &journal_path)?;
    let (_, _, inc_before_swap, full_before_swap) = journal.sync_stats();
    assert_eq!(journal.list_receipts(&t)?, vec![r1, r2, r3, r4]);
    let (_, _, inc_after_swap, full_after_swap) = journal.sync_stats();
    assert_eq!(inc_after_swap, inc_before_swap);
    assert_eq!(full_after_swap, full_before_swap + 1);

    // Own appends whose line lengths are not multiples of 8 must hit the noop sync fast path
    // on subsequent `contains` calls instead of triggering spurious full reloads.
    let own_dir = temp_dir("receipt-own-append-noop");
    let mut own_journal = DurableReceiptJournal::open(&own_dir)?;
    let r_odd_1 = sample_receipt_for(&t, "rcpt-a", 1, 0x11);
    let r_odd_2 = sample_receipt_for(&t, "rcpt-bc", 2, 0x22);
    assert_ne!(encode_receipt(&r_odd_1).len() % 8, 0);
    assert!(own_journal.append_idempotent(r_odd_1)?);
    let (_, noop_before_own1, _, full_before_own1) = own_journal.sync_stats();
    assert!(own_journal.contains(&t, &rid("rcpt-a"))?);
    let (_, noop_after_own1, _, full_after_own1) = own_journal.sync_stats();
    assert_eq!(noop_after_own1, noop_before_own1 + 1);
    assert_eq!(full_after_own1, full_before_own1);

    assert!(own_journal.append_idempotent(r_odd_2)?);
    let (_, noop_before_own2, _, full_before_own2) = own_journal.sync_stats();
    assert!(own_journal.contains(&t, &rid("rcpt-bc"))?);
    let (_, noop_after_own2, _, full_after_own2) = own_journal.sync_stats();
    assert_eq!(noop_after_own2, noop_before_own2 + 1);
    assert_eq!(full_after_own2, full_before_own2);
    let _ = fs::remove_dir_all(&own_dir);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
#[ignore = "subprocess helper"]
fn relative_root_helper_verifies_containing_current_dir_sync() -> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let canon_cwd = fs::canonicalize(".")?;

    // One-component relative root: `LocalStagingStore::open("relative-store")`.
    fault_injection::reset_counts();
    let _staging = LocalStagingStore::open("relative-store")?;
    let canon_staging = fs::canonicalize("relative-store")?;
    let staging_dirs = fault_injection::synced_dirs();
    assert!(staging_dirs.iter().any(|p| p == &canon_staging));
    assert!(
        staging_dirs.iter().any(|p| p == &canon_cwd),
        "expected containing current dir sync for one-component relative root"
    );

    // Multi-component relative root: `LocalFloorStore::open("rel/floor-child")`.
    fault_injection::reset_counts();
    let _floor = LocalFloorStore::open("rel/floor-child")?;
    let floor_dirs = fault_injection::synced_dirs();
    let canon_rel = fs::canonicalize("rel")?;
    let canon_floor = fs::canonicalize("rel/floor-child")?;
    assert!(floor_dirs.iter().any(|p| p == &canon_cwd));
    assert!(floor_dirs.iter().any(|p| p == &canon_rel));
    assert!(floor_dirs.iter().any(|p| p == &canon_floor));

    // Multi-component relative root: `DurableReceiptJournal::open("nested/rcpt-child")`.
    fault_injection::reset_counts();
    let _rcpt = DurableReceiptJournal::open("nested/rcpt-child")?;
    let rcpt_dirs = fault_injection::synced_dirs();
    assert!(rcpt_dirs.iter().any(|p| p == &canon_cwd));
    assert!(
        rcpt_dirs
            .iter()
            .any(|p| p == &fs::canonicalize("nested").unwrap_or_default())
    );

    Ok(())
}

#[test]
fn relative_store_roots_sync_containing_current_directory() -> Result<(), LocalStoreError> {
    let parent = temp_dir("relative-root-parent");
    fs::create_dir_all(&parent)?;
    let exe = std::env::current_exe()?;
    let status = Command::new(exe)
        .args([
            "--ignored",
            "--exact",
            "receipt_journal::tests::relative_root_helper_verifies_containing_current_dir_sync",
        ])
        .current_dir(&parent)
        .status()?;
    assert!(status.success());
    assert!(parent.join("relative-store").is_dir());
    assert!(parent.join("rel").join("floor-child").is_dir());
    assert!(parent.join("nested").join("rcpt-child").is_dir());
    let _ = fs::remove_dir_all(&parent);
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_open_flags_reject_reparse_points() -> Result<(), LocalStoreError> {
    let dir = temp_dir("windows-reparse-flags");
    let target_dir = dir.join("target-dir");
    fs::create_dir_all(&target_dir)?;
    let junction = dir.join("junction-entry");
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction.to_string_lossy(),
            &target_dir.to_string_lossy(),
        ])
        .status()?;
    assert!(
        status.success(),
        "mklink /J must succeed for unprivileged Windows directory junction creation"
    );
    assert!(matches!(
        crate::staging::open_regular_file_read(&junction),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let _ = fs::remove_dir(&junction);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_open_flags_reject_symlinks_and_fifos_without_blocking() -> Result<(), LocalStoreError> {
    let dir = temp_dir("unix-open-flags");
    crate::staging::test_create_dir_all_owner_only(&dir)?;

    // Symlink planted at `.munio.lock` pointing at a regular file is rejected.
    let target = dir.join("target.txt");
    fs::write(&target, b"ok")?;
    let sym_lock_dir = dir.join("sym-lock");
    crate::staging::test_create_dir_all_owner_only(&sym_lock_dir)?;
    std::os::unix::fs::symlink(&target, sym_lock_dir.join(".munio.lock"))?;
    assert!(matches!(
        ExclusiveDirLock::acquire(&sym_lock_dir),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Direct `apply_safe_open_flags` + `open_regular_file_read_in_verified_dir` reject symlinks
    // via kernel `O_NOFOLLOW` (`UNIX_ELOOP_ERRNO` -> `InvalidInput`) and map missing paths cleanly.
    let dir_id = crate::staging::capture_dir_identity(&dir)?;
    let sym_file = dir.join("sym-file.txt");
    std::os::unix::fs::symlink(&target, &sym_file)?;
    let mut raw_opts = fs::OpenOptions::new();
    raw_opts.read(true);
    let raw_err = crate::staging::apply_safe_open_flags(&mut raw_opts).open(&sym_file);
    assert!(matches!(
        raw_err,
        Err(ref err) if err.raw_os_error() == Some(crate::staging::UNIX_ELOOP_ERRNO)
    ));
    assert!(matches!(
        crate::staging::open_regular_file_read_in_verified_dir(&dir, &dir_id, "sym-file.txt"),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(
        crate::staging::open_regular_file_read_in_verified_dir(&dir, &dir_id, "missing.txt")?
            .is_none()
    );
    assert!(matches!(
        crate::staging::open_regular_file_read_in_verified_dir(
            &dir,
            &dir_id,
            "target.txt/not-a-dir"
        ),
        Err(LocalStoreError::Io(_))
    ));

    // Generation archive helper enforces `max_bytes` and cleans up on sync failure.
    assert!(matches!(
        crate::staging::write_next_generation_file(&dir, "test.journal", b"12345", 4),
        Err(LocalStoreError::InvalidInput(_))
    ));
    {
        let _guard = fault_injection::arm();
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            crate::staging::write_next_generation_file(&dir, "test.journal", b"1234", 64),
            Err(LocalStoreError::Io(_))
        ));
        assert!(!dir.join("test.journal.gen.00000001").exists());
    }

    // FIFO at a read path and at `.munio.lock` is rejected immediately without blocking;
    // every check runs under a bounded timeout so any blocking regression fails deterministically
    // instead of hanging the test runner.
    fn run_bounded_fifo_check<T: Send + 'static>(
        op: impl FnOnce() -> Result<T, LocalStoreError> + Send + 'static,
    ) -> Result<T, LocalStoreError> {
        let (tx, rx) = std::sync::mpsc::channel();
        let _handle = std::thread::spawn(move || {
            let _ = tx.send(op());
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| {
                LocalStoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "FIFO open check blocked beyond timeout",
                ))
            })?
    }

    let fifo_path = dir.join("pipe.fifo");
    let mkfifo_status = Command::new("mkfifo").arg(&fifo_path).status()?;
    assert!(mkfifo_status.success(), "mkfifo must succeed on Unix");

    let dir_for_open = dir.clone();
    let dir_id_for_open = dir_id.clone();
    assert!(matches!(
        run_bounded_fifo_check(move || {
            crate::staging::open_regular_file_read_in_verified_dir(
                &dir_for_open,
                &dir_id_for_open,
                "pipe.fifo",
            )
            .map(|opt| opt.is_some())
        }),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let dir_for_read = dir.clone();
    let dir_id_for_read = dir_id;
    assert!(matches!(
        run_bounded_fifo_check(move || {
            crate::staging::read_regular_file_in_verified_dir(
                &dir_for_read,
                &dir_id_for_read,
                "pipe.fifo",
                1024,
            )
        }),
        Err(LocalStoreError::InvalidInput(_))
    ));

    let fifo_lock_dir = dir.join("fifo-lock");
    crate::staging::test_create_dir_all_owner_only(&fifo_lock_dir)?;
    let fifo_lock = fifo_lock_dir.join(".munio.lock");
    let mkfifo_lock_status = Command::new("mkfifo").arg(&fifo_lock).status()?;
    assert!(
        mkfifo_lock_status.success(),
        "mkfifo for lock must succeed on Unix"
    );

    let excl_dir = fifo_lock_dir.clone();
    assert!(matches!(
        run_bounded_fifo_check(move || { ExclusiveDirLock::acquire(&excl_dir).map(|_| ()) }),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let shared_dir = fifo_lock_dir.clone();
    assert!(matches!(
        run_bounded_fifo_check(move || { SharedDirLock::acquire(&shared_dir).map(|_| ()) }),
        Err(LocalStoreError::InvalidInput(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn sealed_index_capacity_bound_fails_closed_without_leaking_generation_archives()
-> Result<(), LocalStoreError> {
    assert_eq!(DEFAULT_MAX_SEALED_INDEX_BYTES, 64 * 1024 * 1024);

    let dir = temp_dir("sealed-capacity-bound");
    let t = tenant("c1")?;
    let t2 = tenant("c2")?;
    let id1 = format!("rcpt-sc-1-{}", "a".repeat(MAX_RECEIPT_ID_LEN - 10));
    let id2 = format!("rcpt-sc-2-{}", "b".repeat(MAX_RECEIPT_ID_LEN - 10));
    let id3 = format!("rcpt-sc-3-{}", "c".repeat(MAX_RECEIPT_ID_LEN - 10));
    let r1 = sample_receipt_for(&t, &id1, u64::MAX - 2, 0x11);
    let r2 = sample_receipt_for(&t, &id2, u64::MAX - 1, 0x22);
    let r3 = sample_receipt_for(&t2, &id3, u64::MAX, 0x33);
    let line_len = encode_receipt(&r1).len() as u64;
    assert_eq!(line_len, MAX_RECEIPT_RECORD_BYTES);

    // Zero and undersized bounds are rejected fail-closed.
    assert!(matches!(
        DurableReceiptJournal::open_with_bounds(&dir, 0, line_len),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_bounds(&dir, line_len, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_bounds(&dir, line_len, line_len),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::repair_torn_journal_tail_with_bounds(&dir, 0, line_len),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::repair_torn_journal_tail_with_bounds(&dir, line_len, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Seed 2 sealed records (t) + 1 active record (t2) under a 4-record capacity budget.
    let mut seed = DurableReceiptJournal::open_with_limits(&dir, line_len * 4, line_len * 4, 2)?;
    assert!(seed.append_idempotent(r1.clone())?);
    assert!(seed.append_idempotent(r2.clone())?);
    let rot1 = seed.rotate_journal()?;
    assert_eq!(
        rot1.archived_generation.as_deref(),
        Some("receipts.journal.gen.00000001")
    );
    assert_eq!(rot1.total_sealed_records, 2);
    assert!(seed.append_idempotent(r3.clone())?);
    drop(seed);

    // Reopening with `max_receipts_per_tenant = 1` fails closed immediately because tenant `t`
    // already holds 2 sealed receipts.
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(&dir, line_len * 2, line_len * 2, 1),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Open with `max_receipts_per_tenant = 2, max_tenants = 2` and a 2-record sealed ceiling
    // (`line_len * 2`) to exercise the defense-in-depth `rotate_journal` sealed-capacity
    // guard. Rotating would exceed `max_sealed_bytes` (3 records > 2-record ceiling):
    // rotation MUST fail closed with `CapacityExceeded`, MUST NOT create
    // `receipts.journal.gen.00000002`, and MUST preserve both `receipts.sealed.index` and
    // `receipts.journal` intact.
    let mut journal =
        DurableReceiptJournal::open_internal(dir.clone(), line_len * 2, line_len * 2, 2, 2)?;
    assert!(matches!(
        journal.rotate_journal(),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(!dir.join("receipts.journal.gen.00000002").exists());
    assert_eq!(journal.list_receipts(&t)?, vec![r1.clone(), r2.clone()]);
    assert_eq!(journal.list_receipts(&t2)?, vec![r3.clone()]);

    // Reopening with an even tighter sealed bound (`line_len`) fails closed with
    // `CapacityExceeded`, and torn-tail repair with that bound also fails with
    // `CapacityExceeded`.
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(&dir, line_len * 2, line_len, 1),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::repair_torn_journal_tail_with_bounds(&dir, line_len * 2, line_len,),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Reopening at the exact sealed index capacity boundary (`line_len * 2`) after a
    // simulated process restart MUST allow `ensure_sealed_durable_locked` on `contains` and
    // `list_receipts` to succeed.
    clear_shared_witnesses_for_dir(&dir)?;
    let exact =
        DurableReceiptJournal::open_internal(dir.clone(), line_len * 2, line_len * 2, 2, 2)?;
    assert!(exact.contains(&t, &rid(&id1))?);
    assert_eq!(exact.list_receipts(&t)?, vec![r1.clone(), r2.clone()]);
    assert_eq!(exact.list_receipts(&t2)?, vec![r3.clone()]);

    // Reopening with a larger sealed bound (`line_len * 4`) allows rotation to succeed cleanly.
    let mut expanded =
        DurableReceiptJournal::open_internal(dir.clone(), line_len * 2, line_len * 4, 2, 2)?;
    let rot2 = expanded.rotate_journal()?;
    assert_eq!(
        rot2.archived_generation.as_deref(),
        Some("receipts.journal.gen.00000002")
    );
    assert_eq!(rot2.total_sealed_records, 3);
    assert_eq!(expanded.list_receipts(&t)?, vec![r1, r2]);
    assert_eq!(expanded.list_receipts(&t2)?, vec![r3]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
#[ignore = "subprocess helper"]
fn nested_dir_sync_restart_helper() -> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let phase = std::env::var("MUNIO_TEST_DIR_SYNC_PHASE")
        .map_err(|_| LocalStoreError::InvalidInput("missing dir sync phase env"))?;
    let nested_root = PathBuf::from(
        std::env::var_os("MUNIO_TEST_DIR_SYNC_ROOT")
            .ok_or(LocalStoreError::InvalidInput("missing dir sync root env"))?,
    );
    let base = PathBuf::from(
        std::env::var_os("MUNIO_TEST_DIR_SYNC_BASE")
            .ok_or(LocalStoreError::InvalidInput("missing dir sync base env"))?,
    );

    if phase == "fail" {
        // Process 1 creates `a/b/store` and fails before completing directory syncs, then exits.
        fault_injection::fail_next_dir_syncs(1);
        assert!(matches!(
            DurableReceiptJournal::open(&nested_root),
            Err(LocalStoreError::Io(_))
        ));
        assert!(nested_root.is_dir());
        return Ok(());
    }

    // Process 2 starts fresh with zero process-local state and reopens the already-existing
    // nested root: it MUST still sync `store`, `b`, `a`, and `base` in bottom-up order before
    // acknowledging the first write.
    assert_eq!(phase, "recover");
    fault_injection::reset_counts();
    let mut journal = DurableReceiptJournal::open(&nested_root)?;
    let synced = fault_injection::synced_dirs();
    let canon_store = fs::canonicalize(&nested_root)?;
    let canon_b = fs::canonicalize(base.join("a").join("b"))?;
    let canon_a = fs::canonicalize(base.join("a"))?;
    let canon_base = fs::canonicalize(&base)?;
    let expected_prefix = [canon_store, canon_b, canon_a, canon_base];
    assert!(
        synced.starts_with(&expected_prefix),
        "expected bottom-up canonical ancestor sync prefix {expected_prefix:?}, got {synced:?}"
    );

    let t = tenant("d3")?;
    let r1 = sample_receipt_for(&t, "rcpt-retry-dir", 1, 0x33);
    assert!(journal.append_idempotent(r1)?);
    Ok(())
}

#[test]
fn nested_store_root_retries_directory_sync_after_process_restart() -> Result<(), LocalStoreError> {
    let base = temp_dir("dir-sync-restart");
    fs::create_dir_all(&base)?;
    let nested_a = base.join("a");
    let nested_b = nested_a.join("b");
    let nested_root = nested_b.join("store");

    let exe = std::env::current_exe()?;
    let fail_status = Command::new(&exe)
        .args([
            "--ignored",
            "--exact",
            "receipt_journal::tests::nested_dir_sync_restart_helper",
        ])
        .env("MUNIO_TEST_DIR_SYNC_PHASE", "fail")
        .env("MUNIO_TEST_DIR_SYNC_ROOT", &nested_root)
        .env("MUNIO_TEST_DIR_SYNC_BASE", &base)
        .status()?;
    assert!(fail_status.success());
    assert!(nested_root.is_dir());

    let recover_status = Command::new(&exe)
        .args([
            "--ignored",
            "--exact",
            "receipt_journal::tests::nested_dir_sync_restart_helper",
        ])
        .env("MUNIO_TEST_DIR_SYNC_PHASE", "recover")
        .env("MUNIO_TEST_DIR_SYNC_ROOT", &nested_root)
        .env("MUNIO_TEST_DIR_SYNC_BASE", &base)
        .status()?;
    assert!(recover_status.success());

    let reopened = DurableReceiptJournal::open(&nested_root)?;
    let t = tenant("d3")?;
    assert!(reopened.contains(&t, &rid("rcpt-retry-dir"))?);

    // Same-process ancestor sync deterministically flushes canonical ancestors bottom-up.
    #[cfg(unix)]
    {
        let _guard = fault_injection::arm();
        fault_injection::reset_counts();
        let _reopened_for_sync = DurableReceiptJournal::open(&nested_root)?;
        let synced = fault_injection::synced_dirs();
        let expected_prefix = [
            fs::canonicalize(&nested_root)?,
            fs::canonicalize(&nested_b)?,
            fs::canonicalize(&nested_a)?,
            fs::canonicalize(&base)?,
        ];
        assert!(synced.starts_with(&expected_prefix));

        let root_id = crate::staging::capture_dir_identity(&nested_root)?;
        let probe_file = nested_root.join("preflight.txt");
        assert!(
            crate::staging::open_regular_file_read_in_verified_dir(
                &nested_root,
                &root_id,
                "preflight.txt",
            )?
            .is_none()
        );
        fs::write(&probe_file, b"ok\n")?;
        assert!(
            crate::staging::open_regular_file_read_in_verified_dir(
                &nested_root,
                &root_id,
                "preflight.txt",
            )?
            .is_some()
        );
        assert!(matches!(
            crate::staging::open_regular_file_read_in_verified_dir(
                &nested_root,
                &root_id,
                "preflight.txt/not-a-dir",
            ),
            Err(LocalStoreError::Io(_))
        ));
        fs::create_dir(nested_root.join("probe-subdir"))?;
        assert!(matches!(
            crate::staging::open_regular_file_read_in_verified_dir(
                &nested_root,
                &root_id,
                "probe-subdir",
            ),
            Err(LocalStoreError::InvalidInput(_))
        ));
        fs::remove_dir(nested_root.join("probe-subdir"))?;
        fs::remove_file(&probe_file)?;
    }

    #[cfg(not(unix))]
    {
        let _guard = fault_injection::arm();
        fault_injection::reset_counts();
        crate::staging::ensure_dir_durable(&nested_root)?;
        let synced = fault_injection::synced_dirs();
        let expected_prefix = [
            fs::canonicalize(&nested_root)?,
            fs::canonicalize(&nested_b)?,
            fs::canonicalize(&nested_a)?,
            fs::canonicalize(&base)?,
        ];
        assert!(synced.starts_with(&expected_prefix));

        // Verify `preflight_open_regular_file_read` handles absent files, regular files,
        // non-`NotFound` OS errors (`ENOTDIR`), and non-regular entries fail-closed.
        let probe_file = nested_root.join("preflight.txt");
        assert!(crate::staging_portable::preflight_open_regular_file_read(&probe_file)?.is_none());
        fs::write(&probe_file, b"ok\n")?;
        assert!(crate::staging_portable::preflight_open_regular_file_read(&probe_file)?.is_some());
        assert!(matches!(
            crate::staging_portable::preflight_open_regular_file_read(
                &probe_file.join("not-a-dir")
            ),
            Err(LocalStoreError::Io(_))
        ));
        assert!(matches!(
            crate::staging_portable::preflight_open_regular_file_read(&nested_root),
            Err(LocalStoreError::InvalidInput(_))
        ));
        fs::remove_file(&probe_file)?;

        // Empty path is a safe no-op for `ensure_dir_durable`.
        crate::staging::ensure_dir_durable(Path::new(""))?;
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn receipt_queries_and_duplicates_preserve_file_bytes_and_inode_and_recover_fresh_inode_on_eio()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("receipt-evidence-preserve");
    let t = tenant("e9")?;
    let _init = DurableReceiptJournal::open(&dir)?;

    let r1 = sample_receipt_for(&t, "rcpt-dup-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-dup-2", 2, 0x22);
    let r_sealed_1 = sample_receipt_for(&t, "rcpt-sealed-dup-1", 1, 0x33);
    let r_sealed_2 = sample_receipt_for(&t, "rcpt-sealed-dup-2", 2, 0x44);

    // Populate both `receipts.journal` and `receipts.sealed.index` with redundant identical
    // duplicate lines so any rewrite from deduplicated in-memory entries would shrink the file.
    let active_raw = format!(
        "{}{}{}",
        encode_receipt(&r1),
        encode_receipt(&r1),
        encode_receipt(&r2)
    );
    let sealed_raw = format!(
        "{}{}{}",
        encode_receipt(&r_sealed_1),
        encode_receipt(&r_sealed_1),
        encode_receipt(&r_sealed_2)
    );
    let active_path = dir.join(RECEIPTS_JOURNAL_FILE);
    let sealed_path = dir.join(RECEIPTS_SEALED_INDEX_FILE);
    fs::write(&active_path, active_raw.as_bytes())?;
    fs::write(&sealed_path, sealed_raw.as_bytes())?;

    #[cfg(unix)]
    let (active_id_before, sealed_id_before) = {
        use std::os::unix::fs::MetadataExt;
        let am = fs::symlink_metadata(&active_path)?;
        let sm = fs::symlink_metadata(&sealed_path)?;
        ((am.dev(), am.ino()), (sm.dev(), sm.ino()))
    };

    // 1. Fresh handle `contains` conservatively establishes fresh-inode durability for all
    //    existing journal files (`receipts.journal` and `receipts.sealed.index`) in a single
    //    exclusive upgrade while preserving exact raw bytes (including duplicate lines)
    //    verbatim; subsequent reads and duplicate appends on that verified handle keep the
    //    fresh inodes with zero extra syncs.
    let mut h_contains = DurableReceiptJournal::open(&dir)?;
    fault_injection::reset_counts();
    assert!(h_contains.contains(&t, &rid("rcpt-dup-1"))?);
    assert!(fault_injection::file_sync_successes() >= 2);
    assert!(fault_injection::dir_sync_successes() >= 2);
    fault_injection::reset_counts();
    assert!(h_contains.contains(&t, &rid("rcpt-sealed-dup-1"))?);
    assert_eq!(fault_injection::file_sync_successes(), 0);
    assert_eq!(fault_injection::dir_sync_successes(), 0);
    assert_eq!(fs::read(&active_path)?, active_raw.as_bytes());
    assert_eq!(fs::read(&sealed_path)?, sealed_raw.as_bytes());
    #[cfg(unix)]
    let (active_id_verified, sealed_id_verified) = {
        use std::os::unix::fs::MetadataExt;
        let am = fs::symlink_metadata(&active_path)?;
        let sm = fs::symlink_metadata(&sealed_path)?;
        let aid = (am.dev(), am.ino());
        let sid = (sm.dev(), sm.ino());
        assert_ne!(aid, active_id_before);
        assert_ne!(sid, sealed_id_before);
        (aid, sid)
    };
    fault_injection::reset_counts();
    assert!(h_contains.contains(&t, &rid("rcpt-dup-1"))?);
    assert!(h_contains.contains(&t, &rid("rcpt-sealed-dup-1"))?);
    assert_eq!(
        h_contains.list_receipts(&t)?,
        vec![
            r_sealed_1.clone(),
            r_sealed_2.clone(),
            r1.clone(),
            r2.clone(),
        ]
    );
    assert!(!h_contains.append_idempotent(r1.clone())?);
    assert!(!h_contains.append_idempotent(r_sealed_1.clone())?);
    assert_eq!(fault_injection::file_sync_successes(), 0);
    assert_eq!(fault_injection::dir_sync_successes(), 0);
    assert_eq!(fs::read(&active_path)?, active_raw.as_bytes());
    assert_eq!(fs::read(&sealed_path)?, sealed_raw.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let am = fs::symlink_metadata(&active_path)?;
        let sm = fs::symlink_metadata(&sealed_path)?;
        assert_eq!((am.dev(), am.ino()), active_id_verified);
        assert_eq!((sm.dev(), sm.ino()), sealed_id_verified);
    }
    // 1b. Concurrent same-process peer handle reuses the verified durability witness with zero
    //     syncs and zero inode churn while `h_contains` stays open.
    let h_peer = DurableReceiptJournal::open(&dir)?;
    fault_injection::reset_counts();
    assert!(h_peer.contains(&t, &rid("rcpt-dup-1"))?);
    assert!(h_peer.contains(&t, &rid("rcpt-sealed-dup-1"))?);
    assert_eq!(fault_injection::file_sync_successes(), 0);
    assert_eq!(fault_injection::dir_sync_successes(), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let am = fs::symlink_metadata(&active_path)?;
        let sm = fs::symlink_metadata(&sealed_path)?;
        assert_eq!((am.dev(), am.ino()), active_id_verified);
        assert_eq!((sm.dev(), sm.ino()), sealed_id_verified);
    }
    drop(h_contains);
    drop(h_peer);

    // 2. Fresh handle `list_receipts` and duplicate `append_idempotent` after a simulated
    //    process restart also establish fresh-inode durability while preserving exact raw
    //    bytes verbatim for active and sealed.
    clear_shared_witnesses_for_dir(&dir)?;
    let mut h_list = DurableReceiptJournal::open(&dir)?;
    assert_eq!(
        h_list.list_receipts(&t)?,
        vec![
            r_sealed_1.clone(),
            r_sealed_2.clone(),
            r1.clone(),
            r2.clone(),
        ]
    );
    assert!(!h_list.append_idempotent(r1.clone())?);
    assert!(!h_list.append_idempotent(r_sealed_1.clone())?);
    assert_eq!(fs::read(&active_path)?, active_raw.as_bytes());
    assert_eq!(fs::read(&sealed_path)?, sealed_raw.as_bytes());
    #[cfg(unix)]
    let (active_id_after_list, sealed_id_after_list) = {
        use std::os::unix::fs::MetadataExt;
        let am = fs::symlink_metadata(&active_path)?;
        let sm = fs::symlink_metadata(&sealed_path)?;
        let aid = (am.dev(), am.ino());
        let sid = (sm.dev(), sm.ino());
        assert_ne!(aid, active_id_verified);
        assert_ne!(sid, sealed_id_verified);
        (aid, sid)
    };
    drop(h_list);

    // 3. After a simulated process restart and file-sync EIO on either the sealed or active
    //    file, retry recovers via a fresh inode while STILL preserving the exact
    //    duplicate-bearing raw bytes verbatim for both active and sealed.
    clear_shared_witnesses_for_dir(&dir)?;
    let h_eio = DurableReceiptJournal::open(&dir)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        h_eio.contains(&t, &rid("rcpt-dup-1")),
        Err(LocalStoreError::Io(_))
    ));
    assert!(h_eio.contains(&t, &rid("rcpt-dup-1"))?);
    assert_eq!(fs::read(&active_path)?, active_raw.as_bytes());
    assert_eq!(fs::read(&sealed_path)?, sealed_raw.as_bytes());
    #[cfg(unix)]
    let (active_id_after_eio1, sealed_id_after_eio1) = {
        use std::os::unix::fs::MetadataExt;
        let am = fs::symlink_metadata(&active_path)?;
        let sm = fs::symlink_metadata(&sealed_path)?;
        let aid = (am.dev(), am.ino());
        let sid = (sm.dev(), sm.ino());
        assert_ne!(aid, active_id_after_list);
        assert_ne!(sid, sealed_id_after_list);
        (aid, sid)
    };
    drop(h_eio);

    clear_shared_witnesses_for_dir(&dir)?;
    let h_eio2 = DurableReceiptJournal::open(&dir)?;
    fault_injection::fail_file_sync_after(1);
    assert!(matches!(
        h_eio2.contains(&t, &rid("rcpt-sealed-dup-1")),
        Err(LocalStoreError::Io(_))
    ));
    assert!(h_eio2.contains(&t, &rid("rcpt-sealed-dup-1"))?);
    assert_eq!(fs::read(&active_path)?, active_raw.as_bytes());
    assert_eq!(fs::read(&sealed_path)?, sealed_raw.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let am = fs::symlink_metadata(&active_path)?;
        let sm = fs::symlink_metadata(&sealed_path)?;
        assert_ne!((am.dev(), am.ino()), active_id_after_eio1);
        assert_ne!((sm.dev(), sm.ino()), sealed_id_after_eio1);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn receipt_decoders_reject_non_canonical_line_endings_and_integers() -> Result<(), LocalStoreError>
{
    let t = tenant("f3")?;
    let digest_hex = Sha512Digest::from_bytes([0x55; 64]).to_hex();

    // Canonical integer boundaries: `"0"` and `"10"` succeed.
    let r_zero = decode_receipt(&format!("rcpt-v1|r0|{}|0|{digest_hex}\n", t.as_str()))?;
    assert_eq!(r_zero.floor_epoch, 0);
    let r_ten = decode_receipt(&format!("rcpt-v1|r10|{}|10|{digest_hex}\n", t.as_str()))?;
    assert_eq!(r_ten.floor_epoch, 10);

    // Non-canonical integers (`+1`, `-1`, `00`, `01`, `001`) and CRLF endings fail closed.
    for bad_epoch in ["+1", "-1", "00", "01", "001", ""] {
        let line = format!("rcpt-v1|rbad|{}|{bad_epoch}|{digest_hex}\n", t.as_str());
        assert!(matches!(
            decode_receipt(&line),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
    }
    let crlf_line = format!("rcpt-v1|rcrlf|{}|1|{digest_hex}\r\n", t.as_str());
    assert!(matches!(
        decode_receipt(&crlf_line),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    let dir = temp_dir("receipt-non-canonical");
    let _init = DurableReceiptJournal::open(&dir)?;
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), crlf_line.as_bytes())?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    let leading_zero_line = format!("rcpt-v1|rlead|{}|01|{digest_hex}\n", t.as_str());
    fs::write(
        dir.join(RECEIPTS_JOURNAL_FILE),
        leading_zero_line.as_bytes(),
    )?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    // `.munio-store-kind` also rejects CRLF or extra newlines.
    fs::remove_file(dir.join(RECEIPTS_JOURNAL_FILE))?;
    fs::write(
        dir.join(crate::staging::STORE_KIND_FILE),
        format!("{RECEIPT_STORE_KIND}\r\n"),
    )?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    fs::write(
        dir.join(crate::staging::STORE_KIND_FILE),
        RECEIPT_STORE_KIND,
    )?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn failed_append_recovery_survives_intervening_successful_append_and_preserves_raw_bytes()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("receipt-sticky-fresh-inode");
    let t = tenant("e8")?;
    let r0 = sample_receipt_for(&t, "rcpt-seed", 1, 0x10);
    let r_a = sample_receipt_for(&t, "rcpt-a", 2, 0x20);
    let r_b = sample_receipt_for(&t, "rcpt-b", 3, 0x30);
    let r_c = sample_receipt_for(&t, "rcpt-c", 4, 0x40);
    let r_d = sample_receipt_for(&t, "rcpt-d", 5, 0x50);
    let r_e = sample_receipt_for(&t, "rcpt-e", 6, 0x60);

    // Seed the active journal with a redundant duplicate line so we prove recovery preserves
    // raw evidence bytes verbatim across intervening appends.
    let mut journal = DurableReceiptJournal::open(&dir)?;
    let active_path = dir.join(RECEIPTS_JOURNAL_FILE);
    let seed_raw = format!("{}{}", encode_receipt(&r0), encode_receipt(&r0));
    fs::write(&active_path, seed_raw.as_bytes())?;
    assert!(journal.contains(&t, &rid("rcpt-seed"))?);

    #[cfg(unix)]
    let inode_before_a = {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&active_path)?;
        (m.dev(), m.ino())
    };

    // 1. Append A writes bytes to the existing inode, then fails at `sync_file`.
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        journal.append_idempotent(r_a.clone()),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));

    // 2. Intervening successful append B MUST rewrite the validated raw prefix (including
    //    redundant `r0` lines and `r_a`) plus `r_b` onto a fresh inode BEFORE acknowledging B.
    fault_injection::reset_counts();
    assert!(journal.append_idempotent(r_b.clone())?);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);
    let expected_after_b = format!("{seed_raw}{}{}", encode_receipt(&r_a), encode_receipt(&r_b));
    assert_eq!(fs::read(&active_path)?, expected_after_b.as_bytes());
    #[cfg(unix)]
    let inode_after_b = {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&active_path)?;
        let id = (m.dev(), m.ino());
        assert_ne!(id, inode_before_a);
        id
    };

    // Retrying A now observes the already-recovered fresh durable inode without needing a
    // redundant rewrite.
    assert!(!journal.append_idempotent(r_a.clone())?);
    assert_eq!(fs::read(&active_path)?, expected_after_b.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&active_path)?;
        assert_eq!((m.dev(), m.ino()), inode_after_b);
    }

    // 3. Subsequent normal append C after recovery appends in place on the healthy fresh inode
    //    rather than unnecessarily replacing the inode again.
    assert!(journal.append_idempotent(r_c.clone())?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&active_path)?;
        assert_eq!((m.dev(), m.ino()), inode_after_b);
    }

    // 4. Failed D followed by a second failed E keeps the fresh-inode requirement sticky so
    //    retrying D still replaces the inode.
    fault_injection::fail_next_file_syncs(2);
    assert!(matches!(
        journal.append_idempotent(r_d.clone()),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    assert!(matches!(
        journal.append_idempotent(r_e.clone()),
        Err(LocalStoreError::Io(_))
    ));
    assert!(!journal.append_idempotent(r_d.clone())?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&active_path)?;
        assert_ne!((m.dev(), m.ino()), inode_after_b);
    }
    assert!(journal.contains(&t, &rid("rcpt-d"))?);
    assert!(!journal.contains(&t, &rid("rcpt-e"))?);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn receipt_sync_failure_recovery_enforces_fresh_inode_across_reopen_and_second_handle()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("receipt-cross-handle-recovery");
    let t = tenant("e5")?;
    let r0 = sample_receipt_for(&t, "rcpt-seed", 1, 0x10);
    let r1 = sample_receipt_for(&t, "rcpt-1", 2, 0x20);
    let r2 = sample_receipt_for(&t, "rcpt-2", 3, 0x30);
    let r3 = sample_receipt_for(&t, "rcpt-3", 4, 0x40);
    let r4 = sample_receipt_for(&t, "rcpt-4", 5, 0x50);
    let r5 = sample_receipt_for(&t, "rcpt-5", 6, 0x60);

    let active_path = dir.join(RECEIPTS_JOURNAL_FILE);
    #[cfg(unix)]
    let sealed_path = dir.join(RECEIPTS_SEALED_INDEX_FILE);
    let mut h1 = DurableReceiptJournal::open(&dir)?;
    let seed_raw = format!("{}{}", encode_receipt(&r0), encode_receipt(&r0));
    fs::write(&active_path, seed_raw.as_bytes())?;
    assert!(h1.contains(&t, &rid("rcpt-seed"))?);

    #[cfg(unix)]
    let inode_of = |path: &Path| -> Result<(u64, u64), LocalStoreError> {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(path)?;
        Ok((m.dev(), m.ino()))
    };

    // 1. Failed in-place append on `h1` followed by drop + reopen -> `contains` replaces inode
    //    and preserves duplicate-bearing raw bytes verbatim.
    #[cfg(unix)]
    let ino1 = inode_of(&active_path)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        h1.append_idempotent(r1.clone()),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    let expected1 = format!("{seed_raw}{}", encode_receipt(&r1));
    drop(h1);

    let mut h_reopen = DurableReceiptJournal::open(&dir)?;
    assert!(h_reopen.contains(&t, &rid("rcpt-1"))?);
    assert_eq!(fs::read(&active_path)?, expected1.as_bytes());
    #[cfg(unix)]
    let ino2 = {
        let id = inode_of(&active_path)?;
        assert_ne!(id, ino1);
        id
    };

    // 2. Second handle opened BEFORE failure recovers via `list_receipts` on a fresh inode,
    //    and another handle opened BEFORE failure recovers via duplicate + new `append_idempotent`.
    let mut h_second = DurableReceiptJournal::open(&dir)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        h_reopen.append_idempotent(r2.clone()),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    let expected2 = format!("{expected1}{}", encode_receipt(&r2));
    assert_eq!(h_second.list_receipts(&t)?.len(), 3);
    assert_eq!(fs::read(&active_path)?, expected2.as_bytes());
    #[cfg(unix)]
    let ino3 = {
        let id = inode_of(&active_path)?;
        assert_ne!(id, ino2);
        id
    };

    // `h_second` is verified at `(ino3, expected2.len())`. Simulate a failed in-place append
    // of `r3` on `ino3` (same inode, larger length `L1 -> L2`): `h_second` must invalidate its
    // cached durability and rewrite onto a fresh durable inode on duplicate `append_idempotent`.
    let mut raw_append = fs::OpenOptions::new().append(true).open(&active_path)?;
    raw_append.write_all(encode_receipt(&r3).as_bytes())?;
    drop(raw_append);
    let expected3 = format!("{expected2}{}", encode_receipt(&r3));
    assert!(!h_second.append_idempotent(r3.clone())?);
    assert_eq!(fs::read(&active_path)?, expected3.as_bytes());
    #[cfg(unix)]
    let ino4 = {
        let id = inode_of(&active_path)?;
        assert_ne!(id, ino3);
        id
    };

    // `h_reopen` (stale after failure, modeling a fresh process without shared witness)
    // appending a brand-new record `r4` also establishes a fresh durable inode with all
    // preceding raw bytes intact.
    clear_shared_witnesses_for_dir(&dir)?;
    let expected4 = format!("{expected3}{}", encode_receipt(&r4));
    assert!(h_reopen.append_idempotent(r4.clone())?);
    assert_eq!(fs::read(&active_path)?, expected4.as_bytes());
    #[cfg(unix)]
    assert_ne!(inode_of(&active_path)?, ino4);

    // 3. Sealed index: rotate, verify on `h_reopen`, fail sync on freshly opened cross-process
    //    handle, then reopen and confirm `contains`, `list_receipts`, and duplicate
    //    `append_idempotent` re-establish fresh-inode durability for `receipts.sealed.index`.
    let _ = h_reopen.rotate_journal()?;
    assert!(h_reopen.append_idempotent(r5.clone())?);
    #[cfg(unix)]
    let sealed_ino1 = inode_of(&sealed_path)?;
    clear_shared_witnesses_for_dir(&dir)?;
    let h_sealed_fail = DurableReceiptJournal::open(&dir)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        h_sealed_fail.contains(&t, &rid("rcpt-seed")),
        Err(LocalStoreError::Io(_))
    ));
    drop(h_sealed_fail);
    let mut h_sealed_reopen = DurableReceiptJournal::open(&dir)?;
    assert!(!h_sealed_reopen.append_idempotent(r0)?);
    #[cfg(unix)]
    assert_ne!(inode_of(&sealed_path)?, sealed_ino1);

    // 4. Verify durability state transitions when files are invalidated or removed externally
    //    (NotFound -> Ok(false), never Err(Io(NotFound))):
    assert!(h_sealed_reopen.contains(&t, &rid("rcpt-5"))?);
    {
        let mut st = h_sealed_reopen.lock_state_for_test();
        assert!(st.is_sealed_durable_in_dir(&dir, &h_sealed_reopen.root_id)?);
        assert!(st.is_active_durable_in_dir(&dir, &h_sealed_reopen.root_id)?);
        let empty_dir = temp_dir("receipt-durability-empty");
        crate::staging::test_create_dir_all_owner_only(&empty_dir)?;
        let empty_id = crate::staging::capture_dir_identity(&empty_dir)?;
        assert!(!st.is_sealed_durable_in_dir(&empty_dir, &empty_id)?);
        assert!(!st.is_active_durable_in_dir(&empty_dir, &empty_id)?);
        let _ = fs::remove_dir_all(&empty_dir);
        st.invalidate_sealed_durability();
        assert!(!st.is_sealed_durable_in_dir(&dir, &h_sealed_reopen.root_id)?);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn receipt_per_tenant_quota_isolates_tenants_across_sealed_and_active_generations()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("receipt-per-tenant-quota");
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(&dir, 0, DEFAULT_MAX_SEALED_INDEX_BYTES, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(&dir, MAX_STAGED_FILE_BYTES, 0, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(
            &dir,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            0
        ),
        Err(LocalStoreError::InvalidInput(_))
    ));

    let mut journal = DurableReceiptJournal::open_with_limits(
        &dir,
        MAX_STAGED_FILE_BYTES,
        DEFAULT_MAX_SEALED_INDEX_BYTES,
        2,
    )?;
    let tenant_a = tenant("c1")?;
    let tenant_b = tenant("c2")?;

    let a1 = sample_receipt_for(&tenant_a, "rcpt-a1", 1, 0xA1);
    let a2 = sample_receipt_for(&tenant_a, "rcpt-a2", 2, 0xA2);
    let a3 = sample_receipt_for(&tenant_a, "rcpt-a3", 3, 0xA3);
    let b1 = sample_receipt_for(&tenant_b, "rcpt-b1", 1, 0xB1);
    let b2 = sample_receipt_for(&tenant_b, "rcpt-b2", 2, 0xB2);

    // Tenant A appends 1 receipt, rotates it into `receipts.sealed.index`, then appends a 2nd
    // active receipt: combined sealed + active count reaches its quota of 2.
    assert!(journal.append_idempotent(a1.clone())?);
    let _ = journal.rotate_journal()?;
    assert!(journal.append_idempotent(a2.clone())?);

    // Exact duplicate retries for both sealed (`a1`) and active (`a2`) receipts still succeed,
    // while a 3rd distinct receipt for Tenant A fails closed with `CapacityExceeded`.
    assert!(!journal.append_idempotent(a1.clone())?);
    assert!(!journal.append_idempotent(a2.clone())?);
    assert!(matches!(
        journal.append_idempotent(a3),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Tenant B remains completely unaffected and can append up to its own quota of 2.
    assert!(journal.append_idempotent(b1.clone())?);
    assert!(journal.append_idempotent(b2.clone())?);
    assert_eq!(journal.list_receipts(&tenant_a)?, vec![a1, a2]);
    assert_eq!(journal.list_receipts(&tenant_b)?, vec![b1, b2]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn non_empty_directory_init_rejection_and_strict_orphan_temp_reclamation()
-> Result<(), LocalStoreError> {
    // 1. All three stores refuse to initialize on a non-empty directory without a store-kind
    //    marker (protecting misconfigured roots containing user files or subdirectories).
    for (label, plant_dir) in [("user-file", false), ("user-subdir", true)] {
        let staging_dir = temp_dir(&format!("non-empty-staging-{label}"));
        let floor_dir = temp_dir(&format!("non-empty-floor-{label}"));
        let receipt_dir = temp_dir(&format!("non-empty-receipt-{label}"));
        for d in [&staging_dir, &floor_dir, &receipt_dir] {
            crate::staging::test_create_dir_all_owner_only(d)?;
            if plant_dir {
                fs::create_dir_all(d.join("user-data"))?;
            } else {
                fs::write(d.join("important.txt"), b"do-not-touch")?;
            }
        }
        assert!(matches!(
            LocalStagingStore::open(&staging_dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open(&floor_dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            DurableReceiptJournal::open(&receipt_dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        // None of the failed opens created `.munio-store-kind` or `floors/`.
        for d in [&staging_dir, &floor_dir, &receipt_dir] {
            assert!(!d.join(crate::staging::STORE_KIND_FILE).exists());
            assert!(!d.join("floors").exists());
            let _ = fs::remove_dir_all(d);
        }
    }

    // 2. A directory containing ONLY a valid owner-only `.munio.lock` initializes cleanly.
    let lock_only_dir = temp_dir("lock-only-init");
    crate::staging::test_create_dir_all_owner_only(&lock_only_dir)?;
    {
        let mut lock_opts = fs::OpenOptions::new();
        lock_opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            lock_opts.mode(0o600);
        }
        let _lock_file = lock_opts.open(lock_only_dir.join(".munio.lock"))?;
    }
    let _store = LocalStagingStore::open(&lock_only_dir)?;
    assert!(lock_only_dir.join(crate::staging::STORE_KIND_FILE).exists());

    // 3. Strict Munio orphan temp-file pattern matcher accepts exact `.tmp.<confined>.<u32>.<u64>`
    //    and `.tmp..munio-store-kind.<u32>.<u64>`, while rejecting every unrelated `.tmp.*` name.
    for valid in [
        ".tmp.snapshot.1.0",
        ".tmp.receipts.journal.42.99",
        ".tmp..munio-store-kind.12345.0",
        ".tmp.a.4294967295.18446744073709551615",
    ] {
        assert!(
            crate::staging::is_munio_orphan_temp_name(valid),
            "expected valid Munio orphan temp name: {valid}"
        );
    }
    for invalid in [
        "snapshot.1.0",
        ".tmp.",
        ".tmp.unrelated",
        ".tmp.foo.bar.1",
        ".tmp.foo.1.bar",
        ".tmp.foo.01.1",
        ".tmp.foo.1.01",
        ".tmp.foo.4294967296.1",
        ".tmp.foo.1.18446744073709551616",
        ".tmp..bad.1.2",
        ".tmp.CON.1.2",
        ".tmp..1.2",
        ".tmp.foo..2",
        ".tmp.foo.1.",
    ] {
        assert!(
            !crate::staging::is_munio_orphan_temp_name(invalid),
            "expected non-Munio temp name to be preserved: {invalid}"
        );
    }

    // Verify `reclaim_orphan_temp_files` deletes ONLY matching regular files and leaves
    // unrelated `.tmp.*` files intact on disk.
    fs::write(lock_only_dir.join(".tmp.valid-a.42.0"), b"x")?;
    fs::write(lock_only_dir.join(".tmp..munio-store-kind.42.1"), b"x")?;
    fs::write(lock_only_dir.join(".tmp.user-editor-swap"), b"keep")?;
    fs::write(lock_only_dir.join(".tmp.foo.01.2"), b"keep")?;
    fs::write(lock_only_dir.join(".tmp.foo.4294967296.2"), b"keep")?;
    assert_eq!(
        crate::staging::reclaim_orphan_temp_files(&lock_only_dir)?,
        2
    );
    assert!(!lock_only_dir.join(".tmp.valid-a.42.0").exists());
    assert!(!lock_only_dir.join(".tmp..munio-store-kind.42.1").exists());
    assert!(lock_only_dir.join(".tmp.user-editor-swap").exists());
    assert!(lock_only_dir.join(".tmp.foo.01.2").exists());
    assert!(lock_only_dir.join(".tmp.foo.4294967296.2").exists());

    let _ = fs::remove_dir_all(&lock_only_dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_nofollow_runtime_capability_self_check_fails_closed_and_cleans_up()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("unix-nofollow-probe");
    let _store = LocalStagingStore::open(&dir)?;
    let dir_id = crate::staging::capture_dir_identity(&dir)?;

    // Once verified, the `OnceLock` cache short-circuits without touching the filesystem.
    crate::staging::verify_nofollow_runtime_capability(&dir.join("nonexistent-subdir"), &dir_id)?;

    // Direct self-check helper succeeds with the platform constants and removes both probe
    // artifacts on exit.
    let probe_dir = temp_dir("unix-nofollow-direct");
    crate::staging::test_create_dir_all_owner_only(&probe_dir)?;
    let probe_dir_id = crate::staging::capture_dir_identity(&probe_dir)?;
    crate::staging::verify_unix_nofollow_with(
        &probe_dir_id,
        crate::staging::UNIX_SAFE_OPEN_FLAGS,
        crate::staging::UNIX_ELOOP_ERRNO,
    )?;
    assert_eq!(fs::read_dir(&probe_dir)?.count(), 0);

    // Wrong open flags (`0` follows the symlink -> `Ok(_)`) and wrong expected `ELOOP` errno
    // both fail closed with `InvalidInput` AND clean up probe artifacts via `ProbeCleanup`.
    assert!(matches!(
        crate::staging::verify_unix_nofollow_with(
            &probe_dir_id,
            0,
            crate::staging::UNIX_ELOOP_ERRNO
        ),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert_eq!(fs::read_dir(&probe_dir)?.count(), 0);

    assert!(matches!(
        crate::staging::verify_unix_nofollow_with(
            &probe_dir_id,
            crate::staging::UNIX_SAFE_OPEN_FLAGS,
            crate::staging::UNIX_ELOOP_ERRNO + 1
        ),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert_eq!(fs::read_dir(&probe_dir)?.count(), 0);

    // Even if `probe_dir` is renamed away and replaced with a decoy directory at the original
    // path, the descriptor-relative probe stays strictly pinned to the original inode and never
    // touches the decoy directory.
    let moved_probe_dir = temp_dir("unix-nofollow-moved");
    fs::rename(&probe_dir, &moved_probe_dir)?;
    fs::create_dir_all(&probe_dir)?;
    crate::staging::verify_unix_nofollow_with(
        &probe_dir_id,
        crate::staging::UNIX_SAFE_OPEN_FLAGS,
        crate::staging::UNIX_ELOOP_ERRNO,
    )?;
    assert_eq!(fs::read_dir(&probe_dir)?.count(), 0);
    assert_eq!(fs::read_dir(&moved_probe_dir)?.count(), 0);

    let _ = fs::remove_dir_all(&moved_probe_dir);
    let _ = fs::remove_dir_all(&probe_dir);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn tenant_quota_progression_via_rotate_reopen_with_raised_limits_and_export()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("quota-progression");
    let tenant_a = tenant("a1")?;
    let tenant_b = tenant("b1")?;

    let mut journal = DurableReceiptJournal::open_with_limits(
        &dir,
        MAX_STAGED_FILE_BYTES,
        DEFAULT_MAX_SEALED_INDEX_BYTES,
        3,
    )?;
    let r_a1 = sample_receipt_for(&tenant_a, "rcpt-a1", 1, 0x11);
    let r_a2 = sample_receipt_for(&tenant_a, "rcpt-a2", 2, 0x12);
    let r_a3 = sample_receipt_for(&tenant_a, "rcpt-a3", 3, 0x13);
    let r_a4 = sample_receipt_for(&tenant_a, "rcpt-a4", 4, 0x14);
    let r_a5 = sample_receipt_for(&tenant_a, "rcpt-a5", 5, 0x15);
    let r_b1 = sample_receipt_for(&tenant_b, "rcpt-b1", 1, 0x21);

    assert!(journal.append_idempotent(r_a1.clone())?);
    assert!(journal.append_idempotent(r_a2.clone())?);
    assert!(journal.append_idempotent(r_a3.clone())?);

    // At quota: new unique receipts fail closed, while idempotent replays, conflict checks,
    // and independent tenants continue operating normally.
    assert!(matches!(
        journal.append_idempotent(r_a4.clone()),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(!journal.append_idempotent(r_a1.clone())?);
    let conflict_a1 = sample_receipt_for(&tenant_a, "rcpt-a1", 1, 0xff);
    assert!(matches!(
        journal.append_idempotent(conflict_a1.clone()),
        Err(LocalStoreError::ConflictingReceipt)
    ));
    assert!(journal.append_idempotent(r_b1.clone())?);

    // Rotating reclaims active bytes without discarding sealed replay protection or resetting
    // the per-tenant retained receipt count.
    let rot = journal.rotate_journal()?;
    assert_eq!(
        rot.archived_generation.as_deref(),
        Some("receipts.journal.gen.00000001")
    );
    assert_eq!(rot.rotated_records, 4);
    assert_eq!(rot.total_sealed_records, 4);
    assert!(matches!(
        journal.append_idempotent(r_a4.clone()),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(!journal.append_idempotent(r_a2.clone())?);
    assert!(matches!(
        journal.append_idempotent(conflict_a1.clone()),
        Err(LocalStoreError::ConflictingReceipt)
    ));

    // Export path for backend migration preserves every retained receipt verbatim.
    let exported = journal.list_receipts(&tenant_a)?;
    assert_eq!(exported, vec![r_a1.clone(), r_a2.clone(), r_a3.clone()]);

    // Reopening with an explicitly raised `max_receipts_per_tenant` admits additional unique
    // receipts while keeping all prior sealed receipts deduplicated and conflict-checked.
    drop(journal);
    let mut raised = DurableReceiptJournal::open_with_limits(
        &dir,
        MAX_STAGED_FILE_BYTES,
        DEFAULT_MAX_SEALED_INDEX_BYTES,
        5,
    )?;
    assert!(!raised.append_idempotent(r_a1.clone())?);
    assert!(matches!(
        raised.append_idempotent(conflict_a1),
        Err(LocalStoreError::ConflictingReceipt)
    ));
    assert!(raised.append_idempotent(r_a4.clone())?);
    assert!(raised.append_idempotent(r_a5.clone())?);
    let r_a6 = sample_receipt_for(&tenant_a, "rcpt-a6", 6, 0x16);
    assert!(matches!(
        raised.append_idempotent(r_a6.clone()),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert_eq!(
        raised.list_receipts(&tenant_a)?,
        vec![r_a1.clone(), r_a2, r_a3, r_a4, r_a5]
    );
    assert_eq!(raised.list_receipts(&tenant_b)?, vec![r_b1]);

    // Reopening with a lower limit than already retained fails closed without dropping
    // historical receipts; reopening at a sufficient limit preserves every retained receipt
    // verbatim and keeps duplicate replay protection active.
    drop(raised);
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(
            &dir,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            2,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    let mut reopened = DurableReceiptJournal::open_with_limits(
        &dir,
        MAX_STAGED_FILE_BYTES,
        DEFAULT_MAX_SEALED_INDEX_BYTES,
        5,
    )?;
    assert_eq!(reopened.list_receipts(&tenant_a)?.len(), 5);
    assert!(!reopened.append_idempotent(r_a1)?);
    assert!(matches!(
        reopened.append_idempotent(r_a6),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cached_tenant_counts_match_full_scan_across_appends_syncs_reloads_and_rotations()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("cached-tenant-counts");
    let tenant_a = tenant("c1")?;
    let tenant_b = tenant("c2")?;
    let tenant_c = tenant("c3")?;

    let assert_counts_match_scan = |journal: &DurableReceiptJournal| {
        let state = journal.lock_state_for_test();
        let mut expected_sealed: BTreeMap<TenantId, usize> = BTreeMap::new();
        for entry in &state.sealed_entries {
            *expected_sealed.entry(entry.tenant_id.clone()).or_insert(0) += 1;
        }
        let mut expected_active: BTreeMap<TenantId, usize> = BTreeMap::new();
        for entry in &state.active_entries {
            *expected_active.entry(entry.tenant_id.clone()).or_insert(0) += 1;
        }
        assert_eq!(state.sealed_tenant_counts, expected_sealed);
        assert_eq!(state.active_tenant_counts, expected_active);
        for t in [&tenant_a, &tenant_b, &tenant_c] {
            let scan_total = expected_sealed.get(t).copied().unwrap_or(0)
                + expected_active.get(t).copied().unwrap_or(0);
            assert_eq!(state.tenant_receipt_count(t), scan_total);
            assert_eq!(
                state.has_sealed_for(t),
                expected_sealed.get(t).copied().unwrap_or(0) > 0
            );
            assert_eq!(
                state.has_active_for(t),
                expected_active.get(t).copied().unwrap_or(0) > 0
            );
        }
    };

    let mut writer = DurableReceiptJournal::open_with_limits(
        &dir,
        MAX_STAGED_FILE_BYTES,
        DEFAULT_MAX_SEALED_INDEX_BYTES,
        3,
    )?;
    let mut peer = DurableReceiptJournal::open_with_limits(
        &dir,
        MAX_STAGED_FILE_BYTES,
        DEFAULT_MAX_SEALED_INDEX_BYTES,
        3,
    )?;

    // 1. Direct appends + duplicate replay (must not double-count).
    let a1 = sample_receipt_for(&tenant_a, "cnt-a1", 1, 0x31);
    let a2 = sample_receipt_for(&tenant_a, "cnt-a2", 2, 0x32);
    let a3 = sample_receipt_for(&tenant_a, "cnt-a3", 3, 0x33);
    let a4 = sample_receipt_for(&tenant_a, "cnt-a4", 4, 0x34);
    let b1 = sample_receipt_for(&tenant_b, "cnt-b1", 1, 0x41);
    assert!(writer.append_idempotent(a1.clone())?);
    assert!(!writer.append_idempotent(a1.clone())?);
    assert_counts_match_scan(&writer);

    // 2. Peer observes initial active entry (full reload), then an in-place active append on
    //    the same inode (incremental tail sync through `ingest_active_lines`).
    assert!(peer.contains(&tenant_a, &rid("cnt-a1"))?);
    assert_counts_match_scan(&peer);
    let mut raw_append = fs::OpenOptions::new()
        .append(true)
        .open(dir.join(RECEIPTS_JOURNAL_FILE))?;
    raw_append.write_all(encode_receipt(&a2).as_bytes())?;
    raw_append.sync_data()?;
    drop(raw_append);
    assert!(peer.contains(&tenant_a, &rid("cnt-a2"))?);
    #[cfg(unix)]
    assert_eq!(peer.lock_state_for_test().active_incremental_syncs, 1);
    assert_counts_match_scan(&peer);

    // 3. Rotate moves 2 tenant_a entries to sealed and clears active counts.
    let _ = writer.rotate_journal()?;
    assert_counts_match_scan(&writer);
    assert_eq!(writer.list_receipts(&tenant_a)?.len(), 2);
    assert_eq!(writer.list_receipts(&tenant_c)?.len(), 0);

    // 4. Add 1 active entry for tenant_a (2 sealed + 1 active == 3) and 1 active for tenant_b
    //    (0 sealed + 1 active == 1) -> hits quota exactly on mixed sealed+active total.
    assert!(writer.append_idempotent(a3.clone())?);
    assert!(writer.append_idempotent(b1.clone())?);
    assert_counts_match_scan(&writer);
    assert!(matches!(
        writer.append_idempotent(a4.clone()),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // 5. Peer reloads updated sealed index + active journal and enforces the exact same quota.
    assert_eq!(peer.list_receipts(&tenant_a)?.len(), 3);
    assert_eq!(peer.list_receipts(&tenant_b)?.len(), 1);
    assert_counts_match_scan(&peer);
    assert!(matches!(
        peer.append_idempotent(a4),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // 6. Removing active `receipts.journal` while unsealed active entries exist fails closed,
    //    whereas once rotated to sealed (empty active journal) removing `receipts.journal`
    //    clears active counts while preserving sealed counts; subsequently removing
    //    `receipts.sealed.index` fails closed against rotated history.
    let saved_active = fs::read(dir.join(RECEIPTS_JOURNAL_FILE))?;
    fs::remove_file(dir.join(RECEIPTS_JOURNAL_FILE))?;
    assert!(matches!(
        peer.list_receipts(&tenant_a),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal dropped or modified previously committed receipts"
        ))
    ));
    assert_counts_match_scan(&peer);
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), &saved_active)?;
    let _ = writer.rotate_journal()?;
    fs::remove_file(dir.join(RECEIPTS_JOURNAL_FILE))?;
    assert_eq!(peer.list_receipts(&tenant_a)?.len(), 3);
    assert_eq!(peer.list_receipts(&tenant_b)?.len(), 1);
    assert_counts_match_scan(&peer);
    fs::remove_file(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    assert!(matches!(
        peer.contains(&tenant_a, &rid("cnt-a1")),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));
    assert_counts_match_scan(&peer);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn generation_suffix_strict_validation_and_exhaustion() -> Result<(), LocalStoreError> {
    // Canonical generation suffix parser accepts `format!("{n:08}")` for `n >= 1` and rejects
    // signs, zero, non-digits, overflow, and non-canonical padding.
    assert_eq!(crate::staging::parse_generation_suffix("00000001")?, 1);
    assert_eq!(
        crate::staging::parse_generation_suffix("99999999")?,
        99_999_999
    );
    assert_eq!(
        crate::staging::parse_generation_suffix("100000000")?,
        100_000_000
    );
    assert_eq!(
        crate::staging::parse_generation_suffix("18446744073709551615")?,
        u64::MAX
    );
    for bad in [
        "",
        "+7",
        "+00000001",
        "-1",
        "1",
        "00000000",
        "000000001",
        "0100000000",
        "0000000a",
        "999999999999999999999",
    ] {
        assert!(
            matches!(
                crate::staging::parse_generation_suffix(bad),
                Err(LocalStoreError::CorruptedRecord(_))
            ),
            "expected malformed generation suffix `{bad}` to fail closed"
        );
    }

    // Encoded filename prefix extractor rejects non-UTF-8 generation suffixes while ignoring
    // unrelated directory entries.
    let prefix = b"receipts.journal.gen.";
    assert!(crate::staging::generation_suffix_from_encoded_name(b"other.file", prefix).is_none());
    assert!(matches!(
        crate::staging::generation_suffix_from_encoded_name(
            b"receipts.journal.gen.00000001",
            prefix
        ),
        Some(Ok("00000001"))
    ));
    assert!(matches!(
        crate::staging::generation_suffix_from_encoded_name(b"receipts.journal.gen.\xff", prefix),
        Some(Err(LocalStoreError::CorruptedRecord(_)))
    ));

    // End-to-end `write_next_generation_file`: malformed names fail closed without writing.
    for bad_name in [
        "test.journal.gen.+7",
        "test.journal.gen.1",
        "test.journal.gen.00000000",
    ] {
        let bad_dir = temp_dir("gen-malformed");
        crate::staging::test_create_dir_all_owner_only(&bad_dir)?;
        fs::write(bad_dir.join(bad_name), b"corrupt")?;
        assert!(matches!(
            crate::staging::write_next_generation_file(&bad_dir, "test.journal", b"ok\n", 1024),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(!bad_dir.join("test.journal.gen.00000001").exists());
        let _ = fs::remove_dir_all(&bad_dir);
    }

    // Valid 8-digit rollover into 9-digit canonical generation number (`99999999 -> 100000000`).
    let rollover_dir = temp_dir("gen-rollover");
    crate::staging::test_create_dir_all_owner_only(&rollover_dir)?;
    fs::write(rollover_dir.join("test.journal.gen.99999999"), b"prev\n")?;
    let next =
        crate::staging::write_next_generation_file(&rollover_dir, "test.journal", b"next\n", 1024)?;
    assert_eq!(next, "test.journal.gen.100000000");
    assert_eq!(fs::read(rollover_dir.join(&next))?, b"next\n");
    let _ = fs::remove_dir_all(&rollover_dir);

    // Sequence exhaustion at `u64::MAX` returns `CapacityExceeded` rather than saturating.
    let max_dir = temp_dir("gen-exhausted");
    crate::staging::test_create_dir_all_owner_only(&max_dir)?;
    fs::write(
        max_dir.join(format!("test.journal.gen.{}", u64::MAX)),
        b"max\n",
    )?;
    assert!(matches!(
        crate::staging::write_next_generation_file(&max_dir, "test.journal", b"overflow\n", 1024),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    let _ = fs::remove_dir_all(&max_dir);

    Ok(())
}

#[test]
fn orphan_probe_and_init_residue_reclaimed_before_first_open_across_all_stores()
-> Result<(), LocalStoreError> {
    use crate::staging::{
        OrphanInitArtifactKind, classify_orphan_init_artifact_bytes, reclaim_orphan_init_artifacts,
    };

    assert_eq!(
        classify_orphan_init_artifact_bytes(b".tmp.nofollow-probe-target.42.0"),
        Some(OrphanInitArtifactKind::ProbeTarget)
    );
    assert_eq!(
        classify_orphan_init_artifact_bytes(b".tmp.nofollow-probe-link.42.1"),
        Some(OrphanInitArtifactKind::ProbeLink)
    );
    assert_eq!(
        classify_orphan_init_artifact_bytes(b".tmp..munio-store-kind.42.2"),
        Some(OrphanInitArtifactKind::StoreKindTemp)
    );
    for non_init in [
        b"nofollow-probe-target.42.0".as_slice(),
        b".tmp.nofollow-probe-target.01.0".as_slice(),
        b".tmp.nofollow-probe-link.4294967296.0".as_slice(),
        b".tmp.nofollow-probe-other.42.0".as_slice(),
        b".tmp.other.42.0".as_slice(),
    ] {
        assert_eq!(classify_orphan_init_artifact_bytes(non_init), None);
    }

    // Missing directory returns 0; non-directory returns `InvalidInput`.
    let missing = temp_dir("orphan-init-missing");
    assert_eq!(reclaim_orphan_init_artifacts(&missing)?, 0);
    let file_not_dir = temp_dir("orphan-init-file");
    fs::write(&file_not_dir, b"not a dir")?;
    assert!(matches!(
        reclaim_orphan_init_artifacts(&file_not_dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let _ = fs::remove_file(&file_not_dir);

    // Clean empty directory does not trigger an extra `sync_dir`.
    let empty_dir = temp_dir("orphan-init-empty");
    crate::staging::test_create_dir_all_owner_only(&empty_dir)?;
    let _guard = fault_injection::arm();
    fault_injection::reset_counts();
    assert_eq!(reclaim_orphan_init_artifacts(&empty_dir)?, 0);
    assert_eq!(fault_injection::dir_sync_successes(), 0);

    // Seeding exact probe/init residue reclaims only matching types and syncs the directory.
    let target_path = empty_dir.join(".tmp.nofollow-probe-target.9999.0");
    let link_path = empty_dir.join(".tmp.nofollow-probe-link.9999.0");
    let kind_tmp_path = empty_dir.join(".tmp..munio-store-kind.9999.1");
    let unrelated_file = empty_dir.join("user-file.txt");
    let wrong_type_link = empty_dir.join(".tmp.nofollow-probe-link.9999.2");
    fs::write(&target_path, b"")?;
    fs::write(&kind_tmp_path, b"partial")?;
    fs::write(&unrelated_file, b"keep")?;
    fs::write(&wrong_type_link, b"regular-not-symlink")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target_path, &link_path)?;
    #[cfg(unix)]
    let wrong_type_target = {
        let p = empty_dir.join(".tmp.nofollow-probe-target.9999.3");
        std::os::unix::fs::symlink(&unrelated_file, &p)?;
        p
    };

    fault_injection::reset_counts();
    let reclaimed = reclaim_orphan_init_artifacts(&empty_dir)?;
    #[cfg(unix)]
    assert_eq!(reclaimed, 3);
    #[cfg(not(unix))]
    assert_eq!(reclaimed, 2);
    assert!(fault_injection::dir_sync_successes() >= 1);
    assert!(!target_path.exists());
    assert!(fs::symlink_metadata(&link_path).is_err());
    assert!(!kind_tmp_path.exists());
    assert!(unrelated_file.exists());
    assert!(wrong_type_link.exists());
    #[cfg(unix)]
    assert!(fs::symlink_metadata(&wrong_type_target).is_ok());
    drop(_guard);
    let _ = fs::remove_dir_all(&empty_dir);

    // End-to-end first-time open recovery across LocalStagingStore, LocalFloorStore, and
    // DurableReceiptJournal when orphaned probe/init residue sits in an unmarked directory.
    let seed_orphan_init = |dir: &Path| -> Result<(), LocalStoreError> {
        crate::staging::test_create_dir_all_owner_only(dir)?;
        let target = dir.join(".tmp.nofollow-probe-target.7777.0");
        fs::write(&target, b"")?;
        fs::write(dir.join(".tmp..munio-store-kind.7777.1"), b"stale")?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, dir.join(".tmp.nofollow-probe-link.7777.0"))?;
        Ok(())
    };

    let staging_dir = temp_dir("orphan-probe-staging-open");
    seed_orphan_init(&staging_dir)?;
    let _staging = LocalStagingStore::open(&staging_dir)?;
    assert!(
        !staging_dir
            .join(".tmp.nofollow-probe-target.7777.0")
            .exists()
    );
    assert!(fs::symlink_metadata(staging_dir.join(".tmp.nofollow-probe-link.7777.0")).is_err());
    let _ = fs::remove_dir_all(&staging_dir);

    let floor_dir = temp_dir("orphan-probe-floor-open");
    seed_orphan_init(&floor_dir)?;
    let _floor = LocalFloorStore::open(&floor_dir)?;
    assert!(!floor_dir.join(".tmp.nofollow-probe-target.7777.0").exists());
    assert!(fs::symlink_metadata(floor_dir.join(".tmp.nofollow-probe-link.7777.0")).is_err());
    let _ = fs::remove_dir_all(&floor_dir);

    let receipt_dir = temp_dir("orphan-probe-receipt-open");
    seed_orphan_init(&receipt_dir)?;
    let _receipt = DurableReceiptJournal::open(&receipt_dir)?;
    assert!(
        !receipt_dir
            .join(".tmp.nofollow-probe-target.7777.0")
            .exists()
    );
    assert!(fs::symlink_metadata(receipt_dir.join(".tmp.nofollow-probe-link.7777.0")).is_err());
    let _ = fs::remove_dir_all(&receipt_dir);

    // Unrelated symlink or mismatched-type probe name still fails first initialization closed.
    let rejected_dir = temp_dir("orphan-probe-reject-mismatched");
    crate::staging::test_create_dir_all_owner_only(&rejected_dir)?;
    fs::write(
        rejected_dir.join(".tmp.nofollow-probe-link.8888.0"),
        b"regular-file-not-symlink",
    )?;
    assert!(matches!(
        LocalStagingStore::open(&rejected_dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let _ = fs::remove_dir_all(&rejected_dir);

    Ok(())
}

#[test]
fn partial_journal_append_rolls_back_and_preserves_complete_write_on_sync_error()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let t = tenant("e1")?;

    // 1. Partial write on a brand-new active journal rolls back to length 0 and syncs.
    let fresh_dir = temp_dir("partial-append-fresh");
    let mut fresh_journal = DurableReceiptJournal::open(&fresh_dir)?;
    let r1 = sample_receipt_for(&t, "rcpt-fresh-1", 1, 0x11);
    fault_injection::reset_counts();
    fault_injection::fail_next_append_after_partial_write(12);
    assert!(matches!(
        fresh_journal.append_idempotent(r1.clone()),
        Err(LocalStoreError::Io(_))
    ));
    assert!(fault_injection::file_sync_successes() >= 1);
    assert_eq!(
        fs::metadata(fresh_dir.join(RECEIPTS_JOURNAL_FILE))?.len(),
        0
    );
    assert!(fresh_journal.list_receipts(&t)?.is_empty());
    assert!(fresh_journal.append_idempotent(r1.clone())?);
    assert_eq!(fresh_journal.list_receipts(&t)?, vec![r1.clone()]);

    // 2. Partial write on an existing non-empty journal truncates back to previous_len,
    //    preserving prior committed receipts with no torn tail.
    let r2 = sample_receipt_for(&t, "rcpt-fresh-2", 2, 0x22);
    let expected_len_after_r1 = fs::metadata(fresh_dir.join(RECEIPTS_JOURNAL_FILE))?.len();
    assert!(expected_len_after_r1 > 0);
    fault_injection::reset_counts();
    fault_injection::fail_next_append_after_partial_write(15);
    assert!(matches!(
        fresh_journal.append_idempotent(r2.clone()),
        Err(LocalStoreError::Io(_))
    ));
    assert!(fault_injection::file_sync_successes() >= 1);
    assert_eq!(
        fs::metadata(fresh_dir.join(RECEIPTS_JOURNAL_FILE))?.len(),
        expected_len_after_r1
    );
    assert_eq!(fresh_journal.list_receipts(&t)?, vec![r1.clone()]);
    assert!(fresh_journal.append_idempotent(r2.clone())?);
    assert_eq!(
        fresh_journal.list_receipts(&t)?,
        vec![r1.clone(), r2.clone()]
    );

    // 3. When rollback itself fails, the journal surfaces both the append error and the
    //    rollback failure, fails closed with TornJournalTail, and recovers cleanly via
    //    explicit `repair_torn_journal_tail`.
    let r3 = sample_receipt_for(&t, "rcpt-fresh-3", 3, 0x33);
    fault_injection::reset_counts();
    fault_injection::fail_next_append_after_partial_write(17);
    fault_injection::fail_next_append_rollback();
    let rollback_err = fresh_journal
        .append_idempotent(r3.clone())
        .err()
        .ok_or(LocalStoreError::InvalidInput("expected rollback io error"))?;
    assert!(matches!(
        rollback_err,
        LocalStoreError::RollbackFailed { .. }
    ));
    let rollback_msg = rollback_err.to_string();
    assert!(
        rollback_msg.contains("rollback also failed"),
        "composite rollback error must report rollback failure: {rollback_msg}"
    );
    assert_eq!(fault_injection::file_sync_successes(), 0);
    assert!(matches!(
        fresh_journal.list_receipts(&t),
        Err(LocalStoreError::TornJournalTail(_))
    ));
    let repaired_tail = DurableReceiptJournal::repair_torn_journal_tail(&fresh_dir)?;
    assert_eq!(repaired_tail.as_deref().map(<[u8]>::len), Some(17));
    let mut repaired = DurableReceiptJournal::open(&fresh_dir)?;
    assert_eq!(repaired.list_receipts(&t)?, vec![r1.clone(), r2.clone()]);

    // 4. Post-write `sync_file` error after a complete write must NOT truncate the written
    //    record so fresh-inode recovery preserves it intact.
    let len_before_r3 = fs::metadata(fresh_dir.join(RECEIPTS_JOURNAL_FILE))?.len();
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        repaired.append_idempotent(r3.clone()),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    let len_after_r3_sync_err = fs::metadata(fresh_dir.join(RECEIPTS_JOURNAL_FILE))?.len();
    assert!(len_after_r3_sync_err > len_before_r3);
    assert_eq!(repaired.list_receipts(&t)?, vec![r1, r2, r3]);

    let _ = fs::remove_dir_all(&fresh_dir);
    Ok(())
}

#[test]
fn repair_requires_existing_receipt_store_and_escapes_untrusted_kind_marker()
-> Result<(), LocalStoreError> {
    let missing = temp_dir("receipt-repair-missing");
    assert!(!missing.exists());
    assert!(matches!(
        DurableReceiptJournal::repair_torn_journal_tail(&missing),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!missing.exists());

    let empty = temp_dir("receipt-repair-empty");
    crate::staging::test_create_dir_all_owner_only(&empty)?;
    assert!(matches!(
        DurableReceiptJournal::repair_torn_journal_tail(&empty),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!empty.join(".munio.lock").exists());
    assert!(!empty.join(crate::staging::STORE_KIND_FILE).exists());

    // Untrusted `.munio-store-kind` text with ANSI escapes and newlines is escaped in Display.
    let spoof_dir = temp_dir("receipt-kind-escape");
    crate::staging::test_create_dir_all_owner_only(&spoof_dir)?;
    fs::write(
        spoof_dir.join(crate::staging::STORE_KIND_FILE),
        "\x1b[31mforged\nsecond-line\r\n",
    )?;
    let err = DurableReceiptJournal::open(&spoof_dir)
        .err()
        .ok_or(LocalStoreError::InvalidInput("expected mismatch error"))?;
    let rendered = err.to_string();
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains('\n'));
    assert!(!rendered.contains('\r'));
    assert!(rendered.contains("\\u{1b}[31mforged\\nsecond-line\\r"));

    // Repair on wrong store kind fails closed with StoreKindMismatch without mutating store.
    let floor_dir = temp_dir("receipt-repair-wrong-kind");
    let _floor = LocalFloorStore::open(&floor_dir)?;
    assert!(matches!(
        DurableReceiptJournal::repair_torn_journal_tail(&floor_dir),
        Err(LocalStoreError::StoreKindMismatch {
            expected: RECEIPT_STORE_KIND,
            ..
        })
    ));

    let _ = fs::remove_dir_all(&floor_dir);
    let _ = fs::remove_dir_all(&spoof_dir);
    let _ = fs::remove_dir_all(&empty);
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn content_fingerprint_retains_verified_durability_and_invalidates_on_change_or_failed_sync()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("receipt-content-fingerprint");
    let t = tenant("fa")?;
    let r1 = sample_receipt_for(&t, "rcpt-fp-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-fp-2", 2, 0x22);
    let r3 = sample_receipt_for(&t, "rcpt-fp-3", 3, 0x33);

    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1.clone())?);
    let raw_after_r1 = fs::read(dir.join(RECEIPTS_JOURNAL_FILE))?;
    let h1 = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &raw_after_r1)?;
    {
        let mut state = journal.lock_state_for_test();
        let before_noops = state.active_noop_syncs;
        assert!(state.try_retain_durable_active_noop(raw_after_r1.len() as u64, h1));
        assert_eq!(state.active_noop_syncs, before_noops + 1);
        assert!(state.try_retain_durable_active_noop(raw_after_r1.len() as u64, h1));
        assert_eq!(state.active_noop_syncs, before_noops + 2);
        let mut altered = raw_after_r1.clone();
        altered[0] ^= 0xff;
        let h_alt = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &altered)?;
        assert!(!state.try_retain_durable_active_noop(altered.len() as u64, h_alt));
        assert!(!state.try_retain_durable_active_noop(raw_after_r1.len() as u64 + 1, h1));
        assert_eq!(state.active_noop_syncs, before_noops + 2);
    }

    // Failed sync invalidates the active content fingerprint so recovery cannot skip durability.
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        journal.append_idempotent(r2.clone()),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    let raw_after_failed_r2 = fs::read(dir.join(RECEIPTS_JOURNAL_FILE))?;
    let h2 = try_sha256_domain(
        DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
        &raw_after_failed_r2,
    )?;
    {
        let state = journal.lock_state_for_test();
        assert!(!state.matches_durable_active_content(raw_after_failed_r2.len() as u64, h2));
    }

    // Subsequent verified read re-establishes active content fingerprint.
    assert!(journal.contains(&t, &rid("rcpt-fp-2"))?);
    {
        let state = journal.lock_state_for_test();
        assert!(state.matches_durable_active_content(raw_after_failed_r2.len() as u64, h2));
    }

    // Rotation sets both sealed and empty active content fingerprints.
    let rot = journal.rotate_journal()?;
    assert_eq!(
        rot.archived_generation.as_deref(),
        Some("receipts.journal.gen.00000001")
    );
    let raw_sealed = fs::read(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    let empty_digest = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, b"")?;
    {
        let state = journal.lock_state_for_test();
        assert!(state.matches_durable_sealed_content(&raw_sealed)?);
        assert!(!state.matches_durable_sealed_content(b"tampered")?);
        assert!(state.matches_durable_active_content(0, empty_digest));
    }

    // Appending after rotation advances the active fingerprint cleanly.
    assert!(journal.append_idempotent(r3)?);
    let raw_after_r3 = fs::read(dir.join(RECEIPTS_JOURNAL_FILE))?;
    let h3 = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &raw_after_r3)?;
    {
        let state = journal.lock_state_for_test();
        assert!(state.matches_durable_active_content(raw_after_r3.len() as u64, h3));
    }

    // Fresh cross-process reopen starts unverified until durability is re-established on read.
    clear_shared_witnesses_for_dir(&dir)?;
    let reopened = DurableReceiptJournal::open(&dir)?;
    {
        let state = reopened.lock_state_for_test();
        assert!(!state.matches_durable_sealed_content(&raw_sealed)?);
        assert!(!state.matches_durable_active_content(raw_after_r3.len() as u64, h3));
    }
    assert!(reopened.contains(&t, &rid("rcpt-fp-1"))?);
    {
        let state = reopened.lock_state_for_test();
        assert!(state.matches_durable_sealed_content(&raw_sealed)?);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn receipt_rotation_failed_file_sync_leaves_no_partial_generation() -> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("receipt-rotation-failed-sync");
    let t = tenant("fb")?;
    let r1 = sample_receipt_for(&t, "rcpt-rot-fail-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-rot-fail-2", 2, 0x22);

    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1)?);
    let rot = journal.rotate_journal()?;
    assert_eq!(
        rot.archived_generation.as_deref(),
        Some("receipts.journal.gen.00000001")
    );
    assert!(journal.append_idempotent(r2)?);

    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        journal.rotate_journal(),
        Err(LocalStoreError::Io(_))
    ));
    assert!(!dir.join("receipts.journal.gen.00000002").exists());
    for entry in fs::read_dir(&dir)? {
        let name = entry?.file_name();
        let s = name.to_string_lossy();
        assert!(!s.starts_with(".tmp."), "leaked temp file {s}");
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn unchanged_receipt_reads_use_shared_lock_and_bounded_io() -> Result<(), LocalStoreError> {
    let dir = temp_dir("receipt-bounded-reads");
    let t = tenant("71")?;
    let mut journal = DurableReceiptJournal::open_with_limits(
        &dir,
        MAX_STAGED_FILE_BYTES,
        DEFAULT_MAX_SEALED_INDEX_BYTES,
        512,
    )?;

    // Write > 64 KiB of receipts (360 records ~= 70 KiB across ~18 verification chunks).
    for i in 0..360u64 {
        let r = sample_receipt_for(&t, &format!("rcpt-bulk-{i:04}"), i + 1, (i & 0xff) as u8);
        assert!(journal.append_idempotent(r)?);
    }
    let file_len = fs::metadata(dir.join(RECEIPTS_JOURNAL_FILE))?.len();
    assert!(file_len > 64 * 1024);

    // Concurrent reader lock (`SharedDirLock`) does NOT block verified `contains`/`list_receipts`.
    let shared = SharedDirLock::acquire(&dir)?;
    assert!(journal.contains(&t, &rid("rcpt-bulk-0150"))?);
    #[cfg(unix)]
    assert!(
        journal.last_sync_bytes_read() <= crate::staging::VERIFICATION_CHUNK_BYTES,
        "unchanged contains read {} bytes > 4096",
        journal.last_sync_bytes_read()
    );
    #[cfg(not(unix))]
    assert!(journal.last_sync_bytes_read() <= file_len);
    let listed = journal.list_receipts(&t)?;
    assert_eq!(listed.len(), 360);
    #[cfg(unix)]
    assert!(
        journal.last_sync_bytes_read() <= crate::staging::VERIFICATION_CHUNK_BYTES,
        "unchanged list_receipts read {} bytes > 4096",
        journal.last_sync_bytes_read()
    );
    // Absent lookup also succeeds under `SharedDirLock` with bounded I/O.
    assert!(!journal.contains(&t, &rid("rcpt-absent"))?);
    #[cfg(unix)]
    assert!(journal.last_sync_bytes_read() <= crate::staging::VERIFICATION_CHUNK_BYTES);
    drop(shared);

    // Rolling chunk scrubbing across `ceil(file_len / 4096)` reads detects an in-place
    // corruption in a later chunk even if mtime/length stay unchanged.
    let mut raw = fs::read(dir.join(RECEIPTS_JOURNAL_FILE))?;
    let target_offset = 12 * 4096 + 10;
    raw[target_offset] = b'!';
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), &raw)?;
    #[cfg(unix)]
    let chunks =
        usize::try_from(file_len.div_ceil(crate::staging::VERIFICATION_CHUNK_BYTES)).unwrap_or(32);
    #[cfg(not(unix))]
    let chunks = 1usize;
    let mut detected = false;
    for _ in 0..=chunks {
        if matches!(
            journal.contains(&t, &rid("rcpt-bulk-0001")),
            Err(LocalStoreError::CorruptedRecord(_))
        ) {
            detected = true;
            break;
        }
    }
    assert!(
        detected,
        "rolling chunk verification must detect in-place corruption"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn receipt_reserved_tenant_capacity_isolates_many_tenants_across_worst_case_records()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("receipt-reserved-tenants");
    let max_id = "r".repeat(MAX_RECEIPT_ID_LEN);
    let probe_tenant = tenant("01")?;
    let worst_receipt = ReceiptRecord::new(
        rid(&max_id),
        probe_tenant,
        u64::MAX,
        Sha512Digest::from_bytes([0xab; 64]),
    );
    assert_eq!(
        encode_receipt(&worst_receipt).len() as u64,
        MAX_RECEIPT_RECORD_BYTES
    );

    // Oversubscribed tenant limits fail closed at open time.
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(&dir, 0, 4096, 2, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(&dir, 4096, 4096, 2, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(
            &dir,
            MAX_RECEIPT_RECORD_BYTES * 4 - 1,
            MAX_RECEIPT_RECORD_BYTES * 8,
            2,
            2,
        ),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(
            &dir,
            MAX_RECEIPT_RECORD_BYTES * 8,
            MAX_RECEIPT_RECORD_BYTES * 4 - 1,
            2,
            2,
        ),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Reserve capacity for 4 tenants x 3 worst-case receipts each.
    let reserved_bytes = MAX_RECEIPT_RECORD_BYTES * 4 * 3;
    let mut journal =
        DurableReceiptJournal::open_with_tenant_limits(&dir, reserved_bytes, reserved_bytes, 3, 4)?;

    let tenants: Vec<TenantId> = (1..=5u8)
        .map(|i| tenant(&format!("{i:02x}")))
        .collect::<Result<_, _>>()?;

    // Tenants 0..3 fill 100% of their quota with worst-case 324-byte records and rotate.
    for (t_idx, t) in tenants[..3].iter().enumerate() {
        for r_idx in 0..3u64 {
            let id = format!("{}-{t_idx}-{r_idx}", "x".repeat(MAX_RECEIPT_ID_LEN - 4));
            let rec = ReceiptRecord::new(
                rid(&id),
                t.clone(),
                u64::MAX - r_idx,
                Sha512Digest::from_bytes([(t_idx as u8) + 1; 64]),
            );
            assert!(journal.append_idempotent(rec)?);
        }
    }
    let _ = journal.rotate_journal()?;

    // Tenant 3 (the 4th admitted slot) STILL gets its full 3 worst-case receipts in active
    // AND can rotate them cleanly into sealed without sibling-induced exhaustion.
    for r_idx in 0..3u64 {
        let id = format!("{}-3-{r_idx}", "y".repeat(MAX_RECEIPT_ID_LEN - 4));
        let rec = ReceiptRecord::new(
            rid(&id),
            tenants[3].clone(),
            u64::MAX - r_idx,
            Sha512Digest::from_bytes([0x44; 64]),
        );
        assert!(journal.append_idempotent(rec)?);
    }
    let rot = journal.rotate_journal()?;
    assert_eq!(rot.total_sealed_records, 12);

    // Tenant 4 (the 5th tenant beyond `max_tenants = 4`) is rejected fail-closed.
    let extra = sample_receipt_for(&tenants[4], "rcpt-extra", 1, 0x55);
    assert!(matches!(
        journal.append_idempotent(extra),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn receipt_tenant_limit_boundaries_and_shared_lock_upgrades_fail_closed()
-> Result<(), LocalStoreError> {
    // Exact arithmetic checks on `derive_max_receipt_tenants`.
    assert_eq!(
        derive_max_receipt_tenants(
            10 * MAX_RECEIPT_RECORD_BYTES,
            6 * MAX_RECEIPT_RECORD_BYTES,
            2
        )?,
        3
    );
    assert_eq!(
        derive_max_receipt_tenants(
            4 * MAX_RECEIPT_RECORD_BYTES,
            10 * MAX_RECEIPT_RECORD_BYTES,
            2
        )?,
        2
    );
    assert_eq!(
        derive_max_receipt_tenants(
            2 * MAX_RECEIPT_RECORD_BYTES,
            2 * MAX_RECEIPT_RECORD_BYTES,
            2
        )?,
        1
    );
    assert!(matches!(
        derive_max_receipt_tenants(100, 100, 10),
        Err(LocalStoreError::InvalidInput(
            "configured per-tenant receipt limit exceeds active or sealed byte capacity"
        ))
    ));
    assert!(matches!(
        derive_max_receipt_tenants(
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            usize::MAX
        ),
        Err(LocalStoreError::InvalidInput(
            "tenant receipt reservation overflows u64"
        ))
    ));

    let dir = temp_dir("receipt-boundaries-shared-upgrade");
    let req = MAX_RECEIPT_RECORD_BYTES * 2 * 2;
    // Undersized open_with_limits and open_with_bounds fail closed instead of oversubscribing.
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(&dir, 100, 100, 10),
        Err(LocalStoreError::InvalidInput(
            "configured per-tenant receipt limit exceeds active or sealed byte capacity"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_bounds(&dir, 100, 100),
        Err(LocalStoreError::InvalidInput(
            "configured per-tenant receipt limit exceeds active or sealed byte capacity"
        ))
    ));

    // Every single zero parameter must fail closed individually with the zero-bound error.
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(&dir, 0, req, 2, 2),
        Err(LocalStoreError::InvalidInput(
            "journal capacity bounds must be non-zero"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(&dir, req, 0, 2, 2),
        Err(LocalStoreError::InvalidInput(
            "journal capacity bounds must be non-zero"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(&dir, req, req, 0, 2),
        Err(LocalStoreError::InvalidInput(
            "journal capacity bounds must be non-zero"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(&dir, req, req, 2, 0),
        Err(LocalStoreError::InvalidInput(
            "journal capacity bounds must be non-zero"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(&dir, 0, req, 2),
        Err(LocalStoreError::InvalidInput(
            "journal capacity bounds must be non-zero"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(&dir, req, 0, 2),
        Err(LocalStoreError::InvalidInput(
            "journal capacity bounds must be non-zero"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(&dir, req, req, 0),
        Err(LocalStoreError::InvalidInput(
            "journal capacity bounds must be non-zero"
        ))
    ));

    // Exact active and sealed boundary checks (`req` succeeds; `req - 1` fails).
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(&dir, req - 1, req + 1, 2, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(&dir, req + 1, req - 1, 2, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let mut journal = DurableReceiptJournal::open_with_tenant_limits(&dir, req, req + 1, 2, 2)?;
    drop(journal);
    journal = DurableReceiptJournal::open_with_tenant_limits(&dir, req + 1, req, 2, 2)?;

    let t1 = tenant("a1")?;
    let t2 = tenant("a2")?;
    let t3 = tenant("a3")?;

    // Admit t1 and t2; t1 can still append a 2nd receipt while t3 is rejected.
    assert!(journal.append_idempotent(sample_receipt_for(&t1, "r1", 1, 0x01))?);
    assert!(journal.append_idempotent(sample_receipt_for(&t2, "r1", 1, 0x02))?);
    assert!(journal.append_idempotent(sample_receipt_for(&t1, "r2", 2, 0x03))?);
    assert!(matches!(
        journal.append_idempotent(sample_receipt_for(&t3, "r1", 1, 0x04)),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Durable handle serves `contains` and `list_receipts` concurrently under a held
    // `SharedDirLock`.
    {
        let _held_shared = SharedDirLock::acquire(&dir)?;
        assert!(journal.contains(&t1, &rid("r1"))?);
        assert_eq!(journal.list_receipts(&t1)?.len(), 2);
    }

    // Freshly reopened cross-process handle has unverified active durability and MUST drop
    // the shared lock and attempt an exclusive upgrade (failing with `LockContended` while a
    // shared lock is held).
    clear_shared_witnesses_for_dir(&dir)?;
    let reopened_active = DurableReceiptJournal::open_with_tenant_limits(&dir, req + 1, req, 2, 2)?;
    {
        let _held_shared = SharedDirLock::acquire(&dir)?;
        assert!(matches!(
            reopened_active.contains(&t1, &rid("r1")),
            Err(LocalStoreError::LockContended)
        ));
        assert!(matches!(
            reopened_active.list_receipts(&t1),
            Err(LocalStoreError::LockContended)
        ));
    }

    // Rotate into sealed index (active is now empty). Reopened cross-process handle has
    // unverified sealed durability and MUST also upgrade to exclusive lock under contention.
    let _ = journal.rotate_journal()?;
    {
        let _held_shared = SharedDirLock::acquire(&dir)?;
        assert!(journal.contains(&t1, &rid("r1"))?);
        assert_eq!(journal.list_receipts(&t1)?.len(), 2);
    }
    clear_shared_witnesses_for_dir(&dir)?;
    let reopened_sealed = DurableReceiptJournal::open_with_tenant_limits(&dir, req + 1, req, 2, 2)?;
    {
        let _held_shared = SharedDirLock::acquire(&dir)?;
        assert!(matches!(
            reopened_sealed.contains(&t1, &rid("r1")),
            Err(LocalStoreError::LockContended)
        ));
        assert!(matches!(
            reopened_sealed.list_receipts(&t1),
            Err(LocalStoreError::LockContended)
        ));
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn default_receipt_journal_admits_over_twelve_tenants_and_exposes_max_tenants()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("receipt-default-max-tenants");
    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert_eq!(DEFAULT_MAX_RECEIPTS_PER_TENANT, 256);
    assert_eq!(journal.max_tenants(), 202);

    for i in 0..16u8 {
        let suffix = format!("{i:02x}");
        let tid = tenant(&suffix)?;
        assert!(journal.append_idempotent(sample_receipt_for(&tid, "rcpt-1", 1, i))?);
        assert!(journal.contains(&tid, &rid("rcpt-1"))?);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn open_receipt_and_staging_handles_fail_closed_when_root_disappears_or_is_swapped()
-> Result<(), LocalStoreError> {
    // 1. DurableReceiptJournal: deleted root, empty replacement, wrong-kind marker, same-kind swap.
    let dir = temp_dir("receipt-root-swap");
    let t = tenant("b1")?;
    let r1 = sample_receipt_for(&t, "rcpt-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-2", 2, 0x22);
    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1.clone())?);
    assert!(journal.contains(&t, &rid("rcpt-1"))?);

    // Tamper `.munio-store-kind` in-place -> StoreKindMismatch on reads, writes, and rotation.
    fs::write(dir.join(".munio-store-kind"), "munio-floor-store-v1\n")?;
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-1")),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-receipt-journal-v1",
            ..
        })
    ));
    assert!(matches!(
        journal.list_receipts(&t),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-receipt-journal-v1",
            ..
        })
    ));
    assert!(matches!(
        journal.append_idempotent(r2.clone()),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-receipt-journal-v1",
            ..
        })
    ));
    assert!(matches!(
        journal.rotate_journal(),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-receipt-journal-v1",
            ..
        })
    ));

    // Delete root entirely -> StoreNotFound without recreating `dir`.
    fs::remove_dir_all(&dir)?;
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-1")),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        journal.list_receipts(&t),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        journal.append_idempotent(r2.clone()),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        journal.rotate_journal(),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!dir.exists());

    // Replace root with empty dir -> StoreNotFound without dropping `.munio.lock`.
    crate::staging::test_create_dir_all_owner_only(&dir)?;
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-1")),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        journal.append_idempotent(r2.clone()),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!dir.join(".munio.lock").exists());

    // Replace root with a freshly opened receipt journal at the same path -> stale handle
    // MUST fail closed with StoreNotFound on Unix (different root inode).
    #[cfg(unix)]
    {
        let _fresh = DurableReceiptJournal::open(&dir)?;
        assert!(matches!(
            journal.contains(&t, &rid("rcpt-1")),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            journal.append_idempotent(r2),
            Err(LocalStoreError::StoreNotFound)
        ));
    }
    let _ = fs::remove_dir_all(&dir);

    // 2. LocalStagingStore: same root-disappearance and replacement guarantees.
    let sdir = temp_dir("staging-root-swap");
    let staging = LocalStagingStore::open(&sdir)?;
    let _ = staging.write_atomic("payload.bin", b"hello")?;
    assert_eq!(staging.read("payload.bin")?, Some(b"hello".to_vec()));

    fs::write(sdir.join(".munio-store-kind"), "munio-floor-store-v1\n")?;
    assert!(matches!(
        staging.read("payload.bin"),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-staging-store-v1",
            ..
        })
    ));
    assert!(matches!(
        staging.write_atomic("payload.bin", b"world"),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-staging-store-v1",
            ..
        })
    ));

    fs::remove_dir_all(&sdir)?;
    assert!(matches!(
        staging.read("payload.bin"),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        staging.write_atomic("payload.bin", b"world"),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!sdir.exists());

    crate::staging::test_create_dir_all_owner_only(&sdir)?;
    assert!(matches!(
        staging.read("payload.bin"),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        staging.write_atomic("payload.bin", b"world"),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!sdir.join(".munio.lock").exists());

    #[cfg(unix)]
    {
        let _fresh_staging = LocalStagingStore::open(&sdir)?;
        assert!(matches!(
            staging.read("payload.bin"),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            staging.write_atomic("payload.bin", b"world"),
            Err(LocalStoreError::StoreNotFound)
        ));
    }

    let _ = fs::remove_dir_all(&sdir);
    Ok(())
}

#[test]
fn sealed_index_rolling_chunk_verification_is_bounded_and_detects_in_place_corruption()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("sealed-rolling-chunk");
    let t = tenant("b2")?;
    let mut journal = DurableReceiptJournal::open(&dir)?;

    // Write 32 receipts (~6 KiB > 4 KiB chunk size) and rotate them into `receipts.sealed.index`.
    for i in 0..32u8 {
        assert!(journal.append_idempotent(sample_receipt_for(
            &t,
            &format!("rcpt-seal-{i:02}"),
            u64::from(i) + 1,
            i.wrapping_add(1),
        ))?);
    }
    let rot = journal.rotate_journal()?;
    assert_eq!(rot.total_sealed_records, 32);
    let sealed_path = dir.join(RECEIPTS_SEALED_INDEX_FILE);
    let sealed_len = fs::metadata(&sealed_path)?.len();
    assert!(sealed_len > 4096);

    // Unchanged reads under verified durability scrub at most one `<= 4 KiB` chunk per call.
    assert!(journal.contains(&t, &rid("rcpt-seal-00"))?);
    #[cfg(unix)]
    {
        let bytes_read = journal.last_sync_bytes_read();
        assert!(bytes_read > 0 && bytes_read <= 4096);
    }

    // Corrupt a byte in the second 4 KiB chunk of `receipts.sealed.index` in place (same length)
    // WITHOUT bumping mtime/ctime if on the same tick; even if stamp didn't change, rolling
    // chunk verification scrubs all chunks within `ceil(len / 4096)` reads and fails closed!
    let mut mutated = fs::read(&sealed_path)?;
    let corrupt_pos = 4096 + 16;
    assert!(corrupt_pos < mutated.len());
    mutated[corrupt_pos] = b'\r';
    {
        let mut f = fs::OpenOptions::new().write(true).open(&sealed_path)?;
        f.write_all(&mutated)?;
        f.sync_all()?;
    }
    // Reset cached stamp on Unix to simulate a same-tick in-place write whose mtime/ctime
    // happened not to advance, proving rolling chunk verification (not just FileStamp) catches
    // the corruption within bounded rounds.
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(&sealed_path)?;
        let mut st = journal.lock_state_for_test();
        st.sealed_synced_stamp = Some(FileStamp::from_meta(&meta));
        st.mark_sealed_durable(VerifiedEntryMeta::from_metadata(&meta));
    }

    let max_rounds = usize::try_from(sealed_len.div_ceil(4096)).unwrap_or(8);
    let mut saw_corruption = false;
    for _ in 0..max_rounds {
        match journal.contains(&t, &rid("rcpt-seal-00")) {
            Err(LocalStoreError::CorruptedRecord(_)) => {
                saw_corruption = true;
                break;
            }
            Ok(_) => {}
            Err(other) => return Err(other),
        }
    }
    assert!(
        saw_corruption,
        "rolling chunk verification must detect same-length in-place sealed index corruption"
    );

    // Deleting BOTH `receipts.sealed.index` AND all `receipts.journal.gen.*` files on a live
    // handle that already holds sealed receipts still fails closed.
    fs::remove_file(&sealed_path)?;
    fs::remove_file(dir.join("receipts.journal.gen.00000001"))?;
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-seal-00")),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn transactional_rotation_wal_recovers_every_first_and_subsequent_crash_boundary()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let t = tenant("81")?;
    let r1 = sample_receipt_for(&t, "rcpt-rwal-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-rwal-2", 2, 0x22);
    let r3 = sample_receipt_for(&t, "rcpt-rwal-3", 3, 0x33);
    let r4 = sample_receipt_for(&t, "rcpt-rwal-4", 4, 0x44);
    let r_post = sample_receipt_for(&t, "rcpt-rwal-post", 5, 0x55);
    let r1_conflict = sample_receipt_for(&t, "rcpt-rwal-1", 1, 0xEE);

    // Exercise every `sync_file` boundary (`skip = 0..4`) and every `sync_dir` boundary
    // (`skip = 0..5`) on BOTH first rotation (when `receipts.sealed.index` does not yet exist)
    // and second rotation (when `receipts.sealed.index` already exists), verifying recovery
    // across all 6 entry points: reopen, torn-tail repair, rotate retry, contains,
    // list_receipts, and append_idempotent.
    for second_rotation in [false, true] {
        for (kind, max_skip) in [("file", 5usize), ("dir", 6usize)] {
            for skip in 0..max_skip {
                for mode in 0..6usize {
                    let dir = temp_dir(&format!(
                        "rwal-{}-{kind}-{skip}-{mode}",
                        usize::from(second_rotation)
                    ));
                    let mut journal = DurableReceiptJournal::open(&dir)?;
                    assert!(journal.append_idempotent(r1.clone())?);
                    assert!(journal.append_idempotent(r2.clone())?);
                    if second_rotation {
                        let rot1 = journal.rotate_journal()?;
                        assert_eq!(
                            rot1.archived_generation.as_deref(),
                            Some("receipts.journal.gen.00000001")
                        );
                        assert!(journal.append_idempotent(r3.clone())?);
                        assert!(journal.append_idempotent(r4.clone())?);
                    }

                    if kind == "file" {
                        fault_injection::fail_file_sync_after(skip);
                    } else {
                        fault_injection::fail_dir_sync_after(skip);
                    }
                    let err = journal.rotate_journal();
                    assert!(
                        matches!(
                            err,
                            Err(LocalStoreError::Io(_)
                                | LocalStoreError::PostRenameSyncUncertain { .. })
                        ),
                        "expected injected Io or PostRenameSyncUncertain error at second={second_rotation} {kind} skip={skip}: {err:?}"
                    );
                    // Clear any unconsumed fault state before recovery.
                    fault_injection::fail_next_file_syncs(0);
                    fault_injection::fail_next_dir_syncs(0);

                    let expected_gen = if second_rotation {
                        "receipts.journal.gen.00000002"
                    } else {
                        "receipts.journal.gen.00000001"
                    };
                    let expected_total = if second_rotation { 4 } else { 2 };
                    let check_id = if second_rotation {
                        "rcpt-rwal-3"
                    } else {
                        "rcpt-rwal-1"
                    };

                    // Verify the archive-before-sealed-index crash window occurred on first
                    // rotation `file skip=2` and `dir skip=1`: archive exists while
                    // `receipts.sealed.index` is still absent and `rotation.wal` is present.
                    if !second_rotation
                        && ((kind == "file" && skip == 2) || (kind == "dir" && skip == 1))
                    {
                        assert!(dir.join(expected_gen).exists());
                        assert!(!dir.join(RECEIPTS_SEALED_INDEX_FILE).exists());
                        assert!(dir.join(ROTATION_WAL_FILE).exists());
                    }

                    let wal_was_persisted = dir.join(ROTATION_WAL_FILE).exists();
                    match mode {
                        0 => {
                            // Recover via reopen.
                            let reopened = DurableReceiptJournal::open(&dir)?;
                            assert!(reopened.contains(&t, &rid(check_id))?);
                            if wal_was_persisted {
                                assert!(!dir.join(ROTATION_WAL_FILE).exists());
                                assert!(dir.join(expected_gen).exists());
                                assert!(dir.join(RECEIPTS_SEALED_INDEX_FILE).exists());
                            }
                        }
                        1 => {
                            // Recover via torn-tail repair.
                            assert_eq!(
                                DurableReceiptJournal::repair_torn_journal_tail_with_bounds(
                                    &dir,
                                    MAX_STAGED_FILE_BYTES,
                                    DEFAULT_MAX_SEALED_INDEX_BYTES,
                                )?,
                                None
                            );
                            if wal_was_persisted {
                                assert!(!dir.join(ROTATION_WAL_FILE).exists());
                                assert!(dir.join(RECEIPTS_SEALED_INDEX_FILE).exists());
                            }
                            let reopened = DurableReceiptJournal::open(&dir)?;
                            assert!(reopened.contains(&t, &rid(check_id))?);
                        }
                        2 => {
                            // Recover via rotate_journal retry.
                            let rot = journal.rotate_journal()?;
                            let expected_rot = if kind == "dir" && skip == 5 {
                                // `rotation.wal` was already unlinked and `receipts.journal`
                                // was already emptied before the final root dir sync failed.
                                ReceiptJournalRotation {
                                    archived_generation: None,
                                    rotated_records: 0,
                                    total_sealed_records: expected_total,
                                }
                            } else {
                                ReceiptJournalRotation {
                                    archived_generation: Some(String::from(expected_gen)),
                                    rotated_records: 2,
                                    total_sealed_records: expected_total,
                                }
                            };
                            assert_eq!(rot, expected_rot);
                            assert!(!dir.join(ROTATION_WAL_FILE).exists());
                        }
                        3 => {
                            // Recover via read (`contains` upgrades from shared lock).
                            assert!(journal.contains(&t, &rid(check_id))?);
                            if wal_was_persisted {
                                assert!(!dir.join(ROTATION_WAL_FILE).exists());
                                assert!(dir.join(RECEIPTS_SEALED_INDEX_FILE).exists());
                            }
                        }
                        4 => {
                            // Recover via `list_receipts` (upgrades from shared lock).
                            let list = journal.list_receipts(&t)?;
                            assert_eq!(list.len(), expected_total);
                            if wal_was_persisted {
                                assert!(!dir.join(ROTATION_WAL_FILE).exists());
                                assert!(dir.join(RECEIPTS_SEALED_INDEX_FILE).exists());
                            }
                        }
                        _ => {
                            // Recover via `append_idempotent`: dedup, conflict, and new write.
                            assert!(!journal.append_idempotent(r1.clone())?);
                            assert!(matches!(
                                journal.append_idempotent(r1_conflict.clone()),
                                Err(LocalStoreError::ConflictingReceipt)
                            ));
                            assert!(journal.append_idempotent(r_post.clone())?);
                            assert!(journal.contains(&t, &rid("rcpt-rwal-post"))?);
                            if wal_was_persisted {
                                assert!(!dir.join(ROTATION_WAL_FILE).exists());
                                assert!(dir.join(RECEIPTS_SEALED_INDEX_FILE).exists());
                            }
                        }
                    }

                    // Ensure clean final reopen and intact receipts after every recovery path.
                    let mut final_open = DurableReceiptJournal::open(&dir)?;
                    assert!(final_open.contains(&t, &rid("rcpt-rwal-1"))?);
                    assert!(final_open.contains(&t, &rid("rcpt-rwal-2"))?);
                    if second_rotation {
                        assert!(final_open.contains(&t, &rid("rcpt-rwal-3"))?);
                        assert!(final_open.contains(&t, &rid("rcpt-rwal-4"))?);
                    }
                    assert!(!final_open.append_idempotent(r1.clone())?);
                    assert!(matches!(
                        final_open.append_idempotent(r1_conflict.clone()),
                        Err(LocalStoreError::ConflictingReceipt)
                    ));

                    let _ = fs::remove_dir_all(&dir);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn rotation_wal_decoder_and_recovery_fail_closed_on_corruption_and_tampering()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let t = tenant("82")?;
    let r2 = sample_receipt_for(&t, "rcpt-wal-err-2", 2, 0x32);
    let r3 = sample_receipt_for(&t, "rcpt-wal-err-3", 3, 0x33);

    // 1. Canonical decode/encode roundtrip and malformed WAL frame rejection.
    let active_digest = try_sha256_domain(DOMAIN_ROTATION_WAL_ACTIVE_SHA256_TAG, b"active")?;
    let sealed_prev_digest = try_sha256_domain(DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256_TAG, b"")?;
    let sealed_next_digest =
        try_sha256_domain(DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG, b"active")?;
    let valid_wal = RotationWalEntry {
        generation: String::from("receipts.journal.gen.00000001"),
        generation_number: 1,
        active_len: 120,
        active_digest,
        sealed_prev_len: 0,
        sealed_prev_digest,
        sealed_next_len: 120,
        sealed_next_digest,
        rotated_records: 1,
        total_sealed_records: 1,
    };
    let encoded = encode_rotation_wal(&valid_wal);
    assert_eq!(decode_rotation_wal(&encoded)?, valid_wal);

    let d0 = active_digest.to_hex();
    let d0_upper = d0.to_ascii_uppercase();
    assert!(matches!(
        decode_rotation_wal(&format!(
            "rot-v1|receipts.journal.gen.00000001|10|{d0}|0|{d0}|10|{d0}|1|1\n"
        )),
        Err(LocalStoreError::CorruptedRecord(
            "unexpected rotation WAL version"
        ))
    ));
    let bad_frames = [
        format!("rot-v2|receipts.journal.gen.00000001|10|{d0}|0|{d0}|10|{d0}|1|1\r\n"),
        format!("rot-v2|receipts.journal.gen.00000001|10|{d0}|0|{d0}|10|{d0}|1|1"),
        format!("rot-v2|receipts.journal.gen.00000001|10|{d0}|0|{d0}|10|{d0}|1|1\nextra\n"),
        format!("rot-v3|receipts.journal.gen.00000001|10|{d0}|0|{d0}|10|{d0}|1|1\n"),
        format!("rot-v2|wrong.gen.00000001|10|{d0}|0|{d0}|10|{d0}|1|1\n"),
        format!("rot-v2|receipts.journal.gen.00000000|10|{d0}|0|{d0}|10|{d0}|1|1\n"),
        format!("rot-v2|receipts.journal.gen.00000001|0|{d0}|0|{d0}|10|{d0}|1|1\n"),
        format!("rot-v2|receipts.journal.gen.00000001|10|{d0_upper}|0|{d0}|10|{d0}|1|1\n"),
        format!("rot-v2|receipts.journal.gen.00000001|10|abc|0|{d0}|10|{d0}|1|1\n"),
        format!("rot-v2|receipts.journal.gen.00000001|10|{d0}|0|{d0}|0|{d0}|1|1\n"),
        format!("rot-v2|receipts.journal.gen.00000001|10|{d0}|0|{d0}|10|{d0}|0|0\n"),
        format!("rot-v2|receipts.journal.gen.00000001|10|{d0}|0|{d0}|10|{d0}|2|1\n"),
        format!("rot-v2|receipts.journal.gen.00000001|10|{d0}|0|{d0}|10|{d0}|1|1|extra\n"),
        String::from("rot-v2|receipts.journal.gen.00000001\n"),
    ];
    for bad in &bad_frames {
        assert!(
            matches!(
                decode_rotation_wal(bad),
                Err(LocalStoreError::CorruptedRecord(_))
            ),
            "bad frame should fail closed: {bad:?}"
        );
    }

    // 2. Store-kind isolation: LocalFloorStore and LocalStagingStore reject `rotation.wal`.
    let dir_floor = temp_dir("rwal-forbid-floor");
    crate::staging::test_create_dir_all_owner_only(&dir_floor)?;
    fs::write(dir_floor.join(ROTATION_WAL_FILE), &encoded)?;
    assert!(matches!(
        LocalFloorStore::open(&dir_floor),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    assert!(matches!(
        LocalStagingStore::open(&dir_floor),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    let _ = fs::remove_dir_all(&dir_floor);

    // 3. Recovery fails closed on capacity violations and tampered files.
    let dir = temp_dir("rwal-tamper");
    let mut journal = DurableReceiptJournal::open(&dir)?;
    let long_id_1 = format!("rcpt-rwal-long-1-{}", "a".repeat(MAX_RECEIPT_ID_LEN - 17));
    let long_id_2 = format!("rcpt-rwal-long-2-{}", "b".repeat(MAX_RECEIPT_ID_LEN - 17));
    let r1_long = sample_receipt_for(&t, &long_id_1, 1, 0x11);
    let r2_long = sample_receipt_for(&t, &long_id_2, 2, 0x12);
    assert!(journal.append_idempotent(r1_long.clone())?);
    assert!(journal.append_idempotent(r2_long)?);
    fault_injection::fail_file_sync_after(2);
    assert!(matches!(
        journal.rotate_journal(),
        Err(LocalStoreError::Io(_))
    ));
    assert!(dir.join(ROTATION_WAL_FILE).exists());
    assert!(dir.join("receipts.journal.gen.00000001").exists());
    let saved_wal = fs::read(dir.join(ROTATION_WAL_FILE))?;
    let saved_gen = fs::read(dir.join("receipts.journal.gen.00000001"))?;

    // Capacity bound smaller than active or sealed fails closed with CapacityExceeded.
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(
            &dir,
            MAX_RECEIPT_RECORD_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            1,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(
            &dir,
            MAX_STAGED_FILE_BYTES,
            MAX_RECEIPT_RECORD_BYTES,
            1,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Tampered archive generation (both mismatched length AND same-length 1-byte digest flip)
    // fails closed.
    fs::write(
        dir.join("receipts.journal.gen.00000001"),
        encode_receipt(&r2),
    )?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "archived generation does not match rotation WAL"
        ))
    ));
    let mut same_len_tampered_gen = saved_gen.clone();
    let last_hex_idx = same_len_tampered_gen.len() - 2;
    same_len_tampered_gen[last_hex_idx] = if same_len_tampered_gen[last_hex_idx] == b'0' {
        b'1'
    } else {
        b'0'
    };
    assert_eq!(same_len_tampered_gen.len(), saved_gen.len());
    fs::write(
        dir.join("receipts.journal.gen.00000001"),
        &same_len_tampered_gen,
    )?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "archived generation does not match rotation WAL"
        ))
    ));
    fs::write(dir.join("receipts.journal.gen.00000001"), &saved_gen)?;

    // Tampered active journal (both mismatched length AND same-length 1-byte digest flip)
    // fails closed.
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), encode_receipt(&r2))?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal does not match rotation WAL"
        ))
    ));
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), &same_len_tampered_gen)?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "active receipt journal does not match rotation WAL"
        ))
    ));
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), &saved_gen)?;

    // Tampered sealed index (both mismatched length AND same-length 1-byte digest flip
    // preserving exact `wal.sealed_next_len`) fails closed.
    fs::write(dir.join(RECEIPTS_SEALED_INDEX_FILE), encode_receipt(&r3))?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index does not match rotation WAL"
        ))
    ));
    fs::write(dir.join(RECEIPTS_SEALED_INDEX_FILE), &same_len_tampered_gen)?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index does not match rotation WAL"
        ))
    ));
    fs::remove_file(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;

    // Tampering only `sealed_prev_digest` (while `sealed_prev_len` still matches) fails closed.
    let saved_wal_str = std::str::from_utf8(&saved_wal)
        .map_err(|_| LocalStoreError::CorruptedRecord("saved wal utf8"))?;
    let mut bad_prev_hash_wal = decode_rotation_wal(saved_wal_str)?;
    bad_prev_hash_wal.sealed_prev_digest = try_sha256_domain(
        DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256_TAG,
        b"tampered-prev-hash",
    )?;
    fs::write(
        dir.join(ROTATION_WAL_FILE),
        encode_rotation_wal(&bad_prev_hash_wal),
    )?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index does not match rotation WAL"
        ))
    ));

    // Tampering only `sealed_next_digest` (while `sealed_next_len` still matches) fails closed.
    let mut bad_next_hash_wal = decode_rotation_wal(saved_wal_str)?;
    bad_next_hash_wal.sealed_next_digest = try_sha256_domain(
        DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG,
        b"tampered-next-hash",
    )?;
    fs::write(
        dir.join(ROTATION_WAL_FILE),
        encode_rotation_wal(&bad_next_hash_wal),
    )?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "reconstructed sealed receipt index does not match rotation WAL"
        ))
    ));
    fs::write(dir.join(ROTATION_WAL_FILE), &saved_wal)?;

    // Sealed index matches next while archive generation is missing fails closed.
    fs::write(dir.join(RECEIPTS_SEALED_INDEX_FILE), &saved_gen)?;
    fs::remove_file(dir.join("receipts.journal.gen.00000001"))?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "rotation WAL archive missing after sealed index update"
        ))
    ));

    // Missing both archive and active journal fails closed.
    fs::remove_file(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    fs::remove_file(dir.join(RECEIPTS_JOURNAL_FILE))?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "rotation WAL active journal payload is missing"
        ))
    ));

    // Restoring valid state completes recovery cleanly.
    fs::write(dir.join(ROTATION_WAL_FILE), &saved_wal)?;
    fs::write(dir.join("receipts.journal.gen.00000001"), &saved_gen)?;
    let mut recovered = DurableReceiptJournal::open(&dir)?;
    assert!(recovered.contains(&t, &rid(&long_id_1))?);
    assert!(recovered.contains(&t, &rid(&long_id_2))?);
    assert!(!dir.join(ROTATION_WAL_FILE).exists());

    // 4. Redundant active receipt already in sealed index (`rotated_records == 0`,
    //    `sealed_prev == sealed_next`) rotates and recovers cleanly across crash points.
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), encode_receipt(&r1_long))?;
    fault_injection::fail_dir_sync_after(1);
    assert!(matches!(
        recovered.rotate_journal(),
        Err(LocalStoreError::PostRenameSyncUncertain { .. })
    ));
    let rot_dup = recovered.rotate_journal()?;
    assert_eq!(
        rot_dup,
        ReceiptJournalRotation {
            archived_generation: Some(String::from("receipts.journal.gen.00000002")),
            rotated_records: 0,
            total_sealed_records: 2,
        }
    );
    assert!(recovered.contains(&t, &rid(&long_id_1))?);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn sealed_index_truncation_and_replacement_fail_closed_and_rebuild_from_archives_recovers()
-> Result<(), LocalStoreError> {
    let t = tenant("83")?;
    let r1 = sample_receipt_for(&t, "rcpt-seal-comp-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-seal-comp-2", 2, 0x22);
    let r3 = sample_receipt_for(&t, "rcpt-seal-comp-3", 3, 0x33);
    let r_forged = sample_receipt_for(&t, "rcpt-seal-forged", 9, 0x99);
    let r2_modified = sample_receipt_for(&t, "rcpt-seal-comp-2", 2, 0xEE);

    let dir = temp_dir("sealed-completeness-and-rebuild");
    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1.clone())?);
    assert!(journal.append_idempotent(r2.clone())?);
    let rot1 = journal.rotate_journal()?;
    assert_eq!(rot1.total_sealed_records, 2);
    assert!(journal.append_idempotent(r3.clone())?);

    let sealed_path = dir.join(RECEIPTS_SEALED_INDEX_FILE);
    let original_sealed = fs::read(&sealed_path)?;

    // 1. Valid-prefix truncation (retaining only `r1`, dropping `r2`) fails closed on BOTH the
    //    live handle (without mutating its cached sealed state) and reopened handles across
    //    `contains`, `list_receipts`, `append_idempotent`, and `rotate_journal`.
    let truncated_sealed = encode_receipt(&r1);
    fs::write(&sealed_path, truncated_sealed.as_bytes())?;
    for attempt in 0..2 {
        assert!(
            matches!(
                journal.contains(&t, &rid("rcpt-seal-comp-2")),
                Err(LocalStoreError::CorruptedRecord(
                    "sealed receipt index dropped or modified previously committed receipts"
                ))
            ),
            "live contains must fail closed on attempt {attempt}"
        );
        assert!(matches!(
            journal.list_receipts(&t),
            Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index dropped or modified previously committed receipts"
            ))
        ));
        assert!(matches!(
            journal.append_idempotent(r2.clone()),
            Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index dropped or modified previously committed receipts"
            ))
        ));
        assert!(matches!(
            journal.rotate_journal(),
            Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index dropped or modified previously committed receipts"
            ))
        ));
    }
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index does not match archived receipt generations"
        ))
    ));

    // 2. Valid-record replacement (same record count: `{r1, r_forged}` and `{r1, r2_modified}`)
    //    fails closed on both live and reopened handles.
    for replaced in [
        format!("{}{}", encode_receipt(&r1), encode_receipt(&r_forged)),
        format!("{}{}", encode_receipt(&r1), encode_receipt(&r2_modified)),
    ] {
        fs::write(&sealed_path, replaced.as_bytes())?;
        assert!(matches!(
            journal.contains(&t, &rid("rcpt-seal-comp-1")),
            Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index dropped or modified previously committed receipts"
            ))
        ));
        assert!(matches!(
            journal.list_receipts(&t),
            Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index dropped or modified previously committed receipts"
            ))
        ));
        assert!(matches!(
            journal.append_idempotent(r2.clone()),
            Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index dropped or modified previously committed receipts"
            ))
        ));
        assert!(matches!(
            journal.rotate_journal(),
            Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index dropped or modified previously committed receipts"
            ))
        ));
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index does not match archived receipt generations"
            ))
        ));
    }

    // 3. Explicit rebuild from retained archives rejects zero bounds, pending rotation WAL,
    //    tight sealed capacity, and missing archives; succeeds on damaged or missing sealed
    //    index while quarantining the damaged index bytes.
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives_with_bounds(&dir, 0, 1024),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives_with_bounds(&dir, 1024, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives_with_bounds(&dir, 4096, 16),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    fs::write(dir.join(ROTATION_WAL_FILE), b"corrupt-wal\n")?;
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "cannot rebuild sealed receipt index while rotation WAL is present"
        ))
    ));
    fs::remove_file(dir.join(ROTATION_WAL_FILE))?;

    // Because the previous loop left `{r1, r2_modified}` (a valid decodable sealed index with
    // a divergent record not present in archived generations), default `PreserveExisting`
    // rebuild fails closed rather than silently discarding it.
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "existing sealed receipt index contains records not preserved by archived generations"
        ))
    ));

    // Explicit `AcceptReceiptLoss` rebuild replaces the divergent sealed index and quarantines
    // it cleanly; default `PreserveExisting` succeeds when the existing index is a strict
    // subset (`{r1}`) or undecodable bytes.
    let rebuilt_count = DurableReceiptJournal::rebuild_sealed_index_from_archives_with_policy(
        &dir,
        MAX_STAGED_FILE_BYTES,
        DEFAULT_MAX_SEALED_INDEX_BYTES,
        SealedIndexRebuildPolicy::AcceptReceiptLoss,
    )?;
    assert_eq!(rebuilt_count, 2);
    assert_eq!(fs::read(&sealed_path)?, original_sealed);

    // Now damage `receipts.sealed.index` to a truncated strict subset (`{r1}`) and confirm
    // default `PreserveExisting` rebuild succeeds and quarantines the truncated index.
    fs::write(&sealed_path, truncated_sealed.as_bytes())?;
    let rebuilt_preserve = DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir)?;
    assert_eq!(rebuilt_preserve, 2);
    assert_eq!(fs::read(&sealed_path)?, original_sealed);

    let corrupt_sealed_files: Vec<_> = fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("receipts.sealed.index.corrupt."))
        .collect();
    assert_eq!(corrupt_sealed_files.len(), 2);

    // Live handle and reopened handle both recover cleanly after explicit rebuild.
    assert!(journal.contains(&t, &rid("rcpt-seal-comp-1"))?);
    assert!(journal.contains(&t, &rid("rcpt-seal-comp-2"))?);
    assert!(journal.contains(&t, &rid("rcpt-seal-comp-3"))?);
    assert!(!journal.append_idempotent(r2.clone())?);
    assert!(matches!(
        journal.append_idempotent(r2_modified),
        Err(LocalStoreError::ConflictingReceipt)
    ));
    let reopened = DurableReceiptJournal::open(&dir)?;
    assert_eq!(
        reopened.list_receipts(&t)?,
        vec![r1.clone(), r2.clone(), r3.clone()]
    );

    // Rebuilding when `receipts.sealed.index` is completely missing also restores it, and
    // enforces the exact `max_sealed_bytes` boundary (`len - 1` fails, `len` succeeds).
    fs::remove_file(&sealed_path)?;
    assert_eq!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir)?,
        2
    );
    let exact_sealed_len = fs::metadata(&sealed_path)?.len();
    fs::remove_file(&sealed_path)?;
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives_with_bounds(
            &dir,
            MAX_STAGED_FILE_BYTES,
            exact_sealed_len.saturating_sub(1),
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert_eq!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives_with_bounds(
            &dir,
            MAX_STAGED_FILE_BYTES,
            exact_sealed_len,
        )?,
        2
    );
    assert_eq!(reopened.list_receipts(&t)?, vec![r1, r2, r3]);

    // Rebuilding on a fresh store with no archived generations fails closed with InvalidInput.
    let fresh_dir = temp_dir("sealed-rebuild-no-archives");
    let _fresh = DurableReceiptJournal::open(&fresh_dir)?;
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&fresh_dir),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Opening on a populated foreign directory or wrong-kind store leaves no `.munio.lock` behind.
    let foreign_dir = temp_dir("receipt-foreign-no-lock");
    crate::staging::test_create_dir_all_owner_only(&foreign_dir)?;
    fs::write(foreign_dir.join("notes.txt"), b"foreign")?;
    assert!(matches!(
        DurableReceiptJournal::open(&foreign_dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(!foreign_dir.join(".munio.lock").exists());

    let wrong_kind_dir = temp_dir("receipt-wrong-kind-no-lock");
    crate::staging::test_create_dir_all_owner_only(&wrong_kind_dir)?;
    fs::write(wrong_kind_dir.join(".munio-store-kind"), b"floor-store\n")?;
    assert!(matches!(
        DurableReceiptJournal::open(&wrong_kind_dir),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    assert!(!wrong_kind_dir.join(".munio.lock").exists());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&fresh_dir);
    let _ = fs::remove_dir_all(&foreign_dir);
    let _ = fs::remove_dir_all(&wrong_kind_dir);
    Ok(())
}

#[test]
fn repair_corrupt_rotation_wal_quarantines_only_undecodable_wal_on_consistent_store()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let t = tenant("84")?;
    let r1 = sample_receipt_for(&t, "rcpt-rwal-repair-1", 1, 0x41);
    let r2 = sample_receipt_for(&t, "rcpt-rwal-repair-2", 2, 0x42);

    let dir = temp_dir("repair-corrupt-rwal");
    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1.clone())?);
    let _ = journal.rotate_journal()?;
    assert!(journal.append_idempotent(r2.clone())?);

    // Zero bounds fail closed.
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal_with_bounds(&dir, 0, 1024),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal_with_bounds(&dir, 1024, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Absent WAL returns Ok(None).
    assert_eq!(
        DurableReceiptJournal::repair_corrupt_rotation_wal(&dir)?,
        None
    );

    // Decodable WAL must NOT be quarantined (callers must replay it via open/rotate_journal).
    fault_injection::fail_file_sync_after(1);
    assert!(matches!(
        journal.rotate_journal(),
        Err(LocalStoreError::Io(_))
    ));
    assert!(dir.join(ROTATION_WAL_FILE).exists());
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal(&dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(dir.join(ROTATION_WAL_FILE).exists());
    // Replay valid WAL cleanly.
    let _ = DurableReceiptJournal::open(&dir)?;
    assert!(!dir.join(ROTATION_WAL_FILE).exists());

    // Undecodable WAL with inconsistent sealed index fails closed WITHOUT deleting WAL.
    let sealed_path = dir.join(RECEIPTS_SEALED_INDEX_FILE);
    let saved_sealed = fs::read(&sealed_path)?;
    fs::write(&sealed_path, encode_receipt(&r1).as_bytes())?;
    let corrupt_wal_bytes = b"rot-v2|corrupt-truncated-wal";
    fs::write(dir.join(ROTATION_WAL_FILE), corrupt_wal_bytes)?;
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index does not match archived receipt generations"
        ))
    ));
    assert!(dir.join(ROTATION_WAL_FILE).exists());

    // Restore consistent sealed index; repair now quarantines the corrupt WAL and allows open.
    fs::write(&sealed_path, &saved_sealed)?;
    let quarantined = DurableReceiptJournal::repair_corrupt_rotation_wal(&dir)?;
    assert_eq!(quarantined.as_deref(), Some(corrupt_wal_bytes.as_slice()));
    assert!(!dir.join(ROTATION_WAL_FILE).exists());
    let corrupt_wal_files: Vec<_> = fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("rotation.wal.corrupt."))
        .collect();
    assert_eq!(corrupt_wal_files.len(), 1);

    let reopened = DurableReceiptJournal::open(&dir)?;
    assert_eq!(reopened.list_receipts(&t)?, vec![r1, r2]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn alternating_handles_share_durability_witness_with_stable_inodes_and_bounded_reloads()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("shared-durability-witness");
    let t = tenant("91")?;
    let mut h_a = DurableReceiptJournal::open(&dir)?;
    let mut h_b = DurableReceiptJournal::open(&dir)?;

    let r0 = sample_receipt_for(&t, "rcpt-sw-0", 1, 0x10);
    assert!(h_a.append_idempotent(r0.clone())?);
    #[cfg(unix)]
    let active_path = dir.join(RECEIPTS_JOURNAL_FILE);
    #[cfg(unix)]
    let initial_inode = {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(&active_path)?;
        (meta.dev(), meta.ino())
    };

    // Prime h_b once so subsequent alternating appends take the incremental tail-sync path.
    assert!(h_b.contains(&t, &rid("rcpt-sw-0"))?);
    let (_, _, _, initial_b_full_reloads) = h_b.sync_stats();
    assert_eq!(initial_b_full_reloads, 1);

    // Alternate appends and reads across peer handles: active inode stays stable, zero
    // additional full reloads occur, and reads trigger zero rewrite syncs.
    for idx in 1..=8u64 {
        let rec = sample_receipt_for(&t, &format!("rcpt-sw-{idx}"), idx + 1, idx as u8);
        if idx % 2 == 1 {
            assert!(h_b.append_idempotent(rec.clone())?);
            fault_injection::reset_counts();
            assert!(h_a.contains(&t, &rec.receipt_id)?);
            assert_eq!(fault_injection::file_sync_successes(), 0);
            assert_eq!(fault_injection::dir_sync_successes(), 0);
        } else {
            assert!(h_a.append_idempotent(rec.clone())?);
            fault_injection::reset_counts();
            assert!(h_b.contains(&t, &rec.receipt_id)?);
            assert_eq!(fault_injection::file_sync_successes(), 0);
            assert_eq!(fault_injection::dir_sync_successes(), 0);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&active_path)?;
            assert_eq!(
                (meta.dev(), meta.ino()),
                initial_inode,
                "alternating handles must not churn active journal inode on iteration {idx}"
            );
        }
    }
    let (_, _, a_inc, a_full) = h_a.sync_stats();
    let (_, _, b_inc, b_full) = h_b.sync_stats();
    #[cfg(unix)]
    {
        assert!(a_inc >= 4);
        assert!(b_inc >= 4);
        assert_eq!(a_full, 0);
        assert_eq!(b_full, 1);
    }
    #[cfg(not(unix))]
    {
        assert_eq!(a_inc, 0);
        assert_eq!(b_inc, 0);
        assert!(a_full >= 4);
        assert!(b_full >= 4);
    }

    // Rotation witness is also shared cleanly so peer handle reads rotated receipts with zero
    // sealed-index rewrite syncs.
    let _ = h_a.rotate_journal()?;
    #[cfg(unix)]
    let sealed_path = dir.join(RECEIPTS_SEALED_INDEX_FILE);
    #[cfg(unix)]
    let sealed_inode_after_rot = {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(&sealed_path)?;
        (meta.dev(), meta.ino())
    };
    fault_injection::reset_counts();
    assert!(h_b.contains(&t, &rid("rcpt-sw-0"))?);
    assert_eq!(h_b.list_receipts(&t)?.len(), 9);
    assert_eq!(fault_injection::file_sync_successes(), 0);
    assert_eq!(fault_injection::dir_sync_successes(), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(&sealed_path)?;
        assert_eq!((meta.dev(), meta.ino()), sealed_inode_after_rot);
    }

    // Failed sync immediately invalidates the shared witness so peer handle refuses to trust
    // the unverified append and re-establishes durability on a fresh inode.
    let r_fail = sample_receipt_for(&t, "rcpt-sw-fail", 20, 0xAA);
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        h_a.append_idempotent(r_fail),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    fault_injection::reset_counts();
    assert!(h_b.contains(&t, &rid("rcpt-sw-fail"))?);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn repair_corrupt_rotation_wal_and_rebuild_sealed_index_recovers_deadlock_and_validates_preconditions()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("repair-combined-rwal-sealed");
    let t = tenant("92")?;
    let r1 = sample_receipt_for(&t, "rcpt-comb-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-comb-2", 2, 0x22);
    let r3 = sample_receipt_for(&t, "rcpt-comb-3", 3, 0x33);

    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1.clone())?);

    // Zero bounds fail closed with the dedicated non-zero bound error.
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_bounds(
            &dir, 0, 1024
        ),
        Err(LocalStoreError::InvalidInput(
            "journal byte bounds must be non-zero"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_bounds(
            &dir, 1024, 0
        ),
        Err(LocalStoreError::InvalidInput(
            "journal byte bounds must be non-zero"
        ))
    ));

    // Absent rotation.wal fails closed (directs caller to rebuild_sealed_index_from_archives).
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index(&dir),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Corrupt WAL with no archives fails closed.
    fs::write(dir.join(ROTATION_WAL_FILE), b"rot-v2|corrupt-no-gen")?;
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index(&dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    fs::remove_file(dir.join(ROTATION_WAL_FILE))?;

    // Rotate gen 1 (r1), then rotate gen 2 (r2), then append r3 to active journal.
    let _ = journal.rotate_journal()?;
    assert!(journal.append_idempotent(r2.clone())?);
    let _ = journal.rotate_journal()?;
    assert!(journal.append_idempotent(r3.clone())?);

    // Decodable WAL must NOT be repaired via combined corrupt-WAL recovery.
    fault_injection::fail_file_sync_after(1);
    assert!(matches!(
        journal.rotate_journal(),
        Err(LocalStoreError::Io(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index(&dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    // Complete valid WAL replay cleanly.
    let _ = DurableReceiptJournal::open(&dir)?;
    assert!(!dir.join(ROTATION_WAL_FILE).exists());

    // Simulate the exact deadlock: sealed index lags behind archives (only r1) AND rotation.wal
    // is undecodable. Both single-purpose repairs MUST fail closed individually.
    let sealed_path = dir.join(RECEIPTS_SEALED_INDEX_FILE);
    fs::write(&sealed_path, encode_receipt(&r1).as_bytes())?;
    let corrupt_wal = b"rot-v2|corrupt-deadlock-wal";
    fs::write(dir.join(ROTATION_WAL_FILE), corrupt_wal)?;
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index does not match archived receipt generations"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "cannot rebuild sealed receipt index while rotation WAL is present"
        ))
    ));

    // Tight sealed capacity bound fails closed without deleting rotation.wal.
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_bounds(
            &dir,
            MAX_STAGED_FILE_BYTES,
            16,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(dir.join(ROTATION_WAL_FILE).exists());

    // Conflicting active journal fails closed without mutating files.
    let conflict_r1 = sample_receipt_for(&t, "rcpt-comb-1", 1, 0xFF);
    fs::write(
        dir.join(RECEIPTS_JOURNAL_FILE),
        encode_receipt(&conflict_r1),
    )?;
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index(&dir),
        Err(LocalStoreError::ConflictingReceipt)
    ));
    assert!(dir.join(ROTATION_WAL_FILE).exists());
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), b"")?;

    // Combined repair succeeds under a single lock, quarantining both corrupt WAL and stale
    // sealed index, rebuilding sealed index from all 3 archives, and restoring normal opens.
    let (quarantined_wal, rebuilt_count) =
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index(&dir)?;
    assert_eq!(quarantined_wal, corrupt_wal);
    assert_eq!(rebuilt_count, 3);
    assert!(!dir.join(ROTATION_WAL_FILE).exists());

    let entries: Vec<String> = fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries
            .iter()
            .any(|n| n.starts_with("rotation.wal.corrupt."))
    );
    assert!(
        entries
            .iter()
            .any(|n| n.starts_with("receipts.sealed.index.corrupt."))
    );

    let reopened = DurableReceiptJournal::open(&dir)?;
    assert_eq!(reopened.list_receipts(&t)?, vec![r1, r2, r3]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn shared_witness_evicts_when_last_handle_drops_and_reestablishes_durability_on_recreate()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("shared-witness-drop-evict");
    let t = tenant("93")?;
    let r1 = sample_receipt_for(&t, "rcpt-drop-1", 1, 0x11);

    let mut h1 = DurableReceiptJournal::open(&dir)?;
    assert!(h1.append_idempotent(r1)?);
    assert!(has_live_shared_witness_for_dir(&dir)?);
    assert!(has_shared_witness_registry_entry_for_dir(&dir)?);
    let h2 = DurableReceiptJournal::open(&dir)?;
    assert!(has_live_shared_witness_for_dir(&dir)?);
    assert!(has_shared_witness_registry_entry_for_dir(&dir)?);

    // Dropping one handle while a peer remains open retains the shared witness entry.
    drop(h1);
    assert!(has_live_shared_witness_for_dir(&dir)?);
    assert!(has_shared_witness_registry_entry_for_dir(&dir)?);

    // Dropping the last live handle evicts the directory entry automatically without any
    // manual clear call (leaving no dead Weak entry in the registry map).
    let saved_active = fs::read(dir.join(RECEIPTS_JOURNAL_FILE))?;
    let saved_kind = fs::read(dir.join(".munio-store-kind"))?;
    drop(h2);
    assert!(!has_live_shared_witness_for_dir(&dir)?);
    assert!(!has_shared_witness_registry_entry_for_dir(&dir)?);

    // Removing and recreating the directory with identical file bytes (even if the filesystem
    // reuses the directory or file inode) MUST re-establish durability on fresh open.
    fs::remove_dir_all(&dir)?;
    crate::staging::test_create_dir_all_owner_only(&dir)?;
    fs::write(dir.join(".munio-store-kind"), &saved_kind)?;
    fs::write(dir.join(RECEIPTS_JOURNAL_FILE), &saved_active)?;

    let reopened = DurableReceiptJournal::open(&dir)?;
    fault_injection::reset_counts();
    assert!(reopened.contains(&t, &rid("rcpt-drop-1"))?);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn receipt_journal_fails_closed_when_state_mutex_is_poisoned() -> Result<(), LocalStoreError> {
    let dir = temp_dir("receipt-mutex-poison");
    let t = tenant("94")?;
    let r1 = sample_receipt_for(&t, "rcpt-poison-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-poison-2", 2, 0x22);
    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1)?);

    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = journal.state.lock();
        #[expect(
            clippy::panic,
            reason = "test intentionally poisons a mutex to verify fail-closed recovery"
        )]
        {
            panic!("simulated panic while holding receipt journal state mutex");
        }
    }));
    assert!(poisoned.is_err());

    assert!(matches!(
        journal.contains(&t, &rid("rcpt-poison-1")),
        Err(LocalStoreError::PoisonedState(_))
    ));
    assert!(matches!(
        journal.list_receipts(&t),
        Err(LocalStoreError::PoisonedState(_))
    ));
    assert!(matches!(
        journal.append_idempotent(r2),
        Err(LocalStoreError::PoisonedState(_))
    ));
    assert!(matches!(
        journal.rotate_journal(),
        Err(LocalStoreError::PoisonedState(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn sealed_index_rebuild_enforces_contiguous_generations_and_preserve_existing_policy()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("sealed-rebuild-policy-contiguous");
    let t = tenant("95")?;
    let r1 = sample_receipt_for(&t, "rcpt-pol-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-pol-2", 2, 0x22);
    let r3 = sample_receipt_for(&t, "rcpt-pol-3", 3, 0x33);

    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1.clone())?);
    let _ = journal.rotate_journal()?;
    assert!(journal.append_idempotent(r2.clone())?);
    let _ = journal.rotate_journal()?;
    assert!(journal.append_idempotent(r3.clone())?);
    let _ = journal.rotate_journal()?;
    drop(journal);

    let gen2_path = dir.join("receipts.journal.gen.00000002");
    let gen3_path = dir.join("receipts.journal.gen.00000003");
    let saved_gen2 = fs::read(&gen2_path)?;
    let saved_gen3 = fs::read(&gen3_path)?;

    // 1. Middle archive gap (`gen.00000002` deleted leaving `1` and `3`) fails closed on
    //    `open`, `PreserveExisting`, AND `AcceptReceiptLoss`.
    fs::remove_file(&gen2_path)?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "missing archived generation in contiguous sequence"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "missing archived generation in contiguous sequence"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives_with_policy(
            &dir,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            SealedIndexRebuildPolicy::AcceptReceiptLoss,
        ),
        Err(LocalStoreError::CorruptedRecord(
            "missing archived generation in contiguous sequence"
        ))
    ));
    fs::write(&gen2_path, &saved_gen2)?;

    // 2. Tail archive loss (`gen.00000003` deleted while `receipts.generations.meta` records 3
    //    and `receipts.sealed.index` still holds `{r1, r2, r3}` — OR even when
    //    `receipts.sealed.index` is missing or undecodable): default `PreserveExisting`
    //    refuses BOTH direct rebuild and combined corrupt-WAL+rebuild, while explicit
    //    `AcceptReceiptLoss` succeeds, reconciles `receipts.generations.meta` to 2, and
    //    quarantines the replaced metadata and index files.
    fs::remove_file(&gen3_path)?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "archived receipt generations do not match recorded highest generation"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "archived receipt generations do not match recorded highest generation"
        ))
    ));
    // Even if `receipts.sealed.index` is simultaneously corrupted with non-UTF-8 bytes or
    // deleted, tail archive loss is still rejected by `PreserveExisting`.
    let saved_sealed = fs::read(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    fs::write(dir.join(RECEIPTS_SEALED_INDEX_FILE), [0xFF, 0xFE, b'\n'])?;
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "archived receipt generations do not match recorded highest generation"
        ))
    ));
    fs::remove_file(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "archived receipt generations do not match recorded highest generation"
        ))
    ));
    fs::write(dir.join(RECEIPTS_SEALED_INDEX_FILE), &saved_sealed)?;
    fs::write(dir.join(ROTATION_WAL_FILE), b"rot-v2|corrupt-tail-loss")?;
    assert!(matches!(
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "archived receipt generations do not match recorded highest generation"
        ))
    ));
    let (quarantined_wal, rebuilt_lossy) =
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_policy(
            &dir,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            SealedIndexRebuildPolicy::AcceptReceiptLoss,
        )?;
    assert_eq!(quarantined_wal, b"rot-v2|corrupt-tail-loss");
    assert_eq!(rebuilt_lossy, 2);
    assert_eq!(
        fs::read_to_string(dir.join(RECEIPTS_GENERATIONS_META_FILE))?,
        "gen-meta-v1|2\n"
    );
    let meta_quarantines: Vec<String> = fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("receipts.generations.meta.corrupt."))
        .collect();
    assert_eq!(meta_quarantines.len(), 1);
    let reopened = DurableReceiptJournal::open(&dir)?;
    assert_eq!(reopened.list_receipts(&t)?, vec![r1.clone(), r2.clone()]);
    drop(reopened);

    // 3. Restoring `gen3` and `receipts.generations.meta` (= 3), then placing undecodable,
    //    non-UTF-8, CR-corrupted, blank-line, or partially damaged bytes into
    //    `receipts.sealed.index`: `PreserveExisting` MUST fail closed (checking every
    //    recoverable line first for unpreserved records, then rejecting undecodable bytes),
    //    while `AcceptReceiptLoss` recovers cleanly.
    fs::write(&gen3_path, &saved_gen3)?;
    fs::write(
        dir.join(RECEIPTS_GENERATIONS_META_FILE),
        encode_generations_meta(3),
    )?;
    let divergent = sample_receipt_for(&t, "rcpt-divergent-extra", 9, 0x99);
    let mut partial_with_divergent = encode_receipt(&divergent).into_bytes();
    partial_with_divergent.extend_from_slice(&[0xFF, 0xFE, b'\n']);
    fs::write(
        dir.join(RECEIPTS_SEALED_INDEX_FILE),
        &partial_with_divergent,
    )?;
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "existing sealed receipt index contains records not preserved by archived generations"
        ))
    ));
    for bad_sealed in [
        vec![0xFF, 0xFE, b'\n'],
        b"not-a-valid-receipt\n".to_vec(),
        format!("{}\n", encode_receipt(&r1)).into_bytes(),
        format!("{}\r\n", encode_receipt(&r1).trim_end_matches('\n')).into_bytes(),
        encode_receipt(&r1)
            .trim_end_matches('\n')
            .as_bytes()
            .to_vec(),
    ] {
        fs::write(dir.join(RECEIPTS_SEALED_INDEX_FILE), &bad_sealed)?;
        assert!(matches!(
            DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
            Err(LocalStoreError::CorruptedRecord(
                "existing sealed receipt index contains undecodable bytes; use AcceptReceiptLoss to overwrite"
            ))
        ));
    }
    assert_eq!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives_with_policy(
            &dir,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            SealedIndexRebuildPolicy::AcceptReceiptLoss,
        )?,
        3
    );
    let reopened_all = DurableReceiptJournal::open(&dir)?;
    assert_eq!(reopened_all.list_receipts(&t)?, vec![r1, r2, r3]);
    drop(reopened_all);

    // 4. Missing, malformed, zero, or oversized `receipts.generations.meta` fails closed on
    //    `open` and `PreserveExisting`, and recovers under `AcceptReceiptLoss`.
    for bad_meta in [
        b"".to_vec(),
        b"gen-meta-v1|3".to_vec(),
        b"gen-meta-v1|3\nextra\n".to_vec(),
        b"gen-meta-v2|3\n".to_vec(),
        b"gen-meta-v1|0\n".to_vec(),
        b"gen-meta-v1|3|extra\n".to_vec(),
        b"gen-meta-v1|abc\n".to_vec(),
        vec![0xFF, b'\n'],
        vec![b'x'; (MAX_GENERATIONS_META_BYTES as usize) + 16],
    ] {
        fs::write(dir.join(RECEIPTS_GENERATIONS_META_FILE), &bad_meta)?;
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
    }
    fs::remove_file(dir.join(RECEIPTS_GENERATIONS_META_FILE))?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "missing generations metadata for archived receipt generations"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "missing generations metadata for archived receipt generations"
        ))
    ));
    assert_eq!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives_with_policy(
            &dir,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            SealedIndexRebuildPolicy::AcceptReceiptLoss,
        )?,
        3
    );
    assert_eq!(
        fs::read_to_string(dir.join(RECEIPTS_GENERATIONS_META_FILE))?,
        "gen-meta-v1|3\n"
    );

    // 5. Orphan `receipts.generations.meta` with all archive generations removed fails closed
    //    even when `receipts.sealed.index` is empty or missing.
    let orphan_meta_dir = temp_dir("sealed-rebuild-orphan-meta");
    let _orphan_init = DurableReceiptJournal::open(&orphan_meta_dir)?;
    fs::write(
        orphan_meta_dir.join(RECEIPTS_GENERATIONS_META_FILE),
        encode_generations_meta(1),
    )?;
    assert!(matches!(
        DurableReceiptJournal::open(&orphan_meta_dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));
    fs::write(orphan_meta_dir.join(RECEIPTS_SEALED_INDEX_FILE), b"")?;
    assert!(matches!(
        DurableReceiptJournal::open(&orphan_meta_dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is empty despite rotated receipt history"
        ))
    ));
    fs::write(
        orphan_meta_dir.join(RECEIPTS_SEALED_INDEX_FILE),
        encode_receipt(&sample_receipt_for(&t, "rcpt-orphan-1", 1, 0x55)),
    )?;
    assert!(matches!(
        DurableReceiptJournal::open(&orphan_meta_dir),
        Err(LocalStoreError::CorruptedRecord(
            "generations metadata present without archived receipt generations"
        ))
    ));
    assert!(matches!(
        DurableReceiptJournal::rebuild_sealed_index_from_archives_with_policy(
            &orphan_meta_dir,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_SEALED_INDEX_BYTES,
            SealedIndexRebuildPolicy::AcceptReceiptLoss,
        ),
        Err(LocalStoreError::InvalidInput(
            "no archived receipt generations exist to rebuild sealed index"
        ))
    ));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&orphan_meta_dir);
    Ok(())
}

#[test]
fn repair_corrupt_rotation_wal_quarantines_decodable_but_unreplayable_wal()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("repair-decodable-unreplayable-rwal");
    let t = tenant("96")?;
    let r1 = sample_receipt_for(&t, "rcpt-unrep-1", 1, 0x11);
    let r2 = sample_receipt_for(&t, "rcpt-unrep-2", 2, 0x22);

    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1.clone())?);
    let _ = journal.rotate_journal()?;
    assert!(journal.append_idempotent(r2.clone())?);

    // Capture a real decodable `rotation.wal` by failing the sync after WAL creation.
    fault_injection::fail_file_sync_after(1);
    assert!(matches!(
        journal.rotate_journal(),
        Err(LocalStoreError::Io(_))
    ));
    let valid_wal_bytes = fs::read(dir.join(ROTATION_WAL_FILE))?;
    let valid_wal_str = std::str::from_utf8(&valid_wal_bytes)
        .map_err(|_| LocalStoreError::CorruptedRecord("valid wal utf8"))?;
    let mut unreplayable_wal = decode_rotation_wal(valid_wal_str)?;
    // Replay the real WAL so the store reaches a clean consistent state without `rotation.wal`.
    let _ = DurableReceiptJournal::open(&dir)?;
    assert!(!dir.join(ROTATION_WAL_FILE).exists());

    // Write a decodable `rotation.wal` whose digest fails replay validation against disk state.
    unreplayable_wal.sealed_next_digest = try_sha256_domain(
        DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG,
        b"mismatched-digest-payload",
    )?;
    let unreplayable_raw = encode_rotation_wal(&unreplayable_wal);
    fs::write(dir.join(ROTATION_WAL_FILE), unreplayable_raw.as_bytes())?;

    // Normal open fails closed on the mismatched digest.
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    // Explicit corrupt-WAL repair accepts and quarantines the unreplayable decodable WAL
    // because the underlying store files are mutually consistent.
    let quarantined = DurableReceiptJournal::repair_corrupt_rotation_wal(&dir)?;
    assert_eq!(quarantined.as_deref(), Some(unreplayable_raw.as_bytes()));
    assert!(!dir.join(ROTATION_WAL_FILE).exists());
    let reopened = DurableReceiptJournal::open(&dir)?;
    assert_eq!(reopened.list_receipts(&t)?, vec![r1.clone(), r2.clone()]);
    drop(reopened);

    // Combined repair also quarantines a decodable unreplayable WAL when sealed index lags
    // behind retained archives.
    fs::write(
        dir.join(RECEIPTS_SEALED_INDEX_FILE),
        encode_receipt(&r1).as_bytes(),
    )?;
    fs::write(dir.join(ROTATION_WAL_FILE), unreplayable_raw.as_bytes())?;
    let (q_comb, rebuilt) =
        DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index(&dir)?;
    assert_eq!(q_comb, unreplayable_raw.as_bytes());
    assert_eq!(rebuilt, 2);
    let reopened2 = DurableReceiptJournal::open(&dir)?;
    assert_eq!(reopened2.list_receipts(&t)?, vec![r1, r2]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn receipt_journal_cache_mismatch_clears_stale_stamp_on_failed_reload()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("receipt-cache-clear-on-mismatch");
    let t = tenant("97")?;
    let mut journal = DurableReceiptJournal::open(&dir)?;
    // Grow active journal beyond 2 rolling 4 KiB chunks (> 8 KiB).
    for idx in 1..=80u64 {
        let rec = sample_receipt_for(&t, &format!("rcpt-cc-active-{idx:03}"), idx, idx as u8);
        assert!(journal.append_idempotent(rec)?);
    }
    let active_path = dir.join(RECEIPTS_JOURNAL_FILE);
    let orig_active = fs::read(&active_path)?;
    assert!(orig_active.len() > 8_192);

    // Corrupt chunk 0 of `receipts.journal` in-place keeping length identical and pin the
    // cached FileStamp to the mutated metadata while keeping the original digest.
    let mut bad_active = orig_active.clone();
    bad_active[0..4].copy_from_slice(b"XXXX");
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().write(true).open(&active_path)?;
        f.write_all(&bad_active)?;
        f.sync_all()?;
    }
    let active_meta = fs::symlink_metadata(&active_path)?;
    {
        let mut st = journal.lock_state_for_test();
        st.active_synced_stamp = Some(FileStamp::from_meta(&active_meta));
        st.active_digest = ChunkedPrefixDigest::try_from_bytes(&orig_active)?;
    }
    // BOTH 1st and 2nd reads MUST fail closed (never advance rolling cursor to clean chunk 1).
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-cc-active-001")),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-cc-active-001")),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    // Restore active journal, rotate to populate > 8 KiB `receipts.sealed.index`, and verify
    // the exact same fail-closed behavior on sealed-index chunk-0 mismatch.
    fs::write(&active_path, &orig_active)?;
    assert!(journal.contains(&t, &rid("rcpt-cc-active-001"))?);
    let _ = journal.rotate_journal()?;
    let sealed_path = dir.join(RECEIPTS_SEALED_INDEX_FILE);
    let orig_sealed = fs::read(&sealed_path)?;
    assert!(orig_sealed.len() > 8_192);

    let mut bad_sealed = orig_sealed.clone();
    bad_sealed[0..4].copy_from_slice(b"YYYY");
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().write(true).open(&sealed_path)?;
        f.write_all(&bad_sealed)?;
        f.sync_all()?;
    }
    let sealed_meta = fs::symlink_metadata(&sealed_path)?;
    {
        let mut st = journal.lock_state_for_test();
        st.sealed_synced_stamp = Some(FileStamp::from_meta(&sealed_meta));
        st.sealed_digest = ChunkedPrefixDigest::try_from_bytes(&orig_sealed)?;
    }
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-cc-active-001")),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-cc-active-001")),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn receipt_journal_reopen_rejects_existing_admitted_tenants_exceeding_max_tenants()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("receipt-reopen-max-tenants");
    let t1 = tenant("98")?;
    let t2 = tenant("99")?;
    let t3 = tenant("9a")?;

    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(sample_receipt_for(&t1, "rcpt-mt-1", 1, 0x11))?);
    let _ = journal.rotate_journal()?;
    assert!(journal.append_idempotent(sample_receipt_for(&t2, "rcpt-mt-2", 1, 0x22))?);
    drop(journal);

    // Two admitted tenants across sealed + active: `max_tenants == 2` succeeds, `1` fails.
    let reopened_ok = DurableReceiptJournal::open_with_tenant_limits(
        &dir,
        MAX_RECEIPT_RECORD_BYTES * 2,
        MAX_RECEIPT_RECORD_BYTES * 2,
        1,
        2,
    )?;
    assert_eq!(reopened_ok.max_tenants(), 2);
    drop(reopened_ok);

    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(
            &dir,
            MAX_RECEIPT_RECORD_BYTES * 2,
            MAX_RECEIPT_RECORD_BYTES * 2,
            1,
            1,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(
            &dir,
            MAX_RECEIPT_RECORD_BYTES,
            MAX_RECEIPT_RECORD_BYTES,
            1,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Adding a third tenant causes `max_tenants == 2` to fail closed as well.
    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(sample_receipt_for(&t3, "rcpt-mt-3", 1, 0x33))?);
    drop(journal);
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(
            &dir,
            MAX_RECEIPT_RECORD_BYTES * 3,
            MAX_RECEIPT_RECORD_BYTES * 3,
            1,
            2,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn reopen_and_peer_writes_fail_closed_when_existing_tenant_exceeds_receipt_quota()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("receipt-reopen-over-quota");
    let t1 = tenant("97")?;
    let t2 = tenant("98")?;
    let t3 = tenant("99")?;

    // 1. Active-only over-quota reopen fails closed on both `open_with_tenant_limits` and
    //    `open_with_limits` while preserving all existing receipts.
    let mut wide = DurableReceiptJournal::open_with_tenant_limits(
        &dir,
        MAX_RECEIPT_RECORD_BYTES * 6,
        MAX_RECEIPT_RECORD_BYTES * 6,
        3,
        2,
    )?;
    let mut narrow = DurableReceiptJournal::open_with_tenant_limits(
        &dir,
        MAX_RECEIPT_RECORD_BYTES * 6,
        MAX_RECEIPT_RECORD_BYTES * 6,
        1,
        2,
    )?;
    let r1 = sample_receipt_for(&t1, "rcpt-oq-1", 1, 0x01);
    let r2 = sample_receipt_for(&t1, "rcpt-oq-2", 2, 0x02);
    assert!(wide.append_idempotent(r1.clone())?);
    assert!(wide.append_idempotent(r2.clone())?);
    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(
            &dir,
            MAX_RECEIPT_RECORD_BYTES * 6,
            MAX_RECEIPT_RECORD_BYTES * 6,
            1,
            2,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(matches!(
        DurableReceiptJournal::open_with_limits(
            &dir,
            MAX_RECEIPT_RECORD_BYTES * 2,
            MAX_RECEIPT_RECORD_BYTES * 2,
            1,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Peer handle opened earlier with tighter `max_receipts_per_tenant = 1` rejects new writes
    // for sibling tenant `t2` once `t1` has exceeded quota, while idempotent replay of `r1`
    // still succeeds.
    assert!(!narrow.append_idempotent(r1.clone())?);
    assert!(matches!(
        narrow.append_idempotent(sample_receipt_for(&t2, "rcpt-oq-t2", 1, 0x10)),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // 2. Rotate `r1` and `r2` into sealed index, then add `r3` to active (mixed sealed + active
    //    over-quota): `max_receipts_per_tenant = 2` fails closed, while compatible reopen with
    //    `max_receipts_per_tenant = 3` succeeds and lets `t2` fill its full 3-receipt budget.
    let _ = wide.rotate_journal()?;
    let r3 = sample_receipt_for(&t1, "rcpt-oq-3", 3, 0x03);
    assert!(wide.append_idempotent(r3.clone())?);
    drop(wide);
    drop(narrow);

    assert!(matches!(
        DurableReceiptJournal::open_with_tenant_limits(
            &dir,
            MAX_RECEIPT_RECORD_BYTES * 6,
            MAX_RECEIPT_RECORD_BYTES * 6,
            2,
            2,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    let mut compat = DurableReceiptJournal::open_with_tenant_limits(
        &dir,
        MAX_RECEIPT_RECORD_BYTES * 6,
        MAX_RECEIPT_RECORD_BYTES * 6,
        3,
        2,
    )?;
    assert_eq!(compat.list_receipts(&t1)?, vec![r1, r2, r3]);
    for seq in 1..=3u64 {
        assert!(compat.append_idempotent(sample_receipt_for(
            &t2,
            &format!("rcpt-oq-t2-{seq}"),
            seq,
            seq as u8,
        ))?);
    }

    // 3. Peer handle whose `max_tenants` is exceeded by a wider peer fails closed on new
    //    writes even for an already-admitted tenant.
    let mut wide3 = DurableReceiptJournal::open_with_tenant_limits(
        &dir,
        MAX_RECEIPT_RECORD_BYTES * 12,
        MAX_RECEIPT_RECORD_BYTES * 12,
        4,
        3,
    )?;
    assert!(wide3.append_idempotent(sample_receipt_for(&t3, "rcpt-oq-t3", 1, 0x30))?);
    let mut narrow_tenants = DurableReceiptJournal::open_with_tenant_limits(
        &dir,
        MAX_RECEIPT_RECORD_BYTES * 12,
        MAX_RECEIPT_RECORD_BYTES * 12,
        4,
        3,
    )?;
    narrow_tenants.max_tenants = 2;
    assert!(matches!(
        narrow_tenants.append_idempotent(sample_receipt_for(&t1, "rcpt-oq-4", 4, 0x04)),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn contains_and_list_receipts_misses_establish_durability_for_subsequent_shared_reads()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("receipt-miss-establishes-durability");
    let t_owner = tenant("9a")?;
    let t_other = tenant("9b")?;
    let r1 = sample_receipt_for(&t_owner, "rcpt-miss-1", 1, 0x11);
    let r2 = sample_receipt_for(&t_owner, "rcpt-miss-2", 2, 0x22);

    let mut writer = DurableReceiptJournal::open(&dir)?;
    assert!(writer.append_idempotent(r1)?);
    let _ = writer.rotate_journal()?;
    assert!(writer.append_idempotent(r2)?);
    drop(writer);

    // Simulate process restart so neither sealed nor active file is durably witnessed yet.
    clear_shared_witnesses_for_dir(&dir)?;
    let reader_contains = DurableReceiptJournal::open(&dir)?;
    fault_injection::reset_counts();
    // First lookup miss upgrades to exclusive lock and establishes durability for both
    // `receipts.sealed.index` and `receipts.journal`.
    assert!(!reader_contains.contains(&t_other, &rid("rcpt-absent"))?);
    assert!(fault_injection::file_sync_successes() >= 2);
    assert!(fault_injection::dir_sync_successes() >= 2);

    // Subsequent miss runs under a shared lock with zero file/dir syncs even while another
    // reader holds a `SharedDirLock` on the store root.
    fault_injection::reset_counts();
    let _held_shared = crate::staging::SharedDirLock::acquire(&dir)?;
    assert!(!reader_contains.contains(&t_other, &rid("rcpt-absent-2"))?);
    assert!(reader_contains.list_receipts(&t_other)?.is_empty());
    assert_eq!(fault_injection::file_sync_successes(), 0);
    assert_eq!(fault_injection::dir_sync_successes(), 0);
    drop(_held_shared);
    drop(reader_contains);

    // Same behavior when the first post-restart read is an empty `list_receipts` miss.
    clear_shared_witnesses_for_dir(&dir)?;
    let reader_list = DurableReceiptJournal::open(&dir)?;
    fault_injection::reset_counts();
    assert!(reader_list.list_receipts(&t_other)?.is_empty());
    assert!(fault_injection::file_sync_successes() >= 2);
    assert!(fault_injection::dir_sync_successes() >= 2);

    fault_injection::reset_counts();
    let _held_shared2 = crate::staging::SharedDirLock::acquire(&dir)?;
    assert!(reader_list.list_receipts(&t_other)?.is_empty());
    assert!(!reader_list.contains(&t_other, &rid("rcpt-absent-3"))?);
    assert_eq!(fault_injection::file_sync_successes(), 0);
    assert_eq!(fault_injection::dir_sync_successes(), 0);
    drop(_held_shared2);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn empty_sealed_index_fails_closed_when_only_archive_or_cached_sealed_history_remains()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("empty-sealed-index-disjuncts");
    let t = tenant("9c")?;
    let r1 = sample_receipt_for(&t, "rcpt-empty-disj-1", 1, 0x31);

    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1)?);
    let _ = journal.rotate_journal()?;

    // Remove `receipts.generations.meta` and truncate `receipts.sealed.index` to 0 bytes while
    // `receipts.journal.gen.00000001` remains: a fresh handle (empty in-memory cache) MUST
    // still fail closed on reopen via the archive-presence guard.
    fs::remove_file(dir.join(RECEIPTS_GENERATIONS_META_FILE))?;
    fs::write(dir.join(RECEIPTS_SEALED_INDEX_FILE), b"")?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is empty despite rotated receipt history"
        ))
    ));

    // Now also remove the archive so neither `receipts.generations.meta` nor any archive file
    // remains on disk: the existing handle with populated in-memory `sealed_entries` MUST
    // still fail closed on reload when `receipts.sealed.index` is empty.
    fs::remove_file(dir.join("receipts.journal.gen.00000001"))?;
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-empty-disj-1")),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is empty despite rotated receipt history"
        ))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn missing_sealed_index_fails_closed_when_only_archive_or_cached_sealed_history_remains()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("missing-sealed-index-disjuncts");
    let t = tenant("9d")?;
    let r1 = sample_receipt_for(&t, "rcpt-missing-disj-1", 1, 0x32);

    let mut journal = DurableReceiptJournal::open(&dir)?;
    assert!(journal.append_idempotent(r1)?);
    let _ = journal.rotate_journal()?;

    // Remove BOTH `receipts.generations.meta` AND `receipts.sealed.index` while leaving
    // `receipts.journal.gen.00000001`: a fresh handle (empty in-memory cache, no meta file)
    // MUST fail closed via the archive-presence guard.
    fs::remove_file(dir.join(RECEIPTS_GENERATIONS_META_FILE))?;
    fs::remove_file(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));

    // Now also remove the archive so neither `receipts.generations.meta` nor any archive file
    // remains on disk: the live handle with populated in-memory `sealed_entries` MUST still
    // fail closed when `receipts.sealed.index` is missing.
    fs::remove_file(dir.join("receipts.journal.gen.00000001"))?;
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-missing-disj-1")),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));

    // Finally, with neither archives nor `receipts.sealed.index` present, restoring only
    // `receipts.generations.meta` MUST also fail closed on a fresh handle.
    fs::write(
        dir.join(RECEIPTS_GENERATIONS_META_FILE),
        encode_generations_meta(1),
    )?;
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index is missing despite rotated receipt history"
        ))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn receipt_persisted_decoders_property_roundtrip_and_no_panic() -> Result<(), String> {
    let config = munio_test_support::PropRunConfig::from_env(0x5243_5054_5052_4f50, 0x22)
        .map_err(|err| err.to_string())?;
    config.announce("receipt_persisted_decoders_property_roundtrip_and_no_panic");
    let mut rng = config.rng();

    for iter in 0..config.iterations {
        let mut d512 = [0_u8; 64];
        for chunk in d512.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        let tenant = TenantId::parse(&format!(
            "11111111-2222-3333-4444-{:012x}",
            rng.next_u64() & 0xffff_ffff_ffff
        ))
        .map_err(|err| format!("tenant parse failed: {err}"))?;
        let record = ReceiptRecord::new(
            rid(&format!("rcpt-{:016x}-{}", rng.next_u64(), iter)),
            tenant,
            rng.next_u64(),
            Sha512Digest::from_bytes(d512),
        );
        let encoded_rcpt = encode_receipt(&record);
        assert_eq!(
            decode_receipt(&encoded_rcpt).map_err(|err| err.to_string())?,
            record
        );

        let gen_num = (rng.next_u64() % 99_999_999).saturating_add(1);
        let mut d256_a = [0_u8; 32];
        let mut d256_b = [0_u8; 32];
        let mut d256_c = [0_u8; 32];
        for chunk in d256_a.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        for chunk in d256_b.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        for chunk in d256_c.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        let rotated_records = 1 + rng.next_usize(1_000);
        let total_sealed = rotated_records + rng.next_usize(1_000);
        let wal = RotationWalEntry {
            generation: format!("{RECEIPTS_JOURNAL_FILE}.gen.{gen_num:08}"),
            generation_number: gen_num,
            active_len: (rng.next_u64() % 1_000_000).saturating_add(1),
            active_digest: Sha256Digest::from_bytes(d256_a),
            sealed_prev_len: rng.next_u64() % 1_000_000,
            sealed_prev_digest: Sha256Digest::from_bytes(d256_b),
            sealed_next_len: (rng.next_u64() % 1_000_000).saturating_add(1),
            sealed_next_digest: Sha256Digest::from_bytes(d256_c),
            rotated_records,
            total_sealed_records: total_sealed,
        };
        let encoded_wal = encode_rotation_wal(&wal);
        assert_eq!(
            decode_rotation_wal(&encoded_wal).map_err(|err| err.to_string())?,
            wal
        );

        let encoded_meta = encode_generations_meta(gen_num);
        assert_eq!(
            decode_generations_meta(&encoded_meta).map_err(|err| err.to_string())?,
            gen_num
        );

        // Mutated and arbitrary strings must never panic; any admitted decode must round-trip.
        let mut raw = match iter % 3 {
            0 => encoded_rcpt.into_bytes(),
            1 => encoded_wal.into_bytes(),
            _ => encoded_meta.into_bytes(),
        };
        if !raw.is_empty() {
            let flips = 1 + rng.next_usize(5);
            for _ in 0..flips {
                let pos = rng.next_usize(raw.len());
                raw[pos] = rng.next_u8();
            }
        }
        let text = String::from_utf8_lossy(&raw);
        if let Ok(decoded) = decode_receipt(&text) {
            assert_eq!(
                decode_receipt(&encode_receipt(&decoded)).map_err(|err| err.to_string())?,
                decoded
            );
        }
        if let Ok(decoded) = decode_rotation_wal(&text) {
            assert_eq!(
                decode_rotation_wal(&encode_rotation_wal(&decoded))
                    .map_err(|err| err.to_string())?,
                decoded
            );
        }
        if let Ok(decoded) = decode_generations_meta(&text) {
            assert!(decoded > 0);
            assert_eq!(
                decode_generations_meta(&encode_generations_meta(decoded))
                    .map_err(|err| err.to_string())?,
                decoded
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn sha256_fingerprints_invalidate_cache_on_same_length_rewrite_and_external_append()
-> Result<(), LocalStoreError> {
    // Prove that rewriting a single hex nibble in-place (preserving exact file length and
    // valid receipt syntax) invalidates cached journal state once the modified chunk is
    // checked under the rolling-check model and immediately invalidates incremental prefix
    // verification when an external append follows the rewritten prefix.
    let dir = temp_dir("receipt-sha256-rewrite-invalidation");
    let t = tenant("9e")?;
    let mut journal = DurableReceiptJournal::open(&dir)?;

    // Populate > 8 KiB (3 chunks of 4 KiB) so the rolling-check model visits chunk 0 on read 1
    // and chunk 1 on read 2, preserving the bounded 4096-byte unchanged-read budget.
    for i in 0..45u64 {
        let rec = sample_receipt_for(&t, &format!("rcpt-col-{i:03}"), i + 1, (i as u8) + 1);
        assert!(journal.append_idempotent(rec)?);
    }
    let active_path = dir.join(RECEIPTS_JOURNAL_FILE);
    let orig_bytes = fs::read(&active_path)?;
    assert!(orig_bytes.len() > 8_192);

    // Locate a complete receipt line strictly inside chunk 1 (offset >= 4096) and rewrite its
    // payload digest hex in-place to a distinct valid same-length receipt line.
    let orig_text = std::str::from_utf8(&orig_bytes)
        .map_err(|_| LocalStoreError::CorruptedRecord("test journal not utf-8"))?;
    let mut target_offset = None;
    let mut offset = 0usize;
    for line in orig_text.split_inclusive('\n') {
        if offset >= 4_096 && offset + line.len() <= 8_192 {
            target_offset = Some((offset, line.len()));
            break;
        }
        offset += line.len();
    }
    let Some((line_start, line_len)) = target_offset else {
        return Err(LocalStoreError::CorruptedRecord(
            "expected a receipt line inside chunk 1",
        ));
    };
    let mut rewritten_bytes = orig_bytes.clone();
    // Flip the final hex nibble before `\n` (valid lowercase hex) so the rewritten file is
    // syntactically valid and identical in byte length.
    let flip_idx = line_start + line_len - 2;
    rewritten_bytes[flip_idx] = if rewritten_bytes[flip_idx] == b'0' {
        b'1'
    } else {
        b'0'
    };
    assert_eq!(orig_bytes.len(), rewritten_bytes.len());
    assert_ne!(orig_bytes, rewritten_bytes);

    let orig_digest = ChunkedPrefixDigest::try_from_bytes(&orig_bytes)?;
    let rewritten_digest = ChunkedPrefixDigest::try_from_bytes(&rewritten_bytes)?;
    assert_eq!(
        orig_digest.try_chunk_digest(0)?,
        rewritten_digest.try_chunk_digest(0)?
    );
    assert_ne!(
        orig_digest.try_chunk_digest(1)?,
        rewritten_digest.try_chunk_digest(1)?
    );
    assert_ne!(
        orig_digest.try_full_hash()?,
        rewritten_digest.try_full_hash()?
    );

    // Rewrite `receipts.journal` in-place with identical length and pin the cached FileStamp
    // to the post-rewrite metadata (simulating coarse-tick rewrite with same inode & length).
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().write(true).open(&active_path)?;
        f.write_all(&rewritten_bytes)?;
        f.sync_all()?;
    }
    let rewritten_meta = fs::symlink_metadata(&active_path)?;
    {
        let mut st = journal.lock_state_for_test();
        st.active_synced_stamp = Some(FileStamp::from_meta(&rewritten_meta));
        st.active_digest = ChunkedPrefixDigest::try_from_bytes(&orig_bytes)?;
    }

    // Read 1 checks chunk 0 (unchanged, <= 4096 bytes read — rolling-check model preserved).
    assert!(journal.contains(&t, &rid("rcpt-col-000"))?);
    assert!(journal.last_sync_bytes_read() <= 4_096);

    // Read 2 checks chunk 1 -> domain-separated SHA-256 mismatch invalidates the cache and
    // triggers a fail-closed reload that rejects the altered committed receipt.
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-col-000")),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    // Incremental append path: appending a valid receipt after the rewritten prefix MUST NOT
    // trust the prefix; `hash_file_prefix` detects the SHA-256 prefix mismatch immediately on
    // the very next read.
    let extra = sample_receipt_for(&t, "rcpt-col-extra", 99, 0x77);
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(&active_path)?;
        f.write_all(encode_receipt(&extra).as_bytes())?;
        f.sync_all()?;
    }
    {
        let mut st = journal.lock_state_for_test();
        st.active_synced_stamp = Some(FileStamp::from_meta(&rewritten_meta));
        st.active_synced_offset = orig_bytes.len() as u64;
        st.active_digest = ChunkedPrefixDigest::try_from_bytes(&orig_bytes)?;
    }
    assert!(matches!(
        journal.contains(&t, &rid("rcpt-col-extra")),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn journal_byte_bounds_reject_values_exceeding_max_journal_file_bytes() {
    let dir = temp_dir("receipt-max-journal-file-bytes");
    let over = MAX_JOURNAL_FILE_BYTES + 1;
    let valid = MAX_STAGED_FILE_BYTES;

    assert!(validate_journal_byte_bounds(MAX_JOURNAL_FILE_BYTES, MAX_JOURNAL_FILE_BYTES).is_ok());
    assert!(matches!(
        validate_journal_byte_bounds(over, valid),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        validate_journal_byte_bounds(valid, over),
        Err(LocalStoreError::InvalidInput(_))
    ));

    for (active, sealed) in [(over, valid), (valid, over)] {
        assert!(matches!(
            DurableReceiptJournal::open_with_tenant_limits(&dir, active, sealed, 1, 1),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            DurableReceiptJournal::open_with_limits(&dir, active, sealed, 1),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            DurableReceiptJournal::open_with_bounds(&dir, active, sealed),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            DurableReceiptJournal::repair_torn_journal_tail_with_bounds(&dir, active, sealed),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            DurableReceiptJournal::repair_corrupt_rotation_wal_with_bounds(&dir, active, sealed),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_policy(
                &dir,
                active,
                sealed,
                SealedIndexRebuildPolicy::PreserveExisting,
            ),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            DurableReceiptJournal::rebuild_sealed_index_from_archives_with_policy(
                &dir,
                active,
                sealed,
                SealedIndexRebuildPolicy::PreserveExisting,
            ),
            Err(LocalStoreError::InvalidInput(_))
        ));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn idempotent_replay_reuses_live_shared_witness_without_inode_churn() -> Result<(), LocalStoreError>
{
    let dir = temp_dir("shared-witness-replay-fastpath");
    let t = tenant("9b")?;
    let mut journal = DurableReceiptJournal::open(&dir)?;

    let r1 = sample_receipt_for(&t, "rcpt-witness-sealed-1", 1, 0x31);
    assert!(journal.append_idempotent(r1.clone())?);
    let _ = journal.rotate_journal()?;

    let r2 = sample_receipt_for(&t, "rcpt-witness-active-2", 2, 0x32);
    assert!(journal.append_idempotent(r2.clone())?);

    #[cfg(unix)]
    let (sealed_id_before, active_id_before) = {
        use std::os::unix::fs::MetadataExt;
        let sealed_meta = fs::symlink_metadata(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
        let active_meta = fs::symlink_metadata(dir.join(RECEIPTS_JOURNAL_FILE))?;
        (
            (sealed_meta.dev(), sealed_meta.ino()),
            (active_meta.dev(), active_meta.ino()),
        )
    };

    // Clear only this handle's local durability flags while keeping the live in-process shared
    // witness intact; idempotent replays of both sealed and active receipts must validate against
    // the shared witness without rewriting either file onto a new inode.
    {
        let mut state = journal.lock_state()?;
        state.invalidate_sealed_durability();
        state.invalidate_active_durability();
    }

    assert!(!journal.append_idempotent(r1)?);
    assert!(!journal.append_idempotent(r2)?);

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let sealed_meta = fs::symlink_metadata(dir.join(RECEIPTS_SEALED_INDEX_FILE))?;
        let active_meta = fs::symlink_metadata(dir.join(RECEIPTS_JOURNAL_FILE))?;
        assert_eq!((sealed_meta.dev(), sealed_meta.ino()), sealed_id_before);
        assert_eq!((active_meta.dev(), active_meta.ino()), active_id_before);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn shared_witness_absent_returns_false_and_poisoned_dir_mutex_fails_closed()
-> Result<(), LocalStoreError> {
    use std::sync::Mutex;

    use super::witness::{
        JournalFileKind, SharedDirWitnesses, lock_dir_witnesses, matches_shared_witness,
    };
    use crate::staging::capture_dir_identity;

    let dir = temp_dir("witness-unit");
    crate::staging::test_create_dir_all_owner_only(&dir)?;
    let file = dir.join("probe.journal");
    fs::write(&file, b"probe\n")?;
    let dir_id = capture_dir_identity(&dir)?;
    let meta = fs::symlink_metadata(&file)?;
    let digest = Sha256Digest::from_bytes([0x42; 32]);

    // No live handle is registered for `dir`, so shared-witness lookup returns `Ok(false)`.
    assert!(!matches_shared_witness(
        &dir_id,
        &dir,
        JournalFileKind::ActiveJournal,
        VerifiedEntryMeta::from_metadata(&meta),
        digest,
    )?);

    // A poisoned per-directory witness mutex must fail closed with `PoisonedState`.
    let local_entry = Mutex::new(SharedDirWitnesses::default());
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = local_entry.lock();
        #[expect(
            clippy::panic,
            reason = "test intentionally poisons a local mutex to verify fail-closed recovery"
        )]
        {
            panic!("poison local directory witness mutex");
        }
    }));
    assert!(poisoned.is_err());
    assert!(matches!(
        lock_dir_witnesses(&local_entry),
        Err(LocalStoreError::PoisonedState(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn multi_handle_alternating_append_reload_cost_matches_platform_contract()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("multi-handle-reload-cost");
    let tenant_id = tenant("77")?;
    let mut handle_a = DurableReceiptJournal::open(&dir)?;
    let mut handle_b = DurableReceiptJournal::open(&dir)?;

    // Seed enough receipts via `handle_a` so `receipts.journal` exceeds `VERIFICATION_CHUNK_BYTES`
    // (4 KiB), making Unix chunked no-op verification strictly cheaper than a full-file read.
    for idx in 1..=28_u64 {
        let rec = sample_receipt_for(
            &tenant_id,
            &format!("rc-seed-{idx:02}"),
            idx,
            (idx as u8).wrapping_add(1),
        );
        assert!(handle_a.append_idempotent(rec)?);
    }

    // First observation from `handle_b` performs one full reload of the seeded journal.
    assert!(handle_b.contains(&tenant_id, &rid("rc-seed-28"))?);
    let seeded_len = fs::symlink_metadata(dir.join(RECEIPTS_JOURNAL_FILE))?.len();
    #[cfg(unix)]
    assert!(
        seeded_len > crate::staging::VERIFICATION_CHUNK_BYTES,
        "seeded journal must exceed one verification chunk ({seeded_len} bytes)"
    );
    #[cfg(not(unix))]
    assert!(
        seeded_len > 4096,
        "seeded journal must exceed 4096 bytes ({seeded_len} bytes)"
    );
    assert_eq!(handle_b.lock_state_for_test().active_full_reloads, 1);
    assert_eq!(handle_b.lock_state_for_test().active_incremental_syncs, 0);
    assert_eq!(handle_b.last_sync_bytes_read(), seeded_len);

    // Three alternating cross-handle append cycles:
    // - `handle_b` appends -> `handle_a` observes peer growth
    // - `handle_a` appends -> `handle_b` observes peer growth
    let cycles: usize = 3;
    for cycle in 1..=cycles {
        let cycle_u64 = cycle as u64;
        let b_id = format!("rc-alt-b-{cycle}");
        let b_rec = sample_receipt_for(&tenant_id, &b_id, 100 + cycle_u64 * 2, 0xA0 + cycle as u8);
        assert!(handle_b.append_idempotent(b_rec)?);

        assert!(handle_a.contains(&tenant_id, &rid(&b_id))?);
        let len_after_b = fs::symlink_metadata(dir.join(RECEIPTS_JOURNAL_FILE))?.len();
        let expected_a_incremental = if cfg!(unix) { cycle } else { 0 };
        let expected_a_full_reloads = if cfg!(unix) { 0 } else { cycle };
        assert_eq!(
            handle_a.lock_state_for_test().active_incremental_syncs,
            expected_a_incremental
        );
        assert_eq!(
            handle_a.lock_state_for_test().active_full_reloads,
            expected_a_full_reloads
        );
        assert_eq!(handle_a.last_sync_bytes_read(), len_after_b);

        let a_id = format!("rc-alt-a-{cycle}");
        let a_rec = sample_receipt_for(&tenant_id, &a_id, 101 + cycle_u64 * 2, 0xB0 + cycle as u8);
        assert!(handle_a.append_idempotent(a_rec)?);

        assert!(handle_b.contains(&tenant_id, &rid(&a_id))?);
        let len_after_a = fs::symlink_metadata(dir.join(RECEIPTS_JOURNAL_FILE))?.len();
        let expected_b_incremental = if cfg!(unix) { cycle } else { 0 };
        let expected_b_full_reloads = if cfg!(unix) { 1 } else { 1 + cycle };
        assert_eq!(
            handle_b.lock_state_for_test().active_incremental_syncs,
            expected_b_incremental
        );
        assert_eq!(
            handle_b.lock_state_for_test().active_full_reloads,
            expected_b_full_reloads
        );
        assert_eq!(handle_b.last_sync_bytes_read(), len_after_a);
    }

    // Unchanged follow-up reads must take the no-op durability path without full reloads:
    // Unix scrubs a single `<= 4 KiB` chunk, whereas pure-std non-Unix hashes the full file
    // against its cached content fingerprint without reparsing or reloading.
    let final_len = fs::symlink_metadata(dir.join(RECEIPTS_JOURNAL_FILE))?.len();
    let expected_a_full_reloads = if cfg!(unix) { 0 } else { cycles };
    let expected_b_full_reloads = if cfg!(unix) { 1 } else { 1 + cycles };
    let a_noops_before = handle_a.lock_state_for_test().active_noop_syncs;
    let b_noops_before = handle_b.lock_state_for_test().active_noop_syncs;
    assert_eq!(handle_a.list_receipts(&tenant_id)?.len(), 34);
    assert_eq!(handle_b.list_receipts(&tenant_id)?.len(), 34);
    assert_eq!(
        handle_a.lock_state_for_test().active_noop_syncs,
        a_noops_before + 1
    );
    assert_eq!(
        handle_b.lock_state_for_test().active_noop_syncs,
        b_noops_before + 1
    );
    assert_eq!(
        handle_a.lock_state_for_test().active_full_reloads,
        expected_a_full_reloads
    );
    assert_eq!(
        handle_b.lock_state_for_test().active_full_reloads,
        expected_b_full_reloads
    );
    #[cfg(unix)]
    {
        assert!(handle_a.last_sync_bytes_read() <= crate::staging::VERIFICATION_CHUNK_BYTES);
        assert!(handle_b.last_sync_bytes_read() <= crate::staging::VERIFICATION_CHUNK_BYTES);
        assert!(handle_a.last_sync_bytes_read() < final_len);
        assert!(handle_b.last_sync_bytes_read() < final_len);
    }
    #[cfg(not(unix))]
    {
        assert_eq!(handle_a.last_sync_bytes_read(), final_len);
        assert_eq!(handle_b.last_sync_bytes_read(), final_len);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

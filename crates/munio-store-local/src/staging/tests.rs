#[cfg(unix)]
use std::io::{Seek, SeekFrom};

use munio_contracts::digest::DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG;
#[cfg(unix)]
use munio_contracts::ids::HIGH_WATER_KIND_FILE;
use munio_contracts::ids::TRUST_ANCHOR_KIND_FILE;

#[cfg(unix)]
const TEST_HIGH_WATER_KIND_VALUE: &str = "munio-highwater-store-v1\n";
const TEST_TRUST_ANCHOR_KIND_VALUE: &str = "munio-freshness-anchor-v1\n";
use munio_crypto::digest::{DigestError, try_sha256_domain};

#[cfg(target_vendor = "apple")]
use super::custody::APPLE_O_EXEC_FLAG;
#[cfg(unix)]
use super::custody::{
    UnixAncestorMarkerMeta, ancestor_preflight_open_flags, ancestor_walk_open_flags,
    classify_ancestor_io_error, classify_ancestor_open_errno, classify_ancestor_probe_errno,
    classify_store_root_reopen_errno, classify_unix_isolated_marker,
    classify_unix_trust_anchor_marker, create_and_pin_store_root_durable,
    create_and_pin_store_root_durable_with_hook, ensure_no_trust_anchor_marker_from_fd,
    ensure_no_trust_anchor_marker_from_fd_bounded, map_pinned_child_open_errno,
    should_fallback_to_ancestor_walk_open, should_fallback_to_search_only_ancestor_sync,
    should_record_highest_created_parent, sync_pinned_store_root_and_ancestors,
    sync_pinned_store_root_and_ancestors_bounded, try_widen_to_i64, try_widen_to_u64,
    validate_unix_dir_owner_and_mode, verify_existing_plain_dir, verify_plain_dir_metadata,
    verify_unix_dir_fd_owner_and_mode,
};
#[cfg(unix)]
use super::lock::validate_unix_lock_file_owner_and_mode;
use super::*;
#[cfg(not(unix))]
use crate::staging_portable::{
    check_forbidden_entry_absent_portable, ensure_no_trust_anchor_marker_before_create,
    ensure_store_root_not_symlink, handle_lock_create_error, has_non_directory_ancestor_with,
    open_append_handle, preflight_existing_store_root_portable,
};
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};

#[cfg(unix)]
fn test_create_dir_owner_only(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(UNIX_STORE_DIR_MODE);
    builder.create(dir)
}

#[cfg(unix)]
#[test]
fn unix_open_flag_bits_are_distinct_and_match_platform_abi() {
    assert_eq!(UNIX_SAFE_OPEN_FLAGS, UNIX_O_NONBLOCK | UNIX_O_NOFOLLOW);
    assert_eq!(UNIX_O_NONBLOCK & UNIX_O_NOFOLLOW, 0);
    assert_ne!(UNIX_O_NONBLOCK, 0);
    assert_ne!(UNIX_O_NOFOLLOW, 0);
    assert_eq!(
        UNIX_O_NONBLOCK,
        rustix::fs::OFlags::NONBLOCK.bits().cast_signed()
    );
    assert_eq!(
        UNIX_O_NOFOLLOW,
        rustix::fs::OFlags::NOFOLLOW.bits().cast_signed()
    );
    assert_eq!(
        UNIX_SAFE_OPEN_FLAGS,
        rustix::fs::OFlags::NONBLOCK
            .union(rustix::fs::OFlags::NOFOLLOW)
            .bits()
            .cast_signed()
    );
    assert_eq!(UNIX_ELOOP_ERRNO, rustix::io::Errno::LOOP.raw_os_error());
    assert_ne!(UNIX_ELOOP_ERRNO, 0);
    assert!(is_unix_symlink_open_errno(Some(UNIX_ELOOP_ERRNO)));
    assert!(!is_unix_symlink_open_errno(None));
    #[cfg(target_os = "freebsd")]
    {
        assert_eq!(UNIX_EMLINK_ERRNO, rustix::io::Errno::MLINK.raw_os_error());
        assert!(is_unix_symlink_open_errno(Some(UNIX_EMLINK_ERRNO)));
    }
    #[cfg(target_os = "macos")]
    {
        assert_eq!(UNIX_O_NONBLOCK, 0x0004);
        assert_eq!(UNIX_O_NOFOLLOW, 0x0100);
        assert_eq!(UNIX_SAFE_OPEN_FLAGS, 0x0104);
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x"
        )
    ))]
    {
        assert_eq!(UNIX_O_NONBLOCK, 0x0800);
        assert_eq!(UNIX_O_NOFOLLOW, 0x0002_0000);
        assert_eq!(UNIX_SAFE_OPEN_FLAGS, 0x0002_0800);
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        assert_eq!(UNIX_O_NONBLOCK, 0x0800);
        assert_eq!(UNIX_O_NOFOLLOW, 0x0000_8000);
        assert_eq!(UNIX_SAFE_OPEN_FLAGS, 0x0000_8800);
    }
}

#[test]
fn chunked_prefix_digest_matches_across_arbitrary_splits_and_detects_in_place_mutation()
-> Result<(), LocalStoreError> {
    let mut payload = Vec::with_capacity(9000);
    for i in 0..9000usize {
        payload.push(((i * 31 + 7) & 0xff) as u8);
    }
    let whole = ChunkedPrefixDigest::try_from_bytes(&payload)?;
    let mut split = ChunkedPrefixDigest::default();
    split.try_update(&payload[..1000])?;
    split.try_update(&payload[1000..4096])?;
    split.try_update(&payload[4096..4097])?;
    split.try_update(&payload[4097..8192])?;
    split.try_update(&payload[8192..])?;
    assert_eq!(whole.try_full_hash()?, split.try_full_hash()?);
    assert_eq!(
        whole.try_full_hash()?,
        try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &payload)?
    );
    assert_eq!(whole.total_len, payload.len() as u64);
    let mut cross = ChunkedPrefixDigest::default();
    cross.try_update(&payload[..1000])?;
    cross.try_update(&payload[1000..6000])?;
    cross.try_update(&payload[6000..])?;
    assert_eq!(whole.try_full_hash()?, cross.try_full_hash()?);
    assert_eq!(whole.total_len, cross.total_len);

    #[cfg(unix)]
    {
        assert_eq!(whole.chunk_count(), 3);
        assert_eq!(split.chunk_count(), 3);
        for idx in 0..3 {
            assert_eq!(whole.try_chunk_digest(idx)?, split.try_chunk_digest(idx)?);
        }
        assert_eq!(cross.chunk_count(), 3);
        for idx in 0..3 {
            assert_eq!(whole.try_chunk_digest(idx)?, cross.try_chunk_digest(idx)?);
        }
        assert_eq!(whole.try_chunk_digest(3)?, None);
        // Whole-prefix and single-chunk digests use distinct registered domains even on
        // identical payloads (<= 4096 bytes).
        let short_digest = ChunkedPrefixDigest::try_from_bytes(&payload[..512])?;
        assert_ne!(
            Some(short_digest.try_full_hash()?),
            short_digest.try_chunk_digest(0)?
        );

        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!(
            "munio-chunked-digest-{}-{}",
            std::process::id(),
            TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir)?;
        let path = dir.join("data.bin");
        fs::write(&path, &payload)?;

        // Empty digest short-circuits cleanly with 0 bytes read.
        let mut empty_digest = ChunkedPrefixDigest::default();
        let mut empty_file = File::open(&path)?;
        assert_eq!(empty_digest.verify_next_chunk(&mut empty_file)?, (true, 0));

        // Rolling chunk checks cover chunks 0, 1, 2 in bounded <= 4096-byte reads and keep the
        // cursor strictly wrapped within `0..chunk_count`.
        let mut digest = whole;
        let mut reader = File::open(&path)?;
        assert_eq!(digest.verify_next_chunk(&mut reader)?, (true, 4096));
        assert_eq!(digest.verify_cursor, 1);
        assert_eq!(digest.verify_next_chunk(&mut reader)?, (true, 4096));
        assert_eq!(digest.verify_cursor, 2);
        assert_eq!(digest.verify_next_chunk(&mut reader)?, (true, 9000 - 8192));
        assert_eq!(digest.verify_cursor, 0);

        // Mutate 1 byte inside chunk 1 (offset 5000): chunk 0 passes, chunk 1 fails immediately.
        let mut corrupted = payload.clone();
        corrupted[5000] ^= 0x01;
        fs::write(&path, &corrupted)?;
        let mut reader2 = File::open(&path)?;
        assert_eq!(digest.verify_next_chunk(&mut reader2)?, (true, 4096));
        assert_eq!(digest.verify_next_chunk(&mut reader2)?, (false, 4096));

        // Truncated file returns `(false, short_len)`.
        fs::write(&path, &payload[..8500])?;
        let mut reader3 = File::open(&path)?;
        assert_eq!(
            digest.verify_next_chunk(&mut reader3)?,
            (false, 8500 - 8192)
        );

        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}

#[test]
fn shared_dir_lock_allows_concurrent_readers_and_excludes_exclusive_writers()
-> Result<(), LocalStoreError> {
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!(
        "munio-shared-lock-{}-{}",
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);

    let r1 = SharedDirLock::acquire(&dir)?;
    let r2 = SharedDirLock::acquire(&dir)?;
    assert!(matches!(
        ExclusiveDirLock::acquire(&dir),
        Err(LocalStoreError::LockContended)
    ));
    drop(r1);
    assert!(matches!(
        ExclusiveDirLock::acquire(&dir),
        Err(LocalStoreError::LockContended)
    ));
    drop(r2);

    let w1 = ExclusiveDirLock::acquire(&dir)?;
    assert!(matches!(
        SharedDirLock::acquire(&dir),
        Err(LocalStoreError::LockContended)
    ));
    drop(w1);

    let _r3 = SharedDirLock::acquire(&dir)?;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn prefix_hash_and_file_prefix_detect_bit_flips_and_short_reads() -> Result<(), LocalStoreError> {
    // Domain-separated SHA-256 prefix fingerprints detect single-bit changes and match
    // single-shot `try_sha256_domain`.
    let a = try_sha256_domain(
        DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
        &[0xff, 0x01, 0xaa],
    )?;
    let b = try_sha256_domain(
        DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
        &[0xff, 0x02, 0xaa],
    )?;
    assert_ne!(a, b);

    let c = try_sha256_domain(
        DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
        &[0x00, 0x00, 0x55],
    )?;
    let d = try_sha256_domain(
        DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
        &[0x00, 0x01, 0x55],
    )?;
    assert_ne!(c, d);
    assert_ne!(
        a,
        try_sha256_domain(
            munio_contracts::digest::DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG,
            &[0xff, 0x01, 0xaa]
        )?
    );

    assert!(is_reserved_internal_name("floors.unrelated.quarantine.1.0"));
    assert!(!is_reserved_internal_name("regular.data"));

    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!(
        "munio-prefix-hash-{}-{}",
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir)?;
    let path = dir.join("sample.bin");
    let payload = [0xffu8, 0x01, 0xaa, 0x00, 0x55];
    fs::write(&path, payload)?;

    let zero_file = File::open(&path)?;
    assert_eq!(
        hash_file_prefix(&zero_file, 0)?,
        Some(try_sha256_domain(
            DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
            b"",
        )?)
    );

    let exact_file = File::open(&path)?;
    let expected_full = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &payload)?;
    assert_eq!(
        hash_file_prefix(&exact_file, payload.len() as u64)?,
        Some(expected_full)
    );

    let short_file = File::open(&path)?;
    assert_eq!(
        hash_file_prefix(&short_file, (payload.len() as u64) + 1)?,
        None
    );

    // Multi-chunk streaming prefix verification (`> 4096` bytes) matches single-shot SHA-256.
    let large_payload: Vec<u8> = (0..10_000usize)
        .map(|i| u8::try_from((i * 29 + 7) & 0xff).unwrap_or(0))
        .collect();
    let large_path = dir.join("large.bin");
    fs::write(&large_path, &large_payload)?;
    let large_file = File::open(&large_path)?;
    assert_eq!(
        hash_file_prefix(&large_file, large_payload.len() as u64)?,
        Some(try_sha256_domain(
            DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
            &large_payload,
        )?)
    );

    // Empty default digest, empty update no-op, exact 4096-byte boundary completion, and
    // checked length overflow propagation.
    let mut exact_boundary = ChunkedPrefixDigest::default();
    assert_eq!(
        exact_boundary.try_full_hash()?,
        try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, b"")?
    );
    exact_boundary.try_update(b"")?;
    assert_eq!(exact_boundary.total_len, 0);
    #[cfg(unix)]
    assert_eq!(exact_boundary.chunk_count(), 0);
    exact_boundary.try_update(&large_payload[..1_000])?;
    #[cfg(unix)]
    assert!(exact_boundary.open_chunk.is_some());
    exact_boundary.try_update(&large_payload[1_000..4_096])?;
    #[cfg(unix)]
    {
        assert!(exact_boundary.open_chunk.is_none());
        assert_eq!(exact_boundary.completed_chunks.len(), 1);
    }
    exact_boundary.try_update(&large_payload[4_096..8_192])?;
    #[cfg(unix)]
    {
        assert!(exact_boundary.open_chunk.is_none());
        assert_eq!(exact_boundary.completed_chunks.len(), 2);
    }
    exact_boundary.try_update(&large_payload[8_192..])?;
    #[cfg(unix)]
    {
        assert!(exact_boundary.open_chunk.is_some());
        assert_eq!(exact_boundary.chunk_count(), 3);
    }
    assert_eq!(
        exact_boundary.try_full_hash()?,
        try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &large_payload)?
    );

    let mut overflowing = ChunkedPrefixDigest {
        total_len: u64::MAX,
        ..ChunkedPrefixDigest::default()
    };
    assert!(matches!(
        overflowing.try_update(b"x"),
        Err(LocalStoreError::Digest(DigestError::InputTooLong))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn confined_subdir_and_dir_identity_error_paths() -> Result<(), LocalStoreError> {
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!(
        "munio-dir-identity-err-{}-{}",
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir)?;

    // 1. `ensure_confined_subdir_durable` fails closed when the pinned parent is replaced or
    //    missing on disk.
    let missing_parent = dir.join("does-not-exist");
    let pinned_parent = dir.join("pinned-parent");
    test_create_dir_all_owner_only(&pinned_parent)?;
    let pinned_id = capture_dir_identity(&pinned_parent)?;
    assert!(matches!(
        ensure_confined_subdir_durable(&missing_parent, &pinned_id, "floors"),
        Err(LocalStoreError::StoreNotFound)
    ));
    let swapped_parent = dir.join("swapped-parent");
    fs::rename(&pinned_parent, &swapped_parent)?;
    test_create_dir_all_owner_only(&pinned_parent)?;
    #[cfg(unix)]
    assert!(matches!(
        ensure_confined_subdir_durable(&pinned_parent, &pinned_id, "floors"),
        Err(LocalStoreError::StoreNotFound)
    ));

    // 2. `capture_dir_identity` maps missing -> `StoreNotFound`, regular file -> `InvalidInput`,
    //    traversal through a regular file (`ENOTDIR`) -> `Io`, and symlink -> `InvalidInput`.
    assert!(matches!(
        capture_dir_identity(&missing_parent),
        Err(LocalStoreError::StoreNotFound)
    ));
    let plain_file = dir.join("plain-file");
    fs::write(&plain_file, b"not-a-directory")?;
    assert!(matches!(
        capture_dir_identity(&plain_file),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        capture_dir_identity(&plain_file.join("child")),
        Err(LocalStoreError::Io(_))
    ));
    #[cfg(unix)]
    {
        let target_dir = dir.join("real-target");
        fs::create_dir(&target_dir)?;
        let link_dir = dir.join("link-dir");
        std::os::unix::fs::symlink(&target_dir, &link_dir)?;
        assert!(matches!(
            capture_dir_identity(&link_dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn failed_open_on_foreign_dir_leaves_no_lock_and_rollback_surfaces_errors()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!(
        "munio-preflight-rollback-{}-{}",
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    test_create_dir_all_owner_only(&dir)?;

    // 1. Populated foreign directory fails open WITHOUT creating `.munio.lock`.
    let foreign = dir.join("foreign");
    test_create_dir_all_owner_only(&foreign)?;
    fs::write(foreign.join("notes.txt"), b"user data")?;
    assert!(matches!(
        LocalStagingStore::open(&foreign),
        Err(LocalStoreError::InvalidInput(
            "cannot initialize store in a non-empty directory"
        ))
    ));
    assert!(
        !foreign.join(".munio.lock").exists(),
        "failed open on foreign directory must not leave .munio.lock behind"
    );

    // 2. Conflicting layout entry fails with StoreKindMismatch WITHOUT creating `.munio.lock`.
    let conflicting = dir.join("conflicting");
    test_create_dir_all_owner_only(&conflicting)?;
    fs::write(conflicting.join("floors.journal"), b"")?;
    assert!(matches!(
        LocalStagingStore::open(&conflicting),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    assert!(!conflicting.join(".munio.lock").exists());

    // 3. Existing wrong `.munio-store-kind` fails with StoreKindMismatch WITHOUT creating `.munio.lock`.
    let wrong_kind = dir.join("wrong-kind");
    test_create_dir_all_owner_only(&wrong_kind)?;
    fs::write(wrong_kind.join(STORE_KIND_FILE), b"floor-store-v1\n")?;
    assert!(matches!(
        LocalStagingStore::open(&wrong_kind),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    assert!(!wrong_kind.join(".munio.lock").exists());

    // 4. Orphan init artifact alone in an otherwise empty directory is allowed through preflight
    //    and reclaimed under the lock.
    let orphan_init = dir.join("orphan-init");
    test_create_dir_all_owner_only(&orphan_init)?;
    fs::write(orphan_init.join(".tmp..munio-store-kind.42.7"), b"stale")?;
    let staging = LocalStagingStore::open(&orphan_init)?;
    assert!(!orphan_init.join(".tmp..munio-store-kind.42.7").exists());

    // 5. Reserved quarantine names are rejected by LocalStagingStore.
    for reserved in [
        "rotation.wal",
        "rotation.wal.corrupt.1.0",
        "receipts.sealed.index.corrupt.1.0",
    ] {
        assert!(matches!(
            staging.write_atomic(reserved, b"x"),
            Err(LocalStoreError::InvalidInput(
                "file name collides with reserved internal store name"
            ))
        ));
    }

    // 6. `list_generation_files` sorts canonically by numeric generation and rejects bad suffixes.
    let gen_dir = dir.join("gens");
    test_create_dir_all_owner_only(&gen_dir)?;
    fs::write(gen_dir.join("receipts.journal.gen.00000010"), b"g10\n")?;
    fs::write(gen_dir.join("receipts.journal.gen.00000002"), b"g2\n")?;
    fs::write(gen_dir.join("receipts.journal.gen.00000001"), b"g1\n")?;
    fs::write(gen_dir.join("unrelated.txt"), b"ok\n")?;
    assert_eq!(
        list_generation_files(&gen_dir, "receipts.journal")?,
        vec![
            String::from("receipts.journal.gen.00000001"),
            String::from("receipts.journal.gen.00000002"),
            String::from("receipts.journal.gen.00000010"),
        ]
    );
    fs::write(gen_dir.join("receipts.journal.gen.bad"), b"x")?;
    assert!(matches!(
        list_generation_files(&gen_dir, "receipts.journal"),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    // 7. Partial-append rollback failure (both injected rollback error and sync_file error inside
    //    rollback) surfaces `LocalStoreError::RollbackFailed` carrying both causes.
    let append_file = dir.join("append.log");
    fs::write(&append_file, b"ok\n")?;
    fault_injection::fail_next_append_after_partial_write(3);
    fault_injection::fail_next_append_rollback();
    let err = append_line_and_sync_bounded(&append_file, "second\n", MAX_STAGED_FILE_BYTES)
        .err()
        .ok_or(LocalStoreError::InvalidInput(
            "partial append with failed rollback must error",
        ))?;
    assert!(matches!(err, LocalStoreError::RollbackFailed { .. }));
    let msg = err.to_string();
    assert!(
        msg.contains("injected partial append failure") && msg.contains("rollback also failed"),
        "expected composite rollback diagnostic, got: {msg}"
    );

    fs::write(&append_file, b"ok\n")?;
    fault_injection::fail_next_append_after_partial_write(3);
    fault_injection::fail_next_file_syncs(1);
    let sync_err = append_line_and_sync_bounded(&append_file, "second\n", MAX_STAGED_FILE_BYTES)
        .err()
        .ok_or(LocalStoreError::InvalidInput(
            "partial append with failed rollback sync must error",
        ))?;
    assert!(matches!(sync_err, LocalStoreError::RollbackFailed { .. }));
    let sync_msg = sync_err.to_string();
    assert!(
        sync_msg.contains("injected partial append failure")
            && sync_msg.contains("rollback also failed")
            && sync_msg.contains("injected file sync EIO"),
        "expected composite sync rollback diagnostic, got: {sync_msg}"
    );

    // 8. Failed atomic write and unique-file write surface `RollbackFailed` when staged
    //    cleanup unlink also fails, ignore `NotFound` cleanup errors, and surface
    //    `PostRenameSyncUncertain` when post-rename directory sync fails.
    assert!(matches!(
        finish_failed_write_cleanup(LocalStoreError::InvalidInput("primary"), Ok(()),),
        LocalStoreError::InvalidInput("primary")
    ));
    assert!(matches!(
        finish_failed_write_cleanup(
            LocalStoreError::InvalidInput("primary"),
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "gone")),
        ),
        LocalStoreError::InvalidInput("primary")
    ));
    assert!(matches!(
        finish_failed_write_cleanup(
            LocalStoreError::InvalidInput("primary"),
            Err(std::io::Error::other("cleanup eio")),
        ),
        LocalStoreError::RollbackFailed { primary, rollback }
            if primary.contains("primary") && rollback.contains("cleanup eio")
    ));

    let cleanup_dir = dir.join("cleanup-faults");
    test_create_dir_all_owner_only(&cleanup_dir)?;
    let cleanup_dir_id = capture_dir_identity(&cleanup_dir)?;
    fault_injection::fail_next_file_syncs(1);
    fault_injection::fail_next_cleanup_unlinks(1);
    let atomic_cleanup_err = atomic_write_raw_in_dir(
        &cleanup_dir,
        &cleanup_dir_id,
        "target.bin",
        b"payload",
        MAX_STAGED_FILE_BYTES,
    )
    .err()
    .ok_or(LocalStoreError::InvalidInput(
        "atomic write with failed cleanup must error",
    ))?;
    assert!(matches!(
        atomic_cleanup_err,
        LocalStoreError::RollbackFailed { ref primary, ref rollback }
            if primary.contains("injected file sync EIO")
                && rollback.contains("injected cleanup unlink EIO")
    ));

    fault_injection::fail_next_dir_syncs(1);
    let post_rename_err = atomic_write_raw_in_dir(
        &cleanup_dir,
        &cleanup_dir_id,
        "renamed.bin",
        b"committed-bytes",
        MAX_STAGED_FILE_BYTES,
    )
    .err()
    .ok_or(LocalStoreError::InvalidInput(
        "atomic write with failed post-rename dir sync must error",
    ))?;
    assert!(matches!(
        post_rename_err,
        LocalStoreError::PostRenameSyncUncertain { .. }
    ));
    assert!(std::error::Error::source(&post_rename_err).is_some());
    assert!(
        post_rename_err
            .to_string()
            .contains("post-rename directory durability uncertain")
    );
    assert_eq!(
        fs::read(cleanup_dir.join("renamed.bin"))?,
        b"committed-bytes"
    );

    fault_injection::fail_next_file_syncs(1);
    let unique_clean_err = write_unique_tagged_file_in_dir_with_seq(
        (&cleanup_dir, &cleanup_dir_id),
        "quarantine",
        "corrupt",
        b"bytes",
        MAX_STAGED_FILE_BYTES,
        &AtomicU64::new(1),
        4,
    )
    .err()
    .ok_or(LocalStoreError::InvalidInput(
        "unique file write with failed sync must error",
    ))?;
    assert!(matches!(unique_clean_err, LocalStoreError::Io(_)));

    fault_injection::fail_next_file_syncs(1);
    fault_injection::fail_next_cleanup_unlinks(1);
    let unique_cleanup_err = write_unique_tagged_file_in_dir_with_seq(
        (&cleanup_dir, &cleanup_dir_id),
        "quarantine",
        "corrupt",
        b"bytes",
        MAX_STAGED_FILE_BYTES,
        &AtomicU64::new(10),
        4,
    )
    .err()
    .ok_or(LocalStoreError::InvalidInput(
        "unique file write with failed cleanup must error",
    ))?;
    assert!(matches!(
        unique_cleanup_err,
        LocalStoreError::RollbackFailed { ref primary, ref rollback }
            if primary.contains("injected file sync EIO")
                && rollback.contains("injected cleanup unlink EIO")
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn list_contiguous_generation_files_and_verified_dir_helpers_enforce_invariants()
-> Result<(), LocalStoreError> {
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!(
        "munio-staging-contiguous-verified-{}-{}",
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    test_create_dir_all_owner_only(&dir)?;

    // Empty directory yields empty contiguous list.
    assert!(list_contiguous_generation_files(&dir, "receipts.journal")?.is_empty());

    // Starting at generation 2 (missing 1) fails closed.
    fs::write(dir.join("receipts.journal.gen.00000002"), b"g2\n")?;
    assert!(matches!(
        list_contiguous_generation_files(&dir, "receipts.journal"),
        Err(LocalStoreError::CorruptedRecord(
            "missing archived generation in contiguous sequence"
        ))
    ));

    // Adding 1 makes `1..=2` contiguous.
    fs::write(dir.join("receipts.journal.gen.00000001"), b"g1\n")?;
    assert_eq!(
        list_contiguous_generation_files(&dir, "receipts.journal")?,
        vec![
            String::from("receipts.journal.gen.00000001"),
            String::from("receipts.journal.gen.00000002"),
        ]
    );

    // Adding 4 creates a gap at 3 and fails closed.
    fs::write(dir.join("receipts.journal.gen.00000004"), b"g4\n")?;
    assert!(matches!(
        list_contiguous_generation_files(&dir, "receipts.journal"),
        Err(LocalStoreError::CorruptedRecord(
            "missing archived generation in contiguous sequence"
        ))
    ));

    // On Unix, verified-directory write/append/generation/quarantine helpers reject a
    // swapped directory identity before mutating anything.
    #[cfg(unix)]
    {
        let target = dir.join("verified-target");
        test_create_dir_all_owner_only(&target)?;
        let pinned = capture_dir_identity(&target)?;
        let decoy = dir.join("decoy-target");
        test_create_dir_all_owner_only(&decoy)?;

        assert!(matches!(
            atomic_write_raw_in_verified_dir(&decoy, &pinned, "floors.journal", b"x", 1024),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            append_line_and_sync_in_verified_dir(&decoy, &pinned, "floors.journal", "line\n", 1024),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            write_next_generation_file_with_floor_in_verified_dir(
                &decoy,
                &pinned,
                "floors.journal",
                0,
                b"g",
                1024
            ),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            quarantine_torn_tail_bytes_in_verified_dir(
                &decoy,
                &pinned,
                "floors.journal",
                b"",
                b"tail",
                1024
            ),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            quarantine_corrupt_wal_bytes_in_verified_dir(
                &decoy,
                &pinned,
                "commit.wal",
                b"bad",
                1024
            ),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            quarantine_unrelated_floor_bytes_in_verified_dir(&decoy, &pinned, b"junk", 1024),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert_eq!(fs::read_dir(&decoy)?.count(), 0);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// RAII temporary directory guard for staging unit tests so failed assertions never leave
/// behind custody markers or stray directories in the shared temp tree.
struct StagingTestDir(PathBuf);

impl std::ops::Deref for StagingTestDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for StagingTestDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<std::ffi::OsStr> for StagingTestDir {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.0.as_os_str()
    }
}

impl Drop for StagingTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn staging_test_dir(label: &str) -> StagingTestDir {
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    StagingTestDir(base.join(format!(
        "munio-{label}-{}-{}",
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    )))
}

#[test]
fn reserved_internal_names_block_generations_meta_and_quarantine() -> Result<(), LocalStoreError> {
    let dir = staging_test_dir("staging-reserved-gen-meta");
    let store = LocalStagingStore::open(&dir)?;
    for name in [
        "floors.generations.meta",
        "FLOORS.GENERATIONS.META",
        "pending.generations.meta",
        "PENDING.GENERATIONS.META",
        "receipts.generations.meta",
        "RECEIPTS.GENERATIONS.META",
        "receipts.generations.meta.corrupt.12.3",
    ] {
        assert!(matches!(
            store.write_atomic(name, b"payload"),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.read(name),
            Err(LocalStoreError::InvalidInput(_))
        ));
    }
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_hard_links_and_sync_dir_non_directory_targets_fail_closed() -> Result<(), LocalStoreError> {
    use std::os::unix::fs::symlink;

    let dir = staging_test_dir("staging-hardlink-and-sync-dir");
    let outside = staging_test_dir("staging-hardlink-outside");
    fs::create_dir_all(&outside)?;
    let store = LocalStagingStore::open(&dir)?;
    store.write_atomic("payload.bin", b"trusted")?;

    let dir_id = capture_dir_identity(&dir)?;
    // Hard-linking a staged file causes reads and preflight appends to fail closed.
    let alias_path = outside.join("alias.bin");
    fs::hard_link(dir.join("payload.bin"), &alias_path)?;
    assert!(matches!(
        store.read("payload.bin"),
        Err(LocalStoreError::InvalidInput(
            "path must not have multiple hard links"
        ))
    ));
    assert!(matches!(
        preflight_append_target_in_verified_dir(&dir, &dir_id, "payload.bin", 4, 1024),
        Err(LocalStoreError::InvalidInput(
            "path must not have multiple hard links"
        ))
    ));
    fs::remove_file(&alias_path)?;
    assert_eq!(store.read("payload.bin")?, Some(b"trusted".to_vec()));

    // Hard-linking `.munio.lock` fails closed on both exclusive and shared locks.
    let lock_alias = outside.join("lock-alias");
    fs::hard_link(dir.join(".munio.lock"), &lock_alias)?;
    assert!(matches!(
        ExclusiveDirLock::acquire(&dir),
        Err(LocalStoreError::InvalidInput(
            "path must not have multiple hard links"
        ))
    ));
    assert!(matches!(
        SharedDirLock::acquire(&dir),
        Err(LocalStoreError::InvalidInput(
            "path must not have multiple hard links"
        ))
    ));
    fs::remove_file(&lock_alias)?;

    // `sync_dir_identity` succeeds on a pinned directory, and `capture_dir_identity` fails
    // closed on symlink, regular file, and missing path targets.
    sync_dir_identity(&dir, &dir_id)?;
    let dir_link = outside.join("dir-link");
    symlink(&dir, &dir_link)?;
    assert!(matches!(
        capture_dir_identity(&dir_link),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        capture_dir_identity(&dir.join("payload.bin")),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        capture_dir_identity(&outside.join("does-not-exist")),
        Err(LocalStoreError::StoreNotFound)
    ));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
    Ok(())
}

#[test]
fn staging_persisted_framing_decoders_property_invariants() -> Result<(), String> {
    let config = munio_test_support::PropRunConfig::from_env(0x5354_4147_4550_524f, 0x23)
        .map_err(|err| err.to_string())?;
    config.announce("staging_persisted_framing_decoders_property_invariants");
    let mut rng = config.rng();

    // Structured malformed decimal strings (leading zeros, signs, whitespace, overflow) must
    // always fail closed.
    for malformed_dec in [
        "",
        "00",
        "01",
        "000",
        "+0",
        "+1",
        "-0",
        "-1",
        " 1",
        "1 ",
        "1\n",
        "0x1",
        "1a",
        "18446744073709551616",
        "99999999999999999999999999999",
    ] {
        assert!(
            parse_canonical_u64(malformed_dec, "malformed").is_err(),
            "expected malformed decimal {malformed_dec:?} to be rejected"
        );
    }

    // Structured malformed LF-framed payloads (CR bytes or missing trailing LF) must always
    // fail closed.
    for malformed_frame in [
        "\r",
        "\r\n",
        "abc\r\n",
        "a\rb\n",
        "line1\nline2\r\n",
        "a",
        "abc",
        "line1\nline2",
        "\nline2",
    ] {
        assert!(
            split_lf_lines(malformed_frame, "cr").is_err(),
            "expected malformed LF frame {malformed_frame:?} to be rejected"
        );
    }

    // Deliberate valid empty-line and multi-line LF-framed payloads must parse to exact lines
    // and reconstruct byte-for-byte.
    let valid_frames: &[(&str, &[&str])] = &[
        ("", &[]),
        ("\n", &[""]),
        ("\n\n", &["", ""]),
        ("alpha\n", &["alpha"]),
        ("alpha\n\nbeta\n", &["alpha", "", "beta"]),
        ("\nalpha\nbeta\n\n", &["", "alpha", "beta", ""]),
    ];
    for &(payload, expected) in valid_frames {
        let parsed = split_lf_lines(payload, "cr").map_err(|err| err.to_string())?;
        assert_eq!(parsed.as_slice(), expected);
        let reconstructed = if parsed.is_empty() {
            String::new()
        } else {
            format!("{}\n", parsed.join("\n"))
        };
        assert_eq!(reconstructed, payload);
    }

    for _ in 0..config.iterations {
        let val = rng.next_u64();
        let decimal = val.to_string();
        assert_eq!(
            parse_canonical_u64(&decimal, "test").map_err(|err| err.to_string())?,
            val
        );

        // Generated structured invalid decimals derived from `val`.
        let leading_zero = format!("0{decimal}");
        assert!(parse_canonical_u64(&leading_zero, "leading-zero").is_err());
        let plus_prefixed = format!("+{decimal}");
        assert!(parse_canonical_u64(&plus_prefixed, "plus-prefix").is_err());
        let overflowed = format!("{}0{}", u64::MAX, val % 10);
        assert!(parse_canonical_u64(&overflowed, "overflow").is_err());

        let gen_num = (rng.next_u64() % 99_999_999).saturating_add(1);
        let suffix = format!("{gen_num:08}");
        assert_eq!(
            parse_generation_suffix(&suffix).map_err(|err| err.to_string())?,
            gen_num
        );

        // Generated valid multi-line (with deliberate empty lines) and structured invalid
        // (CR-injected and missing-final-LF) framed strings.
        let line_count = 1 + rng.next_usize(6);
        let mut expected_lines = Vec::with_capacity(line_count);
        for _ in 0..line_count {
            if rng.next_usize(3) == 0 {
                expected_lines.push(String::new());
            } else {
                let seg_len = 1 + rng.next_usize(16);
                let mut line = String::with_capacity(seg_len);
                for _ in 0..seg_len {
                    let ch = char::from(b'a' + u8::try_from(rng.next_usize(26)).unwrap_or(0));
                    line.push(ch);
                }
                expected_lines.push(line);
            }
        }
        let valid_framed = format!("{}\n", expected_lines.join("\n"));
        let parsed_lines = split_lf_lines(&valid_framed, "cr").map_err(|err| err.to_string())?;
        let expected_refs: Vec<&str> = expected_lines.iter().map(String::as_str).collect();
        assert_eq!(parsed_lines, expected_refs);
        assert_eq!(format!("{}\n", parsed_lines.join("\n")), valid_framed);

        let cr_framed = format!("{}\r\n", expected_lines.join("\n"));
        assert!(split_lf_lines(&cr_framed, "cr").is_err());
        let mut unterminated = expected_lines.join("\n");
        if unterminated.is_empty() || unterminated.ends_with('\n') {
            unterminated.push('x');
        }
        assert!(split_lf_lines(&unterminated, "cr").is_err());

        let len = rng.next_usize(256);
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push(rng.next_u8());
        }
        let text = String::from_utf8_lossy(&bytes);

        if let Ok(parsed) = parse_canonical_u64(&text, "fuzz") {
            assert_eq!(parsed.to_string(), text.as_ref());
        }
        if let Ok(lines) = split_lf_lines(&text, "cr") {
            assert!(!text.contains('\r'));
            if !text.is_empty() {
                assert!(text.ends_with('\n'));
            }
            let reconstructed = if lines.is_empty() {
                String::new()
            } else {
                format!("{}\n", lines.join("\n"))
            };
            assert_eq!(reconstructed, text.as_ref());
        }
        if validate_confined_file_name(&text).is_ok() {
            assert!(!text.is_empty());
            assert!(!text.contains('/'));
            assert!(!text.contains('\\'));
            assert!(!text.contains('\0'));
            assert_ne!(text.as_ref(), ".");
            assert_ne!(text.as_ref(), "..");
        }
        let _ = is_munio_orphan_temp_name(&text);
        let _ = parse_generation_suffix(&text);
    }
    Ok(())
}

#[test]
fn chunked_prefix_digest_preserves_prior_state_on_rejected_update() -> Result<(), LocalStoreError> {
    let mut digest = ChunkedPrefixDigest::with_max_full_bytes_for_test(5_000);
    let initial = vec![0x33u8; 4_200];
    digest.try_update(&initial)?;

    let expected_before = ChunkedPrefixDigest::try_from_bytes(&initial)?;
    assert_eq!(digest.total_len, 4_200);
    assert_eq!(digest.try_full_hash()?, expected_before.try_full_hash()?);
    #[cfg(unix)]
    {
        assert_eq!(digest.chunk_count(), 2);
        assert_eq!(
            digest.try_chunk_digest(0)?,
            expected_before.try_chunk_digest(0)?
        );
        assert_eq!(
            digest.try_chunk_digest(1)?,
            expected_before.try_chunk_digest(1)?
        );
    }

    // An update exceeding the configured ceiling must fail closed without mutating
    // `total_len`, `full_hasher`, `completed_chunks`, or `open_chunk`.
    let oversized = vec![0x77u8; 801];
    assert!(matches!(
        digest.try_update(&oversized),
        Err(LocalStoreError::Digest(DigestError::InputTooLong))
    ));
    assert_eq!(digest.total_len, 4_200);
    assert_eq!(digest.try_full_hash()?, expected_before.try_full_hash()?);
    #[cfg(unix)]
    {
        assert_eq!(digest.chunk_count(), 2);
        assert_eq!(
            digest.try_chunk_digest(0)?,
            expected_before.try_chunk_digest(0)?
        );
        assert_eq!(
            digest.try_chunk_digest(1)?,
            expected_before.try_chunk_digest(1)?
        );
    }

    // Subsequent in-bounds updates continue cleanly from the exact prior state.
    let tail = vec![0x99u8; 800];
    digest.try_update(&tail)?;
    let mut combined = initial;
    combined.extend_from_slice(&tail);
    let expected_after = ChunkedPrefixDigest::try_from_bytes(&combined)?;
    assert_eq!(digest.total_len, 5_000);
    assert_eq!(digest.try_full_hash()?, expected_after.try_full_hash()?);
    #[cfg(unix)]
    {
        assert_eq!(digest.chunk_count(), 2);
        assert_eq!(
            digest.try_chunk_digest(0)?,
            expected_after.try_chunk_digest(0)?
        );
        assert_eq!(
            digest.try_chunk_digest(1)?,
            expected_after.try_chunk_digest(1)?
        );
    }
    // Pin exact FIPS 180-4 SHA-256 max-message headroom minus the prefix domain tag length.
    assert_eq!(
        MAX_JOURNAL_FILE_BYTES.checked_add(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256.len() as u64),
        Some(u64::MAX / 8)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_store_creation_modes_are_owner_only_under_permissive_umask() -> Result<(), LocalStoreError>
{
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    const CHILD_ENV: &str = "MUNIO_TEST_PERMISSIVE_UMASK_CHILD";
    const TEST_NAME: &str =
        "staging::tests::unix_store_creation_modes_are_owner_only_under_permissive_umask";

    if std::env::var_os(CHILD_ENV).is_none() {
        let exe = std::env::current_exe()?;
        let output = Command::new("sh")
            .args([
                "-c",
                "umask 0000 && exec \"$1\" \"$2\" --exact --nocapture",
                "sh",
            ])
            .arg(&exe)
            .arg(TEST_NAME)
            .env(CHILD_ENV, "1")
            .output()?;
        assert!(
            output.status.success(),
            "permissive-umask child test failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }

    let mode_bits = |p: &Path| -> Result<u32, LocalStoreError> {
        Ok(fs::symlink_metadata(p)?.permissions().mode() & 0o777)
    };

    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let work = base.join(format!(
        "munio-umask-modes-{}-{}",
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work)?;

    // Control: verify that `umask 0000` is genuinely active in this subprocess so assertions
    // below cannot pass vacuously under a restrictive ambient umask.
    let control_dir = work.join("control-dir");
    fs::create_dir(&control_dir)?;
    let control_file = work.join("control-file");
    let _ = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&control_file)?;
    assert_eq!(mode_bits(&control_dir)?, 0o777);
    assert_eq!(mode_bits(&control_file)?, 0o666);

    // 1. Fresh nested `LocalStagingStore`: newly created dirs are `0o700`, files are `0o600`.
    let staging_parent = work.join("staging-parent");
    let staging_root = staging_parent.join("store");
    let staging = LocalStagingStore::open(&staging_root)?;
    let staged_path = staging.write_atomic("payload.bin", b"secret-staging-data")?;
    assert_eq!(mode_bits(&staging_parent)?, UNIX_STORE_DIR_MODE);
    assert_eq!(mode_bits(&staging_root)?, UNIX_STORE_DIR_MODE);
    assert_eq!(
        mode_bits(&staging_root.join(".munio.lock"))?,
        UNIX_STORE_FILE_MODE
    );
    assert_eq!(
        mode_bits(&staging_root.join(STORE_KIND_FILE))?,
        UNIX_STORE_FILE_MODE
    );
    assert_eq!(mode_bits(&staged_path)?, UNIX_STORE_FILE_MODE);

    // 2. Pre-existing group/world-accessible store root (`0o777`) fails closed without ever
    //    calling `chmod`, while a pre-existing owner-only (`0o700`) root opens cleanly and
    //    creates internal files at `0o600`.
    let preexisting_wide = work.join("preexisting-wide-root");
    fs::create_dir(&preexisting_wide)?;
    assert_eq!(mode_bits(&preexisting_wide)?, 0o777);
    assert!(matches!(
        LocalStagingStore::open(&preexisting_wide),
        Err(LocalStoreError::PermissionDenied(
            "store directory must not be group- or world-accessible"
        ))
    ));
    assert_eq!(mode_bits(&preexisting_wide)?, 0o777);

    let preexisting_root = work.join("preexisting-root");
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .mode(UNIX_STORE_DIR_MODE)
            .create(&preexisting_root)?;
    }
    assert_eq!(mode_bits(&preexisting_root)?, UNIX_STORE_DIR_MODE);
    let pre_staging = LocalStagingStore::open(&preexisting_root)?;
    let pre_file = pre_staging.write_atomic("artifact.bin", b"ok")?;
    assert_eq!(mode_bits(&preexisting_root)?, UNIX_STORE_DIR_MODE);
    assert_eq!(
        mode_bits(&preexisting_root.join(".munio.lock"))?,
        UNIX_STORE_FILE_MODE
    );
    assert_eq!(
        mode_bits(&preexisting_root.join(STORE_KIND_FILE))?,
        UNIX_STORE_FILE_MODE
    );
    assert_eq!(mode_bits(&pre_file)?, UNIX_STORE_FILE_MODE);

    // 3. Fresh nested `ExclusiveDirLock::acquire`: newly created dirs are `0o700`, lock is `0o600`.
    let lock_parent = work.join("lock-parent");
    let lock_dir = lock_parent.join("locked");
    let lock = ExclusiveDirLock::acquire(&lock_dir)?;
    assert_eq!(mode_bits(&lock_parent)?, UNIX_STORE_DIR_MODE);
    assert_eq!(mode_bits(&lock_dir)?, UNIX_STORE_DIR_MODE);
    assert_eq!(
        mode_bits(&lock_dir.join(".munio.lock"))?,
        UNIX_STORE_FILE_MODE
    );
    drop(lock);

    // 4. Fresh `LocalFloorStore`: root + `floors/` are `0o700`; lock, marker, journals,
    //    per-tenant floor file, generation archive, generation metadata, and torn-tail
    //    quarantine files are all `0o600`.
    let floor_root = work.join("floor-parent").join("floors-store");
    let mut floor_store = crate::LocalFloorStore::open(&floor_root)?;
    let tenant_id = munio_contracts::ids::TenantId::parse("11111111-2222-3333-4444-555555555501")
        .map_err(|_| LocalStoreError::InvalidInput("tenant"))?;
    let mk_advance = |seq: u64, byte: u8| {
        let d = munio_contracts::digest::Sha512Digest::from_bytes([byte; 64]);
        let pending = munio_contracts::ports::PendingAdvance {
            tenant_id: tenant_id.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: seq,
            checkpoint_digest: d,
        };
        let ack = munio_contracts::ports::AnchorAckState::AssertedVerified(
            munio_contracts::ports::AnchorAckRecord {
                tenant_id: tenant_id.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: seq,
                checkpoint_digest: d,
            },
        );
        let cp = munio_contracts::ports::FloorCheckpoint {
            tenant_id: tenant_id.clone(),
            epoch: seq,
            state_digest: d,
        };
        (pending, ack, cp)
    };
    let (p1, ack1, cp1) = mk_advance(1, 0x11);
    let (p2, ack2, cp2) = mk_advance(2, 0x22);
    let (p3, _ack3, _cp3) = mk_advance(3, 0x33);
    floor_store.record_pending_intent(&p1)?;
    floor_store.commit_anchored_advance(&p1, &ack1, cp1, None)?;
    floor_store.record_pending_intent(&p2)?;
    floor_store.commit_anchored_advance(&p2, &ack2, cp2, None)?;
    floor_store.record_pending_intent(&p3)?;
    let _ = floor_store.compact_floor_journal()?;
    drop(floor_store);

    // Append a torn tail to `floors.journal` and repair it to exercise quarantine file mode.
    {
        let mut jf = OpenOptions::new()
            .append(true)
            .open(floor_root.join("floors.journal"))?;
        jf.write_all(b"partial-unterminated-tail")?;
    }
    let repair = crate::LocalFloorStore::repair_torn_journal_tail(&floor_root)?;
    assert!(
        repair
            .floors_torn_bytes
            .as_ref()
            .is_some_and(|b| !b.is_empty())
    );

    assert_eq!(mode_bits(&floor_root)?, UNIX_STORE_DIR_MODE);
    assert_eq!(mode_bits(&floor_root.join("floors"))?, UNIX_STORE_DIR_MODE);
    let mut saw_floor_archive = false;
    let mut saw_floor_quarantine = false;
    for entry in fs::read_dir(&floor_root)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if entry.file_type()?.is_dir() {
            assert_eq!(mode_bits(&path)?, UNIX_STORE_DIR_MODE, "dir {name_str}");
        } else {
            assert_eq!(mode_bits(&path)?, UNIX_STORE_FILE_MODE, "file {name_str}");
            if name_str.starts_with("floors.journal.gen.") {
                saw_floor_archive = true;
            }
            if name_str.starts_with("floors.journal.torn.") {
                saw_floor_quarantine = true;
            }
        }
    }
    assert!(saw_floor_archive);
    assert!(saw_floor_quarantine);
    for entry in fs::read_dir(floor_root.join("floors"))? {
        let entry = entry?;
        assert_eq!(mode_bits(&entry.path())?, UNIX_STORE_FILE_MODE);
    }

    // 5. Fresh `DurableReceiptJournal`: root is `0o700`; lock, marker, journal, sealed index,
    //    generation metadata, and generation archive files are all `0o600`.
    let receipt_root = work.join("receipt-parent").join("receipts-store");
    let mut journal = crate::DurableReceiptJournal::open(&receipt_root)?;
    let rid = munio_contracts::ports::ReceiptId::parse("rcpt-mode-check-01")
        .map_err(|_| LocalStoreError::InvalidInput("receipt id"))?;
    let rec = munio_contracts::ports::ReceiptRecord::new(
        rid,
        tenant_id,
        1,
        munio_contracts::digest::Sha512Digest::from_bytes([0x44; 64]),
    );
    let _ = munio_contracts::ports::DurableReceiptStore::append_idempotent(&mut journal, rec)?;
    let _ = journal.rotate_journal()?;
    drop(journal);

    assert_eq!(mode_bits(&receipt_root)?, UNIX_STORE_DIR_MODE);
    let mut saw_receipt_archive = false;
    for entry in fs::read_dir(&receipt_root)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        assert_eq!(mode_bits(&path)?, UNIX_STORE_FILE_MODE, "file {name_str}");
        if name_str.starts_with("receipts.journal.gen.") {
            saw_receipt_archive = true;
        }
    }
    assert!(saw_receipt_archive);

    let _ = fs::remove_dir_all(&work);
    Ok(())
}

#[test]
fn pinned_dir_sync_uses_pinned_handle_and_handles_post_pin_replacement()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let work = base.join(format!(
        "munio-pinned-sync-{}-{}",
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work)?;

    // 1. After pinning a directory identity, replacing the path on disk with a regular file or
    //    symlink causes `capture_dir_identity` to fail closed, while `sync_dir_identity` still
    //    flushes the originally pinned directory descriptor directly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let dir = work.join("pinned-target");
        let displaced = work.join("displaced-target");
        test_create_dir_all_owner_only(&dir)?;
        let dir_id = capture_dir_identity(&dir)?;

        fs::rename(&dir, &displaced)?;
        fs::write(&dir, b"replacement-regular-file")?;
        assert!(matches!(
            capture_dir_identity(&dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        fault_injection::reset_counts();
        sync_dir_identity(&dir, &dir_id)?;
        assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);

        fs::remove_file(&dir)?;
        symlink(&displaced, &dir)?;
        assert!(matches!(
            capture_dir_identity(&dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        fault_injection::reset_counts();
        sync_dir_identity(&dir, &dir_id)?;
        assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);

        // Production helpers with a pinned identity fail closed when the path was replaced.
        assert!(matches!(
            reclaim_orphan_init_artifacts_verified(&dir, &dir_id),
            Err(LocalStoreError::InvalidInput(_))
        ));
    }

    // 2. Production operations after pinning (`ensure_confined_subdir_durable`,
    //    `open_or_create_lock_file`, `reclaim_orphan_init_artifacts_verified`,
    //    `ensure_store_kind`, and `LocalStagingStore::write_atomic`) flush strictly through
    //    pinned handles (`pinned_dir_sync_successes > 0`).
    let root = work.join("store-root");
    test_create_dir_all_owner_only(&root)?;
    let root_id = capture_dir_identity(&root)?;

    fault_injection::reset_counts();
    let lock = ExclusiveDirLock::acquire_in_existing_dir(&root, &root_id)?;
    assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
    #[cfg(not(unix))]
    assert_eq!(fault_injection::path_dir_sync_successes(), 0);

    fs::write(root.join(".tmp.nofollow-probe-target.42.1"), b"")?;
    fault_injection::reset_counts();
    assert_eq!(
        reclaim_orphan_init_artifacts_verified(&root, &root_id)?,
        ReclaimOutcome {
            reclaimed: 1,
            completed: true,
        }
    );
    assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
    #[cfg(not(unix))]
    assert_eq!(fault_injection::path_dir_sync_successes(), 0);

    fault_injection::reset_counts();
    ensure_store_kind(&root, &root_id, STAGING_STORE_KIND, &[])?;
    assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
    #[cfg(not(unix))]
    assert_eq!(fault_injection::path_dir_sync_successes(), 0);

    fault_injection::reset_counts();
    let _sub_id = ensure_confined_subdir_durable(&root, &root_id, "sub")?;
    assert_eq!(fault_injection::pinned_dir_sync_successes(), 2);
    #[cfg(not(unix))]
    assert_eq!(fault_injection::path_dir_sync_successes(), 0);

    // Idempotent reopen of existing subdir syncs only the subdir handle (not parent again).
    fault_injection::reset_counts();
    let _sub_id2 = ensure_confined_subdir_durable(&root, &root_id, "sub")?;
    assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
    #[cfg(not(unix))]
    assert_eq!(fault_injection::path_dir_sync_successes(), 0);
    drop(lock);

    // Steady-state staging writes use pinned handle syncs exclusively.
    let staging_dir = work.join("staging-steady");
    let staging = LocalStagingStore::open(&staging_dir)?;
    fault_injection::reset_counts();
    let _ = staging.write_atomic("item.bin", b"hello")?;
    assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
    #[cfg(not(unix))]
    assert_eq!(fault_injection::path_dir_sync_successes(), 0);

    let _ = fs::remove_dir_all(&work);
    Ok(())
}

#[test]
fn cross_platform_ancestor_rollback_and_lock_error_helpers_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let work = staging_test_dir("cross-platform-helpers");
    fs::create_dir_all(&work)?;

    // 1. Windows `has_non_directory_ancestor` and `has_non_directory_ancestor_with`
    //    distinguish real directories, regular-file ancestors, NotFound parent traversal,
    //    propagated non-NotFound errors, and empty relative parents.
    #[cfg(windows)]
    {
        let regular_ancestor = work.join("file-ancestor");
        fs::write(&regular_ancestor, b"not-a-dir")?;
        assert!(has_non_directory_ancestor(&regular_ancestor.join("leaf"))?);
        assert!(!has_non_directory_ancestor(&work.join("leaf"))?);

        let nested = Path::new("root").join("missing").join("leaf");
        assert!(has_non_directory_ancestor_with(&nested, |p| {
            assert!(!p.as_os_str().is_empty());
            if p == Path::new("root").join("missing") {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            } else if p == Path::new("root") {
                Ok(false)
            } else {
                Ok(true)
            }
        })?);
        assert!(matches!(
            has_non_directory_ancestor_with(&nested, |p| {
                assert!(!p.as_os_str().is_empty());
                if p == Path::new("root").join("missing") {
                    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
                } else {
                    Ok(false)
                }
            }),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied
        ));
        assert!(!has_non_directory_ancestor_with(Path::new("leaf"), |p| {
            assert!(!p.as_os_str().is_empty(), "empty parent must stop loop");
            Ok(false)
        })?);
    }

    // 2. `rollback_partial_append` rolls back directly on the retained file handle without
    //    reopening the path (closing any replacement TOCTOU window).
    let journal = work.join("partial.jsonl");
    fs::write(&journal, b"good\n")?;
    let mut write_seek_handle = OpenOptions::new().write(true).open(&journal)?;
    write_seek_handle.seek(SeekFrom::End(0))?;
    write_seek_handle.write_all(b"partial-tail")?;
    rollback_partial_append(&write_seek_handle, 5)?;
    drop(write_seek_handle);
    assert_eq!(fs::read(&journal)?, b"good\n");

    // Replacement-race regression: replacing the path before rollback must leave the
    // replacement intact while truncating only the original retained handle.
    #[cfg(unix)]
    {
        let race_path = work.join("race.jsonl");
        fs::write(&race_path, b"orig\n")?;
        let mut orig_reader = File::open(&race_path)?;
        let mut orig_writer = OpenOptions::new().write(true).open(&race_path)?;
        orig_writer.seek(SeekFrom::End(0))?;
        orig_writer.write_all(b"partial-race-tail")?;

        let replacement = work.join("race.replacement");
        fs::write(&replacement, b"replacement-must-stay-intact\n")?;
        fs::rename(&replacement, &race_path)?;

        rollback_partial_append(&orig_writer, 5)?;
        drop(orig_writer);
        assert_eq!(fs::read(&race_path)?, b"replacement-must-stay-intact\n");
        let mut orig_after = Vec::new();
        orig_reader.read_to_end(&mut orig_after)?;
        assert_eq!(orig_after, b"orig\n");
    }

    #[cfg(not(unix))]
    {
        // Non-Unix `open_append_handle` + `handle_lock_create_error` contracts.
        let fresh_journal = work.join("fresh.jsonl");
        let mut created = open_append_handle(&fresh_journal, true, true)?;
        created.write_all(b"first\n")?;
        drop(created);
        assert_eq!(fs::read(&fresh_journal)?, b"first\n");
        assert!(matches!(
            open_append_handle(&fresh_journal, true, true),
            Err(LocalStoreError::Io(err)) if err.kind() == std::io::ErrorKind::AlreadyExists
        ));

        let mut appended = open_append_handle(&fresh_journal, false, true)?;
        appended.write_all(b"second\n")?;
        drop(appended);
        assert_eq!(fs::read(&fresh_journal)?, b"first\nsecond\n");

        // Windows append handle exclusivity regression: `FILE_SHARE_READ` permits concurrent
        // readers while blocking competing writers and delete/rename replacement during append
        // and rollback.
        #[cfg(windows)]
        {
            let excl_path = work.join("win-excl.jsonl");
            fs::write(&excl_path, b"orig\n")?;

            // Retained read-only handle coexists with `open_append_handle`.
            let mut reader = File::open(&excl_path)?;
            let mut writer = open_append_handle(&excl_path, false, true)?;

            // Competing writer and delete/rename replacement fail while append handle is open.
            assert!(OpenOptions::new().write(true).open(&excl_path).is_err());
            let replacement = work.join("win-excl.replacement");
            fs::write(&replacement, b"blocked\n")?;
            assert!(fs::rename(&replacement, &excl_path).is_err());
            let _ = fs::remove_file(&replacement);

            writer.write_all(b"partial-tail")?;
            rollback_partial_append(&writer, 5)?;
            drop(writer);
            let mut after_rollback = Vec::new();
            reader.read_to_end(&mut after_rollback)?;
            assert_eq!(after_rollback, b"orig\n");
            drop(reader);

            // A pre-existing competing writer blocks `open_append_handle`.
            let held_writer = OpenOptions::new().write(true).open(&excl_path)?;
            assert!(matches!(
                open_append_handle(&excl_path, false, true),
                Err(LocalStoreError::Io(_))
            ));
            drop(held_writer);
        }

        // 3. `handle_lock_create_error` reopens on AlreadyExists, rejects non-regular lock
        //    paths on PermissionDenied, and preserves non-PermissionDenied IO errors even when
        //    the path is a directory.
        let existing_lock = work.join("existing.lock");
        fs::write(&existing_lock, b"")?;
        let reopened = handle_lock_create_error(
            &existing_lock,
            std::io::Error::from(std::io::ErrorKind::AlreadyExists),
        )?;
        drop(reopened);

        let dir_lock = work.join("dir-as-lock");
        fs::create_dir(&dir_lock)?;
        assert!(matches!(
            handle_lock_create_error(
                &dir_lock,
                std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            ),
            Err(LocalStoreError::InvalidInput("path must be a regular file"))
        ));
        assert!(matches!(
            handle_lock_create_error(
                &existing_lock,
                std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            ),
            Err(LocalStoreError::Io(err)) if err.kind() == std::io::ErrorKind::PermissionDenied
        ));
        assert!(matches!(
            handle_lock_create_error(
                &dir_lock,
                std::io::Error::from(std::io::ErrorKind::NotFound),
            ),
            Err(LocalStoreError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound
        ));
    }

    let _ = fs::remove_dir_all(&work);
    Ok(())
}

fn write_restricted_test_file(path: &Path, bytes: &[u8]) -> Result<(), LocalStoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let mut file = test_apply_owner_only_file_mode(&mut opts).open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

#[test]
fn refuses_management_store_inside_or_nested_under_trust_anchor_directory()
-> Result<(), LocalStoreError> {
    let base_root = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let base = base_root.join(format!(
        "munio-anchor-isolation-{}-{}",
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    test_create_dir_all_owner_only(&base)?;
    let anchor_root = base.join("anchor");
    test_create_dir_all_owner_only(&anchor_root)?;
    write_restricted_test_file(
        &anchor_root.join(TRUST_ANCHOR_KIND_FILE),
        TEST_TRUST_ANCHOR_KIND_VALUE.as_bytes(),
    )?;

    // Direct overlap with an isolated trust-anchor root fails closed without creating lock or
    // store-kind markers.
    assert!(matches!(
        open_and_initialize_store_root(&anchor_root, FLOOR_STORE_KIND, &[]),
        Err(LocalStoreError::StoreKindMismatch {
            expected,
            ref found,
        }) if expected == FLOOR_STORE_KIND && found.contains(TRUST_ANCHOR_KIND_FILE)
    ));
    assert!(!anchor_root.join(".munio.lock").exists());
    assert!(!anchor_root.join(STORE_KIND_FILE).exists());

    // Nested subdirectory (non-existent and existing) beneath an isolated trust-anchor root
    // also fails closed without creating the nested directory.
    let nested_new = anchor_root.join("nested").join("floors");
    assert!(matches!(
        open_and_initialize_store_root(&nested_new, FLOOR_STORE_KIND, &[]),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    assert!(!anchor_root.join("nested").exists());

    let nested_existing = anchor_root.join("existing-sub");
    test_create_dir_all_owner_only(&nested_existing)?;
    assert!(matches!(
        open_and_initialize_store_root(&nested_existing, STAGING_STORE_KIND, &[]),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    assert!(!nested_existing.join(".munio.lock").exists());
    assert!(!nested_existing.join(STORE_KIND_FILE).exists());

    // A non-existent directory path routed through a symlink aliasing a subdirectory of a
    // trust-anchor root must fail closed BEFORE creating any intermediate directories inside
    // the trust-anchor tree.
    #[cfg(unix)]
    {
        let aliased_sub = base.join("aliased-anchor-sub");
        std::os::unix::fs::symlink(&nested_existing, &aliased_sub)?;
        let escaped_new = aliased_sub.join("created-before-check").join("floors");
        assert!(matches!(
            open_and_initialize_store_root(&escaped_new, FLOOR_STORE_KIND, &[]),
            Err(LocalStoreError::StoreKindMismatch { .. })
        ));
        assert!(!nested_existing.join("created-before-check").exists());
    }

    // Even an already-initialized local store refuses locked access or repair if a trust
    // anchor marker appears in an ancestor directory.
    let isolated_parent = base.join("later-overlapped");
    test_create_dir_all_owner_only(&isolated_parent)?;
    let existing_store = isolated_parent.join("store");
    let (root_id, lock) = open_and_initialize_store_root(&existing_store, FLOOR_STORE_KIND, &[])?;
    drop(lock);
    write_restricted_test_file(
        &isolated_parent.join(TRUST_ANCHOR_KIND_FILE),
        TEST_TRUST_ANCHOR_KIND_VALUE.as_bytes(),
    )?;
    assert!(matches!(
        lock_existing_store_shared(&existing_store, FLOOR_STORE_KIND, &root_id),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    assert!(matches!(
        lock_existing_store_exclusive(&existing_store, FLOOR_STORE_KIND, &root_id),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    assert!(matches!(
        prepare_existing_store_for_repair(&existing_store, FLOOR_STORE_KIND),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn ancestor_marker_error_classification_and_fd_walk_fail_closed() -> Result<(), LocalStoreError> {
    use std::error::Error as _;

    // PermissionDenied error display & source contract.
    let perm_err = LocalStoreError::PermissionDenied("ancestor blocked");
    assert!(perm_err.to_string().contains("ancestor blocked"));
    assert!(perm_err.source().is_none());

    // Cross-platform IO error classification distinguishes absence, permission denial, and
    // generic IO failures.
    assert!(
        classify_ancestor_io_error(std::io::Error::from(std::io::ErrorKind::NotFound)).is_none()
    );
    assert!(
        classify_ancestor_io_error(std::io::Error::from(std::io::ErrorKind::NotADirectory))
            .is_none()
    );
    assert!(matches!(
        classify_ancestor_io_error(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        Some(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        classify_ancestor_io_error(std::io::Error::from(std::io::ErrorKind::Other)),
        Some(LocalStoreError::Io(_))
    ));

    #[cfg(unix)]
    {
        let walk_flags = ancestor_walk_open_flags();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(
            walk_flags,
            rustix::fs::OFlags::PATH
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC
        );
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos"
        ))]
        assert_eq!(
            walk_flags,
            rustix::fs::OFlags::from_bits_retain(APPLE_O_EXEC_FLAG)
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC
        );
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos"
        )))]
        assert_eq!(
            walk_flags,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC
        );
        let preflight_flags = ancestor_preflight_open_flags();
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
        assert_eq!(
            preflight_flags,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC
        );
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos"
        ))]
        assert_eq!(
            preflight_flags,
            rustix::fs::OFlags::from_bits_retain(APPLE_O_EXEC_FLAG)
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC
        );
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos"
        )))]
        assert_eq!(
            preflight_flags,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC
        );
        assert!(!preflight_flags.contains(rustix::fs::OFlags::NOFOLLOW));

        // Marker classification distinguishes validated owner-only trust-anchor markers from
        // untrusted / planted / symlink / group-or-world-accessible markers, while ignoring
        // unrelated decoy markers in shared sticky or world-writable strict ancestors (such as
        // `/tmp` at `0o1777`).
        let valid_meta = UnixAncestorMarkerMeta {
            marker_is_regular: true,
            marker_mode: 0o600,
            marker_uid: 1000,
            marker_nlink: 1,
            ancestor_mode: 0o700,
            ancestor_uid: 1000,
            effective_uid: 1000,
            ancestor_depth: 1,
        };
        assert!(matches!(
            classify_unix_trust_anchor_marker(valid_meta, FLOOR_STORE_KIND),
            Some(LocalStoreError::StoreKindMismatch {
                expected,
                ref found,
            }) if expected == FLOOR_STORE_KIND && found.contains(TRUST_ANCHOR_KIND_FILE)
        ));
        for untrusted in [
            classify_unix_trust_anchor_marker(
                UnixAncestorMarkerMeta {
                    marker_is_regular: false,
                    ..valid_meta
                },
                FLOOR_STORE_KIND,
            ),
            classify_unix_trust_anchor_marker(
                UnixAncestorMarkerMeta {
                    marker_mode: 0o644,
                    ..valid_meta
                },
                FLOOR_STORE_KIND,
            ),
            classify_unix_trust_anchor_marker(
                UnixAncestorMarkerMeta {
                    marker_uid: 2000,
                    ..valid_meta
                },
                FLOOR_STORE_KIND,
            ),
            classify_unix_trust_anchor_marker(
                UnixAncestorMarkerMeta {
                    marker_nlink: 2,
                    ..valid_meta
                },
                FLOOR_STORE_KIND,
            ),
            classify_unix_trust_anchor_marker(
                UnixAncestorMarkerMeta {
                    ancestor_mode: 0o755,
                    ..valid_meta
                },
                FLOOR_STORE_KIND,
            ),
            classify_unix_trust_anchor_marker(
                UnixAncestorMarkerMeta {
                    ancestor_uid: 2000,
                    ..valid_meta
                },
                FLOOR_STORE_KIND,
            ),
            // A marker directly in the target store root itself (`ancestor_depth = 0`)
            // MUST still fail closed even if the directory is sticky, group-writable, or
            // world-writable.
            classify_unix_trust_anchor_marker(
                UnixAncestorMarkerMeta {
                    ancestor_mode: 0o1777,
                    ancestor_uid: 0,
                    marker_uid: 2000,
                    ancestor_depth: 0,
                    ..valid_meta
                },
                FLOOR_STORE_KIND,
            ),
            classify_unix_trust_anchor_marker(
                UnixAncestorMarkerMeta {
                    ancestor_mode: 0o2775,
                    ancestor_uid: 0,
                    marker_uid: 2000,
                    ancestor_depth: 0,
                    ..valid_meta
                },
                FLOOR_STORE_KIND,
            ),
        ] {
            assert!(matches!(
                untrusted,
                Some(LocalStoreError::PermissionDenied(
                    "untrusted ancestor contains unvalidated trust-anchor marker"
                ))
            ));
        }
        // Shared sticky / group-writable / world-writable strict ancestors (e.g., root-owned
        // `/tmp` at 0o1777, setgid shared workspace at 0o2775, group-writable 0o0775 / 0o0770,
        // sticky group-shared 0o1770, or world-writable 0o777, at depth >= 1) cannot host a
        // valid owner-only anchor directory, so decoy markers planted there by another
        // principal are ignored.
        for shared_ancestor in [
            UnixAncestorMarkerMeta {
                ancestor_mode: 0o1777,
                ancestor_uid: 0,
                marker_uid: 2000,
                marker_mode: 0o644,
                ancestor_depth: 1,
                ..valid_meta
            },
            UnixAncestorMarkerMeta {
                ancestor_mode: 0o2775,
                ancestor_uid: 0,
                marker_uid: 2000,
                marker_mode: 0o664,
                ancestor_depth: 1,
                ..valid_meta
            },
            UnixAncestorMarkerMeta {
                ancestor_mode: 0o0775,
                ancestor_uid: 1000,
                marker_uid: 2000,
                marker_mode: 0o664,
                ancestor_depth: 1,
                ..valid_meta
            },
            UnixAncestorMarkerMeta {
                ancestor_mode: 0o0770,
                ancestor_uid: 1000,
                marker_uid: 2000,
                marker_mode: 0o660,
                ancestor_depth: 2,
                ..valid_meta
            },
            UnixAncestorMarkerMeta {
                ancestor_mode: 0o1770,
                ancestor_uid: 0,
                marker_uid: 2000,
                ancestor_depth: 2,
                ..valid_meta
            },
            UnixAncestorMarkerMeta {
                ancestor_mode: 0o777,
                ancestor_uid: 0,
                marker_uid: 2000,
                ancestor_depth: 3,
                ..valid_meta
            },
        ] {
            assert!(classify_unix_trust_anchor_marker(shared_ancestor, FLOOR_STORE_KIND).is_none());
            assert!(
                classify_unix_isolated_marker(
                    shared_ancestor,
                    FLOOR_STORE_KIND,
                    HIGH_WATER_KIND_FILE,
                    "high-water store",
                    "untrusted ancestor contains unvalidated high-water marker",
                )
                .is_none()
            );
        }
        // Markers owned by the effective UID MUST still fail closed at every depth, even if
        // the ancestor directory was temporarily loosened to group/world-writable or sticky
        // mode (`0o0770`, `0o0775`, `0o2775`, `0o1777`).
        for euid_owned_loosened in [
            UnixAncestorMarkerMeta {
                ancestor_mode: 0o0770,
                ancestor_uid: 1000,
                marker_uid: 1000,
                marker_mode: 0o600,
                ancestor_depth: 1,
                ..valid_meta
            },
            UnixAncestorMarkerMeta {
                ancestor_mode: 0o0775,
                ancestor_uid: 1000,
                marker_uid: 1000,
                marker_mode: 0o600,
                ancestor_depth: 2,
                ..valid_meta
            },
            UnixAncestorMarkerMeta {
                ancestor_mode: 0o2775,
                ancestor_uid: 1000,
                marker_uid: 1000,
                marker_mode: 0o600,
                ancestor_depth: 1,
                ..valid_meta
            },
            UnixAncestorMarkerMeta {
                ancestor_mode: 0o1777,
                ancestor_uid: 0,
                marker_uid: 1000,
                marker_mode: 0o600,
                ancestor_depth: 1,
                ..valid_meta
            },
        ] {
            assert!(matches!(
                classify_unix_trust_anchor_marker(euid_owned_loosened, FLOOR_STORE_KIND),
                Some(LocalStoreError::PermissionDenied(
                    "untrusted ancestor contains unvalidated trust-anchor marker"
                ))
            ));
            assert!(matches!(
                classify_unix_isolated_marker(
                    euid_owned_loosened,
                    FLOOR_STORE_KIND,
                    HIGH_WATER_KIND_FILE,
                    "high-water store",
                    "untrusted ancestor contains unvalidated high-water marker",
                ),
                Some(LocalStoreError::PermissionDenied(
                    "untrusted ancestor contains unvalidated high-water marker"
                ))
            ));
        }

        // Owner and owner-only mode validation for EVERY pinned store directory (newly
        // created and pre-existing alike).
        assert!(validate_unix_dir_owner_and_mode(1000, 1000, 0o40700).is_ok());
        assert!(matches!(
            validate_unix_dir_owner_and_mode(2000, 1000, 0o40700),
            Err(LocalStoreError::PermissionDenied(
                "store directory must be owned by the effective user"
            ))
        ));
        for wide_mode in [0o40755u32, 0o40770, 0o40750, 0o40705, 0o40701, 0o40777] {
            assert!(matches!(
                validate_unix_dir_owner_and_mode(1000, 1000, wide_mode),
                Err(LocalStoreError::PermissionDenied(
                    "store directory must not be group- or world-accessible"
                ))
            ));
        }

        assert!(classify_ancestor_probe_errno(rustix::io::Errno::NOENT, "ctx").is_none());
        assert!(classify_ancestor_probe_errno(rustix::io::Errno::NOTDIR, "ctx").is_none());
        assert!(matches!(
            classify_ancestor_probe_errno(rustix::io::Errno::ACCESS, "ctx"),
            Some(LocalStoreError::PermissionDenied("ctx"))
        ));
        assert!(matches!(
            classify_ancestor_probe_errno(rustix::io::Errno::PERM, "ctx"),
            Some(LocalStoreError::PermissionDenied("ctx"))
        ));
        assert!(matches!(
            classify_ancestor_probe_errno(rustix::io::Errno::IO, "ctx"),
            Some(LocalStoreError::Io(_))
        ));

        assert!(matches!(
            classify_ancestor_open_errno(rustix::io::Errno::ACCESS, "open-ctx"),
            LocalStoreError::PermissionDenied("open-ctx")
        ));
        assert!(matches!(
            classify_ancestor_open_errno(rustix::io::Errno::PERM, "open-ctx"),
            LocalStoreError::PermissionDenied("open-ctx")
        ));
        assert!(matches!(
            classify_ancestor_open_errno(rustix::io::Errno::IO, "open-ctx"),
            LocalStoreError::Io(_)
        ));

        // Descriptor-anchored walk enforces safety depth bound and distinguishes validated
        // owner-only anchor markers from untrusted planted markers directly from a pinned fd.
        let work = staging_test_dir("fd-ancestor-walk");
        let restricted_anchor = work.join("restricted-anchor");
        let nested = restricted_anchor.join("a").join("b");
        test_create_dir_all_owner_only(&nested)?;
        let dir_id = capture_dir_identity(&nested)?;
        ensure_no_trust_anchor_marker_from_fd(&*dir_id.pin, FLOOR_STORE_KIND, 0)?;
        assert!(matches!(
            ensure_no_trust_anchor_marker_from_fd_bounded(&*dir_id.pin, FLOOR_STORE_KIND, 0, 1,),
            Err(LocalStoreError::InvalidInput(
                "ancestor directory depth exceeds safety bound"
            ))
        ));

        write_restricted_test_file(
            &restricted_anchor.join(TRUST_ANCHOR_KIND_FILE),
            TEST_TRUST_ANCHOR_KIND_VALUE.as_bytes(),
        )?;
        assert!(matches!(
            ensure_no_trust_anchor_marker_from_fd(&*dir_id.pin, FLOOR_STORE_KIND, 0),
            Err(LocalStoreError::StoreKindMismatch {
                expected,
                ref found,
            }) if expected == FLOOR_STORE_KIND && found.contains(TRUST_ANCHOR_KIND_FILE)
        ));

        // A planted symlinked marker (under any umask) or a group/other-readable marker
        // (under non-0077 umask) in an ancestor fails closed distinctly with
        // `PermissionDenied` rather than `StoreKindMismatch`.
        {
            use std::os::unix::fs::{MetadataExt as _, symlink};
            let symlink_root = work.join("untrusted-symlink-root");
            let symlink_nested = symlink_root.join("child");
            test_create_dir_all_owner_only(&symlink_nested)?;
            let symlink_id = capture_dir_identity(&symlink_nested)?;
            symlink(
                restricted_anchor.join(TRUST_ANCHOR_KIND_FILE),
                symlink_root.join(TRUST_ANCHOR_KIND_FILE),
            )?;
            assert!(matches!(
                ensure_no_trust_anchor_marker_from_fd(&*symlink_id.pin, FLOOR_STORE_KIND, 0),
                Err(LocalStoreError::PermissionDenied(
                    "untrusted ancestor contains unvalidated trust-anchor marker"
                ))
            ));
            let symlink_new_store = symlink_nested.join("new-store");
            assert!(matches!(
                open_and_initialize_store_root(&symlink_new_store, FLOOR_STORE_KIND, &[]),
                Err(LocalStoreError::PermissionDenied(
                    "untrusted ancestor contains unvalidated trust-anchor marker"
                ))
            ));
            assert!(!symlink_new_store.exists());

            use std::os::unix::fs::DirBuilderExt as _;
            let untrusted_root = work.join("untrusted-root");
            let untrusted_nested = untrusted_root.join("child");
            fs::DirBuilder::new().mode(0o755).create(&untrusted_root)?;
            test_create_dir_all_owner_only(&untrusted_nested)?;
            let untrusted_id = capture_dir_identity(&untrusted_nested)?;
            let planted_marker = untrusted_root.join(TRUST_ANCHOR_KIND_FILE);
            fs::write(&planted_marker, TEST_TRUST_ANCHOR_KIND_VALUE.as_bytes())?;
            let untrusted_dir_mode = fs::symlink_metadata(&untrusted_root)?.mode();
            let planted_marker_mode = fs::symlink_metadata(&planted_marker)?.mode();
            if (untrusted_dir_mode & 0o077) != 0 || (planted_marker_mode & 0o077) != 0 {
                assert!(matches!(
                    ensure_no_trust_anchor_marker_from_fd(&*untrusted_id.pin, FLOOR_STORE_KIND, 0,),
                    Err(LocalStoreError::PermissionDenied(
                        "untrusted ancestor contains unvalidated trust-anchor marker"
                    ))
                ));
                let untrusted_new_store = untrusted_nested.join("new-store");
                assert!(matches!(
                    open_and_initialize_store_root(&untrusted_new_store, FLOOR_STORE_KIND, &[]),
                    Err(LocalStoreError::PermissionDenied(
                        "untrusted ancestor contains unvalidated trust-anchor marker"
                    ))
                ));
                assert!(!untrusted_new_store.exists());
            }

            // Shared group-writable (`0o2775` / `0o0775`) strict ancestor regression: when the
            // active umask permits group-write (such as `umask 0002`), a same-UID marker
            // planted in the shared strict ancestor MUST still fail closed (foreign-owned
            // shared-directory markers are exempted only when `marker_uid != effective_uid`,
            // as verified in the `classify_unix_isolated_marker` table above).
            let shared_2775_root = work.join("shared-2775-root");
            fs::DirBuilder::new()
                .mode(0o2775)
                .create(&shared_2775_root)?;
            fs::write(
                shared_2775_root.join(TRUST_ANCHOR_KIND_FILE),
                TEST_TRUST_ANCHOR_KIND_VALUE.as_bytes(),
            )?;
            fs::write(
                shared_2775_root.join(HIGH_WATER_KIND_FILE),
                TEST_HIGH_WATER_KIND_VALUE.as_bytes(),
            )?;
            let shared_mode = fs::symlink_metadata(&shared_2775_root)?.mode();
            if (shared_mode & 0o020) != 0 {
                let store_under_2775 = shared_2775_root.join("child").join("store");
                assert!(matches!(
                    open_and_initialize_store_root(&store_under_2775, FLOOR_STORE_KIND, &[]),
                    Err(LocalStoreError::PermissionDenied(
                        "untrusted ancestor contains unvalidated trust-anchor marker"
                    ))
                ));
                assert!(!store_under_2775.exists());
                assert!(matches!(
                    open_and_initialize_store_root(&shared_2775_root, FLOOR_STORE_KIND, &[]),
                    Err(LocalStoreError::PermissionDenied(_))
                ));
            }

            // Pre-existing group- or world-accessible store root directories (`0o777`,
            // `0o770`) MUST fail closed on capture, open/init, and repair rather than
            // pinning an over-permissive root.
            for (label, requested_mode) in [("wide-777", 0o777u32), ("wide-770", 0o770u32)] {
                let wide_root = work.join(label);
                fs::DirBuilder::new()
                    .mode(requested_mode)
                    .create(&wide_root)?;
                let actual_mode = fs::symlink_metadata(&wide_root)?.mode();
                if (actual_mode & 0o077) != 0 {
                    assert!(matches!(
                        capture_dir_identity(&wide_root),
                        Err(LocalStoreError::PermissionDenied(
                            "store directory must not be group- or world-accessible"
                        ))
                    ));
                    assert!(matches!(
                        open_and_initialize_store_root(&wide_root, FLOOR_STORE_KIND, &[]),
                        Err(LocalStoreError::PermissionDenied(
                            "store directory must not be group- or world-accessible"
                        ))
                    ));
                    assert!(matches!(
                        prepare_existing_store_for_repair(&wide_root, FLOOR_STORE_KIND),
                        Err(LocalStoreError::PermissionDenied(
                            "store directory must not be group- or world-accessible"
                        ))
                    ));
                }
            }
        }

        // Verify exact Unix open flags used for ancestor traversal and preflight.
        {
            use rustix::fs::OFlags;
            let walk_flags = ancestor_walk_open_flags();
            assert!(walk_flags.contains(OFlags::DIRECTORY));
            assert!(walk_flags.contains(OFlags::NOFOLLOW));
            assert!(walk_flags.contains(OFlags::CLOEXEC));
            let preflight_flags = ancestor_preflight_open_flags();
            assert!(preflight_flags.contains(OFlags::DIRECTORY));
            assert!(preflight_flags.contains(OFlags::CLOEXEC));
            assert!(!preflight_flags.contains(OFlags::NOFOLLOW));
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "emscripten",
                target_os = "fuchsia",
                target_os = "redox"
            ))]
            {
                assert!(walk_flags.contains(OFlags::PATH));
                assert!(preflight_flags.contains(OFlags::PATH));
            }
            #[cfg(target_vendor = "apple")]
            {
                let o_exec = OFlags::from_bits_retain(APPLE_O_EXEC_FLAG);
                assert!(walk_flags.contains(o_exec));
                assert!(preflight_flags.contains(o_exec));
            }
        }

        // Search-only (`0o711` and owner-search-only `0o300`) ancestor regression checks:
        // created via `DirBuilderExt::mode` with zero `chmod` calls.
        {
            use std::os::unix::fs::DirBuilderExt as _;
            let mode_711_parent = work.join("anc-711");
            fs::DirBuilder::new().mode(0o711).create(&mode_711_parent)?;
            let store_under_711 = mode_711_parent.join("store");
            let (id_711, lock_711) =
                open_and_initialize_store_root(&store_under_711, FLOOR_STORE_KIND, &[])?;
            drop(lock_711);
            let _ = lock_existing_store_shared(&store_under_711, FLOOR_STORE_KIND, &id_711)?;
            let _ = lock_existing_store_exclusive(&store_under_711, FLOOR_STORE_KIND, &id_711)?;
            let _ = prepare_existing_store_for_repair(&store_under_711, FLOOR_STORE_KIND)?;

            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_vendor = "apple"
            ))]
            {
                // Mode `0o300` (`-wx------`) denies read permission even to the effective UID,
                // proving search-only (`O_PATH` / Apple `O_SEARCH`) ancestor traversal succeeds
                // where `O_RDONLY` returns `EACCES`, while still detecting a trust-anchor
                // marker inside the search-only ancestor.
                let mode_300_parent = work.join("anc-300");
                fs::DirBuilder::new().mode(0o300).create(&mode_300_parent)?;
                let child_under_300 = mode_300_parent.join("child");
                test_create_dir_all_owner_only(&child_under_300)?;
                let child_id_300 = capture_dir_identity(&child_under_300)?;
                ensure_no_trust_anchor_marker_from_fd(&*child_id_300.pin, FLOOR_STORE_KIND, 0)?;
                let pending_store = child_under_300.join("pending-store");
                assert!(matches!(
                    create_and_pin_store_root_durable_with_hook(
                        &pending_store,
                        FLOOR_STORE_KIND,
                        |_, _| Err(LocalStoreError::InvalidInput("stop-before-create")),
                    ),
                    Err(LocalStoreError::InvalidInput("stop-before-create"))
                ));
                assert!(!pending_store.exists());

                // End-to-end creation, directory sync, re-open, and locking must succeed
                // beneath a search-only (`0o300`) ancestor (both nested and direct child),
                // skipping `fsync` only on the verified search-only ancestor.
                let (nested_300_id, nested_300_lock) =
                    open_and_initialize_store_root(&pending_store, FLOOR_STORE_KIND, &[])?;
                sync_pinned_store_root_and_ancestors(&pending_store, &nested_300_id, None)?;
                drop(nested_300_lock);
                let (reopen_300_id, reopen_300_lock) =
                    open_and_initialize_store_root(&pending_store, FLOOR_STORE_KIND, &[])?;
                assert_eq!(
                    (reopen_300_id.dev, reopen_300_id.ino),
                    (nested_300_id.dev, nested_300_id.ino)
                );
                drop(reopen_300_lock);
                // Creating a store directly inside a search-only (`0o300`) parent cannot
                // durably fsync the newly added directory entry in that parent, so
                // `open_and_initialize_store_root` MUST fail closed.
                let direct_under_300 = mode_300_parent.join("direct-store");
                assert!(matches!(
                    open_and_initialize_store_root(&direct_under_300, FLOOR_STORE_KIND, &[]),
                    Err(LocalStoreError::Io(ref io_err))
                        if io_err.kind() == std::io::ErrorKind::PermissionDenied
                ));
                // Non-searchable (`0o000`) directory and missing directory must still fail
                // closed on descriptor pinning.
                let mode_000_dir = work.join("anc-000");
                fs::DirBuilder::new().mode(0o000).create(&mode_000_dir)?;
                assert!(matches!(
                    capture_dir_identity(&mode_000_dir),
                    Err(LocalStoreError::Io(ref io_err))
                        if io_err.kind() == std::io::ErrorKind::PermissionDenied
                ));
                let _ = fs::remove_dir(&mode_000_dir);
                assert!(matches!(
                    capture_dir_identity(&work.join("missing-ancestor-sync")),
                    Err(LocalStoreError::StoreNotFound)
                ));
                let _ = fs::remove_dir_all(&pending_store);
                let _ = fs::remove_dir_all(&direct_under_300);

                // Marker confinement must hold across search-only ancestors.
                let marker_in_300 = mode_300_parent.join(TRUST_ANCHOR_KIND_FILE);
                {
                    use std::io::Write as _;
                    use std::os::unix::fs::OpenOptionsExt as _;
                    let mut f = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&marker_in_300)?;
                    f.write_all(TEST_TRUST_ANCHOR_KIND_VALUE.as_bytes())?;
                }
                assert!(matches!(
                    ensure_no_trust_anchor_marker_from_fd(
                        &*child_id_300.pin,
                        FLOOR_STORE_KIND,
                        0
                    ),
                    Err(LocalStoreError::StoreKindMismatch {
                        expected,
                        ref found,
                    }) if expected == FLOOR_STORE_KIND && found.contains(TRUST_ANCHOR_KIND_FILE)
                ));
                assert!(matches!(
                    create_and_pin_store_root_durable_with_hook(
                        &pending_store,
                        FLOOR_STORE_KIND,
                        |_, _| Err(LocalStoreError::InvalidInput("stop-before-create")),
                    ),
                    Err(LocalStoreError::StoreKindMismatch {
                        expected,
                        ref found,
                    }) if expected == FLOOR_STORE_KIND && found.contains(TRUST_ANCHOR_KIND_FILE)
                ));
                assert!(!pending_store.exists());
                let _ = fs::remove_file(&marker_in_300);
                let _ = fs::remove_dir_all(&child_under_300);
                let _ = fs::remove_dir(&mode_300_parent);
            }

            // Parent-directory traversal (`..`) paths must fail deterministically with
            // `InvalidInput` BEFORE lexical ancestor-marker inspection, even when the
            // traversed lexical prefix contains a trust-anchor marker.
            let anchor_with_marker = work.join("parent-dir-anchor");
            test_create_dir_all_owner_only(&anchor_with_marker)?;
            {
                use std::io::Write as _;
                use std::os::unix::fs::OpenOptionsExt as _;
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(anchor_with_marker.join(TRUST_ANCHOR_KIND_FILE))?;
                f.write_all(TEST_TRUST_ANCHOR_KIND_VALUE.as_bytes())?;
            }
            let parent_dir_escape = anchor_with_marker.join("..").join("sibling-store");
            assert!(matches!(
                create_and_pin_store_root_durable(&parent_dir_escape, FLOOR_STORE_KIND),
                Err(LocalStoreError::InvalidInput(msg)) if msg.contains("parent-directory")
            ));
            assert!(matches!(
                open_and_initialize_store_root(&parent_dir_escape, FLOOR_STORE_KIND, &[]),
                Err(LocalStoreError::InvalidInput(msg)) if msg.contains("parent-directory")
            ));
            assert!(!work.join("sibling-store").exists());
        }
        // High-water store markers (`.munio-highwater-kind`) must enforce the exact same
        // isolation boundary as trust-anchor markers across lexical walks, symlinked
        // ancestors, and pinned descriptor walks.
        let high_water_root = work.join("restricted-high-water");
        let high_water_nested = high_water_root.join("nested").join("child");
        test_create_dir_all_owner_only(&high_water_nested)?;
        write_restricted_test_file(
            &high_water_root.join(HIGH_WATER_KIND_FILE),
            TEST_HIGH_WATER_KIND_VALUE.as_bytes(),
        )?;
        let high_water_nested_id = capture_dir_identity(&high_water_nested)?;
        assert!(matches!(
            ensure_no_trust_anchor_marker_from_fd(&*high_water_nested_id.pin, FLOOR_STORE_KIND, 0),
            Err(LocalStoreError::StoreKindMismatch {
                expected,
                ref found,
            }) if expected == FLOOR_STORE_KIND && found.contains(HIGH_WATER_KIND_FILE)
        ));
        assert!(matches!(
            open_and_initialize_store_root(&high_water_root, STAGING_STORE_KIND, &[]),
            Err(LocalStoreError::StoreKindMismatch {
                expected,
                ref found,
            }) if expected == STAGING_STORE_KIND && found.contains(HIGH_WATER_KIND_FILE)
        ));
        assert!(matches!(
            open_and_initialize_store_root(
                &high_water_nested.join("sub-store"),
                FLOOR_STORE_KIND,
                &[],
            ),
            Err(LocalStoreError::StoreKindMismatch {
                expected,
                ref found,
            }) if expected == FLOOR_STORE_KIND && found.contains(HIGH_WATER_KIND_FILE)
        ));
        {
            use std::os::unix::fs::symlink;
            let via_symlink = work.join("link-to-high-water");
            symlink(&high_water_root, &via_symlink)?;
            assert!(matches!(
                open_and_initialize_store_root(
                    &via_symlink.join("through-link-store"),
                    STAGING_STORE_KIND,
                    &[],
                ),
                Err(LocalStoreError::StoreKindMismatch {
                    expected,
                    ref found,
                }) if expected == STAGING_STORE_KIND && found.contains(HIGH_WATER_KIND_FILE)
            ));

            // Handle-pinned `mkdirat` TOCTOU regression: swapping an intermediate component to
            // a symlink targeting a custody root right between ancestor validation and
            // `mkdirat` must fail closed before creating any subdirectory inside the custody
            // tree.
            let race_symlink_target = work.join("race-symlink").join("nested").join("store");
            let mut swapped_symlink = false;
            let symlink_race_res = create_and_pin_store_root_durable_with_hook(
                &race_symlink_target,
                FLOOR_STORE_KIND,
                |parent, comp| {
                    if !swapped_symlink && comp == std::ffi::OsStr::new("race-symlink") {
                        swapped_symlink = true;
                        symlink(&restricted_anchor, parent.join(comp))?;
                    }
                    Ok(())
                },
            );
            assert!(swapped_symlink);
            assert!(matches!(
                symlink_race_res,
                Err(LocalStoreError::InvalidInput(
                    "store root must be an existing directory"
                ))
            ));
            assert!(
                !restricted_anchor.join("nested").exists(),
                "handle-pinned mkdirat must never create directories inside a swapped symlink target"
            );

            // Handle-pinned `mkdirat` concurrent custody-dir regression: if an intermediate
            // component concurrently appears as a real trust-anchor directory right before
            // `mkdirat`, creation must fail closed with `StoreKindMismatch` before creating
            // any child directory inside it.
            let race_dir_target = work.join("race-custody").join("nested").join("store");
            let mut planted_custody_dir = false;
            let dir_race_res = create_and_pin_store_root_durable_with_hook(
                &race_dir_target,
                FLOOR_STORE_KIND,
                |parent, comp| {
                    if !planted_custody_dir && comp == std::ffi::OsStr::new("race-custody") {
                        planted_custody_dir = true;
                        let dir = parent.join(comp);
                        test_create_dir_all_owner_only(&dir)?;
                        write_restricted_test_file(
                            &dir.join(TRUST_ANCHOR_KIND_FILE),
                            TEST_TRUST_ANCHOR_KIND_VALUE.as_bytes(),
                        )?;
                    }
                    Ok(())
                },
            );
            assert!(planted_custody_dir);
            assert!(matches!(
                dir_race_res,
                Err(LocalStoreError::StoreKindMismatch {
                    expected,
                    ref found,
                }) if expected == FLOOR_STORE_KIND && found.contains(TRUST_ANCHOR_KIND_FILE)
            ));
            assert!(
                !work.join("race-custody").join("nested").exists(),
                "handle-pinned mkdirat must reject a concurrently created custody directory before descending"
            );

            // Direct boundary tests for no-follow errno matching, ancestor walk fallback
            // predicate, and portable pre-create marker preflight.
            assert!(is_expected_nofollow_errno(Some(62), 62, None));
            assert!(is_expected_nofollow_errno(Some(31), 62, Some(31)));
            assert!(!is_expected_nofollow_errno(Some(32), 62, Some(31)));
            assert!(!is_expected_nofollow_errno(Some(31), 62, None));
            assert!(!is_expected_nofollow_errno(None, 62, Some(31)));

            assert!(should_fallback_to_ancestor_walk_open(
                rustix::io::Errno::ACCESS,
                1,
                false
            ));
            assert!(!should_fallback_to_ancestor_walk_open(
                rustix::io::Errno::ACCESS,
                0,
                false
            ));
            assert!(!should_fallback_to_ancestor_walk_open(
                rustix::io::Errno::ACCESS,
                1,
                true
            ));
            assert!(!should_fallback_to_ancestor_walk_open(
                rustix::io::Errno::PERM,
                1,
                false
            ));

            // Direct error-path coverage for handle-pinned store root creation and helpers.
            assert!(matches!(
                create_and_pin_store_root_durable(Path::new(""), FLOOR_STORE_KIND),
                Err(LocalStoreError::StoreNotFound)
            ));
            let blocking_file = work.join("blocking-regular-file");
            write_restricted_test_file(&blocking_file, b"not-a-dir")?;
            // Non-directory at leaf itself fails closed with InvalidInput.
            assert!(matches!(
                create_and_pin_store_root_durable(&blocking_file, FLOOR_STORE_KIND),
                Err(LocalStoreError::InvalidInput(
                    "store root must be an existing directory"
                ))
            ));
            // Non-directory strict ancestor at depth 1 (pending_rev empty) and depth 2
            // (pending_rev non-empty) both fail closed with Io(NotADirectory).
            assert!(matches!(
                create_and_pin_store_root_durable(&blocking_file.join("leaf"), FLOOR_STORE_KIND),
                Err(LocalStoreError::Io(_))
            ));
            assert!(matches!(
                create_and_pin_store_root_durable(
                    &blocking_file.join("mid").join("leaf"),
                    FLOOR_STORE_KIND
                ),
                Err(LocalStoreError::Io(_))
            ));
            // Symlink at store root itself fails closed with InvalidInput.
            let root_symlink = work.join("root-symlink");
            symlink(&work, &root_symlink)?;
            assert!(matches!(
                create_and_pin_store_root_durable(&root_symlink, FLOOR_STORE_KIND),
                Err(LocalStoreError::InvalidInput(
                    "store root must be an existing directory"
                ))
            ));
            // pin_dir_identity_from_owned_fd rejects a non-directory file descriptor.
            let reg_fd: std::os::fd::OwnedFd = File::open(&blocking_file)?.into();
            assert!(matches!(
                pin_dir_identity_from_owned_fd(reg_fd),
                Err(LocalStoreError::InvalidInput(
                    "store root must be an existing directory"
                ))
            ));
            // map_pinned_child_open_errno maps non-symlink/non-dir errnos via ancestor classifier.
            assert!(matches!(
                map_pinned_child_open_errno(rustix::io::Errno::ACCESS),
                LocalStoreError::PermissionDenied(_)
            ));
            // sync_pinned_store_root_and_ancestors fails closed on identity mismatch.
            let dir_a = work.join("sync-dir-a");
            let dir_b = work.join("sync-dir-b");
            test_create_dir_all_owner_only(&dir_a)?;
            test_create_dir_all_owner_only(&dir_b)?;
            let id_a = create_and_pin_store_root_durable(&dir_a, FLOOR_STORE_KIND)?;
            assert!(matches!(
                sync_pinned_store_root_and_ancestors(&dir_b, &id_a, None),
                Err(LocalStoreError::StoreNotFound)
            ));

            // Direct error-classifier and bounded ancestor-walk coverage.
            assert!(
                classify_ancestor_io_error(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "missing",
                ))
                .is_none()
            );
            assert!(matches!(
                classify_ancestor_io_error(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied",
                )),
                Some(LocalStoreError::PermissionDenied(_))
            ));
            assert!(matches!(
                classify_ancestor_io_error(std::io::Error::other("io-fault")),
                Some(LocalStoreError::Io(_))
            ));
            assert!(matches!(
                classify_ancestor_probe_errno(rustix::io::Errno::ACCESS, "ctx"),
                Some(LocalStoreError::PermissionDenied("ctx"))
            ));
            assert!(matches!(
                classify_ancestor_probe_errno(rustix::io::Errno::IO, "ctx"),
                Some(LocalStoreError::Io(_))
            ));
            assert!(matches!(
                classify_ancestor_open_errno(rustix::io::Errno::IO, "ctx"),
                LocalStoreError::Io(_)
            ));
            let dir_a_fd = File::open(&dir_a)?;
            assert!(matches!(
                ensure_no_trust_anchor_marker_from_fd_bounded(&dir_a_fd, FLOOR_STORE_KIND, 0, 1,),
                Err(LocalStoreError::InvalidInput(
                    "ancestor directory depth exceeds safety bound"
                ))
            ));
            let reg_file_handle = File::open(&blocking_file)?;
            assert!(matches!(
                ensure_no_trust_anchor_marker_from_fd(&reg_file_handle, FLOOR_STORE_KIND, 0),
                Err(LocalStoreError::Io(_))
            ));

            // Concurrent plain-file race before mkdirat fails closed via map_pinned_child_open_errno.
            let race_file_target = work.join("race-file").join("leaf");
            let mut planted_file = false;
            let file_race_res = create_and_pin_store_root_durable_with_hook(
                &race_file_target,
                FLOOR_STORE_KIND,
                |parent, comp| {
                    if !planted_file && comp == std::ffi::OsStr::new("race-file") {
                        planted_file = true;
                        write_restricted_test_file(&parent.join(comp), b"file-race")?;
                    }
                    Ok(())
                },
            );
            assert!(planted_file);
            assert!(matches!(
                file_race_res,
                Err(LocalStoreError::InvalidInput(
                    "store root must be an existing directory"
                ))
            ));

            // Concurrent clean-dir creation before mkdirat validates custody and succeeds.
            let race_clean_target = work.join("race-clean").join("leaf");
            let mut planted_clean_dir = false;
            let clean_race_res = create_and_pin_store_root_durable_with_hook(
                &race_clean_target,
                FLOOR_STORE_KIND,
                |parent, comp| {
                    if !planted_clean_dir && comp == std::ffi::OsStr::new("race-clean") {
                        planted_clean_dir = true;
                        test_create_dir_all_owner_only(&parent.join(comp))?;
                    }
                    Ok(())
                },
            );
            assert!(planted_clean_dir);
            assert!(clean_race_res.is_ok());

            // Concurrent group/world-accessible directory race before mkdirat fails closed
            // on owner-only mode verification (create with `umask 002 && mkdir` to avoid
            // `chmod` and remain deterministic regardless of the process umask).
            let race_wide_target = work.join("race-wide").join("leaf");
            let mut planted_wide_dir = false;
            let wide_race_res = create_and_pin_store_root_durable_with_hook(
                &race_wide_target,
                FLOOR_STORE_KIND,
                |parent, comp| {
                    if !planted_wide_dir && comp == std::ffi::OsStr::new("race-wide") {
                        planted_wide_dir = true;
                        let status = std::process::Command::new("sh")
                            .args(["-c", "umask 002 && mkdir \"$1\"", "--"])
                            .arg(parent.join(comp))
                            .status()?;
                        if !status.success() {
                            return Err(LocalStoreError::Io(std::io::Error::other(
                                "failed to create wide-mode race fixture",
                            )));
                        }
                    }
                    Ok(())
                },
            );
            assert!(planted_wide_dir);
            assert!(matches!(
                wide_race_res,
                Err(LocalStoreError::PermissionDenied(
                    "store directory must not be group- or world-accessible"
                ))
            ));

            // Descriptor-relative ancestor sync fallback predicate, bounded walk, and
            // search-only (`0o300`) ancestor traversal coverage.
            assert!(should_fallback_to_search_only_ancestor_sync(
                rustix::io::Errno::ACCESS,
                false,
            ));
            assert!(!should_fallback_to_search_only_ancestor_sync(
                rustix::io::Errno::ACCESS,
                true,
            ));
            assert!(!should_fallback_to_search_only_ancestor_sync(
                rustix::io::Errno::IO,
                false,
            ));
            assert!(!should_fallback_to_search_only_ancestor_sync(
                rustix::io::Errno::IO,
                true,
            ));
            assert!(matches!(
                sync_pinned_store_root_and_ancestors_bounded(&dir_a, &id_a, None, 0),
                Err(LocalStoreError::InvalidInput(
                    "ancestor directory depth exceeds safety bound"
                ))
            ));
            if rustix::process::geteuid().as_raw() != 0 {
                use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
                let search_only_parent = work.join("sync-search-only-0300");
                let child_under_so = search_only_parent.join("child");
                fs::DirBuilder::new()
                    .mode(0o300)
                    .create(&search_only_parent)?;
                test_create_dir_all_owner_only(&child_under_so)?;
                let so_meta = fs::symlink_metadata(&search_only_parent)?;
                let child_id = capture_dir_identity(&child_under_so)?;
                let non_strict_res =
                    sync_pinned_store_root_and_ancestors(&child_under_so, &child_id, None);
                let strict_res = sync_pinned_store_root_and_ancestors(
                    &child_under_so,
                    &child_id,
                    Some((so_meta.dev(), so_meta.ino())),
                );
                let _ = fs::remove_dir(&child_under_so);
                let _ = fs::remove_dir(&search_only_parent);
                assert!(
                    non_strict_res.is_ok(),
                    "non-strict ancestor sync must traverse search-only ancestor via O_PATH/O_SEARCH, got: {non_strict_res:?}"
                );
                assert!(matches!(
                    strict_res,
                    Err(LocalStoreError::Io(ref err))
                        if err.kind() == std::io::ErrorKind::PermissionDenied
                ));
            }
        }

        let _ = fs::remove_dir_all(&work);
    }

    Ok(())
}

#[cfg(not(unix))]
#[test]
fn ensure_store_root_not_symlink_enforces_plain_directory_or_absent() -> Result<(), LocalStoreError>
{
    let work = staging_test_dir("ensure-store-root-not-symlink");
    fs::create_dir_all(&work)?;
    let portable_dir = work.join("portable-root-dir");
    let portable_file = work.join("portable-root-file");
    fs::create_dir(&portable_dir)?;
    fs::write(&portable_file, b"not-a-dir")?;

    ensure_store_root_not_symlink(Path::new(""))?;
    ensure_store_root_not_symlink(&work.join("absent-store-root"))?;
    ensure_store_root_not_symlink(&portable_dir)?;
    assert!(matches!(
        ensure_store_root_not_symlink(&portable_file),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));
    assert!(
        ensure_no_trust_anchor_marker_before_create(
            &work.join("clean-precreate-child"),
            FLOOR_STORE_KIND
        )
        .is_ok()
    );
    assert!(ensure_no_trust_anchor_marker_before_create(Path::new("."), FLOOR_STORE_KIND).is_ok());
    let parent_dir_escape = work.join("anchor").join("..").join("sibling-store");
    assert!(matches!(
        ensure_no_trust_anchor_marker_before_create(&parent_dir_escape, FLOOR_STORE_KIND),
        Err(LocalStoreError::InvalidInput(msg)) if msg.contains("parent-directory")
    ));

    let _ = fs::remove_dir_all(&work);
    Ok(())
}

#[cfg(unix)]
#[test]
fn should_record_highest_created_parent_truth_table() -> Result<(), LocalStoreError> {
    assert!(!should_record_highest_created_parent(false, None));
    assert!(!should_record_highest_created_parent(false, Some((1, 2))));
    assert!(should_record_highest_created_parent(true, None));
    assert!(!should_record_highest_created_parent(true, Some((1, 2))));

    // Exercise fail-closed root creation guards: symlink root, non-directory strict ancestor,
    // and conflicting layout entry during store-kind marker initialization.
    let work = staging_test_dir("create-pin-store-root-guards");
    fs::create_dir_all(&work)?;
    let real_dir = work.join("real-dir");
    fs::create_dir(&real_dir)?;
    let sym_root = work.join("sym-root");
    std::os::unix::fs::symlink(&real_dir, &sym_root)?;
    assert!(matches!(
        create_and_pin_store_root_durable(&sym_root, FLOOR_STORE_KIND),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));

    let regular_file = work.join("not-a-dir");
    fs::write(&regular_file, b"plain")?;
    assert!(matches!(
        create_and_pin_store_root_durable(&regular_file.join("a/b"), FLOOR_STORE_KIND),
        Err(LocalStoreError::Io(_))
    ));

    let conflict_dir = work.join("conflict-store");
    let dir_id = create_and_pin_store_root_durable(&conflict_dir, FLOOR_STORE_KIND)?;
    fs::write(conflict_dir.join("conflicting-entry"), b"x")?;
    assert!(matches!(
        ensure_store_kind(
            &conflict_dir,
            &dir_id,
            FLOOR_STORE_KIND,
            &["conflicting-entry"],
        ),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));

    let _ = fs::remove_dir_all(&work);
    Ok(())
}

#[cfg(unix)]
#[test]
fn fd_relative_dir_file_and_lock_guards_fail_closed() -> Result<(), LocalStoreError> {
    let work = staging_test_dir("fd-rel-guards");
    fs::create_dir_all(&work)?;

    // 1. `create_and_pin_store_root_durable_with_hook` fail-closed leaf & race checks.
    let leaf_file = work.join("leaf-is-file");
    fs::write(&leaf_file, b"regular")?;
    assert!(matches!(
        create_and_pin_store_root_durable(&leaf_file, FLOOR_STORE_KIND),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));
    assert!(matches!(
        create_and_pin_store_root_durable(&leaf_file.join("immediate-child"), FLOOR_STORE_KIND),
        Err(LocalStoreError::Io(_))
    ));

    let race_target = work.join("race-parent/child");
    let decoy_dir = work.join("decoy-dir");
    fs::create_dir(&decoy_dir)?;
    assert!(matches!(
        create_and_pin_store_root_durable_with_hook(
            &race_target,
            FLOOR_STORE_KIND,
            |parent, comp| {
                if comp == std::ffi::OsStr::new("child") {
                    std::os::unix::fs::symlink(&decoy_dir, parent.join(comp))?;
                }
                Ok(())
            },
        ),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));

    let marker_race_target = work.join("marker-race/child");
    assert!(matches!(
        create_and_pin_store_root_durable_with_hook(
            &marker_race_target,
            FLOOR_STORE_KIND,
            |parent, comp| {
                if comp == std::ffi::OsStr::new("child") {
                    let raced = parent.join(comp);
                    test_create_dir_all_owner_only(&raced)?;
                    let mut opts = OpenOptions::new();
                    opts.write(true).create_new(true);
                    test_apply_owner_only_file_mode(&mut opts)
                        .open(raced.join(TRUST_ANCHOR_KIND_FILE))?
                        .write_all(TEST_TRUST_ANCHOR_KIND_VALUE.as_bytes())?;
                }
                Ok(())
            },
        ),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));

    // 2. Fd-relative append, atomic write, generation write, and quarantine error paths.
    let store = work.join("fd-store");
    let dir_id = create_and_pin_store_root_durable(&store, FLOOR_STORE_KIND)?;

    // `preflight_append_target_in_verified_dir` absent file: exact boundary
    // (add_bytes == max_bytes) succeeds, and exceeding max_bytes fails closed.
    assert!(
        preflight_append_target_in_verified_dir(&store, &dir_id, "absent.log", 4, 4)?.is_none()
    );
    assert!(matches!(
        preflight_append_target_in_verified_dir(&store, &dir_id, "absent.log", 5, 4),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(matches!(
        preflight_append_target_in_verified_dir(&store, &dir_id, "absent.log", 10, 4),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    // `preflight_append_target_in_verified_dir` existing regular file: strictly below, exact
    // boundary, exceeding max_bytes, and u64::MAX overflow.
    let preflight_existing = store.join("preflight-existing.log");
    fs::write(&preflight_existing, b"ab")?;
    assert_eq!(
        preflight_append_target_in_verified_dir(&store, &dir_id, "preflight-existing.log", 1, 4,)?
            .map(|m| m.len()),
        Some(2)
    );
    assert_eq!(
        preflight_append_target_in_verified_dir(&store, &dir_id, "preflight-existing.log", 2, 4,)?
            .map(|m| m.len()),
        Some(2)
    );
    assert!(matches!(
        preflight_append_target_in_verified_dir(&store, &dir_id, "preflight-existing.log", 3, 4,),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(matches!(
        preflight_append_target_in_verified_dir(
            &store,
            &dir_id,
            "preflight-existing.log",
            u64::MAX,
            u64::MAX,
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    // `append_line_and_sync_in_dir` absent file exceeding max_bytes.
    assert!(matches!(
        append_line_and_sync_in_dir(&store, &dir_id, "absent.log", "12345\n", 4),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    // Existing non-regular target (directory & symlink) and hard-linked target.
    test_create_dir_all_owner_only(&store.join("subdir-entry"))?;
    assert!(matches!(
        append_line_and_sync_in_dir(&store, &dir_id, "subdir-entry", "x\n", 64),
        Err(LocalStoreError::InvalidInput("path must be a regular file"))
    ));
    let real_log = store.join("real.log");
    fs::write(&real_log, b"ab\n")?;
    std::os::unix::fs::symlink(&real_log, store.join("sym.log"))?;
    assert!(matches!(
        append_line_and_sync_in_dir(&store, &dir_id, "sym.log", "x\n", 64),
        Err(LocalStoreError::InvalidInput("path must be a regular file"))
    ));
    assert!(matches!(
        append_line_and_sync_in_dir(&store, &dir_id, "real.log", "12345\n", 5),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    fs::hard_link(&real_log, store.join("hard.log"))?;
    assert!(matches!(
        append_line_and_sync_in_dir(&store, &dir_id, "real.log", "x\n", 64),
        Err(LocalStoreError::InvalidInput(
            "path must not have multiple hard links"
        ))
    ));

    // Oversized payload guards for atomic write, generation archive, and quarantine file.
    assert!(matches!(
        atomic_write_raw_in_dir(&store, &dir_id, "payload.bin", b"12345", 4),
        Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size"
        ))
    ));
    assert!(matches!(
        write_next_generation_file_with_floor_in_verified_dir(
            &store,
            &dir_id,
            "receipts.journal",
            0,
            b"12345",
            4,
        ),
        Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size"
        ))
    ));
    let q_seq = AtomicU64::new(0);
    assert!(matches!(
        write_unique_tagged_file_in_dir_with_seq(
            (&store, &dir_id),
            "torn",
            "corrupt",
            b"12345",
            4,
            &q_seq,
            4,
        ),
        Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size"
        ))
    ));

    // Fault-injected file sync failure during quarantine creation MUST unlink the partial file.
    let q_dir = work.join("q-cleanup");
    let q_dir_id = create_and_pin_store_root_durable(&q_dir, FLOOR_STORE_KIND)?;
    {
        let _fault = fault_injection::arm();
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            write_unique_tagged_file_in_dir_with_seq(
                (&q_dir, &q_dir_id),
                "torn",
                "corrupt",
                b"abc",
                64,
                &q_seq,
                4,
            ),
            Err(LocalStoreError::Io(_))
        ));
    }
    assert_eq!(fs::read_dir(&q_dir)?.count(), 0);

    // 3. `.munio.lock` non-regular and hard-link rejection in `open_or_create_lock_file`.
    let lock_dir_sym = work.join("lock-sym");
    let lock_sym_id = create_and_pin_store_root_durable(&lock_dir_sym, FLOOR_STORE_KIND)?;
    std::os::unix::fs::symlink(&real_log, lock_dir_sym.join(".munio.lock"))?;
    assert!(matches!(
        ExclusiveDirLock::acquire_in_existing_dir(&lock_dir_sym, &lock_sym_id),
        Err(LocalStoreError::InvalidInput("path must be a regular file"))
    ));

    let lock_dir_hard = work.join("lock-hard");
    let lock_hard_id = create_and_pin_store_root_durable(&lock_dir_hard, FLOOR_STORE_KIND)?;
    fs::write(lock_dir_hard.join(".munio.lock"), b"")?;
    fs::hard_link(
        lock_dir_hard.join(".munio.lock"),
        lock_dir_hard.join("lock-alias"),
    )?;
    assert!(matches!(
        ExclusiveDirLock::acquire_in_existing_dir(&lock_dir_hard, &lock_hard_id),
        Err(LocalStoreError::InvalidInput(
            "path must not have multiple hard links"
        ))
    ));

    // 4. `ensure_confined_subdir_durable` rejects pre-existing non-directory / symlink child.
    let sub_parent = work.join("sub-parent");
    let sub_parent_id = create_and_pin_store_root_durable(&sub_parent, FLOOR_STORE_KIND)?;
    fs::write(sub_parent.join("file-child"), b"not-a-dir")?;
    assert!(matches!(
        ensure_confined_subdir_durable(&sub_parent, &sub_parent_id, "file-child"),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));
    std::os::unix::fs::symlink(&decoy_dir, sub_parent.join("sym-child"))?;
    assert!(matches!(
        ensure_confined_subdir_durable(&sub_parent, &sub_parent_id, "sym-child"),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));

    // 5. `create_and_pin_store_root_durable` empty path, unmatched sync parent, and
    //    permission-restricted parent/intermediate paths (using create-time
    //    `DirBuilderExt::mode` with zero `chmod(2)` calls).
    assert!(matches!(
        create_and_pin_store_root_durable(Path::new(""), FLOOR_STORE_KIND),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        sync_pinned_store_root_and_ancestors(
            &sub_parent,
            &sub_parent_id,
            Some((u64::MAX, u64::MAX)),
        ),
        Err(LocalStoreError::Io(_))
    ));

    if rustix::process::geteuid().as_raw() != 0 {
        use std::os::unix::fs::DirBuilderExt as _;

        // 0o300 leaf directory (write+exec, no read) -> `openat(RDONLY)` returns EACCES.
        let wo_leaf = work.join("wo-leaf-0300");
        fs::DirBuilder::new().mode(0o300).create(&wo_leaf)?;
        let wo_leaf_res = create_and_pin_store_root_durable(&wo_leaf, FLOOR_STORE_KIND);
        fs::remove_dir(&wo_leaf)?;
        assert!(matches!(
            wo_leaf_res,
            Err(LocalStoreError::PermissionDenied(_))
        ));

        // 0o500 parent directory (read+exec, no write) -> `mkdirat` returns EACCES.
        let ro_parent = work.join("ro-parent-0500");
        fs::DirBuilder::new().mode(0o500).create(&ro_parent)?;
        let ro_parent_res =
            create_and_pin_store_root_durable(&ro_parent.join("child"), FLOOR_STORE_KIND);
        fs::remove_dir(&ro_parent)?;
        assert!(matches!(
            ro_parent_res,
            Err(LocalStoreError::PermissionDenied(_))
        ));

        // 0o000 non-searchable ancestor -> preflight ancestor open returns EACCES.
        let no_exec = work.join("no-exec-0000");
        fs::DirBuilder::new().mode(0o000).create(&no_exec)?;
        let no_exec_res = create_and_pin_store_root_durable(&no_exec.join("a/b"), FLOOR_STORE_KIND);
        fs::remove_dir(&no_exec)?;
        assert!(matches!(
            no_exec_res,
            Err(LocalStoreError::PermissionDenied(_))
        ));

        // 0o300 intermediate directory created concurrently during walk exercises
        // `should_fallback_to_ancestor_walk_open` (`ancestor_walk_open_flags()`).
        let walk_mid = work.join("walk-mid-0300");
        let walk_child = walk_mid.join("child");
        let walk_res = create_and_pin_store_root_durable_with_hook(
            &walk_child,
            FLOOR_STORE_KIND,
            |parent, comp| {
                if comp == std::ffi::OsStr::new("walk-mid-0300") {
                    fs::DirBuilder::new()
                        .mode(0o300)
                        .create(parent.join(comp))?;
                }
                Ok(())
            },
        );
        let child_created = walk_child.is_dir();
        let _ = fs::remove_dir(&walk_child);
        fs::remove_dir(&walk_mid)?;
        assert!(
            child_created,
            "child directory should be created via search-only walk handle; walk_res={walk_res:?}"
        );
        // Bottom-up strict sync of the newly-created child's 0o300 parent fails with
        // PermissionDenied (`Io(PermissionDenied)` or `PermissionDenied`) because
        // `sync_pinned_store_root_and_ancestors` opens the parent read-only.
        let is_perm_denied = match &walk_res {
            Err(LocalStoreError::PermissionDenied(_)) => true,
            Err(LocalStoreError::Io(io_err)) => {
                io_err.kind() == std::io::ErrorKind::PermissionDenied
            }
            _ => false,
        };
        assert!(is_perm_denied, "unexpected walk_res: {walk_res:?}");
    }

    // 6. `verify_opened_file_matches_unix_stat` catches same-device inode mismatch (kills
    //    `||` -> `&&`) and `reclaim_orphan_temp_files_verified` skips hard-linked and
    //    symlinked `.tmp.*` entries (kills `&&` -> `||`).
    let id_dir = work.join("dev-ino-and-orphan-guards");
    let id_dir_id = create_and_pin_store_root_durable(&id_dir, FLOOR_STORE_KIND)?;
    let file_a_path = id_dir.join("file-a");
    let file_b_path = id_dir.join("file-b");
    fs::write(&file_a_path, b"a")?;
    fs::write(&file_b_path, b"b")?;
    let file_a = File::open(&file_a_path)?;
    let stat_b = rustix::fs::statat(
        &*id_dir_id.pin,
        "file-b",
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
    assert!(matches!(
        verify_opened_file_matches_unix_stat(&file_a, &stat_b),
        Err(LocalStoreError::InvalidInput(
            "path changed between metadata check and open"
        ))
    ));

    let hard_tmp = id_dir.join(".tmp.floors.journal.12345.0");
    fs::hard_link(&file_a_path, &hard_tmp)?;
    let sym_tmp = id_dir.join(".tmp.floors.journal.12345.1");
    std::os::unix::fs::symlink(&file_b_path, &sym_tmp)?;
    let outcome = reclaim_orphan_temp_files_verified(&id_dir, &id_dir_id)?;
    assert_eq!(
        outcome,
        ReclaimOutcome {
            reclaimed: 0,
            completed: true,
        }
    );
    assert!(fs::symlink_metadata(&hard_tmp).is_ok());
    assert!(fs::symlink_metadata(&sym_tmp).is_ok());

    let _ = fs::remove_dir_all(&work);
    Ok(())
}

#[test]
fn ensure_append_within_limit_enforces_exact_boundaries() -> Result<(), LocalStoreError> {
    ensure_append_within_limit(3, 2, 5)?;
    ensure_append_within_limit(3, 1, 5)?;
    assert!(matches!(
        ensure_append_within_limit(3, 3, 5),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(matches!(
        ensure_append_within_limit(u64::MAX, 1, u64::MAX),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn portable_non_unix_helpers_enforce_invariants() -> Result<(), LocalStoreError> {
    let work = staging_test_dir("portable-non-unix-helpers");
    fs::create_dir_all(&work)?;

    // 1. `ensure_confined_subdir_portable` create, reuse, non-dir, and missing parent.
    let sub = work.join("sub");
    let (created_first, id_first) = ensure_confined_subdir_portable(&sub)?;
    assert!(created_first);
    let (created_second, id_second) = ensure_confined_subdir_portable(&sub)?;
    assert!(!created_second);
    assert_eq!(id_first.witness_key(&sub), id_second.witness_key(&sub));
    let not_a_dir = work.join("regular-file");
    fs::write(&not_a_dir, b"x")?;
    assert!(matches!(
        ensure_confined_subdir_portable(&not_a_dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        ensure_confined_subdir_portable(&work.join("missing-parent/child")),
        Err(LocalStoreError::Io(_))
    ));

    // 2. `open_append_file_portable` create, existing within limit, and over limit.
    let (mut f_new, len_new) = open_append_file_portable(&sub, "append.log", 3, 6)?;
    assert_eq!(len_new, 0);
    f_new.write_all(b"abc")?;
    drop(f_new);
    let (_f_exist, len_exist) = open_append_file_portable(&sub, "append.log", 3, 6)?;
    assert_eq!(len_exist, 3);
    assert!(matches!(
        open_append_file_portable(&sub, "append.log", 4, 6),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // 3. `preflight_existing_store_root_portable` present, absent, and non-NotFound I/O error.
    assert!(matches!(
        preflight_existing_store_root_portable(&sub),
        Err(LocalStoreError::StoreNotFound)
    ));
    fs::write(sub.join(STORE_KIND_FILE), b"munio-floor-store-v1\n")?;
    preflight_existing_store_root_portable(&sub)?;
    assert!(matches!(
        preflight_existing_store_root_portable(Path::new("invalid\0dir")),
        Err(LocalStoreError::Io(_))
    ));

    // 4. `check_forbidden_entry_absent_portable` absent, present, and non-NotFound I/O error.
    check_forbidden_entry_absent_portable(&sub, FLOOR_STORE_KIND, "absent.entry")?;
    assert!(matches!(
        check_forbidden_entry_absent_portable(&sub, FLOOR_STORE_KIND, "append.log"),
        Err(LocalStoreError::StoreKindMismatch { .. })
    ));
    assert!(matches!(
        check_forbidden_entry_absent_portable(Path::new("invalid\0dir"), FLOOR_STORE_KIND, "any"),
        Err(LocalStoreError::Io(_))
    ));

    // 5. `try_create_new_file_portable` fresh, collision (`AlreadyExists`), and missing parent.
    let unique_path = sub.join("unique.bin");
    assert!(try_create_new_file_portable(&unique_path)?.is_some());
    assert!(try_create_new_file_portable(&unique_path)?.is_none());
    assert!(matches!(
        try_create_new_file_portable(&work.join("no-such-dir/unique.bin")),
        Err(LocalStoreError::Io(_))
    ));

    let _ = fs::remove_dir_all(&work);
    Ok(())
}

#[test]
fn descriptor_relative_staging_read_and_enumeration_reject_directory_replacement_and_symlinks()
-> Result<(), Box<dyn std::error::Error>> {
    let base = staging_test_dir("staging-dirfd-read-and-enum");
    test_create_dir_all_owner_only(&base)?;
    let store_dir = base.join("store");
    let store = LocalStagingStore::open(&store_dir)?;
    assert_eq!(store.read("missing.bin")?, None);

    let _ = store.write_atomic("payload.bin", b"verified-bytes")?;
    assert_eq!(store.read("payload.bin")?, Some(b"verified-bytes".to_vec()));

    let dir_id = capture_dir_identity(&store_dir)?;
    let listed = read_dir_entry_names_verified(&store_dir, &dir_id)?;
    assert!(listed.iter().any(|name| name == "payload.bin"));
    assert!(!listed.iter().any(|name| name == "." || name == ".."));

    #[cfg(unix)]
    {
        check_plain_regular_entry_in_verified_dir(&store_dir, &dir_id, "payload.bin")?;

        let outside = base.join("outside.txt");
        fs::write(&outside, b"outside")?;
        std::os::unix::fs::symlink(&outside, store_dir.join("link.bin"))?;
        assert!(matches!(
            store.read("link.bin"),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            check_plain_regular_entry_in_verified_dir(&store_dir, &dir_id, "link.bin"),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Hard-linked regular file (`st_nlink == 2`) must also be rejected as non-plain.
        fs::hard_link(
            store_dir.join("payload.bin"),
            store_dir.join("hardlink.bin"),
        )?;
        assert!(matches!(
            check_plain_regular_entry_in_verified_dir(&store_dir, &dir_id, "hardlink.bin"),
            Err(LocalStoreError::InvalidInput(_))
        ));
        remove_file_in_verified_dir(&store_dir, &dir_id, "hardlink.bin")?;
        check_plain_regular_entry_in_verified_dir(&store_dir, &dir_id, "payload.bin")?;

        // Replace the store root path with a freshly created directory carrying a valid
        // `.munio-store-kind` marker and a forged `payload.bin`: both `LocalStagingStore::read`
        // and `read_dir_entry_names_verified` must fail closed against the replaced inode.
        let moved = base.join("store-moved");
        fs::rename(&store_dir, &moved)?;
        let forged_store = LocalStagingStore::open(&store_dir)?;
        let _ = forged_store.write_atomic("payload.bin", b"forged-bytes")?;
        assert!(matches!(
            store.read("payload.bin"),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            read_dir_entry_names_verified(&store_dir, &dir_id),
            Err(LocalStoreError::StoreNotFound)
        ));
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_lock_acquisition_validates_owner_mode_and_retries_on_lock_file_replacement()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const LOCK_FILE_NAME: &str = ".munio.lock";
    let create_owner_only_lock = |path: &Path| {
        let _ = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
    };

    // 1. Direct owner/mode validation boundary checks.
    validate_unix_lock_file_owner_and_mode(1000, 1000, 0o100_600)?;
    assert!(matches!(
        validate_unix_lock_file_owner_and_mode(1001, 1000, 0o100_600),
        Err(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        validate_unix_lock_file_owner_and_mode(1000, 1000, 0o100_640),
        Err(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        validate_unix_lock_file_owner_and_mode(1000, 1000, 0o100_604),
        Err(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        validate_unix_lock_file_owner_and_mode(1000, 1000, 0o100_660),
        Err(LocalStoreError::PermissionDenied(_))
    ));

    let base = staging_test_dir("lock-identity-custody");
    test_create_dir_all_owner_only(&base)?;
    let dir_id = capture_dir_identity(&base)?;

    // 2. Single replacement of `.munio.lock` during exclusive acquisition triggers retry and
    //    binds the lock to the replacement inode.
    let _fault_guard = fault_injection::arm();
    let calls_ex = Arc::new(AtomicUsize::new(0));
    let calls_ex_hook = Arc::clone(&calls_ex);
    fault_injection::set_after_lock_acquired_hook(move |dir| {
        if calls_ex_hook.fetch_add(1, Ordering::SeqCst) == 0 {
            let lock_path = dir.join(LOCK_FILE_NAME);
            let _ = fs::remove_file(&lock_path);
            create_owner_only_lock(&lock_path);
        }
    });
    let ex_lock = ExclusiveDirLock::acquire_in_existing_dir(&base, &dir_id)?;
    assert_eq!(calls_ex.load(Ordering::SeqCst), 2);
    let on_disk_meta = fs::symlink_metadata(base.join(LOCK_FILE_NAME))?;
    let held_meta = ex_lock.file.metadata()?;
    assert_eq!(held_meta.dev(), on_disk_meta.dev());
    assert_eq!(held_meta.ino(), on_disk_meta.ino());
    drop(ex_lock);

    // 3. Single replacement during shared acquisition also retries and converges.
    let calls_sh = Arc::new(AtomicUsize::new(0));
    let calls_sh_hook = Arc::clone(&calls_sh);
    fault_injection::set_after_lock_acquired_hook(move |dir| {
        if calls_sh_hook.fetch_add(1, Ordering::SeqCst) == 0 {
            let lock_path = dir.join(LOCK_FILE_NAME);
            let _ = fs::remove_file(&lock_path);
            create_owner_only_lock(&lock_path);
        }
    });
    let sh_lock = SharedDirLock::acquire_in_existing_dir(&base, &dir_id)?;
    assert_eq!(calls_sh.load(Ordering::SeqCst), 2);
    drop(sh_lock);

    // 4. Persistent replacement across all retry attempts fails closed with `LockContended`.
    fault_injection::set_after_lock_acquired_hook(move |dir| {
        let lock_path = dir.join(LOCK_FILE_NAME);
        let _ = fs::remove_file(&lock_path);
        create_owner_only_lock(&lock_path);
    });
    assert!(matches!(
        ExclusiveDirLock::acquire_in_existing_dir(&base, &dir_id),
        Err(LocalStoreError::LockContended)
    ));
    drop(_fault_guard);

    // 5. Replacing `.munio.lock` with a symlink, hardlink, or directory fails closed.
    let decoy = base.join("decoy.txt");
    fs::write(&decoy, b"decoy")?;
    let lock_path = base.join(LOCK_FILE_NAME);

    let _ = fs::remove_file(&lock_path);
    std::os::unix::fs::symlink(&decoy, &lock_path)?;
    assert!(matches!(
        ExclusiveDirLock::acquire_in_existing_dir(&base, &dir_id),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let _ = fs::remove_file(&lock_path);

    fs::hard_link(&decoy, &lock_path)?;
    assert!(matches!(
        ExclusiveDirLock::acquire_in_existing_dir(&base, &dir_id),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let _ = fs::remove_file(&lock_path);

    test_create_dir_owner_only(&lock_path)?;
    assert!(matches!(
        ExclusiveDirLock::acquire_in_existing_dir(&base, &dir_id),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let _ = fs::remove_dir(&lock_path);

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn read_dir_entry_names_verified_bounded_enforces_entry_cap()
-> Result<(), Box<dyn std::error::Error>> {
    let base = staging_test_dir("bounded-dir-enum");
    test_create_dir_all_owner_only(&base)?;
    let dir_id = capture_dir_identity(&base)?;

    // Empty directory succeeds at cap 0.
    assert!(read_dir_entry_names_verified_bounded(&base, &dir_id, 0)?.is_empty());
    #[cfg(not(unix))]
    assert!(read_dir_entry_names_portable_bounded(&base, 0)?.is_empty());

    fs::write(base.join("a.bin"), b"a")?;
    fs::write(base.join("b.bin"), b"b")?;

    // Exact cap succeeds; below cap fails closed with `CapacityExceeded`.
    let exact = read_dir_entry_names_verified_bounded(&base, &dir_id, 2)?;
    assert_eq!(exact.len(), 2);
    assert!(matches!(
        read_dir_entry_names_verified_bounded(&base, &dir_id, 1),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(matches!(
        read_dir_entry_names_verified_bounded(&base, &dir_id, 0),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    #[cfg(not(unix))]
    {
        let exact_portable = read_dir_entry_names_portable_bounded(&base, 2)?;
        assert_eq!(exact_portable.len(), 2);
        assert!(matches!(
            read_dir_entry_names_portable_bounded(&base, 1),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        assert!(matches!(
            read_dir_entry_names_portable_bounded(&base, 0),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn append_line_and_sync_in_dir_surfaces_uncertain_sync_and_rollback_failures()
-> Result<(), Box<dyn std::error::Error>> {
    use std::error::Error as _;

    let base = staging_test_dir("append-sync-uncertain");
    test_create_dir_all_owner_only(&base)?;
    let dir_id = capture_dir_identity(&base)?;

    // 1. File-sync failure after a complete write surfaces `AppendSyncUncertain` (`file_sync`)
    //    and preserves the written bytes for caller fresh-inode reconciliation.
    {
        let _guard = fault_injection::arm();
        fault_injection::fail_next_file_syncs(1);
        let err = append_line_and_sync_in_dir(&base, &dir_id, "new-fsync.log", "line1\n", 4096)
            .err()
            .ok_or("expected file_sync failure")?;
        assert!(matches!(
            err,
            LocalStoreError::AppendSyncUncertain {
                stage: "file_sync",
                ..
            }
        ));
        let msg = err.to_string();
        assert!(msg.contains("file_sync") && msg.contains("reconciliation"));
        assert!(err.source().is_some());
        assert_eq!(fs::read_to_string(base.join("new-fsync.log"))?, "line1\n");
    }

    // 2. Directory-sync failure after a complete write surfaces `AppendSyncUncertain`
    //    (`dir_sync`) and preserves the written bytes for caller reconciliation.
    {
        let _guard = fault_injection::arm();
        fault_injection::fail_next_dir_syncs(1);
        let err = append_line_and_sync_in_dir(&base, &dir_id, "new-dsync.log", "line1\n", 4096)
            .err()
            .ok_or("expected dir_sync failure")?;
        assert!(matches!(
            err,
            LocalStoreError::AppendSyncUncertain {
                stage: "dir_sync",
                ..
            }
        ));
        let msg = err.to_string();
        assert!(msg.contains("dir_sync") && msg.contains("reconciliation"));
        assert!(err.source().is_some());
        assert_eq!(fs::read_to_string(base.join("new-dsync.log"))?, "line1\n");
    }

    // 3. Existing file surfaces `AppendSyncUncertain` on both file-sync and dir-sync failure
    //    without truncating the complete appended record.
    append_line_and_sync_in_dir(&base, &dir_id, "existing.log", "first\n", 4096)?;
    {
        let _guard = fault_injection::arm();
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            append_line_and_sync_in_dir(&base, &dir_id, "existing.log", "second\n", 4096),
            Err(LocalStoreError::AppendSyncUncertain {
                stage: "file_sync",
                ..
            })
        ));
        assert_eq!(
            fs::read_to_string(base.join("existing.log"))?,
            "first\nsecond\n"
        );
    }
    {
        let _guard = fault_injection::arm();
        fault_injection::fail_next_dir_syncs(1);
        assert!(matches!(
            append_line_and_sync_in_dir(&base, &dir_id, "existing.log", "third\n", 4096),
            Err(LocalStoreError::AppendSyncUncertain {
                stage: "dir_sync",
                ..
            })
        ));
        assert_eq!(
            fs::read_to_string(base.join("existing.log"))?,
            "first\nsecond\nthird\n"
        );
    }

    // 4. Partial write rolls back cleanly to `previous_len` when rollback succeeds, and
    //    surfaces `RollbackFailed` separately when rollback itself fails.
    {
        let _guard = fault_injection::arm();
        fault_injection::fail_next_append_after_partial_write(3);
        assert!(matches!(
            append_line_and_sync_in_dir(&base, &dir_id, "existing.log", "fourth\n", 4096),
            Err(LocalStoreError::Io(_))
        ));
        assert_eq!(
            fs::read_to_string(base.join("existing.log"))?,
            "first\nsecond\nthird\n"
        );
    }
    {
        let _guard = fault_injection::arm();
        fault_injection::fail_next_append_after_partial_write(3);
        fault_injection::fail_next_append_rollback();
        let err = append_line_and_sync_in_dir(&base, &dir_id, "existing.log", "fifth\n", 4096)
            .err()
            .ok_or("expected rollback failure")?;
        assert!(matches!(err, LocalStoreError::RollbackFailed { .. }));
        assert!(err.source().is_none());
        assert_eq!(
            fs::read_to_string(base.join("existing.log"))?,
            "first\nsecond\nthird\nfif"
        );
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[cfg(unix)]
#[test]
fn classify_unix_isolated_marker_rejects_foreign_private_sticky_ancestor() {
    let mk = |ancestor_mode: u32| UnixAncestorMarkerMeta {
        effective_uid: 1000,
        marker_is_regular: true,
        marker_uid: 1001,
        marker_mode: 0o600,
        marker_nlink: 1,
        ancestor_uid: 1001,
        ancestor_mode,
        ancestor_depth: 1,
    };
    // Private sticky-only (`0o1700`) ancestor owned by another user is NOT shared-writable
    // and must fail closed instead of being treated as a shared temp boundary.
    assert!(matches!(
        classify_unix_isolated_marker(
            mk(0o1700),
            FLOOR_STORE_KIND,
            TRUST_ANCHOR_KIND_FILE,
            "anchor",
            "untrusted ancestor",
        ),
        Some(LocalStoreError::PermissionDenied(_))
    ));
    // Genuine shared-writable ancestors (group/world writable) remain allowed as stop points.
    assert!(
        classify_unix_isolated_marker(
            mk(0o1777),
            FLOOR_STORE_KIND,
            TRUST_ANCHOR_KIND_FILE,
            "anchor",
            "untrusted ancestor",
        )
        .is_none()
    );
    assert!(
        classify_unix_isolated_marker(
            mk(0o2775),
            FLOOR_STORE_KIND,
            TRUST_ANCHOR_KIND_FILE,
            "anchor",
            "untrusted ancestor",
        )
        .is_none()
    );
    assert!(
        classify_unix_isolated_marker(
            mk(0o0775),
            FLOOR_STORE_KIND,
            TRUST_ANCHOR_KIND_FILE,
            "anchor",
            "untrusted ancestor",
        )
        .is_none()
    );
}

#[cfg(unix)]
#[test]
fn verified_dir_helpers_reject_swapped_directory_and_never_touch_decoy()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp_root = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let pid = std::process::id();
    let base = tmp_root.join(format!(
        "munio-verified-dir-swap-{pid}-{}",
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let moved = tmp_root.join(format!(
        "munio-verified-dir-moved-{pid}-{}",
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(&moved);
    test_create_dir_all_owner_only(&base)?;
    let dir_id = capture_dir_identity(&base)?;
    fs::write(base.join("target.log"), b"real\n")?;
    test_create_dir_all_owner_only(&base.join("sub"))?;
    std::os::unix::fs::symlink(base.join("target.log"), base.join("link.log"))?;

    // Positive path: operations succeed on the verified directory.
    assert_eq!(
        read_regular_file_in_verified_dir(&base, &dir_id, "target.log", 1024)?,
        Some(b"real\n".to_vec())
    );
    assert_eq!(
        read_regular_utf8_in_verified_dir(&base, &dir_id, "target.log", 1024)?,
        Some("real\n".to_owned())
    );
    assert!(stat_entry_exists_nofollow_in_verified_dir(
        &base,
        &dir_id,
        "target.log"
    )?);
    assert!(!stat_entry_exists_nofollow_in_verified_dir(
        &base,
        &dir_id,
        "absent.log"
    )?);
    assert!(stat_entry_exists_nofollow_in_verified_dir(
        &base, &dir_id, "sub"
    )?);
    assert!(stat_entry_exists_nofollow_in_verified_dir(
        &base, &dir_id, "link.log"
    )?);
    assert!(stat_regular_entry_nofollow_in_verified_dir(&base, &dir_id, "target.log")?.is_some());
    assert!(stat_regular_entry_nofollow_in_verified_dir(&base, &dir_id, "absent.log")?.is_none());
    assert!(matches!(
        stat_regular_entry_nofollow_in_verified_dir(&base, &dir_id, "sub"),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        stat_regular_entry_nofollow_in_verified_dir(&base, &dir_id, "link.log"),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(
        preflight_append_target_in_verified_dir(&base, &dir_id, "target.log", 4, 1024)?.is_some()
    );
    verify_optional_plain_subdir_in_verified_dir(&base, &dir_id, "sub")?;

    // Swap the directory at `base` with a decoy directory carrying decoy entries.
    fs::rename(&base, &moved)?;
    test_create_dir_all_owner_only(&base)?;
    fs::write(base.join("target.log"), b"decoy\n")?;
    test_create_dir_all_owner_only(&base.join("sub"))?;

    assert!(matches!(
        open_regular_file_read_in_verified_dir(&base, &dir_id, "target.log"),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        read_regular_file_in_verified_dir(&base, &dir_id, "target.log", 1024),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        read_regular_utf8_in_verified_dir(&base, &dir_id, "target.log", 1024),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        stat_regular_entry_nofollow_in_verified_dir(&base, &dir_id, "target.log"),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        stat_entry_exists_nofollow_in_verified_dir(&base, &dir_id, "target.log"),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        preflight_append_target_in_verified_dir(&base, &dir_id, "target.log", 4, 1024),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        remove_file_in_verified_dir(&base, &dir_id, "target.log"),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        verify_optional_plain_subdir_in_verified_dir(&base, &dir_id, "sub"),
        Err(LocalStoreError::StoreNotFound)
    ));
    // Decoy file MUST remain untouched (never unlinked or modified).
    assert_eq!(fs::read(base.join("target.log"))?, b"decoy\n");

    // Verified remove works on the real (moved) directory using the same pinned DirIdentity.
    remove_file_in_verified_dir(&moved, &dir_id, "target.log")?;
    assert!(!moved.join("target.log").exists());

    let _ = fs::remove_dir_all(&moved);
    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn portable_nofollow_stat_helpers_cover_regular_missing_symlink_and_non_notfound_io_error()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp_root = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let pid = std::process::id();
    let base = tmp_root.join(format!(
        "munio-portable-stat-nofollow-{pid}-{}",
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    let reg = base.join("regular.txt");
    fs::write(&reg, b"payload")?;
    let meta =
        stat_regular_entry_nofollow_portable(&reg)?.ok_or("expected regular file metadata")?;
    assert_eq!(meta.len(), 7);
    assert!(stat_entry_exists_nofollow_portable(&reg)?);

    // Missing file in an existing directory returns None / false.
    let missing = base.join("absent.txt");
    assert!(stat_regular_entry_nofollow_portable(&missing)?.is_none());
    assert!(!stat_entry_exists_nofollow_portable(&missing)?);

    // Traversing through a regular file fails closed with a non-NotFound I/O error
    // (non-directory ancestor check on Windows).
    let through_file = reg.join("child");
    assert!(matches!(
        stat_regular_entry_nofollow_portable(&through_file),
        Err(LocalStoreError::Io(_))
    ));

    // Non-regular directory entry fails closed on regular-file stat but reports exists.
    let subdir = base.join("subdir");
    fs::create_dir_all(&subdir)?;
    assert!(matches!(
        stat_regular_entry_nofollow_portable(&subdir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(stat_entry_exists_nofollow_portable(&subdir)?);

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_probe_cleanup_guard_removes_artifacts_on_cleanup_and_drop()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp_root = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let pid = std::process::id();
    let base = tmp_root.join(format!(
        "munio-unix-probe-cleanup-{pid}-{}",
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    test_create_dir_all_owner_only(&base)?;
    let dir_id = capture_dir_identity(&base)?;

    // 1. Explicit cleanup() removes both link and target relative to the pinned dir_fd.
    fs::write(base.join("target-a"), b"t")?;
    std::os::unix::fs::symlink("target-a", base.join("link-a"))?;
    let guard_a = UnixProbeCleanupGuard {
        dir_fd: &dir_id.pin,
        link: "link-a",
        target: "target-a",
        active: true,
    };
    guard_a.cleanup()?;
    assert!(!base.join("link-a").exists());
    assert!(!base.join("target-a").exists());

    // 1b. cleanup() propagates non-ENOENT unlink failures (unlinkat without AT_REMOVEDIR
    //     rejects a directory with EISDIR/EPERM).
    fs::create_dir(base.join("non-unlinkable-dir"))?;
    let guard_err = UnixProbeCleanupGuard {
        dir_fd: &dir_id.pin,
        link: "non-unlinkable-dir",
        target: "missing-target",
        active: true,
    };
    assert!(matches!(guard_err.cleanup(), Err(LocalStoreError::Io(_))));
    fs::remove_dir(base.join("non-unlinkable-dir"))?;

    // 2. Dropping an active guard removes both link and target.
    fs::write(base.join("target-b"), b"t")?;
    std::os::unix::fs::symlink("target-b", base.join("link-b"))?;
    {
        let _guard_b = UnixProbeCleanupGuard {
            dir_fd: &dir_id.pin,
            link: "link-b",
            target: "target-b",
            active: true,
        };
    }
    assert!(!base.join("link-b").exists());
    assert!(!base.join("target-b").exists());

    // 3. verify_unix_nofollow_with cleans up probe artifacts on both success and failure.
    verify_unix_nofollow_with(&dir_id, UNIX_SAFE_OPEN_FLAGS, UNIX_ELOOP_ERRNO)?;
    assert!(read_dir_entry_names_verified(&base, &dir_id)?.is_empty());
    assert!(verify_unix_nofollow_with(&dir_id, 0, UNIX_ELOOP_ERRNO).is_err());
    assert!(read_dir_entry_names_verified(&base, &dir_id)?.is_empty());

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn verify_plain_dir_metadata_and_existing_dir_reject_files_and_symlinks()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp_root = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let pid = std::process::id();
    let base = tmp_root.join(format!(
        "munio-plain-dir-meta-{pid}-{}",
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    test_create_dir_all_owner_only(&base)?;

    // 1. Plain directory is accepted.
    let dir_meta = fs::symlink_metadata(&base)?;
    verify_plain_dir_metadata(&dir_meta, "must be dir")?;
    let existing_meta = verify_existing_plain_dir(&base)?;
    assert!(existing_meta.file_type().is_dir());

    // 2. Regular file is rejected with the exact caller error message.
    let file_path = base.join("regular.txt");
    fs::write(&file_path, b"not-a-directory")?;
    let file_meta = fs::symlink_metadata(&file_path)?;
    assert!(matches!(
        verify_plain_dir_metadata(&file_meta, "must be dir"),
        Err(LocalStoreError::InvalidInput("must be dir"))
    ));
    assert!(matches!(
        verify_existing_plain_dir(&file_path),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));

    // 3. Missing path maps to StoreNotFound.
    assert!(matches!(
        verify_existing_plain_dir(&base.join("missing")),
        Err(LocalStoreError::StoreNotFound)
    ));

    // 4. Symlink to an existing directory is rejected.
    #[cfg(unix)]
    {
        let link_path = base.join("dir-link");
        std::os::unix::fs::symlink(&base, &link_path)?;
        let link_meta = fs::symlink_metadata(&link_path)?;
        assert!(matches!(
            verify_plain_dir_metadata(&link_meta, "must be dir"),
            Err(LocalStoreError::InvalidInput("must be dir"))
        ));
        assert!(matches!(
            verify_existing_plain_dir(&link_path),
            Err(LocalStoreError::InvalidInput(
                "store root must be an existing directory"
            ))
        ));
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_custody_directory_pinning_sync_and_fail_closed_edges()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt as _};

    let tmp_root = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let pid = std::process::id();
    let base = tmp_root.join(format!(
        "munio-custody-edges-{pid}-{}",
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    test_create_dir_all_owner_only(&base)?;

    // 1. Non-directory file descriptors fail closed in owner/mode verification and pinning.
    let reg_path = base.join("plain-file");
    fs::write(&reg_path, b"payload")?;
    let reg_file = File::open(&reg_path)?;
    assert!(matches!(
        verify_unix_dir_fd_owner_and_mode(&reg_file),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));
    let reg_fd = OwnedFd::from(reg_file);
    assert!(matches!(
        pin_dir_identity_from_owned_fd(reg_fd),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));

    // 2. Ancestor marker walk enforces the safety depth bound.
    let pinned_base = capture_dir_identity(&base)?;
    assert!(matches!(
        ensure_no_trust_anchor_marker_from_fd_bounded(&*pinned_base.pin, "floor", 0, 0),
        Err(LocalStoreError::InvalidInput(
            "ancestor directory depth exceeds safety bound"
        ))
    ));

    // 4. sync_pinned_store_root_and_ancestors_bounded fails closed on missing path, swapped
    // directory identity, exceeded ancestor walk depth, and unsynced created-parent identity.
    let missing_path = base.join("does-not-exist");
    assert!(matches!(
        sync_pinned_store_root_and_ancestors_bounded(&missing_path, &pinned_base, None, 64),
        Err(LocalStoreError::StoreNotFound)
    ));
    let sibling_dir = base.join("sibling-dir");
    test_create_dir_owner_only(&sibling_dir)?;
    assert!(matches!(
        sync_pinned_store_root_and_ancestors_bounded(&sibling_dir, &pinned_base, None, 64),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        sync_pinned_store_root_and_ancestors_bounded(&base, &pinned_base, None, 0),
        Err(LocalStoreError::InvalidInput(
            "ancestor directory depth exceeds safety bound"
        ))
    ));
    assert!(matches!(
        sync_pinned_store_root_and_ancestors_bounded(
            &base,
            &pinned_base,
            Some((u64::MAX, u64::MAX)),
            128,
        ),
        Err(LocalStoreError::Io(_))
    ));

    // 5. create_and_pin_store_root_durable fails closed on empty paths, symlinks, files,
    // non-directory strict ancestors, and raced component replacements.
    assert!(matches!(
        create_and_pin_store_root_durable(Path::new(""), "floor"),
        Err(LocalStoreError::StoreNotFound)
    ));
    let dir_link = base.join("root-symlink");
    std::os::unix::fs::symlink(&sibling_dir, &dir_link)?;
    assert!(matches!(
        create_and_pin_store_root_durable(&dir_link, "floor"),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));
    assert!(matches!(
        create_and_pin_store_root_durable(&reg_path, "floor"),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));
    assert!(matches!(
        create_and_pin_store_root_durable(&reg_path.join("child"), "floor"),
        Err(LocalStoreError::Io(_))
    ));

    let raced_file_root = base.join("raced-file-root");
    assert!(matches!(
        create_and_pin_store_root_durable_with_hook(&raced_file_root, "floor", |parent, comp| {
            fs::write(parent.join(comp), b"raced-file")?;
            Ok(())
        },),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));

    let raced_loose_root = base.join("raced-loose-root");
    let mut raced_mode_checked = false;
    let raced_loose_res =
        create_and_pin_store_root_durable_with_hook(&raced_loose_root, "floor", |parent, comp| {
            let target = parent.join(comp);
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o755);
            builder.create(&target)?;
            raced_mode_checked = (fs::symlink_metadata(&target)?.permissions().mode() & 0o077) != 0;
            Ok(())
        });
    if raced_mode_checked {
        assert!(matches!(
            raced_loose_res,
            Err(LocalStoreError::PermissionDenied(
                "store directory must not be group- or world-accessible"
            ))
        ));
    }

    // 6. Existing-store locking rejects directories missing `.munio-store-kind`, and
    // initialization rejects conflicting layout entries both before and under the lock.
    let missing_marker_dir = base.join("missing-marker");
    test_create_dir_owner_only(&missing_marker_dir)?;
    let missing_marker_id = capture_dir_identity(&missing_marker_dir)?;
    assert!(matches!(
        lock_existing_store_exclusive(&missing_marker_dir, "floor", &missing_marker_id),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        lock_existing_store_shared(&missing_marker_dir, "floor", &missing_marker_id),
        Err(LocalStoreError::StoreNotFound)
    ));

    let conflict_dir = base.join("conflict-entry-dir");
    test_create_dir_owner_only(&conflict_dir)?;
    fs::write(conflict_dir.join("floors"), b"conflicting-entry")?;
    assert!(matches!(
        open_and_initialize_store_root(&conflict_dir, "receipt-journal", &["floors"]),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "receipt-journal",
            ..
        })
    ));
    let conflict_id = capture_dir_identity(&conflict_dir)?;
    assert!(matches!(
        ensure_store_kind(&conflict_dir, &conflict_id, "receipt-journal", &["floors"]),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "receipt-journal",
            ..
        })
    ));

    // 7. Numeric widening helpers fail closed with descriptive Io errors on out-of-range inputs.
    assert!(matches!(
        try_widen_to_u64(-1_i64, "negative device id"),
        Err(LocalStoreError::Io(_))
    ));
    assert!(matches!(
        try_widen_to_i64(u64::MAX, "overflow inode id"),
        Err(LocalStoreError::Io(_))
    ));

    // 8. Dangling symlink and self-referential symlink loop both reach `openat(O_NOFOLLOW)`
    // (`ELOOP`) and fail closed with `InvalidInput`.
    let dangling_link = base.join("dangling-root-link");
    std::os::unix::fs::symlink(base.join("missing-target"), &dangling_link)?;
    assert!(matches!(
        create_and_pin_store_root_durable(&dangling_link, "floor"),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));
    let loop_link = base.join("self-loop-link");
    std::os::unix::fs::symlink(&loop_link, &loop_link)?;
    assert!(matches!(
        create_and_pin_store_root_durable(&loop_link, "floor"),
        Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory"
        ))
    ));

    // 9. Unsearchable (`0o000`) directory surfaces EACCES fail-closed in `verify_existing_plain_dir`
    // without requiring `chmod(2)`.
    if rustix::process::geteuid().as_raw() != 0 {
        let noaccess = base.join("noaccess-dir");
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o000);
        builder.create(&noaccess)?;
        assert!(matches!(
            verify_existing_plain_dir(&noaccess.join("child")),
            Err(LocalStoreError::Io(_))
        ));
        let _ = fs::remove_dir(&noaccess);
    }

    // 10. Deleting `.munio-store-kind` after preflight and after lock acquisition fails closed in
    // `verify_locked_store_root` with `StoreNotFound`.
    let race_dir = base.join("marker-deleted-under-lock");
    let (race_id, init_lock) = open_and_initialize_store_root(&race_dir, "floor", &[])?;
    drop(init_lock);
    {
        let _fault_guard = fault_injection::arm();
        let marker_to_delete = race_dir.join(STORE_KIND_FILE);
        fault_injection::set_after_lock_acquired_hook(move |_dir| {
            let _ = fs::remove_file(&marker_to_delete);
        });
        assert!(matches!(
            lock_existing_store_exclusive(&race_dir, "floor", &race_id),
            Err(LocalStoreError::StoreNotFound)
        ));
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn staging_mod_boundary_and_grammar_contracts() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(MAX_STAGED_FILE_BYTES, 16 * 1024 * 1024);

    // Windows reserved stems: exact 3-byte, 4-byte COM/LPT + ASCII digit, and negative boundaries.
    for reserved in [
        b"CON".as_slice(),
        b"con",
        b"PRN",
        b"AUX",
        b"NUL",
        b"COM0",
        b"COM9",
        b"LPT1",
        b"lpt9",
    ] {
        assert!(is_windows_reserved_stem(reserved));
    }
    for allowed in [
        b"ABC".as_slice(),
        b"COMA",
        b"LPTX",
        b"FOO1",
        b"COM12",
        b"CO",
    ] {
        assert!(!is_windows_reserved_stem(allowed));
    }

    // Reserved internal names: every torn/gen/corrupt/quarantine prefix must be rejected.
    for reserved in [
        "floors.journal.torn.1",
        "pending.journal.torn.1",
        "receipts.journal.torn.1",
        "floors.journal.gen.00000001",
        "pending.journal.gen.00000001",
        "receipts.journal.gen.00000001",
        "commit.wal.corrupt.1",
        "rotation.wal.corrupt.1",
        "receipts.sealed.index.corrupt.1",
        "receipts.generations.meta.corrupt.1",
        "floors.unrelated.quarantine.1",
    ] {
        assert!(is_reserved_internal_name(reserved), "{reserved}");
    }
    assert!(!is_reserved_internal_name("ordinary-file.txt"));

    // Confined file name exact boundaries: 128 accepted, 129 rejected, leading/trailing dot rejected.
    let len_128 = "a".repeat(128);
    let len_129 = "a".repeat(129);
    assert!(validate_confined_file_name_bytes(len_128.as_bytes()).is_ok());
    assert!(validate_confined_file_name_bytes(len_129.as_bytes()).is_err());
    assert!(validate_confined_file_name_bytes(b".hidden").is_err());
    assert!(validate_confined_file_name_bytes(b"trailing.").is_err());
    assert!(validate_confined_file_name_bytes(b"").is_err());

    // Orphan temp naming accepts `.munio-store-kind` and valid confined names, rejects others.
    assert!(is_munio_orphan_temp_name_bytes(
        b".tmp..munio-store-kind.1.0"
    ));
    assert!(is_munio_orphan_temp_name_bytes(b".tmp.state.1.0"));
    assert!(!is_munio_orphan_temp_name_bytes(b".tmp..secret.1.0"));
    assert!(!is_munio_orphan_temp_name_bytes(b".tmp.bad/name.1.0"));

    // Canonical u64 accepts single-digit "0" and rejects leading zero "01".
    assert_eq!(parse_canonical_u64_bytes(b"0", "bad")?, 0);
    assert!(parse_canonical_u64_bytes(b"01", "bad").is_err());

    // Generation suffix rejects zero and non-8-digit padding while accepting canonical 00000001.
    assert_eq!(parse_generation_suffix("00000001")?, 1);
    assert!(parse_generation_suffix("00000000").is_err());
    assert!(parse_generation_suffix("1").is_err());
    assert!(parse_generation_suffix("000000001").is_err());

    let tmp_root = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let pid = std::process::id();
    let base = tmp_root.join(format!(
        "munio-mod-boundaries-{pid}-{}",
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    test_create_dir_all_owner_only(&base)?;
    let dir_id = capture_dir_identity(&base)?;

    // Exact max_bytes boundaries succeed across read_bounded_from_file, atomic_write_raw_in_dir,
    // write_unique_tagged_file_in_dir_with_seq, and write_next_generation_file_with_floor.
    let data = b"abcd";
    let written = atomic_write_raw_in_dir(&base, &dir_id, "exact.bin", data, 4)?;
    let exact_file = File::open(&written)?;
    assert_eq!(read_bounded_from_file(exact_file, 4)?, data);
    assert!(atomic_write_raw_in_dir(&base, &dir_id, "too-big.bin", b"abcde", 4).is_err());
    let seq = AtomicU64::new(0);
    let _ = write_unique_tagged_file_in_dir_with_seq(
        (&base, &dir_id),
        "tagged",
        "tag",
        data,
        4,
        &seq,
        4,
    )?;
    assert!(
        write_unique_tagged_file_in_dir_with_seq(
            (&base, &dir_id),
            "tagged",
            "tag",
            b"abcde",
            4,
            &seq,
            4,
        )
        .is_err()
    );
    let (gen_name, gen_num) = write_next_generation_file_with_floor_in_verified_dir(
        &base, &dir_id, "genbase", 0, data, 4,
    )?;
    assert_eq!(gen_num, 1);
    assert_eq!(gen_name, "genbase.gen.00000001");
    assert!(
        write_next_generation_file_with_floor_in_verified_dir(
            &base, &dir_id, "genbase", 1, b"abcde", 4,
        )
        .is_err()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        // VerifiedEntryMeta::file_id matches exact (dev, ino) of the staged file.
        let meta = fs::symlink_metadata(&written)?;
        let stat_meta = stat_regular_entry_at_dir_fd(&*dir_id.pin, "exact.bin")?
            .ok_or("expected stat_regular_entry_at_dir_fd to find exact.bin")?;
        assert_eq!(stat_meta.file_id(), (meta.dev(), meta.ino()));

        // check_plain_regular_file rejects both symlinks and directories with the exact error.
        let link = base.join("link-to-exact");
        std::os::unix::fs::symlink(&written, &link)?;
        assert!(matches!(
            check_plain_regular_file(&fs::symlink_metadata(&link)?),
            Err(LocalStoreError::InvalidInput("path must be a regular file"))
        ));
        assert!(matches!(
            check_plain_regular_file(&fs::symlink_metadata(&base)?),
            Err(LocalStoreError::InvalidInput("path must be a regular file"))
        ));

        // reclaim_orphan_init_artifacts_verified preserves a hard-linked orphan temp file
        // (nlink == 2), does not sync the directory when nothing is reclaimed, and syncs once
        // when removing a valid unlinked orphan temp file or symlink probe link while preserving
        // a non-symlink file masquerading as a probe link.
        let _fault_guard = fault_injection::arm();
        let syncs_before_noop = fault_injection::dir_sync_successes();
        let orphan_linked = base.join(format!(".tmp..munio-store-kind.{pid}.901"));
        let orphan_alias = base.join("alias-to-orphan");
        fs::write(&orphan_linked, b"keep")?;
        fs::hard_link(&orphan_linked, &orphan_alias)?;
        let fake_probe_link = base.join(format!(".tmp.nofollow-probe-link.{pid}.903"));
        fs::write(&fake_probe_link, b"not-a-symlink")?;
        assert_eq!(
            reclaim_orphan_init_artifacts_verified(&base, &dir_id)?,
            ReclaimOutcome {
                reclaimed: 0,
                completed: true,
            }
        );
        assert_eq!(fault_injection::dir_sync_successes(), syncs_before_noop);
        assert!(orphan_linked.exists());
        assert!(fake_probe_link.exists());

        let syncs_before_reclaim = fault_injection::dir_sync_successes();
        let orphan_single = base.join(format!(".tmp..munio-store-kind.{pid}.902"));
        fs::write(&orphan_single, b"remove")?;
        let real_probe_link = base.join(format!(".tmp.nofollow-probe-link.{pid}.904"));
        std::os::unix::fs::symlink(&written, &real_probe_link)?;
        assert_eq!(
            reclaim_orphan_init_artifacts_verified(&base, &dir_id)?,
            ReclaimOutcome {
                reclaimed: 2,
                completed: true,
            }
        );
        assert_eq!(
            fault_injection::dir_sync_successes(),
            syncs_before_reclaim + 1
        );
        assert!(!orphan_single.exists());
        assert!(!real_probe_link.exists());
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn staging_store_reopens_past_directory_entry_cap_and_reclaims_batches()
-> Result<(), Box<dyn std::error::Error>> {
    let base = staging_test_dir("reopen-past-dir-cap");
    let store = LocalStagingStore::open(&base)?;
    store.write_atomic("keep.bin", b"ok")?;
    drop(store);

    // Populate beyond MAX_DIRECTORY_ENTRIES with 1-byte regular files so reopen proves
    // streaming reclamation never hits the bounded collection cap.
    for idx in 0..=MAX_DIRECTORY_ENTRIES {
        fs::write(base.join(format!("e-{idx:05}.bin")), b"x")?;
    }

    // Add more than one full batch of orphaned temp files and a non-removable orphan-shaped
    // directory that must remain untouched without causing an infinite loop.
    let pid = std::process::id();
    for idx in 0..(RECLAIM_BATCH_SIZE + 5) {
        fs::write(base.join(format!(".tmp.batch.{pid}.{idx}")), b"stale")?;
    }
    let keep_dir = base.join(format!(".tmp.keepdir.{pid}.1"));
    #[cfg(unix)]
    test_create_dir_owner_only(&keep_dir)?;
    #[cfg(not(unix))]
    fs::create_dir(&keep_dir)?;

    let _guard = fault_injection::arm();
    fault_injection::reset_counts();
    let reopened = LocalStagingStore::open(&base)?;
    // 1 empty init-artifact pass + 2 batched temp-file passes (`RECLAIM_BATCH_SIZE` then 5).
    assert_eq!(fault_injection::reclaim_passes(), 3);
    assert_eq!(reopened.read("keep.bin")?, Some(b"ok".to_vec()));
    assert!(!base.join(format!(".tmp.batch.{pid}.0")).exists());
    assert!(
        !base
            .join(format!(".tmp.batch.{pid}.{}", RECLAIM_BATCH_SIZE + 4))
            .exists()
    );
    assert!(keep_dir.is_dir());

    // Also prove init-artifact reclamation advances across multiple batches.
    let dir_id = capture_dir_identity(&base)?;
    for idx in 0..(RECLAIM_BATCH_SIZE + 3) {
        fs::write(
            base.join(format!(".tmp..munio-store-kind.{pid}.{idx}")),
            b"init",
        )?;
    }
    fault_injection::reset_counts();
    assert_eq!(
        reclaim_orphan_init_artifacts_verified(&base, &dir_id)?,
        ReclaimOutcome {
            reclaimed: RECLAIM_BATCH_SIZE + 3,
            completed: true,
        }
    );
    assert_eq!(fault_injection::reclaim_passes(), 2);

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn staging_store_initializes_markerless_dir_past_entry_cap_and_refuses_unrelated()
-> Result<(), Box<dyn std::error::Error>> {
    let base = staging_test_dir("init-markerless-past-cap");
    #[cfg(unix)]
    test_create_dir_owner_only(&base)?;
    #[cfg(not(unix))]
    fs::create_dir(&base)?;

    let pid = std::process::id();
    for idx in 0..=MAX_DIRECTORY_ENTRIES {
        fs::write(
            base.join(format!(".tmp..munio-store-kind.{pid}.{idx}")),
            b"init",
        )?;
    }
    let unrelated = base.join("unrelated.bin");
    fs::write(&unrelated, b"keep")?;

    // Unrelated entry must be rejected before lock acquisition or reclamation without deleting
    // any pre-existing initialization artifacts.
    assert!(matches!(
        LocalStagingStore::open(&base),
        Err(LocalStoreError::InvalidInput(
            "cannot initialize store in a non-empty directory"
        ))
    ));
    assert!(unrelated.exists());
    assert!(!base.join(".munio.lock").exists());
    assert!(!base.join(STORE_KIND_FILE).exists());
    assert!(
        base.join(format!(".tmp..munio-store-kind.{pid}.0"))
            .exists()
    );
    assert!(
        base.join(format!(
            ".tmp..munio-store-kind.{pid}.{MAX_DIRECTORY_ENTRIES}"
        ))
        .exists()
    );

    // Once the unrelated entry is removed, first-time initialization past MAX_DIRECTORY_ENTRIES
    // streams preflight, creates the store-kind marker, and reclaims all init artifacts.
    fs::remove_file(&unrelated)?;
    let store = LocalStagingStore::open(&base)?;
    assert!(base.join(STORE_KIND_FILE).is_file());
    assert!(
        !base
            .join(format!(".tmp..munio-store-kind.{pid}.0"))
            .exists()
    );
    assert!(
        !base
            .join(format!(
                ".tmp..munio-store-kind.{pid}.{MAX_DIRECTORY_ENTRIES}"
            ))
            .exists()
    );
    store.write_atomic("ok.bin", b"ready")?;
    assert_eq!(store.read("ok.bin")?, Some(b"ready".to_vec()));

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_symlink_ancestor_marker_and_reopen_errno_classification()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::DirBuilderExt as _;

    // 1. Reopen errno classification preserves distinct failure causes.
    assert!(matches!(
        classify_store_root_reopen_errno(rustix::io::Errno::NOENT),
        LocalStoreError::StoreNotFound
    ));
    assert!(matches!(
        classify_store_root_reopen_errno(rustix::io::Errno::NOTDIR),
        LocalStoreError::StoreNotFound
    ));
    assert!(matches!(
        classify_store_root_reopen_errno(rustix::io::Errno::LOOP),
        LocalStoreError::InvalidInput("store root must be an existing directory")
    ));
    assert!(matches!(
        classify_store_root_reopen_errno(rustix::io::Errno::MLINK),
        LocalStoreError::InvalidInput("store root must be an existing directory")
    ));
    assert!(matches!(
        classify_store_root_reopen_errno(rustix::io::Errno::ACCESS),
        LocalStoreError::PermissionDenied("unable to reopen store root")
    ));
    assert!(matches!(
        classify_store_root_reopen_errno(rustix::io::Errno::PERM),
        LocalStoreError::PermissionDenied("unable to reopen store root")
    ));
    assert!(matches!(
        classify_store_root_reopen_errno(rustix::io::Errno::MFILE),
        LocalStoreError::Io(err) if err.raw_os_error() == Some(rustix::io::Errno::MFILE.raw_os_error())
    ));

    // 2. Unix store creation follows descriptor-relative real ancestors rather than rejecting
    //    a marker sitting only under the symlink's lexical parent.
    let base = staging_test_dir("symlink-ancestor-and-reopen-eacces");
    let fake_parent = base.join("fake-parent");
    let real_parent = base.join("real-parent");
    test_create_dir_all_owner_only(&fake_parent)?;
    test_create_dir_all_owner_only(&real_parent)?;
    fs::write(
        fake_parent.join(TRUST_ANCHOR_KIND_FILE),
        TEST_TRUST_ANCHOR_KIND_VALUE.as_bytes(),
    )?;
    let link_to_real = fake_parent.join("link-to-real");
    std::os::unix::fs::symlink(&real_parent, &link_to_real)?;
    let via_symlink = link_to_real.join("store");
    let pinned = create_and_pin_store_root_durable(&via_symlink, "floor")?;
    assert!(real_parent.join("store").is_dir());

    // 3. Unsearchable (0o000) parent directory surfaces PermissionDenied on reopen rather than
    //    collapsing EACCES into StoreNotFound.
    if rustix::process::geteuid().as_raw() != 0 {
        let locked_parent = base.join("locked-parent");
        let child = locked_parent.join("store");
        test_create_dir_owner_only(&locked_parent)?;
        let child_id = create_and_pin_store_root_durable(&child, "floor")?;
        drop(pinned);
        let locked_parent_000 = base.join("locked-parent-000");
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o000);
        builder.create(&locked_parent_000)?;
        let unreachable_child = locked_parent_000.join("store");
        assert!(matches!(
            sync_pinned_store_root_and_ancestors_bounded(&unreachable_child, &child_id, None, 64),
            Err(LocalStoreError::PermissionDenied(
                "unable to reopen store root"
            ))
        ));
        let _ = fs::remove_dir(&locked_parent_000);
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

/// Independently cross-check `APPLE_O_EXEC_FLAG` and Apple ancestor-walk open flags against the
/// `libc` 0.2.191 platform ABI bindings (`src/unix/bsd/apple/mod.rs`, matching Darwin
/// `<sys/fcntl.h>` `#define O_EXEC 0x40000000` and `#define O_SEARCH (O_EXEC | O_DIRECTORY)`).
#[cfg(target_vendor = "apple")]
#[test]
fn apple_o_exec_flag_matches_platform_libc_definition() -> Result<(), Box<dyn std::error::Error>> {
    let libc_o_exec = u32::try_from(libc::O_EXEC)?;
    let libc_o_search = u32::try_from(libc::O_SEARCH)?;
    let libc_o_nofollow = u32::try_from(libc::O_NOFOLLOW)?;
    let libc_o_cloexec = u32::try_from(libc::O_CLOEXEC)?;

    assert_eq!(APPLE_O_EXEC_FLAG, libc_o_exec);
    assert_eq!(
        APPLE_O_EXEC_FLAG | rustix::fs::OFlags::DIRECTORY.bits(),
        libc_o_search
    );
    assert_eq!(
        ancestor_walk_open_flags().bits(),
        libc_o_search | libc_o_nofollow | libc_o_cloexec
    );
    assert_eq!(
        ancestor_preflight_open_flags().bits(),
        libc_o_search | libc_o_cloexec
    );
    Ok(())
}

#[test]
fn orphan_reclamation_enforces_cumulative_work_budget_and_continues_on_retry()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        ReclaimWorkBudget::PRODUCTION,
        ReclaimWorkBudget {
            batch_size: RECLAIM_BATCH_SIZE,
            max_passes: RECLAIM_MAX_PASSES,
            max_visited_entries: RECLAIM_MAX_VISITED_ENTRIES,
        }
    );

    let base = staging_test_dir("reclaim-work-budget");
    let store = LocalStagingStore::open(&base)?;
    store.write_atomic("keep.bin", b"ok")?;
    drop(store);

    // Populate persistent non-orphan entries alongside orphaned temp files.
    let persistent_count = 8usize;
    for idx in 0..persistent_count {
        fs::write(base.join(format!("persist-{idx:03}.bin")), b"p")?;
    }
    let dir_id = capture_dir_identity(&base)?;
    let baseline_entries = read_dir_entry_names_verified(&base, &dir_id)?.len();
    assert!(baseline_entries > persistent_count);

    // 1. Exact entry-visit boundary with zero orphans:
    //    - `baseline_entries` completes cleanly in 1 pass (`completed == true`, 0 dir syncs).
    //    - `baseline_entries - 1` (more persistent entries than the visit budget, zero orphans)
    //      terminates bounded in 1 pass (`completed == false`, 0 dir syncs) and STILL allows
    //      `LocalStagingStore::open` to succeed without error.
    let _guard = fault_injection::arm();
    fault_injection::reset_counts();
    fault_injection::set_reclaim_budget_override(Some(ReclaimWorkBudget {
        batch_size: 2,
        max_passes: 4,
        max_visited_entries: baseline_entries,
    }));
    let syncs_before_exact = fault_injection::dir_sync_successes();
    assert_eq!(
        reclaim_orphan_temp_files_verified(&base, &dir_id)?,
        ReclaimOutcome {
            reclaimed: 0,
            completed: true,
        }
    );
    assert_eq!(fault_injection::reclaim_passes(), 1);
    assert_eq!(fault_injection::dir_sync_successes(), syncs_before_exact);

    fault_injection::reset_counts();
    fault_injection::set_reclaim_budget_override(Some(ReclaimWorkBudget {
        batch_size: 2,
        max_passes: 4,
        max_visited_entries: baseline_entries - 1,
    }));
    let syncs_before_empty_visit_exhaust = fault_injection::dir_sync_successes();
    assert_eq!(
        reclaim_orphan_temp_files_verified(&base, &dir_id)?,
        ReclaimOutcome {
            reclaimed: 0,
            completed: false,
        }
    );
    assert_eq!(fault_injection::reclaim_passes(), 1);
    assert_eq!(
        fault_injection::dir_sync_successes(),
        syncs_before_empty_visit_exhaust
    );
    fault_injection::reset_counts();
    let opened_over_visit_budget = LocalStagingStore::open(&base)?;
    // 1 init-artifact pass + 1 temp-file pass, both bounded and non-fatal.
    assert_eq!(fault_injection::reclaim_passes(), 2);
    assert_eq!(
        opened_over_visit_budget.read("keep.bin")?,
        Some(b"ok".to_vec())
    );
    drop(opened_over_visit_budget);

    // 2. Zero budget dimensions (`max_passes == 0`, `batch_size == 0`, `max_visited_entries == 0`)
    //    return a non-fatal incomplete outcome immediately with 0 passes and 0 dir syncs.
    for zero_budget in [
        ReclaimWorkBudget {
            batch_size: 2,
            max_passes: 0,
            max_visited_entries: 100,
        },
        ReclaimWorkBudget {
            batch_size: 0,
            max_passes: 4,
            max_visited_entries: 100,
        },
        ReclaimWorkBudget {
            batch_size: 2,
            max_passes: 4,
            max_visited_entries: 0,
        },
    ] {
        fault_injection::reset_counts();
        fault_injection::set_reclaim_budget_override(Some(zero_budget));
        let syncs_before_zero = fault_injection::dir_sync_successes();
        assert_eq!(
            reclaim_orphan_temp_files_verified(&base, &dir_id)?,
            ReclaimOutcome {
                reclaimed: 0,
                completed: false,
            }
        );
        assert_eq!(fault_injection::reclaim_passes(), 0);
        assert_eq!(fault_injection::dir_sync_successes(), syncs_before_zero);
    }

    // 3. Exact full final batch (`orphans == batch_size * max_passes`) with sufficient visit budget
    //    completes cleanly (`completed == true`) in exactly `max_passes` passes without false
    //    exhaustion, syncing once.
    let pid = std::process::id();
    for idx in 0..4usize {
        fs::write(base.join(format!(".tmp.exactbatch.{pid}.{idx}")), b"stale")?;
    }
    fault_injection::set_reclaim_budget_override(Some(ReclaimWorkBudget {
        batch_size: 2,
        max_passes: 2,
        max_visited_entries: 1_000,
    }));
    fault_injection::reset_counts();
    let syncs_before_exact_batch = fault_injection::dir_sync_successes();
    assert_eq!(
        reclaim_orphan_temp_files_verified(&base, &dir_id)?,
        ReclaimOutcome {
            reclaimed: 4,
            completed: true,
        }
    );
    assert_eq!(fault_injection::reclaim_passes(), 2);
    assert_eq!(
        fault_injection::dir_sync_successes(),
        syncs_before_exact_batch + 1
    );
    for idx in 0..4usize {
        assert!(!base.join(format!(".tmp.exactbatch.{pid}.{idx}")).exists());
    }

    // 4. Direct pass-budget exhaustion (`orphans > batch_size * max_passes`) returns a non-fatal
    //    incomplete outcome after syncing completed deletions (+1 sync), and a subsequent open
    //    continues and finishes cleanup cleanly.
    for idx in 0..3usize {
        fs::write(base.join(format!(".tmp.passdirect.{pid}.{idx}")), b"stale")?;
    }
    fault_injection::set_reclaim_budget_override(Some(ReclaimWorkBudget {
        batch_size: 2,
        max_passes: 1,
        max_visited_entries: 1_000,
    }));
    fault_injection::reset_counts();
    let syncs_before_direct_pass_exhaust = fault_injection::dir_sync_successes();
    assert_eq!(
        reclaim_orphan_temp_files_verified(&base, &dir_id)?,
        ReclaimOutcome {
            reclaimed: 2,
            completed: false,
        }
    );
    assert_eq!(fault_injection::reclaim_passes(), 1);
    assert_eq!(
        fault_injection::dir_sync_successes(),
        syncs_before_direct_pass_exhaust + 1
    );
    let remaining_direct = (0..3usize)
        .filter(|idx| base.join(format!(".tmp.passdirect.{pid}.{idx}")).exists())
        .count();
    assert_eq!(remaining_direct, 1);
    assert_eq!(
        reclaim_orphan_temp_files_verified(&base, &dir_id)?,
        ReclaimOutcome {
            reclaimed: 1,
            completed: true,
        }
    );

    for idx in 0..5usize {
        fs::write(base.join(format!(".tmp.passbudget.{pid}.{idx}")), b"stale")?;
    }
    fault_injection::set_reclaim_budget_override(Some(ReclaimWorkBudget {
        batch_size: 2,
        max_passes: 2,
        max_visited_entries: 1_000,
    }));
    fault_injection::reset_counts();
    let syncs_before_pass_exhaust = fault_injection::dir_sync_successes();
    let first_open = LocalStagingStore::open(&base)?;
    // 1 init-artifact pass + 2 batched temp-file passes; open succeeds with deferred cleanup.
    assert_eq!(fault_injection::reclaim_passes(), 3);
    assert!(fault_injection::dir_sync_successes() > syncs_before_pass_exhaust);
    assert_eq!(first_open.read("keep.bin")?, Some(b"ok".to_vec()));
    drop(first_open);
    let remaining_after_pass_exhaust = (0..5usize)
        .filter(|idx| base.join(format!(".tmp.passbudget.{pid}.{idx}")).exists())
        .count();
    assert_eq!(remaining_after_pass_exhaust, 1);

    // Subsequent open with the exact same budget completes the remaining orphan cleanly.
    fault_injection::reset_counts();
    let reopened = LocalStagingStore::open(&base)?;
    // 1 init-artifact pass + 1 temp-file pass (removes the final orphan).
    assert_eq!(fault_injection::reclaim_passes(), 2);
    assert_eq!(reopened.read("keep.bin")?, Some(b"ok".to_vec()));
    for idx in 0..5usize {
        assert!(!base.join(format!(".tmp.passbudget.{pid}.{idx}")).exists());
    }
    drop(reopened);

    // 5. Persistent entries exceeding the visit budget alongside orphans outside the inspected
    //    window: `max_visited_entries = 2` is strictly smaller than `baseline_entries`, so at least
    //    one entry (and possibly every orphan, depending on filesystem readdir order) lies outside
    //    the inspected window. Reclamation terminates in 1 bounded pass (`completed == false`) and
    //    `LocalStagingStore::open` succeeds cleanly without requiring repeated failures.
    for idx in 0..3usize {
        fs::write(base.join(format!(".tmp.outofwindow.{pid}.{idx}")), b"stale")?;
    }
    fault_injection::set_reclaim_budget_override(Some(ReclaimWorkBudget {
        batch_size: 2,
        max_passes: 4,
        max_visited_entries: 2,
    }));
    fault_injection::reset_counts();
    let out_of_window_outcome = reclaim_orphan_temp_files_verified(&base, &dir_id)?;
    assert!(!out_of_window_outcome.completed);
    assert!(out_of_window_outcome.reclaimed <= 2);
    assert_eq!(fault_injection::reclaim_passes(), 1);
    fault_injection::reset_counts();
    let opened_with_out_of_window_orphans = LocalStagingStore::open(&base)?;
    assert_eq!(fault_injection::reclaim_passes(), 2);
    assert_eq!(
        opened_with_out_of_window_orphans.read("keep.bin")?,
        Some(b"ok".to_vec())
    );
    drop(opened_with_out_of_window_orphans);
    // Clean up any remaining `.tmp.outofwindow.*` entries under full budget before case 6.
    fault_injection::set_reclaim_budget_override(None);
    let _ = reclaim_orphan_temp_files_verified(&base, &dir_id)?;
    for idx in 0..3usize {
        assert!(!base.join(format!(".tmp.outofwindow.{pid}.{idx}")).exists());
    }

    // 6. Multi-batch cumulative entry-visit budget exhaustion with persistent entries:
    //    with `visit_budget = baseline_entries + 2`, `batch_size = 2`, and
    //    `orphan_count = visit_budget + 4`, pigeonhole holds under EVERY filesystem readdir order
    //    (including lexicographically sorted NTFS where `.tmp.*` precedes persistent files):
    //    - pass 1 visits at most `baseline_entries + 2` entries and therefore must find and delete
    //      at least 2 orphans (triggering exactly 1 directory sync before returning),
    //    - across all passes of the first call, at most `visit_budget` entries can be visited so
    //      at most `visit_budget` orphans can be deleted, leaving at least 4 remaining orphans,
    //    - `max_passes = visit_budget + 2` strictly exceeds the maximum passes achievable within
    //      `visit_budget`, guaranteeing the entry-visit budget triggers before the pass budget,
    //    - repeated bounded calls strictly reduce remaining orphans until `completed == true`.
    let visit_budget = baseline_entries + 2;
    let orphan_count = visit_budget + 4;
    let max_visit_passes = (visit_budget / 2) + 1;
    for idx in 0..orphan_count {
        fs::write(base.join(format!(".tmp.visitbudget.{pid}.{idx}")), b"stale")?;
    }
    fault_injection::set_reclaim_budget_override(Some(ReclaimWorkBudget {
        batch_size: 2,
        max_passes: visit_budget + 2,
        max_visited_entries: visit_budget,
    }));
    fault_injection::reset_counts();
    let syncs_before_visit_exhaust = fault_injection::dir_sync_successes();
    let first_visit_outcome = reclaim_orphan_temp_files_verified(&base, &dir_id)?;
    assert!(!first_visit_outcome.completed);
    assert!(first_visit_outcome.reclaimed >= 2);
    assert!(
        (1..=max_visit_passes).contains(&fault_injection::reclaim_passes()),
        "unexpected reclaim pass count: {} (expected 1..={max_visit_passes})",
        fault_injection::reclaim_passes()
    );
    assert_eq!(
        fault_injection::dir_sync_successes(),
        syncs_before_visit_exhaust + 1
    );
    let mut remaining = (0..orphan_count)
        .filter(|idx| base.join(format!(".tmp.visitbudget.{pid}.{idx}")).exists())
        .count();
    assert_eq!(remaining, orphan_count - first_visit_outcome.reclaimed);
    assert!(
        remaining >= 4 && remaining <= orphan_count - 2,
        "expected partial forward progress, got {remaining} remaining out of {orphan_count}"
    );

    // Repeated bounded calls make strict forward progress and finish reclamation cleanly while
    // preserving every persistent file.
    let mut finished = false;
    for _ in 0..orphan_count {
        let outcome = reclaim_orphan_temp_files_verified(&base, &dir_id)?;
        if outcome.completed {
            finished = true;
            break;
        }
        let next_remaining = (0..orphan_count)
            .filter(|idx| base.join(format!(".tmp.visitbudget.{pid}.{idx}")).exists())
            .count();
        assert!(
            next_remaining < remaining,
            "follow-up call must strictly reduce remaining orphans ({next_remaining} vs {remaining})"
        );
        remaining = next_remaining;
    }
    assert!(
        finished,
        "bounded continuation loop must finish orphan reclamation"
    );

    // 7. Exact post-pass `visited >= max_visited_entries` guard when a `(batch_size + 1)`-th
    //    orphan is confirmed on the final permitted visit: an isolated directory containing ONLY
    //    3 orphans guarantees `visited == 3 == max_visited_entries` when `more_orphans_confirmed`
    //    triggers on pass 1 regardless of filesystem readdir order, so pass 1 stops immediately
    //    without running a wasted second pass (and kills `>=` -> `>` mutants deterministically).
    let exact_dir = staging_test_dir("reclaim-exact-visit-post-pass");
    test_create_dir_all_owner_only(&exact_dir)?;
    let exact_dir_id = capture_dir_identity(&exact_dir)?;
    let exact_post_pass_orphans = 3usize;
    for idx in 0..exact_post_pass_orphans {
        fs::write(
            exact_dir.join(format!(".tmp.exactvisit.{pid}.{idx}")),
            b"stale",
        )?;
    }
    fault_injection::set_reclaim_budget_override(Some(ReclaimWorkBudget {
        batch_size: 2,
        max_passes: 4,
        max_visited_entries: exact_post_pass_orphans,
    }));
    fault_injection::reset_counts();
    let exact_post_outcome = reclaim_orphan_temp_files_verified(&exact_dir, &exact_dir_id)?;
    assert_eq!(
        exact_post_outcome,
        ReclaimOutcome {
            reclaimed: 2,
            completed: false,
        }
    );
    assert_eq!(fault_injection::reclaim_passes(), 1);
    fault_injection::reset_counts();
    assert_eq!(
        reclaim_orphan_temp_files_verified(&exact_dir, &exact_dir_id)?,
        ReclaimOutcome {
            reclaimed: 1,
            completed: true,
        }
    );
    assert_eq!(fault_injection::reclaim_passes(), 1);
    for idx in 0..exact_post_pass_orphans {
        assert!(
            !exact_dir
                .join(format!(".tmp.exactvisit.{pid}.{idx}"))
                .exists()
        );
    }
    let _ = fs::remove_dir_all(&exact_dir);
    for idx in 0..persistent_count {
        assert!(base.join(format!("persist-{idx:03}.bin")).is_file());
    }
    for idx in 0..orphan_count {
        assert!(!base.join(format!(".tmp.visitbudget.{pid}.{idx}")).exists());
    }

    fault_injection::set_reclaim_budget_override(None);
    let _ = fs::remove_dir_all(&base);
    Ok(())
}

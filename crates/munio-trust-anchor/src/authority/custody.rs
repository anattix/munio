//! OS directory locking, kind-marker custody, and durable append-with-rollback helpers.

use std::fs::{File, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use munio_contracts::ids::{
    HIGH_WATER_KIND_VALUE, TRUST_ANCHOR_KIND_FILE as ANCHOR_KIND_FILE,
    TRUST_ANCHOR_KIND_VALUE as ANCHOR_KIND_VALUE,
};

use super::high_water::{encode_anchor_id, read_anchor_id_file};
use super::{
    ANCHOR_ID_FILE, ANCHOR_LOCK_FILE, AnchorDirLock, DEFAULT_LOCK_TIMEOUT, HIGH_WATER_ID_FILE,
    HIGH_WATER_MANIFEST_FILE, INITIAL_LOCK_BACKOFF, LogFileStamp, MAX_LOCK_BACKOFF,
    MAX_LOG_BYTES_CEILING, TENANTS_DIR,
};
use crate::error::TrustAnchorError;
use crate::fs_guard::{
    ChildStat, HIGH_WATER_KIND_FILE, TrustedDirHandle, current_effective_uid,
    ensure_supported_platform, read_file_bounded, same_unix_file_identity,
    validate_unix_custody_dir_mode_and_owner, validate_unix_custody_file_metadata,
};
use crate::model::AnchorId;

pub(super) fn io_err(err: std::io::Error) -> TrustAnchorError {
    TrustAnchorError::Io(err.to_string())
}

pub(super) const fn validate_max_log_bytes(max_log_bytes: u64) -> Result<(), TrustAnchorError> {
    if max_log_bytes == 0 {
        return Err(TrustAnchorError::InvalidInput("max_log_bytes must be > 0"));
    }
    if max_log_bytes > MAX_LOG_BYTES_CEILING {
        return Err(TrustAnchorError::InvalidInput(
            "max_log_bytes exceeds MAX_LOG_BYTES_CEILING",
        ));
    }
    Ok(())
}

pub(super) fn validate_optional_child_stat(
    stat: Option<ChildStat>,
    expect_dir: bool,
) -> Result<bool, TrustAnchorError> {
    let Some(c) = stat else {
        return Ok(false);
    };
    if c.is_symlink {
        return Err(TrustAnchorError::CorruptLog(
            "symlink refused inside anchor directory",
        ));
    }
    if expect_dir && !c.is_dir {
        return Err(TrustAnchorError::CorruptLog(
            "expected directory inside anchor store",
        ));
    }
    if !expect_dir && !c.is_file {
        return Err(TrustAnchorError::CorruptLog(
            "expected regular file inside anchor store",
        ));
    }
    let euid = current_effective_uid()?;
    if expect_dir {
        validate_unix_custody_dir_mode_and_owner(c.mode, c.uid, euid)?;
    } else {
        validate_unix_custody_file_metadata(c.mode, c.uid, euid, c.nlink)?;
    }
    Ok(true)
}

pub(super) fn acquire_lock_with_timeout(
    file: File,
    exclusive: bool,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    let Some(limit) = Instant::now().checked_add(timeout) else {
        return Err(TrustAnchorError::InvalidInput(
            "lock timeout overflows monotonic clock deadline",
        ));
    };
    let mut backoff = INITIAL_LOCK_BACKOFF;
    loop {
        let res = if exclusive {
            file.try_lock()
        } else {
            file.try_lock_shared()
        };
        match res {
            Ok(()) => return Ok(file),
            Err(TryLockError::Error(err)) => return Err(io_err(err)),
            Err(TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= limit {
                    return Err(TrustAnchorError::LockContention);
                }
                let sleep_for = backoff.min(limit.saturating_duration_since(now));
                thread::sleep(sleep_for);
                backoff = backoff.saturating_mul(2).min(MAX_LOCK_BACKOFF);
            }
        }
    }
}

/// Acquire a bounded-wait exclusive OS lock on `lock_file` inside `root_dir` and re-verify the
/// locked descriptor's `(dev, ino)` identity, link count (`nlink == 1`), owner, and permissions
/// immediately after acquisition.
///
/// The lock file is NEVER unlinked on contention or error so concurrent writers always serialize
/// on the same inode.
///
/// **Lock-namespace custody invariant:** Re-verifying `(dev, ino)` and `nlink == 1` after `flock`
/// detects lock-file unlink or replacement while waiting, but cannot prevent an out-of-band actor
/// with write permission to the custody directory from deleting the lock file *after* entry into a
/// critical section. Operators MUST exclude anchor and high-water directories from tmp-cleaners
/// and require full process quiescence before maintenance on lock files.
pub(super) fn acquire_named_exclusive_lock_handle(
    root_dir: &TrustedDirHandle,
    lock_file: &str,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    let file = root_dir.open_or_create_lock_file_rw(lock_file)?;
    let locked = acquire_lock_with_timeout(file, true, timeout)?;
    let _ = root_dir.verify_opened_file_matches_child(lock_file, &locked)?;
    Ok(locked)
}

/// Acquire a bounded-wait exclusive OS lock on an already-existing `lock_file` inside `root_dir`,
/// failing closed if the lock file is missing without ever recreating it, and re-verify the locked
/// descriptor's `(dev, ino)` identity, link count (`nlink == 1`), owner, and permissions
/// immediately after acquisition.
pub(super) fn acquire_named_exclusive_existing_lock_handle(
    root_dir: &TrustedDirHandle,
    lock_file: &str,
    missing_msg: &'static str,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    let Some((file, _)) = root_dir.open_file_rw_existing(lock_file)? else {
        return Err(TrustAnchorError::CorruptLog(missing_msg));
    };
    let locked = acquire_lock_with_timeout(file, true, timeout)?;
    let _ = root_dir.verify_opened_file_matches_child(lock_file, &locked)?;
    Ok(locked)
}

/// Acquire a bounded-wait shared OS lock on `lock_file` inside `root_dir`, failing closed if the
/// lock file is missing without ever creating it, and re-verify the locked descriptor's
/// `(dev, ino)` identity, link count (`nlink == 1`), owner, and permissions immediately after
/// acquisition.
pub(super) fn acquire_named_shared_lock_handle(
    root_dir: &TrustedDirHandle,
    lock_file: &str,
    missing_msg: &'static str,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    let Some(file) = root_dir.open_file_readonly(lock_file)? else {
        return Err(TrustAnchorError::CorruptLog(missing_msg));
    };
    let locked = acquire_lock_with_timeout(file, false, timeout)?;
    let _ = root_dir.verify_opened_file_matches_child(lock_file, &locked)?;
    Ok(locked)
}

/// Acquire a bounded-wait exclusive OS lock on an already-initialized anchor directory lock file,
/// failing closed if `.munio-anchor.lock` is missing without ever recreating it.
pub(super) fn acquire_exclusive_lock_handle(
    root_dir: &TrustedDirHandle,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    acquire_named_exclusive_existing_lock_handle(
        root_dir,
        ANCHOR_LOCK_FILE,
        "missing anchor lock file",
        timeout,
    )
}

/// Acquire a bounded-wait shared OS lock on the anchor directory lock file, failing closed if
/// `.munio-anchor.lock` is missing without ever creating it.
pub(super) fn acquire_shared_lock_handle(
    root_dir: &TrustedDirHandle,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    acquire_named_shared_lock_handle(
        root_dir,
        ANCHOR_LOCK_FILE,
        "missing anchor lock file",
        timeout,
    )
}

pub(super) fn collect_cleanup_failure(
    failures: &mut Vec<String>,
    label: &str,
    result: Result<(), TrustAnchorError>,
) {
    if let Err(err) = result {
        failures.push(format!("{label}: {err}"));
    }
}

pub(super) fn finish_with_cleanup_failures(
    primary: TrustAnchorError,
    failures: Vec<String>,
) -> TrustAnchorError {
    if failures.is_empty() {
        primary
    } else {
        TrustAnchorError::RollbackFailed {
            primary: primary.to_string(),
            rollback: failures.join("; "),
        }
    }
}

pub(super) fn cleanup_uncommitted_high_water_init(
    root_dir: &TrustedDirHandle,
    tenants_existed: bool,
    cleanup_failures: &mut Vec<String>,
) {
    match root_dir.stat_child(HIGH_WATER_KIND_FILE) {
        Ok(None) => {
            collect_cleanup_failure(
                cleanup_failures,
                "unlink high-water manifest",
                root_dir.unlink_child(HIGH_WATER_MANIFEST_FILE).map(|_| ()),
            );
            collect_cleanup_failure(
                cleanup_failures,
                "unlink high-water store id",
                root_dir.unlink_child(HIGH_WATER_ID_FILE).map(|_| ()),
            );
            collect_cleanup_failure(cleanup_failures, "sync high-water root", root_dir.sync());
        }
        Ok(Some(_)) => {}
        Err(stat_err) => {
            cleanup_failures.push(format!("stat high-water kind marker: {stat_err}"));
        }
    }
    cleanup_tenants_dir_after_kind_write_error(
        root_dir,
        HIGH_WATER_KIND_FILE,
        tenants_existed,
        cleanup_failures,
    );
}

pub(super) fn cleanup_tenants_dir_after_kind_write_error(
    root_dir: &TrustedDirHandle,
    kind_file: &str,
    tenants_existed: bool,
    cleanup_failures: &mut Vec<String>,
) {
    // NEVER remove `tenants/` unless `kind_file` is confirmed absent on disk (for example when
    // `PostCommitSyncFailed` occurred after the atomic rename or `stat_child` itself fails) and
    // `tenants/` was freshly created by this call.
    if tenants_existed {
        return;
    }
    match root_dir.stat_child(kind_file) {
        Ok(None) => {
            collect_cleanup_failure(
                cleanup_failures,
                "remove empty tenants directory",
                root_dir.remove_empty_subdir(TENANTS_DIR).map(|_| ()),
            );
            collect_cleanup_failure(cleanup_failures, "sync root after cleanup", root_dir.sync());
        }
        Ok(Some(_)) => {}
        Err(stat_err) => {
            cleanup_failures.push(format!("stat {kind_file} during cleanup: {stat_err}"));
        }
    }
}

pub(super) fn verify_dir_kind_marker(
    root_dir: &TrustedDirHandle,
    kind_file: &str,
    kind_value: &str,
    missing_msg: &'static str,
    mismatch_msg: &'static str,
) -> Result<(), TrustAnchorError> {
    let Some(mut file) = root_dir.open_file_readonly(kind_file)? else {
        return Err(TrustAnchorError::CorruptLog(missing_msg));
    };
    let raw = read_file_bounded(
        &mut file,
        kind_value.len() as u64,
        TrustAnchorError::CorruptLog(mismatch_msg),
    )?;
    if raw.as_slice() != kind_value.as_bytes() {
        return Err(TrustAnchorError::CorruptLog(mismatch_msg));
    }
    Ok(())
}

pub(super) fn verify_anchor_kind_marker(
    root_dir: &TrustedDirHandle,
) -> Result<(), TrustAnchorError> {
    verify_dir_kind_marker(
        root_dir,
        ANCHOR_KIND_FILE,
        ANCHOR_KIND_VALUE,
        "missing anchor directory kind marker",
        "anchor directory kind marker mismatch",
    )
}

pub(super) fn verify_high_water_kind_marker(
    root_dir: &TrustedDirHandle,
) -> Result<(), TrustAnchorError> {
    verify_dir_kind_marker(
        root_dir,
        HIGH_WATER_KIND_FILE,
        HIGH_WATER_KIND_VALUE,
        "missing high-water store kind marker",
        "high-water store kind marker mismatch",
    )
}

pub(super) fn tenants_dir_stat_matches(
    tenants_stat: &ChildStat,
    expected_dev: u64,
    expected_ino: u64,
) -> bool {
    !tenants_stat.is_symlink
        && tenants_stat.is_dir
        && same_unix_file_identity(
            expected_dev,
            tenants_stat.dev,
            expected_ino,
            tenants_stat.ino,
        )
}

#[derive(Clone, Copy)]
pub(super) struct IsolatedDirSpec {
    kind_file: &'static str,
    kind_value: &'static str,
    missing_kind_msg: &'static str,
    mismatch_kind_msg: &'static str,
    missing_tenants_msg: &'static str,
    changed_tenants_msg: &'static str,
}

pub(super) const ANCHOR_DIR_SPEC: IsolatedDirSpec = IsolatedDirSpec {
    kind_file: ANCHOR_KIND_FILE,
    kind_value: ANCHOR_KIND_VALUE,
    missing_kind_msg: "missing anchor directory kind marker",
    mismatch_kind_msg: "anchor directory kind marker mismatch",
    missing_tenants_msg: "missing anchor tenants directory",
    changed_tenants_msg: "anchor tenants directory identity changed",
};

pub(super) const HIGH_WATER_DIR_SPEC: IsolatedDirSpec = IsolatedDirSpec {
    kind_file: HIGH_WATER_KIND_FILE,
    kind_value: HIGH_WATER_KIND_VALUE,
    missing_kind_msg: "missing high-water store kind marker",
    mismatch_kind_msg: "high-water store kind marker mismatch",
    missing_tenants_msg: "missing high-water tenants directory",
    changed_tenants_msg: "high-water tenants directory identity changed",
};

pub(super) fn verify_isolated_dir_handles(
    root_dir: &TrustedDirHandle,
    tenants_dir: &TrustedDirHandle,
    spec: IsolatedDirSpec,
) -> Result<(), TrustAnchorError> {
    root_dir.verify_self()?;
    verify_dir_kind_marker(
        root_dir,
        spec.kind_file,
        spec.kind_value,
        spec.missing_kind_msg,
        spec.mismatch_kind_msg,
    )?;
    let Some(tenants_stat) = root_dir.stat_child(TENANTS_DIR)? else {
        return Err(TrustAnchorError::CorruptLog(spec.missing_tenants_msg));
    };
    let (expected_dev, expected_ino) = tenants_dir.dev_ino();
    if !tenants_dir_stat_matches(&tenants_stat, expected_dev, expected_ino) {
        return Err(TrustAnchorError::CorruptLog(spec.changed_tenants_msg));
    }
    tenants_dir.verify_self()?;
    Ok(())
}

pub(super) fn verify_anchor_handles(
    root_dir: &TrustedDirHandle,
    tenants_dir: &TrustedDirHandle,
) -> Result<AnchorId, TrustAnchorError> {
    verify_isolated_dir_handles(root_dir, tenants_dir, ANCHOR_DIR_SPEC)?;
    read_anchor_id_file(
        root_dir,
        ANCHOR_ID_FILE,
        "missing anchor directory identity marker",
    )
}

pub(super) fn initialize_anchor_dir_locked_handles(
    root: &Path,
    timeout: Duration,
) -> Result<(AnchorDirLock, TrustedDirHandle), TrustAnchorError> {
    ensure_supported_platform()?;

    // Pre-validate every pre-existing child BEFORE opening or creating `.munio-anchor.lock` so
    // an invalid, overlapping, or populated non-anchor directory is never mutated. If
    // `.munio-anchor.lock` already exists (for example during concurrent initialization or crash
    // recovery), defer the allowlist scan until after acquiring the exclusive lock.
    let (root_dir, kind_present) = if let Some(existing) =
        TrustedDirHandle::open_existing_optional(root)?
    {
        let _ = validate_optional_child_stat(existing.stat_child(ANCHOR_LOCK_FILE)?, false)?;
        let kind_present =
            validate_optional_child_stat(existing.stat_child(ANCHOR_KIND_FILE)?, false)?;
        let tenants_present =
            validate_optional_child_stat(existing.stat_child(TENANTS_DIR)?, true)?;
        if !kind_present {
            let unexpected_root =
                existing.has_entries_outside_allowlist(&[ANCHOR_LOCK_FILE, TENANTS_DIR])?;
            let unexpected_tenants = if tenants_present
                && let Some(existing_tenants) = existing.open_subdir(TENANTS_DIR)?
            {
                existing_tenants.has_entries_outside_allowlist(&[])?
            } else {
                false
            };
            if (unexpected_root || unexpected_tenants)
                && existing.stat_child(ANCHOR_LOCK_FILE)?.is_none()
            {
                return Err(TrustAnchorError::CorruptLog(if unexpected_root {
                    "cannot initialize anchor directory with unexpected pre-existing entries"
                } else {
                    "cannot initialize anchor directory with non-empty pre-existing tenants directory"
                }));
            }
        }
        (existing, kind_present)
    } else {
        (TrustedDirHandle::open_or_create_dir_all(root)?, false)
    };

    // Acquire exclusive lock without ever unlinking the lock file on contention or error.
    // Explicit creation is restricted to fresh/uninitialized directories (where
    // `.munio-anchor-kind` does not yet exist); reopening an already-initialized anchor directory
    // whose `.munio-anchor.lock` was deleted fails closed instead of silently recreating a new
    // lock inode beside an active reader/writer holding an unlinked inode.
    let lock = if kind_present {
        acquire_named_exclusive_existing_lock_handle(
            &root_dir,
            ANCHOR_LOCK_FILE,
            "missing anchor lock file",
            timeout,
        )?
    } else {
        acquire_named_exclusive_lock_handle(&root_dir, ANCHOR_LOCK_FILE, timeout)?
    };
    root_dir.verify_self()?;
    let _ = root_dir.sweep_abandoned_temp_files()?;

    if let Some(mut kind_file) = root_dir.open_file_readonly(ANCHOR_KIND_FILE)? {
        let raw = read_file_bounded(
            &mut kind_file,
            ANCHOR_KIND_VALUE.len() as u64,
            TrustAnchorError::CorruptLog("anchor directory kind marker mismatch"),
        )?;
        if raw.as_slice() != ANCHOR_KIND_VALUE.as_bytes() {
            return Err(TrustAnchorError::CorruptLog(
                "anchor directory kind marker mismatch",
            ));
        }
        // An already-initialized anchor directory MUST already contain `tenants/` and a valid
        // `.munio-anchor-id`; never recreate a deleted `tenants/` subtree because doing so would
        // silently reset floors to genesis.
        let Some(tenants_dir) = root_dir.open_subdir(TENANTS_DIR)? else {
            return Err(TrustAnchorError::CorruptLog(
                "missing anchor tenants directory",
            ));
        };
        let _ = read_anchor_id_file(
            &root_dir,
            ANCHOR_ID_FILE,
            "missing anchor directory identity marker",
        )?;
        let _ = tenants_dir.sweep_abandoned_temp_files()?;
        return Ok((
            AnchorDirLock {
                _file: lock,
                root_dir,
                is_exclusive: true,
            },
            tenants_dir,
        ));
    }

    // Refuse any unexpected pre-existing entries BEFORE unlinking `.munio-anchor-id` during
    // crash recovery so a corrupted directory containing pairing markers or foreign files fails
    // closed without destructive mutation.
    if root_dir.has_entries_outside_allowlist(&[ANCHOR_LOCK_FILE, TENANTS_DIR, ANCHOR_ID_FILE])? {
        return Err(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with unexpected pre-existing entries",
        ));
    }

    // Recover an interrupted initialization that crashed after writing `.munio-anchor-id` but
    // before committing `.munio-anchor-kind`. Non-empty `tenants/` directories always fail closed.
    let tenants_empty_or_absent = match root_dir.open_subdir(TENANTS_DIR)? {
        Some(existing_tenants) => !existing_tenants.has_entries_outside_allowlist(&[])?,
        None => true,
    };
    if tenants_empty_or_absent && let Some(id_stat) = root_dir.stat_child(ANCHOR_ID_FILE)? {
        let _ = validate_optional_child_stat(Some(id_stat), false)?;
        let _ = root_dir.unlink_child(ANCHOR_ID_FILE)?;
        root_dir.sync()?;
    }

    // Fresh initialization: refuse any unexpected pre-existing entries under the exclusive lock
    // before creating `tenants/` and committing `.munio-anchor-id` + `.munio-anchor-kind`.
    if root_dir.has_entries_outside_allowlist(&[ANCHOR_LOCK_FILE, TENANTS_DIR])? {
        return Err(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with unexpected pre-existing entries",
        ));
    }
    let tenants_existed = root_dir.stat_child(TENANTS_DIR)?.is_some();
    let tenants_dir = root_dir.open_or_create_subdir(TENANTS_DIR)?;
    let _ = tenants_dir.sweep_abandoned_temp_files()?;
    if tenants_existed && tenants_dir.has_entries_outside_allowlist(&[])? {
        return Err(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with non-empty pre-existing tenants directory",
        ));
    }

    let anchor_id = AnchorId::generate_random()?;
    let encoded_id = encode_anchor_id(anchor_id);
    if let Err(err) = root_dir.atomic_write_child(ANCHOR_ID_FILE, encoded_id.as_bytes()) {
        let mut cleanup_failures = Vec::new();
        cleanup_tenants_dir_after_kind_write_error(
            &root_dir,
            ANCHOR_KIND_FILE,
            tenants_existed,
            &mut cleanup_failures,
        );
        return Err(finish_with_cleanup_failures(err, cleanup_failures));
    }

    if let Err(err) = root_dir.atomic_write_child(ANCHOR_KIND_FILE, ANCHOR_KIND_VALUE.as_bytes()) {
        // NEVER remove `tenants/` or `.munio-anchor-id` unless `.munio-anchor-kind` is confirmed
        // absent on disk (for example when `PostCommitSyncFailed` occurred after the atomic rename
        // or `stat_child` itself fails); doing so would leave a valid anchor marker without
        // `tenants/` or `.munio-anchor-id` and wedge subsequent opens.
        let mut cleanup_failures = Vec::new();
        match root_dir.stat_child(ANCHOR_KIND_FILE) {
            Ok(None) => {
                collect_cleanup_failure(
                    &mut cleanup_failures,
                    "unlink anchor id",
                    root_dir.unlink_child(ANCHOR_ID_FILE).map(|_| ()),
                );
                collect_cleanup_failure(&mut cleanup_failures, "sync anchor root", root_dir.sync());
            }
            Ok(Some(_)) => {}
            Err(stat_err) => {
                cleanup_failures.push(format!("stat anchor kind marker: {stat_err}"));
            }
        }
        cleanup_tenants_dir_after_kind_write_error(
            &root_dir,
            ANCHOR_KIND_FILE,
            tenants_existed,
            &mut cleanup_failures,
        );
        return Err(finish_with_cleanup_failures(err, cleanup_failures));
    }

    Ok((
        AnchorDirLock {
            _file: lock,
            root_dir,
            is_exclusive: true,
        },
        tenants_dir,
    ))
}

/// Initialize or verify the isolated anchor directory marker and `tenants/` subdirectory with an
/// explicit lock acquisition deadline while returning the held exclusive [`AnchorDirLock`].
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, or marker violations.
pub fn initialize_anchor_dir_locked_with_timeout(
    root: &Path,
    timeout: Duration,
) -> Result<AnchorDirLock, TrustAnchorError> {
    let (lock, _) = initialize_anchor_dir_locked_handles(root, timeout)?;
    Ok(lock)
}

/// Initialize or verify the isolated anchor directory marker and `tenants/` subdirectory while
/// returning the held exclusive [`AnchorDirLock`].
///
/// Callers that must serialize additional directory initialization metadata (such as an isolated
/// principal binding file) under the same critical section should hold the returned lock guard
/// until their metadata write completes.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, or marker violations.
pub fn initialize_anchor_dir_locked(root: &Path) -> Result<AnchorDirLock, TrustAnchorError> {
    initialize_anchor_dir_locked_with_timeout(root, DEFAULT_LOCK_TIMEOUT)
}

/// Initialize or verify the isolated anchor directory marker and `tenants/` subdirectory.
///
/// Refuses symlinked directories, group/world-writable or foreign-owned paths, non-anchor
/// directories (such as a local floor store directory), and lock contention.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, or marker violations.
pub fn initialize_anchor_dir(root: &Path) -> Result<(), TrustAnchorError> {
    initialize_anchor_dir_locked(root).map(|_| ())
}

/// Verify an existing isolated anchor directory and acquire a shared [`AnchorDirLock`] using an
/// explicit lock acquisition deadline, without ever creating `.munio-anchor.lock`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, marker, or lock failures.
pub fn lock_anchor_dir_shared_with_timeout(
    root: &Path,
    timeout: Duration,
) -> Result<AnchorDirLock, TrustAnchorError> {
    let (root_dir, tenants_dir) = verify_existing_anchor_dir(root)?;
    let lock = acquire_shared_lock_handle(&root_dir, timeout)?;
    let _ = verify_anchor_handles(&root_dir, &tenants_dir)?;
    Ok(AnchorDirLock {
        _file: lock,
        root_dir,
        is_exclusive: false,
    })
}

/// Verify an existing isolated anchor directory and acquire a shared [`AnchorDirLock`] without
/// ever creating `.munio-anchor.lock`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, marker, or lock failures.
pub fn lock_anchor_dir_shared(root: &Path) -> Result<AnchorDirLock, TrustAnchorError> {
    lock_anchor_dir_shared_with_timeout(root, DEFAULT_LOCK_TIMEOUT)
}

/// Verify an existing isolated anchor directory and acquire an exclusive [`AnchorDirLock`] using
/// an explicit lock acquisition deadline, without ever creating `.munio-anchor.lock`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, marker, or lock failures.
pub fn lock_anchor_dir_exclusive_with_timeout(
    root: &Path,
    timeout: Duration,
) -> Result<AnchorDirLock, TrustAnchorError> {
    let (root_dir, tenants_dir) = verify_existing_anchor_dir(root)?;
    let lock = acquire_exclusive_lock_handle(&root_dir, timeout)?;
    let _ = verify_anchor_handles(&root_dir, &tenants_dir)?;
    Ok(AnchorDirLock {
        _file: lock,
        root_dir,
        is_exclusive: true,
    })
}

/// Verify an existing isolated anchor directory and acquire an exclusive [`AnchorDirLock`]
/// without ever creating `.munio-anchor.lock`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, marker, or lock failures.
pub fn lock_anchor_dir_exclusive(root: &Path) -> Result<AnchorDirLock, TrustAnchorError> {
    lock_anchor_dir_exclusive_with_timeout(root, DEFAULT_LOCK_TIMEOUT)
}

/// Verify an existing anchor directory marker, `tenants/` subdirectory, permissions, and ownership
/// without creating files, returning descriptor-pinned handles for both `root` and `tenants/`.
pub(super) fn verify_existing_anchor_dir(
    root: &Path,
) -> Result<(TrustedDirHandle, TrustedDirHandle), TrustAnchorError> {
    ensure_supported_platform()?;
    let root_dir = TrustedDirHandle::open_existing(root)?;
    verify_anchor_kind_marker(&root_dir)?;
    let Some(tenants_dir) = root_dir.open_subdir(TENANTS_DIR)? else {
        return Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory",
        ));
    };
    Ok((root_dir, tenants_dir))
}

pub(super) fn finish_append_with_rollback<T, W, R>(
    ctx: &mut T,
    write_op: W,
    rollback_op: R,
) -> Result<LogFileStamp, TrustAnchorError>
where
    W: FnOnce(&mut T) -> Result<LogFileStamp, TrustAnchorError>,
    R: FnOnce(&mut T) -> Result<(), TrustAnchorError>,
{
    match write_op(ctx) {
        Ok(stamp) => Ok(stamp),
        Err(primary) => match rollback_op(ctx) {
            Ok(()) => Err(primary),
            Err(rollback) => Err(TrustAnchorError::RollbackFailed {
                primary: primary.to_string(),
                rollback: rollback.to_string(),
            }),
        },
    }
}

/// Append one LF-terminated canonical log line in O(1) I/O without rewriting existing log entries.
///
/// Enforces owner-only creation mode (`0o600`), symlink refusal, and descriptor-pinned owner/mode
/// validation. On a partial write or sync failure, rolls back the file length to `prior_len` and
/// syncs the file and parent directory; if rollback itself fails, surfaces
/// [`TrustAnchorError::RollbackFailed`] instead of discarding the rollback error.
pub(super) fn append_line_durable(
    tenants_dir: &TrustedDirHandle,
    log_name: &str,
    prior_stamp: Option<LogFileStamp>,
    line_bytes: &[u8],
) -> Result<LogFileStamp, TrustAnchorError> {
    let prior_len = prior_stamp.map_or(0, |s| s.len);
    let mut file = tenants_dir.open_or_create_file_rw(log_name)?;
    let current_meta = file.metadata().map_err(io_err)?;
    if current_meta.len() != prior_len {
        return Err(TrustAnchorError::CorruptLog(
            "tenant anchor log length changed before append",
        ));
    }
    #[cfg(unix)]
    if let Some(expected_stamp) = prior_stamp {
        let current_stamp = LogFileStamp::from_metadata(&current_meta);
        if !same_unix_file_identity(
            expected_stamp.dev,
            current_stamp.dev,
            expected_stamp.ino,
            current_stamp.ino,
        ) {
            return Err(TrustAnchorError::CorruptLog(
                "tenant anchor log identity changed before append",
            ));
        }
        if current_stamp != expected_stamp {
            return Err(TrustAnchorError::CorruptLog(
                "tenant anchor log metadata changed before append",
            ));
        }
    }
    finish_append_with_rollback(
        &mut file,
        |f| {
            let _ = f.seek(SeekFrom::End(0)).map_err(io_err)?;
            f.write_all(line_bytes).map_err(io_err)?;
            f.sync_all().map_err(io_err)?;
            tenants_dir.sync()?;
            let updated_meta = f.metadata().map_err(io_err)?;
            Ok(LogFileStamp::from_metadata(&updated_meta))
        },
        |f| {
            if prior_stamp.is_none() {
                let _ = tenants_dir.unlink_child(log_name)?;
                tenants_dir.sync()
            } else {
                f.set_len(prior_len).map_err(io_err)?;
                f.sync_all().map_err(io_err)?;
                tenants_dir.sync()
            }
        },
    )
}

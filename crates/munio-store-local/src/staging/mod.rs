//! Crash-safe atomic file staging, directory fsync, orphan staging reclamation, store-kind
//! isolation, and OS-backed exclusive and shared directory locks.
//!
//! # Platform Guarantees
//!
//! - On Unix (`cfg(unix)`): directory-flush crash durability applies on Unix (subject to
//!   underlying filesystem and storage-device flush semantics): directory flushes open the
//!   directory handle and call `File::sync_all`, file opens enforce `O_NOFOLLOW | O_NONBLOCK`,
//!   regular-file identity checks enforce `(dev, ino)` equality between `symlink_metadata` and the
//!   opened file handle, and open store handles pin both root and `floors/` directory inodes via
//!   open `Arc<File>` descriptors so directory identity `(dev, ino)` revalidation cannot suffer
//!   ABA inode reuse after unlinking.
//! - On Windows (`cfg(windows)`): file payloads are flushed via `File::sync_all` and replaced via
//!   `fs::rename`, and directory and file operations pre-check `symlink_metadata` and reject
//!   reparse points (`FILE_FLAG_OPEN_REPARSE_POINT`). However, directory-handle `fsync`
//!   (`sync_dir_identity`) and Unix `(dev, ino)` pinning are no-ops without `unsafe` OS FFI, so
//!   directory-flush rename power-loss durability is not guaranteed on Windows and requires a
//!   reviewed OS-specific implementation and native crash testing.
//! - Under `#![forbid(unsafe_code)]`, directory confinement relies on locked pre/post `(dev, ino)`
//!   verification with pinned Unix directory handles, and Unix ancestor trust-anchor marker checks
//!   walk kernel parent inodes via `rustix::fs::openat("..")` and `statat` rather than re-resolving
//!   lexical paths or invoking `canonicalize`.
//! - Unsupported targets fail to compile rather than silently dropping no-follow or non-blocking
//!   open semantics.

use std::ffi::OsString;
#[cfg(any(not(unix), test))]
use std::fs;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::digest::DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256;
pub(crate) use munio_contracts::ids::MANAGEMENT_STORE_KIND_FILE as STORE_KIND_FILE;

use crate::LocalStoreError;

/// Maximum permitted byte length when reading or writing a staged file or local journal (`16 MiB`).
pub const MAX_STAGED_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum configurable journal or sealed-index byte capacity supported by domain-separated
/// FIPS 180-4 SHA-256 prefix fingerprinting (`(2^64 - 1) / 8` minus the
/// [`DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256`] prefix tag length).
pub const MAX_JOURNAL_FILE_BYTES: u64 =
    (u64::MAX / 8) - (DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256.len() as u64);

pub(crate) const STAGING_STORE_KIND: &str = "munio-staging-store-v1";
pub(crate) const FLOOR_STORE_KIND: &str = "munio-floor-store-v1";
pub(crate) const RECEIPT_STORE_KIND: &str = "munio-receipt-journal-v1";

const RESERVED_INTERNAL_NAMES: &[&str] = &[
    "floors",
    "floors.journal",
    "floors.generations.meta",
    "pending.journal",
    "pending.generations.meta",
    "receipts.journal",
    "receipts.sealed.index",
    "receipts.generations.meta",
    "commit.wal",
    "rotation.wal",
];

pub(crate) static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);
static TORN_QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(0);
static WAL_QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(0);
static FLOOR_UNRELATED_QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_QUARANTINE_ATTEMPTS: u32 = 4096;

/// Fixed chunk size (`4 KiB`) used by [`ChunkedPrefixDigest`] for bounded rolling accidental
/// in-place corruption verification on unchanged cached journal reads on Unix.
#[cfg(unix)]
pub(crate) const VERIFICATION_CHUNK_BYTES: u64 = 4096;

#[cfg(test)]
pub(crate) mod fault_injection {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use crate::LocalStoreError;

    #[derive(Default)]
    struct State {
        fail_file_syncs_remaining: usize,
        fail_file_sync_after: Option<usize>,
        fail_dir_syncs_remaining: usize,
        fail_dir_sync_after: Option<usize>,
        fail_floor_cache_refreshes_remaining: usize,
        fail_cleanup_unlinks_remaining: usize,
        partial_append_bytes: Option<usize>,
        fail_append_rollback: bool,
        file_sync_successes: usize,
        dir_sync_successes: usize,
        #[cfg(not(unix))]
        path_dir_sync_successes: usize,
        pinned_dir_sync_successes: usize,
        reclaim_passes: usize,
        reclaim_budget_override: Option<super::ReclaimWorkBudget>,
        synced_dirs: Vec<PathBuf>,
        #[cfg(unix)]
        after_lock_acquired: Option<AfterLockHook>,
    }

    #[cfg(unix)]
    type AfterLockHook = Box<dyn FnMut(&Path)>;

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    pub(crate) struct FaultGuard;

    impl Drop for FaultGuard {
        fn drop(&mut self) {
            STATE.with(|cell| {
                *cell.borrow_mut() = State::default();
            });
        }
    }

    pub(crate) fn arm() -> FaultGuard {
        STATE.with(|cell| {
            *cell.borrow_mut() = State::default();
        });
        FaultGuard
    }

    pub(crate) fn fail_next_file_syncs(count: usize) {
        STATE.with(|cell| {
            cell.borrow_mut().fail_file_syncs_remaining = count;
        });
    }

    pub(crate) fn fail_file_sync_after(skip: usize) {
        STATE.with(|cell| {
            cell.borrow_mut().fail_file_sync_after = Some(skip);
        });
    }

    pub(crate) fn fail_next_dir_syncs(count: usize) {
        STATE.with(|cell| {
            cell.borrow_mut().fail_dir_syncs_remaining = count;
        });
    }

    pub(crate) fn fail_dir_sync_after(skip: usize) {
        STATE.with(|cell| {
            cell.borrow_mut().fail_dir_sync_after = Some(skip);
        });
    }

    pub(crate) fn fail_next_floor_cache_refreshes(count: usize) {
        STATE.with(|cell| {
            cell.borrow_mut().fail_floor_cache_refreshes_remaining = count;
        });
    }

    pub(crate) fn fail_next_cleanup_unlinks(count: usize) {
        STATE.with(|cell| {
            cell.borrow_mut().fail_cleanup_unlinks_remaining = count;
        });
    }

    pub(crate) fn fail_next_append_after_partial_write(bytes: usize) {
        STATE.with(|cell| {
            cell.borrow_mut().partial_append_bytes = Some(bytes);
        });
    }

    pub(crate) fn fail_next_append_rollback() {
        STATE.with(|cell| {
            cell.borrow_mut().fail_append_rollback = true;
        });
    }

    pub(crate) fn take_partial_append_bytes() -> Option<usize> {
        STATE.with(|cell| cell.borrow_mut().partial_append_bytes.take())
    }

    pub(crate) fn maybe_fail_append_rollback() -> bool {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            let fail = st.fail_append_rollback;
            st.fail_append_rollback = false;
            fail
        })
    }

    #[cfg(unix)]
    pub(crate) fn set_after_lock_acquired_hook(hook: impl FnMut(&Path) + 'static) {
        STATE.with(|cell| {
            cell.borrow_mut().after_lock_acquired = Some(Box::new(hook));
        });
    }

    #[cfg(unix)]
    pub(crate) fn run_after_lock_acquired_hook(dir: &Path) {
        let maybe_hook = STATE.with(|cell| cell.borrow_mut().after_lock_acquired.take());
        if let Some(mut hook) = maybe_hook {
            hook(dir);
            STATE.with(|cell| {
                let mut st = cell.borrow_mut();
                if st.after_lock_acquired.is_none() {
                    st.after_lock_acquired = Some(hook);
                }
            });
        }
    }

    pub(crate) fn reset_counts() {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.file_sync_successes = 0;
            st.dir_sync_successes = 0;
            #[cfg(not(unix))]
            {
                st.path_dir_sync_successes = 0;
            }
            st.pinned_dir_sync_successes = 0;
            st.reclaim_passes = 0;
            st.synced_dirs.clear();
        });
    }

    pub(crate) fn file_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().file_sync_successes)
    }

    pub(crate) fn dir_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().dir_sync_successes)
    }

    #[cfg(not(unix))]
    pub(crate) fn path_dir_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().path_dir_sync_successes)
    }

    pub(crate) fn pinned_dir_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().pinned_dir_sync_successes)
    }

    pub(crate) fn reclaim_passes() -> usize {
        STATE.with(|cell| cell.borrow().reclaim_passes)
    }

    pub(crate) fn record_reclaim_pass() {
        STATE.with(|cell| {
            cell.borrow_mut().reclaim_passes += 1;
        });
    }

    pub(crate) fn set_reclaim_budget_override(budget: Option<super::ReclaimWorkBudget>) {
        STATE.with(|cell| {
            cell.borrow_mut().reclaim_budget_override = budget;
        });
    }

    pub(crate) fn reclaim_budget_override() -> Option<super::ReclaimWorkBudget> {
        STATE.with(|cell| cell.borrow().reclaim_budget_override)
    }

    pub(crate) fn synced_dirs() -> Vec<PathBuf> {
        STATE.with(|cell| cell.borrow().synced_dirs.clone())
    }

    pub(crate) fn maybe_fail_file_sync() -> std::io::Result<()> {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if let Some(skip) = st.fail_file_sync_after {
                if skip == 0 {
                    st.fail_file_sync_after = None;
                    return Err(std::io::Error::other("injected file sync EIO"));
                }
                st.fail_file_sync_after = Some(skip - 1);
            }
            if st.fail_file_syncs_remaining > 0 {
                st.fail_file_syncs_remaining -= 1;
                return Err(std::io::Error::other("injected file sync EIO"));
            }
            Ok(())
        })
    }

    pub(crate) fn record_file_sync_success() {
        STATE.with(|cell| {
            cell.borrow_mut().file_sync_successes += 1;
        });
    }

    pub(crate) fn maybe_fail_dir_sync() -> std::io::Result<()> {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if let Some(skip) = st.fail_dir_sync_after {
                if skip == 0 {
                    st.fail_dir_sync_after = None;
                    return Err(std::io::Error::other("injected directory sync EIO"));
                }
                st.fail_dir_sync_after = Some(skip - 1);
            }
            if st.fail_dir_syncs_remaining > 0 {
                st.fail_dir_syncs_remaining -= 1;
                return Err(std::io::Error::other("injected directory sync EIO"));
            }
            Ok(())
        })
    }

    #[cfg(not(unix))]
    pub(crate) fn record_path_dir_sync_success(dir: &Path) {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.dir_sync_successes += 1;
            st.path_dir_sync_successes += 1;
            st.synced_dirs.push(dir.to_path_buf());
        });
    }

    pub(crate) fn record_pinned_dir_sync_success(dir: &Path) {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.dir_sync_successes += 1;
            st.pinned_dir_sync_successes += 1;
            st.synced_dirs.push(dir.to_path_buf());
        });
    }

    pub(crate) fn maybe_fail_floor_cache_refresh() -> Result<(), LocalStoreError> {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if st.fail_floor_cache_refreshes_remaining > 0 {
                st.fail_floor_cache_refreshes_remaining -= 1;
                return Err(LocalStoreError::Io(std::io::Error::other(
                    "injected floor cache refresh EIO",
                )));
            }
            Ok(())
        })
    }

    pub(crate) fn maybe_fail_cleanup_unlink() -> std::io::Result<()> {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if st.fail_cleanup_unlinks_remaining > 0 {
                st.fail_cleanup_unlinks_remaining -= 1;
                return Err(std::io::Error::other("injected cleanup unlink EIO"));
            }
            Ok(())
        })
    }
}

#[cfg(all(unix, test))]
pub(crate) const UNIX_O_NONBLOCK: i32 = rustix::fs::OFlags::NONBLOCK.bits().cast_signed();
#[cfg(all(unix, test))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = rustix::fs::OFlags::NOFOLLOW.bits().cast_signed();
#[cfg(unix)]
pub(crate) const UNIX_SAFE_OPEN_FLAGS: i32 = rustix::fs::OFlags::NONBLOCK
    .union(rustix::fs::OFlags::NOFOLLOW)
    .bits()
    .cast_signed();

#[cfg(all(not(unix), not(windows)))]
compile_error!("munio-store-local requires Unix or Windows safe no-follow file-open semantics");

#[cfg(unix)]
pub(crate) const UNIX_ELOOP_ERRNO: i32 = rustix::io::Errno::LOOP.raw_os_error();

// FreeBSD `<sys/errno.h>`: `O_NOFOLLOW` on a symlink returns `EMLINK`.
#[cfg(target_os = "freebsd")]
pub(crate) const UNIX_EMLINK_ERRNO: i32 = rustix::io::Errno::MLINK.raw_os_error();

#[cfg(unix)]
fn is_unix_symlink_open_errno(raw: Option<i32>) -> bool {
    #[cfg(target_os = "freebsd")]
    {
        matches!(raw, Some(UNIX_ELOOP_ERRNO | UNIX_EMLINK_ERRNO))
    }
    #[cfg(not(target_os = "freebsd"))]
    {
        raw == Some(UNIX_ELOOP_ERRNO)
    }
}

// Windows `<fileapi.h>` / `<winbase.h>`: open reparse points directly instead of following them.
#[cfg(windows)]
const WINDOWS_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

// Windows `<winnt.h>`: `FILE_SHARE_READ` — permit concurrent readers while blocking concurrent
// writers and delete/rename replacement on an open write-and-seek append handle.
#[cfg(windows)]
pub(crate) const WINDOWS_FILE_SHARE_READ: u32 = 0x0000_0001;

// Windows `<winnt.h>`: `FILE_ATTRIBUTE_REPARSE_POINT`.
#[cfg(windows)]
pub(crate) const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

#[cfg(unix)]
static UNIX_NOFOLLOW_VERIFIED: OnceLock<()> = OnceLock::new();

#[cfg(unix)]
struct UnixProbeCleanupGuard<'a> {
    dir_fd: &'a File,
    link: &'a str,
    target: &'a str,
    active: bool,
}

#[cfg(unix)]
impl UnixProbeCleanupGuard<'_> {
    fn unlink_if_present(&self, name: &str) -> Result<(), LocalStoreError> {
        match rustix::fs::unlinkat(self.dir_fd, name, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(errno) => Err(LocalStoreError::Io(std::io::Error::from(errno))),
        }
    }

    fn cleanup(mut self) -> Result<(), LocalStoreError> {
        self.active = false;
        let link_res = self.unlink_if_present(self.link);
        let target_res = self.unlink_if_present(self.target);
        link_res.and(target_res)
    }
}

#[cfg(unix)]
impl Drop for UnixProbeCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.unlink_if_present(self.link);
            let _ = self.unlink_if_present(self.target);
        }
    }
}

#[cfg(all(unix, target_os = "freebsd"))]
const UNIX_NOFOLLOW_ALT_ERRNO: Option<i32> = Some(UNIX_EMLINK_ERRNO);

#[cfg(all(unix, not(target_os = "freebsd")))]
const UNIX_NOFOLLOW_ALT_ERRNO: Option<i32> = None;

#[cfg(unix)]
const fn is_expected_nofollow_errno(
    raw_errno: Option<i32>,
    expected_eloop: i32,
    expected_alt_errno: Option<i32>,
) -> bool {
    let Some(code) = raw_errno else {
        return false;
    };
    if code == expected_eloop {
        return true;
    }
    match expected_alt_errno {
        Some(alt) => code == alt,
        None => false,
    }
}

/// Execute a fail-closed descriptor-relative Unix runtime self-check proving that `open_flags`
/// refuses to follow a symbolic link inside the pinned directory `expected_dir_id` and surfaces
/// `expected_eloop`, propagating any non-`ENOENT` probe-artifact cleanup failure.
#[cfg(unix)]
pub(crate) fn verify_unix_nofollow_with(
    expected_dir_id: &DirIdentity,
    open_flags: i32,
    expected_eloop: i32,
) -> Result<(), LocalStoreError> {
    use rustix::fs::{Mode, OFlags, openat, symlinkat};

    let pid = std::process::id();
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let target_name = format!(".tmp.nofollow-probe-target.{pid}.{seq}");
    let link_name = format!(".tmp.nofollow-probe-link.{pid}.{seq}");
    let dir_fd = &*expected_dir_id.pin;
    let cleanup_guard = UnixProbeCleanupGuard {
        dir_fd,
        link: &link_name,
        target: &target_name,
        active: true,
    };

    let probe_res = (|| -> Result<(), LocalStoreError> {
        let create_flags = OFlags::WRONLY
            .union(OFlags::CREATE)
            .union(OFlags::EXCL)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC);
        let _target_fd = openat(
            dir_fd,
            &target_name,
            create_flags,
            Mode::RUSR.union(Mode::WUSR),
        )
        .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
        symlinkat(&target_name, dir_fd, &link_name)
            .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;

        let probe_flags =
            OFlags::RDONLY.union(OFlags::from_bits_retain(open_flags.cast_unsigned()));
        match openat(dir_fd, &link_name, probe_flags, Mode::empty()) {
            Err(errno) => {
                if is_expected_nofollow_errno(
                    Some(errno.raw_os_error()),
                    expected_eloop,
                    UNIX_NOFOLLOW_ALT_ERRNO,
                ) {
                    Ok(())
                } else {
                    Err(LocalStoreError::InvalidInput(
                        "platform no-follow open capability check failed",
                    ))
                }
            }
            Ok(_) => Err(LocalStoreError::InvalidInput(
                "platform no-follow open capability check failed",
            )),
        }
    })();

    let cleanup_res = cleanup_guard.cleanup();
    probe_res.and(cleanup_res)
}

/// Fail-closed once-per-process runtime capability verification for Unix no-follow open constants
/// inside a locked writable store directory pinned by `expected_dir_id`.
///
/// Unconditionally proves that [`UNIX_SAFE_OPEN_FLAGS`] rejects a temporary symlink with
/// [`UNIX_ELOOP_ERRNO`] before caching verification for the process.
#[cfg(unix)]
pub(crate) fn verify_nofollow_runtime_capability(
    _dir: &Path,
    expected_dir_id: &DirIdentity,
) -> Result<(), LocalStoreError> {
    if UNIX_NOFOLLOW_VERIFIED.get().is_some() {
        return Ok(());
    }
    verify_unix_nofollow_with(expected_dir_id, UNIX_SAFE_OPEN_FLAGS, UNIX_ELOOP_ERRNO)?;
    let _ = UNIX_NOFOLLOW_VERIFIED.set(());
    Ok(())
}

#[cfg(windows)]
pub(crate) use crate::windows_probe::verify_nofollow_runtime_capability;

#[cfg(not(unix))]
pub(crate) use crate::staging_portable::{
    apply_owner_only_file_mode, ensure_confined_subdir_portable, for_each_dir_entry_name_portable,
    is_windows_reparse_point_attr, open_append_file_portable, open_regular_file_read,
    read_regular_file_bounded, read_regular_utf8_bounded, stat_entry_exists_nofollow_portable,
    stat_regular_entry_nofollow_portable, try_create_new_file_portable,
    verify_optional_plain_subdir,
};
#[cfg(all(not(unix), test))]
pub(crate) use crate::staging_portable::{
    ensure_dir_durable, has_non_directory_ancestor, read_dir_entry_names_portable_bounded,
};

/// Verify runtime no-follow capability and reclaim any orphaned initialization-probe or
/// store-kind staging residue inside a locked store root before store-kind validation.
pub(crate) fn prepare_locked_store_root(
    dir: &Path,
    expected_dir_id: &DirIdentity,
) -> Result<(), LocalStoreError> {
    verify_nofollow_runtime_capability(dir, expected_dir_id)?;
    let _ = reclaim_orphan_init_artifacts_verified(dir, expected_dir_id)?;
    Ok(())
}

#[cfg(all(unix, test))]
pub(crate) const UNIX_STORE_DIR_MODE: u32 = 0o700;

#[cfg(all(unix, test))]
pub(crate) const UNIX_STORE_FILE_MODE: u32 = 0o600;

#[cfg(test)]
pub(crate) fn test_create_dir_all_owner_only(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(UNIX_STORE_DIR_MODE);
    }
    builder.create(dir)
}

#[cfg(test)]
pub(crate) fn test_apply_owner_only_file_mode(opts: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(UNIX_STORE_FILE_MODE);
    }
    opts
}

pub(crate) fn apply_safe_open_flags(opts: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_SAFE_OPEN_FLAGS);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WINDOWS_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts
}

pub(crate) fn map_open_error(err: std::io::Error) -> LocalStoreError {
    #[cfg(unix)]
    if is_unix_symlink_open_errno(err.raw_os_error()) {
        return LocalStoreError::InvalidInput("path must be a regular file");
    }
    LocalStoreError::Io(err)
}

fn sync_file_io(file: &File) -> std::io::Result<()> {
    #[cfg(test)]
    fault_injection::maybe_fail_file_sync()?;
    file.sync_all()?;
    #[cfg(test)]
    fault_injection::record_file_sync_success();
    Ok(())
}

pub(crate) fn sync_file(file: &File) -> Result<(), LocalStoreError> {
    sync_file_io(file).map_err(LocalStoreError::Io)
}

#[cfg(test)]
pub(crate) fn parent_dir_for_sync(path: &Path) -> Option<&Path> {
    path.parent().map(|parent| {
        if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        }
    })
}

fn is_windows_reserved_stem(stem: &[u8]) -> bool {
    match stem.len() {
        3 => {
            stem.eq_ignore_ascii_case(b"CON")
                || stem.eq_ignore_ascii_case(b"PRN")
                || stem.eq_ignore_ascii_case(b"AUX")
                || stem.eq_ignore_ascii_case(b"NUL")
        }
        4 => {
            let prefix = &stem[..3];
            let digit = stem[3];
            digit.is_ascii_digit()
                && (prefix.eq_ignore_ascii_case(b"COM") || prefix.eq_ignore_ascii_case(b"LPT"))
        }
        _ => false,
    }
}

fn is_reserved_internal_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    RESERVED_INTERNAL_NAMES
        .iter()
        .any(|reserved| lower == *reserved)
        || lower.starts_with("floors.journal.torn.")
        || lower.starts_with("pending.journal.torn.")
        || lower.starts_with("receipts.journal.torn.")
        || lower.starts_with("floors.journal.gen.")
        || lower.starts_with("pending.journal.gen.")
        || lower.starts_with("receipts.journal.gen.")
        || lower.starts_with("commit.wal.corrupt.")
        || lower.starts_with("rotation.wal.corrupt.")
        || lower.starts_with("receipts.sealed.index.corrupt.")
        || lower.starts_with("receipts.generations.meta.corrupt.")
        || lower.starts_with("floors.unrelated.quarantine.")
}

pub(crate) fn find_ascii_byte(bytes: &[u8], needle: u8) -> Option<usize> {
    (0..bytes.len()).find(|&i| bytes[i] == needle)
}

fn rfind_ascii_byte(bytes: &[u8], needle: u8) -> Option<usize> {
    (0..bytes.len()).rev().find(|&i| bytes[i] == needle)
}

pub(crate) fn validate_confined_file_name_bytes(bytes: &[u8]) -> Result<(), LocalStoreError> {
    if bytes.is_empty() || bytes.len() > 128 || bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return Err(LocalStoreError::InvalidInput(
            "file name must be a non-empty confined single segment",
        ));
    }
    for &b in bytes {
        let allowed = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        if !allowed {
            return Err(LocalStoreError::InvalidInput(
                "file name contains disallowed characters",
            ));
        }
    }
    let stem = match find_ascii_byte(bytes, b'.') {
        Some(dot) => &bytes[..dot],
        None => bytes,
    };
    if is_windows_reserved_stem(stem) {
        return Err(LocalStoreError::InvalidInput(
            "file name must not use a reserved device stem",
        ));
    }
    Ok(())
}

/// Validate a single confined file name (no path separators, no leading or trailing `.`, no
/// Windows reserved device names, no NUL, printable ASCII subset).
///
/// Disallowing a leading `.` simultaneously rejects `.`, `..`, internal `.munio.lock`,
/// `.munio-store-kind`, and `.tmp.*` staging control files. Disallowing trailing `.` and Windows
/// reserved device names prevents cross-platform path collisions and device-name hijacking on
/// Windows hosts.
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `name` is empty, exceeds 128 bytes, starts or ends
/// with `.`, names a Windows reserved device, or contains disallowed characters.
pub(crate) fn validate_confined_file_name(name: &str) -> Result<(), LocalStoreError> {
    validate_confined_file_name_bytes(name.as_bytes())
}

fn strip_canonical_pid_seq_suffix(rest: &[u8]) -> Option<&[u8]> {
    let last_dot = rfind_ascii_byte(rest, b'.')?;
    let (before_seq, seq_bytes) = (&rest[..last_dot], &rest[last_dot + 1..]);
    let prev_dot = rfind_ascii_byte(before_seq, b'.')?;
    let (inner_bytes, pid_bytes) = (&before_seq[..prev_dot], &before_seq[prev_dot + 1..]);
    if parse_canonical_u64_bytes(seq_bytes, "invalid orphan temp sequence").is_err() {
        return None;
    }
    let Ok(pid) = parse_canonical_u64_bytes(pid_bytes, "invalid orphan temp pid") else {
        return None;
    };
    if u32::try_from(pid).is_err() {
        return None;
    }
    Some(inner_bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OrphanInitArtifactKind {
    ProbeTarget,
    ProbeLink,
    StoreKindTemp,
}

pub(crate) fn classify_orphan_init_artifact_bytes(bytes: &[u8]) -> Option<OrphanInitArtifactKind> {
    let rest = bytes.strip_prefix(b".tmp.")?;
    let inner = strip_canonical_pid_seq_suffix(rest)?;
    if inner == b"nofollow-probe-target" {
        Some(OrphanInitArtifactKind::ProbeTarget)
    } else if inner == b"nofollow-probe-link" {
        Some(OrphanInitArtifactKind::ProbeLink)
    } else if inner == STORE_KIND_FILE.as_bytes() {
        Some(OrphanInitArtifactKind::StoreKindTemp)
    } else {
        None
    }
}

pub(crate) fn is_munio_orphan_temp_name_bytes(bytes: &[u8]) -> bool {
    let Some(rest) = bytes.strip_prefix(b".tmp.") else {
        return false;
    };
    let Some(inner_bytes) = strip_canonical_pid_seq_suffix(rest) else {
        return false;
    };
    inner_bytes == STORE_KIND_FILE.as_bytes()
        || validate_confined_file_name_bytes(inner_bytes).is_ok()
}

/// Return `true` if `name` strictly matches Munio's staging temporary file naming scheme
/// `.tmp.<inner-name>.<canonical u32 pid>.<canonical u64 seq>`, where `<inner-name>` is either
/// `.munio-store-kind` or a valid confined file name accepted by [`validate_confined_file_name`].
pub(crate) fn is_munio_orphan_temp_name(name: &str) -> bool {
    is_munio_orphan_temp_name_bytes(name.as_bytes())
}

pub(crate) fn check_plain_regular_file(meta: &Metadata) -> Result<(), LocalStoreError> {
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() {
        return Err(LocalStoreError::InvalidInput("path must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(LocalStoreError::InvalidInput(
                "path must not have multiple hard links",
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if is_windows_reparse_point_attr(meta.file_attributes()) {
            return Err(LocalStoreError::InvalidInput("path must be a regular file"));
        }
    }
    Ok(())
}

pub(crate) fn parse_canonical_u64_bytes(
    bytes: &[u8],
    err_msg: &'static str,
) -> Result<u64, LocalStoreError> {
    if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
        return Err(LocalStoreError::CorruptedRecord(err_msg));
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(LocalStoreError::CorruptedRecord(err_msg));
        }
        let digit = u64::from(b - b'0');
        let Some(next) = acc.checked_mul(10).and_then(|v| v.checked_add(digit)) else {
            return Err(LocalStoreError::CorruptedRecord(err_msg));
        };
        acc = next;
    }
    Ok(acc)
}

/// Parse a canonical base-10 unsigned 64-bit integer: ASCII digits only (`'0'..='9'`), no sign
/// prefix, no whitespace, and no redundant leading zeros (`"0"` is valid; `"00"` and `"01"` are
/// rejected).
pub(crate) fn parse_canonical_u64(
    raw: &str,
    err_msg: &'static str,
) -> Result<u64, LocalStoreError> {
    parse_canonical_u64_bytes(raw.as_bytes(), err_msg)
}

/// Validate canonical LF (`\n`) framing over raw bytes without allocating: rejects any CR (`\r`)
/// byte anywhere in `bytes`, maps empty input to `Ok(None)`, and requires a trailing LF otherwise.
pub(crate) fn validate_lf_framing_bytes<'a>(
    bytes: &'a [u8],
    err_msg: &'static str,
) -> Result<Option<&'a [u8]>, LocalStoreError> {
    if find_ascii_byte(bytes, b'\r').is_some() {
        return Err(LocalStoreError::CorruptedRecord(err_msg));
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes[bytes.len() - 1] != b'\n' {
        return Err(LocalStoreError::CorruptedRecord(err_msg));
    }
    Ok(Some(&bytes[..bytes.len() - 1]))
}

/// Validate canonical LF (`\n`) framing without allocating: rejects any CR (`\r`) byte anywhere
/// in `raw`, maps empty input to `Ok(None)`, and requires a trailing LF otherwise.
pub(crate) fn validate_lf_framing<'a>(
    raw: &'a str,
    err_msg: &'static str,
) -> Result<Option<&'a str>, LocalStoreError> {
    let Some(stripped_bytes) = validate_lf_framing_bytes(raw.as_bytes(), err_msg)? else {
        return Ok(None);
    };
    Ok(Some(&raw[..stripped_bytes.len()]))
}

/// Split LF-terminated text into lines while rejecting any CR (`'\r'`) byte anywhere in `raw`.
///
/// Persisted store records use canonical Unix LF (`\n`) framing; non-canonical `\r\n` endings or
/// embedded `\r` characters fail closed with [`LocalStoreError::CorruptedRecord`].
pub(crate) fn split_lf_lines<'a>(
    raw: &'a str,
    err_msg: &'static str,
) -> Result<Vec<&'a str>, LocalStoreError> {
    let Some(stripped) = validate_lf_framing(raw, err_msg)? else {
        return Ok(Vec::new());
    };
    Ok(stripped.split('\n').collect())
}

pub(crate) fn read_bounded_from_file(
    file: File,
    max_bytes: u64,
) -> Result<Vec<u8>, LocalStoreError> {
    let mut buf = Vec::new();
    let _ = file
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "file exceeds maximum permitted size",
        ));
    }
    Ok(buf)
}

fn sync_dir_identity_io(dir: &Path, dir_id: &DirIdentity) -> std::io::Result<()> {
    #[cfg(test)]
    fault_injection::maybe_fail_dir_sync()?;
    #[cfg(unix)]
    {
        #[cfg(not(test))]
        let _ = dir;
        dir_id.pin.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        // Directory-handle fsync is unavailable in pure-std Windows (`#![forbid(unsafe_code)]`);
        // tracked under `windows-pure-std-local-store-durability-and-identity` in
        // `governance/exceptions.toml`.
        let _ = (dir, dir_id);
    }
    #[cfg(test)]
    fault_injection::record_pinned_dir_sync_success(dir);
    Ok(())
}

pub(crate) fn sync_dir_identity(dir: &Path, dir_id: &DirIdentity) -> Result<(), LocalStoreError> {
    sync_dir_identity_io(dir, dir_id).map_err(LocalStoreError::Io)
}

/// Ensure a direct child subdirectory `parent/subdir_name` exists as a real, non-symlink,
/// non-reparse directory without following a symlinked entry, then pin its identity and flush both
/// the subdirectory and `parent` via their pinned directory identities.
pub(crate) fn ensure_confined_subdir_durable(
    parent: &Path,
    parent_id: &DirIdentity,
    subdir_name: &str,
) -> Result<DirIdentity, LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(parent, Some(parent_id))?;
    let sub = parent.join(subdir_name);
    #[cfg(unix)]
    let (created, sub_id) = {
        use rustix::fs::{Mode, OFlags, mkdirat, openat};
        let created = match mkdirat(&*parent_id.pin, subdir_name, Mode::RWXU) {
            Ok(()) => true,
            Err(rustix::io::Errno::EXIST) => false,
            Err(errno) => return Err(LocalStoreError::Io(std::io::Error::from(errno))),
        };
        let open_flags = OFlags::RDONLY
            .union(OFlags::DIRECTORY)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC);
        let fd =
            openat(&*parent_id.pin, subdir_name, open_flags, Mode::empty()).map_err(|errno| {
                if matches!(
                    errno,
                    rustix::io::Errno::LOOP | rustix::io::Errno::MLINK | rustix::io::Errno::NOTDIR
                ) {
                    LocalStoreError::InvalidInput("store root must be an existing directory")
                } else {
                    LocalStoreError::Io(std::io::Error::from(errno))
                }
            })?;
        let sub_id = pin_dir_identity_from_owned_fd(fd)?;
        (created, sub_id)
    };
    #[cfg(not(unix))]
    let (created, sub_id) = ensure_confined_subdir_portable(&sub)?;
    sync_dir_identity(&sub, &sub_id)?;
    if created {
        sync_dir_identity(parent, parent_id)?;
    }
    Ok(sub_id)
}

/// Verify an optional child subdirectory relative to a pinned parent directory (`parent_id` on
/// Unix): returns `Ok(None)` if absent, rejects symlinks/non-directories fail-closed, and pins
/// the child's identity if present.
pub(crate) fn verify_optional_plain_subdir_in_verified_dir(
    parent: &Path,
    parent_id: &DirIdentity,
    subdir_name: &str,
) -> Result<Option<DirIdentity>, LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(parent, Some(parent_id))?;
    #[cfg(unix)]
    let sub_id = {
        use rustix::fs::{Mode, OFlags, openat};
        let flags = OFlags::RDONLY
            .union(OFlags::DIRECTORY)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC);
        match openat(&*parent_id.pin, subdir_name, flags, Mode::empty()) {
            Ok(fd) => Some(pin_dir_identity_from_owned_fd(fd)?),
            Err(rustix::io::Errno::NOENT) => None,
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::MLINK | rustix::io::Errno::NOTDIR) => {
                return Err(LocalStoreError::InvalidInput(
                    "store subdirectory must be a real directory",
                ));
            }
            Err(errno) => return Err(LocalStoreError::Io(std::io::Error::from(errno))),
        }
    };
    #[cfg(not(unix))]
    let sub_id = verify_optional_plain_subdir(&parent.join(subdir_name))?;
    let _ = verify_existing_plain_dir_with_identity(parent, Some(parent_id))?;
    Ok(sub_id)
}

fn finish_failed_write_cleanup(
    primary: LocalStoreError,
    cleanup_result: std::io::Result<()>,
) -> LocalStoreError {
    match cleanup_result {
        Ok(()) => primary,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => primary,
        Err(cleanup_err) => LocalStoreError::RollbackFailed {
            primary: primary.to_string(),
            rollback: cleanup_err.to_string(),
        },
    }
}

fn unlink_failed_staged_entry(
    expected_dir_id: &DirIdentity,
    entry_name: &str,
    fallback_path: &Path,
) -> std::io::Result<()> {
    #[cfg(test)]
    fault_injection::maybe_fail_cleanup_unlink()?;
    #[cfg(unix)]
    {
        let _ = fallback_path;
        rustix::fs::unlinkat(
            &*expected_dir_id.pin,
            entry_name,
            rustix::fs::AtFlags::empty(),
        )
        .map_err(std::io::Error::from)
    }
    #[cfg(not(unix))]
    {
        let _ = (expected_dir_id, entry_name);
        fs::remove_file(fallback_path)
    }
}

fn atomic_write_raw_in_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<PathBuf, LocalStoreError> {
    if (bytes.len() as u64) > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size",
        ));
    }
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".tmp.{file_name}.{}.{seq}", std::process::id());
    let tmp_path = dir.join(&tmp_name);
    let final_path = dir.join(file_name);

    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, openat, renameat};
        let tmp_flags = OFlags::WRONLY
            .union(OFlags::CREATE)
            .union(OFlags::EXCL)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC);
        let tmp_fd = openat(
            &*expected_dir_id.pin,
            &tmp_name,
            tmp_flags,
            Mode::RUSR.union(Mode::WUSR),
        )
        .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
        let mut tmp_file = File::from(tmp_fd);
        let write_and_rename = || -> Result<(), LocalStoreError> {
            tmp_file.write_all(bytes)?;
            sync_file(&tmp_file)?;
            drop(tmp_file);
            renameat(
                &*expected_dir_id.pin,
                &tmp_name,
                &*expected_dir_id.pin,
                file_name,
            )
            .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
            Ok(())
        };
        if let Err(err) = write_and_rename() {
            let cleanup = unlink_failed_staged_entry(expected_dir_id, &tmp_name, &tmp_path);
            return Err(finish_failed_write_cleanup(err, cleanup));
        }
    }
    #[cfg(not(unix))]
    {
        let mut tmp_opts = OpenOptions::new();
        tmp_opts.write(true).create_new(true);
        let mut tmp_file = apply_owner_only_file_mode(&mut tmp_opts).open(&tmp_path)?;
        let write_and_rename = || -> Result<(), LocalStoreError> {
            tmp_file.write_all(bytes)?;
            sync_file(&tmp_file)?;
            drop(tmp_file);
            let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
            fs::rename(&tmp_path, &final_path)?;
            Ok(())
        };
        if let Err(err) = write_and_rename() {
            let cleanup = unlink_failed_staged_entry(expected_dir_id, &tmp_name, &tmp_path);
            return Err(finish_failed_write_cleanup(err, cleanup));
        }
    }
    sync_dir_identity_io(dir, expected_dir_id)
        .map_err(|source| LocalStoreError::PostRenameSyncUncertain { source })?;
    Ok(final_path)
}

#[cfg(test)]
pub(crate) fn atomic_write_raw_unchecked(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<PathBuf, LocalStoreError> {
    if (bytes.len() as u64) > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size",
        ));
    }
    test_create_dir_all_owner_only(dir)?;
    let dir_id = capture_dir_identity(dir)?;
    sync_dir_identity(dir, &dir_id)?;
    atomic_write_raw_in_dir(dir, &dir_id, file_name, bytes, max_bytes)
}

pub(crate) fn atomic_write_raw_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<PathBuf, LocalStoreError> {
    atomic_write_raw_in_dir(dir, expected_dir_id, file_name, bytes, max_bytes)
}

pub(crate) fn atomic_write_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<PathBuf, LocalStoreError> {
    validate_confined_file_name(file_name)?;
    atomic_write_raw_in_dir(dir, expected_dir_id, file_name, bytes, max_bytes)
}

#[cfg(test)]
pub(crate) fn atomic_write_and_sync_bounded(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<PathBuf, LocalStoreError> {
    validate_confined_file_name(file_name)?;
    atomic_write_raw_unchecked(dir, file_name, bytes, max_bytes)
}

#[cfg(unix)]
fn open_regular_file_at_dir_fd<Fd: rustix::fd::AsFd>(
    dir_fd: Fd,
    file_name: &str,
) -> Result<Option<(File, Metadata)>, LocalStoreError> {
    use rustix::fs::{Mode, OFlags, openat};
    let flags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::CLOEXEC);
    let fd = match openat(dir_fd, file_name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(map_open_error(std::io::Error::from(errno))),
    };
    let file = File::from(fd);
    let fmeta = file.metadata()?;
    check_plain_regular_file(&fmeta)?;
    Ok(Some((file, fmeta)))
}

/// Open a regular (non-symlink) file for reading relative to a verified pinned directory
/// (`expected_dir_id` on Unix), returning `Ok(None)` if absent.
pub(crate) fn open_regular_file_read_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
) -> Result<Option<(File, Metadata)>, LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    #[cfg(unix)]
    let opened = open_regular_file_at_dir_fd(&*expected_dir_id.pin, file_name)?;
    #[cfg(not(unix))]
    let opened = {
        let path = dir.join(file_name);
        open_regular_file_read(&path)?
    };
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    Ok(opened)
}

#[cfg(unix)]
fn read_regular_file_at_dir_fd<Fd: rustix::fd::AsFd>(
    dir_fd: Fd,
    file_name: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, LocalStoreError> {
    let Some((file, _fmeta)) = open_regular_file_at_dir_fd(dir_fd, file_name)? else {
        return Ok(None);
    };
    let bytes = read_bounded_from_file(file, max_bytes)?;
    Ok(Some(bytes))
}

/// Verified no-follow metadata snapshot for a regular file inside a pinned store directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifiedEntryMeta {
    len: u64,
    #[cfg(unix)]
    stamp: FileStamp,
}

impl VerifiedEntryMeta {
    pub(crate) fn from_metadata(meta: &Metadata) -> Self {
        Self {
            len: meta.len(),
            #[cfg(unix)]
            stamp: FileStamp::from_meta(meta),
        }
    }

    #[cfg(unix)]
    fn from_unix_stat(st: &rustix::fs::Stat) -> Result<Self, LocalStoreError> {
        let len = try_widen_to_u64(st.st_size, "negative file size")?;
        let stamp = FileStamp::from_unix_stat(st)?;
        Ok(Self { len, stamp })
    }

    pub(crate) const fn len(&self) -> u64 {
        self.len
    }

    #[cfg(unix)]
    pub(crate) const fn file_id(&self) -> (u64, u64) {
        (self.stamp.dev, self.stamp.ino)
    }

    #[cfg(unix)]
    pub(crate) const fn stamp(&self) -> FileStamp {
        self.stamp
    }
}

#[cfg(unix)]
fn stat_regular_entry_at_dir_fd<Fd: rustix::fd::AsFd>(
    dir_fd: Fd,
    file_name: &str,
) -> Result<Option<VerifiedEntryMeta>, LocalStoreError> {
    use rustix::fs::{AtFlags, statat};
    match statat(dir_fd, file_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            check_unix_stat_plain_regular_file(&st)?;
            Ok(Some(VerifiedEntryMeta::from_unix_stat(&st)?))
        }
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(errno) => Err(LocalStoreError::Io(std::io::Error::from(errno))),
    }
}

/// Inspect a regular entry without following symlinks relative to the pinned `expected_dir_id`
/// descriptor on Unix, returning `Ok(None)` if absent and failing closed on non-regular entries.
pub(crate) fn stat_regular_entry_nofollow_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
) -> Result<Option<VerifiedEntryMeta>, LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    #[cfg(unix)]
    let meta = stat_regular_entry_at_dir_fd(&*expected_dir_id.pin, file_name)?;
    #[cfg(not(unix))]
    let meta = stat_regular_entry_nofollow_portable(&dir.join(file_name))?;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    Ok(meta)
}

/// Return whether any entry named `file_name` exists inside `dir` without following symlinks,
/// resolved relative to the pinned `expected_dir_id` descriptor on Unix.
pub(crate) fn stat_entry_exists_nofollow_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
) -> Result<bool, LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    #[cfg(unix)]
    let exists = match rustix::fs::statat(
        &*expected_dir_id.pin,
        file_name,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Ok(_) => true,
        Err(rustix::io::Errno::NOENT) => false,
        Err(errno) => return Err(LocalStoreError::Io(std::io::Error::from(errno))),
    };
    #[cfg(not(unix))]
    let exists = stat_entry_exists_nofollow_portable(&dir.join(file_name))?;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    Ok(exists)
}

/// Preflight an append target relative to the pinned `expected_dir_id` descriptor on Unix,
/// rejecting symlinks/non-regular entries and checking the byte capacity bound.
pub(crate) fn preflight_append_target_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
    add_bytes: u64,
    max_bytes: u64,
) -> Result<Option<VerifiedEntryMeta>, LocalStoreError> {
    let existing = stat_regular_entry_nofollow_in_verified_dir(dir, expected_dir_id, file_name)?;
    let current_len = existing.map_or(0, |meta| meta.len());
    ensure_append_within_limit(current_len, add_bytes, max_bytes)?;
    Ok(existing)
}

pub(crate) fn read_regular_file_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    #[cfg(unix)]
    let bytes = read_regular_file_at_dir_fd(&*expected_dir_id.pin, file_name, max_bytes)?;
    #[cfg(not(unix))]
    let bytes = {
        let path = dir.join(file_name);
        read_regular_file_bounded(&path, max_bytes)?
    };
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    Ok(bytes)
}

#[cfg(unix)]
fn read_regular_utf8_at_dir_fd<Fd: rustix::fd::AsFd>(
    dir_fd: Fd,
    file_name: &str,
    max_bytes: u64,
) -> Result<Option<String>, LocalStoreError> {
    let Some(bytes) = read_regular_file_at_dir_fd(dir_fd, file_name, max_bytes)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| LocalStoreError::CorruptedRecord("non-utf8 regular file"))?;
    Ok(Some(text))
}

/// Hard upper bound on directory entries enumerated in a single local store scan, preventing
/// unbounded memory allocation or lock-contention amplification on cluttered store directories.
pub(crate) const MAX_DIRECTORY_ENTRIES: usize = 32_768;

/// Maximum number of removable orphaned entries buffered per streaming directory-reclamation
/// pass so opening a heavily populated store stays bounded in memory while guaranteeing forward
/// progress across arbitrarily large directories without mutating entries during `readdir`.
pub(crate) const RECLAIM_BATCH_SIZE: usize = 1_024;

/// Maximum number of batched directory-enumeration passes permitted in a single orphan-reclamation
/// call while holding the exclusive store lock.
///
/// With [`RECLAIM_BATCH_SIZE`] (`1_024`), 64 passes reclaim up to `65_536` orphaned entries per
/// call while bounding lock-hold duration on cluttered or adversarial directories.
pub(crate) const RECLAIM_MAX_PASSES: usize = 64;

/// Maximum cumulative directory entries inspected across all passes of a single
/// orphan-reclamation call while holding the exclusive store lock (`256 Ki` entries).
///
/// Bounds total `readdir` work when a store directory holds many persistent entries alongside
/// orphan batches. Orphan reclamation is bounded best-effort housekeeping: when either
/// [`RECLAIM_MAX_PASSES`] or [`RECLAIM_MAX_VISITED_ENTRIES`] is reached before the full directory
/// is scanned, already-unlinked orphans are durably synced to disk and reclamation returns a
/// non-fatal incomplete [`ReclaimOutcome`] (`completed == false`), allowing valid stores to open
/// cleanly while deferring any remaining cleanup to subsequent opens.
pub(crate) const RECLAIM_MAX_VISITED_ENTRIES: usize = 262_144;

/// Cumulative work budget governing batched orphan reclamation under the exclusive store lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReclaimWorkBudget {
    pub(crate) batch_size: usize,
    pub(crate) max_passes: usize,
    pub(crate) max_visited_entries: usize,
}

impl ReclaimWorkBudget {
    pub(crate) const PRODUCTION: Self = Self {
        batch_size: RECLAIM_BATCH_SIZE,
        max_passes: RECLAIM_MAX_PASSES,
        max_visited_entries: RECLAIM_MAX_VISITED_ENTRIES,
    };
}

/// Bounded orphan-reclamation result distinguishing completed cleanup from deferred housekeeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReclaimOutcome {
    /// Number of verified orphan entries unlinked during this bounded invocation.
    pub(crate) reclaimed: usize,
    /// `true` iff the directory was scanned to completion with no further removable orphans found;
    /// `false` when the pass, batch, or cumulative entry-visit budget stopped housekeeping early
    /// so remaining cleanup is deferred to subsequent opens.
    pub(crate) completed: bool,
}

/// Stream directory entry names inside `dir` relative to the pinned `expected_dir_id` descriptor
/// on Unix (omitting `.` and `..`), re-verifying directory identity before and after enumeration
/// so path replacement cannot redirect listing to an unrelated directory.
///
/// The visitor returns `Ok(true)` to continue streaming or `Ok(false)` to stop early.
pub(crate) fn for_each_dir_entry_name_verified<F>(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    mut visit: F,
) -> Result<(), LocalStoreError>
where
    F: FnMut(&std::ffi::OsStr) -> Result<bool, LocalStoreError>,
{
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;

        use rustix::fs::{Dir, Mode, OFlags, openat};
        let dir_fd = openat(
            &*expected_dir_id.pin,
            ".",
            OFlags::RDONLY
                .union(OFlags::DIRECTORY)
                .union(OFlags::CLOEXEC),
            Mode::empty(),
        )
        .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
        let mut reader = Dir::read_from(dir_fd)
            .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
        for entry_res in &mut reader {
            let entry =
                entry_res.map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
            let raw = entry.file_name().to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            if !visit(std::ffi::OsStr::from_bytes(raw))? {
                break;
            }
        }
    }
    #[cfg(not(unix))]
    for_each_dir_entry_name_portable(dir, &mut visit)?;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    Ok(())
}

/// Enumerate directory entry names inside `dir` relative to the pinned `expected_dir_id`
/// descriptor on Unix (omitting `.` and `..`), enforcing a hard cap of `max_entries` entries and
/// re-verifying directory identity before and after enumeration so path replacement cannot
/// redirect listing to an unrelated directory.
fn read_dir_entry_names_verified_bounded(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    max_entries: usize,
) -> Result<Vec<OsString>, LocalStoreError> {
    let mut out = Vec::new();
    for_each_dir_entry_name_verified(dir, expected_dir_id, |name| {
        if out.len() >= max_entries {
            return Err(LocalStoreError::CapacityExceeded(
                "local store directory entry limit exceeded",
            ));
        }
        out.push(name.to_os_string());
        Ok(true)
    })?;
    Ok(out)
}

/// Enumerate directory entry names inside `dir` relative to the pinned `expected_dir_id`
/// descriptor on Unix (omitting `.` and `..`), bounded by [`MAX_DIRECTORY_ENTRIES`] and
/// re-verifying directory identity before and after enumeration so path replacement cannot
/// redirect listing to an unrelated directory.
pub(crate) fn read_dir_entry_names_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
) -> Result<Vec<OsString>, LocalStoreError> {
    read_dir_entry_names_verified_bounded(dir, expected_dir_id, MAX_DIRECTORY_ENTRIES)
}

/// Verify that `name` inside `dir` (resolved relative to `expected_dir_id` on Unix) is a plain
/// regular single-link file (not a symlink, FIFO, socket, directory, or multi-link alias).
pub(crate) fn check_plain_regular_entry_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    name: &str,
) -> Result<(), LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, FileType, statat};
        let st = statat(&*expected_dir_id.pin, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_nlink != 1 {
            return Err(LocalStoreError::InvalidInput(
                "local store entry must be a plain regular file",
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let path = dir.join(name);
        let lmeta = fs::symlink_metadata(&path)?;
        check_plain_regular_file(&lmeta)?;
    }
    Ok(())
}

/// Unlink `name` inside `dir` relative to the pinned `expected_dir_id` descriptor on Unix,
/// verifying directory identity before unlinking.
pub(crate) fn remove_file_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    name: &str,
) -> Result<(), LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, unlinkat};
        unlinkat(&*expected_dir_id.pin, name, AtFlags::empty())
            .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
    }
    #[cfg(not(unix))]
    {
        fs::remove_file(dir.join(name))?;
    }
    Ok(())
}

pub(crate) fn read_regular_utf8_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
    max_bytes: u64,
) -> Result<Option<String>, LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    #[cfg(unix)]
    let content = read_regular_utf8_at_dir_fd(&*expected_dir_id.pin, file_name, max_bytes)?;
    #[cfg(not(unix))]
    let content = {
        let path = dir.join(file_name);
        read_regular_utf8_bounded(&path, max_bytes)?
    };
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    Ok(content)
}

fn write_append_payload(file: &mut File, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(partial_len) = fault_injection::take_partial_append_bytes() {
        let prefix_len = partial_len.min(bytes.len());
        file.write_all(&bytes[..prefix_len])?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "injected partial append failure",
        ));
    }
    file.write_all(bytes)
}

fn rollback_partial_append(file: &File, previous_len: u64) -> Result<(), LocalStoreError> {
    #[cfg(test)]
    if fault_injection::maybe_fail_append_rollback() {
        return Err(LocalStoreError::Io(std::io::Error::other(
            "injected partial append rollback failure",
        )));
    }
    file.set_len(previous_len)?;
    sync_file(file)
}

#[cfg(unix)]
fn check_unix_stat_plain_regular_file(st: &rustix::fs::Stat) -> Result<(), LocalStoreError> {
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(LocalStoreError::InvalidInput("path must be a regular file"));
    }
    if st.st_nlink != 1 {
        return Err(LocalStoreError::InvalidInput(
            "path must not have multiple hard links",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_opened_file_matches_unix_stat(
    file: &File,
    st: &rustix::fs::Stat,
) -> Result<Metadata, LocalStoreError> {
    use std::os::unix::fs::MetadataExt as _;

    let fmeta = file.metadata()?;
    check_plain_regular_file(&fmeta)?;
    let stat_dev = try_widen_to_u64(st.st_dev, "negative file device id")?;
    let stat_ino = try_widen_to_u64(st.st_ino, "negative file inode id")?;
    if fmeta.dev() != stat_dev || fmeta.ino() != stat_ino {
        return Err(LocalStoreError::InvalidInput(
            "path changed between metadata check and open",
        ));
    }
    Ok(fmeta)
}

pub(crate) fn ensure_append_within_limit(
    current_len: u64,
    add_bytes: u64,
    max_bytes: u64,
) -> Result<(), LocalStoreError> {
    if current_len
        .checked_add(add_bytes)
        .is_none_or(|total| total > max_bytes)
    {
        return Err(LocalStoreError::CapacityExceeded(
            "append would exceed maximum permitted file size",
        ));
    }
    Ok(())
}

fn append_line_and_sync_in_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
    line: &str,
    max_bytes: u64,
) -> Result<(), LocalStoreError> {
    let add_bytes = line.len() as u64;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    #[cfg(unix)]
    let (mut file, previous_len) = {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, statat};
        match statat(&*expected_dir_id.pin, file_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                check_unix_stat_plain_regular_file(&st)?;
                let stat_len = try_widen_to_u64(st.st_size, "negative file size")?;
                ensure_append_within_limit(stat_len, add_bytes, max_bytes)?;
                let flags = OFlags::WRONLY
                    .union(OFlags::APPEND)
                    .union(OFlags::NOFOLLOW)
                    .union(OFlags::NONBLOCK)
                    .union(OFlags::CLOEXEC);
                let fd = openat(&*expected_dir_id.pin, file_name, flags, Mode::empty())
                    .map_err(|errno| map_open_error(std::io::Error::from(errno)))?;
                let file = File::from(fd);
                let fmeta = verify_opened_file_matches_unix_stat(&file, &st)?;
                let len = fmeta.len();
                ensure_append_within_limit(len, add_bytes, max_bytes)?;
                (file, len)
            }
            Err(rustix::io::Errno::NOENT) => {
                ensure_append_within_limit(0, add_bytes, max_bytes)?;
                let flags = OFlags::WRONLY
                    .union(OFlags::APPEND)
                    .union(OFlags::CREATE)
                    .union(OFlags::EXCL)
                    .union(OFlags::NOFOLLOW)
                    .union(OFlags::NONBLOCK)
                    .union(OFlags::CLOEXEC);
                let fd = openat(
                    &*expected_dir_id.pin,
                    file_name,
                    flags,
                    Mode::RUSR.union(Mode::WUSR),
                )
                .map_err(|errno| map_open_error(std::io::Error::from(errno)))?;
                (File::from(fd), 0)
            }
            Err(errno) => return Err(LocalStoreError::Io(std::io::Error::from(errno))),
        }
    };
    #[cfg(not(unix))]
    let (mut file, previous_len) = open_append_file_portable(dir, file_name, add_bytes, max_bytes)?;

    if let Err(err) = write_append_payload(&mut file, line.as_bytes()) {
        if let Err(rollback_err) = rollback_partial_append(&file, previous_len) {
            return Err(LocalStoreError::RollbackFailed {
                primary: err.to_string(),
                rollback: rollback_err.to_string(),
            });
        }
        return Err(LocalStoreError::Io(err));
    }
    sync_file_io(&file).map_err(|source| LocalStoreError::AppendSyncUncertain {
        stage: "file_sync",
        source,
    })?;
    sync_dir_identity_io(dir, expected_dir_id).map_err(|source| {
        LocalStoreError::AppendSyncUncertain {
            stage: "dir_sync",
            source,
        }
    })?;
    Ok(())
}

pub(crate) fn append_line_and_sync_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
    line: &str,
    max_bytes: u64,
) -> Result<(), LocalStoreError> {
    append_line_and_sync_in_dir(dir, expected_dir_id, file_name, line, max_bytes)
}

#[cfg(test)]
pub(crate) fn append_line_and_sync_bounded(
    path: &Path,
    line: &str,
    max_bytes: u64,
) -> Result<(), LocalStoreError> {
    let dir = parent_dir_for_sync(path).unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(LocalStoreError::InvalidInput("invalid append target path"))?;
    test_create_dir_all_owner_only(dir)?;
    let dir_id = capture_dir_identity(dir)?;
    sync_dir_identity(dir, &dir_id)?;
    append_line_and_sync_in_dir(dir, &dir_id, file_name, line, max_bytes)
}

/// Append `line` to regular file `path` with `O_APPEND`, enforcing [`MAX_STAGED_FILE_BYTES`],
/// rejecting symlinks and non-regular files, and syncing both the file and parent directory (Unix).
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `path` is not a regular file,
/// [`LocalStoreError::CapacityExceeded`] if the append would exceed [`MAX_STAGED_FILE_BYTES`], or
/// [`LocalStoreError::Io`] on any filesystem failure.
#[cfg(test)]
pub(crate) fn append_line_and_sync(path: &Path, line: &str) -> Result<(), LocalStoreError> {
    append_line_and_sync_bounded(path, line, MAX_STAGED_FILE_BYTES)
}

/// Reclaim orphaned capability-probe and store-kind initialization artifacts in `dir` while
/// holding an [`ExclusiveDirLock`] before [`ensure_store_kind`] checks directory emptiness.
///
/// Only exact Munio initialization residue is unlinked:
/// - `.tmp.nofollow-probe-target.<u32 pid>.<u64 seq>` when it is a plain regular file;
/// - `.tmp.nofollow-probe-link.<u32 pid>.<u64 seq>` when `symlink_metadata` confirms it is a
///   symbolic link (unlinked directly without following the target);
/// - `.tmp..munio-store-kind.<u32 pid>.<u64 seq>` when it is a plain regular file.
///
/// Unrelated files, unrelated symlinks, mismatched file types, and directories are never modified.
fn is_removable_orphan_entry(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    name: &std::ffi::OsStr,
    expect_symlink: bool,
) -> Result<bool, LocalStoreError> {
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, FileType, statat};
        let st = statat(&*expected_dir_id.pin, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
        let ft = FileType::from_raw_mode(st.st_mode);
        let _ = dir;
        Ok(if expect_symlink {
            ft == FileType::Symlink
        } else {
            ft == FileType::RegularFile && st.st_nlink == 1
        })
    }
    #[cfg(not(unix))]
    {
        let _ = expected_dir_id;
        let path = dir.join(name);
        let lmeta = fs::symlink_metadata(&path)?;
        Ok(if expect_symlink {
            lmeta.file_type().is_symlink()
        } else {
            check_plain_regular_file(&lmeta).is_ok()
        })
    }
}

fn reclaim_orphan_entries_batched_with_budget<F>(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    classify: F,
    budget: ReclaimWorkBudget,
) -> Result<ReclaimOutcome, LocalStoreError>
where
    F: Fn(&std::ffi::OsStr) -> Option<bool>,
{
    if budget.max_passes == 0 || budget.batch_size == 0 || budget.max_visited_entries == 0 {
        return Ok(ReclaimOutcome {
            reclaimed: 0,
            completed: false,
        });
    }
    let mut reclaimed = 0usize;
    let mut passes = 0usize;
    let mut visited = 0usize;
    loop {
        passes = passes.saturating_add(1);
        #[cfg(test)]
        fault_injection::record_reclaim_pass();
        let mut batch: Vec<(OsString, bool)> = Vec::new();
        let mut more_orphans_confirmed = false;
        let mut visit_budget_exhausted = false;
        for_each_dir_entry_name_verified(dir, expected_dir_id, |name| {
            if visited >= budget.max_visited_entries {
                visit_budget_exhausted = true;
                return Ok(false);
            }
            visited = visited.saturating_add(1);
            let Some(expect_symlink) = classify(name) else {
                return Ok(true);
            };
            if is_removable_orphan_entry(dir, expected_dir_id, name, expect_symlink)? {
                if batch.len() >= budget.batch_size {
                    more_orphans_confirmed = true;
                    return Ok(false);
                }
                batch.push((name.to_os_string(), expect_symlink));
            }
            Ok(true)
        })?;

        let mut batch_removed = 0usize;
        for (name, expect_symlink) in batch {
            let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
            if is_removable_orphan_entry(dir, expected_dir_id, &name, expect_symlink)? {
                #[cfg(unix)]
                {
                    use rustix::fs::{AtFlags, unlinkat};
                    unlinkat(&*expected_dir_id.pin, &name, AtFlags::empty())
                        .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
                }
                #[cfg(not(unix))]
                fs::remove_file(dir.join(&name))?;
                batch_removed = batch_removed.saturating_add(1);
            }
        }
        reclaimed = reclaimed.saturating_add(batch_removed);
        if visit_budget_exhausted {
            return Ok(ReclaimOutcome {
                reclaimed,
                completed: false,
            });
        }
        if !more_orphans_confirmed {
            return Ok(ReclaimOutcome {
                reclaimed,
                completed: true,
            });
        }
        if passes >= budget.max_passes || visited >= budget.max_visited_entries {
            return Ok(ReclaimOutcome {
                reclaimed,
                completed: false,
            });
        }
    }
}

fn reclaim_orphan_entries_batched<F>(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    classify: F,
) -> Result<ReclaimOutcome, LocalStoreError>
where
    F: Fn(&std::ffi::OsStr) -> Option<bool>,
{
    #[cfg(test)]
    let budget =
        fault_injection::reclaim_budget_override().unwrap_or(ReclaimWorkBudget::PRODUCTION);
    #[cfg(not(test))]
    let budget = ReclaimWorkBudget::PRODUCTION;
    reclaim_orphan_entries_batched_with_budget(dir, expected_dir_id, classify, budget)
}

pub(crate) fn reclaim_orphan_init_artifacts_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
) -> Result<ReclaimOutcome, LocalStoreError> {
    let outcome = reclaim_orphan_entries_batched(dir, expected_dir_id, |name| {
        classify_orphan_init_artifact_bytes(name.as_encoded_bytes())
            .map(|kind| matches!(kind, OrphanInitArtifactKind::ProbeLink))
    })?;
    if outcome.reclaimed > 0 {
        sync_dir_identity(dir, expected_dir_id)?;
    }
    Ok(outcome)
}

#[cfg(test)]
pub(crate) fn reclaim_orphan_init_artifacts(dir: &Path) -> Result<usize, LocalStoreError> {
    let dir_id = match capture_dir_identity(dir) {
        Ok(id) => id,
        Err(LocalStoreError::StoreNotFound) => return Ok(0),
        Err(err) => return Err(err),
    };
    Ok(reclaim_orphan_init_artifacts_verified(dir, &dir_id)?.reclaimed)
}

/// Reclaim orphaned Munio staging temporary files in `dir` while holding an [`ExclusiveDirLock`],
/// verifying `dir` is a real non-symlink directory matching `expected_dir_id` before listing and
/// before unlinking any entry.
///
/// Only regular files whose name strictly parses as `.tmp.<confined-name>.<u32 pid>.<u64 seq>`
/// (or `.tmp..munio-store-kind.<u32 pid>.<u64 seq>`) via [`is_munio_orphan_temp_name`] are
/// unlinked; unrelated `.tmp.*` files, symlinks, and subdirectories are never modified.
///
/// Reclamation is bounded by [`RECLAIM_MAX_PASSES`] and [`RECLAIM_MAX_VISITED_ENTRIES`]; when
/// either budget stops housekeeping early, already-unlinked orphans are durably synced to disk and
/// remaining cleanup is deferred to subsequent opens (`outcome.completed == false`).
pub(crate) fn reclaim_orphan_temp_files_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
) -> Result<ReclaimOutcome, LocalStoreError> {
    let outcome = reclaim_orphan_entries_batched(dir, expected_dir_id, |name| {
        name.to_str()
            .filter(|name_str| is_munio_orphan_temp_name(name_str))
            .map(|_| false)
    })?;
    if outcome.reclaimed > 0 {
        sync_dir_identity(dir, expected_dir_id)?;
    }
    Ok(outcome)
}

#[cfg(test)]
pub(crate) fn reclaim_orphan_temp_files(dir: &Path) -> Result<usize, LocalStoreError> {
    let dir_id = match capture_dir_identity(dir) {
        Ok(id) => id,
        Err(LocalStoreError::StoreNotFound) => return Ok(0),
        Err(err) => return Err(err),
    };
    Ok(reclaim_orphan_temp_files_verified(dir, &dir_id)?.reclaimed)
}

mod custody;
mod lock;
#[cfg(any(not(unix), test))]
pub(crate) use custody::capture_dir_identity;
#[cfg(test)]
pub(crate) use custody::ensure_store_kind;
pub(crate) use custody::{
    DirIdentity, DirWitnessKey, lock_existing_store_exclusive, lock_existing_store_shared,
    lock_existing_store_shared_readonly, open_and_initialize_store_root,
    open_existing_store_root_shared, prepare_existing_store_for_repair,
    verify_existing_plain_dir_with_identity,
};
#[cfg(not(unix))]
pub(crate) use custody::{
    ISOLATED_CUSTODY_MARKERS, classify_ancestor_io_error, reject_parent_dir_components,
    verify_existing_plain_dir, verify_plain_dir_metadata,
};
#[cfg(unix)]
use custody::{pin_dir_identity_from_owned_fd, try_widen_to_u64};
#[cfg(unix)]
pub(crate) use lock::FileStamp;
pub(crate) use lock::{ChunkedPrefixDigest, hash_file_prefix};
pub use lock::{ExclusiveDirLock, SharedDirLock};

fn write_and_sync_new_file(
    expected_dir_id: &DirIdentity,
    out_name: &str,
    out_path: &Path,
    mut out_file: File,
    bytes: &[u8],
) -> Result<(), LocalStoreError> {
    let write_result = (|| -> Result<(), LocalStoreError> {
        out_file.write_all(bytes)?;
        sync_file(&out_file)?;
        Ok(())
    })();
    drop(out_file);
    if let Err(err) = write_result {
        let cleanup = unlink_failed_staged_entry(expected_dir_id, out_name, out_path);
        return Err(finish_failed_write_cleanup(err, cleanup));
    }
    Ok(())
}

fn write_unique_tagged_file_in_dir_with_seq(
    dir_target: (&Path, &DirIdentity),
    base_name: &str,
    tag: &str,
    bytes: &[u8],
    max_bytes: u64,
    seq_counter: &AtomicU64,
    max_attempts: u32,
) -> Result<PathBuf, LocalStoreError> {
    let (dir, expected_dir_id) = dir_target;
    if (bytes.len() as u64) > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size",
        ));
    }
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    let pid = std::process::id();
    let mut opened = None;
    for _ in 0..max_attempts {
        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
        let candidate_name = format!("{base_name}.{tag}.{pid}.{seq}");
        let candidate = dir.join(&candidate_name);
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, openat};
            let flags = OFlags::WRONLY
                .union(OFlags::CREATE)
                .union(OFlags::EXCL)
                .union(OFlags::NOFOLLOW)
                .union(OFlags::CLOEXEC);
            match openat(
                &*expected_dir_id.pin,
                &candidate_name,
                flags,
                Mode::RUSR.union(Mode::WUSR),
            ) {
                Ok(fd) => {
                    opened = Some((candidate_name, candidate, File::from(fd)));
                    break;
                }
                Err(rustix::io::Errno::EXIST) => {}
                Err(errno) => return Err(LocalStoreError::Io(std::io::Error::from(errno))),
            }
        }
        #[cfg(not(unix))]
        if let Some(file) = try_create_new_file_portable(&candidate)? {
            opened = Some((candidate_name, candidate, file));
            break;
        }
    }
    let Some((out_name, out_path, out_file)) = opened else {
        return Err(LocalStoreError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "unable to allocate unique quarantine file",
        )));
    };
    write_and_sync_new_file(expected_dir_id, &out_name, &out_path, out_file, bytes)?;
    sync_dir_identity(dir, expected_dir_id)?;
    Ok(out_path)
}

/// Parse a canonical generation archive suffix (`format!("{num:08}")` for `num >= 1`).
///
/// Rejects empty strings, signs (`+7`), non-ASCII digits, zero (`00000000`), overflow, and
/// non-canonical padding (`1`, `000000001`, `0100000000`).
pub(crate) fn parse_generation_suffix(suffix: &str) -> Result<u64, LocalStoreError> {
    if !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LocalStoreError::CorruptedRecord(
            "malformed generation archive suffix",
        ));
    }
    let num = suffix.parse::<u64>().map_err(|_| {
        LocalStoreError::CorruptedRecord("malformed or overflowing generation archive suffix")
    })?;
    if num == 0 || suffix != format!("{num:08}") {
        return Err(LocalStoreError::CorruptedRecord(
            "non-canonical generation archive suffix",
        ));
    }
    Ok(num)
}

/// Extract the UTF-8 suffix following `prefix` from an encoded directory entry name, returning
/// `None` for unrelated names and `Some(Err(CorruptedRecord))` when a matching generation prefix
/// has a non-UTF-8 suffix.
pub(crate) fn generation_suffix_from_encoded_name<'a>(
    encoded: &'a [u8],
    prefix: &[u8],
) -> Option<Result<&'a str, LocalStoreError>> {
    let suffix_bytes = encoded.strip_prefix(prefix)?;
    Some(
        std::str::from_utf8(suffix_bytes)
            .map_err(|_| LocalStoreError::CorruptedRecord("non-utf8 generation archive file name")),
    )
}

fn list_generation_entries(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    base_name: &str,
) -> Result<Vec<(u64, String)>, LocalStoreError> {
    let prefix = format!("{base_name}.gen.");
    let mut gens: Vec<(u64, String)> = Vec::new();
    for name in read_dir_entry_names_verified(dir, expected_dir_id)? {
        if let Some(suffix_res) =
            generation_suffix_from_encoded_name(name.as_encoded_bytes(), prefix.as_bytes())
        {
            let suffix = suffix_res?;
            let num = parse_generation_suffix(suffix)?;
            gens.push((num, format!("{prefix}{suffix}")));
        }
    }
    gens.sort_by_key(|(num, _)| *num);
    Ok(gens)
}

/// Return all canonical `<base_name>.gen.<08u>` archive file names in `dir` relative to
/// `expected_dir_id` sorted in ascending numerical generation order, failing closed with
/// [`LocalStoreError::CorruptedRecord`] if any `<base_name>.gen.*` entry has a malformed or
/// non-UTF-8 generation suffix.
pub(crate) fn list_generation_files_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    base_name: &str,
) -> Result<Vec<String>, LocalStoreError> {
    Ok(list_generation_entries(dir, expected_dir_id, base_name)?
        .into_iter()
        .map(|(_, name)| name)
        .collect())
}

#[cfg(test)]
pub(crate) fn list_generation_files(
    dir: &Path,
    base_name: &str,
) -> Result<Vec<String>, LocalStoreError> {
    let dir_id = capture_dir_identity(dir)?;
    list_generation_files_verified(dir, &dir_id, base_name)
}

/// Return all canonical `<base_name>.gen.<08u>` archive file names in `dir` relative to
/// `expected_dir_id` sorted in ascending numerical order and strictly contiguous from `1..=N`,
/// failing closed with [`LocalStoreError::CorruptedRecord`] if any generation number is missing
/// or malformed.
pub(crate) fn list_contiguous_generation_files_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    base_name: &str,
) -> Result<Vec<String>, LocalStoreError> {
    let gens = list_generation_entries(dir, expected_dir_id, base_name)?;
    for (idx, (num, _)) in gens.iter().enumerate() {
        let expected = (idx as u64) + 1;
        if *num != expected {
            return Err(LocalStoreError::CorruptedRecord(
                "missing archived generation in contiguous sequence",
            ));
        }
    }
    Ok(gens.into_iter().map(|(_, name)| name).collect())
}

#[cfg(test)]
pub(crate) fn list_contiguous_generation_files(
    dir: &Path,
    base_name: &str,
) -> Result<Vec<String>, LocalStoreError> {
    let dir_id = capture_dir_identity(dir)?;
    list_contiguous_generation_files_verified(dir, &dir_id, base_name)
}

/// Return `true` if `dir` contains any canonical `<base_name>.gen.<08u>` archive file relative to
/// `expected_dir_id`, failing closed with [`LocalStoreError::CorruptedRecord`] if any
/// `<base_name>.gen.*` entry has a malformed or non-UTF-8 generation suffix.
pub(crate) fn has_generation_archives_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    base_name: &str,
) -> Result<bool, LocalStoreError> {
    Ok(!list_generation_files_verified(dir, expected_dir_id, base_name)?.is_empty())
}

/// Return the highest sequential generation number among `<base_name>.gen.<08u>` files in `dir`
/// relative to `expected_dir_id` (or `0` if none exist), failing closed on any malformed or
/// non-UTF-8 `<base_name>.gen.*` entry.
pub(crate) fn max_generation_number_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    base_name: &str,
) -> Result<u64, LocalStoreError> {
    let prefix = format!("{base_name}.gen.");
    let mut max_gen: u64 = 0;
    for name in read_dir_entry_names_verified(dir, expected_dir_id)? {
        if let Some(suffix_res) =
            generation_suffix_from_encoded_name(name.as_encoded_bytes(), prefix.as_bytes())
        {
            let num = parse_generation_suffix(suffix_res?)?;
            max_gen = max_gen.max(num);
        }
    }
    Ok(max_gen)
}

/// Compute the next sequential generation archive file name `<base_name>.gen.<08u>` and numeric
/// generation in `dir` relative to `expected_dir_id`, advancing strictly above both on-disk
/// archives and `min_existing_gen`, failing closed on any malformed or non-UTF-8 existing
/// `<base_name>.gen.*` entry.
pub(crate) fn next_generation_file_name_with_floor_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    base_name: &str,
    min_existing_gen: u64,
) -> Result<(String, u64), LocalStoreError> {
    let max_gen =
        max_generation_number_verified(dir, expected_dir_id, base_name)?.max(min_existing_gen);
    let next_gen = max_gen
        .checked_add(1)
        .ok_or(LocalStoreError::CapacityExceeded(
            "generation archive sequence number exhausted",
        ))?;
    Ok((format!("{base_name}.gen.{next_gen:08}"), next_gen))
}

/// Compute the next sequential generation archive file name `<base_name>.gen.<08u>` in `dir`
/// relative to `expected_dir_id`, failing closed on any malformed or non-UTF-8 existing
/// `<base_name>.gen.*` entry.
pub(crate) fn next_generation_file_name_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    base_name: &str,
) -> Result<String, LocalStoreError> {
    next_generation_file_name_with_floor_verified(dir, expected_dir_id, base_name, 0)
        .map(|(name, _)| name)
}

/// Write a durable sequential generation archive `<base_name>.gen.<08u>` strictly above both
/// on-disk archives and `min_existing_gen`, atomically via a staged `.tmp.<gen_name>.<pid>.<seq>`
/// file inside a verified store directory under the store's [`ExclusiveDirLock`].
pub(crate) fn write_next_generation_file_with_floor_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    base_name: &str,
    min_existing_gen: u64,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<(String, u64), LocalStoreError> {
    if (bytes.len() as u64) > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size",
        ));
    }
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    let (gen_name, next_gen) = next_generation_file_name_with_floor_verified(
        dir,
        expected_dir_id,
        base_name,
        min_existing_gen,
    )?;
    let _ = atomic_write_raw_in_verified_dir(dir, expected_dir_id, &gen_name, bytes, max_bytes)?;
    Ok((gen_name, next_gen))
}

#[cfg(test)]
pub(crate) fn write_next_generation_file(
    dir: &Path,
    base_name: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<String, LocalStoreError> {
    if (bytes.len() as u64) > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size",
        ));
    }
    test_create_dir_all_owner_only(dir)?;
    let dir_id = capture_dir_identity(dir)?;
    sync_dir_identity(dir, &dir_id)?;
    let gen_name = next_generation_file_name_verified(dir, &dir_id, base_name)?;
    let _ = atomic_write_raw_unchecked(dir, &gen_name, bytes, max_bytes)?;
    Ok(gen_name)
}

/// Quarantine a torn journal tail into a newly created sibling file (`create_new`, never
/// overwriting existing quarantine artifacts even across PID/sequence reuse) within a single
/// verified directory identity, returning the quarantined bytes after atomically rewriting
/// `journal_file_name` to `valid_prefix`.
pub(crate) fn quarantine_torn_tail_bytes_in_verified_dir_with_seq(
    dir_target: (&Path, &DirIdentity),
    journal_file_name: &str,
    valid_prefix: &[u8],
    torn_tail: &[u8],
    max_bytes: u64,
    seq_counter: &AtomicU64,
    max_attempts: u32,
) -> Result<Vec<u8>, LocalStoreError> {
    let (dir, expected_dir_id) = dir_target;
    let _ = write_unique_tagged_file_in_dir_with_seq(
        (dir, expected_dir_id),
        journal_file_name,
        "torn",
        torn_tail,
        max_bytes,
        seq_counter,
        max_attempts,
    )?;
    let _ = atomic_write_raw_in_verified_dir(
        dir,
        expected_dir_id,
        journal_file_name,
        valid_prefix,
        max_bytes,
    )?;
    Ok(torn_tail.to_vec())
}

pub(crate) fn quarantine_torn_tail_bytes_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    journal_file_name: &str,
    valid_prefix: &[u8],
    torn_tail: &[u8],
    max_bytes: u64,
) -> Result<Vec<u8>, LocalStoreError> {
    quarantine_torn_tail_bytes_in_verified_dir_with_seq(
        (dir, expected_dir_id),
        journal_file_name,
        valid_prefix,
        torn_tail,
        max_bytes,
        &TORN_QUARANTINE_SEQ,
        MAX_QUARANTINE_ATTEMPTS,
    )
}

pub(crate) fn quarantine_corrupt_wal_bytes_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    wal_file_name: &str,
    corrupt_bytes: &[u8],
    max_bytes: u64,
) -> Result<PathBuf, LocalStoreError> {
    write_unique_tagged_file_in_dir_with_seq(
        (dir, expected_dir_id),
        wal_file_name,
        "corrupt",
        corrupt_bytes,
        max_bytes,
        &WAL_QUARANTINE_SEQ,
        MAX_QUARANTINE_ATTEMPTS,
    )
}

pub(crate) fn quarantine_unrelated_floor_bytes_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<PathBuf, LocalStoreError> {
    write_unique_tagged_file_in_dir_with_seq(
        (dir, expected_dir_id),
        "floors.unrelated",
        "quarantine",
        bytes,
        max_bytes,
        &FLOOR_UNRELATED_QUARANTINE_SEQ,
        MAX_QUARANTINE_ATTEMPTS,
    )
}

/// Atomic staged file store rooted at a dedicated local directory.
///
/// Write and open operations acquire a non-blocking [`ExclusiveDirLock`] and surface
/// [`LocalStoreError::LockContended`] under contention; callers must retry with backoff or
/// serialize access rather than treating lock contention as missing data.
///
/// Directory-flush crash durability, descriptor-relative custody confinement, and owner-only
/// permission enforcement apply on Unix (subject to filesystem guarantees); on Windows, pure-std
/// directory-handle flushes, NTFS file identity, and explicit ACL creation are unavailable and
/// explicitly tracked under `windows-pure-std-local-store-durability-and-identity` in
/// `governance/exceptions.toml` (see crate-level platform durability documentation).
///
/// The store's parent directory must not be writable by untrusted principals.
#[derive(Debug, Clone)]
pub struct LocalStagingStore {
    root: PathBuf,
    root_id: DirIdentity,
}

impl LocalStagingStore {
    /// Open or initialize a staged file store at `root`.
    ///
    /// Pins the root directory identity immediately after durable directory creation, verifies
    /// store-kind isolation (`.munio-store-kind`) before creating `.munio.lock` in foreign
    /// directories, and reclaims any orphaned `.tmp.*` staging files left behind by interrupted
    /// writes under an exclusive OS lock.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreKindMismatch`] if `root` belongs to another store type,
    /// [`LocalStoreError::InvalidInput`] if `root` is a non-empty foreign directory or symlink,
    /// [`LocalStoreError::LockContended`] if another writer holds the lock, or
    /// [`LocalStoreError::Io`] if `root` cannot be initialized.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, LocalStoreError> {
        let root = root.into();
        let (root_id, _lock) = open_and_initialize_store_root(
            &root,
            STAGING_STORE_KIND,
            &[
                "floors",
                "floors.journal",
                "floors.generations.meta",
                "pending.journal",
                "pending.generations.meta",
                "receipts.journal",
                "receipts.sealed.index",
                "receipts.generations.meta",
                "commit.wal",
                "rotation.wal",
            ],
        )?;
        let _ = reclaim_orphan_temp_files_verified(&root, &root_id)?;
        Ok(Self { root, root_id })
    }

    fn validate_staging_name(name: &str) -> Result<(), LocalStoreError> {
        validate_confined_file_name(name)?;
        if is_reserved_internal_name(name) {
            return Err(LocalStoreError::InvalidInput(
                "file name collides with reserved internal store name",
            ));
        }
        Ok(())
    }

    /// Atomically write and fsync a confined artifact file under the store root.
    ///
    /// Re-verifies root directory identity and `.munio-store-kind` under the exclusive OS lock
    /// without recreating a deleted store root.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if `name` is not confined, uses a reserved
    /// internal store name, or `bytes` exceeds [`MAX_STAGED_FILE_BYTES`],
    /// [`LocalStoreError::StoreNotFound`] or [`LocalStoreError::StoreKindMismatch`] if the store
    /// root was removed, replaced, or repurposed, [`LocalStoreError::LockContended`] if the store
    /// is locked, or [`LocalStoreError::Io`].
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, LocalStoreError> {
        Self::validate_staging_name(name)?;
        let _lock = lock_existing_store_exclusive(&self.root, STAGING_STORE_KIND, &self.root_id)?;
        atomic_write_in_verified_dir(
            &self.root,
            &self.root_id,
            name,
            bytes,
            MAX_STAGED_FILE_BYTES,
        )
    }

    /// Read a confined regular artifact file from the store root, returning `Ok(None)` if absent.
    ///
    /// Acquires a non-blocking [`SharedDirLock`] and re-verifies root directory identity and
    /// `.munio-store-kind` without recreating a deleted store root. Rejects reserved internal
    /// names, symlinks, non-regular entries, and files exceeding [`MAX_STAGED_FILE_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if `name` is not confined, uses a reserved
    /// internal store name, points to a non-regular file, or exceeds [`MAX_STAGED_FILE_BYTES`],
    /// [`LocalStoreError::StoreNotFound`] or [`LocalStoreError::StoreKindMismatch`] if the store
    /// root was removed, replaced, or repurposed, [`LocalStoreError::LockContended`] if an
    /// exclusive writer holds the lock, or [`LocalStoreError::Io`] on read failure.
    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>, LocalStoreError> {
        Self::validate_staging_name(name)?;
        let _shared = lock_existing_store_shared(&self.root, STAGING_STORE_KIND, &self.root_id)?;
        read_regular_file_in_verified_dir(&self.root, &self.root_id, name, MAX_STAGED_FILE_BYTES)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        STORE_KIND_FILE, find_ascii_byte, is_munio_orphan_temp_name_bytes,
        is_windows_reserved_stem, parse_canonical_u64_bytes, rfind_ascii_byte,
        validate_confined_file_name_bytes, validate_lf_framing_bytes,
    };

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn kani_parse_canonical_u64_exact_grammar() {
        let raw: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let mut expected_valid = !slice.is_empty() && !(len > 1 && slice[0] == b'0');
        let mut expected_val: u64 = 0;
        let mut i = 0;
        while i < len {
            let b = slice[i];
            if b.is_ascii_digit() {
                expected_val = expected_val * 10 + u64::from(b - b'0');
            } else {
                expected_valid = false;
            }
            i += 1;
        }
        let res = parse_canonical_u64_bytes(slice, "bad u64");
        kani::cover!(res.is_ok(), "canonical u64 grammar reaches acceptance");
        kani::cover!(res.is_err(), "canonical u64 grammar reaches rejection");
        match res {
            Ok(val) => {
                assert!(expected_valid);
                assert_eq!(val, expected_val);
            }
            Err(_) => {
                assert!(!expected_valid);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn kani_split_lf_lines_rejects_cr_and_unterminated() {
        let raw: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let mut has_cr = false;
        let mut lf_count = 0usize;
        let mut i = 0;
        while i < len {
            if slice[i] == b'\r' {
                has_cr = true;
            }
            if slice[i] == b'\n' {
                lf_count += 1;
            }
            i += 1;
        }
        let valid = !has_cr && (len == 0 || slice[len - 1] == b'\n');
        let res = validate_lf_framing_bytes(slice, "bad lines");
        kani::cover!(
            matches!(res, Ok(None)),
            "lf framing reaches empty acceptance"
        );
        kani::cover!(
            matches!(res, Ok(Some(_))),
            "lf framing reaches non-empty acceptance"
        );
        kani::cover!(res.is_err(), "lf framing reaches rejection");
        match res {
            Ok(None) => {
                assert!(valid);
                assert_eq!(len, 0);
            }
            Ok(Some(stripped)) => {
                assert!(valid);
                assert!(len > 0);
                assert_eq!(stripped.len(), len - 1);
                assert_eq!(slice[len - 1], b'\n');
                assert!(find_ascii_byte(stripped, b'\r').is_none());
                assert!(lf_count >= 1);
            }
            Err(_) => {
                assert!(!valid);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn kani_validate_confined_file_name_blocks_traversal_and_reserved() {
        let raw: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let res = validate_confined_file_name_bytes(slice);
        kani::cover!(res.is_ok(), "confined file name reaches acceptance");
        kani::cover!(res.is_err(), "confined file name reaches rejection");
        if res.is_ok() {
            assert!(len > 0);
            assert!(slice[0] != b'.');
            assert!(slice[len - 1] != b'.');
            let mut i = 0;
            while i < len {
                let b = slice[i];
                assert!(b != b'/' && b != b'\\' && b != 0);
                assert!(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
                i += 1;
            }
            let stem = match find_ascii_byte(slice, b'.') {
                Some(dot) => &slice[..dot],
                None => slice,
            };
            assert!(!is_windows_reserved_stem(stem));
        }
    }

    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::solver(cadical)]
    fn kani_is_munio_orphan_temp_name_strict_syntax() {
        let raw: [u8; 12] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let accepted = is_munio_orphan_temp_name_bytes(slice);
        kani::cover!(accepted, "orphan temp name reaches acceptance");
        kani::cover!(!accepted, "orphan temp name reaches rejection");
        if accepted {
            assert!(len >= 10);
            assert_eq!(&slice[..5], b".tmp.");
            let rest = &slice[5..];
            let last_dot = rfind_ascii_byte(rest, b'.');
            assert!(last_dot.is_some());
            if let Some(ld) = last_dot {
                let before_seq = &rest[..ld];
                let seq_bytes = &rest[ld + 1..];
                let prev_dot = rfind_ascii_byte(before_seq, b'.');
                assert!(prev_dot.is_some());
                if let Some(pd) = prev_dot {
                    let inner = &before_seq[..pd];
                    let pid_bytes = &before_seq[pd + 1..];
                    assert!(!seq_bytes.is_empty());
                    assert!(!(seq_bytes.len() > 1 && seq_bytes[0] == b'0'));
                    let mut i = 0;
                    while i < seq_bytes.len() {
                        assert!(seq_bytes[i].is_ascii_digit());
                        i += 1;
                    }
                    assert!(!pid_bytes.is_empty());
                    assert!(!(pid_bytes.len() > 1 && pid_bytes[0] == b'0'));
                    let mut j = 0;
                    while j < pid_bytes.len() {
                        assert!(pid_bytes[j].is_ascii_digit());
                        j += 1;
                    }
                    assert!(!inner.is_empty());
                    if inner != STORE_KIND_FILE.as_bytes() {
                        assert!(inner[0] != b'.' && inner[inner.len() - 1] != b'.');
                        let mut k = 0;
                        while k < inner.len() {
                            let b = inner[k];
                            assert!(b != b'/' && b != b'\\' && b != 0);
                            assert!(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
                            k += 1;
                        }
                    }
                }
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(20)]
    #[kani::solver(cadical)]
    fn kani_is_munio_orphan_temp_name_store_kind_branch() {
        // Exercise the exact `.tmp..munio-store-kind.<pid>.<seq>` branch explicitly:
        // fixed 23-byte prefix `b".tmp..munio-store-kind."` plus up to 4 symbolic suffix bytes
        // covering canonical `<pid>.<seq>` acceptance (single- and multi-digit) and malformed
        // suffix rejection (empty, missing dot, double dot, trailing dot, leading zero, non-digit).
        const PREFIX_LEN: usize = 23;
        let suffix: [u8; 4] = kani::any();
        let suffix_len: usize = kani::any();
        kani::assume(suffix_len <= suffix.len());
        let mut raw = *b".tmp..munio-store-kind.\0\0\0\0";
        raw[PREFIX_LEN] = suffix[0];
        raw[PREFIX_LEN + 1] = suffix[1];
        raw[PREFIX_LEN + 2] = suffix[2];
        raw[PREFIX_LEN + 3] = suffix[3];
        let slice = &raw[..PREFIX_LEN + suffix_len];
        let accepted = is_munio_orphan_temp_name_bytes(slice);
        kani::cover!(accepted, "store-kind orphan temp name reaches acceptance");
        kani::cover!(!accepted, "store-kind orphan temp name reaches rejection");
        if accepted {
            let tail = &slice[PREFIX_LEN..];
            let dot = rfind_ascii_byte(tail, b'.');
            assert!(dot.is_some());
            if let Some(dot_pos) = dot {
                let pid_bytes = &tail[..dot_pos];
                let seq_bytes = &tail[dot_pos + 1..];
                assert!(!pid_bytes.is_empty());
                assert!(!(pid_bytes.len() > 1 && pid_bytes[0] == b'0'));
                assert!(!seq_bytes.is_empty());
                assert!(!(seq_bytes.len() > 1 && seq_bytes[0] == b'0'));
                for idx in 0..4 {
                    if idx < pid_bytes.len() {
                        assert!(pid_bytes[idx].is_ascii_digit());
                    }
                    if idx < seq_bytes.len() {
                        assert!(seq_bytes[idx].is_ascii_digit());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

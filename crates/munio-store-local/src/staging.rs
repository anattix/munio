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
//!   reparse points (`FILE_FLAG_OPEN_REPARSE_POINT`). However, directory-handle `fsync` (`sync_dir`
//!   / `sync_dir_identity`) and Unix `(dev, ino)` pinning are no-ops without `unsafe` OS FFI, so
//!   directory-flush rename power-loss durability is not guaranteed on Windows and requires a
//!   reviewed OS-specific implementation and native crash testing.
//! - Under `#![forbid(unsafe_code)]`, directory confinement relies on locked pre/post `(dev, ino)`
//!   verification with pinned Unix directory handles, and Unix ancestor trust-anchor marker checks
//!   walk kernel parent inodes via `rustix::fs::openat("..")` and `statat` rather than re-resolving
//!   lexical paths or invoking `canonicalize`.
//! - Unsupported targets fail to compile rather than silently dropping no-follow or non-blocking
//!   open semantics.

use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::{Arc, OnceLock};

use munio_contracts::digest::{
    DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG, DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256,
    DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, Sha256Digest,
};
pub(crate) use munio_contracts::ids::MANAGEMENT_STORE_KIND_FILE as STORE_KIND_FILE;
use munio_contracts::ids::TRUST_ANCHOR_KIND_FILE;
use munio_crypto::digest::{DigestError, Sha256DomainHasher, try_sha256_domain};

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
/// in-place corruption verification on unchanged cached journal reads.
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
        partial_append_bytes: Option<usize>,
        fail_append_rollback: bool,
        file_sync_successes: usize,
        dir_sync_successes: usize,
        path_dir_sync_successes: usize,
        pinned_dir_sync_successes: usize,
        synced_dirs: Vec<PathBuf>,
    }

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

    pub(crate) fn reset_counts() {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.file_sync_successes = 0;
            st.dir_sync_successes = 0;
            st.path_dir_sync_successes = 0;
            st.pinned_dir_sync_successes = 0;
            st.synced_dirs.clear();
        });
    }

    pub(crate) fn file_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().file_sync_successes)
    }

    pub(crate) fn dir_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().dir_sync_successes)
    }

    pub(crate) fn path_dir_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().path_dir_sync_successes)
    }

    pub(crate) fn pinned_dir_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().pinned_dir_sync_successes)
    }

    pub(crate) fn synced_dirs() -> Vec<PathBuf> {
        STATE.with(|cell| cell.borrow().synced_dirs.clone())
    }

    pub(crate) fn maybe_fail_file_sync() -> Result<(), LocalStoreError> {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if let Some(skip) = st.fail_file_sync_after {
                if skip == 0 {
                    st.fail_file_sync_after = None;
                    return Err(LocalStoreError::Io(std::io::Error::other(
                        "injected file sync EIO",
                    )));
                }
                st.fail_file_sync_after = Some(skip - 1);
            }
            if st.fail_file_syncs_remaining > 0 {
                st.fail_file_syncs_remaining -= 1;
                return Err(LocalStoreError::Io(std::io::Error::other(
                    "injected file sync EIO",
                )));
            }
            Ok(())
        })
    }

    pub(crate) fn record_file_sync_success() {
        STATE.with(|cell| {
            cell.borrow_mut().file_sync_successes += 1;
        });
    }

    pub(crate) fn maybe_fail_dir_sync() -> Result<(), LocalStoreError> {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if let Some(skip) = st.fail_dir_sync_after {
                if skip == 0 {
                    st.fail_dir_sync_after = None;
                    return Err(LocalStoreError::Io(std::io::Error::other(
                        "injected directory sync EIO",
                    )));
                }
                st.fail_dir_sync_after = Some(skip - 1);
            }
            if st.fail_dir_syncs_remaining > 0 {
                st.fail_dir_syncs_remaining -= 1;
                return Err(LocalStoreError::Io(std::io::Error::other(
                    "injected directory sync EIO",
                )));
            }
            Ok(())
        })
    }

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
}

// macOS `<sys/fcntl.h>`: O_NONBLOCK (0x0004), O_NOFOLLOW (0x0100).
#[cfg(all(test, target_os = "macos"))]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(test, target_os = "macos"))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "macos")]
pub(crate) const UNIX_SAFE_OPEN_FLAGS: i32 = 0x0104;

// Linux `<uapi/asm-generic/fcntl.h>`: O_NONBLOCK (0o4000 = 0x0800), O_NOFOLLOW (0o400000 = 0x20000).
#[cfg(all(
    test,
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x"
    )
))]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0x0800;
#[cfg(all(
    test,
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x"
    )
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0x0002_0000;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x"
    )
))]
pub(crate) const UNIX_SAFE_OPEN_FLAGS: i32 = 0x0002_0800;

// Linux `<uapi/asm/fcntl.h>` (arm / arm64):
// O_NONBLOCK (0o4000 = 0x0800), O_NOFOLLOW (0o100000 = 1 << 15 = 0x8000).
#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "arm")
))]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0x0800;
#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "arm")
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0x0000_8000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
pub(crate) const UNIX_SAFE_OPEN_FLAGS: i32 = 0x0000_8800;

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        )
    ))
))]
compile_error!(
    "munio-store-local requires verified O_NONBLOCK | O_NOFOLLOW constants for this Unix target"
);

#[cfg(all(not(unix), not(windows)))]
compile_error!("munio-store-local requires Unix or Windows safe no-follow file-open semantics");

// macOS `<sys/errno.h>`: ELOOP = 62.
#[cfg(target_os = "macos")]
pub(crate) const UNIX_ELOOP_ERRNO: i32 = 62;

// Linux `<uapi/asm-generic/errno.h>`: ELOOP = 40.
#[cfg(target_os = "linux")]
pub(crate) const UNIX_ELOOP_ERRNO: i32 = 40;

// Windows `<fileapi.h>` / `<winbase.h>`: open reparse points directly instead of following them.
#[cfg(windows)]
const WINDOWS_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

// Windows `<winnt.h>`: `FILE_SHARE_READ` — permit concurrent readers while blocking concurrent
// writers and delete/rename replacement on an open write-and-seek append handle.
#[cfg(windows)]
const WINDOWS_FILE_SHARE_READ: u32 = 0x0000_0001;

// Windows `<winnt.h>`: `FILE_ATTRIBUTE_REPARSE_POINT`.
#[cfg(any(windows, test))]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

#[cfg(unix)]
static UNIX_NOFOLLOW_VERIFIED: OnceLock<()> = OnceLock::new();

#[cfg(any(unix, windows))]
pub(crate) struct ProbeCleanup {
    pub(crate) link: PathBuf,
    pub(crate) target: PathBuf,
}

#[cfg(any(unix, windows))]
impl Drop for ProbeCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.link);
        let _ = fs::remove_file(&self.target);
    }
}

/// Execute a fail-closed Unix runtime self-check proving that `open_flags` refuses to follow a
/// symbolic link inside `dir` and surfaces `expected_eloop`.
#[cfg(unix)]
pub(crate) fn verify_unix_nofollow_with(
    dir: &Path,
    open_flags: i32,
    expected_eloop: i32,
) -> Result<(), LocalStoreError> {
    use std::os::unix::fs::OpenOptionsExt;

    let pid = std::process::id();
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let target = dir.join(format!(".tmp.nofollow-probe-target.{pid}.{seq}"));
    let link = dir.join(format!(".tmp.nofollow-probe-link.{pid}.{seq}"));
    let _cleanup = ProbeCleanup {
        link: link.clone(),
        target: target.clone(),
    };

    let mut target_opts = OpenOptions::new();
    target_opts.write(true).create_new(true);
    let _target_file = apply_owner_only_file_mode(&mut target_opts).open(&target)?;
    std::os::unix::fs::symlink(&target, &link)?;

    let mut opts = OpenOptions::new();
    opts.read(true).custom_flags(open_flags);
    match opts.open(&link) {
        Err(err) if err.raw_os_error() == Some(expected_eloop) => Ok(()),
        Ok(_) | Err(_) => Err(LocalStoreError::InvalidInput(
            "platform no-follow open capability check failed",
        )),
    }
}

/// Fail-closed once-per-process runtime capability verification for Unix no-follow open constants
/// inside a locked writable store directory `dir`.
///
/// Unconditionally proves that [`UNIX_SAFE_OPEN_FLAGS`] rejects a temporary symlink with
/// [`UNIX_ELOOP_ERRNO`] before caching verification for the process.
#[cfg(unix)]
pub(crate) fn verify_nofollow_runtime_capability(dir: &Path) -> Result<(), LocalStoreError> {
    if UNIX_NOFOLLOW_VERIFIED.get().is_some() {
        return Ok(());
    }
    verify_unix_nofollow_with(dir, UNIX_SAFE_OPEN_FLAGS, UNIX_ELOOP_ERRNO)?;
    let _ = UNIX_NOFOLLOW_VERIFIED.set(());
    Ok(())
}

#[cfg(windows)]
pub(crate) use crate::windows_probe::verify_nofollow_runtime_capability;

/// Verify runtime no-follow capability and reclaim any orphaned initialization-probe or
/// store-kind staging residue inside a locked store root before store-kind validation.
pub(crate) fn prepare_locked_store_root(
    dir: &Path,
    expected_dir_id: &DirIdentity,
) -> Result<(), LocalStoreError> {
    verify_nofollow_runtime_capability(dir)?;
    let _ = reclaim_orphan_init_artifacts_verified(dir, expected_dir_id)?;
    Ok(())
}

#[cfg(unix)]
pub(crate) const UNIX_STORE_DIR_MODE: u32 = 0o700;

#[cfg(unix)]
pub(crate) const UNIX_STORE_FILE_MODE: u32 = 0o600;

pub(crate) fn create_dir_all_owner_only(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(UNIX_STORE_DIR_MODE);
    }
    builder.create(dir)
}

pub(crate) fn create_dir_owner_only(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(UNIX_STORE_DIR_MODE);
        builder.create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(dir)
    }
}

pub(crate) fn apply_owner_only_file_mode(opts: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(UNIX_STORE_FILE_MODE);
    }
    opts
}

#[cfg(any(windows, test))]
pub(crate) fn is_windows_reparse_point_attr(attrs: u32) -> bool {
    (attrs & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT) != 0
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
    if err.raw_os_error() == Some(UNIX_ELOOP_ERRNO) {
        return LocalStoreError::InvalidInput("path must be a regular file");
    }
    LocalStoreError::Io(err)
}

pub(crate) fn sync_file(file: &File) -> Result<(), LocalStoreError> {
    #[cfg(test)]
    fault_injection::maybe_fail_file_sync()?;
    file.sync_all()?;
    #[cfg(test)]
    fault_injection::record_file_sync_success();
    Ok(())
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

pub(crate) fn verify_same_regular_file(
    lmeta: &Metadata,
    fmeta: &Metadata,
) -> Result<(), LocalStoreError> {
    check_plain_regular_file(lmeta)?;
    check_plain_regular_file(fmeta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(LocalStoreError::InvalidInput(
                "path changed between metadata check and open",
            ));
        }
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn has_non_directory_ancestor_with<F>(path: &Path, mut is_dir_probe: F) -> std::io::Result<bool>
where
    F: FnMut(&Path) -> std::io::Result<bool>,
{
    let mut cursor = path.parent();
    while let Some(ancestor) = cursor {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match is_dir_probe(ancestor) {
            Ok(is_dir) => return Ok(!is_dir),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                cursor = ancestor.parent();
            }
            Err(err) => return Err(err),
        }
    }
    Ok(false)
}

#[cfg(any(windows, test))]
pub(crate) fn has_non_directory_ancestor(path: &Path) -> std::io::Result<bool> {
    has_non_directory_ancestor_with(path, |ancestor| {
        fs::symlink_metadata(ancestor).map(|meta| verify_plain_dir_metadata(&meta, "").is_ok())
    })
}

#[cfg(any(not(unix), test))]
pub(crate) fn preflight_open_regular_file_read(
    path: &Path,
) -> Result<Option<Metadata>, LocalStoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            check_plain_regular_file(&meta)?;
            Ok(Some(meta))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(windows)]
            if has_non_directory_ancestor(path)? {
                return Err(LocalStoreError::Io(err));
            }
            Ok(None)
        }
        Err(err) => Err(LocalStoreError::Io(err)),
    }
}

fn open_regular_file_with_options(
    path: &Path,
    mut opts: OpenOptions,
) -> Result<Option<(File, Metadata)>, LocalStoreError> {
    #[cfg(not(unix))]
    let Some(lmeta) = preflight_open_regular_file_read(path)? else {
        return Ok(None);
    };
    let file = match apply_safe_open_flags(&mut opts).open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(map_open_error(err)),
    };
    let fmeta = file.metadata()?;
    check_plain_regular_file(&fmeta)?;
    #[cfg(not(unix))]
    verify_same_regular_file(&lmeta, &fmeta)?;
    Ok(Some((file, fmeta)))
}

pub(crate) fn open_regular_file_read(
    path: &Path,
) -> Result<Option<(File, Metadata)>, LocalStoreError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    open_regular_file_with_options(path, opts)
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

/// Read a regular (non-symlink) file with an upper size bound, returning `Ok(None)` if absent.
///
/// Verifies regular-file identity using kernel `O_NOFOLLOW | O_NONBLOCK` and `fstat` regular-file
/// checks on Unix (or pre-open/post-open regular-file verification on non-Unix) and bounds reads
/// to `max_bytes`.
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `path` is not a regular file (for example, a
/// symlink, FIFO, or directory), changed during open, or exceeds `max_bytes`, or
/// [`LocalStoreError::Io`] on filesystem failure.
pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, LocalStoreError> {
    let Some((file, _fmeta)) = open_regular_file_read(path)? else {
        return Ok(None);
    };
    read_bounded_from_file(file, max_bytes).map(Some)
}

/// Read a regular (non-symlink) UTF-8 text file with an upper size bound.
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `path` is not a regular file or exceeds
/// `max_bytes`, [`LocalStoreError::CorruptedRecord`] if the bytes are not valid UTF-8, or
/// [`LocalStoreError::Io`] on filesystem failure.
pub(crate) fn read_regular_utf8_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<String>, LocalStoreError> {
    let Some(bytes) = read_regular_file_bounded(path, max_bytes)? else {
        return Ok(None);
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))
}

/// Sync a directory handle on Unix platforms (`cfg(unix)`).
///
/// Opens the target with `O_NOFOLLOW | O_NONBLOCK` and verifies the opened descriptor refers to a
/// directory before invoking `File::sync_all`. On Windows, directory-handle `fsync` is not exposed
/// by safe stdlib and this function returns `Ok(())`.
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `dir` is a symlink or non-directory on Unix, or
/// [`LocalStoreError::Io`] if opening or syncing the directory fails on Unix.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), LocalStoreError> {
    #[cfg(test)]
    fault_injection::maybe_fail_dir_sync()?;
    #[cfg(unix)]
    {
        let mut opts = OpenOptions::new();
        opts.read(true);
        let handle = apply_safe_open_flags(&mut opts).open(dir).map_err(|err| {
            if err.raw_os_error() == Some(UNIX_ELOOP_ERRNO) {
                LocalStoreError::InvalidInput("sync target must be a directory")
            } else {
                LocalStoreError::Io(err)
            }
        })?;
        if !handle.metadata()?.file_type().is_dir() {
            return Err(LocalStoreError::InvalidInput(
                "sync target must be a directory",
            ));
        }
        handle.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    #[cfg(test)]
    fault_injection::record_path_dir_sync_success(dir);
    Ok(())
}

pub(crate) fn sync_dir_identity(dir: &Path, dir_id: &DirIdentity) -> Result<(), LocalStoreError> {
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
        let _ = (dir, dir_id);
    }
    #[cfg(test)]
    fault_injection::record_pinned_dir_sync_success(dir);
    Ok(())
}

pub(crate) fn plan_dirs_to_sync(dir: &Path, mut exists: impl FnMut(&Path) -> bool) -> Vec<PathBuf> {
    if dir.as_os_str().is_empty() {
        return Vec::new();
    }
    let mut to_sync: Vec<PathBuf> = Vec::new();
    let mut cursor = dir;
    while !exists(cursor) {
        to_sync.push(cursor.to_path_buf());
        match cursor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => cursor = parent,
            _ => break,
        }
    }
    if let Some(existing_parent) = to_sync.last().and_then(|shallowest| shallowest.parent()) {
        if existing_parent.as_os_str().is_empty() {
            to_sync.push(PathBuf::from("."));
        } else {
            to_sync.push(existing_parent.to_path_buf());
        }
    }
    to_sync
}

/// Create `dir` and any missing ancestor directories, then flush every newly created directory and
/// its immediate existing parent directory via [`sync_dir`].
pub(crate) fn create_dir_all_synced(dir: &Path) -> Result<(), LocalStoreError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let to_sync = plan_dirs_to_sync(dir, Path::exists);
    create_dir_all_owner_only(dir)?;
    for path in &to_sync {
        sync_dir(path)?;
    }
    Ok(())
}

/// Ensure `dir` exists and flush `dir` and its same-filesystem ancestor chain bottom-up via
/// [`sync_dir`].
///
/// Walking the canonicalized ancestor chain without relying on process-local memory guarantees
/// that newly created nested store directories remain durably synced even after a crash or
/// process restart interrupts an earlier initialization attempt before ancestor flushes finished.
/// On Unix, newly created directories use mode `0o700` without modifying pre-existing paths, and
/// the walk stops at a filesystem mount boundary (`dev()` change) so parent mount points outside
/// the store's filesystem are never touched.
pub(crate) fn ensure_dir_durable(dir: &Path) -> Result<(), LocalStoreError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    create_dir_all_owner_only(dir)?;
    let canonical = fs::canonicalize(dir)?;
    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&canonical)?.dev()
    };
    for ancestor in canonical.ancestors() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(ancestor)?;
            if meta.dev() != root_dev {
                break;
            }
        }
        sync_dir(ancestor)?;
    }
    Ok(())
}

/// Reject a pre-existing store root path that is a symlink, Windows reparse point, or non-directory
/// before creating or syncing directories.
pub(crate) fn ensure_store_root_not_symlink(dir: &Path) -> Result<(), LocalStoreError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            verify_plain_dir_metadata(&meta, "store root must be an existing directory")?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(LocalStoreError::Io(err)),
    }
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
    let created = match create_dir_owner_only(&sub) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = verify_existing_plain_dir(&sub)?;
            false
        }
        Err(err) => return Err(LocalStoreError::Io(err)),
    };
    let sub_id = capture_dir_identity(&sub)?;
    sync_dir_identity(&sub, &sub_id)?;
    if created {
        sync_dir_identity(parent, parent_id)?;
    }
    Ok(sub_id)
}

/// Verify an optional child subdirectory (used by repair paths): returns `Ok(None)` if absent,
/// rejects symlinks/reparse points/non-directories fail-closed, and pins its identity if present.
pub(crate) fn verify_optional_plain_subdir(
    dir: &Path,
) -> Result<Option<DirIdentity>, LocalStoreError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            verify_plain_dir_metadata(&meta, "store subdirectory must be a real directory")?;
            Ok(Some(capture_dir_identity(dir)?))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(LocalStoreError::Io(err)),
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
    let tmp_path = dir.join(format!(".tmp.{file_name}.{}.{seq}", std::process::id()));
    let final_path = dir.join(file_name);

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
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    sync_dir_identity(dir, expected_dir_id)?;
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
    create_dir_all_synced(dir)?;
    let dir_id = capture_dir_identity(dir)?;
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

pub(crate) fn read_regular_utf8_in_verified_dir(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    file_name: &str,
    max_bytes: u64,
) -> Result<Option<String>, LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    let path = dir.join(file_name);
    let content = read_regular_utf8_bounded(&path, max_bytes)?;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    Ok(content)
}

pub(crate) fn preflight_append_target(
    path: &Path,
    add_bytes: u64,
    max_bytes: u64,
) -> Result<Option<Metadata>, LocalStoreError> {
    match fs::symlink_metadata(path) {
        Ok(lmeta) => {
            check_plain_regular_file(&lmeta)?;
            if lmeta
                .len()
                .checked_add(add_bytes)
                .is_none_or(|total| total > max_bytes)
            {
                return Err(LocalStoreError::CapacityExceeded(
                    "append would exceed maximum permitted file size",
                ));
            }
            Ok(Some(lmeta))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(windows)]
            if has_non_directory_ancestor(path)? {
                return Err(LocalStoreError::Io(err));
            }
            if add_bytes > max_bytes {
                return Err(LocalStoreError::CapacityExceeded(
                    "append would exceed maximum permitted file size",
                ));
            }
            Ok(None)
        }
        Err(err) => Err(LocalStoreError::Io(err)),
    }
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

fn open_append_handle(
    path: &Path,
    create_new: bool,
    write_and_seek: bool,
) -> Result<File, LocalStoreError> {
    let mut opts = OpenOptions::new();
    if create_new {
        opts.create_new(true);
    }
    if write_and_seek {
        // On non-Unix targets (Windows), `OpenOptions::append(true)` grants only
        // `FILE_APPEND_DATA` without `FILE_WRITE_DATA`, causing `File::set_len` rollback
        // to fail with `ERROR_ACCESS_DENIED`. Opening with `write(true)` and seeking to
        // EOF under the store's exclusive lock retains a single handle for both appending
        // and handle-pinned rollback truncation with zero reopen TOCTOU window.
        opts.write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Enforce explicit writer/delete exclusivity at the OS handle layer so
            // non-cooperating writers or rename/delete replacement fail with
            // `ERROR_SHARING_VIOLATION` while concurrent read-only handles remain valid.
            opts.share_mode(WINDOWS_FILE_SHARE_READ);
        }
    } else {
        opts.append(true);
    }
    let opts = apply_safe_open_flags(&mut opts);
    let opts = if create_new {
        apply_owner_only_file_mode(opts)
    } else {
        opts
    };
    let mut file = opts.open(path).map_err(map_open_error)?;
    if write_and_seek {
        let _ = file.seek(SeekFrom::End(0))?;
    }
    Ok(file)
}

fn rollback_partial_append(file: File, previous_len: u64) -> Result<(), std::io::Error> {
    #[cfg(test)]
    if fault_injection::maybe_fail_append_rollback() {
        return Err(std::io::Error::other(
            "injected partial append rollback failure",
        ));
    }
    file.set_len(previous_len)?;
    sync_file(&file).map_err(|err| match err {
        LocalStoreError::Io(io_err) => io_err,
        other => std::io::Error::other(other.to_string()),
    })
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
    let path = dir.join(file_name);
    let existing_lmeta = preflight_append_target(&path, add_bytes, max_bytes)?;
    let (mut file, previous_len) = if let Some(lmeta) = existing_lmeta {
        let file = open_append_handle(&path, false, cfg!(not(unix)))?;
        let fmeta = file.metadata()?;
        verify_same_regular_file(&lmeta, &fmeta)?;
        let len = fmeta.len();
        if len
            .checked_add(add_bytes)
            .is_none_or(|total| total > max_bytes)
        {
            return Err(LocalStoreError::CapacityExceeded(
                "append would exceed maximum permitted file size",
            ));
        }
        (file, len)
    } else {
        let file = open_append_handle(&path, true, cfg!(not(unix)))?;
        (file, 0)
    };
    if let Err(err) = write_append_payload(&mut file, line.as_bytes()) {
        if let Err(rollback_err) = rollback_partial_append(file, previous_len) {
            return Err(LocalStoreError::Io(std::io::Error::new(
                err.kind(),
                format!("{err}; partial-append rollback also failed: {rollback_err}"),
            )));
        }
        return Err(LocalStoreError::Io(err));
    }
    sync_file(&file)?;
    sync_dir_identity(dir, expected_dir_id)?;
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
    create_dir_all_synced(dir)?;
    let dir_id = capture_dir_identity(dir)?;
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
pub(crate) fn reclaim_orphan_init_artifacts_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
) -> Result<usize, LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    let entries = fs::read_dir(dir)?;
    let mut reclaimed = 0usize;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(kind) = classify_orphan_init_artifact_bytes(name.as_encoded_bytes()) else {
            continue;
        };
        let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
        let path = entry.path();
        let lmeta = fs::symlink_metadata(&path)?;
        let should_remove = match kind {
            OrphanInitArtifactKind::ProbeTarget | OrphanInitArtifactKind::StoreKindTemp => {
                check_plain_regular_file(&lmeta).is_ok()
            }
            OrphanInitArtifactKind::ProbeLink => lmeta.file_type().is_symlink(),
        };
        if should_remove {
            fs::remove_file(&path)?;
            reclaimed = reclaimed.saturating_add(1);
        }
    }
    if reclaimed > 0 {
        sync_dir_identity(dir, expected_dir_id)?;
    }
    Ok(reclaimed)
}

#[cfg(test)]
pub(crate) fn reclaim_orphan_init_artifacts(dir: &Path) -> Result<usize, LocalStoreError> {
    let Some(dir_id) = verify_optional_plain_subdir(dir)? else {
        return Ok(0);
    };
    reclaim_orphan_init_artifacts_verified(dir, &dir_id)
}

/// Reclaim orphaned Munio staging temporary files in `dir` while holding an [`ExclusiveDirLock`],
/// verifying `dir` is a real non-symlink directory matching `expected_dir_id` before listing and
/// before unlinking any entry.
///
/// Only regular files whose name strictly parses as `.tmp.<confined-name>.<u32 pid>.<u64 seq>`
/// (or `.tmp..munio-store-kind.<u32 pid>.<u64 seq>`) via [`is_munio_orphan_temp_name`] are
/// unlinked; unrelated `.tmp.*` files, symlinks, and subdirectories are never modified.
pub(crate) fn reclaim_orphan_temp_files_verified(
    dir: &Path,
    expected_dir_id: &DirIdentity,
) -> Result<usize, LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
    let entries = fs::read_dir(dir)?;
    let mut reclaimed = 0usize;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_munio_orphan_temp_name(name_str) {
            continue;
        }
        let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_dir_id))?;
        let path = entry.path();
        let lmeta = fs::symlink_metadata(&path)?;
        if check_plain_regular_file(&lmeta).is_ok() {
            fs::remove_file(&path)?;
            reclaimed = reclaimed.saturating_add(1);
        }
    }
    sync_dir_identity(dir, expected_dir_id)?;
    Ok(reclaimed)
}

#[cfg(test)]
pub(crate) fn reclaim_orphan_temp_files(dir: &Path) -> Result<usize, LocalStoreError> {
    let Some(dir_id) = verify_optional_plain_subdir(dir)? else {
        return Ok(0);
    };
    reclaim_orphan_temp_files_verified(dir, &dir_id)
}

fn validate_store_kind_marker(
    raw: String,
    expected_kind: &'static str,
) -> Result<(), LocalStoreError> {
    let Some(found) = raw.strip_suffix('\n') else {
        return Err(LocalStoreError::StoreKindMismatch {
            expected: expected_kind,
            found: raw,
        });
    };
    if found != expected_kind {
        return Err(LocalStoreError::StoreKindMismatch {
            expected: expected_kind,
            found: found.to_owned(),
        });
    }
    Ok(())
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DirWitnessKey(u64, u64);

#[cfg(not(unix))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DirWitnessKey(PathBuf);

#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct DirIdentity {
    dev: u64,
    ino: u64,
    /// Open read-only handle pinning the directory's VFS inode in the kernel for the lifetime of
    /// the store handle (and its clones), preventing ABA inode reuse after unlinking on Linux/Unix.
    pin: Arc<File>,
}

#[cfg(not(unix))]
#[derive(Debug, Clone)]
pub(crate) struct DirIdentity;

impl DirIdentity {
    pub(crate) fn witness_key(&self, dir: &Path) -> DirWitnessKey {
        #[cfg(unix)]
        {
            let _ = dir;
            DirWitnessKey(self.dev, self.ino)
        }
        #[cfg(not(unix))]
        {
            let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
            DirWitnessKey(canonical)
        }
    }
}

fn verify_plain_dir_metadata(
    meta: &Metadata,
    err_msg: &'static str,
) -> Result<(), LocalStoreError> {
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_dir() {
        return Err(LocalStoreError::InvalidInput(err_msg));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if is_windows_reparse_point_attr(meta.file_attributes()) {
            return Err(LocalStoreError::InvalidInput(err_msg));
        }
    }
    Ok(())
}

fn verify_existing_plain_dir(dir: &Path) -> Result<Metadata, LocalStoreError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(windows)]
            if has_non_directory_ancestor(dir)? {
                return Err(LocalStoreError::Io(err));
            }
            return Err(LocalStoreError::StoreNotFound);
        }
        Err(err) => return Err(LocalStoreError::Io(err)),
    };
    verify_plain_dir_metadata(&meta, "store root must be an existing directory")?;
    Ok(meta)
}

pub(crate) fn capture_dir_identity(dir: &Path) -> Result<DirIdentity, LocalStoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mut opts = OpenOptions::new();
        opts.read(true);
        let handle = apply_safe_open_flags(&mut opts).open(dir).map_err(|err| {
            if err.raw_os_error() == Some(UNIX_ELOOP_ERRNO) {
                LocalStoreError::InvalidInput("store root must be an existing directory")
            } else if err.kind() == std::io::ErrorKind::NotFound {
                LocalStoreError::StoreNotFound
            } else {
                LocalStoreError::Io(err)
            }
        })?;
        let fmeta = handle.metadata()?;
        if !fmeta.file_type().is_dir() {
            return Err(LocalStoreError::InvalidInput(
                "store root must be an existing directory",
            ));
        }
        Ok(DirIdentity {
            dev: fmeta.dev(),
            ino: fmeta.ino(),
            pin: Arc::new(handle),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = verify_existing_plain_dir(dir)?;
        Ok(DirIdentity)
    }
}

fn verify_root_identity(
    meta: &Metadata,
    expected: Option<&DirIdentity>,
) -> Result<(), LocalStoreError> {
    #[cfg(unix)]
    if let Some(expected_id) = expected {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (expected_id.dev, expected_id.ino) {
            return Err(LocalStoreError::StoreNotFound);
        }
    }
    #[cfg(not(unix))]
    let _ = (meta, expected);
    Ok(())
}

pub(crate) fn verify_existing_plain_dir_with_identity(
    dir: &Path,
    expected: Option<&DirIdentity>,
) -> Result<Metadata, LocalStoreError> {
    let meta = verify_existing_plain_dir(dir)?;
    verify_root_identity(&meta, expected)?;
    Ok(meta)
}

#[cfg(unix)]
const MAX_ANCESTOR_WALK_DEPTH: usize = 4096;

#[cfg(unix)]
fn classify_ancestor_probe_errno(
    errno: rustix::io::Errno,
    context: &'static str,
) -> Option<LocalStoreError> {
    if matches!(errno, rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) {
        None
    } else if matches!(errno, rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) {
        Some(LocalStoreError::PermissionDenied(context))
    } else {
        Some(LocalStoreError::Io(std::io::Error::from_raw_os_error(
            errno.raw_os_error(),
        )))
    }
}

#[cfg(unix)]
fn classify_ancestor_open_errno(
    errno: rustix::io::Errno,
    context: &'static str,
) -> LocalStoreError {
    if matches!(errno, rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) {
        LocalStoreError::PermissionDenied(context)
    } else {
        LocalStoreError::Io(std::io::Error::from_raw_os_error(errno.raw_os_error()))
    }
}

/// Darwin `O_EXEC` bit (`0x4000_0000` in `<sys/fcntl.h>`). Combined with `O_DIRECTORY` this forms
/// POSIX `O_SEARCH`, allowing `openat` + `fstat` + `statat` on search-only (`--x`) ancestor
/// directories without requiring read permission.
#[cfg(target_vendor = "apple")]
const APPLE_O_EXEC_FLAG: u32 = 0x4000_0000;

#[cfg(unix)]
fn ancestor_search_base_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "emscripten",
        target_os = "fuchsia",
        target_os = "redox"
    ))]
    {
        OFlags::PATH
    }
    #[cfg(target_vendor = "apple")]
    {
        OFlags::from_bits_retain(APPLE_O_EXEC_FLAG)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "emscripten",
        target_os = "fuchsia",
        target_os = "redox",
        target_vendor = "apple"
    )))]
    {
        OFlags::RDONLY
    }
}

#[cfg(unix)]
fn ancestor_walk_open_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    ancestor_search_base_flags()
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
}

#[cfg(unix)]
fn ancestor_preflight_open_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    ancestor_search_base_flags()
        .union(OFlags::DIRECTORY)
        .union(OFlags::CLOEXEC)
}

#[cfg(unix)]
fn widen_to_u32<T: Into<u32>>(value: T) -> u32 {
    value.into()
}

#[cfg(unix)]
fn widen_to_u64<T: Into<u64>>(value: T) -> u64 {
    value.into()
}

#[cfg(unix)]
fn unix_stat_mode_u32(st: &rustix::fs::Stat) -> u32 {
    widen_to_u32(st.st_mode)
}

#[cfg(unix)]
fn unix_stat_nlink_u64(st: &rustix::fs::Stat) -> u64 {
    widen_to_u64(st.st_nlink)
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
struct UnixAncestorMarkerMeta {
    marker_is_regular: bool,
    marker_mode: u32,
    marker_uid: u32,
    marker_nlink: u64,
    ancestor_mode: u32,
    ancestor_uid: u32,
    effective_uid: u32,
    ancestor_depth: usize,
}

#[cfg(unix)]
fn classify_unix_trust_anchor_marker(
    meta: UnixAncestorMarkerMeta,
    expected_kind: &'static str,
) -> Option<LocalStoreError> {
    const GROUP_OTHER_MASK: u32 = 0o077;
    const STICKY_OR_WORLD_WRITABLE_MASK: u32 = 0o1002;
    if meta.marker_is_regular
        && meta.marker_uid == meta.effective_uid
        && (meta.marker_mode & GROUP_OTHER_MASK) == 0
        && meta.marker_nlink == 1
        && meta.ancestor_uid == meta.effective_uid
        && (meta.ancestor_mode & GROUP_OTHER_MASK) == 0
    {
        return Some(LocalStoreError::StoreKindMismatch {
            expected: expected_kind,
            found: format!("overlapping trust-anchor directory marker `{TRUST_ANCHOR_KIND_FILE}`"),
        });
    }
    // A valid freshness-anchor root is always owner-only (`0o700`, non-sticky, non-world-writable).
    // Ignore unrelated or attacker-planted marker files in shared sticky/world-writable strict
    // ancestors (such as `/tmp` or `/var/tmp` at `0o1777`, `ancestor_depth > 0`) so another local
    // principal cannot deny store initialization beneath a shared temporary root.
    if meta.ancestor_depth > 0 && (meta.ancestor_mode & STICKY_OR_WORLD_WRITABLE_MASK) != 0 {
        return None;
    }
    Some(LocalStoreError::PermissionDenied(
        "untrusted ancestor contains unvalidated trust-anchor marker",
    ))
}

#[cfg(unix)]
fn ensure_no_trust_anchor_marker_from_fd<Fd: rustix::fd::AsFd>(
    start_dir: Fd,
    expected_kind: &'static str,
    initial_depth: usize,
) -> Result<(), LocalStoreError> {
    ensure_no_trust_anchor_marker_from_fd_bounded(
        start_dir,
        expected_kind,
        initial_depth,
        MAX_ANCESTOR_WALK_DEPTH,
    )
}

#[cfg(unix)]
fn ensure_no_trust_anchor_marker_from_fd_bounded<Fd: rustix::fd::AsFd>(
    start_dir: Fd,
    expected_kind: &'static str,
    initial_depth: usize,
    max_depth: usize,
) -> Result<(), LocalStoreError> {
    use rustix::fd::{AsFd, OwnedFd};
    use rustix::fs::{AtFlags, FileType, Mode, fstat, openat, statat};

    let euid = rustix::process::geteuid().as_raw();
    let mut owned_cur: Option<OwnedFd> = None;
    for step in 0..max_depth {
        let cur_fd = owned_cur
            .as_ref()
            .map_or_else(|| start_dir.as_fd(), AsFd::as_fd);
        let cur_stat = fstat(cur_fd).map_err(|errno| {
            LocalStoreError::Io(std::io::Error::from_raw_os_error(errno.raw_os_error()))
        })?;
        match statat(cur_fd, TRUST_ANCHOR_KIND_FILE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(marker_stat) => {
                let marker_is_regular =
                    FileType::from_raw_mode(marker_stat.st_mode) == FileType::RegularFile;
                let marker_mode = unix_stat_mode_u32(&marker_stat) & 0o7777;
                let ancestor_mode = unix_stat_mode_u32(&cur_stat) & 0o7777;
                let marker_nlink = unix_stat_nlink_u64(&marker_stat);
                if let Some(err) = classify_unix_trust_anchor_marker(
                    UnixAncestorMarkerMeta {
                        marker_is_regular,
                        marker_mode,
                        marker_uid: marker_stat.st_uid,
                        marker_nlink,
                        ancestor_mode,
                        ancestor_uid: cur_stat.st_uid,
                        effective_uid: euid,
                        ancestor_depth: initial_depth.saturating_add(step),
                    },
                    expected_kind,
                ) {
                    return Err(err);
                }
            }
            Err(errno) => {
                if let Some(err) = classify_ancestor_probe_errno(
                    errno,
                    "unable to inspect ancestor directory for trust-anchor marker",
                ) {
                    return Err(err);
                }
            }
        }
        let parent_fd =
            openat(cur_fd, "..", ancestor_walk_open_flags(), Mode::empty()).map_err(|errno| {
                classify_ancestor_open_errno(
                    errno,
                    "unable to traverse ancestor directory for trust-anchor marker",
                )
            })?;
        let parent_stat = fstat(&parent_fd).map_err(|errno| {
            LocalStoreError::Io(std::io::Error::from_raw_os_error(errno.raw_os_error()))
        })?;
        if (parent_stat.st_dev, parent_stat.st_ino) == (cur_stat.st_dev, cur_stat.st_ino) {
            return Ok(());
        }
        owned_cur = Some(parent_fd);
    }
    Err(LocalStoreError::InvalidInput(
        "ancestor directory depth exceeds safety bound",
    ))
}

fn classify_ancestor_io_error(err: std::io::Error) -> Option<LocalStoreError> {
    if matches!(
        err.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    ) {
        None
    } else if err.kind() == std::io::ErrorKind::PermissionDenied {
        Some(LocalStoreError::PermissionDenied(
            "unable to inspect ancestor directory for trust-anchor marker",
        ))
    } else {
        Some(LocalStoreError::Io(err))
    }
}

fn check_ancestors_for_trust_anchor_marker(
    path: &Path,
    expected_kind: &'static str,
) -> Result<(), LocalStoreError> {
    #[cfg(unix)]
    let euid = rustix::process::geteuid().as_raw();
    for (depth, anc) in path.ancestors().enumerate() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        let marker = anc.join(TRUST_ANCHOR_KIND_FILE);
        match fs::symlink_metadata(&marker) {
            Ok(marker_meta) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    let anc_meta = fs::symlink_metadata(anc).map_err(|err| {
                        classify_ancestor_io_error(err).unwrap_or(
                            LocalStoreError::PermissionDenied(
                                "unable to inspect ancestor directory for trust-anchor marker",
                            ),
                        )
                    })?;
                    if let Some(err) = classify_unix_trust_anchor_marker(
                        UnixAncestorMarkerMeta {
                            marker_is_regular: marker_meta.file_type().is_file(),
                            marker_mode: marker_meta.mode() & 0o7777,
                            marker_uid: marker_meta.uid(),
                            marker_nlink: marker_meta.nlink(),
                            ancestor_mode: anc_meta.mode() & 0o7777,
                            ancestor_uid: anc_meta.uid(),
                            effective_uid: euid,
                            ancestor_depth: depth,
                        },
                        expected_kind,
                    ) {
                        return Err(err);
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = depth;
                    if marker_meta.file_type().is_file() {
                        return Err(LocalStoreError::StoreKindMismatch {
                            expected: expected_kind,
                            found: format!(
                                "overlapping trust-anchor directory marker `{TRUST_ANCHOR_KIND_FILE}`"
                            ),
                        });
                    }
                    return Err(LocalStoreError::PermissionDenied(
                        "untrusted ancestor contains unvalidated trust-anchor marker",
                    ));
                }
            }
            Err(err) => {
                if let Some(mapped) = classify_ancestor_io_error(err) {
                    return Err(mapped);
                }
            }
        }
    }
    Ok(())
}

/// Fail closed before creating missing store directories if `dir` or any ancestor contains the
/// isolated freshness-anchor marker (`.munio-anchor-kind`).
///
/// On Unix, resolves the nearest existing ancestor directory into a kernel file descriptor and
/// walks parent inodes via `openat("..")` + `statat` rather than calling `canonicalize`, so
/// symlinked ancestor chains pointing into a trust-anchor tree are rejected before any directory is
/// created.
fn ensure_no_trust_anchor_marker_before_create(
    dir: &Path,
    expected_kind: &'static str,
) -> Result<(), LocalStoreError> {
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };
    check_ancestors_for_trust_anchor_marker(&abs, expected_kind)?;
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, openat};
        for (anc_depth, anc) in abs.ancestors().enumerate() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            match openat(CWD, anc, ancestor_preflight_open_flags(), Mode::empty()) {
                Ok(fd) => {
                    ensure_no_trust_anchor_marker_from_fd(&fd, expected_kind, anc_depth)?;
                    break;
                }
                Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => {}
                Err(errno) => {
                    return Err(classify_ancestor_open_errno(
                        errno,
                        "unable to inspect ancestor directory for trust-anchor marker",
                    ));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        for anc in abs.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            match fs::canonicalize(anc) {
                Ok(canon) => {
                    check_ancestors_for_trust_anchor_marker(&canon, expected_kind)?;
                    break;
                }
                Err(err) => {
                    if let Some(mapped) = classify_ancestor_io_error(err) {
                        return Err(mapped);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Fail closed using a pinned store-root directory handle if `dir` or any of its real ancestor
/// directories contains the isolated freshness-anchor marker (`.munio-anchor-kind`).
fn ensure_no_trust_anchor_marker_pinned(
    dir: &Path,
    root_id: &DirIdentity,
    expected_kind: &'static str,
) -> Result<(), LocalStoreError> {
    #[cfg(unix)]
    {
        let _ = dir;
        ensure_no_trust_anchor_marker_from_fd(&*root_id.pin, expected_kind, 0)
    }
    #[cfg(not(unix))]
    {
        let _ = root_id;
        ensure_no_trust_anchor_marker_before_create(dir, expected_kind)
    }
}

fn preflight_existing_store_root(
    dir: &Path,
    expected_root_id: Option<&DirIdentity>,
) -> Result<(), LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, expected_root_id)?;
    let marker_path = dir.join(STORE_KIND_FILE);
    match fs::symlink_metadata(&marker_path) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(LocalStoreError::StoreNotFound)
        }
        Err(err) => Err(LocalStoreError::Io(err)),
    }
}

fn verify_locked_store_root(
    dir: &Path,
    expected_kind: &'static str,
    expected_root_id: &DirIdentity,
) -> Result<(), LocalStoreError> {
    ensure_no_trust_anchor_marker_pinned(dir, expected_root_id, expected_kind)?;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_root_id))?;
    let marker_path = dir.join(STORE_KIND_FILE);
    let Some(raw) = read_regular_utf8_bounded(&marker_path, 128)? else {
        return Err(LocalStoreError::StoreNotFound);
    };
    validate_store_kind_marker(raw, expected_kind)
}

/// Acquire an exclusive lock on an already-opened store directory without recreating a deleted
/// root or polluting an uninitialized replacement directory with `.munio.lock`, re-verifying root
/// identity (Unix `(dev, ino)`) and `.munio-store-kind` under the lock.
pub(crate) fn lock_existing_store_exclusive(
    dir: &Path,
    expected_kind: &'static str,
    expected_root_id: &DirIdentity,
) -> Result<ExclusiveDirLock, LocalStoreError> {
    preflight_existing_store_root(dir, Some(expected_root_id))?;
    let lock = ExclusiveDirLock::acquire_in_existing_dir(dir, expected_root_id)?;
    verify_locked_store_root(dir, expected_kind, expected_root_id)?;
    Ok(lock)
}

/// Acquire a shared reader lock on an already-opened store directory without recreating a deleted
/// root or polluting an uninitialized replacement directory with `.munio.lock`, re-verifying root
/// identity (Unix `(dev, ino)`) and `.munio-store-kind` under the lock.
pub(crate) fn lock_existing_store_shared(
    dir: &Path,
    expected_kind: &'static str,
    expected_root_id: &DirIdentity,
) -> Result<SharedDirLock, LocalStoreError> {
    preflight_existing_store_root(dir, Some(expected_root_id))?;
    let lock = SharedDirLock::acquire_in_existing_dir(dir, expected_root_id)?;
    verify_locked_store_root(dir, expected_kind, expected_root_id)?;
    Ok(lock)
}

fn preflight_uninitialized_dir_before_lock(
    dir: &Path,
    expected_kind: &'static str,
    forbidden_existing_entries: &[&str],
) -> Result<(), LocalStoreError> {
    let marker_path = dir.join(STORE_KIND_FILE);
    match fs::symlink_metadata(&marker_path) {
        Ok(_) => {
            if let Some(raw) = read_regular_utf8_bounded(&marker_path, 128)? {
                return validate_store_kind_marker(raw, expected_kind);
            }
            return Ok(());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(LocalStoreError::Io(err)),
    }

    for &entry in forbidden_existing_entries {
        let candidate = dir.join(entry);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {
                return Err(LocalStoreError::StoreKindMismatch {
                    expected: expected_kind,
                    found: format!("conflicting layout entry `{entry}`"),
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(LocalStoreError::Io(err)),
        }
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.as_os_str() != ".munio.lock"
            && classify_orphan_init_artifact_bytes(name.as_encoded_bytes()).is_none()
        {
            return Err(LocalStoreError::InvalidInput(
                "cannot initialize store in a non-empty directory",
            ));
        }
    }
    Ok(())
}

/// Ensure `dir` exists as a durable non-symlink directory, immediately pin its directory identity
/// via a no-follow handle, preflight emptiness/store-kind before creating `.munio.lock`, acquire
/// the exclusive OS lock, and re-verify the pinned identity across locking and store-kind
/// initialization.
pub(crate) fn open_and_initialize_store_root(
    dir: &Path,
    expected_kind: &'static str,
    forbidden_existing_entries: &[&str],
) -> Result<(DirIdentity, ExclusiveDirLock), LocalStoreError> {
    ensure_store_root_not_symlink(dir)?;
    ensure_no_trust_anchor_marker_before_create(dir, expected_kind)?;
    ensure_dir_durable(dir)?;
    let root_id = capture_dir_identity(dir)?;
    preflight_uninitialized_dir_before_lock(dir, expected_kind, forbidden_existing_entries)?;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(&root_id))?;
    let lock = ExclusiveDirLock::acquire_in_existing_dir(dir, &root_id)?;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(&root_id))?;
    ensure_no_trust_anchor_marker_pinned(dir, &root_id, expected_kind)?;
    prepare_locked_store_root(dir, &root_id)?;
    ensure_store_kind(dir, &root_id, expected_kind, forbidden_existing_entries)?;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(&root_id))?;
    Ok((root_id, lock))
}

/// Lock and validate an already-initialized local store directory for explicit repair without
/// creating missing directories, creating `.munio.lock` in an uninitialized directory, or
/// initializing a new `.munio-store-kind` marker, pinning the root directory identity immediately
/// and re-verifying it under the lock.
pub(crate) fn prepare_existing_store_for_repair(
    dir: &Path,
    expected_kind: &'static str,
) -> Result<(DirIdentity, ExclusiveDirLock), LocalStoreError> {
    preflight_existing_store_root(dir, None)?;
    let root_id = capture_dir_identity(dir)?;
    let lock = ExclusiveDirLock::acquire_in_existing_dir(dir, &root_id)?;
    verify_locked_store_root(dir, expected_kind, &root_id)?;
    prepare_locked_store_root(dir, &root_id)?;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(&root_id))?;
    Ok((root_id, lock))
}

/// Verify or initialize the `.munio-store-kind` marker for `dir` while holding
/// [`ExclusiveDirLock`], rejecting directories that belong to a different store kind, hold
/// conflicting store artifacts, or contain any unrelated pre-existing entries (anything other than
/// `.munio.lock`) before first-time initialization.
pub(crate) fn ensure_store_kind(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    expected_kind: &'static str,
    forbidden_existing_entries: &[&str],
) -> Result<(), LocalStoreError> {
    let marker_path = dir.join(STORE_KIND_FILE);
    if let Some(raw) = read_regular_utf8_bounded(&marker_path, 128)? {
        return validate_store_kind_marker(raw, expected_kind);
    }

    for &entry in forbidden_existing_entries {
        let candidate = dir.join(entry);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {
                return Err(LocalStoreError::StoreKindMismatch {
                    expected: expected_kind,
                    found: format!("conflicting layout entry `{entry}`"),
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(LocalStoreError::Io(err)),
        }
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().as_os_str() != ".munio.lock" {
            return Err(LocalStoreError::InvalidInput(
                "cannot initialize store in a non-empty directory",
            ));
        }
    }

    let marker_body = format!("{expected_kind}\n");
    let _ = atomic_write_raw_in_verified_dir(
        dir,
        expected_dir_id,
        STORE_KIND_FILE,
        marker_body.as_bytes(),
        128,
    )?;
    Ok(())
}

fn write_and_sync_new_file(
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
        let _ = fs::remove_file(out_path);
        return Err(err);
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
        let candidate = dir.join(format!("{base_name}.{tag}.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        match apply_owner_only_file_mode(&mut opts).open(&candidate) {
            Ok(file) => {
                opened = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(LocalStoreError::Io(err)),
        }
    }
    let Some((out_path, out_file)) = opened else {
        return Err(LocalStoreError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "unable to allocate unique quarantine file",
        )));
    };
    write_and_sync_new_file(&out_path, out_file, bytes)?;
    sync_dir_identity(dir, expected_dir_id)?;
    Ok(out_path)
}

#[cfg(test)]
pub(crate) fn write_unique_tagged_file_with_seq(
    dir: &Path,
    base_name: &str,
    tag: &str,
    bytes: &[u8],
    max_bytes: u64,
    seq_counter: &AtomicU64,
    max_attempts: u32,
) -> Result<PathBuf, LocalStoreError> {
    if (bytes.len() as u64) > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size",
        ));
    }
    create_dir_all_synced(dir)?;
    let dir_id = capture_dir_identity(dir)?;
    write_unique_tagged_file_in_dir_with_seq(
        (dir, &dir_id),
        base_name,
        tag,
        bytes,
        max_bytes,
        seq_counter,
        max_attempts,
    )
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
    base_name: &str,
) -> Result<Vec<(u64, String)>, LocalStoreError> {
    let prefix = format!("{base_name}.gen.");
    let mut gens: Vec<(u64, String)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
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

/// Return all canonical `<base_name>.gen.<08u>` archive file names in `dir` sorted in ascending
/// numerical generation order, failing closed with [`LocalStoreError::CorruptedRecord`] if any
/// `<base_name>.gen.*` entry has a malformed or non-UTF-8 generation suffix.
pub(crate) fn list_generation_files(
    dir: &Path,
    base_name: &str,
) -> Result<Vec<String>, LocalStoreError> {
    Ok(list_generation_entries(dir, base_name)?
        .into_iter()
        .map(|(_, name)| name)
        .collect())
}

/// Return all canonical `<base_name>.gen.<08u>` archive file names in `dir` sorted in ascending
/// numerical order and strictly contiguous from `1..=N`, failing closed with
/// [`LocalStoreError::CorruptedRecord`] if any generation number is missing or malformed.
pub(crate) fn list_contiguous_generation_files(
    dir: &Path,
    base_name: &str,
) -> Result<Vec<String>, LocalStoreError> {
    let gens = list_generation_entries(dir, base_name)?;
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

/// Return `true` if `dir` contains any canonical `<base_name>.gen.<08u>` archive file, failing
/// closed with [`LocalStoreError::CorruptedRecord`] if any `<base_name>.gen.*` entry has a
/// malformed or non-UTF-8 generation suffix.
pub(crate) fn has_generation_archives(
    dir: &Path,
    base_name: &str,
) -> Result<bool, LocalStoreError> {
    Ok(!list_generation_files(dir, base_name)?.is_empty())
}

/// Return the highest sequential generation number among `<base_name>.gen.<08u>` files in `dir`
/// (or `0` if none exist), failing closed on any malformed or non-UTF-8 `<base_name>.gen.*` entry.
pub(crate) fn max_generation_number(dir: &Path, base_name: &str) -> Result<u64, LocalStoreError> {
    let prefix = format!("{base_name}.gen.");
    let mut max_gen: u64 = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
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
/// generation in `dir`, advancing strictly above both on-disk archives and `min_existing_gen`,
/// failing closed on any malformed or non-UTF-8 existing `<base_name>.gen.*` entry.
pub(crate) fn next_generation_file_name_with_floor(
    dir: &Path,
    base_name: &str,
    min_existing_gen: u64,
) -> Result<(String, u64), LocalStoreError> {
    let max_gen = max_generation_number(dir, base_name)?.max(min_existing_gen);
    let next_gen = max_gen
        .checked_add(1)
        .ok_or(LocalStoreError::CapacityExceeded(
            "generation archive sequence number exhausted",
        ))?;
    Ok((format!("{base_name}.gen.{next_gen:08}"), next_gen))
}

/// Compute the next sequential generation archive file name `<base_name>.gen.<08u>` in `dir`,
/// failing closed on any malformed or non-UTF-8 existing `<base_name>.gen.*` entry.
pub(crate) fn next_generation_file_name(
    dir: &Path,
    base_name: &str,
) -> Result<String, LocalStoreError> {
    next_generation_file_name_with_floor(dir, base_name, 0).map(|(name, _)| name)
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
    let (gen_name, next_gen) =
        next_generation_file_name_with_floor(dir, base_name, min_existing_gen)?;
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
    create_dir_all_synced(dir)?;
    let gen_name = next_generation_file_name(dir, base_name)?;
    let _ = atomic_write_raw_unchecked(dir, &gen_name, bytes, max_bytes)?;
    Ok(gen_name)
}

/// Quarantine a torn journal tail into a newly created sibling file (`create_new`, never
/// overwriting existing quarantine artifacts even across PID/sequence reuse), returning the
/// quarantined bytes after atomically rewriting `journal_file_name` to `valid_prefix`.
#[cfg(test)]
pub(crate) fn quarantine_torn_tail_bytes_with_seq(
    dir: &Path,
    journal_file_name: &str,
    valid_prefix: &[u8],
    torn_tail: &[u8],
    max_bytes: u64,
    seq_counter: &AtomicU64,
    max_attempts: u32,
) -> Result<Vec<u8>, LocalStoreError> {
    let _ = write_unique_tagged_file_with_seq(
        dir,
        journal_file_name,
        "torn",
        torn_tail,
        max_bytes,
        seq_counter,
        max_attempts,
    )?;
    let _ = atomic_write_raw_unchecked(dir, journal_file_name, valid_prefix, max_bytes)?;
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
    let _ = write_unique_tagged_file_in_dir_with_seq(
        (dir, expected_dir_id),
        journal_file_name,
        "torn",
        torn_tail,
        max_bytes,
        &TORN_QUARANTINE_SEQ,
        MAX_QUARANTINE_ATTEMPTS,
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

/// Stream the first `len` bytes of `file` through domain-separated SHA-256 without allocating the
/// full prefix, returning `Ok(None)` if EOF is reached before `len` bytes.
pub(crate) fn hash_file_prefix(
    file: &File,
    len: u64,
) -> Result<Option<Sha256Digest>, LocalStoreError> {
    let mut reader = file.take(len);
    let mut hasher = Sha256DomainHasher::try_new(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG)?;
    let mut scratch = [0u8; 4096];
    let mut remaining = len;
    while remaining > 0 {
        let n = reader.read(&mut scratch)?;
        if n == 0 {
            return Ok(None);
        }
        hasher.try_update(&scratch[..n])?;
        remaining = remaining.saturating_sub(n as u64);
    }
    Ok(Some(hasher.try_finalize()?))
}

/// Streaming whole-prefix domain-separated SHA-256 digest plus fixed-size (`4 KiB`) chunk
/// domain-separated SHA-256 digests enabling `O(1)` bounded rolling verification (`<= 4 KiB` per
/// unchanged read) without allocating the full prefix.
#[derive(Debug, Clone)]
pub(crate) struct ChunkedPrefixDigest {
    total_len: u64,
    max_full_bytes: u64,
    full_hasher: Option<Sha256DomainHasher>,
    completed_chunks: Vec<Sha256Digest>,
    open_chunk: Option<Sha256DomainHasher>,
    #[cfg(any(unix, test))]
    verify_cursor: usize,
}

impl Default for ChunkedPrefixDigest {
    fn default() -> Self {
        Self {
            total_len: 0,
            max_full_bytes: MAX_JOURNAL_FILE_BYTES,
            full_hasher: None,
            completed_chunks: Vec::new(),
            open_chunk: None,
            #[cfg(any(unix, test))]
            verify_cursor: 0,
        }
    }
}

impl ChunkedPrefixDigest {
    #[cfg(test)]
    pub(crate) fn with_max_full_bytes_for_test(max_full_bytes: u64) -> Self {
        Self {
            max_full_bytes: max_full_bytes.min(MAX_JOURNAL_FILE_BYTES),
            ..Self::default()
        }
    }

    pub(crate) fn try_from_bytes(bytes: &[u8]) -> Result<Self, LocalStoreError> {
        let mut digest = Self::default();
        digest.try_update(bytes)?;
        Ok(digest)
    }

    pub(crate) fn try_update(&mut self, bytes: &[u8]) -> Result<(), LocalStoreError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let next_total = self
            .total_len
            .checked_add(bytes.len() as u64)
            .ok_or(LocalStoreError::Digest(DigestError::InputTooLong))?;
        if next_total > self.max_full_bytes {
            return Err(LocalStoreError::Digest(DigestError::InputTooLong));
        }

        // Compute all state transitions on O(1) cloned hashers and a staged completed-chunk
        // delta before mutating `self`, keeping `ChunkedPrefixDigest` atomic on error.
        let mut next_full = match &self.full_hasher {
            Some(hasher) => hasher.clone(),
            None => Sha256DomainHasher::try_new(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG)?,
        };
        next_full.try_update(bytes)?;

        let mut next_open = self.open_chunk.clone();
        let mut new_completed = Vec::new();

        let mut rest = bytes;
        let offset_in_chunk = (self.total_len % VERIFICATION_CHUNK_BYTES) as usize;
        if offset_in_chunk != 0 {
            let space = (VERIFICATION_CHUNK_BYTES as usize) - offset_in_chunk;
            let take = rest.len().min(space);
            if let Some(open) = &mut next_open {
                open.try_update(&rest[..take])?;
            }
            if offset_in_chunk + take == VERIFICATION_CHUNK_BYTES as usize
                && let Some(open) = next_open.take()
            {
                new_completed.push(open.try_finalize()?);
            }
            rest = &rest[take..];
        }
        for chunk in rest.chunks(VERIFICATION_CHUNK_BYTES as usize) {
            if chunk.len() == VERIFICATION_CHUNK_BYTES as usize {
                new_completed.push(try_sha256_domain(
                    DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG,
                    chunk,
                )?);
            } else {
                let mut open =
                    Sha256DomainHasher::try_new(DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG)?;
                open.try_update(chunk)?;
                next_open = Some(open);
            }
        }

        self.full_hasher = Some(next_full);
        self.completed_chunks.extend(new_completed);
        self.open_chunk = next_open;
        self.total_len = next_total;
        Ok(())
    }

    pub(crate) fn try_full_hash(&self) -> Result<Sha256Digest, LocalStoreError> {
        match &self.full_hasher {
            Some(hasher) => Ok(hasher.try_finalize_snapshot()?),
            None => Ok(try_sha256_domain(
                DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
                b"",
            )?),
        }
    }

    #[cfg(any(unix, test))]
    fn chunk_count(&self) -> usize {
        self.completed_chunks.len() + usize::from(self.open_chunk.is_some())
    }

    #[cfg(any(unix, test))]
    pub(crate) fn try_chunk_digest(
        &self,
        idx: usize,
    ) -> Result<Option<Sha256Digest>, LocalStoreError> {
        if let Some(&digest) = self.completed_chunks.get(idx) {
            return Ok(Some(digest));
        }
        if idx == self.completed_chunks.len()
            && let Some(open) = &self.open_chunk
        {
            return Ok(Some(open.try_finalize_snapshot()?));
        }
        Ok(None)
    }

    /// Verify the next `<= 4 KiB` chunk in round-robin order and return `(matched, bytes_read)`.
    ///
    /// For files `<= 4 KiB`, every call verifies 100% of the file immediately. For larger files,
    /// each unchanged read performs at most one `4 KiB` seek+read and advances the verification
    /// cursor so the full file is scrubbed within `ceil(len / 4096)` unchanged reads.
    #[cfg(any(unix, test))]
    pub(crate) fn verify_next_chunk(
        &mut self,
        file: &mut File,
    ) -> Result<(bool, u64), LocalStoreError> {
        let count = self.chunk_count();
        if count == 0 {
            return Ok((true, 0));
        }
        let idx = self.verify_cursor % count;
        self.verify_cursor = (idx + 1) % count;
        let start = (idx as u64) * VERIFICATION_CHUNK_BYTES;
        let expected_len = (self.total_len - start).min(VERIFICATION_CHUNK_BYTES);
        let _ = file.seek(SeekFrom::Start(start))?;
        let mut buf = [0u8; 4096];
        let mut read_total = 0usize;
        let target = expected_len as usize;
        while read_total < target {
            let n = file.read(&mut buf[read_total..target])?;
            if n == 0 {
                return Ok((false, read_total as u64));
            }
            read_total += n;
        }
        let actual = try_sha256_domain(
            DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG,
            &buf[..read_total],
        )?;
        let expected = self.try_chunk_digest(idx)?;
        Ok((expected == Some(actual), read_total as u64))
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

#[cfg(unix)]
impl FileStamp {
    pub(crate) fn from_meta(meta: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

fn open_existing_lock_file(lock_path: &Path, lmeta: &Metadata) -> Result<File, LocalStoreError> {
    check_plain_regular_file(lmeta)?;
    let mut open_opts = OpenOptions::new();
    open_opts.read(true).write(true);
    let file = apply_safe_open_flags(&mut open_opts)
        .open(lock_path)
        .map_err(map_open_error)?;
    let fmeta = file.metadata()?;
    verify_same_regular_file(lmeta, &fmeta)?;
    Ok(file)
}

fn handle_lock_create_error(
    lock_path: &Path,
    err: std::io::Error,
) -> Result<File, LocalStoreError> {
    match err.kind() {
        std::io::ErrorKind::AlreadyExists => {
            let lmeta = fs::symlink_metadata(lock_path)?;
            open_existing_lock_file(lock_path, &lmeta)
        }
        std::io::ErrorKind::PermissionDenied => {
            if let Ok(lmeta) = fs::symlink_metadata(lock_path) {
                check_plain_regular_file(&lmeta)?;
            }
            Err(map_open_error(err))
        }
        _ => Err(map_open_error(err)),
    }
}

fn open_or_create_lock_file(dir: &Path, dir_id: &DirIdentity) -> Result<File, LocalStoreError> {
    let lock_path = dir.join(".munio.lock");
    let mut create_opts = OpenOptions::new();
    create_opts.read(true).write(true).create_new(true);
    match apply_owner_only_file_mode(apply_safe_open_flags(&mut create_opts)).open(&lock_path) {
        Ok(created) => {
            sync_dir_identity(dir, dir_id)?;
            Ok(created)
        }
        Err(err) => handle_lock_create_error(&lock_path, err),
    }
}

/// Exclusive directory lock backed by an OS file lock (`std::fs::File::try_lock`) on a stable
/// `.munio.lock` inode.
///
/// Unlike `create_new` lockfiles, OS-managed locks are automatically released by the kernel if
/// the owning process terminates abruptly (`SIGKILL`, `std::process::exit`, panic, or abort),
/// preventing permanent lockout after crashes. The `.munio.lock` file is intentionally left in
/// place across acquisitions so the locked inode remains stable.
#[derive(Debug)]
pub struct ExclusiveDirLock {
    file: File,
}

impl ExclusiveDirLock {
    /// Acquire a non-blocking exclusive OS lock on `dir/.munio.lock`.
    ///
    /// On Unix, any missing directory components along `dir` are created recursively with
    /// owner-only mode `0o700` and a newly created `.munio.lock` file receives mode `0o600`.
    /// Pre-existing directories and files retain their existing permissions; operators who want
    /// shared parent directories should pre-create them before calling `acquire`.
    ///
    /// Rejects non-regular lock targets (such as symlinks or directories) and maps OS lock
    /// contention directly to [`LocalStoreError::LockContended`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::LockContended`] if another handle or process holds the lock,
    /// [`LocalStoreError::InvalidInput`] if `.munio.lock` is not a regular file, or
    /// [`LocalStoreError::Io`] on other filesystem failures.
    pub fn acquire(dir: &Path) -> Result<Self, LocalStoreError> {
        create_dir_all_synced(dir)?;
        let dir_id = capture_dir_identity(dir)?;
        Self::acquire_in_existing_dir(dir, &dir_id)
    }

    pub(crate) fn acquire_in_existing_dir(
        dir: &Path,
        dir_id: &DirIdentity,
    ) -> Result<Self, LocalStoreError> {
        let file = open_or_create_lock_file(dir, dir_id)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { file }),
            Err(TryLockError::WouldBlock) => Err(LocalStoreError::LockContended),
            Err(TryLockError::Error(err)) => Err(LocalStoreError::Io(err)),
        }
    }
}

impl Drop for ExclusiveDirLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Shared (reader) directory lock backed by an OS shared file lock
/// (`std::fs::File::try_lock_shared`) on the store's `.munio.lock` inode.
///
/// Multiple concurrent readers may hold [`SharedDirLock`] simultaneously while any
/// [`ExclusiveDirLock`] writer excludes all readers and writers. Used strictly for read-only
/// queries that never replay WAL transitions or rewrite files.
#[derive(Debug)]
pub struct SharedDirLock {
    file: File,
}

impl SharedDirLock {
    /// Acquire a non-blocking shared OS lock on `dir/.munio.lock`.
    ///
    /// On Unix, any missing directory components along `dir` are created recursively with
    /// owner-only mode `0o700` and a newly created `.munio.lock` file receives mode `0o600`.
    /// Pre-existing directories and files retain their existing permissions; operators who want
    /// shared parent directories should pre-create them before calling `acquire`.
    ///
    /// Rejects non-regular lock targets (such as symlinks, FIFOs, or directories) and maps OS lock
    /// contention directly to [`LocalStoreError::LockContended`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::LockContended`] if an exclusive writer holds the lock,
    /// [`LocalStoreError::InvalidInput`] if `.munio.lock` is not a regular file, or
    /// [`LocalStoreError::Io`] on other filesystem failures.
    pub fn acquire(dir: &Path) -> Result<Self, LocalStoreError> {
        create_dir_all_synced(dir)?;
        let dir_id = capture_dir_identity(dir)?;
        Self::acquire_in_existing_dir(dir, &dir_id)
    }

    pub(crate) fn acquire_in_existing_dir(
        dir: &Path,
        dir_id: &DirIdentity,
    ) -> Result<Self, LocalStoreError> {
        let file = open_or_create_lock_file(dir, dir_id)?;
        match file.try_lock_shared() {
            Ok(()) => Ok(Self { file }),
            Err(TryLockError::WouldBlock) => Err(LocalStoreError::LockContended),
            Err(TryLockError::Error(err)) => Err(LocalStoreError::Io(err)),
        }
    }
}

impl Drop for SharedDirLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Atomic staged file store rooted at a dedicated local directory.
///
/// Write and open operations acquire a non-blocking [`ExclusiveDirLock`] and surface
/// [`LocalStoreError::LockContended`] under contention; callers must retry with backoff or
/// serialize access rather than treating lock contention as missing data.
///
/// Directory-flush crash durability applies on Unix (subject to filesystem guarantees); on Windows
/// directory-handle flushes are no-ops (see crate-level platform durability documentation).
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
        let path = self.root.join(name);
        let bytes = read_regular_file_bounded(&path, MAX_STAGED_FILE_BYTES)?;
        let _ = verify_existing_plain_dir_with_identity(&self.root, Some(&self.root_id))?;
        Ok(bytes)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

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
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn unix_open_flag_bits_are_distinct_and_match_platform_abi() {
        assert_eq!(UNIX_SAFE_OPEN_FLAGS, UNIX_O_NONBLOCK | UNIX_O_NOFOLLOW);
        assert_eq!(UNIX_O_NONBLOCK & UNIX_O_NOFOLLOW, 0);
        assert_ne!(UNIX_O_NONBLOCK, 0);
        assert_ne!(UNIX_O_NOFOLLOW, 0);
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
        assert_eq!(whole.chunk_count(), 3);
        assert_eq!(split.chunk_count(), 3);
        for idx in 0..3 {
            assert_eq!(whole.try_chunk_digest(idx)?, split.try_chunk_digest(idx)?);
        }
        let mut cross = ChunkedPrefixDigest::default();
        cross.try_update(&payload[..1000])?;
        cross.try_update(&payload[1000..6000])?;
        cross.try_update(&payload[6000..])?;
        assert_eq!(whole.try_full_hash()?, cross.try_full_hash()?);
        assert_eq!(whole.total_len, cross.total_len);
        assert_eq!(cross.chunk_count(), 3);
        for idx in 0..3 {
            assert_eq!(whole.try_chunk_digest(idx)?, cross.try_chunk_digest(idx)?);
        }
        assert_eq!(whole.try_chunk_digest(3)?, None);
        // Whole-prefix and single-chunk digests use distinct registered domains even on identical
        // payloads (<= 4096 bytes).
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
    fn prefix_hash_and_file_prefix_detect_bit_flips_and_short_reads() -> Result<(), LocalStoreError>
    {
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
                DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG,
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
        let expected_full =
            try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, &payload)?;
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
        assert_eq!(exact_boundary.chunk_count(), 0);
        exact_boundary.try_update(&large_payload[..1_000])?;
        assert!(exact_boundary.open_chunk.is_some());
        exact_boundary.try_update(&large_payload[1_000..4_096])?;
        assert!(exact_boundary.open_chunk.is_none());
        assert_eq!(exact_boundary.completed_chunks.len(), 1);
        exact_boundary.try_update(&large_payload[4_096..8_192])?;
        assert!(exact_boundary.open_chunk.is_none());
        assert_eq!(exact_boundary.completed_chunks.len(), 2);
        exact_boundary.try_update(&large_payload[8_192..])?;
        assert!(exact_boundary.open_chunk.is_some());
        assert_eq!(exact_boundary.chunk_count(), 3);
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
        fs::create_dir(&pinned_parent)?;
        let pinned_id = capture_dir_identity(&pinned_parent)?;
        assert!(matches!(
            ensure_confined_subdir_durable(&missing_parent, &pinned_id, "floors"),
            Err(LocalStoreError::StoreNotFound)
        ));
        let swapped_parent = dir.join("swapped-parent");
        fs::rename(&pinned_parent, &swapped_parent)?;
        fs::create_dir(&pinned_parent)?;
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
        fs::create_dir_all(&dir)?;

        // 1. Populated foreign directory fails open WITHOUT creating `.munio.lock`.
        let foreign = dir.join("foreign");
        fs::create_dir(&foreign)?;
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
        fs::create_dir(&conflicting)?;
        fs::write(conflicting.join("floors.journal"), b"")?;
        assert!(matches!(
            LocalStagingStore::open(&conflicting),
            Err(LocalStoreError::StoreKindMismatch { .. })
        ));
        assert!(!conflicting.join(".munio.lock").exists());

        // 3. Existing wrong `.munio-store-kind` fails with StoreKindMismatch WITHOUT creating `.munio.lock`.
        let wrong_kind = dir.join("wrong-kind");
        fs::create_dir(&wrong_kind)?;
        fs::write(wrong_kind.join(STORE_KIND_FILE), b"floor-store-v1\n")?;
        assert!(matches!(
            LocalStagingStore::open(&wrong_kind),
            Err(LocalStoreError::StoreKindMismatch { .. })
        ));
        assert!(!wrong_kind.join(".munio.lock").exists());

        // 4. Orphan init artifact alone in an otherwise empty directory is allowed through preflight
        //    and reclaimed under the lock.
        let orphan_init = dir.join("orphan-init");
        fs::create_dir(&orphan_init)?;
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
        fs::create_dir(&gen_dir)?;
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
        //    rollback) surfaces a composite `Io` error carrying both causes.
        let append_file = dir.join("append.log");
        fs::write(&append_file, b"ok\n")?;
        fault_injection::fail_next_append_after_partial_write(3);
        fault_injection::fail_next_append_rollback();
        let err = append_line_and_sync_bounded(&append_file, "second\n", MAX_STAGED_FILE_BYTES)
            .err()
            .ok_or(LocalStoreError::InvalidInput(
                "partial append with failed rollback must error",
            ))?;
        let msg = err.to_string();
        assert!(
            msg.contains("injected partial append failure")
                && msg.contains("partial-append rollback also failed"),
            "expected composite rollback diagnostic, got: {msg}"
        );

        fs::write(&append_file, b"ok\n")?;
        fault_injection::fail_next_append_after_partial_write(3);
        fault_injection::fail_next_file_syncs(1);
        let sync_err =
            append_line_and_sync_bounded(&append_file, "second\n", MAX_STAGED_FILE_BYTES)
                .err()
                .ok_or(LocalStoreError::InvalidInput(
                    "partial append with failed rollback sync must error",
                ))?;
        let sync_msg = sync_err.to_string();
        assert!(
            sync_msg.contains("injected partial append failure")
                && sync_msg.contains("partial-append rollback also failed")
                && sync_msg.contains("injected file sync EIO"),
            "expected composite sync rollback diagnostic, got: {sync_msg}"
        );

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
        fs::create_dir_all(&dir)?;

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
            fs::create_dir(&target)?;
            let pinned = capture_dir_identity(&target)?;
            let decoy = dir.join("decoy-target");
            fs::create_dir(&decoy)?;

            assert!(matches!(
                atomic_write_raw_in_verified_dir(&decoy, &pinned, "floors.journal", b"x", 1024),
                Err(LocalStoreError::StoreNotFound)
            ));
            assert!(matches!(
                append_line_and_sync_in_verified_dir(
                    &decoy,
                    &pinned,
                    "floors.journal",
                    "line\n",
                    1024
                ),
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

    fn staging_test_dir(label: &str) -> PathBuf {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        base.join(format!(
            "munio-{label}-{}-{}",
            std::process::id(),
            TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn reserved_internal_names_block_generations_meta_and_quarantine() -> Result<(), LocalStoreError>
    {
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
    fn unix_hard_links_and_sync_dir_non_directory_targets_fail_closed()
    -> Result<(), LocalStoreError> {
        use std::os::unix::fs::symlink;

        let dir = staging_test_dir("staging-hardlink-and-sync-dir");
        let outside = staging_test_dir("staging-hardlink-outside");
        fs::create_dir_all(&outside)?;
        let store = LocalStagingStore::open(&dir)?;
        store.write_atomic("payload.bin", b"trusted")?;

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
            preflight_append_target(&dir.join("payload.bin"), 4, 1024),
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

        // `sync_dir` succeeds on a real directory and fails closed on symlink, regular file,
        // and missing path targets.
        sync_dir(&dir)?;
        let dir_link = outside.join("dir-link");
        symlink(&dir, &dir_link)?;
        assert!(matches!(
            sync_dir(&dir_link),
            Err(LocalStoreError::InvalidInput(
                "sync target must be a directory"
            ))
        ));
        assert!(matches!(
            sync_dir(&dir.join("payload.bin")),
            Err(LocalStoreError::InvalidInput(
                "sync target must be a directory"
            ))
        ));
        assert!(matches!(
            sync_dir(&outside.join("does-not-exist")),
            Err(LocalStoreError::Io(_))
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
            let parsed_lines =
                split_lf_lines(&valid_framed, "cr").map_err(|err| err.to_string())?;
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
    fn chunked_prefix_digest_preserves_prior_state_on_rejected_update()
    -> Result<(), LocalStoreError> {
        let mut digest = ChunkedPrefixDigest::with_max_full_bytes_for_test(5_000);
        let initial = vec![0x33u8; 4_200];
        digest.try_update(&initial)?;

        let expected_before = ChunkedPrefixDigest::try_from_bytes(&initial)?;
        assert_eq!(digest.total_len, 4_200);
        assert_eq!(digest.chunk_count(), 2);
        assert_eq!(digest.try_full_hash()?, expected_before.try_full_hash()?);
        assert_eq!(
            digest.try_chunk_digest(0)?,
            expected_before.try_chunk_digest(0)?
        );
        assert_eq!(
            digest.try_chunk_digest(1)?,
            expected_before.try_chunk_digest(1)?
        );

        // An update exceeding the configured ceiling must fail closed without mutating
        // `total_len`, `full_hasher`, `completed_chunks`, or `open_chunk`.
        let oversized = vec![0x77u8; 801];
        assert!(matches!(
            digest.try_update(&oversized),
            Err(LocalStoreError::Digest(DigestError::InputTooLong))
        ));
        assert_eq!(digest.total_len, 4_200);
        assert_eq!(digest.chunk_count(), 2);
        assert_eq!(digest.try_full_hash()?, expected_before.try_full_hash()?);
        assert_eq!(
            digest.try_chunk_digest(0)?,
            expected_before.try_chunk_digest(0)?
        );
        assert_eq!(
            digest.try_chunk_digest(1)?,
            expected_before.try_chunk_digest(1)?
        );

        // Subsequent in-bounds updates continue cleanly from the exact prior state.
        let tail = vec![0x99u8; 800];
        digest.try_update(&tail)?;
        let mut combined = initial;
        combined.extend_from_slice(&tail);
        let expected_after = ChunkedPrefixDigest::try_from_bytes(&combined)?;
        assert_eq!(digest.total_len, 5_000);
        assert_eq!(digest.chunk_count(), 2);
        assert_eq!(digest.try_full_hash()?, expected_after.try_full_hash()?);
        assert_eq!(
            digest.try_chunk_digest(0)?,
            expected_after.try_chunk_digest(0)?
        );
        assert_eq!(
            digest.try_chunk_digest(1)?,
            expected_after.try_chunk_digest(1)?
        );
        // Pin exact FIPS 180-4 SHA-256 max-message headroom minus the prefix domain tag length.
        assert_eq!(
            MAX_JOURNAL_FILE_BYTES
                .checked_add(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256.len() as u64),
            Some(u64::MAX / 8)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_store_creation_modes_are_owner_only_under_permissive_umask()
    -> Result<(), LocalStoreError> {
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

        // 2. Pre-existing store root keeps its provisioned mode (never silently `chmod`ed),
        //    while newly created internal files inside it are still `0o600`.
        let preexisting_root = work.join("preexisting-root");
        fs::create_dir(&preexisting_root)?;
        assert_eq!(mode_bits(&preexisting_root)?, 0o777);
        let pre_staging = LocalStagingStore::open(&preexisting_root)?;
        let pre_file = pre_staging.write_atomic("artifact.bin", b"ok")?;
        assert_eq!(mode_bits(&preexisting_root)?, 0o777);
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
        let tenant_id =
            munio_contracts::ids::TenantId::parse("11111111-2222-3333-4444-555555555501")
                .map_err(|_| LocalStoreError::InvalidInput("tenant"))?;
        let mk_advance = |seq: u64, byte: u8| {
            let d = munio_contracts::digest::Sha512Digest::from_bytes([byte; 64]);
            let pending = munio_kernel::trust::PendingAdvance {
                tenant_id: tenant_id.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: seq,
                checkpoint_digest: d,
            };
            let ack = munio_kernel::trust::AnchorAckState::AssertedVerified(
                munio_kernel::trust::AnchorAckRecord {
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
        //    symlink causes path-based `sync_dir` to fail closed, while `sync_dir_identity` still
        //    flushes the originally pinned directory descriptor directly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let dir = work.join("pinned-target");
            let displaced = work.join("displaced-target");
            fs::create_dir(&dir)?;
            let dir_id = capture_dir_identity(&dir)?;

            fs::rename(&dir, &displaced)?;
            fs::write(&dir, b"replacement-regular-file")?;
            assert!(matches!(
                sync_dir(&dir),
                Err(LocalStoreError::InvalidInput(
                    "sync target must be a directory"
                ))
            ));
            fault_injection::reset_counts();
            sync_dir_identity(&dir, &dir_id)?;
            assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
            assert_eq!(fault_injection::path_dir_sync_successes(), 0);

            fs::remove_file(&dir)?;
            symlink(&displaced, &dir)?;
            assert!(matches!(
                sync_dir(&dir),
                Err(LocalStoreError::InvalidInput(
                    "sync target must be a directory"
                ))
            ));
            fault_injection::reset_counts();
            sync_dir_identity(&dir, &dir_id)?;
            assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
            assert_eq!(fault_injection::path_dir_sync_successes(), 0);

            // Production helpers with a pinned identity fail closed when the path was replaced.
            assert!(matches!(
                reclaim_orphan_init_artifacts_verified(&dir, &dir_id),
                Err(LocalStoreError::InvalidInput(_))
            ));
        }

        // 2. Production operations after pinning (`ensure_confined_subdir_durable`,
        //    `open_or_create_lock_file`, `reclaim_orphan_init_artifacts_verified`,
        //    `ensure_store_kind`, and `LocalStagingStore::write_atomic`) flush strictly through
        //    pinned handles (`pinned_dir_sync_successes > 0`, `path_dir_sync_successes == 0`).
        let root = work.join("store-root");
        fs::create_dir(&root)?;
        let root_id = capture_dir_identity(&root)?;

        fault_injection::reset_counts();
        let lock = ExclusiveDirLock::acquire_in_existing_dir(&root, &root_id)?;
        assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
        assert_eq!(fault_injection::path_dir_sync_successes(), 0);

        fs::write(root.join(".tmp.nofollow-probe-target.42.1"), b"")?;
        fault_injection::reset_counts();
        assert_eq!(reclaim_orphan_init_artifacts_verified(&root, &root_id)?, 1);
        assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
        assert_eq!(fault_injection::path_dir_sync_successes(), 0);

        fault_injection::reset_counts();
        ensure_store_kind(&root, &root_id, STAGING_STORE_KIND, &[])?;
        assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
        assert_eq!(fault_injection::path_dir_sync_successes(), 0);

        fault_injection::reset_counts();
        let _sub_id = ensure_confined_subdir_durable(&root, &root_id, "sub")?;
        assert_eq!(fault_injection::pinned_dir_sync_successes(), 2);
        assert_eq!(fault_injection::path_dir_sync_successes(), 0);

        // Idempotent reopen of existing subdir syncs only the subdir handle (not parent again).
        fault_injection::reset_counts();
        let _sub_id2 = ensure_confined_subdir_durable(&root, &root_id, "sub")?;
        assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
        assert_eq!(fault_injection::path_dir_sync_successes(), 0);
        drop(lock);

        // Steady-state staging writes use pinned handle syncs exclusively.
        let staging_dir = work.join("staging-steady");
        let staging = LocalStagingStore::open(&staging_dir)?;
        fault_injection::reset_counts();
        let _ = staging.write_atomic("item.bin", b"hello")?;
        assert_eq!(fault_injection::pinned_dir_sync_successes(), 1);
        assert_eq!(fault_injection::path_dir_sync_successes(), 0);

        let _ = fs::remove_dir_all(&work);
        Ok(())
    }

    #[test]
    fn cross_platform_ancestor_rollback_and_lock_error_helpers_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let work = staging_test_dir("cross-platform-helpers");
        fs::create_dir_all(&work)?;

        // 1. `has_non_directory_ancestor` and `has_non_directory_ancestor_with` distinguish
        //    real directories, regular-file ancestors, symlinks/reparse points, NotFound parent
        //    traversal, propagated non-NotFound errors, and empty relative parents.
        let regular_ancestor = work.join("file-ancestor");
        fs::write(&regular_ancestor, b"not-a-dir")?;
        assert!(has_non_directory_ancestor(&regular_ancestor.join("leaf"))?);
        assert!(!has_non_directory_ancestor(&work.join("leaf"))?);

        #[cfg(unix)]
        {
            let target_dir = work.join("symlink-target-dir");
            fs::create_dir(&target_dir)?;
            let symlink_ancestor = work.join("symlink-ancestor");
            std::os::unix::fs::symlink(&target_dir, &symlink_ancestor)?;
            assert!(has_non_directory_ancestor(
                &symlink_ancestor.join("missing").join("leaf")
            )?);
        }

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

        // 2. `open_append_handle` + `rollback_partial_append` append at EOF and roll back
        //    directly on the retained file handle without reopening the path (closing any
        //    replacement TOCTOU window).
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

        let journal = work.join("partial.jsonl");
        fs::write(&journal, b"good\n")?;
        let mut write_seek_handle = open_append_handle(&journal, false, true)?;
        write_seek_handle.write_all(b"partial-tail")?;
        rollback_partial_append(write_seek_handle, 5)?;
        assert_eq!(fs::read(&journal)?, b"good\n");

        // Replacement-race regression: replacing the path before rollback must leave the
        // replacement intact while truncating only the original retained handle.
        #[cfg(unix)]
        {
            let race_path = work.join("race.jsonl");
            fs::write(&race_path, b"orig\n")?;
            let mut orig_reader = File::open(&race_path)?;
            let mut orig_writer = open_append_handle(&race_path, false, true)?;
            orig_writer.write_all(b"partial-race-tail")?;

            let replacement = work.join("race.replacement");
            fs::write(&replacement, b"replacement-must-stay-intact\n")?;
            fs::rename(&replacement, &race_path)?;

            rollback_partial_append(orig_writer, 5)?;
            assert_eq!(fs::read(&race_path)?, b"replacement-must-stay-intact\n");
            let mut orig_after = Vec::new();
            orig_reader.read_to_end(&mut orig_after)?;
            assert_eq!(orig_after, b"orig\n");
        }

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
            rollback_partial_append(writer, 5)?;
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

        let _ = fs::remove_dir_all(&work);
        Ok(())
    }

    fn write_restricted_test_file(path: &Path, bytes: &[u8]) -> Result<(), LocalStoreError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        let mut file = apply_owner_only_file_mode(&mut opts).open(path)?;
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
        create_dir_all_owner_only(&base)?;
        let anchor_root = base.join("anchor");
        create_dir_all_owner_only(&anchor_root)?;
        write_restricted_test_file(
            &anchor_root.join(TRUST_ANCHOR_KIND_FILE),
            b"munio-freshness-anchor-v1\n",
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
        fs::create_dir(&nested_existing)?;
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
        create_dir_all_owner_only(&isolated_parent)?;
        let existing_store = isolated_parent.join("store");
        let (root_id, lock) =
            open_and_initialize_store_root(&existing_store, FLOOR_STORE_KIND, &[])?;
        drop(lock);
        write_restricted_test_file(
            &isolated_parent.join(TRUST_ANCHOR_KIND_FILE),
            b"munio-freshness-anchor-v1\n",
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
    fn ancestor_marker_error_classification_and_fd_walk_fail_closed() -> Result<(), LocalStoreError>
    {
        use std::error::Error as _;

        // PermissionDenied error display & source contract.
        let perm_err = LocalStoreError::PermissionDenied("ancestor blocked");
        assert!(perm_err.to_string().contains("ancestor blocked"));
        assert!(perm_err.source().is_none());

        // Cross-platform IO error classification distinguishes absence, permission denial, and
        // generic IO failures.
        assert!(
            classify_ancestor_io_error(std::io::Error::from(std::io::ErrorKind::NotFound))
                .is_none()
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
            #[cfg(any(target_os = "linux", target_os = "android"))]
            assert_eq!(
                preflight_flags,
                rustix::fs::OFlags::PATH
                    | rustix::fs::OFlags::DIRECTORY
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
                preflight_flags,
                rustix::fs::OFlags::from_bits_retain(APPLE_O_EXEC_FLAG)
                    | rustix::fs::OFlags::DIRECTORY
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
                // MUST still fail closed even if the directory is sticky or world-writable.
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
            ] {
                assert!(matches!(
                    untrusted,
                    Some(LocalStoreError::PermissionDenied(
                        "untrusted ancestor contains unvalidated trust-anchor marker"
                    ))
                ));
            }
            // Shared sticky / world-writable strict ancestors (e.g., root-owned `/tmp` at 0o1777,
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
                assert!(
                    classify_unix_trust_anchor_marker(shared_ancestor, FLOOR_STORE_KIND).is_none()
                );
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
            create_dir_all_owner_only(&nested)?;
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
                b"munio-freshness-anchor-v1\n",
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
                create_dir_all_owner_only(&symlink_nested)?;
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
                assert!(matches!(
                    ensure_no_trust_anchor_marker_before_create(
                        &symlink_nested.join("new-store"),
                        FLOOR_STORE_KIND
                    ),
                    Err(LocalStoreError::PermissionDenied(
                        "untrusted ancestor contains unvalidated trust-anchor marker"
                    ))
                ));

                let untrusted_root = work.join("untrusted-root");
                let untrusted_nested = untrusted_root.join("child");
                fs::create_dir_all(&untrusted_nested)?;
                let untrusted_id = capture_dir_identity(&untrusted_nested)?;
                let planted_marker = untrusted_root.join(TRUST_ANCHOR_KIND_FILE);
                fs::write(&planted_marker, b"munio-freshness-anchor-v1\n")?;
                let untrusted_dir_mode = fs::symlink_metadata(&untrusted_root)?.mode();
                let planted_marker_mode = fs::symlink_metadata(&planted_marker)?.mode();
                if (untrusted_dir_mode & 0o077) != 0 || (planted_marker_mode & 0o077) != 0 {
                    assert!(matches!(
                        ensure_no_trust_anchor_marker_from_fd(
                            &*untrusted_id.pin,
                            FLOOR_STORE_KIND,
                            0,
                        ),
                        Err(LocalStoreError::PermissionDenied(
                            "untrusted ancestor contains unvalidated trust-anchor marker"
                        ))
                    ));
                    assert!(matches!(
                        ensure_no_trust_anchor_marker_before_create(
                            &untrusted_nested.join("new-store"),
                            FLOOR_STORE_KIND
                        ),
                        Err(LocalStoreError::PermissionDenied(
                            "untrusted ancestor contains unvalidated trust-anchor marker"
                        ))
                    ));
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
                    create_dir_all_owner_only(&child_under_300)?;
                    let child_id_300 = capture_dir_identity(&child_under_300)?;
                    ensure_no_trust_anchor_marker_from_fd(&*child_id_300.pin, FLOOR_STORE_KIND, 0)?;
                    ensure_no_trust_anchor_marker_before_create(
                        &child_under_300.join("pending-store"),
                        FLOOR_STORE_KIND,
                    )?;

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
                        f.write_all(b"munio-freshness-anchor-v1\n")?;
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
                        ensure_no_trust_anchor_marker_before_create(
                            &child_under_300.join("pending-store"),
                            FLOOR_STORE_KIND,
                        ),
                        Err(LocalStoreError::StoreKindMismatch {
                            expected,
                            ref found,
                        }) if expected == FLOOR_STORE_KIND && found.contains(TRUST_ANCHOR_KIND_FILE)
                    ));
                    let _ = fs::remove_file(&marker_in_300);
                    let _ = fs::remove_dir_all(&child_under_300);
                    let _ = fs::remove_dir(&mode_300_parent);
                }
            }
            let _ = fs::remove_dir_all(&work);
        }

        Ok(())
    }
}

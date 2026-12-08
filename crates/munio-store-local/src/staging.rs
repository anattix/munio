//! Crash-safe atomic file staging, directory fsync, orphan staging reclamation, store-kind
//! isolation, and OS-backed exclusive directory locks.
//!
//! # Platform Guarantees
//!
//! - On Unix (`cfg(unix)`): directory flushes open the directory handle and call `File::sync_all`,
//!   file opens enforce `O_NOFOLLOW | O_NONBLOCK`, and regular-file identity checks enforce
//!   `(dev, ino)` equality between `symlink_metadata` and the opened file handle.
//! - On Windows (`cfg(windows)`): file payloads are flushed via `File::sync_all` and replaced via
//!   `fs::rename`, reads and appends pre-check `symlink_metadata` and open with
//!   `FILE_FLAG_OPEN_REPARSE_POINT` to reject symlinks and reparse points, while directory-handle
//!   fsync and Unix `(dev, ino)` comparison are not available without `unsafe` OS FFI.
//! - Unsupported targets fail to compile rather than silently dropping no-follow or non-blocking
//!   open semantics.

use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::LocalStoreError;

/// Maximum permitted byte length when reading or writing a staged file or local journal (`16 MiB`).
pub const MAX_STAGED_FILE_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) const STORE_KIND_FILE: &str = ".munio-store-kind";
pub(crate) const STAGING_STORE_KIND: &str = "munio-staging-store-v1";
pub(crate) const FLOOR_STORE_KIND: &str = "munio-floor-store-v1";
pub(crate) const RECEIPT_STORE_KIND: &str = "munio-receipt-journal-v1";

const RESERVED_INTERNAL_NAMES: &[&str] = &[
    "floors",
    "floors.journal",
    "pending.journal",
    "receipts.journal",
    "receipts.sealed.index",
    "commit.wal",
];

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);
static TORN_QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(0);
static WAL_QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_QUARANTINE_ATTEMPTS: u32 = 4096;

#[cfg(test)]
pub(crate) mod fault_injection {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use crate::LocalStoreError;

    #[derive(Default)]
    struct State {
        fail_file_syncs_remaining: usize,
        fail_dir_syncs_remaining: usize,
        file_sync_successes: usize,
        dir_sync_successes: usize,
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

    pub(crate) fn fail_next_dir_syncs(count: usize) {
        STATE.with(|cell| {
            cell.borrow_mut().fail_dir_syncs_remaining = count;
        });
    }

    pub(crate) fn reset_counts() {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.file_sync_successes = 0;
            st.dir_sync_successes = 0;
            st.synced_dirs.clear();
        });
    }

    pub(crate) fn file_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().file_sync_successes)
    }

    pub(crate) fn dir_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().dir_sync_successes)
    }

    pub(crate) fn synced_dirs() -> Vec<PathBuf> {
        STATE.with(|cell| cell.borrow().synced_dirs.clone())
    }

    pub(crate) fn maybe_fail_file_sync() -> Result<(), LocalStoreError> {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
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
            if st.fail_dir_syncs_remaining > 0 {
                st.fail_dir_syncs_remaining -= 1;
                return Err(LocalStoreError::Io(std::io::Error::other(
                    "injected directory sync EIO",
                )));
            }
            Ok(())
        })
    }

    pub(crate) fn record_dir_sync_success(dir: &Path) {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.dir_sync_successes += 1;
            st.synced_dirs.push(dir.to_path_buf());
        });
    }
}

// macOS `<sys/fcntl.h>`: O_NONBLOCK (0x0004) | O_NOFOLLOW (0x0100) = 0x0104.
#[cfg(target_os = "macos")]
const UNIX_SAFE_OPEN_FLAGS: i32 = 0x0104;

// Linux `<uapi/asm-generic/fcntl.h>`: O_NONBLOCK (0o4000 = 0x0800) | O_NOFOLLOW (0o400000 = 0x20000).
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x"
    )
))]
const UNIX_SAFE_OPEN_FLAGS: i32 = 0x0002_0800;

// Linux `<uapi/asm/fcntl.h>` (arm / arm64):
// O_NONBLOCK (0o4000 = 0x0800) | O_NOFOLLOW (0o100000 = 1 << 15 = 0x8000).
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_SAFE_OPEN_FLAGS: i32 = 0x0000_8800;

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

// Windows `<winnt.h>`: `FILE_ATTRIBUTE_REPARSE_POINT`.
#[cfg(any(windows, test))]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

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

pub(crate) fn parent_dir_for_sync(path: &Path) -> Option<&Path> {
    path.parent().map(|parent| {
        if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        }
    })
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    let bytes = stem.as_bytes();
    match bytes.len() {
        3 => {
            stem.eq_ignore_ascii_case("CON")
                || stem.eq_ignore_ascii_case("PRN")
                || stem.eq_ignore_ascii_case("AUX")
                || stem.eq_ignore_ascii_case("NUL")
        }
        4 => {
            let prefix = &stem[..3];
            let digit = bytes[3];
            digit.is_ascii_digit()
                && (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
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
        || lower.starts_with("receipts.journal.gen.")
        || lower.starts_with("commit.wal.corrupt.")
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
    if name.is_empty() || name.len() > 128 || name.starts_with('.') || name.ends_with('.') {
        return Err(LocalStoreError::InvalidInput(
            "file name must be a non-empty confined single segment",
        ));
    }
    for &b in name.as_bytes() {
        let allowed = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        if !allowed {
            return Err(LocalStoreError::InvalidInput(
                "file name contains disallowed characters",
            ));
        }
    }
    let stem = name.split('.').next().unwrap_or(name);
    if is_windows_reserved_stem(stem) {
        return Err(LocalStoreError::InvalidInput(
            "file name must not use a reserved device stem",
        ));
    }
    Ok(())
}

pub(crate) fn check_plain_regular_file(meta: &Metadata) -> Result<(), LocalStoreError> {
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() {
        return Err(LocalStoreError::InvalidInput("path must be a regular file"));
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

#[cfg(any(not(unix), test))]
pub(crate) fn preflight_open_regular_file_read(
    path: &Path,
) -> Result<Option<Metadata>, LocalStoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            check_plain_regular_file(&meta)?;
            Ok(Some(meta))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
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

/// Open an existing regular (non-symlink, non-reparse-point) file with a handle suitable for
/// calling [`sync_file`] (`File::sync_all`) and bounded reading without modifying file contents.
///
/// On Unix, `fsync(2)` succeeds on a read-only descriptor so a read-only handle suffices. On
/// Windows, `FlushFileBuffers` requires write access on the handle, so the file is opened with
/// `read(true).write(true)` without truncating or writing.
pub(crate) fn open_regular_file_for_sync(
    path: &Path,
) -> Result<Option<(File, Metadata)>, LocalStoreError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(not(unix))]
    opts.write(true);
    open_regular_file_with_options(path, opts)
}

/// Parse a canonical base-10 unsigned 64-bit integer: ASCII digits only (`'0'..='9'`), no sign
/// prefix, no whitespace, and no redundant leading zeros (`"0"` is valid; `"00"` and `"01"` are
/// rejected).
pub(crate) fn parse_canonical_u64(
    raw: &str,
    err_msg: &'static str,
) -> Result<u64, LocalStoreError> {
    if (raw.len() > 1 && raw.starts_with('0')) || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LocalStoreError::CorruptedRecord(err_msg));
    }
    raw.parse::<u64>()
        .map_err(|_| LocalStoreError::CorruptedRecord(err_msg))
}

/// Split LF-terminated text into lines while rejecting any CR (`'\r'`) byte anywhere in `raw`.
///
/// Persisted store records use canonical Unix LF (`\n`) framing; non-canonical `\r\n` endings or
/// embedded `\r` characters fail closed with [`LocalStoreError::CorruptedRecord`].
pub(crate) fn split_lf_lines<'a>(
    raw: &'a str,
    err_msg: &'static str,
) -> Result<Vec<&'a str>, LocalStoreError> {
    if raw.contains('\r') {
        return Err(LocalStoreError::CorruptedRecord(err_msg));
    }
    let Some(stripped) = raw.strip_suffix('\n') else {
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        return Err(LocalStoreError::CorruptedRecord(err_msg));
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
/// On Windows, directory-handle `fsync` is not exposed by safe stdlib and this function returns
/// `Ok(())`.
///
/// # Errors
///
/// Returns [`LocalStoreError::Io`] if opening or syncing the directory fails on Unix.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), LocalStoreError> {
    #[cfg(test)]
    fault_injection::maybe_fail_dir_sync()?;
    #[cfg(unix)]
    {
        let handle = File::open(dir)?;
        handle.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    #[cfg(test)]
    fault_injection::record_dir_sync_success(dir);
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
    fs::create_dir_all(dir)?;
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
/// On Unix, the walk stops at a filesystem mount boundary (`dev()` change) so parent mount points
/// outside the store's filesystem are never touched.
pub(crate) fn ensure_dir_durable(dir: &Path) -> Result<(), LocalStoreError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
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
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".tmp.{file_name}.{}.{seq}", std::process::id()));
    let final_path = dir.join(file_name);

    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    let write_and_rename = || -> Result<(), LocalStoreError> {
        tmp_file.write_all(bytes)?;
        sync_file(&tmp_file)?;
        drop(tmp_file);
        fs::rename(&tmp_path, &final_path)?;
        Ok(())
    };
    if let Err(err) = write_and_rename() {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    sync_dir(dir)?;
    Ok(final_path)
}

pub(crate) fn atomic_write_and_sync_bounded(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<PathBuf, LocalStoreError> {
    validate_confined_file_name(file_name)?;
    atomic_write_raw_unchecked(dir, file_name, bytes, max_bytes)
}

/// Atomically write `bytes` to `dir/file_name` via a uniquely named `create_new` staged temporary
/// file, `sync_all`, `fs::rename`, and parent directory `sync_all` (Unix).
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `file_name` is not confined or `bytes` exceeds
/// [`MAX_STAGED_FILE_BYTES`], or [`LocalStoreError::Io`] on any filesystem failure.
pub(crate) fn atomic_write_and_sync(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<PathBuf, LocalStoreError> {
    atomic_write_and_sync_bounded(dir, file_name, bytes, MAX_STAGED_FILE_BYTES)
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
                return Err(LocalStoreError::InvalidInput(
                    "append would exceed maximum permitted file size",
                ));
            }
            Ok(Some(lmeta))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if add_bytes > max_bytes {
                return Err(LocalStoreError::InvalidInput(
                    "append would exceed maximum permitted file size",
                ));
            }
            Ok(None)
        }
        Err(err) => Err(LocalStoreError::Io(err)),
    }
}

pub(crate) fn append_line_and_sync_bounded(
    path: &Path,
    line: &str,
    max_bytes: u64,
) -> Result<(), LocalStoreError> {
    let add_bytes = line.len() as u64;
    let existing_lmeta = preflight_append_target(path, add_bytes, max_bytes)?;
    if let Some(parent) = parent_dir_for_sync(path) {
        create_dir_all_synced(parent)?;
    }
    let mut file = if let Some(lmeta) = existing_lmeta {
        let mut opts = OpenOptions::new();
        opts.append(true);
        let file = apply_safe_open_flags(&mut opts)
            .open(path)
            .map_err(map_open_error)?;
        let fmeta = file.metadata()?;
        verify_same_regular_file(&lmeta, &fmeta)?;
        file
    } else {
        let mut opts = OpenOptions::new();
        opts.create_new(true).append(true);
        apply_safe_open_flags(&mut opts)
            .open(path)
            .map_err(map_open_error)?
    };
    file.write_all(line.as_bytes())?;
    sync_file(&file)?;
    if let Some(parent) = parent_dir_for_sync(path) {
        sync_dir(parent)?;
    }
    Ok(())
}

/// Append `line` to regular file `path` with `O_APPEND`, enforcing [`MAX_STAGED_FILE_BYTES`],
/// rejecting symlinks and non-regular files, and syncing both the file and parent directory (Unix).
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `path` is not a regular file or the append would
/// exceed [`MAX_STAGED_FILE_BYTES`], or [`LocalStoreError::Io`] on any filesystem failure.
#[cfg(test)]
pub(crate) fn append_line_and_sync(path: &Path, line: &str) -> Result<(), LocalStoreError> {
    append_line_and_sync_bounded(path, line, MAX_STAGED_FILE_BYTES)
}

/// Reclaim orphaned `.tmp.*` staging files in `dir` while holding an [`ExclusiveDirLock`].
///
/// Only regular files whose name starts with `".tmp."` are unlinked; symlinks and subdirectories
/// are never modified.
pub(crate) fn reclaim_orphan_temp_files(dir: &Path) -> Result<usize, LocalStoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(LocalStoreError::Io(err)),
    };
    let mut reclaimed = 0usize;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(".tmp.") {
            continue;
        }
        let path = entry.path();
        let lmeta = fs::symlink_metadata(&path)?;
        if check_plain_regular_file(&lmeta).is_ok() {
            fs::remove_file(&path)?;
            reclaimed = reclaimed.saturating_add(1);
        }
    }
    sync_dir(dir)?;
    Ok(reclaimed)
}

/// Verify or initialize the `.munio-store-kind` marker for `dir` while holding
/// [`ExclusiveDirLock`], rejecting directories that belong to a different store kind or already
/// hold conflicting store artifacts.
pub(crate) fn ensure_store_kind(
    dir: &Path,
    expected_kind: &'static str,
    forbidden_existing_entries: &[&str],
) -> Result<(), LocalStoreError> {
    let marker_path = dir.join(STORE_KIND_FILE);
    if let Some(raw) = read_regular_utf8_bounded(&marker_path, 128)? {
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
        return Ok(());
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

    let marker_body = format!("{expected_kind}\n");
    let _ = atomic_write_raw_unchecked(dir, STORE_KIND_FILE, marker_body.as_bytes(), 128)?;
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
    let pid = std::process::id();
    let mut opened = None;
    for _ in 0..max_attempts {
        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!("{base_name}.{tag}.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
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
    sync_dir(dir)?;
    Ok(out_path)
}

/// Write a durable sequential generation archive `<base_name>.gen.<08u>` via `create_new`,
/// `sync_file`, and `sync_dir`, never overwriting an existing generation file.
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
    let prefix = format!("{base_name}.gen.");
    let mut max_gen: u64 = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(suffix) = name_str.strip_prefix(&prefix)
            && let Ok(num) = suffix.parse::<u64>()
        {
            max_gen = max_gen.max(num);
        }
    }
    let next_gen = max_gen.saturating_add(1);
    let gen_name = format!("{prefix}{next_gen:08}");
    let out_path = dir.join(&gen_name);
    let out_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out_path)?;
    write_and_sync_new_file(&out_path, out_file, bytes)?;
    sync_dir(dir)?;
    Ok(gen_name)
}

/// Quarantine a torn journal tail into a newly created sibling file (`create_new`, never
/// overwriting existing quarantine artifacts even across PID/sequence reuse), returning the
/// quarantined bytes after atomically rewriting `journal_file_name` to `valid_prefix`.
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

pub(crate) fn quarantine_torn_tail_bytes_bounded(
    dir: &Path,
    journal_file_name: &str,
    valid_prefix: &[u8],
    torn_tail: &[u8],
    max_bytes: u64,
) -> Result<Vec<u8>, LocalStoreError> {
    quarantine_torn_tail_bytes_with_seq(
        dir,
        journal_file_name,
        valid_prefix,
        torn_tail,
        max_bytes,
        &TORN_QUARANTINE_SEQ,
        MAX_QUARANTINE_ATTEMPTS,
    )
}

pub(crate) fn quarantine_torn_tail_bytes(
    dir: &Path,
    journal_file_name: &str,
    valid_prefix: &[u8],
    torn_tail: &[u8],
) -> Result<Vec<u8>, LocalStoreError> {
    quarantine_torn_tail_bytes_bounded(
        dir,
        journal_file_name,
        valid_prefix,
        torn_tail,
        MAX_STAGED_FILE_BYTES,
    )
}

pub(crate) fn quarantine_corrupt_wal_bytes(
    dir: &Path,
    wal_file_name: &str,
    corrupt_bytes: &[u8],
) -> Result<PathBuf, LocalStoreError> {
    write_unique_tagged_file_with_seq(
        dir,
        wal_file_name,
        "corrupt",
        corrupt_bytes,
        MAX_STAGED_FILE_BYTES,
        &WAL_QUARANTINE_SEQ,
        MAX_QUARANTINE_ATTEMPTS,
    )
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
        let lock_path = dir.join(".munio.lock");
        let mut create_opts = OpenOptions::new();
        create_opts.read(true).write(true).create_new(true);
        let file = match apply_safe_open_flags(&mut create_opts).open(&lock_path) {
            Ok(created) => {
                sync_dir(dir)?;
                created
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let lmeta = fs::symlink_metadata(&lock_path)?;
                Self::open_existing_lock(&lock_path, &lmeta)?
            }
            Err(err) => return Err(map_open_error(err)),
        };

        match file.try_lock() {
            Ok(()) => Ok(Self { file }),
            Err(TryLockError::WouldBlock) => Err(LocalStoreError::LockContended),
            Err(TryLockError::Error(err)) => Err(LocalStoreError::Io(err)),
        }
    }

    fn open_existing_lock(lock_path: &Path, lmeta: &Metadata) -> Result<File, LocalStoreError> {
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
}

impl Drop for ExclusiveDirLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Atomic staged file store rooted at a dedicated local directory.
///
/// Write and open operations acquire a non-blocking [`ExclusiveDirLock`] and surface
/// [`LocalStoreError::LockContended`] under contention; callers must retry with backoff or
/// serialize access rather than treating lock contention as missing data.
#[derive(Debug, Clone)]
pub struct LocalStagingStore {
    root: PathBuf,
}

impl LocalStagingStore {
    /// Open or initialize a staged file store at `root`.
    ///
    /// Verifies store-kind isolation (`.munio-store-kind`) and reclaims any orphaned `.tmp.*`
    /// staging files left behind by interrupted writes under an exclusive OS lock.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreKindMismatch`] if `root` belongs to another store type,
    /// [`LocalStoreError::LockContended`] if another writer holds the lock, or
    /// [`LocalStoreError::Io`] if `root` cannot be initialized.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, LocalStoreError> {
        let root = root.into();
        ensure_dir_durable(&root)?;
        let _lock = ExclusiveDirLock::acquire(&root)?;
        ensure_store_kind(
            &root,
            STAGING_STORE_KIND,
            &[
                "floors",
                "floors.journal",
                "pending.journal",
                "receipts.journal",
                "receipts.sealed.index",
                "commit.wal",
            ],
        )?;
        let _ = reclaim_orphan_temp_files(&root)?;
        Ok(Self { root })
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
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if `name` is not confined, uses a reserved
    /// internal store name, or `bytes` exceeds [`MAX_STAGED_FILE_BYTES`],
    /// [`LocalStoreError::LockContended`] if the store is locked, or [`LocalStoreError::Io`].
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, LocalStoreError> {
        Self::validate_staging_name(name)?;
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        atomic_write_and_sync(&self.root, name, bytes)
    }

    /// Read a confined regular artifact file from the store root, returning `Ok(None)` if absent.
    ///
    /// Rejects reserved internal names, symlinks, non-regular entries, and files exceeding
    /// [`MAX_STAGED_FILE_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if `name` is not confined, uses a reserved
    /// internal store name, points to a non-regular file, or exceeds [`MAX_STAGED_FILE_BYTES`],
    /// or [`LocalStoreError::Io`] on read failure.
    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>, LocalStoreError> {
        Self::validate_staging_name(name)?;
        let path = self.root.join(name);
        read_regular_file_bounded(&path, MAX_STAGED_FILE_BYTES)
    }
}

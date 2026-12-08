//! Crash-safe atomic file staging, directory fsync, orphan staging reclamation, store-kind
//! isolation, and OS-backed exclusive directory locks.
//!
//! # Platform Guarantees
//!
//! - On Unix (`cfg(unix)`): [`sync_dir`] flushes parent directory entries with `File::sync_all`,
//!   and regular-file identity checks enforce `(dev, ino)` equality between `symlink_metadata`
//!   and the opened file handle.
//! - On non-Unix targets: file payloads are flushed via `File::sync_all` and replaced via
//!   `fs::rename`, and regular-file type is verified on the open handle, while directory-handle
//!   fsync and Unix `(dev, ino)` comparison are not available without `unsafe` OS FFI.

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
    "commit.wal",
];

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);
static TORN_QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_QUARANTINE_ATTEMPTS: u32 = 4096;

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
pub fn validate_confined_file_name(name: &str) -> Result<(), LocalStoreError> {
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

pub(crate) fn verify_same_regular_file(
    lmeta: &Metadata,
    fmeta: &Metadata,
) -> Result<(), LocalStoreError> {
    if !fmeta.file_type().is_file() {
        return Err(LocalStoreError::InvalidInput("path must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(LocalStoreError::InvalidInput(
                "path changed between metadata check and open",
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = lmeta;
    }
    Ok(())
}

/// Read a regular (non-symlink) file with an upper size bound, returning `Ok(None)` if absent.
///
/// Verifies regular-file identity both before and after opening (including `(dev, ino)` equality
/// on Unix; regular-file handle verification on non-Unix) and bounds reads to `max_bytes`.
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `path` is not a regular file (for example, a
/// symlink or directory), changed during open, or exceeds `max_bytes`, or [`LocalStoreError::Io`]
/// on filesystem failure.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, LocalStoreError> {
    let lmeta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(LocalStoreError::Io(err)),
    };
    if !lmeta.file_type().is_file() {
        return Err(LocalStoreError::InvalidInput("path must be a regular file"));
    }
    let file = File::open(path)?;
    let fmeta = file.metadata()?;
    verify_same_regular_file(&lmeta, &fmeta)?;
    let mut buf = Vec::new();
    let _ = file
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "file exceeds maximum permitted size",
        ));
    }
    Ok(Some(buf))
}

/// Read a regular (non-symlink) UTF-8 text file with an upper size bound.
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `path` is not a regular file or exceeds
/// `max_bytes`, [`LocalStoreError::CorruptedRecord`] if the bytes are not valid UTF-8, or
/// [`LocalStoreError::Io`] on filesystem failure.
pub fn read_regular_utf8_bounded(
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
/// On non-Unix platforms (such as Windows), directory-handle `fsync` is not exposed by safe
/// stdlib and this function returns `Ok(())`.
///
/// # Errors
///
/// Returns [`LocalStoreError::Io`] if opening or syncing the directory fails on Unix.
pub fn sync_dir(dir: &Path) -> Result<(), LocalStoreError> {
    #[cfg(unix)]
    {
        let handle = File::open(dir)?;
        handle.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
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
    if let Some(existing_parent) = to_sync
        .last()
        .and_then(|shallowest| shallowest.parent())
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        to_sync.push(existing_parent.to_path_buf());
    }
    to_sync
}

/// Create `dir` and any missing ancestor directories, then flush every newly created directory and
/// the deepest pre-existing containing ancestor via [`sync_dir`].
///
/// On non-Unix platforms where [`sync_dir`] is a documented no-op, directory creation still
/// completes without `unsafe` OS FFI.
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
        tmp_file.sync_all()?;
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
pub fn atomic_write_and_sync(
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
            if !lmeta.file_type().is_file() {
                return Err(LocalStoreError::InvalidInput(
                    "append target must be a regular file",
                ));
            }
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
    if let Some(parent) = path.parent() {
        create_dir_all_synced(parent)?;
    }
    let mut file = if let Some(lmeta) = existing_lmeta {
        let file = OpenOptions::new().append(true).open(path)?;
        let fmeta = file.metadata()?;
        verify_same_regular_file(&lmeta, &fmeta)?;
        file
    } else {
        OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(path)?
    };
    file.write_all(line.as_bytes())?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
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
pub fn append_line_and_sync(path: &Path, line: &str) -> Result<(), LocalStoreError> {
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
        if lmeta.file_type().is_file() {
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
        let found = raw.trim_end_matches('\n').to_owned();
        if found != expected_kind {
            return Err(LocalStoreError::StoreKindMismatch {
                expected: expected_kind,
                found,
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
    if (torn_tail.len() as u64) > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size",
        ));
    }
    create_dir_all_synced(dir)?;
    let pid = std::process::id();
    let mut opened = None;
    for _ in 0..max_attempts {
        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!("{journal_file_name}.torn.{pid}.{seq}"));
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
    let Some((quarantine_path, mut quarantine_file)) = opened else {
        return Err(LocalStoreError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "unable to allocate unique torn-tail quarantine file",
        )));
    };
    let write_result = (|| -> Result<(), LocalStoreError> {
        quarantine_file.write_all(torn_tail)?;
        quarantine_file.sync_all()?;
        Ok(())
    })();
    drop(quarantine_file);
    if let Err(err) = write_result {
        let _ = fs::remove_file(&quarantine_path);
        return Err(err);
    }
    sync_dir(dir)?;
    let _ = atomic_write_raw_unchecked(dir, journal_file_name, valid_prefix, max_bytes)?;
    Ok(torn_tail.to_vec())
}

pub(crate) fn quarantine_torn_tail_bytes(
    dir: &Path,
    journal_file_name: &str,
    valid_prefix: &[u8],
    torn_tail: &[u8],
) -> Result<Vec<u8>, LocalStoreError> {
    quarantine_torn_tail_bytes_with_seq(
        dir,
        journal_file_name,
        valid_prefix,
        torn_tail,
        MAX_STAGED_FILE_BYTES,
        &TORN_QUARANTINE_SEQ,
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
        let existing_lmeta = match fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(LocalStoreError::InvalidInput(
                        "lock path must be a regular file",
                    ));
                }
                Some(meta)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(LocalStoreError::Io(err)),
        };

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        let fmeta = file.metadata()?;
        if let Some(lmeta) = existing_lmeta {
            verify_same_regular_file(&lmeta, &fmeta)?;
        } else if !fmeta.file_type().is_file() {
            return Err(LocalStoreError::InvalidInput(
                "lock path must be a regular file",
            ));
        }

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
        create_dir_all_synced(&root)?;
        let _lock = ExclusiveDirLock::acquire(&root)?;
        ensure_store_kind(
            &root,
            STAGING_STORE_KIND,
            &[
                "floors",
                "floors.journal",
                "pending.journal",
                "receipts.journal",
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

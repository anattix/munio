//! Crash-safe atomic file staging, directory fsync, and exclusive lockfile guards.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::LocalStoreError;

/// Maximum permitted byte length when reading or writing a staged file or local journal (`16 MiB`).
pub const MAX_STAGED_FILE_BYTES: u64 = 16 * 1024 * 1024;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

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

/// Validate a single confined file name (no path separators, no leading or trailing `.`, no
/// Windows reserved device names, no NUL, printable ASCII subset).
///
/// Disallowing a leading `.` simultaneously rejects `.`, `..`, internal `.munio.lock`, and
/// `.tmp.*` staging control files. Disallowing trailing `.` and Windows reserved device names
/// prevents cross-platform path collisions and device-name hijacking on Windows hosts.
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
/// on Unix) and bounds reads to `max_bytes`.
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

/// Sync a directory handle on platforms that support directory `sync_all`.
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

pub(crate) fn atomic_write_and_sync_bounded(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<PathBuf, LocalStoreError> {
    validate_confined_file_name(file_name)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "staged payload exceeds maximum permitted size",
        ));
    }
    fs::create_dir_all(dir)?;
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

/// Atomically write `bytes` to `dir/file_name` via a uniquely named `create_new` staged temporary
/// file, `sync_all`, `fs::rename`, and parent directory `sync_all`.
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
        fs::create_dir_all(parent)?;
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
/// rejecting symlinks and non-regular files, and syncing both the file and parent directory.
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `path` is not a regular file or the append would
/// exceed [`MAX_STAGED_FILE_BYTES`], or [`LocalStoreError::Io`] on any filesystem failure.
pub fn append_line_and_sync(path: &Path, line: &str) -> Result<(), LocalStoreError> {
    append_line_and_sync_bounded(path, line, MAX_STAGED_FILE_BYTES)
}

/// Exclusive directory lock backed by atomic `O_CREAT | O_EXCL` lockfile creation.
///
/// Automatically removes the lockfile on drop.
#[derive(Debug)]
pub struct ExclusiveDirLock {
    lock_path: PathBuf,
}

impl ExclusiveDirLock {
    /// Acquire an exclusive lockfile inside `dir`.
    ///
    /// Constructs the drop guard immediately after atomic lockfile creation so any subsequent
    /// write or sync failure still removes `.munio.lock`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::LockContended`] if the lockfile already exists, or
    /// [`LocalStoreError::Io`] on other filesystem failures.
    pub fn acquire(dir: &Path) -> Result<Self, LocalStoreError> {
        fs::create_dir_all(dir)?;
        let lock_path = dir.join(".munio.lock");
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut file) => {
                let guard = Self { lock_path };
                file.write_all(b"locked\n")?;
                file.sync_all()?;
                Ok(guard)
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(LocalStoreError::LockContended)
            }
            Err(err) => Err(LocalStoreError::Io(err)),
        }
    }
}

impl Drop for ExclusiveDirLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

/// Atomic staged file store rooted at a local directory.
#[derive(Debug, Clone)]
pub struct LocalStagingStore {
    root: PathBuf,
}

impl LocalStagingStore {
    /// Open or initialize a staged file store at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::Io`] if `root` cannot be created.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, LocalStoreError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    /// Atomically write and fsync a confined artifact file under the store root.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if `name` is not confined or `bytes` exceeds
    /// [`MAX_STAGED_FILE_BYTES`], [`LocalStoreError::LockContended`] if the store is locked, or
    /// [`LocalStoreError::Io`].
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, LocalStoreError> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        atomic_write_and_sync(&self.root, name, bytes)
    }

    /// Read a confined regular artifact file from the store root, returning `Ok(None)` if absent.
    ///
    /// Rejects symlinks, non-regular entries, and files exceeding [`MAX_STAGED_FILE_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if `name` is not confined, points to a non-regular
    /// file, or exceeds [`MAX_STAGED_FILE_BYTES`], or [`LocalStoreError::Io`] on read failure.
    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>, LocalStoreError> {
        validate_confined_file_name(name)?;
        let path = self.root.join(name);
        read_regular_file_bounded(&path, MAX_STAGED_FILE_BYTES)
    }
}

//! Streaming prefix fingerprinting, file-identity stamps, and OS-backed directory locks.

#[cfg(unix)]
use std::fs::Metadata;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{File, TryLockError};
use std::io::Read;
#[cfg(unix)]
use std::io::{Seek, SeekFrom};
use std::path::Path;

#[cfg(unix)]
use munio_contracts::digest::DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256_TAG;
use munio_contracts::digest::{DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, Sha256Digest};
use munio_crypto::digest::{DigestError, Sha256DomainHasher, try_sha256_domain};

#[cfg(not(unix))]
use super::apply_safe_open_flags;
#[cfg(unix)]
use super::custody::{try_widen_to_i64, try_widen_to_u64, widen_to_u32};
#[cfg(all(test, unix))]
use super::fault_injection;
use super::{DirIdentity, MAX_JOURNAL_FILE_BYTES, sync_dir_identity};
#[cfg(unix)]
use super::{
    VERIFICATION_CHUNK_BYTES, check_plain_regular_file, check_unix_stat_plain_regular_file,
    map_open_error, verify_opened_file_matches_unix_stat,
};
#[cfg(test)]
use super::{capture_dir_identity, test_create_dir_all_owner_only};
use crate::LocalStoreError;
#[cfg(not(unix))]
use crate::staging_portable::{
    apply_owner_only_file_mode, handle_lock_create_error, open_existing_readonly_lock_file_portable,
};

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
    pub(super) total_len: u64,
    pub(super) max_full_bytes: u64,
    pub(super) full_hasher: Option<Sha256DomainHasher>,
    #[cfg(unix)]
    pub(super) completed_chunks: Vec<Sha256Digest>,
    #[cfg(unix)]
    pub(super) open_chunk: Option<Sha256DomainHasher>,
    #[cfg(unix)]
    pub(super) verify_cursor: usize,
}

impl Default for ChunkedPrefixDigest {
    fn default() -> Self {
        Self {
            total_len: 0,
            max_full_bytes: MAX_JOURNAL_FILE_BYTES,
            full_hasher: None,
            #[cfg(unix)]
            completed_chunks: Vec::new(),
            #[cfg(unix)]
            open_chunk: None,
            #[cfg(unix)]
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

        #[cfg(unix)]
        let (new_completed, next_open) = {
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
            (new_completed, next_open)
        };

        self.full_hasher = Some(next_full);
        #[cfg(unix)]
        {
            self.completed_chunks.extend(new_completed);
            self.open_chunk = next_open;
        }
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

    #[cfg(unix)]
    pub(super) fn chunk_count(&self) -> usize {
        self.completed_chunks.len() + usize::from(self.open_chunk.is_some())
    }

    #[cfg(unix)]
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
    #[cfg(unix)]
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

    pub(super) fn from_unix_stat(st: &rustix::fs::Stat) -> Result<Self, LocalStoreError> {
        Ok(Self {
            dev: try_widen_to_u64(st.st_dev, "negative file device id")?,
            ino: try_widen_to_u64(st.st_ino, "negative file inode id")?,
            mtime_sec: try_widen_to_i64(st.st_mtime, "file mtime out of i64 range")?,
            mtime_nsec: try_widen_to_i64(st.st_mtime_nsec, "file mtime_nsec out of i64 range")?,
            ctime_sec: try_widen_to_i64(st.st_ctime, "file ctime out of i64 range")?,
            ctime_nsec: try_widen_to_i64(st.st_ctime_nsec, "file ctime_nsec out of i64 range")?,
        })
    }
}

#[cfg(unix)]
pub(super) fn validate_unix_lock_file_owner_and_mode(
    uid: u32,
    effective_uid: u32,
    mode: u32,
) -> Result<(), LocalStoreError> {
    const GROUP_OTHER_MASK: u32 = 0o077;
    if uid != effective_uid {
        return Err(LocalStoreError::PermissionDenied(
            "store lock file must be owned by the effective user",
        ));
    }
    if (mode & GROUP_OTHER_MASK) != 0 {
        return Err(LocalStoreError::PermissionDenied(
            "store lock file must not be group- or world-accessible",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_locked_file_matches_lock_entry(
    dir_id: &DirIdentity,
    file: &File,
) -> Result<bool, LocalStoreError> {
    use std::os::unix::fs::MetadataExt as _;

    use rustix::fs::{AtFlags, statat};
    let st = match statat(&*dir_id.pin, ".munio.lock", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(errno) => return Err(LocalStoreError::Io(std::io::Error::from(errno))),
    };
    check_unix_stat_plain_regular_file(&st)?;
    let euid = rustix::process::geteuid().as_raw();
    validate_unix_lock_file_owner_and_mode(st.st_uid, euid, widen_to_u32(st.st_mode))?;
    let fmeta = file.metadata()?;
    let stat_dev = try_widen_to_u64(st.st_dev, "negative file device id")?;
    let stat_ino = try_widen_to_u64(st.st_ino, "negative file inode id")?;
    if fmeta.dev() != stat_dev || fmeta.ino() != stat_ino {
        return Ok(false);
    }
    check_plain_regular_file(&fmeta)?;
    validate_unix_lock_file_owner_and_mode(fmeta.uid(), euid, fmeta.mode())?;
    Ok(true)
}

#[cfg(unix)]
const MAX_LOCK_IDENTITY_RETRIES: usize = 4;

fn try_acquire_lock_once(
    dir: &Path,
    dir_id: &DirIdentity,
    exclusive: bool,
    create_if_missing: bool,
) -> Result<File, LocalStoreError> {
    let file = if create_if_missing {
        open_or_create_lock_file(dir, dir_id)?
    } else {
        open_existing_readonly_lock_file(dir, dir_id)?
    };
    let lock_res = if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    };
    match lock_res {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(LocalStoreError::LockContended),
        Err(TryLockError::Error(err)) => Err(LocalStoreError::Io(err)),
    }
}

fn acquire_lock_in_existing_dir(
    dir: &Path,
    dir_id: &DirIdentity,
    exclusive: bool,
    create_if_missing: bool,
) -> Result<File, LocalStoreError> {
    #[cfg(unix)]
    {
        for _ in 0..MAX_LOCK_IDENTITY_RETRIES {
            let file = try_acquire_lock_once(dir, dir_id, exclusive, create_if_missing)?;
            #[cfg(test)]
            fault_injection::run_after_lock_acquired_hook(dir);
            match verify_locked_file_matches_lock_entry(dir_id, &file) {
                Ok(true) => return Ok(file),
                Ok(false) => {
                    let _ = file.unlock();
                }
                Err(err) => {
                    let _ = file.unlock();
                    return Err(err);
                }
            }
        }
        Err(LocalStoreError::LockContended)
    }
    #[cfg(not(unix))]
    {
        try_acquire_lock_once(dir, dir_id, exclusive, create_if_missing)
    }
}

fn open_existing_readonly_lock_file(
    dir: &Path,
    dir_id: &DirIdentity,
) -> Result<File, LocalStoreError> {
    #[cfg(unix)]
    {
        let _ = dir;
        use rustix::fs::{AtFlags, Mode, OFlags, openat, statat};
        let st = match statat(&*dir_id.pin, ".munio.lock", AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(rustix::io::Errno::NOENT) => {
                return Err(LocalStoreError::CorruptedRecord(
                    "existing store is missing .munio.lock",
                ));
            }
            Err(errno) => return Err(LocalStoreError::Io(std::io::Error::from(errno))),
        };
        check_unix_stat_plain_regular_file(&st)?;
        let euid = rustix::process::geteuid().as_raw();
        validate_unix_lock_file_owner_and_mode(st.st_uid, euid, widen_to_u32(st.st_mode))?;
        let open_flags = OFlags::RDONLY
            .union(OFlags::NOFOLLOW)
            .union(OFlags::NONBLOCK)
            .union(OFlags::CLOEXEC);
        let fd = openat(&*dir_id.pin, ".munio.lock", open_flags, Mode::empty())
            .map_err(|errno| map_open_error(std::io::Error::from(errno)))?;
        let file = File::from(fd);
        let _ = verify_opened_file_matches_unix_stat(&file, &st)?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = dir_id;
        open_existing_readonly_lock_file_portable(&dir.join(".munio.lock"))
    }
}

fn open_or_create_lock_file(dir: &Path, dir_id: &DirIdentity) -> Result<File, LocalStoreError> {
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, statat};
        let create_flags = OFlags::RDWR
            .union(OFlags::CREATE)
            .union(OFlags::EXCL)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::NONBLOCK)
            .union(OFlags::CLOEXEC);
        match openat(
            &*dir_id.pin,
            ".munio.lock",
            create_flags,
            Mode::RUSR.union(Mode::WUSR),
        ) {
            Ok(fd) => {
                sync_dir_identity(dir, dir_id)?;
                Ok(File::from(fd))
            }
            Err(rustix::io::Errno::EXIST) => {
                let st = statat(&*dir_id.pin, ".munio.lock", AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|errno| LocalStoreError::Io(std::io::Error::from(errno)))?;
                check_unix_stat_plain_regular_file(&st)?;
                let euid = rustix::process::geteuid().as_raw();
                validate_unix_lock_file_owner_and_mode(st.st_uid, euid, widen_to_u32(st.st_mode))?;
                let open_flags = OFlags::RDWR
                    .union(OFlags::NOFOLLOW)
                    .union(OFlags::NONBLOCK)
                    .union(OFlags::CLOEXEC);
                let fd = openat(&*dir_id.pin, ".munio.lock", open_flags, Mode::empty())
                    .map_err(|errno| map_open_error(std::io::Error::from(errno)))?;
                let file = File::from(fd);
                let _ = verify_opened_file_matches_unix_stat(&file, &st)?;
                Ok(file)
            }
            Err(errno @ (rustix::io::Errno::ACCESS | rustix::io::Errno::PERM)) => {
                if let Ok(st) = statat(&*dir_id.pin, ".munio.lock", AtFlags::SYMLINK_NOFOLLOW) {
                    check_unix_stat_plain_regular_file(&st)?;
                }
                Err(map_open_error(std::io::Error::from(errno)))
            }
            Err(errno) => Err(map_open_error(std::io::Error::from(errno))),
        }
    }
    #[cfg(not(unix))]
    {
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
}

/// Exclusive directory lock backed by an OS file lock (`std::fs::File::try_lock`) on a stable
/// `.munio.lock` inode.
///
/// Unlike `create_new` lockfiles, OS-managed locks are automatically released by the kernel if
/// the owning process terminates abruptly (`SIGKILL`, `std::process::exit`, panic, or abort),
/// preventing permanent lockout after crashes. The `.munio.lock` file is intentionally left in
/// place across acquisitions so the locked inode remains stable.
///
/// # Lock-Namespace Custody Invariant
///
/// On Unix, acquisition re-verifies after locking that `.munio.lock` in the pinned directory still
/// refers to the exact locked `(dev, ino)` regular single-link owner-only inode, retrying with a
/// bounded limit on replacement before failing closed with [`LocalStoreError::LockContended`].
/// Because POSIX file locks bind to inodes rather than directory entries, post-lock verification
/// detects replacement during acquisition but cannot stop an external process from unlinking
/// `.munio.lock` after entry into the critical section; operators, backup jobs, and directory
/// cleaners MUST preserve `.munio.lock` in place and quiesce all store handles before maintenance.
#[derive(Debug)]
pub struct ExclusiveDirLock {
    pub(super) file: File,
}

impl ExclusiveDirLock {
    /// Test helper: recursively create `dir` (mode `0o700` on Unix), pin its identity, and
    /// acquire a non-blocking exclusive OS lock on `dir/.munio.lock`.
    #[cfg(test)]
    pub(crate) fn acquire(dir: &Path) -> Result<Self, LocalStoreError> {
        test_create_dir_all_owner_only(dir)?;
        let dir_id = capture_dir_identity(dir)?;
        Self::acquire_in_existing_dir(dir, &dir_id)
    }

    /// Acquire a non-blocking exclusive OS lock on `.munio.lock` inside an existing directory
    /// pinned by `dir_id`.
    ///
    /// On Unix, `.munio.lock` is created (`0o600`) or opened relative to the pinned directory
    /// descriptor with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, validated as a single-link regular
    /// file owned by the effective user with owner-only permissions (`(mode & 0o077) == 0`), and
    /// re-verified after locking to match the directory entry's `(dev, ino)`. If `.munio.lock`
    /// is replaced concurrently during acquisition, acquisition unlocks and retries a bounded
    /// number of times before returning [`LocalStoreError::LockContended`].
    ///
    /// Pre-existing ancestor directories are assumed to be trusted; pinning protects identity
    /// continuity within this handle's lifetime rather than preventing ancestor replacement across
    /// reopens by a principal with permission to modify an ancestor.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::LockContended`] if another handle or process holds the lock or
    /// if `.munio.lock` is repeatedly replaced during acquisition,
    /// [`LocalStoreError::InvalidInput`] if `.munio.lock` is not a single-link regular file,
    /// [`LocalStoreError::PermissionDenied`] if `.munio.lock` fails owner-only custody validation,
    /// or [`LocalStoreError::Io`] on other filesystem failures.
    pub(crate) fn acquire_in_existing_dir(
        dir: &Path,
        dir_id: &DirIdentity,
    ) -> Result<Self, LocalStoreError> {
        let file = acquire_lock_in_existing_dir(dir, dir_id, true, true)?;
        Ok(Self { file })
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
///
/// Operators, backup jobs, and directory cleaners MUST preserve `.munio.lock` in place while any
/// reader or writer is active (see [`ExclusiveDirLock`] lock-namespace custody invariant).
#[derive(Debug)]
pub struct SharedDirLock {
    file: File,
}

impl SharedDirLock {
    /// Test helper: recursively create `dir` (mode `0o700` on Unix), pin its identity, and
    /// acquire a non-blocking shared OS lock on `dir/.munio.lock`.
    #[cfg(test)]
    pub(crate) fn acquire(dir: &Path) -> Result<Self, LocalStoreError> {
        test_create_dir_all_owner_only(dir)?;
        let dir_id = capture_dir_identity(dir)?;
        Self::acquire_in_existing_dir(dir, &dir_id)
    }

    /// Acquire a non-blocking shared OS lock on `.munio.lock` inside an existing directory
    /// pinned by `dir_id`.
    ///
    /// On Unix, `.munio.lock` is created (`0o600`) or opened relative to the pinned directory
    /// descriptor with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, validated as a single-link regular
    /// file owned by the effective user with owner-only permissions (`(mode & 0o077) == 0`), and
    /// re-verified after locking to match the directory entry's `(dev, ino)`. If `.munio.lock`
    /// is replaced concurrently during acquisition, acquisition unlocks and retries a bounded
    /// number of times before returning [`LocalStoreError::LockContended`].
    ///
    /// Pre-existing ancestor directories are assumed to be trusted; pinning protects identity
    /// continuity within this handle's lifetime rather than preventing ancestor replacement across
    /// reopens by a principal with permission to modify an ancestor.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::LockContended`] if an exclusive writer holds the lock or if
    /// `.munio.lock` is repeatedly replaced during acquisition,
    /// [`LocalStoreError::InvalidInput`] if `.munio.lock` is not a single-link regular file,
    /// [`LocalStoreError::PermissionDenied`] if `.munio.lock` fails owner-only custody validation,
    /// or [`LocalStoreError::Io`] on other filesystem failures.
    pub(crate) fn acquire_in_existing_dir(
        dir: &Path,
        dir_id: &DirIdentity,
    ) -> Result<Self, LocalStoreError> {
        let file = acquire_lock_in_existing_dir(dir, dir_id, false, true)?;
        Ok(Self { file })
    }

    /// Acquire a non-blocking shared OS lock on an already-existing `.munio.lock` file inside
    /// `dir_id` opened strictly read-only without creating `.munio.lock` when absent.
    pub(crate) fn acquire_existing_in_dir(
        dir: &Path,
        dir_id: &DirIdentity,
    ) -> Result<Self, LocalStoreError> {
        let file = acquire_lock_in_existing_dir(dir, dir_id, false, false)?;
        Ok(Self { file })
    }
}

impl Drop for SharedDirLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

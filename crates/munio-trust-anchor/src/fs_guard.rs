//! Descriptor-anchored filesystem security primitives for isolated freshness-anchor storage
//! and approver metadata files.
//!
//! Enforces:
//! - Fail-closed platform support: isolated freshness-anchor storage requires Unix
//!   descriptor-anchored primitives (`openat`, `mkdirat`, `statat`, `renameat`, `unlinkat`,
//!   `fstat`, `fsync`, `geteuid`) and returns [`TrustAnchorError::UnsupportedPlatform`] on
//!   non-Unix targets.
//! - Ancestor directory walk from `/` validating owner and permissions at every step, refusing
//!   non-root symlinks in ancestor paths, refusing any symlink at the target directory itself,
//!   and refusing nesting inside any directory containing `.munio-store-kind`.
//! - Descriptor-pinned child operations (`TrustedDirHandle`) eliminating path-based TOCTOU
//!   substitution across directory markers, lock files, tenant logs, temp files, and approver
//!   configuration files.
//! - Owner-only creation modes (`0o700` for directories, `0o600` for files) without ever calling
//!   `chmod(2)`, plus bounded file reads that never allocate unbounded memory.

#[cfg(all(test, unix))]
use std::fs::DirBuilder;
use std::fs::File;
#[cfg(all(test, unix))]
use std::fs::OpenOptions;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::error::TrustAnchorError;

/// Owner-only creation mode for isolated anchor directories (`rwx------`).
pub const RESTRICTED_DIR_MODE: u32 = 0o700;

/// Owner-only creation mode for isolated anchor and approver files (`rw-------`).
pub const RESTRICTED_FILE_MODE: u32 = 0o600;

/// Permission bits forbidden on ancestor directories (group-write and world-write).
pub const FORBIDDEN_WRITE_MASK: u32 = 0o022;

/// Permission bits forbidden on isolated leaf custody directories (any group or other read, write,
/// or execute permission).
pub const FORBIDDEN_DIR_GROUP_OTHER_MASK: u32 = 0o077;

/// Permission bits forbidden on isolated regular custody files (any group or other read, write,
/// or execute permission).
pub const FORBIDDEN_FILE_GROUP_OTHER_MASK: u32 = 0o077;

/// Unix sticky bit (`S_ISVTX`), permitted on root-owned shared ancestor directories such as
/// `/tmp` or `/var/tmp`.
pub const UNIX_STICKY_BIT: u32 = 0o1000;

/// Management-plane store marker file name that must never appear inside an anchor directory or
/// any of its ancestor directories.
pub use munio_contracts::ids::MANAGEMENT_STORE_KIND_FILE;

/// Isolated freshness-anchor directory marker file name.
pub use munio_contracts::ids::TRUST_ANCHOR_KIND_FILE;

/// Isolated out-of-domain high-water store directory marker file name.
pub const HIGH_WATER_KIND_FILE: &str = ".munio-highwater-kind";

/// Temporary file prefix written during atomic anchor updates and swept on lock acquisition.
pub const ANCHOR_TEMP_FILE_PREFIX: &str = ".anchor-tmp-";

/// Maximum root-owned symlink hops followed while resolving ancestor directories.
#[cfg(unix)]
const MAX_ANCESTOR_SYMLINK_DEPTH: usize = 16;

/// Maximum attempts to allocate a unique temporary file name during an atomic write.
#[cfg(unix)]
const MAX_TEMP_CREATE_ATTEMPTS: usize = 128;

#[cfg(unix)]
static TEMP_FILE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(unix)]
const OPEN_DIR_FOLLOW_FLAGS: rustix::fs::OFlags = rustix::fs::OFlags::RDONLY
    .union(rustix::fs::OFlags::DIRECTORY)
    .union(rustix::fs::OFlags::CLOEXEC);

#[cfg(unix)]
const OPEN_DIR_NOFOLLOW_FLAGS: rustix::fs::OFlags =
    OPEN_DIR_FOLLOW_FLAGS.union(rustix::fs::OFlags::NOFOLLOW);

#[cfg(unix)]
const OPEN_FILE_RO_FLAGS: rustix::fs::OFlags = rustix::fs::OFlags::RDONLY
    .union(rustix::fs::OFlags::NOFOLLOW)
    .union(rustix::fs::OFlags::NONBLOCK)
    .union(rustix::fs::OFlags::CLOEXEC);

#[cfg(unix)]
const OPEN_FILE_RW_FLAGS: rustix::fs::OFlags = rustix::fs::OFlags::RDWR
    .union(rustix::fs::OFlags::NOFOLLOW)
    .union(rustix::fs::OFlags::NONBLOCK)
    .union(rustix::fs::OFlags::CLOEXEC);

#[cfg(unix)]
const CREATE_NEW_FILE_RW_FLAGS: rustix::fs::OFlags = OPEN_FILE_RW_FLAGS
    .union(rustix::fs::OFlags::CREATE)
    .union(rustix::fs::OFlags::EXCL);

#[cfg(unix)]
const OWNER_RW_FILE_MODE: rustix::fs::Mode = rustix::fs::Mode::RUSR.union(rustix::fs::Mode::WUSR);

#[cfg(all(test, unix))]
pub(crate) mod fault_injection {
    use std::cell::RefCell;

    use crate::error::TrustAnchorError;

    #[derive(Default)]
    struct State {
        fail_dir_syncs_remaining: usize,
        fail_dir_sync_after: Option<usize>,
        fail_temp_syncs_remaining: usize,
        dir_sync_successes: usize,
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

    pub(crate) fn reset_counts() {
        STATE.with(|cell| {
            cell.borrow_mut().dir_sync_successes = 0;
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

    pub(crate) fn fail_next_temp_syncs(count: usize) {
        STATE.with(|cell| {
            cell.borrow_mut().fail_temp_syncs_remaining = count;
        });
    }

    pub(crate) fn dir_sync_successes() -> usize {
        STATE.with(|cell| cell.borrow().dir_sync_successes)
    }

    pub(crate) fn maybe_fail_dir_sync() -> Result<(), TrustAnchorError> {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if let Some(skip) = st.fail_dir_sync_after {
                if skip == 0 {
                    st.fail_dir_sync_after = None;
                    return Err(TrustAnchorError::Io(String::from(
                        "injected delayed directory sync EIO",
                    )));
                }
                st.fail_dir_sync_after = Some(skip - 1);
            }
            if st.fail_dir_syncs_remaining > 0 {
                st.fail_dir_syncs_remaining -= 1;
                return Err(TrustAnchorError::Io(String::from(
                    "injected directory sync EIO",
                )));
            }
            Ok(())
        })
    }

    pub(crate) fn record_dir_sync_success() {
        STATE.with(|cell| {
            cell.borrow_mut().dir_sync_successes += 1;
        });
    }

    pub(crate) fn maybe_fail_temp_sync() -> Result<(), TrustAnchorError> {
        STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if st.fail_temp_syncs_remaining > 0 {
                st.fail_temp_syncs_remaining -= 1;
                return Err(TrustAnchorError::Io(String::from(
                    "injected temp file sync EIO",
                )));
            }
            Ok(())
        })
    }
}

#[cfg(unix)]
const UNSUPPORTED_PLATFORM_MSG: &str = "descriptor-anchored Unix filesystem isolation is required";
#[cfg(not(unix))]
const UNSUPPORTED_PLATFORM_MSG: &str =
    "descriptor-anchored Unix filesystem isolation is required; non-Unix hosts are unsupported";

/// Fail closed on platforms that lack descriptor-anchored Unix filesystem isolation primitives.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`] on non-Unix targets.
pub const fn ensure_supported_platform() -> Result<(), TrustAnchorError> {
    #[cfg(unix)]
    {
        let _ = UNSUPPORTED_PLATFORM_MSG;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        Err(TrustAnchorError::UnsupportedPlatform(
            UNSUPPORTED_PLATFORM_MSG,
        ))
    }
}

fn io_err(err: std::io::Error) -> TrustAnchorError {
    TrustAnchorError::Io(err.to_string())
}

#[cfg(unix)]
fn errno_to_io_err(err: rustix::io::Errno) -> TrustAnchorError {
    TrustAnchorError::Io(std::io::Error::from(err).to_string())
}

/// Read up to `limit` bytes from `file`, failing closed with `overflow_err` if more than `limit`
/// bytes are available without allocating unbounded memory.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `limit == u64::MAX`, `overflow_err` if the file
/// contains strictly more than `limit` bytes, or [`TrustAnchorError::Io`] on underlying read
/// failure.
pub fn read_file_bounded(
    file: &mut File,
    limit: u64,
    overflow_err: TrustAnchorError,
) -> Result<Vec<u8>, TrustAnchorError> {
    if limit == u64::MAX {
        return Err(TrustAnchorError::InvalidInput(
            "bounded read limit must be less than u64::MAX",
        ));
    }
    let mut buf = Vec::new();
    file.by_ref()
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    let observed = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if observed > limit {
        return Err(overflow_err);
    }
    Ok(buf)
}

/// Validate that a Unix leaf custody directory (anchor root, high-water root, or `tenants/`) has
/// strictly owner-only permissions (`mode & 0o077 == 0`, no group or other read, write, or execute
/// access) and is owned by `effective_uid`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::CorruptLog`] when permissions or ownership violate custody
/// invariants.
pub const fn validate_unix_custody_dir_mode_and_owner(
    mode: u32,
    owner_uid: u32,
    effective_uid: u32,
) -> Result<(), TrustAnchorError> {
    if mode & FORBIDDEN_DIR_GROUP_OTHER_MASK != 0 {
        return Err(TrustAnchorError::CorruptLog(
            "anchor directory must have owner-only permissions (no group or other access)",
        ));
    }
    if owner_uid != effective_uid {
        return Err(TrustAnchorError::CorruptLog(
            "anchor directory must be owned by effective uid",
        ));
    }
    Ok(())
}

/// Validate that a Unix regular custody file has strictly owner-only permissions
/// (`mode & 0o077 == 0`, no group or other access), is owned by `effective_uid`, and has link
/// count `nlink == 1` (rejecting hard-linked aliases that could enable out-of-band modification or
/// retention).
///
/// # Errors
///
/// Returns [`TrustAnchorError::CorruptLog`] when permissions, ownership, or link count violate
/// custody invariants.
pub const fn validate_unix_custody_file_metadata(
    mode: u32,
    owner_uid: u32,
    effective_uid: u32,
    nlink: u64,
) -> Result<(), TrustAnchorError> {
    if mode & FORBIDDEN_FILE_GROUP_OTHER_MASK != 0 {
        return Err(TrustAnchorError::CorruptLog(
            "anchor file must have owner-only permissions (no group or other access)",
        ));
    }
    if owner_uid != effective_uid {
        return Err(TrustAnchorError::CorruptLog(
            "anchor file must be owned by effective uid",
        ));
    }
    if nlink == 0 {
        return Err(TrustAnchorError::CorruptLog(
            "anchor file unlinked during open",
        ));
    }
    if nlink > 1 {
        return Err(TrustAnchorError::CorruptLog(
            "hard-linked file refused inside anchor directory",
        ));
    }
    Ok(())
}

/// Validate that a Unix ancestor directory along an anchor path cannot be manipulated by an
/// unprivileged third party.
///
/// Accepts:
/// - directories owned by `effective_uid` without group- or world-write bits (`mode & 0o022 == 0`),
/// - root-owned directories (`uid == 0`) that are either non-group/world-writable or carry the
///   sticky bit (`mode & 0o1000 != 0`, e.g. `/tmp` or `/var/tmp`).
///
/// # Errors
///
/// Returns [`TrustAnchorError::CorruptLog`] if the ancestor directory is unsafe.
pub const fn validate_unix_ancestor_mode_and_owner(
    mode: u32,
    owner_uid: u32,
    effective_uid: u32,
) -> Result<(), TrustAnchorError> {
    let safe_self = owner_uid == effective_uid && (mode & FORBIDDEN_WRITE_MASK) == 0;
    let safe_root =
        owner_uid == 0 && ((mode & FORBIDDEN_WRITE_MASK) == 0 || (mode & UNIX_STICKY_BIT) != 0);
    if safe_self || safe_root {
        Ok(())
    } else {
        Err(TrustAnchorError::CorruptLog(
            "anchor ancestor directory has unsafe owner or permissions",
        ))
    }
}

/// Compare Unix `(st_dev, st_ino)` pairs captured from descriptor and directory-entry metadata.
#[must_use]
pub const fn same_unix_file_identity(
    lmeta_dev: u64,
    meta_dev: u64,
    lmeta_ino: u64,
    meta_ino: u64,
) -> bool {
    lmeta_dev == meta_dev && lmeta_ino == meta_ino
}

/// Validate post-open regular-file identity invariants.
///
/// # Errors
///
/// Returns [`TrustAnchorError::CorruptLog`] if the opened handle is not a regular file or its
/// identity changed during open.
pub const fn verify_opened_file_identity(
    is_file: bool,
    lmeta_is_symlink: bool,
    same_dev_ino: bool,
) -> Result<(), TrustAnchorError> {
    if !is_file {
        return Err(TrustAnchorError::CorruptLog(
            "opened anchor file is not a regular file",
        ));
    }
    if lmeta_is_symlink || !same_dev_ino {
        return Err(TrustAnchorError::CorruptLog(
            "anchor file identity changed during open",
        ));
    }
    Ok(())
}

/// Validate that `name` is a single safe child filename within an anchored directory (no path
/// separators, NUL bytes, empty string, `.`, or `..`).
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] on any invalid child name.
pub fn validate_child_name(name: &str) -> Result<(), TrustAnchorError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(TrustAnchorError::InvalidInput(
            "anchor child filename must be a single path component",
        ));
    }
    Ok(())
}

/// Return `true` when `name` matches the `.anchor-tmp-<pid>-<seq>` temporary file grammar.
#[must_use]
pub fn is_anchor_temp_filename(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(ANCHOR_TEMP_FILE_PREFIX) else {
        return false;
    };
    let mut parts = rest.split('-');
    let (Some(pid), Some(seq), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !pid.is_empty()
        && !seq.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && seq.bytes().all(|b| b.is_ascii_digit())
}

/// Return the current process's effective UID on Unix directly via `geteuid(2)` (zero `unsafe`
/// in this crate, zero subprocesses, zero `/proc` reads).
///
/// # Errors
///
/// Always returns `Ok(euid)` on Unix, and [`TrustAnchorError::UnsupportedPlatform`] on non-Unix
/// targets.
pub fn current_effective_uid() -> Result<u32, TrustAnchorError> {
    #[cfg(unix)]
    {
        Ok(rustix::process::geteuid().as_raw())
    }
    #[cfg(not(unix))]
    {
        Err(TrustAnchorError::UnsupportedPlatform(
            UNSUPPORTED_PLATFORM_MSG,
        ))
    }
}

/// Metadata snapshot of a child entry captured via `statat(..., SYMLINK_NOFOLLOW)` or `fstat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildStat {
    /// Device identifier (`st_dev`).
    pub dev: u64,
    /// Inode identifier (`st_ino`).
    pub ino: u64,
    /// Raw Unix mode bits (`st_mode`).
    pub mode: u32,
    /// Owner UID (`st_uid`).
    pub uid: u32,
    /// Hard-link count (`st_nlink`).
    pub nlink: u64,
    /// Byte length (`st_size`).
    pub size: u64,
    /// Last modification timestamp seconds (`st_mtime`).
    pub mtime_sec: i64,
    /// Last modification timestamp nanoseconds (`st_mtime_nsec`).
    pub mtime_nsec: i64,
    /// Last status-change timestamp seconds (`st_ctime`).
    pub ctime_sec: i64,
    /// Last status-change timestamp nanoseconds (`st_ctime_nsec`).
    pub ctime_nsec: i64,
    /// Whether the entry is a regular file.
    pub is_file: bool,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// Whether the entry is a symbolic link.
    pub is_symlink: bool,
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
trait UnixDevToU64 {
    fn into_dev_u64(self) -> u64;
}

#[cfg(unix)]
impl UnixDevToU64 for u32 {
    fn into_dev_u64(self) -> u64 {
        u64::from(self)
    }
}

#[cfg(unix)]
impl UnixDevToU64 for u64 {
    fn into_dev_u64(self) -> u64 {
        self
    }
}

#[cfg(unix)]
impl UnixDevToU64 for i32 {
    fn into_dev_u64(self) -> u64 {
        u64::from(self.cast_unsigned())
    }
}

#[cfg(unix)]
impl UnixDevToU64 for i64 {
    fn into_dev_u64(self) -> u64 {
        self.cast_unsigned()
    }
}

#[cfg(unix)]
fn stat_mode_u32(st: &rustix::fs::Stat) -> u32 {
    widen_to_u32(st.st_mode)
}

#[cfg(unix)]
fn stat_dev_u64(st: &rustix::fs::Stat) -> u64 {
    st.st_dev.into_dev_u64()
}

#[cfg(unix)]
fn stat_nlink_u64(st: &rustix::fs::Stat) -> u64 {
    widen_to_u64(st.st_nlink)
}

#[cfg(unix)]
fn stat_to_child_stat(st: &rustix::fs::Stat) -> ChildStat {
    let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
    ChildStat {
        dev: stat_dev_u64(st),
        ino: st.st_ino,
        mode: stat_mode_u32(st),
        uid: st.st_uid,
        nlink: stat_nlink_u64(st),
        size: u64::try_from(st.st_size).unwrap_or(0),
        mtime_sec: st.st_mtime,
        mtime_nsec: st.st_mtime_nsec,
        ctime_sec: st.st_ctime,
        ctime_nsec: st.st_ctime_nsec,
        is_file: ft == rustix::fs::FileType::RegularFile,
        is_dir: ft == rustix::fs::FileType::Directory,
        is_symlink: ft == rustix::fs::FileType::Symlink,
    }
}

#[cfg(unix)]
const ANCHOR_FORBIDDEN_MARKERS: &[(&str, &str)] = &[
    (
        MANAGEMENT_STORE_KIND_FILE,
        "anchor directory must not reside inside a management-plane store",
    ),
    (
        HIGH_WATER_KIND_FILE,
        "anchor directory must not reside inside a high-water store",
    ),
];

#[cfg(unix)]
const HIGH_WATER_FORBIDDEN_MARKERS: &[(&str, &str)] = &[
    (
        MANAGEMENT_STORE_KIND_FILE,
        "high-water store must not reside inside a management-plane store",
    ),
    (
        TRUST_ANCHOR_KIND_FILE,
        "high-water store must not reside inside an anchor directory",
    ),
];

#[cfg(unix)]
fn ensure_no_forbidden_markers(
    fd: &std::os::fd::OwnedFd,
    forbidden_markers: &[(&str, &'static str)],
) -> Result<(), TrustAnchorError> {
    for &(marker, err_msg) in forbidden_markers {
        match rustix::fs::statat(fd, marker, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err(TrustAnchorError::CorruptLog(err_msg)),
            Err(rustix::io::Errno::NOENT) => {}
            Err(err) => return Err(errno_to_io_err(err)),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn map_open_file_errno(err: rustix::io::Errno) -> TrustAnchorError {
    match err {
        rustix::io::Errno::LOOP | rustix::io::Errno::MLINK => {
            TrustAnchorError::CorruptLog("symlink refused inside anchor directory")
        }
        rustix::io::Errno::ISDIR => {
            TrustAnchorError::CorruptLog("expected regular file inside anchor store")
        }
        other => errno_to_io_err(other),
    }
}

#[cfg(unix)]
fn verify_opened_dir_fd(
    fd: &std::os::fd::OwnedFd,
    euid: u32,
    is_ancestor: bool,
    forbidden_markers: &[(&str, &'static str)],
) -> Result<ChildStat, TrustAnchorError> {
    let st = rustix::fs::fstat(fd).map_err(errno_to_io_err)?;
    let c = stat_to_child_stat(&st);
    if is_ancestor {
        validate_unix_ancestor_mode_and_owner(c.mode, c.uid, euid)?;
    } else {
        validate_unix_custody_dir_mode_and_owner(c.mode, c.uid, euid)?;
    }
    ensure_no_forbidden_markers(fd, forbidden_markers)?;
    Ok(c)
}

#[cfg(unix)]
fn open_root_ancestor(
    euid: u32,
    forbidden_markers: &[(&str, &'static str)],
) -> Result<std::os::fd::OwnedFd, TrustAnchorError> {
    let root_fd = rustix::fs::openat(
        rustix::fs::CWD,
        "/",
        OPEN_DIR_FOLLOW_FLAGS,
        rustix::fs::Mode::empty(),
    )
    .map_err(errno_to_io_err)?;
    let _ = verify_opened_dir_fd(&root_fd, euid, true, forbidden_markers)?;
    Ok(root_fd)
}

#[cfg(unix)]
fn pop_ancestor_if_below_root<T>(stack: &mut Vec<T>) {
    if stack.len() > 1 {
        let _ = stack.pop();
    }
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum WalkToken {
    Normal(std::ffi::OsString),
    ParentFromRootSymlink,
}

#[cfg(unix)]
fn expand_symlink_target_tokens(
    target_path: &Path,
    symlink_hops: &mut usize,
) -> Result<(bool, Vec<WalkToken>), TrustAnchorError> {
    use std::path::Component;

    *symlink_hops = symlink_hops.saturating_add(1);
    if *symlink_hops > MAX_ANCESTOR_SYMLINK_DEPTH {
        return Err(TrustAnchorError::CorruptLog(
            "symlink depth exceeded in anchor ancestor path",
        ));
    }
    let mut target_tokens = Vec::new();
    let is_abs = target_path.is_absolute();
    for tcomp in target_path.components() {
        match tcomp {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::Normal(p) => {
                target_tokens.push(WalkToken::Normal(p.to_os_string()));
            }
            Component::ParentDir => {
                target_tokens.push(WalkToken::ParentFromRootSymlink);
            }
        }
    }
    Ok((is_abs, target_tokens))
}

#[cfg(unix)]
fn verify_post_rename_stat(
    committed_stat: ChildStat,
    after: Result<Option<ChildStat>, TrustAnchorError>,
) -> Result<(), TrustAnchorError> {
    match after {
        Ok(Some(stat))
            if stat.is_file
                && !stat.is_symlink
                && same_unix_file_identity(
                    committed_stat.dev,
                    stat.dev,
                    committed_stat.ino,
                    stat.ino,
                ) =>
        {
            Ok(())
        }
        Ok(_) => Err(TrustAnchorError::PostCommitSyncFailed(String::from(
            "committed target inode mismatch after rename",
        ))),
        Err(err) => Err(TrustAnchorError::PostCommitSyncFailed(err.to_string())),
    }
}

#[cfg(unix)]
fn resolve_parent_dir_fd(
    path: &Path,
    euid: u32,
    create_missing: bool,
    forbidden_markers: &[(&str, &'static str)],
) -> Result<Option<(std::os::fd::OwnedFd, std::ffi::OsString, PathBuf)>, TrustAnchorError> {
    use std::collections::VecDeque;
    use std::path::Component;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_err(io_err)?.join(path)
    };

    let mut components: Vec<std::ffi::OsString> = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => components.push(part.to_os_string()),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(TrustAnchorError::InvalidInput(
                    "parent directory traversal (..) is forbidden in anchor paths",
                ));
            }
        }
    }

    let Some(leaf) = components.pop() else {
        return Err(TrustAnchorError::InvalidInput(
            "anchor directory cannot be filesystem root",
        ));
    };

    let mut stack: Vec<std::os::fd::OwnedFd> = vec![open_root_ancestor(euid, forbidden_markers)?];
    let mut queue: VecDeque<WalkToken> = components.into_iter().map(WalkToken::Normal).collect();
    let mut symlink_hops: usize = 0;

    while let Some(token) = queue.pop_front() {
        match token {
            WalkToken::ParentFromRootSymlink => {
                pop_ancestor_if_below_root(&mut stack);
            }
            WalkToken::Normal(part) => {
                let Some(cur_fd) = stack.last() else {
                    return Err(TrustAnchorError::CorruptLog(
                        "ancestor directory stack unexpectedly empty",
                    ));
                };
                match rustix::fs::openat(
                    cur_fd,
                    part.as_os_str(),
                    OPEN_DIR_NOFOLLOW_FLAGS,
                    rustix::fs::Mode::empty(),
                ) {
                    Ok(next_fd) => {
                        let _ = verify_opened_dir_fd(&next_fd, euid, true, forbidden_markers)?;
                        stack.push(next_fd);
                    }
                    Err(rustix::io::Errno::NOENT) if !create_missing => {
                        return Ok(None);
                    }
                    Err(rustix::io::Errno::NOENT) => {
                        match rustix::fs::mkdirat(cur_fd, part.as_os_str(), rustix::fs::Mode::RWXU)
                        {
                            // Flush parent directory metadata via POSIX `fsync(2)` (see
                            // `TrustedDirHandle::sync` for Apple `F_FULLFSYNC` write-cache
                            // semantics).
                            Ok(()) => rustix::fs::fsync(cur_fd).map_err(errno_to_io_err)?,
                            Err(rustix::io::Errno::EXIST) => {}
                            Err(err) => return Err(errno_to_io_err(err)),
                        }
                        let next_fd = rustix::fs::openat(
                            cur_fd,
                            part.as_os_str(),
                            OPEN_DIR_NOFOLLOW_FLAGS,
                            rustix::fs::Mode::empty(),
                        )
                        .map_err(errno_to_io_err)?;
                        let _ = verify_opened_dir_fd(&next_fd, euid, false, forbidden_markers)?;
                        stack.push(next_fd);
                    }
                    Err(
                        rustix::io::Errno::LOOP
                        | rustix::io::Errno::NOTDIR
                        | rustix::io::Errno::MLINK,
                    ) => {
                        let lst = rustix::fs::statat(
                            cur_fd,
                            part.as_os_str(),
                            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                        )
                        .map_err(errno_to_io_err)?;
                        let lc = stat_to_child_stat(&lst);
                        if !lc.is_symlink {
                            return Err(TrustAnchorError::CorruptLog(
                                "expected directory inside anchor store",
                            ));
                        }
                        if lc.uid != 0 {
                            return Err(TrustAnchorError::CorruptLog(
                                "non-root symlink refused in anchor ancestor path",
                            ));
                        }
                        let target_cstr =
                            rustix::fs::readlinkat(cur_fd, part.as_os_str(), Vec::new())
                                .map_err(errno_to_io_err)?;
                        use std::os::unix::ffi::OsStrExt as _;
                        let target_path =
                            Path::new(std::ffi::OsStr::from_bytes(target_cstr.as_bytes()));
                        let (is_abs, target_tokens) =
                            expand_symlink_target_tokens(target_path, &mut symlink_hops)?;
                        if is_abs {
                            stack.truncate(1);
                        }
                        for tok in target_tokens.into_iter().rev() {
                            queue.push_front(tok);
                        }
                    }
                    Err(err) => return Err(errno_to_io_err(err)),
                }
            }
        }
    }

    let parent_fd = stack.pop().ok_or(TrustAnchorError::CorruptLog(
        "ancestor directory stack unexpectedly empty",
    ))?;
    Ok(Some((parent_fd, leaf, abs)))
}

#[cfg(unix)]
fn open_verified_dir_at(
    parent_fd: std::os::fd::OwnedFd,
    leaf: std::ffi::OsString,
    abs_path: PathBuf,
    euid: u32,
    forbidden_markers: &'static [(&'static str, &'static str)],
) -> Result<Option<TrustedDirHandle>, TrustAnchorError> {
    match rustix::fs::openat(
        &parent_fd,
        leaf.as_os_str(),
        OPEN_DIR_NOFOLLOW_FLAGS,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => {
            let c = verify_opened_dir_fd(&fd, euid, false, forbidden_markers)?;
            Ok(Some(TrustedDirHandle {
                fd,
                parent_fd,
                leaf_name: leaf,
                dev: c.dev,
                ino: c.ino,
                forbidden_markers,
                path: abs_path,
            }))
        }
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR | rustix::io::Errno::MLINK) => {
            let lst = rustix::fs::statat(
                &parent_fd,
                leaf.as_os_str(),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(errno_to_io_err)?;
            let lc = stat_to_child_stat(&lst);
            if lc.is_symlink {
                Err(TrustAnchorError::CorruptLog(
                    "symlink refused inside anchor directory",
                ))
            } else {
                Err(TrustAnchorError::CorruptLog(
                    "expected directory inside anchor store",
                ))
            }
        }
        Err(err) => Err(errno_to_io_err(err)),
    }
}

/// Descriptor-anchored handle to a verified, owner-isolated anchor directory.
///
/// All child directory, file, lock, rename, unlink, and fsync operations execute relative to the
/// pinned directory descriptor (`openat` / `mkdirat` / `statat` / `renameat` / `unlinkat`),
/// preventing path-based TOCTOU redirection after validation.
///
/// On Unix, the handle also retains the validated parent directory descriptor and leaf name so
/// [`Self::verify_self`] can detect unlinking as well as rename-and-replace displacement of the
/// pinned directory entry.
pub struct TrustedDirHandle {
    #[cfg(unix)]
    fd: std::os::fd::OwnedFd,
    #[cfg(unix)]
    parent_fd: std::os::fd::OwnedFd,
    #[cfg(unix)]
    leaf_name: std::ffi::OsString,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    forbidden_markers: &'static [(&'static str, &'static str)],
    path: PathBuf,
}

impl std::fmt::Debug for TrustedDirHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(unix)]
        {
            f.debug_struct("TrustedDirHandle")
                .field("path", &self.path)
                .field("dev", &self.dev)
                .field("ino", &self.ino)
                .finish()
        }
        #[cfg(not(unix))]
        {
            f.debug_struct("TrustedDirHandle")
                .field("path", &self.path)
                .finish()
        }
    }
}

impl TrustedDirHandle {
    /// Open an existing directory after validating every ancestor component and enforcing strict
    /// owner-only permissions (`mode & 0o022 == 0`, `uid == euid`), no symlink at the target, and
    /// no `.munio-store-kind` marker in any ancestor or the target itself.
    ///
    /// Returns `Ok(None)` if the directory (or an ancestor) does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::UnsupportedPlatform`] on non-Unix hosts,
    /// [`TrustAnchorError::CorruptLog`] on security violations, or [`TrustAnchorError::Io`] on OS
    /// errors.
    pub fn open_existing_optional(path: &Path) -> Result<Option<Self>, TrustAnchorError> {
        #[cfg(unix)]
        {
            Self::open_existing_optional_with_markers(path, ANCHOR_FORBIDDEN_MARKERS)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    pub(crate) fn open_existing_optional_for_high_water(
        path: &Path,
    ) -> Result<Option<Self>, TrustAnchorError> {
        #[cfg(unix)]
        {
            Self::open_existing_optional_with_markers(path, HIGH_WATER_FORBIDDEN_MARKERS)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    #[cfg(unix)]
    fn open_existing_optional_with_markers(
        path: &Path,
        forbidden_markers: &'static [(&'static str, &'static str)],
    ) -> Result<Option<Self>, TrustAnchorError> {
        ensure_supported_platform()?;
        let euid = current_effective_uid()?;
        let Some((parent_fd, leaf, abs_path)) =
            resolve_parent_dir_fd(path, euid, false, forbidden_markers)?
        else {
            return Ok(None);
        };
        open_verified_dir_at(parent_fd, leaf, abs_path, euid, forbidden_markers)
    }

    /// Open an existing directory, failing closed if it does not exist or violates any security
    /// invariant.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on missing directory, unsupported platform, security
    /// violation, or IO error.
    pub fn open_existing(path: &Path) -> Result<Self, TrustAnchorError> {
        Self::open_existing_optional(path)?.ok_or(TrustAnchorError::CorruptLog(
            "anchor directory does not exist",
        ))
    }

    /// Open `path` or create it (along with any missing intermediate directories) with owner-only
    /// mode `0o700` inside its validated nearest existing ancestor, syncing each parent directory
    /// on creation.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on unsupported platform, ancestor security violation, target
    /// symlink/permission violation, or IO error.
    pub fn open_or_create_dir_all(path: &Path) -> Result<Self, TrustAnchorError> {
        #[cfg(unix)]
        {
            Self::open_or_create_inner(path, true, ANCHOR_FORBIDDEN_MARKERS)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    pub(crate) fn open_or_create_dir_all_for_high_water(
        path: &Path,
    ) -> Result<Self, TrustAnchorError> {
        #[cfg(unix)]
        {
            Self::open_or_create_inner(path, true, HIGH_WATER_FORBIDDEN_MARKERS)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Open `path` or create it with owner-only mode `0o700` inside its validated parent directory,
    /// syncing the parent on creation.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on unsupported platform, ancestor security violation, target
    /// symlink/permission violation, or IO error.
    pub fn open_or_create_dir(path: &Path) -> Result<Self, TrustAnchorError> {
        #[cfg(unix)]
        {
            Self::open_or_create_inner(path, false, ANCHOR_FORBIDDEN_MARKERS)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    #[cfg(unix)]
    fn open_or_create_inner(
        path: &Path,
        create_missing_parents: bool,
        forbidden_markers: &'static [(&'static str, &'static str)],
    ) -> Result<Self, TrustAnchorError> {
        ensure_supported_platform()?;
        let euid = current_effective_uid()?;
        let Some((parent_fd, leaf, abs_path)) =
            resolve_parent_dir_fd(path, euid, create_missing_parents, forbidden_markers)?
        else {
            return Err(TrustAnchorError::CorruptLog(
                "anchor directory does not exist",
            ));
        };
        match rustix::fs::mkdirat(&parent_fd, leaf.as_os_str(), rustix::fs::Mode::RWXU) {
            Ok(()) => {
                // Flush parent directory metadata via POSIX `fsync(2)` (see
                // `TrustedDirHandle::sync` for Apple `F_FULLFSYNC` write-cache semantics).
                rustix::fs::fsync(&parent_fd).map_err(errno_to_io_err)?;
            }
            Err(rustix::io::Errno::EXIST) => {}
            Err(err) => return Err(errno_to_io_err(err)),
        }
        open_verified_dir_at(parent_fd, leaf, abs_path, euid, forbidden_markers)?.ok_or(
            TrustAnchorError::CorruptLog("expected directory inside anchor store"),
        )
    }

    /// Return the pinned `(st_dev, st_ino)` identity of this directory handle.
    #[must_use]
    pub const fn dev_ino(&self) -> (u64, u64) {
        #[cfg(unix)]
        {
            (self.dev, self.ino)
        }
        #[cfg(not(unix))]
        {
            (0, 0)
        }
    }

    /// Return the normalized path associated with this handle (for display/error context only).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Re-verify that the pinned descriptor still matches its `(dev, ino)`, strict mode/owner,
    /// remains linked (`nlink > 0`), still resolves at `(parent_fd, leaf_name)` without following
    /// symlinks, and contains no forbidden store-domain markers.
    ///
    /// Checking both `fstat(&self.fd)` and no-follow `statat(&self.parent_fd, &self.leaf_name)`
    /// catches unlinking as well as rename-and-replace displacement where a second authority could
    /// otherwise open and lock a newly created replacement directory at the same pathname.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on security violation, unlink/displacement, or IO error.
    pub fn verify_self(&self) -> Result<(), TrustAnchorError> {
        ensure_supported_platform()?;
        #[cfg(unix)]
        {
            let euid = current_effective_uid()?;
            let st = rustix::fs::fstat(&self.fd).map_err(errno_to_io_err)?;
            let c = stat_to_child_stat(&st);
            if !same_unix_file_identity(self.dev, c.dev, self.ino, c.ino) {
                return Err(TrustAnchorError::CorruptLog(
                    "anchor directory descriptor identity changed",
                ));
            }
            if c.nlink == 0 {
                return Err(TrustAnchorError::CorruptLog(
                    "anchor directory has been unlinked",
                ));
            }
            validate_unix_custody_dir_mode_and_owner(c.mode, c.uid, euid)?;

            let parent_st = rustix::fs::fstat(&self.parent_fd).map_err(errno_to_io_err)?;
            let parent_c = stat_to_child_stat(&parent_st);
            if parent_c.nlink == 0 {
                return Err(TrustAnchorError::CorruptLog(
                    "anchor parent directory has been unlinked",
                ));
            }
            let entry_st = match rustix::fs::statat(
                &self.parent_fd,
                self.leaf_name.as_os_str(),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Ok(entry_st) => entry_st,
                Err(rustix::io::Errno::NOENT) => {
                    return Err(TrustAnchorError::CorruptLog(
                        "anchor directory pathname no longer resolves to pinned directory",
                    ));
                }
                Err(err) => return Err(errno_to_io_err(err)),
            };
            let lc = stat_to_child_stat(&entry_st);
            // Because `statat` uses `SYMLINK_NOFOLLOW`, `!lc.is_dir` rejects symlinks as well
            // as regular files and all other non-directory file types.
            if !lc.is_dir || !same_unix_file_identity(self.dev, lc.dev, self.ino, lc.ino) {
                return Err(TrustAnchorError::CorruptLog(
                    "anchor directory pathname no longer resolves to pinned directory",
                ));
            }

            ensure_no_forbidden_markers(&self.fd, self.forbidden_markers)
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Flush directory metadata to storage via POSIX `fsync(2)` on the pinned descriptor.
    ///
    /// # Durability guarantee and platform notes
    ///
    /// - On Linux and POSIX filesystems that honor write barriers on `fsync(2)`, this flushes
    ///   directory entry updates (creates, renames, unlinks) to durable storage.
    /// - On Apple targets (macOS/iOS), POSIX `fsync(2)` transfers kernel-buffered metadata to the
    ///   storage device but does not issue `fcntl(F_FULLFSYNC)` to flush volatile device write
    ///   caches. Because `F_FULLFSYNC` is not uniformly supported across every Apple filesystem or
    ///   directory descriptor, `sync` intentionally uses POSIX `fsync(2)` and does not claim
    ///   power-loss write-cache barrier semantics on Apple volumes with volatile write caching.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::Io`] or [`TrustAnchorError::UnsupportedPlatform`].
    pub fn sync(&self) -> Result<(), TrustAnchorError> {
        ensure_supported_platform()?;
        #[cfg(unix)]
        {
            #[cfg(test)]
            fault_injection::maybe_fail_dir_sync()?;
            rustix::fs::fsync(&self.fd).map_err(errno_to_io_err)?;
            #[cfg(test)]
            fault_injection::record_dir_sync_success();
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Open an existing immediate subdirectory `name` relative to this handle.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on invalid name, symlink/type/mode/owner violation, or IO
    /// error.
    pub fn open_subdir(&self, name: &str) -> Result<Option<Self>, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(name)?;
        #[cfg(unix)]
        {
            let euid = current_effective_uid()?;
            let parent_fd = self.fd.try_clone().map_err(io_err)?;
            open_verified_dir_at(
                parent_fd,
                std::ffi::OsString::from(name),
                self.path.join(name),
                euid,
                self.forbidden_markers,
            )
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Open or create immediate subdirectory `name` with mode `0o700`, syncing this directory on
    /// creation.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on invalid name, security violation, or IO error.
    pub fn open_or_create_subdir(&self, name: &str) -> Result<Self, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(name)?;
        #[cfg(unix)]
        {
            match rustix::fs::mkdirat(&self.fd, name, rustix::fs::Mode::RWXU) {
                Ok(()) => self.sync()?,
                Err(rustix::io::Errno::EXIST) => {}
                Err(err) => return Err(errno_to_io_err(err)),
            }
            self.open_subdir(name)?.ok_or(TrustAnchorError::CorruptLog(
                "expected directory inside anchor store",
            ))
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Stat immediate child `name` without following symlinks (`statat(..., SYMLINK_NOFOLLOW)`).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on invalid name, unsupported platform, or non-`ENOENT` IO
    /// error.
    pub fn stat_child(&self, name: &str) -> Result<Option<ChildStat>, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(name)?;
        #[cfg(unix)]
        {
            match rustix::fs::statat(&self.fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => Ok(Some(stat_to_child_stat(&st))),
                Err(rustix::io::Errno::NOENT) => Ok(None),
                Err(err) => Err(errno_to_io_err(err)),
            }
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Verify that an already-opened `file` handle is a regular file with strictly owner-only
    /// permissions (`mode & 0o077 == 0`, `uid == euid`), link count `nlink == 1`, and still matches
    /// the directory entry `name`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::CorruptLog`] if permissions, ownership, link count, file type,
    /// or `(dev, ino)` identity disagree.
    pub fn verify_opened_file_matches_child(
        &self,
        name: &str,
        file: &File,
    ) -> Result<ChildStat, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(name)?;
        #[cfg(unix)]
        {
            let euid = current_effective_uid()?;
            let fst = rustix::fs::fstat(file).map_err(errno_to_io_err)?;
            let fc = stat_to_child_stat(&fst);
            if !fc.is_file {
                return Err(TrustAnchorError::CorruptLog(
                    "expected regular file inside anchor store",
                ));
            }
            validate_unix_custody_file_metadata(fc.mode, fc.uid, euid, fc.nlink)?;
            let Some(lc) = self.stat_child(name)? else {
                return Err(TrustAnchorError::CorruptLog(
                    "anchor file identity changed during open",
                ));
            };
            verify_opened_file_identity(
                fc.is_file,
                lc.is_symlink,
                same_unix_file_identity(lc.dev, fc.dev, lc.ino, fc.ino),
            )?;
            Ok(fc)
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Open an existing regular file `name` read-only without following symlinks and verifying
    /// permissions, ownership, and `(dev, ino)` identity.
    ///
    /// Returns `Ok(None)` when `name` does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on security violation or IO error.
    pub fn open_file_readonly(&self, name: &str) -> Result<Option<File>, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(name)?;
        #[cfg(unix)]
        {
            match rustix::fs::openat(
                &self.fd,
                name,
                OPEN_FILE_RO_FLAGS,
                rustix::fs::Mode::empty(),
            ) {
                Ok(fd) => {
                    let file = File::from(fd);
                    let _ = self.verify_opened_file_matches_child(name, &file)?;
                    Ok(Some(file))
                }
                Err(rustix::io::Errno::NOENT) => Ok(None),
                Err(err) => Err(map_open_file_errno(err)),
            }
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Open an existing regular file `name` read-write without following symlinks, returning the
    /// handle and verified [`ChildStat`] snapshot.
    ///
    /// Returns `Ok(None)` when `name` does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on security violation or IO error.
    pub fn open_file_rw_existing(
        &self,
        name: &str,
    ) -> Result<Option<(File, ChildStat)>, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(name)?;
        #[cfg(unix)]
        {
            match rustix::fs::openat(
                &self.fd,
                name,
                OPEN_FILE_RW_FLAGS,
                rustix::fs::Mode::empty(),
            ) {
                Ok(fd) => {
                    let file = File::from(fd);
                    let stat = self.verify_opened_file_matches_child(name, &file)?;
                    Ok(Some((file, stat)))
                }
                Err(rustix::io::Errno::NOENT) => Ok(None),
                Err(err) => Err(map_open_file_errno(err)),
            }
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Atomically create a brand-new regular file `name` (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode
    /// `0o600`), or open the existing file read-write if it already exists, verifying permissions,
    /// ownership, and `(dev, ino)` identity.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on symlink, wrong type, permission/owner violation, or IO
    /// error.
    pub fn open_or_create_file_rw(&self, name: &str) -> Result<File, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(name)?;
        #[cfg(unix)]
        {
            match rustix::fs::openat(&self.fd, name, CREATE_NEW_FILE_RW_FLAGS, OWNER_RW_FILE_MODE) {
                Ok(fd) => {
                    let file = File::from(fd);
                    let cleanup_if_same_inode = |created_file: &File| {
                        if let (Ok(f_st), Ok(Some(c_st))) = (
                            rustix::fs::fstat(created_file).map(|s| stat_to_child_stat(&s)),
                            self.stat_child(name),
                        ) && same_unix_file_identity(c_st.dev, f_st.dev, c_st.ino, f_st.ino)
                        {
                            let _ = self.unlink_child(name);
                            let _ = rustix::fs::fsync(&self.fd);
                        }
                    };
                    if let Err(err) = self.sync() {
                        cleanup_if_same_inode(&file);
                        return Err(err);
                    }
                    if let Err(err) = self.verify_opened_file_matches_child(name, &file) {
                        cleanup_if_same_inode(&file);
                        return Err(err);
                    }
                    Ok(file)
                }
                Err(rustix::io::Errno::EXIST) => {
                    let Some((file, _)) = self.open_file_rw_existing(name)? else {
                        return Err(TrustAnchorError::CorruptLog(
                            "anchor file disappeared during open",
                        ));
                    };
                    Ok(file)
                }
                Err(err) => Err(map_open_file_errno(err)),
            }
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Atomically create a brand-new OS lock file `name` (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode
    /// `0o600`), or open the existing lock file read-write if it already exists, verifying
    /// permissions, ownership, and `(dev, ino)` identity.
    ///
    /// Unlike [`Self::open_or_create_file_rw`], this method **NEVER unlinks `name` on sync or
    /// post-create verification errors**: once a lock file inode is visible in the directory, a
    /// concurrent caller may hit `EEXIST`, open that inode, and acquire `flock(2)` on it. Leaving
    /// the empty `0o600` lock file intact guarantees every process serializes on the same inode.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on symlink, wrong type, permission/owner violation, or IO
    /// error.
    pub fn open_or_create_lock_file_rw(&self, name: &str) -> Result<File, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(name)?;
        #[cfg(unix)]
        {
            match rustix::fs::openat(&self.fd, name, CREATE_NEW_FILE_RW_FLAGS, OWNER_RW_FILE_MODE) {
                Ok(fd) => {
                    let file = File::from(fd);
                    self.sync()?;
                    let _ = self.verify_opened_file_matches_child(name, &file)?;
                    Ok(file)
                }
                Err(rustix::io::Errno::EXIST) => {
                    let Some((file, _)) = self.open_file_rw_existing(name)? else {
                        return Err(TrustAnchorError::CorruptLog(
                            "anchor file disappeared during open",
                        ));
                    };
                    Ok(file)
                }
                Err(err) => Err(map_open_file_errno(err)),
            }
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Create a brand-new regular file `name` (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0o600`),
    /// returning raw `std::io::Error` so callers can retry on `ErrorKind::AlreadyExists`.
    ///
    /// # Errors
    ///
    /// Returns `std::io::Error` if creation fails or the platform is unsupported.
    pub fn create_new_file_rw(&self, name: &str) -> Result<File, std::io::Error> {
        if validate_child_name(name).is_err() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid child filename",
            ));
        }
        #[cfg(unix)]
        {
            let fd =
                rustix::fs::openat(&self.fd, name, CREATE_NEW_FILE_RW_FLAGS, OWNER_RW_FILE_MODE)
                    .map_err(std::io::Error::from)?;
            Ok(File::from(fd))
        }
        #[cfg(not(unix))]
        {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Atomically rename immediate child `from` to `to` within this directory (`renameat`).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on invalid name or IO failure.
    pub fn rename_child(&self, from: &str, to: &str) -> Result<(), TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(from)?;
        validate_child_name(to)?;
        #[cfg(unix)]
        {
            rustix::fs::renameat(&self.fd, from, &self.fd, to).map_err(errno_to_io_err)
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Atomically hard-link immediate child `from` to `to` within this directory without
    /// replacing an existing `to` (`linkat`).
    ///
    /// Returns `Ok(true)` if the new link was installed, or `Ok(false)` if `to` already existed.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on invalid name, unsupported platform, or non-`EEXIST` IO
    /// failure.
    pub fn link_child_no_replace(&self, from: &str, to: &str) -> Result<bool, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(from)?;
        validate_child_name(to)?;
        #[cfg(unix)]
        {
            match rustix::fs::linkat(&self.fd, from, &self.fd, to, rustix::fs::AtFlags::empty()) {
                Ok(()) => Ok(true),
                Err(rustix::io::Errno::EXIST) => Ok(false),
                Err(err) => Err(errno_to_io_err(err)),
            }
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Remove an empty immediate subdirectory `name` (`unlinkat(..., AT_REMOVEDIR)`). Returns
    /// `Ok(true)` if removed, `Ok(false)` if already absent.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on invalid name, unsupported platform, or non-`ENOENT` IO
    /// failure.
    pub fn remove_empty_subdir(&self, name: &str) -> Result<bool, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(name)?;
        #[cfg(unix)]
        {
            match rustix::fs::unlinkat(&self.fd, name, rustix::fs::AtFlags::REMOVEDIR) {
                Ok(()) => Ok(true),
                Err(rustix::io::Errno::NOENT) => Ok(false),
                Err(err) => Err(errno_to_io_err(err)),
            }
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Unlink immediate child `name` (`unlinkat`). Returns `Ok(true)` if removed, `Ok(false)` if
    /// already absent.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on invalid name or non-`ENOENT` IO failure.
    pub fn unlink_child(&self, name: &str) -> Result<bool, TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(name)?;
        #[cfg(unix)]
        {
            match rustix::fs::unlinkat(&self.fd, name, rustix::fs::AtFlags::empty()) {
                Ok(()) => Ok(true),
                Err(rustix::io::Errno::NOENT) => Ok(false),
                Err(err) => Err(errno_to_io_err(err)),
            }
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Return `Ok(true)` if this directory contains any entry (including non-UTF-8 names) other
    /// than `.`, `..`, and entries explicitly listed in `allowed`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on unsupported platform or IO error.
    pub fn has_entries_outside_allowlist(
        &self,
        allowed: &[&str],
    ) -> Result<bool, TrustAnchorError> {
        ensure_supported_platform()?;
        #[cfg(unix)]
        {
            let dup = rustix::fs::openat(
                &self.fd,
                ".",
                OPEN_DIR_FOLLOW_FLAGS,
                rustix::fs::Mode::empty(),
            )
            .map_err(errno_to_io_err)?;
            let mut dir = rustix::fs::Dir::read_from(&dup).map_err(errno_to_io_err)?;
            while let Some(entry_res) = dir.read() {
                let entry = entry_res.map_err(errno_to_io_err)?;
                let raw = entry.file_name().to_bytes();
                if raw == b"." || raw == b".." {
                    continue;
                }
                match core::str::from_utf8(raw) {
                    Ok(name) if allowed.contains(&name) => {}
                    _ => return Ok(true),
                }
            }
            Ok(false)
        }
        #[cfg(not(unix))]
        {
            let _ = allowed;
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Enumerate UTF-8 child entry names inside this directory (excluding `.` and `..`) using a
    /// duplicated descriptor of `self`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on unsupported platform or IO error.
    pub fn read_dir_names(&self) -> Result<Vec<String>, TrustAnchorError> {
        ensure_supported_platform()?;
        #[cfg(unix)]
        {
            let dup = rustix::fs::openat(
                &self.fd,
                ".",
                OPEN_DIR_FOLLOW_FLAGS,
                rustix::fs::Mode::empty(),
            )
            .map_err(errno_to_io_err)?;
            let mut dir = rustix::fs::Dir::read_from(&dup).map_err(errno_to_io_err)?;
            let mut names = Vec::new();
            while let Some(entry_res) = dir.read() {
                let entry = entry_res.map_err(errno_to_io_err)?;
                if let Ok(name) = entry.file_name().to_str()
                    && name != "."
                    && name != ".."
                {
                    names.push(name.to_owned());
                }
            }
            Ok(names)
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Sweep abandoned `.anchor-tmp-<pid>-<seq>` regular files owned by the current effective UID
    /// inside this directory. Callers MUST hold the exclusive directory lock before invoking.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on unsupported platform or IO failure.
    pub fn sweep_abandoned_temp_files(&self) -> Result<usize, TrustAnchorError> {
        ensure_supported_platform()?;
        #[cfg(unix)]
        {
            let euid = current_effective_uid()?;
            let mut removed = 0usize;
            for name in self.read_dir_names()? {
                if !is_anchor_temp_filename(&name) {
                    continue;
                }
                if let Some(st) = self.stat_child(&name)?
                    && st.is_file
                    && !st.is_symlink
                    && st.uid == euid
                    && self.unlink_child(&name)?
                {
                    removed = removed.saturating_add(1);
                }
            }
            if removed > 0 {
                self.sync()?;
            }
            Ok(removed)
        }
        #[cfg(not(unix))]
        {
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }

    /// Atomically write `bytes` to `target_name` inside this directory:
    /// 1. Create a fresh `0o600` temp file (`.anchor-tmp-<pid>-<seq>`) via `O_CREAT | O_EXCL`.
    /// 2. Write `bytes`, `sync_all`, verify temp file `(dev, ino)` and permissions.
    /// 3. Verify `target_name` (if present) is a regular file with valid owner/mode.
    /// 4. Rename `tmp -> target_name` via `renameat`.
    /// 5. Sync this directory and verify `target_name` matches the committed inode. Any failure
    ///    after the atomic rename returns [`TrustAnchorError::PostCommitSyncFailed`] and NEVER
    ///    unlinks the committed target.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on security violation, pre-rename IO failure, or
    /// [`TrustAnchorError::PostCommitSyncFailed`] if post-rename durability verification fails.
    pub fn atomic_write_child(
        &self,
        target_name: &str,
        bytes: &[u8],
    ) -> Result<(), TrustAnchorError> {
        self.atomic_write_child_inner(target_name, bytes, None)
    }

    /// Internal helper supporting deterministic post-rename sync failure injection in unit tests.
    #[cfg(all(test, unix))]
    pub(crate) fn atomic_write_child_with_post_sync_failure(
        &self,
        target_name: &str,
        bytes: &[u8],
        injected_error: &'static str,
    ) -> Result<(), TrustAnchorError> {
        self.atomic_write_child_inner(target_name, bytes, Some(injected_error))
    }

    fn atomic_write_child_inner(
        &self,
        target_name: &str,
        bytes: &[u8],
        injected_post_sync_err: Option<&'static str>,
    ) -> Result<(), TrustAnchorError> {
        ensure_supported_platform()?;
        validate_child_name(target_name)?;
        #[cfg(unix)]
        {
            use std::io::Write as _;
            use std::sync::atomic::Ordering;

            let euid = current_effective_uid()?;

            // Refuse overwriting a symlink, directory, or foreign/writable target before creating temp.
            if let Some(existing) = self.stat_child(target_name)? {
                if existing.is_symlink {
                    return Err(TrustAnchorError::CorruptLog(
                        "symlink refused inside anchor directory",
                    ));
                }
                if !existing.is_file {
                    return Err(TrustAnchorError::CorruptLog(
                        "expected regular file inside anchor store",
                    ));
                }
                validate_unix_custody_file_metadata(
                    existing.mode,
                    existing.uid,
                    euid,
                    existing.nlink,
                )?;
            }

            let pid = std::process::id();
            let mut created: Option<(String, File)> = None;
            for _ in 0..MAX_TEMP_CREATE_ATTEMPTS {
                let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
                let candidate = format!("{ANCHOR_TEMP_FILE_PREFIX}{pid}-{seq}");
                match self.create_new_file_rw(&candidate) {
                    Ok(file) => {
                        created = Some((candidate, file));
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(io_err(err)),
                }
            }
            let (tmp_name, mut tmp_file) = created.ok_or_else(|| {
                TrustAnchorError::Io(String::from(
                    "unable to allocate unique anchor temp file after retries",
                ))
            })?;

            let pre_rename_result: Result<ChildStat, TrustAnchorError> = (|| {
                tmp_file.write_all(bytes).map_err(io_err)?;
                #[cfg(test)]
                fault_injection::maybe_fail_temp_sync()?;
                tmp_file.sync_all().map_err(io_err)?;
                let stat = self.verify_opened_file_matches_child(&tmp_name, &tmp_file)?;
                drop(tmp_file);
                self.rename_child(&tmp_name, target_name)?;
                Ok(stat)
            })();

            let committed_stat = match pre_rename_result {
                Ok(stat) => stat,
                Err(err) => {
                    let _ = self.unlink_child(&tmp_name);
                    return Err(err);
                }
            };

            if let Some(injected) = injected_post_sync_err {
                return Err(TrustAnchorError::PostCommitSyncFailed(String::from(
                    injected,
                )));
            }
            if let Err(err) = self.sync() {
                return Err(TrustAnchorError::PostCommitSyncFailed(err.to_string()));
            }
            verify_post_rename_stat(committed_stat, self.stat_child(target_name))
        }
        #[cfg(not(unix))]
        {
            let _ = (bytes, injected_post_sync_err);
            Err(TrustAnchorError::UnsupportedPlatform(
                UNSUPPORTED_PLATFORM_MSG,
            ))
        }
    }
}

/// Open an existing regular file at `path` read-only via descriptor-walked ancestor validation,
/// refusing symlinks, hard-linked aliases (`nlink != 1`), foreign owners, and any group/other
/// permission bits (`mode & 0o077 != 0`).
///
/// Returns `Ok(None)` when the file or any ancestor does not exist.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] on unsupported platform, security violation, or OS IO error.
pub fn open_existing_file_at_path(path: &Path) -> Result<Option<File>, TrustAnchorError> {
    ensure_supported_platform()?;
    #[cfg(unix)]
    {
        let euid = current_effective_uid()?;
        let Some((parent_fd, leaf, _)) = resolve_parent_dir_fd(path, euid, false, &[])? else {
            return Ok(None);
        };
        match rustix::fs::openat(
            &parent_fd,
            leaf.as_os_str(),
            OPEN_FILE_RO_FLAGS,
            rustix::fs::Mode::empty(),
        ) {
            Ok(fd) => {
                let file = File::from(fd);
                let fst = rustix::fs::fstat(&file).map_err(errno_to_io_err)?;
                let fc = stat_to_child_stat(&fst);
                if !fc.is_file {
                    return Err(TrustAnchorError::CorruptLog(
                        "expected regular file inside anchor store",
                    ));
                }
                validate_unix_custody_file_metadata(fc.mode, fc.uid, euid, fc.nlink)?;
                let lst = rustix::fs::statat(
                    &parent_fd,
                    leaf.as_os_str(),
                    rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                )
                .map_err(errno_to_io_err)?;
                let lc = stat_to_child_stat(&lst);
                verify_opened_file_identity(
                    fc.is_file,
                    lc.is_symlink,
                    same_unix_file_identity(lc.dev, fc.dev, lc.ino, fc.ino),
                )?;
                Ok(Some(file))
            }
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(err) => Err(map_open_file_errno(err)),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(TrustAnchorError::UnsupportedPlatform(
            UNSUPPORTED_PLATFORM_MSG,
        ))
    }
}

#[cfg(all(test, unix))]
pub(crate) fn create_restricted_dir(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = DirBuilder::new();
    builder.mode(RESTRICTED_DIR_MODE);
    builder.create(path)
}

#[cfg(all(test, unix))]
pub(crate) fn configure_restricted_rw_create(opts: &mut OpenOptions) -> Result<(), std::io::Error> {
    use std::os::unix::fs::OpenOptionsExt as _;
    opts.read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(RESTRICTED_FILE_MODE);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_owner_ancestor_and_identity_validators_cover_all_boundaries() {
        // Leaf custody directory validator enforces strict owner-only 0o077 mask and matching euid.
        assert!(validate_unix_custody_dir_mode_and_owner(0o040_700, 500, 500).is_ok());
        assert!(validate_unix_custody_dir_mode_and_owner(0o040_500, 500, 500).is_ok());
        for bad_dir_mode in [
            0o040_755, 0o040_750, 0o040_705, 0o040_740, 0o040_704, 0o040_720, 0o040_702, 0o040_710,
            0o040_701, 0o040_775, 0o040_777,
        ] {
            assert_eq!(
                validate_unix_custody_dir_mode_and_owner(bad_dir_mode, 500, 500),
                Err(TrustAnchorError::CorruptLog(
                    "anchor directory must have owner-only permissions (no group or other access)"
                ))
            );
        }
        assert_eq!(
            validate_unix_custody_dir_mode_and_owner(0o040_700, 501, 500),
            Err(TrustAnchorError::CorruptLog(
                "anchor directory must be owned by effective uid"
            ))
        );

        // Custody regular-file validator enforces owner-only 0o077 mask, matching euid, and nlink == 1.
        assert!(validate_unix_custody_file_metadata(0o100_600, 500, 500, 1).is_ok());
        assert!(validate_unix_custody_file_metadata(0o100_400, 500, 500, 1).is_ok());
        for bad_mode in [
            0o100_640, 0o100_604, 0o100_644, 0o100_620, 0o100_602, 0o100_610, 0o100_601,
        ] {
            assert_eq!(
                validate_unix_custody_file_metadata(bad_mode, 500, 500, 1),
                Err(TrustAnchorError::CorruptLog(
                    "anchor file must have owner-only permissions (no group or other access)"
                ))
            );
        }
        assert_eq!(
            validate_unix_custody_file_metadata(0o100_600, 501, 500, 1),
            Err(TrustAnchorError::CorruptLog(
                "anchor file must be owned by effective uid"
            ))
        );
        assert_eq!(
            validate_unix_custody_file_metadata(0o100_600, 500, 500, 0),
            Err(TrustAnchorError::CorruptLog(
                "anchor file unlinked during open"
            ))
        );
        assert_eq!(
            validate_unix_custody_file_metadata(0o100_600, 500, 500, 2),
            Err(TrustAnchorError::CorruptLog(
                "hard-linked file refused inside anchor directory"
            ))
        );

        // Ancestor validator accepts owner-only, root non-writable, and root sticky (/tmp).
        assert!(validate_unix_ancestor_mode_and_owner(0o040_700, 500, 500).is_ok());
        assert!(validate_unix_ancestor_mode_and_owner(0o040_755, 500, 500).is_ok());
        assert!(validate_unix_ancestor_mode_and_owner(0o040_755, 0, 500).is_ok());
        assert!(validate_unix_ancestor_mode_and_owner(0o041_777, 0, 500).is_ok());
        assert!(validate_unix_ancestor_mode_and_owner(0o040_777, 0, 500).is_err());
        assert!(validate_unix_ancestor_mode_and_owner(0o040_775, 500, 500).is_err());
        assert!(validate_unix_ancestor_mode_and_owner(0o040_755, 501, 500).is_err());
        assert!(validate_unix_ancestor_mode_and_owner(0o041_777, 501, 500).is_err());

        assert!(same_unix_file_identity(1, 1, 2, 2));
        assert!(!same_unix_file_identity(1, 2, 2, 2));
        assert!(!same_unix_file_identity(1, 1, 2, 3));

        assert!(verify_opened_file_identity(true, false, true).is_ok());
        assert_eq!(
            verify_opened_file_identity(false, false, true),
            Err(TrustAnchorError::CorruptLog(
                "opened anchor file is not a regular file"
            ))
        );
        assert_eq!(
            verify_opened_file_identity(true, true, true),
            Err(TrustAnchorError::CorruptLog(
                "anchor file identity changed during open"
            ))
        );
        assert_eq!(
            verify_opened_file_identity(true, false, false),
            Err(TrustAnchorError::CorruptLog(
                "anchor file identity changed during open"
            ))
        );
    }

    #[test]
    fn child_name_temp_filename_and_parent_helpers_enforce_contracts() {
        assert!(validate_child_name("tenant.log").is_ok());
        assert!(validate_child_name(".munio-anchor.lock").is_ok());
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert!(matches!(
                validate_child_name(bad),
                Err(TrustAnchorError::InvalidInput(_))
            ));
        }

        assert!(is_anchor_temp_filename(".anchor-tmp-123-0"));
        assert!(is_anchor_temp_filename(".anchor-tmp-42-9999"));
        for non_tmp in [
            ".anchor-tmp-",
            ".anchor-tmp-123",
            ".anchor-tmp-123-",
            ".anchor-tmp--0",
            ".anchor-tmp-123-0-extra",
            ".anchor-tmp-abc-0",
            ".anchor-tmp-123-xyz",
            "other-file",
        ] {
            assert!(!is_anchor_temp_filename(non_tmp));
        }

        #[cfg(unix)]
        {
            assert_eq!(widen_to_u32(0o600_u16), 0o600_u32);
            assert_eq!(widen_to_u32(0o600_u32), 0o600_u32);
            assert_eq!(widen_to_u64(2_u16), 2_u64);
            assert_eq!(widen_to_u64(3_u32), 3_u64);
            assert_eq!(widen_to_u64(4_u64), 4_u64);
            assert_eq!(7_u32.into_dev_u64(), 7_u64);
            assert_eq!(8_u64.into_dev_u64(), 8_u64);
            assert_eq!((-1_i32).into_dev_u64(), u64::from(u32::MAX));
            assert_eq!((-1_i64).into_dev_u64(), u64::MAX);
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn non_unix_platforms_fail_closed_with_unsupported_platform() {
        assert!(matches!(
            ensure_supported_platform(),
            Err(TrustAnchorError::UnsupportedPlatform(_))
        ));
        assert!(matches!(
            TrustedDirHandle::open_existing(Path::new("anchor")),
            Err(TrustAnchorError::UnsupportedPlatform(_))
        ));
        assert!(matches!(
            TrustedDirHandle::open_existing_optional(Path::new("anchor")),
            Err(TrustAnchorError::UnsupportedPlatform(_))
        ));
        assert!(matches!(
            TrustedDirHandle::open_or_create_dir(Path::new("anchor")),
            Err(TrustAnchorError::UnsupportedPlatform(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn trusted_dir_handle_enforces_isolation_bounded_reads_and_atomic_commit()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write as _;

        use crate::authority::test_util::TempDir;

        ensure_supported_platform()?;
        let base = TempDir::new("fs-guard-trusted-dir")?;
        let root_path = base.path().join("anchor-root");

        assert!(TrustedDirHandle::open_existing_optional(&root_path)?.is_none());
        assert!(TrustedDirHandle::open_existing(&root_path).is_err());
        assert!(matches!(
            TrustedDirHandle::open_or_create_dir(Path::new("/")),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            TrustedDirHandle::open_or_create_dir(&base.path().join("a/../b")),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        let dir = TrustedDirHandle::open_or_create_dir(&root_path)?;
        dir.verify_self()?;
        assert_ne!(dir.dev_ino(), (0, 0));
        assert_eq!(dir.path(), root_path.as_path());
        assert!(!format!("{dir:?}").is_empty());

        let sub = dir.open_or_create_subdir("tenants")?;
        sub.verify_self()?;
        assert!(dir.open_subdir("tenants")?.is_some());
        assert!(dir.open_subdir("missing")?.is_none());

        // Atomic write + bounded read exact boundary and overflow.
        dir.atomic_write_child("data.txt", b"hello")?;
        let mut ro = dir
            .open_file_readonly("data.txt")?
            .ok_or("expected readable data.txt")?;
        let exact = read_file_bounded(&mut ro, 5, TrustAnchorError::CapacityExceeded("too big"))?;
        assert_eq!(exact, b"hello");

        let mut ro2 = dir
            .open_file_readonly("data.txt")?
            .ok_or("expected readable data.txt")?;
        assert_eq!(
            read_file_bounded(&mut ro2, 4, TrustAnchorError::CapacityExceeded("too big")),
            Err(TrustAnchorError::CapacityExceeded("too big"))
        );
        assert!(matches!(
            read_file_bounded(&mut ro2, u64::MAX, TrustAnchorError::CapacityExceeded("x")),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // Post-rename sync failure preserves committed target and never unlinks it.
        assert!(matches!(
            dir.atomic_write_child_with_post_sync_failure(
                "data.txt",
                b"committed-bytes",
                "injected dir sync failure"
            ),
            Err(TrustAnchorError::PostCommitSyncFailed(_))
        ));
        let mut ro3 = dir
            .open_file_readonly("data.txt")?
            .ok_or("committed target must remain intact after post-rename sync failure")?;
        assert_eq!(
            read_file_bounded(&mut ro3, 64, TrustAnchorError::CapacityExceeded("x"))?,
            b"committed-bytes"
        );

        // Abandoned temp file sweep removes only `.anchor-tmp-<digits>-<digits>` regular files
        // owned by euid, leaving symlinks and non-temp files untouched.
        let mut abandoned = dir.create_new_file_rw(".anchor-tmp-99999-7")?;
        abandoned.write_all(b"partial")?;
        drop(abandoned);
        let mut keep = dir.create_new_file_rw("keep.txt")?;
        keep.write_all(b"keep")?;
        drop(keep);
        std::os::unix::fs::symlink(
            root_path.join("keep.txt"),
            root_path.join(".anchor-tmp-99999-8"),
        )?;
        assert_eq!(dir.sweep_abandoned_temp_files()?, 1);
        assert!(dir.stat_child(".anchor-tmp-99999-7")?.is_none());
        assert!(dir.stat_child(".anchor-tmp-99999-8")?.is_some());
        assert!(dir.unlink_child(".anchor-tmp-99999-8")?);
        assert!(dir.stat_child("keep.txt")?.is_some());
        assert!(!dir.unlink_child("never-existed")?);

        // Non-root symlink in ancestor path and target symlink are both refused.
        let link_ancestor = base.path().join("sym-ancestor");
        std::os::unix::fs::symlink(&root_path, &link_ancestor)?;
        assert_eq!(
            TrustedDirHandle::open_or_create_dir(&link_ancestor.join("child")).err(),
            Some(TrustAnchorError::CorruptLog(
                "non-root symlink refused in anchor ancestor path"
            ))
        );
        assert_eq!(
            TrustedDirHandle::open_existing(&link_ancestor).err(),
            Some(TrustAnchorError::CorruptLog(
                "symlink refused inside anchor directory"
            ))
        );

        // Symlink inside anchor directory is refused on open and overwrite.
        let child_link = root_path.join("link.dat");
        std::os::unix::fs::symlink(root_path.join("data.txt"), &child_link)?;
        assert_eq!(
            dir.open_file_readonly("link.dat").err(),
            Some(TrustAnchorError::CorruptLog(
                "symlink refused inside anchor directory"
            ))
        );
        assert_eq!(
            dir.atomic_write_child("link.dat", b"nope"),
            Err(TrustAnchorError::CorruptLog(
                "symlink refused inside anchor directory"
            ))
        );

        // Ancestor containing `.munio-store-kind` refuses nested anchor directory.
        let write_restricted_fixture = |path: &Path, data: &[u8]| -> std::io::Result<()> {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            f.write_all(data)
        };
        let store_parent = base.path().join("mgmt-store");
        create_restricted_dir(&store_parent)?;
        write_restricted_fixture(&store_parent.join(MANAGEMENT_STORE_KIND_FILE), b"store")?;
        assert_eq!(
            TrustedDirHandle::open_or_create_dir(&store_parent.join("nested-anchor")).err(),
            Some(TrustAnchorError::CorruptLog(
                "anchor directory must not reside inside a management-plane store"
            ))
        );
        assert_eq!(
            TrustedDirHandle::open_or_create_dir_all_for_high_water(
                &store_parent.join("nested-hwm")
            )
            .err(),
            Some(TrustAnchorError::CorruptLog(
                "high-water store must not reside inside a management-plane store"
            ))
        );

        // Anchor and high-water directories are mutually isolated (neither may nest inside or
        // overlap the other).
        let hwm_parent = base.path().join("hwm-domain");
        create_restricted_dir(&hwm_parent)?;
        write_restricted_fixture(&hwm_parent.join(HIGH_WATER_KIND_FILE), b"hwm")?;
        assert_eq!(
            TrustedDirHandle::open_or_create_dir(&hwm_parent.join("nested-anchor")).err(),
            Some(TrustAnchorError::CorruptLog(
                "anchor directory must not reside inside a high-water store"
            ))
        );
        assert_eq!(
            TrustedDirHandle::open_existing(&hwm_parent).err(),
            Some(TrustAnchorError::CorruptLog(
                "anchor directory must not reside inside a high-water store"
            ))
        );

        let anchor_parent = base.path().join("anchor-domain");
        create_restricted_dir(&anchor_parent)?;
        write_restricted_fixture(&anchor_parent.join(TRUST_ANCHOR_KIND_FILE), b"anchor")?;
        assert_eq!(
            TrustedDirHandle::open_or_create_dir_all_for_high_water(
                &anchor_parent.join("nested-hwm")
            )
            .err(),
            Some(TrustAnchorError::CorruptLog(
                "high-water store must not reside inside an anchor directory"
            ))
        );
        assert_eq!(
            TrustedDirHandle::open_existing_optional_for_high_water(&anchor_parent).err(),
            Some(TrustAnchorError::CorruptLog(
                "high-water store must not reside inside an anchor directory"
            ))
        );

        let clean_hwm = base.path().join("clean-hwm");
        assert!(TrustedDirHandle::open_existing_optional_for_high_water(&clean_hwm)?.is_none());
        let hwm_dir = TrustedDirHandle::open_or_create_dir_all_for_high_water(&clean_hwm)?;
        assert!(TrustedDirHandle::open_existing_optional_for_high_water(&clean_hwm)?.is_some());
        hwm_dir.verify_self()?;
        let _ = hwm_dir.create_new_file_rw(TRUST_ANCHOR_KIND_FILE)?;
        assert_eq!(
            hwm_dir.verify_self(),
            Err(TrustAnchorError::CorruptLog(
                "high-water store must not reside inside an anchor directory"
            ))
        );

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn trusted_dir_handle_and_open_existing_file_cover_all_guard_branches()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write as _;

        use crate::authority::test_util::TempDir;

        let base = TempDir::new("fs-guard-branches")?;

        // Relative path resolution exercises the non-absolute branch of `resolve_parent_dir_fd`
        // inside an isolated child process whose working directory has verified safe ancestors.
        let exe = std::env::current_exe()?;
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg("fs_guard::tests::trusted_dir_handle_relative_path_child_probe")
            .arg("--nocapture")
            .current_dir(base.path())
            .env("MUNIO_FS_GUARD_REL_PROBE", "1")
            .status()?;
        assert!(
            status.success(),
            "relative path child probe exited with {status}"
        );

        // `open_or_create_dir` fails closed if parent is missing, succeeds on existing.
        let missing_parent_leaf = base.path().join("no-such-parent").join("leaf");
        assert_eq!(
            TrustedDirHandle::open_or_create_dir(&missing_parent_leaf).err(),
            Some(TrustAnchorError::CorruptLog(
                "anchor directory does not exist"
            ))
        );

        // Creating nested missing parents (`nested/a/b`) and reopening existing dir & subdir.
        let nested_root = base.path().join("nested").join("a").join("b");
        let dir = TrustedDirHandle::open_or_create_dir_all(&nested_root)?;
        let reopened = TrustedDirHandle::open_or_create_dir(&nested_root)?;
        assert_eq!(dir.dev_ino(), reopened.dev_ino());

        let _sub1 = dir.open_or_create_subdir("sub")?;
        let _sub2 = dir.open_or_create_subdir("sub")?;

        // Ancestor that is a regular file is rejected.
        dir.atomic_write_child("regular-file", b"abc")?;
        assert_eq!(
            TrustedDirHandle::open_or_create_dir(&nested_root.join("regular-file").join("child"))
                .err(),
            Some(TrustAnchorError::CorruptLog(
                "expected directory inside anchor store"
            ))
        );

        // `open_subdir` rejects regular file and symlink leaves.
        assert_eq!(
            dir.open_subdir("regular-file").err(),
            Some(TrustAnchorError::CorruptLog(
                "expected directory inside anchor store"
            ))
        );
        std::os::unix::fs::symlink(nested_root.join("sub"), nested_root.join("sub-link"))?;
        assert_eq!(
            dir.open_subdir("sub-link").err(),
            Some(TrustAnchorError::CorruptLog(
                "symlink refused inside anchor directory"
            ))
        );

        // `link_child_no_replace` covers install, existing target, missing source, and bad name.
        // While hard-linked (`nlink == 2`), custody file opens and overwrites MUST fail closed.
        assert!(dir.link_child_no_replace("regular-file", "linked-file")?);
        assert!(!dir.link_child_no_replace("regular-file", "linked-file")?);
        assert_eq!(
            dir.open_file_readonly("regular-file").err(),
            Some(TrustAnchorError::CorruptLog(
                "hard-linked file refused inside anchor directory"
            ))
        );
        assert_eq!(
            dir.atomic_write_child("regular-file", b"blocked"),
            Err(TrustAnchorError::CorruptLog(
                "hard-linked file refused inside anchor directory"
            ))
        );
        assert_eq!(
            open_existing_file_at_path(&nested_root.join("regular-file")).err(),
            Some(TrustAnchorError::CorruptLog(
                "hard-linked file refused inside anchor directory"
            ))
        );
        assert!(dir.unlink_child("linked-file")?);
        assert!(matches!(
            dir.link_child_no_replace("does-not-exist", "linked-2"),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(matches!(
            dir.link_child_no_replace("bad/name", "ok"),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // `remove_empty_subdir` covers empty removal, absent, non-empty IO error, and bad name.
        let non_empty = dir.open_or_create_subdir("non-empty")?;
        non_empty.atomic_write_child("inner", b"x")?;
        assert!(matches!(
            dir.remove_empty_subdir("non-empty"),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(dir.remove_empty_subdir("sub")?);
        assert!(!dir.remove_empty_subdir("sub")?);
        assert!(matches!(
            dir.remove_empty_subdir("../bad"),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // `unlink_child` on directory returns IO error.
        assert!(matches!(
            dir.unlink_child("non-empty"),
            Err(TrustAnchorError::Io(_))
        ));

        // `create_new_file_rw` rejects invalid child name.
        assert_eq!(
            dir.create_new_file_rw("a/b").map_err(|e| e.kind()).err(),
            Some(std::io::ErrorKind::InvalidInput)
        );

        // `open_file_rw_existing` and `open_or_create_file_rw` cover missing, existing, symlink, dir.
        assert!(dir.open_file_rw_existing("absent.dat")?.is_none());
        let f_created = dir.open_or_create_file_rw("rw.dat")?;
        drop(f_created);
        let f_existing = dir.open_or_create_file_rw("rw.dat")?;
        drop(f_existing);

        std::os::unix::fs::symlink(nested_root.join("rw.dat"), nested_root.join("rw-link.dat"))?;
        assert_eq!(
            dir.open_file_rw_existing("rw-link.dat").err(),
            Some(TrustAnchorError::CorruptLog(
                "symlink refused inside anchor directory"
            ))
        );
        assert_eq!(
            dir.open_file_rw_existing("non-empty").err(),
            Some(TrustAnchorError::CorruptLog(
                "expected regular file inside anchor store"
            ))
        );
        assert_eq!(
            dir.open_or_create_file_rw("rw-link.dat").err(),
            Some(TrustAnchorError::CorruptLog(
                "symlink refused inside anchor directory"
            ))
        );
        assert_eq!(
            dir.open_or_create_file_rw("non-empty").err(),
            Some(TrustAnchorError::CorruptLog(
                "expected regular file inside anchor store"
            ))
        );

        // `atomic_write_child` refuses overwriting a directory target.
        assert_eq!(
            dir.atomic_write_child("non-empty", b"nope"),
            Err(TrustAnchorError::CorruptLog(
                "expected regular file inside anchor store"
            ))
        );

        // `verify_opened_file_matches_child` fails closed if the file is unlinked after open.
        let mut ephemeral = dir.create_new_file_rw("ephemeral.dat")?;
        ephemeral.write_all(b"e")?;
        assert!(dir.unlink_child("ephemeral.dat")?);
        assert_eq!(
            dir.verify_opened_file_matches_child("ephemeral.dat", &ephemeral),
            Err(TrustAnchorError::CorruptLog(
                "anchor file unlinked during open"
            ))
        );

        // `open_existing_file_at_path` covers missing ancestor, missing leaf, regular file,
        // symlink leaf, directory leaf, parent traversal, and root path.
        assert!(
            open_existing_file_at_path(&base.path().join("absent-dir").join("file.txt"))?.is_none()
        );
        assert!(open_existing_file_at_path(&nested_root.join("absent.txt"))?.is_none());
        let mut opened = open_existing_file_at_path(&nested_root.join("regular-file"))?
            .ok_or("expected regular-file")?;
        assert_eq!(
            read_file_bounded(&mut opened, 32, TrustAnchorError::CapacityExceeded("x"))?,
            b"abc"
        );
        assert_eq!(
            open_existing_file_at_path(&nested_root.join("rw-link.dat")).err(),
            Some(TrustAnchorError::CorruptLog(
                "symlink refused inside anchor directory"
            ))
        );
        assert!(matches!(
            open_existing_file_at_path(&nested_root.join("non-empty")),
            Err(TrustAnchorError::CorruptLog(
                "opened anchor file is not a regular file"
                    | "expected regular file inside anchor store"
            ))
        ));
        assert!(matches!(
            open_existing_file_at_path(&nested_root.join("..").join("x")),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            open_existing_file_at_path(Path::new("/")),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // Pure helper branches: `map_open_file_errno`, `expand_symlink_target_tokens`,
        // `verify_post_rename_stat`, and `io_err` via reading a directory fd.
        assert_eq!(
            map_open_file_errno(rustix::io::Errno::LOOP),
            TrustAnchorError::CorruptLog("symlink refused inside anchor directory")
        );
        assert_eq!(
            map_open_file_errno(rustix::io::Errno::ISDIR),
            TrustAnchorError::CorruptLog("expected regular file inside anchor store")
        );
        assert!(matches!(
            map_open_file_errno(rustix::io::Errno::ACCESS),
            TrustAnchorError::Io(_)
        ));

        let mut hops = 0usize;
        let (is_abs, rel_tokens) =
            expand_symlink_target_tokens(Path::new("../private/./var"), &mut hops)?;
        assert!(!is_abs);
        assert_eq!(
            rel_tokens,
            vec![
                WalkToken::ParentFromRootSymlink,
                WalkToken::Normal(std::ffi::OsString::from("private")),
                WalkToken::Normal(std::ffi::OsString::from("var")),
            ]
        );
        let (is_abs_2, abs_tokens) =
            expand_symlink_target_tokens(Path::new("/private/tmp"), &mut hops)?;
        assert!(is_abs_2);
        assert_eq!(abs_tokens.len(), 2);
        let mut max_hops = MAX_ANCESTOR_SYMLINK_DEPTH - 1;
        assert!(expand_symlink_target_tokens(Path::new("ok"), &mut max_hops).is_ok());
        assert_eq!(max_hops, MAX_ANCESTOR_SYMLINK_DEPTH);
        assert_eq!(
            expand_symlink_target_tokens(Path::new("loop"), &mut max_hops),
            Err(TrustAnchorError::CorruptLog(
                "symlink depth exceeded in anchor ancestor path"
            ))
        );

        let mut stack_empty: Vec<u8> = vec![];
        pop_ancestor_if_below_root(&mut stack_empty);
        assert!(stack_empty.is_empty());
        let mut stack_root = vec![1u8];
        pop_ancestor_if_below_root(&mut stack_root);
        assert_eq!(stack_root, vec![1u8]);
        let mut stack_two = vec![1u8, 2u8];
        pop_ancestor_if_below_root(&mut stack_two);
        assert_eq!(stack_two, vec![1u8]);
        let mut stack_three = vec![1u8, 2u8, 3u8];
        pop_ancestor_if_below_root(&mut stack_three);
        assert_eq!(stack_three, vec![1u8, 2u8]);

        // Verify FD_CLOEXEC and O_NONBLOCK on opened descriptors, verify_self post-open detection,
        // dir sync counting/failure injection, sweep_abandoned_temp_files sync gating, and
        // temp-file AlreadyExists retry during atomic_write_child.
        {
            use std::sync::atomic::Ordering;

            let _guard = fault_injection::arm();
            let flag_dir_path = base.path().join("flags-check");
            let flag_dir = TrustedDirHandle::open_or_create_dir(&flag_dir_path)?;
            assert!(
                rustix::io::fcntl_getfd(&flag_dir.fd)
                    .map_err(errno_to_io_err)?
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );

            let created = flag_dir.open_or_create_file_rw("f.dat")?;
            assert!(
                rustix::io::fcntl_getfd(&created)
                    .map_err(errno_to_io_err)?
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
            assert!(
                rustix::fs::fcntl_getfl(&created)
                    .map_err(errno_to_io_err)?
                    .contains(rustix::fs::OFlags::NONBLOCK)
            );
            drop(created);

            let ro = flag_dir
                .open_file_readonly("f.dat")?
                .ok_or(TrustAnchorError::InvalidInput("missing f.dat"))?;
            assert!(
                rustix::io::fcntl_getfd(&ro)
                    .map_err(errno_to_io_err)?
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
            assert!(
                rustix::fs::fcntl_getfl(&ro)
                    .map_err(errno_to_io_err)?
                    .contains(rustix::fs::OFlags::NONBLOCK)
            );
            drop(ro);

            let path_ro = open_existing_file_at_path(&flag_dir_path.join("f.dat"))?
                .ok_or(TrustAnchorError::InvalidInput("missing path f.dat"))?;
            assert!(
                rustix::io::fcntl_getfd(&path_ro)
                    .map_err(errno_to_io_err)?
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
            assert!(
                rustix::fs::fcntl_getfl(&path_ro)
                    .map_err(errno_to_io_err)?
                    .contains(rustix::fs::OFlags::NONBLOCK)
            );
            drop(path_ro);

            // Direct sync count and injected EIO propagation.
            fault_injection::reset_counts();
            flag_dir.sync()?;
            assert_eq!(fault_injection::dir_sync_successes(), 1);
            fault_injection::fail_next_dir_syncs(1);
            assert!(matches!(flag_dir.sync(), Err(TrustAnchorError::Io(_))));
            assert_eq!(fault_injection::dir_sync_successes(), 1);

            // sweep_abandoned_temp_files syncs iff removed > 0 (0 -> 0 syncs, 1 -> 1 sync, 2 -> 1 sync).
            fault_injection::reset_counts();
            assert_eq!(flag_dir.sweep_abandoned_temp_files()?, 0);
            assert_eq!(fault_injection::dir_sync_successes(), 0);
            let _ = flag_dir.create_new_file_rw(".anchor-tmp-999-1")?;
            assert_eq!(flag_dir.sweep_abandoned_temp_files()?, 1);
            assert_eq!(fault_injection::dir_sync_successes(), 1);
            let _ = flag_dir.create_new_file_rw(".anchor-tmp-999-2")?;
            let _ = flag_dir.create_new_file_rw(".anchor-tmp-999-3")?;
            assert_eq!(flag_dir.sweep_abandoned_temp_files()?, 2);
            assert_eq!(fault_injection::dir_sync_successes(), 2);

            // Pre-create colliding temp file name so atomic_write_child retries on AlreadyExists.
            let next_seq = TEMP_FILE_COUNTER.load(Ordering::Relaxed);
            let colliding = format!("{ANCHOR_TEMP_FILE_PREFIX}{}-{next_seq}", std::process::id());
            let _ = flag_dir.create_new_file_rw(&colliding)?;
            flag_dir.atomic_write_child("retry.dat", b"ok")?;
            assert_eq!(
                std::fs::read(flag_dir_path.join("retry.dat")).map_err(io_err)?,
                b"ok"
            );

            // Pre-rename temp sync failure cleans up temp file and leaves target untouched.
            fault_injection::fail_next_temp_syncs(1);
            assert!(matches!(
                flag_dir.atomic_write_child("retry.dat", b"broken"),
                Err(TrustAnchorError::Io(_))
            ));
            assert_eq!(
                std::fs::read(flag_dir_path.join("retry.dat")).map_err(io_err)?,
                b"ok"
            );
            // Countdown decremented to zero: a subsequent atomic write MUST succeed.
            flag_dir.atomic_write_child("retry.dat", b"ok")?;
            assert_eq!(flag_dir.sweep_abandoned_temp_files()?, 1); // only `colliding` remained

            // Post-create directory sync failure cleans up the brand-new empty child file for
            // regular data files...
            fault_injection::fail_next_dir_syncs(1);
            assert!(matches!(
                flag_dir.open_or_create_file_rw("orphan-sync-fail.dat"),
                Err(TrustAnchorError::Io(_))
            ));
            assert_eq!(flag_dir.stat_child("orphan-sync-fail.dat")?, None);

            // ...but lock files created via `open_or_create_lock_file_rw` MUST NEVER be unlinked
            // on sync failure so a concurrent caller that already opened the inode keeps
            // serializing on the exact same inode.
            fault_injection::fail_next_dir_syncs(1);
            assert!(matches!(
                flag_dir.open_or_create_lock_file_rw("stable.lock"),
                Err(TrustAnchorError::Io(_))
            ));
            let created_lock_stat =
                flag_dir
                    .stat_child("stable.lock")?
                    .ok_or(TrustAnchorError::CorruptLog(
                        "lock file must remain intact after sync failure",
                    ))?;
            let reopened_lock = flag_dir.open_or_create_lock_file_rw("stable.lock")?;
            let reopened_stat =
                flag_dir.verify_opened_file_matches_child("stable.lock", &reopened_lock)?;
            assert_eq!(
                (reopened_stat.dev, reopened_stat.ino),
                (created_lock_stat.dev, created_lock_stat.ino)
            );

            // Leaf custody directories MUST reject group/other-readable modes (`0o755`, `0o750`)
            // while still permitting `0o755` ancestor directories above them (when the process
            // umask permits group/other bits on freshly created dirs).
            {
                use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
                let wide_parent = base.path().join("wide-755-ancestor");
                DirBuilder::new()
                    .mode(0o755)
                    .create(&wide_parent)
                    .map_err(io_err)?;
                let wide_parent_mode = std::fs::symlink_metadata(&wide_parent)
                    .map_err(io_err)?
                    .mode();
                if (wide_parent_mode & 0o077) != 0 {
                    assert_eq!(
                        TrustedDirHandle::open_existing(&wide_parent).err(),
                        Some(TrustAnchorError::CorruptLog(
                            "anchor directory must have owner-only permissions (no group or other access)"
                        ))
                    );
                    assert_eq!(
                        TrustedDirHandle::open_existing_optional_for_high_water(&wide_parent).err(),
                        Some(TrustAnchorError::CorruptLog(
                            "anchor directory must have owner-only permissions (no group or other access)"
                        ))
                    );
                } else {
                    assert!(TrustedDirHandle::open_existing(&wide_parent).is_ok());
                }
                let wide_750 = wide_parent.join("leaf-750");
                DirBuilder::new()
                    .mode(0o750)
                    .create(&wide_750)
                    .map_err(io_err)?;
                let wide_750_mode = std::fs::symlink_metadata(&wide_750).map_err(io_err)?.mode();
                if (wide_750_mode & 0o077) != 0 {
                    assert_eq!(
                        TrustedDirHandle::open_existing(&wide_750).err(),
                        Some(TrustAnchorError::CorruptLog(
                            "anchor directory must have owner-only permissions (no group or other access)"
                        ))
                    );
                } else {
                    assert!(TrustedDirHandle::open_existing(&wide_750).is_ok());
                }
                // Opening a properly `0o700` leaf custody dir beneath the `0o755` ancestor succeeds,
                // while an existing `0o750` `tenants/` child beneath it is rejected when group bits
                // survive the active umask.
                let strict_leaf = wide_parent.join("strict-700-leaf");
                let strict_handle = TrustedDirHandle::open_or_create_dir(&strict_leaf)?;
                let tenants_dir = strict_leaf.join("tenants");
                DirBuilder::new()
                    .mode(0o750)
                    .create(&tenants_dir)
                    .map_err(io_err)?;
                let tenants_mode = std::fs::symlink_metadata(&tenants_dir)
                    .map_err(io_err)?
                    .mode();
                if (tenants_mode & 0o077) != 0 {
                    assert_eq!(
                        strict_handle.open_subdir("tenants").err(),
                        Some(TrustAnchorError::CorruptLog(
                            "anchor directory must have owner-only permissions (no group or other access)"
                        ))
                    );
                } else {
                    assert!(strict_handle.open_subdir("tenants").is_ok());
                }
            }

            // Allowlist inspection detects unexpected entries and permits allowlisted ones.
            assert!(flag_dir.has_entries_outside_allowlist(&[])?);
            assert!(!flag_dir.has_entries_outside_allowlist(&[
                "f.dat",
                "retry.dat",
                "stable.lock"
            ])?);

            // Post-open `.munio-store-kind` injection MUST be caught by `verify_self`.
            let _ = flag_dir.create_new_file_rw(MANAGEMENT_STORE_KIND_FILE)?;
            assert!(matches!(
                flag_dir.verify_self(),
                Err(TrustAnchorError::CorruptLog(_))
            ));
        }

        // Dropping `FaultGuard` MUST clear armed thread-local fault counters.
        {
            let _guard = fault_injection::arm();
            fault_injection::fail_next_temp_syncs(1);
        }
        assert!(fault_injection::maybe_fail_temp_sync().is_ok());

        let committed = ChildStat {
            mode: 0o600,
            uid: 501,
            nlink: 1,
            dev: 1,
            ino: 42,
            size: 3,
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            is_dir: false,
            is_file: true,
            is_symlink: false,
        };
        assert_eq!(
            verify_post_rename_stat(committed, Ok(Some(committed))),
            Ok(())
        );
        let mut wrong_ino = committed;
        wrong_ino.ino = 43;
        assert!(matches!(
            verify_post_rename_stat(committed, Ok(Some(wrong_ino))),
            Err(TrustAnchorError::PostCommitSyncFailed(_))
        ));
        assert!(matches!(
            verify_post_rename_stat(committed, Ok(None)),
            Err(TrustAnchorError::PostCommitSyncFailed(_))
        ));
        assert!(matches!(
            verify_post_rename_stat(committed, Err(TrustAnchorError::Io(String::from("eio")))),
            Err(TrustAnchorError::PostCommitSyncFailed(_))
        ));

        // Reading from a directory `File` deterministically triggers `io_err` inside `read_file_bounded`.
        let mut dir_as_file = File::open(&nested_root)?;
        assert!(matches!(
            read_file_bounded(
                &mut dir_as_file,
                16,
                TrustAnchorError::CapacityExceeded("x")
            ),
            Err(TrustAnchorError::Io(_))
        ));

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn trusted_dir_handle_relative_path_child_probe() -> Result<(), Box<dyn std::error::Error>> {
        if std::env::var_os("MUNIO_FS_GUARD_REL_PROBE").as_deref()
            != Some(std::ffi::OsStr::new("1"))
        {
            return Ok(());
        }
        let rel = Path::new("rel-subdir").join("nested");
        let created = TrustedDirHandle::open_or_create_dir_all(&rel)?;
        let reopened = TrustedDirHandle::open_existing(&rel)?;
        assert_eq!(created.dev_ino(), reopened.dev_ino());
        assert!(created.path().is_absolute());
        assert!(created.path().ends_with(&rel));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn trusted_dir_handle_enforces_missing_entry_and_name_length_errors()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::authority::test_util::TempDir;

        let base = TempDir::new("fs-guard-name-bounds")?;
        let root_path = base.path().join("anchor-root");
        let dir = TrustedDirHandle::open_or_create_dir(&root_path)?;

        // Mismatched/missing target entry during opened-file identity verification fails closed.
        let existing = dir.open_or_create_file_rw("present.dat")?;
        assert_eq!(
            dir.verify_opened_file_matches_child("missing.dat", &existing),
            Err(TrustAnchorError::CorruptLog(
                "anchor file identity changed during open"
            ))
        );

        // Overlong single-component names (exceeding POSIX NAME_MAX = 255) fail closed with Io
        // across every directory and file operation without mutating state.
        let overlong = "a".repeat(300);
        assert!(matches!(
            dir.stat_child(&overlong),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(matches!(
            dir.open_or_create_subdir(&overlong),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(matches!(
            dir.open_or_create_file_rw(&overlong),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(matches!(
            dir.open_or_create_lock_file_rw(&overlong),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(matches!(
            TrustedDirHandle::open_or_create_dir_all(&root_path.join(&overlong)),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(matches!(
            TrustedDirHandle::open_existing(&root_path.join(&overlong).join("leaf")),
            Err(TrustAnchorError::Io(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn trusted_dir_handle_verify_self_detects_rename_replace_symlink_and_unlink()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::authority::test_util::TempDir;

        let base = TempDir::new("fs-guard-pathname-continuity")?;

        // 1. Rename + recreate at the original pathname must fail closed.
        let displaced_path = base.path().join("displaced-anchor");
        let moved_path = base.path().join("displaced-anchor-old");
        let displaced = TrustedDirHandle::open_or_create_dir(&displaced_path)?;
        displaced.verify_self()?;
        std::fs::rename(&displaced_path, &moved_path)?;
        assert_eq!(
            displaced.verify_self(),
            Err(TrustAnchorError::CorruptLog(
                "anchor directory pathname no longer resolves to pinned directory"
            ))
        );
        let replacement = TrustedDirHandle::open_or_create_dir(&displaced_path)?;
        replacement.verify_self()?;
        assert_eq!(
            displaced.verify_self(),
            Err(TrustAnchorError::CorruptLog(
                "anchor directory pathname no longer resolves to pinned directory"
            ))
        );

        // 2. Rename + replace with symlink pointing back to moved directory must fail closed.
        let sym_path = base.path().join("sym-anchor");
        let sym_moved = base.path().join("sym-anchor-moved");
        let sym_handle = TrustedDirHandle::open_or_create_dir(&sym_path)?;
        std::fs::rename(&sym_path, &sym_moved)?;
        std::os::unix::fs::symlink(&sym_moved, &sym_path)?;
        assert_eq!(
            sym_handle.verify_self(),
            Err(TrustAnchorError::CorruptLog(
                "anchor directory pathname no longer resolves to pinned directory"
            ))
        );

        // 3. Unlinking the directory (`nlink == 0` on Linux, or `statat(ENOENT)` on platforms
        //    such as APFS where `fstat` on a removed open directory may still report `nlink > 0`)
        //    must fail closed.
        let unlinked_path = base.path().join("unlinked-anchor");
        let unlinked = TrustedDirHandle::open_or_create_dir(&unlinked_path)?;
        std::fs::remove_dir(&unlinked_path)?;
        assert!(matches!(
            unlinked.verify_self(),
            Err(TrustAnchorError::CorruptLog(
                "anchor directory has been unlinked"
                    | "anchor directory pathname no longer resolves to pinned directory"
            ))
        ));

        // 4. Subdirectory handles also enforce pathname continuity within their parent handle.
        let parent_path = base.path().join("parent-anchor");
        let parent = TrustedDirHandle::open_or_create_dir(&parent_path)?;
        let sub = parent.open_or_create_subdir("tenants")?;
        sub.verify_self()?;
        std::fs::rename(parent_path.join("tenants"), parent_path.join("tenants-old"))?;
        let _recreated_sub = parent.open_or_create_subdir("tenants")?;
        assert_eq!(
            sub.verify_self(),
            Err(TrustAnchorError::CorruptLog(
                "anchor directory pathname no longer resolves to pinned directory"
            ))
        );

        // 5. Attempting atomic write inside an unlinked directory handle fails closed with IO.
        assert!(matches!(
            unlinked.atomic_write_child("after-unlink.dat", b"payload"),
            Err(TrustAnchorError::Io(_))
        ));

        // 6. Unlinking a parent directory after moving its child out must fail closed on
        //    `verify_self` (`parent_c.nlink == 0` on Linux, or `statat(ENOENT)` on APFS).
        let removable_parent = base.path().join("removable-parent");
        let removable_parent_handle = TrustedDirHandle::open_or_create_dir(&removable_parent)?;
        let orphan_child = removable_parent_handle.open_or_create_subdir("child")?;
        std::fs::rename(
            removable_parent.join("child"),
            base.path().join("orphan-child-moved"),
        )?;
        std::fs::remove_dir(&removable_parent)?;
        assert!(matches!(
            orphan_child.verify_self(),
            Err(TrustAnchorError::CorruptLog(
                "anchor parent directory has been unlinked"
                    | "anchor directory pathname no longer resolves to pinned directory"
            ))
        ));

        // 7. Root-owned system symlinks in ancestor paths (such as `/var -> private/var` on
        //    macOS) are traversed safely without tripping the non-root symlink guard.
        if let Ok(rel_under_var) = base.path().strip_prefix("/private/var") {
            let via_var_symlink = Path::new("/var")
                .join(rel_under_var)
                .join("via-root-var-symlink");
            let root_sym_handle = TrustedDirHandle::open_or_create_dir(&via_var_symlink)?;
            root_sym_handle.verify_self()?;
        }

        Ok(())
    }
}

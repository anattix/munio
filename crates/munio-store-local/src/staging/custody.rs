//! Directory-identity pinning, ancestor custody isolation, and store-kind initialization.

use std::fs::{self, Metadata};
#[cfg(unix)]
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;

use munio_contracts::ids::{HIGH_WATER_KIND_FILE, TRUST_ANCHOR_KIND_FILE};

#[cfg(all(test, unix))]
use super::fault_injection;
#[cfg(unix)]
use super::is_unix_symlink_open_errno;
#[cfg(not(unix))]
use super::is_windows_reparse_point_attr;
use super::{
    ExclusiveDirLock, STORE_KIND_FILE, SharedDirLock, atomic_write_raw_in_verified_dir,
    classify_orphan_init_artifact_bytes, for_each_dir_entry_name_verified,
    prepare_locked_store_root, read_regular_utf8_in_verified_dir,
};
#[cfg(unix)]
use super::{apply_safe_open_flags, read_regular_utf8_at_dir_fd, sync_dir_identity};
use crate::LocalStoreError;
#[cfg(not(unix))]
use crate::staging_portable::{
    check_forbidden_entry_absent_portable, ensure_dir_durable,
    ensure_no_trust_anchor_marker_before_create, ensure_store_root_not_symlink,
    has_non_directory_ancestor, preflight_existing_store_root_portable, read_regular_utf8_bounded,
};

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
    pub(super) dev: u64,
    pub(super) ino: u64,
    /// Open read-only handle pinning the directory's VFS inode in the kernel for the lifetime of
    /// the store handle (and its clones), preventing ABA inode reuse after unlinking on Linux/Unix.
    pub(super) pin: Arc<File>,
}

/// Non-Unix (Windows) directory identity token. Pure-std Windows (`#![forbid(unsafe_code)]`)
/// cannot pin an NTFS volume-serial/file-index identity without Win32 FFI; tracked under
/// `windows-pure-std-local-store-durability-and-identity` in `governance/exceptions.toml`.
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

pub(crate) fn verify_plain_dir_metadata(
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

pub(crate) fn verify_existing_plain_dir(dir: &Path) -> Result<Metadata, LocalStoreError> {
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
            if is_unix_symlink_open_errno(err.raw_os_error()) {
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
        let euid = rustix::process::geteuid().as_raw();
        validate_unix_dir_owner_and_mode(fmeta.uid(), euid, fmeta.mode())?;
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
pub(super) fn classify_ancestor_probe_errno(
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
pub(super) fn classify_ancestor_open_errno(
    errno: rustix::io::Errno,
    context: &'static str,
) -> LocalStoreError {
    if matches!(errno, rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) {
        LocalStoreError::PermissionDenied(context)
    } else {
        LocalStoreError::Io(std::io::Error::from_raw_os_error(errno.raw_os_error()))
    }
}

#[cfg(unix)]
pub(super) fn classify_store_root_reopen_errno(errno: rustix::io::Errno) -> LocalStoreError {
    if matches!(errno, rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) {
        LocalStoreError::StoreNotFound
    } else if matches!(errno, rustix::io::Errno::LOOP | rustix::io::Errno::MLINK) {
        LocalStoreError::InvalidInput("store root must be an existing directory")
    } else {
        classify_ancestor_open_errno(errno, "unable to reopen store root")
    }
}

/// Darwin `O_EXEC` bit (`0x4000_0000` in `<sys/fcntl.h>`). Combined with `O_DIRECTORY` this forms
/// POSIX `O_SEARCH`, allowing `openat` + `fstat` + `statat` on search-only (`--x`) ancestor
/// directories without requiring read permission.
#[cfg(target_vendor = "apple")]
pub(super) const APPLE_O_EXEC_FLAG: u32 = 0x4000_0000;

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
pub(super) fn ancestor_walk_open_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    ancestor_search_base_flags()
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
}

#[cfg(unix)]
pub(super) fn ancestor_preflight_open_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    ancestor_search_base_flags()
        .union(OFlags::DIRECTORY)
        .union(OFlags::CLOEXEC)
}

#[cfg(unix)]
pub(super) fn widen_to_u32<T: Into<u32>>(value: T) -> u32 {
    value.into()
}

#[cfg(unix)]
fn widen_to_u64<T: Into<u64>>(value: T) -> u64 {
    value.into()
}

#[cfg(unix)]
pub(super) fn try_widen_to_u64<T: TryInto<u64>>(
    value: T,
    msg: &'static str,
) -> Result<u64, LocalStoreError> {
    value
        .try_into()
        .map_err(|_| LocalStoreError::Io(std::io::Error::other(msg)))
}

#[cfg(unix)]
pub(super) fn try_widen_to_i64<T: TryInto<i64>>(
    value: T,
    msg: &'static str,
) -> Result<i64, LocalStoreError> {
    value
        .try_into()
        .map_err(|_| LocalStoreError::Io(std::io::Error::other(msg)))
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
pub(super) struct UnixAncestorMarkerMeta {
    pub(super) marker_is_regular: bool,
    pub(super) marker_mode: u32,
    pub(super) marker_uid: u32,
    pub(super) marker_nlink: u64,
    pub(super) ancestor_mode: u32,
    pub(super) ancestor_uid: u32,
    pub(super) effective_uid: u32,
    pub(super) ancestor_depth: usize,
}

pub(crate) const ISOLATED_CUSTODY_MARKERS: [(&str, &str, &str); 2] = [
    (
        TRUST_ANCHOR_KIND_FILE,
        "trust-anchor",
        "untrusted ancestor contains unvalidated trust-anchor marker",
    ),
    (
        HIGH_WATER_KIND_FILE,
        "high-water",
        "untrusted ancestor contains unvalidated high-water marker",
    ),
];

#[cfg(unix)]
pub(super) fn classify_unix_isolated_marker(
    meta: UnixAncestorMarkerMeta,
    expected_kind: &'static str,
    marker_file: &'static str,
    marker_label: &'static str,
    untrusted_msg: &'static str,
) -> Option<LocalStoreError> {
    const GROUP_OTHER_MASK: u32 = 0o077;
    const SHARED_WRITABLE_MASK: u32 = 0o022;
    if meta.marker_is_regular
        && meta.marker_uid == meta.effective_uid
        && (meta.marker_mode & GROUP_OTHER_MASK) == 0
        && meta.marker_nlink == 1
        && meta.ancestor_uid == meta.effective_uid
        && (meta.ancestor_mode & GROUP_OTHER_MASK) == 0
    {
        return Some(LocalStoreError::StoreKindMismatch {
            expected: expected_kind,
            found: format!("overlapping {marker_label} directory marker `{marker_file}`"),
        });
    }
    // A valid freshness-anchor or high-water root is always owner-only (`0o700`, non-sticky,
    // non-group-writable, non-world-writable). Ignore unrelated or attacker-planted marker files
    // owned by a DIFFERENT UID in shared group-writable or world-writable strict ancestors (such
    // as `/tmp` at `0o1777`, setgid shared workspace roots at `0o2775`, or `umask 0002`
    // group-writable parents at `0o0775`/`0o0770`, `ancestor_depth > 0`) so another principal
    // cannot deny store initialization beneath a shared root. Private sticky-only ancestors (such
    // as `0o1700`) and markers owned by the current effective UID STILL fail closed at every depth
    // so a temporarily loosened anchor or high-water directory can never host a nested management
    // store.
    if meta.ancestor_depth > 0
        && meta.marker_uid != meta.effective_uid
        && (meta.ancestor_mode & SHARED_WRITABLE_MASK) != 0
    {
        return None;
    }
    Some(LocalStoreError::PermissionDenied(untrusted_msg))
}

#[cfg(all(test, unix))]
pub(super) fn classify_unix_trust_anchor_marker(
    meta: UnixAncestorMarkerMeta,
    expected_kind: &'static str,
) -> Option<LocalStoreError> {
    classify_unix_isolated_marker(
        meta,
        expected_kind,
        TRUST_ANCHOR_KIND_FILE,
        "trust-anchor",
        "untrusted ancestor contains unvalidated trust-anchor marker",
    )
}

#[cfg(unix)]
pub(super) fn ensure_no_trust_anchor_marker_from_fd<Fd: rustix::fd::AsFd>(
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
pub(super) fn ensure_no_trust_anchor_marker_from_fd_bounded<Fd: rustix::fd::AsFd>(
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
        let ancestor_mode = unix_stat_mode_u32(&cur_stat) & 0o7777;
        for (marker_file, marker_label, untrusted_msg) in ISOLATED_CUSTODY_MARKERS {
            match statat(cur_fd, marker_file, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(marker_stat) => {
                    let marker_is_regular =
                        FileType::from_raw_mode(marker_stat.st_mode) == FileType::RegularFile;
                    let marker_mode = unix_stat_mode_u32(&marker_stat) & 0o7777;
                    let marker_nlink = unix_stat_nlink_u64(&marker_stat);
                    if let Some(err) = classify_unix_isolated_marker(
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
                        marker_file,
                        marker_label,
                        untrusted_msg,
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

#[cfg(any(not(unix), test))]
pub(crate) fn classify_ancestor_io_error(err: std::io::Error) -> Option<LocalStoreError> {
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

/// Reject any path containing a parent-directory traversal component (`..`) before lexical
/// ancestor checks or directory creation so traversal paths fail deterministically with
/// [`LocalStoreError::InvalidInput`] rather than triggering spurious ancestor-marker mismatches.
pub(crate) fn reject_parent_dir_components(path: &Path) -> Result<(), LocalStoreError> {
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(LocalStoreError::InvalidInput(
            "store root path must not contain parent-directory traversal (`..`)",
        ));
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

#[cfg(unix)]
pub(super) fn map_pinned_child_open_errno(errno: rustix::io::Errno) -> LocalStoreError {
    if matches!(
        errno,
        rustix::io::Errno::LOOP | rustix::io::Errno::MLINK | rustix::io::Errno::NOTDIR
    ) {
        LocalStoreError::InvalidInput("store root must be an existing directory")
    } else {
        classify_ancestor_open_errno(errno, "unable to open store root directory")
    }
}

#[cfg(unix)]
pub(super) fn validate_unix_dir_owner_and_mode(
    uid: u32,
    effective_uid: u32,
    mode: u32,
) -> Result<(), LocalStoreError> {
    const GROUP_OTHER_MASK: u32 = 0o077;
    if uid != effective_uid {
        return Err(LocalStoreError::PermissionDenied(
            "store directory must be owned by the effective user",
        ));
    }
    if (mode & GROUP_OTHER_MASK) != 0 {
        return Err(LocalStoreError::PermissionDenied(
            "store directory must not be group- or world-accessible",
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn verify_unix_dir_fd_owner_and_mode<Fd: rustix::fd::AsFd>(
    fd: Fd,
) -> Result<(), LocalStoreError> {
    let st = rustix::fs::fstat(fd).map_err(std::io::Error::from)?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Directory {
        return Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory",
        ));
    }
    let euid = rustix::process::geteuid().as_raw();
    validate_unix_dir_owner_and_mode(st.st_uid, euid, widen_to_u32(st.st_mode))
}

#[cfg(unix)]
pub(super) fn pin_dir_identity_from_owned_fd(
    fd: std::os::fd::OwnedFd,
) -> Result<DirIdentity, LocalStoreError> {
    use std::os::unix::fs::MetadataExt as _;

    let handle = File::from(fd);
    let fmeta = handle.metadata()?;
    if !fmeta.file_type().is_dir() {
        return Err(LocalStoreError::InvalidInput(
            "store root must be an existing directory",
        ));
    }
    let euid = rustix::process::geteuid().as_raw();
    validate_unix_dir_owner_and_mode(fmeta.uid(), euid, fmeta.mode())?;
    Ok(DirIdentity {
        dev: fmeta.dev(),
        ino: fmeta.ino(),
        pin: Arc::new(handle),
    })
}

#[cfg(unix)]
pub(super) const fn should_fallback_to_search_only_ancestor_sync(
    errno: rustix::io::Errno,
    must_sync_strict: bool,
) -> bool {
    matches!(errno, rustix::io::Errno::ACCESS) && !must_sync_strict
}

#[cfg(unix)]
fn sync_dir_file_io(file: &File, trace_path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    fault_injection::maybe_fail_dir_sync()?;
    file.sync_all()?;
    #[cfg(not(test))]
    let _ = trace_path;
    #[cfg(test)]
    fault_injection::record_pinned_dir_sync_success(trace_path);
    Ok(())
}

#[cfg(unix)]
pub(super) fn sync_pinned_store_root_and_ancestors_bounded(
    abs: &Path,
    root_id: &DirIdentity,
    highest_created_parent_id: Option<(u64, u64)>,
    max_depth: usize,
) -> Result<(), LocalStoreError> {
    use std::os::fd::{AsFd as _, OwnedFd};

    use rustix::fs::{CWD, Mode, OFlags, fstat, openat};

    let rdonly_flags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    let path_stat = {
        let path_fd = openat(CWD, abs, rdonly_flags, Mode::empty())
            .map_err(classify_store_root_reopen_errno)?;
        fstat(&path_fd).map_err(std::io::Error::from)?
    };
    let path_dev = try_widen_to_u64(path_stat.st_dev, "negative path device id")?;
    let path_ino = try_widen_to_u64(path_stat.st_ino, "negative path inode id")?;
    if (path_dev, path_ino) != (root_id.dev, root_id.ino) {
        return Err(LocalStoreError::StoreNotFound);
    }

    #[cfg(test)]
    let test_canon = fs::canonicalize(abs).ok();
    #[cfg(test)]
    let mut test_ancestors = test_canon.as_deref().map(Path::ancestors);
    #[cfg(test)]
    let root_trace: &Path = test_ancestors
        .as_mut()
        .and_then(Iterator::next)
        .unwrap_or(abs);
    #[cfg(not(test))]
    let root_trace: &Path = abs;

    sync_dir_identity(root_trace, root_id)?;

    enum AncestorHandle {
        Syncable(File),
        SearchOnly(OwnedFd),
    }

    let mut owned_cur: Option<OwnedFd> = None;
    let mut cur_dev = root_id.dev;
    let mut cur_ino = root_id.ino;
    let mut must_sync_strict = highest_created_parent_id.is_some();
    let mut reached_stop = false;

    for _ in 0..max_depth {
        let cur_fd = match owned_cur.as_ref() {
            Some(fd) => fd.as_fd(),
            None => root_id.pin.as_fd(),
        };
        let handle = match openat(cur_fd, "..", rdonly_flags, Mode::empty()) {
            Ok(parent_fd) => AncestorHandle::Syncable(File::from(parent_fd)),
            Err(errno) if should_fallback_to_search_only_ancestor_sync(errno, must_sync_strict) => {
                let walk_fd = openat(cur_fd, "..", ancestor_walk_open_flags(), Mode::empty())
                    .map_err(|_| {
                        LocalStoreError::Io(std::io::Error::from_raw_os_error(errno.raw_os_error()))
                    })?;
                AncestorHandle::SearchOnly(walk_fd)
            }
            Err(errno) => {
                return Err(LocalStoreError::Io(std::io::Error::from_raw_os_error(
                    errno.raw_os_error(),
                )));
            }
        };
        let parent_stat = match &handle {
            AncestorHandle::Syncable(file) => fstat(file),
            AncestorHandle::SearchOnly(fd) => fstat(fd),
        }
        .map_err(std::io::Error::from)?;
        let parent_dev = try_widen_to_u64(parent_stat.st_dev, "negative parent device id")?;
        let parent_ino = try_widen_to_u64(parent_stat.st_ino, "negative parent inode id")?;
        if (parent_dev, parent_ino) == (cur_dev, cur_ino) || parent_dev != root_id.dev {
            reached_stop = true;
            break;
        }
        #[cfg(test)]
        let ancestor_trace: &Path = test_ancestors
            .as_mut()
            .and_then(Iterator::next)
            .unwrap_or(abs);
        #[cfg(not(test))]
        let ancestor_trace: &Path = abs;

        let next_fd = match handle {
            AncestorHandle::Syncable(parent_file) => {
                sync_dir_file_io(&parent_file, ancestor_trace)?;
                if highest_created_parent_id == Some((parent_dev, parent_ino)) {
                    must_sync_strict = false;
                }
                OwnedFd::from(parent_file)
            }
            AncestorHandle::SearchOnly(walk_fd) => walk_fd,
        };
        owned_cur = Some(next_fd);
        cur_dev = parent_dev;
        cur_ino = parent_ino;
    }

    if !reached_stop {
        return Err(LocalStoreError::InvalidInput(
            "ancestor directory depth exceeds safety bound",
        ));
    }
    if must_sync_strict {
        return Err(LocalStoreError::Io(std::io::Error::other(
            "newly created store directory parent could not be synced on store filesystem",
        )));
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn sync_pinned_store_root_and_ancestors(
    abs: &Path,
    root_id: &DirIdentity,
    highest_created_parent_id: Option<(u64, u64)>,
) -> Result<(), LocalStoreError> {
    sync_pinned_store_root_and_ancestors_bounded(
        abs,
        root_id,
        highest_created_parent_id,
        MAX_ANCESTOR_WALK_DEPTH,
    )
}

#[cfg(unix)]
pub(super) const fn should_fallback_to_ancestor_walk_open(
    errno: rustix::io::Errno,
    remaining_after: usize,
    created: bool,
) -> bool {
    matches!(errno, rustix::io::Errno::ACCESS) && remaining_after > 0 && !created
}

#[cfg(unix)]
pub(super) const fn should_record_highest_created_parent(
    created: bool,
    current: Option<(u64, u64)>,
) -> bool {
    created && current.is_none()
}

/// Create any missing components of `dir` strictly relative to a pinned, custody-validated
/// ancestor descriptor (`openat` -> `ensure_no_trust_anchor_marker_from_fd` -> `mkdirat` ->
/// `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`), returning the pinned [`DirIdentity`] after
/// syncing the store root and its same-filesystem ancestors bottom-up.
///
/// This eliminates the path-based TOCTOU window between ancestor custody-marker preflight and
/// recursive directory creation: swapping an intermediate component to a symlink or newly
/// initialized custody directory before `mkdirat` fails closed before any child directory is
/// created beneath it.
#[cfg(unix)]
pub(super) fn create_and_pin_store_root_durable_with_hook<F>(
    dir: &Path,
    expected_kind: &'static str,
    mut before_component: F,
) -> Result<DirIdentity, LocalStoreError>
where
    F: FnMut(&Path, &std::ffi::OsStr) -> Result<(), LocalStoreError>,
{
    use std::ffi::OsString;
    use std::path::Component;

    use rustix::fs::{CWD, Mode, OFlags, mkdirat, openat};

    if dir.as_os_str().is_empty() {
        return Err(LocalStoreError::StoreNotFound);
    }
    reject_parent_dir_components(dir)?;

    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };

    let leaf_open_flags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    let mut pending_rev: Vec<OsString> = Vec::new();
    let mut cursor: PathBuf = abs.clone();
    let mut cur_fd: std::os::fd::OwnedFd;
    loop {
        if pending_rev.is_empty() {
            match openat(CWD, &cursor, leaf_open_flags, Mode::empty()) {
                Ok(fd) => {
                    ensure_no_trust_anchor_marker_from_fd(&fd, expected_kind, 0)?;
                    let root_id = pin_dir_identity_from_owned_fd(fd)?;
                    sync_pinned_store_root_and_ancestors(&abs, &root_id, None)?;
                    return Ok(root_id);
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(rustix::io::Errno::LOOP | rustix::io::Errno::MLINK) => {
                    return Err(LocalStoreError::InvalidInput(
                        "store root must be an existing directory",
                    ));
                }
                Err(rustix::io::Errno::NOTDIR) => {
                    // Distinguish a non-directory at `dir` itself (fail closed with
                    // `InvalidInput`) from a non-directory strict ancestor (`Io(ENOTDIR)`).
                    match fs::symlink_metadata(&cursor) {
                        Ok(_) => {
                            return Err(LocalStoreError::InvalidInput(
                                "store root must be an existing directory",
                            ));
                        }
                        Err(err) => return Err(LocalStoreError::Io(err)),
                    }
                }
                Err(errno) => {
                    return Err(classify_ancestor_open_errno(
                        errno,
                        "unable to inspect ancestor directory for trust-anchor marker",
                    ));
                }
            }
        } else {
            match openat(CWD, &cursor, ancestor_preflight_open_flags(), Mode::empty()) {
                Ok(fd) => {
                    cur_fd = fd;
                    break;
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(rustix::io::Errno::NOTDIR) => {
                    return Err(LocalStoreError::Io(std::io::Error::from_raw_os_error(
                        rustix::io::Errno::NOTDIR.raw_os_error(),
                    )));
                }
                Err(errno) => {
                    return Err(classify_ancestor_open_errno(
                        errno,
                        "unable to inspect ancestor directory for trust-anchor marker",
                    ));
                }
            }
        }

        let Some(Component::Normal(name)) = cursor.components().next_back() else {
            return Err(LocalStoreError::Io(std::io::Error::from_raw_os_error(
                rustix::io::Errno::NOENT.raw_os_error(),
            )));
        };
        pending_rev.push(name.to_os_string());
        let _ = cursor.pop();
    }

    ensure_no_trust_anchor_marker_from_fd(&cur_fd, expected_kind, pending_rev.len())?;

    let dir_mode = Mode::RWXU;
    let mut cur_path = cursor;
    let mut highest_created_parent_id: Option<(u64, u64)> = None;
    while let Some(comp) = pending_rev.pop() {
        let remaining_after = pending_rev.len();
        before_component(&cur_path, comp.as_os_str())?;
        let created = match mkdirat(&cur_fd, comp.as_os_str(), dir_mode) {
            Ok(()) => true,
            Err(rustix::io::Errno::EXIST) => false,
            Err(errno) => {
                return Err(classify_ancestor_open_errno(
                    errno,
                    "unable to create store root directory",
                ));
            }
        };
        if should_record_highest_created_parent(created, highest_created_parent_id) {
            let parent_st = rustix::fs::fstat(&cur_fd).map_err(std::io::Error::from)?;
            highest_created_parent_id = Some((
                try_widen_to_u64(parent_st.st_dev, "negative parent device id")?,
                try_widen_to_u64(parent_st.st_ino, "negative parent inode id")?,
            ));
        }
        let next_fd = match openat(&cur_fd, comp.as_os_str(), leaf_open_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(errno) => {
                if should_fallback_to_ancestor_walk_open(errno, remaining_after, created) {
                    openat(
                        &cur_fd,
                        comp.as_os_str(),
                        ancestor_walk_open_flags(),
                        Mode::empty(),
                    )
                    .map_err(map_pinned_child_open_errno)?
                } else {
                    return Err(map_pinned_child_open_errno(errno));
                }
            }
        };
        verify_unix_dir_fd_owner_and_mode(&next_fd)?;
        if !created {
            ensure_no_trust_anchor_marker_from_fd(&next_fd, expected_kind, remaining_after)?;
        }
        cur_fd = next_fd;
        cur_path.push(&comp);
    }

    let root_id = pin_dir_identity_from_owned_fd(cur_fd)?;
    sync_pinned_store_root_and_ancestors(&abs, &root_id, highest_created_parent_id)?;
    Ok(root_id)
}

#[cfg(unix)]
pub(super) fn create_and_pin_store_root_durable(
    dir: &Path,
    expected_kind: &'static str,
) -> Result<DirIdentity, LocalStoreError> {
    create_and_pin_store_root_durable_with_hook(dir, expected_kind, |_, _| Ok(()))
}

fn preflight_existing_store_root(
    dir: &Path,
    expected_root_id: &DirIdentity,
) -> Result<(), LocalStoreError> {
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_root_id))?;
    #[cfg(unix)]
    {
        match rustix::fs::statat(
            &*expected_root_id.pin,
            STORE_KIND_FILE,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(_) => Ok(()),
            Err(rustix::io::Errno::NOENT) => Err(LocalStoreError::StoreNotFound),
            Err(errno) => Err(LocalStoreError::Io(std::io::Error::from(errno))),
        }
    }
    #[cfg(not(unix))]
    {
        preflight_existing_store_root_portable(dir)
    }
}

fn verify_locked_store_root(
    dir: &Path,
    expected_kind: &'static str,
    expected_root_id: &DirIdentity,
) -> Result<(), LocalStoreError> {
    ensure_no_trust_anchor_marker_pinned(dir, expected_root_id, expected_kind)?;
    let _ = verify_existing_plain_dir_with_identity(dir, Some(expected_root_id))?;
    #[cfg(unix)]
    let existing = read_regular_utf8_at_dir_fd(&*expected_root_id.pin, STORE_KIND_FILE, 128)?;
    #[cfg(not(unix))]
    let existing = {
        let marker_path = dir.join(STORE_KIND_FILE);
        read_regular_utf8_bounded(&marker_path, 128)?
    };
    let Some(raw) = existing else {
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
    preflight_existing_store_root(dir, expected_root_id)?;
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
    preflight_existing_store_root(dir, expected_root_id)?;
    let lock = SharedDirLock::acquire_in_existing_dir(dir, expected_root_id)?;
    verify_locked_store_root(dir, expected_kind, expected_root_id)?;
    Ok(lock)
}

/// Acquire a read-only shared lock on an already-opened store directory without creating
/// `.munio.lock` when absent, re-verifying root identity and `.munio-store-kind` under the lock.
pub(crate) fn lock_existing_store_shared_readonly(
    dir: &Path,
    expected_kind: &'static str,
    expected_root_id: &DirIdentity,
) -> Result<SharedDirLock, LocalStoreError> {
    preflight_existing_store_root(dir, expected_root_id)?;
    let lock = SharedDirLock::acquire_existing_in_dir(dir, expected_root_id)?;
    verify_locked_store_root(dir, expected_kind, expected_root_id)?;
    Ok(lock)
}

fn check_forbidden_existing_entries(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    expected_kind: &'static str,
    forbidden_existing_entries: &[&str],
) -> Result<(), LocalStoreError> {
    for &entry in forbidden_existing_entries {
        #[cfg(unix)]
        match rustix::fs::statat(
            &*expected_dir_id.pin,
            entry,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(_) => {
                return Err(LocalStoreError::StoreKindMismatch {
                    expected: expected_kind,
                    found: format!("conflicting layout entry `{entry}`"),
                });
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(errno) => return Err(LocalStoreError::Io(std::io::Error::from(errno))),
        }
        #[cfg(not(unix))]
        check_forbidden_entry_absent_portable(dir, expected_kind, entry)?;
    }
    #[cfg(unix)]
    let _ = dir;
    #[cfg(not(unix))]
    let _ = expected_dir_id;
    Ok(())
}

/// Open, pin, and validate an already-initialized local store directory for non-initializing
/// read-only access under a shared OS lock without creating missing directories, lock files, or
/// `.munio-store-kind` markers, and without reclaiming or mutating any files.
pub(crate) fn open_existing_store_root_shared(
    dir: &Path,
    expected_kind: &'static str,
    forbidden_existing_entries: &[&str],
) -> Result<(DirIdentity, SharedDirLock), LocalStoreError> {
    reject_parent_dir_components(dir)?;
    let root_id = capture_dir_identity(dir)?;
    ensure_no_trust_anchor_marker_pinned(dir, &root_id, expected_kind)?;
    check_forbidden_existing_entries(dir, &root_id, expected_kind, forbidden_existing_entries)?;
    let Some(raw) = read_regular_utf8_in_verified_dir(dir, &root_id, STORE_KIND_FILE, 128)? else {
        return Err(LocalStoreError::StoreNotFound);
    };
    validate_store_kind_marker(raw, expected_kind)?;
    let lock = SharedDirLock::acquire_existing_in_dir(dir, &root_id)?;
    verify_locked_store_root(dir, expected_kind, &root_id)?;
    check_forbidden_existing_entries(dir, &root_id, expected_kind, forbidden_existing_entries)?;
    Ok((root_id, lock))
}

fn preflight_uninitialized_dir_before_lock(
    dir: &Path,
    expected_dir_id: &DirIdentity,
    expected_kind: &'static str,
    forbidden_existing_entries: &[&str],
) -> Result<(), LocalStoreError> {
    if let Some(raw) =
        read_regular_utf8_in_verified_dir(dir, expected_dir_id, STORE_KIND_FILE, 128)?
    {
        return validate_store_kind_marker(raw, expected_kind);
    }

    for &entry in forbidden_existing_entries {
        #[cfg(unix)]
        match rustix::fs::statat(
            &*expected_dir_id.pin,
            entry,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(_) => {
                return Err(LocalStoreError::StoreKindMismatch {
                    expected: expected_kind,
                    found: format!("conflicting layout entry `{entry}`"),
                });
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(errno) => return Err(LocalStoreError::Io(std::io::Error::from(errno))),
        }
        #[cfg(not(unix))]
        check_forbidden_entry_absent_portable(dir, expected_kind, entry)?;
    }

    for_each_dir_entry_name_verified(dir, expected_dir_id, |name| {
        if name != ".munio.lock"
            && classify_orphan_init_artifact_bytes(name.as_encoded_bytes()).is_none()
        {
            return Err(LocalStoreError::InvalidInput(
                "cannot initialize store in a non-empty directory",
            ));
        }
        Ok(true)
    })?;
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
    #[cfg(unix)]
    let root_id = create_and_pin_store_root_durable(dir, expected_kind)?;
    #[cfg(not(unix))]
    let root_id = {
        ensure_store_root_not_symlink(dir)?;
        ensure_no_trust_anchor_marker_before_create(dir, expected_kind)?;
        ensure_dir_durable(dir)?;
        capture_dir_identity(dir)?
    };
    preflight_uninitialized_dir_before_lock(
        dir,
        &root_id,
        expected_kind,
        forbidden_existing_entries,
    )?;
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
    let root_id = capture_dir_identity(dir)?;
    preflight_existing_store_root(dir, &root_id)?;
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
    #[cfg(unix)]
    let existing_marker = read_regular_utf8_at_dir_fd(&*expected_dir_id.pin, STORE_KIND_FILE, 128)?;
    #[cfg(not(unix))]
    let existing_marker = {
        let marker_path = dir.join(STORE_KIND_FILE);
        read_regular_utf8_bounded(&marker_path, 128)?
    };
    if let Some(raw) = existing_marker {
        return validate_store_kind_marker(raw, expected_kind);
    }

    for &entry in forbidden_existing_entries {
        #[cfg(unix)]
        match rustix::fs::statat(
            &*expected_dir_id.pin,
            entry,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(_) => {
                return Err(LocalStoreError::StoreKindMismatch {
                    expected: expected_kind,
                    found: format!("conflicting layout entry `{entry}`"),
                });
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(errno) => return Err(LocalStoreError::Io(std::io::Error::from(errno))),
        }
        #[cfg(not(unix))]
        check_forbidden_entry_absent_portable(dir, expected_kind, entry)?;
    }

    for_each_dir_entry_name_verified(dir, expected_dir_id, |name| {
        if name != ".munio.lock" {
            return Err(LocalStoreError::InvalidInput(
                "cannot initialize store in a non-empty directory",
            ));
        }
        Ok(true)
    })?;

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

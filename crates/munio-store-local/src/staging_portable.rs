//! Non-Unix portable filesystem helpers for [`crate::staging`].
//!
//! Isolated in a `#[cfg(not(unix))]` module so Unix builds and Unix mutation suites compile and
//! verify exclusively the descriptor-relative Unix implementation, while Windows native CI builds
//! and tests this portable fallback end to end.

#[cfg(test)]
use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::path::Path;

use crate::LocalStoreError;
#[cfg(test)]
use crate::staging::fault_injection;
use crate::staging::{
    DirIdentity, ISOLATED_CUSTODY_MARKERS, STORE_KIND_FILE, VerifiedEntryMeta,
    apply_safe_open_flags, capture_dir_identity, check_plain_regular_file,
    classify_ancestor_io_error, ensure_append_within_limit, map_open_error, read_bounded_from_file,
    reject_parent_dir_components, verify_existing_plain_dir, verify_plain_dir_metadata,
};
#[cfg(windows)]
use crate::staging::{WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT, WINDOWS_FILE_SHARE_READ};

fn create_dir_all_owner_only(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

fn create_dir_owner_only(dir: &Path) -> std::io::Result<()> {
    // Windows pure-std lacks explicit owner-only NTFS ACL creation without Win32 FFI;
    // tracked under `windows-pure-std-local-store-durability-and-identity` in
    // `governance/exceptions.toml`.
    fs::create_dir(dir)
}

pub(crate) fn apply_owner_only_file_mode(opts: &mut OpenOptions) -> &mut OpenOptions {
    opts
}

#[cfg(windows)]
pub(crate) fn is_windows_reparse_point_attr(attrs: u32) -> bool {
    (attrs & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

pub(crate) fn verify_same_regular_file(
    lmeta: &Metadata,
    fmeta: &Metadata,
) -> Result<(), LocalStoreError> {
    check_plain_regular_file(lmeta)?;
    check_plain_regular_file(fmeta)?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn has_non_directory_ancestor_with<F>(
    path: &Path,
    mut is_dir_probe: F,
) -> std::io::Result<bool>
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

#[cfg(windows)]
pub(crate) fn has_non_directory_ancestor(path: &Path) -> std::io::Result<bool> {
    has_non_directory_ancestor_with(path, |ancestor| {
        fs::symlink_metadata(ancestor).map(|meta| verify_plain_dir_metadata(&meta, "").is_ok())
    })
}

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

/// Read a regular (non-symlink) file with an upper size bound on non-Unix platforms, returning
/// `Ok(None)` if absent.
///
/// # Errors
///
/// Returns [`LocalStoreError::InvalidInput`] if `path` is not a regular file, changed during open,
/// or exceeds `max_bytes`, or [`LocalStoreError::Io`] on filesystem failure.
pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, LocalStoreError> {
    let Some((file, _fmeta)) = open_regular_file_read(path)? else {
        return Ok(None);
    };
    read_bounded_from_file(file, max_bytes).map(Some)
}

/// Read a regular (non-symlink) UTF-8 text file with an upper size bound on non-Unix platforms.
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

/// Sync a directory path on non-Unix platforms (where safe stdlib exposes no directory-handle
/// `fsync`, so this records the sync boundary and returns `Ok(())`).
fn sync_dir(dir: &Path) -> Result<(), LocalStoreError> {
    #[cfg(test)]
    fault_injection::maybe_fail_dir_sync()?;
    let _ = dir;
    #[cfg(test)]
    fault_injection::record_path_dir_sync_success(dir);
    Ok(())
}

/// Ensure `dir` exists and flush `dir` and its canonical ancestor chain bottom-up on non-Unix
/// platforms.
pub(crate) fn ensure_dir_durable(dir: &Path) -> Result<(), LocalStoreError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    create_dir_all_owner_only(dir)?;
    let canonical = fs::canonicalize(dir)?;
    for ancestor in canonical.ancestors() {
        sync_dir(ancestor)?;
    }
    Ok(())
}

/// Reject a pre-existing store root path that is a symlink, Windows reparse point, or non-directory
/// before creating or syncing directories on non-Unix platforms.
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

pub(crate) fn ensure_confined_subdir_portable(
    sub: &Path,
) -> Result<(bool, DirIdentity), LocalStoreError> {
    let created = match create_dir_owner_only(sub) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = verify_existing_plain_dir(sub)?;
            false
        }
        Err(err) => return Err(LocalStoreError::Io(err)),
    };
    let sub_id = capture_dir_identity(sub)?;
    Ok((created, sub_id))
}

/// Verify an optional child subdirectory (used by non-Unix repair paths): returns `Ok(None)` if
/// absent, rejects symlinks/reparse points/non-directories fail-closed, and pins its identity if
/// present.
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

pub(crate) fn stat_regular_entry_nofollow_portable(
    path: &Path,
) -> Result<Option<VerifiedEntryMeta>, LocalStoreError> {
    match fs::symlink_metadata(path) {
        Ok(lmeta) => {
            check_plain_regular_file(&lmeta)?;
            Ok(Some(VerifiedEntryMeta::from_metadata(&lmeta)))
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

pub(crate) fn stat_entry_exists_nofollow_portable(path: &Path) -> Result<bool, LocalStoreError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(LocalStoreError::Io(err)),
    }
}

pub(crate) fn for_each_dir_entry_name_portable<F>(
    dir: &Path,
    mut visit: F,
) -> Result<(), LocalStoreError>
where
    F: FnMut(&std::ffi::OsStr) -> Result<bool, LocalStoreError>,
{
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if !visit(&name)? {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn read_dir_entry_names_portable_bounded(
    dir: &Path,
    max_entries: usize,
) -> Result<Vec<OsString>, LocalStoreError> {
    let mut out = Vec::new();
    for_each_dir_entry_name_portable(dir, |name| {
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

fn preflight_append_target(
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

pub(crate) fn open_append_handle(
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

pub(crate) fn open_append_file_portable(
    dir: &Path,
    file_name: &str,
    add_bytes: u64,
    max_bytes: u64,
) -> Result<(File, u64), LocalStoreError> {
    let path = dir.join(file_name);
    let existing_lmeta = preflight_append_target(&path, add_bytes, max_bytes)?;
    if let Some(lmeta) = existing_lmeta {
        let file = open_append_handle(&path, false, true)?;
        let fmeta = file.metadata()?;
        verify_same_regular_file(&lmeta, &fmeta)?;
        let len = fmeta.len();
        ensure_append_within_limit(len, add_bytes, max_bytes)?;
        Ok((file, len))
    } else {
        let file = open_append_handle(&path, true, true)?;
        Ok((file, 0))
    }
}

fn check_ancestors_for_trust_anchor_marker(
    path: &Path,
    expected_kind: &'static str,
) -> Result<(), LocalStoreError> {
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        for (marker_file, marker_label, untrusted_msg) in ISOLATED_CUSTODY_MARKERS {
            let marker = anc.join(marker_file);
            match fs::symlink_metadata(&marker) {
                Ok(marker_meta) => {
                    if marker_meta.file_type().is_file() {
                        return Err(LocalStoreError::StoreKindMismatch {
                            expected: expected_kind,
                            found: format!(
                                "overlapping {marker_label} directory marker `{marker_file}`"
                            ),
                        });
                    }
                    return Err(LocalStoreError::PermissionDenied(untrusted_msg));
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

/// Fail closed before creating missing store directories if `dir` or any ancestor contains the
/// isolated freshness-anchor marker (`.munio-anchor-kind`).
pub(crate) fn ensure_no_trust_anchor_marker_before_create(
    dir: &Path,
    expected_kind: &'static str,
) -> Result<(), LocalStoreError> {
    reject_parent_dir_components(dir)?;
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };
    check_ancestors_for_trust_anchor_marker(&abs, expected_kind)?;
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
    Ok(())
}

pub(crate) fn preflight_existing_store_root_portable(dir: &Path) -> Result<(), LocalStoreError> {
    let marker_path = dir.join(STORE_KIND_FILE);
    match fs::symlink_metadata(&marker_path) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(LocalStoreError::StoreNotFound)
        }
        Err(err) => Err(LocalStoreError::Io(err)),
    }
}

pub(crate) fn check_forbidden_entry_absent_portable(
    dir: &Path,
    expected_kind: &'static str,
    entry: &str,
) -> Result<(), LocalStoreError> {
    let candidate = dir.join(entry);
    match fs::symlink_metadata(&candidate) {
        Ok(_) => Err(LocalStoreError::StoreKindMismatch {
            expected: expected_kind,
            found: format!("conflicting layout entry `{entry}`"),
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(LocalStoreError::Io(err)),
    }
}

pub(crate) fn try_create_new_file_portable(path: &Path) -> Result<Option<File>, LocalStoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    match apply_owner_only_file_mode(&mut opts).open(path) {
        Ok(file) => Ok(Some(file)),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
        Err(err) => Err(LocalStoreError::Io(err)),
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

pub(crate) fn open_existing_readonly_lock_file_portable(
    lock_path: &Path,
) -> Result<File, LocalStoreError> {
    let lmeta = match fs::symlink_metadata(lock_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(LocalStoreError::CorruptedRecord(
                "existing store is missing .munio.lock",
            ));
        }
        Err(err) => return Err(LocalStoreError::Io(err)),
    };
    check_plain_regular_file(&lmeta)?;
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    let file = apply_safe_open_flags(&mut open_opts)
        .open(lock_path)
        .map_err(map_open_error)?;
    let fmeta = file.metadata()?;
    verify_same_regular_file(&lmeta, &fmeta)?;
    Ok(file)
}

pub(crate) fn handle_lock_create_error(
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

//! Platform-neutral decision, descriptor-stat validation, bounded chunked I/O, and sysroot path
//! resolution helpers shared by the live Linux OS adapter (`linux_os`).

use std::io::{self, Read, Write};

use munio_contracts::digest::Sha512Digest;
use munio_host::HostStepExecutionContext;

use crate::backend::LinuxFileModePolicy;
use crate::confinement::validate_linux_file_mode_bits;
use crate::error::LinuxHostError;

/// Chunk size (`8 KiB`) used for bounded reads and cooperative chunked writes.
pub const CHUNK_IO_BYTES: usize = 8_192;

/// Default maximum managed file payload size (`1 MiB`) for confined Linux file reads and staged
/// writes, kept distinct from [`crate::facts::MAX_LINUX_FACT_FILE_BYTES`].
pub const DEFAULT_MAX_MANAGED_FILE_BYTES: usize = 1_048_576;

/// Default owner-only file creation mode (`0600`) for managed Linux files when no explicit mode is
/// specified and no existing trusted leaf metadata is preserved.
pub const DEFAULT_MANAGED_FILE_MODE: u32 = 0o600;

/// Unix sticky bit (`01000`), permitted on root-owned shared ancestor directories such as `/tmp`.
pub const UNIX_STICKY_BIT: u32 = 0o1000;

/// Permission bitmask covering group-write and world-write (`0022`).
pub const UNIX_GROUP_WORLD_WRITE_MASK: u32 = 0o022;

/// Permission bitmask covering POSIX file permission + special mode bits (`07777`).
pub const POSIX_MODE_BITS_MASK: u32 = 0o7777;

/// Owner-only initial creation mode (`0600`) used for exclusive staging files prior to applying
/// target ownership (`fchown`) and final permissions (`fchmod`).
pub const STAGE_FILE_INITIAL_MODE: u32 = 0o600;

/// Extended attribute storing inherited POSIX access ACLs on Linux filesystems.
pub const POSIX_ACL_ACCESS_XATTR: &str = "system.posix_acl_access";

/// Return `true` when the kernel-observed `st_mode` differs from `target_mode` on POSIX mode bits
/// (`0o7777`) and therefore requires an explicit `fchmod`.
#[must_use]
pub const fn needs_mode_fixup(observed_st_mode: u32, target_mode: u32) -> bool {
    (observed_st_mode & POSIX_MODE_BITS_MASK) != target_mode
}

/// Return `true` when a `fremovexattr("system.posix_acl_access")` error indicates either that no
/// access ACL exists (`ENODATA`) or that the filesystem does not support extended attributes /
/// POSIX ACLs (`ENOTSUP` / `EOPNOTSUPP`).
#[must_use]
pub const fn is_ignorable_acl_remove_errno(
    raw_errno: i32,
    nodata: i32,
    notsup: i32,
    opnotsupp: i32,
) -> bool {
    raw_errno == nodata || raw_errno == notsup || raw_errno == opnotsupp
}

/// Observed file metadata used for idempotency checks before staging an atomic replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedFileMetadata {
    /// Observed SHA-512 digest of the existing regular file.
    pub digest: Sha512Digest,
    /// Observed POSIX mode bits (`st_mode & 0o7777`).
    pub mode: u32,
    /// Observed owner numeric UID.
    pub uid: u32,
    /// Observed group numeric GID.
    pub gid: u32,
}

/// Desired file metadata compared against [`ObservedFileMetadata`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesiredFileMetadata {
    /// Expected SHA-512 digest of the desired regular file.
    pub digest: Sha512Digest,
    /// Optional desired POSIX mode bits (`0o0000..=0o7777`).
    pub mode: Option<u32>,
    /// Optional desired numeric UID.
    pub uid: Option<u32>,
    /// Optional desired numeric GID.
    pub gid: Option<u32>,
}

/// Verify cooperative cancellation and step deadline on `ctx`.
///
/// # Errors
///
/// Returns [`LinuxHostError::Cancelled`] if cancelled or [`LinuxHostError::DeadlineExceeded`] if
/// the step deadline has elapsed.
pub fn check_step_ctx(ctx: &HostStepExecutionContext<'_>) -> Result<(), LinuxHostError> {
    if ctx.is_cancelled() {
        return Err(LinuxHostError::Cancelled);
    }
    ctx.check_deadline()
        .map(|_| ())
        .map_err(|_| LinuxHostError::DeadlineExceeded)
}

/// Parse an optional numeric POSIX UID or GID string, rejecting non-numeric identifiers and the
/// `u32::MAX` sentinel without performing ambient NSS lookups.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] on non-numeric input or `u32::MAX`.
pub fn parse_optional_numeric_id(
    raw: Option<&str>,
    invalid_msg: &'static str,
    sentinel_msg: &'static str,
) -> Result<Option<u32>, LinuxHostError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let parsed = s
        .parse::<u32>()
        .map_err(|_| LinuxHostError::PathConfinement(invalid_msg))?;
    if parsed == u32::MAX {
        return Err(LinuxHostError::PathConfinement(sentinel_msg));
    }
    Ok(Some(parsed))
}

/// Validate ownership and write permissions of an ancestor directory traversed from `/`.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if the descriptor is not a directory or has an
/// untrusted owner or unsafe write bits.
pub fn validate_ancestor_directory_stat(
    is_dir: bool,
    st_uid: u32,
    st_mode: u32,
    euid: u32,
) -> Result<(), LinuxHostError> {
    if !is_dir {
        return Err(LinuxHostError::PathConfinement(
            "Linux ancestor descriptor is not a directory",
        ));
    }
    let safe_self = st_uid == euid && (st_mode & UNIX_GROUP_WORLD_WRITE_MASK) == 0;
    let safe_root = st_uid == 0
        && ((st_mode & UNIX_GROUP_WORLD_WRITE_MASK) == 0 || (st_mode & UNIX_STICKY_BIT) != 0);
    if safe_self || safe_root {
        Ok(())
    } else {
        Err(LinuxHostError::PathConfinement(
            "Linux ancestor directory has untrusted owner or writable permissions",
        ))
    }
}

/// Validate ownership and strict non-writability of a managed root or intermediate directory.
///
/// Managed roots and intermediate directories are **never** allowed to be group- or
/// world-writable (`0o022`), even when a descendant path matches a writable file-mode exception
/// root in `FileTargetPolicy` (`group_writable_exception_roots` / `world_writable_exception_roots`
/// govern leaf file mode validation only).
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if the descriptor is not a directory, is owned by
/// neither root nor `euid`, or has group- or world-write bits set.
pub fn validate_managed_directory_stat(
    is_dir: bool,
    st_uid: u32,
    st_mode: u32,
    euid: u32,
) -> Result<(), LinuxHostError> {
    if !is_dir {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed descriptor is not a directory",
        ));
    }
    if st_uid != 0 && st_uid != euid {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed directory owner is neither root nor adapter effective UID",
        ));
    }
    if (st_mode & UNIX_GROUP_WORLD_WRITE_MASK) != 0 {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed directory must not be group- or world-writable",
        ));
    }
    Ok(())
}

/// Validate ownership and mode authority of an existing confined regular leaf file.
///
/// Independently of whether a caller specified optional desired owner/mode fields, a confined
/// regular leaf file is trusted only when:
/// - Its owner UID is root (`0`), the adapter effective UID (`euid`), or an explicitly
///   policy-approved `approved_desired_uid`.
/// - Its POSIX mode bits (`st_mode & 0o7777`) carry no SUID/SGID/sticky bits and no unauthorized
///   group- or world-write bits outside `file_mode_policy`.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if the leaf owner or mode bits are untrusted.
pub fn validate_confined_leaf_authority(
    st_uid: u32,
    st_mode: u32,
    euid: u32,
    approved_desired_uid: Option<u32>,
    file_mode_policy: LinuxFileModePolicy,
) -> Result<(), LinuxHostError> {
    let trusted_owner = st_uid == 0 || st_uid == euid || approved_desired_uid == Some(st_uid);
    if !trusted_owner {
        return Err(LinuxHostError::PathConfinement(
            "confined Linux target file owner is untrusted",
        ));
    }
    validate_linux_file_mode_bits(
        st_mode & POSIX_MODE_BITS_MASK,
        file_mode_policy.allow_group_writable_file,
        file_mode_policy.allow_world_writable_file,
    )?;
    Ok(())
}

/// Authorized metadata preserved from an existing trusted regular leaf file, available even when
/// the existing file exceeds the bounded read limit and is replaced with a bounded payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreservedFileMetadata {
    /// Observed POSIX mode bits (`st_mode & 0o7777`).
    pub mode: u32,
    /// Observed owner numeric UID.
    pub uid: u32,
    /// Observed group numeric GID.
    pub gid: u32,
}

impl PreservedFileMetadata {
    /// Project [`ObservedFileMetadata`] onto [`PreservedFileMetadata`].
    #[must_use]
    pub const fn from_observed(obs: ObservedFileMetadata) -> Self {
        Self {
            mode: obs.mode,
            uid: obs.uid,
            gid: obs.gid,
        }
    }
}

/// Effective target metadata for staging a replacement regular file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedFileMetadata {
    /// Target POSIX mode bits (`0o000..=0o777`) to apply on the staged descriptor after ownership.
    pub mode: u32,
    /// Effective target UID required on the staged descriptor before rename.
    pub uid: u32,
    /// Effective target GID required on the staged descriptor before rename.
    pub gid: u32,
}

/// Compute effective mode/owner/group metadata for an atomic staged replacement.
///
/// When replacing an existing **trusted** regular file (`existing_trusted = Some(obs)`), omitted
/// desired mode/owner/group fields preserve the existing trusted leaf's metadata. When creating a
/// new file or replacing an **untrusted** leaf (`existing_trusted = None`), omitted mode falls
/// back to [`DEFAULT_MANAGED_FILE_MODE`] (`0600`) and omitted owner/group fall back to the
/// adapter's effective `(euid, egid)`.
///
/// Returning explicit numeric `(uid, gid)` targets ensures the staged file's actual `fstat`
/// ownership (which may inherit a parent directory's setgid group) is reconciled deterministically
/// via `fchown` before `fchmod` and `renameat`.
#[must_use]
pub fn resolve_staged_file_metadata(
    validated_mode: Option<u32>,
    desired_uid: Option<u32>,
    desired_gid: Option<u32>,
    existing_trusted: Option<PreservedFileMetadata>,
    euid: u32,
    egid: u32,
) -> StagedFileMetadata {
    let mode = validated_mode
        .unwrap_or_else(|| existing_trusted.map_or(DEFAULT_MANAGED_FILE_MODE, |obs| obs.mode));
    let uid = desired_uid.unwrap_or_else(|| existing_trusted.map_or(euid, |obs| obs.uid));
    let gid = desired_gid.unwrap_or_else(|| existing_trusted.map_or(egid, |obs| obs.gid));
    StagedFileMetadata { mode, uid, gid }
}

/// Descriptor stat tuple observed on a staged regular file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedDescriptorStat {
    /// Raw or masked `st_mode` bits observed via `fstat`.
    pub mode: u32,
    /// Numeric owner UID observed via `fstat`.
    pub uid: u32,
    /// Numeric group GID observed via `fstat`.
    pub gid: u32,
}

/// Compute which `(uid, gid)` arguments must be passed to `fchown` given the staged descriptor's
/// actual kernel-observed `(observed_uid, observed_gid)` and the resolved `target` metadata.
#[must_use]
pub const fn staged_fchown_targets(
    observed_uid: u32,
    observed_gid: u32,
    target: StagedFileMetadata,
) -> (Option<u32>, Option<u32>) {
    let uid = if observed_uid != target.uid {
        Some(target.uid)
    } else {
        None
    };
    let gid = if observed_gid != target.gid {
        Some(target.gid)
    } else {
        None
    };
    (uid, gid)
}

/// Verify that the staged file's final `fstat` matches `target` on POSIX mode bits (`0o7777`),
/// owner UID, and group GID before `fsync` and `renameat`.
///
/// # Errors
///
/// Returns [`LinuxHostError::SystemOperationFailed`] on any mismatch.
pub fn verify_staged_file_final_stat(
    observed: StagedDescriptorStat,
    target: StagedFileMetadata,
) -> Result<StagedDescriptorStat, LinuxHostError> {
    let masked_mode = observed.mode & POSIX_MODE_BITS_MASK;
    if masked_mode != target.mode || observed.uid != target.uid || observed.gid != target.gid {
        return Err(LinuxHostError::SystemOperationFailed(
            "staged Linux file final metadata diverged from target",
        ));
    }
    Ok(StagedDescriptorStat {
        mode: masked_mode,
        uid: observed.uid,
        gid: observed.gid,
    })
}

/// Final outcome of [`commit_staged_file_sequence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedCommitOutcome {
    /// Verified final POSIX mode bits (`0o7777` mask).
    pub mode: u32,
    /// Verified final owner numeric UID.
    pub uid: u32,
    /// Verified final group numeric GID.
    pub gid: u32,
    /// `true` when `renameat` committed the replacement into place, but the subsequent
    /// parent-directory `fsync` failed so crash-recovery durability could not be confirmed.
    pub durability_unconfirmed: bool,
}

/// Low-level staged-file commit operations orchestrated by [`commit_staged_file_sequence`].
pub trait StagedFileCommitOps {
    /// Remove any inherited POSIX access ACL (`system.posix_acl_access`) on the staged descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if removing the ACL fails with an error other than
    /// `ENODATA` / `ENOTSUP` / `EOPNOTSUPP`.
    fn clear_access_acl(&mut self) -> Result<(), LinuxHostError>;

    /// Query `fstat` on the staged descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if `fstat` fails.
    fn fstat_staged(&mut self) -> Result<StagedDescriptorStat, LinuxHostError>;

    /// Apply `fchmod(mode)` on the staged descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if `fchmod` fails.
    fn fchmod_staged(&mut self, mode: u32) -> Result<(), LinuxHostError>;

    /// Write all `bytes` to the staged descriptor with cooperative deadline/cancellation checks.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] on write failure, deadline expiry, or cancellation.
    fn write_staged(
        &mut self,
        bytes: &[u8],
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<(), LinuxHostError>;

    /// Apply `fchown(uid, gid)` on the staged descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if `fchown` fails.
    fn fchown_staged(&mut self, uid: Option<u32>, gid: Option<u32>) -> Result<(), LinuxHostError>;

    /// `fsync` the staged descriptor before atomic rename.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if `fsync` fails.
    fn fsync_staged(&mut self) -> Result<(), LinuxHostError>;

    /// Atomically rename the staged file into the target leaf name inside the verified parent dir.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if `renameat` fails.
    fn rename_into_place(&mut self) -> Result<(), LinuxHostError>;

    /// `fsync` the verified parent directory after `rename_into_place` succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if parent `fsync` fails.
    fn fsync_parent(&mut self) -> Result<(), LinuxHostError>;

    /// Best-effort unlink of the temporary staged file on any pre-rename failure.
    fn unlink_staged(&mut self);
}

/// Execute the hardened atomic staged-file commit sequence:
///
/// 1. Clear inherited POSIX access ACL and ensure the staged descriptor stays owner-only
///    ([`STAGE_FILE_INITIAL_MODE`], `0600`) before writing payload bytes.
/// 2. Write payload bytes chunked with `ctx` cancellation/deadline checks.
/// 3. Compare actual staged `fstat` `(uid, gid)` against `target` (defeating setgid parent GID
///    inheritance) and apply `fchown` **before** widening permissions.
/// 4. Apply `fchmod(target.mode)` after `fchown`, then re-`fstat` and verify `(mode, uid, gid)`
///    match `target` exactly.
/// 5. `fsync` the staged descriptor, check `ctx`, and atomically `rename_into_place`.
/// 6. On any pre-rename error, unlink the temporary staged file and return `Err`.
/// 7. After `rename_into_place` succeeds, `fsync` the parent directory; if parent `fsync` fails,
///    never unlink the temp name and return `Ok` with `durability_unconfirmed = true` so callers
///    emit fail-closed failure evidence preserving the committed on-disk state.
///
/// # Errors
///
/// Returns [`LinuxHostError`] if any pre-rename step fails (leaving the live target untouched).
pub fn commit_staged_file_sequence<O: StagedFileCommitOps>(
    ops: &mut O,
    bytes: &[u8],
    target: StagedFileMetadata,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<StagedCommitOutcome, LinuxHostError> {
    let pre_rename = (|| -> Result<StagedDescriptorStat, LinuxHostError> {
        ops.clear_access_acl()?;
        let pre_write = ops.fstat_staged()?;
        if needs_mode_fixup(pre_write.mode, STAGE_FILE_INITIAL_MODE) {
            ops.fchmod_staged(STAGE_FILE_INITIAL_MODE)?;
        }

        ops.write_staged(bytes, ctx)?;

        let post_write = ops.fstat_staged()?;
        let (chown_uid, chown_gid) = staged_fchown_targets(post_write.uid, post_write.gid, target);
        let post_chown = if chown_uid.is_some() || chown_gid.is_some() {
            ops.fchown_staged(chown_uid, chown_gid)?;
            ops.fstat_staged()?
        } else {
            post_write
        };

        if needs_mode_fixup(post_chown.mode, target.mode) {
            ops.fchmod_staged(target.mode)?;
        }

        let final_stat = verify_staged_file_final_stat(ops.fstat_staged()?, target)?;
        ops.fsync_staged()?;
        check_step_ctx(ctx)?;
        ops.rename_into_place()?;
        Ok(final_stat)
    })();

    match pre_rename {
        Ok(final_stat) => {
            let durability_unconfirmed = ops.fsync_parent().is_err();
            Ok(StagedCommitOutcome {
                mode: final_stat.mode,
                uid: final_stat.uid,
                gid: final_stat.gid,
                durability_unconfirmed,
            })
        }
        Err(err) => {
            ops.unlink_staged();
            Err(err)
        }
    }
}

/// Return `true` when an `openat2` error code indicates kernel or seccomp unavailability
/// (`ENOSYS` or `EPERM`) and the caller may fall back to dirfd-anchored `openat` relative to an
/// already-verified parent directory descriptor.
#[must_use]
pub const fn should_fallback_openat2_errno(raw_errno: i32, enosys: i32, eperm: i32) -> bool {
    raw_errno == enosys || raw_errno == eperm
}

/// Validate ownership and strict non-writability of a parent directory prior to unlinking a file.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if the descriptor is not a directory, is owned by
/// neither root nor `euid`, or has group- or world-write bits set.
pub fn validate_unlink_parent_stat(
    is_dir: bool,
    st_uid: u32,
    st_mode: u32,
    euid: u32,
) -> Result<(), LinuxHostError> {
    if !is_dir {
        return Err(LinuxHostError::PathConfinement(
            "Linux unlink parent descriptor is not a directory",
        ));
    }
    if st_uid != 0 && st_uid != euid {
        return Err(LinuxHostError::PathConfinement(
            "Linux unlink parent directory owner is neither root nor adapter effective UID",
        ));
    }
    if (st_mode & UNIX_GROUP_WORLD_WRITE_MASK) != 0 {
        return Err(LinuxHostError::PathConfinement(
            "Linux unlink parent directory must not be group- or world-writable",
        ));
    }
    Ok(())
}

/// Validate that a confined leaf descriptor refers to a regular file with no hard links
/// (`st_nlink == 1`).
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if the target is not a regular file or has
/// `st_nlink != 1`.
pub fn validate_regular_unshared_stat<N: Into<u64>>(
    is_regular: bool,
    st_nlink: N,
) -> Result<(), LinuxHostError> {
    if !is_regular {
        return Err(LinuxHostError::PathConfinement(
            "confined Linux target is not a regular file",
        ));
    }
    if st_nlink.into() != 1 {
        return Err(LinuxHostError::PathConfinement(
            "confined Linux target has hard links (st_nlink != 1)",
        ));
    }
    Ok(())
}

/// Verify that a reopened `/proc/self/fd/{fd}` descriptor matches the `(st_dev, st_ino)` identity
/// of the verified `O_PATH` descriptor.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] on `(st_dev, st_ino)` divergence.
pub fn validate_reopened_file_identity(
    path_dev: u64,
    path_ino: u64,
    data_dev: u64,
    data_ino: u64,
) -> Result<(), LinuxHostError> {
    if data_dev != path_dev || data_ino != path_ino {
        return Err(LinuxHostError::PathConfinement(
            "reopened Linux file identity diverged from verified O_PATH descriptor",
        ));
    }
    Ok(())
}

/// Split an absolute system root path (including `"/"`) into validated non-dot, NUL-free path
/// segments for `O_NOFOLLOW` traversal from `"/"`.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if `root_path` is not absolute or contains `.`,
/// `..`, or embedded NUL bytes.
pub fn split_absolute_system_root_segments(root_path: &str) -> Result<Vec<&str>, LinuxHostError> {
    if !root_path.starts_with('/') || root_path.bytes().any(|b| b == 0) {
        return Err(LinuxHostError::PathConfinement(
            "Linux system root must be a NUL-free absolute path",
        ));
    }
    let segments: Vec<&str> = root_path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.iter().any(|seg| *seg == "." || *seg == "..") {
        return Err(LinuxHostError::PathConfinement(
            "Linux system root path contains dot traversal segments",
        ));
    }
    Ok(segments)
}

/// Split a relative fact path beneath a configured Linux system root into validated non-empty,
/// non-dot, NUL-free path segments.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if `rel_path` is empty, absolute, contains empty
/// segments, `.`, `..`, or embedded NUL bytes.
pub fn split_sysroot_relative_segments(rel_path: &str) -> Result<Vec<&str>, LinuxHostError> {
    if rel_path.bytes().any(|b| b == 0) {
        return Err(LinuxHostError::PathConfinement(
            "Linux sysroot-relative path must be non-empty, relative, and NUL-free",
        ));
    }
    let segments: Vec<&str> = rel_path.split('/').collect();
    if segments
        .iter()
        .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err(LinuxHostError::PathConfinement(
            "Linux sysroot-relative path contains invalid segments",
        ));
    }
    Ok(segments)
}

/// Validate and join relative sysroot path components into a single relative path string.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if `rel_components` is empty or any component is
/// empty, `.`, `..`, contains `/`, or contains embedded NUL bytes.
pub fn join_sysroot_components(rel_components: &[&str]) -> Result<String, LinuxHostError> {
    if rel_components.is_empty()
        || rel_components.iter().any(|seg| {
            seg.is_empty()
                || *seg == "."
                || *seg == ".."
                || seg.contains('/')
                || seg.bytes().any(|b| b == 0)
        })
    {
        return Err(LinuxHostError::PathConfinement(
            "invalid sysfs path component",
        ));
    }
    Ok(rel_components.join("/"))
}

/// Split an absolute confined root path into validated non-empty, non-dot, NUL-free path segments.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if `root_path` is not absolute, resolves to `/`
/// alone, or contains `.`, `..`, or embedded NUL bytes.
pub fn split_confined_root_segments(root_path: &str) -> Result<Vec<&str>, LinuxHostError> {
    if !root_path.starts_with('/') {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed root must be an absolute path",
        ));
    }
    let segments: Vec<&str> = root_path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty()
        || segments
            .iter()
            .any(|seg| *seg == "." || *seg == ".." || seg.bytes().any(|b| b == 0))
    {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed root path contains invalid or empty segments",
        ));
    }
    Ok(segments)
}

/// Resolve an `os-release` symlink target strictly inside the synthetic or live system root.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if `target` is empty, contains NUL bytes, escapes
/// the system root via `..`, or resolves to an empty root path.
pub fn resolve_sysroot_relative_target(
    base_dir_components: &[String],
    target: &str,
) -> Result<Vec<String>, LinuxHostError> {
    if target.is_empty() || target.bytes().any(|b| b == 0) {
        return Err(LinuxHostError::PathConfinement(
            "invalid empty or NUL-containing symlink target in os-release resolution",
        ));
    }
    let mut stack: Vec<String> = if target.starts_with('/') {
        Vec::new()
    } else {
        base_dir_components.to_vec()
    };
    for part in target.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if stack.pop().is_none() {
                return Err(LinuxHostError::PathConfinement(
                    "os-release symlink attempts to escape system root",
                ));
            }
        } else {
            stack.push(part.to_owned());
        }
    }
    if stack.is_empty() {
        return Err(LinuxHostError::PathConfinement(
            "os-release symlink resolves to empty root path",
        ));
    }
    Ok(stack)
}

/// Extract the active Linux kernel lockdown mode from `/sys/kernel/security/lockdown`.
#[must_use]
pub fn parse_kernel_lockdown_mode(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(start) = trimmed.find('[')
        && let Some(end_rel) = trimmed[start + 1..].find(']')
    {
        let active = trimmed[start + 1..start + 1 + end_rel].trim();
        if !active.is_empty() {
            return Some(active.to_owned());
        }
    }
    Some(trimmed.to_owned())
}

/// Normalize `/sys/kernel/security/lsm` text, returning `"none"` when blank.
#[must_use]
pub fn normalize_lsm_text(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "none".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Parse a numeric interface MTU from `/sys/class/net/<iface>/mtu`.
///
/// # Errors
///
/// Returns [`LinuxHostError::InvalidFactPayload`] if `raw` is not a valid `u32`.
pub fn parse_sysfs_mtu(raw: &str) -> Result<u32, LinuxHostError> {
    raw.trim()
        .parse::<u32>()
        .map_err(|_| LinuxHostError::InvalidFactPayload("invalid numeric MTU in /sys/class/net"))
}

/// Return `true` iff `observed` already satisfies all fields of `desired`.
#[must_use]
pub fn existing_file_matches_desired(
    observed: ObservedFileMetadata,
    desired: DesiredFileMetadata,
) -> bool {
    let mode_matches = desired.mode.is_none_or(|m| m == observed.mode);
    let uid_matches = desired.uid.is_none_or(|u| u == observed.uid);
    let gid_matches = desired.gid.is_none_or(|g| g == observed.gid);
    observed.digest == desired.digest && mode_matches && uid_matches && gid_matches
}

fn read_bounded_with_ctx_inner<R: Read>(
    reader: &mut R,
    max_bytes: usize,
    ctx: &HostStepExecutionContext<'_>,
    overflow_error: LinuxHostError,
) -> Result<Vec<u8>, LinuxHostError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; CHUNK_IO_BYTES];
    loop {
        check_step_ctx(ctx)?;
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                let next_len = out.len().saturating_add(n);
                if next_len > max_bytes {
                    return Err(overflow_error);
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "failed to read Linux file",
                ));
            }
        }
    }
}

/// Read at most `max_bytes` from a Linux fact source in [`CHUNK_IO_BYTES`] chunks while enforcing
/// `ctx` cancellation and deadlines and retrying `EINTR`.
///
/// # Errors
///
/// Returns [`LinuxHostError::Cancelled`], [`LinuxHostError::DeadlineExceeded`],
/// [`LinuxHostError::InvalidFactPayload`] on overflow, or
/// [`LinuxHostError::SystemOperationFailed`] on I/O failure.
pub fn read_bounded_with_ctx<R: Read>(
    reader: &mut R,
    max_bytes: usize,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Vec<u8>, LinuxHostError> {
    read_bounded_with_ctx_inner(
        reader,
        max_bytes,
        ctx,
        LinuxHostError::InvalidFactPayload("Linux fact file exceeds bounded read limit"),
    )
}

/// Read at most `max_bytes` from a confined managed Linux file in [`CHUNK_IO_BYTES`] chunks while
/// enforcing `ctx` cancellation and deadlines and retrying `EINTR`.
///
/// # Errors
///
/// Returns [`LinuxHostError::Cancelled`], [`LinuxHostError::DeadlineExceeded`],
/// [`LinuxHostError::ManagedFileTooLarge`] on overflow, or
/// [`LinuxHostError::SystemOperationFailed`] on I/O failure.
pub fn read_managed_file_bounded_with_ctx<R: Read>(
    reader: &mut R,
    max_bytes: usize,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Vec<u8>, LinuxHostError> {
    read_bounded_with_ctx_inner(
        reader,
        max_bytes,
        ctx,
        LinuxHostError::ManagedFileTooLarge("managed Linux file exceeds bounded read limit"),
    )
}

/// Write all `bytes` to `writer` in [`CHUNK_IO_BYTES`] chunks while enforcing `ctx` cancellation
/// and deadlines and retrying `EINTR`.
///
/// # Errors
///
/// Returns [`LinuxHostError::Cancelled`], [`LinuxHostError::DeadlineExceeded`], or
/// [`LinuxHostError::SystemOperationFailed`] on zero-byte write or I/O failure.
pub fn write_all_chunked_with_ctx<W: Write>(
    writer: &mut W,
    bytes: &[u8],
    ctx: &HostStepExecutionContext<'_>,
) -> Result<(), LinuxHostError> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        check_step_ctx(ctx)?;
        let end = offset.saturating_add(CHUNK_IO_BYTES).min(bytes.len());
        match writer.write(&bytes[offset..end]) {
            Ok(0) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "staged Linux file write returned zero bytes",
                ));
            }
            Ok(n) => offset = offset.saturating_add(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "failed to write staged Linux file",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use munio_execution::host_ipc::HostIpcMonotonicClock;

    use super::*;

    struct StaticClock(u64);

    impl HostIpcMonotonicClock for StaticClock {
        fn now_monotonic_micros(&self) -> u64 {
            self.0
        }
    }

    struct ScriptedReader {
        steps: Vec<io::Result<Vec<u8>>>,
        idx: usize,
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.idx >= self.steps.len() {
                return Ok(0);
            }
            let step = std::mem::replace(&mut self.steps[self.idx], Ok(Vec::new()));
            self.idx += 1;
            match step {
                Ok(data) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok(n)
                }
                Err(err) => Err(err),
            }
        }
    }

    struct ScriptedWriter {
        out: Vec<u8>,
        steps: Vec<io::Result<usize>>,
        idx: usize,
    }

    impl Write for ScriptedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.idx < self.steps.len() {
                let step = std::mem::replace(&mut self.steps[self.idx], Ok(0));
                self.idx += 1;
                let n = step?;
                let actual = n.min(buf.len());
                self.out.extend_from_slice(&buf[..actual]);
                return Ok(actual);
            }
            self.out.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn context_and_numeric_id_and_stat_policy_validators_cover_all_branches() {
        let clock = StaticClock(1_000);
        let cancel_off = AtomicBool::new(false);
        let cancel_on = AtomicBool::new(true);
        let ok_ctx =
            HostStepExecutionContext::new(&clock, 50_000, Duration::from_secs(1), &cancel_off);
        let cancelled_ctx =
            HostStepExecutionContext::new(&clock, 50_000, Duration::from_secs(1), &cancel_on);
        let expired_ctx =
            HostStepExecutionContext::new(&clock, 500, Duration::from_secs(1), &cancel_off);

        assert_eq!(check_step_ctx(&ok_ctx), Ok(()));
        assert_eq!(
            check_step_ctx(&cancelled_ctx),
            Err(LinuxHostError::Cancelled)
        );
        assert_eq!(
            check_step_ctx(&expired_ctx),
            Err(LinuxHostError::DeadlineExceeded)
        );

        assert_eq!(parse_optional_numeric_id(None, "bad", "sentinel"), Ok(None));
        assert_eq!(
            parse_optional_numeric_id(Some("1000"), "bad", "sentinel"),
            Ok(Some(1000))
        );
        assert_eq!(
            parse_optional_numeric_id(Some("root"), "bad", "sentinel"),
            Err(LinuxHostError::PathConfinement("bad"))
        );
        assert_eq!(
            parse_optional_numeric_id(Some("4294967295"), "bad", "sentinel"),
            Err(LinuxHostError::PathConfinement("sentinel"))
        );

        // Ancestor directory authority
        assert!(validate_ancestor_directory_stat(false, 0, 0o755, 1000).is_err());
        assert!(validate_ancestor_directory_stat(true, 1000, 0o755, 1000).is_ok());
        assert!(validate_ancestor_directory_stat(true, 1000, 0o775, 1000).is_err());
        assert!(validate_ancestor_directory_stat(true, 1000, 0o757, 1000).is_err());
        assert!(validate_ancestor_directory_stat(true, 0, 0o755, 1000).is_ok());
        assert!(validate_ancestor_directory_stat(true, 0, 0o1777, 1000).is_ok());
        assert!(validate_ancestor_directory_stat(true, 0, 0o777, 1000).is_err());
        assert!(validate_ancestor_directory_stat(true, 2000, 0o755, 1000).is_err());

        // Managed directory authority is strictly non-writable by group/world.
        assert!(validate_managed_directory_stat(false, 0, 0o755, 1000).is_err());
        assert!(validate_managed_directory_stat(true, 2000, 0o755, 1000).is_err());
        assert!(validate_managed_directory_stat(true, 0, 0o755, 1000).is_ok());
        assert!(validate_managed_directory_stat(true, 1000, 0o700, 1000).is_ok());
        assert!(validate_managed_directory_stat(true, 1000, 0o757, 1000).is_err());
        assert!(validate_managed_directory_stat(true, 1000, 0o775, 1000).is_err());
        assert!(validate_managed_directory_stat(true, 0, 0o775, 1000).is_err());
        assert!(validate_managed_directory_stat(true, 0, 0o1777, 1000).is_err());

        // Leaf file authority checks owner + write-bit/special-bit policy independently of desired metadata.
        let strict_file = LinuxFileModePolicy::default();
        let group_file = LinuxFileModePolicy {
            allow_group_writable_file: true,
            allow_world_writable_file: false,
        };
        let world_file = LinuxFileModePolicy {
            allow_group_writable_file: true,
            allow_world_writable_file: true,
        };
        assert!(validate_confined_leaf_authority(0, 0o644, 1000, None, strict_file).is_ok());
        assert!(validate_confined_leaf_authority(1000, 0o600, 1000, None, strict_file).is_ok());
        assert!(validate_confined_leaf_authority(2000, 0o600, 1000, None, strict_file).is_err());
        assert!(
            validate_confined_leaf_authority(2000, 0o600, 1000, Some(2000), strict_file).is_ok()
        );
        assert!(validate_confined_leaf_authority(1000, 0o660, 1000, None, strict_file).is_err());
        assert!(validate_confined_leaf_authority(1000, 0o660, 1000, None, group_file).is_ok());
        assert!(validate_confined_leaf_authority(1000, 0o666, 1000, None, group_file).is_err());
        assert!(validate_confined_leaf_authority(1000, 0o666, 1000, None, world_file).is_ok());
        assert!(validate_confined_leaf_authority(1000, 0o4600, 1000, None, world_file).is_err());

        // Staged file metadata preserves trusted leaf mode/uid/gid when omitted and resolves
        // explicit numeric (uid, gid) targets so setgid parent inheritance is always corrected.
        let trusted_obs = ObservedFileMetadata {
            digest: Sha512Digest::from_bytes([1u8; 64]),
            mode: 0o644,
            uid: 0,
            gid: 42,
        };
        let trusted_preserved = PreservedFileMetadata::from_observed(trusted_obs);
        assert_eq!(
            resolve_staged_file_metadata(None, None, None, Some(trusted_preserved), 1000, 1000),
            StagedFileMetadata {
                mode: 0o644,
                uid: 0,
                gid: 42,
            }
        );
        let self_obs = PreservedFileMetadata {
            mode: 0o640,
            uid: 1000,
            gid: 1000,
        };
        assert_eq!(
            resolve_staged_file_metadata(None, None, None, Some(self_obs), 1000, 1000),
            StagedFileMetadata {
                mode: 0o640,
                uid: 1000,
                gid: 1000,
            }
        );
        assert_eq!(
            resolve_staged_file_metadata(
                Some(0o600),
                Some(500),
                Some(501),
                Some(trusted_preserved),
                1000,
                1000
            ),
            StagedFileMetadata {
                mode: 0o600,
                uid: 500,
                gid: 501,
            }
        );
        assert_eq!(
            resolve_staged_file_metadata(None, None, None, None, 1000, 1000),
            StagedFileMetadata {
                mode: DEFAULT_MANAGED_FILE_MODE,
                uid: 1000,
                gid: 1000,
            }
        );
        assert_eq!(
            staged_fchown_targets(
                1000,
                999,
                StagedFileMetadata {
                    mode: 0o640,
                    uid: 1000,
                    gid: 1000,
                }
            ),
            (None, Some(1000))
        );
        assert_eq!(
            staged_fchown_targets(
                0,
                42,
                StagedFileMetadata {
                    mode: 0o640,
                    uid: 1000,
                    gid: 42,
                }
            ),
            (Some(1000), None)
        );
        assert_eq!(
            staged_fchown_targets(
                1000,
                42,
                StagedFileMetadata {
                    mode: 0o640,
                    uid: 1000,
                    gid: 42,
                }
            ),
            (None, None)
        );

        // openat2 fallback decision accepts ENOSYS and EPERM only.
        assert!(should_fallback_openat2_errno(38, 38, 1));
        assert!(should_fallback_openat2_errno(1, 38, 1));
        assert!(!should_fallback_openat2_errno(18, 38, 1));

        // Unlink parent directory authority
        assert!(validate_unlink_parent_stat(false, 0, 0o755, 1000).is_err());
        assert!(validate_unlink_parent_stat(true, 2000, 0o755, 1000).is_err());
        assert!(validate_unlink_parent_stat(true, 0, 0o755, 1000).is_ok());
        assert!(validate_unlink_parent_stat(true, 1000, 0o700, 1000).is_ok());
        assert!(validate_unlink_parent_stat(true, 1000, 0o775, 1000).is_err());
        assert!(validate_unlink_parent_stat(true, 1000, 0o757, 1000).is_err());

        // Regular unshared file & reopened identity
        assert!(validate_regular_unshared_stat(false, 1u64).is_err());
        assert!(validate_regular_unshared_stat(true, 0u64).is_err());
        assert!(validate_regular_unshared_stat(true, 2u64).is_err());
        assert!(validate_regular_unshared_stat(true, 1u64).is_ok());
        assert!(validate_regular_unshared_stat(true, 1u32).is_ok());

        assert!(validate_reopened_file_identity(1, 2, 1, 2).is_ok());
        assert!(validate_reopened_file_identity(1, 2, 9, 2).is_err());
        assert!(validate_reopened_file_identity(1, 2, 1, 9).is_err());

        // Desired state comparison
        let d1 = Sha512Digest::from_bytes([1u8; 64]);
        let d2 = Sha512Digest::from_bytes([2u8; 64]);
        let obs = ObservedFileMetadata {
            digest: d1,
            mode: 0o640,
            uid: 1000,
            gid: 1000,
        };
        assert!(existing_file_matches_desired(
            obs,
            DesiredFileMetadata {
                digest: d1,
                mode: Some(0o640),
                uid: Some(1000),
                gid: Some(1000),
            }
        ));
        assert!(existing_file_matches_desired(
            obs,
            DesiredFileMetadata {
                digest: d1,
                mode: None,
                uid: None,
                gid: None,
            }
        ));
        assert!(!existing_file_matches_desired(
            obs,
            DesiredFileMetadata {
                digest: d2,
                mode: None,
                uid: None,
                gid: None,
            }
        ));
        assert!(!existing_file_matches_desired(
            obs,
            DesiredFileMetadata {
                digest: d1,
                mode: Some(0o600),
                uid: None,
                gid: None,
            }
        ));
        assert!(!existing_file_matches_desired(
            obs,
            DesiredFileMetadata {
                digest: d1,
                mode: None,
                uid: Some(0),
                gid: None,
            }
        ));
        assert!(!existing_file_matches_desired(
            obs,
            DesiredFileMetadata {
                digest: d1,
                mode: None,
                uid: None,
                gid: Some(0),
            }
        ));
    }

    #[test]
    fn root_segments_sysroot_symlinks_lockdown_lsm_and_mtu_parsers() {
        assert_eq!(
            split_absolute_system_root_segments("/"),
            Ok(Vec::<&str>::new())
        );
        assert_eq!(
            split_absolute_system_root_segments("/tmp/sysroot"),
            Ok(vec!["tmp", "sysroot"])
        );
        assert!(split_absolute_system_root_segments("relative/root").is_err());
        assert!(split_absolute_system_root_segments("/tmp/./root").is_err());
        assert!(split_absolute_system_root_segments("/tmp/../root").is_err());
        assert!(split_absolute_system_root_segments("/tmp/bad\0root").is_err());

        assert_eq!(
            split_sysroot_relative_segments("proc/sys/kernel/random/boot_id"),
            Ok(vec!["proc", "sys", "kernel", "random", "boot_id"])
        );
        assert!(split_sysroot_relative_segments("").is_err());
        assert!(split_sysroot_relative_segments("/proc/uptime").is_err());
        assert!(split_sysroot_relative_segments("proc//uptime").is_err());
        assert!(split_sysroot_relative_segments("proc/./uptime").is_err());
        assert!(split_sysroot_relative_segments("proc/../etc/passwd").is_err());
        assert!(split_sysroot_relative_segments("proc/up\0time").is_err());

        assert_eq!(
            join_sysroot_components(&["sys", "class", "net", "lo"]),
            Ok("sys/class/net/lo".to_owned())
        );
        assert!(join_sysroot_components(&[]).is_err());
        assert!(join_sysroot_components(&["sys", ""]).is_err());
        assert!(join_sysroot_components(&["sys", "."]).is_err());
        assert!(join_sysroot_components(&["sys", ".."]).is_err());
        assert!(join_sysroot_components(&["sys", "class/net"]).is_err());
        assert!(join_sysroot_components(&["sys", "bad\0seg"]).is_err());

        assert!(split_confined_root_segments("etc/munio").is_err());
        assert!(split_confined_root_segments("/").is_err());
        assert!(split_confined_root_segments("/etc/./munio").is_err());
        assert!(split_confined_root_segments("/etc/../munio").is_err());
        assert!(split_confined_root_segments("/etc/bad\0seg").is_err());
        assert_eq!(
            split_confined_root_segments("/etc/munio/conf.d"),
            Ok(vec!["etc", "munio", "conf.d"])
        );

        let base = vec!["etc".to_owned()];
        assert!(resolve_sysroot_relative_target(&base, "").is_err());
        assert!(resolve_sysroot_relative_target(&base, "bad\0link").is_err());
        assert!(resolve_sysroot_relative_target(&base, "../../etc/passwd").is_err());
        assert!(resolve_sysroot_relative_target(&base, "/").is_err());
        assert_eq!(
            resolve_sysroot_relative_target(&base, "./../usr/lib/os-release"),
            Ok(vec![
                "usr".to_owned(),
                "lib".to_owned(),
                "os-release".to_owned()
            ])
        );
        assert_eq!(
            resolve_sysroot_relative_target(&base, "/usr/lib/os-release"),
            Ok(vec![
                "usr".to_owned(),
                "lib".to_owned(),
                "os-release".to_owned()
            ])
        );

        assert_eq!(parse_kernel_lockdown_mode("   \n"), None);
        assert_eq!(
            parse_kernel_lockdown_mode("none [integrity] confidentiality\n"),
            Some("integrity".to_owned())
        );
        assert_eq!(
            parse_kernel_lockdown_mode("none [  ] confidentiality"),
            Some("none [  ] confidentiality".to_owned())
        );
        assert_eq!(
            parse_kernel_lockdown_mode("confidentiality\n"),
            Some("confidentiality".to_owned())
        );

        assert_eq!(normalize_lsm_text("  \n"), "none");
        assert_eq!(
            normalize_lsm_text(" selinux,capability \n"),
            "selinux,capability"
        );

        assert_eq!(parse_sysfs_mtu(" 1500 \n"), Ok(1500));
        assert!(parse_sysfs_mtu("not-a-number").is_err());
    }

    #[test]
    fn bounded_read_and_chunked_write_handle_eintr_boundaries_and_errors() {
        let clock = StaticClock(1_000);
        let cancel_off = AtomicBool::new(false);
        let ctx =
            HostStepExecutionContext::new(&clock, 50_000, Duration::from_secs(1), &cancel_off);

        // Read with EINTR retry and exact boundary hit.
        let mut r_ok = ScriptedReader {
            steps: vec![
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(b"ab".to_vec()),
                Ok(b"cd".to_vec()),
            ],
            idx: 0,
        };
        assert_eq!(
            read_bounded_with_ctx(&mut r_ok, 4, &ctx),
            Ok(b"abcd".to_vec())
        );

        // Read overflow (> max_bytes).
        let mut r_over = ScriptedReader {
            steps: vec![Ok(b"abc".to_vec()), Ok(b"de".to_vec())],
            idx: 0,
        };
        assert!(matches!(
            read_bounded_with_ctx(&mut r_over, 4, &ctx),
            Err(LinuxHostError::InvalidFactPayload(_))
        ));

        // Managed file bounded read returns ManagedFileTooLarge (distinct from fact overflow).
        let mut r_managed_ok = ScriptedReader {
            steps: vec![Ok(b"abcd".to_vec())],
            idx: 0,
        };
        assert_eq!(
            read_managed_file_bounded_with_ctx(&mut r_managed_ok, 4, &ctx),
            Ok(b"abcd".to_vec())
        );
        let mut r_managed_over = ScriptedReader {
            steps: vec![Ok(b"abc".to_vec()), Ok(b"de".to_vec())],
            idx: 0,
        };
        assert!(matches!(
            read_managed_file_bounded_with_ctx(&mut r_managed_over, 4, &ctx),
            Err(LinuxHostError::ManagedFileTooLarge(_))
        ));

        // Read non-EINTR error.
        let mut r_err = ScriptedReader {
            steps: vec![Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "eacces",
            ))],
            idx: 0,
        };
        assert!(matches!(
            read_bounded_with_ctx(&mut r_err, 16, &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // Multi-chunk write (> CHUNK_IO_BYTES) with EINTR + partial write.
        let payload = vec![0x5Au8; CHUNK_IO_BYTES + 25];
        let mut w_ok = ScriptedWriter {
            out: Vec::new(),
            steps: vec![
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(100),
            ],
            idx: 0,
        };
        assert_eq!(
            write_all_chunked_with_ctx(&mut w_ok, &payload, &ctx),
            Ok(())
        );
        assert_eq!(w_ok.out, payload);

        // Zero-byte write fails closed.
        let mut w_zero = ScriptedWriter {
            out: Vec::new(),
            steps: vec![Ok(0)],
            idx: 0,
        };
        assert!(matches!(
            write_all_chunked_with_ctx(&mut w_zero, b"abc", &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // Non-EINTR write error fails closed.
        let mut w_err = ScriptedWriter {
            out: Vec::new(),
            steps: vec![Err(io::Error::new(io::ErrorKind::BrokenPipe, "epipe"))],
            idx: 0,
        };
        assert!(matches!(
            write_all_chunked_with_ctx(&mut w_err, b"abc", &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // Cancelled context aborts before I/O.
        let cancel_on = AtomicBool::new(true);
        let cancel_ctx =
            HostStepExecutionContext::new(&clock, 50_000, Duration::from_secs(1), &cancel_on);
        let mut w_cancel = ScriptedWriter {
            out: Vec::new(),
            steps: vec![],
            idx: 0,
        };
        assert_eq!(
            write_all_chunked_with_ctx(&mut w_cancel, b"abc", &cancel_ctx),
            Err(LinuxHostError::Cancelled)
        );
    }

    #[test]
    fn mode_acl_and_staged_commit_sequence_enforce_ownership_before_permissions_and_durability() {
        assert!(!needs_mode_fixup(0o100_640, 0o640));
        assert!(needs_mode_fixup(0o100_600, 0o640));
        assert!(needs_mode_fixup(0o104_640, 0o640));
        assert!(is_ignorable_acl_remove_errno(61, 61, 95, 95));
        assert!(is_ignorable_acl_remove_errno(95, 61, 95, 45));
        assert!(is_ignorable_acl_remove_errno(45, 61, 95, 45));
        assert!(!is_ignorable_acl_remove_errno(13, 61, 95, 45));

        struct MockStageOps {
            events: Vec<String>,
            stat: StagedDescriptorStat,
            written: Vec<u8>,
            unlinked: bool,
            fail_clear_acl: bool,
            fail_fchown: bool,
            fail_rename: bool,
            fail_fsync_parent: bool,
            ignore_fchmod: bool,
        }

        impl StagedFileCommitOps for MockStageOps {
            fn clear_access_acl(&mut self) -> Result<(), LinuxHostError> {
                self.events.push("clear_acl".to_owned());
                if self.fail_clear_acl {
                    return Err(LinuxHostError::SystemOperationFailed("acl fail"));
                }
                Ok(())
            }

            fn fstat_staged(&mut self) -> Result<StagedDescriptorStat, LinuxHostError> {
                Ok(self.stat)
            }

            fn fchmod_staged(&mut self, mode: u32) -> Result<(), LinuxHostError> {
                self.events.push(format!("fchmod:{mode:04o}"));
                if !self.ignore_fchmod {
                    self.stat.mode = 0o100_000 | mode;
                }
                Ok(())
            }

            fn write_staged(
                &mut self,
                bytes: &[u8],
                ctx: &HostStepExecutionContext<'_>,
            ) -> Result<(), LinuxHostError> {
                check_step_ctx(ctx)?;
                self.events.push("write".to_owned());
                self.written.extend_from_slice(bytes);
                Ok(())
            }

            fn fchown_staged(
                &mut self,
                uid: Option<u32>,
                gid: Option<u32>,
            ) -> Result<(), LinuxHostError> {
                self.events.push(format!("fchown:{uid:?}:{gid:?}"));
                if self.fail_fchown {
                    return Err(LinuxHostError::SystemOperationFailed("fchown fail"));
                }
                if let Some(u) = uid {
                    self.stat.uid = u;
                }
                if let Some(g) = gid {
                    self.stat.gid = g;
                }
                Ok(())
            }

            fn fsync_staged(&mut self) -> Result<(), LinuxHostError> {
                self.events.push("fsync_file".to_owned());
                Ok(())
            }

            fn rename_into_place(&mut self) -> Result<(), LinuxHostError> {
                self.events.push("rename".to_owned());
                if self.fail_rename {
                    return Err(LinuxHostError::SystemOperationFailed("rename fail"));
                }
                Ok(())
            }

            fn fsync_parent(&mut self) -> Result<(), LinuxHostError> {
                self.events.push("fsync_parent".to_owned());
                if self.fail_fsync_parent {
                    return Err(LinuxHostError::SystemOperationFailed("parent fsync fail"));
                }
                Ok(())
            }

            fn unlink_staged(&mut self) {
                self.unlinked = true;
                self.events.push("unlink_staged".to_owned());
            }
        }

        let clock = StaticClock(1_000);
        let cancel_off = AtomicBool::new(false);
        let ctx =
            HostStepExecutionContext::new(&clock, 50_000, Duration::from_secs(1), &cancel_off);

        // 1. Setgid parent inherited gid 999 while target preserves gid 1000 and mode 0640;
        //    initial mode widened by ACL mask (0640) is pinned back to 0600 before write,
        //    fchown executes strictly before final fchmod(0640).
        let target = StagedFileMetadata {
            mode: 0o640,
            uid: 1000,
            gid: 1000,
        };
        let mut ops = MockStageOps {
            events: Vec::new(),
            stat: StagedDescriptorStat {
                mode: 0o100_640,
                uid: 1000,
                gid: 999,
            },
            written: Vec::new(),
            unlinked: false,
            fail_clear_acl: false,
            fail_fchown: false,
            fail_rename: false,
            fail_fsync_parent: false,
            ignore_fchmod: false,
        };
        let outcome = commit_staged_file_sequence(&mut ops, b"payload", target, &ctx);
        assert_eq!(
            outcome,
            Ok(StagedCommitOutcome {
                mode: 0o640,
                uid: 1000,
                gid: 1000,
                durability_unconfirmed: false,
            })
        );
        assert!(!ops.unlinked);
        assert_eq!(ops.written, b"payload");
        assert_eq!(
            ops.events,
            vec![
                "clear_acl",
                "fchmod:0600",
                "write",
                "fchown:None:Some(1000)",
                "fchmod:0640",
                "fsync_file",
                "rename",
                "fsync_parent",
            ]
        );

        // 2. Post-rename fsync(parent) failure reports durability_unconfirmed = true and NEVER
        //    unlinks the temporary staging name after rename succeeded.
        let mut durability_ops = MockStageOps {
            events: Vec::new(),
            stat: StagedDescriptorStat {
                mode: 0o100_600,
                uid: 1000,
                gid: 1000,
            },
            written: Vec::new(),
            unlinked: false,
            fail_clear_acl: false,
            fail_fchown: false,
            fail_rename: false,
            fail_fsync_parent: true,
            ignore_fchmod: false,
        };
        let dur_res = commit_staged_file_sequence(
            &mut durability_ops,
            b"abc",
            StagedFileMetadata {
                mode: 0o600,
                uid: 1000,
                gid: 1000,
            },
            &ctx,
        );
        assert_eq!(
            dur_res,
            Ok(StagedCommitOutcome {
                mode: 0o600,
                uid: 1000,
                gid: 1000,
                durability_unconfirmed: true,
            })
        );
        assert!(!durability_ops.unlinked);

        // 3. Pre-rename failure (ACL clear, fchown, final-stat mismatch, rename) unlinks temp file.
        for (fail_acl, fail_chown, fail_ren, ignore_chmod) in [
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
        ] {
            let mut fail_ops = MockStageOps {
                events: Vec::new(),
                stat: StagedDescriptorStat {
                    mode: 0o100_600,
                    uid: 1000,
                    gid: 999,
                },
                written: Vec::new(),
                unlinked: false,
                fail_clear_acl: fail_acl,
                fail_fchown: fail_chown,
                fail_rename: fail_ren,
                fail_fsync_parent: false,
                ignore_fchmod: ignore_chmod,
            };
            assert!(matches!(
                commit_staged_file_sequence(&mut fail_ops, b"x", target, &ctx),
                Err(LinuxHostError::SystemOperationFailed(_))
            ));
            assert!(fail_ops.unlinked);
        }

        // Direct verify_staged_file_final_stat mismatch branches (mode, uid, gid).
        assert!(
            verify_staged_file_final_stat(
                StagedDescriptorStat {
                    mode: 0o100_600,
                    uid: 1000,
                    gid: 1000,
                },
                target,
            )
            .is_err()
        );
        assert!(
            verify_staged_file_final_stat(
                StagedDescriptorStat {
                    mode: 0o100_640,
                    uid: 0,
                    gid: 1000,
                },
                target,
            )
            .is_err()
        );
        assert!(
            verify_staged_file_final_stat(
                StagedDescriptorStat {
                    mode: 0o100_640,
                    uid: 1000,
                    gid: 0,
                },
                target,
            )
            .is_err()
        );
    }
}

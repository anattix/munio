//! Platform-neutral decision, descriptor-stat validation, bounded chunked I/O, and sysroot path
//! resolution helpers shared by the live Linux OS adapter (`linux_os`).

use std::io::{self, Read, Write};

use munio_contracts::digest::Sha512Digest;
use munio_host::HostStepExecutionContext;

use crate::backend::LinuxDirectoryTrustPolicy;
use crate::error::LinuxHostError;

/// Chunk size (`8 KiB`) used for bounded reads and cooperative chunked writes.
pub const CHUNK_IO_BYTES: usize = 8_192;

/// Default owner-only file creation mode (`0600`) for managed Linux files when no explicit mode is
/// specified.
pub const DEFAULT_MANAGED_FILE_MODE: u32 = 0o600;

/// Unix sticky bit (`01000`), permitted on root-owned shared ancestor directories such as `/tmp`.
pub const UNIX_STICKY_BIT: u32 = 0o1000;

/// Permission bitmask covering group-write and world-write (`0022`).
pub const UNIX_GROUP_WORLD_WRITE_MASK: u32 = 0o022;

/// Permission bitmask covering POSIX file permission + special mode bits (`07777`).
pub const POSIX_MODE_BITS_MASK: u32 = 0o7777;

/// Permission bitmask covering standard rwx creation mode bits (`0777`).
pub const POSIX_CREATE_MODE_MASK: u32 = 0o0777;

/// Return `true` when the kernel-observed `st_mode` differs from `target_mode` on POSIX mode bits
/// (`0o7777`) and therefore requires an explicit `fchmod` after `openat(O_CREAT)`.
#[must_use]
pub const fn needs_mode_fixup(observed_st_mode: u32, target_mode: u32) -> bool {
    (observed_st_mode & POSIX_MODE_BITS_MASK) != target_mode
}

/// Mask `target_mode` to standard POSIX creation mode bits (`0o0777`) suitable for `openat(O_CREAT)`.
#[must_use]
pub const fn stage_create_mode_bits(target_mode: u32) -> u32 {
    target_mode & POSIX_CREATE_MODE_MASK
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

/// Validate ownership and write permissions of a managed root or intermediate directory under
/// `dir_trust`.
///
/// # Errors
///
/// Returns [`LinuxHostError::PathConfinement`] if the descriptor is not a directory, is owned by
/// neither root nor `euid`, or violates `dir_trust`.
pub fn validate_managed_directory_stat(
    is_dir: bool,
    st_uid: u32,
    st_mode: u32,
    euid: u32,
    dir_trust: LinuxDirectoryTrustPolicy,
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
    if !dir_trust.allow_world_writable && (st_mode & 0o002) != 0 {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed directory must not be world-writable without policy exception",
        ));
    }
    if !dir_trust.allow_group_writable && (st_mode & 0o020) != 0 {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed directory must not be group-writable without policy exception",
        ));
    }
    Ok(())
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

/// Read at most `max_bytes` from `reader` in [`CHUNK_IO_BYTES`] chunks while enforcing `ctx`
/// cancellation and deadlines and retrying `EINTR`.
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
    let mut out = Vec::new();
    let mut chunk = [0u8; CHUNK_IO_BYTES];
    loop {
        check_step_ctx(ctx)?;
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                let next_len = out.len().saturating_add(n);
                if next_len > max_bytes {
                    return Err(LinuxHostError::InvalidFactPayload(
                        "Linux file exceeds bounded read limit",
                    ));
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

        // Managed directory authority
        let strict = LinuxDirectoryTrustPolicy::default();
        assert!(validate_managed_directory_stat(false, 0, 0o755, 1000, strict).is_err());
        assert!(validate_managed_directory_stat(true, 2000, 0o755, 1000, strict).is_err());
        assert!(validate_managed_directory_stat(true, 0, 0o755, 1000, strict).is_ok());
        assert!(validate_managed_directory_stat(true, 1000, 0o700, 1000, strict).is_ok());
        assert!(validate_managed_directory_stat(true, 1000, 0o757, 1000, strict).is_err());
        assert!(validate_managed_directory_stat(true, 1000, 0o775, 1000, strict).is_err());
        let allow_world = LinuxDirectoryTrustPolicy {
            allow_world_writable: true,
            allow_group_writable: false,
        };
        assert!(validate_managed_directory_stat(true, 1000, 0o757, 1000, allow_world).is_ok());
        let allow_group = LinuxDirectoryTrustPolicy {
            allow_world_writable: false,
            allow_group_writable: true,
        };
        assert!(validate_managed_directory_stat(true, 1000, 0o775, 1000, allow_group).is_ok());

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
    fn mode_helpers_enforce_exact_posix_bitmasks() {
        assert!(!needs_mode_fixup(0o100_640, 0o640));
        assert!(needs_mode_fixup(0o100_600, 0o640));
        assert!(needs_mode_fixup(0o104_640, 0o640));
        assert_eq!(stage_create_mode_bits(0o0640), 0o0640);
        assert_eq!(stage_create_mode_bits(0o7755), 0o0755);
    }
}

//! Live Linux (`cfg(target_os = "linux")`) Unix-socket IPC transport (`SO_PEERCRED` with total
//! monotonic deadlines) and dirfd-anchored `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` /
//! `O_PATH` OS backend implementation.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use munio_contracts::digest::Sha512Digest;
use munio_crypto::digest::try_sha512;
use munio_execution::host_ipc::{HostIpcFrameReadError, HostIpcInboundFramePort, PeerIdentity};
use munio_host::{
    ApplyPolicySettingCommand, FactScope, FileOperation, HostError, HostIpcServerConnection,
    HostStepExecutionContext, ManageFileCommand, ManagePackageCommand, ManageServiceCommand,
    PostconditionCheckKind, ScheduleRebootCommand, VerifyPostconditionCommand,
};
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, RawDir, ResolveFlags, fchmod, fchown, fstat, fsync,
    openat, openat2, readlinkat, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use rustix::net::sockopt::socket_peercred;
use rustix::process::{Gid, Uid, geteuid, getpid};
use rustix::system::uname;

use crate::backend::{
    LinuxDirectoryTrustPolicy, LinuxFileOpResult, LinuxPackageManager, LinuxPackageOpResult,
    LinuxPolicyBackend, LinuxPolicyOpResult, LinuxPostconditionObservation, LinuxRebootOpResult,
    LinuxServiceManager, LinuxServiceOpResult, LinuxSystemOps,
};
use crate::confinement::ResolvedLinuxPath;
use crate::error::LinuxHostError;
use crate::facts::{
    LinuxHostFactsInput, LinuxNetworkInterfaceFact, LinuxSecurityPostureFacts,
    MAX_LINUX_FACT_ENTRIES, MAX_LINUX_FACT_FILE_BYTES, parse_boot_id, parse_cpuinfo, parse_meminfo,
    parse_os_release, parse_uptime_secs,
};
use crate::ipc::{
    clamp_linux_socket_timeout, peer_identity_from_linux_ucred, read_chunk_with_deadline,
    write_frame_with_deadline,
};

const CHUNK_IO_BYTES: usize = 8_192;
const MAX_OS_RELEASE_SYMLINK_HOPS: usize = 8;
const MAX_STAGE_FILE_ATTEMPTS: u32 = 16;
const DEFAULT_MANAGED_FILE_MODE: u32 = 0o600;
const UNIX_STICKY_BIT: u32 = 0o1000;
const UNIX_GROUP_WORLD_WRITE_MASK: u32 = 0o022;

static STAGE_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Live Linux local IPC server connection backed by `std::os::unix::net::UnixStream`,
/// kernel-authenticated `SO_PEERCRED` credentials via `rustix`, and total monotonic read/write
/// deadline enforcement across partial I/O and `EINTR` retries.
#[derive(Debug)]
pub struct LinuxUnixSocketConnection {
    stream: UnixStream,
    read_deadline: Option<Instant>,
}

impl LinuxUnixSocketConnection {
    /// Wrap an accepted Linux `UnixStream` as a [`HostIpcServerConnection`].
    #[must_use]
    pub const fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            read_deadline: None,
        }
    }

    /// Borrow the underlying `UnixStream`.
    #[must_use]
    pub const fn stream(&self) -> &UnixStream {
        &self.stream
    }
}

impl HostIpcInboundFramePort for LinuxUnixSocketConnection {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), HostIpcFrameReadError> {
        let clamped = clamp_linux_socket_timeout(timeout)?;
        self.stream
            .set_read_timeout(clamped)
            .map_err(|_| HostIpcFrameReadError::TimeoutConfigurationFailed)?;
        self.read_deadline = match clamped {
            Some(dur) => Some(
                Instant::now()
                    .checked_add(dur)
                    .ok_or(HostIpcFrameReadError::TimeoutConfigurationFailed)?,
            ),
            None => None,
        };
        Ok(())
    }

    fn read_chunk(&mut self, dst: &mut [u8]) -> Result<usize, HostIpcFrameReadError> {
        let mut reader = &self.stream;
        read_chunk_with_deadline(
            &mut reader,
            dst,
            self.read_deadline,
            |dur| self.stream.set_read_timeout(dur),
            Instant::now,
        )
    }
}

impl HostIpcServerConnection for LinuxUnixSocketConnection {
    fn client_peer_identity(&self) -> Result<PeerIdentity, HostError> {
        let cred = socket_peercred(&self.stream).map_err(|_| {
            LinuxHostError::IpcTransport("failed to query Linux SO_PEERCRED on Unix socket")
                .into_host_error()
        })?;
        peer_identity_from_linux_ucred(
            cred.uid.as_raw(),
            cred.gid.as_raw(),
            Some(cred.pid.as_raw_pid()),
        )
        .map_err(LinuxHostError::into_host_error)
    }

    fn write_response_frame(
        &mut self,
        frame: &[u8],
        write_timeout: Duration,
    ) -> Result<(), HostError> {
        let mut writer = &self.stream;
        write_frame_with_deadline(
            &mut writer,
            frame,
            write_timeout,
            |dur| self.stream.set_write_timeout(dur),
            Instant::now,
        )
        .map_err(LinuxHostError::into_host_error)
    }

    fn close_connection(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// Content-addressed staged artifact source consumed by [`LinuxOsSystemOps`] when applying
/// `FileOperation::EnsurePresent` writes.
pub trait LinuxContentSource {
    /// Fetch raw bytes for `expected_sha512`. [`LinuxOsSystemOps`] independently re-verifies the
    /// SHA-512 digest of the returned bytes before staging any write.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] if no content source is attached or the requested digest is
    /// unavailable.
    fn fetch_content(&self, expected_sha512: Sha512Digest) -> Result<Vec<u8>, LinuxHostError>;
}

/// Default fail-closed [`LinuxContentSource`] used when no staged artifact store is attached.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoContentSource;

impl LinuxContentSource for NoContentSource {
    fn fetch_content(&self, _expected_sha512: Sha512Digest) -> Result<Vec<u8>, LinuxHostError> {
        Err(LinuxHostError::SystemOperationFailed(
            "live file content provisioning requires a configured staged artifact source",
        ))
    }
}

/// Deterministic in-memory [`LinuxContentSource`] mapping SHA-512 digests to staged file payloads.
#[derive(Debug, Clone, Default)]
pub struct InMemoryLinuxContentSource {
    blobs: BTreeMap<Sha512Digest, Vec<u8>>,
}

impl InMemoryLinuxContentSource {
    /// Construct an empty [`InMemoryLinuxContentSource`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            blobs: BTreeMap::new(),
        }
    }

    /// Insert `bytes` keyed by their SHA-512 digest and return the computed digest.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError::SystemOperationFailed`] if hashing fails.
    pub fn insert_bytes(&mut self, bytes: Vec<u8>) -> Result<Sha512Digest, LinuxHostError> {
        let digest = try_sha512(&bytes).map_err(|_| {
            LinuxHostError::SystemOperationFailed("staged file content exceeded SHA-512 bound")
        })?;
        self.blobs.insert(digest, bytes);
        Ok(digest)
    }

    /// Insert `bytes` under an explicit `digest` key (primarily for digest-mismatch verification).
    pub fn insert_with_digest(&mut self, digest: Sha512Digest, bytes: Vec<u8>) {
        self.blobs.insert(digest, bytes);
    }
}

impl LinuxContentSource for InMemoryLinuxContentSource {
    fn fetch_content(&self, expected_sha512: Sha512Digest) -> Result<Vec<u8>, LinuxHostError> {
        self.blobs
            .get(&expected_sha512)
            .cloned()
            .ok_or(LinuxHostError::SystemOperationFailed(
                "requested SHA-512 content digest is not present in staged Linux content source",
            ))
    }
}

/// Live Linux OS system operations backed by `rustix` dirfd-anchored syscalls
/// (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` + `O_PATH` verification before data open,
/// atomic `EnsurePresent` staging via [`LinuxContentSource`], safe `EnsureAbsent` unlinking, and
/// fail-closed `os-release`/`procfs`/`sysfs` readers).
#[derive(Debug, Clone)]
pub struct LinuxOsSystemOps<C = NoContentSource> {
    content_source: C,
    max_file_read_bytes: usize,
    system_root_path: String,
}

impl Default for LinuxOsSystemOps<NoContentSource> {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxOsSystemOps<NoContentSource> {
    /// Construct a new [`LinuxOsSystemOps`] with [`NoContentSource`] (fail-closed on
    /// `EnsurePresent`) and default bounded read limits against `"/"`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_content_source(NoContentSource)
    }
}

impl<C> LinuxOsSystemOps<C> {
    /// Construct a new [`LinuxOsSystemOps`] backed by a custom [`LinuxContentSource`].
    #[must_use]
    pub fn with_content_source(content_source: C) -> Self {
        Self {
            content_source,
            max_file_read_bytes: MAX_LINUX_FACT_FILE_BYTES,
            system_root_path: "/".to_owned(),
        }
    }

    /// Override the root directory used for `os-release`, `proc`, and `sys` fact reads (defaults
    /// to `"/"`).
    #[must_use]
    pub fn with_system_root(mut self, root_path: impl Into<String>) -> Self {
        self.system_root_path = root_path.into();
        self
    }

    /// Override the bounded file read limit in bytes.
    #[must_use]
    pub const fn with_max_file_read_bytes(mut self, max_bytes: usize) -> Self {
        self.max_file_read_bytes = max_bytes;
        self
    }

    /// Open a confined regular file beneath `resolved.managed_root()` for read-only access:
    /// walks `/` ancestors with ownership/permission verification, opens the leaf with
    /// `O_PATH | O_NOFOLLOW | O_CLOEXEC` (preventing FIFO/device open side effects), verifies
    /// `RegularFile` and `st_nlink == 1`, reopens via `/proc/self/fd/{fd}` with `O_NONBLOCK`, and
    /// re-verifies `(st_dev, st_ino)` identity while holding the `O_PATH` descriptor open.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] on confinement failure, untrusted directory authority, symlink
    /// traversal, non-regular file, hard links (`st_nlink != 1`), cancellation, or timeout.
    pub fn open_confined_regular_file_readonly(
        &self,
        resolved: &ResolvedLinuxPath,
        dir_trust: LinuxDirectoryTrustPolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<File, LinuxHostError> {
        check_step_ctx(ctx)?;
        let root_fd = open_confined_directory_root(resolved.managed_root(), dir_trust, ctx)?;
        let path_fd = open_confined_leaf_opath(&root_fd, resolved, dir_trust, ctx)?;
        reopen_verified_regular_file_readonly(&path_fd)
    }

    /// Read a bounded file beneath a confined managed root in 8 KiB chunks while checking `ctx`
    /// cancellation and deadline before every chunk.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] on confinement failure, oversized file, cancellation, timeout,
    /// or I/O error.
    pub fn read_confined_file_bytes(
        &self,
        resolved: &ResolvedLinuxPath,
        dir_trust: LinuxDirectoryTrustPolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<Vec<u8>, LinuxHostError> {
        let file = self.open_confined_regular_file_readonly(resolved, dir_trust, ctx)?;
        read_bounded_file_with_ctx(file, self.max_file_read_bytes, ctx)
    }

    /// Remove a confined regular file (`EnsureAbsent`) beneath `resolved.managed_root()` without
    /// opening it for read (so mode `0000` files can be removed and FIFOs cannot block):
    /// refuses any group- or world-writable parent directory, opens the leaf with
    /// `O_PATH | O_NOFOLLOW | O_CLOEXEC`, verifies `RegularFile` + `st_nlink == 1`, keeps the
    /// `O_PATH` descriptor open across `unlinkat`, verifies `st_nlink == 0`, and `fsync`s the
    /// parent directory descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] on confinement failure, writable parent directory, non-regular
    /// target, hard-linked target, cancellation, timeout, or I/O failure.
    pub fn remove_confined_regular_file(
        &self,
        resolved: &ResolvedLinuxPath,
        dir_trust: LinuxDirectoryTrustPolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<bool, LinuxHostError> {
        check_step_ctx(ctx)?;
        let root_fd = open_confined_directory_root(resolved.managed_root(), dir_trust, ctx)?;
        let (parent_fd, leaf) =
            open_confined_parent_dir(&root_fd, resolved.relative_components(), dir_trust, ctx)?;
        verify_non_writable_unlink_parent(&parent_fd)?;

        match openat(
            &parent_fd,
            leaf,
            OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(path_fd) => {
                verify_regular_unshared_file(&path_fd)?;
                check_step_ctx(ctx)?;
                unlinkat(&parent_fd, leaf, AtFlags::empty()).map_err(|_| {
                    LinuxHostError::SystemOperationFailed("failed to unlink confined Linux file")
                })?;
                let after = fstat(&path_fd).map_err(|_| {
                    LinuxHostError::SystemOperationFailed(
                        "failed to verify unlinked Linux file descriptor",
                    )
                })?;
                if after.st_nlink != 0 {
                    return Err(LinuxHostError::PathConfinement(
                        "confined Linux file identity changed concurrently during unlink",
                    ));
                }
                drop(path_fd);
                fsync(&parent_fd).map_err(|_| {
                    LinuxHostError::SystemOperationFailed(
                        "failed to fsync Linux parent directory after unlink",
                    )
                })?;
                Ok(true)
            }
            Err(Errno::NOENT) => Ok(false),
            Err(_) => Err(LinuxHostError::PathConfinement(
                "confined Linux file O_PATH open refused before unlink",
            )),
        }
    }
}

impl<C: LinuxContentSource> LinuxOsSystemOps<C> {
    fn write_confined_regular_file(
        &self,
        resolved: &ResolvedLinuxPath,
        cmd: &ManageFileCommand,
        validated_mode: Option<u32>,
        dir_trust: LinuxDirectoryTrustPolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxFileOpResult, LinuxHostError> {
        check_step_ctx(ctx)?;
        let Some(expected_sha512) = cmd.content_sha512 else {
            return Err(LinuxHostError::PathConfinement(
                "ensure-present requires content_sha512",
            ));
        };

        let target_uid = parse_optional_numeric_uid(cmd.owner_id.as_deref())?;
        let target_gid = parse_optional_numeric_gid(cmd.group_id.as_deref())?;

        let bytes = self.content_source.fetch_content(expected_sha512)?;
        if bytes.len() > self.max_file_read_bytes {
            return Err(LinuxHostError::InvalidFactPayload(
                "staged Linux file content exceeds bounded size limit",
            ));
        }
        let actual_sha512 = try_sha512(&bytes).map_err(|_| {
            LinuxHostError::SystemOperationFailed(
                "staged Linux file digest exceeded SHA-512 length bound",
            )
        })?;
        if actual_sha512 != expected_sha512 {
            return Err(LinuxHostError::DigestMismatch(
                "staged Linux content bytes do not match pinned SHA-512",
            ));
        }

        let root_fd = open_confined_directory_root(resolved.managed_root(), dir_trust, ctx)?;
        let (parent_fd, leaf) =
            open_confined_parent_dir(&root_fd, resolved.relative_components(), dir_trust, ctx)?;

        // Inspect existing target idempotently via O_PATH without blocking on non-regular files.
        match openat(
            &parent_fd,
            leaf,
            OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(existing_path_fd) => {
                let existing_stat = verify_regular_unshared_file(&existing_path_fd)?;
                let existing_file = reopen_verified_regular_file_readonly(&existing_path_fd)?;
                let existing_bytes =
                    read_bounded_file_with_ctx(existing_file, self.max_file_read_bytes, ctx)?;
                let existing_digest = try_sha512(&existing_bytes).map_err(|_| {
                    LinuxHostError::SystemOperationFailed(
                        "existing Linux file digest exceeded SHA-512 length bound",
                    )
                })?;
                let existing_mode = existing_stat.st_mode & 0o7777;
                let mode_matches = validated_mode.is_none_or(|m| m == existing_mode);
                let uid_matches = target_uid.is_none_or(|u| u.as_raw() == existing_stat.st_uid);
                let gid_matches = target_gid.is_none_or(|g| g.as_raw() == existing_stat.st_gid);
                if existing_digest == expected_sha512 && mode_matches && uid_matches && gid_matches
                {
                    return Ok(LinuxFileOpResult {
                        changed: false,
                        observed_sha512: Some(existing_digest),
                        observed_mode: Some(existing_mode),
                    });
                }
            }
            Err(Errno::NOENT) => {}
            Err(_) => {
                return Err(LinuxHostError::PathConfinement(
                    "confined Linux target O_PATH inspection refused before staging write",
                ));
            }
        }

        let target_mode = validated_mode.unwrap_or(DEFAULT_MANAGED_FILE_MODE);
        let (tmp_name, tmp_fd) = create_exclusive_stage_file(&parent_fd, target_mode)?;

        let commit_res = (|| -> Result<u32, LinuxHostError> {
            let mut tmp_file = File::from(tmp_fd);
            write_all_chunked_with_ctx(&mut tmp_file, &bytes, ctx)?;

            let tmp_stat = fstat(&tmp_file).map_err(|_| {
                LinuxHostError::SystemOperationFailed("failed to fstat staged Linux file")
            })?;
            if (tmp_stat.st_mode & 0o7777) != target_mode {
                fchmod(&tmp_file, Mode::from_raw_mode(target_mode)).map_err(|_| {
                    LinuxHostError::SystemOperationFailed(
                        "failed to apply target mode to staged Linux file",
                    )
                })?;
            }
            if target_uid.is_some() || target_gid.is_some() {
                fchown(&tmp_file, target_uid, target_gid).map_err(|_| {
                    LinuxHostError::SystemOperationFailed(
                        "failed to apply target ownership to staged Linux file",
                    )
                })?;
            }
            fsync(&tmp_file).map_err(|_| {
                LinuxHostError::SystemOperationFailed("failed to fsync staged Linux file")
            })?;
            let final_stat = fstat(&tmp_file).map_err(|_| {
                LinuxHostError::SystemOperationFailed("failed to re-stat staged Linux file")
            })?;
            drop(tmp_file);

            check_step_ctx(ctx)?;
            renameat(&parent_fd, tmp_name.as_str(), &parent_fd, leaf).map_err(|_| {
                LinuxHostError::SystemOperationFailed(
                    "failed to atomically rename staged Linux file into target",
                )
            })?;
            fsync(&parent_fd).map_err(|_| {
                LinuxHostError::SystemOperationFailed(
                    "failed to fsync Linux parent directory after rename",
                )
            })?;
            Ok(final_stat.st_mode & 0o7777)
        })();

        match commit_res {
            Ok(final_mode) => Ok(LinuxFileOpResult {
                changed: true,
                observed_sha512: Some(actual_sha512),
                observed_mode: Some(final_mode),
            }),
            Err(err) => {
                let _ = unlinkat(&parent_fd, tmp_name.as_str(), AtFlags::empty());
                Err(err)
            }
        }
    }
}

fn check_step_ctx(ctx: &HostStepExecutionContext<'_>) -> Result<(), LinuxHostError> {
    if ctx.is_cancelled() {
        return Err(LinuxHostError::Cancelled);
    }
    ctx.check_deadline()
        .map(|_| ())
        .map_err(|_| LinuxHostError::DeadlineExceeded)
}

fn parse_optional_numeric_uid(raw: Option<&str>) -> Result<Option<Uid>, LinuxHostError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let parsed = s.parse::<u32>().map_err(|_| {
        LinuxHostError::PathConfinement(
            "live Linux fchown requires a numeric UID without ambient NSS lookup",
        )
    })?;
    if parsed == u32::MAX {
        return Err(LinuxHostError::PathConfinement(
            "invalid Linux UID sentinel (u32::MAX)",
        ));
    }
    Ok(Some(Uid::from_raw(parsed)))
}

fn parse_optional_numeric_gid(raw: Option<&str>) -> Result<Option<Gid>, LinuxHostError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let parsed = s.parse::<u32>().map_err(|_| {
        LinuxHostError::PathConfinement(
            "live Linux fchown requires a numeric GID without ambient NSS lookup",
        )
    })?;
    if parsed == u32::MAX {
        return Err(LinuxHostError::PathConfinement(
            "invalid Linux GID sentinel (u32::MAX)",
        ));
    }
    Ok(Some(Gid::from_raw(parsed)))
}

fn verify_ancestor_directory_authority<Fd: AsFd>(fd: Fd) -> Result<(), LinuxHostError> {
    let stat = fstat(fd)
        .map_err(|_| LinuxHostError::PathConfinement("failed to fstat Linux ancestor directory"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(LinuxHostError::PathConfinement(
            "Linux ancestor descriptor is not a directory",
        ));
    }
    let euid = geteuid().as_raw();
    let mode = stat.st_mode;
    let safe_self = stat.st_uid == euid && (mode & UNIX_GROUP_WORLD_WRITE_MASK) == 0;
    let safe_root = stat.st_uid == 0
        && ((mode & UNIX_GROUP_WORLD_WRITE_MASK) == 0 || (mode & UNIX_STICKY_BIT) != 0);
    if safe_self || safe_root {
        Ok(())
    } else {
        Err(LinuxHostError::PathConfinement(
            "Linux ancestor directory has untrusted owner or writable permissions",
        ))
    }
}

fn verify_managed_directory_authority<Fd: AsFd>(
    fd: Fd,
    dir_trust: LinuxDirectoryTrustPolicy,
) -> Result<(), LinuxHostError> {
    let stat = fstat(fd)
        .map_err(|_| LinuxHostError::PathConfinement("failed to fstat Linux managed directory"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed descriptor is not a directory",
        ));
    }
    let euid = geteuid().as_raw();
    if stat.st_uid != 0 && stat.st_uid != euid {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed directory owner is neither root nor adapter effective UID",
        ));
    }
    if !dir_trust.allow_world_writable && (stat.st_mode & 0o002) != 0 {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed directory must not be world-writable without policy exception",
        ));
    }
    if !dir_trust.allow_group_writable && (stat.st_mode & 0o020) != 0 {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed directory must not be group-writable without policy exception",
        ));
    }
    Ok(())
}

fn verify_non_writable_unlink_parent<Fd: AsFd>(fd: Fd) -> Result<(), LinuxHostError> {
    let stat = fstat(fd).map_err(|_| {
        LinuxHostError::PathConfinement("failed to fstat Linux parent directory before unlink")
    })?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(LinuxHostError::PathConfinement(
            "Linux unlink parent descriptor is not a directory",
        ));
    }
    let euid = geteuid().as_raw();
    if stat.st_uid != 0 && stat.st_uid != euid {
        return Err(LinuxHostError::PathConfinement(
            "Linux unlink parent directory owner is neither root nor adapter effective UID",
        ));
    }
    if (stat.st_mode & UNIX_GROUP_WORLD_WRITE_MASK) != 0 {
        return Err(LinuxHostError::PathConfinement(
            "Linux unlink parent directory must not be group- or world-writable",
        ));
    }
    Ok(())
}

fn open_confined_directory_root(
    root_path: &str,
    dir_trust: LinuxDirectoryTrustPolicy,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<OwnedFd, LinuxHostError> {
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

    let mut cur = openat(
        CWD,
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| LinuxHostError::PathConfinement("failed to open Linux filesystem root `/`"))?;
    verify_ancestor_directory_authority(&cur)?;

    let last_idx = segments.len() - 1;
    for (idx, seg) in segments.iter().enumerate() {
        check_step_ctx(ctx)?;
        let next = openat(
            &cur,
            *seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| {
            LinuxHostError::PathConfinement(
                "failed to traverse Linux managed root component without symlinks",
            )
        })?;
        if idx == last_idx {
            verify_managed_directory_authority(&next, dir_trust)?;
        } else {
            verify_ancestor_directory_authority(&next)?;
        }
        cur = next;
    }
    Ok(cur)
}

fn open_confined_parent_dir<'a>(
    root_fd: &OwnedFd,
    components: &'a [String],
    dir_trust: LinuxDirectoryTrustPolicy,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<(OwnedFd, &'a str), LinuxHostError> {
    let Some((leaf, parents)) = components.split_last() else {
        return Err(LinuxHostError::PathConfinement(
            "empty relative Linux path components",
        ));
    };
    let mut current = openat(
        root_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| LinuxHostError::PathConfinement("failed to duplicate Linux root dirfd"))?;
    verify_managed_directory_authority(&current, dir_trust)?;
    for dir in parents {
        check_step_ctx(ctx)?;
        let next = openat(
            &current,
            dir.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| {
            LinuxHostError::PathConfinement(
                "confined Linux intermediate directory open refused or symlink encountered",
            )
        })?;
        verify_managed_directory_authority(&next, dir_trust)?;
        current = next;
    }
    Ok((current, leaf.as_str()))
}

fn open_confined_leaf_opath(
    root_fd: &OwnedFd,
    resolved: &ResolvedLinuxPath,
    dir_trust: LinuxDirectoryTrustPolicy,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<OwnedFd, LinuxHostError> {
    let rel = resolved.relative_posix_path();
    let oflags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    // Verify intermediate directory authority even when using openat2 so writable subdirs under
    // the managed root are never bypassed.
    let (parent_fd, leaf) =
        open_confined_parent_dir(root_fd, resolved.relative_components(), dir_trust, ctx)?;
    match openat2(
        root_fd,
        rel.as_str(),
        oflags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => Ok(fd),
        Err(Errno::NOSYS) => openat(&parent_fd, leaf, oflags, Mode::empty()).map_err(|_| {
            LinuxHostError::PathConfinement("confined Linux leaf O_PATH open refused")
        }),
        Err(_) => Err(LinuxHostError::PathConfinement(
            "confined openat2 refused target Linux path",
        )),
    }
}

fn verify_regular_unshared_file<Fd: AsFd>(fd: Fd) -> Result<rustix::fs::Stat, LinuxHostError> {
    let stat = fstat(fd)
        .map_err(|_| LinuxHostError::PathConfinement("failed to fstat confined Linux file"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(LinuxHostError::PathConfinement(
            "confined Linux target is not a regular file",
        ));
    }
    if stat.st_nlink != 1 {
        return Err(LinuxHostError::PathConfinement(
            "confined Linux target has hard links (st_nlink != 1)",
        ));
    }
    Ok(stat)
}

fn reopen_verified_regular_file_readonly(path_fd: &OwnedFd) -> Result<File, LinuxHostError> {
    let path_stat = verify_regular_unshared_file(path_fd)?;
    let proc_fd_path = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
    let data_fd = openat(
        CWD,
        proc_fd_path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| {
        LinuxHostError::PathConfinement("failed to reopen verified Linux O_PATH descriptor")
    })?;
    let data_stat = verify_regular_unshared_file(&data_fd)?;
    if data_stat.st_dev != path_stat.st_dev || data_stat.st_ino != path_stat.st_ino {
        return Err(LinuxHostError::PathConfinement(
            "reopened Linux file identity diverged from verified O_PATH descriptor",
        ));
    }
    Ok(File::from(data_fd))
}

fn create_exclusive_stage_file(
    parent_fd: &OwnedFd,
    target_mode: u32,
) -> Result<(String, OwnedFd), LinuxHostError> {
    let pid = getpid().as_raw_pid();
    let create_mode = Mode::from_raw_mode(target_mode & 0o0777);
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    for _ in 0..MAX_STAGE_FILE_ATTEMPTS {
        let seq = STAGE_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!(".munio-stage-{pid}-{seq}.tmp");
        match openat(parent_fd, name.as_str(), flags, create_mode) {
            Ok(fd) => return Ok((name, fd)),
            Err(Errno::EXIST) => continue,
            Err(_) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "failed to create exclusive staged Linux file",
                ));
            }
        }
    }
    Err(LinuxHostError::SystemOperationFailed(
        "exhausted attempts to allocate exclusive staged Linux file",
    ))
}

fn read_bounded_file_with_ctx(
    mut file: File,
    max_bytes: usize,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Vec<u8>, LinuxHostError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; CHUNK_IO_BYTES];
    loop {
        check_step_ctx(ctx)?;
        match file.read(&mut chunk) {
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

fn write_all_chunked_with_ctx(
    file: &mut File,
    bytes: &[u8],
    ctx: &HostStepExecutionContext<'_>,
) -> Result<(), LinuxHostError> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        check_step_ctx(ctx)?;
        let end = offset.saturating_add(CHUNK_IO_BYTES).min(bytes.len());
        match file.write(&bytes[offset..end]) {
            Ok(0) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "staged Linux file write returned zero bytes",
                ));
            }
            Ok(n) => offset += n,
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

fn read_sysroot_regular_utf8_optional(
    sys_root_fd: &OwnedFd,
    rel_path: &str,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Option<String>, LinuxHostError> {
    check_step_ctx(ctx)?;
    let path_fd = match openat(
        sys_root_fd,
        rel_path,
        OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => {
            return Err(LinuxHostError::SystemOperationFailed(
                "failed to open Linux system fact source",
            ));
        }
    };
    let stat = fstat(&path_fd).map_err(|_| {
        LinuxHostError::SystemOperationFailed("failed to fstat Linux system fact source")
    })?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(LinuxHostError::PathConfinement(
            "Linux system fact source is not a regular file",
        ));
    }
    let proc_fd = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
    let data_fd = openat(
        CWD,
        proc_fd.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| {
        LinuxHostError::SystemOperationFailed("failed to reopen Linux system fact source")
    })?;
    let raw = read_bounded_file_with_ctx(File::from(data_fd), MAX_LINUX_FACT_FILE_BYTES, ctx)?;
    let text = String::from_utf8(raw)
        .map_err(|_| LinuxHostError::InvalidFactPayload("Linux fact source is not valid UTF-8"))?;
    Ok(Some(text))
}

fn read_sysroot_regular_utf8_required(
    sys_root_fd: &OwnedFd,
    rel_path: &str,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<String, LinuxHostError> {
    read_sysroot_regular_utf8_optional(sys_root_fd, rel_path, ctx)?.ok_or(
        LinuxHostError::SystemOperationFailed("required Linux system fact source is missing"),
    )
}

fn resolve_sysroot_relative_target(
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

fn read_sysroot_file_bounded_symlinks(
    sys_root_fd: &OwnedFd,
    initial_components: &[&str],
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Option<String>, LinuxHostError> {
    let mut components: Vec<String> = initial_components.iter().map(|s| (*s).to_owned()).collect();
    for _ in 0..=MAX_OS_RELEASE_SYMLINK_HOPS {
        check_step_ctx(ctx)?;
        let Some((leaf, parents)) = components.split_last() else {
            return Err(LinuxHostError::PathConfinement(
                "empty path during bounded os-release resolution",
            ));
        };
        let mut dir_fd = openat(
            sys_root_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| {
            LinuxHostError::SystemOperationFailed("failed to duplicate Linux system root dirfd")
        })?;
        for parent in parents {
            dir_fd = match openat(
                &dir_fd,
                parent.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(None),
                Err(_) => {
                    return Err(LinuxHostError::PathConfinement(
                        "os-release parent directory traversal refused",
                    ));
                }
            };
        }
        let path_fd = match openat(
            &dir_fd,
            leaf.as_str(),
            OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "failed to open os-release candidate",
                ));
            }
        };
        let stat = fstat(&path_fd).map_err(|_| {
            LinuxHostError::SystemOperationFailed("failed to fstat os-release candidate")
        })?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => {
                let proc_fd = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
                let data_fd = openat(
                    CWD,
                    proc_fd.as_str(),
                    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                )
                .map_err(|_| {
                    LinuxHostError::SystemOperationFailed("failed to reopen os-release file")
                })?;
                let raw = read_bounded_file_with_ctx(
                    File::from(data_fd),
                    MAX_LINUX_FACT_FILE_BYTES,
                    ctx,
                )?;
                let text = String::from_utf8(raw).map_err(|_| {
                    LinuxHostError::InvalidFactPayload("os-release file is not valid UTF-8")
                })?;
                return Ok(Some(text));
            }
            FileType::Symlink => {
                let link_cstr = readlinkat(&dir_fd, leaf.as_str(), Vec::new()).map_err(|_| {
                    LinuxHostError::PathConfinement("failed to read os-release symlink target")
                })?;
                let link_str = link_cstr.to_str().map_err(|_| {
                    LinuxHostError::PathConfinement("os-release symlink target is not valid UTF-8")
                })?;
                components = resolve_sysroot_relative_target(parents, link_str)?;
            }
            _ => {
                return Err(LinuxHostError::PathConfinement(
                    "os-release target is neither a regular file nor a symlink",
                ));
            }
        }
    }
    Err(LinuxHostError::PathConfinement(
        "os-release symlink resolution exceeded maximum hop bound",
    ))
}

fn read_freedesktop_os_release(
    sys_root_fd: &OwnedFd,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<String, LinuxHostError> {
    if let Some(etc_raw) =
        read_sysroot_file_bounded_symlinks(sys_root_fd, &["etc", "os-release"], ctx)?
    {
        return Ok(etc_raw);
    }
    read_sysroot_file_bounded_symlinks(sys_root_fd, &["usr", "lib", "os-release"], ctx)?.ok_or(
        LinuxHostError::SystemOperationFailed(
            "neither /etc/os-release nor /usr/lib/os-release is present",
        ),
    )
}

fn collect_network_interfaces(
    sys_root_fd: &OwnedFd,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Vec<LinuxNetworkInterfaceFact>, LinuxHostError> {
    check_step_ctx(ctx)?;
    let net_dir_fd = openat(
        sys_root_fd,
        "sys/class/net",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| {
        LinuxHostError::SystemOperationFailed("failed to open /sys/class/net directory")
    })?;

    let mut names = Vec::new();
    let mut dir_buf = Vec::with_capacity(CHUNK_IO_BYTES);
    let mut raw_dir = RawDir::new(&net_dir_fd, dir_buf.spare_capacity_mut());
    while let Some(entry_res) = raw_dir.next() {
        check_step_ctx(ctx)?;
        let entry = entry_res.map_err(|_| {
            LinuxHostError::SystemOperationFailed("failed to enumerate /sys/class/net entries")
        })?;
        let name_bytes = entry.file_name().to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| {
                LinuxHostError::InvalidFactPayload("non-UTF-8 interface name in /sys/class/net")
            })?
            .to_owned();
        if names.len() >= MAX_LINUX_FACT_ENTRIES {
            return Err(LinuxHostError::InvalidFactPayload(
                "network interface count exceeds maximum fact bound",
            ));
        }
        names.push(name);
    }
    names.sort();

    let mut interfaces = Vec::with_capacity(names.len());
    for iface_name in names {
        check_step_ctx(ctx)?;
        // Kernel sysfs entries under /sys/class/net/<iface> are kernel-managed symlinks into
        // ../../devices/...; open the interface directory itself and read attributes nofollow.
        let iface_fd = openat(
            &net_dir_fd,
            iface_name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| {
            LinuxHostError::SystemOperationFailed("failed to open network interface sysfs entry")
        })?;
        let operstate_raw = read_sysroot_regular_utf8_required(&iface_fd, "operstate", ctx)?;
        let mtu_opt = match read_sysroot_regular_utf8_optional(&iface_fd, "mtu", ctx)? {
            Some(raw) => {
                let parsed = raw.trim().parse::<u32>().map_err(|_| {
                    LinuxHostError::InvalidFactPayload("invalid numeric MTU in /sys/class/net")
                })?;
                Some(parsed)
            }
            None => None,
        };
        interfaces.push(LinuxNetworkInterfaceFact {
            name: iface_name,
            operstate: operstate_raw.trim().to_owned(),
            mtu: mtu_opt,
        });
    }
    Ok(interfaces)
}

fn parse_kernel_lockdown_mode(raw: &str) -> Option<String> {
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

fn collect_security_posture(
    sys_root_fd: &OwnedFd,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<LinuxSecurityPostureFacts, LinuxHostError> {
    check_step_ctx(ctx)?;
    let efi_boot = match statat(sys_root_fd, "sys/firmware/efi", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => true,
        Err(Errno::NOENT) => false,
        Err(_) => {
            return Err(LinuxHostError::SystemOperationFailed(
                "failed to stat /sys/firmware/efi",
            ));
        }
    };
    let tpm_present = match statat(sys_root_fd, "sys/class/tpm/tpm0", AtFlags::empty()) {
        Ok(_) => true,
        Err(Errno::NOENT) => false,
        Err(_) => {
            return Err(LinuxHostError::SystemOperationFailed(
                "failed to stat /sys/class/tpm/tpm0",
            ));
        }
    };
    let lsm =
        read_sysroot_regular_utf8_optional(sys_root_fd, "sys/kernel/security/lsm", ctx)?.map(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                "none".to_owned()
            } else {
                trimmed.to_owned()
            }
        });
    let kernel_lockdown =
        read_sysroot_regular_utf8_optional(sys_root_fd, "sys/kernel/security/lockdown", ctx)?
            .and_then(|s| parse_kernel_lockdown_mode(&s));

    Ok(LinuxSecurityPostureFacts {
        lsm,
        efi_boot,
        tpm_present,
        kernel_lockdown,
    })
}

impl<C: LinuxContentSource> LinuxSystemOps for LinuxOsSystemOps<C> {
    fn collect_facts(
        &mut self,
        scope: FactScope,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxHostFactsInput, LinuxHostError> {
        check_step_ctx(ctx)?;
        if matches!(
            scope,
            FactScope::InstalledPackages | FactScope::Services | FactScope::All
        ) {
            return Err(LinuxHostError::SystemOperationFailed(
                "live Linux package and service fact collectors are not attached",
            ));
        }

        let sys_root_fd = openat(
            CWD,
            self.system_root_path.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| {
            LinuxHostError::SystemOperationFailed("failed to open Linux system root for facts")
        })?;

        let uts = uname();
        let mut input = LinuxHostFactsInput {
            kernel_sysname: uts.sysname().to_string_lossy().into_owned(),
            kernel_release: uts.release().to_string_lossy().into_owned(),
            machine_arch: uts.machine().to_string_lossy().into_owned(),
            hostname: uts.nodename().to_string_lossy().into_owned(),
            ..LinuxHostFactsInput::default()
        };

        let need_os = matches!(scope, FactScope::SystemSummary | FactScope::OperatingSystem);
        let need_hw = matches!(scope, FactScope::SystemSummary | FactScope::Hardware);

        if need_os {
            let os_raw = read_freedesktop_os_release(&sys_root_fd, ctx)?;
            input.os_release = Some(parse_os_release(&os_raw)?);
            let uptime_raw = read_sysroot_regular_utf8_required(&sys_root_fd, "proc/uptime", ctx)?;
            input.uptime_secs = Some(parse_uptime_secs(&uptime_raw)?);
            let boot_id_raw = read_sysroot_regular_utf8_required(
                &sys_root_fd,
                "proc/sys/kernel/random/boot_id",
                ctx,
            )?;
            input.boot_id = Some(parse_boot_id(&boot_id_raw)?);
        }
        if need_hw {
            let mem_raw = read_sysroot_regular_utf8_required(&sys_root_fd, "proc/meminfo", ctx)?;
            input.memory = Some(parse_meminfo(&mem_raw)?);
            let cpu_raw = read_sysroot_regular_utf8_required(&sys_root_fd, "proc/cpuinfo", ctx)?;
            input.cpu = Some(parse_cpuinfo(&cpu_raw)?);
        }
        if scope == FactScope::NetworkInterfaces {
            input.network_interfaces = Some(collect_network_interfaces(&sys_root_fd, ctx)?);
        }
        if scope == FactScope::SecurityPosture {
            input.security_posture = Some(collect_security_posture(&sys_root_fd, ctx)?);
        }
        Ok(input)
    }

    fn apply_file_operation(
        &mut self,
        resolved: &ResolvedLinuxPath,
        cmd: &ManageFileCommand,
        validated_mode: Option<u32>,
        dir_trust: LinuxDirectoryTrustPolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxFileOpResult, LinuxHostError> {
        match cmd.operation {
            FileOperation::EnsureAbsent => {
                let changed = self.remove_confined_regular_file(resolved, dir_trust, ctx)?;
                Ok(LinuxFileOpResult {
                    changed,
                    observed_sha512: None,
                    observed_mode: None,
                })
            }
            FileOperation::EnsurePresent => {
                self.write_confined_regular_file(resolved, cmd, validated_mode, dir_trust, ctx)
            }
        }
    }

    fn apply_policy_setting(
        &mut self,
        _backend: LinuxPolicyBackend,
        _cmd: &ApplyPolicySettingCommand,
        _proc_sys_components: Option<&[String]>,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxPolicyOpResult, LinuxHostError> {
        check_step_ctx(ctx)?;
        Err(LinuxHostError::SystemOperationFailed(
            "live Linux policy mutation runner is not attached",
        ))
    }

    fn manage_service(
        &mut self,
        _manager: LinuxServiceManager,
        _cmd: &ManageServiceCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxServiceOpResult, LinuxHostError> {
        check_step_ctx(ctx)?;
        Err(LinuxHostError::SystemOperationFailed(
            "live Linux service manager runner is not attached",
        ))
    }

    fn manage_package(
        &mut self,
        _manager: LinuxPackageManager,
        _cmd: &ManagePackageCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxPackageOpResult, LinuxHostError> {
        check_step_ctx(ctx)?;
        Err(LinuxHostError::SystemOperationFailed(
            "live Linux package manager runner is not attached",
        ))
    }

    fn schedule_reboot(
        &mut self,
        _cmd: &ScheduleRebootCommand,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxRebootOpResult, LinuxHostError> {
        check_step_ctx(ctx)?;
        Err(LinuxHostError::SystemOperationFailed(
            "live Linux reboot runner is not attached",
        ))
    }

    fn verify_postcondition(
        &mut self,
        cmd: &VerifyPostconditionCommand,
        resolved_file: Option<&ResolvedLinuxPath>,
        dir_trust: LinuxDirectoryTrustPolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxPostconditionObservation, LinuxHostError> {
        check_step_ctx(ctx)?;
        match cmd.check_kind {
            PostconditionCheckKind::FileDigest => {
                let Some(resolved) = resolved_file else {
                    return Err(LinuxHostError::PathConfinement(
                        "file-digest verification requires a confined Linux path",
                    ));
                };
                let bytes = self.read_confined_file_bytes(resolved, dir_trust, ctx)?;
                let digest = try_sha512(&bytes).map_err(|_| {
                    LinuxHostError::SystemOperationFailed(
                        "file digest computation exceeded SHA-512 length bound",
                    )
                })?;
                Ok(LinuxPostconditionObservation {
                    observed_digest: Some(digest),
                    observed_value: None,
                })
            }
            PostconditionCheckKind::BootGeneration => {
                let sys_root_fd = openat(
                    CWD,
                    self.system_root_path.as_str(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| {
                    LinuxHostError::SystemOperationFailed(
                        "failed to open Linux system root for boot_id",
                    )
                })?;
                let raw = read_sysroot_regular_utf8_required(
                    &sys_root_fd,
                    "proc/sys/kernel/random/boot_id",
                    ctx,
                )?;
                let boot_id = parse_boot_id(&raw)?;
                Ok(LinuxPostconditionObservation {
                    observed_digest: None,
                    observed_value: Some(boot_id),
                })
            }
            PostconditionCheckKind::PackageVersion
            | PostconditionCheckKind::ServiceState
            | PostconditionCheckKind::PolicySetting
            | PostconditionCheckKind::FactAssertion => Err(LinuxHostError::SystemOperationFailed(
                "live Linux postcondition observer is not attached for this check kind",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;

    use munio_execution::host_ipc::HostIpcMonotonicClock;
    use munio_host::{FileModeOctal, FileTargetPolicy, HostFilePath, HostManagedRoot};
    use rustix::fs::mkdirat;
    use rustix::process::{getgid, getuid};

    use super::*;
    use crate::confinement::resolve_managed_linux_path;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct StaticClock(u64);

    impl HostIpcMonotonicClock for StaticClock {
        fn now_monotonic_micros(&self) -> u64 {
            self.0
        }
    }

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mkdir_owner_only(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        match mkdirat(CWD, path, Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => Ok(()),
            Err(err) => Err(format!("mkdirat failed for {}: {err}", path.display()).into()),
        }
    }

    fn test_temp_dir(label: &str) -> Result<TempDirGuard, Box<dyn std::error::Error>> {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("munio-host-linux-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        mkdir_owner_only(&dir)?;
        Ok(TempDirGuard(dir))
    }

    #[test]
    fn linux_unix_socket_connection_reads_peercred_enforces_timeouts_and_exchanges_frames()
    -> TestResult {
        let (server_stream, mut client_stream) = UnixStream::pair()?;
        let mut conn = LinuxUnixSocketConnection::new(server_stream);
        assert!(conn.stream().peer_addr().is_ok());

        let peer = conn.client_peer_identity();
        assert_eq!(
            peer,
            Ok(PeerIdentity::Unix {
                uid: getuid().as_raw(),
                gid: getgid().as_raw(),
            })
        );

        assert_eq!(
            conn.set_read_timeout(Some(Duration::ZERO)),
            Err(HostIpcFrameReadError::TimeoutConfigurationFailed)
        );
        assert_eq!(
            conn.set_read_timeout(Some(Duration::from_millis(500))),
            Ok(())
        );
        let payload = b"hello-munio";
        client_stream.write_all(payload)?;
        let mut buf = [0u8; 32];
        let read_res = conn.read_chunk(&mut buf);
        assert_eq!(read_res, Ok(payload.len()));
        assert_eq!(&buf[..payload.len()], payload);

        let reply = b"ok-reply";
        assert_eq!(
            conn.write_response_frame(reply, Duration::from_millis(500)),
            Ok(())
        );
        let mut reply_buf = [0u8; 16];
        let n = client_stream.read(&mut reply_buf)?;
        assert_eq!(n, reply.len());
        assert_eq!(&reply_buf[..reply.len()], reply);

        // Disable timeout cleanly and verify close shuts down socket.
        assert_eq!(conn.set_read_timeout(None), Ok(()));
        conn.close_connection();
        Ok(())
    }

    #[test]
    fn linux_os_file_operations_enforce_confinement_staging_idempotency_and_cancellation()
    -> TestResult {
        let clock = StaticClock(1_000);
        let cancel = AtomicBool::new(false);
        let ctx = HostStepExecutionContext::new(&clock, 100_000, Duration::from_secs(1), &cancel);

        let root_dir = test_temp_dir("confinement")?;
        let managed = root_dir.0.join("managed");
        mkdir_owner_only(&managed)?;
        let sub = managed.join("conf.d");
        mkdir_owner_only(&sub)?;

        let root_str = managed
            .to_str()
            .ok_or("managed root path must be valid UTF-8")?;
        let managed_root = HostManagedRoot::parse(root_str)?;
        let policy = FileTargetPolicy::new(vec![managed_root]);

        let target_file = sub.join("app.toml");
        let target_str = target_file
            .to_str()
            .ok_or("target file path must be valid UTF-8")?;
        let target_hpath = HostFilePath::parse(target_str)?;
        let target_resolved = resolve_managed_linux_path(&target_hpath, &policy, false)?;
        let dir_trust = LinuxDirectoryTrustPolicy::default();

        // 1. Default NoContentSource fails closed on EnsurePresent.
        let mut no_src_ops = LinuxOsSystemOps::default();
        let initial_bytes = b"key = 1\n".to_vec();
        let initial_digest = try_sha512(&initial_bytes)?;
        let present_cmd = ManageFileCommand {
            path: target_hpath.clone(),
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(initial_digest),
            mode_octal: Some(FileModeOctal::parse("0640")?),
            owner_id: None,
            group_id: None,
        };
        assert!(matches!(
            no_src_ops.apply_file_operation(
                &target_resolved,
                &present_cmd,
                Some(0o640),
                dir_trust,
                &ctx
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // 2. Staged InMemoryLinuxContentSource writes atomically, verifies idempotency, and updates.
        let mut src = InMemoryLinuxContentSource::new();
        let d1 = src.insert_bytes(initial_bytes.clone())?;
        assert_eq!(d1, initial_digest);
        let updated_bytes = b"key = 2\n".to_vec();
        let d2 = src.insert_bytes(updated_bytes.clone())?;
        let bad_digest = Sha512Digest::from_bytes([0xde; 64]);
        src.insert_with_digest(bad_digest, b"tampered".to_vec());

        let mut ops = LinuxOsSystemOps::with_content_source(src);
        let created =
            ops.apply_file_operation(&target_resolved, &present_cmd, Some(0o640), dir_trust, &ctx)?;
        assert_eq!(
            created,
            LinuxFileOpResult {
                changed: true,
                observed_sha512: Some(initial_digest),
                observed_mode: Some(0o640),
            }
        );
        assert_eq!(
            ops.read_confined_file_bytes(&target_resolved, dir_trust, &ctx),
            Ok(initial_bytes)
        );

        // Idempotent second apply reports changed = false.
        let idempotent =
            ops.apply_file_operation(&target_resolved, &present_cmd, Some(0o640), dir_trust, &ctx)?;
        assert_eq!(
            idempotent,
            LinuxFileOpResult {
                changed: false,
                observed_sha512: Some(initial_digest),
                observed_mode: Some(0o640),
            }
        );

        // Digest mismatch in content source fails closed without modifying target.
        let bad_cmd = ManageFileCommand {
            path: target_hpath.clone(),
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(bad_digest),
            mode_octal: None,
            owner_id: None,
            group_id: None,
        };
        assert!(matches!(
            ops.apply_file_operation(&target_resolved, &bad_cmd, None, dir_trust, &ctx),
            Err(LinuxHostError::DigestMismatch(_))
        ));
        assert_eq!(
            ops.read_confined_file_bytes(&target_resolved, dir_trust, &ctx),
            Ok(b"key = 1\n".to_vec())
        );

        // Atomic update replaces file cleanly.
        let update_cmd = ManageFileCommand {
            path: target_hpath.clone(),
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(d2),
            mode_octal: Some(FileModeOctal::parse("0600")?),
            owner_id: None,
            group_id: None,
        };
        let updated =
            ops.apply_file_operation(&target_resolved, &update_cmd, Some(0o600), dir_trust, &ctx)?;
        assert!(updated.changed);
        assert_eq!(updated.observed_sha512, Some(d2));
        assert_eq!(updated.observed_mode, Some(0o600));
        assert_eq!(
            ops.read_confined_file_bytes(&target_resolved, dir_trust, &ctx),
            Ok(updated_bytes)
        );

        // Non-numeric owner/group identifiers fail closed.
        let non_numeric_owner = ManageFileCommand {
            owner_id: Some("root".to_owned()),
            ..update_cmd.clone()
        };
        assert!(matches!(
            ops.apply_file_operation(&target_resolved, &non_numeric_owner, None, dir_trust, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        let non_numeric_group = ManageFileCommand {
            group_id: Some("wheel".to_owned()),
            ..update_cmd
        };
        assert!(matches!(
            ops.apply_file_operation(&target_resolved, &non_numeric_group, None, dir_trust, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));

        // 3. Postcondition FileDigest succeeds and hardlink/symlink/oversized/cancellation fail closed.
        let post_cmd = VerifyPostconditionCommand {
            check_kind: PostconditionCheckKind::FileDigest,
            subject_id: target_str.to_owned(),
            expected_digest: Some(d2),
            expected_value: None,
        };
        let obs = ops.verify_postcondition(&post_cmd, Some(&target_resolved), dir_trust, &ctx)?;
        assert_eq!(obs.observed_digest, Some(d2));

        let tiny_ops = LinuxOsSystemOps::new().with_max_file_read_bytes(2);
        assert!(matches!(
            tiny_ops.read_confined_file_bytes(&target_resolved, dir_trust, &ctx),
            Err(LinuxHostError::InvalidFactPayload(_))
        ));

        let cancelled_flag = AtomicBool::new(true);
        let cancelled_ctx =
            HostStepExecutionContext::new(&clock, 100_000, Duration::from_secs(1), &cancelled_flag);
        assert_eq!(
            ops.read_confined_file_bytes(&target_resolved, dir_trust, &cancelled_ctx),
            Err(LinuxHostError::Cancelled)
        );

        let hardlink_path = sub.join("hardlinked.toml");
        fs::hard_link(&target_file, &hardlink_path)?;
        assert!(matches!(
            ops.open_confined_regular_file_readonly(&target_resolved, dir_trust, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_file(&hardlink_path)?;

        let symlink_path = sub.join("escape.toml");
        symlink(&target_file, &symlink_path)?;
        let link_str = symlink_path
            .to_str()
            .ok_or("symlink path must be valid UTF-8")?;
        let link_hpath = HostFilePath::parse(link_str)?;
        let link_resolved = resolve_managed_linux_path(&link_hpath, &policy, false)?;
        assert!(matches!(
            ops.open_confined_regular_file_readonly(&link_resolved, dir_trust, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            ops.remove_confined_regular_file(&link_resolved, dir_trust, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));

        // 4. EnsureAbsent removes cleanly and is idempotent.
        let absent_cmd = ManageFileCommand {
            path: target_hpath,
            operation: FileOperation::EnsureAbsent,
            content_sha512: None,
            mode_octal: None,
            owner_id: None,
            group_id: None,
        };
        let removed =
            ops.apply_file_operation(&target_resolved, &absent_cmd, None, dir_trust, &ctx)?;
        assert!(removed.changed);
        let removed_again =
            ops.apply_file_operation(&target_resolved, &absent_cmd, None, dir_trust, &ctx)?;
        assert!(!removed_again.changed);

        Ok(())
    }

    #[test]
    fn linux_os_collect_facts_and_unattached_ops_fail_closed_with_sysroot_coverage() -> TestResult {
        let clock = StaticClock(1_000);
        let cancel = AtomicBool::new(false);
        let ctx = HostStepExecutionContext::new(&clock, 100_000, Duration::from_secs(1), &cancel);

        // Live host SystemSummary smoke test.
        let mut live_ops = LinuxOsSystemOps::new();
        let live_facts = live_ops.collect_facts(FactScope::SystemSummary, &ctx)?;
        assert_eq!(live_facts.kernel_sysname, "Linux");
        assert!(live_facts.os_release.is_some());
        assert!(live_facts.uptime_secs.is_some());
        assert!(live_facts.boot_id.is_some());
        assert!(live_facts.memory.is_some());
        assert!(live_facts.cpu.is_some());

        // Synthetic sysroot covering freedesktop os-release symlink, ENOENT fallback to
        // usr/lib/os-release, escape rejection, /sys/class/net, /sys security posture, and
        // BootGeneration postcondition.
        let root_dir = test_temp_dir("sysroot")?;
        let sr = &root_dir.0;
        for rel in [
            "etc",
            "usr",
            "usr/lib",
            "proc",
            "proc/sys",
            "proc/sys/kernel",
            "proc/sys/kernel/random",
            "sys",
            "sys/class",
            "sys/class/net",
            "sys/class/net/lo",
            "sys/class/net/eth0",
            "sys/class/tpm",
            "sys/class/tpm/tpm0",
            "sys/firmware",
            "sys/firmware/efi",
            "sys/kernel",
            "sys/kernel/security",
        ] {
            mkdir_owner_only(&sr.join(rel))?;
        }
        fs::write(
            sr.join("usr/lib/os-release"),
            "ID=debian\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\n",
        )?;
        symlink("../usr/lib/os-release", sr.join("etc/os-release"))?;
        fs::write(sr.join("proc/uptime"), "1234.56 4000.00\n")?;
        fs::write(
            sr.join("proc/sys/kernel/random/boot_id"),
            "0193a8b2-7c4d-4e01-8a9b-0123456789ab\n",
        )?;
        fs::write(
            sr.join("proc/meminfo"),
            "MemTotal:       16384000 kB\nMemAvailable:   12000000 kB\nSwapTotal:      0 kB\nSwapFree:       0 kB\n",
        )?;
        fs::write(
            sr.join("proc/cpuinfo"),
            "processor\t: 0\nmodel name\t: Synthetic CPU\n",
        )?;
        fs::write(sr.join("sys/class/net/lo/operstate"), "unknown\n")?;
        fs::write(sr.join("sys/class/net/lo/mtu"), "65536\n")?;
        fs::write(sr.join("sys/class/net/eth0/operstate"), "up\n")?;
        fs::write(sr.join("sys/class/net/eth0/mtu"), "1500\n")?;
        fs::write(
            sr.join("sys/kernel/security/lsm"),
            "lockdown,capability,apparmor\n",
        )?;
        fs::write(
            sr.join("sys/kernel/security/lockdown"),
            "none [integrity] confidentiality\n",
        )?;

        let sr_str = sr.to_str().ok_or("sysroot path must be valid UTF-8")?;
        let mut ops = LinuxOsSystemOps::new().with_system_root(sr_str);

        // OperatingSystem via in-root symlink ../usr/lib/os-release.
        let os_facts = ops.collect_facts(FactScope::OperatingSystem, &ctx)?;
        assert_eq!(
            os_facts.os_release.as_ref().map(|r| r.id.as_str()),
            Some("debian")
        );
        assert_eq!(os_facts.uptime_secs, Some(1234));

        // Remove etc/os-release -> ENOENT fallback to usr/lib/os-release succeeds.
        fs::remove_file(sr.join("etc/os-release"))?;
        let fallback_facts = ops.collect_facts(FactScope::OperatingSystem, &ctx)?;
        assert_eq!(
            fallback_facts.os_release.as_ref().map(|r| r.id.as_str()),
            Some("debian")
        );

        // Escape symlink in etc/os-release fails closed (must NOT fall back to usr/lib/os-release).
        symlink("../../../../../etc/passwd", sr.join("etc/os-release"))?;
        assert!(matches!(
            ops.collect_facts(FactScope::OperatingSystem, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_file(sr.join("etc/os-release"))?;

        // NetworkInterfaces and SecurityPosture live collectors.
        let net_facts = ops.collect_facts(FactScope::NetworkInterfaces, &ctx)?;
        let ifaces = net_facts
            .network_interfaces
            .ok_or("network interfaces should be populated")?;
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "eth0");
        assert_eq!(ifaces[0].operstate, "up");
        assert_eq!(ifaces[0].mtu, Some(1500));
        assert_eq!(ifaces[1].name, "lo");
        assert_eq!(ifaces[1].mtu, Some(65536));

        let posture_facts = ops.collect_facts(FactScope::SecurityPosture, &ctx)?;
        let posture = posture_facts
            .security_posture
            .ok_or("security posture should be populated")?;
        assert!(posture.efi_boot);
        assert!(posture.tpm_present);
        assert_eq!(posture.lsm.as_deref(), Some("lockdown,capability,apparmor"));
        assert_eq!(posture.kernel_lockdown.as_deref(), Some("integrity"));

        // Unattached fact scopes fail closed rather than silently omitting sections.
        for scope in [
            FactScope::InstalledPackages,
            FactScope::Services,
            FactScope::All,
        ] {
            assert!(matches!(
                ops.collect_facts(scope, &ctx),
                Err(LinuxHostError::SystemOperationFailed(_))
            ));
        }

        // BootGeneration postcondition succeeds; unattached postcondition kinds fail closed.
        let boot_post = VerifyPostconditionCommand {
            check_kind: PostconditionCheckKind::BootGeneration,
            subject_id: "boot-id".to_owned(),
            expected_digest: None,
            expected_value: Some("0193a8b2-7c4d-4e01-8a9b-0123456789ab".to_owned()),
        };
        let boot_obs =
            ops.verify_postcondition(&boot_post, None, LinuxDirectoryTrustPolicy::default(), &ctx)?;
        assert_eq!(
            boot_obs.observed_value.as_deref(),
            Some("0193a8b2-7c4d-4e01-8a9b-0123456789ab")
        );

        let svc_post = VerifyPostconditionCommand {
            check_kind: PostconditionCheckKind::ServiceState,
            subject_id: "acme.service".to_owned(),
            expected_digest: None,
            expected_value: Some("active".to_owned()),
        };
        assert!(matches!(
            ops.verify_postcondition(&svc_post, None, LinuxDirectoryTrustPolicy::default(), &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // Unattached privileged runners fail closed.
        assert!(matches!(
            ops.schedule_reboot(
                &ScheduleRebootCommand {
                    checkpoint_id: "ckpt-1".to_owned(),
                    delay_secs: 60,
                    reason_code: "kernel".to_owned(),
                },
                &ctx,
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        Ok(())
    }
}

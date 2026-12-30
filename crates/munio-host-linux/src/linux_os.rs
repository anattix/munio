//! Live Linux (`cfg(target_os = "linux")`) Unix-socket IPC transport (`SO_PEERCRED` with total
//! monotonic deadlines) and dirfd-anchored `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` /
//! `O_PATH` OS backend implementation.

use std::collections::BTreeMap;
use std::fs::File;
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
    AtFlags, CWD, FileType, Mode, OFlags, RawDir, ResolveFlags, fchmod, fchown, fremovexattr,
    fstat, fsync, openat, openat2, readlinkat, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use rustix::net::sockopt::socket_peercred;
use rustix::process::{Gid, Uid, getegid, geteuid, getpid};
use rustix::system::uname;

use crate::backend::{
    LinuxFileModePolicy, LinuxFileOpResult, LinuxPackageManager, LinuxPackageOpResult,
    LinuxPolicyBackend, LinuxPolicyOpResult, LinuxPostconditionObservation, LinuxRebootOpResult,
    LinuxServiceManager, LinuxServiceOpResult, LinuxSystemOps,
};
use crate::confinement::ResolvedLinuxPath;
use crate::error::LinuxHostError;
use crate::facts::{
    LinuxHostFactsInput, LinuxNetworkInterfaceFact, LinuxSecurityPostureFacts,
    MAX_LINUX_FACT_ENTRIES, MAX_LINUX_FACT_FILE_BYTES, parse_boot_id, parse_cpuinfo_reader,
    parse_meminfo, parse_os_release, parse_uptime_secs,
};
use crate::ipc::{
    clamp_linux_socket_timeout, peer_identity_from_linux_ucred, read_chunk_with_deadline,
    write_frame_with_deadline,
};
use crate::os_policy::{
    CHUNK_IO_BYTES, DEFAULT_MAX_MANAGED_FILE_BYTES, DesiredFileMetadata, ObservedFileMetadata,
    POSIX_ACL_ACCESS_XATTR, POSIX_MODE_BITS_MASK, PreservedFileMetadata, STAGE_FILE_INITIAL_MODE,
    StagedDescriptorStat, StagedFileCommitOps, check_step_ctx, commit_staged_file_sequence,
    existing_file_matches_desired, is_ignorable_acl_remove_errno, join_sysroot_components,
    normalize_lsm_text, parse_kernel_lockdown_mode, parse_optional_numeric_id, parse_sysfs_mtu,
    read_bounded_with_ctx, read_managed_file_bounded_with_ctx, resolve_staged_file_metadata,
    resolve_sysroot_relative_target, should_fallback_openat2_errno,
    split_absolute_system_root_segments, split_confined_root_segments,
    split_sysroot_relative_segments, validate_ancestor_directory_stat,
    validate_confined_leaf_authority, validate_managed_directory_stat,
    validate_regular_unshared_stat, validate_reopened_file_identity, validate_unlink_parent_stat,
    write_all_chunked_with_ctx,
};

const MAX_OS_RELEASE_SYMLINK_HOPS: usize = 8;
const MAX_SYSFS_SYMLINK_HOPS: usize = 8;
const MAX_STAGE_FILE_ATTEMPTS: u32 = 16;

const DIR_OPEN_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
const DIR_NOFOLLOW_OPEN_FLAGS: OFlags = DIR_OPEN_FLAGS.union(OFlags::NOFOLLOW);
const LEAF_OPATH_FLAGS: OFlags = OFlags::PATH.union(OFlags::CLOEXEC).union(OFlags::NOFOLLOW);
const REOPEN_RDONLY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
const STAGE_CREATE_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);
const CONFINED_RESOLVE_FLAGS: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS);
const SYSROOT_BENEATH_SYMLINK_RESOLVE_FLAGS: ResolveFlags =
    ResolveFlags::BENEATH.union(ResolveFlags::NO_MAGICLINKS);

static STAGE_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn map_conf<E>(msg: &'static str) -> impl FnOnce(E) -> LinuxHostError {
    move |_| LinuxHostError::PathConfinement(msg)
}

fn map_sys<E>(msg: &'static str) -> impl FnOnce(E) -> LinuxHostError {
    move |_| LinuxHostError::SystemOperationFailed(msg)
}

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
        let digest =
            try_sha512(&bytes).map_err(map_sys("staged file content exceeded SHA-512 bound"))?;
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
///
/// ## Staging & Crash-Orphan Handling
///
/// `EnsurePresent` writes allocate an exclusive hidden staging file named
/// `.munio-stage-<pid>-<seq>.tmp` in the verified target parent directory using
/// `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, `fsync` the file before `renameat`, and unlink
/// the staging file on any commit error. If the process is terminated abruptly (`SIGKILL` or power
/// loss) before `renameat`, the live target file remains untouched and any orphaned
/// `.munio-stage-<pid>-<seq>.tmp` file is ignored by subsequent operations (different PID or
/// monotonic counter) and may be safely swept by maintenance tooling once `<pid>` is no longer
/// alive.
#[derive(Debug, Clone)]
pub struct LinuxOsSystemOps<C = NoContentSource> {
    content_source: C,
    max_managed_file_bytes: usize,
    system_root_path: String,
}

impl Default for LinuxOsSystemOps<NoContentSource> {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxOsSystemOps<NoContentSource> {
    /// Construct a new [`LinuxOsSystemOps`] with [`NoContentSource`] (fail-closed on
    /// `EnsurePresent`) and default bounded read/write limits ([`DEFAULT_MAX_MANAGED_FILE_BYTES`])
    /// against `"/"`.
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
            max_managed_file_bytes: DEFAULT_MAX_MANAGED_FILE_BYTES,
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

    /// Override the bounded managed file read/write limit in bytes (defaults to
    /// [`DEFAULT_MAX_MANAGED_FILE_BYTES`]).
    #[must_use]
    pub const fn with_max_managed_file_bytes(mut self, max_bytes: usize) -> Self {
        self.max_managed_file_bytes = max_bytes;
        self
    }

    /// Open a confined regular file beneath `resolved.managed_root()` for read-only access:
    /// walks `/` ancestors with ownership/permission verification, enforces strict non-writable
    /// managed root and intermediate directories, opens the leaf relative to the verified parent
    /// directory with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` +
    /// `O_PATH | O_NOFOLLOW | O_CLOEXEC` (falling back to dirfd-anchored `openat` only on
    /// `ENOSYS`/`EPERM`), verifies `RegularFile`, `st_nlink == 1`, and leaf ownership/mode
    /// authority under `file_mode_policy`, reopens via `/proc/self/fd/{fd}` with `O_NONBLOCK`, and
    /// re-verifies `(st_dev, st_ino)` and leaf authority while holding the `O_PATH` descriptor
    /// open.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] on confinement failure, untrusted directory or leaf authority,
    /// symlink traversal, non-regular file, hard links (`st_nlink != 1`), cancellation, or
    /// timeout.
    pub fn open_confined_regular_file_readonly(
        &self,
        resolved: &ResolvedLinuxPath,
        file_mode_policy: LinuxFileModePolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<File, LinuxHostError> {
        check_step_ctx(ctx)?;
        let root_fd = open_confined_directory_root(resolved.managed_root(), ctx)?;
        let path_fd = open_confined_leaf_opath(&root_fd, resolved, ctx)?;
        reopen_verified_regular_file_readonly(&path_fd, None, file_mode_policy)
    }

    /// Read a bounded file beneath a confined managed root in 8 KiB chunks while checking `ctx`
    /// cancellation and deadline before every chunk.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] on confinement failure, untrusted leaf authority, oversized
    /// file, cancellation, timeout, or I/O error.
    pub fn read_confined_file_bytes(
        &self,
        resolved: &ResolvedLinuxPath,
        file_mode_policy: LinuxFileModePolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<Vec<u8>, LinuxHostError> {
        let mut file = self.open_confined_regular_file_readonly(resolved, file_mode_policy, ctx)?;
        read_managed_file_bounded_with_ctx(&mut file, self.max_managed_file_bytes, ctx)
    }

    /// Remove a confined regular file (`EnsureAbsent`) beneath `resolved.managed_root()` without
    /// opening it for read (so mode `0000` files can be removed and FIFOs cannot block):
    /// refuses any group- or world-writable managed/parent directory, opens the leaf relative to
    /// the verified parent directory with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` +
    /// `O_PATH | O_NOFOLLOW | O_CLOEXEC`, verifies `RegularFile` + `st_nlink == 1`, keeps the
    /// `O_PATH` descriptor open across `unlinkat`, verifies `st_nlink == 0`, and `fsync`s the
    /// parent directory descriptor.
    ///
    /// ## Residual POSIX Unlink Race
    ///
    /// Linux/POSIX does not expose a descriptor-bound `funlink(fd)` syscall, so `unlinkat` operates
    /// by leaf name inside the verified non-writable parent directory. Because the parent
    /// directory is strictly owned by `root` or the adapter's effective UID with `0o022` clear,
    /// unprivileged actors cannot swap the entry; holding the verified `O_PATH` descriptor across
    /// `unlinkat` and requiring `fstat(&path_fd).st_nlink == 0` afterward detects any concurrent
    /// privileged replacement and fails closed with [`LinuxHostError::PathConfinement`].
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] on confinement failure, writable parent directory, non-regular
    /// target, hard-linked target, cancellation, timeout, or I/O failure.
    pub fn remove_confined_regular_file(
        &self,
        resolved: &ResolvedLinuxPath,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<bool, LinuxHostError> {
        let (changed, _, durability_unconfirmed) =
            self.remove_confined_regular_file_with_metadata(resolved, ctx)?;
        if durability_unconfirmed {
            return Err(LinuxHostError::SystemOperationFailed(
                "failed to fsync Linux parent directory after unlink",
            ));
        }
        Ok(changed)
    }

    fn remove_confined_regular_file_with_metadata(
        &self,
        resolved: &ResolvedLinuxPath,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<(bool, Option<u32>, bool), LinuxHostError> {
        check_step_ctx(ctx)?;
        let root_fd = open_confined_directory_root(resolved.managed_root(), ctx)?;
        let (parent_fd, leaf) =
            open_confined_parent_dir(&root_fd, resolved.relative_components(), ctx)?;
        verify_non_writable_unlink_parent(&parent_fd)?;

        match open_confined_leaf_opath_from_parent_optional(&parent_fd, leaf)? {
            Some(path_fd) => {
                let before = verify_regular_unshared_file(&path_fd)?;
                let previous_mode = Some(before.st_mode & POSIX_MODE_BITS_MASK);
                check_step_ctx(ctx)?;
                unlinkat(&parent_fd, leaf, AtFlags::empty())
                    .map_err(map_sys("failed to unlink confined Linux file"))?;
                let after = fstat(&path_fd)
                    .map_err(map_sys("failed to verify unlinked Linux file descriptor"))?;
                if after.st_nlink != 0 {
                    return Err(LinuxHostError::PathConfinement(
                        "confined Linux file identity changed concurrently during unlink",
                    ));
                }
                drop(path_fd);
                let durability_unconfirmed = fsync(&parent_fd).is_err();
                Ok((true, previous_mode, durability_unconfirmed))
            }
            None => Ok((false, None, false)),
        }
    }
}

impl<C: LinuxContentSource> LinuxOsSystemOps<C> {
    fn write_confined_regular_file(
        &self,
        resolved: &ResolvedLinuxPath,
        cmd: &ManageFileCommand,
        validated_mode: Option<u32>,
        file_mode_policy: LinuxFileModePolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxFileOpResult, LinuxHostError> {
        check_step_ctx(ctx)?;
        let Some(expected_sha512) = cmd.content_sha512 else {
            return Err(LinuxHostError::PathConfinement(
                "ensure-present requires content_sha512",
            ));
        };

        let target_uid_raw = parse_optional_numeric_id(
            cmd.owner_id.as_deref(),
            "live Linux fchown requires a numeric UID without ambient NSS lookup",
            "invalid Linux UID sentinel (u32::MAX)",
        )?;
        let target_gid_raw = parse_optional_numeric_id(
            cmd.group_id.as_deref(),
            "live Linux fchown requires a numeric GID without ambient NSS lookup",
            "invalid Linux GID sentinel (u32::MAX)",
        )?;

        let bytes = self.content_source.fetch_content(expected_sha512)?;
        if bytes.len() > self.max_managed_file_bytes {
            return Err(LinuxHostError::ManagedFileTooLarge(
                "staged Linux file content exceeds bounded size limit",
            ));
        }
        let actual_sha512 = try_sha512(&bytes).map_err(map_sys(
            "staged Linux file digest exceeded SHA-512 length bound",
        ))?;
        if actual_sha512 != expected_sha512 {
            return Err(LinuxHostError::DigestMismatch(
                "staged Linux content bytes do not match pinned SHA-512",
            ));
        }

        let root_fd = open_confined_directory_root(resolved.managed_root(), ctx)?;
        let (parent_fd, leaf) =
            open_confined_parent_dir(&root_fd, resolved.relative_components(), ctx)?;

        let euid = geteuid().as_raw();
        let egid = getegid().as_raw();
        let mut previous_mode: Option<u32> = None;
        let mut existing_trusted: Option<PreservedFileMetadata> = None;

        // Inspect existing target idempotently via dirfd-anchored openat2 + O_PATH without
        // blocking on non-regular files.
        if let Some(existing_path_fd) =
            open_confined_leaf_opath_from_parent_optional(&parent_fd, leaf)?
        {
            let existing_stat = verify_regular_unshared_file(&existing_path_fd)?;
            let existing_mode = existing_stat.st_mode & POSIX_MODE_BITS_MASK;
            previous_mode = Some(existing_mode);

            if validate_confined_leaf_authority(
                existing_stat.st_uid,
                existing_stat.st_mode,
                euid,
                target_uid_raw,
                file_mode_policy,
            )
            .is_ok()
            {
                let mut existing_file = reopen_verified_regular_file_readonly(
                    &existing_path_fd,
                    target_uid_raw,
                    file_mode_policy,
                )?;
                match read_managed_file_bounded_with_ctx(
                    &mut existing_file,
                    self.max_managed_file_bytes,
                    ctx,
                ) {
                    Ok(existing_bytes) => {
                        let existing_digest = try_sha512(&existing_bytes).map_err(map_sys(
                            "existing Linux file digest exceeded SHA-512 length bound",
                        ))?;
                        let observed = ObservedFileMetadata {
                            digest: existing_digest,
                            mode: existing_mode,
                            uid: existing_stat.st_uid,
                            gid: existing_stat.st_gid,
                        };
                        let desired = DesiredFileMetadata {
                            digest: expected_sha512,
                            mode: validated_mode,
                            uid: target_uid_raw,
                            gid: target_gid_raw,
                        };
                        if existing_file_matches_desired(observed, desired) {
                            return Ok(LinuxFileOpResult {
                                changed: false,
                                observed_sha512: Some(existing_digest),
                                observed_mode: Some(existing_mode),
                                previous_mode,
                                observed_uid: Some(existing_stat.st_uid),
                                observed_gid: Some(existing_stat.st_gid),
                                durability_unconfirmed: false,
                            });
                        }
                        existing_trusted = Some(PreservedFileMetadata::from_observed(observed));
                    }
                    Err(LinuxHostError::ManagedFileTooLarge(_)) => {
                        // The authorized existing regular file exceeds `max_managed_file_bytes`,
                        // so it cannot match the bounded desired payload; preserve its verified
                        // metadata and stage the bounded replacement cleanly.
                        existing_trusted = Some(PreservedFileMetadata {
                            mode: existing_mode,
                            uid: existing_stat.st_uid,
                            gid: existing_stat.st_gid,
                        });
                    }
                    Err(err) => return Err(err),
                }
            }
            // Existing leaf is a regular unshared file with untrusted owner or unauthorized
            // mode bits: never short-circuit as idempotent and never preserve its metadata;
            // stage a clean replacement with safe default or explicit metadata.
        }

        let staged_meta = resolve_staged_file_metadata(
            validated_mode,
            target_uid_raw,
            target_gid_raw,
            existing_trusted,
            euid,
            egid,
        );
        let (tmp_name, tmp_fd) = create_exclusive_stage_file(&parent_fd)?;
        let mut commit_ops = LinuxStagedFileCommitOps {
            parent_fd: &parent_fd,
            tmp_name: tmp_name.as_str(),
            leaf,
            tmp_file: Some(File::from(tmp_fd)),
        };
        let outcome = commit_staged_file_sequence(&mut commit_ops, &bytes, staged_meta, ctx)?;

        Ok(LinuxFileOpResult {
            changed: true,
            observed_sha512: Some(actual_sha512),
            observed_mode: Some(outcome.mode),
            previous_mode,
            observed_uid: Some(outcome.uid),
            observed_gid: Some(outcome.gid),
            durability_unconfirmed: outcome.durability_unconfirmed,
        })
    }
}

struct LinuxStagedFileCommitOps<'a> {
    parent_fd: &'a OwnedFd,
    tmp_name: &'a str,
    leaf: &'a str,
    tmp_file: Option<File>,
}

impl LinuxStagedFileCommitOps<'_> {
    fn active_file(&mut self) -> Result<&mut File, LinuxHostError> {
        self.tmp_file
            .as_mut()
            .ok_or(LinuxHostError::SystemOperationFailed(
                "staged Linux file descriptor is closed",
            ))
    }
}

impl StagedFileCommitOps for LinuxStagedFileCommitOps<'_> {
    fn clear_access_acl(&mut self) -> Result<(), LinuxHostError> {
        let file = self.active_file()?;
        match fremovexattr(&*file, POSIX_ACL_ACCESS_XATTR) {
            Ok(()) => Ok(()),
            Err(err)
                if is_ignorable_acl_remove_errno(
                    err.raw_os_error(),
                    Errno::NODATA.raw_os_error(),
                    Errno::NOTSUP.raw_os_error(),
                    Errno::OPNOTSUPP.raw_os_error(),
                ) =>
            {
                Ok(())
            }
            Err(_) => Err(LinuxHostError::SystemOperationFailed(
                "failed to clear POSIX access ACL on staged Linux file",
            )),
        }
    }

    fn fstat_staged(&mut self) -> Result<StagedDescriptorStat, LinuxHostError> {
        let file = self.active_file()?;
        let st = fstat(&*file).map_err(map_sys("failed to fstat staged Linux file"))?;
        Ok(StagedDescriptorStat {
            mode: st.st_mode,
            uid: st.st_uid,
            gid: st.st_gid,
        })
    }

    fn fchmod_staged(&mut self, mode: u32) -> Result<(), LinuxHostError> {
        let file = self.active_file()?;
        fchmod(&*file, Mode::from_raw_mode(mode))
            .map_err(map_sys("failed to apply target mode to staged Linux file"))
    }

    fn write_staged(
        &mut self,
        bytes: &[u8],
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<(), LinuxHostError> {
        let file = self.active_file()?;
        write_all_chunked_with_ctx(file, bytes, ctx)
    }

    fn fchown_staged(&mut self, uid: Option<u32>, gid: Option<u32>) -> Result<(), LinuxHostError> {
        let file = self.active_file()?;
        fchown(&*file, uid.map(Uid::from_raw), gid.map(Gid::from_raw)).map_err(map_sys(
            "failed to apply target ownership to staged Linux file",
        ))
    }

    fn fsync_staged(&mut self) -> Result<(), LinuxHostError> {
        let file = self.active_file()?;
        fsync(&*file).map_err(map_sys("failed to fsync staged Linux file"))
    }

    fn rename_into_place(&mut self) -> Result<(), LinuxHostError> {
        drop(self.tmp_file.take());
        renameat(self.parent_fd, self.tmp_name, self.parent_fd, self.leaf).map_err(map_sys(
            "failed to atomically rename staged Linux file into target",
        ))
    }

    fn fsync_parent(&mut self) -> Result<(), LinuxHostError> {
        fsync(self.parent_fd).map_err(map_sys(
            "failed to fsync Linux parent directory after rename",
        ))
    }

    fn unlink_staged(&mut self) {
        drop(self.tmp_file.take());
        let _ = unlinkat(self.parent_fd, self.tmp_name, AtFlags::empty());
    }
}

fn verify_ancestor_directory_authority<Fd: AsFd>(fd: Fd) -> Result<(), LinuxHostError> {
    let stat = fstat(fd).map_err(map_conf("failed to fstat Linux ancestor directory"))?;
    validate_ancestor_directory_stat(
        FileType::from_raw_mode(stat.st_mode) == FileType::Directory,
        stat.st_uid,
        stat.st_mode,
        geteuid().as_raw(),
    )
}

fn verify_managed_directory_authority<Fd: AsFd>(fd: Fd) -> Result<(), LinuxHostError> {
    let stat = fstat(fd).map_err(map_conf("failed to fstat Linux managed directory"))?;
    validate_managed_directory_stat(
        FileType::from_raw_mode(stat.st_mode) == FileType::Directory,
        stat.st_uid,
        stat.st_mode,
        geteuid().as_raw(),
    )
}

fn verify_non_writable_unlink_parent<Fd: AsFd>(fd: Fd) -> Result<(), LinuxHostError> {
    let stat = fstat(fd).map_err(map_conf(
        "failed to fstat Linux parent directory before unlink",
    ))?;
    validate_unlink_parent_stat(
        FileType::from_raw_mode(stat.st_mode) == FileType::Directory,
        stat.st_uid,
        stat.st_mode,
        geteuid().as_raw(),
    )
}

fn open_confined_directory_root(
    root_path: &str,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<OwnedFd, LinuxHostError> {
    let segments = split_confined_root_segments(root_path)?;
    let mut cur = openat(CWD, "/", DIR_OPEN_FLAGS, Mode::empty())
        .map_err(map_conf("failed to open Linux filesystem root `/`"))?;
    verify_ancestor_directory_authority(&cur)?;

    let Some((leaf, ancestors)) = segments.split_last() else {
        return Err(LinuxHostError::PathConfinement(
            "confined Linux root path must have at least one component",
        ));
    };
    for seg in ancestors {
        check_step_ctx(ctx)?;
        let next = openat(&cur, *seg, DIR_NOFOLLOW_OPEN_FLAGS, Mode::empty()).map_err(map_conf(
            "failed to traverse Linux managed root component without symlinks",
        ))?;
        verify_ancestor_directory_authority(&next)?;
        cur = next;
    }
    check_step_ctx(ctx)?;
    let leaf_fd = openat(&cur, *leaf, DIR_NOFOLLOW_OPEN_FLAGS, Mode::empty()).map_err(map_conf(
        "failed to traverse Linux managed root component without symlinks",
    ))?;
    verify_managed_directory_authority(&leaf_fd)?;
    Ok(leaf_fd)
}

fn open_confined_parent_dir<'a>(
    root_fd: &OwnedFd,
    components: &'a [String],
    ctx: &HostStepExecutionContext<'_>,
) -> Result<(OwnedFd, &'a str), LinuxHostError> {
    let Some((leaf, parents)) = components.split_last() else {
        return Err(LinuxHostError::PathConfinement(
            "empty relative Linux path components",
        ));
    };
    let mut current = openat(root_fd, ".", DIR_OPEN_FLAGS, Mode::empty())
        .map_err(map_conf("failed to duplicate Linux root dirfd"))?;
    verify_managed_directory_authority(&current)?;
    for dir in parents {
        check_step_ctx(ctx)?;
        let next = openat(
            &current,
            dir.as_str(),
            DIR_NOFOLLOW_OPEN_FLAGS,
            Mode::empty(),
        )
        .map_err(map_conf(
            "confined Linux intermediate directory open refused or symlink encountered",
        ))?;
        verify_managed_directory_authority(&next)?;
        current = next;
    }
    Ok((current, leaf.as_str()))
}

fn open_leaf_opath_from_parent_with<FOpen2, FOpen>(
    mut do_openat2: FOpen2,
    mut do_openat: FOpen,
) -> Result<Option<OwnedFd>, LinuxHostError>
where
    FOpen2: FnMut() -> Result<OwnedFd, Errno>,
    FOpen: FnMut() -> Result<OwnedFd, Errno>,
{
    match do_openat2() {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(err)
            if should_fallback_openat2_errno(
                err.raw_os_error(),
                Errno::NOSYS.raw_os_error(),
                Errno::PERM.raw_os_error(),
            ) =>
        {
            match do_openat() {
                Ok(fd) => Ok(Some(fd)),
                Err(Errno::NOENT) => Ok(None),
                Err(_) => Err(LinuxHostError::PathConfinement(
                    "confined Linux leaf O_PATH open refused",
                )),
            }
        }
        Err(_) => Err(LinuxHostError::PathConfinement(
            "confined openat2 refused target Linux path",
        )),
    }
}

fn open_confined_leaf_opath_from_parent_optional(
    parent_fd: &OwnedFd,
    leaf: &str,
) -> Result<Option<OwnedFd>, LinuxHostError> {
    open_leaf_opath_from_parent_with(
        || {
            openat2(
                parent_fd,
                leaf,
                LEAF_OPATH_FLAGS,
                Mode::empty(),
                CONFINED_RESOLVE_FLAGS,
            )
        },
        || openat(parent_fd, leaf, LEAF_OPATH_FLAGS, Mode::empty()),
    )
}

fn open_confined_leaf_opath(
    root_fd: &OwnedFd,
    resolved: &ResolvedLinuxPath,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<OwnedFd, LinuxHostError> {
    let (parent_fd, leaf) = open_confined_parent_dir(root_fd, resolved.relative_components(), ctx)?;
    open_confined_leaf_opath_from_parent_optional(&parent_fd, leaf)?.ok_or(
        LinuxHostError::PathConfinement("confined Linux leaf O_PATH target does not exist"),
    )
}

fn verify_regular_unshared_file<Fd: AsFd>(fd: Fd) -> Result<rustix::fs::Stat, LinuxHostError> {
    let stat = fstat(fd).map_err(map_conf("failed to fstat confined Linux file"))?;
    validate_regular_unshared_stat(
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
        stat.st_nlink,
    )?;
    Ok(stat)
}

fn reopen_verified_regular_file_readonly(
    path_fd: &OwnedFd,
    approved_desired_uid: Option<u32>,
    file_mode_policy: LinuxFileModePolicy,
) -> Result<File, LinuxHostError> {
    let euid = geteuid().as_raw();
    let path_stat = verify_regular_unshared_file(path_fd)?;
    validate_confined_leaf_authority(
        path_stat.st_uid,
        path_stat.st_mode,
        euid,
        approved_desired_uid,
        file_mode_policy,
    )?;
    let proc_fd_path = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
    let data_fd = openat(
        CWD,
        proc_fd_path.as_str(),
        REOPEN_RDONLY_FLAGS,
        Mode::empty(),
    )
    .map_err(map_conf(
        "failed to reopen verified Linux O_PATH descriptor",
    ))?;
    let data_stat = verify_regular_unshared_file(&data_fd)?;
    validate_reopened_file_identity(
        path_stat.st_dev,
        path_stat.st_ino,
        data_stat.st_dev,
        data_stat.st_ino,
    )?;
    validate_confined_leaf_authority(
        data_stat.st_uid,
        data_stat.st_mode,
        euid,
        approved_desired_uid,
        file_mode_policy,
    )?;
    Ok(File::from(data_fd))
}

fn create_exclusive_stage_file(parent_fd: &OwnedFd) -> Result<(String, OwnedFd), LinuxHostError> {
    create_exclusive_stage_file_with_counter(parent_fd, &STAGE_FILE_COUNTER)
}

fn create_exclusive_stage_file_with_counter(
    parent_fd: &OwnedFd,
    counter: &AtomicU64,
) -> Result<(String, OwnedFd), LinuxHostError> {
    let pid = getpid().as_raw_pid();
    let create_mode = Mode::from_raw_mode(STAGE_FILE_INITIAL_MODE);
    for _ in 0..MAX_STAGE_FILE_ATTEMPTS {
        let seq = counter.fetch_add(1, Ordering::Relaxed);
        let name = format!(".munio-stage-{pid}-{seq}.tmp");
        match openat(parent_fd, name.as_str(), STAGE_CREATE_FLAGS, create_mode) {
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

fn open_system_root_dir(
    root_path: &str,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<OwnedFd, LinuxHostError> {
    let segments = split_absolute_system_root_segments(root_path)?;
    let mut cur = openat(CWD, "/", DIR_OPEN_FLAGS, Mode::empty())
        .map_err(map_sys("failed to open Linux filesystem root `/`"))?;
    for seg in segments {
        check_step_ctx(ctx)?;
        cur = match openat(&cur, seg, DIR_NOFOLLOW_OPEN_FLAGS, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(LinuxHostError::PathConfinement(
                    "Linux system root path traverses a symlink or non-directory",
                ));
            }
            Err(_) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "failed to open Linux system root for facts",
                ));
            }
        };
    }
    Ok(cur)
}

fn is_symlink_under_dir(dir_fd: &OwnedFd, name: &str) -> bool {
    statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)
        .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink)
}

fn run_openat2_with_fallback<FOpen2, FFallback>(
    mut do_openat2: FOpen2,
    mut do_fallback: FFallback,
    confinement_msg: &'static str,
    sys_err_msg: &'static str,
) -> Result<Option<OwnedFd>, LinuxHostError>
where
    FOpen2: FnMut() -> Result<OwnedFd, Errno>,
    FFallback: FnMut() -> Result<Option<OwnedFd>, LinuxHostError>,
{
    match do_openat2() {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(err)
            if should_fallback_openat2_errno(
                err.raw_os_error(),
                Errno::NOSYS.raw_os_error(),
                Errno::PERM.raw_os_error(),
            ) =>
        {
            do_fallback()
        }
        Err(Errno::LOOP | Errno::XDEV) => Err(LinuxHostError::PathConfinement(confinement_msg)),
        Err(_) => Err(LinuxHostError::SystemOperationFailed(sys_err_msg)),
    }
}

fn open_sysroot_dir_nofollow_fallback(
    sys_root_fd: &OwnedFd,
    segments: &[&str],
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Option<OwnedFd>, LinuxHostError> {
    let mut cur = openat(sys_root_fd, ".", DIR_OPEN_FLAGS, Mode::empty())
        .map_err(map_sys("failed to duplicate Linux system root dirfd"))?;
    for seg in segments {
        check_step_ctx(ctx)?;
        cur = match openat(&cur, *seg, DIR_NOFOLLOW_OPEN_FLAGS, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => {
                return Err(LinuxHostError::PathConfinement(
                    "Linux fact directory path traverses a symlink",
                ));
            }
            Err(Errno::NOTDIR) if is_symlink_under_dir(&cur, seg) => {
                return Err(LinuxHostError::PathConfinement(
                    "Linux fact directory path traverses a symlink",
                ));
            }
            Err(_) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "failed to open confined Linux fact directory",
                ));
            }
        };
    }
    Ok(Some(cur))
}

fn open_sysroot_dir_nofollow(
    sys_root_fd: &OwnedFd,
    rel_path: &str,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Option<OwnedFd>, LinuxHostError> {
    check_step_ctx(ctx)?;
    let segments = split_sysroot_relative_segments(rel_path)?;
    run_openat2_with_fallback(
        || {
            openat2(
                sys_root_fd,
                rel_path,
                DIR_NOFOLLOW_OPEN_FLAGS,
                Mode::empty(),
                CONFINED_RESOLVE_FLAGS,
            )
        },
        || open_sysroot_dir_nofollow_fallback(sys_root_fd, &segments, ctx),
        "confined Linux fact directory traversal refused",
        "failed to open confined Linux fact directory",
    )
}

fn open_sysroot_leaf_opath_nofollow_fallback(
    sys_root_fd: &OwnedFd,
    segments: &[&str],
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Option<OwnedFd>, LinuxHostError> {
    let Some((leaf, parents)) = segments.split_last() else {
        return Err(LinuxHostError::PathConfinement(
            "empty Linux sysroot-relative path",
        ));
    };
    let mut cur = openat(sys_root_fd, ".", DIR_OPEN_FLAGS, Mode::empty())
        .map_err(map_sys("failed to duplicate Linux system root dirfd"))?;
    for parent in parents {
        check_step_ctx(ctx)?;
        cur = match openat(&cur, *parent, DIR_NOFOLLOW_OPEN_FLAGS, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => {
                return Err(LinuxHostError::PathConfinement(
                    "Linux fact source parent path traverses a symlink",
                ));
            }
            Err(Errno::NOTDIR) if is_symlink_under_dir(&cur, parent) => {
                return Err(LinuxHostError::PathConfinement(
                    "Linux fact source parent path traverses a symlink",
                ));
            }
            Err(_) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "failed to open Linux system fact source",
                ));
            }
        };
    }
    match openat(&cur, *leaf, LEAF_OPATH_FLAGS, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(_) => Err(LinuxHostError::SystemOperationFailed(
            "failed to open Linux system fact source",
        )),
    }
}

fn open_sysroot_leaf_opath_nofollow(
    sys_root_fd: &OwnedFd,
    rel_path: &str,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Option<OwnedFd>, LinuxHostError> {
    check_step_ctx(ctx)?;
    let segments = split_sysroot_relative_segments(rel_path)?;
    run_openat2_with_fallback(
        || {
            openat2(
                sys_root_fd,
                rel_path,
                LEAF_OPATH_FLAGS,
                Mode::empty(),
                CONFINED_RESOLVE_FLAGS,
            )
        },
        || open_sysroot_leaf_opath_nofollow_fallback(sys_root_fd, &segments, ctx),
        "confined Linux fact source traversal refused",
        "failed to open Linux system fact source",
    )
}

fn open_sysroot_dir_beneath_symlinks(
    sys_root_fd: &OwnedFd,
    rel_components: &[&str],
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Option<OwnedFd>, LinuxHostError> {
    check_step_ctx(ctx)?;
    let rel_path = join_sysroot_components(rel_components)?;
    run_openat2_with_fallback(
        || {
            openat2(
                sys_root_fd,
                rel_path.as_str(),
                DIR_OPEN_FLAGS,
                Mode::empty(),
                SYSROOT_BENEATH_SYMLINK_RESOLVE_FLAGS,
            )
        },
        || open_sysroot_dir_beneath_symlinks_fallback(sys_root_fd, rel_components, ctx),
        "Linux sysfs symlink attempts to escape system root",
        "failed to open confined Linux sysfs directory",
    )
}

fn open_sysroot_dir_beneath_symlinks_fallback(
    sys_root_fd: &OwnedFd,
    initial_components: &[&str],
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Option<OwnedFd>, LinuxHostError> {
    let mut components: Vec<String> = initial_components.iter().map(|s| (*s).to_owned()).collect();
    for _ in 0..=MAX_SYSFS_SYMLINK_HOPS {
        check_step_ctx(ctx)?;
        let Some((leaf, parents)) = components.split_last() else {
            return Err(LinuxHostError::PathConfinement(
                "empty path during bounded sysfs resolution",
            ));
        };
        let mut dir_fd = openat(sys_root_fd, ".", DIR_OPEN_FLAGS, Mode::empty())
            .map_err(map_sys("failed to duplicate Linux system root dirfd"))?;
        let mut resolved_prefix: Vec<String> = Vec::with_capacity(parents.len());
        let mut next_hop: Option<Vec<String>> = None;
        for (idx, parent) in parents.iter().enumerate() {
            check_step_ctx(ctx)?;
            match openat(
                &dir_fd,
                parent.as_str(),
                DIR_NOFOLLOW_OPEN_FLAGS,
                Mode::empty(),
            ) {
                Ok(fd) => {
                    dir_fd = fd;
                    resolved_prefix.push(parent.clone());
                }
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::LOOP | Errno::NOTDIR) => {
                    let link_cstr = match readlinkat(&dir_fd, parent.as_str(), Vec::new()) {
                        Ok(target) => target,
                        Err(Errno::INVAL) => {
                            return Err(LinuxHostError::SystemOperationFailed(
                                "Linux sysfs parent is not a directory",
                            ));
                        }
                        Err(_) => {
                            return Err(LinuxHostError::PathConfinement(
                                "failed to read sysfs intermediate symlink target",
                            ));
                        }
                    };
                    let link_str = link_cstr.to_str().map_err(map_conf(
                        "sysfs intermediate symlink target is not valid UTF-8",
                    ))?;
                    let mut next_components =
                        resolve_sysroot_relative_target(&resolved_prefix, link_str)?;
                    next_components.extend_from_slice(&parents[idx + 1..]);
                    next_components.push(leaf.clone());
                    next_hop = Some(next_components);
                    break;
                }
                Err(_) => {
                    return Err(LinuxHostError::SystemOperationFailed(
                        "failed to open confined Linux sysfs parent directory",
                    ));
                }
            }
        }
        if let Some(next_components) = next_hop {
            components = next_components;
            continue;
        }
        let path_fd = match openat(&dir_fd, leaf.as_str(), LEAF_OPATH_FLAGS, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "failed to open confined Linux sysfs entry",
                ));
            }
        };
        let stat = fstat(&path_fd).map_err(map_sys("failed to fstat Linux sysfs entry"))?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let opened = openat(
                    &dir_fd,
                    leaf.as_str(),
                    DIR_NOFOLLOW_OPEN_FLAGS,
                    Mode::empty(),
                )
                .map_err(map_sys("failed to open confined Linux sysfs directory"))?;
                return Ok(Some(opened));
            }
            FileType::Symlink => {
                let link_cstr = readlinkat(&dir_fd, leaf.as_str(), Vec::new())
                    .map_err(map_conf("failed to read sysfs symlink target"))?;
                let link_str = link_cstr
                    .to_str()
                    .map_err(map_conf("sysfs symlink target is not valid UTF-8"))?;
                components = resolve_sysroot_relative_target(parents, link_str)?;
            }
            _ => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "Linux sysfs entry is not a directory",
                ));
            }
        }
    }
    Err(LinuxHostError::PathConfinement(
        "Linux sysfs symlink resolution exceeded maximum hop bound",
    ))
}

fn open_sysroot_regular_file_optional(
    sys_root_fd: &OwnedFd,
    rel_path: &str,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Option<File>, LinuxHostError> {
    let Some(path_fd) = open_sysroot_leaf_opath_nofollow(sys_root_fd, rel_path, ctx)? else {
        return Ok(None);
    };
    let stat = fstat(&path_fd).map_err(map_sys("failed to fstat Linux system fact source"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(LinuxHostError::PathConfinement(
            "Linux system fact source is not a regular file",
        ));
    }
    let proc_fd = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
    let data_fd = openat(CWD, proc_fd.as_str(), REOPEN_RDONLY_FLAGS, Mode::empty())
        .map_err(map_sys("failed to reopen Linux system fact source"))?;
    Ok(Some(File::from(data_fd)))
}

fn open_sysroot_regular_file_required(
    sys_root_fd: &OwnedFd,
    rel_path: &str,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<File, LinuxHostError> {
    open_sysroot_regular_file_optional(sys_root_fd, rel_path, ctx)?.ok_or(
        LinuxHostError::SystemOperationFailed("required Linux system fact source is missing"),
    )
}

fn read_sysroot_regular_utf8_optional(
    sys_root_fd: &OwnedFd,
    rel_path: &str,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<Option<String>, LinuxHostError> {
    let Some(mut data_file) = open_sysroot_regular_file_optional(sys_root_fd, rel_path, ctx)?
    else {
        return Ok(None);
    };
    let raw = read_bounded_with_ctx(&mut data_file, MAX_LINUX_FACT_FILE_BYTES, ctx)?;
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
        let mut dir_fd = openat(sys_root_fd, ".", DIR_OPEN_FLAGS, Mode::empty())
            .map_err(map_sys("failed to duplicate Linux system root dirfd"))?;
        for parent in parents {
            dir_fd = match openat(
                &dir_fd,
                parent.as_str(),
                DIR_NOFOLLOW_OPEN_FLAGS,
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
        let path_fd = match openat(&dir_fd, leaf.as_str(), LEAF_OPATH_FLAGS, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "failed to open os-release candidate",
                ));
            }
        };
        let stat = fstat(&path_fd).map_err(map_sys("failed to fstat os-release candidate"))?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => {
                let proc_fd = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
                let data_fd = openat(CWD, proc_fd.as_str(), REOPEN_RDONLY_FLAGS, Mode::empty())
                    .map_err(map_sys("failed to reopen os-release file"))?;
                let mut data_file = File::from(data_fd);
                let raw = read_bounded_with_ctx(&mut data_file, MAX_LINUX_FACT_FILE_BYTES, ctx)?;
                let text = String::from_utf8(raw).map_err(|_| {
                    LinuxHostError::InvalidFactPayload("os-release file is not valid UTF-8")
                })?;
                return Ok(Some(text));
            }
            FileType::Symlink => {
                let link_cstr = readlinkat(&dir_fd, leaf.as_str(), Vec::new())
                    .map_err(map_conf("failed to read os-release symlink target"))?;
                let link_str = link_cstr
                    .to_str()
                    .map_err(map_conf("os-release symlink target is not valid UTF-8"))?;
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
    let Some(net_dir_fd) = open_sysroot_dir_nofollow(sys_root_fd, "sys/class/net", ctx)? else {
        return Err(LinuxHostError::SystemOperationFailed(
            "failed to open /sys/class/net directory",
        ));
    };

    let mut names = Vec::new();
    let mut dir_buf = Vec::with_capacity(CHUNK_IO_BYTES);
    let mut raw_dir = RawDir::new(&net_dir_fd, dir_buf.spare_capacity_mut());
    while let Some(entry_res) = raw_dir.next() {
        check_step_ctx(ctx)?;
        let entry = entry_res.map_err(map_sys("failed to enumerate /sys/class/net entries"))?;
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
        // ../../devices/...; resolve strictly beneath `sys_root_fd` (never allowing root escape)
        // and read attributes nofollow from the pinned interface directory descriptor.
        let Some(iface_fd) = open_sysroot_dir_beneath_symlinks(
            sys_root_fd,
            &["sys", "class", "net", iface_name.as_str()],
            ctx,
        )?
        else {
            return Err(LinuxHostError::SystemOperationFailed(
                "failed to open network interface sysfs entry",
            ));
        };
        let operstate_raw = read_sysroot_regular_utf8_required(&iface_fd, "operstate", ctx)?;
        let mtu_opt = match read_sysroot_regular_utf8_optional(&iface_fd, "mtu", ctx)? {
            Some(raw) => Some(parse_sysfs_mtu(&raw)?),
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

fn collect_security_posture(
    sys_root_fd: &OwnedFd,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<LinuxSecurityPostureFacts, LinuxHostError> {
    check_step_ctx(ctx)?;
    let efi_boot = match open_sysroot_leaf_opath_nofollow(sys_root_fd, "sys/firmware/efi", ctx)? {
        Some(efi_fd) => {
            let st = fstat(&efi_fd).map_err(map_sys("failed to stat /sys/firmware/efi"))?;
            if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
                return Err(LinuxHostError::PathConfinement(
                    "/sys/firmware/efi must not be a symlink",
                ));
            }
            true
        }
        None => false,
    };
    let tpm_present =
        open_sysroot_dir_beneath_symlinks(sys_root_fd, &["sys", "class", "tpm", "tpm0"], ctx)?
            .is_some();
    let lsm = read_sysroot_regular_utf8_optional(sys_root_fd, "sys/kernel/security/lsm", ctx)?
        .map(|s| normalize_lsm_text(&s));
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

        let sys_root_fd = open_system_root_dir(&self.system_root_path, ctx)?;

        let uts = uname();
        let mut input = LinuxHostFactsInput {
            kernel_sysname: uts.sysname().to_string_lossy().into_owned(),
            kernel_release: uts.release().to_string_lossy().into_owned(),
            machine_arch: uts.machine().to_string_lossy().into_owned(),
            hostname: uts.nodename().to_string_lossy().into_owned(),
            os_release: None,
            memory: None,
            cpu: None,
            uptime_secs: None,
            boot_id: None,
            installed_packages: None,
            services: None,
            network_interfaces: None,
            security_posture: None,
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
            let mut cpu_file =
                open_sysroot_regular_file_required(&sys_root_fd, "proc/cpuinfo", ctx)?;
            input.cpu = Some(parse_cpuinfo_reader(&mut cpu_file, ctx)?);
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
        file_mode_policy: LinuxFileModePolicy,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<LinuxFileOpResult, LinuxHostError> {
        match cmd.operation {
            FileOperation::EnsureAbsent => {
                let (changed, previous_mode, durability_unconfirmed) =
                    self.remove_confined_regular_file_with_metadata(resolved, ctx)?;
                Ok(LinuxFileOpResult {
                    changed,
                    observed_sha512: None,
                    observed_mode: None,
                    previous_mode,
                    observed_uid: None,
                    observed_gid: None,
                    durability_unconfirmed,
                })
            }
            FileOperation::EnsurePresent => self.write_confined_regular_file(
                resolved,
                cmd,
                validated_mode,
                file_mode_policy,
                ctx,
            ),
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
        file_mode_policy: LinuxFileModePolicy,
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
                let bytes = self.read_confined_file_bytes(resolved, file_mode_policy, ctx)?;
                let digest = try_sha512(&bytes).map_err(map_sys(
                    "file digest computation exceeded SHA-512 length bound",
                ))?;
                Ok(LinuxPostconditionObservation {
                    observed_digest: Some(digest),
                    observed_value: None,
                })
            }
            PostconditionCheckKind::BootGeneration => {
                let sys_root_fd = open_system_root_dir(&self.system_root_path, ctx)?;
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
    use std::io::{Read, Write};
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;

    use munio_execution::host_ipc::HostIpcMonotonicClock;
    use munio_host::{
        FileModeOctal, FileTargetPolicy, HostFilePath, HostManagedRoot, PackageManagerKind,
        PackageOperation, PolicyBackendKind, PolicySettingOperation, ServiceDesiredState,
        ServiceManagerKind,
    };
    use rustix::fs::mkdirat;
    use rustix::io::{FdFlags, fcntl_getfd};
    use rustix::process::{getegid, getgid, getuid};

    use super::*;
    use crate::confinement::resolve_managed_linux_path;
    use crate::os_policy::DEFAULT_MANAGED_FILE_MODE;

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

    fn test_temp_dir_any(label: &str) -> Result<TempDirGuard, Box<dyn std::error::Error>> {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("munio-host-linux-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        mkdir_owner_only(&dir)?;
        let canonical = fs::canonicalize(&dir)?;
        Ok(TempDirGuard(canonical))
    }

    fn test_temp_dir_trusted_ancestors(
        label: &str,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<Option<TempDirGuard>, Box<dyn std::error::Error>> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(env_dir) = std::env::var_os("MUNIO_TEST_TMPDIR") {
            candidates.push(PathBuf::from(env_dir));
        }
        let sys_tmp = std::env::temp_dir();
        if !candidates.contains(&sys_tmp) {
            candidates.push(sys_tmp);
        }
        let fallback_tmp = PathBuf::from("/tmp");
        if !candidates.contains(&fallback_tmp) {
            candidates.push(fallback_tmp);
        }

        for base in candidates {
            let dir = base.join(format!("munio-host-linux-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            if mkdir_owner_only(&dir).is_err() {
                continue;
            }
            let guard = TempDirGuard(dir.clone());
            let Some(dir_str) = dir.to_str() else {
                continue;
            };
            if open_confined_directory_root(dir_str, ctx).is_ok() {
                return Ok(Some(guard));
            }
        }
        eprintln!(
            "munio-host-linux test notice: no writable temp directory with trusted ancestor chain; skipping confined host-filesystem assertion for `{label}`"
        );
        Ok(None)
    }

    fn self_fchown_supported(dir: &Path) -> Result<bool, Box<dyn std::error::Error>> {
        let probe = dir.join(".munio-fchown-probe");
        let _ = fs::remove_file(&probe);
        let fd = openat(
            CWD,
            probe.as_os_str(),
            STAGE_CREATE_FLAGS,
            Mode::from_raw_mode(0o600),
        )?;
        let res = fchown(&fd, Some(geteuid()), Some(getegid()));
        drop(fd);
        let _ = fs::remove_file(&probe);
        match res {
            Ok(()) => Ok(true),
            Err(Errno::PERM | Errno::NOSYS) => Ok(false),
            Err(err) => Err(format!("unexpected self-fchown error: {err}").into()),
        }
    }

    fn ensure_mode_bits_or_skip<Fd: AsFd>(
        fd: Fd,
        desired_mode: u32,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let current = fstat(&fd)?.st_mode & POSIX_MODE_BITS_MASK;
        if current == desired_mode {
            return Ok(true);
        }
        match fchmod(&fd, Mode::from_raw_mode(desired_mode)) {
            Ok(()) => Ok(true),
            Err(Errno::PERM | Errno::NOSYS) => {
                eprintln!(
                    "munio-host-linux test notice: fchmod({desired_mode:04o}) denied by sandbox; skipping mode-mutation sub-assertion"
                );
                Ok(false)
            }
            Err(err) => Err(format!("unexpected fchmod error: {err}").into()),
        }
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
        client_stream.set_read_timeout(Some(Duration::from_millis(500)))?;
        let mut reply_buf = [0u8; 16];
        let n = client_stream.read(&mut reply_buf)?;
        assert_eq!(n, reply.len());
        assert_eq!(&reply_buf[..reply.len()], reply);

        // Disable timeout cleanly and verify close shuts down socket.
        assert_eq!(conn.set_read_timeout(None), Ok(()));
        conn.close_connection();
        let mut eof_buf = [0u8; 1];
        assert_eq!(client_stream.read(&mut eof_buf)?, 0);
        Ok(())
    }

    #[test]
    fn linux_os_file_operations_enforce_confinement_staging_idempotency_and_cancellation()
    -> TestResult {
        let clock = StaticClock(1_000);
        let cancel = AtomicBool::new(false);
        let ctx = HostStepExecutionContext::new(&clock, 100_000, Duration::from_secs(1), &cancel);

        let Some(root_dir) = test_temp_dir_trusted_ancestors("confinement", &ctx)? else {
            return Ok(());
        };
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
        let file_mode_policy = LinuxFileModePolicy::default();
        let euid_raw = geteuid().as_raw();
        let egid_raw = getegid().as_raw();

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
                file_mode_policy,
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
        let missing_digest = Sha512Digest::from_bytes([0xaa; 64]);

        let mut ops = LinuxOsSystemOps::with_content_source(src);
        assert!(matches!(
            ops.apply_file_operation(
                &target_resolved,
                &ManageFileCommand {
                    path: target_hpath.clone(),
                    operation: FileOperation::EnsurePresent,
                    content_sha512: None,
                    mode_octal: None,
                    owner_id: None,
                    group_id: None,
                },
                None,
                file_mode_policy,
                &ctx
            ),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            ops.apply_file_operation(
                &target_resolved,
                &ManageFileCommand {
                    path: target_hpath.clone(),
                    operation: FileOperation::EnsurePresent,
                    content_sha512: Some(missing_digest),
                    mode_octal: None,
                    owner_id: None,
                    group_id: None,
                },
                None,
                file_mode_policy,
                &ctx
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // Exact max_managed_file_bytes boundary succeeds; max + 1 fails closed before touching disk.
        let mut tiny_write_src = InMemoryLinuxContentSource::new();
        let exact_d = tiny_write_src.insert_bytes(b"abcd".to_vec())?;
        let big_d = tiny_write_src.insert_bytes(b"abcde".to_vec())?;
        let mut tiny_write_ops =
            LinuxOsSystemOps::with_content_source(tiny_write_src).with_max_managed_file_bytes(4);
        assert!(matches!(
            tiny_write_ops.apply_file_operation(
                &target_resolved,
                &ManageFileCommand {
                    path: target_hpath.clone(),
                    operation: FileOperation::EnsurePresent,
                    content_sha512: Some(big_d),
                    mode_octal: None,
                    owner_id: None,
                    group_id: None,
                },
                None,
                file_mode_policy,
                &ctx
            ),
            Err(LinuxHostError::ManagedFileTooLarge(_))
        ));
        let exact_res = tiny_write_ops.apply_file_operation(
            &target_resolved,
            &ManageFileCommand {
                path: target_hpath.clone(),
                operation: FileOperation::EnsurePresent,
                content_sha512: Some(exact_d),
                mode_octal: None,
                owner_id: None,
                group_id: None,
            },
            None,
            file_mode_policy,
            &ctx,
        )?;
        assert!(exact_res.changed);
        assert_eq!(exact_res.observed_mode, Some(DEFAULT_MANAGED_FILE_MODE));
        assert_eq!(exact_res.previous_mode, None);
        assert_eq!(exact_res.observed_uid, Some(euid_raw));
        assert_eq!(exact_res.observed_gid, Some(egid_raw));
        assert_eq!(
            tiny_write_ops.read_confined_file_bytes(&target_resolved, file_mode_policy, &ctx),
            Ok(b"abcd".to_vec())
        );

        // Opened confined file descriptor must carry FD_CLOEXEC.
        let opened =
            ops.open_confined_regular_file_readonly(&target_resolved, file_mode_policy, &ctx)?;
        assert!(fcntl_getfd(&opened)?.contains(FdFlags::CLOEXEC));
        drop(opened);

        // Symlinked managed root fails closed under O_NOFOLLOW directory traversal.
        let root_link = root_dir.0.join("managed-link");
        symlink(&sub, &root_link)?;
        let root_link_str = root_link
            .to_str()
            .ok_or("root link path must be valid UTF-8")?;
        let symlink_policy = FileTargetPolicy::new(vec![HostManagedRoot::parse(root_link_str)?]);
        let symlink_target_path = root_link.join("service.toml");
        let symlink_target_str = symlink_target_path
            .to_str()
            .ok_or("symlink target path must be valid UTF-8")?;
        let symlink_target = HostFilePath::parse(symlink_target_str)?;
        let symlink_resolved = resolve_managed_linux_path(&symlink_target, &symlink_policy, false)?;
        assert!(matches!(
            ops.open_confined_regular_file_readonly(&symlink_resolved, file_mode_policy, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_file(&root_link)?;

        // Mode 0640 is applied deterministically under both umask 0002 and umask 0022;
        // verify self UID/GID fchown when the execution environment permits fchown.
        let owned_cmd = if self_fchown_supported(&sub)? {
            ManageFileCommand {
                owner_id: Some(euid_raw.to_string()),
                group_id: Some(egid_raw.to_string()),
                ..present_cmd.clone()
            }
        } else {
            eprintln!(
                "munio-host-linux test notice: self fchown denied by sandbox; exercising file write without explicit owner/group"
            );
            present_cmd.clone()
        };
        let created = ops.apply_file_operation(
            &target_resolved,
            &owned_cmd,
            Some(0o640),
            file_mode_policy,
            &ctx,
        )?;
        assert_eq!(
            created,
            LinuxFileOpResult {
                changed: true,
                observed_sha512: Some(initial_digest),
                observed_mode: Some(0o640),
                previous_mode: Some(DEFAULT_MANAGED_FILE_MODE),
                observed_uid: Some(euid_raw),
                observed_gid: Some(egid_raw),
                durability_unconfirmed: false,
            }
        );
        assert_eq!(
            ops.read_confined_file_bytes(&target_resolved, file_mode_policy, &ctx),
            Ok(initial_bytes)
        );

        // Idempotent second apply reports changed = false and preserves metadata.
        let idempotent = ops.apply_file_operation(
            &target_resolved,
            &owned_cmd,
            Some(0o640),
            file_mode_policy,
            &ctx,
        )?;
        assert_eq!(
            idempotent,
            LinuxFileOpResult {
                changed: false,
                observed_sha512: Some(initial_digest),
                observed_mode: Some(0o640),
                previous_mode: Some(0o640),
                observed_uid: Some(euid_raw),
                observed_gid: Some(egid_raw),
                durability_unconfirmed: false,
            }
        );

        // Updating a trusted existing leaf (0o640) with mode_octal: None preserves 0o640
        // rather than silently clobbering permissions to 0o600.
        let preserve_mode_cmd = ManageFileCommand {
            path: target_hpath.clone(),
            operation: FileOperation::EnsurePresent,
            content_sha512: Some(d2),
            mode_octal: None,
            owner_id: None,
            group_id: None,
        };
        let preserved = ops.apply_file_operation(
            &target_resolved,
            &preserve_mode_cmd,
            None,
            file_mode_policy,
            &ctx,
        )?;
        assert_eq!(
            preserved,
            LinuxFileOpResult {
                changed: true,
                observed_sha512: Some(d2),
                observed_mode: Some(0o640),
                previous_mode: Some(0o640),
                observed_uid: Some(euid_raw),
                observed_gid: Some(egid_raw),
                durability_unconfirmed: false,
            }
        );
        // Oversized existing trusted leaf (> max_managed_file_bytes) can still be replaced by a
        // bounded desired payload while preserving its verified mode/uid/gid.
        let mut oversized_replace_src = InMemoryLinuxContentSource::new();
        let small_replacement = b"ok\n".to_vec();
        let small_d = oversized_replace_src.insert_bytes(small_replacement.clone())?;
        let mut bounded_replace_ops = LinuxOsSystemOps::with_content_source(oversized_replace_src)
            .with_max_managed_file_bytes(4);
        assert!(matches!(
            bounded_replace_ops.read_confined_file_bytes(&target_resolved, file_mode_policy, &ctx),
            Err(LinuxHostError::ManagedFileTooLarge(_))
        ));
        let replaced_oversized = bounded_replace_ops.apply_file_operation(
            &target_resolved,
            &ManageFileCommand {
                path: target_hpath.clone(),
                operation: FileOperation::EnsurePresent,
                content_sha512: Some(small_d),
                mode_octal: None,
                owner_id: None,
                group_id: None,
            },
            None,
            file_mode_policy,
            &ctx,
        )?;
        assert_eq!(
            replaced_oversized,
            LinuxFileOpResult {
                changed: true,
                observed_sha512: Some(small_d),
                observed_mode: Some(0o640),
                previous_mode: Some(0o640),
                observed_uid: Some(euid_raw),
                observed_gid: Some(egid_raw),
                durability_unconfirmed: false,
            }
        );
        assert_eq!(
            bounded_replace_ops.read_confined_file_bytes(&target_resolved, file_mode_policy, &ctx),
            Ok(small_replacement)
        );
        // Restore d1 with 0o640 before subsequent tests.
        let _ = ops.apply_file_operation(
            &target_resolved,
            &present_cmd,
            Some(0o640),
            file_mode_policy,
            &ctx,
        )?;

        // Writable file-mode exceptions NEVER relax managed directory non-writability.
        let writable_dir = managed.join("writable-sub");
        mkdirat(CWD, writable_dir.as_os_str(), Mode::from_raw_mode(0o770))?;
        let writable_dir_fd = openat(CWD, writable_dir.as_os_str(), DIR_OPEN_FLAGS, Mode::empty())?;
        if ensure_mode_bits_or_skip(&writable_dir_fd, 0o770)? {
            let relaxed_leaf_policy = LinuxFileModePolicy {
                allow_group_writable_file: true,
                allow_world_writable_file: true,
            };
            let inside_writable = writable_dir.join("child.toml");
            let inside_writable_str = inside_writable
                .to_str()
                .ok_or("writable child path must be valid UTF-8")?;
            let inside_resolved = resolve_managed_linux_path(
                &HostFilePath::parse(inside_writable_str)?,
                &policy,
                false,
            )?;
            assert!(matches!(
                ops.open_confined_regular_file_readonly(
                    &inside_resolved,
                    relaxed_leaf_policy,
                    &ctx
                ),
                Err(LinuxHostError::PathConfinement(_))
            ));
            let inside_cmd = ManageFileCommand {
                path: HostFilePath::parse(inside_writable_str)?,
                ..present_cmd.clone()
            };
            assert!(matches!(
                ops.apply_file_operation(
                    &inside_resolved,
                    &inside_cmd,
                    Some(0o660),
                    relaxed_leaf_policy,
                    &ctx
                ),
                Err(LinuxHostError::PathConfinement(_))
            ));
        }
        drop(writable_dir_fd);
        let _ = fs::remove_dir(&writable_dir);

        // Unauthorized group-writable leaf file fails closed on readonly/FileDigest and is
        // replaced cleanly (changed = true, mode reset to 0o600) instead of changed = false.
        let untrusted_leaf = sub.join("untrusted-mode.toml");
        let untrusted_fd = openat(
            CWD,
            untrusted_leaf.as_os_str(),
            STAGE_CREATE_FLAGS,
            Mode::from_raw_mode(0o660),
        )?;
        let mut untrusted_file = File::from(untrusted_fd);
        untrusted_file.write_all(&updated_bytes)?;
        if ensure_mode_bits_or_skip(&untrusted_file, 0o660)? {
            drop(untrusted_file);
            let untrusted_str = untrusted_leaf
                .to_str()
                .ok_or("untrusted leaf path must be valid UTF-8")?;
            let untrusted_hpath = HostFilePath::parse(untrusted_str)?;
            let untrusted_resolved = resolve_managed_linux_path(&untrusted_hpath, &policy, false)?;
            assert!(matches!(
                ops.open_confined_regular_file_readonly(
                    &untrusted_resolved,
                    file_mode_policy,
                    &ctx
                ),
                Err(LinuxHostError::PathConfinement(_))
            ));
            let untrusted_post = VerifyPostconditionCommand {
                check_kind: PostconditionCheckKind::FileDigest,
                subject_id: untrusted_str.to_owned(),
                expected_digest: Some(d2),
                expected_value: None,
            };
            assert!(matches!(
                ops.verify_postcondition(
                    &untrusted_post,
                    Some(&untrusted_resolved),
                    file_mode_policy,
                    &ctx
                ),
                Err(LinuxHostError::PathConfinement(_))
            ));
            let remediate_cmd = ManageFileCommand {
                path: untrusted_hpath,
                operation: FileOperation::EnsurePresent,
                content_sha512: Some(d2),
                mode_octal: None,
                owner_id: None,
                group_id: None,
            };
            let remediated = ops.apply_file_operation(
                &untrusted_resolved,
                &remediate_cmd,
                None,
                file_mode_policy,
                &ctx,
            )?;
            assert_eq!(
                remediated,
                LinuxFileOpResult {
                    changed: true,
                    observed_sha512: Some(d2),
                    observed_mode: Some(DEFAULT_MANAGED_FILE_MODE),
                    previous_mode: Some(0o660),
                    observed_uid: Some(euid_raw),
                    observed_gid: Some(egid_raw),
                    durability_unconfirmed: false,
                }
            );
        } else {
            drop(untrusted_file);
        }
        let _ = fs::remove_file(&untrusted_leaf);

        // Non-root fchown to UID 0 and GID 0 exercise commit-error cleanup (no leaked stage files).
        if euid_raw != 0 {
            let root_chown_cmd = ManageFileCommand {
                owner_id: Some("0".to_owned()),
                group_id: None,
                ..present_cmd.clone()
            };
            assert!(matches!(
                ops.apply_file_operation(
                    &target_resolved,
                    &root_chown_cmd,
                    Some(0o640),
                    file_mode_policy,
                    &ctx
                ),
                Err(LinuxHostError::SystemOperationFailed(_))
            ));
            if egid_raw != 0 {
                let root_chgrp_cmd = ManageFileCommand {
                    owner_id: None,
                    group_id: Some("0".to_owned()),
                    ..present_cmd
                };
                assert!(matches!(
                    ops.apply_file_operation(
                        &target_resolved,
                        &root_chgrp_cmd,
                        Some(0o640),
                        file_mode_policy,
                        &ctx
                    ),
                    Err(LinuxHostError::SystemOperationFailed(_))
                ));
            }
            for entry in fs::read_dir(&sub)? {
                let name = entry?.file_name();
                assert!(
                    !name.to_string_lossy().starts_with(".munio-stage-"),
                    "staged temp file leaked after commit error: {}",
                    name.to_string_lossy()
                );
            }
        }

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
            ops.apply_file_operation(&target_resolved, &bad_cmd, None, file_mode_policy, &ctx),
            Err(LinuxHostError::DigestMismatch(_))
        ));
        assert_eq!(
            ops.read_confined_file_bytes(&target_resolved, file_mode_policy, &ctx),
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
        let updated = ops.apply_file_operation(
            &target_resolved,
            &update_cmd,
            Some(0o600),
            file_mode_policy,
            &ctx,
        )?;
        assert!(updated.changed);
        assert_eq!(updated.observed_sha512, Some(d2));
        assert_eq!(updated.observed_mode, Some(0o600));
        assert_eq!(updated.previous_mode, Some(0o640));
        assert_eq!(
            ops.read_confined_file_bytes(&target_resolved, file_mode_policy, &ctx),
            Ok(updated_bytes)
        );

        // Non-numeric and sentinel owner/group identifiers fail closed.
        for bad_owner in ["root", "4294967295"] {
            let cmd = ManageFileCommand {
                owner_id: Some(bad_owner.to_owned()),
                ..update_cmd.clone()
            };
            assert!(matches!(
                ops.apply_file_operation(&target_resolved, &cmd, None, file_mode_policy, &ctx),
                Err(LinuxHostError::PathConfinement(_))
            ));
        }
        for bad_group in ["wheel", "4294967295"] {
            let cmd = ManageFileCommand {
                group_id: Some(bad_group.to_owned()),
                ..update_cmd.clone()
            };
            assert!(matches!(
                ops.apply_file_operation(&target_resolved, &cmd, None, file_mode_policy, &ctx),
                Err(LinuxHostError::PathConfinement(_))
            ));
        }

        // 3. Postcondition FileDigest succeeds and missing-path/hardlink/symlink/oversized/cancellation fail closed.
        let post_cmd = VerifyPostconditionCommand {
            check_kind: PostconditionCheckKind::FileDigest,
            subject_id: target_str.to_owned(),
            expected_digest: Some(d2),
            expected_value: None,
        };
        let obs =
            ops.verify_postcondition(&post_cmd, Some(&target_resolved), file_mode_policy, &ctx)?;
        assert_eq!(obs.observed_digest, Some(d2));
        assert!(matches!(
            ops.verify_postcondition(&post_cmd, None, file_mode_policy, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));

        let tiny_ops = LinuxOsSystemOps::new().with_max_managed_file_bytes(2);
        assert!(matches!(
            tiny_ops.read_confined_file_bytes(&target_resolved, file_mode_policy, &ctx),
            Err(LinuxHostError::ManagedFileTooLarge(_))
        ));

        let cancelled_flag = AtomicBool::new(true);
        let cancelled_ctx =
            HostStepExecutionContext::new(&clock, 100_000, Duration::from_secs(1), &cancelled_flag);
        assert_eq!(
            ops.read_confined_file_bytes(&target_resolved, file_mode_policy, &cancelled_ctx),
            Err(LinuxHostError::Cancelled)
        );

        let hardlink_path = sub.join("hardlinked.toml");
        fs::hard_link(&target_file, &hardlink_path)?;
        assert!(matches!(
            ops.open_confined_regular_file_readonly(&target_resolved, file_mode_policy, &ctx),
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
            ops.open_confined_regular_file_readonly(&link_resolved, file_mode_policy, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            ops.remove_confined_regular_file(&link_resolved, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            ops.apply_file_operation(
                &link_resolved,
                &update_cmd,
                Some(0o600),
                file_mode_policy,
                &ctx
            ),
            Err(LinuxHostError::PathConfinement(_))
        ));

        // 4. EnsureAbsent removes cleanly (reporting previous_mode) and is idempotent.
        let absent_cmd = ManageFileCommand {
            path: target_hpath,
            operation: FileOperation::EnsureAbsent,
            content_sha512: None,
            mode_octal: None,
            owner_id: None,
            group_id: None,
        };
        let removed =
            ops.apply_file_operation(&target_resolved, &absent_cmd, None, file_mode_policy, &ctx)?;
        assert_eq!(
            removed,
            LinuxFileOpResult {
                changed: true,
                observed_sha512: None,
                observed_mode: None,
                previous_mode: Some(0o600),
                observed_uid: None,
                observed_gid: None,
                durability_unconfirmed: false,
            }
        );
        let removed_again =
            ops.apply_file_operation(&target_resolved, &absent_cmd, None, file_mode_policy, &ctx)?;
        assert_eq!(
            removed_again,
            LinuxFileOpResult {
                changed: false,
                observed_sha512: None,
                observed_mode: None,
                previous_mode: None,
                observed_uid: None,
                observed_gid: None,
                durability_unconfirmed: false,
            }
        );

        Ok(())
    }

    #[test]
    fn linux_os_collect_facts_and_unattached_ops_fail_closed_with_sysroot_coverage() -> TestResult {
        let clock = StaticClock(1_000);
        let cancel = AtomicBool::new(false);
        let ctx = HostStepExecutionContext::new(&clock, 100_000, Duration::from_secs(1), &cancel);

        // Live host SystemSummary + Hardware smoke tests.
        let mut live_ops = LinuxOsSystemOps::new();
        let live_facts = live_ops.collect_facts(FactScope::SystemSummary, &ctx)?;
        assert_eq!(live_facts.kernel_sysname, "Linux");
        assert!(!live_facts.kernel_release.is_empty());
        assert!(!live_facts.machine_arch.is_empty());
        assert!(!live_facts.hostname.is_empty());
        assert!(live_facts.os_release.is_some());
        assert!(live_facts.uptime_secs.is_some());
        assert!(live_facts.boot_id.is_some());
        assert!(live_facts.memory.is_some());
        assert!(live_facts.cpu.is_some());

        let hw_facts = live_ops.collect_facts(FactScope::Hardware, &ctx)?;
        assert!(hw_facts.memory.is_some());
        assert!(hw_facts.cpu.is_some());
        assert!(hw_facts.os_release.is_none());
        assert!(hw_facts.uptime_secs.is_none());
        assert!(hw_facts.boot_id.is_none());

        // Synthetic sysroot covering freedesktop os-release symlink, ENOENT fallback to
        // usr/lib/os-release, hop overflow, directory target, missing both, non-UTF-8, escape
        // rejection, /sys/class/net, /sys security posture, and BootGeneration postcondition.
        let root_dir = test_temp_dir_any("sysroot")?;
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

        // Symlink loop exceeds MAX_OS_RELEASE_SYMLINK_HOPS and fails closed.
        symlink("os-release", sr.join("etc/os-release"))?;
        assert!(matches!(
            ops.collect_facts(FactScope::OperatingSystem, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_file(sr.join("etc/os-release"))?;

        // Directory at etc/os-release fails closed (neither regular file nor symlink).
        mkdir_owner_only(&sr.join("etc/os-release"))?;
        assert!(matches!(
            ops.collect_facts(FactScope::OperatingSystem, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_dir(sr.join("etc/os-release"))?;

        // Non-UTF-8 os-release fails closed.
        fs::write(sr.join("etc/os-release"), [0xffu8, 0xfe])?;
        assert!(matches!(
            ops.collect_facts(FactScope::OperatingSystem, &ctx),
            Err(LinuxHostError::InvalidFactPayload(_))
        ));
        fs::remove_file(sr.join("etc/os-release"))?;

        // Escape symlink in etc/os-release fails closed (must NOT fall back to usr/lib/os-release).
        symlink("../../../../../etc/passwd", sr.join("etc/os-release"))?;
        assert!(matches!(
            ops.collect_facts(FactScope::OperatingSystem, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_file(sr.join("etc/os-release"))?;

        // NetworkInterfaces (eth0 has mtu, lo has no mtu -> None).
        let net_facts = ops.collect_facts(FactScope::NetworkInterfaces, &ctx)?;
        let ifaces = net_facts
            .network_interfaces
            .ok_or("network interfaces should be populated")?;
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "eth0");
        assert_eq!(ifaces[0].operstate, "up");
        assert_eq!(ifaces[0].mtu, Some(1500));
        assert_eq!(ifaces[1].name, "lo");
        assert_eq!(ifaces[1].mtu, None);

        // SecurityPosture with efi + tpm + lsm + lockdown, and empty sysroot without efi/tpm.
        let posture_facts = ops.collect_facts(FactScope::SecurityPosture, &ctx)?;
        let posture = posture_facts
            .security_posture
            .ok_or("security posture should be populated")?;
        assert!(posture.efi_boot);
        assert!(posture.tpm_present);
        assert_eq!(posture.lsm.as_deref(), Some("lockdown,capability,apparmor"));
        assert_eq!(posture.kernel_lockdown.as_deref(), Some("integrity"));

        let bare_dir = test_temp_dir_any("sysroot-bare")?;
        let bare_str = bare_dir
            .0
            .to_str()
            .ok_or("bare sysroot path must be valid UTF-8")?;
        let mut bare_ops = LinuxOsSystemOps::new().with_system_root(bare_str);
        let bare_posture = bare_ops
            .collect_facts(FactScope::SecurityPosture, &ctx)?
            .security_posture
            .ok_or("bare security posture should be populated")?;
        assert!(!bare_posture.efi_boot);
        assert!(!bare_posture.tpm_present);
        assert_eq!(bare_posture.lsm, None);
        assert_eq!(bare_posture.kernel_lockdown, None);
        assert!(matches!(
            bare_ops.collect_facts(FactScope::OperatingSystem, &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            bare_ops.collect_facts(FactScope::NetworkInterfaces, &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // Non-regular fact source (directory at proc/uptime) fails closed.
        mkdir_owner_only(&bare_dir.0.join("etc"))?;
        fs::write(
            bare_dir.0.join("etc/os-release"),
            "ID=alpine\nNAME=\"Alpine Linux\"\nVERSION_ID=\"3.21\"\n",
        )?;
        mkdir_owner_only(&bare_dir.0.join("proc"))?;
        mkdir_owner_only(&bare_dir.0.join("proc/uptime"))?;
        assert!(matches!(
            bare_ops.collect_facts(FactScope::OperatingSystem, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));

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
            ops.verify_postcondition(&boot_post, None, LinuxFileModePolicy::default(), &ctx)?;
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
            ops.verify_postcondition(&svc_post, None, LinuxFileModePolicy::default(), &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // All four unattached privileged runners fail closed.
        assert!(matches!(
            ops.apply_policy_setting(
                LinuxPolicyBackend::Sysctl,
                &ApplyPolicySettingCommand {
                    setting_key: "net.ipv4.ip_forward".to_owned(),
                    backend_kind: PolicyBackendKind::Sysctl,
                    operation: PolicySettingOperation::Delete,
                    value_digest: None,
                    desired_value: None,
                },
                None,
                &ctx,
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            ops.manage_service(
                LinuxServiceManager::Systemd,
                &ManageServiceCommand {
                    service_name: "acme.service".to_owned(),
                    desired_state: ServiceDesiredState::Restarted,
                    manager: ServiceManagerKind::Systemd,
                },
                &ctx,
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            ops.manage_package(
                LinuxPackageManager::Apt,
                &ManagePackageCommand {
                    package_name: "openssl".to_owned(),
                    version: "3.0.0".to_owned(),
                    operation: PackageOperation::Remove,
                    artifact_sha512: None,
                    manager: PackageManagerKind::Apt,
                },
                &ctx,
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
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

    #[test]
    fn linux_os_error_branches_and_sysroot_bounds_fail_closed() -> TestResult {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let clock = StaticClock(1_000);
        let cancel = AtomicBool::new(false);
        let ctx = HostStepExecutionContext::new(&clock, 100_000, Duration::from_secs(1), &cancel);

        // 1. Missing sysroot fails closed for collect_facts and BootGeneration postcondition.
        let missing_dir = test_temp_dir_any("missing-sysroot")?;
        let missing_path = missing_dir.0.join("does-not-exist");
        let missing_str = missing_path
            .to_str()
            .ok_or("missing path must be valid UTF-8")?;
        let mut missing_ops = LinuxOsSystemOps::new().with_system_root(missing_str);
        assert!(matches!(
            missing_ops.collect_facts(FactScope::OperatingSystem, &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        let boot_post = VerifyPostconditionCommand {
            check_kind: PostconditionCheckKind::BootGeneration,
            subject_id: "boot-id".to_owned(),
            expected_digest: None,
            expected_value: Some("0193a8b2-7c4d-4e01-8a9b-0123456789ab".to_owned()),
        };
        assert!(matches!(
            missing_ops.verify_postcondition(
                &boot_post,
                None,
                LinuxFileModePolicy::default(),
                &ctx
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        for check_kind in [
            PostconditionCheckKind::PackageVersion,
            PostconditionCheckKind::PolicySetting,
            PostconditionCheckKind::FactAssertion,
        ] {
            let cmd = VerifyPostconditionCommand {
                check_kind,
                subject_id: "subj".to_owned(),
                expected_digest: None,
                expected_value: None,
            };
            assert!(matches!(
                missing_ops.verify_postcondition(&cmd, None, LinuxFileModePolicy::default(), &ctx),
                Err(LinuxHostError::SystemOperationFailed(_))
            ));
        }

        // 2. open_confined_parent_dir empty components, intermediate symlink, and missing leaf O_PATH.
        if let Some(root_dir) = test_temp_dir_trusted_ancestors("err-branches", &ctx)? {
            let managed = root_dir.0.join("managed");
            mkdir_owner_only(&managed)?;
            let real_sub = managed.join("real");
            mkdir_owner_only(&real_sub)?;
            let link_sub = managed.join("link");
            symlink(&real_sub, &link_sub)?;
            let managed_str = managed.to_str().ok_or("managed path must be valid UTF-8")?;
            let root_fd = open_confined_directory_root(managed_str, &ctx)?;
            assert!(matches!(
                open_confined_parent_dir(&root_fd, &[], &ctx),
                Err(LinuxHostError::PathConfinement(_))
            ));
            assert!(matches!(
                open_confined_parent_dir(
                    &root_fd,
                    &["link".to_owned(), "file.conf".to_owned()],
                    &ctx
                ),
                Err(LinuxHostError::PathConfinement(_))
            ));
            let policy = FileTargetPolicy::new(vec![HostManagedRoot::parse(managed_str)?]);
            let missing_leaf = managed.join("real/absent.conf");
            let missing_leaf_str = missing_leaf
                .to_str()
                .ok_or("missing leaf path must be valid UTF-8")?;
            let missing_resolved = resolve_managed_linux_path(
                &HostFilePath::parse(missing_leaf_str)?,
                &policy,
                false,
            )?;
            assert!(matches!(
                open_confined_leaf_opath(&root_fd, &missing_resolved, &ctx),
                Err(LinuxHostError::PathConfinement(_))
            ));
        }

        // 3. create_exclusive_stage_file collision retry, exhaustion, and non-directory parent error.
        let stage_root = test_temp_dir_any("stage-errors")?;
        let stage_dir = stage_root.0.join("stage");
        mkdir_owner_only(&stage_dir)?;
        let stage_fd = openat(CWD, stage_dir.as_os_str(), DIR_OPEN_FLAGS, Mode::empty())?;
        let pid = getpid().as_raw_pid();
        let local_counter = AtomicU64::new(0);
        let colliding = format!(".munio-stage-{pid}-0.tmp");
        fs::write(stage_dir.join(&colliding), b"taken")?;
        let (allocated_name, allocated_fd) =
            create_exclusive_stage_file_with_counter(&stage_fd, &local_counter)?;
        assert_ne!(allocated_name, colliding);
        drop(allocated_fd);
        let _ = fs::remove_file(stage_dir.join(&allocated_name));
        let _ = fs::remove_file(stage_dir.join(&colliding));

        // Pre-occupy all MAX_STAGE_FILE_ATTEMPTS slots on the isolated counter to exercise
        // exhaustion deterministically under parallel `cargo test` execution.
        let exhaust_start = local_counter.load(Ordering::Relaxed);
        for offset in 0..u64::from(MAX_STAGE_FILE_ATTEMPTS) {
            let slot = format!(".munio-stage-{pid}-{}.tmp", exhaust_start + offset);
            fs::write(stage_dir.join(slot), b"busy")?;
        }
        assert!(matches!(
            create_exclusive_stage_file_with_counter(&stage_fd, &local_counter),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // Non-directory fd passed as parent triggers non-EXIST openat failure.
        let regular_file = stage_root.0.join("not-a-dir");
        fs::write(&regular_file, b"x")?;
        let reg_fd = openat(
            CWD,
            regular_file.as_os_str(),
            LEAF_OPATH_FLAGS,
            Mode::empty(),
        )?;
        assert!(matches!(
            create_exclusive_stage_file(&reg_fd),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // 4. read_sysroot_regular_utf8_optional non-UTF-8 and ENOTDIR errors.
        let bad_sr = test_temp_dir_any("sysroot-errors")?;
        let bsr = &bad_sr.0;
        let bsr_fd = openat(CWD, bsr.as_os_str(), DIR_OPEN_FLAGS, Mode::empty())?;
        assert!(matches!(
            read_sysroot_file_bounded_symlinks(&bsr_fd, &[], &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::write(bsr.join("etc"), b"not-a-dir")?;
        assert!(matches!(
            read_sysroot_file_bounded_symlinks(&bsr_fd, &["etc", "os-release"], &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_file(bsr.join("etc"))?;
        mkdir_owner_only(&bsr.join("etc"))?;
        symlink(
            OsStr::from_bytes(b"\xff\xfe-bad-target"),
            bsr.join("etc/os-release"),
        )?;
        assert!(matches!(
            read_sysroot_file_bounded_symlinks(&bsr_fd, &["etc", "os-release"], &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_file(bsr.join("etc/os-release"))?;

        fs::write(bsr.join("proc"), b"not-a-dir")?;
        assert!(matches!(
            read_sysroot_regular_utf8_optional(&bsr_fd, "proc/uptime", &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        fs::remove_file(bsr.join("proc"))?;
        mkdir_owner_only(&bsr.join("proc"))?;
        fs::write(bsr.join("proc/uptime"), [0xffu8, 0xfe])?;
        assert!(matches!(
            read_sysroot_regular_utf8_optional(&bsr_fd, "proc/uptime", &ctx),
            Err(LinuxHostError::InvalidFactPayload(_))
        ));

        // 5. collect_security_posture ENOTDIR on sys/firmware and sys/class/tpm.
        mkdir_owner_only(&bsr.join("sys"))?;
        fs::write(bsr.join("sys/firmware"), b"not-a-dir")?;
        assert!(matches!(
            collect_security_posture(&bsr_fd, &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        fs::remove_file(bsr.join("sys/firmware"))?;
        mkdir_owner_only(&bsr.join("sys/class"))?;
        fs::write(bsr.join("sys/class/tpm"), b"not-a-dir")?;
        assert!(matches!(
            collect_security_posture(&bsr_fd, &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        fs::remove_file(bsr.join("sys/class/tpm"))?;

        // 6. collect_network_interfaces non-directory entry, non-UTF-8 name, and entry-count bound.
        mkdir_owner_only(&bsr.join("sys/class/net"))?;
        fs::write(bsr.join("sys/class/net/bad0"), b"not-a-dir")?;
        assert!(matches!(
            collect_network_interfaces(&bsr_fd, &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        fs::remove_file(bsr.join("sys/class/net/bad0"))?;

        let non_utf8_iface = bsr
            .join("sys/class/net")
            .join(OsStr::from_bytes(b"eth\xff"));
        mkdir_owner_only(&non_utf8_iface)?;
        assert!(matches!(
            collect_network_interfaces(&bsr_fd, &ctx),
            Err(LinuxHostError::InvalidFactPayload(_))
        ));
        fs::remove_dir(&non_utf8_iface)?;

        for idx in 0..=MAX_LINUX_FACT_ENTRIES {
            fs::write(bsr.join(format!("sys/class/net/if{idx:04}")), b"")?;
        }
        assert!(matches!(
            collect_network_interfaces(&bsr_fd, &ctx),
            Err(LinuxHostError::InvalidFactPayload(_))
        ));

        Ok(())
    }

    #[test]
    fn linux_os_openat2_fallback_and_streaming_512_cpu_sysroot() -> TestResult {
        let clock = StaticClock(1_000);
        let cancel = AtomicBool::new(false);
        let ctx = HostStepExecutionContext::new(&clock, 100_000, Duration::from_secs(1), &cancel);

        // 1. open_leaf_opath_from_parent_with: ENOSYS and EPERM fall back cleanly; EXDEV/ELOOP
        //    fail closed without invoking fallback.
        let dir = test_temp_dir_any("openat2-fallback")?;
        let probe_file = dir.0.join("leaf.txt");
        fs::write(&probe_file, b"ok")?;
        let open_real = || openat(CWD, probe_file.as_os_str(), LEAF_OPATH_FLAGS, Mode::empty());

        assert!(open_leaf_opath_from_parent_with(open_real, || Err(Errno::ACCESS))?.is_some());
        assert!(open_leaf_opath_from_parent_with(|| Err(Errno::NOENT), open_real)?.is_none());
        assert!(open_leaf_opath_from_parent_with(|| Err(Errno::NOSYS), open_real)?.is_some());
        assert!(open_leaf_opath_from_parent_with(|| Err(Errno::PERM), open_real)?.is_some());
        assert!(
            open_leaf_opath_from_parent_with(|| Err(Errno::NOSYS), || Err(Errno::NOENT))?.is_none()
        );
        assert!(matches!(
            open_leaf_opath_from_parent_with(|| Err(Errno::PERM), || Err(Errno::ACCESS)),
            Err(LinuxHostError::PathConfinement(_))
        ));
        let mut fallback_called = false;
        assert!(matches!(
            open_leaf_opath_from_parent_with(
                || Err(Errno::XDEV),
                || {
                    fallback_called = true;
                    open_real()
                }
            ),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(!fallback_called);
        assert!(matches!(
            open_leaf_opath_from_parent_with(|| Err(Errno::LOOP), open_real),
            Err(LinuxHostError::PathConfinement(_))
        ));

        // 2. Streaming /proc/cpuinfo in collect_facts handles a 512-CPU x86_64 fixture larger
        //    than MAX_LINUX_FACT_FILE_BYTES (256 KiB).
        let big_sr = test_temp_dir_any("sysroot-512cpu")?;
        mkdir_owner_only(&big_sr.0.join("proc"))?;
        fs::write(
            big_sr.0.join("proc/meminfo"),
            "MemTotal:       262144000 kB\nMemAvailable:   200000000 kB\nSwapTotal:      0 kB\nSwapFree:       0 kB\n",
        )?;
        let mut cpuinfo = String::new();
        for cpu in 0..512u32 {
            cpuinfo.push_str(&format!(
                "processor\t: {cpu}\nvendor_id\t: AuthenticAMD\nmodel name\t: AMD EPYC 9965 192-Core Processor\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good nopl nonstop_tsc cpuid extd_apicid aperfmperf rapl pni pclmulqdq monitor ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw ibs skinit wdt tce topoext perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpb cat_l3 cdp_l3 hw_pstate ssbd mba perfmon_v2 ibrs ibpb stibp ibrs_enhanced vmmcall fsgsbase bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves avx512_bf16 clzero irperf xsaveerptr rdpru wbnoinvd amd_ppin cppc arat npt lbrv svm_lock nrip_save tsc_scale vmcb_clean flushbyasid decodeassists pausefilter pfthreshold avic v_vmsave_vmload vgif x2avic v_spec_ctrl vnmi avx512vbmi umip pku ospke avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq rdpid overflow_recov succor smca fsrm flush_l1d\n\n"
            ));
        }
        assert!(cpuinfo.len() > MAX_LINUX_FACT_FILE_BYTES);
        fs::write(big_sr.0.join("proc/cpuinfo"), cpuinfo)?;
        let sr_str = big_sr
            .0
            .to_str()
            .ok_or("512-CPU sysroot path must be valid UTF-8")?;
        let mut ops = LinuxOsSystemOps::new().with_system_root(sr_str);
        let hw = ops.collect_facts(FactScope::Hardware, &ctx)?;
        let cpu = hw.cpu.ok_or("CPU facts should be populated")?;
        assert_eq!(cpu.logical_cpus, 512);
        assert_eq!(
            cpu.model_name.as_deref(),
            Some("AMD EPYC 9965 192-Core Processor")
        );

        Ok(())
    }

    #[test]
    fn linux_os_directory_authority_verifiers_accept_owned_dir_and_reject_non_directory_fd()
    -> TestResult {
        let dir = test_temp_dir_any("dir-authority-verifiers")?;
        let owned_sub = dir.0.join("owned-dir");
        mkdir_owner_only(&owned_sub)?;
        let dir_fd = openat(
            CWD,
            owned_sub.as_os_str(),
            DIR_NOFOLLOW_OPEN_FLAGS,
            Mode::empty(),
        )?;

        assert_eq!(verify_ancestor_directory_authority(&dir_fd), Ok(()));
        assert_eq!(verify_managed_directory_authority(&dir_fd), Ok(()));
        assert_eq!(verify_non_writable_unlink_parent(&dir_fd), Ok(()));

        let regular_path = owned_sub.join("regular.txt");
        fs::write(&regular_path, b"not-a-directory")?;
        let file_fd = openat(
            CWD,
            regular_path.as_os_str(),
            LEAF_OPATH_FLAGS,
            Mode::empty(),
        )?;

        assert!(matches!(
            verify_ancestor_directory_authority(&file_fd),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            verify_managed_directory_authority(&file_fd),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            verify_non_writable_unlink_parent(&file_fd),
            Err(LinuxHostError::PathConfinement(_))
        ));

        Ok(())
    }

    #[test]
    fn linux_os_fact_sources_enforce_sysroot_confinement_against_symlinks_and_escapes() -> TestResult
    {
        let clock = StaticClock(1_000);
        let cancel = AtomicBool::new(false);
        let ctx = HostStepExecutionContext::new(&clock, 100_000, Duration::from_secs(1), &cancel);

        let sandbox = test_temp_dir_any("sysroot-confinement")?;
        let outside = sandbox.0.join("outside");
        let sr = sandbox.0.join("sysroot");
        mkdir_owner_only(&outside)?;
        mkdir_owner_only(&sr)?;
        fs::write(outside.join("uptime"), "9999.0 9999.0\n")?;
        mkdir_owner_only(&outside.join("net-dev"))?;
        fs::write(outside.join("net-dev/operstate"), "up\n")?;

        // 1. Relative system root and symlinked system root fail closed.
        let mut rel_ops = LinuxOsSystemOps::new().with_system_root("relative/sysroot");
        assert!(matches!(
            rel_ops.collect_facts(FactScope::SecurityPosture, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        let sr_link = sandbox.0.join("sysroot-link");
        symlink(&sr, &sr_link)?;
        let sr_link_str = sr_link
            .to_str()
            .ok_or("symlinked sysroot path must be valid UTF-8")?;
        let mut link_root_ops = LinuxOsSystemOps::new().with_system_root(sr_link_str);
        assert!(matches!(
            link_root_ops.collect_facts(FactScope::SecurityPosture, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));

        // 2. Intermediate symlink under proc/ fails closed (cannot escape to outside/uptime).
        for rel in [
            "etc",
            "sys",
            "sys/class",
            "sys/class/net",
            "sys/devices",
            "sys/devices/virtual",
            "sys/devices/virtual/net",
            "sys/devices/virtual/net/lo",
        ] {
            mkdir_owner_only(&sr.join(rel))?;
        }
        fs::write(
            sr.join("etc/os-release"),
            "ID=debian\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\n",
        )?;
        symlink(&outside, sr.join("proc"))?;
        let sr_str = sr.to_str().ok_or("sysroot path must be valid UTF-8")?;
        let mut ops = LinuxOsSystemOps::new().with_system_root(sr_str);
        assert!(matches!(
            ops.collect_facts(FactScope::OperatingSystem, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_file(sr.join("proc"))?;

        // 3. Kernel-style in-sysroot relative symlink in /sys/class/net/<iface> succeeds,
        //    while an escaping symlink fails closed (for both openat2 and userspace fallback).
        fs::write(sr.join("sys/devices/virtual/net/lo/operstate"), "unknown\n")?;
        fs::write(sr.join("sys/devices/virtual/net/lo/mtu"), "65536\n")?;
        symlink("../../devices/virtual/net/lo", sr.join("sys/class/net/lo"))?;
        let net_facts = ops.collect_facts(FactScope::NetworkInterfaces, &ctx)?;
        let ifaces = net_facts
            .network_interfaces
            .ok_or("expected confined symlinked interface")?;
        assert_eq!(ifaces.len(), 1);
        assert_eq!(ifaces[0].name, "lo");
        assert_eq!(ifaces[0].mtu, Some(65536));

        let sr_fd = open_system_root_dir(sr_str, &ctx)?;
        assert!(
            open_sysroot_dir_beneath_symlinks_fallback(
                &sr_fd,
                &["sys", "class", "net", "lo"],
                &ctx
            )?
            .is_some()
        );
        // Intermediate symlink with remaining parent segments exercises parent hop re-stitching.
        symlink("class", sr.join("sys/class-link"))?;
        assert!(
            open_sysroot_dir_beneath_symlinks_fallback(
                &sr_fd,
                &["sys", "class-link", "net", "lo"],
                &ctx
            )?
            .is_some()
        );
        assert!(
            open_sysroot_dir_beneath_symlinks_fallback(
                &sr_fd,
                &["sys", "class", "net", "missing0"],
                &ctx
            )?
            .is_none()
        );

        // Direct fallback tests for nofollow directory and leaf helpers + openat2 dispatch wrapper.
        assert!(open_sysroot_dir_nofollow_fallback(&sr_fd, &["sys", "class"], &ctx)?.is_some());
        assert!(open_sysroot_dir_nofollow_fallback(&sr_fd, &["sys", "missing"], &ctx)?.is_none());
        assert!(matches!(
            open_sysroot_dir_nofollow_fallback(&sr_fd, &["sys", "class-link"], &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            open_sysroot_dir_nofollow_fallback(&sr_fd, &["etc", "os-release"], &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(
            open_sysroot_leaf_opath_nofollow_fallback(&sr_fd, &["etc", "os-release"], &ctx)?
                .is_some()
        );
        assert!(
            open_sysroot_leaf_opath_nofollow_fallback(&sr_fd, &["etc", "missing"], &ctx)?.is_none()
        );
        assert!(matches!(
            open_sysroot_leaf_opath_nofollow_fallback(&sr_fd, &["sys", "class-link", "net"], &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            open_sysroot_leaf_opath_nofollow_fallback(
                &sr_fd,
                &["etc", "os-release", "child"],
                &ctx
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            open_sysroot_dir_beneath_symlinks_fallback(
                &sr_fd,
                &["etc", "os-release", "child"],
                &ctx
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        let dup_sr = || openat(&sr_fd, ".", DIR_OPEN_FLAGS, Mode::empty());
        assert!(run_openat2_with_fallback(dup_sr, || Ok(None), "conf", "sys")?.is_some());
        assert!(
            run_openat2_with_fallback(|| Err(Errno::NOENT), || Ok(None), "conf", "sys")?.is_none()
        );
        assert!(
            run_openat2_with_fallback(
                || Err(Errno::NOSYS),
                || Ok(Some(dup_sr().map_err(map_sys("dup"))?)),
                "conf",
                "sys"
            )?
            .is_some()
        );
        assert!(
            run_openat2_with_fallback(
                || Err(Errno::PERM),
                || Ok(Some(dup_sr().map_err(map_sys("dup"))?)),
                "conf",
                "sys"
            )?
            .is_some()
        );
        let mut fallback_invoked = false;
        assert!(matches!(
            run_openat2_with_fallback(
                || Err(Errno::LOOP),
                || {
                    fallback_invoked = true;
                    Ok(None)
                },
                "conf",
                "sys"
            ),
            Err(LinuxHostError::PathConfinement("conf"))
        ));
        assert!(!fallback_invoked);
        assert!(matches!(
            run_openat2_with_fallback(|| Err(Errno::XDEV), || Ok(None), "conf", "sys"),
            Err(LinuxHostError::PathConfinement("conf"))
        ));
        assert!(matches!(
            run_openat2_with_fallback(|| Err(Errno::NOTDIR), || Ok(None), "conf", "sys"),
            Err(LinuxHostError::SystemOperationFailed("sys"))
        ));
        assert!(matches!(
            run_openat2_with_fallback(|| Err(Errno::ACCESS), || Ok(None), "conf", "sys"),
            Err(LinuxHostError::SystemOperationFailed("sys"))
        ));

        symlink(
            "../../../../outside/net-dev",
            sr.join("sys/class/net/escape0"),
        )?;
        assert!(matches!(
            ops.collect_facts(FactScope::NetworkInterfaces, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            open_sysroot_dir_beneath_symlinks_fallback(
                &sr_fd,
                &["sys", "class", "net", "escape0"],
                &ctx
            ),
            Err(LinuxHostError::PathConfinement(_))
        ));

        Ok(())
    }

    #[test]
    fn linux_os_fallback_edge_cases_staged_ops_and_remove_file_coverage() -> TestResult {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let clock = StaticClock(1_000);
        let cancel = AtomicBool::new(false);
        let ctx = HostStepExecutionContext::new(&clock, 100_000, Duration::from_secs(1), &cancel);

        // 1. Direct coverage for `is_symlink_under_dir` and fallback error/boundary branches.
        let root = test_temp_dir_any("fallback-edges")?;
        let sr = &root.0;
        for rel in [
            "etc",
            "proc",
            "sys",
            "sys/class",
            "sys/class/net",
            "sys/firmware",
        ] {
            mkdir_owner_only(&sr.join(rel))?;
        }
        fs::write(sr.join("etc/regular.txt"), b"ok")?;
        symlink("regular.txt", sr.join("etc/link.txt"))?;
        symlink("loop-self", sr.join("sys/loop-self"))?;
        symlink(
            OsStr::from_bytes(b"\xff\xfe-bad-parent"),
            sr.join("sys/bad-parent-utf8"),
        )?;
        symlink(
            OsStr::from_bytes(b"\xff\xfe-bad-leaf"),
            sr.join("sys/class/net/bad-leaf-utf8"),
        )?;
        fs::write(sr.join("sys/class/net/not-a-dir"), b"file")?;
        symlink("does-not-exist", sr.join("sys/class/net/dangling0"))?;
        symlink("../etc", sr.join("sys/firmware/efi"))?;
        fs::write(
            sr.join("proc/meminfo"),
            "MemTotal:       16384000 kB\nMemAvailable:   12000000 kB\nSwapTotal:      0 kB\nSwapFree:       0 kB\n",
        )?;

        let sr_fd = openat(CWD, sr.as_os_str(), DIR_OPEN_FLAGS, Mode::empty())?;
        let etc_fd = openat(&sr_fd, "etc", DIR_OPEN_FLAGS, Mode::empty())?;
        assert!(is_symlink_under_dir(&etc_fd, "link.txt"));
        assert!(!is_symlink_under_dir(&etc_fd, "regular.txt"));
        assert!(!is_symlink_under_dir(&etc_fd, "missing.txt"));

        let reg_fd = openat(&etc_fd, "regular.txt", LEAF_OPATH_FLAGS, Mode::empty())?;
        let overlong = "a".repeat(300);

        // open_sysroot_dir_nofollow_fallback error branches.
        assert!(matches!(
            open_sysroot_dir_nofollow_fallback(&reg_fd, &["etc"], &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            open_sysroot_dir_nofollow_fallback(&sr_fd, &[overlong.as_str()], &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // open_sysroot_leaf_opath_nofollow_fallback empty, missing parent, non-dir root, overlong leaf.
        assert!(matches!(
            open_sysroot_leaf_opath_nofollow_fallback(&sr_fd, &[], &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            open_sysroot_leaf_opath_nofollow_fallback(&reg_fd, &["etc", "regular.txt"], &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(
            open_sysroot_leaf_opath_nofollow_fallback(&sr_fd, &["no-such-dir", "leaf"], &ctx)?
                .is_none()
        );
        assert!(matches!(
            open_sysroot_leaf_opath_nofollow_fallback(&sr_fd, &["etc", overlong.as_str()], &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // open_sysroot_dir_beneath_symlinks_fallback empty, missing parent, non-dir root, non-UTF-8
        // intermediate/leaf symlinks, regular-file leaf, overlong leaf, and symlink hop overflow.
        assert!(matches!(
            open_sysroot_dir_beneath_symlinks_fallback(&sr_fd, &[], &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            open_sysroot_dir_beneath_symlinks_fallback(&reg_fd, &["sys"], &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(
            open_sysroot_dir_beneath_symlinks_fallback(&sr_fd, &["sys", "no-such", "net"], &ctx)?
                .is_none()
        );
        assert!(matches!(
            open_sysroot_dir_beneath_symlinks_fallback(
                &sr_fd,
                &["sys", "bad-parent-utf8", "child"],
                &ctx
            ),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            open_sysroot_dir_beneath_symlinks_fallback(
                &sr_fd,
                &["sys", "class", "net", "bad-leaf-utf8"],
                &ctx
            ),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            open_sysroot_dir_beneath_symlinks_fallback(
                &sr_fd,
                &["sys", "class", "net", "not-a-dir"],
                &ctx
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            open_sysroot_dir_beneath_symlinks_fallback(
                &sr_fd,
                &["sys", "class", "net", overlong.as_str()],
                &ctx
            ),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            open_sysroot_dir_beneath_symlinks_fallback(&sr_fd, &["sys", "loop-self"], &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        assert!(matches!(
            open_sysroot_dir_beneath_symlinks_fallback(
                &sr_fd,
                &["sys", "loop-self", "child"],
                &ctx
            ),
            Err(LinuxHostError::PathConfinement(_))
        ));

        // read_sysroot_file_bounded_symlinks overlong leaf error.
        assert!(matches!(
            read_sysroot_file_bounded_symlinks(&sr_fd, &["etc", overlong.as_str()], &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // collect_security_posture rejects symlink at /sys/firmware/efi.
        assert!(matches!(
            collect_security_posture(&sr_fd, &ctx),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_file(sr.join("sys/firmware/efi"))?;

        // collect_network_interfaces fails closed on dangling symlink entry.
        fs::remove_file(sr.join("sys/class/net/bad-leaf-utf8"))?;
        fs::remove_file(sr.join("sys/class/net/not-a-dir"))?;
        assert!(matches!(
            collect_network_interfaces(&sr_fd, &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // open_sysroot_regular_file_required fails closed when proc/cpuinfo is missing.
        let sr_str = sr.to_str().ok_or("sysroot path must be valid UTF-8")?;
        let mut sr_ops = LinuxOsSystemOps::new().with_system_root(sr_str);
        assert!(matches!(
            sr_ops.collect_facts(FactScope::Hardware, &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));

        // 2. LinuxStagedFileCommitOps closed-descriptor and rename-failure error branches.
        let mut closed_ops = LinuxStagedFileCommitOps {
            parent_fd: &etc_fd,
            tmp_name: ".munio-missing-stage.tmp",
            leaf: "target.conf",
            tmp_file: None,
        };
        assert!(matches!(
            closed_ops.clear_access_acl(),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            closed_ops.fstat_staged(),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            closed_ops.fchmod_staged(0o600),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            closed_ops.write_staged(b"data", &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            closed_ops.fchown_staged(None, None),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            closed_ops.fsync_staged(),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(matches!(
            closed_ops.rename_into_place(),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        // fsync_parent on a regular file fd exercises the fsync_parent / open errors cleanly.
        let mut bad_parent_ops = LinuxStagedFileCommitOps {
            parent_fd: &reg_fd,
            tmp_name: ".munio-missing-stage.tmp",
            leaf: "target.conf",
            tmp_file: None,
        };
        assert!(matches!(
            bad_parent_ops.fsync_parent(),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        bad_parent_ops.unlink_staged();

        // 3. remove_confined_regular_file success (true) and idempotent absent (false).
        if let Some(trusted) = test_temp_dir_trusted_ancestors("remove-direct", &ctx)? {
            let managed = trusted.0.join("managed");
            mkdir_owner_only(&managed)?;
            let target = managed.join("ephemeral.conf");
            fs::write(&target, b"temp")?;
            let managed_str = managed.to_str().ok_or("managed path must be valid UTF-8")?;
            let target_str = target.to_str().ok_or("target path must be valid UTF-8")?;
            let policy = FileTargetPolicy::new(vec![HostManagedRoot::parse(managed_str)?]);
            let resolved =
                resolve_managed_linux_path(&HostFilePath::parse(target_str)?, &policy, false)?;
            let ops = LinuxOsSystemOps::new();
            assert!(ops.remove_confined_regular_file(&resolved, &ctx)?);
            assert!(!ops.remove_confined_regular_file(&resolved, &ctx)?);
        }

        // 4. LinuxUnixSocketConnection write_response_frame fails closed on a closed peer socket.
        let (server_stream, client_stream) = UnixStream::pair()?;
        drop(client_stream);
        let mut conn = LinuxUnixSocketConnection::new(server_stream);
        conn.close_connection();
        assert!(
            conn.write_response_frame(b"late", Duration::from_millis(50))
                .is_err()
        );

        Ok(())
    }
}

//! Live Linux (`cfg(target_os = "linux")`) Unix-socket IPC transport (`SO_PEERCRED`) and
//! dirfd-anchored `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` OS backend implementation.

use std::fs::File;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use munio_crypto::digest::try_sha512;
use munio_execution::host_ipc::{HostIpcFrameReadError, HostIpcInboundFramePort, PeerIdentity};
use munio_host::{
    ApplyPolicySettingCommand, FactScope, FileOperation, HostError, HostIpcServerConnection,
    ManageFileCommand, ManagePackageCommand, ManageServiceCommand, PostconditionCheckKind,
    ScheduleRebootCommand, VerifyPostconditionCommand,
};
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, ResolveFlags, fstat, fsync, openat, openat2, unlinkat,
};
use rustix::io::Errno;
use rustix::net::sockopt::socket_peercred;
use rustix::system::uname;

use crate::backend::{
    LinuxFileOpResult, LinuxPackageManager, LinuxPackageOpResult, LinuxPolicyBackend,
    LinuxPolicyOpResult, LinuxPostconditionObservation, LinuxRebootOpResult, LinuxServiceManager,
    LinuxServiceOpResult, LinuxSystemOps,
};
use crate::confinement::ResolvedLinuxPath;
use crate::error::LinuxHostError;
use crate::facts::{
    LinuxHostFactsInput, MAX_LINUX_FACT_FILE_BYTES, parse_boot_id, parse_cpuinfo, parse_meminfo,
    parse_os_release, parse_uptime_secs,
};
use crate::ipc::{
    ReadIoDisposition, WriteIoDisposition, clamp_linux_socket_timeout, classify_read_io_error_kind,
    classify_write_io_error_kind, peer_identity_from_linux_ucred,
};

/// Live Linux local IPC server connection backed by `std::os::unix::net::UnixStream` and
/// kernel-authenticated `SO_PEERCRED` credentials via `rustix`.
#[derive(Debug)]
pub struct LinuxUnixSocketConnection {
    stream: UnixStream,
}

impl LinuxUnixSocketConnection {
    /// Wrap an accepted Linux `UnixStream` as a [`HostIpcServerConnection`].
    #[must_use]
    pub const fn new(stream: UnixStream) -> Self {
        Self { stream }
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
            .map_err(|_| HostIpcFrameReadError::TimeoutConfigurationFailed)
    }

    fn read_chunk(&mut self, dst: &mut [u8]) -> Result<usize, HostIpcFrameReadError> {
        loop {
            match self.stream.read(dst) {
                Ok(n) => return Ok(n),
                Err(err) => match classify_read_io_error_kind(err.kind()) {
                    ReadIoDisposition::RetryInterrupted => continue,
                    ReadIoDisposition::TimedOut => return Err(HostIpcFrameReadError::TimedOut),
                    ReadIoDisposition::Truncated => return Err(HostIpcFrameReadError::Truncated),
                    ReadIoDisposition::Transport => return Err(HostIpcFrameReadError::Transport),
                },
            }
        }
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
        let clamped = clamp_linux_socket_timeout(Some(write_timeout)).map_err(|_| {
            LinuxHostError::IpcTransport("invalid Linux Unix-socket write timeout")
                .into_host_error()
        })?;
        self.stream.set_write_timeout(clamped).map_err(|_| {
            LinuxHostError::IpcTransport("failed to configure Linux Unix-socket write timeout")
                .into_host_error()
        })?;

        let mut written = 0usize;
        while written < frame.len() {
            match self.stream.write(&frame[written..]) {
                Ok(0) => {
                    return Err(LinuxHostError::IpcTransport(
                        "Linux Unix-socket write returned zero bytes before frame completed",
                    )
                    .into_host_error());
                }
                Ok(n) => written += n,
                Err(err) => match classify_write_io_error_kind(err.kind()) {
                    WriteIoDisposition::RetryInterrupted => continue,
                    WriteIoDisposition::TimedOut => {
                        return Err(LinuxHostError::IpcTransport(
                            "Linux Unix-socket response write timed out",
                        )
                        .into_host_error());
                    }
                    WriteIoDisposition::Transport => {
                        return Err(LinuxHostError::IpcTransport(
                            "Linux Unix-socket response write failed",
                        )
                        .into_host_error());
                    }
                },
            }
        }
        loop {
            match self.stream.flush() {
                Ok(()) => return Ok(()),
                Err(err) => match classify_write_io_error_kind(err.kind()) {
                    WriteIoDisposition::RetryInterrupted => continue,
                    WriteIoDisposition::TimedOut => {
                        return Err(LinuxHostError::IpcTransport(
                            "Linux Unix-socket response flush timed out",
                        )
                        .into_host_error());
                    }
                    WriteIoDisposition::Transport => {
                        return Err(LinuxHostError::IpcTransport(
                            "Linux Unix-socket response flush failed",
                        )
                        .into_host_error());
                    }
                },
            }
        }
    }

    fn close_connection(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// Live Linux OS system operations backed by `rustix` dirfd-anchored syscalls
/// (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` with `O_NOFOLLOW | O_CLOEXEC` component-walk
/// fallback on `ENOSYS`) and bounded procfs/sysfs readers.
#[derive(Debug, Clone)]
pub struct LinuxOsSystemOps {
    max_file_read_bytes: usize,
}

impl Default for LinuxOsSystemOps {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxOsSystemOps {
    /// Construct a new [`LinuxOsSystemOps`] with default bounded read limits.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_file_read_bytes: MAX_LINUX_FACT_FILE_BYTES,
        }
    }

    /// Open a confined file beneath `resolved.managed_root()` using
    /// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` with a deterministic component-walk
    /// `openat(..., O_NOFOLLOW | O_CLOEXEC)` fallback when the host kernel returns `ENOSYS`, and
    /// verify the opened descriptor is a regular file with link count `st_nlink == 1`.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError::PathConfinement`] if the root or any intermediate component is a
    /// symlink, escapes the root, is not a regular file, or has hard links (`st_nlink != 1`).
    pub fn open_confined_regular_file_readonly(
        &self,
        resolved: &ResolvedLinuxPath,
    ) -> Result<File, LinuxHostError> {
        let root_fd = open_confined_directory_root(resolved.managed_root())?;
        let rel = resolved.relative_posix_path();
        let oflags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let fd = match openat2(
            &root_fd,
            rel.as_str(),
            oflags,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOSYS) => {
                open_relative_components_nofollow(&root_fd, resolved.relative_components(), oflags)?
            }
            Err(_) => {
                return Err(LinuxHostError::PathConfinement(
                    "confined openat2 refused target Linux path",
                ));
            }
        };
        verify_regular_unshared_file(&fd)?;
        Ok(File::from(fd))
    }

    /// Read a bounded file beneath a confined managed root and return its bytes.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] on confinement failure, oversized file, or I/O error.
    pub fn read_confined_file_bytes(
        &self,
        resolved: &ResolvedLinuxPath,
    ) -> Result<Vec<u8>, LinuxHostError> {
        let file = self.open_confined_regular_file_readonly(resolved)?;
        read_bounded_file(file, self.max_file_read_bytes)
    }

    /// Remove a confined regular file (`EnsureAbsent`) beneath `resolved.managed_root()` without
    /// following symlinks, verifying `fstat` regular-file + `st_nlink == 1` before unlinking and
    /// `fsync`ing the parent directory descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`LinuxHostError`] on confinement failure or non-regular target.
    pub fn remove_confined_regular_file(
        &self,
        resolved: &ResolvedLinuxPath,
    ) -> Result<bool, LinuxHostError> {
        let root_fd = open_confined_directory_root(resolved.managed_root())?;
        let (parent_fd, leaf) = open_confined_parent_dir(&root_fd, resolved.relative_components())?;
        match openat(
            &parent_fd,
            leaf,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(target_fd) => {
                verify_regular_unshared_file(&target_fd)?;
                drop(target_fd);
                unlinkat(&parent_fd, leaf, AtFlags::empty()).map_err(|_| {
                    LinuxHostError::SystemOperationFailed("failed to unlink confined Linux file")
                })?;
                fsync(&parent_fd).map_err(|_| {
                    LinuxHostError::SystemOperationFailed(
                        "failed to fsync Linux parent directory after unlink",
                    )
                })?;
                Ok(true)
            }
            Err(Errno::NOENT) => Ok(false),
            Err(_) => Err(LinuxHostError::PathConfinement(
                "confined Linux file open refused before unlink",
            )),
        }
    }
}

fn open_confined_directory_root(root_path: &str) -> Result<OwnedFd, LinuxHostError> {
    let fd = openat(
        CWD,
        root_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| LinuxHostError::PathConfinement("failed to open Linux managed root directory"))?;
    let stat = fstat(&fd).map_err(|_| {
        LinuxHostError::PathConfinement("failed to fstat Linux managed root directory")
    })?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed root descriptor is not a directory",
        ));
    }
    if (stat.st_mode & 0o002) != 0 {
        return Err(LinuxHostError::PathConfinement(
            "Linux managed root directory must not be world-writable",
        ));
    }
    Ok(fd)
}

fn open_confined_parent_dir<'a>(
    root_fd: &OwnedFd,
    components: &'a [String],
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
    for dir in parents {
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
        current = next;
    }
    Ok((current, leaf.as_str()))
}

fn open_relative_components_nofollow(
    root_fd: &OwnedFd,
    components: &[String],
    leaf_oflags: OFlags,
) -> Result<OwnedFd, LinuxHostError> {
    let (parent_fd, leaf) = open_confined_parent_dir(root_fd, components)?;
    openat(&parent_fd, leaf, leaf_oflags, Mode::empty()).map_err(|_| {
        LinuxHostError::PathConfinement("confined Linux leaf open refused or symlink encountered")
    })
}

fn verify_regular_unshared_file<Fd: AsFd>(fd: Fd) -> Result<(), LinuxHostError> {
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
    Ok(())
}

fn read_bounded_file(mut file: File, max_bytes: usize) -> Result<Vec<u8>, LinuxHostError> {
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    Read::by_ref(&mut file)
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| LinuxHostError::SystemOperationFailed("failed to read Linux file"))?;
    if buf.len() > max_bytes {
        return Err(LinuxHostError::InvalidFactPayload(
            "Linux file exceeds bounded read limit",
        ));
    }
    Ok(buf)
}

fn read_bounded_utf8_system_file(path: &str) -> Result<String, LinuxHostError> {
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| LinuxHostError::SystemOperationFailed("failed to open Linux fact source"))?;
    let raw = read_bounded_file(File::from(fd), MAX_LINUX_FACT_FILE_BYTES)?;
    String::from_utf8(raw)
        .map_err(|_| LinuxHostError::InvalidFactPayload("Linux fact source is not valid UTF-8"))
}

impl LinuxSystemOps for LinuxOsSystemOps {
    fn collect_facts(&mut self, scope: FactScope) -> Result<LinuxHostFactsInput, LinuxHostError> {
        let uts = uname();
        let mut input = LinuxHostFactsInput {
            kernel_sysname: uts.sysname().to_string_lossy().into_owned(),
            kernel_release: uts.release().to_string_lossy().into_owned(),
            machine_arch: uts.machine().to_string_lossy().into_owned(),
            hostname: uts.nodename().to_string_lossy().into_owned(),
            ..LinuxHostFactsInput::default()
        };

        let need_os = matches!(
            scope,
            FactScope::SystemSummary | FactScope::OperatingSystem | FactScope::All
        );
        let need_hw = matches!(
            scope,
            FactScope::SystemSummary | FactScope::Hardware | FactScope::All
        );

        if need_os {
            if let Ok(raw) = read_bounded_utf8_system_file("/etc/os-release") {
                input.os_release = Some(parse_os_release(&raw)?);
            }
            if let Ok(raw) = read_bounded_utf8_system_file("/proc/uptime") {
                input.uptime_secs = Some(parse_uptime_secs(&raw)?);
            }
            if let Ok(raw) = read_bounded_utf8_system_file("/proc/sys/kernel/random/boot_id") {
                input.boot_id = Some(parse_boot_id(&raw)?);
            }
        }
        if need_hw {
            if let Ok(raw) = read_bounded_utf8_system_file("/proc/meminfo") {
                input.memory = Some(parse_meminfo(&raw)?);
            }
            if let Ok(raw) = read_bounded_utf8_system_file("/proc/cpuinfo") {
                input.cpu = Some(parse_cpuinfo(&raw)?);
            }
        }
        Ok(input)
    }

    fn apply_file_operation(
        &mut self,
        resolved: &ResolvedLinuxPath,
        cmd: &ManageFileCommand,
        _validated_mode: Option<u32>,
    ) -> Result<LinuxFileOpResult, LinuxHostError> {
        match cmd.operation {
            FileOperation::EnsureAbsent => {
                let changed = self.remove_confined_regular_file(resolved)?;
                Ok(LinuxFileOpResult {
                    changed,
                    observed_sha512: None,
                    observed_mode: None,
                })
            }
            FileOperation::EnsurePresent => Err(LinuxHostError::SystemOperationFailed(
                "live file content provisioning requires a configured staged artifact source",
            )),
        }
    }

    fn apply_policy_setting(
        &mut self,
        _backend: LinuxPolicyBackend,
        _cmd: &ApplyPolicySettingCommand,
        _proc_sys_components: Option<&[String]>,
    ) -> Result<LinuxPolicyOpResult, LinuxHostError> {
        Err(LinuxHostError::SystemOperationFailed(
            "live Linux policy mutation runner is not attached",
        ))
    }

    fn manage_service(
        &mut self,
        _manager: LinuxServiceManager,
        _cmd: &ManageServiceCommand,
    ) -> Result<LinuxServiceOpResult, LinuxHostError> {
        Err(LinuxHostError::SystemOperationFailed(
            "live Linux service manager runner is not attached",
        ))
    }

    fn manage_package(
        &mut self,
        _manager: LinuxPackageManager,
        _cmd: &ManagePackageCommand,
    ) -> Result<LinuxPackageOpResult, LinuxHostError> {
        Err(LinuxHostError::SystemOperationFailed(
            "live Linux package manager runner is not attached",
        ))
    }

    fn schedule_reboot(
        &mut self,
        _cmd: &ScheduleRebootCommand,
    ) -> Result<LinuxRebootOpResult, LinuxHostError> {
        Err(LinuxHostError::SystemOperationFailed(
            "live Linux reboot runner is not attached",
        ))
    }

    fn verify_postcondition(
        &mut self,
        cmd: &VerifyPostconditionCommand,
        resolved_file: Option<&ResolvedLinuxPath>,
    ) -> Result<LinuxPostconditionObservation, LinuxHostError> {
        match cmd.check_kind {
            PostconditionCheckKind::FileDigest => {
                let Some(resolved) = resolved_file else {
                    return Err(LinuxHostError::PathConfinement(
                        "file-digest verification requires a confined Linux path",
                    ));
                };
                let bytes = self.read_confined_file_bytes(resolved)?;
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
                let raw = read_bounded_utf8_system_file("/proc/sys/kernel/random/boot_id")?;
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
    use std::path::PathBuf;

    use munio_host::{FileTargetPolicy, HostFilePath, HostManagedRoot};
    use rustix::process::{getgid, getuid};

    use super::*;
    use crate::confinement::resolve_managed_linux_path;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn test_temp_dir(label: &str) -> Result<TempDirGuard, std::io::Error> {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("munio-host-linux-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(TempDirGuard(dir))
    }

    #[test]
    fn linux_unix_socket_connection_reads_peercred_and_exchanges_frames() -> TestResult {
        let (server_stream, mut client_stream) = UnixStream::pair()?;
        let mut conn = LinuxUnixSocketConnection::new(server_stream);
        let peer = conn.client_peer_identity();
        assert_eq!(
            peer,
            Ok(PeerIdentity::Unix {
                uid: getuid().as_raw(),
                gid: getgid().as_raw(),
            })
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

        conn.close_connection();
        Ok(())
    }

    #[test]
    fn linux_os_system_ops_collects_facts_and_enforces_openat2_symlink_confinement() -> TestResult {
        let mut ops = LinuxOsSystemOps::new();
        let facts = ops.collect_facts(FactScope::SystemSummary)?;
        assert_eq!(facts.kernel_sysname, "Linux");
        assert!(!facts.kernel_release.is_empty());

        let root_dir = test_temp_dir("confinement")?;
        let managed = root_dir.0.join("managed");
        fs::create_dir_all(&managed)?;
        let target_file = managed.join("config.toml");
        fs::write(&target_file, b"key = 1\n")?;
        let symlink_path = managed.join("escape.toml");
        symlink(&target_file, &symlink_path)?;

        let root_str = managed
            .to_str()
            .ok_or("managed root path must be valid UTF-8")?;
        let managed_root = HostManagedRoot::parse(root_str)?;
        let policy = FileTargetPolicy::new(vec![managed_root]);

        let target_str = target_file
            .to_str()
            .ok_or("target file path must be valid UTF-8")?;
        let target_hpath = HostFilePath::parse(target_str)?;
        let target_resolved = resolve_managed_linux_path(&target_hpath, &policy, false)?;
        assert_eq!(
            ops.read_confined_file_bytes(&target_resolved),
            Ok(b"key = 1\n".to_vec())
        );

        let expected_digest = try_sha512(b"key = 1\n")?;
        let post_cmd = VerifyPostconditionCommand {
            check_kind: PostconditionCheckKind::FileDigest,
            subject_id: target_str.to_owned(),
            expected_digest: Some(expected_digest),
            expected_value: None,
        };
        let obs = ops.verify_postcondition(&post_cmd, Some(&target_resolved))?;
        assert_eq!(obs.observed_digest, Some(expected_digest));

        // Hard-linked files (st_nlink != 1) must be refused fail-closed.
        let hardlink_path = managed.join("hardlinked.toml");
        fs::hard_link(&target_file, &hardlink_path)?;
        assert!(matches!(
            ops.open_confined_regular_file_readonly(&target_resolved),
            Err(LinuxHostError::PathConfinement(_))
        ));
        fs::remove_file(&hardlink_path)?;

        assert_eq!(ops.remove_confined_regular_file(&target_resolved), Ok(true));
        assert_eq!(
            ops.remove_confined_regular_file(&target_resolved),
            Ok(false)
        );

        let link_str = symlink_path
            .to_str()
            .ok_or("symlink path must be valid UTF-8")?;
        let link_hpath = HostFilePath::parse(link_str)?;
        let link_resolved = resolve_managed_linux_path(&link_hpath, &policy, false)?;
        assert!(matches!(
            ops.open_confined_regular_file_readonly(&link_resolved),
            Err(LinuxHostError::PathConfinement(_))
        ));

        Ok(())
    }
}

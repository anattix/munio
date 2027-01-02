//! `munio self trust` command handlers (`anchor` out-of-process launcher and `restore-check`
//! fail-closed epoch-fenced restore admission).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use munio_app::trust::check_restore_admission;
use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{MunioExitCode, TenantId, format_escaped_bounded};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT};
use munio_contracts::ports::AssertedRestoreAnchorRead;
use munio_store_local::LocalFloorStore;

use crate::context::SelfExecutionContext;
use crate::{CliIo, read_flag_value, write_json_line};

/// Maximum captured stdout or stderr bytes from a delegated `munio-approve` child process (1 MiB).
const MAX_APPROVER_OUTPUT_BYTES: u64 = 1_048_576;

/// Default end-to-end execution timeout for delegated `munio-approve` invocations.
const DEFAULT_APPROVER_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum ancestor directory depth traversed while validating approver parent directories.
#[cfg(unix)]
const MAX_ANCESTOR_DEPTH: usize = 256;

/// Platform-native filename for the separately installed approver binary.
#[cfg(windows)]
const APPROVER_BINARY_NAME: &str = "munio-approve.exe";
#[cfg(not(windows))]
const APPROVER_BINARY_NAME: &str = "munio-approve";

pub(crate) fn handle_trust(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &mut SelfExecutionContext<'_>,
) -> MunioExitCode {
    let Some((action, action_args)) = args.split_first() else {
        let _ = writeln!(
            io.stderr,
            "error: expected `anchor` or `restore-check` after `self trust`"
        );
        return MunioExitCode::UsageError;
    };
    match action.as_str() {
        "anchor" => handle_trust_anchor(action_args, io, ctx),
        "restore-check" => handle_trust_restore_check(action_args, io, ctx),
        other => {
            let safe = format_escaped_bounded(other, 128);
            let _ = writeln!(io.stderr, "error: unknown `self trust` action `{safe}`");
            MunioExitCode::UsageError
        }
    }
}

fn has_explicit_parent_path(path: &Path) -> bool {
    let mut component_count = 0usize;
    let mut saw_root_or_dir = false;
    for comp in path.components() {
        component_count += 1;
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir | Component::ParentDir
        ) {
            saw_root_or_dir = true;
        }
    }
    component_count > 1 || saw_root_or_dir
}

fn resolve_approver_binary_path(
    flag_bin: Option<&str>,
    ctx_bin: Option<&Path>,
    io: &mut CliIo<'_>,
) -> Result<PathBuf, MunioExitCode> {
    if let Some(raw) = flag_bin {
        let path = PathBuf::from(raw);
        if !has_explicit_parent_path(&path) {
            let safe = format_escaped_bounded(raw, 128);
            let _ = writeln!(
                io.stderr,
                "error [approver_binary_path_unqualified]: --approver-bin `{safe}` must include an explicit directory path (PATH lookup is refused)"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        return Ok(path);
    }
    if let Some(path) = ctx_bin {
        if !has_explicit_parent_path(path) {
            let safe = format_escaped_bounded(&path.to_string_lossy(), 128);
            let _ = writeln!(
                io.stderr,
                "error [approver_binary_path_unqualified]: configured approver binary `{safe}` must include an explicit directory path (PATH lookup is refused)"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        return Ok(path.to_path_buf());
    }
    let current_exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to determine current executable path to locate sibling `{APPROVER_BINARY_NAME}`: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };
    let Some(dir) = current_exe.parent() else {
        let _ = writeln!(
            io.stderr,
            "error: current executable has no parent directory to locate sibling `{APPROVER_BINARY_NAME}`"
        );
        return Err(MunioExitCode::GeneralError);
    };
    Ok(dir.join(APPROVER_BINARY_NAME))
}

fn file_identity_key(meta: &fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn is_same_executable_with_keys(
    candidate_key: Option<(u64, u64)>,
    current_key: Option<(u64, u64)>,
    candidate_path: &Path,
    current_exe: &Path,
) -> bool {
    if let (Some(a), Some(b)) = (candidate_key, current_key) {
        return a == b;
    }
    if candidate_path == current_exe {
        return true;
    }
    matches!(
        (
            fs::canonicalize(candidate_path),
            fs::canonicalize(current_exe)
        ),
        (Ok(cand_canon), Ok(curr_canon)) if cand_canon == curr_canon
    )
}

fn is_same_executable(candidate_meta: &fs::Metadata, candidate_path: &Path) -> bool {
    let Ok(current_exe) = std::env::current_exe() else {
        return false;
    };
    let current_key = fs::metadata(&current_exe)
        .ok()
        .and_then(|m| file_identity_key(&m));
    let candidate_key = file_identity_key(candidate_meta);
    is_same_executable_with_keys(candidate_key, current_key, candidate_path, &current_exe)
}

#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApproverFileSecurityError {
    UntrustedOwner,
    WorldWritable,
    GroupWritable,
    SetidBitsSet,
    NotExecutable,
}

#[cfg(any(unix, test))]
impl ApproverFileSecurityError {
    fn code_and_detail(self) -> (&'static str, &'static str) {
        match self {
            Self::UntrustedOwner => (
                "approver_binary_untrusted_owner",
                "must be owned by root or the effective user",
            ),
            Self::WorldWritable => (
                "approver_binary_world_writable",
                "must not be world-writable",
            ),
            Self::GroupWritable => (
                "approver_binary_group_writable",
                "must not be group-writable",
            ),
            Self::SetidBitsSet => (
                "approver_binary_setid_refused",
                "must not have setuid or setgid bits set",
            ),
            Self::NotExecutable => ("approver_binary_not_executable", "is not executable"),
        }
    }
}

#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApproverDirSecurityError {
    UntrustedOwner,
    GroupOrWorldWritable,
}

#[cfg(any(unix, test))]
impl ApproverDirSecurityError {
    fn code_and_detail(self) -> (&'static str, &'static str) {
        match self {
            Self::UntrustedOwner => (
                "approver_ancestor_dir_untrusted",
                "is owned by an untrusted user",
            ),
            Self::GroupOrWorldWritable => (
                "approver_ancestor_dir_writable",
                "is group- or world-writable",
            ),
        }
    }
}

fn emit_general_err(
    io: &mut CliIo<'_>,
    context: &str,
    err: impl std::fmt::Display,
) -> MunioExitCode {
    let _ = writeln!(io.stderr, "error: {context}: {err}");
    MunioExitCode::GeneralError
}

fn fail_io(
    io: &mut CliIo<'_>,
    action: &str,
    safe_path: &str,
    err: impl std::fmt::Display,
) -> MunioExitCode {
    let _ = writeln!(io.stderr, "error: failed to {action} `{safe_path}`: {err}");
    MunioExitCode::GeneralError
}

fn kill_and_wait(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(any(unix, test))]
fn validate_unix_file_security(
    uid: u32,
    euid: u32,
    mode: u32,
) -> Result<(), ApproverFileSecurityError> {
    if uid != 0 && uid != euid {
        return Err(ApproverFileSecurityError::UntrustedOwner);
    }
    if (mode & 0o002) != 0 {
        return Err(ApproverFileSecurityError::WorldWritable);
    }
    if (mode & 0o020) != 0 {
        return Err(ApproverFileSecurityError::GroupWritable);
    }
    if (mode & 0o6000) != 0 {
        return Err(ApproverFileSecurityError::SetidBitsSet);
    }
    if (mode & 0o111) == 0 {
        return Err(ApproverFileSecurityError::NotExecutable);
    }
    Ok(())
}

#[cfg(any(unix, test))]
fn validate_unix_dir_security(
    uid: u32,
    euid: u32,
    mode: u32,
    allow_root_sticky: bool,
) -> Result<(), ApproverDirSecurityError> {
    if uid != 0 && uid != euid {
        return Err(ApproverDirSecurityError::UntrustedOwner);
    }
    if (mode & 0o022) != 0 {
        let is_root_sticky = allow_root_sticky && uid == 0 && (mode & 0o1000) != 0;
        if !is_root_sticky {
            return Err(ApproverDirSecurityError::GroupOrWorldWritable);
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn is_elf_magic(header: &[u8]) -> bool {
    header.len() >= 4 && header[..4] == *b"\x7fELF"
}

fn apply_clean_approver_env(cmd: &mut Command) {
    cmd.env_clear();
    #[cfg(windows)]
    const ALLOWED_ENV: &[&str] = &[
        "TMPDIR",
        "TEMP",
        "TMP",
        "MUNIO_TEST_TMPDIR",
        "SystemRoot",
        "WINDIR",
        "PATHEXT",
    ];
    #[cfg(not(windows))]
    const ALLOWED_ENV: &[&str] = &["TMPDIR", "TEMP", "TMP", "MUNIO_TEST_TMPDIR"];

    for key in ALLOWED_ENV {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
}

struct ValidatedApprover {
    _pinned_file: File,
    canonical_path: PathBuf,
    #[cfg(target_os = "linux")]
    use_proc_fd: bool,
}

impl ValidatedApprover {
    fn build_command(&self, forwarded: &[&str]) -> Command {
        #[cfg(target_os = "linux")]
        let mut cmd = if self.use_proc_fd {
            use std::os::fd::AsRawFd;
            use std::os::unix::process::CommandExt;

            let mut c = Command::new(format!("/proc/self/fd/{}", self._pinned_file.as_raw_fd()));
            c.arg0(&self.canonical_path);
            c
        } else {
            Command::new(&self.canonical_path)
        };
        #[cfg(not(target_os = "linux"))]
        let mut cmd = Command::new(&self.canonical_path);

        apply_clean_approver_env(&mut cmd);
        cmd.args(forwarded)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }
}

#[cfg(unix)]
fn validate_approver_binary(
    path: &Path,
    io: &mut CliIo<'_>,
) -> Result<ValidatedApprover, MunioExitCode> {
    use rustix::fs::{Mode, OFlags, open, openat};
    use rustix::io::Errno;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let safe_path = format_escaped_bounded(&path.to_string_lossy(), 128);
    let Some(file_name) = path.file_name() else {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_not_regular_file]: approver binary `{safe_path}` must name a regular file"
        );
        return Err(MunioExitCode::PolicyRefused);
    };
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_path_unqualified]: approver binary `{safe_path}` must include an explicit directory path"
        );
        return Err(MunioExitCode::PolicyRefused);
    };

    let parent_fd = match open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => {
            let _ = writeln!(
                io.stderr,
                "error [approver_binary_not_found]: approver binary not found at `{safe_path}`"
            );
            return Err(MunioExitCode::NotFound);
        }
        Err(err) => {
            return Err(fail_io(
                io,
                "inspect approver parent directory for",
                &safe_path,
                err,
            ));
        }
    };

    let exec_fd = match openat(
        &parent_fd,
        file_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => {
            let _ = writeln!(
                io.stderr,
                "error [approver_binary_not_found]: approver binary not found at `{safe_path}`"
            );
            return Err(MunioExitCode::NotFound);
        }
        Err(Errno::LOOP | Errno::MLINK) => {
            let _ = writeln!(
                io.stderr,
                "error [approver_binary_symlink_refused]: approver binary `{safe_path}` must not be a symlink"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        Err(Errno::ISDIR) => {
            let _ = writeln!(
                io.stderr,
                "error [approver_binary_not_regular_file]: approver binary `{safe_path}` must be a regular file"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        Err(err) => return Err(fail_io(io, "inspect approver binary", &safe_path, err)),
    };

    let exec_file = File::from(exec_fd);
    let meta = exec_file
        .metadata()
        .map_err(|e| fail_io(io, "inspect approver binary", &safe_path, e))?;
    if !meta.is_file() {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_not_regular_file]: approver binary `{safe_path}` must be a regular file"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    if is_same_executable(&meta, path) {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_self_exec_refused]: approver binary `{safe_path}` resolves to the current `munio` executable"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    let euid = rustix::process::geteuid().as_raw();
    if let Err(err) = validate_unix_file_security(meta.uid(), euid, meta.permissions().mode()) {
        let (code, detail) = err.code_and_detail();
        let _ = writeln!(
            io.stderr,
            "error [{code}]: approver binary `{safe_path}` {detail}"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    // Walk the pinned directory chain upward to the filesystem root, ensuring every ancestor is
    // owned by root or the effective user and is not writable by untrusted users.
    let mut cur_dir = File::from(parent_fd);
    let mut reached_root = false;
    for depth in 0..MAX_ANCESTOR_DEPTH {
        let dir_meta = cur_dir
            .metadata()
            .map_err(|e| fail_io(io, "inspect ancestor dir", &safe_path, e))?;
        if let Err(err) = validate_unix_dir_security(
            dir_meta.uid(),
            euid,
            dir_meta.permissions().mode(),
            depth > 0,
        ) {
            let (code, detail) = err.code_and_detail();
            let _ = writeln!(
                io.stderr,
                "error [{code}]: approver ancestor directory for `{safe_path}` {detail}"
            );
            return Err(MunioExitCode::PolicyRefused);
        }

        let next_fd = openat(
            &cur_dir,
            "..",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| fail_io(io, "traverse ancestor dir", &safe_path, e))?;
        let next_dir = File::from(next_fd);
        let next_meta = next_dir
            .metadata()
            .map_err(|e| fail_io(io, "inspect parent dir", &safe_path, e))?;
        if next_meta.dev() == dir_meta.dev() && next_meta.ino() == dir_meta.ino() {
            reached_root = true;
            break;
        }
        cur_dir = next_dir;
    }
    if !reached_root {
        let _ = writeln!(
            io.stderr,
            "error [approver_ancestor_depth_exceeded]: approver directory depth exceeds limit for `{safe_path}`"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    let canonical_path =
        fs::canonicalize(path).map_err(|e| fail_io(io, "canonicalize binary", &safe_path, e))?;
    let canon_meta = fs::symlink_metadata(&canonical_path)
        .map_err(|e| fail_io(io, "verify canonical binary", &safe_path, e))?;
    if canon_meta.file_type().is_symlink()
        || canon_meta.dev() != meta.dev()
        || canon_meta.ino() != meta.ino()
    {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_identity_changed]: approver binary `{safe_path}` changed during validation"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    #[cfg(target_os = "linux")]
    let use_proc_fd = {
        let mut magic = [0u8; 4];
        rustix::io::pread(&exec_file, &mut magic, 0).is_ok_and(|n| is_elf_magic(&magic[..n]))
    };

    Ok(ValidatedApprover {
        _pinned_file: exec_file,
        canonical_path,
        #[cfg(target_os = "linux")]
        use_proc_fd,
    })
}

#[cfg(windows)]
fn validate_approver_binary(
    path: &Path,
    io: &mut CliIo<'_>,
) -> Result<ValidatedApprover, MunioExitCode> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    let safe_path = format_escaped_bounded(&path.to_string_lossy(), 128);
    let sym_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let _ = writeln!(
                io.stderr,
                "error [approver_binary_not_found]: approver binary not found at `{safe_path}`"
            );
            return Err(MunioExitCode::NotFound);
        }
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to inspect approver binary `{safe_path}`: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };
    if sym_meta.file_type().is_symlink()
        || (sym_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_symlink_refused]: approver binary `{safe_path}` must not be a symlink or reparse point"
        );
        return Err(MunioExitCode::PolicyRefused);
    }
    if !sym_meta.is_file() {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_not_regular_file]: approver binary `{safe_path}` must be a regular file"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    let exec_file = match OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ)
        .open(path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let _ = writeln!(
                io.stderr,
                "error [approver_binary_not_found]: approver binary not found at `{safe_path}`"
            );
            return Err(MunioExitCode::NotFound);
        }
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to open approver binary `{safe_path}`: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };
    let meta = match exec_file.metadata() {
        Ok(m) => m,
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to inspect opened approver binary `{safe_path}`: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_symlink_refused]: approver binary `{safe_path}` changed to a reparse point or non-regular file"
        );
        return Err(MunioExitCode::PolicyRefused);
    }
    if is_same_executable(&meta, path) {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_self_exec_refused]: approver binary `{safe_path}` resolves to the current `munio` executable"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    let canonical_path = match fs::canonicalize(path) {
        Ok(p) => p,
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to canonicalize approver binary `{safe_path}`: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };

    Ok(ValidatedApprover {
        _pinned_file: exec_file,
        canonical_path,
    })
}

#[cfg(not(any(unix, windows)))]
compile_error!("approver binary validation is only supported on Unix and Windows targets");

fn read_bounded_stream<R: Read>(mut reader: R, max_bytes: u64) -> io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut limited = reader.by_ref().take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf)?;
    let exceeded = (buf.len() as u64) > max_bytes;
    if exceeded {
        buf.truncate(usize::try_from(max_bytes).unwrap_or(0));
    }
    Ok((buf, exceeded))
}

fn map_child_exit_code(code: Option<i32>) -> MunioExitCode {
    match code {
        Some(0) => MunioExitCode::Ok,
        Some(2) => MunioExitCode::UsageError,
        Some(3) => MunioExitCode::ValidationError,
        Some(4) => MunioExitCode::AuthDenied,
        Some(5) => MunioExitCode::NotFound,
        Some(6) => MunioExitCode::Conflict,
        Some(7) => MunioExitCode::PolicyRefused,
        Some(8) => MunioExitCode::CryptoProfileUnavailable,
        // Includes Some(1), other non-zero exit codes, and signal termination (None).
        _ => MunioExitCode::GeneralError,
    }
}

fn validate_mcj1_epoch_pair(
    local_epoch: u64,
    backup_epoch: u64,
) -> Result<(i64, i64), &'static str> {
    let local_i64 =
        i64::try_from(local_epoch).map_err(|_| "local epoch exceeds MCJ-1 integer range")?;
    let backup_i64 =
        i64::try_from(backup_epoch).map_err(|_| "backup epoch exceeds MCJ-1 integer range")?;
    if local_i64 > MCJ1_MAX_SAFE_INT || backup_i64 > MCJ1_MAX_SAFE_INT {
        return Err("floor epoch exceeds MCJ-1 safe integer range");
    }
    Ok((local_i64, backup_i64))
}

fn handle_trust_anchor(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &SelfExecutionContext<'_>,
) -> MunioExitCode {
    let mut approver_bin_flag: Option<&str> = None;
    let mut forwarded: Vec<&str> = Vec::new();
    let mut idx = 0usize;

    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        if raw_arg == "--" {
            forwarded.extend(args[idx + 1..].iter().map(String::as_str));
            break;
        }
        if raw_arg == "--approver-bin" || raw_arg.starts_with("--approver-bin=") {
            if approver_bin_flag.is_some() {
                let _ = writeln!(io.stderr, "error: duplicate --approver-bin option");
                return MunioExitCode::UsageError;
            }
            let inline_val = raw_arg.strip_prefix("--approver-bin=");
            let (val, step) = match read_flag_value(args, idx, "--approver-bin", inline_val, io) {
                Ok(pair) => pair,
                Err(code) => return code,
            };
            approver_bin_flag = Some(val);
            idx += step;
            continue;
        }
        forwarded.extend(args[idx..].iter().map(String::as_str));
        break;
    }

    let approver_path =
        match resolve_approver_binary_path(approver_bin_flag, ctx.approver_bin.as_deref(), io) {
            Ok(p) => p,
            Err(code) => return code,
        };
    let validated = match validate_approver_binary(&approver_path, io) {
        Ok(v) => v,
        Err(code) => return code,
    };

    let mut cmd = validated.build_command(&forwarded);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let safe_path = format_escaped_bounded(&approver_path.to_string_lossy(), 128);
            return fail_io(io, "launch approver binary", &safe_path, err);
        }
    };
    drop(validated);

    let (Some(child_stdout), Some(child_stderr)) = (child.stdout.take(), child.stderr.take())
    else {
        kill_and_wait(&mut child);
        let _ = writeln!(io.stderr, "error: approver process stdio pipes unavailable");
        return MunioExitCode::GeneralError;
    };

    let timeout = ctx.approver_timeout.unwrap_or(DEFAULT_APPROVER_TIMEOUT);
    let deadline = Instant::now() + timeout;

    let (tx, rx) = mpsc::channel::<(bool, io::Result<(Vec<u8>, bool)>)>();
    let tx_out = tx.clone();
    std::thread::spawn(move || {
        let _ = tx_out.send((
            false,
            read_bounded_stream(child_stdout, MAX_APPROVER_OUTPUT_BYTES),
        ));
    });
    std::thread::spawn(move || {
        let _ = tx.send((
            true,
            read_bounded_stream(child_stderr, MAX_APPROVER_OUTPUT_BYTES),
        ));
    });

    let mut exit_status: Option<std::process::ExitStatus> = None;
    let mut stdout_res: Option<io::Result<(Vec<u8>, bool)>> = None;
    let mut stderr_res: Option<io::Result<(Vec<u8>, bool)>> = None;

    loop {
        if exit_status.is_none() {
            match child.try_wait() {
                Ok(Some(st)) => exit_status = Some(st),
                Ok(None) => {}
                Err(err) => {
                    kill_and_wait(&mut child);
                    return emit_general_err(io, "failed waiting for approver process", err);
                }
            }
        }
        if exit_status.is_some() && stdout_res.is_some() && stderr_res.is_some() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            kill_and_wait(&mut child);
            let _ = writeln!(
                io.stderr,
                "error [approver_execution_timed_out]: approver process exceeded {}ms execution deadline",
                timeout.as_millis()
            );
            return MunioExitCode::GeneralError;
        }
        let slice = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(20));
        match rx.recv_timeout(slice) {
            Ok((false, res)) => stdout_res = Some(res),
            Ok((true, res)) => stderr_res = Some(res),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                stdout_res.get_or_insert_with(|| {
                    Err(io::Error::other(
                        "approver stdout reader thread exited unexpectedly",
                    ))
                });
                stderr_res.get_or_insert_with(|| {
                    Err(io::Error::other(
                        "approver stderr reader thread exited unexpectedly",
                    ))
                });
                if exit_status.is_none() {
                    std::thread::sleep(slice.min(Duration::from_millis(5)));
                }
            }
        }
    }

    let (Some(exit_status), Some(stdout_res), Some(stderr_res)) =
        (exit_status, stdout_res, stderr_res)
    else {
        let _ = writeln!(io.stderr, "error: approver execution outcome unavailable");
        return MunioExitCode::GeneralError;
    };

    let (out_bytes, out_exceeded) = match stdout_res {
        Ok(pair) => pair,
        Err(err) => return emit_general_err(io, "failed reading approver stdout", err),
    };
    let (err_bytes, err_exceeded) = match stderr_res {
        Ok(pair) => pair,
        Err(err) => return emit_general_err(io, "failed reading approver stderr", err),
    };

    if out_exceeded || err_exceeded {
        let _ = writeln!(
            io.stderr,
            "error [approver_output_limit_exceeded]: approver process output exceeded {MAX_APPROVER_OUTPUT_BYTES} bytes"
        );
        return MunioExitCode::ValidationError;
    }

    if !out_bytes.is_empty()
        && let Err(err) = io.stdout.write_all(&out_bytes)
    {
        return emit_general_err(io, "failed writing approver stdout", err);
    }
    if !err_bytes.is_empty()
        && let Err(err) = io.stderr.write_all(&err_bytes)
    {
        return emit_general_err(io, "failed writing approver stderr", err);
    }

    map_child_exit_code(exit_status.code())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnauthenticatedAnchorStateFlag {
    Missing,
    Stale,
    Unverifiable,
}

impl UnauthenticatedAnchorStateFlag {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "missing" => Some(Self::Missing),
            "stale" => Some(Self::Stale),
            "unverifiable" => Some(Self::Unverifiable),
            _ => None,
        }
    }

    fn into_asserted_read(self) -> AssertedRestoreAnchorRead {
        match self {
            Self::Missing => AssertedRestoreAnchorRead::missing(),
            Self::Stale => AssertedRestoreAnchorRead::stale(),
            Self::Unverifiable => AssertedRestoreAnchorRead::unverifiable(),
        }
    }
}

fn anchor_state_token(read: &AssertedRestoreAnchorRead) -> &'static str {
    if read.asserted_observation().is_some() {
        "asserted_fresh_verified"
    } else if read.is_stale() {
        "stale"
    } else if read.is_missing() {
        "missing"
    } else {
        "unverifiable"
    }
}

fn verify_existing_directory_no_symlink(
    path: &Path,
    label: &str,
    io: &mut CliIo<'_>,
) -> Result<(), MunioExitCode> {
    let safe_path = format_escaped_bounded(&path.to_string_lossy(), 128);
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let _ = writeln!(
                io.stderr,
                "error: {label} directory not found: `{safe_path}`"
            );
            return Err(MunioExitCode::NotFound);
        }
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to inspect {label} directory `{safe_path}`: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };
    if meta.file_type().is_symlink() {
        let _ = writeln!(
            io.stderr,
            "error [symlink_directory_refused]: {label} directory `{safe_path}` must not be a symlink"
        );
        return Err(MunioExitCode::PolicyRefused);
    }
    if !meta.is_dir() {
        let _ = writeln!(
            io.stderr,
            "error: {label} path `{safe_path}` must be an existing directory"
        );
        return Err(MunioExitCode::ValidationError);
    }
    Ok(())
}

fn handle_trust_restore_check(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &SelfExecutionContext<'_>,
) -> MunioExitCode {
    let mut floor_dir: Option<&str> = None;
    let mut tenant: Option<TenantId> = None;
    let mut backup_tenant: Option<TenantId> = None;
    let mut backup_epoch: Option<u64> = None;
    let mut backup_digest: Option<Sha512Digest> = None;
    let mut anchor_state_flag: Option<UnauthenticatedAnchorStateFlag> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        let (flag, inline_val) = match raw_arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (raw_arg, None),
        };
        if !matches!(
            flag,
            "--floor-dir"
                | "--tenant"
                | "--backup-tenant"
                | "--backup-epoch"
                | "--backup-digest"
                | "--anchor-state"
        ) {
            let safe = format_escaped_bounded(raw_arg, 64);
            let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
            return MunioExitCode::UsageError;
        }
        let (val, step) = match read_flag_value(args, idx, flag, inline_val, io) {
            Ok(pair) => pair,
            Err(code) => return code,
        };
        match flag {
            "--floor-dir" => {
                if floor_dir.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --floor-dir option");
                    return MunioExitCode::UsageError;
                }
                floor_dir = Some(val);
            }
            "--tenant" => {
                if tenant.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --tenant option");
                    return MunioExitCode::UsageError;
                }
                match TenantId::parse(val) {
                    Ok(parsed) => tenant = Some(parsed),
                    Err(err) => {
                        let _ = writeln!(io.stderr, "error: invalid --tenant: {err}");
                        return MunioExitCode::UsageError;
                    }
                }
            }
            "--backup-tenant" => {
                if backup_tenant.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --backup-tenant option");
                    return MunioExitCode::UsageError;
                }
                match TenantId::parse(val) {
                    Ok(parsed) => backup_tenant = Some(parsed),
                    Err(err) => {
                        let _ = writeln!(io.stderr, "error: invalid --backup-tenant: {err}");
                        return MunioExitCode::UsageError;
                    }
                }
            }
            "--backup-epoch" => {
                if backup_epoch.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --backup-epoch option");
                    return MunioExitCode::UsageError;
                }
                match val.parse::<u64>() {
                    Ok(parsed) => backup_epoch = Some(parsed),
                    Err(_) => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(
                            io.stderr,
                            "error: invalid --backup-epoch `{safe}` (expected unsigned integer)"
                        );
                        return MunioExitCode::UsageError;
                    }
                }
            }
            "--backup-digest" => {
                if backup_digest.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --backup-digest option");
                    return MunioExitCode::UsageError;
                }
                match Sha512Digest::from_hex(val) {
                    Ok(parsed) => backup_digest = Some(parsed),
                    Err(err) => {
                        let _ = writeln!(io.stderr, "error: invalid --backup-digest: {err}");
                        return MunioExitCode::UsageError;
                    }
                }
            }
            "--anchor-state" => {
                if anchor_state_flag.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --anchor-state option");
                    return MunioExitCode::UsageError;
                }
                match UnauthenticatedAnchorStateFlag::parse(val) {
                    Some(parsed) => anchor_state_flag = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(
                            io.stderr,
                            "error: unsupported --anchor-state `{safe}` (expected `missing`, `stale`, or `unverifiable`)"
                        );
                        return MunioExitCode::UsageError;
                    }
                }
            }
            _ => return MunioExitCode::UsageError,
        }
        idx += step;
    }

    let (Some(floor_dir), Some(tenant), Some(backup_epoch), Some(backup_digest)) =
        (floor_dir, tenant, backup_epoch, backup_digest)
    else {
        let _ = writeln!(
            io.stderr,
            "error: usage: munio self trust restore-check --floor-dir <path> --tenant <uuid> [--backup-tenant <uuid>] --backup-epoch <u64> --backup-digest <sha512-hex> [--anchor-state missing|stale|unverifiable]"
        );
        return MunioExitCode::UsageError;
    };

    if ctx.restore_anchor_read.is_some() && anchor_state_flag.is_some() {
        let _ = writeln!(
            io.stderr,
            "error: --anchor-state cannot be combined with an injected authenticated restore anchor read"
        );
        return MunioExitCode::UsageError;
    }

    let floor_path = Path::new(floor_dir);
    if let Err(code) = verify_existing_directory_no_symlink(floor_path, "floor store", io) {
        return code;
    }

    let store = match LocalFloorStore::open(floor_path) {
        Ok(store) => store,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: failed to open local floor store: {err}");
            return MunioExitCode::GeneralError;
        }
    };

    let fallback_anchor = anchor_state_flag
        .unwrap_or(UnauthenticatedAnchorStateFlag::Missing)
        .into_asserted_read();
    let anchor_read = ctx.restore_anchor_read.unwrap_or(&fallback_anchor);
    let effective_backup_tenant = backup_tenant.unwrap_or_else(|| tenant.clone());

    let report = match check_restore_admission(
        &store,
        &tenant,
        &effective_backup_tenant,
        backup_epoch,
        &backup_digest,
        anchor_read,
    ) {
        Ok(report) => report,
        Err(err) => {
            let _ = writeln!(io.stderr, "error [{}]: {err}", err.code());
            return err.exit_code();
        }
    };

    let (local_epoch_i64, backup_epoch_i64) =
        match validate_mcj1_epoch_pair(report.local_epoch, report.backup_epoch) {
            Ok(pair) => pair,
            Err(msg) => {
                let _ = writeln!(io.stderr, "error: {msg}");
                return MunioExitCode::ValidationError;
            }
        };

    let mut obj = BTreeMap::new();
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(report.tenant_id.as_str().to_owned()),
    );
    obj.insert(
        "backup_tenant_id".to_owned(),
        JsonValue::String(effective_backup_tenant.as_str().to_owned()),
    );
    obj.insert("local_epoch".to_owned(), JsonValue::Int(local_epoch_i64));
    obj.insert("backup_epoch".to_owned(), JsonValue::Int(backup_epoch_i64));
    obj.insert(
        "backup_digest".to_owned(),
        JsonValue::String(report.backup_digest.to_hex()),
    );
    obj.insert(
        "authenticated_anchor_present".to_owned(),
        JsonValue::Bool(anchor_read.asserted_observation().is_some()),
    );
    obj.insert(
        "anchor_state".to_owned(),
        JsonValue::String(anchor_state_token(anchor_read).to_owned()),
    );
    obj.insert(
        "decision".to_owned(),
        JsonValue::String(report.decision_str().to_owned()),
    );
    obj.insert(
        "recovery_required".to_owned(),
        JsonValue::Bool(report.recovery_required),
    );

    let write_code = write_json_line(io, &JsonValue::Object(obj));
    if write_code != MunioExitCode::Ok {
        return write_code;
    }
    report.exit_code
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TRUST_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn mk_tmp_dir(tag: &str) -> Result<PathBuf, std::io::Error> {
        #[cfg(unix)]
        use std::os::unix::fs::DirBuilderExt;

        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        fs::create_dir_all(&base)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        for _ in 0..64 {
            let seq = TRUST_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!(
                "munio-cli-trust-{tag}-{}-{nanos}-{seq}",
                std::process::id()
            ));
            #[cfg(unix)]
            let builder = {
                let mut b = fs::DirBuilder::new();
                b.mode(0o700);
                b
            };
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            match builder.create(&dir) {
                Ok(()) => return Ok(dir),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate unique test temp directory",
        ))
    }

    fn run_trust_args(
        args: &[&str],
        ctx: &mut SelfExecutionContext<'_>,
    ) -> (MunioExitCode, String, String) {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let code = handle_trust(&owned, &mut io, ctx);
        (
            code,
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        )
    }

    #[test]
    fn map_child_exit_code_and_bounded_stream_cover_all_variants() -> Result<(), std::io::Error> {
        assert_eq!(map_child_exit_code(Some(0)), MunioExitCode::Ok);
        assert_eq!(map_child_exit_code(Some(1)), MunioExitCode::GeneralError);
        assert_eq!(map_child_exit_code(Some(2)), MunioExitCode::UsageError);
        assert_eq!(map_child_exit_code(Some(3)), MunioExitCode::ValidationError);
        assert_eq!(map_child_exit_code(Some(4)), MunioExitCode::AuthDenied);
        assert_eq!(map_child_exit_code(Some(5)), MunioExitCode::NotFound);
        assert_eq!(map_child_exit_code(Some(6)), MunioExitCode::Conflict);
        assert_eq!(map_child_exit_code(Some(7)), MunioExitCode::PolicyRefused);
        assert_eq!(
            map_child_exit_code(Some(8)),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(map_child_exit_code(Some(99)), MunioExitCode::GeneralError);
        assert_eq!(map_child_exit_code(None), MunioExitCode::GeneralError);

        let (b1, ex1) = read_bounded_stream(Cursor::new(b"hello"), 5)?;
        assert_eq!(b1, b"hello");
        assert!(!ex1);

        let (b2, ex2) = read_bounded_stream(Cursor::new(b"hello!"), 5)?;
        assert_eq!(b2, b"hello");
        assert!(ex2);
        Ok(())
    }

    #[test]
    fn resolve_and_validate_approver_and_dir_guards_cover_error_branches()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = mk_tmp_dir("guards")?;
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };

        // Unqualified ctx.approver_bin refuses PATH lookup.
        assert_eq!(
            resolve_approver_binary_path(None, Some(Path::new("munio-approve")), &mut io),
            Err(MunioExitCode::PolicyRefused)
        );
        // Qualified ctx.approver_bin succeeds.
        let qualified = dir.join("munio-approve");
        assert_eq!(
            resolve_approver_binary_path(None, Some(&qualified), &mut io),
            Ok(qualified.clone())
        );
        // Default sibling resolution succeeds (returns path next to current_exe).
        let sibling = resolve_approver_binary_path(None, None, &mut io)
            .map_err(|c| format!("expected Ok sibling path, got {c:?}"))?;
        assert!(sibling.ends_with(APPROVER_BINARY_NAME));

        // Directory validation errors: missing, regular file, symlink, valid directory.
        let missing = dir.join("no-such-dir");
        assert_eq!(
            verify_existing_directory_no_symlink(&missing, "floor store", &mut io),
            Err(MunioExitCode::NotFound)
        );
        let file_path = dir.join("not-a-dir");
        fs::write(&file_path, b"x")?;
        assert_eq!(
            verify_existing_directory_no_symlink(&file_path, "floor store", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        #[cfg(unix)]
        {
            let link_path = dir.join("dir-link");
            std::os::unix::fs::symlink(&dir, &link_path)?;
            assert_eq!(
                verify_existing_directory_no_symlink(&link_path, "floor store", &mut io),
                Err(MunioExitCode::PolicyRefused)
            );
        }
        assert_eq!(
            verify_existing_directory_no_symlink(&dir, "floor store", &mut io),
            Ok(())
        );

        // Duplicate --approver-bin, missing value, and default sibling launch (not found).
        let mut ctx = SelfExecutionContext::default();
        let (code, _, err) = run_trust_args(
            &[
                "anchor",
                "--approver-bin",
                "/nonexistent/a",
                "--approver-bin=/nonexistent/b",
            ],
            &mut ctx,
        );
        assert_eq!(code, MunioExitCode::UsageError, "stderr: {err}");

        let (code, _, _) = run_trust_args(&["anchor", "--approver-bin"], &mut ctx);
        assert_eq!(code, MunioExitCode::UsageError);

        let (code, _, _) = run_trust_args(&["anchor", "--", "--version"], &mut ctx);
        assert_eq!(code, MunioExitCode::NotFound);

        // validate_approver_binary: missing, directory, symlink, non-executable file, current_exe.
        assert_eq!(
            validate_approver_binary(&missing, &mut io).err(),
            Some(MunioExitCode::NotFound)
        );
        assert_eq!(
            validate_approver_binary(&dir, &mut io).err(),
            Some(MunioExitCode::PolicyRefused)
        );
        #[cfg(unix)]
        {
            let bin_link = dir.join("approver-link");
            std::os::unix::fs::symlink(&file_path, &bin_link)?;
            assert_eq!(
                validate_approver_binary(&bin_link, &mut io).err(),
                Some(MunioExitCode::PolicyRefused)
            );
            assert_eq!(
                validate_approver_binary(&file_path, &mut io).err(),
                Some(MunioExitCode::PolicyRefused)
            );
        }
        let current_exe = std::env::current_exe()?;
        assert_eq!(
            validate_approver_binary(&current_exe, &mut io).err(),
            Some(MunioExitCode::PolicyRefused)
        );

        // Unknown / missing `self trust` action.
        let (code, _, _) = run_trust_args(&[], &mut ctx);
        assert_eq!(code, MunioExitCode::UsageError);
        let (code, _, _) = run_trust_args(&["bogus"], &mut ctx);
        assert_eq!(code, MunioExitCode::UsageError);

        // anchor_state_token covers all four variants.
        let tenant_id =
            TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab").map_err(|e| e.to_string())?;
        let cp = munio_contracts::ports::FloorCheckpoint {
            tenant_id,
            epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
        };
        let verified_obs = munio_contracts::ports::AssertedAnchorCheckpoint::asserted_verified(cp)?;
        let verified_read = AssertedRestoreAnchorRead::asserted_verified(verified_obs, None);
        assert_eq!(
            anchor_state_token(&verified_read),
            "asserted_fresh_verified"
        );
        assert_eq!(
            anchor_state_token(&AssertedRestoreAnchorRead::stale()),
            "stale"
        );
        assert_eq!(
            anchor_state_token(&AssertedRestoreAnchorRead::missing()),
            "missing"
        );
        assert_eq!(
            anchor_state_token(&AssertedRestoreAnchorRead::unverifiable()),
            "unverifiable"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn restore_check_flag_validation_covers_all_duplicates_and_parse_errors()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = mk_tmp_dir("restore-flags")?;
        let dir_str = dir.to_string_lossy().into_owned();
        let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        let other_tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ac";
        let digest_hex = "a".repeat(128);
        let mut ctx = SelfExecutionContext::default();

        let bad_invocations: &[&[&str]] = &[
            &["restore-check", "--unknown", "x"],
            &["restore-check", "--floor-dir"],
            &[
                "restore-check",
                "--floor-dir",
                &dir_str,
                "--floor-dir",
                &dir_str,
            ],
            &["restore-check", "--tenant", tenant, "--tenant", tenant],
            &["restore-check", "--tenant", "not-a-uuid"],
            &[
                "restore-check",
                "--backup-tenant",
                tenant,
                "--backup-tenant",
                tenant,
            ],
            &["restore-check", "--backup-tenant", "bad-uuid"],
            &[
                "restore-check",
                "--backup-epoch",
                "1",
                "--backup-epoch",
                "2",
            ],
            &["restore-check", "--backup-epoch", "abc"],
            &[
                "restore-check",
                "--backup-digest",
                &digest_hex,
                "--backup-digest",
                &digest_hex,
            ],
            &["restore-check", "--backup-digest", "deadbeef"],
            &[
                "restore-check",
                "--anchor-state",
                "missing",
                "--anchor-state",
                "stale",
            ],
            &["restore-check", "--anchor-state", "bogus"],
            &["restore-check", "--floor-dir", &dir_str],
        ];
        for argv in bad_invocations {
            let (code, _, _) = run_trust_args(argv, &mut ctx);
            assert_eq!(code, MunioExitCode::UsageError, "argv={argv:?}");
        }

        // Combined --anchor-state with injected restore_anchor_read is rejected.
        let injected = AssertedRestoreAnchorRead::stale();
        let mut injected_ctx = SelfExecutionContext {
            restore_anchor_read: Some(&injected),
            ..SelfExecutionContext::default()
        };
        let (code, _, _) = run_trust_args(
            &[
                "restore-check",
                "--floor-dir",
                &dir_str,
                "--tenant",
                tenant,
                "--backup-epoch",
                "1",
                "--backup-digest",
                &digest_hex,
                "--anchor-state=missing",
            ],
            &mut injected_ctx,
        );
        assert_eq!(code, MunioExitCode::UsageError);

        // Missing floor dir returns NotFound.
        let missing = dir.join("missing");
        let missing_str = missing.to_string_lossy().into_owned();
        let (code, _, _) = run_trust_args(
            &[
                "restore-check",
                "--floor-dir",
                &missing_str,
                "--tenant",
                tenant,
                "--backup-epoch",
                "1",
                "--backup-digest",
                &digest_hex,
            ],
            &mut ctx,
        );
        assert_eq!(code, MunioExitCode::NotFound);

        // --backup-tenant mismatch returns PolicyRefused / ValidationError cleanly.
        let (code, _, _) = run_trust_args(
            &[
                "restore-check",
                "--floor-dir",
                &dir_str,
                "--tenant",
                tenant,
                "--backup-tenant",
                other_tenant,
                "--backup-epoch",
                "1",
                "--backup-digest",
                &digest_hex,
            ],
            &mut ctx,
        );
        assert_ne!(code, MunioExitCode::Ok);

        // Backup epoch > MCJ1_MAX_SAFE_INT rejected cleanly.
        let huge = (MCJ1_MAX_SAFE_INT as u64 + 10).to_string();
        let (code, _, _) = run_trust_args(
            &[
                "restore-check",
                "--floor-dir",
                &dir_str,
                "--tenant",
                tenant,
                "--backup-epoch",
                &huge,
                "--backup-digest",
                &digest_hex,
            ],
            &mut ctx,
        );
        assert_eq!(code, MunioExitCode::ValidationError);

        // Stale & unverifiable --anchor-state flags produce deterministic JSON reports.
        for state_flag in ["stale", "unverifiable"] {
            let (code, out, err) = run_trust_args(
                &[
                    "restore-check",
                    "--floor-dir",
                    &dir_str,
                    "--tenant",
                    tenant,
                    "--backup-epoch",
                    "1",
                    "--backup-digest",
                    &digest_hex,
                    "--anchor-state",
                    state_flag,
                ],
                &mut ctx,
            );
            assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
            assert!(
                out.contains(&format!("\"anchor_state\":\"{state_flag}\"")),
                "out: {out}"
            );
        }

        // Write failure on stdout propagates GeneralError cleanly.
        struct FailingWriter;
        impl std::io::Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("simulated broken pipe"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let owned: Vec<String> = [
            "restore-check",
            "--floor-dir",
            dir_str.as_str(),
            "--tenant",
            tenant,
            "--backup-epoch",
            "1",
            "--backup-digest",
            digest_hex.as_str(),
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut failing_out = FailingWriter;
        let mut stderr_buf = Vec::new();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut failing_out,
            stderr: &mut stderr_buf,
        };
        let code = handle_trust(&owned, &mut io, &mut ctx);
        assert_eq!(code, MunioExitCode::GeneralError);

        // On Unix, traversing beneath a regular file returns ENOTDIR (non-NotFound ->
        // GeneralError), covering verify_existing_directory_no_symlink and
        // validate_approver_binary GeneralError arms. On Windows, Win32 ERROR_PATH_NOT_FOUND
        // maps to ErrorKind::NotFound -> NotFound.
        let expected_under_file_code = if cfg!(windows) {
            MunioExitCode::NotFound
        } else {
            MunioExitCode::GeneralError
        };
        let reg_file = dir.join("not-a-dir");
        fs::write(&reg_file, b"x")?;
        let child_under_file = reg_file.join("child");
        let child_s = child_under_file.to_string_lossy().into_owned();
        let (code, _, _) = run_trust_args(
            &[
                "restore-check",
                "--floor-dir",
                &child_s,
                "--tenant",
                tenant,
                "--backup-epoch",
                "1",
                "--backup-digest",
                &digest_hex,
            ],
            &mut ctx,
        );
        assert_eq!(code, expected_under_file_code);
        let (code, _, _) = run_trust_args(&["anchor", "--approver-bin", &child_s], &mut ctx);
        assert_eq!(code, expected_under_file_code);

        // Corrupted floor store directory (wal path is a directory) -> LocalFloorStore::open fails.
        let bad_floor_dir = dir.join("corrupt-floor");
        fs::create_dir_all(bad_floor_dir.join("floors.wal"))?;
        let bad_floor_s = bad_floor_dir.to_string_lossy().into_owned();
        let (code, _, _) = run_trust_args(
            &[
                "restore-check",
                "--floor-dir",
                &bad_floor_s,
                "--tenant",
                tenant,
                "--backup-epoch",
                "1",
                "--backup-digest",
                &digest_hex,
            ],
            &mut ctx,
        );
        assert_eq!(code, MunioExitCode::GeneralError);

        // Backup epoch > i64::MAX -> ValidationError.
        let u64_max_s = u64::MAX.to_string();
        let (code, _, _) = run_trust_args(
            &[
                "restore-check",
                "--floor-dir",
                &dir_str,
                "--tenant",
                tenant,
                "--backup-epoch",
                &u64_max_s,
                "--backup-digest",
                &digest_hex,
            ],
            &mut ctx,
        );
        assert_eq!(code, MunioExitCode::ValidationError);

        // Out-of-process approver output limit enforcement, clean env, timeout, and forwarding on Unix.
        #[cfg(unix)]
        if let Ok(sh_path) = fs::canonicalize("/bin/sh") {
            let sh_s = sh_path.to_string_lossy().into_owned();
            let (code, out, err) = run_trust_args(
                &[
                    "anchor",
                    "--approver-bin",
                    &sh_s,
                    "--",
                    "-c",
                    "printf ok-out; printf ok-err >&2",
                ],
                &mut ctx,
            );
            assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
            assert_eq!(out, "ok-out");
            assert_eq!(err, "ok-err");

            // Pure POSIX shell built-in loop (zero PATH dependency since env is cleared!)
            // emits > 1 MiB (128 KiB * 9 = 1152 KiB) to verify output limit enforcement.
            let (code, _, err) = run_trust_args(
                &[
                    "anchor",
                    "--approver-bin",
                    &sh_s,
                    "--",
                    "-c",
                    "b=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; b=$b$b$b$b$b$b$b$b$b$b$b$b$b$b$b$b; b=$b$b$b$b$b$b$b$b; i=0; while [ $i -lt 135 ]; do printf '%s' \"$b\"; i=$((i+1)); done",
                ],
                &mut ctx,
            );
            assert_eq!(code, MunioExitCode::ValidationError, "stderr: {err}");
            assert!(err.contains("approver_output_limit_exceeded"));

            // Environment isolation: parent process env vars (e.g. HOME, USER, PATH) are stripped.
            let (code, out, err) = run_trust_args(
                &[
                    "anchor",
                    "--approver-bin",
                    &sh_s,
                    "--",
                    "-c",
                    "printf 'HOME=%s|USER=%s|LD_PRELOAD=%s' \"${HOME:-}\" \"${USER:-}\" \"${LD_PRELOAD:-}\"",
                ],
                &mut ctx,
            );
            assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
            assert_eq!(out, "HOME=|USER=|LD_PRELOAD=");

            // Bounded end-to-end execution timeout kills stalled child cleanly.
            let mut short_ctx = SelfExecutionContext {
                approver_timeout: Some(Duration::from_millis(150)),
                ..SelfExecutionContext::default()
            };
            let (code, _, err) = run_trust_args(
                &[
                    "anchor",
                    "--approver-bin",
                    &sh_s,
                    "--",
                    "-c",
                    "while :; do :; done",
                ],
                &mut short_ctx,
            );
            assert_eq!(code, MunioExitCode::GeneralError, "stderr: {err}");
            assert!(
                err.contains("approver_execution_timed_out"),
                "stderr: {err}"
            );

            // Timeout also bounds a child whose background subshell holds stdout open after exit
            // (self-terminates within ~2s so zero background processes linger after the test).
            let sleep_cmd = if Path::new("/bin/sleep").is_file() {
                "(/bin/sleep 2) & exit 0"
            } else if Path::new("/usr/bin/sleep").is_file() {
                "(/usr/bin/sleep 2) & exit 0"
            } else {
                "(i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done) & exit 0"
            };
            let (code, _, err) = run_trust_args(
                &["anchor", "--approver-bin", &sh_s, "--", "-c", sleep_cmd],
                &mut short_ctx,
            );
            assert_eq!(code, MunioExitCode::GeneralError, "stderr: {err}");
            assert!(
                err.contains("approver_execution_timed_out"),
                "stderr: {err}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn trust_helpers_enforce_path_self_exec_and_mcj1_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        // Explicit parent path predicate distinguishes bare names from qualified paths.
        assert!(!has_explicit_parent_path(Path::new("")));
        assert!(!has_explicit_parent_path(Path::new("munio-approve")));
        assert!(has_explicit_parent_path(Path::new("./munio-approve")));
        assert!(has_explicit_parent_path(Path::new("/munio-approve")));
        assert!(has_explicit_parent_path(Path::new("bin/munio-approve")));
        assert!(has_explicit_parent_path(Path::new(".")));
        assert!(has_explicit_parent_path(Path::new("..")));

        // Self-exec guard refuses current executable and accepts distinct files,
        // covering both key-based identity and path/canonical fallback branches.
        let exe = std::env::current_exe()?;
        let exe_meta = fs::metadata(&exe)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                file_identity_key(&exe_meta),
                Some((exe_meta.dev(), exe_meta.ino()))
            );
        }
        assert!(is_same_executable_with_keys(
            Some((1, 2)),
            Some((1, 2)),
            Path::new("a"),
            Path::new("b")
        ));
        assert!(!is_same_executable_with_keys(
            Some((1, 2)),
            Some((9, 2)),
            Path::new("a"),
            Path::new("a")
        ));
        assert!(!is_same_executable_with_keys(
            Some((1, 2)),
            Some((1, 9)),
            Path::new("a"),
            Path::new("a")
        ));
        let missing_same = Path::new("/nonexistent-munio-self-exec-probe");
        assert!(is_same_executable_with_keys(
            None,
            None,
            missing_same,
            missing_same
        ));
        assert!(!is_same_executable_with_keys(
            None,
            None,
            missing_same,
            Path::new("/nonexistent-munio-other-probe")
        ));
        if let (Some(parent), Some(name)) = (exe.parent(), exe.file_name())
            && let Some(parent_name) = parent.file_name()
        {
            let dotdot_exe = parent.join("..").join(parent_name).join(name);
            assert_ne!(dotdot_exe, exe);
            assert!(is_same_executable_with_keys(None, None, &dotdot_exe, &exe));
        }
        assert!(is_same_executable(&exe_meta, &exe));
        let mut ctx = SelfExecutionContext::default();
        let exe_s = exe.to_string_lossy().into_owned();
        let (code, _, err) = run_trust_args(&["anchor", "--approver-bin", &exe_s], &mut ctx);
        assert_eq!(code, MunioExitCode::PolicyRefused);
        assert!(err.contains("approver_binary_self_exec_refused"));

        let dir = mk_tmp_dir("self-exec-other")?;
        let other = dir.join("other-file");
        fs::write(&other, b"not-self")?;
        let other_meta = fs::metadata(&other)?;
        assert!(!is_same_executable(&other_meta, &other));
        assert!(!is_same_executable_with_keys(None, None, &other, &exe));
        let _ = fs::remove_dir_all(&dir);

        // MCJ-1 safe integer epoch boundary check.
        let max_safe = u64::try_from(MCJ1_MAX_SAFE_INT)?;
        assert_eq!(
            validate_mcj1_epoch_pair(max_safe, max_safe),
            Ok((MCJ1_MAX_SAFE_INT, MCJ1_MAX_SAFE_INT))
        );
        assert_eq!(
            validate_mcj1_epoch_pair(max_safe + 1, 0),
            Err("floor epoch exceeds MCJ-1 safe integer range")
        );
        assert_eq!(
            validate_mcj1_epoch_pair(0, max_safe + 1),
            Err("floor epoch exceeds MCJ-1 safe integer range")
        );
        assert_eq!(
            validate_mcj1_epoch_pair(u64::MAX, 0),
            Err("local epoch exceeds MCJ-1 integer range")
        );
        assert_eq!(
            validate_mcj1_epoch_pair(0, u64::MAX),
            Err("backup epoch exceeds MCJ-1 integer range")
        );

        // Pure Unix file & ancestor directory security predicates + ELF magic check.
        assert_eq!(validate_unix_file_security(0, 1000, 0o755), Ok(()));
        assert_eq!(validate_unix_file_security(1000, 1000, 0o700), Ok(()));
        assert_eq!(validate_unix_file_security(1000, 1000, 0o555), Ok(()));
        assert_eq!(
            validate_unix_file_security(1001, 1000, 0o755),
            Err(ApproverFileSecurityError::UntrustedOwner)
        );
        assert_eq!(
            validate_unix_file_security(1000, 1000, 0o757),
            Err(ApproverFileSecurityError::WorldWritable)
        );
        assert_eq!(
            validate_unix_file_security(1000, 1000, 0o775),
            Err(ApproverFileSecurityError::GroupWritable)
        );
        assert_eq!(
            validate_unix_file_security(0, 1000, 0o4755),
            Err(ApproverFileSecurityError::SetidBitsSet)
        );
        assert_eq!(
            validate_unix_file_security(0, 1000, 0o2755),
            Err(ApproverFileSecurityError::SetidBitsSet)
        );
        assert_eq!(
            validate_unix_file_security(1000, 1000, 0o644),
            Err(ApproverFileSecurityError::NotExecutable)
        );

        assert_eq!(validate_unix_dir_security(0, 1000, 0o755, false), Ok(()));
        assert_eq!(validate_unix_dir_security(1000, 1000, 0o700, false), Ok(()));
        assert_eq!(
            validate_unix_dir_security(1001, 1000, 0o755, true),
            Err(ApproverDirSecurityError::UntrustedOwner)
        );
        assert_eq!(
            validate_unix_dir_security(1000, 1000, 0o770, true),
            Err(ApproverDirSecurityError::GroupOrWorldWritable)
        );
        assert_eq!(
            validate_unix_dir_security(0, 1000, 0o1777, false),
            Err(ApproverDirSecurityError::GroupOrWorldWritable)
        );
        assert_eq!(validate_unix_dir_security(0, 1000, 0o1777, true), Ok(()));
        assert_eq!(
            validate_unix_dir_security(1000, 1000, 0o1777, true),
            Err(ApproverDirSecurityError::GroupOrWorldWritable)
        );
        assert_eq!(
            validate_unix_dir_security(0, 1000, 0o0777, true),
            Err(ApproverDirSecurityError::GroupOrWorldWritable)
        );

        assert_eq!(
            ApproverFileSecurityError::UntrustedOwner
                .code_and_detail()
                .0,
            "approver_binary_untrusted_owner"
        );
        assert_eq!(
            ApproverFileSecurityError::WorldWritable.code_and_detail().0,
            "approver_binary_world_writable"
        );
        assert_eq!(
            ApproverFileSecurityError::GroupWritable.code_and_detail().0,
            "approver_binary_group_writable"
        );
        assert_eq!(
            ApproverFileSecurityError::SetidBitsSet.code_and_detail().0,
            "approver_binary_setid_refused"
        );
        assert_eq!(
            ApproverFileSecurityError::NotExecutable.code_and_detail().0,
            "approver_binary_not_executable"
        );
        assert_eq!(
            ApproverDirSecurityError::UntrustedOwner.code_and_detail().0,
            "approver_ancestor_dir_untrusted"
        );
        assert_eq!(
            ApproverDirSecurityError::GroupOrWorldWritable
                .code_and_detail()
                .0,
            "approver_ancestor_dir_writable"
        );

        assert!(is_elf_magic(b"\x7fELF"));
        assert!(is_elf_magic(b"\x7fELF\x02"));
        assert!(!is_elf_magic(b"\x7fEL"));
        assert!(!is_elf_magic(b"#!/bin/sh"));

        #[cfg(unix)]
        {
            // Missing parent directory, root path without filename, and stdout/stderr write
            // failure paths are handled deterministically.
            let dir = mk_tmp_dir("approver-edge")?;
            let missing_parent = dir.join("no-such-parent").join("bin");
            let missing_s = missing_parent.to_string_lossy().into_owned();
            let (code, _, err) =
                run_trust_args(&["anchor", "--approver-bin", &missing_s], &mut ctx);
            assert_eq!(code, MunioExitCode::NotFound, "stderr: {err}");
            assert!(err.contains("approver_binary_not_found"));

            let (code, _, err) = run_trust_args(&["anchor", "--approver-bin", "/"], &mut ctx);
            assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
            assert!(err.contains("approver_binary_not_regular_file"));

            let (code, _, err) =
                run_trust_args(&["anchor", "--approver-bin", "munio-approve"], &mut ctx);
            assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
            assert!(err.contains("approver_binary_path_unqualified"));

            {
                let mut stdin: &[u8] = b"";
                let mut out_buf = Vec::new();
                let mut err_buf = Vec::new();
                let mut direct_io = CliIo {
                    stdin: &mut stdin,
                    stdout: &mut out_buf,
                    stderr: &mut err_buf,
                };
                let direct_err =
                    validate_approver_binary(Path::new("munio-approve"), &mut direct_io).err();
                assert_eq!(direct_err, Some(MunioExitCode::PolicyRefused));
                assert!(
                    String::from_utf8_lossy(&err_buf).contains("approver_binary_path_unqualified")
                );
            }

            let not_a_dir = dir.join("not-a-dir");
            fs::write(&not_a_dir, b"file")?;
            let child_under_file = not_a_dir.join("bin");
            let child_s = child_under_file.to_string_lossy().into_owned();
            let (code, _, err) = run_trust_args(&["anchor", "--approver-bin", &child_s], &mut ctx);
            assert_eq!(code, MunioExitCode::GeneralError, "stderr: {err}");
            assert!(err.contains("failed to inspect approver parent directory"));

            let subdir = dir.join("dir-target");
            fs::create_dir(&subdir)?;
            let subdir_s = subdir.to_string_lossy().into_owned();
            let (code, _, err) = run_trust_args(&["anchor", "--approver-bin", &subdir_s], &mut ctx);
            assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
            assert!(err.contains("approver_binary_not_regular_file"));

            {
                use std::io::Write as _;
                use std::os::unix::fs::OpenOptionsExt as _;
                let bad_exec = dir.join("bad-exec");
                let mut f = fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o700)
                    .open(&bad_exec)?;
                f.write_all(b"#!/no-such-munio-interpreter-7c8d9e\n")?;
                drop(f);
                let bad_exec_s = bad_exec.to_string_lossy().into_owned();
                let (code, _, err) =
                    run_trust_args(&["anchor", "--approver-bin", &bad_exec_s], &mut ctx);
                assert_eq!(code, MunioExitCode::GeneralError, "stderr: {err}");
                assert!(
                    err.contains("failed to launch approver binary"),
                    "stderr: {err}"
                );
            }

            if Path::new("/bin/sh").exists() {
                use std::io::Write as _;
                use std::os::unix::fs::OpenOptionsExt as _;

                struct AlwaysFailWriter;
                impl io::Write for AlwaysFailWriter {
                    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                        Err(io::Error::new(io::ErrorKind::BrokenPipe, "forced failure"))
                    }
                    fn flush(&mut self) -> io::Result<()> {
                        Ok(())
                    }
                }

                let emit_out = dir.join("emit-out");
                let mut f_out = fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o700)
                    .open(&emit_out)?;
                f_out.write_all(b"#!/bin/sh\nprintf out\n")?;
                drop(f_out);
                let emit_out_s = emit_out.to_string_lossy().into_owned();

                let args: Vec<String> =
                    vec!["anchor".to_owned(), "--approver-bin".to_owned(), emit_out_s];
                let mut fail_out = AlwaysFailWriter;
                let mut err_buf = Vec::new();
                let mut stdin: &[u8] = b"";
                let mut io = CliIo {
                    stdin: &mut stdin,
                    stdout: &mut fail_out,
                    stderr: &mut err_buf,
                };
                assert_eq!(
                    handle_trust(&args, &mut io, &mut ctx),
                    MunioExitCode::GeneralError
                );

                let emit_err = dir.join("emit-err");
                let mut f_err = fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o700)
                    .open(&emit_err)?;
                f_err.write_all(b"#!/bin/sh\nprintf err >&2\n")?;
                drop(f_err);
                let emit_err_s = emit_err.to_string_lossy().into_owned();

                let args_err: Vec<String> =
                    vec!["anchor".to_owned(), "--approver-bin".to_owned(), emit_err_s];
                let mut out_buf = Vec::new();
                let mut fail_err = AlwaysFailWriter;
                let mut stdin2: &[u8] = b"";
                let mut io2 = CliIo {
                    stdin: &mut stdin2,
                    stdout: &mut out_buf,
                    stderr: &mut fail_err,
                };
                assert_eq!(
                    handle_trust(&args_err, &mut io2, &mut ctx),
                    MunioExitCode::GeneralError
                );
            }
            let _ = fs::remove_dir_all(&dir);
        }

        Ok(())
    }
}

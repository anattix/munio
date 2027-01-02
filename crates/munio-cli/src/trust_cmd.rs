//! `munio self trust` command handlers (`anchor` out-of-process launcher and `restore-check`
//! fail-closed epoch-fenced restore admission).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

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

fn validate_approver_binary(path: &Path, io: &mut CliIo<'_>) -> Result<(), MunioExitCode> {
    let safe_path = format_escaped_bounded(&path.to_string_lossy(), 128);
    let meta = match fs::symlink_metadata(path) {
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

    if meta.file_type().is_symlink() {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_symlink_refused]: approver binary `{safe_path}` must not be a symlink"
        );
        return Err(MunioExitCode::PolicyRefused);
    }
    if !meta.is_file() {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_not_regular_file]: approver binary `{safe_path}` must be a regular file"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = meta.permissions().mode();
        if (mode & 0o002) != 0 {
            let _ = writeln!(
                io.stderr,
                "error [approver_binary_world_writable]: approver binary `{safe_path}` must not be world-writable"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        if (mode & 0o111) == 0 {
            let _ = writeln!(
                io.stderr,
                "error [approver_binary_not_executable]: approver binary `{safe_path}` is not executable"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
    }

    if is_same_executable(&meta, path) {
        let _ = writeln!(
            io.stderr,
            "error [approver_binary_self_exec_refused]: approver binary `{safe_path}` resolves to the current `munio` executable"
        );
        return Err(MunioExitCode::PolicyRefused);
    }
    Ok(())
}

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
    if let Err(code) = validate_approver_binary(&approver_path, io) {
        return code;
    }

    let mut child = match Command::new(&approver_path)
        .args(&forwarded)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            let safe_path = format_escaped_bounded(&approver_path.to_string_lossy(), 128);
            let _ = writeln!(
                io.stderr,
                "error: failed to launch approver binary `{safe_path}`: {err}"
            );
            return MunioExitCode::GeneralError;
        }
    };

    let Some(child_stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        let _ = writeln!(io.stderr, "error: approver process stdout pipe unavailable");
        return MunioExitCode::GeneralError;
    };
    let Some(child_stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        let _ = writeln!(io.stderr, "error: approver process stderr pipe unavailable");
        return MunioExitCode::GeneralError;
    };

    let (stdout_res, stderr_res) = std::thread::scope(|scope| {
        let out_handle =
            scope.spawn(move || read_bounded_stream(child_stdout, MAX_APPROVER_OUTPUT_BYTES));
        let err_res = read_bounded_stream(child_stderr, MAX_APPROVER_OUTPUT_BYTES);
        let out_res = match out_handle.join() {
            Ok(res) => res,
            Err(_) => Err(io::Error::other("approver stdout reader thread panicked")),
        };
        (out_res, err_res)
    });

    let exit_status = match child.wait() {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed waiting for approver process: {err}"
            );
            return MunioExitCode::GeneralError;
        }
    };

    let (out_bytes, out_exceeded) = match stdout_res {
        Ok(pair) => pair,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: failed reading approver stdout: {err}");
            return MunioExitCode::GeneralError;
        }
    };
    let (err_bytes, err_exceeded) = match stderr_res {
        Ok(pair) => pair,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: failed reading approver stderr: {err}");
            return MunioExitCode::GeneralError;
        }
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
        let _ = writeln!(io.stderr, "error: failed writing approver stdout: {err}");
        return MunioExitCode::GeneralError;
    }
    if !err_bytes.is_empty()
        && let Err(err) = io.stderr.write_all(&err_bytes)
    {
        let _ = writeln!(io.stderr, "error: failed writing approver stderr: {err}");
        return MunioExitCode::GeneralError;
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
        let seq = TRUST_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "munio-cli-trust-{tag}-{}-{seq}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&dir)?;
        Ok(dir)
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
            validate_approver_binary(&missing, &mut io),
            Err(MunioExitCode::NotFound)
        );
        assert_eq!(
            validate_approver_binary(&dir, &mut io),
            Err(MunioExitCode::PolicyRefused)
        );
        #[cfg(unix)]
        {
            let bin_link = dir.join("approver-link");
            std::os::unix::fs::symlink(&file_path, &bin_link)?;
            assert_eq!(
                validate_approver_binary(&bin_link, &mut io),
                Err(MunioExitCode::PolicyRefused)
            );
            assert_eq!(
                validate_approver_binary(&file_path, &mut io),
                Err(MunioExitCode::PolicyRefused)
            );
        }
        let current_exe = std::env::current_exe()?;
        assert_eq!(
            validate_approver_binary(&current_exe, &mut io),
            Err(MunioExitCode::PolicyRefused)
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

        // Out-of-process approver output limit enforcement & stdout/stderr forwarding on Unix.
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
            assert_eq!(code, MunioExitCode::Ok);
            assert_eq!(out, "ok-out");
            assert_eq!(err, "ok-err");

            let (code, _, err) = run_trust_args(
                &[
                    "anchor",
                    "--approver-bin",
                    &sh_s,
                    "--",
                    "-c",
                    "dd if=/dev/zero bs=1024 count=1025 2>/dev/null",
                ],
                &mut ctx,
            );
            assert_eq!(code, MunioExitCode::ValidationError);
            assert!(err.contains("approver_output_limit_exceeded"));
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

        Ok(())
    }
}

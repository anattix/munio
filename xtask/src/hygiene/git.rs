//! Git range, DCO, patch, historical blob, identity, and repository tree hygiene scanners.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[cfg(unix)]
use crate::supervisor::{ProcessGroupState, ProcessState};

use super::budget::{
    MAX_HYGIENE_AGGREGATE_BYTES, MAX_HYGIENE_FILE_BYTES, read_bounded, read_file_bounded,
};
use super::matching::{
    TreeScanCache, validate_text_neutrality_with_policy,
    validate_text_neutrality_with_policy_cached,
};
use super::policy::TextHygienePolicy;

/// Maximum stderr bytes collected from a single bounded Git subprocess (1 MiB).
pub(super) const MAX_GIT_STDERR_BYTES: usize = 1024 * 1024;

/// Default wall-clock timeout for a single bounded Git subprocess.
pub(super) const DEFAULT_GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) fn parse_dco_signoff_line<'a>(
    line: &'a str,
    author: &str,
    committer: &str,
) -> Option<(&'a str, &'a str)> {
    let rest = line.strip_prefix("Signed-off-by: ")?;
    let (name_part, email_part) = rest.rsplit_once(" <")?;
    let email = email_part.strip_suffix('>')?;
    let name = name_part.trim();
    if !name.is_empty()
        && !email.is_empty()
        && !email.chars().any(char::is_whitespace)
        && email.contains('@')
        && (email.eq_ignore_ascii_case(author) || email.eq_ignore_ascii_case(committer))
    {
        Some((name, email))
    } else {
        None
    }
}

pub(super) fn is_matching_dco_signoff_line(line: &str, author: &str, committer: &str) -> bool {
    parse_dco_signoff_line(line, author, committer).is_some()
}

/// Validate that the final trailer paragraph of a commit message contains a well-formed
/// DCO `Signed-off-by:` trailer whose email matches `author_email` or `committer_email`.
pub(crate) fn has_valid_dco_signoff(
    message: &str,
    author_email: &str,
    committer_email: &str,
) -> bool {
    let lines: Vec<&str> = message.lines().map(|l| l.trim_end_matches('\r')).collect();
    let Some(last_non_empty) = lines.iter().rposition(|l| !l.trim().is_empty()) else {
        return false;
    };
    let author = author_email.trim();
    let committer = committer_email.trim();
    lines[..=last_non_empty]
        .iter()
        .rev()
        .take_while(|l| !l.trim().is_empty())
        .any(|line| is_matching_dco_signoff_line(line, author, committer))
}

/// Split a commit body into prose lines (subject to full neutrality checks) and matching
/// final-paragraph DCO `Signed-off-by:` trailer lines (subject to full neutrality checks).
pub(super) fn split_dco_trailer_lines<'a>(
    message: &'a str,
    author_email: &str,
    committer_email: &str,
) -> (String, Vec<&'a str>) {
    let lines: Vec<&str> = message.lines().map(|l| l.trim_end_matches('\r')).collect();
    let Some(last_non_empty) = lines.iter().rposition(|l| !l.trim().is_empty()) else {
        return (String::new(), Vec::new());
    };
    let trailer_start = lines[..=last_non_empty]
        .iter()
        .rposition(|l| l.trim().is_empty())
        .unwrap_or(0);
    let author = author_email.trim();
    let committer = committer_email.trim();
    let mut prose = String::with_capacity(message.len());
    let mut dco_lines = Vec::new();
    for (idx, &line) in lines.iter().enumerate() {
        if idx >= trailer_start && is_matching_dco_signoff_line(line, author, committer) {
            dco_lines.push(line);
        } else {
            prose.push_str(line);
            prose.push('\n');
        }
    }
    (prose, dco_lines)
}

/// Validate `base..head` revision-range syntax before passing anything to `git`.
pub(crate) fn validate_git_range_syntax(range: &str) -> Result<(&str, &str), String> {
    if range.is_empty()
        || range.chars().any(char::is_whitespace)
        || range.contains('\0')
        || range.starts_with('-')
    {
        return Err("invalid-git-range".to_owned());
    }
    let Some((base, head)) = range.split_once("..") else {
        return Err("invalid-git-range".to_owned());
    };
    if base.is_empty()
        || head.is_empty()
        || base.starts_with('-')
        || head.starts_with('-')
        || head.contains("..")
    {
        return Err("invalid-git-range".to_owned());
    }
    Ok((base, head))
}

pub(super) fn is_valid_identity_email(email: &str) -> bool {
    if email.is_empty() || email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@') && domain.contains('.')
}

/// Validate NUL-delimited `git log --format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x00` records
/// for identity/message hygiene and optional DCO sign-off.
pub(crate) fn validate_git_log_records(
    raw: &str,
    policy: &TextHygienePolicy,
    require_dco: bool,
) -> Result<(), String> {
    let mut record_count = 0usize;
    for chunk in raw.split('\0') {
        let record = chunk.trim_start_matches('\n');
        if record.is_empty() {
            continue;
        }
        record_count += 1;
        let mut fields = record.splitn(5, '\x1f');
        let (
            Some(author_name),
            Some(author_email),
            Some(committer_name),
            Some(committer_email),
            Some(body),
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            return Err("malformed-git-log-record".to_owned());
        };
        if author_name.trim().is_empty()
            || committer_name.trim().is_empty()
            || author_name.chars().any(char::is_control)
            || committer_name.chars().any(char::is_control)
            || !is_valid_identity_email(author_email)
            || !is_valid_identity_email(committer_email)
            || body.contains('\x1f')
        {
            return Err("malformed-git-log-record".to_owned());
        }
        for identity_field in [author_name, author_email, committer_name, committer_email] {
            validate_text_neutrality_with_policy(identity_field, policy)?;
        }
        let (prose_body, dco_lines) = split_dco_trailer_lines(body, author_email, committer_email);
        for dco_line in dco_lines {
            if let Some((dco_name, dco_email)) =
                parse_dco_signoff_line(dco_line, author_email.trim(), committer_email.trim())
            {
                validate_text_neutrality_with_policy(dco_name, policy)?;
                validate_text_neutrality_with_policy(dco_email, policy)?;
            }
        }
        validate_text_neutrality_with_policy(&prose_body, policy)?;
        if require_dco && !has_valid_dco_signoff(body, author_email, committer_email) {
            return Err("missing-dco-signoff".to_owned());
        }
    }
    if record_count == 0 {
        return Err("empty-git-commit-range".to_owned());
    }
    Ok(())
}

/// Initial poll slice used while waiting on detached bounded pipe readers and process exit.
pub(super) const GIT_POLL_INITIAL_INTERVAL: Duration = Duration::from_millis(15);

/// Maximum poll slice reached under exponential backoff while waiting on long-running commands.
pub(super) const GIT_POLL_MAX_INTERVAL: Duration = Duration::from_millis(250);

/// Maximum number of unique blob OIDs queried per `git cat-file --batch` invocation.
pub(super) const MAX_CAT_FILE_BATCH_OIDS: usize = 512;

/// Upper-bound per-record framing bytes (`<oid> <type> <size>\n` + trailing `\n`) for a
/// `git cat-file --batch` response.
const MAX_CAT_FILE_BATCH_HEADER_BYTES: usize = 128;

pub(super) fn next_git_poll_interval(current: Duration) -> Duration {
    current.saturating_mul(2).min(GIT_POLL_MAX_INTERVAL)
}

/// Strip a Windows extended-length verbatim prefix (`\\?\UNC\...` or `\\?\...`) so paths
/// passed to `GIT_CEILING_DIRECTORIES` match Git for Windows' normalized working directory.
pub(super) fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    if let Some(raw) = path.to_str() {
        if let Some(unc_rest) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc_rest}"));
        }
        if let Some(local_rest) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(local_rest);
        }
    }
    path.to_path_buf()
}

fn is_forbidden_git_ceiling_unit(unit: u16, sep: u8) -> bool {
    unit == u16::from(sep) || unit == 0
}

/// Validate that `ceiling` can be represented unambiguously as a single `GIT_CEILING_DIRECTORIES`
/// list entry for the target platform (`:`-delimited on Unix, `;`-delimited on Windows, with
/// Windows extended-length verbatim prefixes stripped).
///
/// Git splits `GIT_CEILING_DIRECTORIES` on the platform path-list separator without unquoting
/// Windows `"`-quoted entries, so any ceiling containing the separator (or NUL / empty) cannot be
/// faithfully represented and must fail closed before spawning Git.
pub(super) fn validate_git_ceiling_entry(
    ceiling: &Path,
    is_windows: bool,
) -> Result<PathBuf, String> {
    let cleaned = strip_windows_verbatim_prefix(ceiling);
    let raw = cleaned.as_os_str();
    if raw.is_empty() {
        return Err("unrepresentable-git-ceiling".to_owned());
    }
    let sep = if is_windows { b';' } else { b':' };
    #[cfg(unix)]
    let has_forbidden = {
        use std::os::unix::ffi::OsStrExt as _;
        raw.as_bytes()
            .iter()
            .any(|&b| is_forbidden_git_ceiling_unit(u16::from(b), sep))
    };
    #[cfg(windows)]
    let has_forbidden = {
        use std::os::windows::ffi::OsStrExt as _;
        raw.encode_wide()
            .any(|u| is_forbidden_git_ceiling_unit(u, sep))
    };
    #[cfg(not(any(unix, windows)))]
    let has_forbidden = raw
        .to_string_lossy()
        .bytes()
        .any(|b| is_forbidden_git_ceiling_unit(u16::from(b), sep));
    if has_forbidden {
        return Err("unrepresentable-git-ceiling".to_owned());
    }
    Ok(cleaned)
}

/// Resolve and validate the parent directory of `repo_root` (preferring canonical form so
/// symlinked temporary directories match Git's `getcwd()`) for `GIT_CEILING_DIRECTORIES`,
/// preventing Git from walking upward into an enclosing ancestor repository.
///
/// Returns `Ok(None)` only when `repo_root` resolves to a filesystem root with no parent
/// directory, and fails closed with `Err("unrepresentable-git-ceiling")` whenever `repo_root`
/// cannot be resolved or its parent path cannot be serialized as one Git list entry.
pub(super) fn git_ceiling_directory(repo_root: &Path) -> Result<Option<PathBuf>, String> {
    let resolved = fs::canonicalize(repo_root)
        .or_else(|_| std::path::absolute(repo_root))
        .map_err(|_| "unrepresentable-git-ceiling".to_owned())?;
    match resolved.parent() {
        Some(parent) => validate_git_ceiling_entry(parent, cfg!(windows)).map(Some),
        None => Ok(None),
    }
}

/// Build a hardened `git` subprocess command bound to `repo_root` without inheriting ambient
/// `GIT_*` environment overrides, disabling lazy object fetching and remote transports, enforcing
/// a validated `GIT_CEILING_DIRECTORIES` boundary, and suppressing hooks, color, and signatures.
pub(super) fn git_command(repo_root: &Path) -> Result<Command, String> {
    git_command_with_bin("git", repo_root)
}

pub(super) fn git_command_with_bin(git_bin: &str, repo_root: &Path) -> Result<Command, String> {
    let ceiling = git_ceiling_directory(repo_root)?;
    let mut cmd = Command::new(git_bin);
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            cmd.env_remove(key);
        }
    }
    cmd.env("LC_ALL", "C")
        .env("LANG", "C")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "");
    if let Some(ceiling) = ceiling {
        cmd.env("GIT_CEILING_DIRECTORIES", ceiling);
    }
    cmd.arg("-C").arg(repo_root).args([
        "--no-replace-objects",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "log.showSignature=false",
        "-c",
        "color.ui=never",
    ]);
    Ok(cmd)
}

fn is_git_object_read_diagnostic(lower: &str, prefix: &str) -> bool {
    for (idx, _) in lower.match_indices(prefix) {
        let rest = &lower[idx + prefix.len()..];
        let Some(first_token) = rest.split_whitespace().next() else {
            continue;
        };
        let token = first_token
            .trim_matches(|ch: char| matches!(ch, '\'' | '"' | '(' | ')' | ':' | ',' | '.'));
        if matches!(token, "object" | "blob" | "tree" | "commit" | "tag")
            || ((7..=64).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return true;
        }
    }
    false
}

/// Classify a non-zero Git subprocess stderr payload into a clear fail-closed reason code,
/// surfacing unbound directories and missing repository objects explicitly before falling back.
pub(super) fn classify_git_command_failure(stderr: &[u8], fallback: &str) -> String {
    let lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if lower.contains("not a git repository") {
        return "git-repository-not-found".to_owned();
    }
    if is_git_object_read_diagnostic(&lower, "unable to read ")
        || is_git_object_read_diagnostic(&lower, "could not read ")
        || (lower.contains("cat-file") && lower.contains(": bad file"))
        || lower.contains("bad object")
        || lower.contains("lazy fetch")
        || lower.contains("missing blob object")
        || lower.contains("missing tree object")
        || lower.contains("missing commit object")
        || lower.contains("missing tag object")
        || lower.contains("missing object")
        || lower.contains("missing promisor object")
    {
        return "missing-git-object".to_owned();
    }
    fallback.to_owned()
}

/// Captured exit status and bounded stdout/stderr buffers from a Git subprocess.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct BoundedCommandOutput {
    pub(super) success: bool,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
}

struct PipeReadState {
    stdout: Option<Result<Vec<u8>, String>>,
    stderr: Option<Result<Vec<u8>, String>>,
}

pub(super) fn format_teardown_error(base: String, teardown_res: Result<(), String>) -> String {
    match teardown_res {
        Ok(()) => base,
        Err(teardown_err) => format!("{base}; teardown: {teardown_err}"),
    }
}

type PipeReaderTask = Box<dyn FnOnce() + Send + 'static>;

pub(super) struct GitRunnerOps<'a> {
    pub(super) poll_initial: Duration,
    pub(super) spawn_reader: &'a mut dyn FnMut(PipeReaderTask) -> std::io::Result<()>,
    #[cfg(unix)]
    pub(super) probe_state: &'a mut dyn FnMut(u32) -> Result<ProcessState, String>,
    #[cfg(unix)]
    pub(super) probe_group_state: &'a mut dyn FnMut(u32) -> Result<ProcessGroupState, String>,
    #[cfg(unix)]
    pub(super) cleanup_exited_group: &'a mut dyn FnMut(u32) -> Result<(), String>,
    pub(super) terminate_group: &'a mut dyn FnMut(u32) -> Result<(), String>,
}

pub(super) fn spawn_detached_thread(task: PipeReaderTask) -> std::io::Result<()> {
    std::thread::Builder::new().spawn(task).map(|_| ())
}

/// Tear down the spawned Git child.
///
/// On Unix, `terminate_group` targets the child's dedicated process group (`setpgid(0, 0)`)
/// before killing and reaping the direct child (descendants that call `setsid()`/`setpgid()`
/// escape the process-group boundary). On Windows/non-Unix targets, no Job Object is used and
/// teardown attempts to kill and wait for only the direct child.
fn teardown_git_child(
    child: &mut Child,
    terminate_group: &mut dyn FnMut(u32) -> Result<(), String>,
) -> Result<(), String> {
    let pg_res = terminate_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
    pg_res
}

pub(super) struct GitChildGuard<'a> {
    child: Child,
    terminate_group: &'a mut dyn FnMut(u32) -> Result<(), String>,
    armed: bool,
}

impl<'a> GitChildGuard<'a> {
    pub(super) fn new(
        child: Child,
        terminate_group: &'a mut dyn FnMut(u32) -> Result<(), String>,
    ) -> Self {
        Self {
            child,
            terminate_group,
            armed: true,
        }
    }

    fn take_stdin(&mut self) -> Option<std::process::ChildStdin> {
        self.child.stdin.take()
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.stdout.take()
    }

    fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.stderr.take()
    }

    fn teardown_in_place(&mut self) -> Result<(), String> {
        if !self.armed {
            return Ok(());
        }
        self.armed = false;
        teardown_git_child(&mut self.child, self.terminate_group)
    }

    pub(super) fn teardown(mut self) -> Result<(), String> {
        self.teardown_in_place()
    }

    #[cfg(unix)]
    pub(super) fn wait_with(
        mut self,
        wait_fn: impl FnOnce(&mut Child) -> std::io::Result<std::process::ExitStatus>,
    ) -> Result<std::process::ExitStatus, String> {
        match wait_fn(&mut self.child) {
            Ok(status) => {
                self.armed = false;
                Ok(status)
            }
            Err(err) => {
                let teardown_res = self.teardown_in_place();
                Err(format_teardown_error(
                    format!("io-error: {err}"),
                    teardown_res,
                ))
            }
        }
    }

    #[cfg(unix)]
    pub(super) fn wait(self) -> Result<std::process::ExitStatus, String> {
        self.wait_with(Child::wait)
    }
}

impl Drop for GitChildGuard<'_> {
    fn drop(&mut self) {
        let _ = self.teardown_in_place();
    }
}

fn spawn_stdin_writer(
    mut pipe: std::process::ChildStdin,
    input: Vec<u8>,
    spawn_reader: &mut dyn FnMut(PipeReaderTask) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write as _;

    spawn_reader(Box::new(move || {
        let _ = pipe.write_all(&input);
    }))
}

fn spawn_pipe_reader<R>(
    pipe: R,
    max_bytes: usize,
    pipes: Arc<(Mutex<PipeReadState>, Condvar)>,
    is_stdout: bool,
    spawn_reader: &mut dyn FnMut(PipeReaderTask) -> std::io::Result<()>,
) -> std::io::Result<()>
where
    R: std::io::Read + Send + 'static,
{
    spawn_reader(Box::new(move || {
        let res = read_bounded(pipe, max_bytes);
        let (lock, cvar) = &*pipes;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if is_stdout {
            guard.stdout = Some(res);
        } else {
            guard.stderr = Some(res);
        }
        cvar.notify_all();
    }))
}

/// Spawn `cmd` with null stdin and detached bounded stdout/stderr readers.
///
/// On Unix, the command runs in its own process group (`setpgid(0, 0)`) and overflow, timeout,
/// reader-start failure, probe/cleanup failure, or direct-child exit tears down members of that
/// process group before reaping the leader (descendants calling `setsid()`/`setpgid()` escape
/// the process-group boundary). On Windows/non-Unix targets, no Job Object is used and teardown
/// kills and waits for only the direct child; surviving descendants holding stdout or stderr
/// can keep a detached reader blocked until the pipe closes or the descendant exits.
pub(super) fn run_git_command_bounded(
    cmd: &mut Command,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<BoundedCommandOutput, String> {
    run_git_command_bounded_with_timeout(
        cmd,
        max_stdout_bytes,
        max_stderr_bytes,
        DEFAULT_GIT_COMMAND_TIMEOUT,
    )
}

pub(super) fn run_git_command_bounded_with_timeout(
    cmd: &mut Command,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    timeout: Duration,
) -> Result<BoundedCommandOutput, String> {
    run_git_command_bounded_with_input_and_timeout(
        cmd,
        None,
        max_stdout_bytes,
        max_stderr_bytes,
        timeout,
    )
}

pub(super) fn run_git_command_bounded_with_input(
    cmd: &mut Command,
    stdin_bytes: Vec<u8>,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<BoundedCommandOutput, String> {
    run_git_command_bounded_with_input_and_timeout(
        cmd,
        Some(stdin_bytes),
        max_stdout_bytes,
        max_stderr_bytes,
        DEFAULT_GIT_COMMAND_TIMEOUT,
    )
}

fn run_git_command_bounded_with_input_and_timeout(
    cmd: &mut Command,
    stdin_bytes: Option<Vec<u8>>,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    timeout: Duration,
) -> Result<BoundedCommandOutput, String> {
    let mut spawn_reader = spawn_detached_thread;
    #[cfg(unix)]
    let mut probe_state = crate::quality::probe_process_state;
    #[cfg(unix)]
    let mut probe_group_state = crate::quality::probe_process_group_state;
    #[cfg(unix)]
    let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
    #[cfg(unix)]
    let mut terminate_group = crate::quality::terminate_process_group;
    #[cfg(not(unix))]
    let mut terminate_group = |_pid: u32| Ok(());
    let mut ops = GitRunnerOps {
        poll_initial: GIT_POLL_INITIAL_INTERVAL,
        spawn_reader: &mut spawn_reader,
        #[cfg(unix)]
        probe_state: &mut probe_state,
        #[cfg(unix)]
        probe_group_state: &mut probe_group_state,
        #[cfg(unix)]
        cleanup_exited_group: &mut cleanup_exited_group,
        terminate_group: &mut terminate_group,
    };
    run_git_command_bounded_with_input_and_ops(
        cmd,
        stdin_bytes,
        max_stdout_bytes,
        max_stderr_bytes,
        timeout,
        &mut ops,
    )
}

#[cfg(test)]
pub(super) fn run_git_command_bounded_with_ops(
    cmd: &mut Command,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    timeout: Duration,
    ops: &mut GitRunnerOps<'_>,
) -> Result<BoundedCommandOutput, String> {
    run_git_command_bounded_with_input_and_ops(
        cmd,
        None,
        max_stdout_bytes,
        max_stderr_bytes,
        timeout,
        ops,
    )
}

pub(super) fn run_git_command_bounded_with_input_and_ops(
    cmd: &mut Command,
    stdin_bytes: Option<Vec<u8>>,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    timeout: Duration,
    ops: &mut GitRunnerOps<'_>,
) -> Result<BoundedCommandOutput, String> {
    let deadline = Instant::now() + timeout;
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let child = cmd.spawn().map_err(|e| format!("io-error: {e}"))?;
    #[cfg(unix)]
    let child_pid = child.id();
    let mut child_guard = GitChildGuard::new(child, ops.terminate_group);
    if let Some(input) = stdin_bytes {
        let Some(stdin_pipe) = child_guard.take_stdin() else {
            let teardown_res = child_guard.teardown();
            return Err(format_teardown_error(
                "io-error: missing-child-stdin".to_owned(),
                teardown_res,
            ));
        };
        if let Err(err) = spawn_stdin_writer(stdin_pipe, input, ops.spawn_reader) {
            let teardown_res = child_guard.teardown();
            return Err(format_teardown_error(
                format!("io-error: pipe-writer-spawn-failed: {err}"),
                teardown_res,
            ));
        }
    }
    let Some(stdout_pipe) = child_guard.take_stdout() else {
        let teardown_res = child_guard.teardown();
        return Err(format_teardown_error(
            "io-error: missing-child-stdout".to_owned(),
            teardown_res,
        ));
    };
    let Some(stderr_pipe) = child_guard.take_stderr() else {
        let teardown_res = child_guard.teardown();
        return Err(format_teardown_error(
            "io-error: missing-child-stderr".to_owned(),
            teardown_res,
        ));
    };

    let pipes = Arc::new((
        Mutex::new(PipeReadState {
            stdout: None,
            stderr: None,
        }),
        Condvar::new(),
    ));
    if let Err(err) = spawn_pipe_reader(
        stdout_pipe,
        max_stdout_bytes,
        Arc::clone(&pipes),
        true,
        ops.spawn_reader,
    ) {
        let teardown_res = child_guard.teardown();
        return Err(format_teardown_error(
            format!("io-error: pipe-reader-spawn-failed: {err}"),
            teardown_res,
        ));
    }
    if let Err(err) = spawn_pipe_reader(
        stderr_pipe,
        max_stderr_bytes,
        Arc::clone(&pipes),
        false,
        ops.spawn_reader,
    ) {
        let teardown_res = child_guard.teardown();
        return Err(format_teardown_error(
            format!("io-error: pipe-reader-spawn-failed: {err}"),
            teardown_res,
        ));
    }

    #[cfg(unix)]
    let mut group_terminated = false;
    let mut poll_interval = ops.poll_initial;

    let (stdout, stderr) = loop {
        let (lock, cvar) = &*pipes;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match (guard.stdout.take(), guard.stderr.take()) {
            (Some(Err(err)), _) | (Some(Ok(_)) | None, Some(Err(err))) => {
                drop(guard);
                let teardown_res = child_guard.teardown();
                return Err(format_teardown_error(err, teardown_res));
            }
            (Some(Ok(stdout)), Some(Ok(stderr))) => {
                break (stdout, stderr);
            }
            (stdout_opt @ Some(Ok(_)), stderr_opt @ None)
            | (stdout_opt @ None, stderr_opt @ Some(Ok(_)))
            | (stdout_opt @ None, stderr_opt @ None) => {
                guard.stdout = stdout_opt;
                guard.stderr = stderr_opt;
            }
        }
        let now = Instant::now();
        if now >= deadline {
            drop(guard);
            let teardown_res = child_guard.teardown();
            return Err(format_teardown_error(
                "git-command-timed-out".to_owned(),
                teardown_res,
            ));
        }
        let wait_for = deadline.saturating_duration_since(now).min(poll_interval);
        let (guard, wait_res) = cvar
            .wait_timeout(guard, wait_for)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(guard);

        if wait_res.timed_out() {
            #[cfg(unix)]
            if !group_terminated {
                match (ops.probe_state)(child_pid) {
                    Ok(ProcessState::Terminated) => {
                        if let Err(cleanup_err) = (ops.cleanup_exited_group)(child_pid) {
                            let teardown_res = child_guard.teardown();
                            return Err(format_teardown_error(
                                format!("io-error: process-group-cleanup-failed: {cleanup_err}"),
                                teardown_res,
                            ));
                        }
                        group_terminated = true;
                    }
                    Ok(ProcessState::Alive) => {}
                    Err(probe_err) => {
                        let teardown_res = child_guard.teardown();
                        return Err(format_teardown_error(
                            format!("io-error: {probe_err}"),
                            teardown_res,
                        ));
                    }
                }
            }
            poll_interval = next_git_poll_interval(poll_interval);
        }
    };

    #[cfg(unix)]
    if group_terminated {
        let status = child_guard.wait()?;
        return Ok(BoundedCommandOutput {
            success: status.success(),
            stdout,
            stderr,
        });
    }

    let mut exit_poll_interval = ops.poll_initial;
    loop {
        #[cfg(unix)]
        match (ops.probe_group_state)(child_pid) {
            Ok(ProcessGroupState::ExitedNoLiveMembers) => {
                let status = child_guard.wait()?;
                return Ok(BoundedCommandOutput {
                    success: status.success(),
                    stdout,
                    stderr,
                });
            }
            Ok(ProcessGroupState::ExitedWithLiveMembers) => {
                if let Err(cleanup_err) = (ops.cleanup_exited_group)(child_pid) {
                    let teardown_res = child_guard.teardown();
                    return Err(format_teardown_error(
                        format!("io-error: process-group-cleanup-failed: {cleanup_err}"),
                        teardown_res,
                    ));
                }
                let status = child_guard.wait()?;
                return Ok(BoundedCommandOutput {
                    success: status.success(),
                    stdout,
                    stderr,
                });
            }
            Ok(ProcessGroupState::LeaderAlive) => {}
            Err(probe_err) => {
                let teardown_res = child_guard.teardown();
                return Err(format_teardown_error(
                    format!("io-error: {probe_err}"),
                    teardown_res,
                ));
            }
        }
        #[cfg(not(unix))]
        match child_guard.child.try_wait() {
            Ok(Some(status)) => {
                child_guard.armed = false;
                return Ok(BoundedCommandOutput {
                    success: status.success(),
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {}
            Err(e) => {
                let teardown_res = child_guard.teardown();
                return Err(format_teardown_error(
                    format!("io-error: {e}"),
                    teardown_res,
                ));
            }
        }
        let now = Instant::now();
        if now >= deadline {
            let teardown_res = child_guard.teardown();
            return Err(format_teardown_error(
                "git-command-timed-out".to_owned(),
                teardown_res,
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(exit_poll_interval));
        exit_poll_interval = next_git_poll_interval(exit_poll_interval);
    }
}

pub(super) fn verify_git_commit_rev(repo_root: &Path, rev: &str) -> Result<String, String> {
    let spec = format!("{rev}^{{commit}}");
    let mut cmd = git_command(repo_root)?;
    cmd.args(["rev-parse", "--verify", "--end-of-options", &spec]);
    let out = run_git_command_bounded(&mut cmd, MAX_GIT_STDERR_BYTES, MAX_GIT_STDERR_BYTES)?;
    if out.success {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(classify_git_command_failure(
            &out.stderr,
            "invalid-git-range",
        ))
    }
}

fn is_safe_git_tree_rel_path(rel_path: &str) -> bool {
    !rel_path.is_empty()
        && !rel_path.starts_with('/')
        && !rel_path.ends_with('/')
        && !rel_path.contains('\\')
        && !rel_path.bytes().any(|b| b.is_ascii_control())
        && rel_path
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Read a single UTF-8 file at `<rev>:<rel_path>` from Git history.
///
/// Fails closed if `rev` does not resolve to a valid commit, if Git fails, if the path matches
/// something other than `rel_path`, or if the blob exceeds `max_bytes` or is non-UTF-8. Returns
/// `Ok(None)` strictly when `rev` is a valid commit that does not contain `rel_path`.
pub(crate) fn read_git_file_at_rev_optional(
    repo_root: &Path,
    rev: &str,
    rel_path: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    read_git_file_at_rev_optional_with_runner(rel_path, rev, max_bytes, |args, max_stdout| {
        let mut cmd = git_command(repo_root)?;
        cmd.args(args);
        run_git_command_bounded(&mut cmd, max_stdout, MAX_GIT_STDERR_BYTES)
    })
}

fn is_valid_git_object_id(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64)
        && oid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn is_valid_git_tag_name(tag_name: &str) -> bool {
    !tag_name.is_empty()
        && !tag_name.starts_with('-')
        && !tag_name.starts_with('.')
        && !tag_name.ends_with('.')
        && !tag_name.contains("..")
        && tag_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Verify whether a local annotated Git tag `refs/tags/<tag_name>` exists, resolves to a commit,
/// and is an ancestor of `HEAD`.
///
/// Returns `Ok(true)` strictly when `refs/tags/<tag_name>` resolves as an annotated tag object
/// (`^{tag}`) pointing to a commit (`^{commit}`) reachable from `HEAD` (`git merge-base
/// --is-ancestor`), `Ok(false)` when the tag is absent, non-annotated, or points outside `HEAD`'s
/// ancestry, and `Err(...)` on invalid tag names or Git repository/execution failures. Note that
/// this local check does not prove remote release publication or cryptographic tag signatures.
pub(crate) fn verify_git_annotated_tag_exists(
    repo_root: &Path,
    tag_name: &str,
) -> Result<bool, String> {
    verify_git_annotated_tag_exists_with_runner(tag_name, |args, max_stdout| {
        let mut cmd = git_command(repo_root)?;
        cmd.args(args);
        run_git_command_bounded(&mut cmd, max_stdout, MAX_GIT_STDERR_BYTES)
    })
}

fn verify_git_annotated_tag_exists_with_runner<F>(
    tag_name: &str,
    mut run_git: F,
) -> Result<bool, String>
where
    F: FnMut(&[&str], usize) -> Result<BoundedCommandOutput, String>,
{
    if !is_valid_git_tag_name(tag_name) {
        return Err("invalid-git-tag".to_owned());
    }
    let mut commit_oid = String::new();
    for suffix in ["^{tag}", "^{commit}"] {
        let spec = format!("refs/tags/{tag_name}{suffix}");
        let out = run_git(
            &["rev-parse", "--verify", "--end-of-options", &spec],
            MAX_GIT_STDERR_BYTES,
        )?;
        if !out.success {
            let code = classify_git_command_failure(&out.stderr, "missing-git-tag");
            if code == "missing-git-tag" {
                return Ok(false);
            }
            return Err(code);
        }
        let oid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !is_valid_git_object_id(&oid) {
            return Ok(false);
        }
        if suffix == "^{commit}" {
            commit_oid = oid;
        }
    }
    let anc_out = run_git(
        &[
            "merge-base",
            "--is-ancestor",
            "--end-of-options",
            &commit_oid,
            "HEAD",
        ],
        MAX_GIT_STDERR_BYTES,
    )?;
    if anc_out.success {
        return Ok(true);
    }
    if String::from_utf8_lossy(&anc_out.stderr).trim().is_empty() {
        return Ok(false);
    }
    Err(classify_git_command_failure(
        &anc_out.stderr,
        "git-command-failed",
    ))
}

fn parse_git_ls_tree_regular_blob_oid(stdout: &[u8], rel_path: &str) -> Result<String, String> {
    let raw = std::str::from_utf8(stdout).map_err(|_| "invalid-git-tree-entry".to_owned())?;
    let entry = raw
        .strip_suffix('\0')
        .ok_or_else(|| "invalid-git-tree-entry".to_owned())?;
    if entry.contains('\0') {
        return Err("invalid-git-tree-entry".to_owned());
    }
    let (meta, entry_path) = entry
        .split_once('\t')
        .ok_or_else(|| "invalid-git-tree-entry".to_owned())?;
    if entry_path != rel_path {
        return Err("invalid-git-tree-entry".to_owned());
    }
    let mut fields = meta.split(' ');
    let (Some(mode), Some(obj_type), Some(blob_oid), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err("invalid-git-tree-entry".to_owned());
    };
    if obj_type != "blob" || !matches!(mode, "100644" | "100755") {
        return Err("invalid-git-tree-entry".to_owned());
    }
    if !is_valid_git_object_id(blob_oid) {
        return Err("invalid-git-tree-entry".to_owned());
    }
    Ok(blob_oid.to_owned())
}

fn read_git_file_at_rev_optional_with_runner<F>(
    rel_path: &str,
    rev: &str,
    max_bytes: usize,
    mut run_git: F,
) -> Result<Option<String>, String>
where
    F: FnMut(&[&str], usize) -> Result<BoundedCommandOutput, String>,
{
    if !is_safe_git_tree_rel_path(rel_path) {
        return Err("invalid-git-tree-path".to_owned());
    }
    let spec = format!("{rev}^{{commit}}");
    let rev_out = run_git(
        &["rev-parse", "--verify", "--end-of-options", &spec],
        MAX_GIT_STDERR_BYTES,
    )?;
    if !rev_out.success {
        return Err(classify_git_command_failure(
            &rev_out.stderr,
            "invalid-git-rev",
        ));
    }
    let commit_oid = String::from_utf8_lossy(&rev_out.stdout).trim().to_owned();
    if commit_oid.is_empty() {
        return Err("invalid-git-rev".to_owned());
    }

    let ls_out = run_git(
        &["ls-tree", "-z", &commit_oid, "--", rel_path],
        MAX_GIT_STDERR_BYTES,
    )?;
    if !ls_out.success {
        return Err(classify_git_command_failure(
            &ls_out.stderr,
            "invalid-git-rev",
        ));
    }
    if ls_out.stdout.is_empty() {
        return Ok(None);
    }
    let blob_oid = parse_git_ls_tree_regular_blob_oid(&ls_out.stdout, rel_path)?;

    let cat_out = run_git(
        &["cat-file", "--end-of-options", "blob", &blob_oid],
        max_bytes,
    )?;
    if !cat_out.success {
        return Err(classify_git_command_failure(
            &cat_out.stderr,
            "invalid-git-rev",
        ));
    }
    let text = String::from_utf8(cat_out.stdout).map_err(|_| "git-blob-not-utf8".to_owned())?;
    Ok(Some(text))
}

/// Build the effective commit range `<merge_base>..<head_oid>` from `git merge-base` output.
///
/// Scoping inspection to the merge-base rather than `base_oid..head_oid` keeps verification
/// anchored to commits introduced by `head_oid` even when the target branch has advanced
/// independently, while still failing closed on unrelated, missing-history, or empty/reversed
/// histories.
pub(super) fn select_effective_git_range(
    head_oid: &str,
    merge_base_ok: bool,
    merge_base_stdout: &[u8],
    merge_base_stderr: &[u8],
) -> Result<String, String> {
    if !merge_base_ok {
        return Err(classify_git_command_failure(
            merge_base_stderr,
            "unrelated-git-commit-range",
        ));
    }
    let merge_base = String::from_utf8_lossy(merge_base_stdout).trim().to_owned();
    if merge_base.is_empty() || merge_base == head_oid {
        return Err("empty-git-commit-range".to_owned());
    }
    Ok(format!("{merge_base}..{head_oid}"))
}

pub(super) fn resolve_git_merge_base_range(
    repo_root: &Path,
    base_oid: &str,
    head_oid: &str,
) -> Result<String, String> {
    if base_oid == head_oid {
        return Err("empty-git-commit-range".to_owned());
    }
    let mut cmd = git_command(repo_root)?;
    cmd.args(["merge-base", "--end-of-options", base_oid, head_oid]);
    let out = run_git_command_bounded(&mut cmd, MAX_GIT_STDERR_BYTES, MAX_GIT_STDERR_BYTES)?;
    select_effective_git_range(head_oid, out.success, &out.stdout, &out.stderr)
}

pub(super) fn handle_git_log_output(
    status_ok: bool,
    stdout: &[u8],
    stderr: &[u8],
    policy: &TextHygienePolicy,
    require_dco: bool,
) -> Result<(), String> {
    if !status_ok {
        return Err(classify_git_command_failure(stderr, "git-log-failed"));
    }
    let text = String::from_utf8(stdout.to_vec()).map_err(|_| "non-utf8-git-log".to_owned())?;
    validate_git_log_records(&text, policy, require_dco)
}

/// Parse a unified diff hunk header (`@@ -old_start[,old_count] +new_start[,new_count] @@...`)
/// and return `new_line_count` after validating both range specifiers.
pub(super) fn parse_hunk_new_line_count(line: &str) -> Option<usize> {
    let body = line.strip_prefix("@@ ")?;
    let (ranges, _) = body.split_once(" @@")?;
    let mut parts = ranges.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let parse_count = |spec: &str| -> Option<usize> {
        match spec.split_once(',') {
            Some((_, count)) => count.parse::<usize>().ok(),
            None => Some(1),
        }
    };
    let _ = parse_count(old_part)?;
    parse_count(new_part)
}

pub(super) fn is_gitattributes_path(path: &str) -> bool {
    path == ".gitattributes" || path.ends_with("/.gitattributes")
}

pub(super) fn line_disables_git_diff(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    trimmed
        .split_whitespace()
        .skip(1)
        .any(|attr| matches!(attr, "-diff" | "!diff" | "diff=false" | "binary"))
}

/// Structurally parse a unified Git patch stream (`diff --git`, `---`/`+++` headers, `@@` hunks)
/// and validate added lines per file so header-like content (`++ ...`) inside hunks is never
/// dropped, `.gitattributes` cannot disable diff scanning, and each file receives its own
/// neutrality work budget.
pub(super) fn validate_git_patch_added_content_with_limits(
    patch: &str,
    policy: &TextHygienePolicy,
    max_file_added_bytes: usize,
    max_total_added_bytes: usize,
) -> Result<(), String> {
    let mut current_path = String::new();
    let mut current_added = String::new();
    let mut total_added_bytes: usize = 0;
    let mut new_rem: usize = 0;
    let mut scan_cache = TreeScanCache::default();

    let mut flush_file = |added: &mut String| -> Result<(), String> {
        if !added.is_empty() {
            validate_text_neutrality_with_policy_cached(added, policy, &mut scan_cache)?;
            added.clear();
        }
        Ok(())
    };

    for line in patch.lines() {
        if new_rem != 0 {
            if let Some(rest) = line.strip_prefix('+') {
                new_rem = new_rem.saturating_sub(1);
                if is_gitattributes_path(&current_path) && line_disables_git_diff(rest) {
                    return Err("forbidden-gitattributes-diff-override".to_owned());
                }
                let next_file = current_added
                    .len()
                    .saturating_add(rest.len())
                    .saturating_add(1);
                if next_file > max_file_added_bytes {
                    return Err("oversized-hygiene-input".to_owned());
                }
                let next_total = total_added_bytes
                    .saturating_add(rest.len())
                    .saturating_add(1);
                if next_total > max_total_added_bytes {
                    return Err("oversized-hygiene-input".to_owned());
                }
                total_added_bytes = next_total;
                current_added.push_str(rest);
                current_added.push('\n');
                continue;
            } else if matches!(line.as_bytes().first(), Some(b'-' | b'\\')) {
                // Deletion or `\ No newline at end of file` line inside an active hunk.
                continue;
            } else if line.starts_with(' ') {
                new_rem = new_rem.saturating_sub(1);
                continue;
            }
            // Defensive resync if a malformed stream ends a hunk early: re-evaluate as header.
            new_rem = 0;
        }

        if line.starts_with("diff --git ") {
            flush_file(&mut current_added)?;
            current_path.clear();
            if let Some(b_part) = line.rsplit(" b/").next()
                && line.contains(" b/")
            {
                current_path = b_part.to_owned();
            }
        } else if let Some(b_path) = line.strip_prefix("+++ b/") {
            current_path = b_path.to_owned();
        } else if line.starts_with("Binary files ") {
            return Err("binary-diff-not-allowed".to_owned());
        } else if let Some(n) = parse_hunk_new_line_count(line) {
            new_rem = n;
        }
    }
    flush_file(&mut current_added)
}

#[cfg(test)]
pub(super) fn validate_git_patch_added_content_with_limit(
    patch: &str,
    policy: &TextHygienePolicy,
    max_added_bytes: usize,
) -> Result<(), String> {
    validate_git_patch_added_content_with_limits(patch, policy, max_added_bytes, max_added_bytes)
}

pub(super) fn handle_git_patch_output_with_limits(
    status_ok: bool,
    stdout: &[u8],
    stderr: &[u8],
    policy: &TextHygienePolicy,
    max_stdout_bytes: usize,
    max_file_added_bytes: usize,
    max_total_added_bytes: usize,
) -> Result<(), String> {
    if !status_ok {
        return Err(classify_git_command_failure(stderr, "git-log-failed"));
    }
    if stdout.len() > max_stdout_bytes {
        return Err("oversized-hygiene-input".to_owned());
    }
    let text =
        std::str::from_utf8(stdout).map_err(|_| "invalid-utf8-repository-file".to_owned())?;
    validate_git_patch_added_content_with_limits(
        text,
        policy,
        max_file_added_bytes,
        max_total_added_bytes,
    )
}

/// Maximum cumulative added content bytes across all files in a single Git patch output,
/// strictly bounded below [`MAX_HYGIENE_AGGREGATE_BYTES`].
pub(super) const MAX_HYGIENE_PATCH_ADDED_BYTES: usize = MAX_HYGIENE_AGGREGATE_BYTES / 2;

pub(super) fn handle_git_patch_output(
    status_ok: bool,
    stdout: &[u8],
    stderr: &[u8],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    handle_git_patch_output_with_limits(
        status_ok,
        stdout,
        stderr,
        policy,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_HYGIENE_FILE_BYTES,
        MAX_HYGIENE_PATCH_ADDED_BYTES,
    )
}

pub(super) fn handle_git_name_only_output(
    status_ok: bool,
    stdout: &[u8],
    stderr: &[u8],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    if !status_ok {
        return Err(classify_git_command_failure(stderr, "git-log-failed"));
    }
    for raw_path in stdout.split(|&b| b == 0) {
        if raw_path.is_empty() {
            continue;
        }
        let path_str =
            std::str::from_utf8(raw_path).map_err(|_| "invalid-utf8-repository-file".to_owned())?;
        validate_text_neutrality_with_policy(path_str, policy)?;
    }
    Ok(())
}

pub(super) fn insert_trailer_identity(out: &mut BTreeSet<String>, raw_value: &str) {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some(lt) = trimmed.find('<')
        && let Some(rel_gt) = trimmed[lt + 1..].find('>')
    {
        let name = trimmed[..lt].trim();
        let email = trimmed[lt + 1..lt + 1 + rel_gt].trim();
        if !name.is_empty() {
            out.insert(name.to_ascii_lowercase());
        }
        if !email.is_empty() {
            out.insert(email.to_ascii_lowercase());
        }
        return;
    }
    out.insert(trimmed.to_ascii_lowercase());
}

pub(super) fn is_contributor_trailer_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "co-authored-by" | "signed-off-by" | "authored-by" | "committed-by"
    )
}

pub(super) fn parse_commit_identities(raw: &str) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let mut record_count = 0usize;
    for chunk in raw.split('\0') {
        let record = chunk.trim_start_matches('\n');
        if record.is_empty() {
            continue;
        }
        record_count += 1;
        let mut fields = record.splitn(5, '\x1f');
        let (
            Some(author_name),
            Some(author_email),
            Some(committer_name),
            Some(committer_email),
            Some(body),
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            return Err("commit-identity-unavailable".to_owned());
        };
        if author_name.trim().is_empty()
            || committer_name.trim().is_empty()
            || author_name.chars().any(char::is_control)
            || committer_name.chars().any(char::is_control)
            || !is_valid_identity_email(author_email)
            || !is_valid_identity_email(committer_email)
            || body.contains('\x1f')
        {
            return Err("commit-identity-unavailable".to_owned());
        }
        for field in [author_name, author_email, committer_name, committer_email] {
            out.insert(field.trim().to_ascii_lowercase());
        }
        for line in body.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if is_contributor_trailer_key(key) {
                insert_trailer_identity(&mut out, value);
            }
        }
    }
    if record_count == 0 {
        return Err("commit-identity-unavailable".to_owned());
    }
    Ok(out)
}

pub(super) fn handle_commit_identity_log_output(
    status_ok: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<BTreeSet<String>, String> {
    if !status_ok {
        return Err(classify_git_command_failure(
            stderr,
            "commit-identity-unavailable",
        ));
    }
    let stdout_text =
        std::str::from_utf8(stdout).map_err(|_| "commit-identity-unavailable".to_owned())?;
    parse_commit_identities(stdout_text)
}

/// Extract case-folded author, committer, and contributor trailer (`Co-authored-by`,
/// `Signed-off-by`, `Authored-by`, `Committed-by`) identities (names and emails) across
/// `base..head` (resolved via `git merge-base`).
///
/// Propagates classified Git and runner failure codes (`git-repository-not-found`,
/// `unrepresentable-git-ceiling`, `missing-git-object`, `invalid-git-range`,
/// `empty-git-commit-range`, `unrelated-git-commit-range`, `git-command-timed-out`,
/// `oversized-hygiene-input`) and falls back to `"commit-identity-unavailable"` when
/// Git log output is non-UTF-8, malformed, empty, or fails with an unclassified error.
pub(crate) fn collect_commit_range_identities(
    repo_root: &Path,
    base_rev: &str,
    head_rev: &str,
) -> Result<BTreeSet<String>, String> {
    let head_oid = verify_git_commit_rev(repo_root, head_rev)?;
    let base_oid = verify_git_commit_rev(repo_root, base_rev)?;
    let effective_range = resolve_git_merge_base_range(repo_root, &base_oid, &head_oid)?;
    let mut cmd = git_command(repo_root)?;
    cmd.args([
        "log",
        "--no-color",
        "--format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x00",
        "--end-of-options",
        &effective_range,
    ]);
    let out = run_git_command_bounded(&mut cmd, MAX_HYGIENE_FILE_BYTES, MAX_GIT_STDERR_BYTES)?;
    handle_commit_identity_log_output(out.success, &out.stdout, &out.stderr)
}

/// Validate every commit (author/committer identities, message body, DCO trailer, historical
/// paths, and added patch content including merge-resolution additions) introduced on `head`
/// since its common ancestor (`git merge-base`) with `base`.
pub(crate) fn validate_git_commit_range_with_policy(
    repo_root: &Path,
    range: &str,
    policy: &TextHygienePolicy,
    require_dco: bool,
) -> Result<(), String> {
    let (base, head) = validate_git_range_syntax(range)?;
    let base_oid = verify_git_commit_rev(repo_root, base)?;
    let head_oid = verify_git_commit_rev(repo_root, head)?;
    let effective_range = resolve_git_merge_base_range(repo_root, &base_oid, &head_oid)?;

    let mut log_cmd = git_command(repo_root)?;
    log_cmd.args([
        "log",
        "--no-color",
        "--format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x00",
        "--end-of-options",
        &effective_range,
    ]);
    let log_out = run_git_command_bounded(
        &mut log_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    handle_git_log_output(
        log_out.success,
        &log_out.stdout,
        &log_out.stderr,
        policy,
        require_dco,
    )?;

    let mut paths_cmd = git_command(repo_root)?;
    paths_cmd.args([
        "log",
        "--name-only",
        "-z",
        "--format=",
        "--diff-merges=first-parent",
        "--no-color",
        "--end-of-options",
        &effective_range,
    ]);
    let paths_out = run_git_command_bounded(
        &mut paths_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    handle_git_name_only_output(
        paths_out.success,
        &paths_out.stdout,
        &paths_out.stderr,
        policy,
    )?;

    let mut raw_cmd = git_command(repo_root)?;
    raw_cmd.args([
        "log",
        "--no-color",
        "--raw",
        "--no-abbrev",
        "--no-renames",
        "--diff-filter=AMT",
        "--diff-merges=first-parent",
        "-z",
        "--format=",
        "--end-of-options",
        &effective_range,
    ]);
    let raw_out = run_git_command_bounded(
        &mut raw_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !raw_out.success {
        return Err(classify_git_command_failure(
            &raw_out.stderr,
            "git-log-failed",
        ));
    }
    let historical_blobs = parse_git_raw_added_blobs(&raw_out.stdout)?;
    validate_git_historical_blobs(repo_root, &historical_blobs, policy)?;

    let mut patch_cmd = git_command(repo_root)?;
    patch_cmd.args([
        "log",
        "-p",
        "--unified=0",
        "--diff-merges=first-parent",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--format=",
        "--end-of-options",
        &effective_range,
    ]);
    let patch_out = run_git_command_bounded(
        &mut patch_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    handle_git_patch_output(
        patch_out.success,
        &patch_out.stdout,
        &patch_out.stderr,
        policy,
    )
}

/// Parse NUL-delimited `git log --raw --no-abbrev --no-renames --diff-filter=AMT -z --format=`
/// records into `(new_mode, new_oid, path)` triples.
pub(super) fn parse_git_raw_added_blobs(
    stdout: &[u8],
) -> Result<Vec<(String, String, String)>, String> {
    let mut entries = Vec::new();
    let mut parts = stdout.split(|&b| b == 0).peekable();
    while let Some(meta_raw) = parts.next() {
        let trimmed = meta_raw
            .iter()
            .position(|&b| b != b'\n' && b != b'\r')
            .map_or(&[][..], |idx| &meta_raw[idx..]);
        if trimmed.is_empty() {
            continue;
        }
        let meta =
            std::str::from_utf8(trimmed).map_err(|_| "invalid-utf8-repository-file".to_owned())?;
        let Some(rest) = meta.strip_prefix(':') else {
            return Err("git-log-failed".to_owned());
        };
        let mut cols = rest.split_whitespace();
        let _old_mode = cols.next().ok_or_else(|| "git-log-failed".to_owned())?;
        let new_mode = cols.next().ok_or_else(|| "git-log-failed".to_owned())?;
        let _old_oid = cols.next().ok_or_else(|| "git-log-failed".to_owned())?;
        let new_oid = cols.next().ok_or_else(|| "git-log-failed".to_owned())?;
        let _status = cols.next().ok_or_else(|| "git-log-failed".to_owned())?;
        let Some(path_raw) = parts.next() else {
            return Err("git-log-failed".to_owned());
        };
        let path =
            std::str::from_utf8(path_raw).map_err(|_| "invalid-utf8-repository-file".to_owned())?;
        entries.push((new_mode.to_owned(), new_oid.to_owned(), path.to_owned()));
    }
    Ok(entries)
}

/// Strictly decode a `git cat-file --batch` stdout stream corresponding 1:1 to `requested_oids`,
/// failing closed on missing objects, non-blob types, mismatched OIDs, per-file byte overflows,
/// truncated payloads, missing record terminators, or trailing bytes.
pub(super) fn parse_git_cat_file_batch_output<'a>(
    requested_oids: &[&str],
    stdout: &'a [u8],
    max_file_bytes: usize,
) -> Result<Vec<&'a [u8]>, String> {
    let mut pos = 0usize;
    let mut blobs = Vec::with_capacity(requested_oids.len());
    for &expected_oid in requested_oids {
        let remaining = &stdout[pos..];
        let Some(nl_rel) = remaining.iter().position(|&b| b == b'\n') else {
            return Err("git-log-failed".to_owned());
        };
        let header =
            std::str::from_utf8(&remaining[..nl_rel]).map_err(|_| "git-log-failed".to_owned())?;
        pos += nl_rel + 1;

        let (resp_oid, rest) = header
            .split_once(' ')
            .ok_or_else(|| "git-log-failed".to_owned())?;
        if resp_oid != expected_oid {
            return Err("git-log-failed".to_owned());
        }
        if rest == "missing" {
            return Err("missing-git-object".to_owned());
        }
        let (kind, size_str) = rest
            .split_once(' ')
            .ok_or_else(|| "git-log-failed".to_owned())?;
        if kind != "blob" {
            return Err("git-log-failed".to_owned());
        }
        let size = size_str
            .parse::<usize>()
            .map_err(|_| "git-log-failed".to_owned())?;
        if size > max_file_bytes {
            return Err("oversized-hygiene-input".to_owned());
        }
        let tail = &stdout[pos..];
        let (payload, after) = tail
            .split_at_checked(size)
            .ok_or_else(|| "git-log-failed".to_owned())?;
        if after.first() != Some(&b'\n') {
            return Err("git-log-failed".to_owned());
        }
        blobs.push(payload);
        pos += size + 1;
    }
    if pos != stdout.len() {
        return Err("git-log-failed".to_owned());
    }
    Ok(blobs)
}

/// Validate every historical added/modified blob in `entries` using the same file policy
/// (size limits, binary rejection, strict UTF-8, control chars, bidi controls, neutrality)
/// applied to working-tree files, batching reads through `git cat-file --batch`.
pub(super) fn validate_git_historical_blobs(
    repo_root: &Path,
    entries: &[(String, String, String)],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    validate_git_historical_blobs_with_budget(
        repo_root,
        entries,
        policy,
        MAX_HYGIENE_FILE_BYTES,
        MAX_HYGIENE_AGGREGATE_BYTES,
    )
}

pub(super) fn validate_git_historical_blobs_with_budget(
    repo_root: &Path,
    entries: &[(String, String, String)],
    policy: &TextHygienePolicy,
    max_file_bytes: usize,
    max_aggregate_bytes: usize,
) -> Result<(), String> {
    validate_git_historical_blobs_with_budget_and_batch_size(
        repo_root,
        entries,
        policy,
        max_file_bytes,
        max_aggregate_bytes,
        MAX_CAT_FILE_BATCH_OIDS,
    )
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct HistoricalBlobBatch<'a> {
    pub(super) unique_oids: Vec<&'a str>,
    pub(super) entries: Vec<(&'a str, usize, &'a str)>,
}

pub(super) fn partition_historical_blob_batches<'a>(
    pending: &[(&'a str, &'a str, &'a str)],
    batch_size: usize,
) -> Vec<HistoricalBlobBatch<'a>> {
    let max_batch_oids = batch_size.max(1);
    let mut batches: Vec<HistoricalBlobBatch<'a>> = Vec::new();
    let mut unique_oids: Vec<&'a str> = Vec::new();
    let mut oid_to_slot: BTreeMap<&'a str, usize> = BTreeMap::new();
    let mut chunk_entries: Vec<(&'a str, usize, &'a str)> = Vec::new();
    for &(new_mode, oid, path) in pending {
        let slot = if let Some(&existing) = oid_to_slot.get(oid) {
            existing
        } else {
            if unique_oids.len() == max_batch_oids {
                batches.push(HistoricalBlobBatch {
                    unique_oids: std::mem::take(&mut unique_oids),
                    entries: std::mem::take(&mut chunk_entries),
                });
                oid_to_slot.clear();
            }
            let next_slot = unique_oids.len();
            oid_to_slot.insert(oid, next_slot);
            unique_oids.push(oid);
            next_slot
        };
        chunk_entries.push((new_mode, slot, path));
    }
    if !chunk_entries.is_empty() {
        batches.push(HistoricalBlobBatch {
            unique_oids,
            entries: chunk_entries,
        });
    }
    batches
}

pub(super) fn validate_git_historical_blobs_with_budget_and_batch_size(
    repo_root: &Path,
    entries: &[(String, String, String)],
    policy: &TextHygienePolicy,
    max_file_bytes: usize,
    max_aggregate_bytes: usize,
    batch_size: usize,
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    let mut pending: Vec<(&str, &str, &str)> = Vec::new();
    for (new_mode, new_oid, path) in entries {
        if new_mode == "160000" {
            return Err("unsupported-gitlink-entry".to_owned());
        }
        if new_oid.bytes().all(|b| b == b'0') {
            continue;
        }
        if new_oid.is_empty() || !new_oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("git-log-failed".to_owned());
        }
        if seen.insert((new_oid.as_str(), path.as_str())) {
            pending.push((new_mode.as_str(), new_oid.as_str(), path.as_str()));
        }
    }

    let mut total_bytes = 0usize;
    let mut scan_cache = TreeScanCache::default();
    for batch in partition_historical_blob_batches(&pending, batch_size) {
        let mut stdin_buf = Vec::with_capacity(batch.unique_oids.len().saturating_mul(42));
        for &oid in &batch.unique_oids {
            stdin_buf.extend_from_slice(oid.as_bytes());
            stdin_buf.push(b'\n');
        }
        let remaining_aggregate = max_aggregate_bytes.saturating_sub(total_bytes);
        let max_stdout_bytes = remaining_aggregate.saturating_add(
            batch
                .unique_oids
                .len()
                .saturating_mul(MAX_CAT_FILE_BATCH_HEADER_BYTES),
        );
        let mut cat_cmd = git_command(repo_root)?;
        cat_cmd.args(["cat-file", "--batch"]);
        let cat_out = run_git_command_bounded_with_input(
            &mut cat_cmd,
            stdin_buf,
            max_stdout_bytes,
            MAX_GIT_STDERR_BYTES,
        )?;
        if !cat_out.success {
            return Err(classify_git_command_failure(
                &cat_out.stderr,
                "git-log-failed",
            ));
        }
        let blobs =
            parse_git_cat_file_batch_output(&batch.unique_oids, &cat_out.stdout, max_file_bytes)?;
        for (new_mode, slot, path) in batch.entries {
            let blob_bytes = blobs[slot];
            total_bytes = total_bytes.saturating_add(blob_bytes.len());
            if total_bytes > max_aggregate_bytes {
                return Err("oversized-hygiene-input".to_owned());
            }
            if new_mode == "120000" {
                let target = std::str::from_utf8(blob_bytes)
                    .map_err(|_| "invalid-utf8-repository-file".to_owned())?;
                validate_text_neutrality_with_policy_cached(target, policy, &mut scan_cache)?;
            } else {
                // Historical blobs in a fix-forward commit range are scanned for text neutrality,
                // binary files, UTF-8 validity, and control characters; unresolved Git merge
                // conflict markers are enforced on the tracked working tree so a subsequent fix
                // commit can clean up an earlier stray marker without rewriting history.
                validate_file_bytes_content_cached(
                    Path::new(path),
                    blob_bytes,
                    policy,
                    &mut scan_cache,
                    false,
                )?;
            }
        }
    }
    Ok(())
}

pub(super) fn is_known_binary_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "png" | "ico" | "jpg" | "jpeg" | "webp" | "woff" | "woff2" | "pdf" | "wasm"
            )
        })
}

pub(super) fn has_valid_binary_magic(path: &Path, bytes: &[u8]) -> bool {
    let Some(ext) = path.extension().and_then(|ext| ext.to_str()) else {
        return false;
    };
    match ext.to_ascii_lowercase().as_str() {
        "png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "ico" => bytes.starts_with(b"\x00\x00\x01\x00"),
        "jpg" | "jpeg" => bytes.starts_with(b"\xFF\xD8\xFF"),
        "webp" => bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP",
        "woff" => bytes.starts_with(b"wOFF"),
        "woff2" => bytes.starts_with(b"wOF2"),
        "pdf" => bytes.starts_with(b"%PDF-"),
        "wasm" => bytes.starts_with(b"\x00asm"),
        _ => false,
    }
}

/// Extract printable ASCII runs (`>= 3` bytes) from raw binary bytes and validate them
/// against the public-text hygiene policy before failing closed on unverifiable binary formats.
#[cfg(test)]
pub(super) fn scan_printable_ascii_runs(
    bytes: &[u8],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    let mut scan_cache = TreeScanCache::default();
    scan_printable_ascii_runs_cached(bytes, policy, &mut scan_cache)
}

fn scan_printable_ascii_runs_cached(
    bytes: &[u8],
    policy: &TextHygienePolicy,
    scan_cache: &mut TreeScanCache,
) -> Result<(), String> {
    let mut run = String::new();
    for &b in bytes {
        if b.is_ascii_graphic() || b.is_ascii_whitespace() {
            run.push(char::from(b));
        } else {
            if run.len() >= 3 {
                validate_text_neutrality_with_policy_cached(&run, policy, scan_cache)?;
            }
            run.clear();
        }
    }
    if run.len() >= 3 {
        validate_text_neutrality_with_policy_cached(&run, policy, scan_cache)?;
    }
    Ok(())
}

const CONFLICT_MARKER_FIXTURE_OPTOUT_HASH: &str = "# munio-hygiene: allow-conflict-markers-fixture";
const CONFLICT_MARKER_FIXTURE_OPTOUT_SLASH: &str =
    "// munio-hygiene: allow-conflict-markers-fixture";

/// Returns `true` only when `repo_rel_path` is a repository-relative path whose first three
/// normal components are `xtask/tests/fixtures` with at least one following normal component
/// and no root, prefix, or parent-directory traversal segments.
fn is_conflict_marker_fixture_path(repo_rel_path: &Path) -> bool {
    let mut normals: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in repo_rel_path.components() {
        match comp {
            std::path::Component::RootDir
            | std::path::Component::Prefix(_)
            | std::path::Component::ParentDir => return false,
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => normals.push(seg),
        }
    }
    normals.len() >= 4 && normals[0] == "xtask" && normals[1] == "tests" && normals[2] == "fixtures"
}

fn canonical_repo_relative_path(
    canonical_root: &Path,
    full_path: &Path,
) -> Result<std::path::PathBuf, String> {
    let canonical_file = fs::canonicalize(full_path).map_err(|e| format!("io-error: {e}"))?;
    canonical_file
        .strip_prefix(canonical_root)
        .map(Path::to_path_buf)
        .map_err(|_| "path-outside-repository-root".to_owned())
}

fn split_text_lines(content: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut rem = content;
    std::iter::from_fn(move || {
        if rem.is_empty() {
            return None;
        }
        let (line, rest) = match rem.find(['\n', '\r']) {
            Some(idx) => {
                let (line, tail) = rem.split_at(idx);
                let rest = tail
                    .strip_prefix("\r\n")
                    .or_else(|| tail.strip_prefix(['\r', '\n']))
                    .unwrap_or_default();
                (line, rest)
            }
            None => (rem, ""),
        };
        rem = rest;
        Some(line)
    })
    .enumerate()
    .map(|(idx, line)| (idx + 1, line))
}

fn is_git_conflict_marker_line(line: &str) -> bool {
    if let Some(rest) = line
        .strip_prefix(concat!("<<<", "<<<<"))
        .or_else(|| line.strip_prefix(concat!("|||", "||||")))
        .or_else(|| line.strip_prefix(concat!(">>>", ">>>>")))
    {
        return rest.is_empty() || rest.starts_with(' ');
    }
    false
}

fn format_conflict_marker_error(path: &Path, line_no: usize) -> String {
    let display_path = path.to_string_lossy().replace('\\', "/");
    format!("git-conflict-marker: {display_path}:{line_no}")
}

/// Reject unresolved Git merge-conflict opening, diff3 base, and closing markers (`<<<<<<<`,
/// `|||||||`, `>>>>>>>` at column zero followed by end-of-line or a space) in tracked UTF-8
/// repository text files across LF, CRLF (counted as one line break), and lone-CR line endings,
/// permitting bare `=======` underlines used by Markdown setext H1 headings and RST sections.
/// Allows the explicit line-1 fixture opt-out strictly under repository-root
/// `xtask/tests/fixtures/**`.
pub(super) fn validate_no_git_conflict_markers(path: &Path, content: &str) -> Result<(), String> {
    let mut lines = split_text_lines(content);
    let Some((first_line_no, first_line)) = lines.next() else {
        return Ok(());
    };
    let first_no_bom = first_line.strip_prefix('\u{feff}').unwrap_or(first_line);
    if is_conflict_marker_fixture_path(path) {
        let first_trimmed = first_no_bom.trim();
        if first_trimmed == CONFLICT_MARKER_FIXTURE_OPTOUT_HASH
            || first_trimmed == CONFLICT_MARKER_FIXTURE_OPTOUT_SLASH
        {
            return Ok(());
        }
    }
    if is_git_conflict_marker_line(first_no_bom) {
        return Err(format_conflict_marker_error(path, first_line_no));
    }
    for (line_no, line) in lines {
        if is_git_conflict_marker_line(line) {
            return Err(format_conflict_marker_error(path, line_no));
        }
    }
    Ok(())
}

/// Validate raw file bytes against the full repository file policy: text neutrality,
/// bidi controls, binary file rejection, strict UTF-8, control-character rejection, and
/// optional Git merge-conflict marker rejection for tracked working-tree files.
fn validate_file_bytes_content_cached(
    path: &Path,
    bytes: &[u8],
    policy: &TextHygienePolicy,
    scan_cache: &mut TreeScanCache,
    check_conflict_markers: bool,
) -> Result<(), String> {
    if let Ok(content) = std::str::from_utf8(bytes) {
        validate_text_neutrality_with_policy_cached(content, policy, scan_cache)?;
        if is_known_binary_extension(path) {
            if has_valid_binary_magic(path, bytes) {
                return Err("unverifiable-binary-file".to_owned());
            }
            return Err("mislabeled-binary-file".to_owned());
        }
        if content
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\t' | '\n' | '\r'))
        {
            return Err("control-char-repository-file".to_owned());
        }
        if check_conflict_markers {
            validate_no_git_conflict_markers(path, content)?;
        }
        return Ok(());
    }
    scan_printable_ascii_runs_cached(bytes, policy, scan_cache)?;
    if is_known_binary_extension(path) && has_valid_binary_magic(path, bytes) {
        return Err("unverifiable-binary-file".to_owned());
    }
    Err("invalid-utf8-repository-file".to_owned())
}

/// Scan a repository file against the text hygiene policy, failing closed on oversized
/// files, binary files, non-UTF-8 files, and control characters (other than TAB, LF, and CR).
#[cfg(test)]
pub(super) fn scan_file_bytes_with_budget(
    path: &Path,
    policy: &TextHygienePolicy,
    total_bytes: &mut usize,
    max_file_bytes: usize,
    max_aggregate_bytes: usize,
) -> Result<(), String> {
    let mut scan_cache = TreeScanCache::default();
    scan_file_bytes_with_budget_cached(
        path,
        path,
        policy,
        total_bytes,
        max_file_bytes,
        max_aggregate_bytes,
        &mut scan_cache,
    )
}

fn scan_file_bytes_with_budget_cached(
    path: &Path,
    repo_rel_path: &Path,
    policy: &TextHygienePolicy,
    total_bytes: &mut usize,
    max_file_bytes: usize,
    max_aggregate_bytes: usize,
    scan_cache: &mut TreeScanCache,
) -> Result<(), String> {
    let bytes = read_file_bounded(path, max_file_bytes)?;
    *total_bytes = total_bytes.saturating_add(bytes.len());
    if *total_bytes > max_aggregate_bytes {
        return Err("oversized-hygiene-input".to_owned());
    }
    validate_file_bytes_content_cached(repo_rel_path, &bytes, policy, scan_cache, true)
}

#[cfg(test)]
pub(super) fn scan_file_bytes(path: &Path, policy: &TextHygienePolicy) -> Result<(), String> {
    let mut total = 0;
    scan_file_bytes_with_budget(
        path,
        policy,
        &mut total,
        MAX_HYGIENE_FILE_BYTES,
        MAX_HYGIENE_AGGREGATE_BYTES,
    )
}

/// Scan NUL-delimited tracked relative paths from `git ls-files -z`, validating relative paths,
/// symlink targets, and regular file contents under bounded per-file and aggregate byte limits.
pub(super) fn scan_git_ls_files_output(
    dir: &Path,
    raw_nul_paths: &[u8],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    let canonical_root = fs::canonicalize(dir).map_err(|e| format!("io-error: {e}"))?;
    let mut total_bytes = 0usize;
    let mut scan_cache = TreeScanCache::default();
    for raw_rel in raw_nul_paths.split(|&b| b == 0) {
        if raw_rel.is_empty() {
            continue;
        }
        let rel = std::str::from_utf8(raw_rel).map_err(|_| "non-utf8-tracked-path".to_owned())?;
        validate_text_neutrality_with_policy_cached(rel, policy, &mut scan_cache)?;
        let rel_path = Path::new(rel);
        if rel_path.components().any(|comp| {
            matches!(
                comp,
                std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::ParentDir
            )
        }) {
            return Err("path-outside-repository-root".to_owned());
        }
        let full = dir.join(rel_path);
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err("missing-tracked-file".to_owned());
            }
            Err(err) => return Err(format!("io-error: {err}")),
        };
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&full).map_err(|e| format!("io-error: {e}"))?;
            validate_text_neutrality_with_policy_cached(
                &target.to_string_lossy(),
                policy,
                &mut scan_cache,
            )?;
        } else if meta.file_type().is_file() {
            let repo_rel = canonical_repo_relative_path(&canonical_root, &full)?;
            scan_file_bytes_with_budget_cached(
                &full,
                &repo_rel,
                policy,
                &mut total_bytes,
                MAX_HYGIENE_FILE_BYTES,
                MAX_HYGIENE_AGGREGATE_BYTES,
                &mut scan_cache,
            )?;
        } else if meta.file_type().is_dir() {
            return Err("unsupported-gitlink-entry".to_owned());
        }
    }
    Ok(())
}

/// Scan repository text files for forbidden internal endpoints and configured hygiene leaks.
///
/// Uses `git ls-files -z` when inside a Git repository so untracked/ignored local files
/// never cause machine-vs-CI drift, and fails closed if Git enumeration fails when `.git`
/// is present. Reserves the directory walker strictly for non-Git trees (never following
/// symlinks while still checking their names and link targets).
pub(super) fn scan_tree_for_internal_endpoints(
    dir: &Path,
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    scan_tree_for_internal_endpoints_with_git(dir, "git", policy)
}

pub(super) fn scan_tree_for_internal_endpoints_with_git(
    dir: &Path,
    git_bin: &str,
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    if dir.join(".git").exists() {
        let mut cmd = git_command_with_bin(git_bin, dir)?;
        cmd.args(["ls-files", "-z"]);
        let out = run_git_command_bounded(&mut cmd, MAX_HYGIENE_FILE_BYTES, MAX_GIT_STDERR_BYTES)
            .map_err(|e| {
            if let Some(rest) = e.strip_prefix("io-error: ") {
                format!("git-ls-files-spawn-failed: {rest}")
            } else {
                e
            }
        })?;
        if !out.success {
            return Err("git-ls-files-failed".to_owned());
        }
        return scan_git_ls_files_output(dir, &out.stdout, policy);
    }
    let canonical_root = fs::canonicalize(dir).map_err(|e| format!("io-error: {e}"))?;
    let mut total_bytes = 0usize;
    let mut scan_cache = TreeScanCache::default();
    scan_dir_no_symlinks_with_budget_cached(
        &canonical_root,
        dir,
        policy,
        true,
        &mut total_bytes,
        &mut scan_cache,
    )
}

#[cfg(test)]
pub(super) fn scan_dir_no_symlinks(
    dir: &Path,
    policy: &TextHygienePolicy,
    is_root: bool,
) -> Result<(), String> {
    let canonical_root = fs::canonicalize(dir).map_err(|e| format!("io-error: {e}"))?;
    let mut total_bytes = 0usize;
    let mut scan_cache = TreeScanCache::default();
    scan_dir_no_symlinks_with_budget_cached(
        &canonical_root,
        dir,
        policy,
        is_root,
        &mut total_bytes,
        &mut scan_cache,
    )
}

fn scan_dir_no_symlinks_with_budget_cached(
    canonical_root: &Path,
    dir: &Path,
    policy: &TextHygienePolicy,
    is_root: bool,
    total_bytes: &mut usize,
    scan_cache: &mut TreeScanCache,
) -> Result<(), String> {
    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("io-error: {e}"))? {
        entries.push(entry.map_err(|e| format!("io-error: {e}"))?);
    }
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        if is_root && (name == ".git" || name == "target") {
            continue;
        }
        validate_text_neutrality_with_policy_cached(&name.to_string_lossy(), policy, scan_cache)?;
        let file_type = entry.file_type().map_err(|e| format!("io-error: {e}"))?;
        let path = entry.path();
        if file_type.is_symlink() {
            let target = fs::read_link(&path).map_err(|e| format!("io-error: {e}"))?;
            validate_text_neutrality_with_policy_cached(
                &target.to_string_lossy(),
                policy,
                scan_cache,
            )?;
            continue;
        }
        if file_type.is_dir() {
            scan_dir_no_symlinks_with_budget_cached(
                canonical_root,
                &path,
                policy,
                false,
                total_bytes,
                scan_cache,
            )?;
        } else if file_type.is_file() {
            let repo_rel = canonical_repo_relative_path(canonical_root, &path)?;
            scan_file_bytes_with_budget_cached(
                &path,
                &repo_rel,
                policy,
                total_bytes,
                MAX_HYGIENE_FILE_BYTES,
                MAX_HYGIENE_AGGREGATE_BYTES,
                scan_cache,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static GIT_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_non_git_temp_dir(label: &str) -> PathBuf {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let id = GIT_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "munio-xtask-git-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn safe_git_tree_rel_path_rejects_every_malformed_form() {
        assert!(is_safe_git_tree_rel_path("README.md"));
        assert!(is_safe_git_tree_rel_path("docs/crate-registry.toml"));
        assert!(!is_safe_git_tree_rel_path(""));
        assert!(!is_safe_git_tree_rel_path("/docs/crate-registry.toml"));
        assert!(!is_safe_git_tree_rel_path("docs/"));
        assert!(!is_safe_git_tree_rel_path("docs\\crate-registry.toml"));
        assert!(!is_safe_git_tree_rel_path("docs/a\nb.toml"));
        assert!(!is_safe_git_tree_rel_path("docs//crate-registry.toml"));
        assert!(!is_safe_git_tree_rel_path("docs/./crate-registry.toml"));
        assert!(!is_safe_git_tree_rel_path("docs/../crate-registry.toml"));
    }

    #[test]
    fn read_git_file_at_rev_optional_covers_every_branch_and_fail_closed_path() {
        let rel = "docs/crate-registry.toml";
        let commit_oid = "0123456789abcdef0123456789abcdef01234567";
        let blob_oid = "fedcba9876543210fedcba9876543210fedcba98";
        let blob_oid_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let valid_ls_entry = format!("100644 blob {blob_oid}\t{rel}\0");

        // 1. Unsafe path fails before invoking runner with distinct invalid-git-tree-path error
        let mut called = false;
        assert_eq!(
            read_git_file_at_rev_optional_with_runner("../escape.toml", "HEAD", 1024, |_, _| {
                called = true;
                Ok(BoundedCommandOutput {
                    success: true,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            }),
            Err("invalid-git-tree-path".to_owned())
        );
        assert!(!called);

        // 2. rev-parse failure -> classified error
        assert_eq!(
            read_git_file_at_rev_optional_with_runner(rel, "HEAD", 1024, |_, _| {
                Ok(BoundedCommandOutput {
                    success: false,
                    stdout: Vec::new(),
                    stderr: b"fatal: not a git repository".to_vec(),
                })
            }),
            Err("git-repository-not-found".to_owned())
        );

        // 3. rev-parse empty stdout -> invalid-git-rev
        assert_eq!(
            read_git_file_at_rev_optional_with_runner(rel, "HEAD", 1024, |_, _| {
                Ok(BoundedCommandOutput {
                    success: true,
                    stdout: b"   \n".to_vec(),
                    stderr: Vec::new(),
                })
            }),
            Err("invalid-git-rev".to_owned())
        );

        // 4. ls-tree failure -> invalid-git-rev
        let mut call = 0usize;
        assert_eq!(
            read_git_file_at_rev_optional_with_runner(rel, "HEAD", 1024, |_, _| {
                call = call.saturating_add(1);
                if call == 1 {
                    Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{commit_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    })
                } else {
                    Ok(BoundedCommandOutput {
                        success: false,
                        stdout: Vec::new(),
                        stderr: b"fatal: bad tree".to_vec(),
                    })
                }
            }),
            Err("invalid-git-rev".to_owned())
        );

        // 5. ls-tree empty stdout -> Ok(None)
        call = 0;
        assert_eq!(
            read_git_file_at_rev_optional_with_runner(rel, "HEAD", 1024, |_, _| {
                call = call.saturating_add(1);
                if call == 1 {
                    Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{commit_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    })
                } else {
                    Ok(BoundedCommandOutput {
                        success: true,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    })
                }
            }),
            Ok(None)
        );

        // 6. ls-tree rejects non-regular-blob entries (tree, gitlink, symlink), wrong path,
        //    extra entries, malformed metadata, and non-hex/wrong-length object IDs.
        for bad_ls in [
            // Tree entry
            format!("040000 tree {blob_oid}\t{rel}\0").into_bytes(),
            // Submodule / gitlink entry
            format!("160000 commit {blob_oid}\t{rel}\0").into_bytes(),
            // Symlink entry (mode 120000 blob)
            format!("120000 blob {blob_oid}\t{rel}\0").into_bytes(),
            // Wrong path
            format!("100644 blob {blob_oid}\tdocs/other.toml\0").into_bytes(),
            // Missing trailing NUL
            format!("100644 blob {blob_oid}\t{rel}").into_bytes(),
            // Multiple NUL-terminated entries
            format!("100644 blob {blob_oid}\t{rel}\0100644 blob {blob_oid}\t{rel}\0").into_bytes(),
            // Missing tab separator
            format!("100644 blob {blob_oid} {rel}\0").into_bytes(),
            // Extra metadata field
            format!("100644 blob {blob_oid} extra\t{rel}\0").into_bytes(),
            // Invalid OID length
            format!("100644 blob 0123456789\t{rel}\0").into_bytes(),
            // Non-lowercase-hex OID
            format!("100644 blob {}\t{rel}\0", "G".repeat(40)).into_bytes(),
            // Non-UTF-8 stdout
            vec![0xff, 0x00],
        ] {
            call = 0;
            assert_eq!(
                read_git_file_at_rev_optional_with_runner(rel, "HEAD", 1024, |_, _| {
                    call = call.saturating_add(1);
                    if call == 1 {
                        Ok(BoundedCommandOutput {
                            success: true,
                            stdout: format!("{commit_oid}\n").into_bytes(),
                            stderr: Vec::new(),
                        })
                    } else {
                        Ok(BoundedCommandOutput {
                            success: true,
                            stdout: bad_ls.clone(),
                            stderr: Vec::new(),
                        })
                    }
                }),
                Err("invalid-git-tree-entry".to_owned()),
                "expected invalid-git-tree-entry for {bad_ls:?}"
            );
        }

        // 7. cat-file failure -> classified error ("missing-git-object" for bad object)
        call = 0;
        assert_eq!(
            read_git_file_at_rev_optional_with_runner(rel, "HEAD", 1024, |_, _| {
                call = call.saturating_add(1);
                match call {
                    1 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{commit_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    2 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: valid_ls_entry.as_bytes().to_vec(),
                        stderr: Vec::new(),
                    }),
                    _ => Ok(BoundedCommandOutput {
                        success: false,
                        stdout: Vec::new(),
                        stderr: b"fatal: bad object".to_vec(),
                    }),
                }
            }),
            Err("missing-git-object".to_owned())
        );

        // 8. cat-file non-UTF-8 blob -> git-blob-not-utf8
        call = 0;
        assert_eq!(
            read_git_file_at_rev_optional_with_runner(rel, "HEAD", 1024, |_, _| {
                call = call.saturating_add(1);
                match call {
                    1 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{commit_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    2 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: valid_ls_entry.as_bytes().to_vec(),
                        stderr: Vec::new(),
                    }),
                    _ => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: vec![0xff, 0xfe],
                        stderr: Vec::new(),
                    }),
                }
            }),
            Err("git-blob-not-utf8".to_owned())
        );

        // 9. Happy path -> returns Ok(Some(text)) with verified command arguments (100644 + 100755/SHA-256)
        call = 0;
        let mut seen_cmds: Vec<Vec<String>> = Vec::new();
        assert_eq!(
            read_git_file_at_rev_optional_with_runner(rel, "HEAD", 4096, |args, max_stdout| {
                call = call.saturating_add(1);
                seen_cmds.push(args.iter().map(|s| (*s).to_owned()).collect());
                match call {
                    1 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{commit_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    2 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: valid_ls_entry.as_bytes().to_vec(),
                        stderr: Vec::new(),
                    }),
                    _ => {
                        assert_eq!(max_stdout, 4096);
                        Ok(BoundedCommandOutput {
                            success: true,
                            stdout: b"schema_version = 1\n".to_vec(),
                            stderr: Vec::new(),
                        })
                    }
                }
            }),
            Ok(Some("schema_version = 1\n".to_owned()))
        );
        assert_eq!(seen_cmds.len(), 3);
        assert_eq!(
            seen_cmds[0],
            vec!["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"]
        );
        assert_eq!(seen_cmds[1], vec!["ls-tree", "-z", commit_oid, "--", rel]);
        assert_eq!(
            seen_cmds[2],
            vec!["cat-file", "--end-of-options", "blob", blob_oid]
        );

        // Executable regular blob (100755) with 64-hex SHA-256 OID also succeeds
        assert_eq!(
            parse_git_ls_tree_regular_blob_oid(
                format!("100755 blob {blob_oid_sha256}\t{rel}\0").as_bytes(),
                rel
            ),
            Ok(blob_oid_sha256.to_owned())
        );

        // 10. Outer subprocess wrapper fails closed outside a Git repository
        let non_git = unique_non_git_temp_dir("no-repo");
        assert_eq!(
            read_git_file_at_rev_optional(&non_git, "HEAD", rel, 1024),
            Err("git-repository-not-found".to_owned())
        );
        let _ = fs::remove_dir_all(&non_git);
    }

    #[test]
    fn verify_git_annotated_tag_exists_covers_every_branch_and_fail_closed_path() {
        let tag_oid = "0123456789abcdef0123456789abcdef01234567";
        let commit_oid = "fedcba9876543210fedcba9876543210fedcba98";

        assert!(is_valid_git_tag_name("v0.1.0"));
        assert!(is_valid_git_tag_name("v0.1.0_rc-1"));
        for bad in ["", "-v0.1.0", ".v0.1.0", "v0.1.0.", "v0..1", "v0/1", "v0 1"] {
            assert!(!is_valid_git_tag_name(bad), "expected invalid tag {bad:?}");
            let mut called = false;
            assert_eq!(
                verify_git_annotated_tag_exists_with_runner(bad, |_, _| {
                    called = true;
                    Ok(BoundedCommandOutput {
                        success: true,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    })
                }),
                Err("invalid-git-tag".to_owned())
            );
            assert!(!called);
        }

        // Absent or lightweight tag -> Ok(false)
        assert_eq!(
            verify_git_annotated_tag_exists_with_runner("v0.1.0", |_, _| {
                Ok(BoundedCommandOutput {
                    success: false,
                    stdout: Vec::new(),
                    stderr: b"fatal: Needed a single revision".to_vec(),
                })
            }),
            Ok(false)
        );

        // Non-git repository error propagates
        assert_eq!(
            verify_git_annotated_tag_exists_with_runner("v0.1.0", |_, _| {
                Ok(BoundedCommandOutput {
                    success: false,
                    stdout: Vec::new(),
                    stderr: b"fatal: not a git repository".to_vec(),
                })
            }),
            Err("git-repository-not-found".to_owned())
        );

        // Invalid OID output -> Ok(false)
        assert_eq!(
            verify_git_annotated_tag_exists_with_runner("v0.1.0", |_, _| {
                Ok(BoundedCommandOutput {
                    success: true,
                    stdout: b"not-an-oid\n".to_vec(),
                    stderr: Vec::new(),
                })
            }),
            Ok(false)
        );

        // Tag resolves as ^{tag} but fails ^{commit} -> Ok(false)
        let mut call = 0usize;
        assert_eq!(
            verify_git_annotated_tag_exists_with_runner("v0.1.0", |_, _| {
                call = call.saturating_add(1);
                if call == 1 {
                    Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{tag_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    })
                } else {
                    Ok(BoundedCommandOutput {
                        success: false,
                        stdout: Vec::new(),
                        stderr: b"fatal: Needed a single revision".to_vec(),
                    })
                }
            }),
            Ok(false)
        );

        // Annotated tag resolves ^{tag} and ^{commit}, but commit is NOT an ancestor of HEAD -> Ok(false)
        call = 0;
        assert_eq!(
            verify_git_annotated_tag_exists_with_runner("v0.1.0", |_, _| {
                call = call.saturating_add(1);
                match call {
                    1 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{tag_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    2 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{commit_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    _ => Ok(BoundedCommandOutput {
                        success: false,
                        stdout: Vec::new(),
                        stderr: b"   \n".to_vec(),
                    }),
                }
            }),
            Ok(false)
        );

        // merge-base failure with stderr propagates classified Git error
        call = 0;
        assert_eq!(
            verify_git_annotated_tag_exists_with_runner("v0.1.0", |_, _| {
                call = call.saturating_add(1);
                match call {
                    1 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{tag_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    2 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{commit_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    _ => Ok(BoundedCommandOutput {
                        success: false,
                        stdout: Vec::new(),
                        stderr: b"fatal: bad object HEAD".to_vec(),
                    }),
                }
            }),
            Err("missing-git-object".to_owned())
        );

        call = 0;
        assert_eq!(
            verify_git_annotated_tag_exists_with_runner("v0.1.0", |_, _| {
                call = call.saturating_add(1);
                match call {
                    1 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{tag_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    2 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{commit_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    _ => Ok(BoundedCommandOutput {
                        success: false,
                        stdout: Vec::new(),
                        stderr: b"fatal: unexpected merge-base error".to_vec(),
                    }),
                }
            }),
            Err("git-command-failed".to_owned())
        );

        // Happy path: annotated tag resolves ^{tag}, ^{commit}, and is ancestor of HEAD
        call = 0;
        let mut seen_cmds: Vec<Vec<String>> = Vec::new();
        assert_eq!(
            verify_git_annotated_tag_exists_with_runner("v0.1.0", |args, _| {
                call = call.saturating_add(1);
                seen_cmds.push(args.iter().map(|s| (*s).to_owned()).collect());
                match call {
                    1 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{tag_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    2 => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: format!("{commit_oid}\n").into_bytes(),
                        stderr: Vec::new(),
                    }),
                    _ => Ok(BoundedCommandOutput {
                        success: true,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    }),
                }
            }),
            Ok(true)
        );
        assert_eq!(
            seen_cmds,
            vec![
                vec![
                    "rev-parse",
                    "--verify",
                    "--end-of-options",
                    "refs/tags/v0.1.0^{tag}",
                ],
                vec![
                    "rev-parse",
                    "--verify",
                    "--end-of-options",
                    "refs/tags/v0.1.0^{commit}",
                ],
                vec![
                    "merge-base",
                    "--is-ancestor",
                    "--end-of-options",
                    commit_oid,
                    "HEAD",
                ],
            ]
        );

        // Outer subprocess wrapper fails closed outside a Git repository
        let non_git = unique_non_git_temp_dir("no-repo-tag");
        assert_eq!(
            verify_git_annotated_tag_exists(&non_git, "v0.1.0"),
            Err("git-repository-not-found".to_owned())
        );
        let _ = fs::remove_dir_all(&non_git);
    }
}

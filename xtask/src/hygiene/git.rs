//! Git range, DCO, patch, historical blob, identity, and repository tree hygiene scanners.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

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

/// Build a hardened `git` subprocess command targeting `repo_root` without inheriting
/// any ambient `GIT_*` environment overrides or invoking hooks/signature output.
pub(super) fn git_command(repo_root: &Path) -> Command {
    git_command_with_bin("git", repo_root)
}

pub(super) fn git_command_with_bin(git_bin: &str, repo_root: &Path) -> Command {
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
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(repo_root)
        .args([
            "--no-replace-objects",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "log.showSignature=false",
            "-c",
            "color.ui=never",
        ]);
    cmd
}

pub(super) fn kill_child_shared(child: &Mutex<Child>) {
    if let Ok(mut guard) = child.lock() {
        let _ = guard.kill();
    }
}

/// Spawn `cmd` with piped stdout/stderr and stream both concurrently with hard byte caps
/// and the default wall-clock deadline, killing and reaping the child immediately on stream
/// overflow or timeout.
pub(super) fn run_git_command_bounded(
    cmd: &mut Command,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<(bool, Vec<u8>), String> {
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
) -> Result<(bool, Vec<u8>), String> {
    let deadline = Instant::now() + timeout;
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("io-error: {e}"))?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("io-error: missing-child-stdout".to_owned());
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("io-error: missing-child-stderr".to_owned());
    };

    let shared_child = Mutex::new(child);
    let child_ref = &shared_child;
    let running = (Mutex::new(true), Condvar::new());
    let running_ref = &running;
    let timed_out = AtomicBool::new(false);
    let timed_out_ref = &timed_out;

    let (stdout_res, stderr_res) = std::thread::scope(|scope| {
        let watchdog = scope.spawn(move || {
            let (lock, cvar) = running_ref;
            let guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (guard, _) = cvar
                .wait_timeout_while(guard, timeout, |still_running| *still_running)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *guard {
                timed_out_ref.store(true, Ordering::SeqCst);
                kill_child_shared(child_ref);
            }
        });
        let stderr_handle = scope.spawn(move || {
            let res = read_bounded(stderr_pipe, max_stderr_bytes);
            if res.is_err() {
                kill_child_shared(child_ref);
            }
            res
        });
        let stdout_res = read_bounded(stdout_pipe, max_stdout_bytes);
        if stdout_res.is_err() {
            kill_child_shared(child_ref);
        }
        let stderr_res = match stderr_handle.join() {
            Ok(res) => res,
            Err(_) => {
                kill_child_shared(child_ref);
                Err("io-error: stderr-reader-panicked".to_owned())
            }
        };
        {
            let (lock, cvar) = running_ref;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = false;
            cvar.notify_all();
        }
        let _ = watchdog.join();
        (stdout_res, stderr_res)
    });

    let mut child = shared_child
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if timed_out.load(Ordering::SeqCst) {
        let _ = child.kill();
        let _ = child.wait();
        return Err("git-command-timed-out".to_owned());
    }
    let stdout = match (stdout_res, stderr_res) {
        (Ok(stdout), Ok(_stderr)) => stdout,
        (Err(err), _) | (_, Err(err)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok((status.success(), stdout)),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("git-command-timed-out".to_owned());
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("io-error: {e}"));
            }
        }
    }
}

pub(super) fn verify_git_commit_rev(repo_root: &Path, rev: &str) -> Result<String, String> {
    let spec = format!("{rev}^{{commit}}");
    let mut cmd = git_command(repo_root);
    cmd.args(["rev-parse", "--verify", "--end-of-options", &spec]);
    let (ok, stdout) =
        run_git_command_bounded(&mut cmd, MAX_GIT_STDERR_BYTES, MAX_GIT_STDERR_BYTES)?;
    if ok {
        Ok(String::from_utf8_lossy(&stdout).trim().to_owned())
    } else {
        Err("invalid-git-range".to_owned())
    }
}

/// Build the effective commit range `<merge_base>..<head_oid>` from `git merge-base` output.
///
/// Scoping inspection to the merge-base rather than `base_oid..head_oid` keeps verification
/// anchored to commits introduced by `head_oid` even when the target branch has advanced
/// independently, while still failing closed on unrelated or empty/reversed histories.
pub(super) fn select_effective_git_range(
    head_oid: &str,
    merge_base_ok: bool,
    merge_base_stdout: &[u8],
) -> Result<String, String> {
    if !merge_base_ok {
        return Err("unrelated-git-commit-range".to_owned());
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
    let mut cmd = git_command(repo_root);
    cmd.args(["merge-base", "--end-of-options", base_oid, head_oid]);
    let (ok, stdout) =
        run_git_command_bounded(&mut cmd, MAX_GIT_STDERR_BYTES, MAX_GIT_STDERR_BYTES)?;
    select_effective_git_range(head_oid, ok, &stdout)
}

pub(super) fn handle_git_log_output(
    status_ok: bool,
    stdout: &[u8],
    policy: &TextHygienePolicy,
    require_dco: bool,
) -> Result<(), String> {
    if !status_ok {
        return Err("git-log-failed".to_owned());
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
pub(super) fn validate_git_patch_added_content_with_limit(
    patch: &str,
    policy: &TextHygienePolicy,
    max_added_bytes: usize,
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
                let next_total = total_added_bytes
                    .saturating_add(rest.len())
                    .saturating_add(1);
                if next_total > max_added_bytes {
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

pub(super) fn handle_git_patch_output_with_limits(
    status_ok: bool,
    stdout: &[u8],
    policy: &TextHygienePolicy,
    max_stdout_bytes: usize,
    max_added_bytes: usize,
) -> Result<(), String> {
    if !status_ok {
        return Err("git-log-failed".to_owned());
    }
    if stdout.len() > max_stdout_bytes {
        return Err("oversized-hygiene-input".to_owned());
    }
    let text =
        std::str::from_utf8(stdout).map_err(|_| "invalid-utf8-repository-file".to_owned())?;
    validate_git_patch_added_content_with_limit(text, policy, max_added_bytes)
}

pub(super) fn handle_git_patch_output(
    status_ok: bool,
    stdout: &[u8],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    handle_git_patch_output_with_limits(
        status_ok,
        stdout,
        policy,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_HYGIENE_FILE_BYTES,
    )
}

pub(super) fn handle_git_name_only_output(
    status_ok: bool,
    stdout: &[u8],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    if !status_ok {
        return Err("git-log-failed".to_owned());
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

/// Extract case-folded author, committer, and contributor trailer (`Co-authored-by`,
/// `Signed-off-by`, `Authored-by`, `Committed-by`) identities (names and emails) across
/// `base..head` (resolved via `git merge-base`).
/// Fails closed with `"commit-identity-unavailable"` if Git metadata cannot be verified.
pub(crate) fn collect_commit_range_identities(
    repo_root: &Path,
    base_rev: &str,
    head_rev: &str,
) -> Result<BTreeSet<String>, String> {
    if !repo_root.join(".git").exists() {
        return Err("commit-identity-unavailable".to_owned());
    }
    let head_oid = verify_git_commit_rev(repo_root, head_rev)
        .map_err(|_| "commit-identity-unavailable".to_owned())?;
    let base_oid = verify_git_commit_rev(repo_root, base_rev)
        .map_err(|_| "commit-identity-unavailable".to_owned())?;
    let effective_range = resolve_git_merge_base_range(repo_root, &base_oid, &head_oid)
        .map_err(|_| "commit-identity-unavailable".to_owned())?;
    let mut cmd = git_command(repo_root);
    cmd.args([
        "log",
        "--no-color",
        "--format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x00",
        "--end-of-options",
        &effective_range,
    ]);
    let (ok, stdout) =
        run_git_command_bounded(&mut cmd, MAX_HYGIENE_FILE_BYTES, MAX_GIT_STDERR_BYTES)
            .map_err(|_| "commit-identity-unavailable".to_owned())?;
    if !ok {
        return Err("commit-identity-unavailable".to_owned());
    }
    let stdout_text =
        std::str::from_utf8(&stdout).map_err(|_| "commit-identity-unavailable".to_owned())?;
    parse_commit_identities(stdout_text)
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

    let mut log_cmd = git_command(repo_root);
    log_cmd.args([
        "log",
        "--no-color",
        "--format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x00",
        "--end-of-options",
        &effective_range,
    ]);
    let (log_ok, log_stdout) = run_git_command_bounded(
        &mut log_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    handle_git_log_output(log_ok, &log_stdout, policy, require_dco)?;

    let mut paths_cmd = git_command(repo_root);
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
    let (paths_ok, paths_stdout) = run_git_command_bounded(
        &mut paths_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    handle_git_name_only_output(paths_ok, &paths_stdout, policy)?;

    let mut raw_cmd = git_command(repo_root);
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
    let (raw_ok, raw_stdout) = run_git_command_bounded(
        &mut raw_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !raw_ok {
        return Err("git-log-failed".to_owned());
    }
    let historical_blobs = parse_git_raw_added_blobs(&raw_stdout)?;
    validate_git_historical_blobs(repo_root, &historical_blobs, policy)?;

    let mut patch_cmd = git_command(repo_root);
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
    let (patch_ok, patch_stdout) = run_git_command_bounded(
        &mut patch_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    handle_git_patch_output(patch_ok, &patch_stdout, policy)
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

/// Validate every historical added/modified blob in `entries` using the same file policy
/// (size limits, binary rejection, strict UTF-8, control chars, bidi controls, neutrality)
/// applied to working-tree files.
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
    let mut seen = BTreeSet::new();
    let mut total_bytes = 0usize;
    let mut scan_cache = TreeScanCache::default();
    for (new_mode, new_oid, path) in entries {
        if new_mode == "160000" {
            return Err("unsupported-gitlink-entry".to_owned());
        }
        if new_oid.bytes().all(|b| b == b'0') {
            continue;
        }
        if !seen.insert((new_oid.as_str(), path.as_str())) {
            continue;
        }
        let mut cat_cmd = git_command(repo_root);
        cat_cmd.args(["cat-file", "blob", new_oid]);
        let (ok, blob_bytes) =
            run_git_command_bounded(&mut cat_cmd, max_file_bytes, MAX_GIT_STDERR_BYTES)?;
        if !ok {
            return Err("git-log-failed".to_owned());
        }
        total_bytes = total_bytes.saturating_add(blob_bytes.len());
        if total_bytes > max_aggregate_bytes {
            return Err("oversized-hygiene-input".to_owned());
        }
        if new_mode == "120000" {
            let target = std::str::from_utf8(&blob_bytes)
                .map_err(|_| "invalid-utf8-repository-file".to_owned())?;
            validate_text_neutrality_with_policy_cached(target, policy, &mut scan_cache)?;
        } else {
            validate_file_bytes_content_cached(
                Path::new(path),
                &blob_bytes,
                policy,
                &mut scan_cache,
            )?;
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

/// Validate raw file bytes against the full repository file policy: text neutrality,
/// bidi controls, binary file rejection, strict UTF-8, and control-character rejection.
fn validate_file_bytes_content_cached(
    path: &Path,
    bytes: &[u8],
    policy: &TextHygienePolicy,
    scan_cache: &mut TreeScanCache,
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
        policy,
        total_bytes,
        max_file_bytes,
        max_aggregate_bytes,
        &mut scan_cache,
    )
}

fn scan_file_bytes_with_budget_cached(
    path: &Path,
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
    validate_file_bytes_content_cached(path, &bytes, policy, scan_cache)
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
    let mut total_bytes = 0usize;
    let mut scan_cache = TreeScanCache::default();
    for raw_rel in raw_nul_paths.split(|&b| b == 0) {
        if raw_rel.is_empty() {
            continue;
        }
        let rel = std::str::from_utf8(raw_rel).map_err(|_| "non-utf8-tracked-path".to_owned())?;
        validate_text_neutrality_with_policy_cached(rel, policy, &mut scan_cache)?;
        let full = dir.join(rel);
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
            scan_file_bytes_with_budget_cached(
                &full,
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
        let mut cmd = git_command_with_bin(git_bin, dir);
        cmd.args(["ls-files", "-z"]);
        let (ok, stdout) =
            run_git_command_bounded(&mut cmd, MAX_HYGIENE_FILE_BYTES, MAX_GIT_STDERR_BYTES)
                .map_err(|e| {
                    if let Some(rest) = e.strip_prefix("io-error: ") {
                        format!("git-ls-files-spawn-failed: {rest}")
                    } else {
                        e
                    }
                })?;
        if !ok {
            return Err("git-ls-files-failed".to_owned());
        }
        return scan_git_ls_files_output(dir, &stdout, policy);
    }
    let mut total_bytes = 0usize;
    let mut scan_cache = TreeScanCache::default();
    scan_dir_no_symlinks_with_budget_cached(dir, policy, true, &mut total_bytes, &mut scan_cache)
}

#[cfg(test)]
pub(super) fn scan_dir_no_symlinks(
    dir: &Path,
    policy: &TextHygienePolicy,
    is_root: bool,
) -> Result<(), String> {
    let mut total_bytes = 0usize;
    let mut scan_cache = TreeScanCache::default();
    scan_dir_no_symlinks_with_budget_cached(dir, policy, is_root, &mut total_bytes, &mut scan_cache)
}

fn scan_dir_no_symlinks_with_budget_cached(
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
            scan_dir_no_symlinks_with_budget_cached(&path, policy, false, total_bytes, scan_cache)?;
        } else if file_type.is_file() {
            scan_file_bytes_with_budget_cached(
                &path,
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

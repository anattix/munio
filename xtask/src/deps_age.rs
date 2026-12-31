//! Dependency minimum publish-age intake gate (`xtask deps-age`).
//!
//! Enforces that every newly added or version-bumped registry crate in `Cargo.lock` relative to a
//! base Git revision has been published for at least `[dependency_updates].minimum_publish_age_days`
//! days unless covered by a valid, unexpired, security-approved `kind = "dependency-age"` exception
//! in `governance/exceptions.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::evidence::{JsonValue, parse_json_strict, strip_toml_comment};
use crate::hygiene::unquote_toml_string;
use crate::policy::{
    ValidatedDependencyAgeException, civil_from_unix_days, validate_governance_exceptions,
};

const SECONDS_PER_DAY: u64 = 86_400;

/// Compute Unix days since `1970-01-01` from a validated Gregorian calendar date.
pub(crate) fn days_from_civil_utc(year: u32, month: u32, day: u32) -> Result<u64, String> {
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return Err("invalid-rfc3339-timestamp".to_owned()),
    };
    if year < 1970 || day == 0 || day > max_day {
        return Err("invalid-rfc3339-timestamp".to_owned());
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let unix_days = era * 146_097 + doe - 719_468;
    u64::try_from(unix_days).map_err(|_| "invalid-rfc3339-timestamp".to_owned())
}

/// Parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|+00:00|-00:00)`) into whole
/// Unix epoch seconds.
pub(crate) fn parse_rfc3339_utc_unix(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let without_tz = if let Some(s) = trimmed.strip_suffix('Z') {
        s
    } else if let Some(s) = trimmed.strip_suffix("+00:00") {
        s
    } else if let Some(s) = trimmed.strip_suffix("-00:00") {
        s
    } else {
        return Err("invalid-rfc3339-timestamp".to_owned());
    };
    let core = match without_tz.split_once('.') {
        Some((head, frac)) => {
            if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid-rfc3339-timestamp".to_owned());
            }
            head
        }
        None => without_tz,
    };
    let bytes = core.as_bytes();
    if bytes.len() != 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err("invalid-rfc3339-timestamp".to_owned());
    }
    let parse_u32 = |range: std::ops::Range<usize>| -> Result<u32, String> {
        let slice = core
            .get(range)
            .ok_or_else(|| "invalid-rfc3339-timestamp".to_owned())?;
        if !slice.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid-rfc3339-timestamp".to_owned());
        }
        slice
            .parse::<u32>()
            .map_err(|_| "invalid-rfc3339-timestamp".to_owned())
    };
    let year = parse_u32(0..4)?;
    let month = parse_u32(5..7)?;
    let day = parse_u32(8..10)?;
    let hour = parse_u32(11..13)?;
    let minute = parse_u32(14..16)?;
    let second = parse_u32(17..19)?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err("invalid-rfc3339-timestamp".to_owned());
    }
    let days = days_from_civil_utc(year, month, day)?;
    let day_secs = days
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| "invalid-rfc3339-timestamp".to_owned())?;
    let time_secs = u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second);
    day_secs
        .checked_add(time_secs)
        .ok_or_else(|| "invalid-rfc3339-timestamp".to_owned())
}

/// Extract all `(name, version)` pairs for registry packages (`source = "registry+..."`) from a
/// `Cargo.lock` document.
pub(crate) fn parse_cargo_lock_registry_packages(
    lock_toml: &str,
) -> Result<BTreeSet<(String, String)>, String> {
    #[derive(Default)]
    struct PkgDraft {
        name: Option<String>,
        version: Option<String>,
        source: Option<String>,
    }

    let flush =
        |draft: Option<PkgDraft>, out: &mut BTreeSet<(String, String)>| -> Result<(), String> {
            let Some(pkg) = draft else {
                return Ok(());
            };
            let name = pkg
                .name
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "malformed-cargo-lock".to_owned())?;
            let version = pkg
                .version
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "malformed-cargo-lock".to_owned())?;
            if pkg
                .source
                .as_deref()
                .is_some_and(|src| src.starts_with("registry+"))
            {
                let _ = out.insert((name, version));
            }
            Ok(())
        };

    let mut out = BTreeSet::new();
    let mut current: Option<PkgDraft> = None;
    let mut in_array = false;
    for raw_line in lock_toml.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if in_array {
            if trimmed.ends_with(']') {
                in_array = false;
            }
            continue;
        }
        if trimmed == "[[package]]" {
            flush(current.take(), &mut out)?;
            current = Some(PkgDraft::default());
            continue;
        }
        if trimmed.starts_with('[') {
            flush(current.take(), &mut out)?;
            continue;
        }
        let Some(draft) = current.as_mut() else {
            continue;
        };
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        if val.starts_with('[') && !val.ends_with(']') {
            in_array = true;
            continue;
        }
        match key {
            "name" => {
                let s =
                    unquote_toml_string(val).ok_or_else(|| "malformed-cargo-lock".to_owned())?;
                if draft.name.replace(s.to_owned()).is_some() {
                    return Err("malformed-cargo-lock".to_owned());
                }
            }
            "version" => {
                let s =
                    unquote_toml_string(val).ok_or_else(|| "malformed-cargo-lock".to_owned())?;
                if draft.version.replace(s.to_owned()).is_some() {
                    return Err("malformed-cargo-lock".to_owned());
                }
            }
            "source" => {
                let s =
                    unquote_toml_string(val).ok_or_else(|| "malformed-cargo-lock".to_owned())?;
                if draft.source.replace(s.to_owned()).is_some() {
                    return Err("malformed-cargo-lock".to_owned());
                }
            }
            _ => {}
        }
    }
    flush(current.take(), &mut out)?;
    Ok(out)
}

/// Compute sorted `(name, version)` registry packages added or version-changed in `head` compared
/// to `base`.
pub(crate) fn added_or_changed_registry_packages(
    base: &BTreeSet<(String, String)>,
    head: &BTreeSet<(String, String)>,
) -> Vec<(String, String)> {
    head.difference(base).cloned().collect()
}

/// Parse `[dependency_updates].minimum_publish_age_days` from `ci/gates.toml`.
pub(crate) fn parse_minimum_publish_age_days(gates_toml: &str) -> Result<u64, String> {
    let mut section = "";
    let mut found: Option<u64> = None;
    for raw_line in gates_toml.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed.trim_matches(|c| c == '[' || c == ']').trim();
            continue;
        }
        if section == "dependency_updates"
            && let Some((lhs, rhs)) = trimmed.split_once('=')
            && lhs.trim() == "minimum_publish_age_days"
        {
            let days = rhs
                .trim()
                .parse::<u64>()
                .map_err(|_| "invalid-minimum-publish-age".to_owned())?;
            if days == 0 || found.replace(days).is_some() {
                return Err("invalid-minimum-publish-age".to_owned());
            }
        }
    }
    found.ok_or_else(|| "invalid-minimum-publish-age".to_owned())
}

fn is_valid_crate_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && name.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
}

fn is_valid_crate_version(version: &str) -> bool {
    !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        && version.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

/// Compute Cargo's sparse index relative path for `crate_name`.
pub(crate) fn sparse_index_rel_path(crate_name: &str) -> Result<PathBuf, String> {
    if !is_valid_crate_name(crate_name) {
        return Err("invalid-crate-name".to_owned());
    }
    let lower = crate_name.to_ascii_lowercase();
    let rel = match lower.len() {
        1 => PathBuf::from("1").join(&lower),
        2 => PathBuf::from("2").join(&lower),
        3 => PathBuf::from("3").join(&lower[..1]).join(&lower),
        _ => PathBuf::from(&lower[..2]).join(&lower[2..4]).join(&lower),
    };
    Ok(rel)
}

/// Extract the Unix `pubtime` for `(crate_name, version)` from a Cargo sparse index cache blob
/// (NUL-separated binary `.cache` file or newline-delimited sparse index JSON lines).
pub(crate) fn parse_sparse_index_pubtime(
    raw_bytes: &[u8],
    crate_name: &str,
    version: &str,
) -> Option<u64> {
    for chunk in raw_bytes.split(|&b| b == 0 || b == b'\n') {
        let Ok(text) = std::str::from_utf8(chunk) else {
            continue;
        };
        let trimmed = text.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(JsonValue::Object(obj)) = parse_json_strict(trimmed) else {
            continue;
        };
        let name_matches = matches!(
            obj.get("name"),
            Some(JsonValue::String(name)) if name.eq_ignore_ascii_case(crate_name)
        );
        let vers_matches = matches!(
            obj.get("vers"),
            Some(JsonValue::String(vers)) if vers == version
        );
        if name_matches
            && vers_matches
            && let Some(JsonValue::String(pubtime)) = obj.get("pubtime")
            && let Ok(ts) = parse_rfc3339_utc_unix(pubtime)
        {
            return Some(ts);
        }
    }
    None
}

/// Build the strict HTTPS crates.io API URL for a single crate version.
pub(crate) fn crates_io_version_url(crate_name: &str, version: &str) -> Result<String, String> {
    if !is_valid_crate_name(crate_name) || !is_valid_crate_version(version) {
        return Err("dependency-publish-age-unknown".to_owned());
    }
    Ok(format!(
        "https://crates.io/api/v1/crates/{crate_name}/{version}"
    ))
}

/// Construct the hardened `curl` argument list used for crates.io publish-time fallback queries.
pub(crate) fn crates_io_curl_args(url: &str) -> [&str; 11] {
    [
        "-fsSL",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--connect-timeout",
        "15",
        "--max-time",
        "30",
        "-H",
        "User-Agent: munio-xtask-deps-age",
        url,
    ]
}

/// Parse `version.created_at` from a crates.io `/api/v1/crates/<name>/<version>` JSON response.
pub(crate) fn parse_crates_io_version_created_at(body: &str) -> Result<u64, String> {
    let parsed =
        parse_json_strict(body).map_err(|_| "dependency-publish-age-unknown".to_owned())?;
    let JsonValue::Object(root) = parsed else {
        return Err("dependency-publish-age-unknown".to_owned());
    };
    let Some(JsonValue::Object(version)) = root.get("version") else {
        return Err("dependency-publish-age-unknown".to_owned());
    };
    let Some(JsonValue::String(created_at)) = version.get("created_at") else {
        return Err("dependency-publish-age-unknown".to_owned());
    };
    parse_rfc3339_utc_unix(created_at).map_err(|_| "dependency-publish-age-unknown".to_owned())
}

/// Parse a deterministic JSON fixture mapping `"<name>@<version>"` to RFC 3339 UTC publish
/// timestamps.
pub(crate) fn parse_pubtime_fixture_map(json_text: &str) -> Result<BTreeMap<String, u64>, String> {
    let parsed = parse_json_strict(json_text).map_err(|_| "invalid-pubtime-fixture".to_owned())?;
    let JsonValue::Object(root) = parsed else {
        return Err("invalid-pubtime-fixture".to_owned());
    };
    let mut map = BTreeMap::new();
    for (key, value) in root {
        let JsonValue::String(ts_raw) = value else {
            return Err("invalid-pubtime-fixture".to_owned());
        };
        let ts =
            parse_rfc3339_utc_unix(&ts_raw).map_err(|_| "invalid-pubtime-fixture".to_owned())?;
        let _ = map.insert(key, ts);
    }
    Ok(map)
}

/// Resolve a crate version's publish timestamp from any sparse index cache under `cargo_home`.
pub(crate) fn lookup_pubtime_in_cargo_home(
    cargo_home: &Path,
    crate_name: &str,
    version: &str,
) -> Option<u64> {
    let rel = sparse_index_rel_path(crate_name).ok()?;
    let index_root = cargo_home.join("registry").join("index");
    let entries = fs::read_dir(&index_root).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.starts_with("index.crates.io-"))
        })
        .collect();
    dirs.sort();
    for index_dir in dirs {
        let cache_file = index_dir.join(".cache").join(&rel);
        if let Ok(bytes) = fs::read(&cache_file)
            && let Some(ts) = parse_sparse_index_pubtime(&bytes, crate_name, version)
        {
            return Some(ts);
        }
    }
    None
}

fn fetch_crates_io_pubtime_with_bin(
    curl_bin: &Path,
    crate_name: &str,
    version: &str,
) -> Result<u64, String> {
    let url = crates_io_version_url(crate_name, version)?;
    let args = crates_io_curl_args(&url);
    let output = Command::new(curl_bin)
        .args(args)
        .output()
        .map_err(|_| "dependency-publish-age-unknown".to_owned())?;
    if !output.status.success() {
        return Err("dependency-publish-age-unknown".to_owned());
    }
    let body = String::from_utf8(output.stdout)
        .map_err(|_| "dependency-publish-age-unknown".to_owned())?;
    parse_crates_io_version_created_at(&body)
}

fn read_git_file_at_rev_with_bin(
    git_bin: &Path,
    repo_root: &Path,
    diff_base: &str,
    rel_path: &str,
    err_code: &'static str,
) -> Result<String, String> {
    let spec = format!("{diff_base}:{rel_path}");
    let output = Command::new(git_bin)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_LAZY_FETCH", "1")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("core.pager=cat")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .arg("--no-replace-objects")
        .arg("-C")
        .arg(repo_root)
        .arg("show")
        .arg(&spec)
        .output()
        .map_err(|_| err_code.to_owned())?;
    if !output.status.success() {
        return Err(err_code.to_owned());
    }
    String::from_utf8(output.stdout).map_err(|_| err_code.to_owned())
}

/// Evaluate the minimum publish-age rule over `added_or_changed` registry packages.
pub(crate) fn evaluate_dependency_publish_ages<F>(
    added_or_changed: &[(String, String)],
    min_age_days: u64,
    as_of_unix: u64,
    active_exceptions: &[ValidatedDependencyAgeException],
    mut resolve_pubtime: F,
) -> Result<(), String>
where
    F: FnMut(&str, &str) -> Result<u64, String>,
{
    let min_age_secs = min_age_days
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| "invalid-minimum-publish-age".to_owned())?;
    for (name, version) in added_or_changed {
        let exempted = active_exceptions
            .iter()
            .any(|exc| exc.package == *name && exc.version == *version);
        if exempted {
            continue;
        }
        let pubtime_unix = resolve_pubtime(name, version)?;
        let required_unix = pubtime_unix
            .checked_add(min_age_secs)
            .ok_or_else(|| "dependency-publish-age-unknown".to_owned())?;
        if as_of_unix < required_unix {
            return Err(format!("dependency-publish-age: {name} {version}"));
        }
    }
    Ok(())
}

fn resolve_cargo_home_path_from(
    cargo_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    userprofile: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if let Some(ch) = cargo_home.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(ch));
    }
    home.filter(|v| !v.is_empty())
        .or_else(|| userprofile.filter(|v| !v.is_empty()))
        .map(|h| PathBuf::from(h).join(".cargo"))
}

fn resolve_cargo_home_path() -> Option<PathBuf> {
    resolve_cargo_home_path_from(
        std::env::var_os("CARGO_HOME"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

/// Execute `xtask deps-age --check` against `repo_root` and `diff_base`.
pub(crate) fn run_deps_age_check(
    repo_root: &Path,
    diff_base: &str,
    as_of: Option<&str>,
    pubtime_fixture: Option<&Path>,
    offline: bool,
) -> Result<(), String> {
    let cargo_home = resolve_cargo_home_path();
    run_deps_age_check_with_bins(
        repo_root,
        diff_base,
        as_of,
        pubtime_fixture,
        offline,
        cargo_home.as_deref(),
        Path::new("git"),
        Path::new("curl"),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal dependency-injection seam keeps git/curl/CARGO_HOME hermetic in unit tests without mutating process env."
)]
fn run_deps_age_check_with_bins(
    repo_root: &Path,
    diff_base: &str,
    as_of: Option<&str>,
    pubtime_fixture: Option<&Path>,
    offline: bool,
    cargo_home: Option<&Path>,
    git_bin: &Path,
    curl_bin: &Path,
) -> Result<(), String> {
    let as_of_unix = match as_of {
        Some(raw) => parse_rfc3339_utc_unix(raw)?,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system-clock-before-unix-epoch".to_owned())?
            .as_secs(),
    };
    let as_of_days = i64::try_from(as_of_unix / SECONDS_PER_DAY)
        .map_err(|_| "system-clock-overflow".to_owned())?;
    let as_of_date = civil_from_unix_days(as_of_days);

    // Read policy thresholds and approved `dependency-age` exceptions strictly from `diff_base`
    // so a candidate PR cannot self-approve a bypass or weaken `minimum_publish_age_days` in the
    // same change that introduces a freshly published crate.
    let gates_toml = read_git_file_at_rev_with_bin(
        git_bin,
        repo_root,
        diff_base,
        "ci/gates.toml",
        "git-diff-base-governance-unavailable",
    )?;
    let min_age_days = parse_minimum_publish_age_days(&gates_toml)?;

    let exceptions_toml = read_git_file_at_rev_with_bin(
        git_bin,
        repo_root,
        diff_base,
        "governance/exceptions.toml",
        "git-diff-base-governance-unavailable",
    )?;
    let identities_toml = read_git_file_at_rev_with_bin(
        git_bin,
        repo_root,
        diff_base,
        "governance/identities.toml",
        "git-diff-base-governance-unavailable",
    )?;
    let validated_exceptions =
        validate_governance_exceptions(repo_root, &exceptions_toml, &identities_toml, as_of_date)?;
    let active_dep_exceptions: Vec<ValidatedDependencyAgeException> = validated_exceptions
        .into_iter()
        .filter_map(|exc| exc.dependency_age)
        .collect();

    let head_lock_toml =
        fs::read_to_string(repo_root.join("Cargo.lock")).map_err(|e| format!("io-error: {e}"))?;
    let base_lock_toml = read_git_file_at_rev_with_bin(
        git_bin,
        repo_root,
        diff_base,
        "Cargo.lock",
        "git-diff-base-cargo-lock-unavailable",
    )?;
    let base_pkgs = parse_cargo_lock_registry_packages(&base_lock_toml)?;
    let head_pkgs = parse_cargo_lock_registry_packages(&head_lock_toml)?;
    let changed = added_or_changed_registry_packages(&base_pkgs, &head_pkgs);
    if changed.is_empty() {
        return Ok(());
    }

    let fixture_map = match pubtime_fixture {
        Some(path) => {
            let raw = fs::read_to_string(path).map_err(|e| format!("io-error: {e}"))?;
            Some(parse_pubtime_fixture_map(&raw)?)
        }
        None => None,
    };

    evaluate_dependency_publish_ages(
        &changed,
        min_age_days,
        as_of_unix,
        &active_dep_exceptions,
        |name, version| {
            if let Some(map) = fixture_map.as_ref() {
                let key = format!("{name}@{version}");
                return map
                    .get(&key)
                    .copied()
                    .ok_or_else(|| "dependency-publish-age-unknown".to_owned());
            }
            if let Some(home) = cargo_home
                && let Some(ts) = lookup_pubtime_in_cargo_home(home, name, version)
            {
                return Ok(ts);
            }
            if offline {
                return Err("dependency-publish-age-unknown".to_owned());
            }
            fetch_crates_io_pubtime_with_bin(curl_bin, name, version)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Result<Self, String> {
            let base = std::env::var_os("MUNIO_TEST_TMPDIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let pid = std::process::id();
            for _ in 0..64 {
                let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                let candidate = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
                #[cfg(unix)]
                let builder = {
                    use std::os::unix::fs::DirBuilderExt as _;
                    let mut b = fs::DirBuilder::new();
                    b.mode(0o700);
                    b
                };
                #[cfg(not(unix))]
                let builder = fs::DirBuilder::new();
                match builder.create(&candidate) {
                    Ok(()) => return Ok(Self(candidate)),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(format!("mkdir failed: {e}")),
                }
            }
            Err("mkdir exhausted".to_owned())
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rfc3339_utc_unix_parses_valid_dates_leap_years_and_rejects_invalid() {
        assert_eq!(parse_rfc3339_utc_unix("1970-01-01T00:00:00Z"), Ok(0));
        assert_eq!(
            parse_rfc3339_utc_unix("2025-02-28T00:00:00Z"),
            Ok(1_740_700_800)
        );
        assert_eq!(
            parse_rfc3339_utc_unix("2024-02-29T23:59:59+00:00"),
            Ok(1_709_251_199)
        );
        assert_eq!(
            parse_rfc3339_utc_unix("2000-02-29T00:00:00-00:00"),
            Ok(951_782_400)
        );
        assert_eq!(
            parse_rfc3339_utc_unix("2026-09-10T01:11:38.500809Z"),
            Ok(1_789_002_698)
        );
        assert_eq!(
            parse_rfc3339_utc_unix("2026-04-30T12:34:56.123456789Z"),
            Ok(1_777_552_496)
        );
        for bad in [
            "",
            "2026-09-10",
            "2026-09-10T01:11:38+02:00",
            "2026-09-10T01:11:38.Z",
            "2026-09-10T01:11:38.1234567890Z",
            "2026-09-10T01:11:38.12aZ",
            "1969-12-31T23:59:59Z",
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-00-10T00:00:00Z",
            "2026-13-10T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026/01-01T00:00:00Z",
            "2026-01/01T00:00:00Z",
            "2026/01/01T00:00:00Z",
            "2026-01-01 00:00:00Z",
            "202a-01-01T00:00:00Z",
            "2026-01-01T00-00:00Z",
            "2026-01-01T00:00-00Z",
        ] {
            assert_eq!(
                parse_rfc3339_utc_unix(bad),
                Err("invalid-rfc3339-timestamp".to_owned()),
                "expected invalid timestamp: {bad}"
            );
        }
    }

    #[test]
    fn cargo_lock_parsing_and_diff_isolate_registry_additions_and_bumps() {
        let base_lock = r#"
version = 4

[[package]]
name = "munio-contracts"
version = "0.1.0"
dependencies = [
 "bitflags",
]

[[package]]
name = "bitflags"
version = "2.13.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaa"

[[package]]
name = "cfg-if"
version = "1.0.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let head_lock = r#"
version = 4

[[package]]
name = "munio-contracts"
version = "0.2.0"

[[package]]
name = "bitflags"
version = "2.13.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbbb"

[[package]]
name = "cfg-if"
version = "1.0.5"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "errno"
version = "0.3.15"
dependencies = ["cfg-if"]
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "local-git"
version = "0.1.0"
source = "git+https://example.com/repo.git"
"#;
        let base = parse_cargo_lock_registry_packages(base_lock).unwrap_or_default();
        let head = parse_cargo_lock_registry_packages(head_lock).unwrap_or_default();
        assert_eq!(base.len(), 2);
        assert_eq!(head.len(), 3);
        let diff = added_or_changed_registry_packages(&base, &head);
        assert_eq!(
            diff,
            vec![
                ("bitflags".to_owned(), "2.13.2".to_owned()),
                ("errno".to_owned(), "0.3.15".to_owned()),
            ]
        );
        for bad in [
            "[[package]]\nname = \"x\"\n",
            "[[package]]\nversion = \"1.0.0\"\n",
            "[[package]]\nname = \"x\"\nname = \"y\"\nversion = \"1.0.0\"\n",
            "[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nversion = \"2.0.0\"\n",
            "[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"a\"\nsource = \"b\"\n",
            "[[package]]\nname = unquoted\nversion = \"1.0.0\"\n",
            "[[package]]\nname = \"x\"\nversion = unquoted\n",
            "[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = unquoted\n",
        ] {
            assert_eq!(
                parse_cargo_lock_registry_packages(bad),
                Err("malformed-cargo-lock".to_owned()),
                "expected malformed Cargo.lock: {bad}"
            );
        }
    }

    #[test]
    fn sparse_index_paths_and_cache_lookup_cover_all_name_lengths() -> Result<(), String> {
        assert_eq!(sparse_index_rel_path("a")?, PathBuf::from("1/a"));
        assert_eq!(sparse_index_rel_path("ab")?, PathBuf::from("2/ab"));
        assert_eq!(sparse_index_rel_path("Abc")?, PathBuf::from("3/a/abc"));
        assert_eq!(
            sparse_index_rel_path("BitFlags")?,
            PathBuf::from("bi/tf/bitflags")
        );
        assert_eq!(
            sparse_index_rel_path("my-crate")?,
            PathBuf::from("my/-c/my-crate")
        );
        assert_eq!(
            sparse_index_rel_path("my_crate")?,
            PathBuf::from("my/_c/my_crate")
        );
        for bad in ["", "1bad", "bad/name", "bad..name"] {
            assert_eq!(
                sparse_index_rel_path(bad),
                Err("invalid-crate-name".to_owned())
            );
        }

        let dir = TempDir::new("munio-deps-age-cache")?;
        let other_cache_dir = dir
            .path()
            .join("registry/index/other-registry/.cache/bi/tf");
        fs::create_dir_all(&other_cache_dir).map_err(|e| e.to_string())?;
        let mut blob = Vec::new();
        blob.extend_from_slice(b"\x03\x02etag\x00");
        blob.extend_from_slice(b"2.13.1\x00{\"name\":\"bitflags\",\"vers\":\"2.13.1\",\"pubtime\":\"2026-09-01T00:00:00Z\"}\x00");
        blob.extend_from_slice(b"2.13.2\x00{\"name\":\"bitflags\",\"vers\":\"2.13.2\",\"pubtime\":\"2026-09-10T01:11:38Z\"}\x00");
        fs::write(other_cache_dir.join("bitflags"), &blob).map_err(|e| e.to_string())?;
        // Non-crates.io index directories must be ignored even when they contain matching JSON.
        assert_eq!(
            lookup_pubtime_in_cargo_home(dir.path(), "bitflags", "2.13.2"),
            None
        );

        let cache_dir = dir
            .path()
            .join("registry/index/index.crates.io-1949cf8c6b5b557f/.cache/bi/tf");
        fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
        fs::write(cache_dir.join("bitflags"), &blob).map_err(|e| e.to_string())?;

        assert_eq!(
            lookup_pubtime_in_cargo_home(dir.path(), "bitflags", "2.13.2"),
            Some(1_789_002_698)
        );
        assert_eq!(
            lookup_pubtime_in_cargo_home(dir.path(), "bitflags", "9.9.9"),
            None
        );
        assert_eq!(
            lookup_pubtime_in_cargo_home(dir.path(), "other", "1.0.0"),
            None
        );
        Ok(())
    }

    #[test]
    fn crates_io_url_args_and_json_parser_enforce_strict_contracts() {
        assert_eq!(
            crates_io_version_url("bitflags", "2.13.2"),
            Ok("https://crates.io/api/v1/crates/bitflags/2.13.2".to_owned())
        );
        assert_eq!(
            crates_io_version_url("bitflags", "2.13.2-rc.1+build"),
            Ok("https://crates.io/api/v1/crates/bitflags/2.13.2-rc.1+build".to_owned())
        );
        assert_eq!(
            crates_io_version_url("../evil", "1.0.0"),
            Err("dependency-publish-age-unknown".to_owned())
        );
        for bad_ver in ["", "../1.0.0", "v1.0.0", "1.0.0!"] {
            assert_eq!(
                crates_io_version_url("bitflags", bad_ver),
                Err("dependency-publish-age-unknown".to_owned()),
                "expected invalid crate version: {bad_ver}"
            );
        }
        let args = crates_io_curl_args("https://crates.io/api/v1/crates/bitflags/2.13.2");
        assert_eq!(args[0], "-fsSL");
        assert_eq!(args[2], "=https");
        assert_eq!(args[3], "--tlsv1.2");
        assert_eq!(args[10], "https://crates.io/api/v1/crates/bitflags/2.13.2");

        let ok_body = r#"{"version":{"num":"2.13.2","created_at":"2026-09-10T01:11:38.500809Z"}}"#;
        assert_eq!(
            parse_crates_io_version_created_at(ok_body),
            Ok(1_789_002_698)
        );
        for bad in [
            "not-json",
            "[]",
            "{}",
            r#"{"version":{}}"#,
            r#"{"version":{"created_at":"bad"}}"#,
        ] {
            assert_eq!(
                parse_crates_io_version_created_at(bad),
                Err("dependency-publish-age-unknown".to_owned())
            );
        }
    }

    #[test]
    fn minimum_age_parser_fixture_parser_and_evaluator_enforce_exact_boundaries() {
        assert_eq!(
            parse_minimum_publish_age_days(
                "[dependency_updates]\nnotes = [\"ok\"]\nminimum_publish_age_days = 7\n"
            ),
            Ok(7)
        );
        assert_eq!(
            parse_minimum_publish_age_days(
                "[other]\nminimum_publish_age_days = 99\n[dependency_updates]\nminimum_publish_age_days = 7\n"
            ),
            Ok(7)
        );
        for bad in [
            "",
            "[dependency_updates]\nminimum_publish_age_days = 0\n",
            "[dependency_updates]\nminimum_publish_age_days = abc\n",
            "[dependency_updates]\nminimum_publish_age_days = 7\nminimum_publish_age_days = 7\n",
        ] {
            assert_eq!(
                parse_minimum_publish_age_days(bad),
                Err("invalid-minimum-publish-age".to_owned())
            );
        }

        let fixture = parse_pubtime_fixture_map(r#"{"bitflags@2.13.2":"2026-12-20T00:00:00Z"}"#);
        assert!(fixture.is_ok());
        assert_eq!(
            parse_pubtime_fixture_map("[]"),
            Err("invalid-pubtime-fixture".to_owned())
        );
        assert_eq!(
            parse_pubtime_fixture_map(r#"{"a@1.0.0":123}"#),
            Err("invalid-pubtime-fixture".to_owned())
        );
        assert_eq!(
            parse_pubtime_fixture_map(r#"{"a@1.0.0":"bad"}"#),
            Err("invalid-pubtime-fixture".to_owned())
        );

        let pub_ts = 1_700_000_000u64;
        let seven_days = 7 * SECONDS_PER_DAY;
        let changed = vec![("bitflags".to_owned(), "2.13.2".to_owned())];
        // One second short of 7 days fails closed.
        assert_eq!(
            evaluate_dependency_publish_ages(&changed, 7, pub_ts + seven_days - 1, &[], |_, _| {
                Ok(pub_ts)
            }),
            Err("dependency-publish-age: bitflags 2.13.2".to_owned())
        );
        // Exact 7-day boundary passes.
        assert_eq!(
            evaluate_dependency_publish_ages(&changed, 7, pub_ts + seven_days, &[], |_, _| {
                Ok(pub_ts)
            }),
            Ok(())
        );
        // Unknown publish time fails closed.
        assert_eq!(
            evaluate_dependency_publish_ages(&changed, 7, pub_ts + seven_days, &[], |_, _| {
                Err("dependency-publish-age-unknown".to_owned())
            }),
            Err("dependency-publish-age-unknown".to_owned())
        );
        // Valid matching exception bypasses age check (even when publish time is 1 second ago).
        let exc = vec![ValidatedDependencyAgeException {
            package: "bitflags".to_owned(),
            version: "2.13.2".to_owned(),
            advisory: "RUSTSEC-2026-0001".to_owned(),
            expires: (2027, 1, 10),
        }];
        assert_eq!(
            evaluate_dependency_publish_ages(&changed, 7, pub_ts + 1, &exc, |_, _| {
                Err("should-not-resolve".to_owned())
            }),
            Ok(())
        );
        // Mismatched version exception does not bypass.
        let wrong_ver = vec![ValidatedDependencyAgeException {
            package: "bitflags".to_owned(),
            version: "2.13.1".to_owned(),
            advisory: "RUSTSEC-2026-0001".to_owned(),
            expires: (2027, 1, 10),
        }];
        assert_eq!(
            evaluate_dependency_publish_ages(&changed, 7, pub_ts + 1, &wrong_ver, |_, _| {
                Ok(pub_ts)
            }),
            Err("dependency-publish-age: bitflags 2.13.2".to_owned())
        );
    }

    #[cfg(unix)]
    fn write_executable_script(path: &Path, body: &[u8]) -> Result<(), String> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o755)
            .open(path)
            .map_err(|e| e.to_string())?;
        f.write_all(body).map_err(|e| e.to_string())?;
        drop(f);

        // On Linux, a sibling test thread calling `fork()` while `f` was open for write
        // can momentarily hold a duplicate write descriptor until that child completes
        // `execve()`, causing `execve(path)` to return `ETXTBSY`. Once one probe avoids
        // `ExecutableFileBusy`, `i_writecount` is guaranteed zero for the inode's lifetime.
        for _ in 0..100 {
            match Command::new(path).output() {
                Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Ok(_) | Err(_) => return Ok(()),
            }
        }
        Err(format!("executable-file-busy-timeout: {}", path.display()))
    }

    #[cfg(unix)]
    #[test]
    fn curl_and_git_subprocess_helpers_fail_closed_and_parse_valid_output() -> Result<(), String> {
        let dir = TempDir::new("munio-deps-age-subproc")?;
        let ok_curl = dir.path().join("fake-curl-ok.sh");
        write_executable_script(
            &ok_curl,
            b"#!/bin/sh\nprintf '%s' '{\"version\":{\"created_at\":\"2026-09-10T01:11:38Z\"}}'\n",
        )?;
        assert_eq!(
            fetch_crates_io_pubtime_with_bin(&ok_curl, "bitflags", "2.13.2"),
            Ok(1_789_002_698)
        );

        let fail_curl = dir.path().join("fake-curl-fail.sh");
        write_executable_script(&fail_curl, b"#!/bin/sh\nexit 22\n")?;
        assert_eq!(
            fetch_crates_io_pubtime_with_bin(&fail_curl, "bitflags", "2.13.2"),
            Err("dependency-publish-age-unknown".to_owned())
        );

        let ok_git = dir.path().join("fake-git-ok.sh");
        write_executable_script(&ok_git, b"#!/bin/sh\nprintf 'version = 4\\n'\n")?;
        assert_eq!(
            read_git_file_at_rev_with_bin(
                &ok_git,
                dir.path(),
                "HEAD",
                "Cargo.lock",
                "git-diff-base-cargo-lock-unavailable",
            ),
            Ok("version = 4\n".to_owned())
        );

        let fail_git = dir.path().join("fake-git-fail.sh");
        write_executable_script(&fail_git, b"#!/bin/sh\nexit 128\n")?;
        assert_eq!(
            read_git_file_at_rev_with_bin(
                &fail_git,
                dir.path(),
                "HEAD",
                "Cargo.lock",
                "git-diff-base-cargo-lock-unavailable",
            ),
            Err("git-diff-base-cargo-lock-unavailable".to_owned())
        );
        Ok(())
    }

    #[test]
    fn cargo_home_resolution_and_edge_parsers_cover_all_branches() {
        use std::ffi::OsString;

        assert_eq!(
            resolve_cargo_home_path_from(
                Some(OsString::from("/custom/cargo")),
                Some(OsString::from("/home/u")),
                Some(OsString::from("C:\\Users\\u")),
            ),
            Some(PathBuf::from("/custom/cargo"))
        );
        assert_eq!(
            resolve_cargo_home_path_from(
                Some(OsString::new()),
                Some(OsString::from("/home/u")),
                Some(OsString::from("C:\\Users\\u")),
            ),
            Some(PathBuf::from("/home/u").join(".cargo"))
        );
        assert_eq!(
            resolve_cargo_home_path_from(
                None,
                Some(OsString::new()),
                Some(OsString::from("/win/u")),
            ),
            Some(PathBuf::from("/win/u").join(".cargo"))
        );
        assert_eq!(
            resolve_cargo_home_path_from(None, None, Some(OsString::new())),
            None
        );

        // Cargo.lock with `[metadata]` table after `[[package]]` and non-KV lines.
        let lock_with_metadata = "\
version = 4

[[package]]
name = \"alpha\"
version = \"1.0.0\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"
stray-line-without-equals

[metadata]
ignored = \"value\"
";
        assert_eq!(
            parse_cargo_lock_registry_packages(lock_with_metadata),
            Ok(BTreeSet::from([("alpha".to_owned(), "1.0.0".to_owned())]))
        );

        // Sparse index blob with invalid UTF-8 chunk and invalid JSON chunk before valid JSON.
        let mut blob = Vec::new();
        blob.extend_from_slice(&[0xff, 0xfe, 0]);
        blob.extend_from_slice(b"{not-valid-json\0");
        blob.extend_from_slice(
            br#"{"name":"alpha","vers":"1.0.0","pubtime":"2026-09-10T01:11:38Z"}"#,
        );
        assert_eq!(
            parse_sparse_index_pubtime(&blob, "alpha", "1.0.0"),
            Some(1_789_002_698)
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_deps_age_check_with_bins_enforces_fixture_cache_offline_exception_and_curl_paths()
    -> Result<(), String> {
        let dir = TempDir::new("munio-deps-age-e2e")?;
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("ci")).map_err(|e| e.to_string())?;
        fs::create_dir_all(repo.join("governance")).map_err(|e| e.to_string())?;

        fs::write(
            repo.join("ci/gates.toml"),
            "schema_version = 1\n\n[dependency_updates]\nminimum_publish_age_days = 7\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            repo.join("governance/identities.toml"),
            "schema_version = 1\n\n[roles]\nregistered = [\"lead\", \"security\"]\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            repo.join("governance/exceptions.toml"),
            "schema_version = 1\n",
        )
        .map_err(|e| e.to_string())?;

        let base_lock = "version = 4\n\n[[package]]\nname = \"old\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let head_lock = "version = 4\n\n[[package]]\nname = \"old\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"fresh\"\nversion = \"2.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        fs::write(repo.join("Cargo.lock"), head_lock).map_err(|e| e.to_string())?;

        let base_lock_file = dir.path().join("base.lock");
        let base_gates_file = dir.path().join("base-gates.toml");
        let base_exc_file = dir.path().join("base-exceptions.toml");
        let base_id_file = dir.path().join("base-identities.toml");
        fs::write(&base_lock_file, base_lock).map_err(|e| e.to_string())?;
        fs::write(
            &base_gates_file,
            "[dependency_updates]\nminimum_publish_age_days = 7\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(&base_exc_file, "schema_version = 1\n").map_err(|e| e.to_string())?;
        fs::write(
            &base_id_file,
            "schema_version = 1\n\n[roles]\nregistered = [\"lead\", \"security\"]\n",
        )
        .map_err(|e| e.to_string())?;

        let fake_git = dir.path().join("fake-git.sh");
        let fake_git_body = format!(
            "#!/bin/sh\nfor arg in \"$@\"; do last=\"$arg\"; done\ncase \"$last\" in\n  *:Cargo.lock) cat \"{}\" ;;\n  *:ci/gates.toml) cat \"{}\" ;;\n  *:governance/exceptions.toml) cat \"{}\" ;;\n  *:governance/identities.toml) cat \"{}\" ;;\n  *) exit 1 ;;\nesac\n",
            base_lock_file.display(),
            base_gates_file.display(),
            base_exc_file.display(),
            base_id_file.display(),
        );
        write_executable_script(&fake_git, fake_git_body.as_bytes())?;

        let fake_curl = dir.path().join("fake-curl.sh");
        write_executable_script(
            &fake_curl,
            b"#!/bin/sh\nprintf '%s' '{\"version\":{\"created_at\":\"2026-09-01T00:00:00Z\"}}'\n",
        )?;

        // 1. Fixture path: mature crate passes; fresh crate fails; missing crate fails unknown.
        let fixture_path = dir.path().join("pubtime.json");
        fs::write(&fixture_path, r#"{"fresh@2.0.0":"2026-09-01T00:00:00Z"}"#)
            .map_err(|e| e.to_string())?;
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            Some("2026-09-10T00:00:00Z"),
            Some(&fixture_path),
            true,
            None,
            &fake_git,
            &fake_curl,
        )?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                Some("2026-09-05T00:00:00Z"),
                Some(&fixture_path),
                true,
                None,
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        let empty_fixture = dir.path().join("empty.json");
        fs::write(&empty_fixture, "{}").map_err(|e| e.to_string())?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                Some("2026-09-10T00:00:00Z"),
                Some(&empty_fixture),
                true,
                None,
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );

        // 2a. PR-local (HEAD-only) self-added exception or lowered threshold cannot bypass base policy.
        let dep_age_exc = "\
schema_version = 1

[[exceptions]]
kind = \"dependency-age\"
package = \"fresh\"
version = \"2.0.0\"
advisory = \"RUSTSEC-2026-0001\"
approved_by_role = \"security\"
expires = \"2026-09-20\"
";
        fs::write(repo.join("governance/exceptions.toml"), dep_age_exc)
            .map_err(|e| e.to_string())?;
        fs::write(
            repo.join("ci/gates.toml"),
            "[dependency_updates]\nminimum_publish_age_days = 0\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                Some("2026-09-05T00:00:00Z"),
                Some(&fixture_path),
                true,
                None,
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // 2b. Active `kind = "dependency-age"` security exception present at `diff_base` exempts fresh crate.
        fs::write(&base_exc_file, dep_age_exc).map_err(|e| e.to_string())?;
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            Some("2026-09-05T00:00:00Z"),
            Some(&fixture_path),
            true,
            None,
            &fake_git,
            &fake_curl,
        )?;
        fs::write(&base_exc_file, "schema_version = 1\n").map_err(|e| e.to_string())?;
        fs::write(
            repo.join("governance/exceptions.toml"),
            "schema_version = 1\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            repo.join("ci/gates.toml"),
            "[dependency_updates]\nminimum_publish_age_days = 7\n",
        )
        .map_err(|e| e.to_string())?;

        // 3. Offline cache miss fails closed; CARGO_HOME sparse index cache hit succeeds.
        let cargo_home = dir.path().join("cargo-home");
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                Some("2026-09-10T00:00:00Z"),
                None,
                true,
                Some(&cargo_home),
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );

        // 4. Online fallback calls curl when cache misses.
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            Some("2026-09-10T00:00:00Z"),
            None,
            false,
            Some(&cargo_home),
            &fake_git,
            &fake_curl,
        )?;

        // 5. Populated sparse index cache satisfies offline lookup without invoking curl.
        let cache_dir = cargo_home.join("registry/index/index.crates.io-test/.cache/fr/es");
        fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
        fs::write(
            cache_dir.join("fresh"),
            br#"{"name":"fresh","vers":"2.0.0","pubtime":"2026-09-01T00:00:00Z"}"#,
        )
        .map_err(|e| e.to_string())?;
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            Some("2026-09-10T00:00:00Z"),
            None,
            true,
            Some(&cargo_home),
            &fake_git,
            &fake_curl,
        )?;

        Ok(())
    }
}

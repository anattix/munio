//! Dependency minimum publish-age intake gate (`xtask deps-age`).
//!
//! Supports two decoupled phases so CI can preserve strict offline evaluation (`network = "none"`):
//!
//! - `--provision --diff-base <rev> --pubtimes-out <path>`: diffs `diff_base:Cargo.lock` against
//!   `HEAD:Cargo.lock`, short-circuits with zero network calls when unchanged, resolves publish
//!   timestamps for newly added or version-changed crates.io registry packages from local
//!   `CARGO_HOME` sparse index caches or `crates.io`, and writes a canonical JSON publish-time
//!   snapshot.
//! - `--check --diff-base <rev> [--offline] [--pubtimes-file <path>]`: diffs `Cargo.lock` first
//!   and short-circuits immediately when unchanged; otherwise reads policy thresholds and active
//!   `kind = "dependency-age"` exceptions strictly from `diff_base`, verifies any matching
//!   exception against the local `CARGO_HOME/advisory-dbs` RustSec database, and enforces
//!   `[dependency_updates].minimum_publish_age_days` using the preloaded snapshot or local sparse
//!   index cache (failing closed under `--offline`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::evidence::{JsonNumber, JsonValue, parse_json_strict};
use crate::policy::{
    ValidatedDependencyAgeException, civil_from_unix_days, extract_active_dependency_age_exceptions,
};
use crate::toml_doc::{SECONDS_PER_DAY, TomlValue, parse_rfc3339_utc_unix, parse_toml_document};

const CRATES_IO_GIT_INDEX: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CRATES_IO_SPARSE_INDEX: &str = "sparse+https://index.crates.io/";
const MAX_PUBTIMES_SNAPSHOT_BYTES: u64 = 1_048_576;

/// Extract all `(name, version)` pairs for crates.io registry packages from a `Cargo.lock`
/// document using the shared strict TOML parser.
///
/// - Packages without `source` are local workspace/path crates and are skipped.
/// - Packages with `source = "registry+https://github.com/rust-lang/crates.io-index"` or
///   `source = "sparse+https://index.crates.io/"` are collected.
/// - Any other `source` (such as `git+...` or an alternate registry) fails closed with
///   `unsupported-dependency-source: <name> <version>`.
pub(crate) fn parse_cargo_lock_registry_packages(
    lock_toml: &str,
) -> Result<BTreeSet<(String, String)>, String> {
    let root = parse_toml_document(lock_toml).map_err(|_| "malformed-cargo-lock".to_owned())?;
    let mut out = BTreeSet::new();
    let Some(packages_val) = root.get("package") else {
        return Ok(out);
    };
    let TomlValue::Array(packages) = packages_val else {
        return Err("malformed-cargo-lock".to_owned());
    };
    for pkg_val in packages {
        let TomlValue::Table(pkg) = pkg_val else {
            return Err("malformed-cargo-lock".to_owned());
        };
        let Some(TomlValue::String(name)) = pkg.get("name") else {
            return Err("malformed-cargo-lock".to_owned());
        };
        let Some(TomlValue::String(version)) = pkg.get("version") else {
            return Err("malformed-cargo-lock".to_owned());
        };
        if name.is_empty() || version.is_empty() {
            return Err("malformed-cargo-lock".to_owned());
        }
        match pkg.get("source") {
            None => {}
            Some(TomlValue::String(src))
                if src == CRATES_IO_GIT_INDEX || src == CRATES_IO_SPARSE_INDEX =>
            {
                let _ = out.insert((name.clone(), version.clone()));
            }
            Some(TomlValue::String(_)) => {
                return Err(format!("unsupported-dependency-source: {name} {version}"));
            }
            Some(_) => return Err("malformed-cargo-lock".to_owned()),
        }
    }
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

/// Parse `[dependency_updates].minimum_publish_age_days` from `ci/gates.toml` using the shared
/// strict TOML parser.
pub(crate) fn parse_minimum_publish_age_days(gates_toml: &str) -> Result<u64, String> {
    let doc =
        parse_toml_document(gates_toml).map_err(|_| "invalid-minimum-publish-age".to_owned())?;
    let Some(TomlValue::Table(dep_updates)) = doc.get("dependency_updates") else {
        return Err("invalid-minimum-publish-age".to_owned());
    };
    let Some(TomlValue::Integer(raw_days)) = dep_updates.get("minimum_publish_age_days") else {
        return Err("invalid-minimum-publish-age".to_owned());
    };
    let days = u64::try_from(*raw_days).map_err(|_| "invalid-minimum-publish-age".to_owned())?;
    if days == 0 {
        return Err("invalid-minimum-publish-age".to_owned());
    }
    Ok(days)
}

pub(crate) fn is_valid_crate_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && name.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
}

pub(crate) fn is_valid_crate_version(version: &str) -> bool {
    !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        && version.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

/// Serialize a provisioned `(crate_name, version) -> pubtime_unix` map into the canonical JSON
/// snapshot format consumed by `xtask deps-age --check --offline --pubtimes-file`.
pub(crate) fn format_pubtimes_snapshot_json(
    pubtimes: &BTreeMap<(String, String), u64>,
) -> Result<String, String> {
    let mut out = String::from("{\"schema_version\":1,\"pubtimes\":{");
    for (idx, ((name, version), ts)) in pubtimes.iter().enumerate() {
        if !is_valid_crate_name(name) || !is_valid_crate_version(version) {
            return Err("invalid-pubtimes-snapshot".to_owned());
        }
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(name);
        out.push('@');
        out.push_str(version);
        out.push_str("\":");
        out.push_str(&ts.to_string());
    }
    out.push_str("}}\n");
    Ok(out)
}

/// Strictly parse a provisioned publish-time snapshot JSON payload.
pub(crate) fn parse_pubtimes_snapshot_json(
    raw: &str,
) -> Result<BTreeMap<(String, String), u64>, String> {
    let parsed = parse_json_strict(raw).map_err(|_| "invalid-pubtimes-file".to_owned())?;
    let JsonValue::Object(root) = parsed else {
        return Err("invalid-pubtimes-file".to_owned());
    };
    if root.len() != 2 {
        return Err("invalid-pubtimes-file".to_owned());
    }
    if root.get("schema_version") != Some(&JsonValue::Number(JsonNumber::Uint(1))) {
        return Err("invalid-pubtimes-file".to_owned());
    }
    let Some(JsonValue::Object(entries)) = root.get("pubtimes") else {
        return Err("invalid-pubtimes-file".to_owned());
    };
    let mut out = BTreeMap::new();
    for (key, val) in entries {
        let Some((name, version)) = key.split_once('@') else {
            return Err("invalid-pubtimes-file".to_owned());
        };
        if !is_valid_crate_name(name) || !is_valid_crate_version(version) {
            return Err("invalid-pubtimes-file".to_owned());
        }
        let JsonValue::Number(JsonNumber::Uint(ts)) = val else {
            return Err("invalid-pubtimes-file".to_owned());
        };
        let _ = out.insert((name.to_owned(), version.to_owned()), *ts);
    }
    Ok(out)
}

fn read_pubtimes_snapshot_file(path: &Path) -> Result<BTreeMap<(String, String), u64>, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "invalid-pubtimes-file".to_owned())?;
    if !meta.file_type().is_file() || meta.len() > MAX_PUBTIMES_SNAPSHOT_BYTES {
        return Err("invalid-pubtimes-file".to_owned());
    }
    let raw = fs::read_to_string(path).map_err(|_| "invalid-pubtimes-file".to_owned())?;
    parse_pubtimes_snapshot_json(&raw)
}

fn write_pubtimes_snapshot_file(
    path: &Path,
    pubtimes: &BTreeMap<(String, String), u64>,
) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err("invalid-pubtimes-out".to_owned());
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("invalid-pubtimes-out".to_owned()),
    }
    let body = format_pubtimes_snapshot_json(pubtimes)?;
    fs::write(path, body).map_err(|e| format!("io-error: {e}"))
}

/// Extract `[advisory].id` and `[advisory].package` from a RustSec advisory markdown file's
/// fenced `toml` metadata block, failing closed on withdrawn or malformed advisories.
pub(crate) fn parse_rustsec_advisory_metadata(markdown: &str) -> Result<(String, String), String> {
    let mut in_toml = false;
    let mut closed = false;
    let mut toml_buf = String::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if !in_toml {
            if trimmed == "```toml" {
                in_toml = true;
            }
            continue;
        }
        if trimmed == "```" {
            closed = true;
            break;
        }
        toml_buf.push_str(line);
        toml_buf.push('\n');
    }
    if !in_toml || !closed {
        return Err("dependency-age-advisory-invalid".to_owned());
    }
    let doc =
        parse_toml_document(&toml_buf).map_err(|_| "dependency-age-advisory-invalid".to_owned())?;
    let Some(TomlValue::Table(advisory)) = doc.get("advisory") else {
        return Err("dependency-age-advisory-invalid".to_owned());
    };
    if advisory.contains_key("withdrawn") {
        return Err("dependency-age-advisory-withdrawn".to_owned());
    }
    let Some(TomlValue::String(id)) = advisory.get("id") else {
        return Err("dependency-age-advisory-invalid".to_owned());
    };
    let Some(TomlValue::String(pkg)) = advisory.get("package") else {
        return Err("dependency-age-advisory-invalid".to_owned());
    };
    if id.is_empty() || pkg.is_empty() {
        return Err("dependency-age-advisory-invalid".to_owned());
    }
    Ok((id.clone(), pkg.clone()))
}

/// Verify that `advisory` exists in the local `<CARGO_HOME>/advisory-dbs/advisory-db-*` RustSec
/// database, is not withdrawn, and declares `[advisory].id == advisory` and
/// `[advisory].package == package`.
pub(crate) fn verify_rustsec_advisory_for_package(
    cargo_home: Option<&Path>,
    package: &str,
    advisory: &str,
) -> Result<(), String> {
    if !is_valid_crate_name(package)
        || !advisory
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        || !advisory.starts_with("RUSTSEC-")
    {
        return Err(format!(
            "dependency-age-advisory-mismatch: {advisory} {package}"
        ));
    }
    let Some(home) = cargo_home else {
        return Err(format!(
            "dependency-age-advisory-unverified: {advisory} {package}"
        ));
    };
    let dbs_root = home.join("advisory-dbs");
    let entries = fs::read_dir(&dbs_root)
        .map_err(|_| format!("dependency-age-advisory-unverified: {advisory} {package}"))?;
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.starts_with("advisory-db-"))
        })
        .collect();
    dirs.sort();
    for db_dir in dirs {
        let candidate = db_dir
            .join("crates")
            .join(package)
            .join(format!("{advisory}.md"));
        let Ok(markdown) = fs::read_to_string(&candidate) else {
            continue;
        };
        let (parsed_id, parsed_pkg) = parse_rustsec_advisory_metadata(&markdown)
            .map_err(|_| format!("dependency-age-advisory-mismatch: {advisory} {package}"))?;
        if parsed_id == advisory && parsed_pkg == package {
            return Ok(());
        }
        return Err(format!(
            "dependency-age-advisory-mismatch: {advisory} {package}"
        ));
    }
    Err(format!(
        "dependency-age-advisory-unverified: {advisory} {package}"
    ))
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

/// Construct the hardened `curl` argument list used for crates.io publish-time queries.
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

fn diff_changed_registry_packages_with_bin(
    repo_root: &Path,
    diff_base: &str,
    git_bin: &Path,
) -> Result<Vec<(String, String)>, String> {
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
    Ok(added_or_changed_registry_packages(&base_pkgs, &head_pkgs))
}

/// Evaluate the minimum publish-age rule over `added_or_changed` registry packages, verifying any
/// matching `dependency-age` exception against the local RustSec advisory database before
/// allowing an exemption.
pub(crate) fn evaluate_dependency_publish_ages<F, V>(
    added_or_changed: &[(String, String)],
    min_age_days: u64,
    as_of_unix: u64,
    active_exceptions: &[ValidatedDependencyAgeException],
    mut verify_advisory: V,
    mut resolve_pubtime: F,
) -> Result<(), String>
where
    F: FnMut(&str, &str) -> Result<u64, String>,
    V: FnMut(&str, &str) -> Result<(), String>,
{
    let min_age_secs = min_age_days
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| "invalid-minimum-publish-age".to_owned())?;
    for (name, version) in added_or_changed {
        if let Some(exc) = active_exceptions
            .iter()
            .find(|exc| exc.package == *name && exc.version == *version)
        {
            verify_advisory(&exc.package, &exc.advisory)?;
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

/// Execute `xtask deps-age --provision` to write a publish-time snapshot for added/changed
/// crates.io registry packages relative to `diff_base`.
pub(crate) fn run_deps_age_provision(
    repo_root: &Path,
    diff_base: &str,
    pubtimes_out: &Path,
) -> Result<(), String> {
    let cargo_home = resolve_cargo_home_path();
    run_deps_age_provision_with_bins(
        repo_root,
        diff_base,
        pubtimes_out,
        cargo_home.as_deref(),
        Path::new("git"),
        Path::new("curl"),
    )
}

fn run_deps_age_provision_with_bins(
    repo_root: &Path,
    diff_base: &str,
    pubtimes_out: &Path,
    cargo_home: Option<&Path>,
    git_bin: &Path,
    curl_bin: &Path,
) -> Result<(), String> {
    let changed = diff_changed_registry_packages_with_bin(repo_root, diff_base, git_bin)?;
    let mut pubtimes = BTreeMap::new();
    for (name, version) in &changed {
        let ts = if let Some(home) = cargo_home
            && let Some(cached) = lookup_pubtime_in_cargo_home(home, name, version)
        {
            cached
        } else {
            fetch_crates_io_pubtime_with_bin(curl_bin, name, version)?
        };
        let _ = pubtimes.insert((name.clone(), version.clone()), ts);
    }
    write_pubtimes_snapshot_file(pubtimes_out, &pubtimes)
}

/// Execute `xtask deps-age --check` against `repo_root` and `diff_base` using the live system
/// clock, optional pre-provisioned publish-time snapshot, and local `CARGO_HOME` registry and
/// RustSec advisory caches.
pub(crate) fn run_deps_age_check(
    repo_root: &Path,
    diff_base: &str,
    offline: bool,
    pubtimes_file: Option<&Path>,
) -> Result<(), String> {
    let as_of_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system-clock-before-unix-epoch".to_owned())?
        .as_secs();
    let cargo_home = resolve_cargo_home_path();
    run_deps_age_check_with_bins(
        repo_root,
        diff_base,
        as_of_unix,
        offline,
        pubtimes_file,
        cargo_home.as_deref(),
        Path::new("git"),
        Path::new("curl"),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "dependency-injected test seam keeps git, curl, clock, cache, and snapshot paths explicit"
)]
fn run_deps_age_check_with_bins(
    repo_root: &Path,
    diff_base: &str,
    as_of_unix: u64,
    offline: bool,
    pubtimes_file: Option<&Path>,
    cargo_home: Option<&Path>,
    git_bin: &Path,
    curl_bin: &Path,
) -> Result<(), String> {
    // Diff `Cargo.lock` FIRST so changes with no added or version-changed registry dependencies
    // short-circuit without reading base `governance/exceptions.toml` or touching any network or
    // publish-time cache.
    let changed = diff_changed_registry_packages_with_bin(repo_root, diff_base, git_bin)?;
    if changed.is_empty() {
        return Ok(());
    }

    let as_of_days = i64::try_from(as_of_unix / SECONDS_PER_DAY)
        .map_err(|_| "system-clock-overflow".to_owned())?;
    let as_of_date = civil_from_unix_days(as_of_days);

    // Read policy thresholds and active `dependency-age` exceptions strictly from `diff_base`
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
    let active_dep_exceptions =
        extract_active_dependency_age_exceptions(&exceptions_toml, &identities_toml, as_of_date)?;

    let preloaded_pubtimes = match pubtimes_file {
        Some(path) => Some(read_pubtimes_snapshot_file(path)?),
        None => None,
    };

    evaluate_dependency_publish_ages(
        &changed,
        min_age_days,
        as_of_unix,
        &active_dep_exceptions,
        |package, advisory| verify_rustsec_advisory_for_package(cargo_home, package, advisory),
        |name, version| {
            if let Some(map) = preloaded_pubtimes.as_ref()
                && let Some(&ts) = map.get(&(name.to_owned(), version.to_owned()))
            {
                return Ok(ts);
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
    fn cargo_lock_parsing_handles_multiline_sparse_and_rejects_unsupported_sources()
    -> Result<(), String> {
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
source = "sparse+https://index.crates.io/"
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
source = "sparse+https://index.crates.io/"

[[package]]
name = "errno"
version = "0.3.15"
dependencies = ["cfg-if"]
source = """
registry+https://github.com/rust-lang/crates.io-index"""
"#;
        let base = parse_cargo_lock_registry_packages(base_lock)?;
        let head = parse_cargo_lock_registry_packages(head_lock)?;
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

        let git_dep = "version = 4\n[[package]]\nname = \"local-git\"\nversion = \"0.1.0\"\nsource = \"git+https://example.com/repo.git\"\n";
        assert_eq!(
            parse_cargo_lock_registry_packages(git_dep),
            Err("unsupported-dependency-source: local-git 0.1.0".to_owned())
        );
        let alt_reg = "version = 4\n[[package]]\nname = \"alt-crate\"\nversion = \"0.2.0\"\nsource = \"registry+https://alt.example/index\"\n";
        assert_eq!(
            parse_cargo_lock_registry_packages(alt_reg),
            Err("unsupported-dependency-source: alt-crate 0.2.0".to_owned())
        );
        assert!(parse_cargo_lock_registry_packages("version = 4\n")?.is_empty());

        for bad in [
            "package = \"not-an-array\"\n",
            "package = [1]\n",
            "[[package]]\nname = \"x\"\n",
            "[[package]]\nversion = \"1.0.0\"\n",
            "[[package]]\nname = \"\"\nversion = \"1.0.0\"\n",
            "[[package]]\nname = \"x\"\nversion = \"\"\n",
            "[[package]]\nname = \"x\"\nname = \"y\"\nversion = \"1.0.0\"\n",
            "[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nversion = \"2.0.0\"\n",
            "[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = 123\n",
            "[[package]]\nname = unquoted\nversion = \"1.0.0\"\n",
        ] {
            assert_eq!(
                parse_cargo_lock_registry_packages(bad),
                Err("malformed-cargo-lock".to_owned()),
                "expected malformed Cargo.lock: {bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn pubtimes_snapshot_roundtrip_and_strict_validation() -> Result<(), String> {
        let empty = BTreeMap::new();
        let empty_json = format_pubtimes_snapshot_json(&empty)?;
        assert_eq!(empty_json, "{\"schema_version\":1,\"pubtimes\":{}}\n");
        assert_eq!(parse_pubtimes_snapshot_json(&empty_json), Ok(empty));

        let mut populated = BTreeMap::new();
        let _ = populated.insert(("bitflags".to_owned(), "2.13.2".to_owned()), 1_789_002_698);
        let _ = populated.insert(("errno".to_owned(), "0.3.15".to_owned()), 1_788_000_000);
        let json = format_pubtimes_snapshot_json(&populated)?;
        assert_eq!(
            json,
            "{\"schema_version\":1,\"pubtimes\":{\"bitflags@2.13.2\":1789002698,\"errno@0.3.15\":1788000000}}\n"
        );
        assert_eq!(parse_pubtimes_snapshot_json(&json), Ok(populated));

        let mut bad_name = BTreeMap::new();
        let _ = bad_name.insert(("../bad".to_owned(), "1.0.0".to_owned()), 100);
        assert_eq!(
            format_pubtimes_snapshot_json(&bad_name),
            Err("invalid-pubtimes-snapshot".to_owned())
        );
        let mut bad_ver = BTreeMap::new();
        let _ = bad_ver.insert(("ok".to_owned(), "v1.0.0".to_owned()), 100);
        assert_eq!(
            format_pubtimes_snapshot_json(&bad_ver),
            Err("invalid-pubtimes-snapshot".to_owned())
        );

        for bad in [
            "not-json",
            "[]",
            "{}",
            r#"{"schema_version":1,"pubtimes":{},"extra":1}"#,
            r#"{"schema_version":2,"pubtimes":{}}"#,
            r#"{"schema_version":1,"pubtimes":[]}"#,
            r#"{"schema_version":1,"pubtimes":{"no-at-sign":10}}"#,
            r#"{"schema_version":1,"pubtimes":{"1bad@1.0.0":10}}"#,
            r#"{"schema_version":1,"pubtimes":{"ok@v1.0.0":10}}"#,
            r#"{"schema_version":1,"pubtimes":{"ok@1.0.0":"10"}}"#,
            r#"{"schema_version":1,"pubtimes":{"ok@1.0.0":-1}}"#,
        ] {
            assert_eq!(
                parse_pubtimes_snapshot_json(bad),
                Err("invalid-pubtimes-file".to_owned()),
                "expected invalid-pubtimes-file for {bad}"
            );
        }

        let dir = TempDir::new("munio-deps-age-snapshot-io")?;
        let subdir = dir.path().join("subdir");
        fs::create_dir_all(&subdir).map_err(|e| e.to_string())?;
        assert_eq!(
            read_pubtimes_snapshot_file(&subdir),
            Err("invalid-pubtimes-file".to_owned())
        );
        assert_eq!(
            write_pubtimes_snapshot_file(&subdir, &BTreeMap::new()),
            Err("invalid-pubtimes-out".to_owned())
        );
        assert_eq!(
            read_pubtimes_snapshot_file(&dir.path().join("missing.json")),
            Err("invalid-pubtimes-file".to_owned())
        );

        let file = dir.path().join("pubtimes.json");
        write_pubtimes_snapshot_file(&file, &BTreeMap::new())?;
        assert_eq!(read_pubtimes_snapshot_file(&file), Ok(BTreeMap::new()));
        // Overwriting an existing regular file succeeds.
        let mut updated = BTreeMap::new();
        let _ = updated.insert(("alpha".to_owned(), "1.0.0".to_owned()), 42);
        write_pubtimes_snapshot_file(&file, &updated)?;
        assert_eq!(read_pubtimes_snapshot_file(&file), Ok(updated));

        // Exact snapshot size ceiling (MAX_PUBTIMES_SNAPSHOT_BYTES) succeeds; +1 byte fails closed.
        let prefix = "{\"schema_version\":1,\"pubtimes\":{}";
        let suffix = "}";
        let pad_len = usize::try_from(MAX_PUBTIMES_SNAPSHOT_BYTES)
            .map_err(|e| e.to_string())?
            .saturating_sub(prefix.len() + suffix.len());
        let mut exact_max = String::with_capacity(
            usize::try_from(MAX_PUBTIMES_SNAPSHOT_BYTES).map_err(|e| e.to_string())?,
        );
        exact_max.push_str(prefix);
        exact_max.push_str(&" ".repeat(pad_len));
        exact_max.push_str(suffix);
        let max_file = dir.path().join("exact-max.json");
        fs::write(&max_file, &exact_max).map_err(|e| e.to_string())?;
        assert_eq!(read_pubtimes_snapshot_file(&max_file), Ok(BTreeMap::new()));

        let over_max_file = dir.path().join("over-max.json");
        let mut over_max = exact_max;
        over_max.push(' ');
        fs::write(&over_max_file, &over_max).map_err(|e| e.to_string())?;
        assert_eq!(
            read_pubtimes_snapshot_file(&over_max_file),
            Err("invalid-pubtimes-file".to_owned())
        );

        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&file, &link).map_err(|e| e.to_string())?;
            assert_eq!(
                read_pubtimes_snapshot_file(&link),
                Err("invalid-pubtimes-file".to_owned())
            );
            assert_eq!(
                write_pubtimes_snapshot_file(&link, &BTreeMap::new()),
                Err("invalid-pubtimes-out".to_owned())
            );
        }
        Ok(())
    }

    #[test]
    fn rustsec_advisory_verification_checks_package_id_and_withdrawn_status() -> Result<(), String>
    {
        let valid_md = "\
```toml
[advisory]
id = \"RUSTSEC-2026-0042\"
package = \"fresh\"
date = 2026-09-01
```

# Summary
";
        assert_eq!(
            parse_rustsec_advisory_metadata(valid_md),
            Ok(("RUSTSEC-2026-0042".to_owned(), "fresh".to_owned()))
        );
        for bad_adv in [
            "no fence",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0042\"\npackage = \"fresh\"\n",
            "```toml\n[other]\nid = \"x\"\n```\n",
            "```toml\n[advisory]\npackage = \"foo\"\n```\n",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\n```\n",
            "```toml\n[advisory]\nid = \"\"\npackage = \"fresh\"\n```\n",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"\"\n```\n",
        ] {
            assert_eq!(
                parse_rustsec_advisory_metadata(bad_adv),
                Err("dependency-age-advisory-invalid".to_owned()),
                "expected invalid advisory for {bad_adv:?}"
            );
        }
        assert_eq!(
            parse_rustsec_advisory_metadata(
                "```toml\n[advisory]\nid = \"RUSTSEC-2026-0042\"\npackage = \"fresh\"\nwithdrawn = 2026-09-02\n```\n"
            ),
            Err("dependency-age-advisory-withdrawn".to_owned())
        );

        assert_eq!(
            verify_rustsec_advisory_for_package(None, "fresh", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0042 fresh".to_owned())
        );
        assert_eq!(
            verify_rustsec_advisory_for_package(None, "../bad", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0042 ../bad".to_owned())
        );
        assert_eq!(
            verify_rustsec_advisory_for_package(None, "fresh", "CVE-2026-0042"),
            Err("dependency-age-advisory-mismatch: CVE-2026-0042 fresh".to_owned())
        );

        let dir = TempDir::new("munio-deps-age-advisory-db")?;
        assert_eq!(
            verify_rustsec_advisory_for_package(Some(dir.path()), "fresh", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0042 fresh".to_owned())
        );

        let other_dir = dir.path().join("advisory-dbs/other-db/crates/fresh");
        fs::create_dir_all(&other_dir).map_err(|e| e.to_string())?;
        fs::write(other_dir.join("RUSTSEC-2026-0042.md"), valid_md).map_err(|e| e.to_string())?;
        assert_eq!(
            verify_rustsec_advisory_for_package(Some(dir.path()), "fresh", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0042 fresh".to_owned())
        );

        let db_dir = dir
            .path()
            .join("advisory-dbs/advisory-db-test/crates/fresh");
        fs::create_dir_all(&db_dir).map_err(|e| e.to_string())?;
        fs::write(db_dir.join("RUSTSEC-2026-0042.md"), valid_md).map_err(|e| e.to_string())?;
        verify_rustsec_advisory_for_package(Some(dir.path()), "fresh", "RUSTSEC-2026-0042")?;

        fs::write(
            db_dir.join("RUSTSEC-2026-0043.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0043\"\npackage = \"different\"\n```\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            verify_rustsec_advisory_for_package(Some(dir.path()), "fresh", "RUSTSEC-2026-0043"),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0043 fresh".to_owned())
        );

        fs::write(
            db_dir.join("RUSTSEC-2026-0044.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0044\"\npackage = \"fresh\"\nwithdrawn = 2026-09-02\n```\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            verify_rustsec_advisory_for_package(Some(dir.path()), "fresh", "RUSTSEC-2026-0044"),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0044 fresh".to_owned())
        );

        Ok(())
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
    fn minimum_age_parser_and_evaluator_enforce_exact_boundaries_and_advisory_verification() {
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
            "[dependency_updates]\nminimum_publish_age_days = -5\n",
            "[dependency_updates]\nminimum_publish_age_days = \"7\"\n",
            "[dependency_updates]\nminimum_publish_age_days = abc\n",
            "[dependency_updates]\nminimum_publish_age_days = 7\nminimum_publish_age_days = 7\n",
        ] {
            assert_eq!(
                parse_minimum_publish_age_days(bad),
                Err("invalid-minimum-publish-age".to_owned())
            );
        }

        let pub_ts = 1_700_000_000u64;
        let seven_days = 7 * SECONDS_PER_DAY;
        let changed = vec![("bitflags".to_owned(), "2.13.2".to_owned())];
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + seven_days - 1,
                &[],
                |_, _| Ok(()),
                |_, _| Ok(pub_ts),
            ),
            Err("dependency-publish-age: bitflags 2.13.2".to_owned())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + seven_days,
                &[],
                |_, _| Ok(()),
                |_, _| Ok(pub_ts),
            ),
            Ok(())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + seven_days,
                &[],
                |_, _| Ok(()),
                |_, _| Err("dependency-publish-age-unknown".to_owned()),
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                u64::MAX,
                1_789_000_000,
                &[],
                |_, _| Ok(()),
                |_, _| Ok(1_788_000_000),
            ),
            Err("invalid-minimum-publish-age".to_owned())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                1_789_000_000,
                &[],
                |_, _| Ok(()),
                |_, _| Ok(u64::MAX),
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );

        let exc = vec![ValidatedDependencyAgeException {
            id: "dep-age-1".to_owned(),
            package: "bitflags".to_owned(),
            version: "2.13.2".to_owned(),
            advisory: "RUSTSEC-2026-0001".to_owned(),
            approved_by: "sec_01".to_owned(),
            issued_at: (2026, 12, 27),
            expires: (2027, 1, 10),
            renewed_from: None,
            renewal_approved_by: None,
        }];
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + 1,
                &exc,
                |pkg, adv| {
                    assert_eq!(pkg, "bitflags");
                    assert_eq!(adv, "RUSTSEC-2026-0001");
                    Ok(())
                },
                |_, _| Err("should-not-resolve".to_owned()),
            ),
            Ok(())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + 1,
                &exc,
                |_, _| Err(
                    "dependency-age-advisory-mismatch: RUSTSEC-2026-0001 bitflags".to_owned()
                ),
                |_, _| Ok(pub_ts),
            ),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0001 bitflags".to_owned())
        );
        let wrong_ver = vec![ValidatedDependencyAgeException {
            id: "dep-age-1".to_owned(),
            package: "bitflags".to_owned(),
            version: "2.13.1".to_owned(),
            advisory: "RUSTSEC-2026-0001".to_owned(),
            approved_by: "sec_01".to_owned(),
            issued_at: (2026, 12, 27),
            expires: (2027, 1, 10),
            renewed_from: None,
            renewal_approved_by: None,
        }];
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + 1,
                &wrong_ver,
                |_, _| Ok(()),
                |_, _| Ok(pub_ts),
            ),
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

        let lock_with_metadata = "\
version = 4

[[package]]
name = \"alpha\"
version = \"1.0.0\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"

[metadata]
ignored = \"value\"
";
        assert_eq!(
            parse_cargo_lock_registry_packages(lock_with_metadata),
            Ok(BTreeSet::from([("alpha".to_owned(), "1.0.0".to_owned())]))
        );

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
    fn run_deps_age_provision_and_check_cover_short_circuit_snapshot_exceptions_and_offline()
    -> Result<(), String> {
        let dir = TempDir::new("munio-deps-age-e2e")?;
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("ci")).map_err(|e| e.to_string())?;
        fs::create_dir_all(repo.join("governance")).map_err(|e| e.to_string())?;

        let identities = "\
schema_version = 1

[roles]
registered = [\"lead\", \"security\"]

[security_authorizers]
registered = [\"sec_01\", \"sec_02\"]

[security_authorizers.aliases]
sec_01 = [\"sec1@example.org\"]
sec_02 = [\"sec2@example.org\"]
";
        fs::write(
            repo.join("ci/gates.toml"),
            "schema_version = 1\n\n[dependency_updates]\nminimum_publish_age_days = 7\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(repo.join("governance/identities.toml"), identities)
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
        // Include an unrelated base exception pointing at a renamed/deleted file AND overdue
        // `review_by`, plus an expired `dependency-age` exception — neither may block unrelated
        // PRs or mature dependency updates.
        let base_exc_with_unrelated_and_expired = "\
schema_version = 1

[[exceptions]]
id = \"unrelated-renamed-file-and-overdue\"
status = \"accepted\"
owner = \"lead\"
scope = [\"deleted/in/candidate/tree.rs\"]
risk = \"low\"
compensating_controls = [\"reviewed\"]
review_by = \"2025-01-01\"

[[exceptions]]
id = \"expired-dep-age-old\"
kind = \"dependency-age\"
package = \"expired-pkg\"
version = \"0.1.0\"
advisory = \"RUSTSEC-2026-0009\"
approved_by = \"sec_01\"
issued_at = \"2026-08-01\"
expires = \"2026-08-15\"
";
        fs::write(&base_exc_file, base_exc_with_unrelated_and_expired)
            .map_err(|e| e.to_string())?;
        fs::write(&base_id_file, identities).map_err(|e| e.to_string())?;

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
        let fail_curl = dir.path().join("fail-curl.sh");
        write_executable_script(&fail_curl, b"#!/bin/sh\nexit 99\n")?;

        let sep_05 = parse_rfc3339_utc_unix("2026-09-05T00:00:00Z")?;
        let sep_10 = parse_rfc3339_utc_unix("2026-09-10T00:00:00Z")?;
        let cargo_home = dir.path().join("cargo-home");
        let snapshot = dir.path().join("pubtimes.json");

        // 1. Provision fetches publish time via curl (cache miss) and writes canonical snapshot;
        // offline `--check --pubtimes-file` succeeds for mature crate and rejects fresh crate
        // WITHOUT touching curl even when base contains unrelated deleted-scope/overdue and
        // expired dependency-age exceptions.
        run_deps_age_provision_with_bins(
            &repo,
            "HEAD~1",
            &snapshot,
            Some(&cargo_home),
            &fake_git,
            &fake_curl,
        )?;
        let snap_text = fs::read_to_string(&snapshot).map_err(|e| e.to_string())?;
        assert!(snap_text.contains("\"fresh@2.0.0\":1788220800"));
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_10,
            true,
            Some(&snapshot),
            Some(&cargo_home),
            &fake_git,
            &fail_curl,
        )?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_05,
                true,
                Some(&snapshot),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // 2. Empty snapshot with offline cache miss fails closed.
        let empty_snap = dir.path().join("empty-pubtimes.json");
        write_pubtimes_snapshot_file(&empty_snap, &BTreeMap::new())?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_10,
                true,
                Some(&empty_snap),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );

        // 3. Offline cache miss without snapshot fails closed; online fallback calls curl.
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_10,
                true,
                None,
                Some(&cargo_home),
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_10,
            false,
            None,
            Some(&cargo_home),
            &fake_git,
            &fake_curl,
        )?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_05,
                false,
                None,
                Some(&cargo_home),
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // 4. Populated sparse index cache satisfies both `--provision` and offline `--check`
        // without calling curl.
        let cache_dir = cargo_home.join("registry/index/index.crates.io-test/.cache/fr/es");
        fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
        fs::write(
            cache_dir.join("fresh"),
            br#"{"name":"fresh","vers":"2.0.0","pubtime":"2026-09-01T00:00:00Z"}"#,
        )
        .map_err(|e| e.to_string())?;
        let cached_snap = dir.path().join("cached-pubtimes.json");
        run_deps_age_provision_with_bins(
            &repo,
            "HEAD~1",
            &cached_snap,
            Some(&cargo_home),
            &fake_git,
            &fail_curl,
        )?;
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_10,
            true,
            None,
            Some(&cargo_home),
            &fake_git,
            &fail_curl,
        )?;

        // 5a. PR-local (HEAD-only) self-added exception or lowered threshold cannot bypass base.
        let dep_age_exc = "\
schema_version = 1

[[exceptions]]
id = \"dep-age-fresh-2-0-0\"
kind = \"dependency-age\"
package = \"fresh\"
version = \"2.0.0\"
advisory = \"RUSTSEC-2026-0001\"
approved_by = \"sec_01\"
issued_at = \"2026-09-01\"
expires = \"2026-09-06\"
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
                sep_05,
                true,
                Some(&snapshot),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // 5b. Base exception WITHOUT matching RustSec advisory fails closed.
        fs::write(&base_exc_file, dep_age_exc).map_err(|e| e.to_string())?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_05,
                true,
                Some(&snapshot),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0001 fresh".to_owned())
        );

        // 5c. Base exception WITH matching RustSec advisory exempts fresh crate.
        let adv_dir = cargo_home.join("advisory-dbs/advisory-db-test/crates/fresh");
        fs::create_dir_all(&adv_dir).map_err(|e| e.to_string())?;
        fs::write(
            adv_dir.join("RUSTSEC-2026-0001.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"fresh\"\n```\n",
        )
        .map_err(|e| e.to_string())?;
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_05,
            true,
            Some(&snapshot),
            Some(&cargo_home),
            &fake_git,
            &fail_curl,
        )?;

        // 5d. Once `as_of_unix` advances past `expires` (2026-09-07 > 2026-09-06) while the
        // crate is still younger than 7 days, the expired base exception no longer exempts it.
        let sep_07 = parse_rfc3339_utc_unix("2026-09-07T00:00:00Z")?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_07,
                true,
                Some(&snapshot),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // 6. Unchanged Cargo.lock short-circuits cleanly in BOTH `--provision` and `--check`
        // without calling curl and without reading base `governance/exceptions.toml` (even if
        // corrupt in base!).
        fs::write(&base_exc_file, "corrupt = [[\n").map_err(|e| e.to_string())?;
        fs::write(repo.join("Cargo.lock"), base_lock).map_err(|e| e.to_string())?;
        let unchanged_snap = dir.path().join("unchanged-pubtimes.json");
        run_deps_age_provision_with_bins(
            &repo,
            "HEAD~1",
            &unchanged_snap,
            None,
            &fake_git,
            &fail_curl,
        )?;
        assert_eq!(
            fs::read_to_string(&unchanged_snap).map_err(|e| e.to_string())?,
            "{\"schema_version\":1,\"pubtimes\":{}}\n"
        );
        run_deps_age_check_with_bins(
            &repo, "HEAD~1", sep_05, true, None, None, &fake_git, &fail_curl,
        )?;

        // 7. Missing HEAD Cargo.lock fails closed with an I/O error.
        fs::remove_file(repo.join("Cargo.lock")).map_err(|e| e.to_string())?;
        assert!(
            run_deps_age_check_with_bins(
                &repo, "HEAD~1", sep_05, true, None, None, &fake_git, &fail_curl,
            )
            .is_err_and(|e| e.starts_with("io-error: "))
        );

        Ok(())
    }

    #[test]
    fn run_deps_age_entry_points_fail_closed_outside_git_repo() -> Result<(), String> {
        let dir = TempDir::new("munio-deps-age-nogit")?;
        let out = dir.path().join("pubtimes.json");
        assert!(
            run_deps_age_check(dir.path(), "HEAD", true, None)
                .is_err_and(|e| e.starts_with("io-error: "))
        );
        // Verify both entrypoints fail closed when `Cargo.lock` exists but `.git` is absent.
        fs::write(dir.path().join("Cargo.lock"), "version = 4\n").map_err(|e| e.to_string())?;
        assert_eq!(
            run_deps_age_check(dir.path(), "HEAD", true, None),
            Err("git-diff-base-cargo-lock-unavailable".to_owned())
        );
        assert_eq!(
            run_deps_age_provision(dir.path(), "HEAD", &out),
            Err("git-diff-base-cargo-lock-unavailable".to_owned())
        );
        Ok(())
    }
}

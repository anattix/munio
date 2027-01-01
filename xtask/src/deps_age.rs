//! Dependency minimum publish-age intake gate (`xtask deps-age`).
//!
//! Supports two decoupled phases so CI can preserve strict offline evaluation (`network = "none"`):
//!
//! - `--provision --diff-base <rev> --pubtimes-out <path> [--pubtimes-sha256-out <path>]`: diffs
//!   `diff_base:Cargo.lock` against `HEAD:Cargo.lock`, short-circuits with zero network calls when
//!   unchanged, resolves publish timestamps for newly added or version-changed crates.io registry
//!   packages from local `CARGO_HOME` sparse index caches or `crates.io`, and atomically writes a
//!   canonical JSON publish-time snapshot (plus an optional lowercase SHA-256 digest file).
//! - `--check --diff-base <rev> [--offline] [--pubtimes-file <path> [--pubtimes-sha256 <64-hex>]]`:
//!   verifies `--pubtimes-sha256` against `--pubtimes-file` when supplied, diffs
//!   `diff_base:Cargo.lock` against `HEAD:Cargo.lock` and short-circuits when unchanged, reads
//!   policy thresholds and active `kind = "dependency-age"` exceptions strictly from `diff_base`,
//!   verifies any matching exception against the local `CARGO_HOME/advisory-dbs` RustSec database
//!   (including `[versions].patched` SemVer range matching), and enforces
//!   `[dependency_updates].minimum_publish_age_days`. Under `--offline`, publish-time lookup reads
//!   strictly from the verified `--pubtimes-file` snapshot and never consults mutable
//!   `CARGO_HOME` registry caches.
//!
//! CI workflow and `ci/gates.toml` gate-table wiring intentionally land in the follow-up CI
//! integration change once `xtask deps-age` is present on the trusted base branch, ensuring the
//! provisioning job builds and executes `xtask deps-age` strictly from the base revision.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::evidence::{JsonNumber, JsonValue, parse_json_strict};
use crate::hygiene::try_sha256_hex;
use crate::policy::{ValidatedDependencyAgeException, extract_active_dependency_age_exceptions};
use crate::toml_doc::{
    SECONDS_PER_DAY, TomlValue, civil_from_unix_days, parse_rfc3339_utc_unix, parse_toml_document,
};

const CRATES_IO_GIT_INDEX: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CRATES_IO_SPARSE_INDEX: &str = "sparse+https://index.crates.io/";
const MAX_PUBTIMES_SNAPSHOT_BYTES: u64 = 1_048_576;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreIdent {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PreIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Strict SemVer 2.0 version (ignoring build metadata for precedence per SemVer 2.0 §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreIdent>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver_u64(raw: &str) -> Result<u64, String> {
    if !raw.bytes().all(|b| b.is_ascii_digit()) || (raw.len() > 1 && raw.starts_with('0')) {
        return Err("invalid-semver".to_owned());
    }
    raw.parse::<u64>().map_err(|_| "invalid-semver".to_owned())
}

fn validate_build_metadata(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("invalid-semver".to_owned());
    }
    for part in raw.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("invalid-semver".to_owned());
        }
    }
    Ok(())
}

fn parse_prerelease(raw: &str) -> Result<Vec<PreIdent>, String> {
    if raw.is_empty() {
        return Err("invalid-semver".to_owned());
    }
    let mut out = Vec::new();
    for part in raw.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("invalid-semver".to_owned());
        }
        if part.bytes().all(|b| b.is_ascii_digit()) {
            out.push(PreIdent::Numeric(parse_semver_u64(part)?));
        } else {
            out.push(PreIdent::AlphaNumeric(part.to_owned()));
        }
    }
    Ok(out)
}

/// Parse a strict SemVer 2.0 version string (`MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`).
pub(crate) fn parse_semver(raw: &str) -> Result<SemVer, String> {
    let without_build = match raw.split_once('+') {
        Some((head, build)) => {
            validate_build_metadata(build)?;
            head
        }
        None => raw,
    };
    let (core, pre) = match without_build.split_once('-') {
        Some((head, pre_raw)) => (head, parse_prerelease(pre_raw)?),
        None => (without_build, Vec::new()),
    };
    let mut parts = core.split('.');
    let major = parse_semver_u64(parts.next().ok_or_else(|| "invalid-semver".to_owned())?)?;
    let minor = parse_semver_u64(parts.next().ok_or_else(|| "invalid-semver".to_owned())?)?;
    let patch = parse_semver_u64(parts.next().ok_or_else(|| "invalid-semver".to_owned())?)?;
    if parts.next().is_some() {
        return Err("invalid-semver".to_owned());
    }
    Ok(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompOp {
    Exact,
    Greater,
    GreaterEq,
    Less,
    LessEq,
    Tilde,
    Caret,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CompVersion {
    Any,
    Major(u64),
    MajorMinor(u64, u64),
    Full(SemVer),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VersionComparator {
    op: CompOp,
    version: CompVersion,
}

impl VersionComparator {
    fn matches(&self, ver: &SemVer) -> bool {
        match &self.version {
            CompVersion::Any => true,
            CompVersion::Major(maj) => match self.op {
                CompOp::Exact | CompOp::Tilde | CompOp::Caret => ver.major == *maj,
                CompOp::Greater => ver.major > *maj,
                CompOp::GreaterEq => ver.major >= *maj,
                CompOp::Less => ver.major < *maj,
                CompOp::LessEq => ver.major <= *maj,
            },
            CompVersion::MajorMinor(maj, min) => match self.op {
                CompOp::Exact | CompOp::Tilde => ver.major == *maj && ver.minor == *min,
                CompOp::Greater => (ver.major, ver.minor) > (*maj, *min),
                CompOp::GreaterEq => (ver.major, ver.minor) >= (*maj, *min),
                CompOp::Less => (ver.major, ver.minor) < (*maj, *min),
                CompOp::LessEq => (ver.major, ver.minor) <= (*maj, *min),
                CompOp::Caret => {
                    if *maj > 0 {
                        ver.major == *maj && ver.minor >= *min
                    } else {
                        ver.major == 0 && ver.minor == *min
                    }
                }
            },
            CompVersion::Full(target) => match self.op {
                CompOp::Exact => ver == target,
                CompOp::Greater => ver > target,
                CompOp::GreaterEq => ver >= target,
                CompOp::Less => ver < target,
                CompOp::LessEq => ver <= target,
                CompOp::Tilde => {
                    ver >= target && ver.major == target.major && ver.minor == target.minor
                }
                CompOp::Caret => {
                    if ver < target {
                        return false;
                    }
                    if target.major > 0 {
                        ver.major == target.major
                    } else if target.minor > 0 {
                        ver.major == 0 && ver.minor == target.minor
                    } else {
                        ver.major == 0 && ver.minor == 0 && ver.patch == target.patch
                    }
                }
            },
        }
    }
}

/// Cargo-compatible SemVer version requirement (as declared in RustSec `[versions].patched`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VersionReq {
    comparators: Vec<VersionComparator>,
}

impl VersionReq {
    /// Evaluate whether `ver` satisfies every comparator in this requirement, applying Cargo's
    /// prerelease matching rule.
    pub(crate) fn matches(&self, ver: &SemVer) -> bool {
        if !self.comparators.iter().all(|c| c.matches(ver)) {
            return false;
        }
        if ver.pre.is_empty() {
            return true;
        }
        self.comparators.iter().any(|c| match &c.version {
            CompVersion::Full(target) => {
                !target.pre.is_empty()
                    && target.major == ver.major
                    && target.minor == ver.minor
                    && target.patch == ver.patch
            }
            CompVersion::Any | CompVersion::Major(_) | CompVersion::MajorMinor(_, _) => false,
        })
    }
}

fn parse_version_comparator(raw: &str) -> Result<VersionComparator, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid-version-req".to_owned());
    }
    if trimmed == "*" {
        return Ok(VersionComparator {
            op: CompOp::Caret,
            version: CompVersion::Any,
        });
    }
    let (op, rest) = if let Some(r) = trimmed.strip_prefix(">=") {
        (CompOp::GreaterEq, r)
    } else if let Some(r) = trimmed.strip_prefix("<=") {
        (CompOp::LessEq, r)
    } else if let Some(r) = trimmed.strip_prefix('>') {
        (CompOp::Greater, r)
    } else if let Some(r) = trimmed.strip_prefix('<') {
        (CompOp::Less, r)
    } else if let Some(r) = trimmed.strip_prefix('=') {
        (CompOp::Exact, r)
    } else if let Some(r) = trimmed.strip_prefix('^') {
        (CompOp::Caret, r)
    } else if let Some(r) = trimmed.strip_prefix('~') {
        (CompOp::Tilde, r)
    } else {
        (CompOp::Caret, trimmed)
    };
    let operand = rest.trim_start();
    if operand.is_empty() {
        return Err("invalid-version-req".to_owned());
    }
    let without_build = match operand.split_once('+') {
        Some((head, build)) => {
            validate_build_metadata(build).map_err(|_| "invalid-version-req".to_owned())?;
            head
        }
        None => operand,
    };
    let (core, pre) = match without_build.split_once('-') {
        Some((head, pre_raw)) => (
            head,
            parse_prerelease(pre_raw).map_err(|_| "invalid-version-req".to_owned())?,
        ),
        None => (without_build, Vec::new()),
    };
    let parts: Vec<&str> = core.split('.').collect();
    match parts.as_slice() {
        [maj] => {
            if !pre.is_empty() {
                return Err("invalid-version-req".to_owned());
            }
            let major = parse_semver_u64(maj).map_err(|_| "invalid-version-req".to_owned())?;
            Ok(VersionComparator {
                op,
                version: CompVersion::Major(major),
            })
        }
        [maj, "*"] => {
            if !pre.is_empty() || !matches!(op, CompOp::Exact | CompOp::Caret | CompOp::Tilde) {
                return Err("invalid-version-req".to_owned());
            }
            let major = parse_semver_u64(maj).map_err(|_| "invalid-version-req".to_owned())?;
            Ok(VersionComparator {
                op: CompOp::Exact,
                version: CompVersion::Major(major),
            })
        }
        [maj, min] => {
            if !pre.is_empty() {
                return Err("invalid-version-req".to_owned());
            }
            let major = parse_semver_u64(maj).map_err(|_| "invalid-version-req".to_owned())?;
            let minor = parse_semver_u64(min).map_err(|_| "invalid-version-req".to_owned())?;
            Ok(VersionComparator {
                op,
                version: CompVersion::MajorMinor(major, minor),
            })
        }
        [maj, min, "*"] => {
            if !pre.is_empty() || !matches!(op, CompOp::Exact | CompOp::Caret | CompOp::Tilde) {
                return Err("invalid-version-req".to_owned());
            }
            let major = parse_semver_u64(maj).map_err(|_| "invalid-version-req".to_owned())?;
            let minor = parse_semver_u64(min).map_err(|_| "invalid-version-req".to_owned())?;
            Ok(VersionComparator {
                op: CompOp::Exact,
                version: CompVersion::MajorMinor(major, minor),
            })
        }
        [maj, min, pat] => {
            let major = parse_semver_u64(maj).map_err(|_| "invalid-version-req".to_owned())?;
            let minor = parse_semver_u64(min).map_err(|_| "invalid-version-req".to_owned())?;
            let patch = parse_semver_u64(pat).map_err(|_| "invalid-version-req".to_owned())?;
            Ok(VersionComparator {
                op,
                version: CompVersion::Full(SemVer {
                    major,
                    minor,
                    patch,
                    pre,
                }),
            })
        }
        _ => Err("invalid-version-req".to_owned()),
    }
}

/// Parse a Cargo-compatible comma-separated `VersionReq` string (e.g., `">=1.2.3, <2.0.0"`).
pub(crate) fn parse_version_req(raw: &str) -> Result<VersionReq, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid-version-req".to_owned());
    }
    let mut comparators = Vec::new();
    for clause in trimmed.split(',') {
        comparators.push(parse_version_comparator(clause)?);
    }
    Ok(VersionReq { comparators })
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

fn read_pubtimes_snapshot_file(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<BTreeMap<(String, String), u64>, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "invalid-pubtimes-file".to_owned())?;
    if !meta.file_type().is_file() || meta.len() > MAX_PUBTIMES_SNAPSHOT_BYTES {
        return Err("invalid-pubtimes-file".to_owned());
    }
    let raw = fs::read_to_string(path).map_err(|_| "invalid-pubtimes-file".to_owned())?;
    if let Some(expected) = expected_sha256 {
        let actual = try_sha256_hex(raw.as_bytes())
            .map_err(|_| "pubtimes-snapshot-digest-mismatch".to_owned())?;
        if actual != expected {
            return Err("pubtimes-snapshot-digest-mismatch".to_owned());
        }
    }
    parse_pubtimes_snapshot_json(&raw)
}

fn validate_atomic_output_target(path: &Path, invalid_err: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => Err(invalid_err.to_owned()),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(invalid_err.to_owned()),
    }
}

fn is_retryable_temp_open_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::AlreadyExists
}

fn write_file_atomically(path: &Path, bytes: &[u8], invalid_err: &str) -> Result<(), String> {
    validate_atomic_output_target(path, invalid_err)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::metadata(parent).map_err(|_| invalid_err.to_owned())?;
    if !parent_meta.is_dir() {
        return Err(invalid_err.to_owned());
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| invalid_err.to_owned())?;
    let pid = std::process::id();
    let mut opened = None;
    for _ in 0..64 {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}.{seq}"));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                opened = Some((candidate, file));
                break;
            }
            Err(err) if is_retryable_temp_open_error(&err) => continue,
            Err(err) => return Err(format!("io-error: {err}")),
        }
    }
    let Some((tmp_path, mut file)) = opened else {
        return Err("io-error: atomic-temp-file-exhausted".to_owned());
    };
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("io-error: {err}"));
    }
    drop(file);
    if let Err(err) = validate_atomic_output_target(path, invalid_err) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("io-error: {err}"));
    }
    #[cfg(unix)]
    {
        fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|err| format!("io-error: {err}"))?;
    }
    Ok(())
}

fn write_pubtimes_snapshot_file(
    path: &Path,
    pubtimes: &BTreeMap<(String, String), u64>,
) -> Result<String, String> {
    let body = format_pubtimes_snapshot_json(pubtimes)?;
    let digest = try_sha256_hex(body.as_bytes()).map_err(|_| "invalid-pubtimes-out".to_owned())?;
    write_file_atomically(path, body.as_bytes(), "invalid-pubtimes-out")?;
    Ok(digest)
}

/// Parsed RustSec advisory metadata required to validate a `dependency-age` exemption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RustSecAdvisoryMetadata {
    pub(crate) id: String,
    pub(crate) package: String,
    pub(crate) patched: Vec<VersionReq>,
}

/// Extract `[advisory].id`, `[advisory].package`, and `[versions].patched` SemVer requirements
/// from a RustSec advisory markdown file's fenced `toml` metadata block, failing closed on
/// withdrawn or malformed advisories.
pub(crate) fn parse_rustsec_advisory_metadata(
    markdown: &str,
) -> Result<RustSecAdvisoryMetadata, String> {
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
    let Some(TomlValue::Table(versions)) = doc.get("versions") else {
        return Err("dependency-age-advisory-invalid".to_owned());
    };
    let Some(TomlValue::Array(raw_patched)) = versions.get("patched") else {
        return Err("dependency-age-advisory-invalid".to_owned());
    };
    let mut patched = Vec::with_capacity(raw_patched.len());
    for entry in raw_patched {
        let TomlValue::String(req_raw) = entry else {
            return Err("dependency-age-advisory-invalid".to_owned());
        };
        let req =
            parse_version_req(req_raw).map_err(|_| "dependency-age-advisory-invalid".to_owned())?;
        patched.push(req);
    }
    Ok(RustSecAdvisoryMetadata {
        id: id.clone(),
        package: pkg.clone(),
        patched,
    })
}

/// Verify that `advisory` exists in the local `<CARGO_HOME>/advisory-dbs/advisory-db-*` RustSec
/// database, is not withdrawn, declares `[advisory].id == advisory` and
/// `[advisory].package == package`, and lists a `[versions].patched` SemVer range satisfied by
/// `version`.
pub(crate) fn verify_rustsec_advisory_for_package(
    cargo_home: Option<&Path>,
    package: &str,
    version: &str,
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
    let parsed_version = parse_semver(version)
        .map_err(|_| format!("dependency-age-advisory-mismatch: {advisory} {package}"))?;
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
        let meta = parse_rustsec_advisory_metadata(&markdown)
            .map_err(|_| format!("dependency-age-advisory-mismatch: {advisory} {package}"))?;
        if meta.id == advisory
            && meta.package == package
            && meta.patched.iter().any(|req| req.matches(&parsed_version))
        {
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
    rev: &str,
    rel_path: &str,
    err_code: &'static str,
) -> Result<String, String> {
    let spec = format!("{rev}:{rel_path}");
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
    let head_lock_toml = read_git_file_at_rev_with_bin(
        git_bin,
        repo_root,
        "HEAD",
        "Cargo.lock",
        "git-head-cargo-lock-unavailable",
    )?;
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

/// Evaluate the minimum publish-age rule over `added_or_changed` registry packages, enforcing the
/// active `[issued_at, expires]` date window and verifying any matching `dependency-age` exception
/// against the local RustSec advisory database before allowing an exemption.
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
    V: FnMut(&str, &str, &str) -> Result<(), String>,
{
    let min_age_secs = min_age_days
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| "invalid-minimum-publish-age".to_owned())?;
    let as_of_days = i64::try_from(as_of_unix / SECONDS_PER_DAY)
        .map_err(|_| "system-clock-overflow".to_owned())?;
    let as_of_date = civil_from_unix_days(as_of_days);

    for (name, version) in added_or_changed {
        if let Some(exc) = active_exceptions.iter().find(|exc| {
            exc.package == *name
                && exc.version == *version
                && exc.issued_at <= as_of_date
                && as_of_date <= exc.expires
        }) {
            verify_advisory(&exc.package, &exc.version, &exc.advisory)?;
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

/// Execute `xtask deps-age --provision` to atomically write a publish-time snapshot (and optional
/// SHA-256 digest file) for added/changed crates.io registry packages between `diff_base` and
/// `HEAD`.
pub(crate) fn run_deps_age_provision(
    repo_root: &Path,
    diff_base: &str,
    pubtimes_out: &Path,
    pubtimes_sha256_out: Option<&Path>,
) -> Result<(), String> {
    let cargo_home = resolve_cargo_home_path();
    run_deps_age_provision_with_bins(
        repo_root,
        diff_base,
        pubtimes_out,
        pubtimes_sha256_out,
        cargo_home.as_deref(),
        Path::new("git"),
        Path::new("curl"),
    )
}

fn run_deps_age_provision_with_bins(
    repo_root: &Path,
    diff_base: &str,
    pubtimes_out: &Path,
    pubtimes_sha256_out: Option<&Path>,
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
    let digest = write_pubtimes_snapshot_file(pubtimes_out, &pubtimes)?;
    if let Some(sha_out) = pubtimes_sha256_out {
        let line = format!("{digest}\n");
        write_file_atomically(sha_out, line.as_bytes(), "invalid-pubtimes-sha256-out")?;
    }
    Ok(())
}

/// Execute `xtask deps-age --check` against `repo_root` and `diff_base` using the live system
/// clock, optional pre-provisioned publish-time snapshot (with optional SHA-256 verification), and
/// local `CARGO_HOME` RustSec advisory caches.
pub(crate) fn run_deps_age_check(
    repo_root: &Path,
    diff_base: &str,
    offline: bool,
    pubtimes_file: Option<&Path>,
    pubtimes_sha256: Option<&str>,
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
        pubtimes_sha256,
        cargo_home.as_deref(),
        Path::new("git"),
        Path::new("curl"),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "dependency-injected test seam keeps git, curl, clock, cache, digest, and snapshot paths explicit"
)]
fn run_deps_age_check_with_bins(
    repo_root: &Path,
    diff_base: &str,
    as_of_unix: u64,
    offline: bool,
    pubtimes_file: Option<&Path>,
    pubtimes_sha256: Option<&str>,
    cargo_home: Option<&Path>,
    git_bin: &Path,
    curl_bin: &Path,
) -> Result<(), String> {
    // When `--pubtimes-sha256` is supplied, verify the snapshot digest upfront even if `Cargo.lock`
    // is unchanged so tampered snapshots are never silently accepted.
    let mut preloaded_pubtimes = match (pubtimes_file, pubtimes_sha256) {
        (Some(path), Some(expected_sha)) => {
            Some(read_pubtimes_snapshot_file(path, Some(expected_sha))?)
        }
        (None, Some(_)) => return Err("pubtimes-sha256-requires-pubtimes-file".to_owned()),
        _ => None,
    };

    // Diff `diff_base:Cargo.lock` against `HEAD:Cargo.lock` FIRST so changes with no added or
    // version-changed registry dependencies short-circuit without reading base governance files
    // or touching any network or publish-time cache.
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

    if preloaded_pubtimes.is_none()
        && let Some(path) = pubtimes_file
    {
        preloaded_pubtimes = Some(read_pubtimes_snapshot_file(path, None)?);
    }

    evaluate_dependency_publish_ages(
        &changed,
        min_age_days,
        as_of_unix,
        &active_dep_exceptions,
        |package, version, advisory| {
            verify_rustsec_advisory_for_package(cargo_home, package, version, advisory)
        },
        |name, version| {
            if offline {
                return preloaded_pubtimes
                    .as_ref()
                    .and_then(|map| map.get(&(name.to_owned(), version.to_owned())).copied())
                    .ok_or_else(|| "dependency-publish-age-unknown".to_owned());
            }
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
            fetch_crates_io_pubtime_with_bin(curl_bin, name, version)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
                let seq = TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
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
    fn semver_and_version_req_matching_cover_all_operators_and_prereleases() -> Result<(), String> {
        let v100 = parse_semver("1.0.0")?;
        let v123 = parse_semver("1.2.3+build.1")?;
        let v123_a1 = parse_semver("1.2.3-alpha.1")?;
        let v123_a2 = parse_semver("1.2.3-alpha.2")?;
        let v123_a10 = parse_semver("1.2.3-alpha.10")?;
        let v123_ab = parse_semver("1.2.3-alpha.beta")?;
        let v124_a1 = parse_semver("1.2.4-alpha.1")?;
        let v023 = parse_semver("0.2.3")?;
        let v003 = parse_semver("0.0.3")?;

        assert!(v123_a1 < v123_a2);
        assert!(v123_a2 < v123_a10);
        assert!(v123_a10 < v123_ab);
        assert!(v123_ab < v123);
        assert_eq!(v123, parse_semver("1.2.3")?);

        for bad_ver in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.2.3-",
            "1.2.3+",
            "1.2.3-01",
            "1.2.3-a..b",
            "1.2.3-a!b",
            "1.2.3+a..b",
            "1.2.3+a!b",
            "v1.2.3",
        ] {
            assert_eq!(
                parse_semver(bad_ver),
                Err("invalid-semver".to_owned()),
                "expected invalid-semver for {bad_ver:?}"
            );
        }

        // Caret (explicit and implicit)
        assert!(parse_version_req("^1.2.3")?.matches(&v123));
        assert!(parse_version_req("1.2.3")?.matches(&parse_semver("1.9.0")?));
        assert!(!parse_version_req("^1.2.3")?.matches(&parse_semver("2.0.0")?));
        assert!(!parse_version_req("^1.2.3")?.matches(&parse_semver("1.2.2")?));
        assert!(parse_version_req("^0.2.3")?.matches(&v023));
        assert!(parse_version_req("^0.2.3")?.matches(&parse_semver("0.2.9")?));
        assert!(!parse_version_req("^0.2.3")?.matches(&parse_semver("0.3.0")?));
        assert!(parse_version_req("^0.0.3")?.matches(&v003));
        assert!(!parse_version_req("^0.0.3")?.matches(&parse_semver("0.0.4")?));
        assert!(parse_version_req("^1.2")?.matches(&parse_semver("1.5.0")?));
        assert!(!parse_version_req("^1.2")?.matches(&parse_semver("1.1.9")?));
        assert!(parse_version_req("^0.2")?.matches(&parse_semver("0.2.9")?));
        assert!(!parse_version_req("^0.2")?.matches(&parse_semver("0.3.0")?));
        assert!(parse_version_req("^1")?.matches(&v123));
        assert!(!parse_version_req("^1")?.matches(&parse_semver("2.0.0")?));

        // Tilde
        assert!(parse_version_req("~1.2.3")?.matches(&parse_semver("1.2.9")?));
        assert!(!parse_version_req("~1.2.3")?.matches(&parse_semver("1.3.0")?));
        assert!(!parse_version_req("~1.2.3")?.matches(&parse_semver("1.2.2")?));
        assert!(parse_version_req("~1.2")?.matches(&parse_semver("1.2.0")?));
        assert!(!parse_version_req("~1.2")?.matches(&parse_semver("1.3.0")?));
        assert!(parse_version_req("~1")?.matches(&v123));
        assert!(!parse_version_req("~1")?.matches(&parse_semver("2.0.0")?));

        // Exact, ordering, wildcards, and compound AND clauses
        assert!(parse_version_req("=1.2.3")?.matches(&v123));
        assert!(!parse_version_req("=1.2.3")?.matches(&parse_semver("1.2.4")?));
        assert!(parse_version_req("=1.2")?.matches(&v123));
        assert!(!parse_version_req("=1.2")?.matches(&parse_semver("1.3.0")?));
        assert!(parse_version_req("=1")?.matches(&v123));
        assert!(!parse_version_req("=1")?.matches(&parse_semver("2.0.0")?));
        assert!(parse_version_req(">1.2.3")?.matches(&parse_semver("1.2.4")?));
        assert!(!parse_version_req(">1.2.3")?.matches(&v123));
        assert!(parse_version_req(">1.2")?.matches(&parse_semver("1.3.0")?));
        assert!(!parse_version_req(">1.2")?.matches(&v123));
        assert!(parse_version_req(">1")?.matches(&parse_semver("2.0.0")?));
        assert!(!parse_version_req(">1")?.matches(&v123));
        assert!(parse_version_req(">=1.2.3")?.matches(&v123));
        assert!(parse_version_req(">=1.2")?.matches(&v123));
        assert!(!parse_version_req(">=1.2")?.matches(&parse_semver("1.1.9")?));
        assert!(parse_version_req(">=1")?.matches(&v100));
        assert!(!parse_version_req(">=1")?.matches(&v023));
        assert!(parse_version_req("<1.2.3")?.matches(&parse_semver("1.2.2")?));
        assert!(!parse_version_req("<1.2.3")?.matches(&v123));
        assert!(parse_version_req("<1.2")?.matches(&parse_semver("1.1.9")?));
        assert!(!parse_version_req("<1.2")?.matches(&v123));
        assert!(parse_version_req("<1")?.matches(&v023));
        assert!(!parse_version_req("<1")?.matches(&v100));
        assert!(parse_version_req("<=1.2.3")?.matches(&v123));
        assert!(!parse_version_req("<=1.2.3")?.matches(&parse_semver("1.2.4")?));
        assert!(parse_version_req("<=1.2")?.matches(&v123));
        assert!(!parse_version_req("<=1.2")?.matches(&parse_semver("1.3.0")?));
        assert!(parse_version_req("<=1")?.matches(&v123));
        assert!(!parse_version_req("<=1")?.matches(&parse_semver("2.0.0")?));
        assert!(parse_version_req("*")?.matches(&v123));
        assert!(parse_version_req("1.*")?.matches(&v123));
        assert!(!parse_version_req("1.*")?.matches(&parse_semver("2.0.0")?));
        assert!(parse_version_req("1.2.*")?.matches(&v123));
        assert!(!parse_version_req("1.2.*")?.matches(&parse_semver("1.3.0")?));

        let compound = parse_version_req(">=1.2.3, <2.0.0")?;
        assert!(compound.matches(&v123));
        assert!(!compound.matches(&parse_semver("1.2.2")?));
        assert!(!compound.matches(&parse_semver("2.0.0")?));

        // Prerelease matching rules (Cargo semver semantics).
        assert!(!parse_version_req(">=1.2.3")?.matches(&v124_a1));
        assert!(!parse_version_req("*")?.matches(&v123_a1));
        assert!(parse_version_req(">=1.2.3-alpha.1")?.matches(&v123_a1));
        assert!(parse_version_req(">=1.2.3-alpha.1")?.matches(&v123_a2));
        assert!(parse_version_req(">=1.2.3-alpha.1")?.matches(&v123));
        assert!(!parse_version_req(">=1.2.3-alpha.2")?.matches(&v123_a1));
        assert!(!parse_version_req(">=1.2.3-alpha.1")?.matches(&v124_a1));
        assert!(parse_version_req("=1.2.3-alpha.1+meta")?.matches(&v123_a1));

        for bad_req in [
            "",
            "   ",
            ">=",
            ">=1.2.3,",
            ",>=1.2.3",
            "1.2.3.4",
            ">1.*",
            "<1.2.*",
            "1-alpha.1",
            "1.2-alpha.1",
            "1.*-alpha.1",
            "1.2.*-alpha.1",
            ">=1.2.3+",
            ">=1.2.3-",
            "==1.2.3",
        ] {
            assert_eq!(
                parse_version_req(bad_req),
                Err("invalid-version-req".to_owned()),
                "expected invalid-version-req for {bad_req:?}"
            );
        }
        Ok(())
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
    fn pubtimes_snapshot_roundtrip_atomic_write_digest_and_strict_validation() -> Result<(), String>
    {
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
            read_pubtimes_snapshot_file(&subdir, None),
            Err("invalid-pubtimes-file".to_owned())
        );
        assert_eq!(
            write_pubtimes_snapshot_file(&subdir, &BTreeMap::new()),
            Err("invalid-pubtimes-out".to_owned())
        );
        assert_eq!(
            write_pubtimes_snapshot_file(
                &dir.path().join("missing-parent/out.json"),
                &BTreeMap::new()
            ),
            Err("invalid-pubtimes-out".to_owned())
        );
        assert_eq!(
            read_pubtimes_snapshot_file(&dir.path().join("missing.json"), None),
            Err("invalid-pubtimes-file".to_owned())
        );

        let file = dir.path().join("pubtimes.json");
        let empty_digest = write_pubtimes_snapshot_file(&file, &BTreeMap::new())?;
        assert_eq!(empty_digest.len(), 64);
        assert_eq!(
            read_pubtimes_snapshot_file(&file, Some(&empty_digest)),
            Ok(BTreeMap::new())
        );
        assert_eq!(
            read_pubtimes_snapshot_file(
                &file,
                Some("0000000000000000000000000000000000000000000000000000000000000000")
            ),
            Err("pubtimes-snapshot-digest-mismatch".to_owned())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::symlink_metadata(&file)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Overwriting an existing regular file atomically succeeds and leaves no `.tmp.*` sibling.
        let mut updated = BTreeMap::new();
        let _ = updated.insert(("alpha".to_owned(), "1.0.0".to_owned()), 42);
        let updated_digest = write_pubtimes_snapshot_file(&file, &updated)?;
        assert_ne!(updated_digest, empty_digest);
        assert_eq!(
            read_pubtimes_snapshot_file(&file, Some(&updated_digest)),
            Ok(updated)
        );
        let leftover_tmps: Vec<String> = fs::read_dir(dir.path())
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "leftover temps: {leftover_tmps:?}"
        );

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
        assert_eq!(
            read_pubtimes_snapshot_file(&max_file, None),
            Ok(BTreeMap::new())
        );

        let over_max_file = dir.path().join("over-max.json");
        let mut over_max = exact_max;
        over_max.push(' ');
        fs::write(&over_max_file, &over_max).map_err(|e| e.to_string())?;
        assert_eq!(
            read_pubtimes_snapshot_file(&over_max_file, None),
            Err("invalid-pubtimes-file".to_owned())
        );

        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&file, &link).map_err(|e| e.to_string())?;
            assert_eq!(
                read_pubtimes_snapshot_file(&link, None),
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
    fn rustsec_advisory_verification_checks_package_id_patched_semver_and_withdrawn_status()
    -> Result<(), String> {
        let valid_md = "\
```toml
[advisory]
id = \"RUSTSEC-2026-0042\"
package = \"fresh\"
date = 2026-09-01

[versions]
patched = [\">=2.0.0\", \">=1.5.2, <1.6.0\"]
```

# Summary
";
        let meta = parse_rustsec_advisory_metadata(valid_md)?;
        assert_eq!(meta.id, "RUSTSEC-2026-0042");
        assert_eq!(meta.package, "fresh");
        assert_eq!(meta.patched.len(), 2);

        for bad_adv in [
            "no fence",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0042\"\npackage = \"fresh\"\n[versions]\npatched = [\">=2.0.0\"]\n",
            "```toml\n[other]\nid = \"x\"\n```\n",
            "```toml\n[advisory]\npackage = \"foo\"\n[versions]\npatched = [\">=1.0.0\"]\n```\n",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\n[versions]\npatched = [\">=1.0.0\"]\n```\n",
            "```toml\n[advisory]\nid = \"\"\npackage = \"fresh\"\n[versions]\npatched = [\">=1.0.0\"]\n```\n",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"\"\n[versions]\npatched = [\">=1.0.0\"]\n```\n",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"fresh\"\n```\n",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"fresh\"\n[versions]\nunaffected = [\"<1.0.0\"]\n```\n",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"fresh\"\n[versions]\npatched = [123]\n```\n",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"fresh\"\n[versions]\npatched = [\"not-a-req\"]\n```\n",
        ] {
            assert_eq!(
                parse_rustsec_advisory_metadata(bad_adv),
                Err("dependency-age-advisory-invalid".to_owned()),
                "expected invalid advisory for {bad_adv:?}"
            );
        }
        assert_eq!(
            parse_rustsec_advisory_metadata(
                "```toml\n[advisory]\nid = \"RUSTSEC-2026-0042\"\npackage = \"fresh\"\nwithdrawn = 2026-09-02\n[versions]\npatched = [\">=2.0.0\"]\n```\n"
            ),
            Err("dependency-age-advisory-withdrawn".to_owned())
        );

        assert_eq!(
            verify_rustsec_advisory_for_package(None, "fresh", "2.0.0", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0042 fresh".to_owned())
        );
        assert_eq!(
            verify_rustsec_advisory_for_package(None, "../bad", "2.0.0", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0042 ../bad".to_owned())
        );
        assert_eq!(
            verify_rustsec_advisory_for_package(None, "fresh", "2.0.0", "CVE-2026-0042"),
            Err("dependency-age-advisory-mismatch: CVE-2026-0042 fresh".to_owned())
        );
        assert_eq!(
            verify_rustsec_advisory_for_package(None, "fresh", "bad-ver", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0042 fresh".to_owned())
        );

        let dir = TempDir::new("munio-deps-age-advisory-db")?;
        assert_eq!(
            verify_rustsec_advisory_for_package(
                Some(dir.path()),
                "fresh",
                "2.0.0",
                "RUSTSEC-2026-0042"
            ),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0042 fresh".to_owned())
        );

        let other_dir = dir.path().join("advisory-dbs/other-db/crates/fresh");
        fs::create_dir_all(&other_dir).map_err(|e| e.to_string())?;
        fs::write(other_dir.join("RUSTSEC-2026-0042.md"), valid_md).map_err(|e| e.to_string())?;
        assert_eq!(
            verify_rustsec_advisory_for_package(
                Some(dir.path()),
                "fresh",
                "2.0.0",
                "RUSTSEC-2026-0042"
            ),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0042 fresh".to_owned())
        );

        let db_dir = dir
            .path()
            .join("advisory-dbs/advisory-db-test/crates/fresh");
        fs::create_dir_all(&db_dir).map_err(|e| e.to_string())?;
        fs::write(db_dir.join("RUSTSEC-2026-0042.md"), valid_md).map_err(|e| e.to_string())?;
        // Patched versions match; unpatched versions fail closed.
        verify_rustsec_advisory_for_package(
            Some(dir.path()),
            "fresh",
            "2.0.0",
            "RUSTSEC-2026-0042",
        )?;
        verify_rustsec_advisory_for_package(
            Some(dir.path()),
            "fresh",
            "1.5.2",
            "RUSTSEC-2026-0042",
        )?;
        assert_eq!(
            verify_rustsec_advisory_for_package(
                Some(dir.path()),
                "fresh",
                "1.5.1",
                "RUSTSEC-2026-0042"
            ),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0042 fresh".to_owned())
        );
        assert_eq!(
            verify_rustsec_advisory_for_package(
                Some(dir.path()),
                "fresh",
                "1.6.0",
                "RUSTSEC-2026-0042"
            ),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0042 fresh".to_owned())
        );

        // Unpatched advisory (`patched = []`) never grants an exemption.
        fs::write(
            db_dir.join("RUSTSEC-2026-0045.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0045\"\npackage = \"fresh\"\n[versions]\npatched = []\n```\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            verify_rustsec_advisory_for_package(
                Some(dir.path()),
                "fresh",
                "2.0.0",
                "RUSTSEC-2026-0045"
            ),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0045 fresh".to_owned())
        );

        fs::write(
            db_dir.join("RUSTSEC-2026-0043.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0043\"\npackage = \"different\"\n[versions]\npatched = [\">=2.0.0\"]\n```\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            verify_rustsec_advisory_for_package(
                Some(dir.path()),
                "fresh",
                "2.0.0",
                "RUSTSEC-2026-0043"
            ),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0043 fresh".to_owned())
        );

        fs::write(
            db_dir.join("RUSTSEC-2026-0044.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0044\"\npackage = \"fresh\"\nwithdrawn = 2026-09-02\n[versions]\npatched = [\">=2.0.0\"]\n```\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            verify_rustsec_advisory_for_package(
                Some(dir.path()),
                "fresh",
                "2.0.0",
                "RUSTSEC-2026-0044"
            ),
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
    fn minimum_age_parser_and_evaluator_enforce_exact_boundaries_window_and_advisory()
    -> Result<(), String> {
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

        let pub_ts = parse_rfc3339_utc_unix("2026-12-26T00:00:00Z")?;
        let seven_days = 7 * SECONDS_PER_DAY;
        let changed = vec![("bitflags".to_owned(), "2.13.2".to_owned())];
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + seven_days - 1,
                &[],
                |_, _, _| Ok(()),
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
                |_, _, _| Ok(()),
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
                |_, _, _| Ok(()),
                |_, _| Err("dependency-publish-age-unknown".to_owned()),
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                u64::MAX,
                pub_ts + seven_days,
                &[],
                |_, _, _| Ok(()),
                |_, _| Ok(pub_ts),
            ),
            Err("invalid-minimum-publish-age".to_owned())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + seven_days,
                &[],
                |_, _, _| Ok(()),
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
            expires: (2026, 12, 30),
            renewed_from: None,
            renewal_approved_by: None,
        }];
        let before_start = parse_rfc3339_utc_unix("2026-12-26T23:59:59Z")?;
        let on_start = parse_rfc3339_utc_unix("2026-12-27T00:00:00Z")?;
        let on_end = parse_rfc3339_utc_unix("2026-12-30T23:59:59Z")?;
        let after_end = parse_rfc3339_utc_unix("2026-12-31T00:00:00Z")?;

        // Before `issued_at`: exception is NOT active yet.
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                before_start,
                &exc,
                |_, _, _| Err("should-not-verify-before-start".to_owned()),
                |_, _| Ok(pub_ts),
            ),
            Err("dependency-publish-age: bitflags 2.13.2".to_owned())
        );
        // On `issued_at` and on `expires`: exception IS active and verifies advisory.
        for active_ts in [on_start, on_end] {
            assert_eq!(
                evaluate_dependency_publish_ages(
                    &changed,
                    7,
                    active_ts,
                    &exc,
                    |pkg, ver, adv| {
                        assert_eq!(pkg, "bitflags");
                        assert_eq!(ver, "2.13.2");
                        assert_eq!(adv, "RUSTSEC-2026-0001");
                        Ok(())
                    },
                    |_, _| Err("should-not-resolve".to_owned()),
                ),
                Ok(())
            );
        }
        // After `expires`: exception is no longer active.
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                after_end,
                &exc,
                |_, _, _| Err("should-not-verify-after-end".to_owned()),
                |_, _| Ok(pub_ts),
            ),
            Err("dependency-publish-age: bitflags 2.13.2".to_owned())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                on_start,
                &exc,
                |_, _, _| Err(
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
            expires: (2026, 12, 30),
            renewed_from: None,
            renewal_approved_by: None,
        }];
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                on_start,
                &wrong_ver,
                |_, _, _| Ok(()),
                |_, _| Ok(pub_ts),
            ),
            Err("dependency-publish-age: bitflags 2.13.2".to_owned())
        );
        Ok(())
    }

    #[cfg(unix)]
    fn write_executable_script(path: &Path, body: &[u8]) -> Result<(), String> {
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
                "git-head-cargo-lock-unavailable",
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
                "git-head-cargo-lock-unavailable",
            ),
            Err("git-head-cargo-lock-unavailable".to_owned())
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
    fn run_deps_age_provision_and_check_cover_digest_offline_isolation_window_and_head_lock()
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
        // Working tree Cargo.lock deliberately differs from HEAD:Cargo.lock to prove diffing
        // reads `HEAD:Cargo.lock` via git, not the mutable working tree file.
        fs::write(repo.join("Cargo.lock"), base_lock).map_err(|e| e.to_string())?;

        let head_lock_file = dir.path().join("head.lock");
        let base_lock_file = dir.path().join("base.lock");
        let base_gates_file = dir.path().join("base-gates.toml");
        let base_exc_file = dir.path().join("base-exceptions.toml");
        let base_id_file = dir.path().join("base-identities.toml");
        fs::write(&head_lock_file, head_lock).map_err(|e| e.to_string())?;
        fs::write(&base_lock_file, base_lock).map_err(|e| e.to_string())?;
        fs::write(
            &base_gates_file,
            "[dependency_updates]\nminimum_publish_age_days = 7\n",
        )
        .map_err(|e| e.to_string())?;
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
            "#!/bin/sh\nfor arg in \"$@\"; do last=\"$arg\"; done\ncase \"$last\" in\n  HEAD:Cargo.lock) [ -f \"{}\" ] && cat \"{}\" || exit 1 ;;\n  *:Cargo.lock) cat \"{}\" ;;\n  *:ci/gates.toml) cat \"{}\" ;;\n  *:governance/exceptions.toml) cat \"{}\" ;;\n  *:governance/identities.toml) cat \"{}\" ;;\n  *) exit 1 ;;\nesac\n",
            head_lock_file.display(),
            head_lock_file.display(),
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
        let snapshot_sha = dir.path().join("pubtimes.sha256");

        // 1. Provision fetches publish time via curl (cache miss) and atomically writes both the
        // canonical snapshot and its SHA-256 digest file.
        run_deps_age_provision_with_bins(
            &repo,
            "HEAD~1",
            &snapshot,
            Some(&snapshot_sha),
            Some(&cargo_home),
            &fake_git,
            &fake_curl,
        )?;
        let snap_text = fs::read_to_string(&snapshot).map_err(|e| e.to_string())?;
        assert!(snap_text.contains("\"fresh@2.0.0\":1788220800"));
        let expected_sha = fs::read_to_string(&snapshot_sha)
            .map_err(|e| e.to_string())?
            .trim()
            .to_owned();
        assert_eq!(expected_sha.len(), 64);

        // Verified digest passes for mature crate and rejects fresh crate offline.
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_10,
            true,
            Some(&snapshot),
            Some(&expected_sha),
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
                Some(&expected_sha),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // Mismatched SHA-256 digest fails closed immediately.
        let wrong_sha = "0000000000000000000000000000000000000000000000000000000000000000";
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_10,
                true,
                Some(&snapshot),
                Some(wrong_sha),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("pubtimes-snapshot-digest-mismatch".to_owned())
        );
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_10,
                true,
                None,
                Some(&expected_sha),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("pubtimes-sha256-requires-pubtimes-file".to_owned())
        );

        // 2. Populated CARGO_HOME sparse index cache satisfies `--provision` and ONLINE `--check`,
        // but STRICTLY NOT `--offline --check` (which must only trust the verified snapshot).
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
            None,
            Some(&cargo_home),
            &fake_git,
            &fail_curl,
        )?;
        // Offline without snapshot MUST fail closed even when CARGO_HOME sparse cache has entry!
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_10,
                true,
                None,
                None,
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );
        // Offline with empty snapshot MUST ALSO fail closed even when CARGO_HOME cache has entry!
        let empty_snap = dir.path().join("empty-pubtimes.json");
        let _ = write_pubtimes_snapshot_file(&empty_snap, &BTreeMap::new())?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_10,
                true,
                Some(&empty_snap),
                None,
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );
        // Online `--check` (non-offline) uses snapshot -> CARGO_HOME sparse cache -> curl.
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_10,
            false,
            None,
            None,
            Some(&cargo_home),
            &fake_git,
            &fail_curl,
        )?;
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_10,
            false,
            Some(&snapshot),
            None,
            None,
            &fake_git,
            &fail_curl,
        )?;
        run_deps_age_check_with_bins(
            &repo, "HEAD~1", sep_10, false, None, None, None, &fake_git, &fake_curl,
        )?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo, "HEAD~1", sep_05, false, None, None, None, &fake_git, &fake_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // 3. Base exception window (`issued_at <= as_of_date <= expires`) and RustSec
        // `[versions].patched` SemVer verification.
        let dep_age_exc = "\
schema_version = 1

[[exceptions]]
id = \"dep-age-fresh-2-0-0\"
kind = \"dependency-age\"
package = \"fresh\"
version = \"2.0.0\"
advisory = \"RUSTSEC-2026-0001\"
approved_by = \"sec_01\"
issued_at = \"2026-09-03\"
expires = \"2026-09-06\"
";
        // PR-local self-added exception cannot bypass base.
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
                Some(&expected_sha),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // Base exception WITHOUT matching RustSec advisory fails closed.
        fs::write(&base_exc_file, dep_age_exc).map_err(|e| e.to_string())?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_05,
                true,
                Some(&snapshot),
                Some(&expected_sha),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0001 fresh".to_owned())
        );

        // Base exception WITH RustSec advisory whose `[versions].patched` does NOT cover 2.0.0
        // fails closed.
        let adv_dir = cargo_home.join("advisory-dbs/advisory-db-test/crates/fresh");
        fs::create_dir_all(&adv_dir).map_err(|e| e.to_string())?;
        fs::write(
            adv_dir.join("RUSTSEC-2026-0001.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"fresh\"\n[versions]\npatched = [\">=2.1.0\"]\n```\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_05,
                true,
                Some(&snapshot),
                Some(&expected_sha),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0001 fresh".to_owned())
        );

        // Updating RustSec `[versions].patched` to cover `2.0.0`:
        // - before `issued_at` (2026-09-02 < 2026-09-03): NOT active -> fails age gate.
        // - on `issued_at` (2026-09-03) and on `expires` (2026-09-06): active -> passes.
        // - after `expires` (2026-09-07 > 2026-09-06): expired -> fails age gate.
        fs::write(
            adv_dir.join("RUSTSEC-2026-0001.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"fresh\"\n[versions]\npatched = [\">=2.0.0\"]\n```\n",
        )
        .map_err(|e| e.to_string())?;
        let sep_02 = parse_rfc3339_utc_unix("2026-09-02T12:00:00Z")?;
        let sep_03 = parse_rfc3339_utc_unix("2026-09-03T00:00:00Z")?;
        let sep_06 = parse_rfc3339_utc_unix("2026-09-06T23:59:59Z")?;
        let sep_07 = parse_rfc3339_utc_unix("2026-09-07T00:00:00Z")?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_02,
                true,
                Some(&snapshot),
                Some(&expected_sha),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );
        for active_ts in [sep_03, sep_05, sep_06] {
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                active_ts,
                true,
                Some(&snapshot),
                Some(&expected_sha),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            )?;
        }
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_07,
                true,
                Some(&snapshot),
                Some(&expected_sha),
                Some(&cargo_home),
                &fake_git,
                &fail_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // 4. Unchanged `HEAD:Cargo.lock` short-circuits cleanly without reading base governance,
        // while still rejecting a tampered `--pubtimes-sha256` if supplied.
        fs::write(&base_exc_file, "corrupt = [[\n").map_err(|e| e.to_string())?;
        fs::write(&head_lock_file, base_lock).map_err(|e| e.to_string())?;
        let unchanged_snap = dir.path().join("unchanged-pubtimes.json");
        let unchanged_sha = dir.path().join("unchanged-pubtimes.sha256");
        run_deps_age_provision_with_bins(
            &repo,
            "HEAD~1",
            &unchanged_snap,
            Some(&unchanged_sha),
            None,
            &fake_git,
            &fail_curl,
        )?;
        assert_eq!(
            fs::read_to_string(&unchanged_snap).map_err(|e| e.to_string())?,
            "{\"schema_version\":1,\"pubtimes\":{}}\n"
        );
        let unchanged_digest = fs::read_to_string(&unchanged_sha)
            .map_err(|e| e.to_string())?
            .trim()
            .to_owned();
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_05,
            true,
            Some(&unchanged_snap),
            Some(&unchanged_digest),
            None,
            &fake_git,
            &fail_curl,
        )?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_05,
                true,
                Some(&unchanged_snap),
                Some(wrong_sha),
                None,
                &fake_git,
                &fail_curl,
            ),
            Err("pubtimes-snapshot-digest-mismatch".to_owned())
        );

        // 5. Missing `HEAD:Cargo.lock` in git fails closed with `git-head-cargo-lock-unavailable`.
        fs::remove_file(&head_lock_file).map_err(|e| e.to_string())?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo, "HEAD~1", sep_05, true, None, None, None, &fake_git, &fail_curl,
            ),
            Err("git-head-cargo-lock-unavailable".to_owned())
        );

        Ok(())
    }

    #[test]
    fn run_deps_age_entry_points_fail_closed_outside_git_repo() -> Result<(), String> {
        let dir = TempDir::new("munio-deps-age-nogit")?;
        let out = dir.path().join("pubtimes.json");
        assert_eq!(
            run_deps_age_check(dir.path(), "HEAD", true, None, None),
            Err("git-head-cargo-lock-unavailable".to_owned())
        );
        assert_eq!(
            run_deps_age_provision(dir.path(), "HEAD", &out, None),
            Err("git-head-cargo-lock-unavailable".to_owned())
        );

        // Semver numeric components reject explicit `+` signs and empty segments.
        assert_eq!(parse_semver("+1.0.0"), Err("invalid-semver".to_owned()));
        assert_eq!(parse_semver(".1.0"), Err("invalid-semver".to_owned()));

        // Retry only on AlreadyExists collisions during atomic temp-file creation.
        assert!(is_retryable_temp_open_error(&std::io::Error::from(
            std::io::ErrorKind::AlreadyExists
        )));
        assert!(!is_retryable_temp_open_error(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        assert!(!is_retryable_temp_open_error(&std::io::Error::from(
            std::io::ErrorKind::NotFound
        )));
        Ok(())
    }
}

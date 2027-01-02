//! `munio self bundle` command handlers (`export`, `verify`, `import`, `envelope-seal`, and
//! `envelope-open`) wired through `munio-app`, `munio-bundle`, `munio-custody`, and
//! `munio-store-local`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use munio_app::bundle::{
    BundleStoragePosture, ImportedBundleReport, UNPROTECTED_ENVELOPE_HEADER_PREFIX,
    UnprotectedExportObject, UnprotectedExportRequest, VerifiedBundleReport, export_mnb1_bundle,
    import_mnb1_bundle, open_unprotected_recipient_envelope, reexport_mnb1_bundle,
    seal_unprotected_recipient_envelope, verify_mnb1_bundle, verify_mnb1_round_trip,
};
use munio_app::error::AppError;
use munio_app::protection::{AdmittedUnprotectedPayload, OriginPayload};
use munio_app::trust::advance_trust_floor_anchor_first;
use munio_bundle::{
    ArtifactClass, BundleImportSink, BundleLimits, BundleManifest, BundleRole,
    CommittedBundleRecord, DEFAULT_CLOCK_SKEW_SECS, ImportPolicy, ObjectDigestAlgorithm,
    PinnedTrustRoot, RoleSigningKey, StagedBundlePayload, TenantProvenance, TufRootMetadata,
    TufSnapshotMetadata, TufTargetsMetadata, TufTimestampMetadata, VerifiedImportPlanInput,
};
use munio_contracts::digest::{Sha3_512Digest, Sha256Digest, Sha384Digest, Sha512Digest};
use munio_contracts::ids::{
    MunioExitCode, PrincipalId, TenantId, format_escaped_bounded, is_canonical_identifier,
};
use munio_contracts::mcj1::{self, JsonValue, MCJ1_MAX_SAFE_INT};
use munio_contracts::ports::{FloorCheckpoint, FloorReader, PendingAdvance};
use munio_contracts::protection::Clear;
use munio_crypto::digest::{try_sha256, try_sha512};
use munio_crypto::registry::{AssuranceLabel, CryptoProfile, SignatureSuite};
use munio_custody::mne::{EncryptedEnvelope, RecipientPublicComponent, RecipientSecretComponent};
use munio_custody::secret::SecretVec;
use munio_custody::sign::SigningComponentKey;
use munio_evidence::base64::{decode_standard, encode_standard};
use munio_store_local::{LocalFloorStore, LocalStagingStore};

use crate::context::{AnchorBridge, DynFreshnessAnchor, SelfExecutionContext};
use crate::{
    CliIo, MAX_PLAN_INPUT_BYTES, read_flag_value, read_input_bytes, read_secret_input_bytes,
    scrub_vec, write_json_line,
};

/// Magic prefix for canonical committed bundle storage frames (`MNCB1\0`).
const COMMITTED_RECORD_MAGIC: &[u8; 6] = b"MNCB1\0";

/// Maximum admitted entries in any persisted committed bundle map section.
const MAX_COMMITTED_MAP_ENTRIES: usize = 4_096;

/// Maximum atomic temporary-file creation retries when writing `--out`.
const MAX_OUT_TMP_ATTEMPTS: u32 = 64;

/// Fixed repository-wide exclusive lock file serializing bundle imports and store reads.
const IMPORT_REPO_LOCK_FILE: &str = ".munio-import.lock";

/// Fixed two-phase import transaction metadata file persisted inside `LocalStagingStore`.
const IMPORT_TX_RECORD_FILE: &str = "import-tx.json";

/// Fixed staged bundle payload file persisted inside `LocalStagingStore` prior to commit.
const IMPORT_TX_BUNDLE_STAGED_FILE: &str = "import-tx-bundle.staged";

/// Fixed staged TUF state payload file persisted inside `LocalStagingStore` prior to commit.
const IMPORT_TX_TUF_STAGED_FILE: &str = "import-tx-tuf.staged";

/// Fixed staged verification-clock payload file persisted inside `LocalStagingStore` prior to commit.
const IMPORT_TX_CLOCK_STAGED_FILE: &str = "import-tx-clock.staged";

static OUT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static IMPORT_TX_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImportFaultPoint {
    Stage,
    Fsync,
    AfterFloorAdvance(usize),
    BeforeCommitRecord,
    AfterCommitRecordBeforeTuf,
    AfterTufBeforeBundle,
    AfterBundleBeforeClock,
    AfterClockBeforeIdle,
}

#[cfg(test)]
std::thread_local! {
    static TEST_IMPORT_FAULT: std::cell::Cell<Option<ImportFaultPoint>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn set_test_import_fault(point: Option<ImportFaultPoint>) {
    TEST_IMPORT_FAULT.with(|cell| cell.set(point));
}

#[cfg(test)]
fn take_test_import_fault(expected: ImportFaultPoint) -> bool {
    TEST_IMPORT_FAULT.with(|cell| {
        if cell.get() == Some(expected) {
            cell.set(None);
            true
        } else {
            false
        }
    })
}

pub(crate) fn handle_bundle(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &mut SelfExecutionContext<'_>,
) -> MunioExitCode {
    let Some((action, action_args)) = args.split_first() else {
        let _ = writeln!(
            io.stderr,
            "error: expected `export`, `verify`, `import`, `envelope-seal`, or `envelope-open` after `self bundle`"
        );
        return MunioExitCode::UsageError;
    };
    match action.as_str() {
        "export" => handle_bundle_export(action_args, io, ctx),
        "verify" => handle_bundle_verify(action_args, io, ctx),
        "import" => handle_bundle_import(action_args, io, ctx),
        "envelope-seal" => handle_bundle_envelope_seal(action_args, io, ctx),
        "envelope-open" => handle_bundle_envelope_open(action_args, io, ctx),
        other => {
            let safe = format_escaped_bounded(other, 128);
            let _ = writeln!(io.stderr, "error: unknown `self bundle` action `{safe}`");
            MunioExitCode::UsageError
        }
    }
}

/// Write `bytes` atomically to `target` without ever following symlinks at `target`.
fn output_parent_dir(target: &Path) -> &Path {
    if let Some(p) = target.parent()
        && !p.as_os_str().is_empty()
    {
        return p;
    }
    Path::new(".")
}

fn is_temp_collision_error(kind: ErrorKind) -> bool {
    kind == ErrorKind::AlreadyExists
}

fn is_disallowed_output_target(is_symlink: bool, is_regular_file: bool) -> bool {
    is_symlink || !is_regular_file
}

fn push_or_replace_floor_step(steps: &mut Vec<FloorCheckpoint>, cp: FloorCheckpoint) {
    if let Some(last) = steps.last_mut()
        && last.epoch == cp.epoch
    {
        *last = cp;
        return;
    }
    steps.push(cp);
}

fn write_output_file_atomic(
    target: &Path,
    bytes: &[u8],
    io: &mut CliIo<'_>,
) -> Result<(), MunioExitCode> {
    let safe_target = format_escaped_bounded(&target.to_string_lossy(), 128);
    let Some(file_name) = target.file_name() else {
        let _ = writeln!(
            io.stderr,
            "error: output path `{safe_target}` must name a regular file"
        );
        return Err(MunioExitCode::ValidationError);
    };
    if file_name.is_empty() {
        let _ = writeln!(
            io.stderr,
            "error: output path `{safe_target}` must name a regular file"
        );
        return Err(MunioExitCode::ValidationError);
    }

    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let _ = writeln!(
                    io.stderr,
                    "error [symlink_output_refused]: output path `{safe_target}` must not be a symlink"
                );
                return Err(MunioExitCode::PolicyRefused);
            }
            if !meta.is_file() {
                let _ = writeln!(
                    io.stderr,
                    "error: output path `{safe_target}` exists and is not a regular file"
                );
                return Err(MunioExitCode::ValidationError);
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to inspect output path `{safe_target}`: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    }

    let parent = output_parent_dir(target);

    let pid = std::process::id();
    let mut created: Option<(PathBuf, fs::File)> = None;
    for _ in 0..MAX_OUT_TMP_ATTEMPTS {
        let seq = OUT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".munio-out.{pid}.{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(file) => {
                created = Some((tmp_path, file));
                break;
            }
            Err(err) => {
                if is_temp_collision_error(err.kind()) {
                    continue;
                }
                let _ = writeln!(
                    io.stderr,
                    "error: failed to create temporary output file for `{safe_target}`: {err}"
                );
                return Err(MunioExitCode::GeneralError);
            }
        }
    }
    let Some((tmp_path, mut file)) = created else {
        let _ = writeln!(
            io.stderr,
            "error: exhausted temporary file attempts writing `{safe_target}`"
        );
        return Err(MunioExitCode::GeneralError);
    };

    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        let _ = writeln!(
            io.stderr,
            "error: failed to write output file `{safe_target}`: {err}"
        );
        return Err(MunioExitCode::GeneralError);
    }

    // Re-check target immediately before rename so a symlink swapped in mid-write is refused.
    if let Ok(meta) = fs::symlink_metadata(target)
        && is_disallowed_output_target(meta.file_type().is_symlink(), meta.is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        let _ = writeln!(
            io.stderr,
            "error [symlink_output_refused]: output path `{safe_target}` must not be a symlink or non-regular file"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        let _ = writeln!(
            io.stderr,
            "error: failed to commit output file `{safe_target}`: {err}"
        );
        return Err(MunioExitCode::GeneralError);
    }

    #[cfg(unix)]
    {
        if let Err(err) = File::open(parent).and_then(|dir| dir.sync_all()) {
            let _ = writeln!(
                io.stderr,
                "error: failed to fsync output parent directory for `{safe_target}`: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    }
    Ok(())
}

fn scrub_json_value(value: &mut JsonValue) {
    match value {
        JsonValue::String(s) => {
            let mut bytes = std::mem::take(s).into_bytes();
            scrub_vec(&mut bytes);
        }
        JsonValue::Array(items) => {
            for item in items.iter_mut() {
                scrub_json_value(item);
            }
            items.clear();
        }
        JsonValue::Object(map) => {
            let owned = std::mem::take(map);
            for (mut k, mut v) in owned {
                scrub_json_value(&mut v);
                let mut key_bytes = std::mem::take(&mut k).into_bytes();
                scrub_vec(&mut key_bytes);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) => {}
    }
}

struct ScrubbedJsonObject {
    map: BTreeMap<String, JsonValue>,
}

impl ScrubbedJsonObject {
    fn map(&self) -> &BTreeMap<String, JsonValue> {
        &self.map
    }
}

impl Drop for ScrubbedJsonObject {
    fn drop(&mut self) {
        let owned = std::mem::take(&mut self.map);
        for (mut k, mut v) in owned {
            scrub_json_value(&mut v);
            let mut key_bytes = std::mem::take(&mut k).into_bytes();
            scrub_vec(&mut key_bytes);
        }
    }
}

fn parse_secret_json_object(
    raw: &SecretVec,
    label: &str,
    io: &mut CliIo<'_>,
) -> Result<ScrubbedJsonObject, MunioExitCode> {
    let Ok(text) = std::str::from_utf8(raw.as_slice()) else {
        let _ = writeln!(io.stderr, "error: {label} is not valid UTF-8");
        return Err(MunioExitCode::ValidationError);
    };
    let mut parsed = match mcj1::parse(text) {
        Ok(val) => val,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: invalid {label} JSON: {err}");
            return Err(MunioExitCode::ValidationError);
        }
    };
    match parsed {
        JsonValue::Object(map) => Ok(ScrubbedJsonObject { map }),
        _ => {
            scrub_json_value(&mut parsed);
            let _ = writeln!(io.stderr, "error: {label} must be a JSON object");
            Err(MunioExitCode::ValidationError)
        }
    }
}

fn decode_secret_b64_field(
    raw: &str,
    key: &str,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<SecretVec, MunioExitCode> {
    match decode_standard(raw) {
        Ok(bytes) => Ok(SecretVec::new(bytes)),
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: invalid base64 `{key}` in {context}: {err}"
            );
            Err(MunioExitCode::ValidationError)
        }
    }
}

struct RepoTxLock {
    _file: File,
}

impl RepoTxLock {
    fn acquire(
        repo_root: &Path,
        create_if_missing: bool,
        io: &mut CliIo<'_>,
    ) -> Result<Self, MunioExitCode> {
        match fs::symlink_metadata(repo_root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let _ = writeln!(
                        io.stderr,
                        "error [symlink_directory_refused]: --repo-dir must not be a symlink"
                    );
                    return Err(MunioExitCode::PolicyRefused);
                }
                if !meta.is_dir() {
                    let _ = writeln!(io.stderr, "error: --repo-dir must be a directory");
                    return Err(MunioExitCode::ValidationError);
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !create_if_missing {
                    let safe = format_escaped_bounded(&repo_root.to_string_lossy(), 128);
                    let _ = writeln!(
                        io.stderr,
                        "error: local staging repository not found under `{safe}`"
                    );
                    return Err(MunioExitCode::NotFound);
                }
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                if let Err(create_err) = builder.create(repo_root) {
                    let _ = writeln!(
                        io.stderr,
                        "error: failed to create repository directory: {create_err}"
                    );
                    return Err(MunioExitCode::GeneralError);
                }
            }
            Err(err) => {
                let _ = writeln!(
                    io.stderr,
                    "error: failed to inspect repository directory: {err}"
                );
                return Err(MunioExitCode::GeneralError);
            }
        }

        #[cfg(unix)]
        let lock_file = {
            use rustix::fs::{Mode, OFlags, open, openat};
            use rustix::io::Errno;

            let dir_fd = open(
                repo_root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| {
                if err == Errno::LOOP || err == Errno::MLINK {
                    let _ = writeln!(
                        io.stderr,
                        "error [symlink_directory_refused]: --repo-dir must not be a symlink"
                    );
                    MunioExitCode::PolicyRefused
                } else {
                    let _ = writeln!(
                        io.stderr,
                        "error: failed to open repository directory for locking: {err}"
                    );
                    MunioExitCode::GeneralError
                }
            })?;
            let lock_fd = openat(
                &dir_fd,
                IMPORT_REPO_LOCK_FILE,
                OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|err| {
                if err == Errno::LOOP || err == Errno::MLINK {
                    let _ = writeln!(
                        io.stderr,
                        "error [symlink_lock_refused]: repository lock file must not be a symlink"
                    );
                    MunioExitCode::PolicyRefused
                } else {
                    let _ = writeln!(
                        io.stderr,
                        "error: failed to open repository lock file: {err}"
                    );
                    MunioExitCode::GeneralError
                }
            })?;
            let file = File::from(lock_fd);
            let meta = file.metadata().map_err(|err| {
                let _ = writeln!(
                    io.stderr,
                    "error: failed to inspect repository lock file: {err}"
                );
                MunioExitCode::GeneralError
            })?;
            if !meta.is_file() {
                let _ = writeln!(
                    io.stderr,
                    "error [lock_not_regular_file]: repository lock path must be a regular file"
                );
                return Err(MunioExitCode::PolicyRefused);
            }
            file
        };

        #[cfg(windows)]
        let lock_file = {
            use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

            let lock_path = repo_root.join(IMPORT_REPO_LOCK_FILE);
            if let Ok(meta) = fs::symlink_metadata(&lock_path)
                && (meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                let _ = writeln!(
                    io.stderr,
                    "error [symlink_lock_refused]: repository lock file must not be a symlink"
                );
                return Err(MunioExitCode::PolicyRefused);
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&lock_path)
                .map_err(|err| {
                    let _ = writeln!(
                        io.stderr,
                        "error: failed to open repository lock file: {err}"
                    );
                    MunioExitCode::GeneralError
                })?;
            let meta = file.metadata().map_err(|err| {
                let _ = writeln!(
                    io.stderr,
                    "error: failed to inspect repository lock file: {err}"
                );
                MunioExitCode::GeneralError
            })?;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
                let _ = writeln!(
                    io.stderr,
                    "error [lock_not_regular_file]: repository lock path must be a regular file"
                );
                return Err(MunioExitCode::PolicyRefused);
            }
            file
        };

        #[cfg(not(any(unix, windows)))]
        compile_error!("repository transaction locking is only supported on Unix and Windows");

        lock_file.lock().map_err(|err| {
            let _ = writeln!(
                io.stderr,
                "error: failed to acquire exclusive repository lock: {err}"
            );
            MunioExitCode::GeneralError
        })?;
        Ok(Self { _file: lock_file })
    }
}

fn live_unix_epoch_secs(io: &mut CliIo<'_>) -> Result<u64, MunioExitCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|err| {
            let _ = writeln!(io.stderr, "error: system clock precedes UNIX_EPOCH: {err}");
            MunioExitCode::GeneralError
        })
}

fn parse_json_object(
    raw: &[u8],
    label: &str,
    io: &mut CliIo<'_>,
) -> Result<BTreeMap<String, JsonValue>, MunioExitCode> {
    let Ok(text) = std::str::from_utf8(raw) else {
        let _ = writeln!(io.stderr, "error: {label} is not valid UTF-8");
        return Err(MunioExitCode::ValidationError);
    };
    let parsed = match mcj1::parse(text) {
        Ok(val) => val,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: invalid {label} JSON: {err}");
            return Err(MunioExitCode::ValidationError);
        }
    };
    let JsonValue::Object(map) = parsed else {
        let _ = writeln!(io.stderr, "error: {label} must be a JSON object");
        return Err(MunioExitCode::ValidationError);
    };
    Ok(map)
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<(), MunioExitCode> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            let safe = format_escaped_bounded(key, 64);
            let _ = writeln!(io.stderr, "error: unexpected field `{safe}` in {context}");
            return Err(MunioExitCode::ValidationError);
        }
    }
    Ok(())
}

fn req_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<&'a str, MunioExitCode> {
    match map.get(key) {
        Some(JsonValue::String(s)) if !s.is_empty() => Ok(s.as_str()),
        Some(JsonValue::String(_)) => {
            let _ = writeln!(
                io.stderr,
                "error: field `{key}` in {context} must not be empty"
            );
            Err(MunioExitCode::ValidationError)
        }
        Some(_) => {
            let _ = writeln!(
                io.stderr,
                "error: field `{key}` in {context} must be a string"
            );
            Err(MunioExitCode::ValidationError)
        }
        None => {
            let _ = writeln!(
                io.stderr,
                "error: missing required field `{key}` in {context}"
            );
            Err(MunioExitCode::ValidationError)
        }
    }
}

fn opt_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<Option<&'a str>, MunioExitCode> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) if !s.is_empty() => Ok(Some(s.as_str())),
        Some(JsonValue::String(_)) => {
            let _ = writeln!(
                io.stderr,
                "error: field `{key}` in {context} must not be empty"
            );
            Err(MunioExitCode::ValidationError)
        }
        Some(_) => {
            let _ = writeln!(
                io.stderr,
                "error: field `{key}` in {context} must be a string or null"
            );
            Err(MunioExitCode::ValidationError)
        }
    }
}

fn req_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<u64, MunioExitCode> {
    match map.get(key) {
        Some(JsonValue::Int(v)) => match u64::try_from(*v) {
            Ok(parsed) => Ok(parsed),
            Err(_) => {
                let _ = writeln!(
                    io.stderr,
                    "error: field `{key}` in {context} must be a non-negative integer"
                );
                Err(MunioExitCode::ValidationError)
            }
        },
        Some(_) => {
            let _ = writeln!(
                io.stderr,
                "error: field `{key}` in {context} must be an integer"
            );
            Err(MunioExitCode::ValidationError)
        }
        None => {
            let _ = writeln!(
                io.stderr,
                "error: missing required field `{key}` in {context}"
            );
            Err(MunioExitCode::ValidationError)
        }
    }
}

fn opt_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<Option<u64>, MunioExitCode> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Int(v)) => match u64::try_from(*v) {
            Ok(parsed) => Ok(Some(parsed)),
            Err(_) => {
                let _ = writeln!(
                    io.stderr,
                    "error: field `{key}` in {context} must be a non-negative integer"
                );
                Err(MunioExitCode::ValidationError)
            }
        },
        Some(_) => {
            let _ = writeln!(
                io.stderr,
                "error: field `{key}` in {context} must be an integer or null"
            );
            Err(MunioExitCode::ValidationError)
        }
    }
}

fn req_sha512(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<Sha512Digest, MunioExitCode> {
    let hex = req_str(map, key, context, io)?;
    match Sha512Digest::from_hex(hex) {
        Ok(d) => Ok(d),
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: invalid SHA-512 `{key}` in {context}: {err}"
            );
            Err(MunioExitCode::ValidationError)
        }
    }
}

fn opt_sha512(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<Option<Sha512Digest>, MunioExitCode> {
    let Some(hex) = opt_str(map, key, context, io)? else {
        return Ok(None);
    };
    match Sha512Digest::from_hex(hex) {
        Ok(d) => Ok(Some(d)),
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: invalid SHA-512 `{key}` in {context}: {err}"
            );
            Err(MunioExitCode::ValidationError)
        }
    }
}

fn decode_b64_field(
    raw: &str,
    key: &str,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<Vec<u8>, MunioExitCode> {
    match decode_standard(raw) {
        Ok(bytes) => Ok(bytes),
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: invalid base64 `{key}` in {context}: {err}"
            );
            Err(MunioExitCode::ValidationError)
        }
    }
}

fn unwrap_exit(res: Result<MunioExitCode, MunioExitCode>) -> MunioExitCode {
    match res {
        Ok(code) | Err(code) => code,
    }
}

fn emit_app_err(err: &AppError, io: &mut CliIo<'_>) -> MunioExitCode {
    let _ = writeln!(io.stderr, "error [{}]: {err}", err.code());
    err.exit_code()
}

fn set_unique_flag<'a>(
    slot: &mut Option<&'a str>,
    flag: &str,
    val: &'a str,
    io: &mut CliIo<'_>,
) -> Result<(), MunioExitCode> {
    if slot.is_some() {
        let _ = writeln!(io.stderr, "error: duplicate {flag} option");
        return Err(MunioExitCode::UsageError);
    }
    *slot = Some(val);
    Ok(())
}

fn set_unique_u64_flag(
    slot: &mut Option<u64>,
    flag: &str,
    val: &str,
    min_val: u64,
    io: &mut CliIo<'_>,
) -> Result<(), MunioExitCode> {
    if slot.is_some() {
        let _ = writeln!(io.stderr, "error: duplicate {flag} option");
        return Err(MunioExitCode::UsageError);
    }
    match val.parse::<u64>() {
        Ok(parsed) if parsed >= min_val => {
            *slot = Some(parsed);
            Ok(())
        }
        _ => {
            let safe = format_escaped_bounded(val, 64);
            let hint = if min_val >= 1 {
                format!("integer >= {min_val}")
            } else {
                "unsigned integer".to_owned()
            };
            let _ = writeln!(
                io.stderr,
                "error: invalid {flag} `{safe}` (expected {hint})"
            );
            Err(MunioExitCode::UsageError)
        }
    }
}

fn u64_mcj1_field(val: u64, label: &str, io: &mut CliIo<'_>) -> Result<JsonValue, MunioExitCode> {
    u64_to_mcj1_int(val).map_err(|_| {
        let _ = writeln!(io.stderr, "error: {label} exceeds MCJ-1 integer range");
        MunioExitCode::ValidationError
    })
}

fn usize_i64_field(val: usize, label: &str, io: &mut CliIo<'_>) -> Result<i64, MunioExitCode> {
    i64::try_from(val).map_err(|_| {
        let _ = writeln!(io.stderr, "error: {label} exceeds integer range");
        MunioExitCode::ValidationError
    })
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<&'a JsonValue, MunioExitCode> {
    map.get(key).ok_or_else(|| {
        let _ = writeln!(
            io.stderr,
            "error: missing required field `{key}` in {context}"
        );
        MunioExitCode::ValidationError
    })
}

fn parse_tuf_root_value(
    value: &JsonValue,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<(TufRootMetadata, Sha512Digest), MunioExitCode> {
    let canonical = match value.to_canonical_string() {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to canonicalize TUF root in {context}: {err}"
            );
            return Err(MunioExitCode::ValidationError);
        }
    };
    let root = match TufRootMetadata::from_mcj1_bytes(canonical.as_bytes()) {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: invalid TUF root in {context}: {err}");
            return Err(MunioExitCode::ValidationError);
        }
    };
    let digest = match try_sha512(canonical.as_bytes()) {
        Ok(d) => d,
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to hash TUF root in {context}: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };
    Ok((root, digest))
}

fn admit_origin_json(
    value: &JsonValue,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<AdmittedUnprotectedPayload, MunioExitCode> {
    let JsonValue::Object(map) = value else {
        let _ = writeln!(io.stderr, "error: {context} must be a JSON object");
        return Err(MunioExitCode::ValidationError);
    };
    reject_unknown_keys(map, &["kind", "value", "bytes_b64"], context, io)?;
    let kind = req_str(map, "kind", context, io)?;

    let res = match kind {
        "clear-tenant-id" => {
            let raw = req_str(map, "value", context, io)?;
            let parsed = match TenantId::parse(raw) {
                Ok(t) => t,
                Err(err) => {
                    let _ = writeln!(io.stderr, "error: invalid tenant_id in {context}: {err}");
                    return Err(MunioExitCode::ValidationError);
                }
            };
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::ClearTenantId(Clear::new(
                parsed,
            )))
        }
        "clear-principal-id" => {
            let raw = req_str(map, "value", context, io)?;
            let parsed = match PrincipalId::parse(raw) {
                Ok(p) => p,
                Err(err) => {
                    let _ = writeln!(io.stderr, "error: invalid principal_id in {context}: {err}");
                    return Err(MunioExitCode::ValidationError);
                }
            };
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::ClearPrincipalId(Clear::new(
                parsed,
            )))
        }
        "clear-sha256" => {
            let raw = req_str(map, "value", context, io)?;
            let parsed = match Sha256Digest::from_hex(raw) {
                Ok(d) => d,
                Err(err) => {
                    let _ = writeln!(io.stderr, "error: invalid sha256 in {context}: {err}");
                    return Err(MunioExitCode::ValidationError);
                }
            };
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::ClearSha256(Clear::new(
                parsed,
            )))
        }
        "clear-sha384" => {
            let raw = req_str(map, "value", context, io)?;
            let parsed = match Sha384Digest::from_hex(raw) {
                Ok(d) => d,
                Err(err) => {
                    let _ = writeln!(io.stderr, "error: invalid sha384 in {context}: {err}");
                    return Err(MunioExitCode::ValidationError);
                }
            };
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::ClearSha384(Clear::new(
                parsed,
            )))
        }
        "clear-sha512" => {
            let raw = req_str(map, "value", context, io)?;
            let parsed = match Sha512Digest::from_hex(raw) {
                Ok(d) => d,
                Err(err) => {
                    let _ = writeln!(io.stderr, "error: invalid sha512 in {context}: {err}");
                    return Err(MunioExitCode::ValidationError);
                }
            };
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::ClearSha512(Clear::new(
                parsed,
            )))
        }
        "clear-sha3-512" => {
            let raw = req_str(map, "value", context, io)?;
            let parsed = match Sha3_512Digest::from_hex(raw) {
                Ok(d) => d,
                Err(err) => {
                    let _ = writeln!(io.stderr, "error: invalid sha3-512 in {context}: {err}");
                    return Err(MunioExitCode::ValidationError);
                }
            };
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::ClearSha3_512(Clear::new(
                parsed,
            )))
        }
        "clear-u64" => {
            let val = req_u64(map, "value", context, io)?;
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::ClearU64(Clear::new(val)))
        }
        "clear-bool" => match map.get("value") {
            Some(JsonValue::Bool(val)) => AdmittedUnprotectedPayload::admit_origin(
                &OriginPayload::ClearBool(Clear::new(*val)),
            ),
            _ => {
                let _ = writeln!(
                    io.stderr,
                    "error: field `value` in {context} must be a boolean"
                );
                return Err(MunioExitCode::ValidationError);
            }
        },
        "plan-bytes" => {
            let b64 = req_str(map, "bytes_b64", context, io)?;
            let bytes = decode_secret_b64_field(b64, "bytes_b64", context, io)?;
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::PlanBytes(bytes.as_slice()))
        }
        "escrow-secret" => {
            let b64 = req_str(map, "bytes_b64", context, io)?;
            let bytes = decode_secret_b64_field(b64, "bytes_b64", context, io)?;
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::EscrowSecret(bytes.as_slice()))
        }
        "sealed-resource-value" => {
            let b64 = req_str(map, "bytes_b64", context, io)?;
            let bytes = decode_secret_b64_field(b64, "bytes_b64", context, io)?;
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::SealedResourceValue(
                bytes.as_slice(),
            ))
        }
        "bundle-at-rest" => {
            let b64 = req_str(map, "bytes_b64", context, io)?;
            let bytes = decode_secret_b64_field(b64, "bytes_b64", context, io)?;
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::BundleAtRest(bytes.as_slice()))
        }
        "backup" => {
            let b64 = req_str(map, "bytes_b64", context, io)?;
            let bytes = decode_secret_b64_field(b64, "bytes_b64", context, io)?;
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::Backup(bytes.as_slice()))
        }
        "evidence-with-PII" => {
            let b64 = req_str(map, "bytes_b64", context, io)?;
            let bytes = decode_secret_b64_field(b64, "bytes_b64", context, io)?;
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::EvidenceWithPii(
                bytes.as_slice(),
            ))
        }
        "plan-with-sealed-refs" => {
            let b64 = req_str(map, "bytes_b64", context, io)?;
            let bytes = decode_secret_b64_field(b64, "bytes_b64", context, io)?;
            AdmittedUnprotectedPayload::admit_origin(&OriginPayload::PlanWithSealedRefs(
                bytes.as_slice(),
            ))
        }
        other => {
            let safe = format_escaped_bounded(other, 64);
            let _ = writeln!(
                io.stderr,
                "error: unsupported origin kind `{safe}` in {context}"
            );
            return Err(MunioExitCode::ValidationError);
        }
    };

    match res {
        Ok(admitted) => Ok(admitted),
        Err(err) => {
            let _ = writeln!(io.stderr, "error [{}]: {err}", err.code());
            Err(err.exit_code())
        }
    }
}

fn parse_role_signers(
    value: &JsonValue,
    io: &mut CliIo<'_>,
) -> Result<Vec<RoleSigningKey>, MunioExitCode> {
    let JsonValue::Array(items) = value else {
        let _ = writeln!(io.stderr, "error: field `role_signers` must be an array");
        return Err(MunioExitCode::ValidationError);
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let ctx = format!("role_signers[{idx}]");
        let JsonValue::Object(map) = item else {
            let _ = writeln!(io.stderr, "error: {ctx} must be an object");
            return Err(MunioExitCode::ValidationError);
        };
        reject_unknown_keys(
            map,
            &[
                "role",
                "key_id",
                "suite",
                "signing_keys",
                "exception_ref",
                "assurance_label",
            ],
            &ctx,
            io,
        )?;
        let role_str = req_str(map, "role", &ctx, io)?;
        let Some(role) = BundleRole::parse(role_str) else {
            let safe = format_escaped_bounded(role_str, 64);
            let _ = writeln!(io.stderr, "error: unknown bundle role `{safe}` in {ctx}");
            return Err(MunioExitCode::ValidationError);
        };
        let key_id = req_str(map, "key_id", &ctx, io)?.to_owned();
        let suite_str = req_str(map, "suite", &ctx, io)?;
        let Some(suite) = SignatureSuite::parse(suite_str) else {
            let safe = format_escaped_bounded(suite_str, 64);
            let _ = writeln!(
                io.stderr,
                "error: unknown signature suite `{safe}` in {ctx}"
            );
            return Err(MunioExitCode::ValidationError);
        };
        let exception_ref = opt_sha512(map, "exception_ref", &ctx, io)?;
        let assurance_label = match opt_str(map, "assurance_label", &ctx, io)? {
            None => None,
            Some(raw) => match AssuranceLabel::parse(raw) {
                Some(parsed) => Some(parsed),
                None => {
                    let safe = format_escaped_bounded(raw, 64);
                    let _ = writeln!(
                        io.stderr,
                        "error: unknown assurance_label `{safe}` in {ctx}"
                    );
                    return Err(MunioExitCode::ValidationError);
                }
            },
        };
        let Some(JsonValue::Array(keys_arr)) = map.get("signing_keys") else {
            let _ = writeln!(
                io.stderr,
                "error: field `signing_keys` in {ctx} must be an array"
            );
            return Err(MunioExitCode::ValidationError);
        };
        let mut signing_keys = Vec::with_capacity(keys_arr.len());
        for (k_idx, key_item) in keys_arr.iter().enumerate() {
            let k_ctx = format!("{ctx}.signing_keys[{k_idx}]");
            let JsonValue::Object(k_map) = key_item else {
                let _ = writeln!(io.stderr, "error: {k_ctx} must be an object");
                return Err(MunioExitCode::ValidationError);
            };
            reject_unknown_keys(
                k_map,
                &["algorithm", "key_id", "secret_key_b64"],
                &k_ctx,
                io,
            )?;
            let algorithm = req_str(k_map, "algorithm", &k_ctx, io)?.to_owned();
            let comp_key_id = req_str(k_map, "key_id", &k_ctx, io)?.to_owned();
            let secret_b64 = req_str(k_map, "secret_key_b64", &k_ctx, io)?;
            let secret_key = decode_secret_b64_field(secret_b64, "secret_key_b64", &k_ctx, io)?;
            signing_keys.push(SigningComponentKey {
                algorithm,
                key_id: comp_key_id,
                secret_key,
            });
        }
        out.push(RoleSigningKey {
            role,
            key_id,
            suite,
            signing_keys,
            exception_ref,
            assurance_label,
        });
    }
    Ok(out)
}

fn bundle_storage_filename(bundle_id: &str) -> Result<String, MunioExitCode> {
    let Ok(digest) = try_sha256(bundle_id.as_bytes()) else {
        return Err(MunioExitCode::GeneralError);
    };
    Ok(format!("bundle-{}.mncb", digest.to_hex()))
}

fn tuf_state_filename(
    tenant_id: &TenantId,
    artifact_class: ArtifactClass,
) -> Result<String, MunioExitCode> {
    let key = format!("{}/{}", tenant_id.as_str(), artifact_class.as_str());
    let Ok(digest) = try_sha256(key.as_bytes()) else {
        return Err(MunioExitCode::GeneralError);
    };
    Ok(format!("tuf-state-{}.json", digest.to_hex()))
}

fn verify_clock_filename(tenant_id: &TenantId) -> Result<String, MunioExitCode> {
    let Ok(digest) = try_sha256(tenant_id.as_str().as_bytes()) else {
        return Err(MunioExitCode::GeneralError);
    };
    Ok(format!("verify-clock-{}.json", digest.to_hex()))
}

fn encode_verify_clock_record(min_epoch_secs: u64) -> Result<Vec<u8>, &'static str> {
    let mut obj = BTreeMap::new();
    obj.insert("schema_version".to_owned(), JsonValue::Int(1));
    obj.insert(
        "min_epoch_secs".to_owned(),
        u64_to_mcj1_int(min_epoch_secs)?,
    );
    JsonValue::Object(obj)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(|_| "failed to encode verification clock lower bound")
}

fn decode_verify_clock_record(raw: &[u8], io: &mut CliIo<'_>) -> Result<u64, MunioExitCode> {
    let map = parse_json_object(raw, "persisted verification clock", io)?;
    reject_unknown_keys(
        &map,
        &["schema_version", "min_epoch_secs"],
        "persisted verification clock",
        io,
    )?;
    let schema = req_u64(&map, "schema_version", "persisted verification clock", io)?;
    if schema != 1 {
        let _ = writeln!(
            io.stderr,
            "error: unsupported persisted verification clock schema_version `{schema}`"
        );
        return Err(MunioExitCode::ValidationError);
    }
    req_u64(&map, "min_epoch_secs", "persisted verification clock", io)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ImportTxRecord {
    Idle,
    Active(Box<ActiveImportTx>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveImportTxState {
    Prepared,
    Committed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveImportTx {
    state: ActiveImportTxState,
    tx_id: String,
    tenant_id: TenantId,
    bundle_file: String,
    bundle_sha512: Sha512Digest,
    tuf_state_file: String,
    tuf_state_sha512: Sha512Digest,
    verify_clock_file: String,
    verify_clock_sha512: Sha512Digest,
    final_floor_epoch: u64,
    final_floor_digest: Sha512Digest,
    required_floor_advance: bool,
}

fn encode_import_tx_idle() -> Vec<u8> {
    b"{\"schema_version\":1,\"state\":\"idle\"}".to_vec()
}

fn encode_active_import_tx(tx: &ActiveImportTx) -> Result<Vec<u8>, &'static str> {
    let state_str = match tx.state {
        ActiveImportTxState::Prepared => "prepared",
        ActiveImportTxState::Committed => "committed",
    };
    let mut obj = BTreeMap::new();
    obj.insert("schema_version".to_owned(), JsonValue::Int(1));
    obj.insert("state".to_owned(), JsonValue::String(state_str.to_owned()));
    obj.insert("tx_id".to_owned(), JsonValue::String(tx.tx_id.clone()));
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tx.tenant_id.as_str().to_owned()),
    );
    obj.insert(
        "bundle_file".to_owned(),
        JsonValue::String(tx.bundle_file.clone()),
    );
    obj.insert(
        "bundle_sha512".to_owned(),
        JsonValue::String(tx.bundle_sha512.to_hex()),
    );
    obj.insert(
        "tuf_state_file".to_owned(),
        JsonValue::String(tx.tuf_state_file.clone()),
    );
    obj.insert(
        "tuf_state_sha512".to_owned(),
        JsonValue::String(tx.tuf_state_sha512.to_hex()),
    );
    obj.insert(
        "verify_clock_file".to_owned(),
        JsonValue::String(tx.verify_clock_file.clone()),
    );
    obj.insert(
        "verify_clock_sha512".to_owned(),
        JsonValue::String(tx.verify_clock_sha512.to_hex()),
    );
    obj.insert(
        "final_floor_epoch".to_owned(),
        u64_to_mcj1_int(tx.final_floor_epoch)?,
    );
    obj.insert(
        "final_floor_digest".to_owned(),
        JsonValue::String(tx.final_floor_digest.to_hex()),
    );
    obj.insert(
        "required_floor_advance".to_owned(),
        JsonValue::Bool(tx.required_floor_advance),
    );
    JsonValue::Object(obj)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(|_| "failed to encode import transaction record")
}

fn decode_import_tx_record(
    raw: &[u8],
    io: &mut CliIo<'_>,
) -> Result<ImportTxRecord, MunioExitCode> {
    let map = parse_json_object(raw, "import transaction record", io)?;
    let schema = req_u64(&map, "schema_version", "import transaction record", io)?;
    if schema != 1 {
        let _ = writeln!(
            io.stderr,
            "error: unsupported import transaction schema_version `{schema}`"
        );
        return Err(MunioExitCode::ValidationError);
    }
    let state_str = req_str(&map, "state", "import transaction record", io)?;
    if state_str == "idle" {
        reject_unknown_keys(
            &map,
            &["schema_version", "state"],
            "import transaction record",
            io,
        )?;
        return Ok(ImportTxRecord::Idle);
    }
    reject_unknown_keys(
        &map,
        &[
            "schema_version",
            "state",
            "tx_id",
            "tenant_id",
            "bundle_file",
            "bundle_sha512",
            "tuf_state_file",
            "tuf_state_sha512",
            "verify_clock_file",
            "verify_clock_sha512",
            "final_floor_epoch",
            "final_floor_digest",
            "required_floor_advance",
        ],
        "import transaction record",
        io,
    )?;
    let state = match state_str {
        "prepared" => ActiveImportTxState::Prepared,
        "committed" => ActiveImportTxState::Committed,
        other => {
            let safe = format_escaped_bounded(other, 64);
            let _ = writeln!(
                io.stderr,
                "error: invalid import transaction state `{safe}`"
            );
            return Err(MunioExitCode::ValidationError);
        }
    };
    let tx_id = req_str(&map, "tx_id", "import transaction record", io)?.to_owned();
    let tenant_raw = req_str(&map, "tenant_id", "import transaction record", io)?;
    let tenant_id = TenantId::parse(tenant_raw).map_err(|err| {
        let _ = writeln!(
            io.stderr,
            "error: invalid tenant_id in import transaction record: {err}"
        );
        MunioExitCode::ValidationError
    })?;
    let bundle_file = req_str(&map, "bundle_file", "import transaction record", io)?.to_owned();
    let bundle_sha512 = req_sha512(&map, "bundle_sha512", "import transaction record", io)?;
    let tuf_state_file =
        req_str(&map, "tuf_state_file", "import transaction record", io)?.to_owned();
    let tuf_state_sha512 = req_sha512(&map, "tuf_state_sha512", "import transaction record", io)?;
    let verify_clock_file =
        req_str(&map, "verify_clock_file", "import transaction record", io)?.to_owned();
    let verify_clock_sha512 =
        req_sha512(&map, "verify_clock_sha512", "import transaction record", io)?;
    let final_floor_epoch = req_u64(&map, "final_floor_epoch", "import transaction record", io)?;
    let final_floor_digest =
        req_sha512(&map, "final_floor_digest", "import transaction record", io)?;
    let required_floor_advance = match map.get("required_floor_advance") {
        Some(JsonValue::Bool(b)) => *b,
        _ => {
            let _ = writeln!(
                io.stderr,
                "error: field `required_floor_advance` in import transaction record must be a boolean"
            );
            return Err(MunioExitCode::ValidationError);
        }
    };
    Ok(ImportTxRecord::Active(Box::new(ActiveImportTx {
        state,
        tx_id,
        tenant_id,
        bundle_file,
        bundle_sha512,
        tuf_state_file,
        tuf_state_sha512,
        verify_clock_file,
        verify_clock_sha512,
        final_floor_epoch,
        final_floor_digest,
        required_floor_advance,
    })))
}

fn read_and_verify_staged_file(
    staging: &LocalStagingStore,
    staged_file: &str,
    expected_sha512: &Sha512Digest,
) -> Result<Vec<u8>, &'static str> {
    let bytes = staging
        .read(staged_file)
        .map_err(|_| "failed reading staged import payload")?
        .ok_or("missing staged import payload")?;
    let actual = try_sha512(&bytes).map_err(|_| "failed hashing staged import payload")?;
    if &actual != expected_sha512 {
        return Err("staged import payload digest mismatch");
    }
    Ok(bytes)
}

fn clear_import_tx_staging(staging: &LocalStagingStore) -> Result<(), &'static str> {
    staging
        .write_atomic(IMPORT_TX_RECORD_FILE, &encode_import_tx_idle())
        .map_err(|_| "failed to reset import transaction record to idle")?;
    for staged_file in [
        IMPORT_TX_BUNDLE_STAGED_FILE,
        IMPORT_TX_TUF_STAGED_FILE,
        IMPORT_TX_CLOCK_STAGED_FILE,
    ] {
        let _ = staging.write_atomic(staged_file, b"");
    }
    Ok(())
}

fn materialize_committed_import_tx(
    staging: &LocalStagingStore,
    tx: &ActiveImportTx,
) -> Result<(), &'static str> {
    let tuf_bytes =
        read_and_verify_staged_file(staging, IMPORT_TX_TUF_STAGED_FILE, &tx.tuf_state_sha512)?;
    let bundle_bytes =
        read_and_verify_staged_file(staging, IMPORT_TX_BUNDLE_STAGED_FILE, &tx.bundle_sha512)?;
    let clock_bytes = read_and_verify_staged_file(
        staging,
        IMPORT_TX_CLOCK_STAGED_FILE,
        &tx.verify_clock_sha512,
    )?;

    #[cfg(test)]
    if take_test_import_fault(ImportFaultPoint::AfterCommitRecordBeforeTuf) {
        return Err("injected_fault_after_commit_record_before_tuf");
    }
    staging
        .write_atomic(&tx.tuf_state_file, &tuf_bytes)
        .map_err(|_| "staging_tuf_state_write_failed")?;

    #[cfg(test)]
    if take_test_import_fault(ImportFaultPoint::AfterTufBeforeBundle) {
        return Err("injected_fault_after_tuf_before_bundle");
    }
    staging
        .write_atomic(&tx.bundle_file, &bundle_bytes)
        .map_err(|_| "staging_bundle_write_failed")?;

    #[cfg(test)]
    if take_test_import_fault(ImportFaultPoint::AfterBundleBeforeClock) {
        return Err("injected_fault_after_bundle_before_clock");
    }
    staging
        .write_atomic(&tx.verify_clock_file, &clock_bytes)
        .map_err(|_| "staging_verify_clock_write_failed")?;

    #[cfg(test)]
    if take_test_import_fault(ImportFaultPoint::AfterClockBeforeIdle) {
        return Err("injected_fault_after_clock_before_idle");
    }
    clear_import_tx_staging(staging)
}

fn recover_incomplete_import_tx(
    staging: &LocalStagingStore,
    floor_store: &LocalFloorStore,
    io: &mut CliIo<'_>,
) -> Result<(), MunioExitCode> {
    let raw = match staging.read(IMPORT_TX_RECORD_FILE) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(()),
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to read import transaction record: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };
    let tx = match decode_import_tx_record(&raw, io)? {
        ImportTxRecord::Idle => return Ok(()),
        ImportTxRecord::Active(active) => active,
    };

    let current_floor = floor_store.current_floor(&tx.tenant_id).map_err(|err| {
        let _ = writeln!(
            io.stderr,
            "error: failed to read local floor during import transaction recovery: {err}"
        );
        MunioExitCode::GeneralError
    })?;

    match tx.state {
        ActiveImportTxState::Committed => {
            let floor_satisfies_commit = match current_floor.as_ref() {
                Some(cp) if cp.epoch > tx.final_floor_epoch => true,
                Some(cp) if cp.epoch == tx.final_floor_epoch => {
                    cp.state_digest == tx.final_floor_digest
                }
                _ => false,
            };
            if !floor_satisfies_commit {
                let _ = writeln!(
                    io.stderr,
                    "error [import_tx_recovery_floor_mismatch]: committed import transaction conflicts with durable trust floor"
                );
                return Err(MunioExitCode::PolicyRefused);
            }
            materialize_committed_import_tx(staging, &tx).map_err(|detail| {
                let _ = writeln!(
                    io.stderr,
                    "error [import_tx_recovery_failed]: failed rolling forward committed import transaction: {detail}"
                );
                MunioExitCode::GeneralError
            })
        }
        ActiveImportTxState::Prepared => {
            let reached_final_floor = tx.required_floor_advance
                && current_floor.as_ref().is_some_and(|cp| {
                    cp.epoch == tx.final_floor_epoch && cp.state_digest == tx.final_floor_digest
                });
            if reached_final_floor {
                let mut committed_tx = tx.clone();
                committed_tx.state = ActiveImportTxState::Committed;
                let committed_bytes = encode_active_import_tx(&committed_tx).map_err(|detail| {
                    let _ = writeln!(io.stderr, "error: {detail}");
                    MunioExitCode::GeneralError
                })?;
                staging
                    .write_atomic(IMPORT_TX_RECORD_FILE, &committed_bytes)
                    .map_err(|err| {
                        let _ = writeln!(
                            io.stderr,
                            "error: failed promoting recovered import transaction to committed: {err}"
                        );
                        MunioExitCode::GeneralError
                    })?;
                materialize_committed_import_tx(staging, &committed_tx).map_err(|detail| {
                    let _ = writeln!(
                        io.stderr,
                        "error [import_tx_recovery_failed]: failed materializing recovered import transaction: {detail}"
                    );
                    MunioExitCode::GeneralError
                })
            } else {
                // Uncommitted prepared transaction (or partial intermediate floor advance that did
                // not reach `final_floor`): discard staged artifacts without ever rolling back
                // already-acknowledged trust-floor checkpoints.
                clear_import_tx_staging(staging).map_err(|detail| {
                    let _ = writeln!(
                        io.stderr,
                        "error: failed cleaning up interrupted prepared import transaction: {detail}"
                    );
                    MunioExitCode::GeneralError
                })
            }
        }
    }
}

fn push_len_prefixed_bytes(out: &mut Vec<u8>, data: &[u8]) -> Result<(), &'static str> {
    let len = u32::try_from(data.len()).map_err(|_| "committed record section exceeds u32")?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn push_u64_map(out: &mut Vec<u8>, map: &BTreeMap<u64, Vec<u8>>) -> Result<(), &'static str> {
    let count = u32::try_from(map.len()).map_err(|_| "committed record map exceeds u32")?;
    out.extend_from_slice(&count.to_be_bytes());
    for (&k, v) in map {
        out.extend_from_slice(&k.to_be_bytes());
        push_len_prefixed_bytes(out, v)?;
    }
    Ok(())
}

fn push_str_map(out: &mut Vec<u8>, map: &BTreeMap<String, Vec<u8>>) -> Result<(), &'static str> {
    let count = u32::try_from(map.len()).map_err(|_| "committed record map exceeds u32")?;
    out.extend_from_slice(&count.to_be_bytes());
    for (k, v) in map {
        push_len_prefixed_bytes(out, k.as_bytes())?;
        push_len_prefixed_bytes(out, v)?;
    }
    Ok(())
}

fn encode_committed_bundle_frame(
    bundle_id: &str,
    record: &CommittedBundleRecord,
) -> Result<Vec<u8>, &'static str> {
    let pinned_root_bytes = record
        .pinned_root
        .to_mcj1_bytes()
        .map_err(|_| "failed to encode committed pinned root")?;
    let mut out = Vec::new();
    out.extend_from_slice(COMMITTED_RECORD_MAGIC);
    push_len_prefixed_bytes(&mut out, bundle_id.as_bytes())?;
    push_len_prefixed_bytes(&mut out, &record.manifest_bytes)?;
    out.extend_from_slice(record.manifest_sha512.as_bytes());
    push_len_prefixed_bytes(&mut out, &pinned_root_bytes)?;
    out.extend_from_slice(record.pinned_root_sha512.as_bytes());
    push_u64_map(&mut out, &record.trust_roots)?;
    push_u64_map(&mut out, &record.unverified_pre_pin_roots)?;
    push_len_prefixed_bytes(&mut out, &record.timestamp_bytes)?;
    push_len_prefixed_bytes(&mut out, &record.snapshot_bytes)?;
    push_len_prefixed_bytes(&mut out, &record.targets_bytes)?;
    push_str_map(&mut out, &record.objects)?;
    push_str_map(&mut out, &record.signatures)?;
    Ok(out)
}

fn take_exact<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], &'static str> {
    if cursor.len() < len {
        return Err("truncated committed bundle frame");
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn take_u32(cursor: &mut &[u8]) -> Result<u32, &'static str> {
    let raw = take_exact(cursor, 4)?;
    let arr: [u8; 4] = raw
        .try_into()
        .map_err(|_| "failed to read u32 in committed bundle frame")?;
    Ok(u32::from_be_bytes(arr))
}

fn take_u64(cursor: &mut &[u8]) -> Result<u64, &'static str> {
    let raw = take_exact(cursor, 8)?;
    let arr: [u8; 8] = raw
        .try_into()
        .map_err(|_| "failed to read u64 in committed bundle frame")?;
    Ok(u64::from_be_bytes(arr))
}

fn take_len_prefixed_vec(cursor: &mut &[u8]) -> Result<Vec<u8>, &'static str> {
    let len = usize::try_from(take_u32(cursor)?)
        .map_err(|_| "committed bundle section length exceeds usize")?;
    Ok(take_exact(cursor, len)?.to_vec())
}

fn take_sha512(cursor: &mut &[u8]) -> Result<Sha512Digest, &'static str> {
    let raw = take_exact(cursor, 64)?;
    let arr: [u8; 64] = raw
        .try_into()
        .map_err(|_| "failed to read SHA-512 in committed bundle frame")?;
    Ok(Sha512Digest::from_bytes(arr))
}

fn take_u64_map(cursor: &mut &[u8]) -> Result<BTreeMap<u64, Vec<u8>>, &'static str> {
    let count = usize::try_from(take_u32(cursor)?)
        .map_err(|_| "committed bundle map count exceeds usize")?;
    if count > MAX_COMMITTED_MAP_ENTRIES {
        return Err("committed bundle map exceeds maximum entry limit");
    }
    let mut map = BTreeMap::new();
    let mut prev: Option<u64> = None;
    for _ in 0..count {
        let key = take_u64(cursor)?;
        if let Some(p) = prev
            && key <= p
        {
            return Err("committed bundle u64 map keys are not strictly ascending");
        }
        prev = Some(key);
        let val = take_len_prefixed_vec(cursor)?;
        map.insert(key, val);
    }
    Ok(map)
}

fn take_str_map(cursor: &mut &[u8]) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
    let count = usize::try_from(take_u32(cursor)?)
        .map_err(|_| "committed bundle map count exceeds usize")?;
    if count > MAX_COMMITTED_MAP_ENTRIES {
        return Err("committed bundle map exceeds maximum entry limit");
    }
    let mut map = BTreeMap::new();
    let mut prev: Option<String> = None;
    for _ in 0..count {
        let key_bytes = take_len_prefixed_vec(cursor)?;
        let key = String::from_utf8(key_bytes)
            .map_err(|_| "committed bundle string map key is not valid UTF-8")?;
        if let Some(p) = prev.as_ref()
            && key <= *p
        {
            return Err("committed bundle string map keys are not strictly ascending");
        }
        prev = Some(key.clone());
        let val = take_len_prefixed_vec(cursor)?;
        map.insert(key, val);
    }
    Ok(map)
}

fn decode_committed_bundle_frame(
    raw: &[u8],
) -> Result<(String, CommittedBundleRecord), &'static str> {
    let mut cursor = raw;
    let magic = take_exact(&mut cursor, COMMITTED_RECORD_MAGIC.len())?;
    if magic != COMMITTED_RECORD_MAGIC {
        return Err("invalid committed bundle frame magic");
    }
    let bundle_id_bytes = take_len_prefixed_vec(&mut cursor)?;
    let bundle_id =
        String::from_utf8(bundle_id_bytes).map_err(|_| "committed bundle_id is not valid UTF-8")?;
    let manifest_bytes = take_len_prefixed_vec(&mut cursor)?;
    let manifest_sha512 = take_sha512(&mut cursor)?;
    let computed_manifest =
        try_sha512(&manifest_bytes).map_err(|_| "failed to hash stored manifest")?;
    if computed_manifest != manifest_sha512 {
        return Err("stored manifest digest mismatch");
    }
    let pinned_root_bytes = take_len_prefixed_vec(&mut cursor)?;
    let pinned_root_sha512 = take_sha512(&mut cursor)?;
    let computed_root =
        try_sha512(&pinned_root_bytes).map_err(|_| "failed to hash stored pinned root")?;
    if computed_root != pinned_root_sha512 {
        return Err("stored pinned root digest mismatch");
    }
    let pinned_root = TufRootMetadata::from_mcj1_bytes(&pinned_root_bytes)
        .map_err(|_| "stored pinned root failed canonical validation")?;
    let trust_roots = take_u64_map(&mut cursor)?;
    let unverified_pre_pin_roots = take_u64_map(&mut cursor)?;
    let timestamp_bytes = take_len_prefixed_vec(&mut cursor)?;
    let snapshot_bytes = take_len_prefixed_vec(&mut cursor)?;
    let targets_bytes = take_len_prefixed_vec(&mut cursor)?;
    let objects = take_str_map(&mut cursor)?;
    let signatures = take_str_map(&mut cursor)?;
    if !cursor.is_empty() {
        return Err("trailing bytes in committed bundle frame");
    }
    Ok((
        bundle_id,
        CommittedBundleRecord {
            manifest_bytes,
            manifest_sha512,
            pinned_root,
            pinned_root_sha512,
            trust_roots,
            unverified_pre_pin_roots,
            timestamp_bytes,
            snapshot_bytes,
            targets_bytes,
            objects,
            signatures,
        },
    ))
}

#[derive(Debug, Clone)]
struct PersistedTufState {
    active_root: TufRootMetadata,
    active_root_sha512: Sha512Digest,
    last_timestamp_version: u64,
    last_timestamp_sha512: Option<Sha512Digest>,
    last_snapshot_version: u64,
    last_snapshot_sha512: Option<Sha512Digest>,
    last_targets_version: u64,
    last_targets_sha512: Option<Sha512Digest>,
    last_crypto_profile_epoch: u64,
}

fn u64_to_mcj1_int(val: u64) -> Result<JsonValue, &'static str> {
    let signed = i64::try_from(val).map_err(|_| "integer exceeds i64 range")?;
    if signed > MCJ1_MAX_SAFE_INT {
        return Err("integer exceeds MCJ-1 safe integer range");
    }
    Ok(JsonValue::Int(signed))
}

fn encode_persisted_tuf_state(state: &PersistedTufState) -> Result<Vec<u8>, &'static str> {
    let root_bytes = state
        .active_root
        .to_mcj1_bytes()
        .map_err(|_| "failed to canonicalize active root")?;
    let root_str =
        std::str::from_utf8(&root_bytes).map_err(|_| "active root JSON is not valid UTF-8")?;
    let root_val = mcj1::parse(root_str).map_err(|_| "failed to parse active root JSON")?;

    let mut obj = BTreeMap::new();
    obj.insert("schema_version".to_owned(), JsonValue::Int(1));
    obj.insert("active_root".to_owned(), root_val);
    obj.insert(
        "active_root_sha512".to_owned(),
        JsonValue::String(state.active_root_sha512.to_hex()),
    );
    obj.insert(
        "last_timestamp_version".to_owned(),
        u64_to_mcj1_int(state.last_timestamp_version)?,
    );
    obj.insert(
        "last_timestamp_sha512".to_owned(),
        match state.last_timestamp_sha512 {
            Some(d) => JsonValue::String(d.to_hex()),
            None => JsonValue::Null,
        },
    );
    obj.insert(
        "last_snapshot_version".to_owned(),
        u64_to_mcj1_int(state.last_snapshot_version)?,
    );
    obj.insert(
        "last_snapshot_sha512".to_owned(),
        match state.last_snapshot_sha512 {
            Some(d) => JsonValue::String(d.to_hex()),
            None => JsonValue::Null,
        },
    );
    obj.insert(
        "last_targets_version".to_owned(),
        u64_to_mcj1_int(state.last_targets_version)?,
    );
    obj.insert(
        "last_targets_sha512".to_owned(),
        match state.last_targets_sha512 {
            Some(d) => JsonValue::String(d.to_hex()),
            None => JsonValue::Null,
        },
    );
    obj.insert(
        "last_crypto_profile_epoch".to_owned(),
        u64_to_mcj1_int(state.last_crypto_profile_epoch)?,
    );
    JsonValue::Object(obj)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(|_| "failed to encode persisted TUF state")
}

fn decode_persisted_tuf_state(
    raw: &[u8],
    io: &mut CliIo<'_>,
) -> Result<PersistedTufState, MunioExitCode> {
    let map = parse_json_object(raw, "persisted TUF state", io)?;
    reject_unknown_keys(
        &map,
        &[
            "schema_version",
            "active_root",
            "active_root_sha512",
            "last_timestamp_version",
            "last_timestamp_sha512",
            "last_snapshot_version",
            "last_snapshot_sha512",
            "last_targets_version",
            "last_targets_sha512",
            "last_crypto_profile_epoch",
        ],
        "persisted TUF state",
        io,
    )?;
    let schema = req_u64(&map, "schema_version", "persisted TUF state", io)?;
    if schema != 1 {
        let _ = writeln!(
            io.stderr,
            "error: unsupported persisted TUF state schema_version `{schema}`"
        );
        return Err(MunioExitCode::ValidationError);
    }
    let Some(root_val) = map.get("active_root") else {
        let _ = writeln!(
            io.stderr,
            "error: missing required field `active_root` in persisted TUF state"
        );
        return Err(MunioExitCode::ValidationError);
    };
    let (active_root, computed_sha512) = parse_tuf_root_value(root_val, "persisted TUF state", io)?;
    let stored_sha512 = req_sha512(&map, "active_root_sha512", "persisted TUF state", io)?;
    if computed_sha512 != stored_sha512 {
        let _ = writeln!(
            io.stderr,
            "error: persisted TUF state active_root digest mismatch"
        );
        return Err(MunioExitCode::PolicyRefused);
    }
    let last_timestamp_version =
        req_u64(&map, "last_timestamp_version", "persisted TUF state", io)?;
    let last_timestamp_sha512 =
        opt_sha512(&map, "last_timestamp_sha512", "persisted TUF state", io)?;
    let last_snapshot_version = req_u64(&map, "last_snapshot_version", "persisted TUF state", io)?;
    let last_snapshot_sha512 = opt_sha512(&map, "last_snapshot_sha512", "persisted TUF state", io)?;
    let last_targets_version = req_u64(&map, "last_targets_version", "persisted TUF state", io)?;
    let last_targets_sha512 = opt_sha512(&map, "last_targets_sha512", "persisted TUF state", io)?;
    let last_crypto_profile_epoch =
        req_u64(&map, "last_crypto_profile_epoch", "persisted TUF state", io)?;
    Ok(PersistedTufState {
        active_root,
        active_root_sha512: stored_sha512,
        last_timestamp_version,
        last_timestamp_sha512,
        last_snapshot_version,
        last_snapshot_sha512,
        last_targets_version,
        last_targets_sha512,
        last_crypto_profile_epoch,
    })
}

fn merge_role_high_water(
    role_label: &str,
    policy_ver: u64,
    policy_sha: Option<Sha512Digest>,
    persisted_ver: u64,
    persisted_sha: Option<Sha512Digest>,
    io: &mut CliIo<'_>,
) -> Result<(u64, Option<Sha512Digest>), MunioExitCode> {
    if persisted_ver > policy_ver {
        Ok((persisted_ver, persisted_sha))
    } else if persisted_ver == policy_ver {
        if let (Some(p_sha), Some(s_sha)) = (policy_sha, persisted_sha)
            && p_sha != s_sha
        {
            let _ = writeln!(
                io.stderr,
                "error [tuf_state_digest_conflict]: policy {role_label} digest conflicts with persisted state at version {policy_ver}"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        Ok((policy_ver, persisted_sha.or(policy_sha)))
    } else {
        Ok((policy_ver, policy_sha))
    }
}

fn validate_tuf_state_monotonicity(
    existing: &PersistedTufState,
    candidate: &PersistedTufState,
) -> Result<(), &'static str> {
    if candidate.active_root.artifact_class != existing.active_root.artifact_class {
        return Err("tuf_state_artifact_class_mismatch");
    }
    if candidate.active_root.version < existing.active_root.version {
        return Err("tuf_root_version_regressed");
    }
    if candidate.active_root.version == existing.active_root.version
        && candidate.active_root_sha512 != existing.active_root_sha512
    {
        return Err("tuf_root_digest_diverged");
    }
    if candidate.active_root.trust_floor_epoch < existing.active_root.trust_floor_epoch {
        return Err("tuf_root_floor_epoch_regressed");
    }
    if candidate.last_timestamp_version < existing.last_timestamp_version {
        return Err("tuf_timestamp_version_regressed");
    }
    if candidate.last_timestamp_version == existing.last_timestamp_version
        && let (Some(e), Some(c)) = (
            existing.last_timestamp_sha512,
            candidate.last_timestamp_sha512,
        )
        && e != c
    {
        return Err("tuf_timestamp_digest_diverged");
    }
    if candidate.last_snapshot_version < existing.last_snapshot_version {
        return Err("tuf_snapshot_version_regressed");
    }
    if candidate.last_snapshot_version == existing.last_snapshot_version
        && let (Some(e), Some(c)) = (
            existing.last_snapshot_sha512,
            candidate.last_snapshot_sha512,
        )
        && e != c
    {
        return Err("tuf_snapshot_digest_diverged");
    }
    if candidate.last_targets_version < existing.last_targets_version {
        return Err("tuf_targets_version_regressed");
    }
    if candidate.last_targets_version == existing.last_targets_version
        && let (Some(e), Some(c)) = (existing.last_targets_sha512, candidate.last_targets_sha512)
        && e != c
    {
        return Err("tuf_targets_digest_diverged");
    }
    if candidate.last_crypto_profile_epoch < existing.last_crypto_profile_epoch {
        return Err("tuf_crypto_profile_epoch_regressed");
    }
    Ok(())
}

fn merge_persisted_tuf_state(
    pinned: &mut PinnedTrustRoot,
    persisted: &PersistedTufState,
    trusted_floor: Option<&FloorCheckpoint>,
    io: &mut CliIo<'_>,
) -> Result<(), MunioExitCode> {
    if pinned.root.artifact_class != persisted.active_root.artifact_class {
        let _ = writeln!(
            io.stderr,
            "error [tuf_state_class_mismatch]: persisted TUF state artifact_class disagrees with pinned root"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    if let Some(floor) = trusted_floor {
        if persisted.active_root.trust_floor_epoch > floor.epoch {
            let _ = writeln!(
                io.stderr,
                "error [persisted_root_exceeds_trust_floor]: persisted TUF root trust_floor_epoch ({}) exceeds durable trust floor ({})",
                persisted.active_root.trust_floor_epoch, floor.epoch
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        if persisted.active_root.trust_floor_epoch == floor.epoch
            && persisted.active_root_sha512 != floor.state_digest
        {
            let _ = writeln!(
                io.stderr,
                "error [persisted_root_floor_digest_mismatch]: persisted TUF root digest disagrees with durable trust floor at epoch {}",
                floor.epoch
            );
            return Err(MunioExitCode::PolicyRefused);
        }
    }

    if persisted.active_root.version > pinned.root.version {
        let Some(floor) = trusted_floor else {
            let _ = writeln!(
                io.stderr,
                "error [persisted_root_uncommitted]: persisted TUF root version {} cannot replace pinned root without an authenticated durable trust floor",
                persisted.active_root.version
            );
            return Err(MunioExitCode::PolicyRefused);
        };
        if persisted.active_root.trust_floor_epoch == floor.epoch {
            pinned.root = persisted.active_root.clone();
            pinned.root_sha512 = persisted.active_root_sha512;
        }
    } else if persisted.active_root.version == pinned.root.version
        && pinned.root_sha512 != persisted.active_root_sha512
    {
        let _ = writeln!(
            io.stderr,
            "error [tuf_root_divergence]: policy pinned root digest diverges from persisted root at version {}",
            pinned.root.version
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    let (ts_ver, ts_sha) = merge_role_high_water(
        "timestamp",
        pinned.last_timestamp_version,
        pinned.last_timestamp_sha512,
        persisted.last_timestamp_version,
        persisted.last_timestamp_sha512,
        io,
    )?;
    pinned.last_timestamp_version = ts_ver;
    pinned.last_timestamp_sha512 = ts_sha;

    let (sn_ver, sn_sha) = merge_role_high_water(
        "snapshot",
        pinned.last_snapshot_version,
        pinned.last_snapshot_sha512,
        persisted.last_snapshot_version,
        persisted.last_snapshot_sha512,
        io,
    )?;
    pinned.last_snapshot_version = sn_ver;
    pinned.last_snapshot_sha512 = sn_sha;

    let (tg_ver, tg_sha) = merge_role_high_water(
        "targets",
        pinned.last_targets_version,
        pinned.last_targets_sha512,
        persisted.last_targets_version,
        persisted.last_targets_sha512,
        io,
    )?;
    pinned.last_targets_version = tg_ver;
    pinned.last_targets_sha512 = tg_sha;

    pinned.last_crypto_profile_epoch = pinned
        .last_crypto_profile_epoch
        .max(persisted.last_crypto_profile_epoch);
    Ok(())
}

fn handle_bundle_export(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &SelfExecutionContext<'_>,
) -> MunioExitCode {
    unwrap_exit(handle_bundle_export_inner(args, io, ctx))
}

fn handle_bundle_export_inner(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &SelfExecutionContext<'_>,
) -> Result<MunioExitCode, MunioExitCode> {
    let mut request_path: Option<&str> = None;
    let mut from_store: Option<&str> = None;
    let mut bundle_id: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut compare_original: Option<&str> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        let (flag, inline_val) = match raw_arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (raw_arg, None),
        };
        if !matches!(
            flag,
            "--request" | "--from-store" | "--bundle-id" | "--out" | "--compare-original"
        ) {
            let safe = format_escaped_bounded(raw_arg, 64);
            let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
            return Err(MunioExitCode::UsageError);
        }
        let (val, step) = read_flag_value(args, idx, flag, inline_val, io)?;
        match flag {
            "--request" => set_unique_flag(&mut request_path, "--request", val, io)?,
            "--from-store" => set_unique_flag(&mut from_store, "--from-store", val, io)?,
            "--bundle-id" => set_unique_flag(&mut bundle_id, "--bundle-id", val, io)?,
            "--out" => set_unique_flag(&mut out_path, "--out", val, io)?,
            "--compare-original" => {
                set_unique_flag(&mut compare_original, "--compare-original", val, io)?;
            }
            _ => return Err(MunioExitCode::UsageError),
        }
        idx += step;
    }

    let Some(out_path) = out_path else {
        let _ = writeln!(
            io.stderr,
            "error: usage: munio self bundle export (--request <path|-> | --from-store <repo-dir> --bundle-id <id> [--compare-original <path>]) --out <path>"
        );
        return Err(MunioExitCode::UsageError);
    };

    if request_path.is_some()
        && (from_store.is_some() || bundle_id.is_some() || compare_original.is_some())
    {
        let _ = writeln!(
            io.stderr,
            "error: --request cannot be combined with --from-store, --bundle-id, or --compare-original"
        );
        return Err(MunioExitCode::UsageError);
    }

    if let Some(repo_dir) = from_store {
        let Some(id) = bundle_id else {
            let _ = writeln!(io.stderr, "error: --from-store requires --bundle-id");
            return Err(MunioExitCode::UsageError);
        };
        return handle_bundle_reexport_from_store(repo_dir, id, out_path, compare_original, io);
    }

    if bundle_id.is_some() || compare_original.is_some() {
        let _ = writeln!(
            io.stderr,
            "error: --bundle-id and --compare-original require --from-store"
        );
        return Err(MunioExitCode::UsageError);
    }

    let Some(request_path) = request_path else {
        let _ = writeln!(
            io.stderr,
            "error: expected either --request or --from-store for `self bundle export`"
        );
        return Err(MunioExitCode::UsageError);
    };

    let raw = read_secret_input_bytes(
        request_path,
        "bundle export request",
        MAX_PLAN_INPUT_BYTES,
        io,
    )?;
    let scrubbed_doc = parse_secret_json_object(&raw, "bundle export request", io)?;
    let map = scrubbed_doc.map();
    reject_unknown_keys(
        map,
        &[
            "bundle_id",
            "artifact_class",
            "storage_posture",
            "tenant_id",
            "created_at_epoch_secs",
            "crypto_profile",
            "crypto_profile_epoch",
            "crypto_selection_ref",
            "root_chain",
            "timestamp_version",
            "timestamp_expires_at_epoch_secs",
            "snapshot_version",
            "snapshot_expires_at_epoch_secs",
            "targets_version",
            "targets_expires_at_epoch_secs",
            "objects",
            "role_signers",
        ],
        "bundle export request",
        io,
    )?;

    let bundle_id = req_str(map, "bundle_id", "bundle export request", io)?.to_owned();
    let artifact_class_str = req_str(map, "artifact_class", "bundle export request", io)?;
    let Some(artifact_class) = ArtifactClass::parse(artifact_class_str) else {
        let safe = format_escaped_bounded(artifact_class_str, 64);
        let _ = writeln!(io.stderr, "error: unknown artifact_class `{safe}`");
        return Err(MunioExitCode::ValidationError);
    };
    let posture_str = req_str(map, "storage_posture", "bundle export request", io)?;
    let storage_posture = match posture_str {
        "ephemeral-transit" => BundleStoragePosture::EphemeralTransit,
        "at-rest" => BundleStoragePosture::AtRest,
        other => {
            let safe = format_escaped_bounded(other, 64);
            let _ = writeln!(
                io.stderr,
                "error: unsupported storage_posture `{safe}` (expected `ephemeral-transit` or `at-rest`)"
            );
            return Err(MunioExitCode::ValidationError);
        }
    };

    // Fail closed on protected bundle posture or protected artifact classes BEFORE checking for
    // signing providers so standalone CLI invocations enforce exit 8 (`LIM-PROTECTED-CLASS-HQC`)
    // deterministically.
    if storage_posture == BundleStoragePosture::AtRest
        || matches!(
            artifact_class,
            ArtifactClass::StateSnapshot | ArtifactClass::EvidenceExport
        )
    {
        let err = AppError::protected_class_stop_gate(format!(
            "MNB-1 export for storage_posture `{posture_str}` and artifact_class `{}` is blocked pending HQC-3 qualification",
            artifact_class.as_str()
        ));
        return Err(emit_app_err(&err, io));
    }

    let tenant_str = req_str(map, "tenant_id", "bundle export request", io)?;
    let tenant_id = TenantId::parse(tenant_str).map_err(|err| {
        let _ = writeln!(io.stderr, "error: invalid tenant_id: {err}");
        MunioExitCode::ValidationError
    })?;
    let created_at_epoch_secs = req_u64(map, "created_at_epoch_secs", "bundle export request", io)?;
    let crypto_profile_str = req_str(map, "crypto_profile", "bundle export request", io)?;
    let Some(crypto_profile) = CryptoProfile::parse(crypto_profile_str) else {
        let safe = format_escaped_bounded(crypto_profile_str, 64);
        let _ = writeln!(io.stderr, "error: unknown crypto_profile `{safe}`");
        return Err(MunioExitCode::ValidationError);
    };
    let crypto_profile_epoch =
        opt_u64(map, "crypto_profile_epoch", "bundle export request", io)?.unwrap_or(0);
    let crypto_selection_ref =
        opt_sha512(map, "crypto_selection_ref", "bundle export request", io)?;
    let Some(JsonValue::Array(root_chain_vals)) = map.get("root_chain") else {
        let _ = writeln!(
            io.stderr,
            "error: field `root_chain` in bundle export request must be a non-empty array"
        );
        return Err(MunioExitCode::ValidationError);
    };
    if root_chain_vals.is_empty() {
        let _ = writeln!(
            io.stderr,
            "error: field `root_chain` in bundle export request must not be empty"
        );
        return Err(MunioExitCode::ValidationError);
    }
    let mut root_chain = Vec::with_capacity(root_chain_vals.len());
    for (r_idx, r_val) in root_chain_vals.iter().enumerate() {
        let (root, _) = parse_tuf_root_value(r_val, &format!("root_chain[{r_idx}]"), io)?;
        root_chain.push(root);
    }

    let timestamp_version = req_u64(map, "timestamp_version", "bundle export request", io)?;
    let timestamp_expires_at_epoch_secs = req_u64(
        map,
        "timestamp_expires_at_epoch_secs",
        "bundle export request",
        io,
    )?;
    let snapshot_version = req_u64(map, "snapshot_version", "bundle export request", io)?;
    let snapshot_expires_at_epoch_secs = req_u64(
        map,
        "snapshot_expires_at_epoch_secs",
        "bundle export request",
        io,
    )?;
    let targets_version = req_u64(map, "targets_version", "bundle export request", io)?;
    let targets_expires_at_epoch_secs = req_u64(
        map,
        "targets_expires_at_epoch_secs",
        "bundle export request",
        io,
    )?;

    let Some(JsonValue::Array(objects_arr)) = map.get("objects") else {
        let _ = writeln!(
            io.stderr,
            "error: field `objects` in bundle export request must be an array"
        );
        return Err(MunioExitCode::ValidationError);
    };
    let mut objects = Vec::with_capacity(objects_arr.len());
    for (o_idx, o_val) in objects_arr.iter().enumerate() {
        let o_ctx = format!("objects[{o_idx}]");
        let JsonValue::Object(o_map) = o_val else {
            let _ = writeln!(io.stderr, "error: {o_ctx} must be an object");
            return Err(MunioExitCode::ValidationError);
        };
        reject_unknown_keys(o_map, &["algorithm", "origin"], &o_ctx, io)?;
        let alg_str = req_str(o_map, "algorithm", &o_ctx, io)?;
        let Some(algorithm) = ObjectDigestAlgorithm::parse(alg_str) else {
            let safe = format_escaped_bounded(alg_str, 64);
            let _ = writeln!(
                io.stderr,
                "error: unsupported digest algorithm `{safe}` in {o_ctx}"
            );
            return Err(MunioExitCode::ValidationError);
        };
        let origin_val = req_field(o_map, "origin", &o_ctx, io)?;
        let admitted = admit_origin_json(origin_val, &format!("{o_ctx}.origin"), io)?;
        objects.push(UnprotectedExportObject::new(algorithm, admitted));
    }

    let role_signers_val = req_field(map, "role_signers", "bundle export request", io)?;
    let role_signers = parse_role_signers(role_signers_val, io)?;

    let (Some(signer), Some(verifier)) = (ctx.signature_signer, ctx.signature_verifier) else {
        let _ = writeln!(
            io.stderr,
            "error [signing_provider_unavailable]: bundle export requires configured signature signer and verifier providers"
        );
        return Err(MunioExitCode::PolicyRefused);
    };

    let export_req = UnprotectedExportRequest {
        bundle_id: bundle_id.clone(),
        artifact_class,
        storage_posture,
        tenant_id: tenant_id.clone(),
        created_at_epoch_secs,
        crypto_profile,
        crypto_profile_epoch,
        crypto_selection_ref,
        root_chain,
        timestamp_version,
        timestamp_expires_at_epoch_secs,
        snapshot_version,
        snapshot_expires_at_epoch_secs,
        targets_version,
        targets_expires_at_epoch_secs,
        objects,
        limits: BundleLimits::default(),
        role_signers: &role_signers,
        signer,
        verifier,
    };

    let exported = export_mnb1_bundle(&export_req).map_err(|err| emit_app_err(&err, io))?;
    write_output_file_atomic(Path::new(out_path), &exported.archive_bytes, io)?;

    let archive_len_i64 =
        usize_i64_field(exported.archive_bytes.len(), "exported archive length", io)?;
    let mut obj = BTreeMap::new();
    obj.insert(
        "status".to_owned(),
        JsonValue::String("exported".to_owned()),
    );
    obj.insert("bundle_id".to_owned(), JsonValue::String(bundle_id));
    obj.insert(
        "artifact_class".to_owned(),
        JsonValue::String(artifact_class.as_str().to_owned()),
    );
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    obj.insert(
        "manifest_sha512".to_owned(),
        JsonValue::String(exported.manifest_sha512.to_hex()),
    );
    obj.insert(
        "archive_sha512".to_owned(),
        JsonValue::String(exported.archive_sha512.to_hex()),
    );
    obj.insert(
        "archive_bytes_len".to_owned(),
        JsonValue::Int(archive_len_i64),
    );
    Ok(write_json_line(io, &JsonValue::Object(obj)))
}

fn handle_bundle_reexport_from_store(
    repo_dir: &str,
    bundle_id: &str,
    out_path: &str,
    compare_original: Option<&str>,
    io: &mut CliIo<'_>,
) -> Result<MunioExitCode, MunioExitCode> {
    if !is_canonical_identifier(bundle_id) {
        let safe = format_escaped_bounded(bundle_id, 64);
        let _ = writeln!(io.stderr, "error: invalid --bundle-id `{safe}`");
        return Err(MunioExitCode::ValidationError);
    }
    let repo_root = Path::new(repo_dir);
    let _repo_lock = RepoTxLock::acquire(repo_root, false, io)?;

    let staging_dir = repo_root.join("staging");
    match fs::symlink_metadata(&staging_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let _ = writeln!(
                io.stderr,
                "error [symlink_directory_refused]: staging store directory must not be a symlink"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            let _ = writeln!(io.stderr, "error: staging store path is not a directory");
            return Err(MunioExitCode::ValidationError);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let safe = format_escaped_bounded(repo_dir, 128);
            let _ = writeln!(
                io.stderr,
                "error: local staging repository not found under `{safe}`"
            );
            return Err(MunioExitCode::NotFound);
        }
        Err(err) => {
            let _ = writeln!(io.stderr, "error: failed to inspect staging store: {err}");
            return Err(MunioExitCode::GeneralError);
        }
    }

    let staging = LocalStagingStore::open(&staging_dir).map_err(|err| {
        let _ = writeln!(
            io.stderr,
            "error: failed to open local staging store: {err}"
        );
        MunioExitCode::GeneralError
    })?;
    let floors_dir = repo_root.join("floors");
    if let Ok(meta) = fs::symlink_metadata(&floors_dir)
        && !meta.file_type().is_symlink()
        && meta.is_dir()
    {
        let floor_store = LocalFloorStore::open(&floors_dir).map_err(|err| {
            let _ = writeln!(io.stderr, "error: failed to open local floor store: {err}");
            MunioExitCode::GeneralError
        })?;
        recover_incomplete_import_tx(&staging, &floor_store, io)?;
    }
    let file_name = bundle_storage_filename(bundle_id)?;
    let stored_bytes = match staging.read(&file_name) {
        Ok(Some(b)) => b,
        Ok(None) => {
            let safe = format_escaped_bounded(bundle_id, 64);
            let _ = writeln!(
                io.stderr,
                "error: committed bundle `{safe}` not found in local staging store"
            );
            return Err(MunioExitCode::NotFound);
        }
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to read committed bundle from staging store: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };
    let (stored_id, record) = decode_committed_bundle_frame(&stored_bytes).map_err(|detail| {
        let _ = writeln!(
            io.stderr,
            "error: corrupted committed bundle record: {detail}"
        );
        MunioExitCode::ValidationError
    })?;
    if stored_id != bundle_id {
        let _ = writeln!(
            io.stderr,
            "error [bundle_id_mismatch]: stored bundle identifier disagrees with requested --bundle-id"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    let exported = reexport_mnb1_bundle(&record, BundleLimits::default())
        .map_err(|err| emit_app_err(&err, io))?;

    let mut round_trip_report = None;
    if let Some(orig_path) = compare_original {
        let orig_bytes = read_input_bytes(orig_path, "original bundle", MAX_PLAN_INPUT_BYTES, io)?;
        let report = verify_mnb1_round_trip(
            &orig_bytes,
            &exported.archive_bytes,
            BundleLimits::default(),
        )
        .map_err(|err| emit_app_err(&err, io))?;
        if !report.archive_bytes_identical {
            let _ = writeln!(
                io.stderr,
                "error [round_trip_mismatch]: re-exported archive bytes differ from original archive"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        round_trip_report = Some(report);
    }

    write_output_file_atomic(Path::new(out_path), &exported.archive_bytes, io)?;

    let archive_len_i64 = usize_i64_field(
        exported.archive_bytes.len(),
        "re-exported archive length",
        io,
    )?;
    let mut obj = BTreeMap::new();
    obj.insert(
        "status".to_owned(),
        JsonValue::String("reexported".to_owned()),
    );
    obj.insert(
        "bundle_id".to_owned(),
        JsonValue::String(bundle_id.to_owned()),
    );
    obj.insert(
        "manifest_sha512".to_owned(),
        JsonValue::String(exported.manifest_sha512.to_hex()),
    );
    obj.insert(
        "archive_sha512".to_owned(),
        JsonValue::String(exported.archive_sha512.to_hex()),
    );
    obj.insert(
        "archive_bytes_len".to_owned(),
        JsonValue::Int(archive_len_i64),
    );
    if let Some(report) = round_trip_report {
        let obj_count_i64 = usize_i64_field(report.object_count, "object count", io)?;
        obj.insert(
            "archive_bytes_identical".to_owned(),
            JsonValue::Bool(report.archive_bytes_identical),
        );
        obj.insert("object_count".to_owned(), JsonValue::Int(obj_count_i64));
    }
    Ok(write_json_line(io, &JsonValue::Object(obj)))
}

struct ParsedPolicyDoc {
    destination_tenant_id: TenantId,
    pinned_roots: BTreeMap<ArtifactClass, PinnedTrustRoot>,
    max_clock_skew_secs: u64,
    expected_crypto_profile: Option<CryptoProfile>,
    min_crypto_profile_epoch: u64,
}

fn parse_floor_checkpoint_json(
    value: &JsonValue,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<FloorCheckpoint, MunioExitCode> {
    let JsonValue::Object(map) = value else {
        let _ = writeln!(io.stderr, "error: {context} must be a JSON object");
        return Err(MunioExitCode::ValidationError);
    };
    reject_unknown_keys(map, &["tenant_id", "epoch", "state_digest"], context, io)?;
    let tenant_raw = req_str(map, "tenant_id", context, io)?;
    let tenant_id = match TenantId::parse(tenant_raw) {
        Ok(t) => t,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: invalid tenant_id in {context}: {err}");
            return Err(MunioExitCode::ValidationError);
        }
    };
    let epoch = req_u64(map, "epoch", context, io)?;
    let state_digest = req_sha512(map, "state_digest", context, io)?;
    Ok(FloorCheckpoint {
        tenant_id,
        epoch,
        state_digest,
    })
}

fn parse_import_policy_doc(
    raw: &[u8],
    io: &mut CliIo<'_>,
) -> Result<ParsedPolicyDoc, MunioExitCode> {
    let map = parse_json_object(raw, "bundle policy", io)?;
    reject_unknown_keys(
        &map,
        &[
            "destination_tenant_id",
            "pinned_roots",
            "max_clock_skew_secs",
            "expected_crypto_profile",
            "min_crypto_profile_epoch",
        ],
        "bundle policy",
        io,
    )?;
    let tenant_raw = req_str(&map, "destination_tenant_id", "bundle policy", io)?;
    let destination_tenant_id = match TenantId::parse(tenant_raw) {
        Ok(t) => t,
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: invalid destination_tenant_id in bundle policy: {err}"
            );
            return Err(MunioExitCode::ValidationError);
        }
    };
    let max_clock_skew_secs = opt_u64(&map, "max_clock_skew_secs", "bundle policy", io)?
        .unwrap_or(DEFAULT_CLOCK_SKEW_SECS);
    let expected_crypto_profile =
        match opt_str(&map, "expected_crypto_profile", "bundle policy", io)? {
            None => None,
            Some(raw_prof) => match CryptoProfile::parse(raw_prof) {
                Some(p) => Some(p),
                None => {
                    let safe = format_escaped_bounded(raw_prof, 64);
                    let _ = writeln!(
                        io.stderr,
                        "error: unknown expected_crypto_profile `{safe}` in bundle policy"
                    );
                    return Err(MunioExitCode::ValidationError);
                }
            },
        };
    let min_crypto_profile_epoch =
        opt_u64(&map, "min_crypto_profile_epoch", "bundle policy", io)?.unwrap_or(0);

    let Some(JsonValue::Object(roots_map)) = map.get("pinned_roots") else {
        let _ = writeln!(
            io.stderr,
            "error: field `pinned_roots` in bundle policy must be a non-empty object"
        );
        return Err(MunioExitCode::ValidationError);
    };
    if roots_map.is_empty() {
        let _ = writeln!(
            io.stderr,
            "error: field `pinned_roots` in bundle policy must not be empty"
        );
        return Err(MunioExitCode::ValidationError);
    }

    let mut pinned_roots = BTreeMap::new();
    for (class_str, entry_val) in roots_map {
        let Some(artifact_class) = ArtifactClass::parse(class_str) else {
            let safe = format_escaped_bounded(class_str, 64);
            let _ = writeln!(
                io.stderr,
                "error: unknown artifact_class `{safe}` in pinned_roots"
            );
            return Err(MunioExitCode::ValidationError);
        };
        let p_ctx = format!("pinned_roots.{class_str}");
        let JsonValue::Object(entry_map) = entry_val else {
            let _ = writeln!(io.stderr, "error: {p_ctx} must be an object");
            return Err(MunioExitCode::ValidationError);
        };
        reject_unknown_keys(
            entry_map,
            &[
                "root",
                "root_sha512",
                "local_floor_checkpoint",
                "anchor_floor_checkpoint",
                "last_timestamp_version",
                "last_timestamp_sha512",
                "last_snapshot_version",
                "last_snapshot_sha512",
                "last_targets_version",
                "last_targets_sha512",
                "last_crypto_profile_epoch",
            ],
            &p_ctx,
            io,
        )?;
        let Some(root_val) = entry_map.get("root") else {
            let _ = writeln!(io.stderr, "error: missing required field `root` in {p_ctx}");
            return Err(MunioExitCode::ValidationError);
        };
        let (root, computed_root_sha512) = parse_tuf_root_value(root_val, &p_ctx, io)?;
        let root_sha512 = match opt_sha512(entry_map, "root_sha512", &p_ctx, io)? {
            Some(explicit) => {
                if explicit != computed_root_sha512 {
                    let _ = writeln!(
                        io.stderr,
                        "error [pinned_root_digest_mismatch]: root_sha512 disagrees with canonical root in {p_ctx}"
                    );
                    return Err(MunioExitCode::PolicyRefused);
                }
                explicit
            }
            None => computed_root_sha512,
        };
        let local_floor_checkpoint = match entry_map.get("local_floor_checkpoint") {
            None | Some(JsonValue::Null) => None,
            Some(v) => Some(parse_floor_checkpoint_json(
                v,
                &format!("{p_ctx}.local_floor_checkpoint"),
                io,
            )?),
        };
        let anchor_floor_checkpoint = match entry_map.get("anchor_floor_checkpoint") {
            None | Some(JsonValue::Null) => None,
            Some(v) => Some(parse_floor_checkpoint_json(
                v,
                &format!("{p_ctx}.anchor_floor_checkpoint"),
                io,
            )?),
        };
        let last_timestamp_version =
            opt_u64(entry_map, "last_timestamp_version", &p_ctx, io)?.unwrap_or(0);
        let last_timestamp_sha512 = opt_sha512(entry_map, "last_timestamp_sha512", &p_ctx, io)?;
        let last_snapshot_version =
            opt_u64(entry_map, "last_snapshot_version", &p_ctx, io)?.unwrap_or(0);
        let last_snapshot_sha512 = opt_sha512(entry_map, "last_snapshot_sha512", &p_ctx, io)?;
        let last_targets_version =
            opt_u64(entry_map, "last_targets_version", &p_ctx, io)?.unwrap_or(0);
        let last_targets_sha512 = opt_sha512(entry_map, "last_targets_sha512", &p_ctx, io)?;
        let last_crypto_profile_epoch =
            opt_u64(entry_map, "last_crypto_profile_epoch", &p_ctx, io)?.unwrap_or(0);

        pinned_roots.insert(
            artifact_class,
            PinnedTrustRoot {
                root,
                root_sha512,
                local_floor_checkpoint,
                anchor_floor_checkpoint,
                last_timestamp_version,
                last_timestamp_sha512,
                last_snapshot_version,
                last_snapshot_sha512,
                last_targets_version,
                last_targets_sha512,
                last_crypto_profile_epoch,
            },
        );
    }

    Ok(ParsedPolicyDoc {
        destination_tenant_id,
        pinned_roots,
        max_clock_skew_secs,
        expected_crypto_profile,
        min_crypto_profile_epoch,
    })
}

fn provenance_kind(provenance: &TenantProvenance) -> &'static str {
    match provenance {
        TenantProvenance::Native { .. } => "native",
        TenantProvenance::Adopted { .. } => "adopted",
    }
}

fn handle_bundle_verify(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &SelfExecutionContext<'_>,
) -> MunioExitCode {
    unwrap_exit(handle_bundle_verify_inner(args, io, ctx))
}

fn handle_bundle_verify_inner(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &SelfExecutionContext<'_>,
) -> Result<MunioExitCode, MunioExitCode> {
    let mut policy_path: Option<&str> = None;
    let mut offline_eval_time: Option<u64> = None;
    let mut bundle_path: Option<&str> = None;
    let mut end_of_options = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        if !end_of_options && raw_arg == "--" {
            end_of_options = true;
            idx += 1;
            continue;
        }
        if !end_of_options && (raw_arg == "--policy" || raw_arg.starts_with("--policy=")) {
            let inline_val = raw_arg.strip_prefix("--policy=");
            let (val, step) = read_flag_value(args, idx, "--policy", inline_val, io)?;
            set_unique_flag(&mut policy_path, "--policy", val, io)?;
            idx += step;
            continue;
        }
        if !end_of_options
            && (raw_arg == "--offline-eval-time" || raw_arg.starts_with("--offline-eval-time="))
        {
            let inline_val = raw_arg.strip_prefix("--offline-eval-time=");
            let (val, step) = read_flag_value(args, idx, "--offline-eval-time", inline_val, io)?;
            set_unique_u64_flag(&mut offline_eval_time, "--offline-eval-time", val, 0, io)?;
            idx += step;
            continue;
        }
        if !end_of_options && raw_arg != "-" && raw_arg.starts_with('-') {
            let safe = format_escaped_bounded(raw_arg, 64);
            let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
            return Err(MunioExitCode::UsageError);
        }
        if bundle_path.is_some() {
            let safe = format_escaped_bounded(raw_arg, 64);
            let _ = writeln!(io.stderr, "error: unexpected positional argument `{safe}`");
            return Err(MunioExitCode::UsageError);
        }
        bundle_path = Some(raw_arg);
        idx += 1;
    }

    let (Some(policy_path), Some(bundle_path)) = (policy_path, bundle_path) else {
        let _ = writeln!(
            io.stderr,
            "error: usage: munio self bundle verify --policy <path|-> [--offline-eval-time <u64>] [--] <bundle-path|->"
        );
        return Err(MunioExitCode::UsageError);
    };
    if policy_path == "-" && bundle_path == "-" {
        let _ = writeln!(
            io.stderr,
            "error: --policy and bundle path cannot both read from stdin ('-')"
        );
        return Err(MunioExitCode::UsageError);
    }

    let Some(verifier) = ctx.signature_verifier else {
        let _ = writeln!(
            io.stderr,
            "error [signature_verification_unavailable]: bundle verification requires a configured signature verifier provider"
        );
        return Err(MunioExitCode::PolicyRefused);
    };

    let policy_raw = read_input_bytes(policy_path, "bundle policy", MAX_PLAN_INPUT_BYTES, io)?;
    let policy_doc = parse_import_policy_doc(&policy_raw, io)?;
    let (now_epoch_secs, verification_time_mode) = if let Some(eval_time) = offline_eval_time {
        (eval_time, "offline_fixed_eval")
    } else if let Some(injected) = ctx.now_epoch_secs {
        (injected, "injected_clock")
    } else {
        (live_unix_epoch_secs(io)?, "live_clock")
    };

    let archive_bytes = read_input_bytes(bundle_path, "bundle archive", MAX_PLAN_INPUT_BYTES, io)?;

    let policy = ImportPolicy {
        destination_tenant_id: policy_doc.destination_tenant_id,
        pinned_roots: policy_doc.pinned_roots,
        limits: BundleLimits::default(),
        now_epoch_secs,
        max_clock_skew_secs: policy_doc.max_clock_skew_secs,
        adoption: None,
        adoption_authority_keys: BTreeMap::new(),
        verifier,
        evidence_verifier: ctx.evidence_verifier,
        expected_governance_trust_root: ctx.expected_governance_trust_root,
        verified_profile_selection: ctx.verified_profile_selection,
        verified_profile_exceptions: ctx.verified_profile_exceptions,
        expected_crypto_profile: policy_doc.expected_crypto_profile,
        min_crypto_profile_epoch: policy_doc.min_crypto_profile_epoch,
    };

    let report =
        verify_mnb1_bundle(&archive_bytes, &policy).map_err(|err| emit_app_err(&err, io))?;

    let manifest = report.manifest();
    let active_root_ver = u64_mcj1_field(report.active_root().version, "active root version", io)?;
    let final_floor_epoch =
        u64_mcj1_field(report.final_floor_checkpoint().epoch, "floor epoch", io)?;
    let ts_ver = u64_mcj1_field(report.timestamp_version(), "timestamp version", io)?;
    let sn_ver = u64_mcj1_field(report.snapshot_version(), "snapshot version", io)?;
    let tg_ver = u64_mcj1_field(report.targets_version(), "targets version", io)?;
    let verification_epoch_field =
        u64_mcj1_field(now_epoch_secs, "verification epoch seconds", io)?;
    let obj_count = usize_i64_field(report.verified_object_digests().len(), "object count", io)?;
    let ev_count = usize_i64_field(report.verified_evidence_count(), "evidence count", io)?;

    let mut obj = BTreeMap::new();
    obj.insert(
        "status".to_owned(),
        JsonValue::String("verified".to_owned()),
    );
    obj.insert(
        "storage_mutated".to_owned(),
        JsonValue::Bool(VerifiedBundleReport::STORAGE_MUTATED),
    );
    obj.insert(
        "auto_apply_permitted".to_owned(),
        JsonValue::Bool(VerifiedImportPlanInput::AUTO_APPLY_PERMITTED),
    );
    obj.insert(
        "imported_approvals_count".to_owned(),
        JsonValue::Int(
            i64::try_from(VerifiedImportPlanInput::IMPORTED_APPROVALS_COUNT).unwrap_or(0),
        ),
    );
    obj.insert(
        "verification_time_mode".to_owned(),
        JsonValue::String(verification_time_mode.to_owned()),
    );
    obj.insert(
        "verification_epoch_secs".to_owned(),
        verification_epoch_field,
    );
    obj.insert(
        "bundle_id".to_owned(),
        JsonValue::String(manifest.bundle_id.clone()),
    );
    obj.insert(
        "artifact_class".to_owned(),
        JsonValue::String(manifest.artifact_class.as_str().to_owned()),
    );
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(manifest.tenant_id.as_str().to_owned()),
    );
    obj.insert(
        "manifest_sha512".to_owned(),
        JsonValue::String(report.manifest_sha512().to_hex()),
    );
    obj.insert("active_root_version".to_owned(), active_root_ver);
    obj.insert(
        "active_root_sha512".to_owned(),
        JsonValue::String(report.active_root_sha512().to_hex()),
    );
    obj.insert("final_floor_epoch".to_owned(), final_floor_epoch);
    obj.insert(
        "final_floor_digest".to_owned(),
        JsonValue::String(report.final_floor_checkpoint().state_digest.to_hex()),
    );
    obj.insert("timestamp_version".to_owned(), ts_ver);
    obj.insert("snapshot_version".to_owned(), sn_ver);
    obj.insert("targets_version".to_owned(), tg_ver);
    obj.insert(
        "verified_object_count".to_owned(),
        JsonValue::Int(obj_count),
    );
    obj.insert(
        "verified_evidence_count".to_owned(),
        JsonValue::Int(ev_count),
    );
    obj.insert(
        "provenance_kind".to_owned(),
        JsonValue::String(provenance_kind(report.provenance()).to_owned()),
    );
    Ok(write_json_line(io, &JsonValue::Object(obj)))
}

struct StagedLocalImportToken {
    artifact_class: ArtifactClass,
    tx_id: String,
    bundle_file: String,
    bundle_sha512: Sha512Digest,
    tuf_state_file: String,
    tuf_state: PersistedTufState,
    tuf_state_sha512: Sha512Digest,
    verify_clock_file: String,
    verify_clock_sha512: Sha512Digest,
    floor_steps: Vec<FloorCheckpoint>,
    final_floor: FloorCheckpoint,
    required_floor_advance: bool,
    final_floor_committed: bool,
    committed_record_persisted: bool,
}

struct LocalBundleImportSink<'a, 'b> {
    destination_tenant_id: TenantId,
    trust_root_id: Option<u64>,
    role_id: Option<u64>,
    staging_store: LocalStagingStore,
    floor_store: LocalFloorStore,
    freshness_anchor: Option<&'a mut (dyn DynFreshnessAnchor + 'b)>,
    persisted_crypto_profile_epochs: BTreeMap<ArtifactClass, u64>,
    expected_persisted_tuf_raw: BTreeMap<ArtifactClass, Option<Vec<u8>>>,
    verify_clock_file: String,
    next_verify_clock_epoch: u64,
    floor_advanced: bool,
    committed_floor_epoch: u64,
    detailed_error: Option<AppError>,
    detailed_exit_error: Option<(MunioExitCode, &'static str, String)>,
}

impl BundleImportSink for LocalBundleImportSink<'_, '_> {
    type StagedToken = StagedLocalImportToken;

    fn stage_bundle(
        &mut self,
        payload: &StagedBundlePayload<'_>,
    ) -> Result<Self::StagedToken, &'static str> {
        #[cfg(test)]
        if take_test_import_fault(ImportFaultPoint::Stage) {
            return Err("injected_fault_stage");
        }

        if let Some(&min_epoch) = self
            .persisted_crypto_profile_epochs
            .get(&payload.manifest.artifact_class)
            && payload.manifest.crypto_profile_epoch < min_epoch
        {
            self.detailed_error = Some(AppError::policy_refused(
                "crypto_profile_epoch_rollback",
                "bundle crypto_profile_epoch is behind persisted local high-water epoch",
            ));
            return Err("crypto_profile_epoch_rollback");
        }
        let record = CommittedBundleRecord::from_staged_payload(payload);
        let bundle_file = bundle_storage_filename(&payload.manifest.bundle_id)
            .map_err(|_| "failed to compute bundle storage filename")?;
        let bundle_frame_bytes =
            encode_committed_bundle_frame(&payload.manifest.bundle_id, &record)?;
        let bundle_sha512 =
            try_sha512(&bundle_frame_bytes).map_err(|_| "staged bundle digest failed")?;

        let ts_meta = TufTimestampMetadata::from_mcj1_bytes(payload.timestamp_bytes)
            .map_err(|_| "verified timestamp metadata decode failed")?;
        let ts_sha512 =
            try_sha512(payload.timestamp_bytes).map_err(|_| "timestamp digest failed")?;
        let sn_meta = TufSnapshotMetadata::from_mcj1_bytes(payload.snapshot_bytes)
            .map_err(|_| "verified snapshot metadata decode failed")?;
        let sn_sha512 = try_sha512(payload.snapshot_bytes).map_err(|_| "snapshot digest failed")?;
        let tg_meta = TufTargetsMetadata::from_mcj1_bytes(payload.targets_bytes)
            .map_err(|_| "verified targets metadata decode failed")?;
        let tg_sha512 = try_sha512(payload.targets_bytes).map_err(|_| "targets digest failed")?;

        let tuf_state = PersistedTufState {
            active_root: payload.active_root.clone(),
            active_root_sha512: payload.active_root_sha512,
            last_timestamp_version: ts_meta.version,
            last_timestamp_sha512: Some(ts_sha512),
            last_snapshot_version: sn_meta.version,
            last_snapshot_sha512: Some(sn_sha512),
            last_targets_version: tg_meta.version,
            last_targets_sha512: Some(tg_sha512),
            last_crypto_profile_epoch: payload.manifest.crypto_profile_epoch,
        };
        let tuf_state_file =
            tuf_state_filename(&self.destination_tenant_id, payload.manifest.artifact_class)
                .map_err(|_| "failed to compute TUF state filename")?;
        let tuf_state_bytes = encode_persisted_tuf_state(&tuf_state)?;
        let tuf_state_sha512 =
            try_sha512(&tuf_state_bytes).map_err(|_| "staged TUF state digest failed")?;

        let verify_clock_bytes = encode_verify_clock_record(self.next_verify_clock_epoch)?;
        let verify_clock_sha512 =
            try_sha512(&verify_clock_bytes).map_err(|_| "staged verify clock digest failed")?;

        let mut floor_steps: Vec<FloorCheckpoint> = Vec::new();
        for &root_bytes in payload.trust_roots.values() {
            let root = TufRootMetadata::from_mcj1_bytes(root_bytes)
                .map_err(|_| "verified root decode failed during staging")?;
            let root_sha512 = try_sha512(root_bytes).map_err(|_| "root digest failed")?;
            let cp = FloorCheckpoint {
                tenant_id: self.destination_tenant_id.clone(),
                epoch: root.trust_floor_epoch,
                state_digest: root_sha512,
            };
            push_or_replace_floor_step(&mut floor_steps, cp);
        }
        let final_floor = FloorCheckpoint {
            tenant_id: self.destination_tenant_id.clone(),
            epoch: payload.active_root.trust_floor_epoch,
            state_digest: payload.active_root_sha512,
        };
        push_or_replace_floor_step(&mut floor_steps, final_floor.clone());

        // Persist staged payloads durably to staging storage before fsync/prepare.
        self.staging_store
            .write_atomic(IMPORT_TX_BUNDLE_STAGED_FILE, &bundle_frame_bytes)
            .map_err(|_| "staging_bundle_prepare_write_failed")?;
        self.staging_store
            .write_atomic(IMPORT_TX_TUF_STAGED_FILE, &tuf_state_bytes)
            .map_err(|_| "staging_tuf_prepare_write_failed")?;
        self.staging_store
            .write_atomic(IMPORT_TX_CLOCK_STAGED_FILE, &verify_clock_bytes)
            .map_err(|_| "staging_clock_prepare_write_failed")?;

        let current_floor = self
            .floor_store
            .current_floor(&self.destination_tenant_id)
            .map_err(|_| "floor_store_read_failed")?;
        let current_epoch = current_floor.as_ref().map_or(0, |cp| cp.epoch);
        let required_floor_advance = floor_steps.iter().any(|cp| cp.epoch > current_epoch);

        let seq = IMPORT_TX_SEQ.fetch_add(1, Ordering::Relaxed);
        let tx_id = format!("tx-{}-{seq}", std::process::id());

        Ok(StagedLocalImportToken {
            artifact_class: payload.manifest.artifact_class,
            tx_id,
            bundle_file,
            bundle_sha512,
            tuf_state_file,
            tuf_state,
            tuf_state_sha512,
            verify_clock_file: self.verify_clock_file.clone(),
            verify_clock_sha512,
            floor_steps,
            final_floor,
            required_floor_advance,
            final_floor_committed: false,
            committed_record_persisted: false,
        })
    }

    fn fsync_staged(&mut self, token: &Self::StagedToken) -> Result<(), &'static str> {
        #[cfg(test)]
        if take_test_import_fault(ImportFaultPoint::Fsync) {
            return Err("injected_fault_fsync");
        }
        // Re-read and verify integrity of every durably staged artifact before recording
        // the `prepared` transaction intent prior to any anchor or floor mutation.
        let _ = read_and_verify_staged_file(
            &self.staging_store,
            IMPORT_TX_BUNDLE_STAGED_FILE,
            &token.bundle_sha512,
        )?;
        let _ = read_and_verify_staged_file(
            &self.staging_store,
            IMPORT_TX_TUF_STAGED_FILE,
            &token.tuf_state_sha512,
        )?;
        let _ = read_and_verify_staged_file(
            &self.staging_store,
            IMPORT_TX_CLOCK_STAGED_FILE,
            &token.verify_clock_sha512,
        )?;

        let prepared = ActiveImportTx {
            state: ActiveImportTxState::Prepared,
            tx_id: token.tx_id.clone(),
            tenant_id: self.destination_tenant_id.clone(),
            bundle_file: token.bundle_file.clone(),
            bundle_sha512: token.bundle_sha512,
            tuf_state_file: token.tuf_state_file.clone(),
            tuf_state_sha512: token.tuf_state_sha512,
            verify_clock_file: token.verify_clock_file.clone(),
            verify_clock_sha512: token.verify_clock_sha512,
            final_floor_epoch: token.final_floor.epoch,
            final_floor_digest: token.final_floor.state_digest,
            required_floor_advance: token.required_floor_advance,
        };
        let prepared_bytes = encode_active_import_tx(&prepared)?;
        self.staging_store
            .write_atomic(IMPORT_TX_RECORD_FILE, &prepared_bytes)
            .map(|_| ())
            .map_err(|_| "staging_tx_prepare_write_failed")
    }

    fn commit_staged(
        &mut self,
        mut token: Self::StagedToken,
    ) -> Result<(), (&'static str, Self::StagedToken)> {
        // Re-read persisted TUF state right before committing so any concurrent/external
        // modification or monotonicity violation fails closed instead of silently overwriting.
        let live_tuf_raw = match self.staging_store.read(&token.tuf_state_file) {
            Ok(raw) => raw,
            Err(err) => {
                self.detailed_error = Some(AppError::storage(
                    "staging_tuf_state_read_failed",
                    err.to_string(),
                ));
                return Err(("staging_tuf_state_read_failed", token));
            }
        };
        let expected_raw = self
            .expected_persisted_tuf_raw
            .get(&token.artifact_class)
            .cloned()
            .flatten();
        if live_tuf_raw != expected_raw {
            self.detailed_error = Some(AppError::conflict(
                "tuf_state_concurrent_modification",
                "persisted TUF state changed between verification and commit",
            ));
            return Err(("tuf_state_concurrent_modification", token));
        }
        if let Some(raw_bytes) = live_tuf_raw.as_deref() {
            let mut sink_in = std::io::empty();
            let mut sink_out = std::io::sink();
            let mut sink_err = std::io::sink();
            let mut discard_io = CliIo {
                stdin: &mut sink_in,
                stdout: &mut sink_out,
                stderr: &mut sink_err,
            };
            let existing = match decode_persisted_tuf_state(raw_bytes, &mut discard_io) {
                Ok(state) => state,
                Err(_) => {
                    self.detailed_error = Some(AppError::conflict(
                        "tuf_state_corrupted_before_commit",
                        "persisted TUF state failed integrity validation before commit",
                    ));
                    return Err(("tuf_state_corrupted_before_commit", token));
                }
            };
            if let Err(code) = validate_tuf_state_monotonicity(&existing, &token.tuf_state) {
                self.detailed_error = Some(AppError::policy_refused(
                    code,
                    "candidate TUF state regressed or diverged from persisted local state",
                ));
                return Err((code, token));
            }
        }

        let current_floor = match self.floor_store.current_floor(&self.destination_tenant_id) {
            Ok(cp) => cp,
            Err(err) => {
                self.detailed_error = Some(AppError::storage(
                    "floor_store_read_failed",
                    err.to_string(),
                ));
                return Err(("floor_store_read_failed", token));
            }
        };

        let mut current_epoch = current_floor.as_ref().map_or(0, |cp| cp.epoch);
        let current_digest = current_floor.as_ref().map(|cp| cp.state_digest);

        if token.final_floor.epoch < current_epoch {
            self.detailed_error = Some(AppError::policy_refused(
                "floor_epoch_regressed",
                "bundle active root trust_floor_epoch is behind local floor",
            ));
            return Err(("floor_epoch_regressed", token));
        }
        if token.final_floor.epoch == current_epoch
            && current_digest.is_some_and(|d| d != token.final_floor.state_digest)
        {
            self.detailed_error = Some(AppError::conflict(
                "floor_digest_conflict",
                "bundle active root digest disagrees with committed local floor at same epoch",
            ));
            return Err(("floor_digest_conflict", token));
        }

        let pending_steps: Vec<FloorCheckpoint> = token
            .floor_steps
            .iter()
            .filter(|cp| cp.epoch > current_epoch)
            .cloned()
            .collect();

        if !pending_steps.is_empty() {
            let (Some(trust_root_id), Some(role_id)) = (self.trust_root_id, self.role_id) else {
                self.detailed_exit_error = Some((
                    MunioExitCode::UsageError,
                    "trust_root_and_role_id_required",
                    "--trust-root-id and --role-id must be explicitly provided when advancing the local trust floor".to_owned(),
                ));
                return Err(("trust_root_and_role_id_required", token));
            };
            let Some(anchor) = self.freshness_anchor.as_deref_mut() else {
                self.detailed_error = Some(AppError::policy_refused(
                    "anchor_required_for_floor_advance",
                    "advancing the local trust floor requires an authenticated freshness anchor",
                ));
                return Err(("anchor_required_for_floor_advance", token));
            };
            let mut bridge = AnchorBridge(anchor);
            for (step_idx, step) in pending_steps.into_iter().enumerate() {
                let pending = PendingAdvance {
                    tenant_id: step.tenant_id.clone(),
                    trust_root_id,
                    role_id,
                    sequence: step.epoch,
                    checkpoint_digest: step.state_digest,
                };
                match advance_trust_floor_anchor_first(
                    &mut self.floor_store,
                    &mut bridge,
                    &pending,
                    step,
                ) {
                    Ok(report) => {
                        self.floor_advanced = true;
                        current_epoch = report.committed_epoch;
                        if current_epoch == token.final_floor.epoch {
                            token.final_floor_committed = true;
                        }
                        #[cfg(test)]
                        if take_test_import_fault(ImportFaultPoint::AfterFloorAdvance(step_idx)) {
                            self.detailed_error = Some(AppError::storage(
                                "injected_fault_after_floor_step",
                                "simulated interruption after intermediate floor step",
                            ));
                            return Err(("injected_fault_after_floor_step", token));
                        }
                        #[cfg(not(test))]
                        let _ = step_idx;
                    }
                    Err(err) => {
                        self.detailed_error = Some(err);
                        return Err(("anchor_first_floor_advance_failed", token));
                    }
                }
            }
        }

        #[cfg(test)]
        if take_test_import_fault(ImportFaultPoint::BeforeCommitRecord) {
            self.detailed_error = Some(AppError::storage(
                "injected_fault_before_commit_record",
                "simulated interruption before durable commit record write",
            ));
            return Err(("injected_fault_before_commit_record", token));
        }

        let committed_tx = ActiveImportTx {
            state: ActiveImportTxState::Committed,
            tx_id: token.tx_id.clone(),
            tenant_id: self.destination_tenant_id.clone(),
            bundle_file: token.bundle_file.clone(),
            bundle_sha512: token.bundle_sha512,
            tuf_state_file: token.tuf_state_file.clone(),
            tuf_state_sha512: token.tuf_state_sha512,
            verify_clock_file: token.verify_clock_file.clone(),
            verify_clock_sha512: token.verify_clock_sha512,
            final_floor_epoch: token.final_floor.epoch,
            final_floor_digest: token.final_floor.state_digest,
            required_floor_advance: token.required_floor_advance,
        };
        let committed_bytes = match encode_active_import_tx(&committed_tx) {
            Ok(bytes) => bytes,
            Err(detail) => {
                self.detailed_error = Some(AppError::storage("commit_tx_encode_failed", detail));
                return Err((detail, token));
            }
        };
        if let Err(err) = self
            .staging_store
            .write_atomic(IMPORT_TX_RECORD_FILE, &committed_bytes)
        {
            self.detailed_error = Some(AppError::storage(
                "staging_tx_commit_write_failed",
                err.to_string(),
            ));
            return Err(("staging_tx_commit_write_failed", token));
        }
        token.committed_record_persisted = true;

        if let Err(code) = materialize_committed_import_tx(&self.staging_store, &committed_tx) {
            self.detailed_error = Some(AppError::storage(
                code,
                "failed materializing committed import transaction targets",
            ));
            return Err((code, token));
        }

        self.committed_floor_epoch = current_epoch;
        Ok(())
    }

    fn abort_staged(&mut self, token: Self::StagedToken) {
        if token.committed_record_persisted || token.final_floor_committed {
            // Preserve the durable transaction record and staged payloads so startup recovery
            // deterministically rolls forward once the final trust floor or commit record has
            // been durably persisted.
            return;
        }
        let _ = clear_import_tx_staging(&self.staging_store);
    }
}

fn handle_bundle_import(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &mut SelfExecutionContext<'_>,
) -> MunioExitCode {
    unwrap_exit(handle_bundle_import_inner(args, io, ctx))
}

fn handle_bundle_import_inner(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &mut SelfExecutionContext<'_>,
) -> Result<MunioExitCode, MunioExitCode> {
    let mut repo_dir: Option<&str> = None;
    let mut policy_path: Option<&str> = None;
    let mut trust_root_id: Option<u64> = None;
    let mut role_id: Option<u64> = None;
    let mut bundle_path: Option<&str> = None;
    let mut end_of_options = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        if !end_of_options && raw_arg == "--" {
            end_of_options = true;
            idx += 1;
            continue;
        }
        if !end_of_options && raw_arg != "-" && raw_arg.starts_with('-') {
            let (flag, inline_val) = match raw_arg.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (raw_arg, None),
            };
            if !matches!(
                flag,
                "--repo-dir" | "--policy" | "--trust-root-id" | "--role-id"
            ) {
                let safe = format_escaped_bounded(raw_arg, 64);
                let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
                return Err(MunioExitCode::UsageError);
            }
            let (val, step) = read_flag_value(args, idx, flag, inline_val, io)?;
            match flag {
                "--repo-dir" => set_unique_flag(&mut repo_dir, "--repo-dir", val, io)?,
                "--policy" => set_unique_flag(&mut policy_path, "--policy", val, io)?,
                "--trust-root-id" => {
                    set_unique_u64_flag(&mut trust_root_id, "--trust-root-id", val, 1, io)?;
                }
                "--role-id" => set_unique_u64_flag(&mut role_id, "--role-id", val, 1, io)?,
                _ => return Err(MunioExitCode::UsageError),
            }
            idx += step;
            continue;
        }
        if bundle_path.is_some() {
            let safe = format_escaped_bounded(raw_arg, 64);
            let _ = writeln!(io.stderr, "error: unexpected positional argument `{safe}`");
            return Err(MunioExitCode::UsageError);
        }
        bundle_path = Some(raw_arg);
        idx += 1;
    }

    let (Some(repo_dir), Some(policy_path), Some(bundle_path)) =
        (repo_dir, policy_path, bundle_path)
    else {
        let _ = writeln!(
            io.stderr,
            "error: usage: munio self bundle import --repo-dir <dir> --policy <path|-> [--trust-root-id <u64>] [--role-id <u64>] [--] <bundle-path|->"
        );
        return Err(MunioExitCode::UsageError);
    };
    if policy_path == "-" && bundle_path == "-" {
        let _ = writeln!(
            io.stderr,
            "error: --policy and bundle path cannot both read from stdin ('-')"
        );
        return Err(MunioExitCode::UsageError);
    }

    let Some(verifier) = ctx.signature_verifier else {
        let _ = writeln!(
            io.stderr,
            "error [signature_verification_unavailable]: bundle import requires a configured signature verifier provider"
        );
        return Err(MunioExitCode::PolicyRefused);
    };

    let policy_raw = read_input_bytes(policy_path, "bundle policy", MAX_PLAN_INPUT_BYTES, io)?;
    let mut policy_doc = parse_import_policy_doc(&policy_raw, io)?;
    let (now_epoch_secs, verification_time_mode) = if let Some(injected) = ctx.now_epoch_secs {
        (injected, "injected_clock")
    } else {
        (live_unix_epoch_secs(io)?, "live_clock")
    };

    let archive_bytes = read_input_bytes(bundle_path, "bundle archive", MAX_PLAN_INPUT_BYTES, io)?;

    let repo_root = Path::new(repo_dir);
    let _repo_lock = RepoTxLock::acquire(repo_root, true, io)?;

    let staging_store = LocalStagingStore::open(repo_root.join("staging")).map_err(|err| {
        let _ = writeln!(
            io.stderr,
            "error: failed to open local staging store: {err}"
        );
        MunioExitCode::GeneralError
    })?;
    let floor_store = LocalFloorStore::open(repo_root.join("floors")).map_err(|err| {
        let _ = writeln!(io.stderr, "error: failed to open local floor store: {err}");
        MunioExitCode::GeneralError
    })?;

    recover_incomplete_import_tx(&staging_store, &floor_store, io)?;

    let verify_clock_file = verify_clock_filename(&policy_doc.destination_tenant_id)?;
    let persisted_min_clock = match staging_store.read(&verify_clock_file) {
        Ok(Some(raw_clock)) => Some(decode_verify_clock_record(&raw_clock, io)?),
        Ok(None) => None,
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to read durable verification clock lower bound: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };
    if let Some(min_epoch) = persisted_min_clock
        && now_epoch_secs < min_epoch
    {
        let _ = writeln!(
            io.stderr,
            "error [verification_clock_regressed]: verification clock ({now_epoch_secs}) precedes durable lower bound ({min_epoch})"
        );
        return Err(MunioExitCode::PolicyRefused);
    }
    let next_verify_clock_epoch =
        persisted_min_clock.map_or(now_epoch_secs, |m| m.max(now_epoch_secs));

    let current_local_floor = floor_store
        .current_floor(&policy_doc.destination_tenant_id)
        .map_err(|err| {
            let _ = writeln!(io.stderr, "error: failed to read local trust floor: {err}");
            MunioExitCode::GeneralError
        })?;
    let current_anchor_floor = match ctx.freshness_anchor.as_deref() {
        Some(anchor) => anchor
            .latest_anchor(&policy_doc.destination_tenant_id)
            .map(|opt_cp| opt_cp.map(|a| a.checkpoint().clone()))
            .map_err(|err| {
                let _ = writeln!(
                    io.stderr,
                    "error [anchor_read_failed]: failed to query freshness anchor: {err}"
                );
                MunioExitCode::GeneralError
            })?,
        None => None,
    };

    let mut persisted_crypto_profile_epochs: BTreeMap<ArtifactClass, u64> = BTreeMap::new();
    let mut expected_persisted_tuf_raw: BTreeMap<ArtifactClass, Option<Vec<u8>>> = BTreeMap::new();
    for (&artifact_class, pinned) in &mut policy_doc.pinned_roots {
        let state_file = tuf_state_filename(&policy_doc.destination_tenant_id, artifact_class)?;
        match staging_store.read(&state_file) {
            Ok(Some(raw_state)) => {
                let persisted = decode_persisted_tuf_state(&raw_state, io)?;
                merge_persisted_tuf_state(pinned, &persisted, current_local_floor.as_ref(), io)?;
                persisted_crypto_profile_epochs
                    .insert(artifact_class, persisted.last_crypto_profile_epoch);
                expected_persisted_tuf_raw.insert(artifact_class, Some(raw_state));
            }
            Ok(None) => {
                expected_persisted_tuf_raw.insert(artifact_class, None);
            }
            Err(err) => {
                let _ = writeln!(
                    io.stderr,
                    "error: failed to read persisted TUF state from staging store: {err}"
                );
                return Err(MunioExitCode::GeneralError);
            }
        }

        if let (Some(policy_local), Some(live_local)) = (
            pinned.local_floor_checkpoint.as_ref(),
            current_local_floor.as_ref(),
        ) && policy_local != live_local
        {
            let _ = writeln!(
                io.stderr,
                "error [local_floor_policy_mismatch]: policy local_floor_checkpoint disagrees with durable local floor store"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        if current_local_floor.is_some() {
            pinned.local_floor_checkpoint = current_local_floor.clone();
        }
        if let (Some(policy_anchor), Some(live_anchor)) = (
            pinned.anchor_floor_checkpoint.as_ref(),
            current_anchor_floor.as_ref(),
        ) && policy_anchor != live_anchor
        {
            let _ = writeln!(
                io.stderr,
                "error [anchor_floor_policy_mismatch]: policy anchor_floor_checkpoint disagrees with authenticated freshness anchor"
            );
            return Err(MunioExitCode::PolicyRefused);
        }
        if current_anchor_floor.is_some() {
            pinned.anchor_floor_checkpoint = current_anchor_floor.clone();
        }
    }

    let destination_tenant_id = policy_doc.destination_tenant_id.clone();
    let policy = ImportPolicy {
        destination_tenant_id: policy_doc.destination_tenant_id,
        pinned_roots: policy_doc.pinned_roots,
        limits: BundleLimits::default(),
        now_epoch_secs,
        max_clock_skew_secs: policy_doc.max_clock_skew_secs,
        adoption: None,
        adoption_authority_keys: BTreeMap::new(),
        verifier,
        evidence_verifier: ctx.evidence_verifier,
        expected_governance_trust_root: ctx.expected_governance_trust_root,
        verified_profile_selection: ctx.verified_profile_selection,
        verified_profile_exceptions: ctx.verified_profile_exceptions,
        expected_crypto_profile: policy_doc.expected_crypto_profile,
        min_crypto_profile_epoch: policy_doc.min_crypto_profile_epoch,
    };

    let mut sink = LocalBundleImportSink {
        destination_tenant_id,
        trust_root_id,
        role_id,
        staging_store,
        floor_store,
        freshness_anchor: ctx.freshness_anchor.as_deref_mut(),
        persisted_crypto_profile_epochs,
        expected_persisted_tuf_raw,
        verify_clock_file,
        next_verify_clock_epoch,
        floor_advanced: false,
        committed_floor_epoch: current_local_floor.as_ref().map_or(0, |cp| cp.epoch),
        detailed_error: None,
        detailed_exit_error: None,
    };

    let report = match import_mnb1_bundle(&archive_bytes, &policy, &mut sink) {
        Ok(r) => r,
        Err(err) => {
            if let Some((exit_code, code, detail)) = sink.detailed_exit_error.take() {
                let _ = writeln!(io.stderr, "error [{code}]: {detail}");
                return Err(exit_code);
            }
            if let Some(detailed) = sink.detailed_error.take() {
                return Err(emit_app_err(&detailed, io));
            }
            return Err(emit_app_err(&err, io));
        }
    };

    let verified = report.committed_input().verified_input();
    let manifest: &BundleManifest = verified.manifest();
    let active_root_ver =
        u64_mcj1_field(verified.active_root().version, "active root version", io)?;
    let committed_floor_epoch =
        u64_mcj1_field(sink.committed_floor_epoch, "committed floor epoch", io)?;
    let verification_epoch_field =
        u64_mcj1_field(now_epoch_secs, "verification epoch seconds", io)?;
    let ts_ver = u64_mcj1_field(verified.timestamp_version(), "timestamp version", io)?;
    let sn_ver = u64_mcj1_field(verified.snapshot_version(), "snapshot version", io)?;
    let tg_ver = u64_mcj1_field(verified.targets_version(), "targets version", io)?;
    let obj_count = usize_i64_field(verified.verified_object_digests().len(), "object count", io)?;
    let ev_count = usize_i64_field(verified.verified_evidence_count(), "evidence count", io)?;

    let mut obj = BTreeMap::new();
    obj.insert(
        "status".to_owned(),
        JsonValue::String("imported".to_owned()),
    );
    obj.insert(
        "storage_mutated".to_owned(),
        JsonValue::Bool(ImportedBundleReport::STORAGE_MUTATED),
    );
    obj.insert(
        "auto_apply_permitted".to_owned(),
        JsonValue::Bool(VerifiedImportPlanInput::AUTO_APPLY_PERMITTED),
    );
    obj.insert(
        "imported_approvals_count".to_owned(),
        JsonValue::Int(
            i64::try_from(VerifiedImportPlanInput::IMPORTED_APPROVALS_COUNT).unwrap_or(0),
        ),
    );
    obj.insert(
        "verification_time_mode".to_owned(),
        JsonValue::String(verification_time_mode.to_owned()),
    );
    obj.insert(
        "verification_epoch_secs".to_owned(),
        verification_epoch_field,
    );
    obj.insert(
        "floor_advanced".to_owned(),
        JsonValue::Bool(sink.floor_advanced),
    );
    obj.insert("committed_floor_epoch".to_owned(), committed_floor_epoch);
    obj.insert(
        "bundle_id".to_owned(),
        JsonValue::String(manifest.bundle_id.clone()),
    );
    obj.insert(
        "artifact_class".to_owned(),
        JsonValue::String(manifest.artifact_class.as_str().to_owned()),
    );
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(manifest.tenant_id.as_str().to_owned()),
    );
    obj.insert(
        "manifest_sha512".to_owned(),
        JsonValue::String(verified.manifest_sha512().to_hex()),
    );
    obj.insert("active_root_version".to_owned(), active_root_ver);
    obj.insert(
        "active_root_sha512".to_owned(),
        JsonValue::String(verified.active_root_sha512().to_hex()),
    );
    obj.insert("timestamp_version".to_owned(), ts_ver);
    obj.insert("snapshot_version".to_owned(), sn_ver);
    obj.insert("targets_version".to_owned(), tg_ver);
    obj.insert(
        "verified_object_count".to_owned(),
        JsonValue::Int(obj_count),
    );
    obj.insert(
        "verified_evidence_count".to_owned(),
        JsonValue::Int(ev_count),
    );
    obj.insert(
        "provenance_kind".to_owned(),
        JsonValue::String(provenance_kind(verified.provenance()).to_owned()),
    );
    Ok(write_json_line(io, &JsonValue::Object(obj)))
}

fn parse_recipient_public_keys(
    value: &JsonValue,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<Vec<RecipientPublicComponent>, MunioExitCode> {
    let JsonValue::Array(items) = value else {
        let _ = writeln!(io.stderr, "error: {context} must be an array");
        return Err(MunioExitCode::ValidationError);
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let item_ctx = format!("{context}[{idx}]");
        let JsonValue::Object(map) = item else {
            let _ = writeln!(io.stderr, "error: {item_ctx} must be an object");
            return Err(MunioExitCode::ValidationError);
        };
        reject_unknown_keys(map, &["algorithm", "public_key_b64"], &item_ctx, io)?;
        let algorithm = req_str(map, "algorithm", &item_ctx, io)?.to_owned();
        let pk_b64 = req_str(map, "public_key_b64", &item_ctx, io)?;
        let public_key = decode_b64_field(pk_b64, "public_key_b64", &item_ctx, io)?;
        out.push(RecipientPublicComponent {
            algorithm,
            public_key,
        });
    }
    Ok(out)
}

fn parse_recipient_secret_keys(
    value: &JsonValue,
    context: &str,
    io: &mut CliIo<'_>,
) -> Result<Vec<RecipientSecretComponent>, MunioExitCode> {
    let JsonValue::Array(items) = value else {
        let _ = writeln!(io.stderr, "error: {context} must be an array");
        return Err(MunioExitCode::ValidationError);
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let item_ctx = format!("{context}[{idx}]");
        let JsonValue::Object(map) = item else {
            let _ = writeln!(io.stderr, "error: {item_ctx} must be an object");
            return Err(MunioExitCode::ValidationError);
        };
        reject_unknown_keys(map, &["algorithm", "secret_key_b64"], &item_ctx, io)?;
        let algorithm = req_str(map, "algorithm", &item_ctx, io)?.to_owned();
        let sk_b64 = req_str(map, "secret_key_b64", &item_ctx, io)?;
        let secret_key = decode_secret_b64_field(sk_b64, "secret_key_b64", &item_ctx, io)?;
        out.push(RecipientSecretComponent {
            algorithm,
            secret_key,
        });
    }
    Ok(out)
}

fn handle_bundle_envelope_seal(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &SelfExecutionContext<'_>,
) -> MunioExitCode {
    unwrap_exit(handle_bundle_envelope_seal_inner(args, io, ctx))
}

fn handle_bundle_envelope_seal_inner(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &SelfExecutionContext<'_>,
) -> Result<MunioExitCode, MunioExitCode> {
    let mut request_path: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        let (flag, inline_val) = match raw_arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (raw_arg, None),
        };
        if !matches!(flag, "--request" | "--out") {
            let safe = format_escaped_bounded(raw_arg, 64);
            let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
            return Err(MunioExitCode::UsageError);
        }
        let (val, step) = read_flag_value(args, idx, flag, inline_val, io)?;
        match flag {
            "--request" => set_unique_flag(&mut request_path, "--request", val, io)?,
            "--out" => set_unique_flag(&mut out_path, "--out", val, io)?,
            _ => return Err(MunioExitCode::UsageError),
        }
        idx += step;
    }

    let (Some(request_path), Some(out_path)) = (request_path, out_path) else {
        let _ = writeln!(
            io.stderr,
            "error: usage: munio self bundle envelope-seal --request <path|-> --out <path>"
        );
        return Err(MunioExitCode::UsageError);
    };

    let raw = read_secret_input_bytes(
        request_path,
        "envelope seal request",
        MAX_PLAN_INPUT_BYTES,
        io,
    )?;
    let scrubbed_doc = parse_secret_json_object(&raw, "envelope seal request", io)?;
    let map = scrubbed_doc.map();
    reject_unknown_keys(
        map,
        &[
            "sender_id",
            "receiver_id",
            "public_header_b64",
            "chunk_size",
            "origin",
            "recipient_keys",
        ],
        "envelope seal request",
        io,
    )?;

    let origin_val = req_field(map, "origin", "envelope seal request", io)?;
    // Admit payload BEFORE checking KEM/AEAD providers so protected classes fail closed with
    // exit code 8 (`LIM-PROTECTED-CLASS-HQC`) even in standalone CLI invocations.
    let admitted = admit_origin_json(origin_val, "envelope seal request.origin", io)?;

    let sender_id = req_str(map, "sender_id", "envelope seal request", io)?;
    let receiver_id = req_str(map, "receiver_id", "envelope seal request", io)?;
    let public_header = match opt_str(map, "public_header_b64", "envelope seal request", io)? {
        Some(b64) => decode_b64_field(b64, "public_header_b64", "envelope seal request", io)?,
        None => Vec::new(),
    };
    let chunk_size_u64 = req_u64(map, "chunk_size", "envelope seal request", io)?;
    let Ok(chunk_size) = usize::try_from(chunk_size_u64) else {
        let _ = writeln!(io.stderr, "error: chunk_size exceeds platform usize range");
        return Err(MunioExitCode::ValidationError);
    };
    let keys_val = req_field(map, "recipient_keys", "envelope seal request", io)?;
    let recipient_keys = parse_recipient_public_keys(keys_val, "recipient_keys", io)?;

    let Some(aead) = ctx.aead_cipher else {
        let _ = writeln!(
            io.stderr,
            "error [envelope_provider_unavailable]: envelope sealing requires configured KEM and AEAD providers"
        );
        return Err(MunioExitCode::PolicyRefused);
    };
    if ctx.kem_providers.is_empty() {
        let _ = writeln!(
            io.stderr,
            "error [envelope_provider_unavailable]: envelope sealing requires configured KEM and AEAD providers"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    let envelope = seal_unprotected_recipient_envelope(
        &admitted,
        sender_id,
        receiver_id,
        &public_header,
        &recipient_keys,
        ctx.kem_providers,
        aead,
        chunk_size,
    )
    .map_err(|err| emit_app_err(&err, io))?;

    let canonical_bytes = envelope.encode_canonical_bytes().map_err(|err| {
        let _ = writeln!(io.stderr, "error: failed to encode sealed envelope: {err}");
        MunioExitCode::GeneralError
    })?;
    let envelope_sha512 = envelope.canonical_digest().map_err(|err| {
        let _ = writeln!(io.stderr, "error: failed to compute envelope digest: {err}");
        MunioExitCode::GeneralError
    })?;

    write_output_file_atomic(Path::new(out_path), &canonical_bytes, io)?;

    let bytes_len_i64 = usize_i64_field(canonical_bytes.len(), "sealed envelope length", io)?;
    let mut obj = BTreeMap::new();
    obj.insert("status".to_owned(), JsonValue::String("sealed".to_owned()));
    obj.insert(
        "suite".to_owned(),
        JsonValue::String(envelope.suite.as_str().to_owned()),
    );
    obj.insert(
        "sender_id".to_owned(),
        JsonValue::String(sender_id.to_owned()),
    );
    obj.insert(
        "receiver_id".to_owned(),
        JsonValue::String(receiver_id.to_owned()),
    );
    obj.insert(
        "envelope_sha512".to_owned(),
        JsonValue::String(envelope_sha512.to_hex()),
    );
    obj.insert(
        "envelope_bytes_len".to_owned(),
        JsonValue::Int(bytes_len_i64),
    );
    Ok(write_json_line(io, &JsonValue::Object(obj)))
}

fn handle_bundle_envelope_open(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &SelfExecutionContext<'_>,
) -> MunioExitCode {
    unwrap_exit(handle_bundle_envelope_open_inner(args, io, ctx))
}

fn handle_bundle_envelope_open_inner(
    args: &[String],
    io: &mut CliIo<'_>,
    ctx: &SelfExecutionContext<'_>,
) -> Result<MunioExitCode, MunioExitCode> {
    let mut request_path: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut emit_plaintext_digest = false;
    let mut envelope_path: Option<&str> = None;
    let mut end_of_options = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        if !end_of_options && raw_arg == "--" {
            end_of_options = true;
            idx += 1;
            continue;
        }
        if !end_of_options && raw_arg == "--emit-plaintext-digest" {
            if emit_plaintext_digest {
                let _ = writeln!(io.stderr, "error: duplicate --emit-plaintext-digest option");
                return Err(MunioExitCode::UsageError);
            }
            emit_plaintext_digest = true;
            idx += 1;
            continue;
        }
        if !end_of_options && raw_arg != "-" && raw_arg.starts_with('-') {
            let (flag, inline_val) = match raw_arg.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (raw_arg, None),
            };
            if !matches!(flag, "--request" | "--out") {
                let safe = format_escaped_bounded(raw_arg, 64);
                let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
                return Err(MunioExitCode::UsageError);
            }
            let (val, step) = read_flag_value(args, idx, flag, inline_val, io)?;
            match flag {
                "--request" => set_unique_flag(&mut request_path, "--request", val, io)?,
                "--out" => set_unique_flag(&mut out_path, "--out", val, io)?,
                _ => return Err(MunioExitCode::UsageError),
            }
            idx += step;
            continue;
        }
        if envelope_path.is_some() {
            let safe = format_escaped_bounded(raw_arg, 64);
            let _ = writeln!(io.stderr, "error: unexpected positional argument `{safe}`");
            return Err(MunioExitCode::UsageError);
        }
        envelope_path = Some(raw_arg);
        idx += 1;
    }

    let (Some(request_path), Some(envelope_path)) = (request_path, envelope_path) else {
        let _ = writeln!(
            io.stderr,
            "error: usage: munio self bundle envelope-open --request <path|-> [--out <path>] [--emit-plaintext-digest] [--] <envelope-path|->"
        );
        return Err(MunioExitCode::UsageError);
    };
    if request_path == "-" && envelope_path == "-" {
        let _ = writeln!(
            io.stderr,
            "error: --request and envelope path cannot both read from stdin ('-')"
        );
        return Err(MunioExitCode::UsageError);
    }

    let req_raw = read_secret_input_bytes(
        request_path,
        "envelope open request",
        MAX_PLAN_INPUT_BYTES,
        io,
    )?;
    let scrubbed_doc = parse_secret_json_object(&req_raw, "envelope open request", io)?;
    let map = scrubbed_doc.map();
    reject_unknown_keys(
        map,
        &[
            "expected_sender_id",
            "expected_receiver_id",
            "recipient_public_keys",
            "recipient_secret_keys",
        ],
        "envelope open request",
        io,
    )?;
    let expected_sender_id = req_str(map, "expected_sender_id", "envelope open request", io)?;
    let expected_receiver_id = req_str(map, "expected_receiver_id", "envelope open request", io)?;
    let pub_val = req_field(map, "recipient_public_keys", "envelope open request", io)?;
    let recipient_public_keys = parse_recipient_public_keys(pub_val, "recipient_public_keys", io)?;
    let sec_val = req_field(map, "recipient_secret_keys", "envelope open request", io)?;
    let recipient_secret_keys = parse_recipient_secret_keys(sec_val, "recipient_secret_keys", io)?;

    let env_raw = read_input_bytes(envelope_path, "sealed envelope", MAX_PLAN_INPUT_BYTES, io)?;
    let envelope = EncryptedEnvelope::decode_canonical_bytes(&env_raw).map_err(|err| {
        let _ = writeln!(io.stderr, "error: invalid sealed envelope: {err}");
        MunioExitCode::ValidationError
    })?;

    // Enforce the non-protected header prefix BEFORE checking KEM/AEAD providers so untagged or
    // wrong-class envelopes always fail closed with `envelope_class_header_invalid`.
    if !envelope
        .public_header
        .starts_with(UNPROTECTED_ENVELOPE_HEADER_PREFIX)
    {
        let _ = writeln!(
            io.stderr,
            "error [envelope_class_header_invalid]: envelope public_header is missing the unprotected class binding prefix"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    let Some(aead) = ctx.aead_cipher else {
        let _ = writeln!(
            io.stderr,
            "error [envelope_provider_unavailable]: envelope opening requires configured KEM and AEAD providers"
        );
        return Err(MunioExitCode::PolicyRefused);
    };
    if ctx.kem_providers.is_empty() {
        let _ = writeln!(
            io.stderr,
            "error [envelope_provider_unavailable]: envelope opening requires configured KEM and AEAD providers"
        );
        return Err(MunioExitCode::PolicyRefused);
    }

    let opened = open_unprotected_recipient_envelope(
        &envelope,
        expected_sender_id,
        expected_receiver_id,
        &recipient_public_keys,
        &recipient_secret_keys,
        ctx.kem_providers,
        aead,
    )
    .map_err(|err| emit_app_err(&err, io))?;

    let envelope_sha512 = envelope.canonical_digest().map_err(|err| {
        let _ = writeln!(io.stderr, "error: failed to compute envelope digest: {err}");
        MunioExitCode::GeneralError
    })?;

    if let Some(out) = out_path {
        write_output_file_atomic(Path::new(out), opened.plaintext.as_slice(), io)?;
    }

    let plaintext_len_i64 =
        usize_i64_field(opened.plaintext.as_slice().len(), "plaintext length", io)?;
    let mut obj = BTreeMap::new();
    obj.insert("status".to_owned(), JsonValue::String("opened".to_owned()));
    obj.insert(
        "envelope_sha512".to_owned(),
        JsonValue::String(envelope_sha512.to_hex()),
    );
    obj.insert(
        "public_header_b64".to_owned(),
        JsonValue::String(encode_standard(&opened.public_header)),
    );
    obj.insert(
        "plaintext_len".to_owned(),
        JsonValue::Int(plaintext_len_i64),
    );
    if emit_plaintext_digest {
        let plaintext_sha512 = try_sha512(opened.plaintext.as_slice()).map_err(|err| {
            let _ = writeln!(
                io.stderr,
                "error: failed to compute plaintext digest: {err}"
            );
            MunioExitCode::GeneralError
        })?;
        obj.insert(
            "plaintext_sha512".to_owned(),
            JsonValue::String(plaintext_sha512.to_hex()),
        );
    }
    Ok(write_json_line(io, &JsonValue::Object(obj)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use munio_bundle::{MNB1_SCHEMA_VERSION, TufKeySpec, TufRoleSpec};
    use munio_crypto::verify::TrustedComponentKey;
    use std::io::Cursor;

    static BUNDLE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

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
            let seq = BUNDLE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!(
                "munio-cli-bundle-{tag}-{}-{nanos}-{seq}",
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

    fn make_test_root(version: u64, artifact_class: ArtifactClass) -> TufRootMetadata {
        let suite = SignatureSuite::Mns2Ed25519MlDsa65;
        let mut keys = BTreeMap::new();
        let mut roles = BTreeMap::new();
        for (role_idx, role) in BundleRole::ALL.into_iter().enumerate() {
            let key_id = format!("key-{}", role.as_str());
            let mut components = Vec::new();
            for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
                let mut pk = vec![0x10u8.wrapping_add((role_idx * 4 + idx) as u8); 32];
                pk[0] = (version & 0xff) as u8;
                components.push(TrustedComponentKey {
                    algorithm: alg.to_owned(),
                    key_id: format!("{key_id}-c{idx}"),
                    public_key: pk,
                });
            }
            keys.insert(key_id.clone(), TufKeySpec { suite, components });
            roles.insert(
                role,
                TufRoleSpec {
                    key_ids: vec![key_id],
                    threshold: 1,
                },
            );
        }
        TufRootMetadata {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            version,
            artifact_class,
            expires_at_epoch_secs: 2_000_000_000,
            trust_floor_epoch: version,
            revocation_epoch: 0,
            keys,
            roles,
            critical_extensions: Vec::new(),
        }
    }

    fn run_bundle_args(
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
        let code = handle_bundle(&owned, &mut io, ctx);
        (
            code,
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        )
    }

    #[test]
    fn atomic_output_and_json_helpers_cover_all_branches() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = mk_tmp_dir("helpers")?;
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };

        // write_output_file_atomic: empty/root path, directory, symlink, valid create & overwrite, bad parent.
        assert_eq!(
            write_output_file_atomic(Path::new("/"), b"x", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(
            write_output_file_atomic(&dir, b"x", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        let file = dir.join("out.bin");
        assert_eq!(write_output_file_atomic(&file, b"hello", &mut io), Ok(()));
        assert_eq!(fs::read(&file)?, b"hello");
        assert_eq!(write_output_file_atomic(&file, b"world", &mut io), Ok(()));
        assert_eq!(fs::read(&file)?, b"world");
        #[cfg(unix)]
        {
            let link = dir.join("out-link");
            std::os::unix::fs::symlink(&file, &link)?;
            assert_eq!(
                write_output_file_atomic(&link, b"nope", &mut io),
                Err(MunioExitCode::PolicyRefused)
            );
        }
        let missing_parent = dir.join("no-such-dir").join("out.bin");
        assert_eq!(
            write_output_file_atomic(&missing_parent, b"x", &mut io),
            Err(MunioExitCode::GeneralError)
        );

        // parse_json_object error branches.
        assert_eq!(
            parse_json_object(&[0xff, 0xfe], "doc", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(
            parse_json_object(b"{bad", "doc", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(
            parse_json_object(b"[]", "doc", &mut io),
            Err(MunioExitCode::ValidationError)
        );

        // Field extractors: ok + all error arms.
        let mut map = BTreeMap::new();
        map.insert("s".to_owned(), JsonValue::String("ok".to_owned()));
        map.insert("empty".to_owned(), JsonValue::String(String::new()));
        map.insert("n".to_owned(), JsonValue::Int(42));
        map.insert("neg".to_owned(), JsonValue::Int(-1));
        map.insert("null".to_owned(), JsonValue::Null);
        map.insert("bool".to_owned(), JsonValue::Bool(true));
        let good_hex = "a".repeat(128);
        map.insert("sha".to_owned(), JsonValue::String(good_hex.clone()));
        map.insert("badsha".to_owned(), JsonValue::String("zz".to_owned()));

        assert_eq!(
            reject_unknown_keys(&map, &["s"], "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(req_str(&map, "s", "ctx", &mut io), Ok("ok"));
        assert_eq!(
            req_str(&map, "empty", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(
            req_str(&map, "n", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(
            req_str(&map, "missing", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );

        assert_eq!(opt_str(&map, "missing", "ctx", &mut io), Ok(None));
        assert_eq!(opt_str(&map, "null", "ctx", &mut io), Ok(None));
        assert_eq!(opt_str(&map, "s", "ctx", &mut io), Ok(Some("ok")));
        assert_eq!(
            opt_str(&map, "empty", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(
            opt_str(&map, "n", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );

        assert_eq!(req_u64(&map, "n", "ctx", &mut io), Ok(42));
        assert_eq!(
            req_u64(&map, "neg", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(
            req_u64(&map, "s", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(
            req_u64(&map, "missing", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );

        assert_eq!(opt_u64(&map, "missing", "ctx", &mut io), Ok(None));
        assert_eq!(opt_u64(&map, "null", "ctx", &mut io), Ok(None));
        assert_eq!(opt_u64(&map, "n", "ctx", &mut io), Ok(Some(42)));
        assert_eq!(
            opt_u64(&map, "neg", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(
            opt_u64(&map, "s", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );

        assert!(req_sha512(&map, "sha", "ctx", &mut io).is_ok());
        assert_eq!(
            req_sha512(&map, "badsha", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(opt_sha512(&map, "missing", "ctx", &mut io), Ok(None));
        assert!(opt_sha512(&map, "sha", "ctx", &mut io).is_ok());
        assert_eq!(
            opt_sha512(&map, "badsha", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );

        assert_eq!(
            decode_b64_field("aGVsbG8=", "k", "ctx", &mut io),
            Ok(b"hello".to_vec())
        );
        assert_eq!(
            decode_b64_field("!!!not-b64!!!", "k", "ctx", &mut io),
            Err(MunioExitCode::ValidationError)
        );

        assert!(u64_to_mcj1_int(u64::MAX).is_err());
        assert!(u64_to_mcj1_int((MCJ1_MAX_SAFE_INT as u64) + 1).is_err());
        assert_eq!(
            u64_mcj1_field((MCJ1_MAX_SAFE_INT as u64) + 1, "epoch", &mut io),
            Err(MunioExitCode::ValidationError)
        );
        assert_eq!(usize_i64_field(5, "count", &mut io), Ok(5));

        let mut flag_slot = None;
        assert_eq!(set_unique_flag(&mut flag_slot, "--x", "a", &mut io), Ok(()));
        assert_eq!(
            set_unique_flag(&mut flag_slot, "--x", "b", &mut io),
            Err(MunioExitCode::UsageError)
        );

        let mut u64_slot = None;
        assert_eq!(
            set_unique_u64_flag(&mut u64_slot, "--n", "0", 1, &mut io),
            Err(MunioExitCode::UsageError)
        );
        assert_eq!(
            set_unique_u64_flag(&mut u64_slot, "--n", "abc", 0, &mut io),
            Err(MunioExitCode::UsageError)
        );
        assert_eq!(
            set_unique_u64_flag(&mut u64_slot, "--n", "2", 1, &mut io),
            Ok(())
        );
        assert_eq!(
            set_unique_u64_flag(&mut u64_slot, "--n", "3", 1, &mut io),
            Err(MunioExitCode::UsageError)
        );

        let tenant =
            TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab").map_err(|e| e.to_string())?;
        assert_eq!(
            provenance_kind(&TenantProvenance::Native {
                tenant_id: tenant.clone()
            }),
            "native"
        );
        assert_eq!(
            provenance_kind(&TenantProvenance::Adopted {
                source_tenant_id: tenant.clone(),
                destination_tenant_id: tenant,
                authority_key_id: "auth-1".to_owned(),
            }),
            "adopted"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn admit_origin_json_covers_all_fifteen_kinds_and_errors()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };

        let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        let principal = "0193a8b2-7c4d-7e01-8a9b-0123456789ac";
        let s256 = "a".repeat(64);
        let s384 = "b".repeat(96);
        let s512 = "c".repeat(128);
        let b64 = encode_standard(b"payload");

        let clear_plan_raw = concat!(
            r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","#,
            r#""plan_id":"plan-clear-01","actions":[{"action_id":"a1","target":"host-1","kind":"verify","priority":1}]}"#
        );
        let plan_b64 = encode_standard(clear_plan_raw.as_bytes());
        let valid_cases = [
            format!(r#"{{"kind":"clear-tenant-id","value":"{tenant}"}}"#),
            format!(r#"{{"kind":"clear-principal-id","value":"{principal}"}}"#),
            format!(r#"{{"kind":"clear-sha256","value":"{s256}"}}"#),
            format!(r#"{{"kind":"clear-sha384","value":"{s384}"}}"#),
            format!(r#"{{"kind":"clear-sha512","value":"{s512}"}}"#),
            format!(r#"{{"kind":"clear-sha3-512","value":"{s512}"}}"#),
            r#"{"kind":"clear-u64","value":7}"#.to_owned(),
            r#"{"kind":"clear-bool","value":true}"#.to_owned(),
            format!(r#"{{"kind":"plan-bytes","bytes_b64":"{plan_b64}"}}"#),
        ];
        for raw in &valid_cases {
            let val = mcj1::parse(raw).map_err(|e| e.to_string())?;
            assert!(
                admit_origin_json(&val, "origin", &mut io).is_ok(),
                "raw={raw}"
            );
        }

        // Protected classes fail closed with CryptoProfileUnavailable (exit 8).
        for kind in [
            "escrow-secret",
            "sealed-resource-value",
            "bundle-at-rest",
            "backup",
            "evidence-with-PII",
            "plan-with-sealed-refs",
        ] {
            let raw = format!(r#"{{"kind":"{kind}","bytes_b64":"{b64}"}}"#);
            let val = mcj1::parse(&raw).map_err(|e| e.to_string())?;
            assert_eq!(
                admit_origin_json(&val, "origin", &mut io).err(),
                Some(MunioExitCode::CryptoProfileUnavailable),
                "kind={kind}"
            );
        }

        // Validation errors across kinds.
        let bad_cases = [
            "[]",
            r#"{"kind":"clear-tenant-id","value":"bad"}"#,
            r#"{"kind":"clear-principal-id","value":"bad\u0007"}"#,
            r#"{"kind":"plan-bytes","bytes_b64":"cGF5bG9hZA=="}"#,
            r#"{"kind":"clear-sha256","value":"bad"}"#,
            r#"{"kind":"clear-sha384","value":"bad"}"#,
            r#"{"kind":"clear-sha512","value":"bad"}"#,
            r#"{"kind":"clear-sha3-512","value":"bad"}"#,
            r#"{"kind":"clear-bool","value":"not-a-bool"}"#,
            r#"{"kind":"unknown-kind","value":"x"}"#,
        ];
        for raw in &bad_cases {
            let val = mcj1::parse(raw).map_err(|e| e.to_string())?;
            assert_eq!(
                admit_origin_json(&val, "origin", &mut io).err(),
                Some(MunioExitCode::ValidationError),
                "raw={raw}"
            );
        }
        Ok(())
    }

    #[test]
    fn committed_frame_tuf_state_and_parsers_cover_corruption_and_merges()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };

        let root1 = make_test_root(1, ArtifactClass::PolicyBundle);
        let root1_bytes = root1.to_mcj1_bytes().map_err(|e| e.to_string())?;
        let root1_sha = try_sha512(&root1_bytes).map_err(|e| e.to_string())?;
        let manifest_bytes = b"{\"manifest\":1}".to_vec();
        let manifest_sha = try_sha512(&manifest_bytes).map_err(|e| e.to_string())?;

        let mut trust_roots = BTreeMap::new();
        trust_roots.insert(1, root1_bytes.clone());
        let mut objects = BTreeMap::new();
        objects.insert("objects/sha256/aa".to_owned(), b"obj".to_vec());
        let mut signatures = BTreeMap::new();
        signatures.insert("signatures/root.sig".to_owned(), b"sig".to_vec());

        let record = CommittedBundleRecord {
            manifest_bytes: manifest_bytes.clone(),
            manifest_sha512: manifest_sha,
            pinned_root: root1.clone(),
            pinned_root_sha512: root1_sha,
            trust_roots,
            unverified_pre_pin_roots: BTreeMap::new(),
            timestamp_bytes: b"{}".to_vec(),
            snapshot_bytes: b"{}".to_vec(),
            targets_bytes: b"{}".to_vec(),
            objects,
            signatures,
        };

        let encoded = encode_committed_bundle_frame("bundle-1", &record)?;
        let (decoded_id, decoded_rec) = decode_committed_bundle_frame(&encoded)?;
        assert_eq!(decoded_id, "bundle-1");
        assert_eq!(decoded_rec.manifest_sha512, manifest_sha);

        // Corruptions: bad magic, truncated, trailing byte, manifest mismatch, root mismatch, bad maps.
        assert!(decode_committed_bundle_frame(b"BAD!").is_err());
        assert!(decode_committed_bundle_frame(b"MNCB1\0").is_err());
        let mut with_trailing = encoded.clone();
        with_trailing.push(0x00);
        assert!(decode_committed_bundle_frame(&with_trailing).is_err());

        let mut bad_manifest = encoded.clone();
        // Flip a byte inside manifest_sha512 (right after magic(6) + len(4) + "bundle-1"(8) + len(4) + manifest_bytes).
        let sha_pos = 6 + 4 + "bundle-1".len() + 4 + manifest_bytes.len();
        bad_manifest[sha_pos] ^= 0xFF;
        assert!(decode_committed_bundle_frame(&bad_manifest).is_err());

        let mut bad_root_sha = encoded.clone();
        let root_sha_pos = sha_pos + 64 + 4 + root1_bytes.len();
        bad_root_sha[root_sha_pos] ^= 0xFF;
        assert!(decode_committed_bundle_frame(&bad_root_sha).is_err());

        // take_u64_map & take_str_map corruption checks (excessive count, unsorted keys, bad UTF-8).
        let big_count = ((MAX_COMMITTED_MAP_ENTRIES + 1) as u32).to_be_bytes();
        let mut c1: &[u8] = &big_count;
        assert!(take_u64_map(&mut c1).is_err());
        let mut c2: &[u8] = &big_count;
        assert!(take_str_map(&mut c2).is_err());

        let mut unsorted_u64 = Vec::new();
        unsorted_u64.extend_from_slice(&2u32.to_be_bytes());
        unsorted_u64.extend_from_slice(&2u64.to_be_bytes());
        unsorted_u64.extend_from_slice(&0u32.to_be_bytes());
        unsorted_u64.extend_from_slice(&1u64.to_be_bytes());
        unsorted_u64.extend_from_slice(&0u32.to_be_bytes());
        let mut c3: &[u8] = &unsorted_u64;
        assert!(take_u64_map(&mut c3).is_err());

        let mut unsorted_str = Vec::new();
        unsorted_str.extend_from_slice(&2u32.to_be_bytes());
        push_len_prefixed_bytes(&mut unsorted_str, b"b")?;
        push_len_prefixed_bytes(&mut unsorted_str, b"1")?;
        push_len_prefixed_bytes(&mut unsorted_str, b"a")?;
        push_len_prefixed_bytes(&mut unsorted_str, b"2")?;
        let mut c4: &[u8] = &unsorted_str;
        assert!(take_str_map(&mut c4).is_err());

        let mut bad_utf8_str = Vec::new();
        bad_utf8_str.extend_from_slice(&1u32.to_be_bytes());
        push_len_prefixed_bytes(&mut bad_utf8_str, &[0xff])?;
        push_len_prefixed_bytes(&mut bad_utf8_str, b"v")?;
        let mut c5: &[u8] = &bad_utf8_str;
        assert!(take_str_map(&mut c5).is_err());

        // PersistedTufState encode/decode + error paths + merges.
        let sha_a = Sha512Digest::from_bytes([0xAA; 64]);
        let sha_b = Sha512Digest::from_bytes([0xBB; 64]);
        let state = PersistedTufState {
            active_root: root1.clone(),
            active_root_sha512: root1_sha,
            last_timestamp_version: 2,
            last_timestamp_sha512: Some(sha_a),
            last_snapshot_version: 2,
            last_snapshot_sha512: None,
            last_targets_version: 1,
            last_targets_sha512: Some(sha_a),
            last_crypto_profile_epoch: 3,
        };
        let state_bytes = encode_persisted_tuf_state(&state)?;
        let decoded_state = decode_persisted_tuf_state(&state_bytes, &mut io)
            .map_err(|c| format!("decode failed: {c:?}"))?;
        assert_eq!(decoded_state.last_crypto_profile_epoch, 3);

        // Bad schema_version, missing active_root, digest mismatch.
        let bad_schema = format!(
            r#"{{"schema_version":99,"active_root":{},"active_root_sha512":"{}","last_timestamp_version":1,"last_snapshot_version":1,"last_targets_version":1,"last_crypto_profile_epoch":0}}"#,
            std::str::from_utf8(&root1_bytes)?,
            root1_sha.to_hex()
        );
        assert_eq!(
            decode_persisted_tuf_state(bad_schema.as_bytes(), &mut io).err(),
            Some(MunioExitCode::ValidationError)
        );
        let missing_root = format!(
            r#"{{"schema_version":1,"active_root_sha512":"{}","last_timestamp_version":1,"last_snapshot_version":1,"last_targets_version":1,"last_crypto_profile_epoch":0}}"#,
            root1_sha.to_hex()
        );
        assert_eq!(
            decode_persisted_tuf_state(missing_root.as_bytes(), &mut io).err(),
            Some(MunioExitCode::ValidationError)
        );
        let wrong_digest = format!(
            r#"{{"schema_version":1,"active_root":{},"active_root_sha512":"{}","last_timestamp_version":1,"last_snapshot_version":1,"last_targets_version":1,"last_crypto_profile_epoch":0}}"#,
            std::str::from_utf8(&root1_bytes)?,
            sha_b.to_hex()
        );
        assert_eq!(
            decode_persisted_tuf_state(wrong_digest.as_bytes(), &mut io).err(),
            Some(MunioExitCode::PolicyRefused)
        );

        // merge_role_high_water all branches.
        assert_eq!(
            merge_role_high_water("ts", 1, Some(sha_a), 2, Some(sha_b), &mut io),
            Ok((2, Some(sha_b)))
        );
        assert_eq!(
            merge_role_high_water("ts", 3, Some(sha_a), 2, Some(sha_b), &mut io),
            Ok((3, Some(sha_a)))
        );
        assert_eq!(
            merge_role_high_water("ts", 2, None, 2, Some(sha_b), &mut io),
            Ok((2, Some(sha_b)))
        );
        assert_eq!(
            merge_role_high_water("ts", 2, Some(sha_a), 2, Some(sha_b), &mut io),
            Err(MunioExitCode::PolicyRefused)
        );

        // merge_persisted_tuf_state: class mismatch, root divergence, floor binding, root advance + epoch advance.
        let mut pinned = PinnedTrustRoot {
            root: make_test_root(1, ArtifactClass::CompliancePack),
            root_sha512: sha_a,
            local_floor_checkpoint: None,
            anchor_floor_checkpoint: None,
            last_timestamp_version: 0,
            last_timestamp_sha512: None,
            last_snapshot_version: 0,
            last_snapshot_sha512: None,
            last_targets_version: 0,
            last_targets_sha512: None,
            last_crypto_profile_epoch: 0,
        };
        assert_eq!(
            merge_persisted_tuf_state(&mut pinned, &state, None, &mut io),
            Err(MunioExitCode::PolicyRefused)
        );
        pinned.root = root1.clone();
        pinned.root_sha512 = sha_b; // diverges from root1_sha at version 1
        assert_eq!(
            merge_persisted_tuf_state(&mut pinned, &state, None, &mut io),
            Err(MunioExitCode::PolicyRefused)
        );
        let root2 = make_test_root(2, ArtifactClass::PolicyBundle);
        let root2_sha = try_sha512(&root2.to_mcj1_bytes().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let state2 = PersistedTufState {
            active_root: root2,
            active_root_sha512: root2_sha,
            ..state.clone()
        };
        let tenant =
            TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab").map_err(|e| e.to_string())?;
        pinned.root_sha512 = root1_sha;
        // Refuses root replacement when no durable trust floor is present.
        assert_eq!(
            merge_persisted_tuf_state(&mut pinned, &state2, None, &mut io),
            Err(MunioExitCode::PolicyRefused)
        );
        // Refuses persisted root whose trust_floor_epoch exceeds durable floor.
        let floor_ep1 = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 1,
            state_digest: root1_sha,
        };
        assert_eq!(
            merge_persisted_tuf_state(&mut pinned, &state2, Some(&floor_ep1), &mut io),
            Err(MunioExitCode::PolicyRefused)
        );
        // Refuses persisted root with mismatched digest at floor epoch.
        let floor_ep2_bad = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 2,
            state_digest: sha_b,
        };
        assert_eq!(
            merge_persisted_tuf_state(&mut pinned, &state2, Some(&floor_ep2_bad), &mut io),
            Err(MunioExitCode::PolicyRefused)
        );
        // Retains pinned root when persisted root epoch is strictly behind durable floor.
        let floor_ep3 = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 3,
            state_digest: sha_b,
        };
        assert_eq!(
            merge_persisted_tuf_state(&mut pinned, &state2, Some(&floor_ep3), &mut io),
            Ok(())
        );
        assert_eq!(pinned.root.version, 1);
        // Replaces pinned root ONLY when persisted root matches durable floor epoch and digest.
        let floor_ep2_ok = FloorCheckpoint {
            tenant_id: tenant,
            epoch: 2,
            state_digest: root2_sha,
        };
        assert_eq!(
            merge_persisted_tuf_state(&mut pinned, &state2, Some(&floor_ep2_ok), &mut io),
            Ok(())
        );
        assert_eq!(pinned.root.version, 2);
        assert_eq!(pinned.last_crypto_profile_epoch, 3);

        // validate_tuf_state_monotonicity covers every field regression and digest divergence.
        assert_eq!(validate_tuf_state_monotonicity(&state, &state2), Ok(()));
        assert_eq!(
            validate_tuf_state_monotonicity(&state2, &state),
            Err("tuf_root_version_regressed")
        );
        let mut bad_class = state.clone();
        bad_class.active_root.artifact_class = ArtifactClass::CompliancePack;
        assert_eq!(
            validate_tuf_state_monotonicity(&state, &bad_class),
            Err("tuf_state_artifact_class_mismatch")
        );
        let mut bad_root_sha = state.clone();
        bad_root_sha.active_root_sha512 = sha_b;
        assert_eq!(
            validate_tuf_state_monotonicity(&state, &bad_root_sha),
            Err("tuf_root_digest_diverged")
        );
        let mut regressed_floor = state2.clone();
        regressed_floor.active_root.version = 3;
        regressed_floor.active_root.trust_floor_epoch = 1;
        assert_eq!(
            validate_tuf_state_monotonicity(&state2, &regressed_floor),
            Err("tuf_root_floor_epoch_regressed")
        );
        let mut bad_ts_ver = state.clone();
        bad_ts_ver.last_timestamp_version = 1;
        assert_eq!(
            validate_tuf_state_monotonicity(&state, &bad_ts_ver),
            Err("tuf_timestamp_version_regressed")
        );
        let mut bad_ts_sha = state.clone();
        bad_ts_sha.last_timestamp_sha512 = Some(sha_b);
        assert_eq!(
            validate_tuf_state_monotonicity(&state, &bad_ts_sha),
            Err("tuf_timestamp_digest_diverged")
        );
        let mut bad_sn_ver = state.clone();
        bad_sn_ver.last_snapshot_version = 1;
        assert_eq!(
            validate_tuf_state_monotonicity(&state, &bad_sn_ver),
            Err("tuf_snapshot_version_regressed")
        );
        let mut state_with_sn_sha = state.clone();
        state_with_sn_sha.last_snapshot_sha512 = Some(sha_a);
        let mut bad_sn_sha = state_with_sn_sha.clone();
        bad_sn_sha.last_snapshot_sha512 = Some(sha_b);
        assert_eq!(
            validate_tuf_state_monotonicity(&state_with_sn_sha, &bad_sn_sha),
            Err("tuf_snapshot_digest_diverged")
        );
        let mut bad_tg_ver = state.clone();
        bad_tg_ver.last_targets_version = 0;
        assert_eq!(
            validate_tuf_state_monotonicity(&state, &bad_tg_ver),
            Err("tuf_targets_version_regressed")
        );
        let mut bad_tg_sha = state.clone();
        bad_tg_sha.last_targets_sha512 = Some(sha_b);
        assert_eq!(
            validate_tuf_state_monotonicity(&state, &bad_tg_sha),
            Err("tuf_targets_digest_diverged")
        );
        let mut bad_prof = state.clone();
        bad_prof.last_crypto_profile_epoch = 2;
        assert_eq!(
            validate_tuf_state_monotonicity(&state, &bad_prof),
            Err("tuf_crypto_profile_epoch_regressed")
        );

        // parse_role_signers, parse_recipient_public_keys, parse_recipient_secret_keys error & valid cases.
        let suite_str = SignatureSuite::Mns2Ed25519MlDsa65.as_str();
        let assurance_str = AssuranceLabel::ReducedDiversity.as_str();
        let valid_signer = mcj1::parse(&format!(
            r#"[{{"role":"root","key_id":"k1","suite":"{suite_str}","exception_ref":"{}","assurance_label":"{assurance_str}","signing_keys":[{{"algorithm":"ed25519","key_id":"k1","secret_key_b64":"{}"}}]}}]"#,
            sha_a.to_hex(),
            encode_standard(b"sk")
        ))
        .map_err(|e| e.to_string())?;
        assert_eq!(
            parse_role_signers(&valid_signer, &mut io).map(|v| v.len()),
            Ok(1)
        );

        for bad_rs in [
            "{}".to_owned(),
            "[1]".to_owned(),
            format!(r#"[{{"role":"bogus","key_id":"k","suite":"{suite_str}","signing_keys":[]}}]"#),
            r#"[{"role":"root","key_id":"k","suite":"bogus","signing_keys":[]}]"#.to_owned(),
            format!(
                r#"[{{"role":"root","key_id":"k","suite":"{suite_str}","assurance_label":"bogus","signing_keys":[]}}]"#
            ),
            format!(
                r#"[{{"role":"root","key_id":"k","suite":"{suite_str}","signing_keys":{{}}}}]"#
            ),
            format!(r#"[{{"role":"root","key_id":"k","suite":"{suite_str}","signing_keys":[1]}}]"#),
        ] {
            let v = mcj1::parse(&bad_rs).map_err(|e| e.to_string())?;
            assert_eq!(
                parse_role_signers(&v, &mut io).err(),
                Some(MunioExitCode::ValidationError)
            );
        }

        for bad_pk in ["{}", "[1]"] {
            let v = mcj1::parse(bad_pk).map_err(|e| e.to_string())?;
            assert_eq!(
                parse_recipient_public_keys(&v, "pk", &mut io).err(),
                Some(MunioExitCode::ValidationError)
            );
            assert_eq!(
                parse_recipient_secret_keys(&v, "sk", &mut io).err(),
                Some(MunioExitCode::ValidationError)
            );
        }

        // parse_floor_checkpoint_json & parse_import_policy_doc error & full-field paths.
        assert_eq!(
            parse_floor_checkpoint_json(&JsonValue::Int(1), "cp", &mut io).err(),
            Some(MunioExitCode::ValidationError)
        );
        let bad_cp = mcj1::parse(&format!(
            r#"{{"tenant_id":"bad","epoch":1,"state_digest":"{}"}}"#,
            sha_a.to_hex()
        ))
        .map_err(|e| e.to_string())?;
        assert_eq!(
            parse_floor_checkpoint_json(&bad_cp, "cp", &mut io).err(),
            Some(MunioExitCode::ValidationError)
        );

        let tenant_str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        let cls_str = ArtifactClass::PolicyBundle.as_str();
        let prof_str = CryptoProfile::HybridDefenseInDepth.as_str();
        let full_policy = format!(
            r#"{{"destination_tenant_id":"{tenant_str}","expected_crypto_profile":"{prof_str}","pinned_roots":{{"{cls_str}":{{"root":{},"root_sha512":"{}","local_floor_checkpoint":{{"tenant_id":"{tenant_str}","epoch":1,"state_digest":"{}"}},"anchor_floor_checkpoint":{{"tenant_id":"{tenant_str}","epoch":1,"state_digest":"{}"}}}}}}}}"#,
            std::str::from_utf8(&root1_bytes)?,
            root1_sha.to_hex(),
            sha_a.to_hex(),
            sha_a.to_hex()
        );
        assert!(parse_import_policy_doc(full_policy.as_bytes(), &mut io).is_ok());

        let bad_root_sha_policy = format!(
            r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":{{"{cls_str}":{{"root":{},"root_sha512":"{}"}}}}}}"#,
            std::str::from_utf8(&root1_bytes)?,
            sha_b.to_hex()
        );
        assert_eq!(
            parse_import_policy_doc(bad_root_sha_policy.as_bytes(), &mut io).err(),
            Some(MunioExitCode::PolicyRefused)
        );

        for bad_pol in [
            r#"{"destination_tenant_id":"bad","pinned_roots":{}}"#.to_owned(),
            format!(
                r#"{{"destination_tenant_id":"{tenant_str}","expected_crypto_profile":"bogus","pinned_roots":{{}}}}"#
            ),
            format!(r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":[]}}"#),
            format!(r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":{{}}}}"#),
            format!(
                r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":{{"bogus":{{}}}}}}"#
            ),
            format!(
                r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":{{"{cls_str}":1}}}}"#
            ),
            format!(
                r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":{{"{cls_str}":{{}}}}}}"#
            ),
        ] {
            assert_eq!(
                parse_import_policy_doc(bad_pol.as_bytes(), &mut io).err(),
                Some(MunioExitCode::ValidationError),
                "bad_pol={bad_pol}"
            );
        }

        // parse_tuf_root_value invalid root JSON.
        assert_eq!(
            parse_tuf_root_value(&JsonValue::Object(BTreeMap::new()), "ctx", &mut io).err(),
            Some(MunioExitCode::ValidationError)
        );
        Ok(())
    }

    #[test]
    fn bundle_subcommand_cli_validation_and_error_paths() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = mk_tmp_dir("cli-errs")?;
        let mut ctx = SelfExecutionContext::default();

        // Dispatch errors.
        assert_eq!(run_bundle_args(&[], &mut ctx).0, MunioExitCode::UsageError);
        assert_eq!(
            run_bundle_args(&["bogus"], &mut ctx).0,
            MunioExitCode::UsageError
        );

        // export CLI flag validation errors.
        let out_file = dir.join("b.mnb1");
        let out_s = out_file.to_string_lossy().into_owned();
        let req_file = dir.join("req.json");
        let req_s = req_file.to_string_lossy().into_owned();
        let repo_s = dir.to_string_lossy().into_owned();

        let export_usage_cases: &[&[&str]] = &[
            &["export", "--bogus", "x"],
            &["export", "--request", &req_s],
            &["export", "--out", &out_s],
            &[
                "export",
                "--request",
                &req_s,
                "--from-store",
                &repo_s,
                "--out",
                &out_s,
            ],
            &["export", "--from-store", &repo_s, "--out", &out_s],
            &["export", "--bundle-id", "b1", "--out", &out_s],
            &["export", "--compare-original", &out_s, "--out", &out_s],
            &[
                "export",
                "--request",
                &req_s,
                "--request",
                &req_s,
                "--out",
                &out_s,
            ],
        ];
        for argv in export_usage_cases {
            assert_eq!(
                run_bundle_args(argv, &mut ctx).0,
                MunioExitCode::UsageError,
                "argv={argv:?}"
            );
        }

        // export --from-store error paths: bad bundle id, missing staging dir, missing bundle, corrupted frame, id mismatch.
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &repo_s,
                    "--bundle-id",
                    "bad id!",
                    "--out",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::ValidationError
        );
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &repo_s,
                    "--bundle-id",
                    "bundle-1",
                    "--out",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::NotFound
        );
        let staging_dir = dir.join("staging");
        fs::write(&staging_dir, b"not-a-dir")?;
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &repo_s,
                    "--bundle-id",
                    "bundle-1",
                    "--out",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::ValidationError
        );
        fs::remove_file(&staging_dir)?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&dir, &staging_dir)?;
            assert_eq!(
                run_bundle_args(
                    &[
                        "export",
                        "--from-store",
                        &repo_s,
                        "--bundle-id",
                        "bundle-1",
                        "--out",
                        &out_s
                    ],
                    &mut ctx,
                )
                .0,
                MunioExitCode::PolicyRefused
            );
            fs::remove_file(&staging_dir)?;
        }
        let staging = LocalStagingStore::open(&staging_dir).map_err(|e| e.to_string())?;
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &repo_s,
                    "--bundle-id",
                    "bundle-1",
                    "--out",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::NotFound
        );
        let b1_file = bundle_storage_filename("bundle-1").map_err(|c| format!("{c:?}"))?;
        staging
            .write_atomic(&b1_file, b"corrupted")
            .map_err(|e| e.to_string())?;
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &repo_s,
                    "--bundle-id",
                    "bundle-1",
                    "--out",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::ValidationError
        );
        // Write valid frame under bundle-1's hash filename but claiming stored_id="other-id".
        let root1 = make_test_root(1, ArtifactClass::PolicyBundle);
        let root1_bytes = root1.to_mcj1_bytes().map_err(|e| e.to_string())?;
        let root1_sha = try_sha512(&root1_bytes).map_err(|e| e.to_string())?;
        let manifest_bytes = b"{}".to_vec();
        let rec = CommittedBundleRecord {
            manifest_bytes: manifest_bytes.clone(),
            manifest_sha512: try_sha512(&manifest_bytes).map_err(|e| e.to_string())?,
            pinned_root: root1.clone(),
            pinned_root_sha512: root1_sha,
            trust_roots: BTreeMap::new(),
            unverified_pre_pin_roots: BTreeMap::new(),
            timestamp_bytes: b"{}".to_vec(),
            snapshot_bytes: b"{}".to_vec(),
            targets_bytes: b"{}".to_vec(),
            objects: BTreeMap::new(),
            signatures: BTreeMap::new(),
        };
        let mismatched_frame = encode_committed_bundle_frame("other-id", &rec)?;
        staging
            .write_atomic(&b1_file, &mismatched_frame)
            .map_err(|e| e.to_string())?;
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &repo_s,
                    "--bundle-id",
                    "bundle-1",
                    "--out",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::PolicyRefused
        );

        // export --request validation errors: unknown artifact_class, bad posture, bad tenant, bad profile, empty root_chain, bad objects.
        let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        let cls_str = ArtifactClass::PolicyBundle.as_str();
        let prof_str = CryptoProfile::HybridDefenseInDepth.as_str();
        let root_json = std::str::from_utf8(&root1_bytes)?;
        let bad_export_reqs = [
            r#"{"bundle_id":"b","artifact_class":"bogus","storage_posture":"ephemeral-transit"}"#
                .to_owned(),
            format!(
                r#"{{"bundle_id":"b","artifact_class":"{cls_str}","storage_posture":"bogus"}}"#
            ),
            format!(
                r#"{{"bundle_id":"b","artifact_class":"{cls_str}","storage_posture":"ephemeral-transit","tenant_id":"bad"}}"#
            ),
            format!(
                r#"{{"bundle_id":"b","artifact_class":"{cls_str}","storage_posture":"ephemeral-transit","tenant_id":"{tenant}","created_at_epoch_secs":1,"crypto_profile":"bogus"}}"#
            ),
            format!(
                r#"{{"bundle_id":"b","artifact_class":"{cls_str}","storage_posture":"ephemeral-transit","tenant_id":"{tenant}","created_at_epoch_secs":1,"crypto_profile":"{prof_str}","root_chain":[]}}"#
            ),
            format!(
                r#"{{"bundle_id":"b","artifact_class":"{cls_str}","storage_posture":"ephemeral-transit","tenant_id":"{tenant}","created_at_epoch_secs":1,"crypto_profile":"{prof_str}","root_chain":[{root_json}],"timestamp_version":1,"timestamp_expires_at_epoch_secs":2,"snapshot_version":1,"snapshot_expires_at_epoch_secs":2,"targets_version":1,"targets_expires_at_epoch_secs":2,"objects":[{{"algorithm":"bogus","origin":{{"kind":"clear-u64","value":1}}}}],"role_signers":[]}}"#
            ),
        ];
        for body in &bad_export_reqs {
            fs::write(&req_file, body.as_bytes())?;
            assert_eq!(
                run_bundle_args(&["export", "--request", &req_s, "--out", &out_s], &mut ctx).0,
                MunioExitCode::ValidationError,
                "body={body}"
            );
        }
        // Valid export request without providers -> PolicyRefused.
        let valid_export_req = format!(
            r#"{{"bundle_id":"b","artifact_class":"{cls_str}","storage_posture":"ephemeral-transit","tenant_id":"{tenant}","created_at_epoch_secs":1,"crypto_profile":"{prof_str}","root_chain":[{root_json}],"timestamp_version":1,"timestamp_expires_at_epoch_secs":2,"snapshot_version":1,"snapshot_expires_at_epoch_secs":2,"targets_version":1,"targets_expires_at_epoch_secs":2,"objects":[],"role_signers":[]}}"#
        );
        fs::write(&req_file, valid_export_req.as_bytes())?;
        assert_eq!(
            run_bundle_args(&["export", "--request", &req_s, "--out", &out_s], &mut ctx).0,
            MunioExitCode::PolicyRefused
        );

        // verify CLI flag errors + missing provider.
        let verify_usage: &[&[&str]] = &[
            &["verify", "--bogus", "x"],
            &["verify", "--policy", &req_s],
            &["verify", "--policy", "-", "-"],
            &["verify", "--policy", &req_s, "a", "b"],
            &["verify", "--policy", &req_s, "--now-epoch-secs=123", "a"],
            &["verify", "--policy", &req_s, "--offline-eval-time=abc", "a"],
        ];
        for argv in verify_usage {
            assert_eq!(
                run_bundle_args(argv, &mut ctx).0,
                MunioExitCode::UsageError,
                "argv={argv:?}"
            );
        }
        assert_eq!(
            run_bundle_args(&["verify", "--policy", &req_s, "--", &out_s], &mut ctx).0,
            MunioExitCode::PolicyRefused
        );

        // import CLI flag errors + missing provider.
        let import_usage: &[&[&str]] = &[
            &["import", "--bogus", "x"],
            &["import", "--repo-dir", &repo_s, "--policy", &req_s],
            &["import", "--repo-dir", &repo_s, "--policy", "-", "-"],
            &[
                "import",
                "--repo-dir",
                &repo_s,
                "--policy",
                &req_s,
                "a",
                "b",
            ],
            &[
                "import",
                "--repo-dir",
                &repo_s,
                "--policy",
                &req_s,
                "--trust-root-id=0",
                "a",
            ],
            &[
                "import",
                "--repo-dir",
                &repo_s,
                "--policy",
                &req_s,
                "--now-epoch-secs=123",
                "a",
            ],
            &[
                "import",
                "--repo-dir",
                &repo_s,
                "--policy",
                &req_s,
                "--role-id=0",
                "a",
            ],
        ];
        for argv in import_usage {
            assert_eq!(
                run_bundle_args(argv, &mut ctx).0,
                MunioExitCode::UsageError,
                "argv={argv:?}"
            );
        }
        assert_eq!(
            run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &repo_s,
                    "--policy",
                    &req_s,
                    "--",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::PolicyRefused
        );

        // envelope-seal & envelope-open CLI flag errors + missing provider.
        for argv in [
            &["envelope-seal", "--bogus", "x"][..],
            &["envelope-seal", "--request", &req_s][..],
            &["envelope-open", "--bogus", "x"][..],
            &["envelope-open", "--request", &req_s][..],
            &["envelope-open", "--request", "-", "-"][..],
            &["envelope-open", "--request", &req_s, "a", "b"][..],
        ] {
            assert_eq!(
                run_bundle_args(argv, &mut ctx).0,
                MunioExitCode::UsageError,
                "argv={argv:?}"
            );
        }
        let seal_req = r#"{"sender_id":"s","receiver_id":"r","chunk_size":1024,"origin":{"kind":"clear-u64","value":1},"recipient_keys":[]}"#;
        fs::write(&req_file, seal_req.as_bytes())?;
        assert_eq!(
            run_bundle_args(
                &["envelope-seal", "--request", &req_s, "--out", &out_s],
                &mut ctx
            )
            .0,
            MunioExitCode::PolicyRefused
        );

        let open_req = r#"{"expected_sender_id":"s","expected_receiver_id":"r","recipient_public_keys":[],"recipient_secret_keys":[]}"#;
        fs::write(&req_file, open_req.as_bytes())?;
        fs::write(&out_file, b"not-a-valid-envelope")?;
        assert_eq!(
            run_bundle_args(
                &["envelope-open", "--request", &req_s, "--", &out_s],
                &mut ctx
            )
            .0,
            MunioExitCode::ValidationError
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    struct DummyVerifier;
    impl munio_crypto::roles::SignatureVerifier for DummyVerifier {
        fn verify_component(
            &self,
            _algorithm: &str,
            _public_key: &[u8],
            _message: &[u8],
            _context: Option<&[u8]>,
            _signature: &[u8],
        ) -> bool {
            false
        }
    }

    struct DummyKem {
        alg: &'static str,
        ct_len: usize,
        ss_len: usize,
    }
    impl munio_custody::mne::KemComponent for DummyKem {
        fn algorithm(&self) -> &'static str {
            self.alg
        }
        fn encapsulate(
            &self,
            public_key: &[u8],
        ) -> Result<
            munio_custody::mne::KemEncapsulationOutput,
            munio_custody::mne::CustodyEnvelopeError,
        > {
            let mut ct = vec![0x5Au8; self.ct_len];
            ct[0] = public_key.first().copied().unwrap_or(0);
            let ss = vec![ct[0] ^ 0xA5; self.ss_len];
            Ok(munio_custody::mne::KemEncapsulationOutput {
                ciphertext: ct,
                shared_secret: SecretVec::new(ss),
            })
        }
        fn decapsulate(
            &self,
            _secret_key: &[u8],
            ciphertext: &[u8],
        ) -> Result<SecretVec, munio_custody::mne::CustodyEnvelopeError> {
            let ss = vec![ciphertext.first().copied().unwrap_or(0) ^ 0xA5; self.ss_len];
            Ok(SecretVec::new(ss))
        }
    }

    struct DummyAead;
    impl munio_custody::mne::AeadCipher for DummyAead {
        fn suite_id(&self) -> &str {
            munio_custody::mne::AEAD_SUITE_AES_256_GCM
        }
        fn seal(
            &self,
            key: &munio_custody::secret::SecretBytes<32>,
            nonce: &[u8; 12],
            aad: &[u8],
            plaintext: &[u8],
        ) -> Result<
            (Vec<u8>, [u8; munio_custody::mne::AEAD_TAG_LEN]),
            munio_custody::mne::CustodyEnvelopeError,
        > {
            let ct: Vec<u8> = plaintext
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key.as_bytes()[i % 32] ^ nonce[i % 12])
                .collect();
            let mut tag = [0u8; munio_custody::mne::AEAD_TAG_LEN];
            for (i, b) in aad.iter().chain(ct.iter()).enumerate() {
                tag[i % munio_custody::mne::AEAD_TAG_LEN] ^= *b ^ key.as_bytes()[i % 32];
            }
            Ok((ct, tag))
        }
        fn open(
            &self,
            key: &munio_custody::secret::SecretBytes<32>,
            nonce: &[u8; 12],
            aad: &[u8],
            ciphertext: &[u8],
            tag: &[u8; munio_custody::mne::AEAD_TAG_LEN],
        ) -> Result<SecretVec, munio_custody::mne::CustodyEnvelopeError> {
            let mut expected = [0u8; munio_custody::mne::AEAD_TAG_LEN];
            for (i, b) in aad.iter().chain(ciphertext.iter()).enumerate() {
                expected[i % munio_custody::mne::AEAD_TAG_LEN] ^= *b ^ key.as_bytes()[i % 32];
            }
            if &expected != tag {
                return Err(munio_custody::mne::CustodyEnvelopeError::Integrity);
            }
            let pt: Vec<u8> = ciphertext
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key.as_bytes()[i % 32] ^ nonce[i % 12])
                .collect();
            Ok(SecretVec::new(pt))
        }
    }

    struct TestAnchor {
        latest: Result<
            Option<munio_contracts::ports::AssertedAnchorCheckpoint>,
            crate::DynFreshnessAnchorError,
        >,
        ack_err: bool,
    }
    impl crate::DynFreshnessAnchor for TestAnchor {
        fn latest_anchor(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<
            Option<munio_contracts::ports::AssertedAnchorCheckpoint>,
            crate::DynFreshnessAnchorError,
        > {
            self.latest.clone()
        }
        fn acknowledge_pending(
            &mut self,
            pending: &PendingAdvance,
        ) -> Result<munio_contracts::ports::AnchorAckState, crate::DynFreshnessAnchorError>
        {
            if self.ack_err {
                return Err(crate::DynFreshnessAnchorError::new(
                    munio_contracts::ports::FreshnessAnchorErrorKind::Uncertain,
                    "anchor offline",
                ));
            }
            Ok(munio_contracts::ports::AnchorAckState::asserted_verified(
                munio_contracts::ports::AnchorAckRecord::asserted_verified(
                    pending.tenant_id.clone(),
                    pending.trust_root_id,
                    pending.role_id,
                    pending.sequence,
                    pending.checkpoint_digest,
                ),
            ))
        }
    }

    #[test]
    fn local_import_sink_reexport_and_import_error_paths() -> Result<(), Box<dyn std::error::Error>>
    {
        use munio_bundle::{
            BundleImportSink, BundleManifest, MNB1_SCHEMA_VERSION, StagedBundlePayload,
        };
        use munio_contracts::ports::{AssertedAnchorCheckpoint, FreshnessAnchorErrorKind};
        use munio_contracts::protection::PayloadClass;
        use munio_custody::mne::{
            ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_ENCAPSULATION_KEY_LEN,
            ML_KEM_768_SHARED_SECRET_LEN, X25519_CIPHERTEXT_LEN, X25519_PUBLIC_KEY_LEN,
            X25519_SHARED_SECRET_LEN,
        };

        let dir = mk_tmp_dir("sink-err")?;
        let repo_dir = dir.join("repo");
        let missing_repo = dir.join("does-not-exist");
        let out_file = dir.join("out.mnb");
        let policy_file = dir.join("policy.json");
        let bundle_file = dir.join("bundle.mnb");
        let req_file = dir.join("req.json");
        fs::write(&bundle_file, b"dummy")?;

        let missing_repo_s = missing_repo.to_string_lossy().into_owned();
        let repo_s = repo_dir.to_string_lossy().into_owned();
        let out_s = out_file.to_string_lossy().into_owned();
        let policy_s = policy_file.to_string_lossy().into_owned();
        let bundle_s = bundle_file.to_string_lossy().into_owned();
        let req_s = req_file.to_string_lossy().into_owned();

        let mut ctx = SelfExecutionContext::default();

        // 1. reexport error paths: missing repo, missing bundle, corrupted frame, bundle_id mismatch.
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &missing_repo_s,
                    "--bundle-id",
                    "b1",
                    "--out",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::NotFound
        );
        let staging_path = repo_dir.join("staging");
        let staging = LocalStagingStore::open(&staging_path)?;
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &repo_s,
                    "--bundle-id",
                    "b1",
                    "--out",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::NotFound
        );
        let b1_file = bundle_storage_filename("b1").map_err(|_| "filename")?;
        staging.write_atomic(&b1_file, b"corrupt-frame")?;
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &repo_s,
                    "--bundle-id",
                    "b1",
                    "--out",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::ValidationError
        );
        let root1 = make_test_root(1, ArtifactClass::PolicyBundle);
        let root1_bytes = root1.to_mcj1_bytes().map_err(|e| e.to_string())?;
        let root1_sha = try_sha512(&root1_bytes).map_err(|e| e.to_string())?;
        let rec = CommittedBundleRecord {
            manifest_bytes: b"{}".to_vec(),
            manifest_sha512: try_sha512(b"{}").map_err(|e| e.to_string())?,
            pinned_root: root1.clone(),
            pinned_root_sha512: root1_sha,
            trust_roots: BTreeMap::from([(1, root1_bytes.clone())]),
            unverified_pre_pin_roots: BTreeMap::new(),
            timestamp_bytes: b"{}".to_vec(),
            snapshot_bytes: b"{}".to_vec(),
            targets_bytes: b"{}".to_vec(),
            objects: BTreeMap::new(),
            signatures: BTreeMap::new(),
        };
        let wrong_id_frame = encode_committed_bundle_frame("other-bundle", &rec)?;
        staging.write_atomic(&b1_file, &wrong_id_frame)?;
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &repo_s,
                    "--bundle-id",
                    "b1",
                    "--out",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::PolicyRefused
        );

        // 2. import error paths with verifier configured.
        let verifier = DummyVerifier;
        ctx.signature_verifier = Some(&verifier);

        let tenant_str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        let tenant = TenantId::parse(tenant_str).map_err(|e| e.to_string())?;
        let sha_a = Sha512Digest::from_bytes([0xAA; 64]);
        let sha_b = Sha512Digest::from_bytes([0xBB; 64]);
        let root1_json = std::str::from_utf8(&root1_bytes)?;
        let valid_policy_for_repo_checks = format!(
            r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":{{"policy-bundle":{{"root":{root1_json},"root_sha512":"{}"}}}}}}"#,
            root1_sha.to_hex()
        );
        fs::write(&policy_file, valid_policy_for_repo_checks.as_bytes())?;

        // Regular file as --repo-dir -> ValidationError.
        assert_eq!(
            run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &bundle_s,
                    "--policy",
                    &policy_s,
                    "--",
                    &bundle_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::ValidationError
        );
        #[cfg(unix)]
        {
            let repo_link = dir.join("repo-link");
            std::os::unix::fs::symlink(&repo_dir, &repo_link)?;
            let repo_link_s = repo_link.to_string_lossy().into_owned();
            assert_eq!(
                run_bundle_args(
                    &[
                        "import",
                        "--repo-dir",
                        &repo_link_s,
                        "--policy",
                        &policy_s,
                        "--",
                        &bundle_s
                    ],
                    &mut ctx,
                )
                .0,
                MunioExitCode::PolicyRefused
            );
        }

        // Policy document carrying forbidden `now_epoch_secs` -> ValidationError.
        let policy_with_now = format!(
            r#"{{"destination_tenant_id":"{tenant_str}","now_epoch_secs":1800000000,"pinned_roots":{{"policy-bundle":{{"root":{root1_json}}}}}}}"#
        );
        fs::write(&policy_file, policy_with_now.as_bytes())?;
        assert_eq!(
            run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &repo_s,
                    "--policy",
                    &policy_s,
                    "--",
                    &bundle_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::ValidationError
        );

        let policy_clean = format!(
            r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":{{"policy-bundle":{{"root":{root1_json}}}}}}}"#
        );
        fs::write(&policy_file, policy_clean.as_bytes())?;

        // Failing freshness_anchor read -> GeneralError.
        let mut failing_anchor = TestAnchor {
            latest: Err(crate::DynFreshnessAnchorError::new(
                FreshnessAnchorErrorKind::Uncertain,
                "unreachable",
            )),
            ack_err: true,
        };
        ctx.freshness_anchor = Some(&mut failing_anchor);
        ctx.now_epoch_secs = Some(1_800_000_000);
        assert_eq!(
            run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &repo_s,
                    "--policy",
                    &policy_s,
                    "--",
                    &bundle_s,
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::GeneralError
        );
        ctx.freshness_anchor = None;

        // Seed durable floor epoch=1 then epoch=2 via anchor-first advance, then test local_floor_policy_mismatch.
        let mut floor_store = LocalFloorStore::open(repo_dir.join("floors"))?;
        let mut seed_anchor = TestAnchor {
            latest: Ok(None),
            ack_err: false,
        };
        let mut seed_bridge = AnchorBridge(&mut seed_anchor);
        for ep in [1u64, 2u64] {
            let cp = FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: ep,
                state_digest: sha_a,
            };
            let seed_pending = PendingAdvance {
                tenant_id: tenant.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: ep,
                checkpoint_digest: sha_a,
            };
            advance_trust_floor_anchor_first(&mut floor_store, &mut seed_bridge, &seed_pending, cp)
                .map_err(|e| e.to_string())?;
        }
        let live_cp = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 2,
            state_digest: sha_a,
        };

        let policy_local_mismatch = format!(
            r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":{{"policy-bundle":{{"root":{root1_json},"local_floor_checkpoint":{{"tenant_id":"{tenant_str}","epoch":1,"state_digest":"{}"}}}}}}}}"#,
            sha_b.to_hex()
        );
        fs::write(&policy_file, policy_local_mismatch.as_bytes())?;
        assert_eq!(
            run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &repo_s,
                    "--policy",
                    &policy_s,
                    "--",
                    &bundle_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::PolicyRefused
        );

        // anchor_floor_policy_mismatch -> PolicyRefused.
        let verified_anchor_cp = AssertedAnchorCheckpoint::asserted_verified(live_cp.clone())
            .map_err(|e| e.to_string())?;
        let mut live_anchor = TestAnchor {
            latest: Ok(Some(verified_anchor_cp)),
            ack_err: true,
        };
        ctx.freshness_anchor = Some(&mut live_anchor);
        let policy_anchor_mismatch = format!(
            r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":{{"policy-bundle":{{"root":{root1_json},"anchor_floor_checkpoint":{{"tenant_id":"{tenant_str}","epoch":1,"state_digest":"{}"}}}}}}}}"#,
            sha_b.to_hex()
        );
        fs::write(&policy_file, policy_anchor_mismatch.as_bytes())?;
        assert_eq!(
            run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &repo_s,
                    "--policy",
                    &policy_s,
                    "--",
                    &bundle_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::PolicyRefused
        );
        ctx.freshness_anchor = None;
        ctx.now_epoch_secs = None;

        // 3. Direct LocalBundleImportSink unit coverage (stage rollback + commit_staged guards).
        let clock_file = verify_clock_filename(&tenant).map_err(|_| "clock filename")?;
        let mut sink = LocalBundleImportSink {
            destination_tenant_id: tenant.clone(),
            trust_root_id: None,
            role_id: None,
            staging_store: LocalStagingStore::open(repo_dir.join("staging"))?,
            floor_store: LocalFloorStore::open(repo_dir.join("floors"))?,
            freshness_anchor: None,
            persisted_crypto_profile_epochs: BTreeMap::from([(ArtifactClass::PolicyBundle, 5)]),
            expected_persisted_tuf_raw: BTreeMap::from([(ArtifactClass::PolicyBundle, None)]),
            verify_clock_file: clock_file.clone(),
            next_verify_clock_epoch: 1_800_000_000,
            floor_advanced: false,
            committed_floor_epoch: 2,
            detailed_error: None,
            detailed_exit_error: None,
        };
        let manifest = BundleManifest {
            schema_version: MNB1_SCHEMA_VERSION.to_owned(),
            bundle_format: "MNB-1".to_owned(),
            bundle_id: "b-sink".to_owned(),
            artifact_class: ArtifactClass::PolicyBundle,
            tenant_id: tenant.clone(),
            created_at_epoch_secs: 1_800_000_000,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            crypto_profile_epoch: 1,
            crypto_selection_ref: None,
            payload_class: PayloadClass::Unprotected,
            sealed_projection: None,
            entries: Vec::new(),
            critical_extensions: Vec::new(),
            extra_fields: BTreeMap::new(),
        };
        let staged_payload = StagedBundlePayload {
            manifest,
            manifest_bytes: b"{}",
            manifest_sha512: sha_a,
            pinned_root: root1.clone(),
            pinned_root_sha512: root1_sha,
            active_root: root1.clone(),
            active_root_bytes: &root1_bytes,
            active_root_sha512: root1_sha,
            trust_roots: BTreeMap::new(),
            unverified_pre_pin_roots: BTreeMap::new(),
            timestamp_bytes: b"{}",
            snapshot_bytes: b"{}",
            targets_bytes: b"{}",
            objects: BTreeMap::new(),
            signatures: BTreeMap::new(),
            archive_bytes: b"{}",
            archive_sha512: sha_a,
            provenance: TenantProvenance::Native {
                tenant_id: tenant.clone(),
            },
        };
        assert_eq!(
            sink.stage_bundle(&staged_payload).err(),
            Some("crypto_profile_epoch_rollback")
        );

        let tuf_sample = PersistedTufState {
            active_root: root1.clone(),
            active_root_sha512: root1_sha,
            last_timestamp_version: 1,
            last_timestamp_sha512: Some(sha_a),
            last_snapshot_version: 1,
            last_snapshot_sha512: Some(sha_a),
            last_targets_version: 1,
            last_targets_sha512: Some(sha_a),
            last_crypto_profile_epoch: 0,
        };
        let mk_token = |epoch: u64, digest: Sha512Digest| StagedLocalImportToken {
            artifact_class: ArtifactClass::PolicyBundle,
            tx_id: "tx-unit-1".to_owned(),
            bundle_file: "b.bin".to_owned(),
            bundle_sha512: sha_a,
            tuf_state_file: "t.json".to_owned(),
            tuf_state: tuf_sample.clone(),
            tuf_state_sha512: sha_a,
            verify_clock_file: clock_file.clone(),
            verify_clock_sha512: sha_a,
            floor_steps: vec![FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch,
                state_digest: digest,
            }],
            final_floor: FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch,
                state_digest: digest,
            },
            required_floor_advance: epoch > 2,
            final_floor_committed: false,
            committed_record_persisted: false,
        };
        assert_eq!(
            sink.commit_staged(mk_token(1, sha_a)).map_err(|(e, _)| e),
            Err("floor_epoch_regressed")
        );
        assert_eq!(
            sink.commit_staged(mk_token(2, sha_b)).map_err(|(e, _)| e),
            Err("floor_digest_conflict")
        );
        // Advancing floor without explicit --trust-root-id/--role-id fails closed with UsageError.
        assert_eq!(
            sink.commit_staged(mk_token(3, sha_b)).map_err(|(e, _)| e),
            Err("trust_root_and_role_id_required")
        );
        assert_eq!(
            sink.detailed_exit_error
                .take()
                .map(|(c, code, _)| (c, code)),
            Some((MunioExitCode::UsageError, "trust_root_and_role_id_required"))
        );
        sink.trust_root_id = Some(1);
        sink.role_id = Some(1);
        assert_eq!(
            sink.commit_staged(mk_token(3, sha_b)).map_err(|(e, _)| e),
            Err("anchor_required_for_floor_advance")
        );
        let mut err_anchor = TestAnchor {
            latest: Ok(None),
            ack_err: true,
        };
        sink.freshness_anchor = Some(&mut err_anchor);
        let failed = sink.commit_staged(mk_token(3, sha_b));
        assert!(matches!(
            failed,
            Err(("anchor_first_floor_advance_failed", _))
        ));
        if let Err((_, tok)) = failed {
            sink.abort_staged(tok);
        }
        // Concurrent modification of tuf_state_file before commit fails closed with Conflict.
        sink.staging_store.write_atomic("t.json", b"concurrent")?;
        assert_eq!(
            sink.commit_staged(mk_token(2, sha_a)).map_err(|(e, _)| e),
            Err("tuf_state_concurrent_modification")
        );
        assert_eq!(
            sink.detailed_error.as_ref().map(AppError::exit_code),
            Some(MunioExitCode::Conflict)
        );

        // 4. envelope-seal & envelope-open provider guard branches + --out output file write.
        let aead = DummyAead;
        let x25519 = DummyKem {
            alg: "x25519",
            ct_len: X25519_CIPHERTEXT_LEN,
            ss_len: X25519_SHARED_SECRET_LEN,
        };
        let mlkem = DummyKem {
            alg: "ml-kem-768",
            ct_len: ML_KEM_768_CIPHERTEXT_LEN,
            ss_len: ML_KEM_768_SHARED_SECRET_LEN,
        };
        let kems: [&dyn munio_custody::mne::KemComponent; 2] = [&x25519, &mlkem];
        let x_pk = encode_standard(&[0x11u8; X25519_PUBLIC_KEY_LEN]);
        let m_pk = encode_standard(&[0x22u8; ML_KEM_768_ENCAPSULATION_KEY_LEN]);
        let x_sk = encode_standard(&[0x33u8; 32]);
        let m_sk = encode_standard(&[0x44u8; 32]);

        // aead=Some, kem=[] -> PolicyRefused on seal.
        ctx.aead_cipher = Some(&aead);
        let seal_req = format!(
            r#"{{"sender_id":"s","receiver_id":"r","chunk_size":1024,"origin":{{"kind":"clear-u64","value":9}},"recipient_keys":[{{"algorithm":"x25519","public_key_b64":"{x_pk}"}},{{"algorithm":"ml-kem-768","public_key_b64":"{m_pk}"}}]}}"#
        );
        fs::write(&req_file, seal_req.as_bytes())?;
        assert_eq!(
            run_bundle_args(
                &["envelope-seal", "--request", &req_s, "--out", &out_s],
                &mut ctx
            )
            .0,
            MunioExitCode::PolicyRefused
        );

        // Seal a genuine envelope with both KEMs + AEAD.
        ctx.kem_providers = &kems;
        assert_eq!(
            run_bundle_args(
                &["envelope-seal", "--request", &req_s, "--out", &out_s],
                &mut ctx
            )
            .0,
            MunioExitCode::Ok
        );

        let open_req = format!(
            r#"{{"expected_sender_id":"s","expected_receiver_id":"r","recipient_public_keys":[{{"algorithm":"x25519","public_key_b64":"{x_pk}"}},{{"algorithm":"ml-kem-768","public_key_b64":"{m_pk}"}}],"recipient_secret_keys":[{{"algorithm":"x25519","secret_key_b64":"{x_sk}"}},{{"algorithm":"ml-kem-768","secret_key_b64":"{m_sk}"}}]}}"#
        );
        fs::write(&req_file, open_req.as_bytes())?;
        let plain_out = dir.join("opened.bin");
        let plain_out_s = plain_out.to_string_lossy().into_owned();
        // Open with --out succeeds and writes plaintext atomically.
        assert_eq!(
            run_bundle_args(
                &[
                    "envelope-open",
                    "--request",
                    &req_s,
                    "--out",
                    &plain_out_s,
                    "--",
                    &out_s
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::Ok
        );
        assert!(plain_out.exists());

        // aead=Some, kem=[] -> PolicyRefused on open.
        ctx.kem_providers = &[];
        assert_eq!(
            run_bundle_args(
                &["envelope-open", "--request", &req_s, "--", &out_s],
                &mut ctx
            )
            .0,
            MunioExitCode::PolicyRefused
        );
        // aead=None -> PolicyRefused on open.
        ctx.aead_cipher = None;
        assert_eq!(
            run_bundle_args(
                &["envelope-open", "--request", &req_s, "--", &out_s],
                &mut ctx
            )
            .0,
            MunioExitCode::PolicyRefused
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn write_output_atomic_export_reexport_and_envelope_open_error_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        use munio_custody::mne::{
            ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_ENCAPSULATION_KEY_LEN,
            ML_KEM_768_SHARED_SECRET_LEN, X25519_CIPHERTEXT_LEN, X25519_PUBLIC_KEY_LEN,
            X25519_SHARED_SECRET_LEN,
        };

        let dir = mk_tmp_dir("atomic-export-open-errs")?;
        let mut ctx = SelfExecutionContext::default();

        // 1. write_output_file_atomic error branches.
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        {
            let mut io = CliIo {
                stdin: &mut stdin,
                stdout: &mut out_buf,
                stderr: &mut err_buf,
            };
            assert_eq!(
                write_output_file_atomic(Path::new("/"), b"x", &mut io),
                Err(MunioExitCode::ValidationError)
            );
            assert_eq!(
                write_output_file_atomic(&dir, b"x", &mut io),
                Err(MunioExitCode::ValidationError)
            );
            let missing_parent = dir.join("no-such-dir").join("out.bin");
            assert_eq!(
                write_output_file_atomic(&missing_parent, b"x", &mut io),
                Err(MunioExitCode::GeneralError)
            );
            #[cfg(unix)]
            {
                let target_file = dir.join("real.bin");
                fs::write(&target_file, b"r")?;
                let link = dir.join("out-link.bin");
                std::os::unix::fs::symlink(&target_file, &link)?;
                assert_eq!(
                    write_output_file_atomic(&link, b"x", &mut io),
                    Err(MunioExitCode::PolicyRefused)
                );
            }
        }

        // 2. bundle export request validation & missing-provider errors.
        let req_path = dir.join("export-req.json");
        let req_s = req_path.to_string_lossy().into_owned();
        let out_path = dir.join("export-out.mnb1");
        let out_s = out_path.to_string_lossy().into_owned();
        let root1 = make_test_root(1, ArtifactClass::PolicyBundle);
        let root1_bytes = root1.to_mcj1_bytes().map_err(|e| e.to_string())?;
        let root1_json = std::str::from_utf8(&root1_bytes)?;
        let tenant_str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";

        let write_and_export = |body: &str, ctx: &mut SelfExecutionContext<'_>| -> MunioExitCode {
            if fs::write(&req_path, body.as_bytes()).is_err() {
                return MunioExitCode::GeneralError;
            }
            run_bundle_args(&["export", "--request", &req_s, "--out", &out_s], ctx).0
        };

        // Unknown crypto_profile.
        let bad_prof = format!(
            r#"{{"bundle_id":"b-err","artifact_class":"policy-bundle","storage_posture":"ephemeral-transit","tenant_id":"{tenant_str}","created_at_epoch_secs":1,"crypto_profile":"nope","root_chain":[],"timestamp_version":1,"timestamp_expires_at_epoch_secs":2,"snapshot_version":1,"snapshot_expires_at_epoch_secs":2,"targets_version":1,"targets_expires_at_epoch_secs":2,"objects":[],"role_signers":[]}}"#
        );
        assert_eq!(
            write_and_export(&bad_prof, &mut ctx),
            MunioExitCode::ValidationError
        );

        // Non-array root_chain.
        let bad_rc_type = format!(
            r#"{{"bundle_id":"b-err","artifact_class":"policy-bundle","storage_posture":"ephemeral-transit","tenant_id":"{tenant_str}","created_at_epoch_secs":1,"crypto_profile":"hybrid-defense-in-depth","root_chain":{{}},"timestamp_version":1,"timestamp_expires_at_epoch_secs":2,"snapshot_version":1,"snapshot_expires_at_epoch_secs":2,"targets_version":1,"targets_expires_at_epoch_secs":2,"objects":[],"role_signers":[]}}"#
        );
        assert_eq!(
            write_and_export(&bad_rc_type, &mut ctx),
            MunioExitCode::ValidationError
        );

        // Empty root_chain.
        let empty_rc = format!(
            r#"{{"bundle_id":"b-err","artifact_class":"policy-bundle","storage_posture":"ephemeral-transit","tenant_id":"{tenant_str}","created_at_epoch_secs":1,"crypto_profile":"hybrid-defense-in-depth","root_chain":[],"timestamp_version":1,"timestamp_expires_at_epoch_secs":2,"snapshot_version":1,"snapshot_expires_at_epoch_secs":2,"targets_version":1,"targets_expires_at_epoch_secs":2,"objects":[],"role_signers":[]}}"#
        );
        assert_eq!(
            write_and_export(&empty_rc, &mut ctx),
            MunioExitCode::ValidationError
        );

        // Non-array objects.
        let bad_objs_type = format!(
            r#"{{"bundle_id":"b-err","artifact_class":"policy-bundle","storage_posture":"ephemeral-transit","tenant_id":"{tenant_str}","created_at_epoch_secs":1,"crypto_profile":"hybrid-defense-in-depth","root_chain":[{root1_json}],"timestamp_version":1,"timestamp_expires_at_epoch_secs":2,"snapshot_version":1,"snapshot_expires_at_epoch_secs":2,"targets_version":1,"targets_expires_at_epoch_secs":2,"objects":{{}},"role_signers":[]}}"#
        );
        assert_eq!(
            write_and_export(&bad_objs_type, &mut ctx),
            MunioExitCode::ValidationError
        );

        // Non-object element in objects.
        let bad_obj_elem = format!(
            r#"{{"bundle_id":"b-err","artifact_class":"policy-bundle","storage_posture":"ephemeral-transit","tenant_id":"{tenant_str}","created_at_epoch_secs":1,"crypto_profile":"hybrid-defense-in-depth","root_chain":[{root1_json}],"timestamp_version":1,"timestamp_expires_at_epoch_secs":2,"snapshot_version":1,"snapshot_expires_at_epoch_secs":2,"targets_version":1,"targets_expires_at_epoch_secs":2,"objects":[1],"role_signers":[]}}"#
        );
        assert_eq!(
            write_and_export(&bad_obj_elem, &mut ctx),
            MunioExitCode::ValidationError
        );

        // Unsupported digest algorithm in objects[0].
        let bad_obj_alg = format!(
            r#"{{"bundle_id":"b-err","artifact_class":"policy-bundle","storage_posture":"ephemeral-transit","tenant_id":"{tenant_str}","created_at_epoch_secs":1,"crypto_profile":"hybrid-defense-in-depth","root_chain":[{root1_json}],"timestamp_version":1,"timestamp_expires_at_epoch_secs":2,"snapshot_version":1,"snapshot_expires_at_epoch_secs":2,"targets_version":1,"targets_expires_at_epoch_secs":2,"objects":[{{"algorithm":"md5","origin":{{"kind":"clear-u64","value":1}}}}],"role_signers":[]}}"#
        );
        assert_eq!(
            write_and_export(&bad_obj_alg, &mut ctx),
            MunioExitCode::ValidationError
        );

        // Valid export request without signature signer/verifier -> PolicyRefused.
        let no_signer_req = format!(
            r#"{{"bundle_id":"b-err","artifact_class":"policy-bundle","storage_posture":"ephemeral-transit","tenant_id":"{tenant_str}","created_at_epoch_secs":1,"crypto_profile":"hybrid-defense-in-depth","root_chain":[{root1_json}],"timestamp_version":1,"timestamp_expires_at_epoch_secs":2,"snapshot_version":1,"snapshot_expires_at_epoch_secs":2,"targets_version":1,"targets_expires_at_epoch_secs":2,"objects":[{{"algorithm":"sha256","origin":{{"kind":"clear-u64","value":1}}}}],"role_signers":[]}}"#
        );
        assert_eq!(
            write_and_export(&no_signer_req, &mut ctx),
            MunioExitCode::PolicyRefused
        );

        // 3. bundle reexport error branches (invalid bundle-id, staging not dir / symlink).
        let re_repo = dir.join("reexport-repo");
        fs::create_dir_all(&re_repo)?;
        let re_repo_s = re_repo.to_string_lossy().into_owned();
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &re_repo_s,
                    "--bundle-id",
                    "bad id",
                    "--out",
                    &out_s,
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::ValidationError
        );
        // staging path is a regular file -> ValidationError.
        let staging_path = re_repo.join("staging");
        fs::write(&staging_path, b"file")?;
        assert_eq!(
            run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &re_repo_s,
                    "--bundle-id",
                    "b-1",
                    "--out",
                    &out_s,
                ],
                &mut ctx,
            )
            .0,
            MunioExitCode::ValidationError
        );
        fs::remove_file(&staging_path)?;
        #[cfg(unix)]
        {
            let real_dir = dir.join("real-staging");
            fs::create_dir_all(&real_dir)?;
            std::os::unix::fs::symlink(&real_dir, &staging_path)?;
            assert_eq!(
                run_bundle_args(
                    &[
                        "export",
                        "--from-store",
                        &re_repo_s,
                        "--bundle-id",
                        "b-1",
                        "--out",
                        &out_s,
                    ],
                    &mut ctx,
                )
                .0,
                MunioExitCode::PolicyRefused
            );
            fs::remove_file(&staging_path)?;
        }

        // 4. envelope-open CLI option & header-prefix errors.
        assert_eq!(
            run_bundle_args(&["envelope-open", "--bad-opt"], &mut ctx).0,
            MunioExitCode::UsageError
        );
        assert_eq!(
            run_bundle_args(&["envelope-open", "--request", &req_s, "a", "b"], &mut ctx).0,
            MunioExitCode::UsageError
        );
        assert_eq!(
            run_bundle_args(&["envelope-open", "--request", "-", "-"], &mut ctx).0,
            MunioExitCode::UsageError
        );
        assert_eq!(
            run_bundle_args(&["envelope-open"], &mut ctx).0,
            MunioExitCode::UsageError
        );

        let x_pk = encode_standard(&[0x11u8; X25519_PUBLIC_KEY_LEN]);
        let m_pk = encode_standard(&[0x22u8; ML_KEM_768_ENCAPSULATION_KEY_LEN]);
        let x_sk = encode_standard(&[0x33u8; 32]);
        let m_sk = encode_standard(&[0x44u8; 32]);
        let open_req = format!(
            r#"{{"expected_sender_id":"s","expected_receiver_id":"r","recipient_public_keys":[{{"algorithm":"x25519","public_key_b64":"{x_pk}"}},{{"algorithm":"ml-kem-768","public_key_b64":"{m_pk}"}}],"recipient_secret_keys":[{{"algorithm":"x25519","secret_key_b64":"{x_sk}"}},{{"algorithm":"ml-kem-768","secret_key_b64":"{m_sk}"}}]}}"#
        );
        fs::write(&req_path, open_req.as_bytes())?;
        // Invalid envelope bytes -> ValidationError.
        let bad_env = dir.join("bad.env");
        let bad_env_s = bad_env.to_string_lossy().into_owned();
        fs::write(&bad_env, b"not-an-envelope")?;
        assert_eq!(
            run_bundle_args(
                &["envelope-open", "--request", &req_s, "--", &bad_env_s],
                &mut ctx
            )
            .0,
            MunioExitCode::ValidationError
        );
        // Valid canonical envelope missing UNPROTECTED_ENVELOPE_HEADER_PREFIX -> PolicyRefused.
        let aead = DummyAead;
        let x25519 = DummyKem {
            alg: "x25519",
            ct_len: X25519_CIPHERTEXT_LEN,
            ss_len: X25519_SHARED_SECRET_LEN,
        };
        let mlkem = DummyKem {
            alg: "ml-kem-768",
            ct_len: ML_KEM_768_CIPHERTEXT_LEN,
            ss_len: ML_KEM_768_SHARED_SECRET_LEN,
        };
        let kems: [&dyn munio_custody::mne::KemComponent; 2] = [&x25519, &mlkem];
        ctx.aead_cipher = Some(&aead);
        ctx.kem_providers = &kems;
        let seal_req = format!(
            r#"{{"sender_id":"s","receiver_id":"r","chunk_size":1024,"origin":{{"kind":"clear-u64","value":9}},"recipient_keys":[{{"algorithm":"x25519","public_key_b64":"{x_pk}"}},{{"algorithm":"ml-kem-768","public_key_b64":"{m_pk}"}}]}}"#
        );
        let seal_req_path = dir.join("seal-req.json");
        let seal_req_s = seal_req_path.to_string_lossy().into_owned();
        fs::write(&seal_req_path, seal_req.as_bytes())?;
        assert_eq!(
            run_bundle_args(
                &[
                    "envelope-seal",
                    "--request",
                    &seal_req_s,
                    "--out",
                    &bad_env_s
                ],
                &mut ctx
            )
            .0,
            MunioExitCode::Ok
        );
        let sealed_raw = fs::read(&bad_env)?;
        let mut wrong_hdr_env = EncryptedEnvelope::decode_canonical_bytes(&sealed_raw)?;
        wrong_hdr_env.public_header = b"wrong-header-prefix".to_vec();
        let wrong_hdr_bytes = wrong_hdr_env.encode_canonical_bytes()?;
        fs::write(&bad_env, &wrong_hdr_bytes)?;
        let (code, _, stderr) = run_bundle_args(
            &["envelope-open", "--request", &req_s, "--", &bad_env_s],
            &mut ctx,
        );
        assert_eq!(code, MunioExitCode::PolicyRefused);
        assert!(stderr.contains("envelope_class_header_invalid"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn bundle_helpers_and_option_boundaries_are_enforced() -> Result<(), Box<dyn std::error::Error>>
    {
        // output_parent_dir, is_temp_collision_error, and is_disallowed_output_target predicates.
        assert_eq!(output_parent_dir(Path::new("out.bin")), Path::new("."));
        assert_eq!(
            output_parent_dir(Path::new("dir/out.bin")),
            Path::new("dir")
        );
        assert_eq!(output_parent_dir(Path::new("/")), Path::new("."));

        assert!(is_temp_collision_error(ErrorKind::AlreadyExists));
        assert!(!is_temp_collision_error(ErrorKind::PermissionDenied));
        assert!(!is_temp_collision_error(ErrorKind::NotFound));

        assert!(is_disallowed_output_target(true, false));
        assert!(is_disallowed_output_target(true, true));
        assert!(is_disallowed_output_target(false, false));
        assert!(!is_disallowed_output_target(false, true));

        // push_or_replace_floor_step replaces same epoch and appends strictly newer epochs.
        let tenant = TenantId::parse("0194f1e2-0000-7000-8000-000000000001")?;
        let d1 = try_sha512(b"floor-checkpoint-alpha")?;
        let d2 = try_sha512(b"floor-checkpoint-beta")?;
        let d3 = try_sha512(b"floor-checkpoint-gamma")?;
        let mut checkpoints = Vec::new();
        push_or_replace_floor_step(
            &mut checkpoints,
            FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: 1,
                state_digest: d1,
            },
        );
        assert_eq!(checkpoints.len(), 1);
        assert_eq!(checkpoints[0].state_digest, d1);
        push_or_replace_floor_step(
            &mut checkpoints,
            FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: 1,
                state_digest: d2,
            },
        );
        assert_eq!(checkpoints.len(), 1);
        assert_eq!(checkpoints[0].state_digest, d2);
        push_or_replace_floor_step(
            &mut checkpoints,
            FloorCheckpoint {
                tenant_id: tenant,
                epoch: 2,
                state_digest: d3,
            },
        );
        assert_eq!(checkpoints.len(), 2);
        assert_eq!(checkpoints[0].epoch, 1);
        assert_eq!(checkpoints[1].epoch, 2);
        assert_eq!(checkpoints[1].state_digest, d3);

        // take_u64_map and take_str_map enforce exact MAX_COMMITTED_MAP_ENTRIES boundary.
        let exact_count = u32::try_from(MAX_COMMITTED_MAP_ENTRIES)?.to_be_bytes();
        let over_count = u32::try_from(MAX_COMMITTED_MAP_ENTRIES + 1)?.to_be_bytes();
        let mut exact_u64_cur = exact_count.as_slice();
        assert_eq!(
            take_u64_map(&mut exact_u64_cur),
            Err("truncated committed bundle frame")
        );
        let mut over_u64_cur = over_count.as_slice();
        assert_eq!(
            take_u64_map(&mut over_u64_cur),
            Err("committed bundle map exceeds maximum entry limit")
        );
        let mut exact_str_cur = exact_count.as_slice();
        assert_eq!(
            take_str_map(&mut exact_str_cur),
            Err("truncated committed bundle frame")
        );
        let mut over_str_cur = over_count.as_slice();
        assert_eq!(
            take_str_map(&mut over_str_cur),
            Err("committed bundle map exceeds maximum entry limit")
        );

        // u64_to_mcj1_int exact MCJ1_MAX_SAFE_INT boundary.
        let max_safe = u64::try_from(MCJ1_MAX_SAFE_INT)?;
        assert_eq!(
            u64_to_mcj1_int(max_safe),
            Ok(JsonValue::Int(MCJ1_MAX_SAFE_INT))
        );
        assert_eq!(
            u64_to_mcj1_int(max_safe + 1),
            Err("integer exceeds MCJ-1 safe integer range")
        );

        // set_unique_u64_flag hint message differs between min_val == 0 and min_val >= 1.
        let mut stdin = std::io::Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let mut slot = None;
        assert_eq!(
            set_unique_u64_flag(&mut slot, "--now-epoch-secs", "bad", 0, &mut io),
            Err(MunioExitCode::UsageError)
        );
        assert!(String::from_utf8_lossy(&stderr).contains("expected unsigned integer"));
        stderr.clear();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        assert_eq!(
            set_unique_u64_flag(&mut slot, "--trust-root-id", "0", 1, &mut io),
            Err(MunioExitCode::UsageError)
        );
        assert!(String::from_utf8_lossy(&stderr).contains("expected integer >= 1"));
        stderr.clear();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        assert_eq!(
            set_unique_u64_flag(&mut slot, "--role-id", "1", 2, &mut io),
            Err(MunioExitCode::UsageError)
        );
        assert!(String::from_utf8_lossy(&stderr).contains("expected integer >= 2"));

        // Export mutual-exclusion and missing --from-store checks.
        let mut ctx = SelfExecutionContext::default();
        for conflicting in [
            &[
                "export",
                "--request",
                "req.json",
                "--from-store",
                "repo",
                "--out",
                "out.mnb",
            ][..],
            &[
                "export",
                "--request",
                "req.json",
                "--bundle-id",
                "b-1",
                "--out",
                "out.mnb",
            ][..],
            &[
                "export",
                "--request",
                "req.json",
                "--compare-original",
                "orig.mnb",
                "--out",
                "out.mnb",
            ][..],
        ] {
            let (code, _, err) = run_bundle_args(conflicting, &mut ctx);
            assert_eq!(code, MunioExitCode::UsageError);
            assert!(err.contains("--request cannot be combined"));
        }
        for orphan_flag in [
            &["export", "--bundle-id", "b-1", "--out", "out.mnb"][..],
            &[
                "export",
                "--compare-original",
                "orig.mnb",
                "--out",
                "out.mnb",
            ][..],
        ] {
            let (code, _, err) = run_bundle_args(orphan_flag, &mut ctx);
            assert_eq!(code, MunioExitCode::UsageError);
            assert!(err.contains("require --from-store"));
        }

        // Verify option parsing: --offline-eval-time (separate & inline), -- end-of-options,
        // single '-' stdin allowed, both '-' refused, legacy --now-epoch-secs rejected.
        for valid_verify in [
            &[
                "verify",
                "--policy",
                "p.json",
                "--offline-eval-time",
                "123",
                "b.mnb",
            ][..],
            &[
                "verify",
                "--policy=p.json",
                "--offline-eval-time=123",
                "b.mnb",
            ][..],
            &[
                "verify",
                "--policy",
                "p.json",
                "--",
                "--offline-eval-time=123",
            ][..],
            &["verify", "--policy", "p.json", "-"][..],
            &["verify", "--policy", "-", "b.mnb"][..],
        ] {
            let (code, _, err) = run_bundle_args(valid_verify, &mut ctx);
            assert_eq!(
                code,
                MunioExitCode::PolicyRefused,
                "args={valid_verify:?} err={err}"
            );
            assert!(err.contains("signature_verification_unavailable"));
        }
        let (code, _, err) = run_bundle_args(&["verify", "--policy", "-", "-"], &mut ctx);
        assert_eq!(code, MunioExitCode::UsageError);
        assert!(err.contains("cannot both read from stdin"));

        // Import option parsing: --trust-root-id, --role-id, and stdin mutual exclusion.
        for valid_import in [
            &[
                "import",
                "--repo-dir",
                "repo",
                "--policy",
                "p.json",
                "--trust-root-id",
                "7",
                "--role-id",
                "9",
                "b.mnb",
            ][..],
            &["import", "--repo-dir", "repo", "--policy", "-", "b.mnb"][..],
            &["import", "--repo-dir", "repo", "--policy", "p.json", "-"][..],
        ] {
            let (code, _, err) = run_bundle_args(valid_import, &mut ctx);
            assert_eq!(
                code,
                MunioExitCode::PolicyRefused,
                "args={valid_import:?} err={err}"
            );
            assert!(err.contains("signature_verification_unavailable"));
        }
        let (code, _, err) = run_bundle_args(
            &["import", "--repo-dir", "repo", "--policy", "-", "-"],
            &mut ctx,
        );
        assert_eq!(code, MunioExitCode::UsageError);
        assert!(err.contains("cannot both read from stdin"));

        Ok(())
    }

    #[test]
    fn import_tx_record_verify_clock_and_crash_recovery_matrix()
    -> Result<(), Box<dyn std::error::Error>> {
        use munio_contracts::ports::AssertedAnchorCheckpoint;
        use munio_crypto::digest::try_sha512_parts;
        use munio_custody::sign::{CustodySignError, SignatureSigner};

        struct LocalDetSig;
        impl LocalDetSig {
            fn pk(alg: &str, sk: &[u8]) -> Vec<u8> {
                try_sha512_parts(&[b"unit-pk\0", alg.as_bytes(), b"\0", sk])
                    .map_or_else(|_| Vec::new(), |d| d.as_bytes().to_vec())
            }
            fn sig(alg: &str, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>) -> Vec<u8> {
                try_sha512_parts(&[
                    b"unit-sig\0",
                    alg.as_bytes(),
                    b"\0",
                    pk,
                    b"\0",
                    ctx.unwrap_or(b""),
                    b"\0",
                    msg,
                ])
                .map_or_else(|_| Vec::new(), |d| d.as_bytes().to_vec())
            }
        }
        impl SignatureSigner for LocalDetSig {
            fn sign_component(
                &self,
                alg: &str,
                sk: &[u8],
                msg: &[u8],
                ctx: Option<&[u8]>,
            ) -> Result<Vec<u8>, CustodySignError> {
                let pk = Self::pk(alg, sk);
                Ok(Self::sig(alg, &pk, msg, ctx))
            }
        }
        impl munio_crypto::roles::SignatureVerifier for LocalDetSig {
            fn verify_component(
                &self,
                alg: &str,
                pk: &[u8],
                msg: &[u8],
                ctx: Option<&[u8]>,
                sig: &[u8],
            ) -> bool {
                Self::sig(alg, pk, msg, ctx) == sig
            }
        }

        #[derive(Default)]
        struct LocalAnchor {
            floors: BTreeMap<TenantId, FloorCheckpoint>,
        }
        impl crate::DynFreshnessAnchor for LocalAnchor {
            fn latest_anchor(
                &self,
                tenant_id: &TenantId,
            ) -> Result<Option<AssertedAnchorCheckpoint>, crate::DynFreshnessAnchorError>
            {
                self.floors
                    .get(tenant_id)
                    .cloned()
                    .map(|cp| {
                        AssertedAnchorCheckpoint::asserted_verified(cp).map_err(|_| {
                            crate::DynFreshnessAnchorError::new(
                                munio_contracts::ports::FreshnessAnchorErrorKind::ConfirmedRefusal,
                                "bad cp",
                            )
                        })
                    })
                    .transpose()
            }
            fn acknowledge_pending(
                &mut self,
                pending: &PendingAdvance,
            ) -> Result<munio_contracts::ports::AnchorAckState, crate::DynFreshnessAnchorError>
            {
                let cp = FloorCheckpoint {
                    tenant_id: pending.tenant_id.clone(),
                    epoch: pending.sequence,
                    state_digest: pending.checkpoint_digest,
                };
                self.floors.insert(pending.tenant_id.clone(), cp);
                Ok(munio_contracts::ports::AnchorAckState::asserted_verified(
                    munio_contracts::ports::AnchorAckRecord::asserted_verified(
                        pending.tenant_id.clone(),
                        pending.trust_root_id,
                        pending.role_id,
                        pending.sequence,
                        pending.checkpoint_digest,
                    ),
                ))
            }
        }

        let dir = mk_tmp_dir("tx-recovery")?;
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };

        // verify-clock encode/decode round-trip and validation errors.
        let clk_bytes = encode_verify_clock_record(1_800_000_000)?;
        assert_eq!(
            decode_verify_clock_record(&clk_bytes, &mut io),
            Ok(1_800_000_000)
        );
        assert_eq!(
            decode_verify_clock_record(br#"{"schema_version":2,"min_epoch_secs":1}"#, &mut io),
            Err(MunioExitCode::ValidationError)
        );

        // import-tx record encode/decode round-trip and error cases.
        let tenant_str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        let tenant = TenantId::parse(tenant_str)?;
        let sha_a = Sha512Digest::from_bytes([0xAA; 64]);
        assert_eq!(
            decode_import_tx_record(&encode_import_tx_idle(), &mut io),
            Ok(ImportTxRecord::Idle)
        );
        let sample_tx = ActiveImportTx {
            state: ActiveImportTxState::Prepared,
            tx_id: "tx-1".to_owned(),
            tenant_id: tenant.clone(),
            bundle_file: "b.mncb".to_owned(),
            bundle_sha512: sha_a,
            tuf_state_file: "t.json".to_owned(),
            tuf_state_sha512: sha_a,
            verify_clock_file: "c.json".to_owned(),
            verify_clock_sha512: sha_a,
            final_floor_epoch: 1,
            final_floor_digest: sha_a,
            required_floor_advance: true,
        };
        let encoded_tx = encode_active_import_tx(&sample_tx)?;
        assert_eq!(
            decode_import_tx_record(&encoded_tx, &mut io),
            Ok(ImportTxRecord::Active(Box::new(sample_tx.clone())))
        );
        assert_eq!(
            decode_import_tx_record(br#"{"schema_version":9,"state":"idle"}"#, &mut io),
            Err(MunioExitCode::ValidationError)
        );
        let bad_state = format!(
            r#"{{"schema_version":1,"state":"bogus","tx_id":"t","tenant_id":"{tenant_str}","bundle_file":"b","bundle_sha512":"{h}","tuf_state_file":"t","tuf_state_sha512":"{h}","verify_clock_file":"c","verify_clock_sha512":"{h}","final_floor_epoch":1,"final_floor_digest":"{h}","required_floor_advance":true}}"#,
            h = sha_a.to_hex()
        );
        assert_eq!(
            decode_import_tx_record(bad_state.as_bytes(), &mut io),
            Err(MunioExitCode::ValidationError)
        );

        // Build real signed root v1 -> v2 -> v3 bundles for deterministic fault-point tests.
        let mk_signed_root = |ver: u64, suffix: &str| -> (TufRootMetadata, Vec<RoleSigningKey>) {
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let mut keys = BTreeMap::new();
            let mut roles = BTreeMap::new();
            let mut signers = Vec::new();
            for role in BundleRole::ALL {
                let key_id = format!("k-{}-{suffix}", role.as_str());
                let mut trusted = Vec::new();
                let mut signing = Vec::new();
                for (i, &alg) in suite.component_algorithms().iter().enumerate() {
                    let cid = format!("{key_id}-c{i}");
                    let sk = format!("{}-{}-{}-{suffix}", role.as_str(), alg, i).into_bytes();
                    let pk = LocalDetSig::pk(alg, &sk);
                    trusted.push(TrustedComponentKey {
                        algorithm: alg.to_owned(),
                        key_id: cid.clone(),
                        public_key: pk,
                    });
                    signing.push(SigningComponentKey {
                        algorithm: alg.to_owned(),
                        key_id: cid,
                        secret_key: SecretVec::new(sk),
                    });
                }
                keys.insert(
                    key_id.clone(),
                    TufKeySpec {
                        suite,
                        components: trusted,
                    },
                );
                roles.insert(
                    role,
                    TufRoleSpec {
                        key_ids: vec![key_id.clone()],
                        threshold: 1,
                    },
                );
                signers.push(RoleSigningKey {
                    role,
                    key_id,
                    suite,
                    signing_keys: signing,
                    exception_ref: None,
                    assurance_label: None,
                });
            }
            let root = TufRootMetadata {
                schema_version: MNB1_SCHEMA_VERSION.to_owned(),
                version: ver,
                artifact_class: ArtifactClass::PolicyBundle,
                expires_at_epoch_secs: 2_000_000_000,
                trust_floor_epoch: ver,
                revocation_epoch: 0,
                keys,
                roles,
                critical_extensions: Vec::new(),
            };
            (root, signers)
        };

        let (r1, s1) = mk_signed_root(1, "r1");
        let (r2, s2) = mk_signed_root(2, "r2");
        let r1_bytes = r1.to_mcj1_bytes()?;
        let r1_sha = try_sha512(&r1_bytes)?;
        let r2_bytes = r2.to_mcj1_bytes()?;
        let r2_sha = try_sha512(&r2_bytes)?;

        let sig = LocalDetSig;
        let bundle_12_archive = {
            let mut combined = s2;
            combined.extend(s1.into_iter().filter(|k| k.role == BundleRole::Root));
            let req = UnprotectedExportRequest {
                bundle_id: "bundle-tx-rot".to_owned(),
                artifact_class: ArtifactClass::PolicyBundle,
                storage_posture: BundleStoragePosture::EphemeralTransit,
                tenant_id: tenant.clone(),
                created_at_epoch_secs: 1_750_000_000,
                crypto_profile: CryptoProfile::HybridDefenseInDepth,
                crypto_profile_epoch: 0,
                crypto_selection_ref: None,
                root_chain: vec![r1.clone(), r2.clone()],
                timestamp_version: 2,
                timestamp_expires_at_epoch_secs: 2_000_000_000,
                snapshot_version: 2,
                snapshot_expires_at_epoch_secs: 2_000_000_000,
                targets_version: 2,
                targets_expires_at_epoch_secs: 2_000_000_000,
                objects: Vec::new(),
                limits: BundleLimits::default(),
                role_signers: &combined,
                signer: &sig,
                verifier: &sig,
            };
            export_mnb1_bundle(&req)
                .map_err(|e| e.to_string())?
                .archive_bytes
        };
        let bundle_path = dir.join("rot12.mnb1");
        fs::write(&bundle_path, &bundle_12_archive)?;
        let bundle_s = bundle_path.to_string_lossy().into_owned();

        let policy_path = dir.join("policy.json");
        let policy_json = format!(
            r#"{{"destination_tenant_id":"{tenant_str}","pinned_roots":{{"policy-bundle":{{"root":{},"root_sha512":"{}"}}}}}}"#,
            std::str::from_utf8(&r1_bytes)?,
            r1_sha.to_hex()
        );
        fs::write(&policy_path, policy_json.as_bytes())?;
        let policy_s = policy_path.to_string_lossy().into_owned();

        // 1. Fault at Stage & Fsync: leaves zero floor advance and zero committed artifacts.
        for (tag, fault) in [
            ("fault-stage", ImportFaultPoint::Stage),
            ("fault-fsync", ImportFaultPoint::Fsync),
        ] {
            let repo = dir.join(tag);
            let repo_s = repo.to_string_lossy().into_owned();
            let mut anchor = LocalAnchor::default();
            let mut ctx = SelfExecutionContext {
                signature_verifier: Some(&sig),
                freshness_anchor: Some(&mut anchor),
                now_epoch_secs: Some(1_800_000_000),
                ..SelfExecutionContext::default()
            };
            set_test_import_fault(Some(fault));
            let (code, _, _) = run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &repo_s,
                    "--policy",
                    &policy_s,
                    "--trust-root-id",
                    "1",
                    "--role-id",
                    "1",
                    &bundle_s,
                ],
                &mut ctx,
            );
            set_test_import_fault(None);
            assert_ne!(code, MunioExitCode::Ok, "tag={tag}");
            let floor = LocalFloorStore::open(repo.join("floors"))?.current_floor(&tenant)?;
            assert_eq!(floor, None, "tag={tag}");
            // Clean retry succeeds!
            let (code, _, err) = run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &repo_s,
                    "--policy",
                    &policy_s,
                    "--trust-root-id",
                    "1",
                    "--role-id",
                    "1",
                    &bundle_s,
                ],
                &mut ctx,
            );
            assert_eq!(code, MunioExitCode::Ok, "retry {tag}: {err}");
        }

        // 2. Fault after the first intermediate floor advance (epoch 1 committed, epoch 2 not yet):
        // floor stays at epoch 1 (no rollback), staging cleaned up, retry finishes epoch 2.
        {
            let repo = dir.join("fault-mid-floor");
            let repo_s = repo.to_string_lossy().into_owned();
            let mut anchor = LocalAnchor::default();
            let mut ctx = SelfExecutionContext {
                signature_verifier: Some(&sig),
                freshness_anchor: Some(&mut anchor),
                now_epoch_secs: Some(1_800_000_000),
                ..SelfExecutionContext::default()
            };
            set_test_import_fault(Some(ImportFaultPoint::AfterFloorAdvance(0)));
            let (code, _, _) = run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &repo_s,
                    "--policy",
                    &policy_s,
                    "--trust-root-id",
                    "1",
                    "--role-id",
                    "1",
                    &bundle_s,
                ],
                &mut ctx,
            );
            set_test_import_fault(None);
            assert_ne!(code, MunioExitCode::Ok);
            let floor = LocalFloorStore::open(repo.join("floors"))?.current_floor(&tenant)?;
            assert_eq!(floor.as_ref().map(|c| c.epoch), Some(1));
            assert_eq!(floor.as_ref().map(|c| c.state_digest), Some(r1_sha));
            let (code, _, err) = run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &repo_s,
                    "--policy",
                    &policy_s,
                    "--trust-root-id",
                    "1",
                    "--role-id",
                    "1",
                    &bundle_s,
                ],
                &mut ctx,
            );
            assert_eq!(code, MunioExitCode::Ok, "mid-floor retry: {err}");
            let floor2 = LocalFloorStore::open(repo.join("floors"))?.current_floor(&tenant)?;
            assert_eq!(floor2.as_ref().map(|c| c.epoch), Some(2));
            assert_eq!(floor2.as_ref().map(|c| c.state_digest), Some(r2_sha));
        }

        // 3. Crash after final floor advance / commit record at every post-floor fault boundary:
        // startup recovery during `export --from-store` deterministically rolls forward all targets!
        for (tag, fault) in [
            ("fault-before-commit", ImportFaultPoint::BeforeCommitRecord),
            (
                "fault-before-tuf",
                ImportFaultPoint::AfterCommitRecordBeforeTuf,
            ),
            (
                "fault-before-bundle",
                ImportFaultPoint::AfterTufBeforeBundle,
            ),
            (
                "fault-before-clock",
                ImportFaultPoint::AfterBundleBeforeClock,
            ),
            ("fault-before-idle", ImportFaultPoint::AfterClockBeforeIdle),
        ] {
            let repo = dir.join(tag);
            let repo_s = repo.to_string_lossy().into_owned();
            let mut anchor = LocalAnchor::default();
            let mut ctx = SelfExecutionContext {
                signature_verifier: Some(&sig),
                freshness_anchor: Some(&mut anchor),
                now_epoch_secs: Some(1_800_000_000),
                ..SelfExecutionContext::default()
            };
            set_test_import_fault(Some(fault));
            let (code, _, _) = run_bundle_args(
                &[
                    "import",
                    "--repo-dir",
                    &repo_s,
                    "--policy",
                    &policy_s,
                    "--trust-root-id",
                    "1",
                    "--role-id",
                    "1",
                    &bundle_s,
                ],
                &mut ctx,
            );
            set_test_import_fault(None);
            assert_ne!(code, MunioExitCode::Ok, "tag={tag}");

            // Trigger startup recovery via `export --from-store` (zero signing keys needed).
            let reexp_out = dir.join(format!("{tag}-reexp.mnb1"));
            let reexp_s = reexp_out.to_string_lossy().into_owned();
            let mut empty_ctx = SelfExecutionContext::default();
            let (code, out, err) = run_bundle_args(
                &[
                    "export",
                    "--from-store",
                    &repo_s,
                    "--bundle-id",
                    "bundle-tx-rot",
                    "--out",
                    &reexp_s,
                ],
                &mut empty_ctx,
            );
            assert_eq!(code, MunioExitCode::Ok, "recovery reexport {tag}: {err}");
            assert!(out.contains(r#""status":"reexported""#));
            assert_eq!(fs::read(&reexp_out)?, bundle_12_archive);

            // Verify TUF state, clock lower bound, and idle tx record are all consistent.
            let staging = LocalStagingStore::open(repo.join("staging"))?;
            let tx_raw = staging
                .read(IMPORT_TX_RECORD_FILE)?
                .ok_or("missing tx record")?;
            assert_eq!(
                decode_import_tx_record(&tx_raw, &mut io),
                Ok(ImportTxRecord::Idle),
                "tag={tag}"
            );
            let tuf_file = tuf_state_filename(&tenant, ArtifactClass::PolicyBundle)
                .map_err(|_| "tuf filename")?;
            assert!(staging.read(&tuf_file)?.is_some(), "tag={tag}");
            let clk_file = verify_clock_filename(&tenant).map_err(|_| "clk filename")?;
            let clk_raw = staging.read(&clk_file)?.ok_or("missing clock")?;
            assert_eq!(
                decode_verify_clock_record(&clk_raw, &mut io),
                Ok(1_800_000_000),
                "tag={tag}"
            );
        }

        // 4. Committed and Prepared tx floor boundary checks (conflict, higher-epoch roll-forward,
        // and non-advancing/mismatched Prepared rollback).
        {
            let repo = dir.join("tx-floor-conflict");
            let staging = LocalStagingStore::open(repo.join("staging"))?;
            let mut floors = LocalFloorStore::open(repo.join("floors"))?;
            let mut committed = sample_tx.clone();
            committed.state = ActiveImportTxState::Committed;
            committed.final_floor_epoch = 99;
            staging.write_atomic(IMPORT_TX_RECORD_FILE, &encode_active_import_tx(&committed)?)?;
            assert_eq!(
                recover_incomplete_import_tx(&staging, &floors, &mut io),
                Err(MunioExitCode::PolicyRefused)
            );

            // Equal floor epoch with mismatched digest also fails closed.
            let mut tx_anchor = LocalAnchor::default();
            let mut tx_bridge = AnchorBridge(&mut tx_anchor);
            let bad_digest = Sha512Digest::from_bytes([0xEE; 64]);
            let cp_mismatch = FloorCheckpoint {
                tenant_id: sample_tx.tenant_id.clone(),
                epoch: sample_tx.final_floor_epoch,
                state_digest: bad_digest,
            };
            let pending_mismatch = PendingAdvance {
                tenant_id: sample_tx.tenant_id.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: sample_tx.final_floor_epoch,
                checkpoint_digest: bad_digest,
            };
            advance_trust_floor_anchor_first(
                &mut floors,
                &mut tx_bridge,
                &pending_mismatch,
                cp_mismatch,
            )
            .map_err(|e| e.to_string())?;
            let mut committed_eq = sample_tx.clone();
            committed_eq.state = ActiveImportTxState::Committed;
            staging.write_atomic(
                IMPORT_TX_RECORD_FILE,
                &encode_active_import_tx(&committed_eq)?,
            )?;
            assert_eq!(
                recover_incomplete_import_tx(&staging, &floors, &mut io),
                Err(MunioExitCode::PolicyRefused)
            );

            // Prepared tx with equal epoch + mismatched digest rolls back cleanly to Idle.
            let mut prepared_bad_digest = sample_tx.clone();
            prepared_bad_digest.state = ActiveImportTxState::Prepared;
            prepared_bad_digest.required_floor_advance = true;
            staging.write_atomic(
                IMPORT_TX_RECORD_FILE,
                &encode_active_import_tx(&prepared_bad_digest)?,
            )?;
            assert_eq!(
                recover_incomplete_import_tx(&staging, &floors, &mut io),
                Ok(())
            );
            assert!(staging.read(&sample_tx.bundle_file)?.is_none());

            // Prepared tx with required_floor_advance=false rolls back even when floor matches!
            let next_epoch = sample_tx.final_floor_epoch + 1;
            let cp_exact = FloorCheckpoint {
                tenant_id: sample_tx.tenant_id.clone(),
                epoch: next_epoch,
                state_digest: sample_tx.final_floor_digest,
            };
            let pending_exact = PendingAdvance {
                tenant_id: sample_tx.tenant_id.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: next_epoch,
                checkpoint_digest: sample_tx.final_floor_digest,
            };
            advance_trust_floor_anchor_first(&mut floors, &mut tx_bridge, &pending_exact, cp_exact)
                .map_err(|e| e.to_string())?;
            let mut prepared_no_adv = sample_tx.clone();
            prepared_no_adv.state = ActiveImportTxState::Prepared;
            prepared_no_adv.required_floor_advance = false;
            prepared_no_adv.final_floor_epoch = next_epoch;
            staging.write_atomic(
                IMPORT_TX_RECORD_FILE,
                &encode_active_import_tx(&prepared_no_adv)?,
            )?;
            assert_eq!(
                recover_incomplete_import_tx(&staging, &floors, &mut io),
                Ok(())
            );
            assert!(staging.read(&sample_tx.bundle_file)?.is_none());

            // Committed tx when durable floor is strictly past final_floor_epoch rolls forward!
            let b_bytes = b"rolled-forward-bundle".to_vec();
            let t_bytes = b"rolled-forward-tuf".to_vec();
            let c_bytes = b"rolled-forward-clock".to_vec();
            staging.write_atomic(IMPORT_TX_BUNDLE_STAGED_FILE, &b_bytes)?;
            staging.write_atomic(IMPORT_TX_TUF_STAGED_FILE, &t_bytes)?;
            staging.write_atomic(IMPORT_TX_CLOCK_STAGED_FILE, &c_bytes)?;
            let mut committed_past = sample_tx;
            committed_past.state = ActiveImportTxState::Committed;
            committed_past.bundle_sha512 = try_sha512(&b_bytes)?;
            committed_past.tuf_state_sha512 = try_sha512(&t_bytes)?;
            committed_past.verify_clock_sha512 = try_sha512(&c_bytes)?;
            staging.write_atomic(
                IMPORT_TX_RECORD_FILE,
                &encode_active_import_tx(&committed_past)?,
            )?;
            assert_eq!(
                recover_incomplete_import_tx(&staging, &floors, &mut io),
                Ok(())
            );
            assert_eq!(staging.read(&committed_past.bundle_file)?, Some(b_bytes));
        }

        // 5. Same-version persisted TUF root with matching digest merges cleanly without a floor.
        {
            let root_same = make_test_root(1, ArtifactClass::CompliancePack);
            let same_sha = Sha512Digest::from_bytes([0x55; 64]);
            let mut pinned = PinnedTrustRoot {
                root: root_same.clone(),
                root_sha512: same_sha,
                local_floor_checkpoint: None,
                anchor_floor_checkpoint: None,
                last_timestamp_version: 0,
                last_timestamp_sha512: None,
                last_snapshot_version: 0,
                last_snapshot_sha512: None,
                last_targets_version: 0,
                last_targets_sha512: None,
                last_crypto_profile_epoch: 0,
            };
            let persisted = PersistedTufState {
                active_root: root_same,
                active_root_sha512: same_sha,
                last_timestamp_version: 1,
                last_timestamp_sha512: None,
                last_snapshot_version: 1,
                last_snapshot_sha512: None,
                last_targets_version: 1,
                last_targets_sha512: None,
                last_crypto_profile_epoch: 0,
            };
            assert_eq!(
                merge_persisted_tuf_state(&mut pinned, &persisted, None, &mut io),
                Ok(())
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn repo_tx_lock_serializes_concurrent_acquirers_and_rejects_symlink_lock()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::Duration;

        let dir = mk_tmp_dir("repo-lock")?;
        #[cfg(unix)]
        {
            let target = dir.join("victim");
            fs::write(&target, b"x")?;
            let sym_repo = dir.join("sym-lock-repo");
            fs::create_dir_all(&sym_repo)?;
            std::os::unix::fs::symlink(&target, sym_repo.join(IMPORT_REPO_LOCK_FILE))?;
            let mut stdin = Cursor::new(Vec::<u8>::new());
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut io = CliIo {
                stdin: &mut stdin,
                stdout: &mut stdout,
                stderr: &mut stderr,
            };
            assert_eq!(
                RepoTxLock::acquire(&sym_repo, true, &mut io).err(),
                Some(MunioExitCode::PolicyRefused)
            );
        }

        // Bounded Condvar + RAII drop guard guarantees zero deadlock under cargo-mutants.
        struct NotifyOnDrop {
            state: Arc<(Mutex<u8>, Condvar)>,
            target: u8,
        }
        impl Drop for NotifyOnDrop {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.state.0.lock() {
                    if *guard < self.target {
                        *guard = self.target;
                    }
                    self.state.1.notify_all();
                }
            }
        }

        let repo = dir.join("concurrent-repo");
        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let sync_state = Arc::new((Mutex::new(0u8), Condvar::new()));

        let mut stdin1 = Cursor::new(Vec::<u8>::new());
        let mut stdout1 = Vec::new();
        let mut stderr1 = Vec::new();
        let mut io1 = CliIo {
            stdin: &mut stdin1,
            stdout: &mut stdout1,
            stderr: &mut stderr1,
        };
        let lock1 = RepoTxLock::acquire(&repo, true, &mut io1)
            .map_err(|c| format!("acquire lock1 failed: {c:?}"))?;

        std::thread::scope(|scope| {
            let repo_ref = &repo;
            let events_t = Arc::clone(&events);
            let sync_t = Arc::clone(&sync_state);
            let handle = scope.spawn(move || -> Result<(), MunioExitCode> {
                let _wake = NotifyOnDrop {
                    state: Arc::clone(&sync_t),
                    target: 2,
                };
                if let Ok(mut g) = sync_t.0.lock() {
                    *g = 1;
                    sync_t.1.notify_all();
                }
                let mut stdin2 = Cursor::new(Vec::<u8>::new());
                let mut stdout2 = Vec::new();
                let mut stderr2 = Vec::new();
                let mut io2 = CliIo {
                    stdin: &mut stdin2,
                    stdout: &mut stdout2,
                    stderr: &mut stderr2,
                };
                let _lock2 = RepoTxLock::acquire(repo_ref, false, &mut io2)?;
                if let Ok(mut ev) = events_t.lock() {
                    ev.push("second_acquired");
                }
                Ok(())
            });

            if let Ok(guard) = sync_state.0.lock() {
                let _ = sync_state
                    .1
                    .wait_timeout_while(guard, Duration::from_secs(2), |s| *s < 1);
            }
            // Brief deterministic yield so thread 2 enters flock before lock1 is released.
            std::thread::sleep(Duration::from_millis(25));
            if let Ok(mut ev) = events.lock() {
                ev.push("first_releasing");
            }
            drop(lock1);

            if let Ok(guard) = sync_state.0.lock() {
                let _ = sync_state
                    .1
                    .wait_timeout_while(guard, Duration::from_secs(5), |s| *s < 2);
            }
            let res = handle.join();
            assert!(matches!(res, Ok(Ok(()))));
        });

        let recorded = events.lock().map_err(|_| "events lock poisoned")?.clone();
        assert_eq!(recorded, vec!["first_releasing", "second_acquired"]);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

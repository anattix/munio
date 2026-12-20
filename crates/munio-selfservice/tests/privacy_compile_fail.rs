//! Diagnostic-checked compile-fail verification for opaque verified artifacts and caller-boundary
//! wrapper types on stable Rust.
//!
//! Rustdoc `compile_fail` error-code checking is nightly-gated, and workspace custody-seal policy
//! forbids `build.rs` build scripts on workspace crates. These integration tests therefore:
//! 1. Resolve `rustc` deterministically from `RUSTC`, or else the sibling `rustc` beside Cargo's
//!    `CARGO` binary (matching its toolchain directory rather than an ambient `PATH` lookup).
//! 2. Compute an independent compile-time fingerprint over `munio-selfservice`'s crate sources and
//!    verify every candidate `libmunio_selfservice` artifact against
//!    `munio_selfservice::__MUNIO_SELFSERVICE_SOURCE_FINGERPRINT` at compile time (never using
//!    file modification times).
//! 3. Compile positive control snippets alongside negative controls for every opaque verified and
//!    boundary type, asserting exact `rustc` error codes (`E0451` for private-field construction,
//!    `E0616` for private-field access, and `E0624` for crate-private method calls).

use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::env;
use std::ffi::OsString;
use std::fs::{self, DirBuilder};
use std::hash::{BuildHasher, Hasher};
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);

fn source_fingerprint_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let (blocks, mut tail) = bytes.as_chunks::<8>();
    let (mut quads, mut rem_blocks) = blocks.as_chunks::<4>();
    while let Some((q, rest)) = quads.split_first() {
        hash ^= u64::from_le_bytes(q[0])
            ^ u64::from_le_bytes(q[1]).rotate_left(13)
            ^ u64::from_le_bytes(q[2]).rotate_left(29)
            ^ u64::from_le_bytes(q[3]).rotate_left(47);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        quads = rest;
    }
    while let Some((b, rest)) = rem_blocks.split_first() {
        hash ^= u64::from_le_bytes(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        rem_blocks = rest;
    }
    while let Some((&b, rest)) = tail.split_first() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        tail = rest;
    }
    hash ^= 0xff;
    hash.wrapping_mul(0x0000_0100_0000_01b3)
}

fn scan_src_rs_files() -> Result<BTreeSet<String>, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    let mut actual_files = BTreeSet::new();
    let entries = fs::read_dir(&src_dir)
        .map_err(|err| format!("failed to read {}: {err}", src_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("failed to inspect src entry: {err}"))?;
        let path = entry.path();
        if path.is_dir() {
            return Err(format!(
                "unexpected nested source directory {} not covered by flat fingerprint list",
                path.display()
            ));
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return Err(format!("non-UTF-8 source entry {}", path.display()));
        };
        if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            actual_files.insert(name.to_owned());
        } else {
            return Err(format!(
                "unexpected non-Rust source file {} under src/",
                path.display()
            ));
        }
    }
    Ok(actual_files)
}

fn compute_current_tree_source_fingerprint() -> Result<u64, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = fs::read(manifest_dir.join("Cargo.toml"))
        .map_err(|err| format!("failed to read Cargo.toml: {err}"))?;
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    hash = source_fingerprint_update(hash, &cargo_toml);
    let src_dir = manifest_dir.join("src");
    for name in scan_src_rs_files()? {
        let path = src_dir.join(&name);
        let bytes =
            fs::read(&path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        hash = source_fingerprint_update(hash, &bytes);
    }
    Ok(hash)
}

struct TempDirGuard {
    path: PathBuf,
}

fn create_private_dir_exclusive(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    let result = {
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    };
    #[cfg(not(unix))]
    let result = DirBuilder::new().create(path);
    result.map_err(|err| {
        format!(
            "failed to create private temp dir {}: {err}",
            path.display()
        )
    })
}

fn temp_base_dir() -> Result<PathBuf, String> {
    if let Some(dir) = env::var_os("MUNIO_TEST_TMPDIR").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(dir);
        fs::create_dir_all(&path).map_err(|err| {
            format!(
                "failed to prepare MUNIO_TEST_TMPDIR {}: {err}",
                path.display()
            )
        })?;
        return Ok(path);
    }
    if let Ok(exe) = env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let private_parent = parent.join("munio-selfservice-test-tmp");
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            builder.mode(0o700);
        }
        if builder.create(&private_parent).is_ok() {
            return Ok(private_parent);
        }
    }
    Ok(env::temp_dir())
}

fn random_suffix() -> u64 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.write_u64(FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed));
    hasher.finish()
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let base = temp_base_dir()?;
        let pid = std::process::id();
        let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = random_suffix();
        let path = base.join(format!("{prefix}-{pid}-{seq}-{nonce:016x}"));
        create_private_dir_exclusive(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sibling_rustc_for_cargo(cargo_path: &Path) -> Option<PathBuf> {
    let bin_dir = cargo_path.parent()?;
    let rustc_name = match cargo_path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if !ext.is_empty() => format!("rustc.{ext}"),
        _ => "rustc".to_owned(),
    };
    let candidate = bin_dir.join(rustc_name);
    candidate.is_file().then_some(candidate)
}

fn resolve_rustc_bin(env_rustc: Option<OsString>, env_cargo: Option<OsString>) -> OsString {
    if let Some(path) = env_rustc.filter(|v| !v.is_empty()) {
        return path;
    }
    if let Some(cargo_path) = env_cargo.filter(|v| !v.is_empty())
        && let Some(sibling) = sibling_rustc_for_cargo(Path::new(&cargo_path))
    {
        return sibling.into_os_string();
    }
    OsString::from("rustc")
}

fn rustc_bin() -> OsString {
    resolve_rustc_bin(env::var_os("RUSTC"), env::var_os("CARGO"))
}

fn collect_rlibs_in_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let is_selfservice_rlib = (file_name.starts_with("libmunio_selfservice-")
            || file_name.starts_with("munio_selfservice-")
            || file_name == "libmunio_selfservice.rlib")
            && file_name.ends_with(".rlib");
        if is_selfservice_rlib {
            out.push(path);
        }
    }
}

fn dir_contains_rust_artifact(dir: &Path) -> bool {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return false;
    };
    for entry in read_dir.flatten() {
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if name.ends_with(".rlib")
            || name.ends_with(".rmeta")
            || name.ends_with(".dylib")
            || name.ends_with(".so")
            || name.ends_with(".dll")
        {
            return true;
        }
    }
    false
}

fn candidate_rlibs() -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    let exe = env::current_exe()
        .map_err(|err| format!("failed to locate current test executable: {err}"))?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| format!("test executable {} has no parent dir", exe.display()))?;

    let mut classic_dirs = vec![exe_dir.to_path_buf()];
    let nested_deps = exe_dir.join("deps");
    if nested_deps.is_dir() {
        classic_dirs.push(nested_deps);
    }
    for dir in classic_dirs {
        let mut rlibs = Vec::new();
        collect_rlibs_in_dir(&dir, &mut rlibs);
        if !rlibs.is_empty() {
            rlibs.sort();
            return Ok((vec![dir], rlibs));
        }
    }

    let mut build_root: Option<PathBuf> = None;
    for ancestor in exe_dir.ancestors().take(5) {
        if ancestor.file_name().and_then(|n| n.to_str()) == Some("build") && ancestor.is_dir() {
            build_root = Some(ancestor.to_path_buf());
            break;
        }
    }
    if let Some(root) = build_root {
        let mut deps_dirs = Vec::new();
        let mut rlibs = Vec::new();
        if let Ok(pkgs) = fs::read_dir(&root) {
            for pkg in pkgs.flatten() {
                let pkg_path = pkg.path();
                if !pkg_path.is_dir() {
                    continue;
                }
                let Ok(hashes) = fs::read_dir(&pkg_path) else {
                    continue;
                };
                for hash in hashes.flatten() {
                    let out_dir = hash.path().join("out");
                    if !out_dir.is_dir() {
                        continue;
                    }
                    if dir_contains_rust_artifact(&out_dir) {
                        collect_rlibs_in_dir(&out_dir, &mut rlibs);
                        deps_dirs.push(out_dir);
                    }
                }
            }
        }
        if !rlibs.is_empty() {
            deps_dirs.sort();
            rlibs.sort();
            return Ok((deps_dirs, rlibs));
        }
    }

    Err(format!(
        "could not locate libmunio_selfservice*.rlib near {}",
        exe_dir.display()
    ))
}

fn compile_metadata_snippet(
    rustc: &OsString,
    deps_dirs: &[PathBuf],
    rlib: &Path,
    tmp_dir: &Path,
    crate_name: &str,
    source: &str,
) -> Result<Output, String> {
    let src_path = tmp_dir.join(format!("{crate_name}.rs"));
    fs::write(&src_path, source)
        .map_err(|err| format!("failed to write snippet {}: {err}", src_path.display()))?;

    let mut extern_arg = OsString::from("munio_selfservice=");
    extern_arg.push(rlib.as_os_str());

    let mut cmd = Command::new(rustc);
    cmd.arg("--crate-type")
        .arg("lib")
        .arg("--crate-name")
        .arg(crate_name)
        .arg("--edition")
        .arg("2024")
        .arg("--emit=metadata")
        .arg("--error-format=human")
        .arg("--out-dir")
        .arg(tmp_dir);
    for deps_dir in deps_dirs {
        let mut dep_arg = OsString::from("dependency=");
        dep_arg.push(deps_dir.as_os_str());
        cmd.arg("-L").arg(dep_arg);
    }
    cmd.arg("--extern")
        .arg(&extern_arg)
        .arg(&src_path)
        .output()
        .map_err(|err| format!("failed to invoke rustc: {err}"))
}

fn fingerprint_positive_control_snippet(expected_fingerprint: u64) -> String {
    format!(
        r#"
use munio_selfservice::{{
    AuthenticatedCaller, ExecutionDispatchPermit, PortalRequestTxn, SelfServiceSignerPurpose,
    TransportAuthenticator, VerifiedApprovalAttestation, VerifiedCacheFloorCheckpoint,
    VerifiedCompletionEvidence, VerifiedDenialAttestation, VerifiedOfflineCatalogCache,
}};

const _: () = assert!(
    munio_selfservice::__MUNIO_SELFSERVICE_SOURCE_FINGERPRINT == {expected_fingerprint}_u64,
    "stale munio_selfservice rlib source fingerprint mismatch",
);

pub fn touch_public_types<A: TransportAuthenticator>(
    _a: VerifiedApprovalAttestation,
    _d: VerifiedDenialAttestation,
    _c: VerifiedCompletionEvidence,
    _p: ExecutionDispatchPermit,
    _f: VerifiedCacheFloorCheckpoint,
    _o: VerifiedOfflineCatalogCache,
    _u: AuthenticatedCaller<'_>,
    _t: &PortalRequestTxn<'_>,
    _auth: &A,
) -> &'static str {{
    SelfServiceSignerPurpose::CacheCheckpointAuthority.as_str()
}}
"#
    )
}

fn select_current_build_rlibs(
    rustc: &OsString,
    deps_dirs: &[PathBuf],
    candidates: &[PathBuf],
    tmp_dir: &Path,
    expected_fingerprint: u64,
) -> Result<Vec<PathBuf>, String> {
    let positive_control = fingerprint_positive_control_snippet(expected_fingerprint);
    let mut matched = Vec::new();
    let mut last_stderr = String::new();
    for (idx, rlib) in candidates.iter().enumerate() {
        let out = compile_metadata_snippet(
            rustc,
            deps_dirs,
            rlib,
            tmp_dir,
            &format!("munio_selfservice_probe_{idx}"),
            &positive_control,
        )?;
        if out.status.success() {
            matched.push(rlib.clone());
        } else {
            last_stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        }
    }

    if matched.is_empty() {
        return Err(format!(
            "positive control with source fingerprint {expected_fingerprint:#018x} failed against all {} candidate rlib(s); last stderr:\n{last_stderr}",
            candidates.len()
        ));
    }
    Ok(matched)
}

fn extract_rustc_error_codes(stderr: &str) -> BTreeSet<String> {
    let mut codes = BTreeSet::new();
    let mut remaining = stderr;
    while let Some(pos) = remaining.find("error[E") {
        let after = &remaining[pos + "error[".len()..];
        if let Some(end) = after.find(']') {
            let code = &after[..end];
            if code.len() == 5
                && code.starts_with('E')
                && code[1..].bytes().all(|b| b.is_ascii_digit())
            {
                codes.insert(code.to_owned());
            }
            remaining = &after[end + 1..];
        } else {
            break;
        }
    }
    codes
}

#[test]
fn linked_crate_source_fingerprint_matches_current_tree() -> Result<(), String> {
    let expected = compute_current_tree_source_fingerprint()?;
    assert_eq!(
        munio_selfservice::__MUNIO_SELFSERVICE_SOURCE_FINGERPRINT,
        expected,
        "linked munio_selfservice library must match current source tree fingerprint"
    );
    Ok(())
}

#[test]
fn source_fingerprint_covers_every_module_under_src() -> Result<(), String> {
    let actual_files = scan_src_rs_files()?;
    let declared_slice = munio_selfservice::__MUNIO_SELFSERVICE_FINGERPRINTED_MODULES;
    let declared_files: BTreeSet<String> = declared_slice
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        actual_files, declared_files,
        "every .rs file under src/ must be listed in __MUNIO_SELFSERVICE_FINGERPRINTED_MODULES"
    );
    let expected_order: Vec<&str> = actual_files.iter().map(String::as_str).collect();
    assert_eq!(
        declared_slice,
        expected_order.as_slice(),
        "__MUNIO_SELFSERVICE_FINGERPRINTED_MODULES must be sorted lexicographically"
    );
    Ok(())
}

#[test]
fn opaque_verified_and_boundary_types_reject_struct_construction_and_field_access()
-> Result<(), String> {
    let rustc = rustc_bin();
    let (deps_dirs, rlibs) = candidate_rlibs()?;
    let tmp = TempDirGuard::new("munio-selfservice-privacy")?;
    let expected_fingerprint = compute_current_tree_source_fingerprint()?;
    let matched_rlibs =
        select_current_build_rlibs(&rustc, &deps_dirs, &rlibs, tmp.path(), expected_fingerprint)?;

    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "verified_approval_ctor",
            "VerifiedApprovalAttestation",
            "E0451",
            r#"
use munio_selfservice::VerifiedApprovalAttestation;

pub fn forge() -> VerifiedApprovalAttestation {
    VerifiedApprovalAttestation {
        tenant_id: loop {},
        request_id: loop {},
        item_id: loop {},
        item_revision: 1,
        entitlement_revision: 1,
        request_binding_digest: loop {},
        approver: loop {},
        authority: loop {},
        approved_at_secs: 0,
        evidence_digest: loop {},
        signature_envelope: loop {},
        policy_decision: loop {},
    }
}
"#,
        ),
        (
            "verified_approval_field",
            "VerifiedApprovalAttestation",
            "E0616",
            r#"
use munio_selfservice::VerifiedApprovalAttestation;

pub fn read_private(v: VerifiedApprovalAttestation) {
    let _ = v.approver;
}
"#,
        ),
        (
            "verified_denial_ctor",
            "VerifiedDenialAttestation",
            "E0451",
            r#"
use munio_selfservice::VerifiedDenialAttestation;

pub fn forge() -> VerifiedDenialAttestation {
    VerifiedDenialAttestation {
        tenant_id: loop {},
        request_id: loop {},
        item_id: loop {},
        item_revision: 1,
        entitlement_revision: 1,
        request_binding_digest: loop {},
        denier: loop {},
        authority: loop {},
        denial_code: loop {},
        denied_at_secs: 0,
        evidence_digest: loop {},
        signature_envelope: loop {},
        policy_decision: loop {},
    }
}
"#,
        ),
        (
            "verified_denial_field",
            "VerifiedDenialAttestation",
            "E0616",
            r#"
use munio_selfservice::VerifiedDenialAttestation;

pub fn read_private(v: VerifiedDenialAttestation) {
    let _ = v.denier;
}
"#,
        ),
        (
            "verified_completion_ctor",
            "VerifiedCompletionEvidence",
            "E0451",
            r#"
use munio_selfservice::VerifiedCompletionEvidence;

pub fn forge() -> VerifiedCompletionEvidence {
    VerifiedCompletionEvidence {
        tenant_id: loop {},
        request_id: loop {},
        device_id: loop {},
        session_id: loop {},
        item_id: loop {},
        item_revision: 1,
        content_digest: loop {},
        request_binding_digest: loop {},
        permit_generation: 1,
        reporter: loop {},
        observed_at_secs: 0,
        post_restart_verified: true,
        evidence_digest: loop {},
        signature_envelope: loop {},
        policy_decision: loop {},
    }
}
"#,
        ),
        (
            "verified_completion_field",
            "VerifiedCompletionEvidence",
            "E0616",
            r#"
use munio_selfservice::VerifiedCompletionEvidence;

pub fn read_private(v: VerifiedCompletionEvidence) {
    let _ = v.reporter;
}
"#,
        ),
        (
            "dispatch_permit_ctor",
            "ExecutionDispatchPermit",
            "E0451",
            r#"
use munio_selfservice::ExecutionDispatchPermit;

pub fn forge() -> ExecutionDispatchPermit {
    ExecutionDispatchPermit {
        request_id: loop {},
        tenant_id: loop {},
        user_id: loop {},
        device_id: loop {},
        session_id: loop {},
        item_id: loop {},
        item_revision: 1,
        content_digest: loop {},
        context: loop {},
        runner_route: loop {},
        entitlement_revision: 1,
        permit_generation: 1,
        issued_at_secs: 0,
        expires_at_secs: 1,
        authority: loop {},
        permit_digest: loop {},
        policy_decision: loop {},
    }
}
"#,
        ),
        (
            "dispatch_permit_field",
            "ExecutionDispatchPermit",
            "E0616",
            r#"
use munio_selfservice::ExecutionDispatchPermit;

pub fn read_private(v: ExecutionDispatchPermit) {
    let _ = v.permit_generation;
}
"#,
        ),
        (
            "verified_checkpoint_ctor",
            "VerifiedCacheFloorCheckpoint",
            "E0451",
            r#"
use munio_selfservice::VerifiedCacheFloorCheckpoint;

pub fn forge() -> VerifiedCacheFloorCheckpoint {
    VerifiedCacheFloorCheckpoint {
        inner: loop {},
        policy_decision: loop {},
    }
}
"#,
        ),
        (
            "verified_checkpoint_field",
            "VerifiedCacheFloorCheckpoint",
            "E0616",
            r#"
use munio_selfservice::VerifiedCacheFloorCheckpoint;

pub fn read_private(v: VerifiedCacheFloorCheckpoint) {
    let _ = v.inner;
}
"#,
        ),
        (
            "verified_offline_cache_ctor",
            "VerifiedOfflineCatalogCache",
            "E0451",
            r#"
use munio_selfservice::VerifiedOfflineCatalogCache;

pub fn forge() -> VerifiedOfflineCatalogCache {
    VerifiedOfflineCatalogCache {
        inner: loop {},
        policy_decision: loop {},
    }
}
"#,
        ),
        (
            "verified_offline_cache_field",
            "VerifiedOfflineCatalogCache",
            "E0616",
            r#"
use munio_selfservice::VerifiedOfflineCatalogCache;

pub fn read_private(v: VerifiedOfflineCatalogCache) {
    let _ = v.inner;
}
"#,
        ),
        (
            "authenticated_caller_ctor",
            "AuthenticatedCaller",
            "E0451",
            r#"
use munio_selfservice::AuthenticatedCaller;

pub fn forge<'a>() -> AuthenticatedCaller<'a> {
    AuthenticatedCaller { principal: loop {} }
}
"#,
        ),
        (
            "authenticated_caller_field",
            "AuthenticatedCaller",
            "E0616",
            r#"
use munio_selfservice::AuthenticatedCaller;

pub fn read_private(v: AuthenticatedCaller<'_>) {
    let _ = v.principal;
}
"#,
        ),
        (
            "authenticated_caller_no_unconditional_ctor",
            "AuthenticatedCaller",
            "E0599",
            r#"
use munio_selfservice::AuthenticatedCaller;

pub fn forge<'a>() -> AuthenticatedCaller<'a> {
    AuthenticatedCaller::from_authenticated_transport(loop {})
}
"#,
        ),
        (
            "portal_request_txn_ctor",
            "PortalRequestTxn",
            "E0451",
            r#"
use munio_selfservice::PortalRequestTxn;

pub fn forge<'a>() -> PortalRequestTxn<'a> {
    PortalRequestTxn {
        staged: loop {},
        clock_floor_secs: None,
        max_observed_now_secs: None,
    }
}
"#,
        ),
        (
            "portal_request_txn_field",
            "PortalRequestTxn",
            "E0616",
            r#"
use munio_selfservice::PortalRequestTxn;

pub fn read_private(t: &mut PortalRequestTxn<'_>) {
    let _ = &mut t.staged;
}
"#,
        ),
        (
            "portal_request_txn_no_whole_replace",
            "PortalRequestTxn",
            "E0308",
            r#"
use munio_selfservice::{PortalRequest, PortalRequestTxn};

pub fn replace_whole(t: &mut PortalRequestTxn<'_>, replacement: PortalRequest) {
    *t = replacement;
}
"#,
        ),
        (
            "pending_cache_admission_ctor",
            "PendingCacheAdmission",
            "E0451",
            r#"
use munio_selfservice::PendingCacheAdmission;

pub fn forge() -> PendingCacheAdmission {
    PendingCacheAdmission {
        store_instance_id: 1,
        reservation_nonce: 1,
        expected_prior_checkpoint_generation: 1,
        expected_prior_checkpoint_digest: None,
        cache: loop {},
        checkpoint: loop {},
    }
}
"#,
        ),
        (
            "pending_cache_admission_field",
            "PendingCacheAdmission",
            "E0616",
            r#"
use munio_selfservice::PendingCacheAdmission;

pub fn read_private(p: PendingCacheAdmission) -> u64 {
    p.store_instance_id
}
"#,
        ),
        (
            "session_cache_store_no_unpersisted_put",
            "SessionCacheStore",
            "E0599",
            r#"
use munio_selfservice::{SessionCacheStore, VerifiedOfflineCatalogCache};

pub fn bypass_durable_commit(store: &mut SessionCacheStore, cache: VerifiedOfflineCatalogCache) {
    let _ = store.put(cache, 1_000);
}
"#,
        ),
        (
            "trusted_now_ctor",
            "TrustedNow",
            "E0451",
            r#"
use munio_selfservice::TrustedNow;

pub fn forge() -> TrustedNow {
    TrustedNow { secs: i64::MAX }
}
"#,
        ),
        (
            "trusted_now_field",
            "TrustedNow",
            "E0616",
            r#"
use munio_selfservice::TrustedNow;

pub fn read_private(now: TrustedNow) -> i64 {
    now.secs
}
"#,
        ),
        (
            "authenticated_maintenance_caller_ctor",
            "AuthenticatedMaintenanceCaller",
            "E0451",
            r#"
use munio_selfservice::AuthenticatedMaintenanceCaller;

pub fn forge<'a>() -> AuthenticatedMaintenanceCaller<'a> {
    AuthenticatedMaintenanceCaller { principal: loop {} }
}
"#,
        ),
        (
            "verified_offline_cache_no_direct_inspect",
            "inspect",
            "E0624",
            r#"
use munio_selfservice::{SessionContext, VerifiedOfflineCatalogCache};

pub fn bypass_store_inspect(cache: &VerifiedOfflineCatalogCache, session: &SessionContext) {
    let _ = cache.inspect(session, 1_000);
}
"#,
        ),
        (
            "offline_cache_no_direct_inspect",
            "inspect",
            "E0624",
            r#"
use munio_selfservice::{OfflineCatalogCache, SessionContext};

pub fn bypass_store_inspect(cache: &OfflineCatalogCache, session: &SessionContext) {
    let _ = cache.inspect(session, 1_000);
}
"#,
        ),
        (
            "verified_offline_cache_no_direct_offline_install",
            "attempt_offline_install",
            "E0599",
            r#"
use munio_selfservice::{SessionContext, VerifiedOfflineCatalogCache};

pub fn bypass_store_install(cache: &VerifiedOfflineCatalogCache, session: &SessionContext) {
    let _ = cache.attempt_offline_install(session, 1_000);
}
"#,
        ),
        (
            "offline_cache_no_direct_offline_install",
            "attempt_offline_install",
            "E0599",
            r#"
use munio_selfservice::{OfflineCatalogCache, SessionContext};

pub fn bypass_store_install(cache: &OfflineCatalogCache, session: &SessionContext) {
    let _ = cache.attempt_offline_install(session, 1_000);
}
"#,
        ),
        (
            "authenticated_maintenance_caller_field",
            "AuthenticatedMaintenanceCaller",
            "E0616",
            r#"
use munio_selfservice::AuthenticatedMaintenanceCaller;

pub fn read_private(c: AuthenticatedMaintenanceCaller<'_>) {
    let _ = c.principal;
}
"#,
        ),
    ];

    for (rlib_idx, rlib) in matched_rlibs.iter().enumerate() {
        for (label, type_name, expected_code, snippet) in cases {
            let out = compile_metadata_snippet(
                &rustc,
                &deps_dirs,
                rlib,
                tmp.path(),
                &format!("selfservice_{label}_{rlib_idx}"),
                snippet,
            )?;
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success(),
                "negative control `{label}` unexpectedly compiled against {}",
                rlib.display()
            );
            assert_eq!(
                extract_rustc_error_codes(&stderr),
                BTreeSet::from([(*expected_code).to_owned()]),
                "negative control `{label}` expected ONLY rustc diagnostic {expected_code}, got:\n{stderr}"
            );
            assert!(
                stderr.contains(type_name),
                "expected {expected_code} diagnostic for `{label}` to reference {type_name}, got:\n{stderr}"
            );
        }
    }

    Ok(())
}

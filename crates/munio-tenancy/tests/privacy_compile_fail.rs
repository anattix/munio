//! Diagnostic-checked compile-fail verification for private type representations and crate-only
//! constructors on stable Rust.
//!
//! Rustdoc `compile_fail` error-code checking is nightly-gated, and workspace custody-seal policy
//! forbids `build.rs` build scripts on workspace crates. These integration tests therefore:
//! 1. Resolve `rustc` deterministically from `RUSTC`, or else the sibling `rustc` beside Cargo's
//!    `CARGO` binary (matching its toolchain directory rather than an ambient `PATH` lookup).
//! 2. Compute an independent compile-time fingerprint over `munio-tenancy`'s crate sources
//!    and verify every candidate `libmunio_tenancy` artifact against
//!    `munio_tenancy::__MUNIO_TENANCY_SOURCE_FINGERPRINT` at compile time (never using file
//!    modification times).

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

const fn source_fingerprint_update(mut hash: u64, bytes: &[u8]) -> u64 {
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

const EXPECTED_SOURCE_FINGERPRINT: u64 = {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    hash = source_fingerprint_update(hash, include_bytes!("../Cargo.toml"));
    hash = source_fingerprint_update(hash, include_bytes!("../src/break_glass.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("../src/error.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("../src/hierarchy.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("../src/identity.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("../src/lib.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("../src/ports.rs"));
    source_fingerprint_update(hash, include_bytes!("../src/tenant.rs"))
};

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
        let private_parent = parent.join("munio-tenancy-test-tmp");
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
        let is_tenancy_rlib = (file_name.starts_with("libmunio_tenancy-")
            || file_name.starts_with("munio_tenancy-")
            || file_name == "libmunio_tenancy.rlib")
            && file_name.ends_with(".rlib");
        if is_tenancy_rlib {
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

    // 1. Classic Cargo layout: `<profile>/deps/libmunio_tenancy-*.rlib`.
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

    // 2. Cargo fine-grained build-dir layout: `<profile>/build/<pkg>/<hash>/out/lib*.rlib`.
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
        "could not locate libmunio_tenancy*.rlib near {}",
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

    let mut extern_arg = OsString::from("munio_tenancy=");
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
use munio_tenancy::error::TenancyError;
use munio_tenancy::hierarchy::IpPrefix;

const _: () = assert!(
    munio_tenancy::__MUNIO_TENANCY_SOURCE_FINGERPRINT == {expected_fingerprint}_u64,
    "stale munio_tenancy rlib source fingerprint mismatch",
);

pub fn parse_valid_prefix() -> Result<IpPrefix, TenancyError> {{
    IpPrefix::parse("10.20.0.0/16")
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
            &format!("munio_tenancy_probe_{idx}"),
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
fn linked_crate_source_fingerprint_matches_current_tree() {
    assert_eq!(
        munio_tenancy::__MUNIO_TENANCY_SOURCE_FINGERPRINT,
        EXPECTED_SOURCE_FINGERPRINT,
        "linked munio_tenancy library must match current source tree fingerprint"
    );
}

#[test]
fn source_fingerprint_covers_every_module_under_src() -> Result<(), String> {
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
        if path.extension().and_then(|ext| ext.to_str()) == Some("rs")
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            actual_files.insert(name.to_owned());
        }
    }

    let declared_files: BTreeSet<String> = munio_tenancy::__MUNIO_TENANCY_FINGERPRINTED_MODULES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        actual_files, declared_files,
        "every .rs file under src/ must be listed in __MUNIO_TENANCY_FINGERPRINTED_MODULES"
    );

    let lib_src = fs::read_to_string(src_dir.join("lib.rs"))
        .map_err(|err| format!("failed to read src/lib.rs: {err}"))?;
    let this_test_src = fs::read_to_string(manifest_dir.join("tests/privacy_compile_fail.rs"))
        .map_err(|err| format!("failed to read tests/privacy_compile_fail.rs: {err}"))?;
    for file in &actual_files {
        let lib_include = format!("include_bytes!(\"{file}\")");
        assert!(
            lib_src.contains(&lib_include),
            "src/lib.rs source fingerprint must fold {lib_include}"
        );
        let test_include = format!("include_bytes!(\"../src/{file}\")");
        assert!(
            this_test_src.contains(&test_include),
            "privacy_compile_fail.rs fingerprint must fold {test_include}"
        );
    }
    Ok(())
}

#[test]
fn private_temp_dir_creation_rejects_preexisting_directory() -> Result<(), String> {
    let guard = TempDirGuard::new("munio-tenancy-exclusive-check")?;
    let collision = create_private_dir_exclusive(guard.path());
    assert!(
        collision.is_err(),
        "exclusive temp dir creation must fail closed when the target path already exists"
    );
    Ok(())
}

#[test]
fn resolve_rustc_bin_prefers_explicit_env_then_cargo_sibling_toolchain() -> Result<(), String> {
    let tmp = TempDirGuard::new("munio-tenancy-rustc-resolve")?;
    let unix_dir = tmp.path().join("unix-bin");
    let win_dir = tmp.path().join("win-bin");
    let orphan_dir = tmp.path().join("orphan-bin");
    fs::create_dir_all(&unix_dir).map_err(|err| format!("mkdir unix-bin failed: {err}"))?;
    fs::create_dir_all(&win_dir).map_err(|err| format!("mkdir win-bin failed: {err}"))?;
    fs::create_dir_all(&orphan_dir).map_err(|err| format!("mkdir orphan-bin failed: {err}"))?;

    let unix_cargo = unix_dir.join("cargo");
    let unix_rustc = unix_dir.join("rustc");
    fs::write(&unix_cargo, b"").map_err(|err| format!("write unix cargo failed: {err}"))?;
    fs::write(&unix_rustc, b"").map_err(|err| format!("write unix rustc failed: {err}"))?;

    let win_cargo = win_dir.join("cargo.exe");
    let win_rustc = win_dir.join("rustc.exe");
    fs::write(&win_cargo, b"").map_err(|err| format!("write win cargo failed: {err}"))?;
    fs::write(&win_rustc, b"").map_err(|err| format!("write win rustc failed: {err}"))?;

    let orphan_cargo = orphan_dir.join("cargo");
    fs::write(&orphan_cargo, b"").map_err(|err| format!("write orphan cargo failed: {err}"))?;

    // Explicit RUSTC takes precedence over CARGO sibling.
    assert_eq!(
        resolve_rustc_bin(
            Some(OsString::from("/explicit/toolchain/rustc")),
            Some(unix_cargo.clone().into_os_string()),
        ),
        OsString::from("/explicit/toolchain/rustc")
    );
    // Empty RUSTC falls through to sibling rustc beside CARGO.
    assert_eq!(
        resolve_rustc_bin(Some(OsString::new()), Some(unix_cargo.into_os_string())),
        unix_rustc.into_os_string()
    );
    // Windows `.exe` extension is preserved when resolving sibling rustc.
    assert_eq!(
        resolve_rustc_bin(None, Some(win_cargo.into_os_string())),
        win_rustc.into_os_string()
    );
    // Missing sibling rustc falls back to `"rustc"`.
    assert_eq!(
        resolve_rustc_bin(None, Some(orphan_cargo.into_os_string())),
        OsString::from("rustc")
    );
    assert_eq!(
        resolve_rustc_bin(None, Some(OsString::new())),
        OsString::from("rustc")
    );
    assert_eq!(resolve_rustc_bin(None, None), OsString::from("rustc"));
    Ok(())
}

#[test]
fn stale_artifact_with_mismatched_source_fingerprint_is_rejected_regardless_of_order()
-> Result<(), String> {
    let rustc = rustc_bin();
    let (deps_dirs, real_rlibs) = candidate_rlibs()?;
    let tmp = TempDirGuard::new("munio-tenancy-stale-rlib")?;
    let stale_fingerprint = EXPECTED_SOURCE_FINGERPRINT.wrapping_add(1);

    // Synthesize a stale `libmunio_tenancy` rlib compiled by the SAME compiler version (so no
    // E0514 occurs), exposing the same public module shape but an older source fingerprint.
    let stale_src = tmp.path().join("stale_munio_tenancy.rs");
    let stale_rlib = tmp.path().join("libmunio_tenancy-0000000000000000.rlib");
    fs::write(
        &stale_src,
        format!(
            r#"
pub const __MUNIO_TENANCY_SOURCE_FINGERPRINT: u64 = {stale_fingerprint}_u64;
pub mod error {{
    pub struct TenancyError;
}}
pub mod hierarchy {{
    use crate::error::TenancyError;
    pub struct IpPrefix;
    impl IpPrefix {{
        pub fn parse(_: &str) -> Result<Self, TenancyError> {{
            Ok(Self)
        }}
    }}
}}
"#
        ),
    )
    .map_err(|err| format!("failed to write stale fixture: {err}"))?;

    let build_stale = Command::new(&rustc)
        .arg("--crate-type")
        .arg("rlib")
        .arg("--crate-name")
        .arg("munio_tenancy")
        .arg("--edition")
        .arg("2024")
        .arg("-o")
        .arg(&stale_rlib)
        .arg(&stale_src)
        .output()
        .map_err(|err| format!("failed to compile stale fixture rlib: {err}"))?;
    if !build_stale.status.success() {
        return Err(format!(
            "failed to compile stale fixture rlib:\n{}",
            String::from_utf8_lossy(&build_stale.stderr)
        ));
    }

    // Even if the stale artifact is newer and listed FIRST, selection MUST reject it and choose
    // only real artifacts matching `EXPECTED_SOURCE_FINGERPRINT`.
    let mut candidates = vec![stale_rlib.clone()];
    candidates.extend(real_rlibs);
    let selected = select_current_build_rlibs(
        &rustc,
        &deps_dirs,
        &candidates,
        tmp.path(),
        EXPECTED_SOURCE_FINGERPRINT,
    )?;
    assert!(
        !selected.is_empty(),
        "selector must find at least one current-build rlib"
    );
    assert!(
        !selected.contains(&stale_rlib),
        "selector must never accept a stale rlib with a mismatched source fingerprint"
    );

    // If ONLY the stale artifact is present, selection MUST fail closed.
    let stale_only = select_current_build_rlibs(
        &rustc,
        &deps_dirs,
        std::slice::from_ref(&stale_rlib),
        tmp.path(),
        EXPECTED_SOURCE_FINGERPRINT,
    );
    assert!(
        stale_only.is_err(),
        "stale-only candidate set must fail closed on source fingerprint mismatch"
    );
    Ok(())
}

#[test]
fn ip_prefix_and_binding_builder_privacy_enforced_with_expected_rustc_diagnostics()
-> Result<(), String> {
    let rustc = rustc_bin();
    let (deps_dirs, rlibs) = candidate_rlibs()?;
    let tmp = TempDirGuard::new("munio-tenancy-privacy")?;
    let matched_rlibs = select_current_build_rlibs(
        &rustc,
        &deps_dirs,
        &rlibs,
        tmp.path(),
        EXPECTED_SOURCE_FINGERPRINT,
    )?;

    for (idx, rlib) in matched_rlibs.iter().enumerate() {
        // Negative control 1: direct tuple construction must fail specifically with E0423.
        let tuple_ctor_snippet = r#"
use munio_tenancy::hierarchy::IpPrefix;

pub fn construct_raw_prefix() {
    let _ = IpPrefix(loop {});
}
"#;
        let ctor_out = compile_metadata_snippet(
            &rustc,
            &deps_dirs,
            rlib,
            tmp.path(),
            &format!("ip_prefix_private_ctor_{idx}"),
            tuple_ctor_snippet,
        )?;
        let ctor_stderr = String::from_utf8_lossy(&ctor_out.stderr);
        assert!(
            !ctor_out.status.success(),
            "direct IpPrefix tuple construction unexpectedly compiled against {}",
            rlib.display()
        );
        assert_eq!(
            extract_rustc_error_codes(&ctor_stderr),
            BTreeSet::from(["E0423".to_owned()]),
            "expected ONLY rustc diagnostic E0423 for private tuple construction, got:\n{ctor_stderr}"
        );
        assert!(
            ctor_stderr.contains("IpPrefix"),
            "expected E0423 diagnostic to reference IpPrefix, got:\n{ctor_stderr}"
        );

        // Negative control 2: private field `.0` access must fail specifically with E0616.
        let field_access_snippet = r#"
use munio_tenancy::hierarchy::IpPrefix;

pub fn leak_private_field(prefix: IpPrefix) {
    let _ = prefix.0;
}
"#;
        let field_out = compile_metadata_snippet(
            &rustc,
            &deps_dirs,
            rlib,
            tmp.path(),
            &format!("ip_prefix_private_field_{idx}"),
            field_access_snippet,
        )?;
        let field_stderr = String::from_utf8_lossy(&field_out.stderr);
        assert!(
            !field_out.status.success(),
            "private IpPrefix.0 field access unexpectedly compiled against {}",
            rlib.display()
        );
        assert_eq!(
            extract_rustc_error_codes(&field_stderr),
            BTreeSet::from(["E0616".to_owned()]),
            "expected ONLY rustc diagnostic E0616 for private field access, got:\n{field_stderr}"
        );
        assert!(
            field_stderr.contains("IpPrefix"),
            "expected E0616 diagnostic to reference IpPrefix, got:\n{field_stderr}"
        );

        // Negative control 3: crate-internal `PrincipalBinding::with_break_glass_permissions` must
        // fail specifically and exclusively with E0624 outside `munio_tenancy`.
        let builder_access_snippet = r#"
use munio_tenancy::identity::{BreakGlassPermissions, PrincipalBinding};

pub fn mutate_without_revision(binding: PrincipalBinding) {
    let _ = binding.with_break_glass_permissions(BreakGlassPermissions::INITIATOR);
}
"#;
        let builder_out = compile_metadata_snippet(
            &rustc,
            &deps_dirs,
            rlib,
            tmp.path(),
            &format!("principal_binding_private_builder_{idx}"),
            builder_access_snippet,
        )?;
        let builder_stderr = String::from_utf8_lossy(&builder_out.stderr);
        assert!(
            !builder_out.status.success(),
            "crate-internal PrincipalBinding::with_break_glass_permissions unexpectedly compiled against {}",
            rlib.display()
        );
        assert_eq!(
            extract_rustc_error_codes(&builder_stderr),
            BTreeSet::from(["E0624".to_owned()]),
            "expected ONLY rustc diagnostic E0624 for crate-internal builder access, got:\n{builder_stderr}"
        );
        assert!(
            builder_stderr.contains("with_break_glass_permissions"),
            "expected E0624 diagnostic to reference with_break_glass_permissions, got:\n{builder_stderr}"
        );

        // Positive control for break-glass rehydration: committed-policy rehydration MUST remain
        // publicly callable so negative controls below prove visibility/removal rather than broken
        // imports or type signatures.
        let committed_restore_positive_snippet = r#"
use munio_tenancy::break_glass::{
    BreakGlassReviewPolicy, BreakGlassSession, BreakGlassSessionRecord,
};
use munio_tenancy::error::TenancyError;

pub fn rehydrate_with_committed_policy(
    record: BreakGlassSessionRecord,
    committed: BreakGlassReviewPolicy,
) -> Result<BreakGlassSession, TenancyError> {
    BreakGlassSession::restore_with_committed_policy(record, committed)
}
"#;
        let committed_pos_out = compile_metadata_snippet(
            &rustc,
            &deps_dirs,
            rlib,
            tmp.path(),
            &format!("break_glass_restore_committed_pos_{idx}"),
            committed_restore_positive_snippet,
        )?;
        assert!(
            committed_pos_out.status.success(),
            "positive control BreakGlassSession::restore_with_committed_policy failed against {}:\n{}",
            rlib.display(),
            String::from_utf8_lossy(&committed_pos_out.stderr)
        );

        // Negative control 4: bare `BreakGlassSession::restore` must be private outside
        // `break_glass`, failing specifically and exclusively with E0624.
        let bare_restore_snippet = r#"
use munio_tenancy::break_glass::{BreakGlassSession, BreakGlassSessionRecord};
use munio_tenancy::error::TenancyError;

pub fn bypass_committed_policy(
    record: BreakGlassSessionRecord,
) -> Result<BreakGlassSession, TenancyError> {
    BreakGlassSession::restore(record)
}
"#;
        let bare_restore_out = compile_metadata_snippet(
            &rustc,
            &deps_dirs,
            rlib,
            tmp.path(),
            &format!("break_glass_bare_restore_private_{idx}"),
            bare_restore_snippet,
        )?;
        let bare_restore_stderr = String::from_utf8_lossy(&bare_restore_out.stderr);
        assert!(
            !bare_restore_out.status.success(),
            "private BreakGlassSession::restore unexpectedly compiled against {}",
            rlib.display()
        );
        assert_eq!(
            extract_rustc_error_codes(&bare_restore_stderr),
            BTreeSet::from(["E0624".to_owned()]),
            "expected ONLY rustc diagnostic E0624 for private BreakGlassSession::restore, got:\n{bare_restore_stderr}"
        );
        assert!(
            bare_restore_stderr.contains("restore"),
            "expected E0624 diagnostic to reference restore, got:\n{bare_restore_stderr}"
        );

        // Negative control 5: removed `BreakGlassSession::restore_with_minimum_policy` must fail
        // specifically and exclusively with E0599.
        let min_policy_restore_snippet = r#"
use munio_tenancy::break_glass::{
    BreakGlassReviewPolicy, BreakGlassSession, BreakGlassSessionRecord,
};
use munio_tenancy::error::TenancyError;

pub fn bypass_exact_committed_policy(
    record: BreakGlassSessionRecord,
    min_policy: BreakGlassReviewPolicy,
) -> Result<BreakGlassSession, TenancyError> {
    BreakGlassSession::restore_with_minimum_policy(record, min_policy)
}
"#;
        let min_policy_out = compile_metadata_snippet(
            &rustc,
            &deps_dirs,
            rlib,
            tmp.path(),
            &format!("break_glass_min_policy_removed_{idx}"),
            min_policy_restore_snippet,
        )?;
        let min_policy_stderr = String::from_utf8_lossy(&min_policy_out.stderr);
        assert!(
            !min_policy_out.status.success(),
            "removed BreakGlassSession::restore_with_minimum_policy unexpectedly compiled against {}",
            rlib.display()
        );
        assert_eq!(
            extract_rustc_error_codes(&min_policy_stderr),
            BTreeSet::from(["E0599".to_owned()]),
            "expected ONLY rustc diagnostic E0599 for removed BreakGlassSession::restore_with_minimum_policy, got:\n{min_policy_stderr}"
        );
        assert!(
            min_policy_stderr.contains("restore_with_minimum_policy"),
            "expected E0599 diagnostic to reference restore_with_minimum_policy, got:\n{min_policy_stderr}"
        );
    }

    Ok(())
}

#[test]
fn offboarding_types_privacy_and_no_clone_enforced_with_expected_rustc_diagnostics()
-> Result<(), String> {
    let rustc = rustc_bin();
    let (deps_dirs, rlibs) = candidate_rlibs()?;
    let tmp = TempDirGuard::new("munio-tenancy-offboarding-privacy")?;
    let matched_rlibs = select_current_build_rlibs(
        &rustc,
        &deps_dirs,
        &rlibs,
        tmp.path(),
        EXPECTED_SOURCE_FINGERPRINT,
    )?;

    for (idx, rlib) in matched_rlibs.iter().enumerate() {
        // Positive control: valid imports, public constructors/cloning on context/audit,
        // getters, and witness consumption compile cleanly so negative controls cannot pass
        // due to unresolved imports or stale artifacts.
        let positive_control = r#"
use munio_tenancy::error::TenancyError;
use munio_tenancy::tenant::{
    OffboardingCompletionAudit, OffboardingVerifierContext, OffboardingVerifierContextId, Tenant,
    VerifiedOffboardingWitness,
};

pub fn valid_offboarding_api_surface(
    mut tenant: Tenant,
    witness: VerifiedOffboardingWitness,
) -> Result<(OffboardingCompletionAudit, OffboardingVerifierContextId), TenancyError> {
    let ctx = OffboardingVerifierContext::fail_closed();
    let ctx_clone = ctx.clone();
    let _ = (
        witness.expected_revision(),
        witness.verifier_context_id(),
        ctx.id(),
        ctx_clone.id(),
    );
    let audit = tenant.complete_offboarding(witness)?;
    let audit_clone = audit.clone();
    let _ = (
        audit_clone.previous_revision(),
        audit_clone.new_revision(),
        audit_clone.verifier_context_id(),
    );
    Ok((audit, ctx_clone.id()))
}
"#;
        let pos_out = compile_metadata_snippet(
            &rustc,
            &deps_dirs,
            rlib,
            tmp.path(),
            &format!("offboarding_positive_control_{idx}"),
            positive_control,
        )?;
        assert!(
            pos_out.status.success(),
            "offboarding positive control failed to compile against {}:\n{}",
            rlib.display(),
            String::from_utf8_lossy(&pos_out.stderr)
        );

        let negative_cases: &[(&str, &str, &str, &str)] = &[
            (
                "witness_private_ctor",
                r#"
use munio_tenancy::tenant::VerifiedOffboardingWitness;

pub fn forge_witness() -> VerifiedOffboardingWitness {
    VerifiedOffboardingWitness {
        tenant_id: loop {},
        expected_revision: 2,
        signed_evidence_digest: loop {},
        verifier_context_id: loop {},
    }
}
"#,
                "E0451",
                "VerifiedOffboardingWitness",
            ),
            (
                "witness_private_fields",
                r#"
use munio_tenancy::tenant::VerifiedOffboardingWitness;

pub fn leak_witness_fields(witness: VerifiedOffboardingWitness) {
    let _ = (
        witness.tenant_id,
        witness.expected_revision,
        witness.signed_evidence_digest,
        witness.verifier_context_id,
    );
}
"#,
                "E0616",
                "expected_revision",
            ),
            (
                "witness_no_clone",
                r#"
use munio_tenancy::tenant::VerifiedOffboardingWitness;

pub fn clone_witness(witness: VerifiedOffboardingWitness) -> VerifiedOffboardingWitness {
    witness.clone()
}
"#,
                "E0599",
                "clone",
            ),
            (
                "witness_not_clone_bound",
                r#"
use munio_tenancy::tenant::VerifiedOffboardingWitness;

fn assert_clone<T: Clone>() {}

pub fn check() {
    assert_clone::<VerifiedOffboardingWitness>();
}
"#,
                "E0277",
                "Clone",
            ),
            (
                "witness_single_use_move",
                r#"
use munio_tenancy::tenant::{Tenant, VerifiedOffboardingWitness};

pub fn reuse_witness(mut a: Tenant, mut b: Tenant, witness: VerifiedOffboardingWitness) {
    let _ = a.complete_offboarding(witness);
    let _ = b.complete_offboarding(witness);
}
"#,
                "E0382",
                "witness",
            ),
            (
                "audit_private_ctor",
                r#"
use munio_tenancy::tenant::OffboardingCompletionAudit;

pub fn forge_audit() -> OffboardingCompletionAudit {
    OffboardingCompletionAudit {
        tenant_id: loop {},
        previous_revision: 1,
        new_revision: 2,
        signed_evidence_digest: loop {},
        verifier_context_id: loop {},
    }
}
"#,
                "E0451",
                "OffboardingCompletionAudit",
            ),
            (
                "audit_private_fields",
                r#"
use munio_tenancy::tenant::OffboardingCompletionAudit;

pub fn leak_audit_fields(audit: OffboardingCompletionAudit) {
    let _ = (
        audit.tenant_id,
        audit.previous_revision,
        audit.new_revision,
        audit.signed_evidence_digest,
        audit.verifier_context_id,
    );
}
"#,
                "E0616",
                "previous_revision",
            ),
            (
                "context_id_private_ctor",
                r#"
use munio_tenancy::tenant::OffboardingVerifierContextId;

pub fn forge_context_id() -> OffboardingVerifierContextId {
    OffboardingVerifierContextId(1)
}
"#,
                "E0423",
                "OffboardingVerifierContextId",
            ),
            (
                "context_id_private_field",
                r#"
use munio_tenancy::tenant::OffboardingVerifierContextId;

pub fn leak_context_id(id: OffboardingVerifierContextId) -> u64 {
    id.0
}
"#,
                "E0616",
                "OffboardingVerifierContextId",
            ),
            (
                "context_private_ctor",
                r#"
use munio_tenancy::tenant::{FailClosedOffboardingVerifier, OffboardingVerifierContext};

pub fn forge_context() -> OffboardingVerifierContext<FailClosedOffboardingVerifier> {
    OffboardingVerifierContext {
        id: loop {},
        verifier: loop {},
    }
}
"#,
                "E0451",
                "OffboardingVerifierContext",
            ),
            (
                "context_private_fields",
                r#"
use munio_tenancy::tenant::{FailClosedOffboardingVerifier, OffboardingVerifierContext};

pub fn leak_context_fields(ctx: OffboardingVerifierContext<FailClosedOffboardingVerifier>) {
    let _ = (ctx.id, ctx.verifier);
}
"#,
                "E0616",
                "OffboardingVerifierContext",
            ),
        ];

        for &(label, snippet, expected_code, expected_needle) in negative_cases {
            let out = compile_metadata_snippet(
                &rustc,
                &deps_dirs,
                rlib,
                tmp.path(),
                &format!("offboarding_{label}_{idx}"),
                snippet,
            )?;
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success(),
                "{label} unexpectedly compiled against {}",
                rlib.display()
            );
            assert_eq!(
                extract_rustc_error_codes(&stderr),
                BTreeSet::from([expected_code.to_owned()]),
                "case {label}: expected ONLY rustc diagnostic {expected_code}, got:\n{stderr}"
            );
            assert!(
                stderr.contains(expected_needle),
                "case {label}: expected diagnostic to reference {expected_needle}, got:\n{stderr}"
            );
        }
    }

    Ok(())
}

//! Diagnostic-checked compile-fail verification for private type representations on stable Rust.
//!
//! Rustdoc `compile_fail` error-code checking is nightly-gated, so these integration tests invoke
//! `rustc --emit=metadata` directly against the compiled `munio_tenancy` artifact in the Cargo
//! `deps/` directory: first verifying a positive control compiles cleanly, then asserting the exact
//! compiler diagnostic codes (`E0423` for private tuple construction and `E0616` for private field
//! access).

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let base = env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(env::temp_dir, PathBuf::from);
        let pid = std::process::id();
        let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("{prefix}-{pid}-{seq}"));
        fs::create_dir_all(&path)
            .map_err(|err| format!("failed to create temp dir {}: {err}", path.display()))?;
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

fn rustc_bin() -> OsString {
    env::var_os("RUSTC")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| OsString::from("rustc"))
}

fn collect_rlibs_in_dir(dir: &Path, out: &mut Vec<(SystemTime, PathBuf)>) {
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
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            out.push((mtime, path));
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
            rlibs.sort_by_key(|left| std::cmp::Reverse(left.0));
            let paths = rlibs.into_iter().map(|(_, path)| path).collect();
            return Ok((vec![dir], paths));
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
            rlibs.sort_by_key(|left| std::cmp::Reverse(left.0));
            let paths = rlibs.into_iter().map(|(_, path)| path).collect();
            return Ok((deps_dirs, paths));
        }
    }

    Err(format!(
        "could not locate libmunio_tenancy*.rlib near {}",
        exe_dir.display()
    ))
}

fn compile_metadata_snippet(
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

    let mut cmd = Command::new(rustc_bin());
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

#[test]
fn ip_prefix_privacy_is_enforced_with_expected_rustc_diagnostics() -> Result<(), String> {
    let (deps_dirs, rlibs) = candidate_rlibs()?;
    let tmp = TempDirGuard::new("munio-tenancy-privacy")?;

    let positive_control = r#"
use munio_tenancy::error::TenancyError;
use munio_tenancy::hierarchy::IpPrefix;

pub fn parse_valid_prefix() -> Result<IpPrefix, TenancyError> {
    IpPrefix::parse("10.20.0.0/16")
}
"#;

    let mut verified_rlib: Option<PathBuf> = None;
    let mut last_positive_stderr = String::new();
    for rlib in &rlibs {
        let out = compile_metadata_snippet(
            &deps_dirs,
            rlib,
            tmp.path(),
            "ip_prefix_positive_control",
            positive_control,
        )?;
        if out.status.success() {
            verified_rlib = Some(rlib.clone());
            break;
        }
        last_positive_stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    }

    let rlib = verified_rlib.ok_or_else(|| {
        format!(
            "positive control failed to compile against any libmunio_tenancy rlib ({} tried); last stderr:\n{last_positive_stderr}",
            rlibs.len()
        )
    })?;

    // Negative control 1: direct tuple construction must fail specifically with E0423.
    let tuple_ctor_snippet = r#"
use munio_tenancy::hierarchy::IpPrefix;

pub fn construct_raw_prefix() {
    let _ = IpPrefix(loop {});
}
"#;
    let ctor_out = compile_metadata_snippet(
        &deps_dirs,
        &rlib,
        tmp.path(),
        "ip_prefix_private_ctor",
        tuple_ctor_snippet,
    )?;
    let ctor_stderr = String::from_utf8_lossy(&ctor_out.stderr);
    assert!(
        !ctor_out.status.success(),
        "direct IpPrefix tuple construction unexpectedly compiled"
    );
    assert!(
        ctor_stderr.contains("error[E0423]"),
        "expected rustc diagnostic E0423 for private tuple construction, got:\n{ctor_stderr}"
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
        &deps_dirs,
        &rlib,
        tmp.path(),
        "ip_prefix_private_field",
        field_access_snippet,
    )?;
    let field_stderr = String::from_utf8_lossy(&field_out.stderr);
    assert!(
        !field_out.status.success(),
        "private IpPrefix.0 field access unexpectedly compiled"
    );
    assert!(
        field_stderr.contains("error[E0616]"),
        "expected rustc diagnostic E0616 for private field access, got:\n{field_stderr}"
    );
    assert!(
        field_stderr.contains("IpPrefix"),
        "expected E0616 diagnostic to reference IpPrefix, got:\n{field_stderr}"
    );

    Ok(())
}

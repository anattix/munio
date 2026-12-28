//! Workspace `unsafe_code = "forbid"` lint inheritance and admitted-crate boundary checks.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use super::cargo_config::{CargoConfigValue, parse_cargo_config_entries};
use super::custody_seal::{
    CUSTODY_SEAL_GATE_CRATE, CustodySealSourceBudget, canonical_or_raw_path,
    classify_rust_source_extension, parse_cargo_metadata_graph, read_custody_seal_source_bounded,
    validate_custody_seal_metadata_boundary, validate_package_editions_for_scanner,
};
use super::rust_lexer::{RustToken, next_rust_token, strip_rust_bom_and_shebang};
use super::{extract_toml_array, unquote_toml_string};

fn parse_unsafe_boundary_admitted_crates(ownership_toml: &str) -> Result<BTreeSet<String>, String> {
    let array_body = extract_toml_array(ownership_toml, "unsafe_boundary", "admitted_crates")
        .map_err(|_| "invalid-unsafe-boundary-admitted-crates".to_owned())?
        .ok_or_else(|| "missing-unsafe-boundary-policy".to_owned())?;
    let trimmed = array_body.trim();
    if trimmed.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut raw_items: Vec<&str> = trimmed.split(',').collect();
    if raw_items.last().is_some_and(|tail| tail.trim().is_empty()) {
        raw_items.pop();
    }
    let mut admitted = BTreeSet::new();
    for item in raw_items {
        let name = unquote_toml_string(item.trim())
            .ok_or_else(|| "invalid-unsafe-boundary-admitted-crates".to_owned())?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || name == CUSTODY_SEAL_GATE_CRATE
            || !admitted.insert(name.to_owned())
        {
            return Err("invalid-unsafe-boundary-admitted-crates".to_owned());
        }
    }
    Ok(admitted)
}

fn validate_workspace_unsafe_lint_policy(root_cargo_toml: &str) -> Result<(), String> {
    let entries = parse_cargo_config_entries(root_cargo_toml)
        .map_err(|_| "invalid-workspace-cargo-toml".to_owned())?;
    let mut saw_forbid = false;
    for (path, val) in &entries {
        match path.as_slice() {
            [a, ..] if a == "cargo-features" => {
                return Err("uninspected-cargo-features".to_owned());
            }
            [a, b, c, d]
                if a == "workspace"
                    && b == "lints"
                    && c == "rust"
                    && (d == "unsafe_code" || d == "unsafe-code") =>
            {
                match val {
                    CargoConfigValue::Str(level) if level == "forbid" => {
                        saw_forbid = true;
                    }
                    CargoConfigValue::Table => {}
                    _ => return Err("missing-workspace-unsafe-forbid".to_owned()),
                }
            }
            [a, b, c, d, e]
                if a == "workspace"
                    && b == "lints"
                    && c == "rust"
                    && (d == "unsafe_code" || d == "unsafe-code")
                    && e == "level" =>
            {
                match val {
                    CargoConfigValue::Str(level) if level == "forbid" => {
                        saw_forbid = true;
                    }
                    _ => return Err("missing-workspace-unsafe-forbid".to_owned()),
                }
            }
            _ => {}
        }
    }
    if !saw_forbid {
        return Err("missing-workspace-unsafe-forbid".to_owned());
    }
    Ok(())
}

pub(super) fn validate_member_lint_inheritance(member_cargo_toml: &str) -> Result<(), String> {
    let entries = parse_cargo_config_entries(member_cargo_toml)
        .map_err(|_| "invalid-member-cargo-toml".to_owned())?;
    let mut saw_workspace_true = false;
    for (path, val) in &entries {
        match path.as_slice() {
            [a, ..] if a == "cargo-features" => {
                return Err("uninspected-cargo-features".to_owned());
            }
            [a] if a == "lints" => {
                if *val != CargoConfigValue::Table {
                    return Err("missing-workspace-lint-inheritance".to_owned());
                }
            }
            [a, b] if a == "lints" && b == "workspace" => {
                if *val != CargoConfigValue::Bool(true) {
                    return Err("missing-workspace-lint-inheritance".to_owned());
                }
                saw_workspace_true = true;
            }
            [a, ..] if a == "lints" => {
                return Err("missing-workspace-lint-inheritance".to_owned());
            }
            _ => {}
        }
    }
    if !saw_workspace_true {
        return Err("missing-workspace-lint-inheritance".to_owned());
    }
    Ok(())
}

pub(super) fn validate_rust_source_no_unsafe(source: &str) -> Result<(), String> {
    let mut rest = strip_rust_bom_and_shebang(source);
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        if let RustToken::Ident { text, raw: false } = tok
            && text == "unsafe"
        {
            return Err("unauthorized-unsafe-code".to_owned());
        }
        rest = next_rest;
    }
    Ok(())
}

fn parse_negative_unsafe_fixtures(
    inventory_toml: &str,
    workspace_root: &Path,
) -> Result<BTreeSet<std::path::PathBuf>, String> {
    let array_body = extract_toml_array(inventory_toml, "fixtures", "files")
        .map_err(|_| "invalid-inventory-fixtures".to_owned())?
        .ok_or_else(|| "missing-inventory-fixtures".to_owned())?;
    let trimmed = array_body.trim();
    if trimmed.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut raw_items: Vec<&str> = trimmed.split(',').collect();
    if raw_items.last().is_some_and(|tail| tail.trim().is_empty()) {
        raw_items.pop();
    }
    let mut fixtures = BTreeSet::new();
    for item in raw_items {
        let rel = unquote_toml_string(item.trim())
            .ok_or_else(|| "invalid-inventory-fixtures".to_owned())?;
        if let Some(file_name) = rel.strip_prefix("xtask/tests/fixtures/")
            && !file_name.is_empty()
            && !file_name.contains('/')
            && !file_name.contains('\\')
            && file_name != "."
            && file_name != ".."
            && file_name.ends_with(".rs")
        {
            fixtures.insert(canonical_or_raw_path(&workspace_root.join(rel)));
        }
    }
    Ok(fixtures)
}

fn scan_crate_dir_for_unsafe_usage(
    dir: &Path,
    cargo_target_dir: Option<&Path>,
    exempt_fixtures: &BTreeSet<std::path::PathBuf>,
    budget: &mut CustodySealSourceBudget,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-custody-seal-source-scan".to_owned());
        }
        if file_type.is_dir() {
            if let Some(target_dir) = cargo_target_dir
                && canonical_or_raw_path(&path) == target_dir
            {
                continue;
            }
            scan_crate_dir_for_unsafe_usage(&path, cargo_target_dir, exempt_fixtures, budget)?;
        } else if file_type.is_file() && classify_rust_source_extension(&path)? {
            if exempt_fixtures.contains(&canonical_or_raw_path(&path)) {
                continue;
            }
            let content = read_custody_seal_source_bounded(&path, budget)?;
            validate_rust_source_no_unsafe(&content)?;
        }
    }
    Ok(())
}

/// Enforce workspace-wide `unsafe_code = "forbid"` inheritance and `governance/ownership.toml`
/// `[unsafe_boundary].admitted_crates` across all workspace members.
///
/// Verifies that the workspace root `Cargo.toml` sets `[workspace.lints.rust] unsafe_code = "forbid"`,
/// that every crate listed in `[unsafe_boundary].admitted_crates` is a valid non-`munio-contracts`
/// workspace member, and that every non-admitted workspace member uses a supported Edition 2021+
/// (`2021` or `2024`), inherits workspace lints via `[lints] workspace = true` without local
/// `[lints.*]` overrides, and contains no unquoted, uncommented `unsafe` keyword tokens (including
/// Rust 2024 `#[unsafe(...)]` attributes) in its scanned `.rs` sources. Non-target negative
/// compiler-lint fixture files explicitly registered under `xtask/tests/fixtures/*.rs` in
/// `governance/inventory.toml` are excluded from the `xtask` directory scan (while failing closed
/// if symlinked or declared as a Cargo target `src_path`).
pub(crate) fn validate_workspace_unsafe_boundary(
    root_cargo_toml: &str,
    ownership_toml: &str,
    inventory_toml: &str,
    cargo_metadata_json: &str,
) -> Result<(), String> {
    validate_workspace_unsafe_lint_policy(root_cargo_toml)?;
    let admitted_crates = parse_unsafe_boundary_admitted_crates(ownership_toml)?;
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let graph = parse_cargo_metadata_graph(&parsed)?;
    let (_contracts_pkg, member_dirs) = validate_custody_seal_metadata_boundary(&graph)?;
    let xtask_exempt_fixtures =
        parse_negative_unsafe_fixtures(inventory_toml, Path::new(graph.workspace_root))?;
    let empty_exempt = BTreeSet::new();

    let member_names: BTreeSet<&str> = graph
        .packages
        .iter()
        .filter(|pkg| member_dirs.contains_key(pkg.id))
        .map(|pkg| pkg.name)
        .collect();
    for admitted in &admitted_crates {
        if !member_names.contains(admitted.as_str()) {
            return Err("unknown-unsafe-boundary-crate".to_owned());
        }
    }

    let mut budget = CustodySealSourceBudget::default_limits();
    for pkg in &graph.packages {
        let Some(pkg_dir) = member_dirs.get(pkg.id) else {
            continue;
        };
        if admitted_crates.contains(pkg.name) {
            continue;
        }
        validate_package_editions_for_scanner(pkg)?;
        let Some(manifest_path_str) = pkg.manifest_path else {
            return Err("missing-package-manifest-path".to_owned());
        };
        let manifest_path = Path::new(manifest_path_str);
        if fs::symlink_metadata(manifest_path)
            .map_err(|_| "unreadable-member-cargo-toml".to_owned())?
            .file_type()
            .is_symlink()
        {
            return Err("symlink-in-custody-seal-source-scan".to_owned());
        }
        let manifest_toml = read_custody_seal_source_bounded(manifest_path, &mut budget)?;
        validate_member_lint_inheritance(&manifest_toml)?;
        let exempt = if pkg.name == "xtask" {
            if let Some(targets) = pkg.targets.as_deref() {
                for target in targets {
                    if xtask_exempt_fixtures
                        .contains(&canonical_or_raw_path(Path::new(target.src_path)))
                    {
                        return Err("unauthorized-unsafe-code".to_owned());
                    }
                }
            }
            &xtask_exempt_fixtures
        } else {
            &empty_exempt
        };
        scan_crate_dir_for_unsafe_usage(
            pkg_dir,
            graph.target_directory.as_deref(),
            exempt,
            &mut budget,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::cargo_config::validate_rustflags_env_value;
    use crate::policy::test_support::create_private_temp_dir;
    use crate::policy::validate_custody_seal_cargo_config_rustflags;

    #[test]
    fn workspace_unsafe_boundary_enforces_root_forbid_member_lints_admitted_list_and_unsafe_scan()
    -> Result<(), Box<dyn std::error::Error>> {
        let root_guard = create_private_temp_dir("munio-policy-unsafe-boundary")?;
        let root = root_guard.path().to_path_buf();
        let contracts_dir = root.join("crates/munio-contracts");
        let consumer_dir = root.join("crates/munio-consumer");
        let ffi_dir = root.join("crates/munio-ffi");
        fs::create_dir_all(contracts_dir.join("src"))?;
        fs::create_dir_all(consumer_dir.join("src"))?;
        fs::create_dir_all(ffi_dir.join("src"))?;

        let inheriting_manifest = "[package]\nname = \"crate\"\n\n[lints]\nworkspace = true\n";
        fs::write(contracts_dir.join("Cargo.toml"), inheriting_manifest)?;
        fs::write(consumer_dir.join("Cargo.toml"), inheriting_manifest)?;
        fs::write(
            ffi_dir.join("Cargo.toml"),
            "[package]\nname = \"munio-ffi\"\n",
        )?;

        fs::write(
            contracts_dir.join("src/lib.rs"),
            "// unsafe is allowed inside comments and strings\npub const S: &str = \"unsafe\";\npub fn r#unsafe() {}\n",
        )?;
        fs::write(consumer_dir.join("src/lib.rs"), "pub fn safe_fn() {}\n")?;
        fs::write(
            ffi_dir.join("src/lib.rs"),
            "pub fn ffi_call() { unsafe {} }\n",
        )?;

        let root_str = root.to_string_lossy().replace('\\', "\\\\");
        let target_str = root.join("target").to_string_lossy().replace('\\', "\\\\");
        let contracts_manifest = contracts_dir
            .join("Cargo.toml")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let contracts_lib = contracts_dir
            .join("src/lib.rs")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let consumer_manifest = consumer_dir
            .join("Cargo.toml")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let consumer_lib = consumer_dir
            .join("src/lib.rs")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let ffi_manifest = ffi_dir
            .join("Cargo.toml")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let ffi_lib = ffi_dir
            .join("src/lib.rs")
            .to_string_lossy()
            .replace('\\', "\\\\");

        let meta = format!(
            r#"{{
  "workspace_root": "{root_str}",
  "target_directory": "{target_str}",
  "workspace_members": ["id-contracts", "id-consumer", "id-ffi"],
  "packages": [
    {{
      "id": "id-contracts",
      "name": "munio-contracts",
      "edition": "2024",
      "source": null,
      "manifest_path": "{contracts_manifest}",
      "features": {{"default": [], "custody-seal-gate": []}},
      "dependencies": [],
      "targets": [{{"name": "munio_contracts", "edition": "2024", "kind": ["lib"], "src_path": "{contracts_lib}"}}]
    }},
    {{
      "id": "id-consumer",
      "name": "munio-consumer",
      "edition": "2024",
      "source": null,
      "manifest_path": "{consumer_manifest}",
      "features": {{"default": []}},
      "dependencies": [],
      "targets": [{{"name": "munio_consumer", "edition": "2024", "kind": ["lib"], "src_path": "{consumer_lib}"}}]
    }},
    {{
      "id": "id-ffi",
      "name": "munio-ffi",
      "edition": "2024",
      "source": null,
      "manifest_path": "{ffi_manifest}",
      "features": {{"default": []}},
      "dependencies": [],
      "targets": [{{"name": "munio_ffi", "edition": "2024", "kind": ["lib"], "src_path": "{ffi_lib}"}}]
    }}
  ],
  "resolve": {{"nodes": [
    {{"id": "id-contracts", "dependencies": [], "features": []}},
    {{"id": "id-consumer", "dependencies": [], "features": []}},
    {{"id": "id-ffi", "dependencies": [], "features": []}}
  ]}}
}}"#
        );

        let root_cargo = "[workspace.lints.rust]\nunsafe_code = \"forbid\"\n";
        let root_cargo_inline =
            "[workspace.lints.rust]\nunsafe_code = { level = \"forbid\", priority = -1 }\n";
        let ownership_admitting_ffi = "[unsafe_boundary]\nadmitted_crates = [\"munio-ffi\"]\n";
        let ownership_empty = "[unsafe_boundary]\nadmitted_crates = []\n";
        let empty_inventory = "[fixtures]\nfiles = []\n";

        // Admitted FFI crate passes while non-admitted crates inherit forbid and have no `unsafe`.
        assert_eq!(
            validate_workspace_unsafe_boundary(
                root_cargo,
                ownership_admitting_ffi,
                empty_inventory,
                &meta
            ),
            Ok(())
        );
        assert_eq!(
            validate_workspace_unsafe_boundary(
                root_cargo_inline,
                ownership_admitting_ffi,
                empty_inventory,
                &meta
            ),
            Ok(())
        );

        // Missing or weakened root `[workspace.lints.rust] unsafe_code` fails closed.
        for bad_root in [
            "[workspace]\nmembers = []\n",
            "[workspace.lints.rust]\nunsafe_code = \"deny\"\n",
            "[workspace.lints.rust]\nunsafe_code = { level = \"warn\" }\n",
            "[workspace.lints.rust]\nunsafe_code = \"forbid\"\nunsafe-code = \"allow\"\n",
        ] {
            assert_eq!(
                validate_workspace_unsafe_boundary(
                    bad_root,
                    ownership_admitting_ffi,
                    empty_inventory,
                    &meta
                ),
                Err("missing-workspace-unsafe-forbid".to_owned())
            );
        }

        // Missing `[unsafe_boundary]`, unknown crate, or admitting `munio-contracts` fails closed.
        assert_eq!(
            validate_workspace_unsafe_boundary(root_cargo, "[ownership]\n", empty_inventory, &meta),
            Err("missing-unsafe-boundary-policy".to_owned())
        );
        assert_eq!(
            validate_workspace_unsafe_boundary(
                root_cargo,
                "[unsafe_boundary]\nadmitted_crates = [\"munio-contracts\"]\n",
                empty_inventory,
                &meta
            ),
            Err("invalid-unsafe-boundary-admitted-crates".to_owned())
        );
        assert_eq!(
            validate_workspace_unsafe_boundary(
                root_cargo,
                "[unsafe_boundary]\nadmitted_crates = [\"nonexistent-crate\"]\n",
                empty_inventory,
                &meta
            ),
            Err("unknown-unsafe-boundary-crate".to_owned())
        );

        // Unadmitted crate missing `[lints] workspace = true` fails closed.
        assert_eq!(
            validate_workspace_unsafe_boundary(root_cargo, ownership_empty, empty_inventory, &meta),
            Err("missing-workspace-lint-inheritance".to_owned())
        );

        // Unadmitted crate with local `[lints.rust]` override fails closed.
        fs::write(
            consumer_dir.join("Cargo.toml"),
            "[package]\nname = \"munio-consumer\"\n\n[lints]\nworkspace = true\n\n[lints.rust]\nunsafe_code = \"allow\"\n",
        )?;
        assert_eq!(
            validate_workspace_unsafe_boundary(
                root_cargo,
                ownership_admitting_ffi,
                empty_inventory,
                &meta
            ),
            Err("missing-workspace-lint-inheritance".to_owned())
        );
        fs::write(consumer_dir.join("Cargo.toml"), inheriting_manifest)?;

        // Unadmitted crate containing `unsafe` block, `unsafe fn`, or Rust 2024 `#[unsafe(...)]`
        // attribute fails closed, even if listed in `governance/inventory.toml` `[fixtures].files`.
        let forged_consumer_inventory =
            "[fixtures]\nfiles = [\"crates/munio-consumer/src/lib.rs\"]\n";
        for bad_src in [
            "pub fn f() { unsafe {} }\n",
            "pub unsafe fn f() {}\n",
            "#[unsafe(no_mangle)]\npub extern \"C\" fn f() {}\n",
        ] {
            fs::write(consumer_dir.join("src/lib.rs"), bad_src)?;
            assert_eq!(
                validate_workspace_unsafe_boundary(
                    root_cargo,
                    ownership_admitting_ffi,
                    forged_consumer_inventory,
                    &meta
                ),
                Err("unauthorized-unsafe-code".to_owned()),
                "must reject unsafe source: {bad_src:?}"
            );
        }
        fs::write(consumer_dir.join("src/lib.rs"), "pub fn safe_fn() {}\n")?;

        // Registered `xtask/tests/fixtures/*.rs` negative compiler fixture passes only when listed
        // in `governance/inventory.toml` and not declared as a Cargo target `src_path`.
        let xtask_dir = root.join("xtask");
        fs::create_dir_all(xtask_dir.join("src"))?;
        fs::create_dir_all(xtask_dir.join("tests/fixtures"))?;
        fs::write(xtask_dir.join("Cargo.toml"), inheriting_manifest)?;
        fs::write(xtask_dir.join("src/lib.rs"), "pub fn ok() {}\n")?;
        fs::write(
            xtask_dir.join("tests/fixtures/bad-unsafe.rs"),
            "pub fn bad() { unsafe {} }\n",
        )?;
        let xtask_manifest = xtask_dir
            .join("Cargo.toml")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let xtask_lib = xtask_dir
            .join("src/lib.rs")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let bad_fixture_path = xtask_dir
            .join("tests/fixtures/bad-unsafe.rs")
            .to_string_lossy()
            .replace('\\', "\\\\");
        let meta_with_xtask = format!(
            r#"{{
  "workspace_root": "{root_str}",
  "target_directory": "{target_str}",
  "workspace_members": ["id-contracts", "id-xtask"],
  "packages": [
    {{
      "id": "id-contracts",
      "name": "munio-contracts",
      "edition": "2024",
      "source": null,
      "manifest_path": "{contracts_manifest}",
      "features": {{"default": [], "custody-seal-gate": []}},
      "dependencies": [],
      "targets": [{{"name": "munio_contracts", "edition": "2024", "kind": ["lib"], "src_path": "{contracts_lib}"}}]
    }},
    {{
      "id": "id-xtask",
      "name": "xtask",
      "edition": "2024",
      "source": null,
      "manifest_path": "{xtask_manifest}",
      "features": {{"default": []}},
      "dependencies": [],
      "targets": [{{"name": "xtask", "edition": "2024", "kind": ["lib"], "src_path": "{xtask_lib}"}}]
    }}
  ],
  "resolve": {{"nodes": [
    {{"id": "id-contracts", "dependencies": [], "features": []}},
    {{"id": "id-xtask", "dependencies": [], "features": []}}
  ]}}
}}"#
        );
        let registered_inventory = "[fixtures]\nfiles = [\"xtask/tests/fixtures/bad-unsafe.rs\"]\n";
        assert_eq!(
            validate_workspace_unsafe_boundary(
                root_cargo,
                ownership_empty,
                registered_inventory,
                &meta_with_xtask
            ),
            Ok(())
        );
        // Unregistered unsafe file in `xtask/tests/fixtures/` fails closed.
        assert_eq!(
            validate_workspace_unsafe_boundary(
                root_cargo,
                ownership_empty,
                empty_inventory,
                &meta_with_xtask
            ),
            Err("unauthorized-unsafe-code".to_owned())
        );
        // Registered fixture declared as a Cargo target `src_path` fails closed.
        let meta_xtask_target_fixture = meta_with_xtask.replace(
            &format!(r#""src_path": "{xtask_lib}""#),
            &format!(r#""src_path": "{bad_fixture_path}""#),
        );
        assert_eq!(
            validate_workspace_unsafe_boundary(
                root_cargo,
                ownership_empty,
                registered_inventory,
                &meta_xtask_target_fixture
            ),
            Err("unauthorized-unsafe-code".to_owned())
        );

        // Rustflags channels reject `--cap-lints` and `-A`/`--allow`/`-W`/`-D`/`--force-warn`
        // targeting `unsafe_code` (with hyphens, `rust::` prefix, or mixed case).
        for bad_flag in [
            "--cap-lints=allow",
            "--cap-lints allow",
            "-A unsafe_code",
            "-Aunsafe-code",
            "--allow=rust::unsafe_code",
            "--allow=RUST::UNSAFE-CODE",
            "-W unsafe_code",
            "-D unsafe-code",
            "--force-warn=unsafe_code",
        ] {
            assert_eq!(
                validate_rustflags_env_value("RUSTFLAGS", bad_flag),
                Err("unauthorized-unsafe-lint-override".to_owned()),
                "must reject unsafe rustflag: {bad_flag:?}"
            );
            let cfg = format!("[build]\nrustflags = \"{bad_flag}\"\n");
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(&cfg),
                Err("unauthorized-unsafe-lint-override".to_owned()),
                "must reject unsafe config rustflag: {bad_flag:?}"
            );
        }

        // Parse boolean `false` cleanly as `CargoConfigValue::Bool(false)`.
        let parsed_false = parse_cargo_config_entries("[lints]\nworkspace = false\n")?;
        assert!(parsed_false.contains(&(
            vec!["lints".to_owned(), "workspace".to_owned()],
            CargoConfigValue::Bool(false),
        )));

        // Workspace `[workspace.lints.rust]` allows unrelated sibling lint keys and hyphenated
        // inline table form, while rejecting mis-scoped or wrong-lint `forbid` entries.
        let root_with_sibling_lints =
            "[workspace.lints.rust]\nmissing_docs = \"warn\"\nunsafe_code = \"forbid\"\n";
        let root_with_hyphenated_table = "[workspace.lints.rust.unsafe-code]\nlevel = \"forbid\"\n";
        assert_eq!(
            validate_workspace_unsafe_lint_policy(root_with_sibling_lints),
            Ok(())
        );
        assert_eq!(
            validate_workspace_unsafe_lint_policy(root_with_hyphenated_table),
            Ok(())
        );
        for wrong_scope_root in [
            "[other.lints.rust]\nunsafe_code = \"forbid\"\n",
            "[workspace.other.rust]\nunsafe_code = \"forbid\"\n",
            "[workspace.lints.other]\nunsafe_code = \"forbid\"\n",
            "[workspace.lints.rust]\nother_lint = \"forbid\"\n",
            "[workspace.lints.rust.other_lint]\nlevel = \"forbid\"\n",
        ] {
            assert_eq!(
                validate_workspace_unsafe_lint_policy(wrong_scope_root),
                Err("missing-workspace-unsafe-forbid".to_owned()),
                "must reject wrong-scope root policy: {wrong_scope_root:?}"
            );
        }
        for bad_root_features in [
            "cargo-features = [\"profile-rustflags\"]\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
            "cargo-features = [\"edition2024\"]\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
        ] {
            assert_eq!(
                validate_workspace_unsafe_lint_policy(bad_root_features),
                Err("uninspected-cargo-features".to_owned()),
                "must reject unstable cargo-features in root manifest: {bad_root_features:?}"
            );
        }

        // Admitted crate list validates empty entries, invalid characters, underscores, and duplicates.
        assert_eq!(
            parse_unsafe_boundary_admitted_crates(
                "[unsafe_boundary]\nadmitted_crates = [\"valid_crate\", \"valid-crate-2\"]\n"
            ),
            Ok(BTreeSet::from([
                "valid_crate".to_owned(),
                "valid-crate-2".to_owned(),
            ]))
        );
        for bad_admitted in [
            "[unsafe_boundary]\nadmitted_crates = [\"\"]\n",
            "[unsafe_boundary]\nadmitted_crates = [\"bad/crate\"]\n",
            "[unsafe_boundary]\nadmitted_crates = [\"dup-crate\", \"dup-crate\"]\n",
        ] {
            assert_eq!(
                parse_unsafe_boundary_admitted_crates(bad_admitted),
                Err("invalid-unsafe-boundary-admitted-crates".to_owned()),
                "must reject invalid admitted list: {bad_admitted:?}"
            );
        }

        // Member lint inheritance permits non-`[lints]` sections and top-level non-`lints`
        // scalars, while rejecting non-table `lints`, unstable `cargo-features`, mis-scoped
        // `workspace = true`, or unrelated `[lints]` boolean keys.
        assert_eq!(
            validate_member_lint_inheritance(
                "custom = \"ok\"\n[package]\nname = \"demo\"\n[features]\ndefault = []\n[lints]\nworkspace = true\n"
            ),
            Ok(())
        );
        for bad_member_features in [
            "cargo-features = [\"profile-rustflags\"]\n[package]\nname = \"demo\"\n[lints]\nworkspace = true\n",
            "cargo-features = [\"edition2024\"]\n[package]\nname = \"demo\"\n[lints]\nworkspace = true\n",
        ] {
            assert_eq!(
                validate_member_lint_inheritance(bad_member_features),
                Err("uninspected-cargo-features".to_owned()),
                "must reject unstable cargo-features in member manifest: {bad_member_features:?}"
            );
        }
        for bad_member in [
            "lints = true\n[package]\nname = \"demo\"\n",
            "[package]\nname = \"demo\"\nworkspace = true\n",
            "[package]\nname = \"demo\"\n[lints]\nother = true\n",
        ] {
            assert_eq!(
                validate_member_lint_inheritance(bad_member),
                Err("missing-workspace-lint-inheritance".to_owned()),
                "must reject invalid member lint inheritance: {bad_member:?}"
            );
        }

        // Source-directory unsafe scanner inspects `.rs` files only, ignores non-`.rs`
        // documentation/config files even if they contain the word `unsafe`, and rejects
        // non-canonical `.rs` extension casing (`.RS`, `.Rs`).
        let scan_dir = root.join("non-rs-ignored");
        fs::create_dir_all(&scan_dir)?;
        fs::write(scan_dir.join("lib.rs"), "pub fn safe() -> u8 { 1 }\n")?;
        fs::write(scan_dir.join("README.md"), "Do not use unsafe {} here.\n")?;
        let mut scan_budget = CustodySealSourceBudget::default_limits();
        assert_eq!(
            scan_crate_dir_for_unsafe_usage(&scan_dir, None, &BTreeSet::new(), &mut scan_budget),
            Ok(())
        );
        for bad_ext in ["Upper.RS", "Mixed.Rs"] {
            let bad_file = scan_dir.join(bad_ext);
            fs::write(&bad_file, "pub fn safe() -> u8 { 1 }\n")?;
            let mut ext_budget = CustodySealSourceBudget::default_limits();
            assert_eq!(
                scan_crate_dir_for_unsafe_usage(&scan_dir, None, &BTreeSet::new(), &mut ext_budget),
                Err("non-canonical-rust-source-extension".to_owned()),
                "unsafe scanner must reject non-canonical extension: {bad_ext}"
            );
            fs::remove_file(&bad_file)?;
        }

        Ok(())
    }

    #[test]
    fn workspace_unsafe_boundary_covers_malformed_inputs_symlinks_and_target_dir_skip()
    -> Result<(), Box<dyn std::error::Error>> {
        let root_guard = create_private_temp_dir("munio-policy-unsafe-edge")?;
        let root = root_guard.path().to_path_buf();

        // Trailing comma in admitted_crates succeeds; non-quoted entries fail closed.
        assert_eq!(
            parse_unsafe_boundary_admitted_crates(
                "[unsafe_boundary]\nadmitted_crates = [\"valid_crate\",]\n"
            ),
            Ok(BTreeSet::from(["valid_crate".to_owned()]))
        );
        assert_eq!(
            parse_unsafe_boundary_admitted_crates(
                "[unsafe_boundary]\nadmitted_crates = [unquoted_crate]\n"
            ),
            Err("invalid-unsafe-boundary-admitted-crates".to_owned())
        );

        // Malformed TOML fails closed for both workspace root and member manifests,
        // and `[lints] workspace = false` is rejected.
        assert_eq!(
            validate_workspace_unsafe_lint_policy("[workspace\nbroken = "),
            Err("invalid-workspace-cargo-toml".to_owned())
        );
        assert_eq!(
            validate_member_lint_inheritance("[package\nbroken = "),
            Err("invalid-member-cargo-toml".to_owned())
        );
        assert_eq!(
            validate_member_lint_inheritance(
                "[package]\nname = \"demo\"\n[lints]\nworkspace = false\n"
            ),
            Err("missing-workspace-lint-inheritance".to_owned())
        );

        // Inventory fixtures parser fails closed on missing section or non-quoted items.
        assert_eq!(
            parse_negative_unsafe_fixtures("[other]\nfiles = []\n", &root),
            Err("missing-inventory-fixtures".to_owned())
        );
        assert_eq!(
            parse_negative_unsafe_fixtures("[fixtures]\nfiles = [unquoted]\n", &root),
            Err("invalid-inventory-fixtures".to_owned())
        );

        // Invalid cargo metadata JSON fails closed before graph traversal.
        let valid_root_toml = "[workspace.lints.rust]\nunsafe_code = \"forbid\"\n";
        let empty_ownership = "[unsafe_boundary]\nadmitted_crates = []\n";
        let empty_inventory = "[fixtures]\nfiles = []\n";
        assert_eq!(
            validate_workspace_unsafe_boundary(
                valid_root_toml,
                empty_ownership,
                empty_inventory,
                "{not-json"
            ),
            Err("invalid-cargo-metadata-json".to_owned())
        );

        // Embedded cargo target directory inside a scanned crate is skipped cleanly.
        let scan_dir = root.join("crate-with-target");
        let embedded_target = scan_dir.join("target");
        fs::create_dir_all(&embedded_target)?;
        fs::write(scan_dir.join("lib.rs"), "pub fn ok() -> u8 { 1 }\n")?;
        fs::write(
            embedded_target.join("generated.rs"),
            "pub fn generated() { unsafe {} }\n",
        )?;
        let canonical_target = canonical_or_raw_path(&embedded_target);
        let mut target_budget = CustodySealSourceBudget::default_limits();
        assert_eq!(
            scan_crate_dir_for_unsafe_usage(
                &scan_dir,
                Some(&canonical_target),
                &BTreeSet::new(),
                &mut target_budget,
            ),
            Ok(())
        );

        // Non-workspace dependency packages in cargo metadata are ignored while members are checked.
        let contracts_dir = root.join("crates/munio-contracts");
        fs::create_dir_all(contracts_dir.join("src"))?;
        let inheriting_manifest =
            "[package]\nname = \"munio-contracts\"\n\n[lints]\nworkspace = true\n";
        fs::write(contracts_dir.join("Cargo.toml"), inheriting_manifest)?;
        fs::write(contracts_dir.join("src/lib.rs"), "pub fn safe() {}\n")?;
        let esc = |p: &Path| {
            p.to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
        };
        let meta_with_external_dep = format!(
            r#"{{
                "workspace_root": "{}",
                "target_directory": "{}",
                "workspace_members": ["ws:munio-contracts"],
                "packages": [
                    {{"id":"ws:munio-contracts","name":"munio-contracts","edition":"2024","source":null,"manifest_path":"{}","features":{{"default":[]}},"dependencies":[],"targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}]}},
                    {{"id":"ext:dep","name":"ext-dep","edition":"2024","source":"registry+https://example.invalid","manifest_path":"/external/Cargo.toml","features":{{"default":[]}},"dependencies":[]}}
                ],
                "resolve": {{"nodes": [{{"id":"ws:munio-contracts","dependencies":[],"features":[]}},{{"id":"ext:dep","dependencies":[],"features":[]}}]}}
            }}"#,
            esc(&root),
            esc(&root.join("target")),
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&contracts_dir.join("src/lib.rs")),
        );
        assert_eq!(
            validate_workspace_unsafe_boundary(
                valid_root_toml,
                empty_ownership,
                empty_inventory,
                &meta_with_external_dep,
            ),
            Ok(())
        );

        // Missing member Cargo.toml fails closed as unreadable.
        fs::remove_file(contracts_dir.join("Cargo.toml"))?;
        assert_eq!(
            validate_workspace_unsafe_boundary(
                valid_root_toml,
                empty_ownership,
                empty_inventory,
                &meta_with_external_dep,
            ),
            Err("unreadable-member-cargo-toml".to_owned())
        );
        fs::write(contracts_dir.join("Cargo.toml"), inheriting_manifest)?;

        #[cfg(unix)]
        {
            // Symlinks inside a scanned crate directory fail closed.
            let link_in_dir = scan_dir.join("linked.rs");
            std::os::unix::fs::symlink(scan_dir.join("lib.rs"), &link_in_dir)?;
            let mut link_budget = CustodySealSourceBudget::default_limits();
            assert_eq!(
                scan_crate_dir_for_unsafe_usage(
                    &scan_dir,
                    Some(&canonical_target),
                    &BTreeSet::new(),
                    &mut link_budget,
                ),
                Err("symlink-in-custody-seal-source-scan".to_owned())
            );
            fs::remove_file(&link_in_dir)?;

            // Symlinked member Cargo.toml fails closed.
            let real_manifest = root.join("real-Cargo.toml");
            fs::write(&real_manifest, inheriting_manifest)?;
            let linked_manifest = contracts_dir.join("Cargo.toml");
            fs::remove_file(&linked_manifest)?;
            std::os::unix::fs::symlink(&real_manifest, &linked_manifest)?;
            assert_eq!(
                validate_workspace_unsafe_boundary(
                    valid_root_toml,
                    empty_ownership,
                    empty_inventory,
                    &meta_with_external_dep,
                ),
                Err("symlink-in-custody-seal-source-scan".to_owned())
            );
        }

        Ok(())
    }
}

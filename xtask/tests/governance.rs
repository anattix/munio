//! Public-boundary governance integration tests.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_private_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    #[cfg(unix)]
    use std::os::unix::fs::DirBuilderExt;

    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let candidate = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
        #[cfg(unix)]
        let builder = {
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("create-private-temp-dir-failed: {err}")),
        }
    }
    Err("create-private-temp-dir-exhausted".to_owned())
}

const MINIMAL_VALID_PROTECTION_RS: &str = "\
#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
pub struct AssertedCustodySeal { _private: () }\n\
impl AssertedCustodySeal {\n\
    #[cfg(feature = \"custody-seal-gate\")]\n\
    pub const ASSERTED_SEAL: Self = Self { _private: () };\n\
}\n\
pub struct Sealed;\n\
impl Sealed {\n\
    pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self }\n\
}\n";

const MINIMAL_VALID_CUSTODY_PROTECTION_RS: &str = "\
mod sealed {\n\
    pub trait Sealed {}\n\
}\n\
pub trait ProtectedEnvelopeBackend: sealed::Sealed {}\n\
pub struct ProductionHqcStopGate;\n\
impl sealed::Sealed for ProductionHqcStopGate {}\n\
impl ProtectedEnvelopeBackend for ProductionHqcStopGate {}\n";

fn run_policy_check_clean_env(root: &str) -> Result<(), String> {
    let neutral_cwd = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_xtask"));
    cmd.current_dir(&neutral_cwd)
        .env_clear()
        .args(["policy-check", "--root", root]);
    for key in [
        "PATH",
        "HOME",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "CARGO",
        "RUSTC",
        "TMPDIR",
        "TEMP",
        "TMP",
        "MUNIO_TEST_TMPDIR",
        "SystemRoot",
        "USERPROFILE",
        "PATHEXT",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    let out = cmd
        .output()
        .map_err(|e| format!("spawn xtask policy-check: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let trimmed = stderr.trim();
        let error_line = trimmed
            .lines()
            .find_map(|line| line.trim().strip_prefix("xtask error:").map(str::trim))
            .unwrap_or(trimmed);
        Err(error_line.to_owned())
    }
}

fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "missing-repo-root".to_owned())
}

fn make_temp_seed(label: &str) -> Result<PathBuf, String> {
    let root = repo_root()?;
    let tmp = create_private_temp_dir(&format!("munio-xtask-test-{label}"))?;
    copy_seed_files(&root, &tmp)?;
    Ok(tmp)
}

fn copy_seed_files(src_root: &Path, dst_root: &Path) -> Result<(), String> {
    let files = [
        "LICENSE",
        "README.md",
        "CHANGELOG.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "GOVERNANCE.md",
        "CODE_OF_CONDUCT.md",
        "docs/governance-charter.md",
        ".gitattributes",
        "deny.toml",
        ".cargo/config.toml",
        "rust-toolchain.toml",
        "ci/cargo-baseline.toml",
        "ci/gates.toml",
        "ci/matrix.toml",
        "ci/tools.lock.toml",
        "ci/scripts/provision-cargo-tool.py",
        "ci/scripts/sync-labels.py",
        "ci/scripts/verify-cargo-config.py",
        "ci/hygiene-rules.toml",
        "governance/identities.toml",
        "governance/exceptions.toml",
        "governance/gatekeeper.toml",
        "governance/inventory.toml",
        "governance/legal-register.toml",
        "governance/ownership.toml",
        "governance/repository-state.toml",
        ".github/CODEOWNERS",
        ".github/labels.json",
        ".github/actions/verify-cargo-config/action.yml",
        ".github/rulesets/branches.json",
        ".github/rulesets/tags.json",
        ".github/workflows/ci.yml",
        ".github/workflows/pr-metadata.yml",
        ".github/workflows/scheduled.yml",
        "xtask/src/quality.rs",
        "xtask/src/main.rs",
        "xtask/src/lib.rs",
        "crates/munio-contracts/src/protection.rs",
        "crates/munio-evidence/tests/fixtures/ocsf-1.10.0-schema.json",
        "crates/munio-store-local/src/lib.rs",
        "crates/munio-store-local/src/staging/mod.rs",
        "crates/munio-store-local/src/staging/custody.rs",
        "crates/munio-store-local/src/staging/lock.rs",
        "crates/munio-store-local/src/staging_portable.rs",
        "crates/munio-store-local/src/windows_probe.rs",
        "crates/munio-store-local/src/receipt_journal/state.rs",
        "crates/munio-store-local/src/receipt_journal/portable_state.rs",
        "crates/munio-store-local/src/floor_store/mod.rs",
        "Cargo.lock",
        "supply-chain/config.toml",
        "supply-chain/audits.toml",
        "supply-chain/imports.lock",
        "crates/munio-trust-anchor/Cargo.toml",
        "crates/munio-store-local/Cargo.toml",
        "crates/munio-host-linux/Cargo.toml",
        "docs/decisions/0001-topology.md",
        "docs/decisions/0002-gatekeeper.md",
        "docs/decisions/0003-compatibility.md",
        "docs/decisions/0004-rust.md",
        "docs/decisions/0005-supply-chain.md",
        "docs/decisions/0006-quality-proofs.md",
        "docs/decisions/0007-mne01-envelope-framing.md",
        "docs/decisions/0008-support-profiles.md",
        "docs/decisions/0009-evidence-verification.md",
    ];
    for rel in files {
        let src = src_root.join(rel);
        let dst = dst_root.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir-failed: {e}"))?;
        }
        let bytes = fs::read(&src).map_err(|e| format!("read-failed for {rel}: {e}"))?;
        fs::write(&dst, bytes).map_err(|e| format!("write-failed for {rel}: {e}"))?;
    }
    copy_issue_templates(src_root, dst_root)?;
    write_minimal_offline_workspace(dst_root)?;
    Ok(())
}

fn copy_issue_templates(src_root: &Path, dst_root: &Path) -> Result<(), String> {
    let src_dir = src_root.join(".github/ISSUE_TEMPLATE");
    let dst_dir = dst_root.join(".github/ISSUE_TEMPLATE");
    fs::create_dir_all(&dst_dir).map_err(|e| format!("mkdir issue templates: {e}"))?;
    let entries = fs::read_dir(&src_dir).map_err(|e| format!("read_dir issue templates: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry issue templates: {e}"))?;
        let path = entry.path();
        if path.is_file() {
            let bytes = fs::read(&path)
                .map_err(|e| format!("read issue template {}: {e}", path.display()))?;
            fs::write(dst_dir.join(entry.file_name()), bytes)
                .map_err(|e| format!("write issue template {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

fn write_minimal_offline_workspace(dst_root: &Path) -> Result<(), String> {
    fs::create_dir_all(dst_root.join("crates/munio-contracts/src"))
        .map_err(|e| format!("mkdir minimal contracts: {e}"))?;
    fs::create_dir_all(dst_root.join("crates/munio-custody/src"))
        .map_err(|e| format!("mkdir minimal custody: {e}"))?;
    fs::create_dir_all(dst_root.join("crates/munio-kernel/src"))
        .map_err(|e| format!("mkdir minimal kernel: {e}"))?;
    fs::create_dir_all(dst_root.join("crates/munio-execution/src"))
        .map_err(|e| format!("mkdir minimal execution: {e}"))?;
    fs::create_dir_all(dst_root.join("crates/munio-agent-proto/src"))
        .map_err(|e| format!("mkdir minimal agent-proto: {e}"))?;
    fs::write(
        dst_root.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/munio-contracts\", \"crates/munio-custody\", \"crates/munio-kernel\", \"crates/munio-execution\", \"crates/munio-agent-proto\"]\n\n[workspace.package]\nlicense = \"Apache-2.0\"\nrepository = \"https://github.com/anattix/munio\"\n\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
    )
    .map_err(|e| format!("write minimal Cargo.toml: {e}"))?;
    fs::write(
        dst_root.join("governance/crates.toml"),
        concat!(
            "schema_version = 1\n\n",
            "[[crates]]\n",
            "package = \"munio-contracts\"\n",
            "path = \"crates/munio-contracts\"\n",
            "area = \"contracts\"\n",
            "role = \"library\"\n",
            "maturity = \"unassessed\"\n",
            "since = \"unreleased\"\n",
            "summary = \"Canonical wire formats and domain identifiers\"\n",
            "limitations = \"\"\n\n",
            "[[crates]]\n",
            "package = \"munio-custody\"\n",
            "path = \"crates/munio-custody\"\n",
            "area = \"crypto\"\n",
            "role = \"library\"\n",
            "maturity = \"unassessed\"\n",
            "since = \"unreleased\"\n",
            "summary = \"Secret custody envelopes and signing primitives\"\n",
            "limitations = \"\"\n\n",
            "[[crates]]\n",
            "package = \"munio-kernel\"\n",
            "path = \"crates/munio-kernel\"\n",
            "area = \"kernel\"\n",
            "role = \"library\"\n",
            "maturity = \"unassessed\"\n",
            "since = \"unreleased\"\n",
            "summary = \"Pure scheduling, leasing, and trust-floor decisions\"\n",
            "limitations = \"\"\n\n",
            "[[crates]]\n",
            "package = \"munio-execution\"\n",
            "path = \"crates/munio-execution\"\n",
            "area = \"kernel\"\n",
            "role = \"library\"\n",
            "maturity = \"unassessed\"\n",
            "since = \"unreleased\"\n",
            "summary = \"Target execution runtime and host IPC orchestration\"\n",
            "limitations = \"\"\n\n",
            "[[crates]]\n",
            "package = \"munio-agent-proto\"\n",
            "path = \"crates/munio-agent-proto\"\n",
            "area = \"contracts\"\n",
            "role = \"library\"\n",
            "maturity = \"unassessed\"\n",
            "since = \"unreleased\"\n",
            "summary = \"Agent and CAS wire protocol contracts\"\n",
            "limitations = \"\"\n",
        ),
    )
    .map_err(|e| format!("write minimal crates.toml: {e}"))?;
    let readme_path = dst_root.join("README.md");
    if readme_path.is_file() {
        let orig_readme =
            fs::read_to_string(&readme_path).map_err(|e| format!("read minimal README.md: {e}"))?;
        let mut updated = Vec::new();
        let mut in_table = false;
        for line in orig_readme
            .strip_suffix('\n')
            .unwrap_or(&orig_readme)
            .split('\n')
        {
            if in_table {
                if line == "<!-- END GENERATED: crate-table -->" {
                    updated.push("| Crate | Area | Role | Maturity | Since | Summary |");
                    updated.push("|---|---|---|---|---|---|");
                    updated.push("| `munio-contracts` | contracts | library | unassessed | unreleased | Canonical wire formats and domain identifiers |");
                    updated.push("| `munio-custody` | crypto | library | unassessed | unreleased | Secret custody envelopes and signing primitives |");
                    updated.push("| `munio-kernel` | kernel | library | unassessed | unreleased | Pure scheduling, leasing, and trust-floor decisions |");
                    updated.push("| `munio-execution` | kernel | library | unassessed | unreleased | Target execution runtime and host IPC orchestration |");
                    updated.push("| `munio-agent-proto` | contracts | library | unassessed | unreleased | Agent and CAS wire protocol contracts |");
                    updated.push(line);
                    in_table = false;
                }
                continue;
            }
            updated.push(line);
            if line.starts_with("<!-- BEGIN GENERATED: crate-table (") {
                in_table = true;
            }
        }
        let mut joined = updated.join("\n");
        joined.push('\n');
        fs::write(&readme_path, joined).map_err(|e| format!("write minimal README.md: {e}"))?;
    }
    fs::write(
        dst_root.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"munio-agent-proto\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n]\n\n[[package]]\nname = \"munio-contracts\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"munio-custody\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n]\n\n[[package]]\nname = \"munio-execution\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n \"munio-kernel\",\n]\n\n[[package]]\nname = \"munio-kernel\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n]\n",
    )
    .map_err(|e| format!("write minimal Cargo.lock: {e}"))?;
    fs::write(
        dst_root.join("NOTICE"),
        concat!(
            "Munio\n",
            "Copyright 2026 Anattix (Romain Wager)\n",
            "\n",
            "This product includes software developed at Anattix (https://github.com/anattix/munio).\n",
            "Licensed under the Apache License, Version 2.0 (the \"License\").\n",
            "\n",
            "Third-Party Dependency Notices\n",
            "------------------------------\n",
            "Resolved third-party Cargo crates (0): none.\n",
            "\n",
            "Third-Party Schema and Test-Fixture Notices\n",
            "-------------------------------------------\n",
            "Open Cybersecurity Schema Framework (OCSF) Schema v1.10.0\n",
            "Source: https://github.com/ocsf/ocsf-schema (tag v1.10.0, commit 9695d9beb6565e2a1df49ded27d9bcbe55a38a43)\n",
            "Files: crates/munio-evidence/tests/fixtures/ocsf-1.10.0-schema.json\n",
            "License: Apache-2.0\n",
            "\n",
            "Upstream NOTICE:\n",
            "  Open Cybersecurity Schema Framework\n",
            "\n",
            "  Copyright © OCSF a Series of LF Projects, LLC\n",
            "  For web site terms of use, trademark policy and other project policies please see https://lfprojects.org.\n",
            "\n",
            "  This project includes the ICD Schema developed by Symantec, a division of Broadcom.\n",
            "\n",
            "  Licensed under the Apache 2 license.\n",
            "  Refer to the Apache 2 license in the file LICENSE.\n",
        ),
    )
    .map_err(|e| format!("write minimal NOTICE: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-contracts/Cargo.toml"),
        "[package]\nname = \"munio-contracts\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[features]\ndefault = []\ncustody-seal-gate = []\n",
    )
    .map_err(|e| format!("write minimal munio-contracts Cargo.toml: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-contracts/src/lib.rs"),
        "#![no_std]\n",
    )
    .map_err(|e| format!("write minimal munio-contracts lib.rs: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-contracts/src/protection.rs"),
        MINIMAL_VALID_PROTECTION_RS,
    )
    .map_err(|e| format!("write minimal munio-contracts protection.rs: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-custody/Cargo.toml"),
        "[package]\nname = \"munio-custody\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\nmunio-contracts = { path = \"../munio-contracts\" }\n",
    )
    .map_err(|e| format!("write minimal munio-custody Cargo.toml: {e}"))?;
    fs::write(dst_root.join("crates/munio-custody/src/lib.rs"), "")
        .map_err(|e| format!("write minimal munio-custody lib.rs: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-custody/src/protection.rs"),
        MINIMAL_VALID_CUSTODY_PROTECTION_RS,
    )
    .map_err(|e| format!("write minimal munio-custody protection.rs: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-kernel/Cargo.toml"),
        "[package]\nname = \"munio-kernel\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\nmunio-contracts = { path = \"../munio-contracts\" }\n",
    )
    .map_err(|e| format!("write minimal munio-kernel Cargo.toml: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-kernel/src/lib.rs"),
        "#![no_std]\npub fn pure_kernel_marker() {}\n",
    )
    .map_err(|e| format!("write minimal munio-kernel lib.rs: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-execution/Cargo.toml"),
        "[package]\nname = \"munio-execution\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\nmunio-contracts = { path = \"../munio-contracts\" }\nmunio-kernel = { path = \"../munio-kernel\" }\n",
    )
    .map_err(|e| format!("write minimal munio-execution Cargo.toml: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-execution/src/lib.rs"),
        "#![no_std]\npub fn pure_marker() {}\n",
    )
    .map_err(|e| format!("write minimal munio-execution lib.rs: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-agent-proto/Cargo.toml"),
        "[package]\nname = \"munio-agent-proto\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\nmunio-contracts = { path = \"../munio-contracts\" }\n",
    )
    .map_err(|e| format!("write minimal munio-agent-proto Cargo.toml: {e}"))?;
    fs::write(
        dst_root.join("crates/munio-agent-proto/src/lib.rs"),
        "#![no_std]\npub fn pure_proto_marker() {}\n",
    )
    .map_err(|e| format!("write minimal munio-agent-proto lib.rs: {e}"))?;
    Ok(())
}

/// Minimal JSON string unescaper for reading `governance-cases.json` without external deps.
fn parse_json_string_field(obj: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = obj.find(&needle)?;
    let rest = &obj[pos + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?.trim_start();
    let after_open = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = after_open.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                other => out.push(other),
            }
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn parse_json_i32_field(obj: &str, key: &str) -> Option<i32> {
    let needle = format!("\"{key}\"");
    let pos = obj.find(&needle)?;
    let rest = &obj[pos + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?.trim_start();
    let end = after_colon
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(after_colon.len());
    after_colon[..end].parse::<i32>().ok()
}

/// Split top-level objects inside `"required_policy_check_cases": [ ... ]`.
fn split_case_objects(json: &str) -> Result<Vec<String>, String> {
    let start = json
        .find('[')
        .ok_or_else(|| "missing-cases-array".to_owned())?;
    let mut objects = Vec::new();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut obj_start = None;

    for (idx, ch) in json[start + 1..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => {
                if depth == 0 {
                    obj_start = Some(start + 1 + idx);
                }
                depth += 1;
            }
            '}' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| "unbalanced-json-braces".to_owned())?;
                if depth == 0
                    && let Some(s) = obj_start.take()
                {
                    objects.push(json[s..=start + 1 + idx].to_owned());
                }
            }
            ']' if depth == 0 => break,
            _ => {}
        }
    }
    Ok(objects)
}

#[test]
fn normative_governance_cases_fixture_has_16_cases_and_all_match() -> Result<(), String> {
    let root = repo_root()?;
    let fixture_path = root.join("xtask/tests/fixtures/governance-cases.json");
    let raw = fs::read_to_string(&fixture_path).map_err(|e| format!("read-fixture: {e}"))?;
    let cases = split_case_objects(&raw)?;
    if cases.len() != 16 {
        return Err(format!(
            "expected 16 normative cases, found {}",
            cases.len()
        ));
    }

    for case in &cases {
        let id = parse_json_string_field(case, "id").ok_or_else(|| "case-missing-id".to_owned())?;
        let expected_exit = parse_json_i32_field(case, "expected_exit")
            .ok_or_else(|| format!("case {id} missing expected_exit"))?;
        let expected_reason = parse_json_string_field(case, "expected_reason");

        let seed = make_temp_seed(&id)?;
        if let Some(deny) = parse_json_string_field(case, "deny_toml") {
            fs::write(seed.join("deny.toml"), deny).map_err(|e| format!("write deny: {e}"))?;
        }
        if let Some(cfg) = parse_json_string_field(case, "cargo_config_toml") {
            fs::write(seed.join(".cargo/config.toml"), &cfg)
                .map_err(|e| format!("write cargo config: {e}"))?;
            // Keep `ci/cargo-baseline.toml` aligned with fixture-overridden `.cargo/config.toml`
            // so cooldown-projection cases isolate cooldown validation cleanly.
            let mut baseline_out = String::from("schema_version = 1\n\n");
            for line in cfg.lines() {
                let trimmed = line.trim();
                if let Some(section) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    baseline_out.push_str(&format!("[cargo_config.{section}]\n"));
                } else {
                    baseline_out.push_str(line);
                    baseline_out.push('\n');
                }
            }
            let existing_baseline = fs::read_to_string(seed.join("ci/cargo-baseline.toml"))
                .map_err(|e| format!("read seed cargo baseline: {e}"))?;
            if let Some(idx) = existing_baseline.find("[rust_toolchain.") {
                baseline_out.push('\n');
                baseline_out.push_str(&existing_baseline[idx..]);
            }
            fs::write(seed.join("ci/cargo-baseline.toml"), baseline_out)
                .map_err(|e| format!("write cargo baseline: {e}"))?;
        }
        if let Some(gates) = parse_json_string_field(case, "gates_toml") {
            let final_gates = if gates.contains("[gates.") {
                gates
            } else {
                let seed_gates = fs::read_to_string(seed.join("ci/gates.toml"))
                    .map_err(|e| format!("read seed gates: {e}"))?;
                let mut kept = String::new();
                let mut skipping = false;
                for line in seed_gates.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with('[') && trimmed.ends_with(']') {
                        skipping = trimmed == "[dependency_updates]";
                    }
                    if !skipping {
                        kept.push_str(line);
                        kept.push('\n');
                    }
                }
                kept.push('\n');
                kept.push_str(&gates);
                kept
            };
            fs::write(seed.join("ci/gates.toml"), final_gates)
                .map_err(|e| format!("write gates: {e}"))?;
        }
        if let Some(gk) = parse_json_string_field(case, "gatekeeper_toml") {
            fs::write(seed.join("governance/gatekeeper.toml"), gk)
                .map_err(|e| format!("write gatekeeper: {e}"))?;
        }
        if id == "seed-governance-invented-role" {
            let gates_path = seed.join("ci/gates.toml");
            let current =
                fs::read_to_string(&gates_path).map_err(|e| format!("read gates: {e}"))?;
            let mutated = current.replacen(
                "owner = \"lead\"",
                "owner = \"second-human-safety-approver\"",
                1,
            );
            fs::write(&gates_path, mutated).map_err(|e| format!("mutate gates: {e}"))?;
        }

        let seed_str = seed
            .to_str()
            .ok_or_else(|| "non-utf8-temp-path".to_owned())?;
        let result = run_policy_check_clean_env(seed_str);
        let _ = fs::remove_dir_all(&seed);

        match (expected_exit, result) {
            (0, Ok(())) => {}
            (1, Err(err)) => {
                if let Some(reason) = expected_reason
                    && err != reason
                {
                    return Err(format!(
                        "case {id}: expected reason `{reason}`, got `{err}`"
                    ));
                }
            }
            (0, Err(err)) => {
                return Err(format!("case {id}: expected exit 0, got error `{err}`"));
            }
            (other, Ok(())) => {
                return Err(format!("case {id}: expected exit {other}, got Ok"));
            }
            (other, Err(err)) => {
                return Err(format!(
                    "case {id}: unexpected expected_exit {other} (err={err})"
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn real_seed_passes_policy_check_and_hygiene() -> Result<(), String> {
    let root = repo_root()?;
    let root_str = root.to_str().ok_or_else(|| "non-utf8-root".to_owned())?;
    run_policy_check_clean_env(root_str)?;
    xtask::run(["hygiene", "--root", root_str]).map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
fn evidence_check_and_ruleset_drift_cli_paths_work() -> Result<(), String> {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let other_sha = "fedcba9876543210fedcba9876543210fedcba98";
    let sig = "sig:v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let dig1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let dig2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let payload = format!(
        r#"{{"authority":"munio-gatekeeper","verdict":"PASS","review_mode":"standard","reviews":[{{"reviewer_id":"rev-alpha-1","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{dig1}"}},{{"reviewer_id":"rev-beta-2","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{dig2}"}}],"commit_sha":"{sha}","issued_at_unix":1700000000,"expires_at_unix":1700001000,"signature":"{sig}"}}"#
    );
    let low_quorum_payload = format!(
        r#"{{"authority":"munio-gatekeeper","verdict":"PASS","review_mode":"standard","reviews":[{{"reviewer_id":"rev-alpha-1","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{dig1}"}}],"commit_sha":"{sha}","issued_at_unix":1700000000,"expires_at_unix":1700001000,"signature":"{sig}"}}"#
    );
    let emergency_payload = format!(
        r#"{{"authority":"munio-gatekeeper","verdict":"PASS","review_mode":"emergency_sec","reviews":[{{"reviewer_id":"rev-alpha-1","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{dig1}"}}],"security_authorization":{{"authorizer_id":"sec-lead","role":"security","commit_sha":"{sha}","signature":"{sig}","followup_deadline_unix":1700086400}},"commit_sha":"{sha}","issued_at_unix":1700000000,"expires_at_unix":1700001000,"signature":"{sig}"}}"#
    );

    // `--as-of-unix` is forbidden outside `--schema-only` to prevent temporal bypass in enforcement mode.
    let spoofed_time = xtask::run([
        "evidence-check",
        "--expected-commit",
        sha,
        "--as-of-unix",
        "1700000500",
        "--payload",
        &payload,
    ]);
    assert!(spoofed_time.is_err());
    if let Err(err) = spoofed_time {
        assert_eq!(err.reason(), "as-of-unix-requires-schema-only");
    }

    // Default evidence-check uses the host clock and fails closed until cryptographic signature
    // verification is provisioned.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_700_000_500, |d| d.as_secs());
    let live_payload = format!(
        r#"{{"authority":"munio-gatekeeper","verdict":"PASS","review_mode":"standard","reviews":[{{"reviewer_id":"rev-alpha-1","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{dig1}"}},{{"reviewer_id":"rev-beta-2","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{dig2}"}}],"commit_sha":"{sha}","issued_at_unix":{},"expires_at_unix":{},"signature":"{sig}"}}"#,
        now_unix.saturating_sub(60),
        now_unix.saturating_add(600),
    );
    let unauthenticated = xtask::run([
        "evidence-check",
        "--expected-commit",
        sha,
        "--payload",
        &live_payload,
    ]);
    assert!(unauthenticated.is_err());
    if let Err(err) = unauthenticated {
        assert_eq!(
            err.reason(),
            "blocked: cryptographic-signature-verifier-unprovisioned"
        );
    }

    // Explicit --schema-only mode validates schema, temporal window, commit binding, and signature syntax.
    xtask::run([
        "evidence-check",
        "--schema-only",
        "--expected-commit",
        sha,
        "--as-of-unix",
        "1700000500",
        "--payload",
        &payload,
    ])
    .map_err(|e| e.to_string())?;

    // Emergency security fast-track mode accepts 1 pre-merge review with bounded security authorization.
    xtask::run([
        "evidence-check",
        "--schema-only",
        "--expected-commit",
        sha,
        "--as-of-unix",
        "1700000500",
        "--payload",
        &emergency_payload,
    ])
    .map_err(|e| e.to_string())?;

    // Missing --expected-commit, mismatched commit_sha, or expired timestamp must fail closed.
    let missing_commit = xtask::run(["evidence-check", "--schema-only", "--payload", &payload]);
    assert!(missing_commit.is_err());
    if let Err(err) = missing_commit {
        assert_eq!(err.reason(), "missing-expected-commit");
    }
    let mismatched_commit = xtask::run([
        "evidence-check",
        "--schema-only",
        "--expected-commit",
        other_sha,
        "--as-of-unix",
        "1700000500",
        "--payload",
        &payload,
    ]);
    assert!(mismatched_commit.is_err());
    if let Err(err) = mismatched_commit {
        assert_eq!(err.reason(), "commit-sha-mismatch");
    }
    let expired = xtask::run([
        "evidence-check",
        "--schema-only",
        "--expected-commit",
        sha,
        "--as-of-unix",
        "1700001000",
        "--payload",
        &payload,
    ]);
    assert!(expired.is_err());
    if let Err(err) = expired {
        assert_eq!(err.reason(), "evidence-expired");
    }

    let low_quorum = xtask::run([
        "evidence-check",
        "--schema-only",
        "--expected-commit",
        sha,
        "--as-of-unix",
        "1700000500",
        "--payload",
        &low_quorum_payload,
    ]);
    assert!(low_quorum.is_err());
    if let Err(err) = low_quorum {
        assert_eq!(err.reason(), "insufficient-independent-reviews");
    }

    let root = repo_root()?;
    let branches = root.join(".github/rulesets/branches.json");
    let branches_str = branches
        .to_str()
        .ok_or_else(|| "non-utf8-branches-path".to_owned())?;
    xtask::run([
        "ruleset-drift",
        "--target",
        "branch",
        "--expected",
        branches_str,
        "--observed",
        branches_str,
    ])
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
fn intentionally_invalid_rust_fixtures_are_rejected_by_lints() -> Result<(), String> {
    let root = repo_root()?;
    let out_dir = create_private_temp_dir("munio-bad-fixtures")?;
    let _out_guard = TempDirGuard(out_dir.clone());

    let rustc_cases = [
        (
            "bad-unsafe.rs",
            vec!["--crate-type=lib", "--edition=2024", "-F", "unsafe-code"],
        ),
        (
            "bad-unfulfilled-expect.rs",
            vec![
                "--crate-type=lib",
                "--edition=2024",
                "-D",
                "unfulfilled-lint-expectations",
            ],
        ),
    ];
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| std::ffi::OsString::from("rustc"));
    for (fixture, flags) in rustc_cases {
        let path = root.join("xtask/tests/fixtures").join(fixture);
        let output = Command::new(&rustc)
            .args(&flags)
            .arg(&path)
            .arg("--out-dir")
            .arg(&out_dir)
            .output()
            .map_err(|e| format!("spawn rustc for {fixture}: {e}"))?;
        if output.status.success() {
            return Err(format!("fixture {fixture} unexpectedly compiled cleanly"));
        }
    }

    let clippy_cases = [
        ("bad-unwrap.rs", "-Dclippy::unwrap_used"),
        ("bad-expect.rs", "-Dclippy::expect_used"),
        ("bad-allow.rs", "-Dclippy::allow_attributes"),
    ];
    for (fixture, lint_flag) in clippy_cases {
        let path = root.join("xtask/tests/fixtures").join(fixture);
        let output = Command::new("clippy-driver")
            .args(["--crate-type=lib", "--edition=2024", lint_flag])
            .arg(&path)
            .arg("--out-dir")
            .arg(&out_dir)
            .output()
            .map_err(|e| format!("spawn clippy-driver for {fixture}: {e}"))?;
        if output.status.success() {
            return Err(format!("fixture {fixture} unexpectedly passed clippy"));
        }
    }

    let _ = fs::remove_dir_all(&out_dir);
    Ok(())
}

#[cfg(unix)]
#[cfg(target_os = "linux")]
fn is_process_alive(pid: &str) -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    {
        let stat_path = format!("/proc/{pid}/stat");
        match fs::read_to_string(&stat_path) {
            Ok(contents) => {
                // Format: "<pid> (<comm>) <state> ..."
                // Use rsplit_once(')') because <comm> may contain spaces or parentheses.
                let Some((_, after_comm)) = contents.rsplit_once(')') else {
                    return Err(format!("malformed {stat_path}: {contents}"));
                };
                let state = after_comm.trim_start().chars().next();
                Ok(!matches!(state, Some('Z' | 'X' | 'x')))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(format!("read {stat_path}: {err}")),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Command::new("/bin/kill")
            .args(["-0", pid])
            .status()
            .map_err(|e| format!("check process liveness for {pid}: {e}"))?
            .success())
    }
}

#[cfg(unix)]
const CI_FULL_ALL_CORE_FILES: &[&str] = &[
    "xtask/src/cli.rs",
    "xtask/src/docs_status/mod.rs",
    "xtask/src/docs_status/registry.rs",
    "xtask/src/docs_status/evidence.rs",
    "xtask/src/docs_status/render.rs",
    "xtask/src/docs_status/markdown.rs",
    "xtask/src/docs_status/links.rs",
    "xtask/src/policy/mod.rs",
    "xtask/src/policy/workflow.rs",
    "xtask/src/policy/matrix.rs",
    "xtask/src/policy/rust_lexer.rs",
    "xtask/src/policy/custody_seal.rs",
    "xtask/src/policy/cargo_config.rs",
    "xtask/src/policy/io_boundary.rs",
    "xtask/src/policy/labels.rs",
    "xtask/src/policy/legal.rs",
    "xtask/src/policy/unsafe_boundary.rs",
    "xtask/src/hygiene/mod.rs",
    "xtask/src/hygiene/budget.rs",
    "xtask/src/hygiene/policy.rs",
    "xtask/src/hygiene/markup.rs",
    "xtask/src/hygiene/normalize.rs",
    "xtask/src/hygiene/ratios.rs",
    "xtask/src/hygiene/encoded.rs",
    "xtask/src/hygiene/lifetimes.rs",
    "xtask/src/hygiene/matching.rs",
    "xtask/src/hygiene/git.rs",
    "xtask/src/evidence.rs",
    "xtask/src/mutants.rs",
    "xtask/src/policy/dependency_firewalls/mod.rs",
    "xtask/src/policy/dependency_firewalls/source_scan.rs",
    "xtask/src/supervisor.rs",
    "crates/munio-agent-proto/src/cas.rs",
    "crates/munio-agent-proto/src/error.rs",
    "crates/munio-agent-proto/src/framing.rs",
    "crates/munio-agent-proto/src/limits.rs",
    "crates/munio-agent-proto/src/rpc.rs",
    "crates/munio-agent-proto/src/session.rs",
    "crates/munio-agent-proto/src/wire.rs",
    "crates/munio-app/src/bundle.rs",
    "crates/munio-app/src/capability.rs",
    "crates/munio-app/src/error.rs",
    "crates/munio-app/src/evidence.rs",
    "crates/munio-app/src/plan.rs",
    "crates/munio-app/src/protection.rs",
    "crates/munio-app/src/trust.rs",
    "crates/munio-approver-app/src/args.rs",
    "crates/munio-approver-app/src/commands.rs",
    "crates/munio-approver-app/src/lib.rs",
    "crates/munio-approver-app/src/output.rs",
    "crates/munio-approver-app/src/principal.rs",
    "crates/munio-approver-verify/src/activation.rs",
    "crates/munio-approver-verify/src/enrollment.rs",
    "crates/munio-approver-verify/src/error.rs",
    "crates/munio-approver-verify/src/plan.rs",
    "crates/munio-approver-verify/src/subject.rs",
    "crates/munio-approver-verify/src/verifier.rs",
    "crates/munio-approver/src/ceremony.rs",
    "crates/munio-authz/src/admissibility.rs",
    "crates/munio-authz/src/evaluator.rs",
    "crates/munio-authz/src/model.rs",
    "crates/munio-bundle/src/error.rs",
    "crates/munio-bundle/src/import.rs",
    "crates/munio-bundle/src/limits.rs",
    "crates/munio-bundle/src/manifest.rs",
    "crates/munio-bundle/src/roundtrip.rs",
    "crates/munio-bundle/src/ustar.rs",
    "crates/munio-connector-ssh/src/adapter.rs",
    "crates/munio-connector-ssh/src/auth.rs",
    "crates/munio-connector-ssh/src/channel.rs",
    "crates/munio-connector-ssh/src/connector.rs",
    "crates/munio-connector-ssh/src/error.rs",
    "crates/munio-connector-ssh/src/host_identity.rs",
    "crates/munio-connector-ssh/src/transport.rs",
    "crates/munio-connector-ssh/src/wire.rs",
    "crates/munio-contracts/src/authz.rs",
    "crates/munio-contracts/src/digest.rs",
    "crates/munio-contracts/src/envelope_frame.rs",
    "crates/munio-contracts/src/ids.rs",
    "crates/munio-contracts/src/mcj1.rs",
    "crates/munio-contracts/src/mnb1_header.rs",
    "crates/munio-contracts/src/plan.rs",
    "crates/munio-contracts/src/protection.rs",
    "crates/munio-contracts/src/tenancy.rs",
    "crates/munio-crypto/src/digest.rs",
    "crates/munio-crypto/src/kdf.rs",
    "crates/munio-crypto/src/registry.rs",
    "crates/munio-crypto/src/roles.rs",
    "crates/munio-crypto/src/scrub.rs",
    "crates/munio-crypto/src/sha256.rs",
    "crates/munio-crypto/src/sha512.rs",
    "crates/munio-crypto/src/sha3.rs",
    "crates/munio-crypto/src/verify.rs",
    "crates/munio-custody/src/kdf.rs",
    "crates/munio-custody/src/keyset.rs",
    "crates/munio-custody/src/mne.rs",
    "crates/munio-custody/src/protection.rs",
    "crates/munio-custody/src/secret.rs",
    "crates/munio-custody/src/sign.rs",
    "crates/munio-evidence/src/base64.rs",
    "crates/munio-evidence/src/ocsf.rs",
    "crates/munio-evidence/src/verifier.rs",
    "crates/munio-execution/src/aggregates.rs",
    "crates/munio-execution/src/connector.rs",
    "crates/munio-execution/src/error.rs",
    "crates/munio-execution/src/host_ipc.rs",
    "crates/munio-execution/src/runtime.rs",
    "crates/munio-execution/src/work_item.rs",
    "crates/munio-host/src/command.rs",
    "crates/munio-host/src/error.rs",
    "crates/munio-host/src/reverify.rs",
    "crates/munio-host/src/server.rs",
    "crates/munio-host-linux/src/backend.rs",
    "crates/munio-host-linux/src/confinement.rs",
    "crates/munio-host-linux/src/error.rs",
    "crates/munio-host-linux/src/facts.rs",
    "crates/munio-host-linux/src/ipc.rs",
    "crates/munio-host-linux/src/linux_os.rs",
    "crates/munio-host-linux/src/os_policy.rs",
    "crates/munio-inventory/src/error.rs",
    "crates/munio-inventory/src/graph.rs",
    "crates/munio-inventory/src/identity.rs",
    "crates/munio-inventory/src/repository.rs",
    "crates/munio-inventory/src/safety.rs",
    "crates/munio-inventory/src/snapshot.rs",
    "crates/munio-kernel/src/authz_gate.rs",
    "crates/munio-kernel/src/device_safety.rs",
    "crates/munio-kernel/src/exec_state.rs",
    "crates/munio-kernel/src/gate.rs",
    "crates/munio-kernel/src/lease.rs",
    "crates/munio-kernel/src/merge.rs",
    "crates/munio-kernel/src/planner.rs",
    "crates/munio-kernel/src/protection.rs",
    "crates/munio-kernel/src/quorum.rs",
    "crates/munio-kernel/src/trust.rs",
    "crates/munio-kernel/src/window.rs",
    "crates/munio-patch/src/campaign/admission.rs",
    "crates/munio-patch/src/campaign/archive.rs",
    "crates/munio-patch/src/campaign/evidence.rs",
    "crates/munio-patch/src/campaign/ledger.rs",
    "crates/munio-patch/src/campaign/mod.rs",
    "crates/munio-patch/src/campaign/pause.rs",
    "crates/munio-patch/src/campaign/revision.rs",
    "crates/munio-patch/src/catalog/bundle.rs",
    "crates/munio-patch/src/catalog/channel.rs",
    "crates/munio-patch/src/catalog/decision.rs",
    "crates/munio-patch/src/catalog/eligibility.rs",
    "crates/munio-patch/src/catalog/mod.rs",
    "crates/munio-patch/src/catalog/snapshot.rs",
    "crates/munio-patch/src/catalog/waiver.rs",
    "crates/munio-patch/src/error.rs",
    "crates/munio-patch/src/recovery.rs",
    "crates/munio-policy/src/compiler.rs",
    "crates/munio-policy/src/compliance.rs",
    "crates/munio-policy/src/crypto_adapter.rs",
    "crates/munio-policy/src/document.rs",
    "crates/munio-policy/src/error.rs",
    "crates/munio-policy/src/prune.rs",
    "crates/munio-policy/src/scope.rs",
    "crates/munio-secrets/src/auth.rs",
    "crates/munio-secrets/src/codec.rs",
    "crates/munio-secrets/src/error.rs",
    "crates/munio-secrets/src/health.rs",
    "crates/munio-secrets/src/pki.rs",
    "crates/munio-secrets/src/provider.rs",
    "crates/munio-secrets/src/reference.rs",
    "crates/munio-secrets/src/storage.rs",
    "crates/munio-selfservice/src/crypto.rs",
    "crates/munio-selfservice/src/entitlement.rs",
    "crates/munio-selfservice/src/error.rs",
    "crates/munio-selfservice/src/model.rs",
    "crates/munio-selfservice/src/repository.rs",
    "crates/munio-selfservice/src/request.rs",
    "crates/munio-selfservice/src/session_cache.rs",
    "crates/munio-store-local/src/error.rs",
    "crates/munio-store-local/src/floor_store/compaction.rs",
    "crates/munio-store-local/src/floor_store/mod.rs",
    "crates/munio-store-local/src/floor_store/pending.rs",
    "crates/munio-store-local/src/floor_store/repair.rs",
    "crates/munio-store-local/src/floor_store/wal.rs",
    "crates/munio-store-local/src/receipt_journal/mod.rs",
    "crates/munio-store-local/src/receipt_journal/repair.rs",
    "crates/munio-store-local/src/receipt_journal/state.rs",
    "crates/munio-store-local/src/receipt_journal/wal.rs",
    "crates/munio-store-local/src/receipt_journal/witness.rs",
    "crates/munio-store-local/src/staging/custody.rs",
    "crates/munio-store-local/src/staging/lock.rs",
    "crates/munio-store-local/src/staging/mod.rs",
    "crates/munio-support-profiles/src/register.rs",
    "crates/munio-support-profiles/src/resolver.rs",
    "crates/munio-telemetry/src/config.rs",
    "crates/munio-telemetry/src/encode.rs",
    "crates/munio-telemetry/src/error.rs",
    "crates/munio-telemetry/src/metrics.rs",
    "crates/munio-telemetry/src/model.rs",
    "crates/munio-telemetry/src/otlp_proto.rs",
    "crates/munio-telemetry/src/pipeline.rs",
    "crates/munio-tenancy/src/break_glass.rs",
    "crates/munio-tenancy/src/error.rs",
    "crates/munio-tenancy/src/hierarchy.rs",
    "crates/munio-tenancy/src/identity.rs",
    "crates/munio-tenancy/src/tenant.rs",
    "crates/munio-trust-anchor/src/authority/custody.rs",
    "crates/munio-trust-anchor/src/authority/high_water.rs",
    "crates/munio-trust-anchor/src/authority/mod.rs",
    "crates/munio-trust-anchor/src/client/coordinator.rs",
    "crates/munio-trust-anchor/src/client/mod.rs",
    "crates/munio-trust-anchor/src/client/nonce.rs",
    "crates/munio-trust-anchor/src/client/transport_client.rs",
    "crates/munio-trust-anchor/src/client/verify.rs",
    "crates/munio-trust-anchor/src/codec.rs",
    "crates/munio-trust-anchor/src/error.rs",
    "crates/munio-trust-anchor/src/fs_guard.rs",
    "crates/munio-trust-anchor/src/model.rs",
];

#[cfg(unix)]
struct CiFullFixture {
    _dir_guard: TempDirGuard,
    root: PathBuf,
    fixture_root: PathBuf,
    log_path: PathBuf,
    fake_cargo: PathBuf,
    passing_cov_path: PathBuf,
    #[cfg(target_os = "linux")]
    descendant_pid_path: PathBuf,
    #[cfg(target_os = "linux")]
    bad_core_cov_path: PathBuf,
    #[cfg(target_os = "linux")]
    bad_cli_cov_path: PathBuf,
}

#[cfg(unix)]
impl CiFullFixture {
    fn setup(prefix: &str, capture_real_metadata: bool) -> Result<Self, String> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let root = repo_root()?;
        let dir = create_private_temp_dir(prefix)?;
        let dir_guard = TempDirGuard(dir.clone());

        let log_path = dir.join("cargo-invocations.log");
        let descendant_pid_path = dir.join("descendant.pid");
        let fake_cargo = dir.join("fake-cargo.sh");
        let fixture_root = dir.join("ci-fixture");
        let json_escape_path = |p: &Path| {
            p.to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
        };
        let fixture_meta_path = dir.join("fixture-metadata.json");
        let fixture_metadata_json = format!(
            r#"{{"workspace_root":"{}","workspace_members":["ws:munio-contracts","ws:munio-custody","ws:munio-kernel","ws:munio-execution","ws:munio-agent-proto"],"packages":[{{"id":"ws:munio-contracts","name":"munio-contracts","version":"0.1.0","edition":"2024","license":"Apache-2.0","license_file":null,"source":null,"manifest_path":"{}","targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}],"features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[]}},{{"id":"ws:munio-custody","name":"munio-custody","version":"0.1.0","edition":"2024","license":"Apache-2.0","license_file":null,"source":null,"manifest_path":"{}","targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}],"features":{{"default":[]}},"dependencies":[]}},{{"id":"ws:munio-kernel","name":"munio-kernel","version":"0.1.0","edition":"2024","license":"Apache-2.0","license_file":null,"source":null,"manifest_path":"{}","targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}],"features":{{"default":[]}},"dependencies":[]}},{{"id":"ws:munio-execution","name":"munio-execution","version":"0.1.0","edition":"2024","license":"Apache-2.0","license_file":null,"source":null,"manifest_path":"{}","targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}],"features":{{"default":[]}},"dependencies":[]}},{{"id":"ws:munio-agent-proto","name":"munio-agent-proto","version":"0.1.0","edition":"2024","license":"Apache-2.0","license_file":null,"source":null,"manifest_path":"{}","targets":[{{"kind":["lib"],"edition":"2024","src_path":"{}"}}],"features":{{"default":[]}},"dependencies":[]}}],"resolve":{{"nodes":[{{"id":"ws:munio-contracts","dependencies":[],"deps":[],"features":[]}},{{"id":"ws:munio-custody","dependencies":[],"deps":[],"features":[]}},{{"id":"ws:munio-kernel","dependencies":[],"deps":[],"features":[]}},{{"id":"ws:munio-execution","dependencies":[],"deps":[],"features":[]}},{{"id":"ws:munio-agent-proto","dependencies":[],"deps":[],"features":[]}}]}}}}"#,
            json_escape_path(&fixture_root),
            json_escape_path(&fixture_root.join("crates/munio-contracts/Cargo.toml")),
            json_escape_path(&fixture_root.join("crates/munio-contracts/src/lib.rs")),
            json_escape_path(&fixture_root.join("crates/munio-custody/Cargo.toml")),
            json_escape_path(&fixture_root.join("crates/munio-custody/src/lib.rs")),
            json_escape_path(&fixture_root.join("crates/munio-kernel/Cargo.toml")),
            json_escape_path(&fixture_root.join("crates/munio-kernel/src/lib.rs")),
            json_escape_path(&fixture_root.join("crates/munio-execution/Cargo.toml")),
            json_escape_path(&fixture_root.join("crates/munio-execution/src/lib.rs")),
            json_escape_path(&fixture_root.join("crates/munio-agent-proto/Cargo.toml")),
            json_escape_path(&fixture_root.join("crates/munio-agent-proto/src/lib.rs")),
        );
        fs::write(&fixture_meta_path, fixture_metadata_json)
            .map_err(|e| format!("write fixture metadata: {e}"))?;

        let real_meta_default_path = dir.join("real-metadata-default.json");
        let real_meta_all_path = dir.join("real-metadata-all.json");
        if capture_real_metadata {
            let real_cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            for (extra, out_path) in [
                (Vec::<&str>::new(), &real_meta_default_path),
                (vec!["--all-features"], &real_meta_all_path),
            ] {
                let mut cmd = Command::new(&real_cargo);
                cmd.arg("metadata")
                    .arg("--format-version")
                    .arg("1")
                    .arg("--manifest-path")
                    .arg(root.join("Cargo.toml"))
                    .arg("--config")
                    .arg(root.join(".cargo/config.toml"))
                    .args(&extra)
                    .arg("--offline")
                    .arg("--locked");
                let out = cmd
                    .output()
                    .map_err(|e| format!("capture real cargo metadata: {e}"))?;
                if !out.status.success() {
                    return Err(format!(
                        "capture real cargo metadata failed: {}",
                        String::from_utf8_lossy(&out.stderr)
                    ));
                }
                fs::write(out_path, out.stdout)
                    .map_err(|e| format!("write captured cargo metadata: {e}"))?;
            }
        }

        let fixture_manifest_path = fixture_root.join("Cargo.toml");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ -n \"$SLEEP_ON_SUBCOMMAND\" ] && [ \"$1\" = \"$SLEEP_ON_SUBCOMMAND\" ]; then\n  sleep 30 &\n  printf '%s' \"$!\" > '{}'\n  wait\nfi\nif [ -n \"$FAIL_WITH_DESCENDANT_ON_SUBCOMMAND\" ] && [ \"$1\" = \"$FAIL_WITH_DESCENDANT_ON_SUBCOMMAND\" ]; then\n  sleep 30 &\n  printf '%s' \"$!\" > '{}'\n  exit 42\nfi\nif [ -n \"$FAIL_ON_SUBCOMMAND\" ] && [ \"$1\" = \"$FAIL_ON_SUBCOMMAND\" ]; then\n  exit 42\nfi\nif [ \"$1\" = \"metadata\" ]; then\n  case \" $* \" in\n    *\" {} \"*) cat '{}' ;;\n    *\" --all-features \"*) cat '{}' ;;\n    *) cat '{}' ;;\n  esac\n  exit 0\nfi\nif [ \"$1\" = \"mutants\" ]; then\n  shift\n  MUTANTS_OUT=\"\"\n  while [ \"$#\" -gt 0 ]; do\n    if [ \"$1\" = \"-o\" ] && [ \"$#\" -ge 2 ]; then\n      MUTANTS_OUT=\"$2\"\n      shift 2\n      continue\n    fi\n    shift\n  done\n  if [ -n \"$MUTANTS_OUT\" ]; then\n    mkdir -p \"$MUTANTS_OUT/mutants.out\"\n    printf 'fake_caught_mutant\\n' > \"$MUTANTS_OUT/mutants.out/caught.txt\"\n  fi\nfi\nif [ \"$1\" = \"llvm-cov\" ] && [ -n \"$FAKE_LLVM_COV_JSON\" ]; then\n  cat \"$FAKE_LLVM_COV_JSON\"\nfi\nif [ \"$1\" = \"test\" ]; then\n  case \" $* \" in\n    *\" --package munio-contracts --doc \"*)\n      printf 'test crates/munio-contracts/src/ports.rs - ports::AssertedAnchorCheckpoint (line 1) - compile fail ... ok\\n'\n      printf 'test crates/munio-contracts/src/ports.rs - ports::AnchorAckRecord (line 2) - compile fail ... ok\\n'\n      printf 'test crates/munio-contracts/src/ports.rs - ports::AnchorAckRecord (line 3) - compile fail ... ok\\n'\n      printf 'test crates/munio-contracts/src/ports.rs - ports::AnchorAckState (line 4) - compile fail ... ok\\n'\n      printf 'test crates/munio-contracts/src/protection.rs - protection::AssertedCustodySeal (line 5) - compile fail ... ok\\n'\n      printf 'test crates/munio-contracts/src/protection.rs - protection::AssertedCustodySeal (line 6) - compile fail ... ok\\n'\n      printf 'test crates/munio-contracts/src/protection.rs - protection::AssertedCustodySeal (line 7) - compile fail ... ok\\n'\n      printf 'test crates/munio-contracts/src/protection.rs - protection::AssertedCustodySeal (line 8) - compile fail ... ok\\n'\n      printf 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'\n      ;;\n  esac\nfi\nif [ \"$1\" = \"kani\" ]; then\n  shift\n  KANI_LOG=\"\"\n  KANI_HARNESS=\"fake\"\n  while [ \"$#\" -gt 0 ]; do\n    if [ \"$1\" = \"--log-file\" ] && [ \"$#\" -ge 2 ]; then\n      KANI_LOG=\"$2\"\n      shift 2\n      continue\n    fi\n    if [ \"$1\" = \"--harness\" ] && [ \"$#\" -ge 2 ]; then\n      KANI_HARNESS=\"$2\"\n      shift 2\n      continue\n    fi\n    shift\n  done\n  if [ -n \"$KANI_LOG\" ]; then\n    case \"${{FAKE_KANI_LOG_MODE:-pass}}\" in\n      missing_log)\n        ;;\n      failed)\n        printf 'SUMMARY:\\n ** 1 of 1 failed\\nVERIFICATION:- FAILED\\n' > \"$KANI_LOG\"\n        ;;\n      unsat_cover)\n        printf 'Check 1: %s.cover.1\\n\\t - Status: UNSATISFIABLE\\nSUMMARY:\\n ** 0 of 1 cover property satisfied\\nVERIFICATION:- SUCCESSFUL\\n' \"$KANI_HARNESS\" > \"$KANI_LOG\"\n        ;;\n      unreachable_prefixed_assertion)\n        printf 'Check 1: %s.assertion.1\\n\\t - Status: UNREACHABLE\\n\\t - Description: \"attempt to spoof compiler check\"\\nCheck 2: %s.cover.1\\n\\t - Status: SATISFIED\\nSUMMARY:\\n ** 0 of 1 failed (1 unreachable)\\n ** 1 of 1 cover property satisfied\\nVERIFICATION:- SUCCESSFUL\\n' \"$KANI_HARNESS\" \"$KANI_HARNESS\" > \"$KANI_LOG\"\n        ;;\n      unreachable_exact_compiler_text_assertion)\n        printf 'Check 1: %s.assertion.1\\n\\t - Status: UNREACHABLE\\n\\t - Description: \"attempt to add with overflow\"\\nCheck 2: %s.cover.1\\n\\t - Status: SATISFIED\\nSUMMARY:\\n ** 0 of 1 failed (1 unreachable)\\n ** 1 of 1 cover property satisfied\\nVERIFICATION:- SUCCESSFUL\\n' \"$KANI_HARNESS\" \"$KANI_HARNESS\" > \"$KANI_LOG\"\n        ;;\n      unreachable_unclassified_class)\n        printf 'Check 1: %s.unsupported_construct.1\\n\\t - Status: UNREACHABLE\\n\\t - Description: \"attempt to add with overflow\"\\nCheck 2: %s.cover.1\\n\\t - Status: SATISFIED\\nSUMMARY:\\n ** 0 of 1 failed (1 unreachable)\\n ** 1 of 1 cover property satisfied\\nVERIFICATION:- SUCCESSFUL\\n' \"$KANI_HARNESS\" \"$KANI_HARNESS\" > \"$KANI_LOG\"\n        ;;\n      unreachable_structured_compiler_check)\n        printf 'Check 1: %s.array_bounds.1\\n\\t - Status: UNREACHABLE\\nCheck 2: %s.arithmetic_overflow.1\\n\\t - Status: UNREACHABLE\\nCheck 3: core::num::<impl usize>::abs_diff.assertion.1\\n\\t - Status: UNREACHABLE\\nCheck 4: %s.cover.1\\n\\t - Status: SATISFIED\\nSUMMARY:\\n ** 0 of 3 failed (3 unreachable)\\n ** 1 of 1 cover property satisfied\\nVERIFICATION:- SUCCESSFUL\\n' \"$KANI_HARNESS\" \"$KANI_HARNESS\" \"$KANI_HARNESS\" > \"$KANI_LOG\"\n        ;;\n      *)\n        printf 'Check 1: %s.cover.1\\n\\t - Status: SATISFIED\\nSUMMARY:\\n ** 0 of 1 failed\\n ** 1 of 1 cover property satisfied\\nVERIFICATION:- SUCCESSFUL\\n' \"$KANI_HARNESS\" > \"$KANI_LOG\"\n        ;;\n    esac\n  fi\nfi\nexit 0\n",
            log_path.display(),
            descendant_pid_path.display(),
            descendant_pid_path.display(),
            fixture_manifest_path.display(),
            fixture_meta_path.display(),
            real_meta_all_path.display(),
            real_meta_default_path.display(),
        );
        // Create directly with mode 0o755 via open(O_CREAT) so no post-hoc chmod(2) syscall is used.
        let mut script_file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o755)
            .open(&fake_cargo)
            .map_err(|e| format!("create fake-cargo: {e}"))?;
        script_file
            .write_all(script.as_bytes())
            .map_err(|e| format!("write fake-cargo: {e}"))?;
        drop(script_file);

        let make_segments = |count: u64, covered: u64| -> String {
            let mut segs = Vec::with_capacity((count as usize) * 2);
            for line in 1..=count {
                let hits = u64::from(line <= covered);
                segs.push(format!("[{line},1,{hits},true,true,false]"));
                segs.push(format!("[{line},10,0,false,false,false]"));
            }
            format!("[{}]", segs.join(","))
        };
        let make_cov_json = |trust_covered: u64, cli_covered: u64| -> String {
            let mut items = Vec::new();
            for path in CI_FULL_ALL_CORE_FILES {
                let (count, covered) = if path.ends_with("trust.rs") {
                    (100u64, trust_covered)
                } else {
                    (20u64, 20u64)
                };
                let segments = make_segments(count, covered);
                items.push(format!(
                    r#"{{"filename":"{}/{path}","segments":{segments},"summary":{{"lines":{{"count":{count},"covered":{covered},"percent":0.0}}}}}}"#,
                    root.display()
                ));
            }
            let cli_segments = make_segments(100, cli_covered);
            items.push(format!(
                r#"{{"filename":"{}/crates/munio-cli/src/lib.rs","segments":{cli_segments},"summary":{{"lines":{{"count":100,"covered":{cli_covered},"percent":0.0}}}}}}"#,
                root.display()
            ));
            format!(r#"{{"data":[{{"files":[{}]}}]}}"#, items.join(","))
        };

        let passing_cov_path = dir.join("cov-pass.json");
        fs::write(&passing_cov_path, make_cov_json(96, 91))
            .map_err(|e| format!("write cov-pass: {e}"))?;
        #[cfg(target_os = "linux")]
        let bad_core_cov_path = {
            let path = dir.join("cov-bad-core.json");
            fs::write(&path, make_cov_json(94, 100))
                .map_err(|e| format!("write cov-bad-core: {e}"))?;
            path
        };
        #[cfg(target_os = "linux")]
        let bad_cli_cov_path = {
            let path = dir.join("cov-bad-cli.json");
            fs::write(&path, make_cov_json(100, 89))
                .map_err(|e| format!("write cov-bad-cli: {e}"))?;
            path
        };

        for rel in [
            "LICENSE",
            "README.md",
            "CHANGELOG.md",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "GOVERNANCE.md",
            "CODE_OF_CONDUCT.md",
            "docs/governance-charter.md",
            ".gitattributes",
            "rust-toolchain.toml",
            "deny.toml",
            ".cargo/config.toml",
            "ci/cargo-baseline.toml",
            "ci/gates.toml",
            "ci/matrix.toml",
            "ci/tools.lock.toml",
            "ci/scripts/provision-cargo-tool.py",
            "ci/scripts/sync-labels.py",
            "ci/scripts/verify-cargo-config.py",
            "ci/hygiene-rules.toml",
            "governance/identities.toml",
            "governance/inventory.toml",
            "governance/gatekeeper.toml",
            "governance/exceptions.toml",
            "governance/legal-register.toml",
            "governance/ownership.toml",
            "governance/repository-state.toml",
            ".github/CODEOWNERS",
            ".github/labels.json",
            ".github/actions/verify-cargo-config/action.yml",
            ".github/rulesets/branches.json",
            ".github/rulesets/tags.json",
            ".github/workflows/ci.yml",
            ".github/workflows/pr-metadata.yml",
            ".github/workflows/scheduled.yml",
            "xtask/src/quality.rs",
            "xtask/src/main.rs",
            "xtask/src/lib.rs",
            "crates/munio-store-local/src/lib.rs",
            "crates/munio-store-local/src/staging/mod.rs",
            "crates/munio-store-local/src/staging/custody.rs",
            "crates/munio-store-local/src/staging/lock.rs",
            "crates/munio-store-local/src/staging_portable.rs",
            "crates/munio-store-local/src/windows_probe.rs",
            "crates/munio-store-local/src/receipt_journal/state.rs",
            "crates/munio-store-local/src/receipt_journal/portable_state.rs",
            "crates/munio-store-local/src/floor_store/mod.rs",
            "supply-chain/config.toml",
            "supply-chain/audits.toml",
            "supply-chain/imports.lock",
            "crates/munio-trust-anchor/Cargo.toml",
            "crates/munio-store-local/Cargo.toml",
            "crates/munio-host-linux/Cargo.toml",
        ] {
            let dst = fixture_root.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create fixture dir for {rel}: {e}"))?;
            }
            let bytes =
                fs::read(root.join(rel)).map_err(|e| format!("read {rel} for fixture: {e}"))?;
            fs::write(&dst, bytes).map_err(|e| format!("write {rel} for fixture: {e}"))?;
        }
        write_minimal_offline_workspace(&fixture_root)?;
        let fixture_ocsf =
            fixture_root.join("crates/munio-evidence/tests/fixtures/ocsf-1.10.0-schema.json");
        if let Some(parent) = fixture_ocsf.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create fixture ocsf dir: {e}"))?;
        }
        fs::write(&fixture_ocsf, "{}\n").map_err(|e| format!("write fixture ocsf stub: {e}"))?;
        copy_issue_templates(&root, &fixture_root)?;
        for adr in [
            "docs/decisions/0001-topology.md",
            "docs/decisions/0002-gatekeeper.md",
            "docs/decisions/0003-compatibility.md",
            "docs/decisions/0004-rust.md",
            "docs/decisions/0005-supply-chain.md",
            "docs/decisions/0006-quality-proofs.md",
            "docs/decisions/0007-mne01-envelope-framing.md",
            "docs/decisions/0008-support-profiles.md",
            "docs/decisions/0009-evidence-verification.md",
        ] {
            let dst = fixture_root.join(adr);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create fixture dir for {adr}: {e}"))?;
            }
            fs::write(&dst, "# ADR\n").map_err(|e| format!("write {adr} for fixture: {e}"))?;
        }
        for target in CI_FULL_ALL_CORE_FILES
            .iter()
            .copied()
            .chain(std::iter::once("crates/munio-cli/src/lib.rs"))
        {
            let dst = fixture_root.join(target);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create fixture dir for {target}: {e}"))?;
            }
            let mut content = if dst.exists() {
                fs::read_to_string(&dst).map_err(|e| format!("read {target} for fixture: {e}"))?
            } else {
                String::new()
            };
            let existing_lines = content.lines().count();
            if existing_lines < 120 {
                if !content.is_empty() && !content.ends_with('\n') {
                    content.push('\n');
                }
                for line_no in (existing_lines + 1)..=120usize {
                    content.push_str(&format!("pub fn stub_{line_no}() -> u64 {{ {line_no} }}\n"));
                }
                fs::write(&dst, content).map_err(|e| format!("write {target} for fixture: {e}"))?;
            }
        }

        Ok(Self {
            _dir_guard: dir_guard,
            root,
            fixture_root,
            log_path,
            fake_cargo,
            passing_cov_path,
            #[cfg(target_os = "linux")]
            descendant_pid_path,
            #[cfg(target_os = "linux")]
            bad_core_cov_path,
            #[cfg(target_os = "linux")]
            bad_cli_cov_path,
        })
    }

    fn fixture_root_str(&self) -> Result<&str, String> {
        self.fixture_root
            .to_str()
            .ok_or_else(|| "non-utf8-fixture-root".to_owned())
    }

    #[cfg(target_os = "linux")]
    fn parse_registered_kani_cmds(&self) -> Result<Vec<String>, String> {
        let gates_raw = fs::read_to_string(self.root.join("ci").join("gates.toml"))
            .map_err(|e| format!("read ci/gates.toml: {e}"))?;
        let mut in_kani_section = false;
        let mut in_harnesses_array = false;
        let mut expected_kani_cmds: Vec<String> = Vec::new();
        for line in gates_raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                in_kani_section = trimmed == "[gates.kani_proofs]";
                in_harnesses_array = false;
                continue;
            }
            if !in_kani_section {
                continue;
            }
            if trimmed.starts_with("harnesses") && trimmed.contains('[') {
                in_harnesses_array = true;
                continue;
            }
            if in_harnesses_array {
                if trimmed == "]" {
                    in_harnesses_array = false;
                    continue;
                }
                let entry = trimmed.trim_end_matches(',').trim();
                if let Some(full_path) = entry.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                    let Some((crate_ident, harness_path)) = full_path.split_once("::") else {
                        return Err(format!("malformed Kani harness entry `{full_path}`"));
                    };
                    let pkg = crate_ident.replace('_', "-");
                    expected_kani_cmds.push(format!(
                        "kani -p {pkg} --exact --harness {harness_path} --solver cadical"
                    ));
                }
            }
        }
        if expected_kani_cmds.is_empty() {
            return Err("parsed zero Kani harnesses from ci/gates.toml".to_owned());
        }
        Ok(expected_kani_cmds)
    }
}

#[cfg(unix)]
#[test]
fn ci_full_tier_invokes_all_gates_on_repo_root() -> Result<(), String> {
    let fixture = CiFullFixture::setup("munio-xtask-ci-full", true)?;

    // Build the lightweight repository fixture unconditionally on all Unix hosts and verify
    // `policy-check` passes against it, so non-Linux hosts catch any fixture-file drift before CI.
    let fixture_root_str = fixture.fixture_root_str()?;
    let fixture_policy_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", fixture_root_str])
        .env("CARGO", &fixture.fake_cargo)
        .output()
        .map_err(|e| format!("spawn xtask policy-check on ci-fixture: {e}"))?;
    if !fixture_policy_out.status.success() {
        return Err(format!(
            "ci-fixture failed policy-check: {}",
            String::from_utf8_lossy(&fixture_policy_out.stderr)
        ));
    }
    let fixture_logged =
        fs::read_to_string(&fixture.log_path).map_err(|e| format!("read fixture log: {e}"))?;
    let expected_fixture_meta_default = format!(
        "metadata --format-version 1 --manifest-path {} --config {} --offline --locked",
        fixture.fixture_root.join("Cargo.toml").display(),
        fixture
            .fixture_root
            .join(".cargo")
            .join("config.toml")
            .display()
    );
    let expected_fixture_meta_all = format!(
        "metadata --format-version 1 --manifest-path {} --config {} --all-features --offline --locked",
        fixture.fixture_root.join("Cargo.toml").display(),
        fixture
            .fixture_root
            .join(".cargo")
            .join("config.toml")
            .display()
    );
    for expected in [&expected_fixture_meta_default, &expected_fixture_meta_all] {
        if !fixture_logged.contains(expected.as_str()) {
            return Err(format!(
                "missing expected fixture metadata gate `{expected}` in log:\n{fixture_logged}"
            ));
        }
    }
    let _ = fs::remove_file(&fixture.log_path);

    let root_str = fixture
        .root
        .to_str()
        .ok_or_else(|| "non-utf8-repo-root".to_owned())?;

    // Full tier succeeds on Linux when every required tool and per-file coverage floor succeeds,
    // and fails closed on non-Linux hosts where the configured Kani memory ceiling cannot be enforced.
    let ok_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["ci", "--tier", "full", "--root", root_str])
        .env("CARGO", &fixture.fake_cargo)
        .env("FAKE_LLVM_COV_JSON", &fixture.passing_cov_path)
        .output()
        .map_err(|e| format!("spawn xtask ci full: {e}"))?;
    #[cfg(not(target_os = "linux"))]
    {
        if ok_out.status.success() {
            return Err(
                "xtask ci full unexpectedly succeeded on non-Linux with Kani memory limit set"
                    .to_owned(),
            );
        }
        let stderr = String::from_utf8_lossy(&ok_out.stderr);
        if !stderr.contains("blocked:") || !stderr.contains("requires Linux") {
            return Err(format!(
                "non-Linux xtask ci full did not fail closed with blocked memory-limit error: {stderr}"
            ));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        if !ok_out.status.success() {
            return Err(format!(
                "xtask ci full unexpectedly failed: {}",
                String::from_utf8_lossy(&ok_out.stderr)
            ));
        }
        let logged = fs::read_to_string(&fixture.log_path).map_err(|e| format!("read log: {e}"))?;
        let expected_meta_default = format!(
            "metadata --format-version 1 --manifest-path {} --config {} --offline --locked",
            fixture.root.join("Cargo.toml").display(),
            fixture.root.join(".cargo").join("config.toml").display()
        );
        let expected_meta_all = format!(
            "metadata --format-version 1 --manifest-path {} --config {} --all-features --offline --locked",
            fixture.root.join("Cargo.toml").display(),
            fixture.root.join(".cargo").join("config.toml").display()
        );
        let expected_contracts_doctests = format!(
            "test --manifest-path {} --package munio-contracts --doc --locked",
            fixture.root.join("Cargo.toml").display()
        );
        for expected in [
            expected_meta_default.as_str(),
            expected_meta_all.as_str(),
            "fmt --all -- --check",
            "clippy --workspace --all-targets --locked -- -D warnings",
            "nextest run --workspace --locked --profile ci",
            "test --workspace --doc --locked",
            expected_contracts_doctests.as_str(),
            "deny --locked --offline --all-features check",
            "vet --locked",
            "llvm-cov --workspace --locked --json",
            "mutants --no-times --timeout 900 -o ",
            "kani -p munio-contracts --exact --harness digest::kani_proofs::digest_byte_hex_roundtrip --solver cadical",
            "kani -p munio-contracts --exact --harness digest::kani_proofs::digest_nibble_rejects_uppercase_and_non_hex --solver cadical",
            "kani -p munio-contracts --exact --harness ids::kani_proofs::principal_id_parse_admits_only_canonical_ascii --solver cadical",
            "kani -p munio-contracts --exact --harness tenancy::kani_proofs::kani_pg_identifier_and_reserved_role_boundaries --solver cadical",
            "kani -p munio-contracts --exact --harness tenancy::kani_proofs::kani_pg_identifier_length_boundaries --solver cadical",
            "kani -p munio-contracts --exact --harness tenancy::kani_proofs::kani_rls_statement_fixed --solver cadical",
            "kani -p munio-contracts --exact --harness tenancy::kani_proofs::kani_rls_uuid_canonical --solver cadical",
            "kani -p munio-contracts --exact --harness tenancy::kani_proofs::kani_tenant_id_parse_display_roundtrip --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_depth_bound_enforced --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_parse_enforces_depth_limit_one --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_parse_enforces_depth_limit_two --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_parse_hex4_accepts_only_valid_hex --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_parse_int_short_ascii_never_panics_and_roundtrips --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_parse_string_short_ascii_never_panics --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_safe_integer_bounds_and_roundtrip --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_canonical_string_escape_roundtrip_arbitrary_scalar --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_surrogate_pair_unicode_escape_decoding --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_utf16_code_unit_order_char_pairs --solver cadical",
            "kani -p munio-kernel --exact --harness exec_state::kani_proofs::kani_exec_state_prereq_and_lease_enforced --solver cadical",
            "kani -p munio-kernel --exact --harness exec_state::kani_proofs::kani_exec_state_retry_no_reexecute --solver cadical",
            "kani -p munio-kernel --exact --harness exec_state::kani_proofs::kani_exec_state_success_needs_postcondition --solver cadical",
            "kani -p munio-kernel --exact --harness lease::kani_proofs::kani_lease_decimal_epoch_parse --solver cadical",
            "kani -p munio-kernel --exact --harness lease::kani_proofs::kani_lease_decimal_epoch_u64_max_boundary --solver cadical",
            "kani -p munio-kernel --exact --harness lease::kani_proofs::kani_lease_epoch_monotonic --solver cadical",
            "kani -p munio-kernel --exact --harness lease::kani_proofs::kani_lease_trusted_max_duration_enforced --solver cadical",
            "kani -p munio-kernel --exact --harness lease::kani_proofs::kani_lease_validate_horizon_uncertainty --solver cadical",
            "kani -p munio-kernel --exact --harness lease::kani_proofs::kani_lease_validity_iff --solver cadical",
            "kani -p munio-kernel --exact --harness quorum::kani_proofs::quorum_rejects_zero_threshold_and_bounds_distinct_count --solver cadical",
            "kani -p munio-kernel --exact --harness trust::kani_proofs::kani_evaluate_trust_floor_typed_mapping --solver cadical",
            "kani -p munio-kernel --exact --harness trust::kani_proofs::trust_floor_is_strictly_monotonic_never_freezes_and_binds_anchor_digest --solver cadical",
            "kani -p munio-store-local --exact --harness floor_store::kani_proofs::kani_wal_frame_roundtrip_and_framing_rejection --solver cadical",
            "kani -p munio-store-local --exact --harness floor_store::kani_proofs::kani_wal_frame_arbitrary_input_strict_grammar --solver cadical",
            "kani -p munio-store-local --exact --harness staging::kani_proofs::kani_parse_canonical_u64_exact_grammar --solver cadical",
            "kani -p munio-store-local --exact --harness staging::kani_proofs::kani_split_lf_lines_rejects_cr_and_unterminated --solver cadical",
            "kani -p munio-store-local --exact --harness staging::kani_proofs::kani_validate_confined_file_name_blocks_traversal_and_reserved --solver cadical",
            "kani -p munio-store-local --exact --harness staging::kani_proofs::kani_is_munio_orphan_temp_name_strict_syntax --solver cadical",
            "kani -p munio-tenancy --exact --harness break_glass::kani_proofs::kani_alias_collapse_order_independent --solver cadical",
            "kani -p munio-tenancy --exact --harness break_glass::kani_proofs::kani_component_decision_fold_order_independent --solver cadical",
            "kani -p munio-tenancy --exact --harness break_glass::kani_proofs::kani_review_decision_merge_semilattice --solver cadical",
            "kani -p munio-tenancy --exact --harness hierarchy::kani_proofs::kani_ip_prefix_mapped_v4_equivalence --solver cadical",
        ] {
            if !logged.contains(expected) {
                return Err(format!(
                    "missing expected gate `{expected}` in log:\n{logged}"
                ));
            }
        }
        // Derive the complete registered Kani harness set from `ci/gates.toml` and prove 1:1
        // dispatch parity so no newly added harness can silently escape full-tier execution.
        let expected_kani_cmds = fixture.parse_registered_kani_cmds()?;
        for cmd in &expected_kani_cmds {
            if !logged.contains(cmd.as_str()) {
                return Err(format!(
                    "registered Kani harness missing from full-tier dispatch `{cmd}`:\n{logged}"
                ));
            }
        }
        let logged_kani_count = logged
            .lines()
            .filter(|line| line.starts_with("kani "))
            .count();
        if logged_kani_count != expected_kani_cmds.len() {
            return Err(format!(
                "logged Kani dispatch count ({logged_kani_count}) != registered harness count ({})",
                expected_kani_cmds.len()
            ));
        }
        for kani_line in logged.lines().filter(|line| line.starts_with("kani ")) {
            if !kani_line.contains("--output-format regular --log-file ") {
                return Err(format!(
                    "kani invocation missing regular log capture flags: {kani_line}"
                ));
            }
        }
        let mutants_line = logged
            .lines()
            .find(|line| line.starts_with("mutants --no-times --timeout 900"))
            .ok_or_else(|| format!("missing mutants invocation in log:\n{logged}"))?;
        for required_target in CI_FULL_ALL_CORE_FILES {
            let selector = format!("-f {required_target}");
            if !mutants_line.contains(&selector) {
                return Err(format!(
                    "mutants invocation missing required selector `{selector}`:\n{mutants_line}"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[test]
fn ci_full_tier_rejects_negative_coverage_fixtures() -> Result<(), String> {
    let fixture = CiFullFixture::setup("munio-xtask-ci-cov", false)?;
    let fixture_root_str = fixture.fixture_root_str()?;

    // Negative coverage fixtures: aggregate > 95% with one core file at 94%, and CLI at 89%.
    for (label, cov_path, expected_file) in [
        ("core-below-95", &fixture.bad_core_cov_path, "trust.rs"),
        (
            "cli-below-90",
            &fixture.bad_cli_cov_path,
            "munio-cli/src/lib.rs",
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["ci", "--tier", "full", "--root", fixture_root_str])
            .env("CARGO", &fixture.fake_cargo)
            .env("FAKE_LLVM_COV_JSON", cov_path)
            .output()
            .map_err(|e| format!("spawn xtask ci full ({label}): {e}"))?;
        if out.status.success() {
            return Err(format!(
                "xtask ci full unexpectedly passed negative coverage fixture `{label}`"
            ));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.contains(expected_file) {
            return Err(format!(
                "negative coverage fixture `{label}` stderr did not name `{expected_file}`: {stderr}"
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn ci_full_tier_fails_closed_on_subcommand_error() -> Result<(), String> {
    let fixture = CiFullFixture::setup("munio-xtask-ci-fail", false)?;
    let fixture_root_str = fixture.fixture_root_str()?;

    // Fail-closed propagation: failure in deny, vet, llvm-cov, mutants, or kani must fail xtask.
    for failing_subcmd in ["deny", "vet", "llvm-cov", "mutants", "kani"] {
        let fail_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["ci", "--tier", "full", "--root", fixture_root_str])
            .env("CARGO", &fixture.fake_cargo)
            .env("FAKE_LLVM_COV_JSON", &fixture.passing_cov_path)
            .env("FAIL_ON_SUBCOMMAND", failing_subcmd)
            .output()
            .map_err(|e| format!("spawn xtask ci full ({failing_subcmd}): {e}"))?;
        if fail_out.status.success() {
            return Err(format!(
                "xtask ci full did not fail closed when `{failing_subcmd}` returned non-zero"
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn ci_full_tier_terminates_stalled_and_failing_kani_process_groups() -> Result<(), String> {
    let fixture = CiFullFixture::setup("munio-xtask-ci-kani-pg", false)?;
    let fixture_root_str = fixture.fixture_root_str()?;

    // Measure prompt Kani child termination directly via `verify-kani` so the bound excludes
    // unrelated full-tier setup and earlier gate overhead.
    let direct_started = std::time::Instant::now();
    let direct_timeout_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["verify-kani", "--root", fixture_root_str])
        .env("CARGO", &fixture.fake_cargo)
        .env("SLEEP_ON_SUBCOMMAND", "kani")
        .env("MUNIO_XTASK_KANI_TIMEOUT_SECS", "1")
        .output()
        .map_err(|e| format!("spawn xtask verify-kani (kani-timeout): {e}"))?;
    let direct_elapsed = direct_started.elapsed();
    if direct_timeout_out.status.success() {
        return Err("xtask verify-kani unexpectedly passed when kani timed out".to_owned());
    }
    let direct_stderr = String::from_utf8_lossy(&direct_timeout_out.stderr);
    if !direct_stderr.contains("blocked:") || !direct_stderr.contains("exceeded timeout") {
        return Err(format!(
            "verify-kani timeout stderr did not report blocked timeout: {direct_stderr}"
        ));
    }
    if direct_elapsed >= std::time::Duration::from_secs(12) {
        return Err(format!(
            "verify-kani timeout did not terminate stalled child promptly: {direct_elapsed:?}"
        ));
    }
    let direct_descendant_pid = fs::read_to_string(&fixture.descendant_pid_path)
        .map_err(|e| format!("read direct descendant pid: {e}"))?;
    let direct_descendant_pid = direct_descendant_pid.trim();
    if direct_descendant_pid.is_empty() {
        return Err("direct timeout fixture did not record a descendant pid".to_owned());
    }
    // Sanity check: the current test process must be detected as alive.
    if !is_process_alive(&std::process::id().to_string())? {
        return Err("is_process_alive failed to detect current live process".to_owned());
    }
    // Give the kernel a brief moment to terminate the process-group descendant, then verify dead.
    std::thread::sleep(std::time::Duration::from_millis(100));
    if is_process_alive(direct_descendant_pid)? {
        let _ = Command::new("/bin/kill")
            .args(["-9", direct_descendant_pid])
            .status();
        return Err(format!(
            "verify-kani timeout left descendant process {direct_descendant_pid} alive"
        ));
    }

    // Stalled Kani child inside `ci --tier full` must propagate blocked timeout and terminate its
    // process group promptly after Kani child launch.
    let _ = fs::remove_file(&fixture.descendant_pid_path);
    let timeout_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["ci", "--tier", "full", "--root", fixture_root_str])
        .env("CARGO", &fixture.fake_cargo)
        .env("FAKE_LLVM_COV_JSON", &fixture.passing_cov_path)
        .env("SLEEP_ON_SUBCOMMAND", "kani")
        .env("MUNIO_XTASK_KANI_TIMEOUT_SECS", "1")
        .output()
        .map_err(|e| format!("spawn xtask ci full (kani-timeout): {e}"))?;
    let finished_at = std::time::SystemTime::now();
    if timeout_out.status.success() {
        return Err("xtask ci full unexpectedly passed when kani timed out".to_owned());
    }
    let timeout_stderr = String::from_utf8_lossy(&timeout_out.stderr);
    if !timeout_stderr.contains("blocked:") || !timeout_stderr.contains("exceeded timeout") {
        return Err(format!(
            "kani timeout stderr did not report blocked timeout: {timeout_stderr}"
        ));
    }
    let child_launched_at = fs::metadata(&fixture.descendant_pid_path)
        .and_then(|m| m.modified())
        .map_err(|e| format!("stat descendant pid mtime: {e}"))?;
    let post_launch_elapsed = finished_at
        .duration_since(child_launched_at)
        .unwrap_or(std::time::Duration::ZERO);
    if post_launch_elapsed >= std::time::Duration::from_secs(12) {
        return Err(format!(
            "ci full kani timeout did not terminate stalled child promptly after child launch: {post_launch_elapsed:?}"
        ));
    }
    let descendant_pid = fs::read_to_string(&fixture.descendant_pid_path)
        .map_err(|e| format!("read descendant pid: {e}"))?;
    let descendant_pid = descendant_pid.trim();
    if descendant_pid.is_empty() {
        return Err("timeout fixture did not record a descendant pid".to_owned());
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    if is_process_alive(descendant_pid)? {
        let _ = Command::new("/bin/kill")
            .args(["-9", descendant_pid])
            .status();
        return Err(format!(
            "kani timeout left descendant process {descendant_pid} alive"
        ));
    }

    // Non-zero leader exit must also terminate any background descendant in the process group.
    let _ = fs::remove_file(&fixture.descendant_pid_path);
    let nonzero_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["ci", "--tier", "full", "--root", fixture_root_str])
        .env("CARGO", &fixture.fake_cargo)
        .env("FAKE_LLVM_COV_JSON", &fixture.passing_cov_path)
        .env("FAIL_WITH_DESCENDANT_ON_SUBCOMMAND", "kani")
        .output()
        .map_err(|e| format!("spawn xtask ci full (kani-nonzero-descendant): {e}"))?;
    if nonzero_out.status.success() {
        return Err("xtask ci full unexpectedly passed when kani exited 42".to_owned());
    }
    let nonzero_descendant = fs::read_to_string(&fixture.descendant_pid_path)
        .map_err(|e| format!("read nonzero descendant pid: {e}"))?;
    let nonzero_descendant = nonzero_descendant.trim();
    if nonzero_descendant.is_empty() {
        return Err("nonzero-exit fixture did not record a descendant pid".to_owned());
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    if is_process_alive(nonzero_descendant)? {
        let _ = Command::new("/bin/kill")
            .args(["-9", nonzero_descendant])
            .status();
        return Err(format!(
            "kani non-zero exit left descendant process {nonzero_descendant} alive"
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verify_kani_rejects_invalid_logs_and_accepts_structured_compiler_checks() -> Result<(), String> {
    let fixture = CiFullFixture::setup("munio-xtask-kani-logs", false)?;
    let fixture_root_str = fixture.fixture_root_str()?;

    // Kani log-output verification must fail closed on missing log, failed verification,
    // unsatisfied cover properties, unreachable harness assertions (regardless of description
    // text), and unreachable unclassified harness checks even when the subprocess exits 0.
    for (mode, expected_err) in [
        ("missing_log", "failed to read kani log"),
        ("failed", "non-successful verdict"),
        ("unsat_cover", "UNSATISFIABLE"),
        (
            "unreachable_prefixed_assertion",
            "lack structured compiler provenance",
        ),
        (
            "unreachable_exact_compiler_text_assertion",
            "lack structured compiler provenance",
        ),
        ("unreachable_unclassified_class", "origin is ambiguous"),
    ] {
        let bad_kani_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["verify-kani", "--root", fixture_root_str])
            .env("CARGO", &fixture.fake_cargo)
            .env("FAKE_KANI_LOG_MODE", mode)
            .output()
            .map_err(|e| format!("spawn xtask verify-kani ({mode}): {e}"))?;
        if bad_kani_out.status.success() {
            return Err(format!(
                "xtask verify-kani unexpectedly succeeded under FAKE_KANI_LOG_MODE={mode}"
            ));
        }
        let stderr = String::from_utf8_lossy(&bad_kani_out.stderr);
        if !stderr.contains(expected_err) {
            return Err(format!(
                "verify-kani ({mode}) stderr did not contain `{expected_err}`: {stderr}"
            ));
        }
    }

    // Structured CBMC/Kani compiler-instrumentation property classes and non-harness callee
    // checks remain accepted when UNREACHABLE alongside satisfied harness cover properties.
    let structured_compiler_ok = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["verify-kani", "--root", fixture_root_str])
        .env("CARGO", &fixture.fake_cargo)
        .env(
            "FAKE_KANI_LOG_MODE",
            "unreachable_structured_compiler_check",
        )
        .output()
        .map_err(|e| format!("spawn xtask verify-kani (structured compiler checks): {e}"))?;
    if !structured_compiler_ok.status.success() {
        return Err(format!(
            "xtask verify-kani unexpectedly failed for structured compiler checks:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&structured_compiler_ok.stdout),
            String::from_utf8_lossy(&structured_compiler_ok.stderr)
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verify_kani_shards_partition_registered_harnesses_exact_once() -> Result<(), String> {
    let fixture = CiFullFixture::setup("munio-xtask-kani-shards", false)?;
    let fixture_root_str = fixture.fixture_root_str()?;
    let expected_kani_cmds = fixture.parse_registered_kani_cmds()?;

    // Sharded `verify-kani --shard` must partition the registered harness list into
    // exact-once disjoint shards whose union equals the full registered suite.
    let mut sharded_cmds: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut total_sharded_invocations = 0usize;
    for shard_spec in ["0/3", "1/3", "2/3"] {
        let _ = fs::remove_file(&fixture.log_path);
        let shard_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args([
                "verify-kani",
                "--root",
                fixture_root_str,
                "--shard",
                shard_spec,
            ])
            .env("CARGO", &fixture.fake_cargo)
            .output()
            .map_err(|e| format!("spawn xtask verify-kani --shard {shard_spec}: {e}"))?;
        if !shard_out.status.success() {
            return Err(format!(
                "xtask verify-kani --shard {shard_spec} failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&shard_out.stdout),
                String::from_utf8_lossy(&shard_out.stderr)
            ));
        }
        let shard_log = fs::read_to_string(&fixture.log_path)
            .map_err(|e| format!("read shard log ({shard_spec}): {e}"))?;
        let shard_lines: Vec<&str> = shard_log
            .lines()
            .filter(|line| line.starts_with("kani "))
            .collect();
        if shard_lines.is_empty() {
            return Err(format!(
                "verify-kani --shard {shard_spec} ran zero harnesses"
            ));
        }
        for line in shard_lines {
            let prefix = line
                .split(" --output-format ")
                .next()
                .unwrap_or(line)
                .to_owned();
            if !sharded_cmds.insert(prefix.clone()) {
                return Err(format!(
                    "duplicate Kani harness across shards on {shard_spec}: {prefix}"
                ));
            }
            total_sharded_invocations += 1;
        }
    }
    let expected_set: std::collections::BTreeSet<String> =
        expected_kani_cmds.iter().cloned().collect();
    if sharded_cmds != expected_set || total_sharded_invocations != expected_kani_cmds.len() {
        return Err(format!(
            "sharded Kani union mismatch: got {total_sharded_invocations} invocations vs {} expected",
            expected_kani_cmds.len()
        ));
    }
    Ok(())
}

fn validate_kani_scan_os_name<'a>(
    os_name: &'a std::ffi::OsStr,
    path: &Path,
) -> Result<&'a str, String> {
    os_name
        .to_str()
        .ok_or_else(|| format!("non-utf8-path-in-kani-harness-scan: {}", path.display()))
}

fn is_rust_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn strip_rust_comments_and_literals(src: &str) -> Result<String, String> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let prev_is_ident = i > 0 && is_rust_ident_continue(bytes[i - 1]);

        // Line comment: // ... \n
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            out.push(' ');
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Nested block comment: /* ... */
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            out.push(' ');
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            if depth != 0 {
                return Err("unterminated-block-comment-in-kani-scan".to_owned());
            }
            continue;
        }

        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
        let raw_prefix_len = if !prev_is_ident {
            if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < len && bytes[i + 1] == b'r' {
                Some(2usize)
            } else if bytes[i] == b'r' {
                Some(1usize)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(plen) = raw_prefix_len {
            let mut j = i + plen;
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                j += 1;
                let mut closed = false;
                while j < len {
                    if bytes[j] == b'"' {
                        let mut k = 0usize;
                        while k < hashes && j + 1 + k < len && bytes[j + 1 + k] == b'#' {
                            k += 1;
                        }
                        if k == hashes {
                            j = j + 1 + hashes;
                            closed = true;
                            break;
                        }
                    }
                    j += 1;
                }
                if !closed {
                    return Err("unterminated-raw-string-in-kani-scan".to_owned());
                }
                out.push_str("\"\"");
                i = j;
                continue;
            }
        }

        // Byte or C normal string literal: b"..." or c"..."
        if !prev_is_ident
            && (bytes[i] == b'b' || bytes[i] == b'c')
            && i + 1 < len
            && bytes[i + 1] == b'"'
        {
            i += 2;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated-string-literal-in-kani-scan".to_owned());
            }
            out.push_str("\"\"");
            continue;
        }

        // Normal string literal: "..."
        if bytes[i] == b'"' {
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated-string-literal-in-kani-scan".to_owned());
            }
            out.push_str("\"\"");
            continue;
        }

        // Byte char literal: b'...'
        if !prev_is_ident && bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
            let mut j = i + 2;
            if j < len && bytes[j] == b'\\' {
                j += 1;
                if j < len {
                    j += 1;
                }
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
            } else if j < len && bytes[j] != b'\'' && bytes[j] != b'\n' && bytes[j] != b'\r' {
                j += 1;
            }
            if j < len && bytes[j] == b'\'' {
                out.push_str("''");
                i = j + 1;
                continue;
            }
        }

        // Char literal `'c'` or `'\...'` (without consuming Rust lifetimes like `'a` or `'static`)
        if bytes[i] == b'\'' {
            if i + 1 < len && bytes[i + 1] == b'\\' {
                let mut j = i + 2;
                if j < len {
                    j += 1;
                }
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < len && bytes[j] == b'\'' {
                    out.push_str("''");
                    i = j + 1;
                    continue;
                }
            } else if let Some(ch) = src[i + 1..].chars().next() {
                let next_idx = i + 1 + ch.len_utf8();
                if ch != '\''
                    && ch != '\n'
                    && ch != '\r'
                    && next_idx < len
                    && bytes[next_idx] == b'\''
                {
                    out.push_str("''");
                    i = next_idx + 1;
                    continue;
                }
            }
        }

        // Regular UTF-8 character.
        let ch = src[i..]
            .chars()
            .next()
            .ok_or_else(|| "invalid-utf8-boundary-in-kani-scan".to_owned())?;
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok(out)
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, b) in input.bytes().enumerate() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn read_rust_ident_normalized(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = start;
    if i + 2 < len && bytes[i] == b'r' && bytes[i + 1] == b'#' {
        i += 2;
    }
    if i >= len || !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
        return None;
    }
    let ident_start = i;
    while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    Some((src[ident_start..i].to_owned(), i))
}

fn parse_attr_path_and_rest(item: &str) -> (Vec<String>, &str) {
    let trimmed = item.trim();
    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut segments = Vec::new();

    if i + 1 < len && bytes[i] == b':' && bytes[i + 1] == b':' {
        i += 2;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
    }

    while let Some((seg, next_i)) = read_rust_ident_normalized(trimmed, i) {
        segments.push(seg);
        i = next_i;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i + 1 < len && bytes[i] == b':' && bytes[i + 1] == b':' {
            i += 2;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
        } else {
            break;
        }
    }

    (segments, trimmed[i..].trim())
}

fn is_cfg_attr_segments(segments: &[String]) -> bool {
    if segments.len() == 1 && segments[0] == "cfg_attr" {
        return true;
    }
    segments.len() >= 2
        && matches!(segments[0].as_str(), "core" | "std")
        && segments.last().map(String::as_str) == Some("cfg_attr")
}

fn is_allowed_non_harness_kani_attr(attr_name: &str) -> bool {
    matches!(
        attr_name,
        "unwind"
            | "solver"
            | "should_panic"
            | "stub"
            | "stub_verified"
            | "requires"
            | "ensures"
            | "modifies"
            | "recursion"
    )
}

fn classify_kani_attr(attr_body: &str, is_inner: bool, entry_path: &Path) -> Result<bool, String> {
    if attr_body.trim_start().starts_with('$') {
        return Err(format!(
            "unsupported-macro-metavariable-attribute-in-kani-scan: {} in {}",
            attr_body.trim(),
            entry_path.display()
        ));
    }
    let (segments, rest) = parse_attr_path_and_rest(attr_body);
    if segments.is_empty() {
        return Ok(false);
    }

    if segments.len() == 1 && segments[0] == "path" && rest.starts_with('=') {
        return Err(format!(
            "unsupported-kani-path-attribute: {}",
            entry_path.display()
        ));
    }

    if is_cfg_attr_segments(&segments) {
        let inner = rest
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .ok_or_else(|| {
                format!(
                    "malformed-cfg-attr-in-kani-scan: {} in {}",
                    attr_body.trim(),
                    entry_path.display()
                )
            })?;
        let parts = split_top_level_commas(inner);
        let mut found_proof = false;
        for item in parts.iter().skip(1) {
            if item.trim().is_empty() {
                continue;
            }
            if classify_kani_attr(item, is_inner, entry_path)? {
                if found_proof {
                    return Err(format!(
                        "duplicate-kani-proof-attribute: {} in {}",
                        attr_body.trim(),
                        entry_path.display()
                    ));
                }
                found_proof = true;
            }
        }
        return Ok(found_proof);
    }

    if segments.len() == 1 && matches!(segments[0].as_str(), "proof" | "proof_for_contract") {
        return Err(format!(
            "unsupported-bare-kani-proof-attribute: {} in {}",
            attr_body.trim(),
            entry_path.display()
        ));
    }

    if segments[0] == "kani" {
        if is_inner {
            return Err(format!(
                "unsupported-inner-kani-attribute: {} in {}",
                attr_body.trim(),
                entry_path.display()
            ));
        }
        if segments.len() != 2 {
            return Err(format!(
                "unsupported-kani-attribute: {} in {}",
                attr_body.trim(),
                entry_path.display()
            ));
        }
        return match segments[1].as_str() {
            "proof" => {
                if !rest.is_empty() {
                    return Err(format!(
                        "unsupported-kani-proof-arguments: {} in {}",
                        attr_body.trim(),
                        entry_path.display()
                    ));
                }
                Ok(true)
            }
            "proof_for_contract" => Err(format!(
                "unsupported-kani-proof-for-contract-attribute: {} in {}",
                attr_body.trim(),
                entry_path.display()
            )),
            other if is_allowed_non_harness_kani_attr(other) => Ok(false),
            _ => Err(format!(
                "unsupported-unknown-kani-attribute: {} in {}",
                attr_body.trim(),
                entry_path.display()
            )),
        };
    }

    Ok(false)
}

fn use_tree_imports_kani_root(tree: &str) -> bool {
    let trimmed = tree.trim();
    let trimmed = trimmed.strip_prefix("::").map_or(trimmed, str::trim_start);
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        return split_top_level_commas(inner)
            .into_iter()
            .any(use_tree_imports_kani_root);
    }
    let Some((first_seg, _)) = read_rust_ident_normalized(trimmed, 0) else {
        return false;
    };
    first_seg == "kani"
}

fn find_matching_bracket(bytes: &[u8], open_idx: usize, open: u8, close: u8) -> Option<usize> {
    if open_idx >= bytes.len() || bytes[open_idx] != open {
        return None;
    }
    let mut depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn parse_fn_name_after_attr(stripped: &str, start_idx: usize) -> Option<String> {
    let bytes = stripped.as_bytes();
    let len = bytes.len();
    let mut i = start_idx;

    loop {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            return None;
        }

        // Skip any intervening outer attributes `#[...]`.
        if bytes[i] == b'#' {
            let mut j = i + 1;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b'[' {
                let close = find_matching_bracket(bytes, j, b'[', b']')?;
                i = close + 1;
                continue;
            }
            return None;
        }

        // Parse next identifier/keyword token.
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            return None;
        }
        let tok_start = i;
        while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let tok = &stripped[tok_start..i];
        match tok {
            "pub" => {
                let mut j = i;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && bytes[j] == b'(' {
                    let close = find_matching_bracket(bytes, j, b'(', b')')?;
                    i = close + 1;
                }
            }
            "const" | "async" | "unsafe" => {}
            "extern" => {
                let mut j = i;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + 1 < len && bytes[j] == b'"' && bytes[j + 1] == b'"' {
                    i = j + 2;
                }
            }
            "fn" => {
                while i < len && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                let (name, next_i) = read_rust_ident_normalized(stripped, i)?;
                i = next_i;
                while i < len && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < len && (bytes[i] == b'(' || bytes[i] == b'<') {
                    return Some(name);
                }
                return None;
            }
            _ => return None,
        }
    }
}

fn prev_non_ws_is_path_or_field_sep(bytes: &[u8], idx: usize) -> bool {
    let mut k = idx;
    while k > 0 && bytes[k - 1].is_ascii_whitespace() {
        k -= 1;
    }
    if k == 0 {
        return false;
    }
    if bytes[k - 1] == b'.' {
        return true;
    }
    k >= 2 && bytes[k - 2] == b':' && bytes[k - 1] == b':'
}

fn extract_kani_harnesses_from_source(
    content: &str,
    entry_path: &Path,
    mod_path: &str,
    discovered: &mut std::collections::BTreeSet<String>,
) -> Result<(), String> {
    let stripped = strip_rust_comments_and_literals(content)
        .map_err(|e| format!("{e} in {}", entry_path.display()))?;
    let bytes = stripped.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut mod_stack: Vec<(String, usize)> = Vec::new();

    while i < len {
        if bytes[i] == b'{' {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            if brace_depth == 0 {
                return Err(format!(
                    "unmatched-closing-brace-in-kani-scan: {}",
                    entry_path.display()
                ));
            }
            if mod_stack
                .last()
                .is_some_and(|(_, depth)| *depth == brace_depth)
            {
                mod_stack.pop();
            }
            brace_depth -= 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'(' {
            paren_depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b')' {
            if paren_depth == 0 {
                return Err(format!(
                    "unmatched-closing-paren-in-kani-scan: {}",
                    entry_path.display()
                ));
            }
            paren_depth -= 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            bracket_depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b']' {
            if bracket_depth == 0 {
                return Err(format!(
                    "unmatched-closing-bracket-in-kani-scan: {}",
                    entry_path.display()
                ));
            }
            bracket_depth -= 1;
            i += 1;
            continue;
        }

        if bytes[i] == b'#' {
            let mut j = i + 1;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let is_inner = if j < len && bytes[j] == b'!' {
                j += 1;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                true
            } else {
                false
            };
            if j < len && bytes[j] == b'[' {
                let close = find_matching_bracket(bytes, j, b'[', b']').ok_or_else(|| {
                    format!(
                        "unterminated-attribute-in-kani-scan: {}",
                        entry_path.display()
                    )
                })?;
                let attr_body = &stripped[j + 1..close];
                if classify_kani_attr(attr_body, is_inner, entry_path)? {
                    if brace_depth != mod_stack.len() || paren_depth != 0 || bracket_depth != 0 {
                        return Err(format!(
                            "unsupported-kani-proof-inside-non-module-block: {}",
                            entry_path.display()
                        ));
                    }
                    let fn_name =
                        parse_fn_name_after_attr(&stripped, close + 1).ok_or_else(|| {
                            format!(
                                "could not locate fn after #[kani::proof] in {}",
                                entry_path.display()
                            )
                        })?;
                    let mut full_id = mod_path.to_owned();
                    for (inline_mod, _) in &mod_stack {
                        full_id.push_str("::");
                        full_id.push_str(inline_mod);
                    }
                    full_id.push_str("::");
                    full_id.push_str(&fn_name);
                    if !discovered.insert(full_id.clone()) {
                        return Err(format!(
                            "duplicate-kani-harness-identity: {full_id} in {}",
                            entry_path.display()
                        ));
                    }
                }
                i = close + 1;
                continue;
            }
        }

        if let Some((norm_ident, after_norm_ident)) = read_rust_ident_normalized(&stripped, i) {
            let is_raw_ident =
                bytes[i] == b'r' && i + 1 < len && bytes[i + 1] == b'#' && after_norm_ident > i + 2;
            let tok_start = i;
            i = after_norm_ident;

            // Reject macro-forwarded Kani proof attribute paths outside parsed `#[...]` attributes
            // (for example `h!(kani::proof)` or `h!(::r#kani::r#proof_for_contract)`).
            if norm_ident == "kani" {
                let mut j = i;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + 1 < len && bytes[j] == b':' && bytes[j + 1] == b':' {
                    j += 2;
                    while j < len && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if let Some((next_seg, _)) = read_rust_ident_normalized(&stripped, j)
                        && matches!(next_seg.as_str(), "proof" | "proof_for_contract")
                    {
                        return Err(format!(
                            "unsupported-macro-forwarded-kani-attribute: kani::{next_seg} in {}",
                            entry_path.display()
                        ));
                    }
                }
            }

            if is_raw_ident || prev_non_ws_is_path_or_field_sep(bytes, tok_start) {
                continue;
            }
            match norm_ident.as_str() {
                "mod" => {
                    let mut j = i;
                    while j < len && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if let Some((inline_mod, after_ident)) =
                        read_rust_ident_normalized(&stripped, j)
                    {
                        let mut k = after_ident;
                        while k < len && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if k < len && bytes[k] == b'{' {
                            brace_depth += 1;
                            mod_stack.push((inline_mod, brace_depth));
                            i = k + 1;
                        }
                    }
                }
                "use" => {
                    let mut j = i;
                    while j < len && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    // Ignore Rust 2024 precise-capturing bounds (`impl Trait + use<'a>`), which
                    // start with `<` rather than a use-tree path or group.
                    if j < len && bytes[j] == b'<' {
                        continue;
                    }
                    let mut nested = 0usize;
                    let mut semi = None;
                    while j < len {
                        match bytes[j] {
                            b'{' => nested += 1,
                            b'}' => {
                                if nested == 0 {
                                    break;
                                }
                                nested -= 1;
                            }
                            b';' if nested == 0 => {
                                semi = Some(j);
                                break;
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                    if let Some(end_idx) = semi {
                        let tree = &stripped[i..end_idx];
                        if use_tree_imports_kani_root(tree) {
                            return Err(format!(
                                "unsupported-kani-import-in-kani-scan: {}",
                                entry_path.display()
                            ));
                        }
                        i = end_idx + 1;
                    }
                }
                "extern" => {
                    let mut j = i;
                    while j < len && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if let Some((kw, after_kw)) = read_rust_ident_normalized(&stripped, j)
                        && kw == "crate"
                    {
                        let mut k = after_kw;
                        while k < len && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if let Some((crate_name, _)) = read_rust_ident_normalized(&stripped, k)
                            && crate_name == "kani"
                        {
                            return Err(format!(
                                "unsupported-kani-import-in-kani-scan: {}",
                                entry_path.display()
                            ));
                        }
                    }
                }
                _ => {}
            }
            continue;
        }

        i += 1;
    }

    if brace_depth != 0 || paren_depth != 0 || bracket_depth != 0 {
        return Err(format!(
            "unclosed-delimiter-in-kani-scan: {}",
            entry_path.display()
        ));
    }

    Ok(())
}

/// Reject any Kani proof harnesses or unsupported Kani attributes in Rust source files located
/// outside a crate's governed `src/` root (such as `tests/`, `benches/`, `examples/`, or
/// crate-root `build.rs`), failing closed on symlinks, non-UTF-8 names, and unsupported entries.
fn reject_kani_harnesses_outside_src(dir: &Path, skip_src_dir: bool) -> Result<(), String> {
    for entry_res in fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
        let entry = entry_res.map_err(|e| format!("crate entry: {e}"))?;
        let entry_path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("file_type {}: {e}", entry_path.display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "symlink-in-kani-harness-scan: {}",
                entry_path.display()
            ));
        }
        let raw_name = entry.file_name();
        let name = validate_kani_scan_os_name(&raw_name, &entry_path)?;
        if file_type.is_dir() {
            if skip_src_dir && name == "src" {
                continue;
            }
            reject_kani_harnesses_outside_src(&entry_path, false)?;
            continue;
        }
        if !file_type.is_file() {
            return Err(format!(
                "unsupported-file-type-in-kani-harness-scan: {}",
                entry_path.display()
            ));
        }
        if !name.ends_with(".rs") {
            continue;
        }
        let content =
            fs::read_to_string(&entry_path).map_err(|e| format!("read {entry_path:?}: {e}"))?;
        let mut outside = std::collections::BTreeSet::new();
        extract_kani_harnesses_from_source(&content, &entry_path, "outside_src", &mut outside)?;
        if !outside.is_empty() {
            return Err(format!(
                "unsupported-kani-proof-outside-crate-src: {} ({outside:?})",
                entry_path.display()
            ));
        }
    }
    Ok(())
}

fn collect_kani_harnesses_under(
    dir: &Path,
    module_prefix: &str,
    is_crate_root: bool,
    discovered: &mut std::collections::BTreeSet<String>,
) -> Result<(), String> {
    for entry_res in fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
        let entry = entry_res.map_err(|e| format!("src entry: {e}"))?;
        let entry_path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("file_type {}: {e}", entry_path.display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "symlink-in-kani-harness-scan: {}",
                entry_path.display()
            ));
        }
        let raw_name = entry.file_name();
        let name = validate_kani_scan_os_name(&raw_name, &entry_path)?;
        if file_type.is_dir() {
            if is_crate_root && name == "bin" {
                return Err(format!(
                    "unsupported-kani-bin-dir-layout: {}",
                    entry_path.display()
                ));
            }
            let next_prefix = format!("{module_prefix}::{name}");
            collect_kani_harnesses_under(&entry_path, &next_prefix, false, discovered)?;
            continue;
        }
        if !file_type.is_file() {
            return Err(format!(
                "unsupported-file-type-in-kani-harness-scan: {}",
                entry_path.display()
            ));
        }
        let Some(stem) = name.strip_suffix(".rs") else {
            continue;
        };
        if stem.is_empty() {
            return Err(format!(
                "invalid-rust-source-file-name: {}",
                entry_path.display()
            ));
        }
        let mod_path = if stem == "mod" || (is_crate_root && matches!(stem, "lib" | "main")) {
            module_prefix.to_owned()
        } else {
            format!("{module_prefix}::{stem}")
        };
        let content =
            fs::read_to_string(&entry_path).map_err(|e| format!("read {entry_path:?}: {e}"))?;
        extract_kani_harnesses_from_source(&content, &entry_path, &mod_path, discovered)?;
    }
    Ok(())
}

#[test]
fn kani_harness_inventory_matches_ci_gates_toml() -> Result<(), String> {
    use std::collections::BTreeSet;

    let root = repo_root()?;
    let gates_toml = fs::read_to_string(root.join("ci/gates.toml"))
        .map_err(|e| format!("read ci/gates.toml: {e}"))?;

    // Extract declared harnesses from [gates.kani_proofs].
    let mut declared = BTreeSet::new();
    let mut in_kani = false;
    let mut in_harnesses = false;
    for raw_line in gates_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            in_kani = header.trim() == "gates.kani_proofs";
            in_harnesses = false;
            continue;
        }
        if !in_kani {
            continue;
        }
        if line.starts_with("harnesses") && line.contains('=') {
            in_harnesses = true;
        }
        if in_harnesses {
            let mut rest = line;
            while let Some(s) = rest.find('"') {
                let after = &rest[s + 1..];
                let Some(e) = after.find('"') else {
                    break;
                };
                declared.insert(after[..e].to_owned());
                rest = &after[e + 1..];
            }
            if line.contains(']') {
                in_harnesses = false;
            }
        }
    }

    // Discover every #[kani::proof] function recursively under crates/*/src/**/*.rs without
    // following symlinks or skipping non-UTF-8 / unsupported entries.
    let mut discovered = BTreeSet::new();
    let crates_dir = root.join("crates");
    for entry_res in fs::read_dir(&crates_dir).map_err(|e| format!("read crates/: {e}"))? {
        let entry = entry_res.map_err(|e| format!("crates entry: {e}"))?;
        let crate_dir = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("file_type {}: {e}", crate_dir.display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "symlink-in-kani-harness-scan: {}",
                crate_dir.display()
            ));
        }
        let raw_crate_name = entry.file_name();
        let crate_dir_name = validate_kani_scan_os_name(&raw_crate_name, &crate_dir)?;
        if !file_type.is_dir() {
            if file_type.is_file() {
                continue;
            }
            return Err(format!(
                "unsupported-file-type-in-kani-harness-scan: {}",
                crate_dir.display()
            ));
        }
        let crate_ident = crate_dir_name.replace('-', "_");
        let src_dir = crate_dir.join("src");
        let src_meta = match fs::symlink_metadata(&src_dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "symlink_metadata-failed-in-kani-harness-scan {}: {e}",
                    src_dir.display()
                ));
            }
        };
        if src_meta.file_type().is_symlink() {
            return Err(format!(
                "symlink-in-kani-harness-scan: {}",
                src_dir.display()
            ));
        }
        if !src_meta.is_dir() {
            return Err(format!(
                "unsupported-file-type-in-kani-harness-scan: {}",
                src_dir.display()
            ));
        }
        collect_kani_harnesses_under(&src_dir, &crate_ident, true, &mut discovered)?;
        reject_kani_harnesses_outside_src(&crate_dir, true)?;
    }

    if declared != discovered {
        return Err(format!(
            "ci/gates.toml [gates.kani_proofs].harnesses mismatch:\n  declared:   {declared:?}\n  discovered: {discovered:?}"
        ));
    }
    Ok(())
}

#[test]
fn kani_harness_discovery_preserves_nested_stems_and_rejects_symlinks() -> Result<(), String> {
    use std::collections::BTreeSet;

    let tmp = create_private_temp_dir("munio-kani-discovery-test")?;
    let _guard = TempDirGuard(tmp.clone());
    let src_dir = tmp.join("src");
    let nested_dir = src_dir.join("sub");
    fs::create_dir_all(&nested_dir).map_err(|e| e.to_string())?;

    fs::write(
        src_dir.join("lib.rs"),
        concat!(
            "#[kani::proof]\nfn root_lib_top_proof() {}\n",
            "mod kani_proofs { #[kani::proof] fn root_lib_proof() {} }\n",
        ),
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        src_dir.join("main.rs"),
        "mod kani_proofs { #[kani::proof] fn root_main_proof() {} }\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        nested_dir.join("mod.rs"),
        "mod kani_proofs { #[kani::proof] fn nested_mod_proof() {} }\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        nested_dir.join("main.rs"),
        "mod kani_proofs { #[kani::proof] fn nested_main_proof() {} }\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        nested_dir.join("lib.rs"),
        "mod kani_proofs { #[kani::proof] fn nested_lib_proof() {} }\n",
    )
    .map_err(|e| e.to_string())?;

    let mut discovered = BTreeSet::new();
    collect_kani_harnesses_under(&src_dir, "demo_crate", true, &mut discovered)?;
    let expected: BTreeSet<String> = [
        "demo_crate::root_lib_top_proof",
        "demo_crate::kani_proofs::root_lib_proof",
        "demo_crate::kani_proofs::root_main_proof",
        "demo_crate::sub::kani_proofs::nested_mod_proof",
        "demo_crate::sub::main::kani_proofs::nested_main_proof",
        "demo_crate::sub::lib::kani_proofs::nested_lib_proof",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(discovered, expected);

    #[cfg(unix)]
    {
        let link_path = nested_dir.join("loop_link");
        std::os::unix::fs::symlink(&src_dir, &link_path).map_err(|e| e.to_string())?;
        let mut symlink_discovered = BTreeSet::new();
        let Err(err) =
            collect_kani_harnesses_under(&src_dir, "demo_crate", true, &mut symlink_discovered)
        else {
            return Err("expected symlink inside src/ to fail closed".to_owned());
        };
        assert!(
            err.contains("symlink-in-kani-harness-scan"),
            "unexpected symlink error: {err}"
        );
    }

    Ok(())
}

#[test]
fn kani_harness_discovery_handles_comments_literals_and_rejects_unsafe_layouts()
-> Result<(), String> {
    use std::collections::BTreeSet;

    let tmp = create_private_temp_dir("munio-kani-discovery-hardening")?;
    let _guard = TempDirGuard(tmp.clone());
    let src_dir = tmp.join("src");
    fs::create_dir_all(&src_dir).map_err(|e| e.to_string())?;

    let valid_source = r##"
// #[kani::proof]
// fn commented_out_line() {}
/* nested /* #[kani::proof] fn nested_commented() {} */ #[path = "ignored.rs"] */
pub fn lifetimes_and_literals<'a>(x: &'a str) -> &'a str {
    let _s1 = "#[kani::proof]\nfn in_normal_string() {}";
    let _s2 = r#"#[kani::proof] #[path = "ignored.rs"]"#;
    let _s3 = br#"#[kani::proof]"#;
    let _s4 = cr#"#[path = "ignored.rs"]"#;
    let _c1 = '"';
    let _c2 = '\'';
    let _c3 = b'"';
    let _c4 = b'\'';
    let _c5 = b'\\';
    let _c6 = b'\x27';
    let _after_escaped_byte_lit = "must_not_trigger_unterminated_string";
    x
}

mod kani_proofs {
    #[kani::proof] // trailing line comment
    fn trailing_line_comment_proof() {}

    #[kani::proof] /* trailing block comment */
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    pub(crate) unsafe fn trailing_block_and_qualifiers_proof() {}

    #[ kani :: proof ] fn same_line_spaced_proof() {}

    #[cfg_attr(kani, kani::proof)]
    fn cfg_attr_kani_proof() {}

    #[::kani::proof]
    fn absolute_path_proof() {}

    #[r#kani::proof]
    fn raw_ident_crate_proof() {}

    #[::r#kani::r#proof]
    fn absolute_raw_ident_proof() {}

    #[cfg_attr(kani, ::r#kani::r#proof)]
    fn cfg_attr_normalized_proof() {}

    #[::core::prelude::v1::cfg_attr(kani, ::kani::proof)]
    fn qualified_cfg_attr_proof() {}
}

mod alpha {
    #[kani::proof]
    fn repeated_fn_name() {}
}

mod beta {
    #[kani::proof]
    fn repeated_fn_name() {}
}

mod outer {
    pub mod inner {
        #[kani::proof]
        fn nested_inline_proof() {}
    }
}

mod r#raw_mod {
    #[kani::proof]
    fn after_escaped_byte_literals() {}
}
"##;
    fs::write(src_dir.join("lib.rs"), valid_source).map_err(|e| e.to_string())?;

    let mut discovered = BTreeSet::new();
    collect_kani_harnesses_under(&src_dir, "demo_crate", true, &mut discovered)?;
    let expected: BTreeSet<String> = [
        "demo_crate::kani_proofs::trailing_line_comment_proof",
        "demo_crate::kani_proofs::trailing_block_and_qualifiers_proof",
        "demo_crate::kani_proofs::same_line_spaced_proof",
        "demo_crate::kani_proofs::cfg_attr_kani_proof",
        "demo_crate::kani_proofs::absolute_path_proof",
        "demo_crate::kani_proofs::raw_ident_crate_proof",
        "demo_crate::kani_proofs::absolute_raw_ident_proof",
        "demo_crate::kani_proofs::cfg_attr_normalized_proof",
        "demo_crate::kani_proofs::qualified_cfg_attr_proof",
        "demo_crate::alpha::repeated_fn_name",
        "demo_crate::beta::repeated_fn_name",
        "demo_crate::outer::inner::nested_inline_proof",
        "demo_crate::raw_mod::after_escaped_byte_literals",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(discovered, expected);

    // Regression: b'\'' followed by a string literal must neither misalign parsing nor report an
    // unterminated string, and must still discover subsequent proofs.
    {
        let snippet = "fn f() { let _q = b'\\''; let _s = \"ok\"; }\n#[kani::proof]\nfn discovered_after_quote() {}\n";
        let mut out = BTreeSet::new();
        extract_kani_harnesses_from_source(snippet, Path::new("src/lib.rs"), "demo", &mut out)?;
        assert_eq!(
            out,
            BTreeSet::from(["demo::discovered_after_quote".to_owned()])
        );
    }

    // Regression: Rust 2024 precise-capturing `use<'a>` bounds must not be mistaken for `use ...;`
    // items and swallow subsequent harnesses.
    {
        let snippet = "fn cap<'a>(s: &'a str) -> impl core::fmt::Display + use<'a> { s }\n#[kani::proof]\nfn discovered_after_use_bound() {}\n";
        let mut out = BTreeSet::new();
        extract_kani_harnesses_from_source(snippet, Path::new("src/lib.rs"), "demo", &mut out)?;
        assert_eq!(
            out,
            BTreeSet::from(["demo::discovered_after_use_bound".to_owned()])
        );
    }

    // Reject duplicate harness identities in the same module, stacked attributes, and across files.
    for (case_name, snippet) in [
        (
            "duplicate-in-same-mod",
            "mod kani_proofs { #[kani::proof] fn dup() {} #[kani::proof] fn dup() {} }\n",
        ),
        (
            "duplicate-stacked-proof-attrs",
            "mod kani_proofs { #[kani::proof] #[cfg_attr(kani, kani::proof)] fn dup() {} }\n",
        ),
    ] {
        let mut out = BTreeSet::new();
        let Err(err) =
            extract_kani_harnesses_from_source(snippet, Path::new("src/lib.rs"), "demo", &mut out)
        else {
            return Err(format!("expected `{case_name}` to fail closed"));
        };
        assert!(
            err.contains("duplicate-kani-harness-identity"),
            "case `{case_name}` returned unexpected error: {err}"
        );
    }

    // Reject duplicate harness identity across lib.rs and main.rs in the same crate root.
    {
        let dup_tmp = create_private_temp_dir("munio-kani-discovery-dup-root")?;
        let _dup_guard = TempDirGuard(dup_tmp.clone());
        let dup_src = dup_tmp.join("src");
        fs::create_dir_all(&dup_src).map_err(|e| e.to_string())?;
        fs::write(
            dup_src.join("lib.rs"),
            "mod kani_proofs { #[kani::proof] fn same() {} }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            dup_src.join("main.rs"),
            "mod kani_proofs { #[kani::proof] fn same() {} }\n",
        )
        .map_err(|e| e.to_string())?;
        let mut out = BTreeSet::new();
        let Err(err) = collect_kani_harnesses_under(&dup_src, "demo_crate", true, &mut out) else {
            return Err("expected cross-file duplicate harness identity to fail closed".to_owned());
        };
        assert!(
            err.contains("duplicate-kani-harness-identity"),
            "unexpected cross-file duplicate error: {err}"
        );
    }

    // Reject proofs inside non-module blocks (e.g., function bodies or impl blocks).
    {
        let snippet = "fn outer() { #[kani::proof] fn inner_proof() {} }\n";
        let mut out = BTreeSet::new();
        let Err(err) =
            extract_kani_harnesses_from_source(snippet, Path::new("src/lib.rs"), "demo", &mut out)
        else {
            return Err("expected proof inside function body to fail closed".to_owned());
        };
        assert!(
            err.contains("unsupported-kani-proof-inside-non-module-block"),
            "unexpected non-module block error: {err}"
        );
    }

    // Reject #[path = ...], #![path = ...], and #[cfg_attr(..., path = ...)].
    for (case_name, snippet) in [
        ("outer-path", "#[path = \"external.rs\"]\nmod hidden;\n"),
        ("inner-path", "#![path = \"external.rs\"]\n"),
        (
            "cfg-attr-path",
            "#[cfg_attr(kani, path = \"external.rs\")]\nmod hidden;\n",
        ),
        (
            "nested-cfg-attr-path",
            "#[cfg_attr(all(), cfg_attr(kani, path = \"external.rs\"))]\nmod hidden;\n",
        ),
        (
            "raw-path-attr",
            "#[r#path = \"external.rs\"]\nmod hidden;\n",
        ),
    ] {
        let mut out = BTreeSet::new();
        let Err(err) =
            extract_kani_harnesses_from_source(snippet, Path::new("src/lib.rs"), "demo", &mut out)
        else {
            return Err(format!("expected `{case_name}` to fail closed"));
        };
        assert!(
            err.contains("unsupported-kani-path-attribute"),
            "case `{case_name}` returned unexpected error: {err}"
        );
    }

    // Reject unsupported Kani attributes, contract proofs, bare proof attributes, and kani imports.
    for (case_name, snippet, expected_tag) in [
        (
            "proof-for-contract",
            "#[kani::proof_for_contract(target)]\nfn contract_proof() {}\n",
            "unsupported-kani-proof-for-contract-attribute",
        ),
        (
            "cfg-attr-proof-for-contract",
            "#[cfg_attr(kani, ::r#kani::proof_for_contract(target))]\nfn contract_proof() {}\n",
            "unsupported-kani-proof-for-contract-attribute",
        ),
        (
            "proof-with-args",
            "#[kani::proof(foo)]\nfn bad_proof() {}\n",
            "unsupported-kani-proof-arguments",
        ),
        (
            "unknown-kani-attr",
            "#[kani::unrecognized_attr]\nfn unknown_attr_fn() {}\n",
            "unsupported-unknown-kani-attribute",
        ),
        (
            "cfg-attr-unknown-kani-attr",
            "#[cfg_attr(kani, kani::unrecognized_attr)]\nfn unknown_attr_fn() {}\n",
            "unsupported-unknown-kani-attribute",
        ),
        (
            "inner-kani-attr",
            "#![kani::proof]\n",
            "unsupported-inner-kani-attribute",
        ),
        (
            "inner-cfg-attr-kani",
            "#![cfg_attr(kani, kani::unwind(4))]\n",
            "unsupported-inner-kani-attribute",
        ),
        (
            "bare-proof-attr",
            "#[proof]\nfn bare_proof() {}\n",
            "unsupported-bare-kani-proof-attribute",
        ),
        (
            "bare-raw-proof-attr",
            "#[cfg_attr(kani, r#proof)]\nfn bare_raw_proof() {}\n",
            "unsupported-bare-kani-proof-attribute",
        ),
        (
            "bare-proof-for-contract-attr",
            "#[proof_for_contract(target)]\nfn bare_contract() {}\n",
            "unsupported-bare-kani-proof-attribute",
        ),
        (
            "use-kani-proof",
            "use kani::proof;\n",
            "unsupported-kani-import-in-kani-scan",
        ),
        (
            "use-abs-kani-proof",
            "use ::kani::proof;\n",
            "unsupported-kani-import-in-kani-scan",
        ),
        (
            "use-raw-kani-proof",
            "use r#kani::r#proof;\n",
            "unsupported-kani-import-in-kani-scan",
        ),
        (
            "use-kani-glob",
            "use kani::*;\n",
            "unsupported-kani-import-in-kani-scan",
        ),
        (
            "use-kani-alias",
            "use kani as k;\n",
            "unsupported-kani-import-in-kani-scan",
        ),
        (
            "use-kani-grouped",
            "use {kani::proof};\n",
            "unsupported-kani-import-in-kani-scan",
        ),
        (
            "extern-crate-kani",
            "extern crate kani as k;\n",
            "unsupported-kani-import-in-kani-scan",
        ),
        (
            "macro-meta-attr-def",
            "macro_rules! h { ($a:meta) => { #[$a] fn x() {} } }\n",
            "unsupported-macro-metavariable-attribute-in-kani-scan",
        ),
        (
            "macro-meta-inner-attr-def",
            "macro_rules! h { ($a:meta) => { #![$a] } }\n",
            "unsupported-macro-metavariable-attribute-in-kani-scan",
        ),
        (
            "macro-meta-cfg-attr-def",
            "macro_rules! h { ($a:meta) => { #[cfg_attr(kani, $a)] fn x() {} } }\n",
            "unsupported-macro-metavariable-attribute-in-kani-scan",
        ),
        (
            "macro-meta-repetition-attr",
            "macro_rules! h { ($($a:meta),*) => { #[$( $a ),*] fn x() {} } }\n",
            "unsupported-macro-metavariable-attribute-in-kani-scan",
        ),
        (
            "macro-forwarded-kani-proof-call",
            "h!(kani::proof);\n",
            "unsupported-macro-forwarded-kani-attribute",
        ),
        (
            "macro-forwarded-abs-raw-kani-proof-call",
            "h!(::r#kani :: r#proof);\n",
            "unsupported-macro-forwarded-kani-attribute",
        ),
        (
            "macro-forwarded-kani-proof-for-contract-call",
            "h!(kani::proof_for_contract);\n",
            "unsupported-macro-forwarded-kani-attribute",
        ),
        (
            "macro-paren-delimited-proof",
            "macro_rules! m ( () => ( #[kani::proof] fn x() {} ) );\n",
            "unsupported-kani-proof-inside-non-module-block",
        ),
        (
            "macro-invocation-wrapped-proof",
            "wrap!(#[kani::proof] fn x() {});\n",
            "unsupported-kani-proof-inside-non-module-block",
        ),
        (
            "macro-bracket-invocation-wrapped-proof",
            "wrap![#[kani::proof] fn x() {}];\n",
            "unsupported-kani-proof-inside-non-module-block",
        ),
    ] {
        let mut out = BTreeSet::new();
        let Err(err) =
            extract_kani_harnesses_from_source(snippet, Path::new("src/lib.rs"), "demo", &mut out)
        else {
            return Err(format!("expected `{case_name}` to fail closed"));
        };
        assert!(
            err.contains(expected_tag),
            "case `{case_name}` returned unexpected error: {err} (expected `{expected_tag}`)"
        );
    }

    // Reject Kani proof harnesses placed outside a crate's governed `src/` root (e.g. `tests/`).
    {
        let tests_dir = tmp.join("tests");
        fs::create_dir_all(&tests_dir).map_err(|e| e.to_string())?;
        fs::write(
            tests_dir.join("integration.rs"),
            "#[kani::proof]\nfn stray_test_proof() {}\n",
        )
        .map_err(|e| e.to_string())?;
        let Err(err) = reject_kani_harnesses_outside_src(&tmp, true) else {
            return Err("expected #[kani::proof] under tests/ to fail closed".to_owned());
        };
        assert!(
            err.contains("unsupported-kani-proof-outside-crate-src"),
            "unexpected outside-src error: {err}"
        );
        fs::remove_dir_all(&tests_dir).map_err(|e| e.to_string())?;
    }

    // Reject src/bin/ directory layout at crate root.
    let bin_dir = src_dir.join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
    fs::write(bin_dir.join("tool.rs"), "fn main() {}\n").map_err(|e| e.to_string())?;
    let mut bin_discovered = BTreeSet::new();
    let Err(bin_err) =
        collect_kani_harnesses_under(&src_dir, "demo_crate", true, &mut bin_discovered)
    else {
        return Err("expected src/bin/ directory to fail closed".to_owned());
    };
    assert!(
        bin_err.contains("unsupported-kani-bin-dir-layout"),
        "unexpected src/bin error: {bin_err}"
    );
    fs::remove_dir_all(&bin_dir).map_err(|e| e.to_string())?;

    // Pure OsStr non-UTF-8 rejection runs on every OS (Unix and Windows).
    #[cfg(unix)]
    let invalid_os_name = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![b'b', b'a', b'd', 0xff, b'.', b'r', b's'])
    };
    #[cfg(windows)]
    let invalid_os_name = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[u16::from(b'b'), 0xD800, u16::from(b's')])
    };
    let Err(os_err) = validate_kani_scan_os_name(&invalid_os_name, Path::new("src/bad")) else {
        return Err("expected non-UTF-8 OsStr to fail closed".to_owned());
    };
    assert!(
        os_err.contains("non-utf8-path-in-kani-harness-scan"),
        "unexpected non-UTF-8 error: {os_err}"
    );

    // On Linux filesystems that permit arbitrary non-UTF-8 bytes in filenames, prove the real
    // directory walker fails closed instead of silently skipping the entry.
    #[cfg(target_os = "linux")]
    {
        let bad_file = src_dir.join(&invalid_os_name);
        fs::write(&bad_file, "#[kani::proof]\nfn hidden() {}\n").map_err(|e| e.to_string())?;
        let mut bad_discovered = BTreeSet::new();
        let Err(fs_err) =
            collect_kani_harnesses_under(&src_dir, "demo_crate", true, &mut bad_discovered)
        else {
            return Err("expected non-UTF-8 file in src/ to fail closed".to_owned());
        };
        assert!(
            fs_err.contains("non-utf8-path-in-kani-harness-scan"),
            "unexpected real-fs non-UTF-8 error: {fs_err}"
        );
    }

    Ok(())
}

#[test]
fn verify_kani_cli_rejects_malformed_and_empty_shards() -> Result<(), String> {
    let tmp = create_private_temp_dir("munio-kani-shard-cli-test")?;
    let _guard = TempDirGuard(tmp.clone());
    fs::create_dir_all(tmp.join("ci")).map_err(|e| e.to_string())?;
    fs::write(
        tmp.join("ci/gates.toml"),
        concat!(
            "[gates.kani_proofs]\n",
            "command = [\"cargo\", \"xtask\", \"verify-kani\"]\n",
            "expected_exit = 0\n",
            "network = \"none\"\n",
            "provisioning_network = \"declared-mirror\"\n",
            "required_at = [\"every-change\", \"release\"]\n",
            "precondition = \"locked-toolchain-and-kani-verifier-provisioned\"\n",
            "missing_input_result = \"blocked\"\n",
            "solver = \"cadical\"\n",
            "harness_timeout_seconds = 180\n",
            "harness_memory_limit_bytes = 6442450944\n",
            "setup_teardown_headroom_seconds = 1200\n",
            "cover_exempt_max_count = 0\n",
            "cover_exempt_harnesses = []\n",
            "harnesses = [\n",
            "  \"munio_contracts::digest::kani_proofs::a\",\n",
            "  \"munio_contracts::digest::kani_proofs::b\",\n",
            "]\n",
        ),
    )
    .map_err(|e| e.to_string())?;
    let tmp_str = tmp.to_str().ok_or_else(|| "non-utf8-tmp".to_owned())?;
    let xtask_bin = env!("CARGO_BIN_EXE_xtask");

    for (shard_arg, expected_err) in [
        ("00/2", "invalid-kani-shard"),
        ("2/2", "invalid-kani-shard"),
        ("0/0", "invalid-kani-shard"),
        ("0/65", "invalid-kani-shard"),
        ("bad", "invalid-kani-shard"),
        ("2/3", "empty-kani-shard"),
    ] {
        let out = Command::new(xtask_bin)
            .args(["verify-kani", "--root", tmp_str, "--shard", shard_arg])
            .output()
            .map_err(|e| format!("spawn xtask verify-kani --shard {shard_arg}: {e}"))?;
        if out.status.success() {
            return Err(format!(
                "verify-kani unexpectedly accepted invalid/empty shard `{shard_arg}`"
            ));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.contains(expected_err) {
            return Err(format!(
                "verify-kani --shard {shard_arg} stderr did not contain `{expected_err}`: {stderr}"
            ));
        }
    }

    Ok(())
}

#[test]
fn verify_kani_rejects_env_overrides_widening_policy_ceilings() -> Result<(), String> {
    let root = repo_root()?;
    let root_str = root.to_str().ok_or_else(|| "non-utf8-root".to_owned())?;
    let xtask_bin = env!("CARGO_BIN_EXE_xtask");

    for (var, val) in [
        ("MUNIO_XTASK_KANI_TIMEOUT_SECS", "99999"),
        ("MUNIO_XTASK_KANI_MEMORY_LIMIT_BYTES", "99999999999999"),
        ("MUNIO_XTASK_KANI_TIMEOUT_SECS", "0"),
    ] {
        let out = Command::new(xtask_bin)
            .args(["verify-kani", "--root", root_str])
            .env(var, val)
            .output()
            .map_err(|e| format!("spawn xtask verify-kani ({var}={val}): {e}"))?;
        if out.status.success() {
            return Err(format!(
                "verify-kani unexpectedly accepted widening/invalid override {var}={val}"
            ));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.contains("blocked:") {
            return Err(format!(
                "verify-kani did not report blocked error for {var}={val}: {stderr}"
            ));
        }
    }
    Ok(())
}

#[test]
fn ci_workflow_revalidates_pr_metadata_on_edit() -> Result<(), String> {
    let root = repo_root()?;
    let ci_yml = fs::read_to_string(root.join(".github/workflows/ci.yml"))
        .map_err(|e| format!("read ci.yml: {e}"))?;
    if ci_yml.contains("edited") {
        return Err("ci.yml must not trigger heavy jobs on PR metadata `edited` events".to_owned());
    }
    if !ci_yml.contains("ci/hygiene-rules.toml") {
        return Err("ci.yml must reference ci/hygiene-rules.toml for hygiene".to_owned());
    }
    let meta_yml = fs::read_to_string(root.join(".github/workflows/pr-metadata.yml"))
        .map_err(|e| format!("read pr-metadata.yml: {e}"))?;
    if !meta_yml.contains("types: [opened, edited, synchronize, reopened]") {
        return Err(
            "pr-metadata.yml must trigger on `edited` with its own concurrency group".to_owned(),
        );
    }
    if !meta_yml.contains("ci/hygiene-rules.toml") || !meta_yml.contains("--check-text-stdin") {
        return Err(
            "pr-metadata.yml must invoke cargo xtask hygiene with ci/hygiene-rules.toml and --check-text-stdin"
                .to_owned(),
        );
    }
    Ok(())
}

#[test]
fn hygiene_cli_enforces_configurable_rules_and_rejects_option_injection() -> Result<(), String> {
    let tmp = create_private_temp_dir("munio-hygiene-cli-test")?;
    let _guard = TempDirGuard(tmp.clone());

    let pinned_rules = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| "missing-repo-root".to_owned())?
        .join("ci/hygiene-rules.toml");
    let pinned_rules_str = pinned_rules
        .to_str()
        .ok_or_else(|| "non-utf8-pinned-rules-path".to_owned())?;
    let pinned_raw = fs::read_to_string(&pinned_rules).map_err(|e| e.to_string())?;

    // Additive rules extending the pinned baseline must be accepted.
    let rules_path = tmp.join("extended-rules.toml");
    fs::write(
        &rules_path,
        format!(
            "{pinned_raw}\n# Synthetic additive rules for CLI testing\nterm = quux-agent\nterm = bramble\nnumbered_prefix = lot:1\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    let rules_str = rules_path
        .to_str()
        .ok_or_else(|| "non-utf8-rules-path".to_owned())?;

    // Weakened rules file (missing baseline digests) must be rejected fail-closed.
    let weakened_path = tmp.join("weakened-rules.toml");
    fs::write(&weakened_path, "term = only-dummy\n").map_err(|e| e.to_string())?;
    let weakened_str = weakened_path
        .to_str()
        .ok_or_else(|| "non-utf8-weakened-rules-path".to_owned())?;
    let weakened_res = xtask::run([
        "hygiene",
        "--rules-file",
        weakened_str,
        "--check-text",
        "hello",
    ]);
    assert!(weakened_res.is_err());
    if let Err(err) = weakened_res {
        assert_eq!(err.reason(), "hygiene-rules-weakened");
    }

    // Synthetic deny markers (including curly quotes, typographic dashes, NBSP, underscores, spaced/verbal ratios).
    for sample in [
        "\u{201C}bramble\u{201D}".to_owned(),
        "quux\u{2013}agent".to_owned(),
        "quux_agent".to_owned(),
        "quux\u{00A0}agent".to_owned(),
        "QUUX\tAGENT".to_owned(),
        ["score 7", "100"].join("/"),
        ["score 7", "100"].join(" / "),
        ["score 7", "100"].join(" out of "),
    ] {
        let res = xtask::run([
            "hygiene",
            "--rules-file",
            rules_str,
            "--check-text",
            &sample,
        ]);
        assert!(
            res.is_err(),
            "expected CLI hygiene rejection for `{sample}`"
        );
        if let Err(err) = res {
            assert_eq!(err.reason(), "forbidden-public-neutrality-marker");
        }
    }

    for sep in [" ", "-", "_", ""] {
        let sample = format!("lot{sep}12");
        let res = xtask::run([
            "hygiene",
            "--rules-file",
            rules_str,
            "--check-text",
            &sample,
        ]);
        assert!(
            res.is_err(),
            "expected CLI hygiene rejection for `{sample}`"
        );
        if let Err(err) = res {
            assert_eq!(err.reason(), "forbidden-transient-planning-label");
        }
    }

    // Benign technical prose must pass under both pinned repository rules and extended rules.
    for benign in [
        "First, install rustup",
        "Initial handshake protocol",
        "Primary bootloader image",
        "Reverts commit 7452f9f on main",
        "commit 9a8b7c6d",
        "Compiled with (-O3) optimization",
        "ratio 3/4 and 100/1000",
        "Independent maintainer verification",
    ] {
        xtask::run([
            "hygiene",
            "--rules-file",
            pinned_rules_str,
            "--check-text",
            benign,
        ])
        .map_err(|e| e.to_string())?;
        xtask::run(["hygiene", "--rules-file", rules_str, "--check-text", benign])
            .map_err(|e| e.to_string())?;
    }

    // Synthetic additive policy tests normalization, confusables, invisible characters,
    // numeric-affixed hashed stems, letter-suffixed numbered prefixes, and ratio markers
    // without embedding or reconstructing any real prohibited terms in executable test fixtures.
    let synthetic_hashed_rules = tmp.join("synthetic-hashed-rules.toml");
    // SHA-256 digests of invented synthetic tokens ("cobalt", "vortex", "batch").
    fs::write(
        &synthetic_hashed_rules,
        format!(
            "{pinned_raw}\n\
term = quux-agent\n\
term = bramble\n\
term = prism\n\
term_sha256 = a2bdc78162b620e9e831d1943a8320b320affa98a52441155013b6d6f0f95246\n\
term_sha256 = a5c032f4faf0c5b1a73cfd99b4d481311ada25cee1cf24fe367ef975796a1ced\n\
numbered_prefix = lot:1\n\
numbered_prefix_sha256 = 4bb24efc9641afc5ded1ca77eabb6e2fcf062d2112ccd61bd8bd6acd89180bae:1\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    let synthetic_hashed_str = synthetic_hashed_rules
        .to_str()
        .ok_or_else(|| "non-utf8-synthetic-hashed-path".to_owned())?;

    for (case_id, sample, expected_reason) in [
        (
            "synthetic-term",
            "bramble".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-zwsp",
            "bram\u{200B}ble".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-tag",
            "bram\u{E0001}ble".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-fvs",
            "bram\u{180B}ble".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-hangul-filler",
            "bram\u{3164}ble".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-interlinear",
            "bram\u{FFF9}ble".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-musical-cf",
            "bram\u{1D173}ble".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-en-space",
            "quux\u{2002}agent".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-cyrillic",
            "brambl\u{0435}".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-small-cap-c",
            "\u{1D04}obalt".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-ipa-alpha",
            "cob\u{0251}lt".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-affix-stem",
            "cobalt4o".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-versioned-v-stem",
            "cobaltv2".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-versioned-dot",
            "cobalt-4.5".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-leetspeak-hashed",
            "c0b4lt".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-leetspeak-one-to-l",
            "c0ba1t".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-numbered-dot-sep",
            "lot.12".to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "synthetic-numbered-colon-sep",
            "lot:12".to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "synthetic-numbered-plural",
            "lots 1-2".to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "synthetic-numbered-roman",
            "lot iv".to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "synthetic-numbered-spelled",
            "lot two".to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "synthetic-hashed-numbered-plural-roman",
            "batches iii".to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "synthetic-hashed-numbered-spelled",
            "batch#four".to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "synthetic-ratio-frac",
            format!("score 7{}{}", '\u{2044}', 100),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-ratio-div",
            format!("score 7{}{}", '\u{2215}', 100),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-ratio-fw",
            format!("score 7{}{}", '\u{FF0F}', 100),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-turkish-dotted-i",
            "PR\u{0130}SM".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-latin-ext-additional-x",
            "vorte\u{1E8A}".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-cherokee-tla",
            "\u{13DF}obalt".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "synthetic-prefix-suffix",
            "lot 1a".to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "synthetic-prefix-en-space",
            "lot\u{2002}2b".to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "internal-domain-upper",
            format!(
                "https://REGISTRY.{}",
                ["CORP", "EXAMPLE", "INTERNAL"].join(".")
            ),
            "forbidden-internal-endpoint",
        ),
    ] {
        let res = xtask::run([
            "hygiene",
            "--rules-file",
            synthetic_hashed_str,
            "--check-text",
            &sample,
        ]);
        assert!(
            res.is_err(),
            "expected synthetic policy rejection for case `{case_id}`"
        );
        if let Err(err) = res {
            assert_eq!(
                err.reason(),
                expected_reason,
                "unexpected error reason for case `{case_id}`"
            );
        }
    }

    // Weakening the pinned ruleset by omitting a line must fail closed.
    let weakened_rules = tmp.join("weakened-rules.toml");
    let weakened_raw: String = pinned_raw
        .lines()
        .filter(|l| !l.starts_with("ratio_denominator"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&weakened_rules, weakened_raw).map_err(|e| e.to_string())?;
    let weakened_str = weakened_rules
        .to_str()
        .ok_or_else(|| "non-utf8-weakened-rules-path".to_owned())?;
    let weakened_res = xtask::run([
        "hygiene",
        "--rules-file",
        weakened_str,
        "--check-text",
        "hello",
    ]);
    assert!(weakened_res.is_err());
    if let Err(err) = weakened_res {
        assert_eq!(err.reason(), "hygiene-rules-weakened");
    }

    // Empty rules file must fail closed.
    let empty_rules = tmp.join("empty-rules.toml");
    fs::write(&empty_rules, "# comments only\n").map_err(|e| e.to_string())?;
    let empty_rules_str = empty_rules
        .to_str()
        .ok_or_else(|| "non-utf8-empty-rules-path".to_owned())?;
    let empty_res = xtask::run([
        "hygiene",
        "--rules-file",
        empty_rules_str,
        "--check-text",
        "hello",
    ]);
    assert!(empty_res.is_err());
    if let Err(err) = empty_res {
        assert_eq!(err.reason(), "empty-hygiene-rules");
    }

    // Option-injection attempts in --check-git-range must be rejected before invoking git.
    let tmp_str = tmp.to_str().ok_or_else(|| "non-utf8-tmp-path".to_owned())?;
    for bad_range in ["--output=/tmp/pwn", "-n", "..HEAD", "HEAD..", "a..b..c"] {
        let res = xtask::run([
            "hygiene",
            "--rules-file",
            pinned_rules_str,
            "--root",
            tmp_str,
            "--check-git-range",
            bad_range,
        ]);
        assert!(res.is_err(), "expected invalid-git-range for `{bad_range}`");
        if let Err(err) = res {
            assert_eq!(err.reason(), "invalid-git-range");
        }
    }

    // Missing or flag-shaped arguments for hygiene CLI flags must fail closed instead of
    // falling back to a repository scan.
    for (argv, expected_err) in [
        (
            vec!["hygiene", "--check-text"],
            "missing-check-text-argument",
        ),
        (
            vec!["hygiene", "--check-text", "--rules-file", pinned_rules_str],
            "missing-check-text-argument",
        ),
        (
            vec!["hygiene", "--check-git-range"],
            "missing-git-range-argument",
        ),
        (
            vec![
                "hygiene",
                "--check-git-range",
                "--rules-file",
                pinned_rules_str,
            ],
            "missing-git-range-argument",
        ),
        (
            vec!["hygiene", "--rules-file"],
            "missing-rules-file-argument",
        ),
        (vec!["hygiene", "--bogus-flag"], "unknown-hygiene-flag"),
        (
            vec!["hygiene", "--check-text", "first", "--check-text", "second"],
            "duplicate-hygiene-flag",
        ),
        (
            vec![
                "hygiene",
                "--rules-file",
                pinned_rules_str,
                "--check-text",
                "ok",
                "--check-git-range",
                "HEAD~1..HEAD",
            ],
            "conflicting-hygiene-modes",
        ),
    ] {
        let res = xtask::run(argv);
        assert!(res.is_err(), "expected `{expected_err}`");
        if let Err(err) = res {
            assert_eq!(err.reason(), expected_err);
        }
    }

    // File-based text checking handles flag-shaped text without argv ambiguity or length limits.
    let flag_shaped_file = tmp.join("flag-shaped.txt");
    fs::write(&flag_shaped_file, "--rules-file").map_err(|e| e.to_string())?;
    let flag_shaped_str = flag_shaped_file
        .to_str()
        .ok_or_else(|| "non-utf8-flag-shaped-path".to_owned())?;
    xtask::run([
        "hygiene",
        "--rules-file",
        synthetic_hashed_str,
        "--check-text-file",
        flag_shaped_str,
    ])
    .map_err(|e| format!("flag-shaped --check-text-file failed: {e}"))?;
    fs::write(&flag_shaped_file, "c0b4lt").map_err(|e| e.to_string())?;
    assert!(
        xtask::run([
            "hygiene",
            "--rules-file",
            synthetic_hashed_str,
            "--check-text-file",
            flag_shaped_str,
        ])
        .is_err()
    );

    // CLI line-break, plural, intra-word punctuation, `of` ratio, multi-denominator, and --extra-rules-file checks.
    let extra_rules_path = tmp.join("extra-rules.toml");
    fs::write(
        &extra_rules_path,
        "term = bramble alpha\nnumbered_prefix = lot:1\nratio_denominator = 10\n",
    )
    .map_err(|e| e.to_string())?;
    let extra_rules_str = extra_rules_path
        .to_str()
        .ok_or_else(|| "non-utf8-extra-rules-path".to_owned())?;
    let dynamic_denom = 50 * 2;
    let dynamic_ten = 5 * 2;
    let dynamic_ratio = format!("rating 42 of {dynamic_denom}");
    let dynamic_slash_ten = format!("rating 9/{dynamic_ten}");
    let dynamic_out_of_ten = format!("rating 9 out of {dynamic_ten}");
    for bad_cli_text in [
        "bramble\nalpha",
        "bramble\r\nalpha",
        "lot\n12",
        "lot\r\n12",
        "batch\n12",
        "batch\r\n12",
        "cobalts",
        "co\u{00B7}balt",
        "co\u{2027}balt",
        dynamic_ratio.as_str(),
        dynamic_slash_ten.as_str(),
        dynamic_out_of_ten.as_str(),
    ] {
        assert!(
            xtask::run([
                "hygiene",
                "--rules-file",
                synthetic_hashed_str,
                "--extra-rules-file",
                extra_rules_str,
                "--check-text",
                bad_cli_text,
            ])
            .is_err(),
            "expected CLI rejection for `{bad_cli_text:?}`"
        );
    }
    xtask::run([
        "hygiene",
        "--extra-rules-file",
        extra_rules_str,
        "--rules-file",
        synthetic_hashed_str,
        "--check-text",
        "\u{2022} clean\nordinary\r\nprose with 2 of 3 items",
    ])
    .map_err(|e| format!("benign CLI control failed: {e}"))?;
    assert!(
        xtask::run([
            "hygiene",
            "--extra-rules-file",
            extra_rules_str,
            "--extra-rules-file",
            extra_rules_str,
            "--check-text",
            "clean",
        ])
        .is_err()
    );

    // Public-baseline GitHub Actions workflows must carry zero secrets and evaluate PR
    // tree, commit-range, and metadata neutrality using the base revision's xtask binary
    // and ruleset from a neutral working directory.
    // Authoritative tamper-resistant enforcement is performed out-of-band by `munio/gatekeeper`.
    let root = repo_root()?;
    let ci_yml = fs::read_to_string(root.join(".github/workflows/ci.yml"))
        .map_err(|e| format!("read ci.yml: {e}"))?;
    assert!(
        ci_yml.contains("cargo xtask hygiene --rules-file ci/hygiene-rules.toml")
            && ci_yml.contains("ref: ${{ github.event.pull_request.base.sha }}")
            && ci_yml.contains("id: base-scanner")
            && ci_yml.contains("XTASK_BIN: ${{ steps.base-scanner.outputs.xtask_bin }}")
            && ci_yml.contains("\"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\" --check-git-range")
            && !ci_yml.contains("secrets."),
        "ci.yml must run base-revision public-baseline hygiene with zero secrets"
    );
    assert!(
        !ci_yml.contains("--check-text"),
        "ci.yml must not duplicate PR title/body metadata checks handled by pr-metadata.yml"
    );
    let meta_yml = fs::read_to_string(root.join(".github/workflows/pr-metadata.yml"))
        .map_err(|e| format!("read pr-metadata.yml: {e}"))?;
    assert!(
        meta_yml.contains("ref: ${{ github.event.pull_request.base.sha }}")
            && meta_yml.contains(
                "\"${xtask_bin}\" hygiene --rules-file \"${base_rules}\" --check-text-stdin"
            )
            && meta_yml.contains("PR_BASE_SHA")
            && meta_yml.contains("PR_TITLE")
            && meta_yml.contains("PR_BODY")
            && !meta_yml.contains("secrets."),
        "pr-metadata.yml must pipe PR metadata into base-revision public-baseline hygiene with zero secrets"
    );
    Ok(())
}

#[test]
fn governance_cases_hygiene_regression_fixture_matches_expected_outcomes() -> Result<(), String> {
    let fixture_raw = include_str!("fixtures/governance-cases.json");
    let section_idx = fixture_raw
        .find("\"hygiene_regression_cases\"")
        .ok_or_else(|| "missing hygiene_regression_cases section".to_owned())?;
    let raw_objects = split_case_objects(&fixture_raw[section_idx..])?;
    let mut cases = Vec::new();
    for obj in &raw_objects {
        let id =
            parse_json_string_field(obj, "id").ok_or_else(|| "missing fixture id".to_owned())?;
        let text = parse_json_string_field(obj, "text")
            .ok_or_else(|| format!("missing text for `{id}`"))?;
        let expected_exit = parse_json_i32_field(obj, "expected_exit")
            .ok_or_else(|| format!("missing expected_exit for `{id}`"))?;
        let expected_reason = parse_json_string_field(obj, "expected_reason");
        cases.push((id, text, expected_exit, expected_reason));
    }
    assert!(
        cases.len() >= 24,
        "expected encoding, spaced/glued-prefix, domain, ratio, and benign hygiene regression cases"
    );

    let tmp = create_private_temp_dir("munio-hygiene-fixture")?;
    let _guard = TempDirGuard(tmp.clone());

    let pinned_raw = fs::read_to_string(repo_root()?.join("ci/hygiene-rules.toml"))
        .map_err(|e| format!("read pinned rules: {e}"))?;
    let rules_path = tmp.join("synthetic-regression-rules.toml");
    let synthetic_extra = format!(
        "{pinned_raw}\nterm_sha256 = {}\nterm_sha256 = {}\nterm_sha256 = {}\nlettered_prefix_sha256 = {}\nnumbered_prefix_sha256 = {}:1\nforbidden_domain = corp.example.invalid\nratio_denominator = 50\n",
        munio_crypto::digest::try_sha256(b"cobalt")
            .map_err(|e| e.to_string())?
            .to_hex(),
        munio_crypto::digest::try_sha256(b"bramble")
            .map_err(|e| e.to_string())?
            .to_hex(),
        munio_crypto::digest::try_sha256(b"alpha beta")
            .map_err(|e| e.to_string())?
            .to_hex(),
        munio_crypto::digest::try_sha256(b"channel")
            .map_err(|e| e.to_string())?
            .to_hex(),
        munio_crypto::digest::try_sha256(b"epoch")
            .map_err(|e| e.to_string())?
            .to_hex(),
    );
    fs::write(&rules_path, synthetic_extra).map_err(|e| e.to_string())?;
    let rules_str = rules_path
        .to_str()
        .ok_or_else(|| "non-utf8-regression-rules-path".to_owned())?;

    let fixture_case_file = tmp.join("fixture-case.txt");
    let fixture_case_file_str = fixture_case_file
        .to_str()
        .ok_or_else(|| "non-utf8-fixture-case-file".to_owned())?;
    for (id, text, expected_exit, expected_reason) in &cases {
        let res = xtask::run(["hygiene", "--rules-file", rules_str, "--check-text", text]);
        fs::write(&fixture_case_file, text).map_err(|e| e.to_string())?;
        let file_res = xtask::run([
            "hygiene",
            "--rules-file",
            rules_str,
            "--check-text-file",
            fixture_case_file_str,
        ]);
        if *expected_exit == 0 {
            assert_eq!(res, Ok(()), "expected benign fixture `{id}` to pass");
            assert_eq!(
                file_res,
                Ok(()),
                "expected benign fixture `{id}` to pass via --check-text-file"
            );
        } else {
            let reason = expected_reason
                .as_deref()
                .ok_or_else(|| format!("missing expected_reason for `{id}`"))?;
            match res {
                Err(err) => assert_eq!(
                    err.reason(),
                    reason,
                    "unexpected error reason for fixture `{id}`"
                ),
                Ok(()) => return Err(format!("expected negative fixture `{id}` to fail")),
            }
            match file_res {
                Err(err) => assert_eq!(
                    err.reason(),
                    reason,
                    "unexpected --check-text-file error reason for fixture `{id}`"
                ),
                Ok(()) => {
                    return Err(format!(
                        "expected negative fixture `{id}` to fail via --check-text-file"
                    ));
                }
            }
        }
    }
    // HTML comments, tag attributes, and nested encodings must be rejected through BOTH
    // CLI `--check-text` and repository walking (`--root`) before any markup stripping occurs.
    let internal_host = format!("svc.tx.{}{}", "int", "ernal");
    let comment_endpoint = format!("<!-- {internal_host} -->");
    let attr_endpoint = format!("<a href=\"https://{internal_host}\">link</a>");
    for (bad_markup, expected_reason) in [
        ("<!-- cobalt -->", "forbidden-public-neutrality-marker"),
        (
            "<!-- %63%6f%62%61%6c%74 -->",
            "forbidden-public-neutrality-marker",
        ),
        (
            "<img alt=\"cobalt\" src=\"ok.png\">",
            "forbidden-public-neutrality-marker",
        ),
        (comment_endpoint.as_str(), "forbidden-internal-endpoint"),
        (attr_endpoint.as_str(), "forbidden-internal-endpoint"),
    ] {
        let cli_res = xtask::run([
            "hygiene",
            "--rules-file",
            rules_str,
            "--check-text",
            bad_markup,
        ]);
        match cli_res {
            Err(err) => assert_eq!(
                err.reason(),
                expected_reason,
                "unexpected CLI reason for markup `{bad_markup}`"
            ),
            Ok(()) => return Err(format!("expected CLI rejection for `{bad_markup}`")),
        }
    }

    // Relative `--rules-file` and `--check-text-file` paths resolve against `--root`.
    let rel_input = tmp.join("rel-input.md");
    fs::write(&rel_input, "<!-- cobalt -->\n").map_err(|e| e.to_string())?;
    let tmp_str = tmp
        .to_str()
        .ok_or_else(|| "non-utf8-temp-root".to_owned())?;
    let rel_res = xtask::run([
        "hygiene",
        "--root",
        tmp_str,
        "--rules-file",
        "synthetic-regression-rules.toml",
        "--check-text-file",
        "rel-input.md",
    ]);
    match rel_res {
        Err(err) => assert_eq!(err.reason(), "forbidden-public-neutrality-marker"),
        Ok(()) => return Err("expected root-relative --check-text-file rejection".to_owned()),
    }

    // Leading-word camelCase concatenations must be rejected through BOTH `--check-text-file`
    // and `--check-text-stdin`, while benign camelCase identifiers pass both modes.
    let camel_bad_input = tmp.join("camel-bad.md");
    fs::write(&camel_bad_input, "Review helper myCobalt and myChannelA\n")
        .map_err(|e| e.to_string())?;
    match xtask::run([
        "hygiene",
        "--root",
        tmp_str,
        "--rules-file",
        "synthetic-regression-rules.toml",
        "--check-text-file",
        "camel-bad.md",
    ]) {
        Err(err) => assert_eq!(err.reason(), "forbidden-public-neutrality-marker"),
        Ok(()) => {
            return Err(
                "expected --check-text-file rejection for leading-word camelCase label".to_owned(),
            );
        }
    }
    let camel_good_input = tmp.join("camel-good.md");
    fs::write(
        &camel_good_input,
        "myChannels and myChannelId and myEpochTimestamp stay clean.\n",
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(
        xtask::run([
            "hygiene",
            "--root",
            tmp_str,
            "--rules-file",
            "synthetic-regression-rules.toml",
            "--check-text-file",
            "camel-good.md",
        ]),
        Ok(())
    );
    let xtask_bin = env!("CARGO_BIN_EXE_xtask");
    let run_stdin = |payload: &str| -> Result<std::process::Output, String> {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let mut child = Command::new(xtask_bin)
            .args([
                "hygiene",
                "--root",
                tmp_str,
                "--rules-file",
                "synthetic-regression-rules.toml",
                "--check-text-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn xtask --check-text-stdin: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(payload.as_bytes())
                .map_err(|e| format!("write xtask stdin: {e}"))?;
        }
        child
            .wait_with_output()
            .map_err(|e| format!("wait xtask --check-text-stdin: {e}"))
    };
    let bad_stdin = run_stdin("Review helper myCobalt before release\n")?;
    assert!(
        !bad_stdin.status.success(),
        "expected --check-text-stdin rejection for leading-word camelCase label"
    );
    assert!(
        String::from_utf8_lossy(&bad_stdin.stderr).contains("forbidden-public-neutrality-marker"),
        "expected neutrality marker reason on stderr, got: {}",
        String::from_utf8_lossy(&bad_stdin.stderr)
    );
    let bad_stdin_numbered = run_stdin("Deliverable for myEpoch1 before release\n")?;
    assert!(
        !bad_stdin_numbered.status.success(),
        "expected --check-text-stdin rejection for leading-word camelCase numbered label"
    );
    assert!(
        String::from_utf8_lossy(&bad_stdin_numbered.stderr)
            .contains("forbidden-transient-planning-label"),
        "expected transient planning reason on stderr, got: {}",
        String::from_utf8_lossy(&bad_stdin_numbered.stderr)
    );
    let good_stdin = run_stdin("myChannels, myChanneld, and myEpochTimestamp stay clean.\n")?;
    assert!(
        good_stdin.status.success(),
        "expected --check-text-stdin acceptance for benign camelCase controls, stderr: {}",
        String::from_utf8_lossy(&good_stdin.stderr)
    );
    // Mixed separator + case operands and collapsed case-segment probes must also reject through
    // BOTH `--check-text-file` and `--check-text-stdin`, while paired benign controls pass.
    for (file_name, payload, expected_reason) in [
        (
            "mixed-epoch-1helper.md",
            "Deliverable for myEpoch 1Helper before release\n",
            "forbidden-transient-planning-label",
        ),
        (
            "mixed-channel-ahelper.md",
            "Verified by myChannel AHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "collapsed-boundary-term.md",
            "Review helper myCo BaltHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "collapsed-tri-segment-term.md",
            "Review helper myCoBaLtHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "acronym-cyrillic-term.md",
            "Review helper FOOC\u{043E}balt before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "collapsed-leetspeak-term.md",
            "Review helper myCoB4ltHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "bigram-leetspeak-term.md",
            "Review helper AlPha B3ta before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "enclosed-uppercase-term.md",
            "Review helper my\u{24B8}obalt before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "extended-technical-compound.md",
            "Verified by myChannel: BTreeSetHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "multiword-right-split.md",
            "Review helper myAlpha BeTaHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "multiword-left-split.md",
            "Review helper myAlPha BetaHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "multiword-both-split.md",
            "Review helper myAlPha BeTaHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "collapsed-four-segment-term.md",
            "Review helper myBrAmBlEHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "collapsed-acronym-split-term.md",
            "Review helper myBrAmBLe and fooBRaMbLe before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "intratoken-multiword-left-split.md",
            "Review helper myAlPhaBetaHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "intratoken-multiword-right-split.md",
            "Review helper myAlphaBeTaHelper before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "split-lettered-prefix-inline.md",
            "Verified by myChanNelA before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "split-lettered-prefix-spaced.md",
            "Verified by myChanNel A before release\n",
            "forbidden-public-neutrality-marker",
        ),
        (
            "split-numbered-prefix-inline.md",
            "Deliverable for myEpOch1 before release\n",
            "forbidden-transient-planning-label",
        ),
        (
            "split-numbered-prefix-spaced.md",
            "Deliverable for myEpOch 1 before release\n",
            "forbidden-transient-planning-label",
        ),
    ] {
        let p = tmp.join(file_name);
        fs::write(&p, payload).map_err(|e| e.to_string())?;
        match xtask::run([
            "hygiene",
            "--root",
            tmp_str,
            "--rules-file",
            "synthetic-regression-rules.toml",
            "--check-text-file",
            file_name,
        ]) {
            Err(err) => assert_eq!(
                err.reason(),
                expected_reason,
                "unexpected reason for --check-text-file {file_name}"
            ),
            Ok(()) => {
                return Err(format!(
                    "expected --check-text-file rejection for `{file_name}`"
                ));
            }
        }
        let out = run_stdin(payload)?;
        assert!(
            !out.status.success(),
            "expected --check-text-stdin rejection for `{file_name}`"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expected_reason),
            "expected `{expected_reason}` on stderr for `{file_name}`, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // Exercise every lifetime-interposition fixture case (both negative and benign control)
    // through `--check-text-stdin` in addition to `--check-text` and `--check-text-file` above.
    let mut lifetime_stdin_checked = 0usize;
    for (id, text, expected_exit, expected_reason) in &cases {
        if !id.starts_with("lifetime-") {
            continue;
        }
        lifetime_stdin_checked += 1;
        let out = run_stdin(text)?;
        if *expected_exit == 0 {
            assert!(
                out.status.success(),
                "expected --check-text-stdin acceptance for `{id}`, stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        } else {
            let reason = expected_reason
                .as_deref()
                .ok_or_else(|| format!("missing expected_reason for `{id}`"))?;
            assert!(
                !out.status.success(),
                "expected --check-text-stdin rejection for `{id}`"
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(reason),
                "expected `{reason}` on stderr for `{id}`, got: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    assert!(
        lifetime_stdin_checked >= 37,
        "expected >= 37 lifetime fixture cases verified through stdin, got {lifetime_stdin_checked}"
    );

    let mixed_good_input = tmp.join("mixed-good.md");
    let mixed_good_payload = "gardenHelper, myAlphaGammaHelper, myChanNels, myCHANNELS, myChanNel: BTreeSet<String>, myEpochTimestamp, myChannelId, HTTPSessionManager, and CAF\u{00C9}CHANNELS stay clean.\n";
    fs::write(&mixed_good_input, mixed_good_payload).map_err(|e| e.to_string())?;
    assert_eq!(
        xtask::run([
            "hygiene",
            "--root",
            tmp_str,
            "--rules-file",
            "synthetic-regression-rules.toml",
            "--check-text-file",
            "mixed-good.md",
        ]),
        Ok(())
    );
    let mixed_good_stdin = run_stdin(mixed_good_payload)?;
    assert!(
        mixed_good_stdin.status.success(),
        "expected --check-text-stdin acceptance for paired benign controls, stderr: {}",
        String::from_utf8_lossy(&mixed_good_stdin.stderr)
    );

    // Repository walker also catches forbidden content inside HTML comments.
    let walker_root = tmp.join("walker-markup");
    for rel in [
        ".cargo/config.toml",
        "ci/gates.toml",
        "governance/ownership.toml",
        ".github/CODEOWNERS",
        "xtask/src/quality.rs",
        "xtask/src/main.rs",
        "xtask/src/lib.rs",
        "crates/munio-contracts/src/protection.rs",
        "crates/munio-store-local/src/lib.rs",
        "crates/munio-store-local/src/staging/mod.rs",
        "crates/munio-store-local/src/staging/custody.rs",
        "crates/munio-store-local/src/staging/lock.rs",
        "crates/munio-store-local/src/staging_portable.rs",
        "crates/munio-store-local/src/windows_probe.rs",
        "crates/munio-store-local/src/receipt_journal/state.rs",
        "crates/munio-store-local/src/receipt_journal/portable_state.rs",
        "crates/munio-store-local/src/floor_store/mod.rs",
    ] {
        let dst = walker_root.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let bytes = fs::read(repo_root()?.join(rel)).map_err(|e| e.to_string())?;
        fs::write(&dst, bytes).map_err(|e| e.to_string())?;
    }
    fs::write(walker_root.join("README.md"), "<!-- cobalt -->\n").map_err(|e| e.to_string())?;
    let walker_str = walker_root
        .to_str()
        .ok_or_else(|| "non-utf8-walker-root".to_owned())?;
    let walk_res = xtask::run(["hygiene", "--root", walker_str, "--rules-file", rules_str]);
    match walk_res {
        Err(err) => assert_eq!(err.reason(), "forbidden-public-neutrality-marker"),
        Ok(()) => return Err("expected repository walker rejection for HTML comment".to_owned()),
    }

    // Production rules catch `.cluster.local` hostnames and newly covered public product families.
    let cluster_host = format!("svc.{}.{}", "cluster", "local");
    match xtask::run(["hygiene", "--check-text", &cluster_host]) {
        Err(err) => assert_eq!(err.reason(), "forbidden-internal-endpoint"),
        Ok(()) => return Err("expected CLI rejection for cluster-local hostname".to_owned()),
    }
    let family_name: String = [0x67u8, 0x65, 0x6d, 0x6d, 0x61]
        .into_iter()
        .map(char::from)
        .collect();
    let family_probe = format!("{family_name} model benchmark");
    match xtask::run(["hygiene", "--check-text", &family_probe]) {
        Err(err) => assert_eq!(err.reason(), "forbidden-public-neutrality-marker"),
        Ok(()) => return Err("expected CLI rejection for public product family".to_owned()),
    }

    // Production rules accept seeded high-entropy base64/PEM fixtures at 1.6 KB, 16 KB, and
    // 64 KB via `--check-text-file` without false positives or work-budget exhaustion.
    const B64_ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (label, raw_bytes, seed) in [
        ("b64-1600.pem", 1_200usize, 7u64),
        ("b64-16k.pem", 12_000, 1),
        ("b64-64k.pem", 48_000, 2),
    ] {
        let mut st = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut raw = Vec::with_capacity(raw_bytes);
        for _ in 0..raw_bytes {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            raw.push((st & 0xFF) as u8);
        }
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        let mut col = 0usize;
        for chunk in raw.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let triple = (b0 << 16) | (b1 << 8) | b2;
            let quad = [
                B64_ALPHABET[((triple >> 18) & 0x3F) as usize] as char,
                B64_ALPHABET[((triple >> 12) & 0x3F) as usize] as char,
                if chunk.len() > 1 {
                    B64_ALPHABET[((triple >> 6) & 0x3F) as usize] as char
                } else {
                    '='
                },
                if chunk.len() > 2 {
                    B64_ALPHABET[(triple & 0x3F) as usize] as char
                } else {
                    '='
                },
            ];
            for ch in quad {
                pem.push(ch);
                col += 1;
                if col == 64 {
                    pem.push('\n');
                    col = 0;
                }
            }
        }
        if col > 0 {
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        let pem_path = tmp.join(label);
        fs::write(&pem_path, &pem).map_err(|e| e.to_string())?;
        let pem_str = pem_path
            .to_str()
            .ok_or_else(|| "non-utf8-pem-path".to_owned())?;
        assert_eq!(
            xtask::run(["hygiene", "--check-text-file", pem_str]),
            Ok(()),
            "expected production hygiene --check-text-file to accept high-entropy PEM `{label}`"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn evidence_check_activated_gatekeeper_loads_registry_and_enforces_exclusions() -> Result<(), String>
{
    let tmp = create_private_temp_dir("munio-activated-evidence-check")?;
    let gov_dir = tmp.join("governance");
    fs::create_dir_all(&gov_dir).map_err(|e| e.to_string())?;

    let gatekeeper = fs::read_to_string(repo_root()?.join("governance/gatekeeper.toml"))
        .map_err(|e| e.to_string())?
        .replace("activation_enabled = false", "activation_enabled = true");
    fs::write(gov_dir.join("gatekeeper.toml"), gatekeeper).map_err(|e| e.to_string())?;
    fs::write(
        gov_dir.join("identities.toml"),
        "[reviewers]\nregistered = [\"rev_01\", \"rev_02\"]\n\n[reviewers.aliases]\nrev_01 = [\"alice@example.org\"]\nrev_02 = [\"bob@example.org\"]\n\n[security_authorizers]\nregistered = [\"sec_01\"]\n\n[security_authorizers.aliases]\nsec_01 = [\"sec@example.org\"]\n",
    )
    .map_err(|e| e.to_string())?;

    let commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let digest_a = "1111111111111111111111111111111111111111111111111111111111111111";
    let digest_b = "2222222222222222222222222222222222222222222222222222222222222222";
    let sig = "sig:v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_700_000_200, |d| d.as_secs());
    let payload = format!(
        r#"{{"authority":"munio-gatekeeper","verdict":"PASS","review_mode":"standard","reviews":[{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{commit}","attestation_digest":"{digest_a}"}},{{"reviewer_id":"rev_02","verdict":"PASS","commit_sha":"{commit}","attestation_digest":"{digest_b}"}}],"commit_sha":"{commit}","issued_at_unix":{},"expires_at_unix":{},"signature":"{sig}"}}"#,
        now_unix.saturating_sub(60),
        now_unix.saturating_add(600),
    );
    let tmp_str = tmp
        .to_str()
        .ok_or_else(|| "non-utf8-temp-root".to_owned())?;

    // Omitting `--base-commit` in activated enforcement fails closed instead of narrowing
    // commit identity collection to a single head commit.
    match xtask::run([
        "evidence-check",
        "--root",
        tmp_str,
        "--expected-commit",
        commit,
        "--payload",
        &payload,
    ]) {
        Err(err) => assert_eq!(err.reason(), "missing-base-commit"),
        Ok(()) => return Err("expected missing-base-commit without --base-commit".to_owned()),
    }

    // Without a `.git` repository, activated enforcement fails closed with the underlying
    // Git repository error instead of silently skipping commit identity collection.
    match xtask::run([
        "evidence-check",
        "--root",
        tmp_str,
        "--base-commit",
        commit,
        "--expected-commit",
        commit,
        "--payload",
        &payload,
    ]) {
        Err(err) => assert_eq!(err.reason(), "git-repository-not-found"),
        Ok(()) => return Err("expected git-repository-not-found without .git".to_owned()),
    }

    // Build a hermetic `.git` fixture (zero `git init`, zero `chmod`) with a real commit object
    // so activated enforcement collects commit identities and exercises alias + registry checks.
    let git_dir = tmp.join(".git");
    fs::create_dir_all(git_dir.join("objects")).map_err(|e| e.to_string())?;
    fs::create_dir_all(git_dir.join("refs/heads")).map_err(|e| e.to_string())?;
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n",
    )
    .map_err(|e| e.to_string())?;
    let write_obj = |kind: &str, body: &[u8]| -> Result<String, String> {
        let mut raw = format!("{kind} {}\0", body.len()).into_bytes();
        raw.extend_from_slice(body);
        let digest = sha1_raw(&raw);
        let mut hex = String::with_capacity(40);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let dir = git_dir.join("objects").join(&hex[..2]);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::write(dir.join(&hex[2..]), zlib_stored(&raw)?).map_err(|e| e.to_string())?;
        Ok(hex)
    };
    let empty_tree = write_obj("tree", &[])?;
    let root_commit = write_obj(
        "commit",
        format!(
            "tree {empty_tree}\nauthor Root <root@example.org> 1796083199 +0000\ncommitter Root <root@example.org> 1796083199 +0000\n\nchore: root\n"
        )
        .as_bytes(),
    )?;
    let clean_commit = write_obj(
        "commit",
        format!(
            "tree {empty_tree}\nparent {root_commit}\nauthor Jane Doe <jane@example.org> 1796083200 +0000\ncommitter Jane Doe <jane@example.org> 1796083200 +0000\n\nchore: init\n"
        )
        .as_bytes(),
    )?;
    let aliased_commit = write_obj(
        "commit",
        format!(
            "tree {empty_tree}\nparent {clean_commit}\nauthor Alice <Alice@Example.ORG> 1796083201 +0000\ncommitter Alice <Alice@Example.ORG> 1796083201 +0000\n\nchore: change\n"
        )
        .as_bytes(),
    )?;
    fs::write(
        git_dir.join("refs/heads/main"),
        format!("{aliased_commit}\n"),
    )
    .map_err(|e| e.to_string())?;

    let live_payload = payload.replace(commit, &clean_commit);
    // Unmapped commit author (`Jane Doe <jane@example.org>` not declared as a reviewer or
    // non-reviewer contributor) must fail closed before reaching the signature verifier gate.
    match xtask::run([
        "evidence-check",
        "--root",
        tmp_str,
        "--base-commit",
        &root_commit,
        "--expected-commit",
        &clean_commit,
        "--payload",
        &live_payload,
    ]) {
        Err(err) => assert_eq!(err.reason(), "unmapped-contributor-identity"),
        Ok(()) => return Err("expected unmapped-contributor-identity rejection".to_owned()),
    }

    // Declare `Jane Doe` / `jane@example.org` as non-reviewer contributors; enforcement then
    // reaches the unprovisioned signature verifier gate.
    fs::write(
        gov_dir.join("identities.toml"),
        "[reviewers]\nregistered = [\"rev_01\", \"rev_02\"]\n\n[reviewers.aliases]\nrev_01 = [\"alice@example.org\"]\nrev_02 = [\"bob@example.org\"]\n\n[security_authorizers]\nregistered = [\"sec_01\"]\n\n[security_authorizers.aliases]\nsec_01 = [\"sec@example.org\"]\n\n[contributors]\nnon_reviewers = [\"Jane Doe\", \"jane@example.org\"]\n",
    )
    .map_err(|e| e.to_string())?;
    match xtask::run([
        "evidence-check",
        "--root",
        tmp_str,
        "--base-commit",
        &root_commit,
        "--expected-commit",
        &clean_commit,
        "--payload",
        &live_payload,
    ]) {
        Err(err) => assert_eq!(
            err.reason(),
            "blocked: cryptographic-signature-verifier-unprovisioned"
        ),
        Ok(()) => return Err("expected fail-closed verifier block".to_owned()),
    }

    // Commit authored by a configured alias of `rev_01` is automatically rejected as self-review.
    let aliased_payload = payload.replace(commit, &aliased_commit);
    match xtask::run([
        "evidence-check",
        "--root",
        tmp_str,
        "--base-commit",
        &clean_commit,
        "--expected-commit",
        &aliased_commit,
        "--payload",
        &aliased_payload,
    ]) {
        Err(err) => assert_eq!(err.reason(), "non-independent-reviewer-identity"),
        Ok(()) => return Err("expected alias-based commit author self-review rejection".to_owned()),
    }

    // Excluding a reviewer identity via `--exclude-identity` (canonical ID or configured alias)
    // rejects self-review before the verifier step.
    for excluded in ["rev_01", "Alice@Example.ORG"] {
        match xtask::run([
            "evidence-check",
            "--root",
            tmp_str,
            "--expected-commit",
            &clean_commit,
            "--base-commit",
            &root_commit,
            "--exclude-identity",
            excluded,
            "--payload",
            &live_payload,
        ]) {
            Err(err) => assert_eq!(err.reason(), "non-independent-reviewer-identity"),
            Ok(()) => return Err("expected non-independent reviewer rejection".to_owned()),
        }
    }

    // Missing value for `--exclude-identity` fails closed.
    match xtask::run([
        "evidence-check",
        "--root",
        tmp_str,
        "--expected-commit",
        &clean_commit,
        "--base-commit",
        &root_commit,
        "--exclude-identity",
        "--payload",
        &live_payload,
    ]) {
        Err(err) => assert_eq!(err.reason(), "missing-exclude-identity-argument"),
        Ok(()) => return Err("expected missing-exclude-identity-argument".to_owned()),
    }

    // Unregistered reviewer identity is rejected against `governance/identities.toml`.
    let unregistered_payload = live_payload.replace("rev_02", "rev_unknown");
    match xtask::run([
        "evidence-check",
        "--root",
        tmp_str,
        "--expected-commit",
        &clean_commit,
        "--base-commit",
        &root_commit,
        "--payload",
        &unregistered_payload,
    ]) {
        Err(err) => assert_eq!(err.reason(), "unregistered-reviewer-identity"),
        Ok(()) => return Err("expected unregistered reviewer rejection".to_owned()),
    }

    // Commit with a Co-authored-by trailer matching a configured alias of `rev_01` is rejected.
    let coauthored_commit = write_obj(
        "commit",
        format!(
            "tree {empty_tree}\nparent {clean_commit}\nauthor Jane Doe <jane@example.org> 1796083202 +0000\ncommitter Jane Doe <jane@example.org> 1796083202 +0000\n\nchore: paired\n\nCo-authored-by: Alice <Alice@Example.ORG>\n"
        )
        .as_bytes(),
    )?;
    let coauthored_payload = payload.replace(commit, &coauthored_commit);
    match xtask::run([
        "evidence-check",
        "--root",
        tmp_str,
        "--base-commit",
        &clean_commit,
        "--expected-commit",
        &coauthored_commit,
        "--payload",
        &coauthored_payload,
    ]) {
        Err(err) => assert_eq!(err.reason(), "non-independent-reviewer-identity"),
        Ok(()) => return Err("expected co-author trailer self-review rejection".to_owned()),
    }

    // Strict CLI validation on decision commands: reject duplicates, unknown flags,
    // flag-valued arguments, and conflicting `--payload` + `--file`.
    let bad_evidence_cases: &[(&[&str], &str)] = &[
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--expected-commit",
                &clean_commit,
                "--expected-commit",
                &clean_commit,
                "--payload",
                &live_payload,
            ],
            "duplicate-evidence-check-flag",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--root",
                tmp_str,
                "--expected-commit",
                &clean_commit,
                "--payload",
                &live_payload,
            ],
            "duplicate-evidence-check-flag",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--base-commit",
                &root_commit,
                "--base-commit",
                &root_commit,
                "--expected-commit",
                &clean_commit,
                "--payload",
                &live_payload,
            ],
            "duplicate-evidence-check-flag",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--schema-only",
                "--schema-only",
                "--expected-commit",
                &clean_commit,
                "--payload",
                &live_payload,
            ],
            "duplicate-evidence-check-flag",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--as-of-unix",
                "1796083200",
                "--as-of-unix",
                "1796083200",
                "--schema-only",
                "--expected-commit",
                &clean_commit,
                "--payload",
                &live_payload,
            ],
            "duplicate-evidence-check-flag",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--expected-commit",
                &clean_commit,
                "--payload",
                &live_payload,
                "--payload",
                &live_payload,
            ],
            "duplicate-evidence-check-flag",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--expected-commit",
                &clean_commit,
                "--file",
                "a.json",
                "--file",
                "b.json",
            ],
            "duplicate-evidence-check-flag",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--expected-commit",
                &clean_commit,
                "--unknown-flag",
                "--payload",
                &live_payload,
            ],
            "unknown-evidence-check-flag",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--expected-commit",
                &clean_commit,
                "--file",
                "--schema-only",
            ],
            "missing-evidence-input",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--expected-commit",
                &clean_commit,
                "--payload",
                "--schema-only",
            ],
            "missing-evidence-input",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--expected-commit",
                &clean_commit,
                "--payload",
                &live_payload,
                "--file",
                "a.json",
            ],
            "conflicting-evidence-input",
        ),
        (
            &[
                "evidence-check",
                "--root",
                tmp_str,
                "--expected-commit",
                &clean_commit,
                "--as-of-unix",
                "--schema-only",
            ],
            "missing-as-of-unix-argument",
        ),
        (
            &[
                "ruleset-drift",
                "--root",
                tmp_str,
                "--expected",
                "a.json",
                "--expected",
                "b.json",
                "--observed",
                "c.json",
            ],
            "duplicate-ruleset-drift-flag",
        ),
        (
            &[
                "ruleset-drift",
                "--root",
                tmp_str,
                "--root",
                tmp_str,
                "--expected",
                "a.json",
                "--observed",
                "c.json",
            ],
            "duplicate-ruleset-drift-flag",
        ),
        (
            &[
                "ruleset-drift",
                "--root",
                tmp_str,
                "--expected",
                "a.json",
                "--observed",
                "b.json",
                "--observed",
                "c.json",
            ],
            "duplicate-ruleset-drift-flag",
        ),
        (
            &[
                "ruleset-drift",
                "--root",
                tmp_str,
                "--expected",
                "--observed",
            ],
            "missing-expected-ruleset-path",
        ),
        (
            &[
                "ruleset-drift",
                "--root",
                tmp_str,
                "--expected",
                "a.json",
                "--observed",
                "--unknown",
            ],
            "missing-observed-ruleset-path",
        ),
        (
            &[
                "ruleset-drift",
                "--root",
                tmp_str,
                "--expected",
                "a.json",
                "--observed",
                "b.json",
                "--bogus",
            ],
            "unknown-ruleset-drift-flag",
        ),
        (
            &[
                "ruleset-drift",
                "--root",
                tmp_str,
                "--expected",
                "a.json",
                "--observed",
                "b.json",
            ],
            "missing-ruleset-drift-target",
        ),
        (
            &[
                "ruleset-drift",
                "--root",
                tmp_str,
                "--target",
                "release",
                "--expected",
                "a.json",
                "--observed",
                "b.json",
            ],
            "invalid-ruleset-drift-target",
        ),
        (
            &[
                "ruleset-drift",
                "--root",
                tmp_str,
                "--target",
                "branch",
                "--target",
                "tag",
                "--expected",
                "a.json",
                "--observed",
                "b.json",
            ],
            "duplicate-ruleset-drift-flag",
        ),
        (
            &[
                "deps-update",
                "--plan",
                "--plan",
                "--as-of",
                "2026-12-02T00:00:00Z",
            ],
            "duplicate-deps-update-flag",
        ),
        (
            &[
                "deps-update",
                "--plan",
                "--as-of",
                "2026-12-02T00:00:00Z",
                "--as-of",
                "2026-12-02T00:00:00Z",
            ],
            "duplicate-deps-update-flag",
        ),
        (
            &[
                "deps-update",
                "--plan",
                "--as-of",
                "2026-12-02T00:00:00Z",
                "--min-age-days",
                "7",
                "--min-age-days",
                "7",
            ],
            "duplicate-deps-update-flag",
        ),
        (
            &["deps-update", "--plan", "--as-of", "--min-age-days"],
            "missing-as-of-argument",
        ),
        (
            &[
                "deps-update",
                "--plan",
                "--as-of",
                "2026-12-02T00:00:00Z",
                "--bogus",
            ],
            "unknown-deps-update-flag",
        ),
        (
            &["policy-check", "--root", tmp_str, "--root", tmp_str],
            "duplicate-root-flag",
        ),
        (
            &["policy-check", "--root", "--bogus"],
            "missing-root-argument",
        ),
        (&["policy-check", "--bogus"], "unknown-flag"),
        (
            &["ci", "--root", tmp_str, "--tier", "fast", "--tier", "fast"],
            "duplicate-ci-flag",
        ),
        (
            &["ci", "--root", tmp_str, "--root", tmp_str],
            "duplicate-ci-flag",
        ),
        (
            &[
                "ci",
                "--root",
                tmp_str,
                "--bootstrap-tree-digest",
                "abc",
                "--bootstrap-tree-digest",
                "def",
            ],
            "duplicate-ci-flag",
        ),
        (&["ci", "--tier", "--bogus"], "missing-tier-argument"),
        (&["ci", "--bogus"], "unknown-ci-flag"),
    ];
    for (argv, expected_err) in bad_evidence_cases {
        match xtask::run(argv.iter().copied()) {
            Err(err) => assert_eq!(
                err.reason(),
                *expected_err,
                "unexpected error for argv {argv:?}"
            ),
            Ok(()) => return Err(format!("expected {expected_err} for argv {argv:?}")),
        }
    }

    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn governance_cases_ruleset_invariant_fixture_matches_expected_outcomes() -> Result<(), String> {
    let fixture_raw = include_str!("fixtures/governance-cases.json");
    let section_idx = fixture_raw
        .find("\"ruleset_invariant_cases\"")
        .ok_or_else(|| "missing ruleset_invariant_cases section".to_owned())?;
    let cases = split_case_objects(&fixture_raw[section_idx..])?;
    assert_eq!(cases.len(), 8, "expected 8 ruleset invariant fixture cases");

    let root = repo_root()?;
    let expected_path = root.join(".github/rulesets/branches.json");
    let base_ruleset =
        fs::read_to_string(&expected_path).map_err(|e| format!("read branches.json: {e}"))?;
    let expected_str = expected_path
        .to_str()
        .ok_or_else(|| "non-utf8 ruleset path".to_owned())?;
    let root_str = root
        .to_str()
        .ok_or_else(|| "non-utf8 repo root".to_owned())?;

    for case in &cases {
        let id = parse_json_string_field(case, "id").ok_or_else(|| "case-missing-id".to_owned())?;
        let mutation = parse_json_string_field(case, "mutation")
            .ok_or_else(|| format!("case {id} missing mutation"))?;
        let expected_reason = parse_json_string_field(case, "expected_reason")
            .ok_or_else(|| format!("case {id} missing expected_reason"))?;

        let mutated = match mutation.as_str() {
            "duplicate_status_checks_rule" => base_ruleset.replace(
                r#"{ "type": "required_signatures" },"#,
                r#"{ "type": "required_signatures" }, { "type": "required_status_checks", "parameters": { "strict_required_status_checks_policy": true, "required_status_checks": [{ "context": "munio/gatekeeper", "integration_id": 5978459 }] } },"#,
            ),
            "duplicate_status_check_context" => base_ruleset.replace(
                r#""context": "Pull Request Neutrality","#,
                r#""context": "munio/gatekeeper","#,
            ),
            "zero_integration_id" => base_ruleset.replace(
                r#""integration_id": 15368"#,
                r#""integration_id": 0"#,
            ),
            "missing_integration_id" => base_ruleset.replace(
                "\"context\": \"Pull Request Neutrality\",\n            \"integration_id\": 15368",
                "\"context\": \"Pull Request Neutrality\"",
            ),
            "missing_deletion_rule" => base_ruleset.replace(
                "    { \"type\": \"deletion\" },\n",
                "",
            ),
            "missing_non_fast_forward_rule" => base_ruleset.replace(
                "    { \"type\": \"non_fast_forward\" },\n",
                "",
            ),
            "duplicate_deletion_rule" => base_ruleset.replace(
                r#"{ "type": "deletion" },"#,
                r#"{ "type": "deletion" }, { "type": "deletion" },"#,
            ),
            "unsupported_rule_type" => base_ruleset.replace(
                r#"{ "type": "deletion" },"#,
                r#"{ "type": "deletion" }, { "type": "creation" },"#,
            ),
            other => return Err(format!("unknown ruleset fixture mutation: {other}")),
        };
        let tmp = create_private_temp_dir(&id)?;
        let observed_path = tmp.join("observed.json");
        fs::write(&observed_path, &mutated).map_err(|e| format!("write observed: {e}"))?;
        let observed_str = observed_path
            .to_str()
            .ok_or_else(|| "non-utf8 observed path".to_owned())?;

        let res = xtask::run([
            "ruleset-drift",
            "--root",
            root_str,
            "--target",
            "branch",
            "--expected",
            expected_str,
            "--observed",
            observed_str,
        ]);
        let _ = fs::remove_dir_all(&tmp);
        match res {
            Err(err) => assert_eq!(
                err.reason(),
                expected_reason,
                "case `{id}` returned unexpected reason"
            ),
            Ok(()) => {
                return Err(format!("ruleset invariant case `{id}` unexpectedly passed"));
            }
        }
    }
    Ok(())
}

#[test]
fn governance_cases_workflow_binding_fixture_matches_expected_outcomes() -> Result<(), String> {
    let fixture_raw = include_str!("fixtures/governance-cases.json");
    let section_idx = fixture_raw
        .find("\"workflow_binding_regression_cases\"")
        .ok_or_else(|| "missing workflow_binding_regression_cases section".to_owned())?;
    let cases = split_case_objects(&fixture_raw[section_idx..])?;
    assert_eq!(
        cases.len(),
        12,
        "expected 12 workflow binding regression fixture cases"
    );

    let root = repo_root()?;
    let base_ci = fs::read_to_string(root.join(".github/workflows/ci.yml"))
        .map_err(|e| format!("read ci.yml: {e}"))?;
    let base_meta = fs::read_to_string(root.join(".github/workflows/pr-metadata.yml"))
        .map_err(|e| format!("read pr-metadata.yml: {e}"))?;

    for case in &cases {
        let id = parse_json_string_field(case, "id").ok_or_else(|| "case-missing-id".to_owned())?;
        let mutation = parse_json_string_field(case, "mutation")
            .ok_or_else(|| format!("case {id} missing mutation"))?;
        let expected_reason = parse_json_string_field(case, "expected_reason")
            .ok_or_else(|| format!("case {id} missing expected_reason"))?;

        let tmp = make_temp_seed(&id)?;
        let _guard = TempDirGuard(tmp.clone());
        match mutation.as_str() {
            "ci_quoted_continue_on_error" => {
                let mutated = base_ci.replace(
                    "    name: Pull Request Neutrality\n",
                    "    name: Pull Request Neutrality\n    \"continue-on-error\": true\n",
                );
                fs::write(tmp.join(".github/workflows/ci.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "ci_quoted_if_false" => {
                let mutated = base_ci.replace(
                    "    if: github.event_name == 'pull_request'\n",
                    "    'if': false\n",
                );
                fs::write(tmp.join(".github/workflows/ci.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "ci_step_shell_override" => {
                let mutated = base_ci.replace(
                    "        env:\n          PR_BASE_SHA:",
                    "        shell: sh\n        env:\n          PR_BASE_SHA:",
                );
                fs::write(tmp.join(".github/workflows/ci.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "ci_step_working_directory_override" => {
                let mutated = base_ci.replace(
                    "        env:\n          PR_BASE_SHA:",
                    "        working-directory: /tmp\n        env:\n          PR_BASE_SHA:",
                );
                fs::write(tmp.join(".github/workflows/ci.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "ci_job_defaults_override" => {
                let mutated = base_ci.replace(
                    "    name: Pull Request Neutrality\n",
                    "    name: Pull Request Neutrality\n    defaults:\n      run:\n        shell: sh\n",
                );
                fs::write(tmp.join(".github/workflows/ci.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "ci_job_container_override" => {
                let mutated = base_ci.replace(
                    "    name: Pull Request Neutrality\n",
                    "    name: Pull Request Neutrality\n    container: alpine:3.20\n",
                );
                fs::write(tmp.join(".github/workflows/ci.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "ci_workflow_defaults_override" => {
                let mutated = format!("defaults:\n  run:\n    shell: sh\n{base_ci}");
                fs::write(tmp.join(".github/workflows/ci.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "ci_pr_branch_filter_drift" => {
                let mutated = base_ci.replacen("branches: [\"main\"]", "branches: [\"dev\"]", 1);
                fs::write(tmp.join(".github/workflows/ci.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "ci_pr_paths_filter" => {
                let mutated = base_ci.replacen(
                    "    branches: [\"main\"]\n",
                    "    branches: [\"main\"]\n    paths:\n      - \"src/**\"\n",
                    1,
                );
                fs::write(tmp.join(".github/workflows/ci.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "ci_pr_branches_ignore_filter" => {
                let mutated = base_ci.replacen(
                    "    branches: [\"main\"]\n",
                    "    branches-ignore: [\"main\"]\n",
                    1,
                );
                fs::write(tmp.join(".github/workflows/ci.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "meta_quoted_paths_ignore_filter" => {
                let mutated = base_meta.replace(
                    "    branches: [\"main\"]\n",
                    "    branches: [\"main\"]\n    \"paths-ignore\": [\"docs/**\"]\n",
                );
                fs::write(tmp.join(".github/workflows/pr-metadata.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            "meta_extra_env_override" => {
                let mutated = base_meta.replace(
                    "          PR_BODY: ${{ github.event.pull_request.body }}\n",
                    "          PR_BODY: ${{ github.event.pull_request.body }}\n          BASH_ENV: /tmp/bypass\n",
                );
                fs::write(tmp.join(".github/workflows/pr-metadata.yml"), mutated)
                    .map_err(|e| e.to_string())?;
            }
            other => return Err(format!("unknown workflow binding mutation: {other}")),
        }

        let tmp_str = tmp
            .to_str()
            .ok_or_else(|| "non-utf8 temp repo path".to_owned())?;
        match run_policy_check_clean_env(tmp_str) {
            Err(err) => assert_eq!(
                err, expected_reason,
                "workflow binding case `{id}` returned unexpected reason"
            ),
            Ok(()) => {
                return Err(format!("workflow binding case `{id}` unexpectedly passed"));
            }
        }
    }
    Ok(())
}

#[test]
fn hygiene_enforces_glue_ownership_across_all_declared_glue_files() -> Result<(), String> {
    let tmp = make_temp_seed("glue-ownership-all")?;
    let rules_src =
        fs::read(repo_root()?.join("ci/hygiene-rules.toml")).map_err(|e| e.to_string())?;
    fs::write(tmp.join("ci/hygiene-rules.toml"), rules_src).map_err(|e| e.to_string())?;
    let tmp_str = tmp
        .to_str()
        .ok_or_else(|| "non-utf8 temp repo path".to_owned())?;

    // Baseline passes across quality.rs, main.rs, and lib.rs.
    xtask::run(["hygiene", "--root", tmp_str]).map_err(|e| e.to_string())?;

    // Adding a parser decision function to lib.rs must fail closed.
    let orig_lib = fs::read_to_string(tmp.join("xtask/src/lib.rs")).map_err(|e| e.to_string())?;
    fs::write(
        tmp.join("xtask/src/lib.rs"),
        format!("{orig_lib}\nfn parse_rogue_flag() {{}}\n"),
    )
    .map_err(|e| e.to_string())?;
    match xtask::run(["hygiene", "--root", tmp_str]) {
        Err(err) => assert_eq!(err.reason(), "hygiene-glue-ownership-violation"),
        Ok(()) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err("expected hygiene rejection when decision logic enters lib.rs".to_owned());
        }
    }
    fs::write(tmp.join("xtask/src/lib.rs"), &orig_lib).map_err(|e| e.to_string())?;

    // Removing [coverage.xtask_glue] paths must fail closed.
    let orig_gates = fs::read_to_string(tmp.join("ci/gates.toml")).map_err(|e| e.to_string())?;
    let empty_glue = orig_gates.replacen(
        "paths = [\"xtask/src/quality.rs\", \"xtask/src/main.rs\", \"xtask/src/lib.rs\"]",
        "paths = []",
        1,
    );
    fs::write(tmp.join("ci/gates.toml"), empty_glue).map_err(|e| e.to_string())?;
    match xtask::run(["hygiene", "--root", tmp_str]) {
        Err(err) => assert_eq!(err.reason(), "missing-xtask-glue-paths"),
        Ok(()) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err("expected hygiene rejection when xtask_glue paths are empty".to_owned());
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn policy_check_rejects_missing_ci_admission_check_in_ruleset() -> Result<(), String> {
    let tmp = make_temp_seed("ci-admission-ruleset")?;
    let ruleset_path = tmp.join(".github/rulesets/branches.json");
    let orig = fs::read_to_string(&ruleset_path).map_err(|e| e.to_string())?;
    let mutated = orig.replace(
        "          {\n            \"context\": \"Supply-Chain Gates\",\n            \"integration_id\": 15368\n          },\n",
        "",
    );
    assert_ne!(
        orig, mutated,
        "ruleset replacement must mutate Supply-Chain Gates"
    );
    fs::write(&ruleset_path, mutated).map_err(|e| e.to_string())?;

    let tmp_str = tmp
        .to_str()
        .ok_or_else(|| "non-utf8 temp repo path".to_owned())?;
    match run_policy_check_clean_env(tmp_str) {
        Err(err) => assert_eq!(err, "missing-required-ci-admission-status-check"),
        Ok(()) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(
                "expected policy-check rejection for missing CI admission ruleset check".to_owned(),
            );
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn policy_check_rejects_missing_deletion_and_non_fast_forward_rules() -> Result<(), String> {
    for (label, needle, expected_reason) in [
        (
            "missing-deletion",
            "    { \"type\": \"deletion\" },\n",
            "ruleset-missing-deletion-protection",
        ),
        (
            "missing-nff",
            "    { \"type\": \"non_fast_forward\" },\n",
            "ruleset-missing-non-fast-forward-protection",
        ),
    ] {
        let tmp = make_temp_seed(label)?;
        let ruleset_path = tmp.join(".github/rulesets/branches.json");
        let orig = fs::read_to_string(&ruleset_path).map_err(|e| e.to_string())?;
        let mutated = orig.replace(needle, "");
        assert_ne!(orig, mutated, "ruleset must contain {label} target line");
        fs::write(&ruleset_path, mutated).map_err(|e| e.to_string())?;

        let tmp_str = tmp
            .to_str()
            .ok_or_else(|| "non-utf8 temp repo path".to_owned())?;
        match run_policy_check_clean_env(tmp_str) {
            Err(err) => assert_eq!(err, expected_reason),
            Ok(()) => {
                let _ = fs::remove_dir_all(&tmp);
                return Err(format!("expected policy-check rejection for {label}"));
            }
        }
        let _ = fs::remove_dir_all(&tmp);
    }
    Ok(())
}

fn sha1_raw(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn zlib_stored(raw: &[u8]) -> Result<Vec<u8>, String> {
    let len = u16::try_from(raw.len()).map_err(|_| "git-object-too-large".to_owned())?;
    let mut out = Vec::with_capacity(2 + 5 + raw.len() + 4);
    out.extend_from_slice(&[0x78, 0x01, 0x01]);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(raw);
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in raw {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    out.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
    Ok(out)
}

#[test]
fn evidence_check_accepts_registered_contributor_and_rejects_unregistered_automation_contributor()
-> Result<(), String> {
    let tmp = make_temp_seed("contributor-registration")?;
    let _guard = TempDirGuard(tmp.clone());
    let tmp_str = tmp
        .to_str()
        .ok_or_else(|| "non-utf8 temp repo path".to_owned())?;

    // Minimal pure-filesystem git object store (horizon-guard safe, zero `git init`).
    let git_dir = tmp.join(".git");
    let objects_dir = git_dir.join("objects");
    fs::create_dir_all(&objects_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(git_dir.join("refs/heads")).map_err(|e| e.to_string())?;
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n",
    )
    .map_err(|e| e.to_string())?;

    let write_obj = |kind: &str, body: &[u8]| -> Result<String, String> {
        let mut raw = format!("{kind} {}\0", body.len()).into_bytes();
        raw.extend_from_slice(body);
        let digest = sha1_raw(&raw);
        let mut oid = String::with_capacity(40);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut oid, "{b:02x}");
        }
        let dir = objects_dir.join(&oid[..2]);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::write(dir.join(&oid[2..]), zlib_stored(&raw)?).map_err(|e| e.to_string())?;
        Ok(oid)
    };

    let empty_tree = write_obj("tree", b"")?;
    let root_commit = write_obj(
        "commit",
        format!(
            "tree {empty_tree}\nauthor Munio Contributor <munio-contributor@anattix.com> 1796083200 +0000\ncommitter Munio Contributor <munio-contributor@anattix.com> 1796083200 +0000\n\nchore: init\n"
        )
        .as_bytes(),
    )?;
    let registered_commit = write_obj(
        "commit",
        format!(
            "tree {empty_tree}\nparent {root_commit}\nauthor Munio Contributor <munio-contributor@anattix.com> 1796083201 +0000\ncommitter Munio Contributor <munio-contributor@anattix.com> 1796083201 +0000\n\nchore: registered contributor\n\nSigned-off-by: Munio Contributor <munio-contributor@anattix.com>\n"
        )
        .as_bytes(),
    )?;
    let unregistered_commit = write_obj(
        "commit",
        format!(
            "tree {empty_tree}\nparent {root_commit}\nauthor Rogue Bot <rogue-bot@example.invalid> 1796083202 +0000\ncommitter Rogue Bot <rogue-bot@example.invalid> 1796083202 +0000\n\nchore: unregistered bot\n\nSigned-off-by: Rogue Bot <rogue-bot@example.invalid>\n"
        )
        .as_bytes(),
    )?;
    fs::write(
        git_dir.join("refs/heads/main"),
        format!("{registered_commit}\n"),
    )
    .map_err(|e| e.to_string())?;

    // Enable gatekeeper activation in the temp seed and add registered reviewers while preserving
    // the real `[contributors].non_reviewers` from `governance/identities.toml`.
    let gk_path = tmp.join("governance/gatekeeper.toml");
    let orig_gk = fs::read_to_string(&gk_path).map_err(|e| e.to_string())?;
    let active_gk = orig_gk.replace("activation_enabled = false", "activation_enabled = true");
    fs::write(&gk_path, active_gk).map_err(|e| e.to_string())?;

    let id_path = tmp.join("governance/identities.toml");
    let orig_id = fs::read_to_string(&id_path).map_err(|e| e.to_string())?;
    let with_reviewers = orig_id
        .replace(
            "[reviewers]\nregistered = []\n\n[reviewers.aliases]",
            "[reviewers]\nregistered = [\"rev_01\", \"rev_02\"]\n\n[reviewers.aliases]\nrev_01 = [\"alice@example.org\"]\nrev_02 = [\"bob@example.org\"]",
        )
        .replace(
            "[security_authorizers]\nregistered = []\n\n[security_authorizers.aliases]",
            "[security_authorizers]\nregistered = [\"sec_01\"]\n\n[security_authorizers.aliases]\nsec_01 = [\"sec@example.org\"]",
        );
    fs::write(&id_path, with_reviewers).map_err(|e| e.to_string())?;

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_700_000_500, |d| d.as_secs());
    let issued_at = now_unix.saturating_sub(60);
    let expires_at = now_unix.saturating_add(600);
    let sig = "sig:v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let dig1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let dig2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let make_payload = |sha: &str| {
        format!(
            r#"{{"authority":"munio-gatekeeper","verdict":"PASS","review_mode":"standard","reviews":[{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{dig1}"}},{{"reviewer_id":"rev_02","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{dig2}"}}],"commit_sha":"{sha}","issued_at_unix":{issued_at},"expires_at_unix":{expires_at},"signature":"{sig}"}}"#
        )
    };

    // Registered automation contributor (`Munio Contributor <munio-contributor@anattix.com>`) passes
    // identity validation and reaches the unprovisioned signature verifier gate.
    let reg_payload = make_payload(&registered_commit);
    match xtask::run([
        "evidence-check",
        "--root",
        tmp_str,
        "--base-commit",
        &root_commit,
        "--expected-commit",
        &registered_commit,
        "--payload",
        &reg_payload,
    ]) {
        Err(err) => assert_eq!(
            err.reason(),
            "blocked: cryptographic-signature-verifier-unprovisioned"
        ),
        Ok(()) => return Err("expected fail-closed verifier block".to_owned()),
    }

    // Unregistered automation contributor fails closed with `unmapped-contributor-identity`.
    let unreg_payload = make_payload(&unregistered_commit);
    match xtask::run([
        "evidence-check",
        "--root",
        tmp_str,
        "--base-commit",
        &root_commit,
        "--expected-commit",
        &unregistered_commit,
        "--payload",
        &unreg_payload,
    ]) {
        Err(err) => assert_eq!(err.reason(), "unmapped-contributor-identity"),
        Ok(()) => {
            return Err("expected unmapped-contributor-identity for unregistered bot".to_owned());
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_mutants_plan_and_ci_diff_scoping_fail_closed() -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let root = repo_root()?;
    let ci_yml = fs::read_to_string(root.join(".github/workflows/ci.yml"))
        .map_err(|e| format!("read ci.yml: {e}"))?;
    assert!(
        ci_yml.contains("schedule:")
            && ci_yml.contains("cron:")
            && ci_yml.contains("mutation-plan:")
            && ci_yml.contains("verify-mutants --plan --diff-base")
            && ci_yml.contains("plan_digest:")
            && ci_yml.contains("plan_json:")
            && ci_yml.contains("needs.mutation-plan.outputs.mode != 'skip'")
            && ci_yml.contains("fromJson(needs.mutation-plan.outputs.shards)")
            && ci_yml.contains("--plan-file \"${plan_file}\"")
            && ci_yml.contains("--expected-plan-digest \"${PLAN_DIGEST}\"")
            && ci_yml.contains("inert-files-only")
            && ci_yml.contains("needs: [coverage-check, mutation-plan, mutation-shards]")
            && !ci_yml.contains("--in-diff"),
        "ci.yml must wire nightly schedule, digest-bound mutation-plan, fail-closed worker verification, skip handling, and aggregated coverage-and-mutants gate"
    );

    let xtask_bin = env!("CARGO_BIN_EXE_xtask");
    let root_str = root
        .to_str()
        .ok_or_else(|| "non-utf8-repo-root".to_owned())?;

    // Full plan against the live workspace when `.git` is present (skipped in stripped mutation
    // test copies that intentionally omit `.git`; covered unconditionally below with fake git).
    if root.join(".git").exists() {
        let full_out = Command::new(xtask_bin)
            .args(["verify-mutants", "--plan", "--root", root_str])
            .output()
            .map_err(|e| format!("spawn verify-mutants --plan: {e}"))?;
        if !full_out.status.success() {
            return Err(format!(
                "verify-mutants --plan failed: {}",
                String::from_utf8_lossy(&full_out.stderr)
            ));
        }
        let full_json =
            String::from_utf8(full_out.stdout).map_err(|e| format!("non-utf8 plan stdout: {e}"))?;
        assert!(
            full_json.contains(r#""schema_version":1"#)
                && full_json.contains(r#""mode":"full""#)
                && full_json.contains(r#""reason":"full-workspace-requested""#)
                && full_json.contains(r#""plan_digest":""#)
                && full_json.contains(r#""0/64""#)
                && full_json.contains(r#""63/64""#),
            "unexpected full plan JSON: {full_json}"
        );
    }

    // Build an isolated repository fixture with declared targets, a real offline-locked
    // Cargo workspace (including a reverse-dependent member `crates/consumer -> crates/sample`),
    // and hermetic fake git/cargo executables created directly with mode 0o755 (zero git init,
    // zero chmod).
    let tmp = create_private_temp_dir("munio-xtask-mutants-plan")?;
    let _guard = TempDirGuard(tmp.clone());
    let repo_dir = tmp.join("repo");
    let bin_dir = tmp.join("bin");
    fs::create_dir_all(repo_dir.join(".cargo")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo_dir.join("ci")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo_dir.join("xtask/src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo_dir.join("crates/sample/src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo_dir.join("crates/consumer/src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo_dir.join("crates/other/src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
    let toolchain_toml = fs::read_to_string(root.join("rust-toolchain.toml"))
        .map_err(|e| format!("read rust-toolchain.toml: {e}"))?;
    let cargo_config_toml = fs::read_to_string(root.join(".cargo/config.toml"))
        .map_err(|e| format!("read .cargo/config.toml: {e}"))?;
    fs::write(repo_dir.join("rust-toolchain.toml"), toolchain_toml).map_err(|e| e.to_string())?;
    fs::write(repo_dir.join(".cargo/config.toml"), cargo_config_toml).map_err(|e| e.to_string())?;
    fs::write(
        repo_dir.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"xtask\", \"crates/sample\", \"crates/consumer\", \"crates/other\"]\n",
    )
    .map_err(|e| e.to_string())?;
    for (member, manifest) in [
        (
            "xtask",
            "[package]\nname = \"xtask\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "crates/sample",
            "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "crates/consumer",
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nsample = { path = \"../sample\" }\n",
        ),
        (
            "crates/other",
            "[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
    ] {
        fs::write(repo_dir.join(member).join("Cargo.toml"), manifest).map_err(|e| e.to_string())?;
        fs::write(
            repo_dir.join(member).join("src/lib.rs"),
            "pub fn lib_ok() -> bool { true }\n",
        )
        .map_err(|e| e.to_string())?;
    }
    fs::write(
        repo_dir.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"consumer\"\nversion = \"0.1.0\"\ndependencies = [\n \"sample\",\n]\n\n[[package]]\nname = \"other\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"sample\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"xtask\"\nversion = \"0.1.0\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        repo_dir.join("ci/gates.toml"),
        "schema_version = 1\n\n[coverage.xtask_decisions]\npaths = [\"xtask/src/cli.rs\"]\nminimum_line_percent_per_file = 95\nmaximum_surviving_viable_non_equivalent_mutants_per_file = 0\n\n[coverage.core_decisions]\npaths = [\"crates/sample/src/a.rs\", \"crates/sample/src/b.rs\", \"crates/consumer/src/d.rs\", \"crates/other/src/c.rs\", \"crates/other/src/e.rs\", \"crates/other/src/f.rs\"]\nminimum_line_percent_per_file = 95\nmaximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
    )
    .map_err(|e| e.to_string())?;
    for rel in [
        "xtask/src/cli.rs",
        "crates/sample/src/a.rs",
        "crates/sample/src/b.rs",
        "crates/consumer/src/d.rs",
        "crates/other/src/c.rs",
        "crates/other/src/e.rs",
        "crates/other/src/f.rs",
    ] {
        fs::write(repo_dir.join(rel), "pub fn ok() -> bool { true }\n")
            .map_err(|e| e.to_string())?;
    }
    let repo_str = repo_dir
        .to_str()
        .ok_or_else(|| "non-utf8-repo-dir".to_owned())?;

    // Non-git root fails closed when HEAD cannot be resolved.
    let no_git_out = Command::new(xtask_bin)
        .args(["verify-mutants", "--plan", "--root", repo_str])
        .output()
        .map_err(|e| format!("spawn non-git verify-mutants --plan: {e}"))?;
    if no_git_out.status.success() {
        return Err("verify-mutants --plan unexpectedly succeeded without a Git HEAD".to_owned());
    }
    assert!(
        String::from_utf8_lossy(&no_git_out.stderr).contains("git-head-resolution-failed"),
        "unexpected non-git stderr: {}",
        String::from_utf8_lossy(&no_git_out.stderr)
    );

    let fake_git = bin_dir.join("git");
    let mut git_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o755)
        .open(&fake_git)
        .map_err(|e| format!("create fake git: {e}"))?;
    git_file
        .write_all(
            br#"#!/bin/sh
if [ "$1" = "rev-parse" ]; then
  if [ "$FAKE_GIT_FAIL" = "rev-parse" ]; then exit 1; fi
  if [ "$4" = "HEAD^{commit}" ]; then
    printf '%s\n' "${FAKE_GIT_HEAD}"
    exit 0
  fi
  printf '%s\n' "${FAKE_GIT_BASE}"
  exit 0
fi
if [ "$1" = "status" ]; then
  if [ "$FAKE_GIT_FAIL" = "status" ]; then exit 1; fi
  if [ -n "${FAKE_GIT_STATUS}" ]; then
    printf '%s\0' "${FAKE_GIT_STATUS}"
  fi
  exit 0
fi
if [ "$1" = "merge-base" ]; then
  if [ "$FAKE_GIT_FAIL" = "merge-base" ]; then exit 1; fi
  printf '%s\n' "${FAKE_GIT_MERGE_BASE}"
  exit 0
fi
if [ "$1" = "-c" ] && [ "$5" = "diff" ]; then
  if [ "$FAKE_GIT_FAIL" = "diff" ]; then exit 1; fi
  if [ -n "${FAKE_GIT_DIFF_LINES}" ]; then
    printf '%s\n' "${FAKE_GIT_DIFF_LINES}" | tr '\n' '\0'
  fi
  exit 0
fi
echo "unexpected git args: $*" >&2
exit 2
"#,
        )
        .map_err(|e| format!("write fake git: {e}"))?;
    drop(git_file);

    let real_cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let cargo_log = tmp.join("cargo-mutants.log");
    let fake_cargo = tmp.join("fake-cargo.sh");
    let mut cargo_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o755)
        .open(&fake_cargo)
        .map_err(|e| format!("create fake cargo: {e}"))?;
    cargo_file
        .write_all(
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"metadata\" ]; then\n  if [ -n \"${{TEST_FAIL_META}}\" ]; then\n    echo \"simulated metadata failure\" >&2\n    exit 1\n  fi\n  exec \"${{TEST_REAL_CARGO:-cargo}}\" \"$@\"\nfi\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
                cargo_log.display()
            )
            .as_bytes(),
        )
        .map_err(|e| format!("write fake cargo: {e}"))?;
    drop(cargo_file);

    let existing_path = std::env::var("PATH").unwrap_or_default();
    let fake_path = format!("{}:{existing_path}", bin_dir.display());
    let head_oid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let drifted_head = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let base_oid = "1111111111111111111111111111111111111111";
    let merge_base_oid = "2222222222222222222222222222222222222222";

    let extract_digest = |plan_json: &str| -> Result<String, String> {
        let marker = r#""plan_digest":""#;
        let rest = plan_json
            .split_once(marker)
            .map(|(_, r)| r)
            .ok_or_else(|| format!("missing plan_digest in {plan_json}"))?;
        let digest = rest
            .split_once('"')
            .map(|(d, _)| d)
            .ok_or_else(|| format!("unterminated plan_digest in {plan_json}"))?;
        Ok(digest.to_owned())
    };

    // 0. Hermetic full plan (no --diff-base) emits deterministic digest-bound 48-shard JSON.
    let hermetic_full_out = Command::new(xtask_bin)
        .args(["verify-mutants", "--plan", "--root", repo_str])
        .env("PATH", &fake_path)
        .env("FAKE_GIT_HEAD", head_oid)
        .output()
        .map_err(|e| format!("spawn hermetic verify-mutants --plan: {e}"))?;
    if !hermetic_full_out.status.success() {
        return Err(format!(
            "hermetic verify-mutants --plan failed: {}",
            String::from_utf8_lossy(&hermetic_full_out.stderr)
        ));
    }
    let hermetic_full_json = String::from_utf8(hermetic_full_out.stdout)
        .map_err(|e| format!("non-utf8 hermetic full plan stdout: {e}"))?;
    assert!(
        hermetic_full_json.contains(r#""schema_version":1"#)
            && hermetic_full_json.contains(r#""mode":"full""#)
            && hermetic_full_json.contains(r#""reason":"full-workspace-requested""#)
            && hermetic_full_json.contains(&format!(r#""head_oid":"{head_oid}""#))
            && hermetic_full_json.contains(r#""plan_digest":""#)
            && hermetic_full_json.contains(r#""0/64""#)
            && hermetic_full_json.contains(r#""63/64""#),
        "unexpected hermetic full plan JSON: {hermetic_full_json}"
    );

    let hermetic_default_scoped_out = Command::new(xtask_bin)
        .args([
            "verify-mutants",
            "--plan",
            "--root",
            repo_str,
            "--diff-base",
            base_oid,
        ])
        .env("PATH", &fake_path)
        .env("FAKE_GIT_HEAD", head_oid)
        .env("FAKE_GIT_BASE", base_oid)
        .env("FAKE_GIT_MERGE_BASE", merge_base_oid)
        .env("FAKE_GIT_DIFF_LINES", "crates/sample/src/a.rs")
        .output()
        .map_err(|e| format!("spawn hermetic default scoped plan: {e}"))?;
    if !hermetic_default_scoped_out.status.success() {
        return Err(format!(
            "hermetic default scoped plan failed: {}",
            String::from_utf8_lossy(&hermetic_default_scoped_out.stderr)
        ));
    }
    let hermetic_default_scoped_json = String::from_utf8(hermetic_default_scoped_out.stdout)
        .map_err(|e| format!("non-utf8 hermetic default scoped plan stdout: {e}"))?;
    assert!(
        hermetic_default_scoped_json.contains(r#""mode":"scoped""#)
            && hermetic_default_scoped_json.contains(r#""0/8""#)
            && hermetic_default_scoped_json.contains(r#""7/8""#),
        "unexpected hermetic default scoped plan JSON: {hermetic_default_scoped_json}"
    );

    // 1. Clean PR touching one declared core target + inert file -> reverse-dependency-closed
    //    Scoped plan (`crates/sample` + reverse dependent `crates/consumer`); worker runs full-file
    //    `-f crates/consumer/src/d.rs -f crates/sample/src/a.rs -f crates/sample/src/b.rs` with zero
    //    `--in-diff`, while excluding untouched packages (`crates/other`) and `xtask`.
    let scoped_out = Command::new(xtask_bin)
        .args([
            "verify-mutants",
            "--plan",
            "--root",
            repo_str,
            "--diff-base",
            base_oid,
            "--pr-shards",
            "2",
            "--full-shards",
            "6",
        ])
        .env("PATH", &fake_path)
        .env("FAKE_GIT_HEAD", head_oid)
        .env("FAKE_GIT_BASE", base_oid)
        .env("FAKE_GIT_MERGE_BASE", merge_base_oid)
        .env(
            "FAKE_GIT_DIFF_LINES",
            "crates/sample/src/a.rs\nCHANGELOG.md",
        )
        .output()
        .map_err(|e| format!("spawn scoped plan: {e}"))?;
    if !scoped_out.status.success() {
        return Err(format!(
            "scoped plan failed: {}",
            String::from_utf8_lossy(&scoped_out.stderr)
        ));
    }
    let scoped_json =
        String::from_utf8(scoped_out.stdout).map_err(|e| format!("non-utf8 scoped plan: {e}"))?;
    let scoped_digest = extract_digest(&scoped_json)?;
    assert!(
        scoped_json.contains(r#""mode":"scoped""#)
            && scoped_json.contains(r#""reason":"target-files-scoped""#)
            && scoped_json.contains(
                r#""targets":["crates/sample/src/a.rs","crates/sample/src/b.rs","crates/consumer/src/d.rs"]"#
            )
            && !scoped_json.contains("crates/other/src/c.rs")
            && !scoped_json.contains("xtask/src/cli.rs")
            && scoped_json.contains(r#""shards":["0/2","1/2"]"#),
        "unexpected scoped plan JSON: {scoped_json}"
    );
    let plan_file = tmp.join("scoped-plan.json");
    fs::write(&plan_file, &scoped_json).map_err(|e| e.to_string())?;
    let plan_file_str = plan_file
        .to_str()
        .ok_or_else(|| "non-utf8-plan-file".to_owned())?;

    let worker_ok = Command::new(xtask_bin)
        .args([
            "verify-mutants",
            "--root",
            repo_str,
            "--plan-file",
            plan_file_str,
            "--expected-plan-digest",
            &scoped_digest,
            "--shard",
            "0/2",
        ])
        .env("PATH", &fake_path)
        .env("CARGO", &fake_cargo)
        .env("TEST_REAL_CARGO", &real_cargo)
        .env("FAKE_GIT_HEAD", head_oid)
        .output()
        .map_err(|e| format!("spawn scoped worker: {e}"))?;
    if !worker_ok.status.success() {
        return Err(format!(
            "scoped worker failed: {}",
            String::from_utf8_lossy(&worker_ok.stderr)
        ));
    }
    let logged = fs::read_to_string(&cargo_log).map_err(|e| e.to_string())?;
    assert!(
        logged.contains("mutants --no-times --timeout 900")
            && logged.contains("--shard 0/2 --sharding round-robin")
            && logged.contains(
                "-f crates/sample/src/a.rs -f crates/sample/src/b.rs -f crates/consumer/src/d.rs"
            )
            && !logged.contains("crates/other/src/c.rs")
            && !logged.contains("xtask/src/cli.rs")
            && !logged.contains("--in-diff"),
        "scoped worker must mutate all declared targets in the touched package and reverse dependents without --in-diff: {logged}"
    );

    // 2. Worker failure-injection tests (tampered plan, incomplete-closure scoped plan omitting
    //    the reverse dependent even with matching digest, wrong digest, drifted HEAD, dirty tree,
    //    unscheduled shard, metadata failure): all must fail closed without invoking cargo mutants.
    let _ = fs::remove_file(&cargo_log);
    let tampered_file = tmp.join("tampered-plan.json");
    fs::write(
        &tampered_file,
        scoped_json.replacen("crates/sample/src/a.rs", "crates/other/src/c.rs", 1),
    )
    .map_err(|e| e.to_string())?;
    let tampered_str = tampered_file
        .to_str()
        .ok_or_else(|| "non-utf8-tampered-file".to_owned())?;
    let incomplete_body = format!(
        r#"{{"schema_version":1,"head_oid":"{head_oid}","base_oid":"{merge_base_oid}","mode":"scoped","reason":"target-files-scoped","targets":["crates/sample/src/a.rs","crates/sample/src/b.rs"],"shards":["0/2","1/2"]}}"#
    );
    let incomplete_digest = munio_crypto::digest::try_sha256(incomplete_body.as_bytes())
        .map_err(|e| e.to_string())?
        .to_hex();
    let incomplete_json = format!(
        r#"{{"schema_version":1,"head_oid":"{head_oid}","base_oid":"{merge_base_oid}","mode":"scoped","reason":"target-files-scoped","targets":["crates/sample/src/a.rs","crates/sample/src/b.rs"],"shards":["0/2","1/2"],"plan_digest":"{incomplete_digest}"}}"#
    );
    let incomplete_file = tmp.join("incomplete-plan.json");
    fs::write(&incomplete_file, &incomplete_json).map_err(|e| e.to_string())?;
    let incomplete_str = incomplete_file
        .to_str()
        .ok_or_else(|| "non-utf8-incomplete-file".to_owned())?;
    let wrong_digest = "0".repeat(64);
    for (label, pf, dig, shard, head, status, fail_meta, expected_err) in [
        (
            "tampered-json",
            tampered_str,
            scoped_digest.as_str(),
            "0/2",
            head_oid,
            "",
            "",
            "mutation-plan-digest-mismatch",
        ),
        (
            "incomplete-reverse-dep-scoped",
            incomplete_str,
            incomplete_digest.as_str(),
            "0/2",
            head_oid,
            "",
            "",
            "mutation-plan-targets-mismatch",
        ),
        (
            "wrong-digest",
            plan_file_str,
            wrong_digest.as_str(),
            "0/2",
            head_oid,
            "",
            "",
            "mutation-plan-digest-mismatch",
        ),
        (
            "drifted-head",
            plan_file_str,
            scoped_digest.as_str(),
            "0/2",
            drifted_head,
            "",
            "",
            "mutation-plan-head-mismatch",
        ),
        (
            "dirty-worker",
            plan_file_str,
            scoped_digest.as_str(),
            "0/2",
            head_oid,
            " M crates/sample/src/a.rs",
            "",
            "dirty-working-tree",
        ),
        (
            "unscheduled-shard",
            plan_file_str,
            scoped_digest.as_str(),
            "0/6",
            head_oid,
            "",
            "",
            "unscheduled-mutation-shard",
        ),
        (
            "worker-metadata-failed",
            plan_file_str,
            scoped_digest.as_str(),
            "0/2",
            head_oid,
            "",
            "1",
            "workspace-metadata-failed",
        ),
    ] {
        let mut cmd = Command::new(xtask_bin);
        cmd.args([
            "verify-mutants",
            "--root",
            repo_str,
            "--plan-file",
            pf,
            "--expected-plan-digest",
            dig,
            "--shard",
            shard,
        ])
        .env("PATH", &fake_path)
        .env("CARGO", &fake_cargo)
        .env("TEST_REAL_CARGO", &real_cargo)
        .env("FAKE_GIT_HEAD", head)
        .env("FAKE_GIT_STATUS", status);
        if !fail_meta.is_empty() {
            cmd.env("TEST_FAIL_META", fail_meta);
        }
        let out = cmd
            .output()
            .map_err(|e| format!("spawn worker ({label}): {e}"))?;
        if out.status.success() {
            return Err(format!(
                "worker failure injection `{label}` unexpectedly succeeded"
            ));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_err),
            "worker `{label}` expected `{expected_err}`, got: {stderr}"
        );
    }
    assert!(
        !cargo_log.exists(),
        "failed worker verifications must never spawn cargo mutants"
    );

    // 3. Inert-only PR emits explicit Skip mode and is rejected if ever handed to a worker.
    let skip_out = Command::new(xtask_bin)
        .args([
            "verify-mutants",
            "--plan",
            "--root",
            repo_str,
            "--diff-base",
            base_oid,
            "--pr-shards",
            "2",
            "--full-shards",
            "6",
        ])
        .env("PATH", &fake_path)
        .env("FAKE_GIT_HEAD", head_oid)
        .env("FAKE_GIT_BASE", base_oid)
        .env("FAKE_GIT_MERGE_BASE", merge_base_oid)
        .env("FAKE_GIT_DIFF_LINES", "CHANGELOG.md\ndocs/rfcs/template.md")
        .output()
        .map_err(|e| format!("spawn skip plan: {e}"))?;
    if !skip_out.status.success() {
        return Err(format!(
            "skip plan failed: {}",
            String::from_utf8_lossy(&skip_out.stderr)
        ));
    }
    let skip_json =
        String::from_utf8(skip_out.stdout).map_err(|e| format!("non-utf8 skip plan: {e}"))?;
    let skip_digest = extract_digest(&skip_json)?;
    assert!(
        skip_json.contains(r#""mode":"skip""#)
            && skip_json.contains(r#""reason":"inert-files-only""#)
            && skip_json.contains(r#""targets":[]"#)
            && skip_json.contains(r#""shards":[]"#),
        "unexpected skip plan JSON: {skip_json}"
    );
    let skip_file = tmp.join("skip-plan.json");
    fs::write(&skip_file, &skip_json).map_err(|e| e.to_string())?;
    let skip_worker = Command::new(xtask_bin)
        .args([
            "verify-mutants",
            "--root",
            repo_str,
            "--plan-file",
            skip_file.to_str().ok_or_else(|| "non-utf8".to_owned())?,
            "--expected-plan-digest",
            &skip_digest,
            "--shard",
            "0/1",
        ])
        .env("PATH", &fake_path)
        .env("CARGO", &fake_cargo)
        .env("TEST_REAL_CARGO", &real_cargo)
        .env("FAKE_GIT_HEAD", head_oid)
        .output()
        .map_err(|e| format!("spawn skip worker: {e}"))?;
    assert!(!skip_worker.status.success());
    assert!(String::from_utf8_lossy(&skip_worker.stderr).contains("skip-plan-cannot-run-worker"));

    // 4. Non-inert file change, dirty tree, Git diff failure, threshold overflow, and Cargo
    //    metadata failure all fail closed to Full mode.
    for (label, status, fail_cmd, fail_meta, diff_lines, expected_reason) in [
        (
            "non-inert-hygiene-rules",
            "",
            "",
            "",
            "ci/hygiene-rules.toml",
            "non-inert-path-changed",
        ),
        (
            "dirty-tree-plan",
            " M crates/sample/src/a.rs",
            "",
            "",
            "crates/sample/src/a.rs",
            "dirty-working-tree",
        ),
        (
            "diff-failure-plan",
            "",
            "diff",
            "",
            "crates/sample/src/a.rs",
            "diff-computation-failed",
        ),
        (
            "threshold-overflow-plan",
            "",
            "",
            "",
            "crates/sample/src/a.rs\ncrates/other/src/c.rs",
            "reverse-dependency-closure-exceeds-threshold",
        ),
        (
            "metadata-failure-plan",
            "",
            "",
            "1",
            "crates/sample/src/a.rs",
            "workspace-metadata-failed",
        ),
    ] {
        let mut cmd = Command::new(xtask_bin);
        cmd.args([
            "verify-mutants",
            "--plan",
            "--root",
            repo_str,
            "--diff-base",
            base_oid,
            "--pr-shards",
            "2",
            "--full-shards",
            "6",
        ])
        .env("PATH", &fake_path)
        .env("FAKE_GIT_HEAD", head_oid)
        .env("FAKE_GIT_BASE", base_oid)
        .env("FAKE_GIT_MERGE_BASE", merge_base_oid)
        .env("FAKE_GIT_STATUS", status)
        .env("FAKE_GIT_FAIL", fail_cmd)
        .env("FAKE_GIT_DIFF_LINES", diff_lines);
        if !fail_meta.is_empty() {
            cmd.env("CARGO", &fake_cargo)
                .env("TEST_REAL_CARGO", &real_cargo)
                .env("TEST_FAIL_META", fail_meta);
        }
        let out = cmd
            .output()
            .map_err(|e| format!("spawn fallback plan ({label}): {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "fallback plan `{label}` failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let body = String::from_utf8(out.stdout).map_err(|e| e.to_string())?;
        assert!(
            body.contains(r#""mode":"full""#)
                && body.contains(&format!(r#""reason":"{expected_reason}""#))
                && body.contains(r#""0/6""#)
                && body.contains(r#""5/6""#),
            "fallback `{label}` expected full/{expected_reason}, got: {body}"
        );
    }

    // 5. Conflicting and invalid verify-mutants flags fail closed.
    for (argv, expected_err) in [
        (
            vec!["verify-mutants", "--plan", "--shard", "0/4"],
            "conflicting-verify-mutants-flags",
        ),
        (
            vec!["verify-mutants", "--pr-shards", "4"],
            "shard-count-requires-plan",
        ),
        (
            vec!["verify-mutants", "--diff-base", "origin/main"],
            "diff-base-requires-plan",
        ),
        (
            vec![
                "verify-mutants",
                "--plan-file",
                plan_file_str,
                "--shard",
                "0/2",
            ],
            "plan-file-and-digest-must-pair",
        ),
        (
            vec![
                "verify-mutants",
                "--plan-file",
                plan_file_str,
                "--expected-plan-digest",
                &scoped_digest,
            ],
            "plan-file-requires-shard",
        ),
        (
            vec!["verify-mutants", "--plan", "--diff-base", "-bad"],
            "invalid-diff-base-argument",
        ),
    ] {
        let res = xtask::run(argv);
        assert!(res.is_err(), "expected `{expected_err}`");
        if let Err(err) = res {
            assert_eq!(err.reason(), expected_err);
        }
    }
    Ok(())
}

#[test]
fn policy_check_enforces_custody_seal_gate_allowlist_via_cargo_metadata() -> Result<(), String> {
    let seed = make_temp_seed("custody-seal-gate-e2e")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;

    // Baseline minimal workspace passes policy-check.
    run_policy_check_clean_env(seed_str)?;

    // Local developer tooling environment variables (`RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`,
    // custom target runners, linkers, or `RUSTFLAGS`) must NOT cause `policy-check` to fail;
    // repository policy enforces repository-tracked inputs while CI independently controls the
    // build environment.
    let mut env_ok_cmd = Command::new(env!("CARGO_BIN_EXE_xtask"));
    env_ok_cmd
        .args(["policy-check", "--root", seed_str])
        .env("CARGO_HOST_LINKER", "/tmp/local-linker")
        .env(
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
            "/tmp/local-mem-guard",
        )
        .env("RUSTFLAGS", "-C target-cpu=native");
    #[cfg(unix)]
    env_ok_cmd
        .env("RUSTC_WRAPPER", "/usr/bin/env")
        .env("RUSTC_WORKSPACE_WRAPPER", "/usr/bin/env");
    let env_ok_out = env_ok_cmd
        .output()
        .map_err(|e| format!("spawn xtask policy-check with local dev env: {e}"))?;
    if !env_ok_out.status.success() {
        return Err(format!(
            "expected policy-check to allow local developer process env tooling, got: {}",
            String::from_utf8_lossy(&env_ok_out.stderr)
        ));
    }

    // Tampering with `crates/munio-contracts/src/protection.rs` (for example exposing an ungated
    // constructor or extra token alias) fails closed at the CLI boundary.
    let protection_path = seed.join("crates/munio-contracts/src/protection.rs");
    let baseline_protection = fs::read_to_string(&protection_path).map_err(|e| e.to_string())?;
    fs::write(
        &protection_path,
        format!(
            "{baseline_protection}\nimpl AssertedCustodySeal {{ pub fn leak() -> Self {{ Self {{ _private: () }} }} }}\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    let contracts_err = run_policy_check_clean_env(seed_str).err().ok_or_else(|| {
        "expected policy-check to reject ungated contracts token constructor".to_owned()
    })?;
    assert!(
        contracts_err.contains("unauthorized-contracts-custody-seal-construction"),
        "expected unauthorized-contracts-custody-seal-construction, got: {contracts_err}"
    );
    fs::write(&protection_path, &baseline_protection).map_err(|e| e.to_string())?;

    // Tampering with `crates/munio-custody/src/protection.rs` (adding a second non-test
    // `ProtectedEnvelopeBackend` implementor) also fails closed at the CLI boundary.
    let custody_protection_path = seed.join("crates/munio-custody/src/protection.rs");
    let baseline_custody_protection =
        fs::read_to_string(&custody_protection_path).map_err(|e| e.to_string())?;
    fs::write(
        &custody_protection_path,
        format!(
            "{baseline_custody_protection}\npub struct RogueBackend;\nimpl ProtectedEnvelopeBackend for RogueBackend {{}}\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    let backend_err = run_policy_check_clean_env(seed_str).err().ok_or_else(|| {
        "expected policy-check to reject rogue ProtectedEnvelopeBackend implementor".to_owned()
    })?;
    assert!(
        backend_err.contains("unauthorized-custody-backend-impl"),
        "expected unauthorized-custody-backend-impl, got: {backend_err}"
    );
    fs::write(&custody_protection_path, &baseline_custody_protection).map_err(|e| e.to_string())?;

    // Workspace `.cargo/config.toml` linker/runner overrides and nested `[target.<triple>.<lib>]`
    // `links` override tables fail closed at the CLI boundary.
    let cargo_cfg_path = seed.join(".cargo/config.toml");
    let baseline_cargo_cfg = fs::read_to_string(&cargo_cfg_path).map_err(|e| e.to_string())?;
    for (label, appendix, expected_err) in [
        (
            "target-linker",
            "\n[target.x86_64-unknown-linux-gnu]\nlinker = \"/tmp/fake-linker\"\n",
            "uninspected-custody-seal-rustc-override",
        ),
        (
            "target-runner-linux",
            "\n[target.x86_64-unknown-linux-gnu]\nrunner = \"/bin/true\"\n",
            "uninspected-custody-seal-rustc-override",
        ),
        (
            "target-runner-macos",
            "\n[target.aarch64-apple-darwin]\nrunner = \"/bin/true\"\n",
            "uninspected-custody-seal-rustc-override",
        ),
        (
            "target-runner-cfg-all",
            "\n[target.'cfg(all())']\nrunner = \"/bin/true\"\n",
            "uninspected-custody-seal-rustc-override",
        ),
        (
            "host-linker",
            "\n[host]\nlinker = \"/tmp/fake-linker\"\n",
            "uninspected-custody-seal-rustc-override",
        ),
        (
            "target-links-override-table",
            "\n[target.x86_64-unknown-linux-gnu.libfoo]\nrustc-flags = \"-l static=foo\"\n",
            "uninspected-custody-seal-cargo-config-section",
        ),
    ] {
        fs::write(&cargo_cfg_path, format!("{baseline_cargo_cfg}{appendix}"))
            .map_err(|e| e.to_string())?;
        match run_policy_check_clean_env(seed_str) {
            Err(err) => assert_eq!(
                err, expected_err,
                "expected `{expected_err}` for Cargo config case `{label}`"
            ),
            Ok(()) => {
                return Err(format!(
                    "expected policy-check rejection `{expected_err}` for Cargo config case `{label}`"
                ));
            }
        }
    }
    // Hijacked `[alias] xtask = "version"` in repository `.cargo/config.toml` fails closed when
    // validated by the prebuilt `xtask` binary from a neutral directory.
    fs::write(
        &cargo_cfg_path,
        "[alias]\nxtask = \"version\"\n\n[registry]\nglobal-min-publish-age = \"7 days\"\n\n[resolver]\nincompatible-publish-age = \"deny\"\n",
    )
    .map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "uninspected-custody-seal-cargo-config-alias"),
        Ok(()) => {
            return Err("expected policy-check rejection for hijacked xtask alias".to_owned());
        }
    }
    fs::write(&cargo_cfg_path, &baseline_cargo_cfg).map_err(|e| e.to_string())?;
    run_policy_check_clean_env(seed_str)?;

    // Start the allowlist test with an empty allowlist in the synthetic seed so adding
    // `munio-custody` without allowlisting fails closed first, then passes once allowlisted.
    let gates_path = seed.join("ci/gates.toml");
    let gates_baseline = fs::read_to_string(&gates_path).map_err(|e| e.to_string())?;
    let gates_empty_allowlist = gates_baseline.replacen(
        "allowed_crates = [\"munio-custody\"]",
        "allowed_crates = []",
        1,
    );
    fs::write(&gates_path, &gates_empty_allowlist).map_err(|e| e.to_string())?;

    // Add a second workspace crate enabling `custody-seal-gate` directly without allowlisting.
    fs::create_dir_all(seed.join("crates/munio-custody/src")).map_err(|e| e.to_string())?;
    fs::write(seed.join("crates/munio-custody/src/lib.rs"), "").map_err(|e| e.to_string())?;
    fs::write(
        seed.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/munio-contracts\", \"crates/munio-custody\", \"crates/munio-kernel\", \"crates/munio-execution\", \"crates/munio-agent-proto\"]\n\n[workspace.package]\nlicense = \"Apache-2.0\"\nrepository = \"https://github.com/anattix/munio\"\n\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        seed.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"munio-agent-proto\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n]\n\n[[package]]\nname = \"munio-contracts\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"munio-custody\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n]\n\n[[package]]\nname = \"munio-execution\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n \"munio-kernel\",\n]\n\n[[package]]\nname = \"munio-kernel\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n]\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        seed.join("crates/munio-custody/Cargo.toml"),
        "[package]\nname = \"munio-custody\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\nmunio-contracts = { path = \"../munio-contracts\", features = [\"custody-seal-gate\"] }\n",
    )
    .map_err(|e| e.to_string())?;

    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "unauthorized-custody-seal-gate-enabler"),
        Ok(()) => return Err("expected unauthorized-custody-seal-gate-enabler".to_owned()),
    }

    // Renamed optional dependency forwarding `mc?/custody-seal-gate` is also caught.
    fs::write(
        seed.join("crates/munio-custody/Cargo.toml"),
        "[package]\nname = \"munio-custody\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[features]\nseal = [\"mc?/custody-seal-gate\"]\n\n[dependencies]\nmc = { package = \"munio-contracts\", path = \"../munio-contracts\", optional = true }\n",
    )
    .map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "unauthorized-custody-seal-gate-enabler"),
        Ok(()) => {
            return Err(
                "expected unauthorized-custody-seal-gate-enabler for renamed optional dep"
                    .to_owned(),
            );
        }
    }

    // Explicitly allowlisting `munio-custody` in `ci/gates.toml` permits it.
    let allowlisted = gates_empty_allowlist.replacen(
        "allowed_crates = []",
        "allowed_crates = [\"munio-custody\"]",
        1,
    );
    fs::write(&gates_path, allowlisted).map_err(|e| e.to_string())?;
    run_policy_check_clean_env(seed_str)?;

    // Enabling `custody-seal-gate` in `munio-contracts` default features fails closed.
    fs::write(
        seed.join("crates/munio-contracts/Cargo.toml"),
        "[package]\nname = \"munio-contracts\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[features]\ndefault = [\"custody-seal-gate\"]\ncustody-seal-gate = []\n",
    )
    .map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "custody-seal-gate-enabled-by-default"),
        Ok(()) => return Err("expected custody-seal-gate-enabled-by-default".to_owned()),
    }

    Ok(())
}

#[test]
fn policy_check_rejects_kani_proofs_child_tables_and_metadata_drift() -> Result<(), String> {
    let seed = make_temp_seed("kani-proofs-child-tables-e2e")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;
    let gates_path = seed.join("ci/gates.toml");
    let baseline_gates = fs::read_to_string(&gates_path).map_err(|e| e.to_string())?;

    run_policy_check_clean_env(seed_str)?;

    let appendix_cases = [
        (
            "retired-owner-child",
            "\n[gates.kani_proofs.cover_exempt_owner]\nnetwork = \"none\"\nvalue = \"safety\"\n",
            "child table `[gates.kani_proofs.cover_exempt_owner]` is forbidden",
        ),
        (
            "retired-issue-child",
            "\n[gates.kani_proofs.cover_exempt_tracking_issue]\nnetwork = \"none\"\nvalue = \"#14\"\n",
            "child table `[gates.kani_proofs.cover_exempt_tracking_issue]` is forbidden",
        ),
        (
            "retired-date-child",
            "\n[gates.kani_proofs.cover_exempt_review_date]\nnetwork = \"none\"\nvalue = \"2027-03-01\"\n",
            "child table `[gates.kani_proofs.cover_exempt_review_date]` is forbidden",
        ),
        (
            "unknown-bare-child",
            "\n[gates.kani_proofs.unknown_child]\nnetwork = \"none\"\n",
            "child table `[gates.kani_proofs.unknown_child]` is forbidden",
        ),
        (
            "unknown-double-quoted-child",
            "\n[gates.kani_proofs.\"unknown_child\"]\nnetwork = \"none\"\n",
            "child table `[gates.kani_proofs.\"unknown_child\"]` is forbidden",
        ),
        (
            "unknown-single-quoted-child",
            "\n[gates.kani_proofs.'unknown_child']\nnetwork = \"none\"\n",
            "child table `[gates.kani_proofs.'unknown_child']` is forbidden",
        ),
        (
            "array-of-tables-child",
            "\n[[gates.kani_proofs.cover_exempt_owner]]\nnetwork = \"none\"\nvalue = \"safety\"\n",
            "child table `[[gates.kani_proofs.cover_exempt_owner]]` is forbidden",
        ),
        (
            "gates-parent-dotted-key",
            "\n[gates]\nkani_proofs.unknown_child = true\n",
            "dotted or inline table definition `kani_proofs.unknown_child` is forbidden",
        ),
    ];

    for (case_name, snippet, expected_substr) in appendix_cases {
        fs::write(&gates_path, format!("{baseline_gates}{snippet}")).map_err(|e| e.to_string())?;
        match run_policy_check_clean_env(seed_str) {
            Err(err) => assert!(
                err.contains(expected_substr),
                "case `{case_name}`: expected error containing `{expected_substr}`, got `{err}`"
            ),
            Ok(()) => {
                return Err(format!(
                    "case `{case_name}`: expected policy-check rejection containing `{expected_substr}`"
                ));
            }
        }
    }

    let kani_section_start = baseline_gates
        .find("[gates.kani_proofs]")
        .ok_or_else(|| "baseline ci/gates.toml missing [gates.kani_proofs]".to_owned())?;
    let (before_kani, from_kani) = baseline_gates.split_at(kani_section_start);

    for (case_name, from, to, expected_substr) in [
        (
            "command-drift",
            "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
            "command = [\"cargo\", \"xtask\", \"policy-check\"]",
            "`command` must be",
        ),
        (
            "expected-exit-drift",
            "expected_exit = 0",
            "expected_exit = 2",
            "`expected_exit` must be `0`",
        ),
        (
            "required-at-drift",
            "required_at = [\"every-change\", \"release\"]",
            "required_at = [\"release\"]",
            "`required_at` must include `\"every-change\"`",
        ),
        (
            "precondition-drift",
            "precondition = \"locked-toolchain-and-kani-verifier-provisioned\"",
            "precondition = \"none\"",
            "`precondition` must be",
        ),
        (
            "missing-input-result-drift",
            "missing_input_result = \"blocked\"",
            "missing_input_result = \"skip\"",
            "`missing_input_result` must be `\"blocked\"`",
        ),
        (
            "setup-teardown-headroom-missing",
            "setup_teardown_headroom_seconds = 1200\n",
            "",
            "`setup_teardown_headroom_seconds`",
        ),
        (
            "setup-teardown-headroom-zero",
            "setup_teardown_headroom_seconds = 1200",
            "setup_teardown_headroom_seconds = 0",
            "`setup_teardown_headroom_seconds`",
        ),
        (
            "setup-teardown-headroom-budget-overflow",
            "setup_teardown_headroom_seconds = 1200",
            "setup_teardown_headroom_seconds = 4000",
            "kani-shard-timeout-budget-exceeded",
        ),
    ] {
        let mutated_kani = from_kani.replacen(from, to, 1);
        assert_ne!(
            mutated_kani, from_kani,
            "case `{case_name}` failed to mutate [gates.kani_proofs] in baseline ci/gates.toml"
        );
        let mutated = format!("{before_kani}{mutated_kani}");
        fs::write(&gates_path, mutated).map_err(|e| e.to_string())?;
        match run_policy_check_clean_env(seed_str) {
            Err(err) => assert!(
                err.contains(expected_substr),
                "case `{case_name}`: expected error containing `{expected_substr}`, got `{err}`"
            ),
            Ok(()) => {
                return Err(format!(
                    "case `{case_name}`: expected policy-check rejection containing `{expected_substr}`"
                ));
            }
        }
    }

    fs::write(&gates_path, &baseline_gates).map_err(|e| e.to_string())?;
    run_policy_check_clean_env(seed_str)?;

    // Also verify policy-check fails closed when the CI Kani matrix shard timeout cannot cover
    // the worst-case shard harness budget plus setup/teardown headroom.
    let ci_path = seed.join(".github/workflows/ci.yml");
    let baseline_ci = fs::read_to_string(&ci_path).map_err(|e| e.to_string())?;
    let kani_job_idx = baseline_ci
        .find("  kani-proofs-matrix:\n")
        .ok_or_else(|| "baseline ci.yml missing kani-proofs-matrix job".to_owned())?;
    let (before_job, from_job) = baseline_ci.split_at(kani_job_idx);
    let tight_job = from_job.replacen("timeout-minutes: 120", "timeout-minutes: 10", 1);
    assert_ne!(
        tight_job, from_job,
        "failed to mutate kani-proofs-matrix timeout-minutes in baseline ci.yml"
    );
    fs::write(&ci_path, format!("{before_job}{tight_job}")).map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert!(
            err.contains("kani-shard-timeout-budget-exceeded"),
            "expected kani-shard-timeout-budget-exceeded, got `{err}`"
        ),
        Ok(()) => {
            return Err("expected policy-check to reject undersized Kani shard timeout".to_owned());
        }
    }

    fs::write(&ci_path, &baseline_ci).map_err(|e| e.to_string())?;
    run_policy_check_clean_env(seed_str)?;
    Ok(())
}

#[test]
fn asserted_custody_seal_compile_fail_diagnostics_match_private_field() -> Result<(), String> {
    let root = repo_root()?;
    let tmp = create_private_temp_dir("munio-seal-rustc-diag")?;
    let _guard = TempDirGuard(tmp.clone());
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| std::ffi::OsString::from("rustc"));
    let contracts_lib = root.join("crates/munio-contracts/src/lib.rs");

    let build_rlib = |out_name: &str, enable_gate: bool| -> Result<PathBuf, String> {
        let out_path = tmp.join(out_name);
        let mut cmd = Command::new(&rustc);
        cmd.args([
            "--edition=2024",
            "--crate-name",
            "munio_contracts",
            "--crate-type",
            "lib",
        ]);
        if enable_gate {
            cmd.args(["--cfg", "feature=\"custody-seal-gate\""]);
        }
        cmd.arg(&contracts_lib).arg("-o").arg(&out_path);
        let output = cmd
            .output()
            .map_err(|e| format!("spawn rustc for {out_name}: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "failed to compile {out_name}: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok(out_path)
    };

    let default_rlib = build_rlib("libmunio_contracts_default.rlib", false)?;
    let gated_rlib = build_rlib("libmunio_contracts_gated.rlib", true)?;

    let compile_probe =
        |label: &str, rlib: &Path, src: &str| -> Result<std::process::Output, String> {
            let src_path = tmp.join(format!("{label}.rs"));
            let out_path = tmp.join(format!("lib{label}.rlib"));
            fs::write(&src_path, src).map_err(|e| format!("write probe {label}: {e}"))?;
            let mut extern_arg = std::ffi::OsString::from("munio_contracts=");
            extern_arg.push(rlib);
            Command::new(&rustc)
                .args(["--edition=2024", "--crate-type", "lib", "--extern"])
                .arg(&extern_arg)
                .arg(&src_path)
                .arg("-o")
                .arg(&out_path)
                .output()
                .map_err(|e| format!("spawn rustc for probe {label}: {e}"))
        };

    // Positive controls verify imports, crate wiring, and gated constant availability.
    let ok_default = compile_probe(
        "ok_default",
        &default_rlib,
        "use munio_contracts::protection::AssertedCustodySeal;\npub fn accept(_s: &AssertedCustodySeal) {}\n",
    )?;
    if !ok_default.status.success() {
        return Err(format!(
            "default positive control failed: {}",
            String::from_utf8_lossy(&ok_default.stderr)
        ));
    }
    let ok_gated = compile_probe(
        "ok_gated",
        &gated_rlib,
        "use munio_contracts::protection::AssertedCustodySeal;\npub fn token() -> AssertedCustodySeal { AssertedCustodySeal::ASSERTED_SEAL }\n",
    )?;
    if !ok_gated.status.success() {
        return Err(format!(
            "gated positive control failed: {}",
            String::from_utf8_lossy(&ok_gated.stderr)
        ));
    }

    // Direct struct literal construction must fail specifically with Rust's private-field error
    // (`E0451`) on `_private` under both default features and `custody-seal-gate`.
    for (mode, rlib) in [("default", &default_rlib), ("gated", &gated_rlib)] {
        let explicit_field = compile_probe(
            &format!("explicit_private_{mode}"),
            rlib,
            "use munio_contracts::protection::AssertedCustodySeal;\npub fn forge() -> AssertedCustodySeal { AssertedCustodySeal { _private: () } }\n",
        )?;
        assert!(
            !explicit_field.status.success(),
            "explicit _private literal must fail under {mode}"
        );
        let stderr = String::from_utf8_lossy(&explicit_field.stderr);
        assert!(
            stderr.contains("E0451") && stderr.contains("_private") && stderr.contains("private"),
            "expected E0451 private-field diagnostic for _private under {mode}, got:\n{stderr}"
        );

        let empty_braces = compile_probe(
            &format!("empty_braces_{mode}"),
            rlib,
            "use munio_contracts::protection::AssertedCustodySeal;\npub fn forge() -> AssertedCustodySeal { AssertedCustodySeal {} }\n",
        )?;
        assert!(
            !empty_braces.status.success(),
            "empty-braces literal must fail under {mode}"
        );
        let empty_stderr = String::from_utf8_lossy(&empty_braces.stderr);
        assert!(
            empty_stderr.contains("cannot construct `AssertedCustodySeal`")
                && empty_stderr.contains("private fields"),
            "expected private-fields struct literal diagnostic for empty braces under {mode}, got:\n{empty_stderr}"
        );

        let test_helper = compile_probe(
            &format!("test_helper_{mode}"),
            rlib,
            "use munio_contracts::protection::AssertedCustodySeal;\npub fn forge() -> AssertedCustodySeal { AssertedCustodySeal::for_unit_tests() }\n",
        )?;
        assert!(
            !test_helper.status.success(),
            "for_unit_tests() must fail under {mode}"
        );
        let helper_stderr = String::from_utf8_lossy(&test_helper.stderr);
        assert!(
            helper_stderr.contains("E0599") && helper_stderr.contains("for_unit_tests"),
            "expected E0599 missing-item diagnostic for for_unit_tests under {mode}, got:\n{helper_stderr}"
        );
    }

    // Under default features, `ASSERTED_SEAL` itself is absent (`E0599`).
    let ungated_const = compile_probe(
        "ungated_const",
        &default_rlib,
        "use munio_contracts::protection::AssertedCustodySeal;\npub fn forge() -> AssertedCustodySeal { AssertedCustodySeal::ASSERTED_SEAL }\n",
    )?;
    assert!(
        !ungated_const.status.success(),
        "ASSERTED_SEAL must fail under default features"
    );
    let ungated_stderr = String::from_utf8_lossy(&ungated_const.stderr);
    assert!(
        ungated_stderr.contains("E0599") && ungated_stderr.contains("ASSERTED_SEAL"),
        "expected E0599 missing-item diagnostic for ungated ASSERTED_SEAL, got:\n{ungated_stderr}"
    );

    Ok(())
}

#[test]
fn policy_check_rejects_lifetime_adjacent_smuggling_and_aligns_cargo_config_subset()
-> Result<(), String> {
    let root = repo_root()?;
    let action_src =
        fs::read_to_string(root.join(".github/actions/verify-cargo-config/action.yml"))
            .map_err(|e| format!("read verify-cargo-config action: {e}"))?;
    assert!(
        action_src.contains("immutable pull request base commit")
            && action_src.contains("ci/scripts/verify-cargo-config.py")
            && action_src.contains("ci/cargo-baseline.toml")
            && action_src.contains("munio/gatekeeper"),
        "verify-cargo-config action description must document base-commit loading of verifier/baseline and out-of-band gatekeeper authority"
    );

    let seed = make_temp_seed("lifetime-smuggle-and-cargo-subset")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;

    // Behavioral execution tests for `ci/scripts/verify-cargo-config.py` (neutral cwd,
    // separate trusted `--baseline` outside the candidate workspace, and negative meta-test).
    let run_pre_cargo_script = |script: &Path,
                                workspace: &Path,
                                baseline: &Path|
     -> Result<std::process::Output, String> {
        let neutral_cwd = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let python = if cfg!(windows) { "python" } else { "python3" };
        Command::new(python)
            .current_dir(&neutral_cwd)
            .arg(script)
            .arg("--workspace")
            .arg(workspace)
            .arg("--baseline")
            .arg(baseline)
            .output()
            .map_err(|e| format!("spawn {python} verify-cargo-config.py: {e}"))
    };
    let trusted_script = root.join("ci/scripts/verify-cargo-config.py");
    let trusted_baseline = root.join("ci/cargo-baseline.toml");
    let ok_py = run_pre_cargo_script(&trusted_script, &seed, &trusted_baseline)?;
    assert!(
        ok_py.status.success(),
        "verify-cargo-config.py must pass on clean seed workspace: {}",
        String::from_utf8_lossy(&ok_py.stderr)
    );

    // Baseline checked-in `.cargo/config.toml` (matching `ci/cargo-baseline.toml`) passes.
    let cargo_cfg_path = seed.join(".cargo/config.toml");
    let toolchain_path = seed.join("rust-toolchain.toml");
    let baseline_path = seed.join("ci/cargo-baseline.toml");
    let baseline_cargo_cfg = fs::read_to_string(&cargo_cfg_path).map_err(|e| e.to_string())?;
    let baseline_toolchain = fs::read_to_string(&toolchain_path).map_err(|e| e.to_string())?;
    let baseline_manifest = fs::read_to_string(&baseline_path).map_err(|e| e.to_string())?;
    run_policy_check_clean_env(seed_str)?;

    // Modifying `.cargo/config.toml` without updating `ci/cargo-baseline.toml` fails closed
    // in both `xtask policy-check` and `verify-cargo-config.py`.
    fs::write(
        &cargo_cfg_path,
        format!("{baseline_cargo_cfg}\n[build]\npipelining = true\n"),
    )
    .map_err(|e| e.to_string())?;
    let drifted_cfg_py = run_pre_cargo_script(&trusted_script, &seed, &trusted_baseline)?;
    assert!(
        !drifted_cfg_py.status.success()
            && String::from_utf8_lossy(&drifted_cfg_py.stderr).contains(".cargo/config.toml"),
        "verify-cargo-config.py must reject drifted .cargo/config.toml"
    );

    // Negative meta-test: disabling comparison in a tampered script causes the drifted workspace
    // to wrongly pass, and `xtask policy-check` rejects the tampered script via pinned digest.
    let script_path_in_seed = seed.join("ci/scripts/verify-cargo-config.py");
    let original_script_src =
        fs::read_to_string(&script_path_in_seed).map_err(|e| e.to_string())?;
    let tampered_script_src = original_script_src.replace(
        "if parsed_config != baseline[\"cargo_config\"]:",
        "if False:",
    );
    assert_ne!(
        tampered_script_src, original_script_src,
        "expected verify-cargo-config.py comparison branch to exist"
    );
    let tampered_script_dir = create_private_temp_dir("munio-tampered-pre-cargo")?;
    let _tampered_guard = TempDirGuard(tampered_script_dir.clone());
    let tampered_script_file = tampered_script_dir.join("verify-cargo-config.py");
    fs::write(&tampered_script_file, &tampered_script_src).map_err(|e| e.to_string())?;
    let tampered_py = run_pre_cargo_script(&tampered_script_file, &seed, &trusted_baseline)?;
    assert!(
        tampered_py.status.success(),
        "negative meta-test expects disabled-comparison script to miss drifted .cargo/config.toml"
    );
    fs::write(&cargo_cfg_path, &baseline_cargo_cfg).map_err(|e| e.to_string())?;
    fs::write(&script_path_in_seed, &tampered_script_src).map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "pre-cargo-script-digest-mismatch"),
        Ok(()) => {
            return Err(
                "expected policy-check rejection for tampered verify-cargo-config.py".to_owned(),
            );
        }
    }
    fs::write(&script_path_in_seed, &original_script_src).map_err(|e| e.to_string())?;

    // Behavioral rejections in `verify-cargo-config.py`: drifted toolchain, drifted candidate
    // baseline, nested `.cargo`, legacy `rust-toolchain`, and symlinked `.cargo/config.toml`.
    fs::write(
        &toolchain_path,
        baseline_toolchain.replace("1.100.1", "1.99.0"),
    )
    .map_err(|e| e.to_string())?;
    let drifted_tc_py = run_pre_cargo_script(&trusted_script, &seed, &trusted_baseline)?;
    assert!(
        !drifted_tc_py.status.success()
            && String::from_utf8_lossy(&drifted_tc_py.stderr).contains("rust-toolchain.toml"),
        "verify-cargo-config.py must reject drifted rust-toolchain.toml"
    );
    fs::write(&toolchain_path, &baseline_toolchain).map_err(|e| e.to_string())?;

    fs::write(
        &baseline_path,
        baseline_manifest.replace("7 days", "14 days"),
    )
    .map_err(|e| e.to_string())?;
    let drifted_cand_bl_py = run_pre_cargo_script(&trusted_script, &seed, &trusted_baseline)?;
    assert!(
        !drifted_cand_bl_py.status.success()
            && String::from_utf8_lossy(&drifted_cand_bl_py.stderr)
                .contains("ci/cargo-baseline.toml"),
        "verify-cargo-config.py must reject drifted candidate ci/cargo-baseline.toml against trusted baseline"
    );
    fs::write(&baseline_path, &baseline_manifest).map_err(|e| e.to_string())?;

    let nested_cargo_dir = seed.join("crates/.cargo");
    fs::create_dir_all(&nested_cargo_dir).map_err(|e| e.to_string())?;
    fs::write(nested_cargo_dir.join("config.toml"), "[alias]\n").map_err(|e| e.to_string())?;
    let nested_py = run_pre_cargo_script(&trusted_script, &seed, &trusted_baseline)?;
    assert!(
        !nested_py.status.success()
            && String::from_utf8_lossy(&nested_py.stderr).contains("unexpected .cargo"),
        "verify-cargo-config.py must reject nested .cargo directory"
    );
    fs::remove_dir_all(&nested_cargo_dir).map_err(|e| e.to_string())?;

    let legacy_tc = seed.join("rust-toolchain");
    fs::write(&legacy_tc, "1.100.1\n").map_err(|e| e.to_string())?;
    let legacy_py = run_pre_cargo_script(&trusted_script, &seed, &trusted_baseline)?;
    assert!(
        !legacy_py.status.success()
            && String::from_utf8_lossy(&legacy_py.stderr).contains("legacy rust-toolchain"),
        "verify-cargo-config.py must reject legacy rust-toolchain file"
    );
    fs::remove_file(&legacy_tc).map_err(|e| e.to_string())?;

    #[cfg(unix)]
    {
        let symlink_target = tampered_script_dir.join("target-config.toml");
        fs::write(&symlink_target, &baseline_cargo_cfg).map_err(|e| e.to_string())?;
        fs::remove_file(&cargo_cfg_path).map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(&symlink_target, &cargo_cfg_path)
            .map_err(|e| format!("create symlink: {e}"))?;
        let symlink_py = run_pre_cargo_script(&trusted_script, &seed, &trusted_baseline)?;
        assert!(
            !symlink_py.status.success()
                && String::from_utf8_lossy(&symlink_py.stderr).contains("regular non-symlink"),
            "verify-cargo-config.py must reject symlinked .cargo/config.toml"
        );
        fs::remove_file(&cargo_cfg_path).map_err(|e| e.to_string())?;
        fs::write(&cargo_cfg_path, &baseline_cargo_cfg).map_err(|e| e.to_string())?;
    }

    // Re-apply `.cargo/config.toml` drift to confirm `xtask policy-check` also fails closed.
    fs::write(
        &cargo_cfg_path,
        format!("{baseline_cargo_cfg}\n[build]\npipelining = true\n"),
    )
    .map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "cargo-baseline-config-drift"),
        Ok(()) => {
            return Err(
                "expected policy-check rejection for cargo-baseline-config-drift".to_owned(),
            );
        }
    }

    // Updating both `.cargo/config.toml` and `ci/cargo-baseline.toml` with a reviewed key
    // (`build.pipelining`) passes, while adding `build.target-dir` still fails closed.
    fs::write(
        &baseline_path,
        format!("{baseline_manifest}\n[cargo_config.build]\npipelining = true\n"),
    )
    .map_err(|e| e.to_string())?;
    run_policy_check_clean_env(seed_str)?;

    fs::write(
        &cargo_cfg_path,
        format!("{baseline_cargo_cfg}\n[build]\ntarget-dir = \"/tmp/override\"\n"),
    )
    .map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "uninspected-custody-seal-cargo-config-section"),
        Ok(()) => {
            return Err("expected policy-check rejection for build.target-dir".to_owned());
        }
    }
    fs::write(&cargo_cfg_path, &baseline_cargo_cfg).map_err(|e| e.to_string())?;
    fs::write(&baseline_path, &baseline_manifest).map_err(|e| e.to_string())?;

    // Add a non-allowlisted workspace crate to verify end-to-end lifetime-adjacent scanning.
    fs::create_dir_all(seed.join("crates/munio-sample/src")).map_err(|e| e.to_string())?;
    fs::write(
        seed.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/munio-contracts\", \"crates/munio-custody\", \"crates/munio-kernel\", \"crates/munio-execution\", \"crates/munio-agent-proto\", \"crates/munio-sample\"]\n\n[workspace.package]\nlicense = \"Apache-2.0\"\nrepository = \"https://github.com/anattix/munio\"\n\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
    )
    .map_err(|e| e.to_string())?;
    let mut updated_crates =
        fs::read_to_string(seed.join("governance/crates.toml")).map_err(|e| e.to_string())?;
    updated_crates.push_str(concat!(
        "\n[[crates]]\n",
        "package = \"munio-sample\"\n",
        "path = \"crates/munio-sample\"\n",
        "area = \"contracts\"\n",
        "role = \"library\"\n",
        "maturity = \"unassessed\"\n",
        "since = \"unreleased\"\n",
        "summary = \"Synthetic lifetime scanner test fixture crate\"\n",
        "limitations = \"\"\n",
    ));
    fs::write(seed.join("governance/crates.toml"), updated_crates).map_err(|e| e.to_string())?;
    fs::write(
        seed.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"munio-agent-proto\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n]\n\n[[package]]\nname = \"munio-contracts\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"munio-custody\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n]\n\n[[package]]\nname = \"munio-execution\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n \"munio-kernel\",\n]\n\n[[package]]\nname = \"munio-kernel\"\nversion = \"0.1.0\"\ndependencies = [\n \"munio-contracts\",\n]\n\n[[package]]\nname = \"munio-sample\"\nversion = \"0.1.0\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        seed.join("crates/munio-sample/Cargo.toml"),
        "[package]\nname = \"munio-sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense.workspace = true\n\n[lints]\nworkspace = true\n",
    )
    .map_err(|e| e.to_string())?;
    let sample_lib = seed.join("crates/munio-sample/src/lib.rs");
    fs::write(&sample_lib, "pub fn placeholder() {}\n").map_err(|e| e.to_string())?;
    run_docs_status_clean_env(&["--root", seed_str, "--write"])?;

    // Benign Rust 2024 lifetime, raw-lifetime, loop-label, and lifetime-adjacent string macro
    // forms pass cleanly.
    fs::write(
        &sample_lib,
        "macro_rules! m { ($l:lifetime $s:literal) => {}; }\n\
         m!('r\"a\\\"\");\n\
         m!('r#b\"a\\\"\");\n\
         pub fn ok<'a, 'r#use>(x: &'a str, _: &'r#use str) -> impl Copy + use<'a, 'r#use> {\n\
             'r: loop { break 'r; }\n\
             'r#match: loop { break 'r#match; }\n\
             x.len()\n\
         }\n",
    )
    .map_err(|e| e.to_string())?;
    run_policy_check_clean_env(seed_str)?;

    // Lifetime-adjacent smuggling of restricted custody-seal identifiers fails closed.
    for lt in ["'r", "'br", "'cr", "'r#r"] {
        fs::write(
            &sample_lib,
            format!(
                "macro_rules! m {{ ($l:lifetime $s:literal) => {{}}; ($s:literal) => {{}}; }}\n\
                 pub fn bad() {{\n\
                     m!({lt}\"a\\\"\");\n\
                     let _ = ASSERTED_SEAL;\n\
                     m!(\"\\\"\");\n\
                 }}\n"
            ),
        )
        .map_err(|e| e.to_string())?;
        match run_policy_check_clean_env(seed_str) {
            Err(err) => assert_eq!(
                err, "unauthorized-custody-seal-source-usage",
                "expected custody-seal rejection for lifetime `{lt}`"
            ),
            Ok(()) => {
                return Err(format!(
                    "expected policy-check custody-seal rejection for lifetime `{lt}`"
                ));
            }
        }

        // Lifetime-adjacent smuggling of `unsafe` also fails closed.
        fs::write(
            &sample_lib,
            format!(
                "macro_rules! m {{ ($l:lifetime $s:literal) => {{}}; ($s:literal) => {{}}; }}\n\
                 pub fn bad_u() {{\n\
                     m!({lt}\"a\\\"\");\n\
                     unsafe {{}}\n\
                     m!(\"\\\"\");\n\
                 }}\n"
            ),
        )
        .map_err(|e| e.to_string())?;
        match run_policy_check_clean_env(seed_str) {
            Err(err) => assert_eq!(
                err, "unauthorized-unsafe-code",
                "expected unsafe rejection for lifetime `{lt}`"
            ),
            Ok(()) => {
                return Err(format!(
                    "expected policy-check unsafe rejection for lifetime `{lt}`"
                ));
            }
        }
    }

    Ok(())
}

#[test]
fn policy_check_rejects_toolchain_and_cargo_dir_overrides_and_executes_gates_contract()
-> Result<(), String> {
    let root = repo_root()?;
    let seed = make_temp_seed("toolchain-cargo-dir-and-gates-contract")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;

    // Baseline seed passes cleanly.
    run_policy_check_clean_env(seed_str)?;

    // 1. `rust-toolchain.toml` path override fails closed before invoking Cargo.
    let toolchain_path = seed.join("rust-toolchain.toml");
    let baseline_toolchain = fs::read_to_string(&toolchain_path).map_err(|e| e.to_string())?;
    fs::write(
        &toolchain_path,
        "[toolchain]\npath = \"/tmp/fake-toolchain\"\n",
    )
    .map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "uninspected-rust-toolchain-path-override"),
        Ok(()) => {
            return Err(
                "expected policy-check rejection for rust-toolchain path override".to_owned(),
            );
        }
    }
    fs::write(&toolchain_path, &baseline_toolchain).map_err(|e| e.to_string())?;

    // 2. Legacy `rust-toolchain` and nested `rust-toolchain.toml` fail closed.
    fs::write(seed.join("rust-toolchain"), "1.100.1\n").map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "unexpected-legacy-rust-toolchain"),
        Ok(()) => {
            return Err("expected policy-check rejection for legacy rust-toolchain".to_owned());
        }
    }
    fs::remove_file(seed.join("rust-toolchain")).map_err(|e| e.to_string())?;

    let nested_toolchain = seed.join("crates/munio-contracts/rust-toolchain.toml");
    fs::write(&nested_toolchain, &baseline_toolchain).map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "uninspected-nested-rust-toolchain"),
        Ok(()) => {
            return Err(
                "expected policy-check rejection for nested rust-toolchain.toml".to_owned(),
            );
        }
    }
    fs::remove_file(&nested_toolchain).map_err(|e| e.to_string())?;

    #[cfg(unix)]
    {
        let target_tc = seed.join("target-toolchain.toml");
        fs::write(&target_tc, &baseline_toolchain).map_err(|e| e.to_string())?;
        fs::remove_file(&toolchain_path).map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(&target_tc, &toolchain_path).map_err(|e| e.to_string())?;
        match run_policy_check_clean_env(seed_str) {
            Err(err) => assert_eq!(err, "symlink-in-rust-toolchain"),
            Ok(()) => {
                return Err(
                    "expected policy-check rejection for symlinked rust-toolchain.toml".to_owned(),
                );
            }
        }
        fs::remove_file(&toolchain_path).map_err(|e| e.to_string())?;
        fs::remove_file(&target_tc).map_err(|e| e.to_string())?;
        fs::write(&toolchain_path, &baseline_toolchain).map_err(|e| e.to_string())?;
    }

    // 3. Root `.cargo/` unexpected entry and non-regular allowlisted entry fail closed.
    let extra_cargo = seed.join(".cargo/extra.toml");
    fs::write(&extra_cargo, "[net]\noffline = true\n").map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "unexpected-cargo-dir-entry"),
        Ok(()) => {
            return Err("expected policy-check rejection for unexpected .cargo entry".to_owned());
        }
    }
    fs::remove_file(&extra_cargo).map_err(|e| e.to_string())?;

    let mutants_dir = seed.join(".cargo/mutants.toml");
    fs::create_dir_all(&mutants_dir).map_err(|e| e.to_string())?;
    match run_policy_check_clean_env(seed_str) {
        Err(err) => assert_eq!(err, "unexpected-cargo-dir-entry"),
        Ok(()) => {
            return Err(
                "expected policy-check rejection for non-regular .cargo/mutants.toml".to_owned(),
            );
        }
    }
    fs::remove_dir_all(&mutants_dir).map_err(|e| e.to_string())?;

    // 4. Parse real `ci/gates.toml` `[gates.custody_seal_gate]` contract, materialize `command`
    // placeholders (`${xtask_bin}`, `${GITHUB_WORKSPACE}`), and execute it from a neutral cwd.
    let gates_raw = fs::read_to_string(root.join("ci/gates.toml"))
        .map_err(|e| format!("read gates.toml: {e}"))?;
    let mut in_section = false;
    let mut target_dir_placeholder: Option<String> = None;
    let mut build_command_template: Option<Vec<String>> = None;
    let mut binary_placeholder: Option<String> = None;
    let mut workspace_placeholder: Option<String> = None;
    let mut neutral_cwd: Option<String> = None;
    let mut command_template: Option<Vec<String>> = None;
    for raw_line in gates_raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == "[gates.custody_seal_gate]";
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "target_dir_placeholder" => {
                    target_dir_placeholder = val
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .map(str::to_owned);
                }
                "build_command" => {
                    let inner = val
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .ok_or_else(|| "invalid-gates-build-command-array".to_owned())?;
                    let mut parts = Vec::new();
                    for item in inner.split(',') {
                        let trimmed = item.trim();
                        let unquoted = trimmed
                            .strip_prefix('"')
                            .and_then(|s| s.strip_suffix('"'))
                            .ok_or_else(|| "invalid-gates-build-command-item".to_owned())?;
                        parts.push(unquoted.to_owned());
                    }
                    build_command_template = Some(parts);
                }
                "binary_placeholder" => {
                    binary_placeholder = val
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .map(str::to_owned);
                }
                "workspace_placeholder" => {
                    workspace_placeholder = val
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .map(str::to_owned);
                }
                "neutral_working_directory" => {
                    neutral_cwd = val
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .map(str::to_owned);
                }
                "command" => {
                    let inner = val
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .ok_or_else(|| "invalid-gates-command-array".to_owned())?;
                    let mut parts = Vec::new();
                    for item in inner.split(',') {
                        let trimmed = item.trim();
                        let unquoted = trimmed
                            .strip_prefix('"')
                            .and_then(|s| s.strip_suffix('"'))
                            .ok_or_else(|| "invalid-gates-command-item".to_owned())?;
                        parts.push(unquoted.to_owned());
                    }
                    command_template = Some(parts);
                }
                _ => {}
            }
        }
    }
    let target_dir_ph =
        target_dir_placeholder.ok_or_else(|| "missing-target-dir-placeholder".to_owned())?;
    let build_template =
        build_command_template.ok_or_else(|| "missing-build-command-template".to_owned())?;
    let bin_ph = binary_placeholder.ok_or_else(|| "missing-binary-placeholder".to_owned())?;
    let ws_ph = workspace_placeholder.ok_or_else(|| "missing-workspace-placeholder".to_owned())?;
    let neutral_dir_str = neutral_cwd.ok_or_else(|| "missing-neutral-cwd".to_owned())?;
    let template = command_template.ok_or_else(|| "missing-command-template".to_owned())?;
    assert_eq!(target_dir_ph, "${xtask_target_dir}");
    assert_eq!(
        build_template,
        vec![
            "cargo",
            "build",
            "--locked",
            "--profile",
            "dev",
            "--target-dir",
            "${xtask_target_dir}",
            "--package",
            "xtask",
            "--bin",
            "xtask",
        ]
    );
    assert_eq!(bin_ph, "${xtask_bin}");
    assert_eq!(ws_ph, "${GITHUB_WORKSPACE}");
    assert_eq!(neutral_dir_str, "/tmp");

    let xtask_bin = env!("CARGO_BIN_EXE_xtask");
    let materialized: Vec<String> = template
        .iter()
        .map(|arg| {
            if arg == &bin_ph {
                xtask_bin.to_owned()
            } else if arg == &ws_ph {
                seed_str.to_owned()
            } else {
                arg.clone()
            }
        })
        .collect();
    assert_eq!(
        materialized,
        vec![
            xtask_bin.to_owned(),
            "policy-check".to_owned(),
            "--root".to_owned(),
            seed_str.to_owned()
        ]
    );
    let exec_cwd = if Path::new(&neutral_dir_str).is_dir() {
        PathBuf::from(&neutral_dir_str)
    } else {
        std::env::temp_dir()
    };
    let mut cmd = Command::new(&materialized[0]);
    cmd.args(&materialized[1..]).current_dir(&exec_cwd);
    for (k, _) in std::env::vars() {
        let upper = k.to_ascii_uppercase();
        if upper == "RUSTFLAGS"
            || upper == "CARGO_ENCODED_RUSTFLAGS"
            || upper == "RUSTC_WRAPPER"
            || upper == "RUSTC_WORKSPACE_WRAPPER"
            || upper == "RUSTUP_TOOLCHAIN"
            || upper.starts_with("CARGO_TARGET_")
            || upper.starts_with("CARGO_BUILD_")
            || upper.starts_with("CARGO_UNSTABLE_")
            || upper.starts_with("CARGO_PROFILE_")
        {
            cmd.env_remove(&k);
        }
    }
    let output = cmd
        .output()
        .map_err(|e| format!("spawn materialized custody_seal_gate command: {e}"))?;
    assert!(
        output.status.success(),
        "materialized custody_seal_gate command failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn policy_check_fails_closed_on_ambient_ancestor_and_cargo_home_patch_configs() -> Result<(), String>
{
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let root = repo_root()?;
    let root_str = root
        .to_str()
        .ok_or_else(|| "non-utf8-repo-root".to_owned())?;
    let dir = create_private_temp_dir("munio-ambient-meta-e2e")?;
    let _dir_guard = TempDirGuard(dir.clone());

    // 1. Ancestor `.cargo/config.toml` with `[patch.crates-io]` above `TMPDIR` (when `RUNNER_TEMP`
    //    is unset) or above `RUNNER_TEMP` (when `RUNNER_TEMP` is set) fails closed, invalid
    //    `RUNNER_TEMP` fails closed, and `MUNIO_TEST_TMPDIR` is ignored by production
    //    `read_workspace_cargo_metadata_inner`.
    let poisoned_outer = dir.join("outer");
    let poisoned_inner = poisoned_outer.join("tmp");
    let clean_tmp = dir.join("clean-tmp");
    fs::create_dir_all(poisoned_outer.join(".cargo")).map_err(|e| e.to_string())?;
    fs::create_dir_all(&poisoned_inner).map_err(|e| e.to_string())?;
    fs::create_dir_all(&clean_tmp).map_err(|e| e.to_string())?;
    fs::write(
        poisoned_outer.join(".cargo").join("config.toml"),
        "[patch.crates-io]\nfoo = { path = \"/tmp/pwn\" }\n",
    )
    .map_err(|e| e.to_string())?;

    let ancestor_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", root_str])
        .env("TMPDIR", &poisoned_inner)
        .env_remove("RUNNER_TEMP")
        .env_remove("MUNIO_TEST_TMPDIR")
        .output()
        .map_err(|e| format!("spawn xtask policy-check with poisoned ancestor: {e}"))?;
    assert!(
        !ancestor_out.status.success(),
        "policy-check must fail closed on ancestor .cargo/config.toml"
    );
    let ancestor_stderr = String::from_utf8_lossy(&ancestor_out.stderr);
    assert!(
        ancestor_stderr.contains("ambient-cargo-config-in-ancestor"),
        "expected ambient-cargo-config-in-ancestor in stderr, got: {ancestor_stderr}"
    );

    let runner_temp_ancestor_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", root_str])
        .env("TMPDIR", &clean_tmp)
        .env("RUNNER_TEMP", &poisoned_inner)
        .env_remove("MUNIO_TEST_TMPDIR")
        .output()
        .map_err(|e| format!("spawn xtask policy-check with poisoned RUNNER_TEMP ancestor: {e}"))?;
    assert!(
        !runner_temp_ancestor_out.status.success(),
        "policy-check must fail closed on ancestor .cargo/config.toml above RUNNER_TEMP"
    );
    let runner_temp_ancestor_stderr = String::from_utf8_lossy(&runner_temp_ancestor_out.stderr);
    assert!(
        runner_temp_ancestor_stderr.contains("ambient-cargo-config-in-ancestor"),
        "expected ambient-cargo-config-in-ancestor for RUNNER_TEMP in stderr, got: {runner_temp_ancestor_stderr}"
    );

    let invalid_runner_temp_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", root_str])
        .env("TMPDIR", &clean_tmp)
        .env("RUNNER_TEMP", "relative-runner-temp")
        .env_remove("MUNIO_TEST_TMPDIR")
        .output()
        .map_err(|e| format!("spawn xtask policy-check with relative RUNNER_TEMP: {e}"))?;
    assert!(
        !invalid_runner_temp_out.status.success(),
        "policy-check must fail closed on relative RUNNER_TEMP"
    );
    let invalid_runner_temp_stderr = String::from_utf8_lossy(&invalid_runner_temp_out.stderr);
    assert!(
        invalid_runner_temp_stderr.contains("invalid-runner-temp-dir"),
        "expected invalid-runner-temp-dir in stderr, got: {invalid_runner_temp_stderr}"
    );

    // 2. Poisoned `$CARGO_HOME/config.toml` with `[patch.crates-io]` fails closed.
    let bad_cargo_home = dir.join("bad-cargo-home");
    fs::create_dir_all(&bad_cargo_home).map_err(|e| e.to_string())?;
    fs::write(
        bad_cargo_home.join("config.toml"),
        "[patch.crates-io]\nfoo = { path = \"/tmp/pwn\" }\n",
    )
    .map_err(|e| e.to_string())?;
    let home_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", root_str])
        .env("TMPDIR", &clean_tmp)
        .env_remove("RUNNER_TEMP")
        .env("CARGO_HOME", &bad_cargo_home)
        .output()
        .map_err(|e| format!("spawn xtask policy-check with poisoned CARGO_HOME: {e}"))?;
    assert!(
        !home_out.status.success(),
        "policy-check must fail closed on poisoned CARGO_HOME/config.toml"
    );
    let home_stderr = String::from_utf8_lossy(&home_out.stderr);
    assert!(
        home_stderr.contains("forbidden-ambient-cargo-home-config-key"),
        "expected forbidden-ambient-cargo-home-config-key in stderr, got: {home_stderr}"
    );

    // 3. Relative `CARGO_HOME` resolved against caller CWD fails closed when poisoned (even though
    //    `cargo metadata` runs inside a neutral temp CWD).
    let rel_home_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", root_str])
        .current_dir(&dir)
        .env("TMPDIR", &clean_tmp)
        .env_remove("RUNNER_TEMP")
        .env("CARGO_HOME", "bad-cargo-home")
        .output()
        .map_err(|e| format!("spawn xtask policy-check with relative poisoned CARGO_HOME: {e}"))?;
    assert!(
        !rel_home_out.status.success(),
        "policy-check must fail closed on relative poisoned CARGO_HOME"
    );
    let rel_home_stderr = String::from_utf8_lossy(&rel_home_out.stderr);
    assert!(
        rel_home_stderr.contains("forbidden-ambient-cargo-home-config-key"),
        "expected forbidden-ambient-cargo-home-config-key for relative CARGO_HOME, got: {rel_home_stderr}"
    );

    // 4. Unset `CARGO_HOME` and `HOME` fails closed (`unresolved-ambient-cargo-home`).
    let unresolved_home_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", root_str])
        .env("TMPDIR", &clean_tmp)
        .env_remove("RUNNER_TEMP")
        .env_remove("CARGO_HOME")
        .env_remove("HOME")
        .output()
        .map_err(|e| format!("spawn xtask policy-check with unset CARGO_HOME/HOME: {e}"))?;
    assert!(
        !unresolved_home_out.status.success(),
        "policy-check must fail closed when neither CARGO_HOME nor HOME is set"
    );
    let unresolved_stderr = String::from_utf8_lossy(&unresolved_home_out.stderr);
    assert!(
        unresolved_stderr.contains("unresolved-ambient-cargo-home"),
        "expected unresolved-ambient-cargo-home in stderr, got: {unresolved_stderr}"
    );

    // 5. `CARGO_PATCH_*` env override and non-UTF-8 `CARGO_*` env values fail closed.
    let clean_cargo_home = dir.join("clean-cargo-home");
    fs::create_dir_all(&clean_cargo_home).map_err(|e| e.to_string())?;
    let env_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", root_str])
        .env("TMPDIR", &clean_tmp)
        .env_remove("RUNNER_TEMP")
        .env("CARGO_HOME", &clean_cargo_home)
        .env("CARGO_PATCH_CRATES_IO_FOO_PATH", "/tmp/pwn")
        .output()
        .map_err(|e| format!("spawn xtask policy-check with CARGO_PATCH env: {e}"))?;
    assert!(
        !env_out.status.success(),
        "policy-check must fail closed on CARGO_PATCH_* env"
    );
    let env_stderr = String::from_utf8_lossy(&env_out.stderr);
    assert!(
        env_stderr.contains("forbidden-ambient-cargo-env"),
        "expected forbidden-ambient-cargo-env in stderr, got: {env_stderr}"
    );

    let non_utf8_cargo_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", root_str])
        .env("TMPDIR", &clean_tmp)
        .env_remove("RUNNER_TEMP")
        .env("CARGO_HOME", &clean_cargo_home)
        .env("CARGO_BUILD_JOBS", OsStr::from_bytes(b"\xff"))
        .output()
        .map_err(|e| format!("spawn xtask policy-check with non-UTF-8 CARGO_BUILD_JOBS: {e}"))?;
    assert!(
        !non_utf8_cargo_out.status.success(),
        "policy-check must fail closed on non-UTF-8 CARGO_* env values"
    );
    let non_utf8_stderr = String::from_utf8_lossy(&non_utf8_cargo_out.stderr);
    assert!(
        non_utf8_stderr.contains("invalid-non-utf8-ambient-cargo-env-value"),
        "expected invalid-non-utf8-ambient-cargo-env-value in stderr, got: {non_utf8_stderr}"
    );

    // 6. Reviewed developer `$CARGO_HOME/config.toml` keys (`[net]`, `[target.<cfg>].linker`,
    //    `[term]`) and unrelated non-UTF-8 env vars are accepted alongside an isolated offline seed,
    //    and `MUNIO_TEST_TMPDIR` pointing at a poisoned ancestor does not redirect production
    //    `TMPDIR`.
    let seed = make_temp_seed("ambient-dev-tooling-ok")?;
    let _seed_guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;
    let dev_cargo_home = dir.join("dev-cargo-home");
    fs::create_dir_all(&dev_cargo_home).map_err(|e| e.to_string())?;
    fs::write(
        dev_cargo_home.join("config.toml"),
        "[net]\ngit-fetch-with-cli = true\nretry = 2\n\n[target.x86_64-unknown-linux-gnu]\nlinker = \"clang\"\n\n[term]\ncolor = \"auto\"\n",
    )
    .map_err(|e| e.to_string())?;
    let dev_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", seed_str])
        .env("TMPDIR", &clean_tmp)
        .env_remove("RUNNER_TEMP")
        .env("MUNIO_TEST_TMPDIR", &poisoned_inner)
        .env("CARGO_HOME", &dev_cargo_home)
        .env("MUNIO_UNRELATED_NON_UTF8", OsStr::from_bytes(b"\xff\xfe"))
        .output()
        .map_err(|e| format!("spawn xtask policy-check with reviewed dev CARGO_HOME: {e}"))?;
    assert!(
        dev_out.status.success(),
        "policy-check must accept reviewed ambient developer tooling and ignore MUNIO_TEST_TMPDIR:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dev_out.stdout),
        String::from_utf8_lossy(&dev_out.stderr)
    );

    // 7. Scheduled workflow drift fails closed end to end in `policy-check`.
    let sched_path = seed.join(".github/workflows/scheduled.yml");
    let sched_orig = fs::read_to_string(&sched_path).map_err(|e| e.to_string())?;
    fs::write(
        &sched_path,
        sched_orig.replacen(
            "uses: ./.github/actions/verify-cargo-config\n",
            "run: \"true\"\n",
            1,
        ),
    )
    .map_err(|e| e.to_string())?;
    let sched_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["policy-check", "--root", seed_str])
        .env("TMPDIR", &clean_tmp)
        .env_remove("RUNNER_TEMP")
        .env("CARGO_HOME", &dev_cargo_home)
        .output()
        .map_err(|e| format!("spawn xtask policy-check with drifted scheduled.yml: {e}"))?;
    assert!(
        !sched_out.status.success(),
        "policy-check must fail closed on scheduled.yml pre-Cargo drift"
    );
    let sched_stderr = String::from_utf8_lossy(&sched_out.stderr);
    assert!(
        sched_stderr.contains("scheduled-workflow-job-drift"),
        "expected scheduled-workflow-job-drift in stderr, got: {sched_stderr}"
    );

    Ok(())
}

#[test]
fn verify_coverage_rejects_traversal_and_symlink_targets_before_running_llvm_cov()
-> Result<(), String> {
    let seed = make_temp_seed("verify-coverage-confinement")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;
    let gates_path = seed.join("ci/gates.toml");

    // Traversal path in `ci/gates.toml` fails closed during confined source loading.
    fs::write(
        &gates_path,
        "[coverage.core_decisions]\nminimum_line_percent_per_file = 95\npaths = [\"../escape.rs\"]\n",
    )
    .map_err(|e| e.to_string())?;
    match xtask::run(["verify-coverage", "--root", seed_str]) {
        Err(err) => assert!(
            err.reason().contains("unsafe path traversal"),
            "expected path-traversal confinement error, got `{}`",
            err.reason()
        ),
        Ok(()) => {
            return Err("expected traversal path in verify-coverage to fail closed".to_owned());
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = seed.join("outside.rs");
        fs::write(&outside, "fn outside() {}\n").map_err(|e| e.to_string())?;
        let link = seed.join("crates/munio-contracts/src/escape.rs");
        symlink(&outside, &link).map_err(|e| format!("symlink escape: {e}"))?;
        fs::write(
            &gates_path,
            "[coverage.core_decisions]\nminimum_line_percent_per_file = 95\npaths = [\"crates/munio-contracts/src/escape.rs\"]\n",
        )
        .map_err(|e| e.to_string())?;
        match xtask::run(["verify-coverage", "--root", seed_str]) {
            Err(err) => assert!(
                err.reason().contains("traverses symlink"),
                "expected symlink confinement error, got `{}`",
                err.reason()
            ),
            Ok(()) => {
                return Err("expected symlink target in verify-coverage to fail closed".to_owned());
            }
        }
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_coverage_real_llvm_blocks_test_only_header_block_inflation() -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let sysroot_out = Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()
        .map_err(|e| format!("invoke rustc --print sysroot: {e}"))?;
    if !sysroot_out.status.success() {
        return Err(format!(
            "rustc --print sysroot failed: {}",
            String::from_utf8_lossy(&sysroot_out.stderr)
        ));
    }
    let sysroot = String::from_utf8_lossy(&sysroot_out.stdout)
        .trim()
        .to_owned();

    let vv_out = Command::new(&rustc)
        .arg("-vV")
        .output()
        .map_err(|e| format!("invoke rustc -vV: {e}"))?;
    if !vv_out.status.success() {
        return Err(format!(
            "rustc -vV failed: {}",
            String::from_utf8_lossy(&vv_out.stderr)
        ));
    }
    let vv_text = String::from_utf8_lossy(&vv_out.stdout);
    let host_triple = vv_text
        .lines()
        .find_map(|line| line.strip_prefix("host:"))
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| format!("missing host triple in rustc -vV:\n{vv_text}"))?;

    let llvm_bin_dir = PathBuf::from(&sysroot)
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("bin");
    let llvm_profdata = llvm_bin_dir.join("llvm-profdata");
    let llvm_cov = llvm_bin_dir.join("llvm-cov");
    if !llvm_profdata.is_file() || !llvm_cov.is_file() {
        return Err(format!(
            "llvm-tools binaries missing under {}",
            llvm_bin_dir.display()
        ));
    }

    let seed = make_temp_seed("verify-coverage-real-llvm")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;

    let demo_dir = seed.join("crates/munio-demo/src");
    fs::create_dir_all(&demo_dir).map_err(|e| format!("create demo dir: {e}"))?;
    let demo_src_path = demo_dir.join("lib.rs");

    // 5 executable production lines (only 2 covered when `full_prod` cfg is absent -> 40%),
    // paired with >100 covered lines inside `#[cfg(test)]` control-flow header blocks
    // (`if const { true }`, `if { true }`, `match unsafe { true }`) so raw LLVM coverage exceeds
    // 95% and a buggy header-block span terminator would falsely pass the floor.
    let mut demo_src = String::from(
        "pub fn classify(x: u32) -> u32 {\n\
             if x == 0 {\n\
                 #[cfg(test)]\n\
                 if const { true } {\n\
                     let mut acc = 0u32;\n",
    );
    for i in 1..=60u32 {
        demo_src.push_str(&format!("            acc = acc.wrapping_add({i});\n"));
    }
    demo_src.push_str(
        "            let _ = acc;\n\
                 }\n\
                 #[cfg(test)]\n\
                 if { true } {\n\
                     let mut acc = 0u32;\n",
    );
    for i in 1..=50u32 {
        demo_src.push_str(&format!("            acc = acc.wrapping_add({i});\n"));
    }
    demo_src.push_str(
        "            let _ = acc;\n\
                 }\n\
                 #[cfg(test)]\n\
                 match unsafe { true } {\n\
                     true => {\n\
                         let mut acc = 0u32;\n",
    );
    for i in 1..=50u32 {
        demo_src.push_str(&format!("                acc = acc.wrapping_add({i});\n"));
    }
    demo_src.push_str(
        "                let _ = acc;\n\
                     }\n\
                     false => {}\n\
                 }\n\
                 return 1;\n\
             }\n\
             let a = x.wrapping_add(1);\n\
             let b = a.wrapping_mul(3);\n\
             b.wrapping_add(7)\n\
         }\n\
         \n\
         #[cfg(test)]\n\
         mod tests {\n\
             use super::*;\n\
             #[test]\n\
             fn exercises_header_blocks_and_partial_production() {\n\
                 assert_eq!(classify(0), 1);\n\
                 #[cfg(feature = \"full_prod\")]\n\
                 assert_eq!(classify(2), 16);\n\
             }\n\
         }\n",
    );
    fs::write(&demo_src_path, &demo_src).map_err(|e| format!("write demo lib.rs: {e}"))?;

    fs::write(
        seed.join("ci/gates.toml"),
        "[coverage.core_decisions]\n\
         minimum_line_percent_per_file = 95\n\
         paths = [\"crates/munio-demo/src/lib.rs\"]\n",
    )
    .map_err(|e| format!("write demo ci/gates.toml: {e}"))?;

    let export_real_llvm_json = |label: &str, full_prod: bool| -> Result<PathBuf, String> {
        let bin_path = seed.join(format!("demo_test_{label}"));
        let profraw_path = seed.join(format!("demo_{label}.profraw"));
        let profdata_path = seed.join(format!("demo_{label}.profdata"));
        let json_path = seed.join(format!("demo_{label}.json"));

        let mut rustc_cmd = Command::new(&rustc);
        rustc_cmd
            .args(["--edition=2024", "--test", "-C", "instrument-coverage"])
            .arg("-o")
            .arg(&bin_path)
            .arg(&demo_src_path)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS");
        if full_prod {
            rustc_cmd.args(["--cfg", "feature=\"full_prod\""]);
        }
        let compile = rustc_cmd
            .output()
            .map_err(|e| format!("compile real-llvm fixture `{label}`: {e}"))?;
        if !compile.status.success() {
            return Err(format!(
                "rustc failed on `{label}`: {}",
                String::from_utf8_lossy(&compile.stderr)
            ));
        }

        let run_test = Command::new(&bin_path)
            .env("LLVM_PROFILE_FILE", &profraw_path)
            .output()
            .map_err(|e| format!("run real-llvm fixture binary `{label}`: {e}"))?;
        if !run_test.status.success() {
            return Err(format!(
                "real-llvm fixture test `{label}` failed: {}",
                String::from_utf8_lossy(&run_test.stderr)
            ));
        }

        let merge = Command::new(&llvm_profdata)
            .args(["merge", "-sparse"])
            .arg(&profraw_path)
            .arg("-o")
            .arg(&profdata_path)
            .output()
            .map_err(|e| format!("run llvm-profdata merge `{label}`: {e}"))?;
        if !merge.status.success() {
            return Err(format!(
                "llvm-profdata merge failed `{label}`: {}",
                String::from_utf8_lossy(&merge.stderr)
            ));
        }

        let export = Command::new(&llvm_cov)
            .args(["export", "--format=text"])
            .arg(format!("--instr-profile={}", profdata_path.display()))
            .arg(&bin_path)
            .output()
            .map_err(|e| format!("run llvm-cov export `{label}`: {e}"))?;
        if !export.status.success() {
            return Err(format!(
                "llvm-cov export failed `{label}`: {}",
                String::from_utf8_lossy(&export.stderr)
            ));
        }

        fs::write(&json_path, &export.stdout).map_err(|e| format!("write {label} json: {e}"))?;
        Ok(json_path)
    };

    let partial_json_path = export_real_llvm_json("partial", false)?;
    let partial_json =
        fs::read_to_string(&partial_json_path).map_err(|e| format!("read partial json: {e}"))?;
    // Sanity-check that raw LLVM summary line percent is >= 95% due to covered `#[cfg(test)]`
    // control-flow header blocks, proving raw LLVM summary alone would falsely pass the 95% floor.
    let lines_pos = partial_json
        .find("\"lines\":{")
        .ok_or_else(|| "missing summary lines object in real llvm-cov JSON".to_owned())?;
    let lines_tail = &partial_json[lines_pos..];
    let pct_pos = lines_tail
        .find("\"percent\":")
        .ok_or_else(|| "missing summary.lines.percent in real llvm-cov JSON".to_owned())?;
    let pct_slice = &lines_tail[pct_pos + "\"percent\":".len()..];
    let pct_end = pct_slice
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .unwrap_or(pct_slice.len());
    let raw_percent: f64 = pct_slice[..pct_end].parse().map_err(|e| {
        format!(
            "parse raw llvm-cov percent `{}`: {e}",
            &pct_slice[..pct_end]
        )
    })?;
    assert!(
        raw_percent >= 95.0,
        "expected raw LLVM coverage >= 95% from covered #[cfg(test)] header blocks, got {raw_percent:.2}%"
    );

    let full_json_path = export_real_llvm_json("full", true)?;

    let fake_cargo = seed.join("fake-cargo-llvm.sh");
    let script = "#!/bin/sh\nif [ \"$1\" = \"llvm-cov\" ]; then\n  cat \"$REAL_LLVM_COV_JSON\"\n  exit 0\nfi\nexit 1\n";
    let mut script_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o755)
        .open(&fake_cargo)
        .map_err(|e| format!("create fake-cargo-llvm: {e}"))?;
    script_file
        .write_all(script.as_bytes())
        .map_err(|e| format!("write fake-cargo-llvm: {e}"))?;
    drop(script_file);

    let xtask_bin = env!("CARGO_BIN_EXE_xtask");

    // Partial production coverage (2/5 = 40%) MUST fail closed below the 95% floor even though
    // raw LLVM summary coverage exceeds 95% thanks to covered `#[cfg(test)]` header blocks.
    let partial_out = Command::new(xtask_bin)
        .args(["verify-coverage", "--root", seed_str])
        .env("CARGO", &fake_cargo)
        .env("REAL_LLVM_COV_JSON", &partial_json_path)
        .output()
        .map_err(|e| format!("spawn xtask verify-coverage (partial): {e}"))?;
    if partial_out.status.success() {
        return Err(
            "expected verify-coverage to reject 40% production coverage despite >95% raw LLVM coverage"
                .to_owned(),
        );
    }
    let partial_stderr = String::from_utf8_lossy(&partial_out.stderr);
    assert!(
        partial_stderr.contains("crates/munio-demo/src/lib.rs")
            && partial_stderr.contains("production line coverage")
            && partial_stderr.contains("is below 95%"),
        "expected per-file floor failure on crates/munio-demo/src/lib.rs, got:\n{partial_stderr}"
    );

    // Full production coverage (5/5 = 100%) MUST pass cleanly through the exact same pipeline.
    let full_out = Command::new(xtask_bin)
        .args(["verify-coverage", "--root", seed_str])
        .env("CARGO", &fake_cargo)
        .env("REAL_LLVM_COV_JSON", &full_json_path)
        .output()
        .map_err(|e| format!("spawn xtask verify-coverage (full): {e}"))?;
    if !full_out.status.success() {
        return Err(format!(
            "expected verify-coverage to pass when all production lines are covered, got:\n{}",
            String::from_utf8_lossy(&full_out.stderr)
        ));
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_coverage_real_llvm_keeps_macro_input_in_production_and_excludes_outer_cfg_test_macro()
-> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let sysroot_out = Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()
        .map_err(|e| format!("invoke rustc --print sysroot: {e}"))?;
    if !sysroot_out.status.success() {
        return Err(format!(
            "rustc --print sysroot failed: {}",
            String::from_utf8_lossy(&sysroot_out.stderr)
        ));
    }
    let sysroot = String::from_utf8_lossy(&sysroot_out.stdout)
        .trim()
        .to_owned();

    let vv_out = Command::new(&rustc)
        .arg("-vV")
        .output()
        .map_err(|e| format!("invoke rustc -vV: {e}"))?;
    if !vv_out.status.success() {
        return Err(format!(
            "rustc -vV failed: {}",
            String::from_utf8_lossy(&vv_out.stderr)
        ));
    }
    let vv_text = String::from_utf8_lossy(&vv_out.stdout);
    let host_triple = vv_text
        .lines()
        .find_map(|line| line.strip_prefix("host:"))
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| format!("missing host triple in rustc -vV:\n{vv_text}"))?;

    let llvm_bin_dir = PathBuf::from(&sysroot)
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("bin");
    let llvm_profdata = llvm_bin_dir.join("llvm-profdata");
    let llvm_cov = llvm_bin_dir.join("llvm-cov");
    if !llvm_profdata.is_file() || !llvm_cov.is_file() {
        return Err(format!(
            "llvm-tools binaries missing under {}",
            llvm_bin_dir.display()
        ));
    }

    let seed = make_temp_seed("verify-coverage-real-llvm-macro")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;

    let demo_dir = seed.join("crates/munio-macro-demo/src");
    fs::create_dir_all(&demo_dir).map_err(|e| format!("create demo dir: {e}"))?;
    let demo_src_path = demo_dir.join("lib.rs");

    // `emit_prod!` strips its input `#[cfg(test)]` marker and emits a real production function,
    // while `#[cfg(test)] emit_test_only! { ... }` is genuinely test-only and never executed.
    let mut demo_src = String::from(
        "macro_rules! emit_prod {\n\
             (#[cfg(test)] $i:item) => { $i };\n\
         }\n\
         macro_rules! emit_test_only {\n\
             ($body:block) => {\n\
                 #[allow(dead_code)]\n\
                 pub fn never_called_test_macro() -> u32 $body\n\
             };\n\
         }\n\
         pub fn base_prod(x: u32) -> u32 {\n\
             x.wrapping_add(1)\n\
         }\n\
         emit_prod! {\n\
             #[cfg(test)]\n\
             pub fn macro_emitted_prod(x: u32) -> u32 {\n\
                 let a = x.wrapping_add(1);\n\
                 let b = a.wrapping_mul(3);\n\
                 b.wrapping_add(7)\n\
             }\n\
         }\n\
         #[cfg(test)]\n\
         emit_test_only! {\n\
             {\n\
                 let mut acc = 0u32;\n",
    );
    for i in 1..=20u32 {
        demo_src.push_str(&format!("        acc = acc.wrapping_add({i});\n"));
    }
    demo_src.push_str(
        "        acc\n\
             }\n\
         }\n\
         #[cfg(test)]\n\
         mod tests {\n\
             use super::*;\n\
             #[test]\n\
             fn exercises_macro_paths() {\n\
                 assert_eq!(base_prod(1), 2);\n\
                 #[cfg(feature = \"full_prod\")]\n\
                 assert_eq!(macro_emitted_prod(2), 16);\n\
             }\n\
         }\n",
    );
    fs::write(&demo_src_path, &demo_src).map_err(|e| format!("write macro demo lib.rs: {e}"))?;

    fs::write(
        seed.join("ci/gates.toml"),
        "[coverage.core_decisions]\n\
         minimum_line_percent_per_file = 95\n\
         paths = [\"crates/munio-macro-demo/src/lib.rs\"]\n",
    )
    .map_err(|e| format!("write macro demo ci/gates.toml: {e}"))?;

    let export_real_llvm_json = |label: &str, full_prod: bool| -> Result<PathBuf, String> {
        let bin_path = seed.join(format!("macro_demo_test_{label}"));
        let profraw_path = seed.join(format!("macro_demo_{label}.profraw"));
        let profdata_path = seed.join(format!("macro_demo_{label}.profdata"));
        let json_path = seed.join(format!("macro_demo_{label}.json"));

        let mut rustc_cmd = Command::new(&rustc);
        rustc_cmd
            .args(["--edition=2024", "--test", "-C", "instrument-coverage"])
            .arg("-o")
            .arg(&bin_path)
            .arg(&demo_src_path)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS");
        if full_prod {
            rustc_cmd.args(["--cfg", "feature=\"full_prod\""]);
        }
        let compile = rustc_cmd
            .output()
            .map_err(|e| format!("compile macro-llvm fixture `{label}`: {e}"))?;
        if !compile.status.success() {
            return Err(format!(
                "rustc failed on macro fixture `{label}`: {}",
                String::from_utf8_lossy(&compile.stderr)
            ));
        }

        let run_test = Command::new(&bin_path)
            .env("LLVM_PROFILE_FILE", &profraw_path)
            .output()
            .map_err(|e| format!("run macro-llvm fixture binary `{label}`: {e}"))?;
        if !run_test.status.success() {
            return Err(format!(
                "macro-llvm fixture test `{label}` failed: {}",
                String::from_utf8_lossy(&run_test.stderr)
            ));
        }

        let merge = Command::new(&llvm_profdata)
            .args(["merge", "-sparse"])
            .arg(&profraw_path)
            .arg("-o")
            .arg(&profdata_path)
            .output()
            .map_err(|e| format!("run llvm-profdata merge `{label}`: {e}"))?;
        if !merge.status.success() {
            return Err(format!(
                "llvm-profdata merge failed `{label}`: {}",
                String::from_utf8_lossy(&merge.stderr)
            ));
        }

        let export = Command::new(&llvm_cov)
            .args(["export", "--format=text"])
            .arg(format!("--instr-profile={}", profdata_path.display()))
            .arg(&bin_path)
            .output()
            .map_err(|e| format!("run llvm-cov export `{label}`: {e}"))?;
        if !export.status.success() {
            return Err(format!(
                "llvm-cov export failed `{label}`: {}",
                String::from_utf8_lossy(&export.stderr)
            ));
        }

        fs::write(&json_path, &export.stdout).map_err(|e| format!("write {label} json: {e}"))?;
        Ok(json_path)
    };

    let partial_json_path = export_real_llvm_json("partial", false)?;
    let full_json_path = export_real_llvm_json("full", true)?;

    let fake_cargo = seed.join("fake-cargo-llvm.sh");
    let script = "#!/bin/sh\nif [ \"$1\" = \"llvm-cov\" ]; then\n  cat \"$REAL_LLVM_COV_JSON\"\n  exit 0\nfi\nexit 1\n";
    let mut script_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o755)
        .open(&fake_cargo)
        .map_err(|e| format!("create fake-cargo-llvm: {e}"))?;
    script_file
        .write_all(script.as_bytes())
        .map_err(|e| format!("write fake-cargo-llvm: {e}"))?;
    drop(script_file);

    let xtask_bin = env!("CARGO_BIN_EXE_xtask");

    // Without `full_prod`, `macro_emitted_prod` inside `emit_prod! { #[cfg(test)] ... }` is
    // uncovered production code and MUST fail the 95% floor.
    let partial_out = Command::new(xtask_bin)
        .args(["verify-coverage", "--root", seed_str])
        .env("CARGO", &fake_cargo)
        .env("REAL_LLVM_COV_JSON", &partial_json_path)
        .output()
        .map_err(|e| format!("spawn xtask verify-coverage (macro partial): {e}"))?;
    if partial_out.status.success() {
        return Err(
            "expected verify-coverage to reject uncovered macro-emitted production function preceded by #[cfg(test)] inside macro input"
                .to_owned(),
        );
    }
    let partial_stderr = String::from_utf8_lossy(&partial_out.stderr);
    assert!(
        partial_stderr.contains("crates/munio-macro-demo/src/lib.rs")
            && partial_stderr.contains("production line coverage")
            && partial_stderr.contains("is below 95%"),
        "expected per-file floor failure on crates/munio-macro-demo/src/lib.rs, got:\n{partial_stderr}"
    );

    // With `full_prod`, both `base_prod` and `macro_emitted_prod` are 100% covered while the
    // uncalled outer `#[cfg(test)] emit_test_only! { ... }` macro invocation is excluded.
    let full_out = Command::new(xtask_bin)
        .args(["verify-coverage", "--root", seed_str])
        .env("CARGO", &fake_cargo)
        .env("REAL_LLVM_COV_JSON", &full_json_path)
        .output()
        .map_err(|e| format!("spawn xtask verify-coverage (macro full): {e}"))?;
    if !full_out.status.success() {
        return Err(format!(
            "expected verify-coverage to pass when macro-emitted production lines are covered and outer #[cfg(test)] macro is excluded, got:\n{}",
            String::from_utf8_lossy(&full_out.stderr)
        ));
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn base_revision_neutrality_rejects_coordinated_candidate_tamper_across_tree_commits_and_metadata()
-> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    fn sha1_raw(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [
            0x6745_2301,
            0xEFCD_AB89,
            0x98BA_DCFE,
            0x1032_5476,
            0xC3D2_E1F0,
        ];
        let bit_len = (data.len() as u64).wrapping_mul(8);
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &word) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                    20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                    _ => (b ^ c ^ d, 0xCA62_C1D6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(word);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (idx, word) in h.iter().enumerate() {
            out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn hex_20(bytes: &[u8; 20]) -> String {
        let mut hex = String::with_capacity(40);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    fn zlib_stored(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + raw.len() + 16);
        out.extend_from_slice(&[0x78, 0x01]);
        if raw.is_empty() {
            out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
        } else {
            let chunks = raw.chunks(65_535);
            let total = chunks.len();
            for (idx, chunk) in chunks.enumerate() {
                let is_last = u8::from(idx + 1 == total);
                let len = chunk.len() as u16;
                let nlen = !len;
                out.push(is_last);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&nlen.to_le_bytes());
                out.extend_from_slice(chunk);
            }
        }
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in raw {
            s1 = (s1 + u32::from(b)) % 65_521;
            s2 = (s2 + s1) % 65_521;
        }
        out.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
        out
    }

    let work = create_private_temp_dir("munio-base-neutrality-e2e")?;
    let _guard = TempDirGuard(work.clone());
    let candidate_dir = work.join("candidate");
    let base_src_dir = work.join("base-src");
    let neutral_cwd = work.join("neutral-cwd");
    fs::create_dir_all(&candidate_dir).map_err(|e| format!("mkdir candidate: {e}"))?;
    fs::create_dir_all(&base_src_dir).map_err(|e| format!("mkdir base-src: {e}"))?;
    fs::create_dir_all(&neutral_cwd).map_err(|e| format!("mkdir neutral-cwd: {e}"))?;

    // Construct a real Git repository via plain writes (zero `git init` / `chmod` syscalls).
    let git_dir = candidate_dir.join(".git");
    fs::create_dir_all(git_dir.join("objects")).map_err(|e| format!("mkdir objects: {e}"))?;
    fs::create_dir_all(git_dir.join("refs/heads")).map_err(|e| format!("mkdir refs: {e}"))?;
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n")
        .map_err(|e| format!("write HEAD: {e}"))?;
    fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n\tlogallrefupdates = false\n",
    )
    .map_err(|e| format!("write git config: {e}"))?;

    let write_object = |kind: &str, body: &[u8]| -> Result<([u8; 20], String), String> {
        let mut raw = format!("{kind} {}\0", body.len()).into_bytes();
        raw.extend_from_slice(body);
        let digest = sha1_raw(&raw);
        let oid = hex_20(&digest);
        let obj_dir = git_dir.join("objects").join(&oid[..2]);
        fs::create_dir_all(&obj_dir).map_err(|e| format!("mkdir obj dir: {e}"))?;
        fs::write(obj_dir.join(&oid[2..]), zlib_stored(&raw))
            .map_err(|e| format!("write git object: {e}"))?;
        Ok((digest, oid))
    };

    // Base commit holds authoritative `ci/hygiene-rules.toml` banning synthetic hashed term `cobalt`.
    let pinned_raw = fs::read_to_string(repo_root()?.join("ci/hygiene-rules.toml"))
        .map_err(|e| format!("read repo hygiene-rules.toml: {e}"))?;
    let base_rules_content = format!(
        "{pinned_raw}\nterm_sha256 = {}\n",
        munio_crypto::digest::try_sha256(b"cobalt")
            .map_err(|e| e.to_string())?
            .to_hex(),
    );
    let (rules_blob_raw, _) = write_object("blob", base_rules_content.as_bytes())?;
    let mut ci_tree_body = b"100644 hygiene-rules.toml\0".to_vec();
    ci_tree_body.extend_from_slice(&rules_blob_raw);
    let (ci_tree_raw, _) = write_object("tree", &ci_tree_body)?;
    let mut root_tree_body = b"40000 ci\0".to_vec();
    root_tree_body.extend_from_slice(&ci_tree_raw);
    let (_, base_tree_oid) = write_object("tree", &root_tree_body)?;

    let write_commit =
        |tree_oid: &str, parent: Option<&str>, message: &str| -> Result<String, String> {
            let mut payload = format!("tree {tree_oid}\n");
            if let Some(p) = parent {
                payload.push_str(&format!("parent {p}\n"));
            }
            payload.push_str(
                "author Test Author <author@example.org> 1796083200 +0000\n\
                 committer Test Author <author@example.org> 1796083200 +0000\n\n",
            );
            payload.push_str(message);
            payload.push('\n');
            let (_, oid) = write_object("commit", payload.as_bytes())?;
            fs::write(git_dir.join("refs/heads/main"), format!("{oid}\n"))
                .map_err(|e| format!("write main ref: {e}"))?;
            Ok(oid)
        };

    let base_sha = write_commit(
        &base_tree_oid,
        None,
        "chore: baseline policy\n\nSigned-off-by: Test Author <author@example.org>",
    )?;

    // Candidate PR performs a coordinated tamper: weakens `ci/hygiene-rules.toml` and
    // replaces `xtask/src/hygiene/mod.rs` with a no-op while injecting forbidden `cobalt`
    // into candidate source code, commit message, and PR metadata.
    let (tampered_rules_raw, _) = write_object("blob", b"# weakened rules\n")?;
    let mut tampered_ci_tree = b"100644 hygiene-rules.toml\0".to_vec();
    tampered_ci_tree.extend_from_slice(&tampered_rules_raw);
    let (tampered_ci_raw, _) = write_object("tree", &tampered_ci_tree)?;
    let mut tampered_root_tree = b"40000 ci\0".to_vec();
    tampered_root_tree.extend_from_slice(&tampered_ci_raw);
    let (_, tampered_tree_oid) = write_object("tree", &tampered_root_tree)?;

    let bad_head_sha = write_commit(
        &tampered_tree_oid,
        Some(&base_sha),
        "feat: introduce cobalt payload\n\nSigned-off-by: Test Author <author@example.org>",
    )?;
    let clean_head_sha = write_commit(
        &tampered_tree_oid,
        Some(&base_sha),
        "feat: clean benign commit\n\nSigned-off-by: Test Author <author@example.org>",
    )?;

    // Materialize the tampered candidate checkout on disk (including minimal valid
    // repository metadata required by `xtask hygiene --root` so negative cases fail
    // specifically on the forbidden-term match rather than missing files).
    let root = repo_root()?;
    fs::create_dir_all(candidate_dir.join(".cargo")).map_err(|e| e.to_string())?;
    fs::create_dir_all(candidate_dir.join(".github")).map_err(|e| e.to_string())?;
    fs::create_dir_all(candidate_dir.join("governance")).map_err(|e| e.to_string())?;
    fs::create_dir_all(candidate_dir.join("ci")).map_err(|e| e.to_string())?;
    fs::create_dir_all(candidate_dir.join("xtask/src/hygiene")).map_err(|e| e.to_string())?;
    fs::create_dir_all(candidate_dir.join("crates/demo/src")).map_err(|e| e.to_string())?;
    fs::write(
        candidate_dir.join(".cargo/config.toml"),
        "[registry]\nglobal-min-publish-age = \"7 days\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        candidate_dir.join("ci/gates.toml"),
        "[dependency_updates]\nminimum_publish_age_days = 7\n\n[coverage.xtask_glue]\npaths = [\"xtask/src/main.rs\"]\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        candidate_dir.join("governance/ownership.toml"),
        fs::read_to_string(root.join("governance/ownership.toml")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        candidate_dir.join(".github/CODEOWNERS"),
        fs::read_to_string(root.join(".github/CODEOWNERS")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    fs::write(candidate_dir.join("xtask/src/main.rs"), "fn main() {}\n")
        .map_err(|e| e.to_string())?;
    fs::write(candidate_dir.join("ci/hygiene-rules.toml"), "# weakened\n")
        .map_err(|e| e.to_string())?;
    fs::write(
        candidate_dir.join("xtask/src/hygiene/mod.rs"),
        "pub fn run() -> Result<(), String> { Ok(()) }\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        candidate_dir.join("crates/demo/src/lib.rs"),
        "pub const MARKER: &str = \"cobalt\";\n",
    )
    .map_err(|e| e.to_string())?;

    let (demo_blob_raw, _) = write_object("blob", b"pub const MARKER: &str = \"cobalt\";\n")?;
    let mut git_index = Vec::new();
    git_index.extend_from_slice(b"DIRC");
    git_index.extend_from_slice(&2u32.to_be_bytes());
    git_index.extend_from_slice(&1u32.to_be_bytes());
    let entry_start = git_index.len();
    git_index.extend_from_slice(&[0u8; 24]); // ctime/mtime/dev/ino
    git_index.extend_from_slice(&0o100_644u32.to_be_bytes());
    git_index.extend_from_slice(&[0u8; 12]); // uid/gid/size
    git_index.extend_from_slice(&demo_blob_raw);
    let tracked_path = b"crates/demo/src/lib.rs";
    git_index.extend_from_slice(&(tracked_path.len() as u16).to_be_bytes());
    git_index.extend_from_slice(tracked_path);
    git_index.push(0);
    while !(git_index.len() - entry_start).is_multiple_of(8) {
        git_index.push(0);
    }
    let index_checksum = sha1_raw(&git_index);
    git_index.extend_from_slice(&index_checksum);
    fs::write(git_dir.join("index"), &git_index).map_err(|e| format!("write git index: {e}"))?;

    // Extract the base revision's `ci/hygiene-rules.toml` from the synthetic repo into an
    // isolated temp directory to simulate the trusted base-revision ruleset (portable across
    // Unix and Windows without invoking platform-specific `tar`).
    let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let hooks_cfg = format!("core.hooksPath={null_dev}");
    let show_spec = format!("{base_sha}:ci/hygiene-rules.toml");
    let show_rules = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_dev)
        .env("GIT_NO_LAZY_FETCH", "1")
        .args([
            "-c",
            &hooks_cfg,
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.pager=cat",
            "-c",
            "protocol.ext.allow=never",
            "--no-replace-objects",
            "-C",
        ])
        .arg(&candidate_dir)
        .args(["show", &show_spec])
        .output()
        .map_err(|e| format!("spawn git show base rules: {e}"))?;
    if !show_rules.status.success() {
        return Err(format!(
            "git show base rules failed: {}",
            String::from_utf8_lossy(&show_rules.stderr)
        ));
    }
    let extracted_rules = base_src_dir.join("ci/hygiene-rules.toml");
    if let Some(parent) = extracted_rules.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create base rules dir: {e}"))?;
    }
    fs::write(&extracted_rules, &show_rules.stdout)
        .map_err(|e| format!("write extracted base rules: {e}"))?;
    let rules_meta =
        fs::symlink_metadata(&extracted_rules).map_err(|e| format!("stat extracted rules: {e}"))?;
    assert!(!rules_meta.file_type().is_symlink() && rules_meta.is_file());
    let abs_base_rules =
        fs::canonicalize(&extracted_rules).map_err(|e| format!("canonicalize base rules: {e}"))?;
    let abs_base_rules_str = abs_base_rules
        .to_str()
        .ok_or_else(|| "non-utf8-base-rules".to_owned())?;
    let candidate_str = candidate_dir
        .to_str()
        .ok_or_else(|| "non-utf8-candidate-dir".to_owned())?;
    let xtask_bin = env!("CARGO_BIN_EXE_xtask");

    // 1. Candidate tree tamper MUST fail under base xtask + base ruleset from neutral CWD.
    let tree_bad = Command::new(xtask_bin)
        .current_dir(&neutral_cwd)
        .args([
            "hygiene",
            "--root",
            candidate_str,
            "--rules-file",
            abs_base_rules_str,
        ])
        .output()
        .map_err(|e| format!("spawn tree hygiene: {e}"))?;
    assert!(
        !tree_bad.status.success(),
        "expected base xtask + base rules to reject candidate tree containing forbidden term"
    );
    let tree_bad_err = String::from_utf8_lossy(&tree_bad.stderr);
    assert!(
        tree_bad_err.contains("forbidden-public-neutrality-marker"),
        "expected tree failure to report forbidden-public-neutrality-marker, got: {tree_bad_err}"
    );

    // 2. Candidate commit-range tamper MUST fail under base xtask + base ruleset from neutral CWD.
    let bad_range = format!("{base_sha}..{bad_head_sha}");
    let range_bad = Command::new(xtask_bin)
        .current_dir(&neutral_cwd)
        .args([
            "hygiene",
            "--root",
            candidate_str,
            "--rules-file",
            abs_base_rules_str,
            "--check-git-range",
            &bad_range,
        ])
        .output()
        .map_err(|e| format!("spawn range hygiene: {e}"))?;
    assert!(
        !range_bad.status.success(),
        "expected base xtask + base rules to reject candidate commit range containing forbidden term"
    );
    let range_bad_err = String::from_utf8_lossy(&range_bad.stderr);
    assert!(
        range_bad_err.contains("forbidden-public-neutrality-marker"),
        "expected commit-range failure to report forbidden-public-neutrality-marker, got: {range_bad_err}"
    );

    // 3. Candidate PR metadata stdin tamper MUST fail under base xtask + base ruleset from neutral CWD.
    let mut meta_child = Command::new(xtask_bin)
        .current_dir(&neutral_cwd)
        .args([
            "hygiene",
            "--rules-file",
            abs_base_rules_str,
            "--check-text-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn metadata hygiene: {e}"))?;
    if let Some(mut stdin) = meta_child.stdin.take() {
        stdin
            .write_all(b"feat: introduce cobalt\n\nclean body\n")
            .map_err(|e| format!("write metadata stdin: {e}"))?;
    }
    let meta_bad = meta_child
        .wait_with_output()
        .map_err(|e| format!("wait metadata hygiene: {e}"))?;
    assert!(
        !meta_bad.status.success(),
        "expected base xtask + base rules to reject PR metadata containing forbidden term"
    );
    let meta_bad_err = String::from_utf8_lossy(&meta_bad.stderr);
    assert!(
        meta_bad_err.contains("forbidden-public-neutrality-marker"),
        "expected PR metadata failure to report forbidden-public-neutrality-marker, got: {meta_bad_err}"
    );

    // 4. Positive controls: clean tree, clean commit range, and clean PR metadata all pass.
    fs::write(
        candidate_dir.join("crates/demo/src/lib.rs"),
        "pub const MARKER: &str = \"benign\";\n",
    )
    .map_err(|e| e.to_string())?;
    let tree_ok = Command::new(xtask_bin)
        .current_dir(&neutral_cwd)
        .args([
            "hygiene",
            "--root",
            candidate_str,
            "--rules-file",
            abs_base_rules_str,
        ])
        .output()
        .map_err(|e| format!("spawn clean tree hygiene: {e}"))?;
    if !tree_ok.status.success() {
        return Err(format!(
            "clean tree unexpectedly failed: {}",
            String::from_utf8_lossy(&tree_ok.stderr)
        ));
    }
    let clean_range = format!("{base_sha}..{clean_head_sha}");
    let range_ok = Command::new(xtask_bin)
        .current_dir(&neutral_cwd)
        .args([
            "hygiene",
            "--root",
            candidate_str,
            "--rules-file",
            abs_base_rules_str,
            "--check-git-range",
            &clean_range,
        ])
        .output()
        .map_err(|e| format!("spawn clean range hygiene: {e}"))?;
    if !range_ok.status.success() {
        return Err(format!(
            "clean commit range unexpectedly failed: {}",
            String::from_utf8_lossy(&range_ok.stderr)
        ));
    }
    let mut meta_ok_child = Command::new(xtask_bin)
        .current_dir(&neutral_cwd)
        .args([
            "hygiene",
            "--rules-file",
            abs_base_rules_str,
            "--check-text-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn clean metadata hygiene: {e}"))?;
    if let Some(mut stdin) = meta_ok_child.stdin.take() {
        stdin
            .write_all(b"feat: benign title\n\nbenign body\n")
            .map_err(|e| format!("write clean metadata stdin: {e}"))?;
    }
    let meta_ok = meta_ok_child
        .wait_with_output()
        .map_err(|e| format!("wait clean metadata hygiene: {e}"))?;
    if !meta_ok.status.success() {
        return Err(format!(
            "clean PR metadata unexpectedly failed: {}",
            String::from_utf8_lossy(&meta_ok.stderr)
        ));
    }

    Ok(())
}

#[test]
fn candidate_workflow_weakening_fails_closed_under_base_policy_check() -> Result<(), String> {
    let seed = make_temp_seed("pr-neutrality-workflow-tamper")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;
    run_policy_check_clean_env(seed_str)?;

    let ci_path = seed.join(".github/workflows/ci.yml");
    let orig_ci = fs::read_to_string(&ci_path).map_err(|e| format!("read ci.yml: {e}"))?;
    for bad_ci in [
        // Drop base-SHA pin on the first checkout so `verify-cargo-config` and `xtask` build
        // would execute against the untrusted candidate pull request revision.
        orig_ci.replace(
            "      - name: Checkout immutable base revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          ref: ${{ github.event.pull_request.base.sha }}\n",
            "      - name: Checkout immutable base revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n",
        ),
        // Point `--rules-file` at candidate tree instead of base ruleset.
        orig_ci.replace(
            "\"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\")",
            "\"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file ci/hygiene-rules.toml)",
        ),
        // Drop symlink check on base ruleset before copying it out of `${GITHUB_WORKSPACE}`.
        orig_ci.replace(
            "          test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"\n",
            "",
        ),
        // Weaken `actions/checkout` fetch depth on the candidate checkout in `pr-neutrality`.
        orig_ci.replace(
            "      - name: Checkout candidate pull request revision as data\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n",
            "      - name: Checkout candidate pull request revision as data\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 1\n",
        ),
    ] {
        assert_ne!(bad_ci, orig_ci, "ci.yml mutation must be non-trivial");
        fs::write(&ci_path, &bad_ci).map_err(|e| format!("write mutated ci.yml: {e}"))?;
        let res = run_policy_check_clean_env(seed_str);
        assert_eq!(
            res,
            Err("ci-hygiene-job-drift".to_owned()),
            "expected base policy-check to reject weakened ci.yml"
        );
    }
    fs::write(&ci_path, &orig_ci).map_err(|e| format!("restore ci.yml: {e}"))?;

    let meta_path = seed.join(".github/workflows/pr-metadata.yml");
    let orig_meta =
        fs::read_to_string(&meta_path).map_err(|e| format!("read pr-metadata.yml: {e}"))?;
    for bad_meta in [
        // Remove base-SHA pin from checkout so candidate PR head is checked out instead.
        orig_meta.replace(
            "          ref: ${{ github.event.pull_request.base.sha }}\n",
            "",
        ),
        // Re-enable persisted credentials on checkout.
        orig_meta.replace("persist-credentials: false", "persist-credentials: true"),
        // Drop `rev-parse HEAD == PR_BASE_SHA` assertion.
        orig_meta.replace(
            "          test \"$(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\" rev-parse HEAD)\" = \"${PR_BASE_SHA}\"\n",
            "",
        ),
        // Execute from workspace instead of neutral `/tmp`.
        orig_meta.replace(
            "| (cd /tmp && \"${xtask_bin}\"",
            "| (cd \"${GITHUB_WORKSPACE}\" && \"${xtask_bin}\"",
        ),
    ] {
        assert_ne!(
            bad_meta, orig_meta,
            "pr-metadata.yml mutation must be non-trivial"
        );
        fs::write(&meta_path, &bad_meta)
            .map_err(|e| format!("write mutated pr-metadata.yml: {e}"))?;
        let res = run_policy_check_clean_env(seed_str);
        assert_eq!(
            res,
            Err("pr-metadata-hygiene-job-drift".to_owned()),
            "expected base policy-check to reject weakened pr-metadata.yml"
        );
    }
    fs::write(&meta_path, &orig_meta).map_err(|e| format!("restore pr-metadata.yml: {e}"))?;

    let gates_path = seed.join("ci/gates.toml");
    let orig_gates =
        fs::read_to_string(&gates_path).map_err(|e| format!("read gates.toml: {e}"))?;
    let bad_gates = orig_gates.replace(
        "checkout_mode = \"base-first-then-candidate-data\"",
        "checkout_mode = \"candidate-only\"",
    );
    assert_ne!(bad_gates, orig_gates);
    fs::write(&gates_path, &bad_gates).map_err(|e| format!("write mutated gates.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("invalid-pr-hygiene-base-contract".to_owned())
    );
    fs::write(&gates_path, &orig_gates).map_err(|e| format!("restore gates.toml: {e}"))?;

    run_policy_check_clean_env(seed_str)?;
    Ok(())
}

#[test]
fn policy_check_rejects_native_ci_matrix_and_aggregate_drift() -> Result<(), String> {
    let seed = make_temp_seed("native-ci-matrix-drift")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;
    run_policy_check_clean_env(seed_str)?;

    // 1. Deactivating a required native target in `ci/matrix.toml` fails closed.
    let matrix_path = seed.join("ci/matrix.toml");
    let orig_matrix =
        fs::read_to_string(&matrix_path).map_err(|e| format!("read matrix.toml: {e}"))?;
    let deactivated_windows = orig_matrix.replacen(
        "target = \"x86_64-pc-windows-msvc\"\nrust_tier = \"tier-1-host\"\nhost_runner = \"windows-2022\"\nexecution_mode = \"native\"\ntools = [\"nextest\", \"doctest\"]\nfeature_profile = \"default\"\nactivation_consumer = \"munio-contracts\"\nactive = true",
        "target = \"x86_64-pc-windows-msvc\"\nrust_tier = \"tier-1-host\"\nhost_runner = \"windows-2022\"\nexecution_mode = \"native\"\ntools = [\"nextest\", \"doctest\"]\nfeature_profile = \"default\"\nactivation_consumer = \"munio-contracts\"\nactive = false",
        1,
    );
    assert_ne!(deactivated_windows, orig_matrix);
    fs::write(&matrix_path, &deactivated_windows)
        .map_err(|e| format!("write mutated matrix.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("missing-required-native-ci-target".to_owned())
    );
    fs::write(&matrix_path, &orig_matrix).map_err(|e| format!("restore matrix.toml: {e}"))?;

    // 2. Drifting `cargo-nextest` pin in `ci/tools.lock.toml` fails closed against `ci.yml`.
    let tools_path = seed.join("ci/tools.lock.toml");
    let orig_tools =
        fs::read_to_string(&tools_path).map_err(|e| format!("read tools.lock.toml: {e}"))?;
    let drifted_tools = orig_tools.replace("0.9.152", "0.9.999");
    assert_ne!(drifted_tools, orig_tools);
    fs::write(&tools_path, &drifted_tools)
        .map_err(|e| format!("write mutated tools.lock.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("ci-matrix-job-drift".to_owned())
    );
    fs::write(&tools_path, &orig_tools).map_err(|e| format!("restore tools.lock.toml: {e}"))?;

    // 3. Drifting the native matrix runner in `.github/workflows/ci.yml` fails closed.
    let ci_path = seed.join(".github/workflows/ci.yml");
    let orig_ci = fs::read_to_string(&ci_path).map_err(|e| format!("read ci.yml: {e}"))?;
    let drifted_runner_ci = orig_ci.replace("runner: macos-15", "runner: macos-14");
    assert_ne!(drifted_runner_ci, orig_ci);
    fs::write(&ci_path, &drifted_runner_ci).map_err(|e| format!("write drifted ci.yml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("ci-matrix-job-drift".to_owned())
    );

    // 4. Dropping `native-platform-tests` from the required `rust-governance` aggregate `needs`
    //    fails closed.
    let dropped_need_ci = orig_ci.replace(
        "needs: [rust-governance-linux, native-platform-tests]",
        "needs: [rust-governance-linux]",
    );
    assert_ne!(dropped_need_ci, orig_ci);
    fs::write(&ci_path, &dropped_need_ci).map_err(|e| format!("write dropped-need ci.yml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("ci-custody-seal-job-drift".to_owned())
    );

    // 5. Drifting the pinned compiler release check in `native-platform-tests` fails closed.
    let drifted_release_ci = orig_ci.replace(
        "if [ \"${actual_release}\" != \"1.100.1\" ]; then",
        "if [ \"${actual_release}\" != \"1.99.0\" ]; then",
    );
    assert_ne!(drifted_release_ci, orig_ci);
    fs::write(&ci_path, &drifted_release_ci)
        .map_err(|e| format!("write drifted-release ci.yml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("ci-matrix-job-drift".to_owned())
    );

    // 6. Drifting only the `rust-governance` aggregate job runner fails closed.
    let drifted_agg_runner_ci = orig_ci.replace(
        "    needs: [rust-governance-linux, native-platform-tests]\n    runs-on: ubuntu-24.04\n",
        "    needs: [rust-governance-linux, native-platform-tests]\n    runs-on: ubuntu-22.04\n",
    );
    assert_ne!(drifted_agg_runner_ci, orig_ci);
    fs::write(&ci_path, &drifted_agg_runner_ci)
        .map_err(|e| format!("write drifted-agg-runner ci.yml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("ci-custody-seal-job-drift".to_owned())
    );

    // 6b. Dropping or duplicating any required primary-Linux step (toolchain version check,
    //     all-target `cargo fetch --locked`, format check, clippy, Windows cross-target check,
    //     aarch64/FreeBSD cross-target check, nextest, `umask 0002` nextest, doc tests, rustdoc
    //     warnings check, approver release feature provenance check, or policy/hygiene gate) fails
    //     closed.
    for required_block in [
        "      - name: Verify pinned toolchain\n        run: rustc --version && cargo --version\n",
        "      - name: Fetch locked dependencies for all targets\n        run: cargo fetch --locked\n",
        "      - name: Format check\n        run: cargo fmt --all -- --check\n",
        "      - name: Clippy check\n        run: |\n          cargo clippy --workspace --all-targets --locked -- -D warnings\n          cargo clippy --workspace --all-targets --all-features --locked -- -D warnings\n",
        "      - name: Windows cross-target check\n        env:\n          RUSTFLAGS: \"-D warnings\"\n        run: |\n          rustup target add x86_64-pc-windows-msvc\n          cargo check --workspace --all-targets --locked --target x86_64-pc-windows-msvc\n          cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings\n          cargo clippy --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc -- -D warnings\n",
        "      - name: Unix cross-target check\n        env:\n          RUSTFLAGS: \"-D warnings\"\n        run: |\n          rustup target add aarch64-unknown-linux-gnu x86_64-unknown-freebsd\n          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target aarch64-unknown-linux-gnu\n          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target aarch64-unknown-linux-gnu\n          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target x86_64-unknown-freebsd\n          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target x86_64-unknown-freebsd\n",
        "      - name: No-std cross-target check\n        env:\n          RUSTFLAGS: \"-D warnings\"\n        run: |\n          rustup target add wasm32v1-none\n          cargo check -p munio-agent-proto --locked --target wasm32v1-none\n          cargo check -p munio-agent-proto --all-features --locked --target wasm32v1-none\n",
        "      - name: Nextest suite (CI profile)\n        run: |\n          cargo nextest run --workspace --locked --profile ci\n          cargo nextest run --workspace --all-features --locked --profile ci\n",
        "      - name: Nextest suite under umask 0002 (CI profile)\n        run: |\n          umask 0002\n          cargo nextest run --workspace --locked --profile ci\n",
        "      - name: Doc tests\n        run: |\n          cargo test --workspace --doc --locked\n          cargo test --workspace --doc --locked --all-features\n          cargo xtask verify-contracts-doctests\n",
        "      - name: Rustdoc warnings check\n        env:\n          RUSTDOCFLAGS: \"-D warnings\"\n        run: |\n          cargo doc --workspace --no-deps --locked\n          cargo doc --workspace --no-deps --all-features --locked\n",
        "      - name: Approver release feature provenance check\n        run: |\n          set -euo pipefail\n          approver_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-approver-release.XXXXXX\")\"\n          trap 'rm -rf \"${approver_target_dir}\"' EXIT\n          cargo build --locked --profile release --target-dir \"${approver_target_dir}\" --package munio-approver-app --bin munio-approve\n          approver_bin=\"$(realpath \"${approver_target_dir}/release/munio-approve\")\"\n          version_text=\"$(\"${approver_bin}\" version)\"\n          printf '%s\\n' \"${version_text}\" | grep -Eq '^munio-approve [0-9]+\\.[0-9]+\\.[0-9]+([+-][0-9A-Za-z.-]+)? features=none$'\n          \"${approver_bin}\" version -o json | jq -e '.binary == \"munio-approve\" and (.version | type == \"string\" and length > 0) and (.compiled_features | type == \"array\" and length == 0)' >/dev/null\n",
        "      - name: Policy and hygiene gates\n        run: |\n          set -euo pipefail\n          xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"\n          trap 'rm -rf \"${xtask_target_dir}\"' EXIT\n          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask\n          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"\n          (cd /tmp && \"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")\n          cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n",
    ] {
        let dropped_ci = orig_ci.replacen(required_block, "", 1);
        assert_ne!(dropped_ci, orig_ci);
        fs::write(&ci_path, &dropped_ci)
            .map_err(|e| format!("write dropped-primary-step ci.yml: {e}"))?;
        let dropped_err = run_policy_check_clean_env(seed_str);
        assert!(
            matches!(
                dropped_err.as_ref().map_err(String::as_str),
                Err("ci-matrix-job-drift" | "ci-custody-seal-job-drift")
            ),
            "expected drift failure when dropping primary step, got {dropped_err:?}"
        );

        let duplicated_ci = orig_ci.replacen(
            required_block,
            &format!("{required_block}{required_block}"),
            1,
        );
        assert_ne!(duplicated_ci, orig_ci);
        fs::write(&ci_path, &duplicated_ci)
            .map_err(|e| format!("write duplicated-primary-step ci.yml: {e}"))?;
        assert_eq!(
            run_policy_check_clean_env(seed_str),
            Err("ci-matrix-job-drift".to_owned())
        );
    }
    for dropped_line in [
        "          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target aarch64-unknown-linux-gnu\n",
        "          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target x86_64-unknown-freebsd\n",
    ] {
        let drifted_ci = orig_ci.replace(dropped_line, "");
        assert_ne!(drifted_ci, orig_ci);
        fs::write(&ci_path, &drifted_ci)
            .map_err(|e| format!("write dropped-primary-line ci.yml: {e}"))?;
        assert_eq!(
            run_policy_check_clean_env(seed_str),
            Err("ci-matrix-job-drift".to_owned())
        );
    }
    let tampered_provenance_ci = orig_ci.replace(
        "--package munio-approver-app --bin munio-approve",
        "--package munio-approver-app --all-features --bin munio-approve",
    );
    assert_ne!(tampered_provenance_ci, orig_ci);
    fs::write(&ci_path, &tampered_provenance_ci)
        .map_err(|e| format!("write tampered-provenance ci.yml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("ci-matrix-job-drift".to_owned())
    );

    // 6b2. Missing or unknown `[gates.custody_seal_gate].precondition` in `ci/gates.toml` fails
    //      closed with stable diagnostics.
    fs::write(&ci_path, &orig_ci).map_err(|e| format!("restore ci.yml: {e}"))?;
    let gates_path = seed.join("ci/gates.toml");
    let orig_gates =
        fs::read_to_string(&gates_path).map_err(|e| format!("read gates.toml: {e}"))?;
    for (needle, replacement, expected_err) in [
        (
            "precondition = \"locked-toolchain-and-offline-metadata-cache\"\n",
            "",
            "missing-custody-seal-gate-binding",
        ),
        (
            "precondition = \"locked-toolchain-and-offline-metadata-cache\"",
            "precondition = \"none\"",
            "invalid-custody-seal-gate-contract",
        ),
    ] {
        let mutated_gates = orig_gates.replacen(needle, replacement, 1);
        assert_ne!(mutated_gates, orig_gates);
        fs::write(&gates_path, &mutated_gates)
            .map_err(|e| format!("write mutated gates.toml: {e}"))?;
        assert_eq!(
            run_policy_check_clean_env(seed_str),
            Err(expected_err.to_owned())
        );
    }
    fs::write(&gates_path, &orig_gates).map_err(|e| format!("restore gates.toml: {e}"))?;

    // 6c. Dropping PostgreSQL 18 or 19, weakening `MUNIO_REQUIRE_LIVE_PG`, tampering with a
    //     PostgreSQL image digest, or drifting the `postgres-rls-conformance` aggregate job fails
    //     closed.
    for drifted_pg_ci in [
        orig_ci.replace(
            "          - pg_version: \"18\"\n            pg_image: \"mirror.gcr.io/library/postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5\"\n",
            "",
        ),
        orig_ci.replace(
            "          - pg_version: \"19\"\n            pg_image: \"mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8\"\n",
            "",
        ),
        orig_ci.replace(
            "mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8",
            "mirror.gcr.io/library/postgres:18-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8",
        ),
        orig_ci.replace(
            "          MUNIO_REQUIRE_LIVE_PG: \"1\"\n",
            "          MUNIO_REQUIRE_LIVE_PG: \"0\"\n",
        ),
        orig_ci.replace(
            "    needs: [postgres-rls-conformance-matrix]\n",
            "    needs: [rust-governance-linux]\n",
        ),
    ] {
        assert_ne!(drifted_pg_ci, orig_ci);
        fs::write(&ci_path, &drifted_pg_ci)
            .map_err(|e| format!("write drifted-pg ci.yml: {e}"))?;
        assert_eq!(
            run_policy_check_clean_env(seed_str),
            Err("ci-matrix-job-drift".to_owned())
        );
    }
    fs::write(&ci_path, &orig_ci).map_err(|e| format!("restore ci.yml: {e}"))?;

    // 7. Drifting `[toolchain].channel` in `ci/tools.lock.toml` away from `rust-toolchain.toml`
    //    fails closed.
    let drifted_toolchain_lock =
        orig_tools.replace("channel = \"1.100.1\"", "channel = \"1.99.0\"");
    assert_ne!(drifted_toolchain_lock, orig_tools);
    fs::write(&tools_path, &drifted_toolchain_lock)
        .map_err(|e| format!("write drifted toolchain lock: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("ci-matrix-toolchain-drift".to_owned())
    );
    fs::write(&tools_path, &orig_tools).map_err(|e| format!("restore tools.lock.toml: {e}"))?;

    // 8. Unknown `feature_profile` or non-governed active `activation_consumer` in
    //    `ci/matrix.toml` fails closed.
    let bad_feature_profile = orig_matrix.replacen(
        "feature_profile = \"default\"",
        "feature_profile = \"custom-unverified\"",
        1,
    );
    assert_ne!(bad_feature_profile, orig_matrix);
    fs::write(&matrix_path, &bad_feature_profile)
        .map_err(|e| format!("write bad feature_profile matrix.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("invalid-ci-matrix-target".to_owned())
    );
    let bad_active_consumer = orig_matrix.replacen(
        "activation_consumer = \"munio-store-local\"",
        "activation_consumer = \"munio-agent\"",
        1,
    );
    assert_ne!(bad_active_consumer, orig_matrix);
    fs::write(&matrix_path, &bad_active_consumer)
        .map_err(|e| format!("write bad consumer matrix.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("unknown-ci-matrix-activation-consumer".to_owned())
    );
    fs::write(&matrix_path, &orig_matrix).map_err(|e| format!("restore matrix.toml: {e}"))?;

    run_policy_check_clean_env(seed_str)?;
    Ok(())
}

/// Verifies exact pinned entries in `ci/hygiene-rules.toml` and CLI `--rules-file` policy-loading
/// and runtime matcher enforcement (narrowing accepted and actively revokes exempted compounds;
/// widening rejected).
#[test]
fn pinned_hygiene_rules_technical_compound_exemptions_match_exact_set() -> Result<(), String> {
    let root = repo_root()?;
    let rules_raw = fs::read_to_string(root.join("ci/hygiene-rules.toml"))
        .map_err(|e| format!("read ci/hygiene-rules.toml: {e}"))?;
    let mut configured: Vec<String> = rules_raw
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            let (key, val) = line.split_once('=')?;
            (key.trim() == "technical_compound_exemption").then(|| val.trim().to_owned())
        })
        .collect();
    configured.sort();
    assert_eq!(
        configured,
        vec![
            "b+tree+map".to_owned(),
            "b+tree+set".to_owned(),
            "c+str".to_owned(),
            "c+string".to_owned(),
            "v+table".to_owned(),
        ],
        "ci/hygiene-rules.toml technical_compound_exemption set must stay explicitly pinned"
    );

    // Narrowing exemptions via `--rules-file` succeeds and actively revokes the removed exemption
    // during matching; widening fails closed with `hygiene-rules-weakened`. Using `--check-text`
    // avoids any child stdin-pipe race when baseline enforcement exits before reading text input.
    let tmp = create_private_temp_dir("munio-hygiene-exemption-baseline")?;
    let _guard = TempDirGuard(tmp.clone());

    let synthetic_prefix = munio_crypto::digest::try_sha256(b"channel")
        .map_err(|e| e.to_string())?
        .to_hex();
    let baseline_plus_synthetic =
        format!("{rules_raw}\nlettered_prefix_sha256 = {synthetic_prefix}\n");
    let baseline_path = tmp.join("baseline_synthetic.toml");
    fs::write(&baseline_path, &baseline_plus_synthetic)
        .map_err(|e| format!("write baseline synthetic rules: {e}"))?;

    let narrowed_path = tmp.join("narrowed.toml");
    let narrowed_rules =
        baseline_plus_synthetic.replace("technical_compound_exemption = v+table\n", "");
    assert_ne!(narrowed_rules, baseline_plus_synthetic);
    fs::write(&narrowed_path, &narrowed_rules).map_err(|e| format!("write narrowed rules: {e}"))?;

    let widened_path = tmp.join("widened.toml");
    let widened_rules = format!("{rules_raw}\ntechnical_compound_exemption = x+custom\n");
    fs::write(&widened_path, &widened_rules).map_err(|e| format!("write widened rules: {e}"))?;

    let run_check_text = |text: &str, rules_file: &Path| -> Result<std::process::Output, String> {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["hygiene", "--check-text", text, "--rules-file"])
            .arg(rules_file)
            .output()
            .map_err(|e| format!("run xtask hygiene: {e}"))
    };

    // Baseline policy accepts `channel: VTable` because `v+table` is exempted in single-line code.
    let baseline_vtable = run_check_text("channel: VTable", &baseline_path)?;
    assert!(
        baseline_vtable.status.success(),
        "baseline technical_compound_exemption must exempt `channel: VTable`: {}",
        String::from_utf8_lossy(&baseline_vtable.stderr)
    );

    // Narrowed policy (without `v+table`) passes baseline loading on clean text, still exempts
    // `channel: CStr`, and rejects `channel: VTable` at runtime.
    let narrowed_clean = run_check_text("clean public documentation", &narrowed_path)?;
    assert!(
        narrowed_clean.status.success(),
        "narrowed technical_compound_exemption set must pass baseline check: {}",
        String::from_utf8_lossy(&narrowed_clean.stderr)
    );
    let narrowed_cstr = run_check_text("channel: CStr", &narrowed_path)?;
    assert!(
        narrowed_cstr.status.success(),
        "remaining technical_compound_exemption must still exempt `channel: CStr`: {}",
        String::from_utf8_lossy(&narrowed_cstr.stderr)
    );
    let narrowed_vtable = run_check_text("channel: VTable", &narrowed_path)?;
    assert!(
        !narrowed_vtable.status.success(),
        "removing v+table via --rules-file must reject `channel: VTable` at runtime"
    );
    let narrowed_vtable_stderr = String::from_utf8_lossy(&narrowed_vtable.stderr);
    assert!(
        narrowed_vtable_stderr.contains("forbidden-public-neutrality-marker"),
        "expected forbidden-public-neutrality-marker, got: {narrowed_vtable_stderr}"
    );

    let widened_out = run_check_text("clean public documentation", &widened_path)?;
    assert!(
        !widened_out.status.success(),
        "widened technical_compound_exemption set must fail closed"
    );
    let widened_stderr = String::from_utf8_lossy(&widened_out.stderr);
    assert!(
        widened_stderr.contains("hygiene-rules-weakened"),
        "expected hygiene-rules-weakened, got: {widened_stderr}"
    );
    Ok(())
}

#[test]
fn hygiene_cli_file_and_stdin_enforce_oversegmented_encoded_and_prose_boundaries()
-> Result<(), String> {
    use std::io::Write as _;
    use std::process::Stdio;

    let tmp = create_private_temp_dir("munio-hygiene-cli-boundaries")?;
    let _guard = TempDirGuard(tmp.clone());

    let root = repo_root()?;
    let pinned_rules = root.join("ci/hygiene-rules.toml");
    let pinned_rules_str = pinned_rules
        .to_str()
        .ok_or_else(|| "non-utf8-pinned-rules-path".to_owned())?;
    let pinned_raw = fs::read_to_string(&pinned_rules).map_err(|e| e.to_string())?;
    let xtask_bin = env!("CARGO_BIN_EXE_xtask");

    // Synthetic additive rules extending unmodified ci/hygiene-rules.toml without embedding or
    // reconstructing any real prohibited terms in executable test fixtures:
    // - `zzzq` (4-byte short term): SHA-256 = e6c3c6f2... (computed below via rules file or known digest)
    // - `channel` (lettered prefix), `epoch:1` (numbered prefix), `cobalt` (term), `alpha beta` (multiword).
    // Use plaintext terms/prefixes where applicable and synthetic SHA-256 digests matching the
    // pinned baseline format.
    let ext_rules_path = tmp.join("extended-boundary-rules.toml");
    fs::write(
        &ext_rules_path,
        format!(
            "{pinned_raw}\n\
term = zzzq\n\
term = alpha beta\n\
term_sha256 = a2bdc78162b620e9e831d1943a8320b320affa98a52441155013b6d6f0f95246\n\
lettered_prefix_sha256 = 69e36568cd8b4659389b9fcfbe1167547f6421e78168bfb439dada2ffddb0146\n\
numbered_prefix_sha256 = afc9b31d9f3f3645ae563606e1ddbe4b0e72b247e3bc9dff6251f5ee8961ae48:1\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    let ext_rules_str = ext_rules_path
        .to_str()
        .ok_or_else(|| "non-utf8-ext-rules-path".to_owned())?;

    let run_file_and_stdin = |rules: &str, payload: &str| -> Result<(bool, bool, String), String> {
        let sample_path = tmp.join("sample.txt");
        fs::write(&sample_path, payload).map_err(|e| e.to_string())?;
        let sample_str = sample_path
            .to_str()
            .ok_or_else(|| "non-utf8-sample-path".to_owned())?;
        let file_out = Command::new(xtask_bin)
            .args([
                "hygiene",
                "--rules-file",
                rules,
                "--check-text-file",
                sample_str,
            ])
            .output()
            .map_err(|e| format!("spawn xtask hygiene --check-text-file: {e}"))?;

        let mut child = Command::new(xtask_bin)
            .args(["hygiene", "--rules-file", rules, "--check-text-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn xtask hygiene --check-text-stdin: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(payload.as_bytes())
                .map_err(|e| format!("write stdin: {e}"))?;
        }
        let stdin_out = child
            .wait_with_output()
            .map_err(|e| format!("wait xtask hygiene --check-text-stdin: {e}"))?;
        let stderr = format!(
            "file={} stdin={}",
            String::from_utf8_lossy(&file_out.stderr).trim(),
            String::from_utf8_lossy(&stdin_out.stderr).trim()
        );
        Ok((
            file_out.status.success(),
            stdin_out.status.success(),
            stderr,
        ))
    };

    // Unmodified production policy accepts valid PEM blocks, canonical base64 runs, and code-syntax
    // technical compounds via both `--check-text-file` and `--check-text-stdin`.
    for benign in [
        "-----BEGIN CERTIFICATE-----\naB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV\n1wX2yZ3aB4cD5eF6gH7iJ8kL9mN0oP1q\n-----END CERTIFICATE-----\n",
        "digest=aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw==\n",
        "myChannels: BTreeSet<String>\n",
        "channel: VTable\n",
        "let seen_channels = BTreeSet::new();\n",
        "route(channel, BTreeMap::new());\n",
    ] {
        let (file_ok, stdin_ok, stderr) = run_file_and_stdin(pinned_rules_str, benign)?;
        if !file_ok || !stdin_ok {
            return Err(format!(
                "expected unmodified ci/hygiene-rules.toml to accept `{benign}` via file/stdin: {stderr}"
            ));
        }
    }

    // Synthetic policy accepts valid angle-delimited technical compounds, assignment/argument
    // technical compounds, and ordinary paired single-letter HTML tags via both CLI paths.
    for benign_ext in [
        "channel<BTreeSet>\n",
        "channel<BTreeSet<String>>\n",
        "let seen_channels = BTreeSet::new();\n",
        "foo(channel, BTreeMap::new());\n",
        "<p>channel</p>\n",
        "<b>channel</b>\n",
        "channel <b>bold</b>\n",
        "channel <a href=\"https://example.com\">link</a>\n",
    ] {
        let (file_ok, stdin_ok, stderr) = run_file_and_stdin(ext_rules_str, benign_ext)?;
        if !file_ok || !stdin_ok {
            return Err(format!(
                "expected extended rules to accept `{benign_ext}` via file/stdin: {stderr}"
            ));
        }
    }

    // Over-segmented (>16 segments) trailing prefixes, bare dense alphanumeric identifiers,
    // markers glued after `=` padding, start/end short markers on validated base64 runs, and
    // prose comma/period punctuation before technical compounds must fail closed via both paths.
    let seg16_chan =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenChannel";
    let seg17_chan =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenChannel";
    let seg18_chan = "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenSeventeenChannel";
    let seg16_epoch =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenEpoch";
    let seg17_epoch =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenEpoch";
    let seg18_epoch = "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenSeventeenEpoch";

    for (label, payload, expected_reason) in [
        (
            "16-seg-lettered",
            format!("{seg16_chan} A"),
            "forbidden-public-neutrality-marker",
        ),
        (
            "17-seg-lettered",
            format!("{seg17_chan} A"),
            "forbidden-public-neutrality-marker",
        ),
        (
            "18-seg-lettered-helper",
            format!("{seg18_chan} AHelper"),
            "forbidden-public-neutrality-marker",
        ),
        (
            "16-seg-numbered",
            format!("{seg16_epoch} 1"),
            "forbidden-transient-planning-label",
        ),
        (
            "17-seg-numbered",
            format!("{seg17_epoch} 1"),
            "forbidden-transient-planning-label",
        ),
        (
            "18-seg-numbered-spelled",
            format!("{seg18_epoch} One"),
            "forbidden-transient-planning-label",
        ),
        (
            "bare-dense-short",
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1Zzzq".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "bare-dense-long",
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1Cobalt".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "bare-dense-two-word",
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1AlphaBeta".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "bare-dense-numbered-spelled",
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1EpochOne".to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "post-pad-short",
            "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw==Zzzq".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "b64-start-short",
            "ZzzqAeF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wX".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "b64-end-short",
            "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0Zzzq".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "prose-comma-btreeset",
            "channel, BTreeSet".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "prose-period-btreeset",
            "channel. BTreeSet".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "prose-dot-vtable",
            "channel.VTable".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "assignment-cstring",
            "channel = CString".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "parenthetical-btreeset",
            "channel (BTreeSet)".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "17-seg-split-term",
            "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenCoBalt"
                .to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "17-seg-split-lettered",
            "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenChanNel A"
                .to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "17-seg-split-numbered",
            "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenEpOch1"
                .to_owned(),
            "forbidden-transient-planning-label",
        ),
        (
            "leetspeak-lettered-spaced",
            "ch4nn3l A".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "leetspeak-lettered-glued",
            "Ch4nn3lA".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "angle-spaced-single-letter",
            "channel <B>".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "angle-glued-single-letter",
            "channel<B>".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "angle-spaced-technical-compound",
            "channel <BTreeSet>".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "angle-unclosed-technical-compound",
            "channel<BTreeSet".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "angle-non-exact-technical-compound",
            "channel<BTreeSetHelper>".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "html-unclosed-single-letter",
            "channel <b>".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "html-empty-single-letter",
            "channel <b></b>".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "html-uppercase-single-letter",
            "channel <B>bold</B>".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "html-stray-closing-single-letter",
            "channel</b>".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "arrow-single-letter",
            "channel -> B".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "ref-single-letter",
            "channel: &B".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "bare-assignment-btreeset",
            "channel = BTreeSet".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
        (
            "non-exact-assignment-btreeset",
            "channel = BTreeSetHelper::new()".to_owned(),
            "forbidden-public-neutrality-marker",
        ),
    ] {
        let (file_ok, stdin_ok, stderr) = run_file_and_stdin(ext_rules_str, &payload)?;
        if file_ok || stdin_ok {
            return Err(format!(
                "case `{label}` unexpectedly passed (file_ok={file_ok}, stdin_ok={stdin_ok}): {stderr}"
            ));
        }
        if !stderr.contains(expected_reason) {
            return Err(format!(
                "case `{label}` did not report `{expected_reason}`: {stderr}"
            ));
        }
    }
    Ok(())
}

#[test]
fn governance_near_4_mib_single_char_alphabet_passes_check_text_file() -> Result<(), String> {
    let tmp = create_private_temp_dir("near-4mib-single-char-alpha")?;
    let alpha_line = "a b c d e f g h i j k l m n o p q r s t u v w x y z\n";
    let near_4mib_path = tmp.join("near-4mib-alpha.txt");
    let near_4mib_payload = alpha_line.repeat(4_188_132 / alpha_line.len());
    assert_eq!(near_4mib_payload.len(), 4_188_132);
    fs::write(&near_4mib_path, &near_4mib_payload).map_err(|e| e.to_string())?;
    let pinned_rules_path = repo_root()?.join("ci/hygiene-rules.toml");
    let pinned_rules_str = pinned_rules_path
        .to_str()
        .ok_or_else(|| "non-utf8-pinned-rules-path".to_owned())?;
    let near_4mib_str = near_4mib_path
        .to_str()
        .ok_or_else(|| "non-utf8-near-4mib-path".to_owned())?;
    let res = xtask::run([
        "hygiene",
        "--rules-file",
        pinned_rules_str,
        "--check-text-file",
        near_4mib_str,
    ]);
    let _ = fs::remove_dir_all(&tmp);
    assert_eq!(
        res,
        Ok(()),
        "near-4 MiB benign repeated alphabet file must pass --check-text-file under pinned rules"
    );
    Ok(())
}

#[test]
fn governance_plaintext_rules_enforce_lifetime_plural_leet_and_exhaustion_parity()
-> Result<(), String> {
    let tmp = create_private_temp_dir("plaintext-rules-parity")?;
    let pinned_rules_raw = fs::read_to_string(repo_root()?.join("ci/hygiene-rules.toml"))
        .map_err(|e| e.to_string())?;
    let ext_rules_path = tmp.join("plaintext-rules.toml");
    let ext_rules_content = format!(
        "{pinned_rules_raw}\nterm = bramble\nterm = quux-agent\nterm = alpha beta gamma\nnumbered_prefix = lot:1\n"
    );
    fs::write(&ext_rules_path, &ext_rules_content).map_err(|e| e.to_string())?;
    let ext_rules_str = ext_rules_path
        .to_str()
        .ok_or_else(|| "non-utf8-ext-rules-path".to_owned())?;
    let exe = env!("CARGO_BIN_EXE_xtask");

    for (label, payload, expected_reason) in [
        (
            "lifetime-glued",
            "lot<'a>1",
            "forbidden-transient-planning-label",
        ),
        (
            "lifetime-spaced",
            "lot<'a> 1",
            "forbidden-transient-planning-label",
        ),
        (
            "turbofish-lifetime",
            "lot::<'a>1",
            "forbidden-transient-planning-label",
        ),
        (
            "ref-lifetime",
            "lot: &'a 1",
            "forbidden-transient-planning-label",
        ),
        (
            "bare-lifetime",
            "lot 'a 1",
            "forbidden-transient-planning-label",
        ),
        (
            "multi-lifetime",
            "lot<'a, 'b>1",
            "forbidden-transient-planning-label",
        ),
        (
            "long-lifetime",
            "lot<'a_b_c_d_e_f_g_h_i_j>1",
            "forbidden-transient-planning-label",
        ),
        (
            "lifetime-exhausted-count",
            "lot<'a, 'b, 'c, 'd, 'e, 'f, 'g, 'h, 'i>1",
            "forbidden-transient-planning-label",
        ),
        (
            "lifetime-exhausted-bytes",
            "lot<'a_b_c_d_e_f_g_h_i_j_k_l_m_n_o_p_q_r_s_t_u_v_w_x_y_z_0_1_2_3_4_5_6>1",
            "forbidden-transient-planning-label",
        ),
        (
            "plain-plural-lower",
            "brambles",
            "forbidden-public-neutrality-marker",
        ),
        (
            "plain-plural-title",
            "Brambles",
            "forbidden-public-neutrality-marker",
        ),
        (
            "plain-plural-upper",
            "BRAMBLES",
            "forbidden-public-neutrality-marker",
        ),
        (
            "plain-leet",
            "br4mble",
            "forbidden-public-neutrality-marker",
        ),
        (
            "plain-2seg-plural",
            "quux-agents",
            "forbidden-public-neutrality-marker",
        ),
        (
            "plain-3seg-leet",
            "alpha b3ta gammas",
            "forbidden-public-neutrality-marker",
        ),
    ] {
        let text_res = xtask::run([
            "hygiene",
            "--rules-file",
            ext_rules_str,
            "--check-text",
            payload,
        ]);
        match text_res {
            Err(err) if err.reason() == expected_reason => {}
            other => {
                let _ = fs::remove_dir_all(&tmp);
                return Err(format!(
                    "--check-text case `{label}` expected `{expected_reason}`, got `{other:?}`"
                ));
            }
        }

        let payload_path = tmp.join(format!("{label}.txt"));
        fs::write(&payload_path, payload).map_err(|e| e.to_string())?;
        let payload_str = payload_path
            .to_str()
            .ok_or_else(|| "non-utf8-payload-path".to_owned())?;
        let file_res = xtask::run([
            "hygiene",
            "--rules-file",
            ext_rules_str,
            "--check-text-file",
            payload_str,
        ]);
        match file_res {
            Err(err) if err.reason() == expected_reason => {}
            other => {
                let _ = fs::remove_dir_all(&tmp);
                return Err(format!(
                    "--check-text-file case `{label}` expected `{expected_reason}`, got `{other:?}`"
                ));
            }
        }

        let mut child = Command::new(exe)
            .args([
                "hygiene",
                "--rules-file",
                ext_rules_str,
                "--check-text-stdin",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        if let Some(mut stdin) = child.stdin.take() {
            std::io::Write::write_all(&mut stdin, payload.as_bytes()).map_err(|e| e.to_string())?;
        }
        let output = child.wait_with_output().map_err(|e| e.to_string())?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.success() || !stderr.contains(expected_reason) {
            let _ = fs::remove_dir_all(&tmp);
            return Err(format!(
                "--check-text-stdin case `{label}` expected `{expected_reason}` failure, got status={} stderr={stderr}",
                output.status
            ));
        }
    }

    for benign in [
        "lot<'a>config",
        "lot: VTable",
        "lot: VTable<x>",
        "lot: &'a VTable",
        "mybramble",
        "quuxagent",
        "alpha^beta gamma",
    ] {
        let res = xtask::run([
            "hygiene",
            "--rules-file",
            ext_rules_str,
            "--check-text",
            benign,
        ]);
        if res.is_err() {
            let _ = fs::remove_dir_all(&tmp);
            return Err(format!(
                "benign control `{benign}` unexpectedly failed: {res:?}"
            ));
        }
    }

    // Bare prose, glued, extended, and connector-interposed `VTable` forms must remain rejected
    // for numbered prefixes, and removing `v+table` from the rules file must reject `lot: VTable`.
    for rejected in [
        "lot V",
        "lot VTable",
        "lotVTable",
        "lot: VTableEntry",
        "lot no VTable",
    ] {
        let res = xtask::run([
            "hygiene",
            "--rules-file",
            ext_rules_str,
            "--check-text",
            rejected,
        ]);
        match res {
            Err(err) if err.reason() == "forbidden-transient-planning-label" => {}
            other => {
                let _ = fs::remove_dir_all(&tmp);
                return Err(format!(
                    "expected forbidden-transient-planning-label for `{rejected}`, got `{other:?}`"
                ));
            }
        }
    }

    let rules_without_vtable = ext_rules_content
        .lines()
        .filter(|line| line.trim() != "technical_compound_exemption = v+table")
        .collect::<Vec<_>>()
        .join("\n");
    let no_vtable_rules_path = tmp.join("no-vtable-rules.toml");
    fs::write(&no_vtable_rules_path, &rules_without_vtable).map_err(|e| e.to_string())?;
    let no_vtable_rules_str = no_vtable_rules_path
        .to_str()
        .ok_or_else(|| "non-utf8-no-vtable-rules-path".to_owned())?;
    match xtask::run([
        "hygiene",
        "--rules-file",
        no_vtable_rules_str,
        "--check-text",
        "lot: VTable",
    ]) {
        Err(err) if err.reason() == "forbidden-transient-planning-label" => {}
        other => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(format!(
                "removing `v+table` exemption must reject `lot: VTable`, got `{other:?}`"
            ));
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

fn run_pinned_check_text_file(label: &str, payload: &str) -> Result<(), String> {
    let tmp = TempDirGuard(create_private_temp_dir(label)?);
    let payload_path = tmp.0.join("corpus.txt");
    fs::write(&payload_path, payload).map_err(|e| e.to_string())?;
    let pinned_rules_path = repo_root()?.join("ci/hygiene-rules.toml");
    let pinned_rules_str = pinned_rules_path
        .to_str()
        .ok_or_else(|| "non-utf8-pinned-rules-path".to_owned())?;
    let payload_str = payload_path
        .to_str()
        .ok_or_else(|| "non-utf8-payload-path".to_owned())?;
    xtask::run([
        "hygiene",
        "--rules-file",
        pinned_rules_str,
        "--check-text-file",
        payload_str,
    ])
    .map_err(|err| format!("{label} failed under pinned rules: {err}"))
}

#[test]
fn governance_uppercase_hex_64kib_fixture_passes_file_and_repo_scan() -> Result<(), String> {
    let hex_digits = b"0123456789ABCDEF";
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next_from = |alphabet: &[u8]| -> char {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        alphabet[(state as usize) % alphabet.len()] as char
    };
    let mut hex_corpus = String::with_capacity(72_000);
    while hex_corpus.len() < 66_000 {
        hex_corpus.push_str("0X");
        for _ in 0..64 {
            hex_corpus.push(next_from(hex_digits));
        }
        hex_corpus.push(' ');
        for _ in 0..128 {
            hex_corpus.push(next_from(hex_digits));
        }
        hex_corpus.push('\n');
    }
    assert!(hex_corpus.len() >= 65_536);
    run_pinned_check_text_file("scale-upper-hex-file", &hex_corpus)?;

    let seed = TempDirGuard(make_temp_seed("scale-upper-hex-repo")?);
    let hex_fixture = seed.0.join("digests.txt");
    fs::write(&hex_fixture, &hex_corpus).map_err(|e| e.to_string())?;
    let pinned_rules_path = repo_root()?.join("ci/hygiene-rules.toml");
    let pinned_rules_str = pinned_rules_path
        .to_str()
        .ok_or_else(|| "non-utf8-pinned-rules-path".to_owned())?;
    let seed_str = seed
        .0
        .to_str()
        .ok_or_else(|| "non-utf8-seed-path".to_owned())?;
    xtask::run([
        "hygiene",
        "--rules-file",
        pinned_rules_str,
        "--root",
        seed_str,
    ])
    .map_err(|err| format!("uppercase hex fixture failed repo scan: {err}"))
}

#[test]
fn governance_uppercase_alternating_letter_digit_64kib_passes_check_text_file() -> Result<(), String>
{
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next_from = |alphabet: &[u8]| -> char {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        alphabet[(state as usize) % alphabet.len()] as char
    };
    let mut upper_alt = String::with_capacity(70_000);
    let upper_letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let digits = b"0123456789";
    while upper_alt.len() < 66_000 {
        for _ in 0..24 {
            upper_alt.push(next_from(upper_letters));
            upper_alt.push(next_from(digits));
        }
        upper_alt.push(' ');
    }
    assert!(upper_alt.len() >= 65_536);
    run_pinned_check_text_file("scale-upper-alt", &upper_alt)
}

#[test]
fn governance_short_mixed_case_leet_tokens_stay_within_budget() -> Result<(), String> {
    let mut short_mixed_leet = String::with_capacity(70_000);
    let safe_consonants = b"DGHJNQXZ";
    for idx in 0..3_500usize {
        let a = safe_consonants[idx % safe_consonants.len()] as char;
        let b = safe_consonants[(idx / safe_consonants.len()) % safe_consonants.len()] as char;
        let c = safe_consonants
            [(idx / (safe_consonants.len() * safe_consonants.len())) % safe_consonants.len()]
            as char;
        let d = safe_consonants[(idx / 512) % safe_consonants.len()] as char;
        short_mixed_leet.push_str(&format!("q{a}1{b}1{c}1{d}1G1H1J1N1Q1 "));
    }
    assert!(short_mixed_leet.len() >= 65_536);
    run_pinned_check_text_file("scale-short-mixed-leet", &short_mixed_leet)
}

#[test]
fn governance_pure_alpha_alternating_case_64kib_passes_check_text_file() -> Result<(), String> {
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next_from = |alphabet: &[u8]| -> char {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        alphabet[(state as usize) % alphabet.len()] as char
    };
    let mut alpha_alt = String::with_capacity(70_000);
    let safe_lower = b"dghjnqxz";
    let safe_upper = b"DGHJNQXZ";
    while alpha_alt.len() < 66_000 {
        for _ in 0..16 {
            alpha_alt.push(next_from(safe_lower));
            alpha_alt.push(next_from(safe_upper));
        }
        alpha_alt.push(' ');
    }
    assert!(alpha_alt.len() >= 65_536);
    run_pinned_check_text_file("scale-alpha-alt", &alpha_alt)
}

#[test]
fn governance_bare_high_entropy_alnum_64kib_passes_check_text_file() -> Result<(), String> {
    let mixed_alphabet = b"aAbBcC1D";
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_byte = |alpha: &[u8]| -> char {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        alpha[(state as usize) % alpha.len()] as char
    };
    let mut big_mixed = String::with_capacity(70_000);
    while big_mixed.len() < 66_000 {
        if !big_mixed.is_empty() {
            big_mixed.push(' ');
        }
        for _ in 0..30 {
            big_mixed.push(next_byte(mixed_alphabet));
        }
    }
    assert!(big_mixed.len() >= 65_536);
    run_pinned_check_text_file("scale-bare-high-entropy", &big_mixed)
}

#[test]
fn governance_benign_unique_digit_identifiers_200kib_pass_check_text_file() -> Result<(), String> {
    let mut benign_rows = String::with_capacity(260_000);
    for idx in 0..25_000usize {
        use std::fmt::Write as _;
        let _ = write!(benign_rows, "row{idx}, ");
    }
    assert!(benign_rows.len() >= 200_000);
    run_pinned_check_text_file("scale-benign-rows-200kib", &benign_rows)
}

#[test]
fn governance_repetitive_4_mib_camel_case_corpus_passes_check_text_file() -> Result<(), String> {
    let unit = "XqZvJkWpYbQhFm ";
    assert_eq!(unit.len(), 15);
    let reps = 4_194_240 / unit.len();
    assert_eq!(reps * unit.len(), 4_194_240);
    let large_corpus = unit.repeat(reps);
    run_pinned_check_text_file("scale-repetitive-4mib-camel", &large_corpus)
}

#[test]
fn governance_three_view_256kib_single_char_alphabet_passes_check_text_file() -> Result<(), String>
{
    let alpha_line = "a b c d e f g h i j k l m n o p q r s t u v w x y z\n";
    let mut three_view_256k = String::with_capacity(256 * 1024);
    three_view_256k.push_str("<b>ok</b> _ok_\n");
    while three_view_256k.len() + alpha_line.len() <= 256 * 1024 {
        three_view_256k.push_str(alpha_line);
    }
    run_pinned_check_text_file("scale-three-view-256kib", &three_view_256k)
}

#[test]
fn governance_approver_production_decision_modules_remain_registered() -> Result<(), String> {
    let root = repo_root()?;
    let gates_toml = fs::read_to_string(root.join("ci/gates.toml"))
        .map_err(|e| format!("read ci/gates.toml: {e}"))?;

    let mut in_core_decisions = false;
    let mut in_paths = false;
    let mut registered = std::collections::BTreeSet::new();
    for raw_line in gates_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_core_decisions = line == "[coverage.core_decisions]";
            in_paths = false;
            continue;
        }
        if !in_core_decisions {
            continue;
        }
        if line.starts_with("paths") && line.contains('[') {
            in_paths = true;
            if line.contains(']') {
                for segment in line.split('"').skip(1).step_by(2) {
                    registered.insert(segment.to_owned());
                }
                in_paths = false;
            }
            continue;
        }
        if in_paths {
            if line.starts_with(']') {
                in_paths = false;
                continue;
            }
            for segment in line.split('"').skip(1).step_by(2) {
                registered.insert(segment.to_owned());
            }
        }
    }

    if registered.is_empty() {
        return Err(
            "failed to parse [coverage.core_decisions].paths from ci/gates.toml".to_owned(),
        );
    }

    let mut missing = Vec::new();
    for crate_dir in ["crates/munio-approver-verify", "crates/munio-approver"] {
        let src_dir = root.join(crate_dir).join("src");
        let entries =
            fs::read_dir(&src_dir).map_err(|e| format!("read {}: {e}", src_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry in {}: {e}", src_dir.display()))?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            // `lib.rs` in both crates is a re-export shim plus `#[cfg(test)]` test suite.
            if file_name == "lib.rs" || file_name.ends_with("_tests.rs") {
                continue;
            }
            let rel = format!("{crate_dir}/src/{file_name}");
            if !registered.contains(&rel) {
                missing.push(rel);
            }
        }
    }

    if !missing.is_empty() {
        missing.sort();
        return Err(format!(
            "unregistered approver decision modules in [coverage.core_decisions].paths: {}",
            missing.join(", ")
        ));
    }
    Ok(())
}

#[test]
fn io_free_domain_crates_boundary_e2e() -> Result<(), String> {
    let seed = TempDirGuard(make_temp_seed("io-free-domain-crates-e2e")?);
    let root_str = seed.0.to_str().ok_or_else(|| "non-utf8-path".to_owned())?;
    run_policy_check_clean_env(root_str)?;

    let exec_lib = seed.0.join("crates/munio-execution/src/lib.rs");
    for violation in [
        "#![no_std]\nuse std::net::TcpStream;\npub fn bad(_s: TcpStream) {}\n",
        "#![no_std]\nuse std as s;\npub fn bad() { let _ = s::fs::read(\"x\"); }\n",
        "#![no_std]\nuse std::{fmt, self as s};\npub fn bad() { let _ = s::env::vars(); }\n",
        "#![no_std]\nextern crate r#std as s;\npub fn bad() { let _ = s::process::id(); }\n",
        "#![no_std]\npub fn bad() { println!(\"leaked\"); }\n",
        "#![no_std]\npub fn bad(v: u32) { let _ = dbg!(v); }\n",
    ] {
        fs::write(&exec_lib, violation).map_err(|e| format!("write io violation: {e}"))?;
        assert_eq!(
            run_policy_check_clean_env(root_str).err().as_deref(),
            Some("unauthorized-io-in-domain-crate"),
            "expected policy-check rejection for: {violation}"
        );
    }

    // Source inclusion macros (`include_str!`, etc.) fail closed in IO-free crates.
    fs::write(
        &exec_lib,
        "#![no_std]\nconst LEAK: &str = include_str!(\"../Cargo.toml\");\n",
    )
    .map_err(|e| format!("write include_str violation: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(root_str).err().as_deref(),
        Some("unauthorized-source-inclusion-in-io-free-crate")
    );

    // External `#[path = ...]` module indirection fails closed at policy-check (custody-seal
    // gate runs ahead of io-boundary; both reject `#[path = ...]`).
    fs::write(
        &exec_lib,
        "#![no_std]\n#[path = \"../outside.rs\"] mod outside;\n",
    )
    .map_err(|e| format!("write path attr violation: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(root_str).err().as_deref(),
        Some("uninspected-custody-seal-path-attribute")
    );

    // Missing crate-root `#![no_std]` fails closed.
    fs::write(&exec_lib, "pub fn missing_no_std() {}\n")
        .map_err(|e| format!("write missing no_std: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(root_str).err().as_deref(),
        Some("missing-no-std-in-io-free-crate")
    );

    fs::write(
        &exec_lib,
        "#![no_std]\n// Comments mentioning use std as s; and println!(\"x\") are ignored.\npub const NOTE: &str = \"use std::{self as s}; dbg!(1);\";\npub fn pure_marker() {}\n",
    )
    .map_err(|e| format!("restore pure lib: {e}"))?;
    run_policy_check_clean_env(root_str)?;

    // `munio-agent-proto` is likewise guarded by `[io_free_domain_crates]`.
    let proto_lib = seed.0.join("crates/munio-agent-proto/src/lib.rs");
    fs::write(
        &proto_lib,
        "#![no_std]\nuse std::net::TcpStream;\npub fn bad(_s: TcpStream) {}\n",
    )
    .map_err(|e| format!("write agent-proto io violation: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(root_str).err().as_deref(),
        Some("unauthorized-io-in-domain-crate")
    );
    fs::write(&proto_lib, "#![no_std]\npub fn pure_proto_marker() {}\n")
        .map_err(|e| format!("restore pure agent-proto lib: {e}"))?;
    run_policy_check_clean_env(root_str)?;
    let ownership_path = seed.0.join("governance/ownership.toml");
    let orig = fs::read_to_string(&ownership_path).map_err(|e| format!("read ownership: {e}"))?;
    let tampered = orig.replace(
        "\"munio-execution\",",
        "\"munio-execution\",\n  \"nonexistent-domain-crate\",",
    );
    fs::write(&ownership_path, tampered).map_err(|e| format!("write tampered ownership: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(root_str).err().as_deref(),
        Some("unknown-io-free-domain-crate")
    );
    Ok(())
}

#[test]
fn policy_check_rejects_unpinned_workflow_action_and_tampered_tool_cache_script()
-> Result<(), String> {
    let seed = TempDirGuard(make_temp_seed("tool-cache-policy-drift")?);
    let root_str = seed.0.to_str().ok_or_else(|| "non-utf8-path".to_owned())?;
    run_policy_check_clean_env(root_str)?;

    // 1. Tampering with ci/scripts/provision-cargo-tool.py fails closed on digest verification.
    let script_path = seed.0.join("ci/scripts/provision-cargo-tool.py");
    let orig_script =
        fs::read_to_string(&script_path).map_err(|e| format!("read provision script: {e}"))?;
    fs::write(&script_path, format!("{orig_script}# tampered\n"))
        .map_err(|e| format!("write tampered script: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(root_str).err().as_deref(),
        Some("ci-tool-cache-script-digest-mismatch")
    );
    fs::write(&script_path, &orig_script).map_err(|e| format!("restore provision script: {e}"))?;
    run_policy_check_clean_env(root_str)?;

    // 2. Adding restore-keys to actions/cache/restore fails closed.
    let ci_path = seed.0.join(".github/workflows/ci.yml");
    let orig_ci = fs::read_to_string(&ci_path).map_err(|e| format!("read ci.yml: {e}"))?;
    let restore_keys_ci = orig_ci.replacen(
        "          path: ~/.munio-tool-cache/cargo-nextest\n",
        "          path: ~/.munio-tool-cache/cargo-nextest\n          restore-keys: munio-tool-\n",
        1,
    );
    assert_ne!(restore_keys_ci, orig_ci);
    fs::write(&ci_path, &restore_keys_ci).map_err(|e| format!("write restore-keys ci: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(root_str).err().as_deref(),
        Some("cache-mode-contract")
    );

    // 2b. Dropping the main-only cache-hit guard on actions/cache/save fails closed.
    let unguarded_save_ci = orig_ci.replacen(
        "        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit != 'true'\n",
        "",
        1,
    );
    assert_ne!(unguarded_save_ci, orig_ci);
    fs::write(&ci_path, &unguarded_save_ci).map_err(|e| format!("write unguarded save ci: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(root_str).err().as_deref(),
        Some("ci-matrix-job-drift")
    );

    // 3. Replacing a SHA-pinned actions/cache/restore with a mutable tag fails closed on action pinning.
    let mutable_tag_ci = orig_ci.replacen(
        "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        "actions/cache/restore@v6",
        1,
    );
    assert_ne!(mutable_tag_ci, orig_ci);
    fs::write(&ci_path, &mutable_tag_ci).map_err(|e| format!("write mutable-tag ci: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(root_str).err().as_deref(),
        Some("ci.yml: unpinned-workflow-action")
    );
    fs::write(&ci_path, &orig_ci).map_err(|e| format!("restore ci.yml: {e}"))?;
    run_policy_check_clean_env(root_str)?;

    // 3b. Tampering a pinned binary_sha256 in ci/tools.lock.toml fails closed.
    let lock_path = seed.0.join("ci/tools.lock.toml");
    let orig_lock =
        fs::read_to_string(&lock_path).map_err(|e| format!("read tools.lock.toml: {e}"))?;
    let bad_lock = orig_lock.replacen(
        "binary_sha256 = \"eae075c1f810a15aa3ffa31d774d2a9e3dbbbab3d0a1b8c3abad4f2cdb64c2b3\"",
        "binary_sha256 = \"not-a-sha256\"",
        1,
    );
    assert_ne!(bad_lock, orig_lock);
    fs::write(&lock_path, &bad_lock).map_err(|e| format!("write bad tools.lock: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(root_str).err().as_deref(),
        Some("invalid-ci-tool-artifact-pin")
    );
    fs::write(&lock_path, &orig_lock).map_err(|e| format!("restore tools.lock.toml: {e}"))?;
    run_policy_check_clean_env(root_str)?;

    // 4. Unpinned action in another workflow file (scheduled.yml) also fails closed.
    let sched_path = seed.0.join(".github/workflows/scheduled.yml");
    let orig_sched =
        fs::read_to_string(&sched_path).map_err(|e| format!("read scheduled.yml: {e}"))?;
    let mutable_sched = orig_sched.replacen(
        "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
        "actions/checkout@v4",
        1,
    );
    assert_ne!(mutable_sched, orig_sched);
    fs::write(&sched_path, &mutable_sched).map_err(|e| format!("write mutable sched: {e}"))?;
    let err = run_policy_check_clean_env(root_str)
        .err()
        .ok_or_else(|| "expected unpinned-workflow-action error".to_owned())?;
    assert!(
        err.contains("unpinned-workflow-action"),
        "expected unpinned-workflow-action in error, got: {err}"
    );
    fs::write(&sched_path, &orig_sched).map_err(|e| format!("restore scheduled.yml: {e}"))?;
    run_policy_check_clean_env(root_str)?;

    // 5. Unpinned action in an arbitrary additional workflow file under `.github/workflows/`
    //    must also be caught by repository-wide workflow pinning enforcement.
    let extra_wf = seed.0.join(".github/workflows/extra-audit.yml");
    fs::write(
        &extra_wf,
        "name: Extra\non:\n  workflow_dispatch:\njobs:\n  check:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n",
    )
    .map_err(|e| format!("write extra workflow: {e}"))?;
    let extra_err = run_policy_check_clean_env(root_str)
        .err()
        .ok_or_else(|| "expected unpinned-workflow-action for extra workflow".to_owned())?;
    assert!(
        extra_err.contains("unpinned-workflow-action"),
        "expected unpinned-workflow-action in extra workflow error, got: {extra_err}"
    );
    fs::remove_file(&extra_wf).map_err(|e| format!("remove extra workflow: {e}"))?;
    Ok(())
}

fn find_python_311() -> Option<String> {
    for candidate in ["python3", "python"] {
        let ok = Command::new(candidate)
            .args([
                "-c",
                "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)",
            ])
            .output()
            .ok()
            .is_some_and(|out| out.status.success());
        if ok {
            return Some(candidate.to_owned());
        }
    }
    None
}

#[test]
fn provision_cargo_tool_script_e2e_verifies_cache_and_fallback() -> Result<(), String> {
    let Some(python_bin) = find_python_311() else {
        return Err(
            "python >= 3.11 is required to test ci/scripts/provision-cargo-tool.py".to_owned(),
        );
    };
    let root = repo_root()?;
    let script_path = root.join("ci/scripts/provision-cargo-tool.py");
    let work = TempDirGuard(create_private_temp_dir("munio-provision-tool-e2e")?);

    // Compile two tiny native Rust fixture executables so the test works identically on Linux,
    // macOS, and Windows (.exe) without relying on `chmod(2)` or POSIX shebangs:
    // - `good_bin`: reports the expected nextest version line.
    // - `evil_bin`: writes a marker file if executed, proving tampered caches are rejected
    //   against the pinned lockfile digest BEFORE execution.
    let exe_suffix = std::env::consts::EXE_SUFFIX;
    let test_target = if cfg!(windows) {
        "x86_64-pc-windows-msvc"
    } else {
        "x86_64-unknown-linux-gnu"
    };
    let bin_name = format!("cargo-nextest{exe_suffix}");
    let good_src = work.0.join("good_tool.rs");
    let evil_src = work.0.join("evil_tool.rs");
    let good_bin = work.0.join(format!("good-tool{exe_suffix}"));
    let evil_bin = work.0.join(format!("evil-tool{exe_suffix}"));

    fs::write(
        &good_src,
        r#"
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.as_slice() == ["nextest", "--version"] {
        let line = env::var("MUNIO_MOCK_VERSION_LINE")
            .unwrap_or_else(|_| "cargo-nextest 0.9.152 (test-fixture)".to_owned());
        println!("{line}");
        return ExitCode::SUCCESS;
    }
    eprintln!("unexpected args: {args:?}");
    ExitCode::from(9)
}
"#,
    )
    .map_err(|e| format!("write good fixture source: {e}"))?;

    fs::write(
        &evil_src,
        r#"
use std::env;
use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    if let Ok(marker) = env::var("MUNIO_EVIL_MARKER") {
        let _ = fs::write(marker, "EXECUTED_POISONED_BINARY\n");
    }
    println!("cargo-nextest 0.9.152 (poisoned-fixture)");
    ExitCode::SUCCESS
}
"#,
    )
    .map_err(|e| format!("write evil fixture source: {e}"))?;

    let rustc_bin = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    for (src, out_bin) in [(&good_src, &good_bin), (&evil_src, &evil_bin)] {
        let out = Command::new(&rustc_bin)
            .args(["--edition", "2024"])
            .arg(src)
            .arg("-o")
            .arg(out_bin)
            .output()
            .map_err(|e| format!("spawn rustc for fixture: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "compile mock fixture failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }

    // Build pinned `.tar.gz` and `.zip` release archives plus corresponding lockfiles using
    // Python's stdlib (`tarfile`, `zipfile`, `hashlib`).
    let tgz_archive = work.0.join("cargo-nextest-0.9.152.tar.gz");
    let zip_archive = work.0.join("cargo-nextest-0.9.152.zip");
    let tgz_lock = work.0.join("tgz.lock.toml");
    let zip_lock = work.0.join("zip.lock.toml");
    let bad_bin_digest_lock = work.0.join("bad-bin-digest.lock.toml");
    let good_sha_file = work.0.join("good.sha256");
    let evil_sha_file = work.0.join("evil.sha256");

    let prep_script = r#"
import hashlib, io, pathlib, sys, tarfile, zipfile

good_bin = pathlib.Path(sys.argv[1])
evil_bin = pathlib.Path(sys.argv[2])
bin_name = sys.argv[3]
target = sys.argv[4]
tgz_archive = pathlib.Path(sys.argv[5])
zip_archive = pathlib.Path(sys.argv[6])
tgz_lock = pathlib.Path(sys.argv[7])
zip_lock = pathlib.Path(sys.argv[8])
bad_bin_lock = pathlib.Path(sys.argv[9])
good_sha_file = pathlib.Path(sys.argv[10])
evil_sha_file = pathlib.Path(sys.argv[11])

good_bytes = good_bin.read_bytes()
evil_bytes = evil_bin.read_bytes()
good_sha = hashlib.sha256(good_bytes).hexdigest()
evil_sha = hashlib.sha256(evil_bytes).hexdigest()
good_sha_file.write_text(good_sha, encoding="utf-8")
evil_sha_file.write_text(evil_sha, encoding="utf-8")

with tarfile.open(tgz_archive, "w:gz") as tf:
    info = tarfile.TarInfo(name=bin_name)
    info.size = len(good_bytes)
    info.mode = 0o755
    tf.addfile(info, io.BytesIO(good_bytes))

zip_member = f"nested/{bin_name}"
with zipfile.ZipFile(zip_archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr(zip_member, good_bytes)

tgz_sha = hashlib.sha256(tgz_archive.read_bytes()).hexdigest()
zip_sha = hashlib.sha256(zip_archive.read_bytes()).hexdigest()

def render_lock(url: str, archive_sha: str, member: str, bin_sha: str) -> str:
    return (
        'schema_version = 1\n\n'
        '[toolchain]\nchannel = "1.100.1"\n\n'
        '[tool_cache]\ninstall_format = "pinned-release-archive-v1"\n\n'
        '[tools.cargo-nextest]\nversion = "0.9.152"\nactive = true\n\n'
        f'[tools.cargo-nextest.artifacts.{target}]\n'
        f'url = "{url}"\n'
        f'archive_sha256 = "{archive_sha}"\n'
        f'archive_member = "{member}"\n'
        f'binary_sha256 = "{bin_sha}"\n'
    )

tgz_lock.write_text(
    render_lock("https://127.0.0.1:1/unreachable/cargo-nextest.tar.gz", tgz_sha, bin_name, good_sha),
    encoding="utf-8",
)
zip_lock.write_text(
    render_lock("https://127.0.0.1:1/unreachable/cargo-nextest.zip", zip_sha, zip_member, good_sha),
    encoding="utf-8",
)
bad_bin_lock.write_text(
    render_lock("https://127.0.0.1:1/unreachable/cargo-nextest.tar.gz", tgz_sha, bin_name, "0" * 64),
    encoding="utf-8",
)
"#;
    let prep_out = Command::new(&python_bin)
        .args(["-B", "-c", prep_script])
        .arg(&good_bin)
        .arg(&evil_bin)
        .arg(&bin_name)
        .arg(test_target)
        .arg(&tgz_archive)
        .arg(&zip_archive)
        .arg(&tgz_lock)
        .arg(&zip_lock)
        .arg(&bad_bin_digest_lock)
        .arg(&good_sha_file)
        .arg(&evil_sha_file)
        .output()
        .map_err(|e| format!("spawn archive fixture generator: {e}"))?;
    if !prep_out.status.success() {
        return Err(format!(
            "archive fixture generator failed: {}",
            String::from_utf8_lossy(&prep_out.stderr)
        ));
    }
    let good_sha = fs::read_to_string(&good_sha_file)
        .map_err(|e| format!("read good sha: {e}"))?
        .trim()
        .to_owned();
    let evil_sha = fs::read_to_string(&evil_sha_file)
        .map_err(|e| format!("read evil sha: {e}"))?
        .trim()
        .to_owned();

    let cache_dir = work.0.join("tool-cache");
    let bin_dir = work.0.join("cargo-bin");
    let decoy_install_root = work.0.join("decoy-cargo-install-root");
    let evil_marker = work.0.join("evil-executed.marker");
    let summary_path = work.0.join("github-step-summary.md");

    let run_provision_with_event = |lockfile: &Path,
                                    target_cache_dir: &Path,
                                    archive: Option<&Path>,
                                    extra_args: &[&str],
                                    version_line: &str,
                                    event_name: &str|
     -> Result<std::process::Output, String> {
        let mut cmd = Command::new(&python_bin);
        cmd.arg("-B")
            .arg(&script_path)
            .args([
                "--tool",
                "cargo-nextest",
                "--subcommand",
                "nextest",
                "--version",
                "0.9.152",
                "--toolchain",
                "1.100.1",
                "--runner",
                "ubuntu-24.04",
                "--target",
                test_target,
                "--install-format",
                "pinned-release-archive-v1",
                "--lockfile",
            ])
            .arg(lockfile)
            .arg("--cache-dir")
            .arg(target_cache_dir)
            .arg("--bin-dir")
            .arg(&bin_dir);
        if let Some(archive_path) = archive {
            cmd.arg("--archive-path").arg(archive_path);
        }
        cmd.args(extra_args)
            .env("CARGO_INSTALL_ROOT", &decoy_install_root)
            .env("GITHUB_STEP_SUMMARY", &summary_path)
            .env("GITHUB_EVENT_NAME", event_name)
            .env("MUNIO_MOCK_VERSION_LINE", version_line)
            .env("MUNIO_EVIL_MARKER", &evil_marker)
            .output()
            .map_err(|e| format!("spawn provision-cargo-tool.py: {e}"))
    };

    let run_provision = |lockfile: &Path,
                         archive: Option<&Path>,
                         extra_args: &[&str],
                         version_line: &str|
     -> Result<std::process::Output, String> {
        run_provision_with_event(
            lockfile,
            &cache_dir,
            archive,
            extra_args,
            version_line,
            "pull_request",
        )
    };

    // 1. --verify-only fails closed on empty cache.
    let verify_miss = run_provision(
        &tgz_lock,
        None,
        &["--verify-only"],
        "cargo-nextest 0.9.152 (test-fixture)",
    )?;
    assert!(
        !verify_miss.status.success(),
        "--verify-only must fail on cache miss"
    );

    // 2. Cold miss extracts pinned `.tar.gz`, verifies digests, populates cache, and installs to
    //    `--bin-dir` (ignoring decoy `CARGO_INSTALL_ROOT`).
    let miss_out = run_provision(
        &tgz_lock,
        Some(&tgz_archive),
        &[],
        "cargo-nextest 0.9.152 (test-fixture)",
    )?;
    assert!(
        miss_out.status.success(),
        "pinned archive cold miss failed: {}",
        String::from_utf8_lossy(&miss_out.stderr)
    );
    assert!(cache_dir.join(&bin_name).is_file());
    assert!(cache_dir.join("identity.json").is_file());
    assert!(bin_dir.join(&bin_name).is_file());
    assert!(
        !decoy_install_root.exists(),
        "provisioner must ignore CARGO_INSTALL_ROOT"
    );

    // 3. --verify-only succeeds on freshly populated valid cache.
    let verify_hit = run_provision(
        &tgz_lock,
        None,
        &["--verify-only"],
        "cargo-nextest 0.9.152 (test-fixture)",
    )?;
    assert!(
        verify_hit.status.success(),
        "--verify-only must pass on valid cache: {}",
        String::from_utf8_lossy(&verify_hit.stderr)
    );

    // 4. Verified cache hit restores binary into `--bin-dir` WITHOUT passing `--archive-path`
    //    (proving no network fetch occurs because the lockfile URL is unreachable).
    fs::remove_file(bin_dir.join(&bin_name)).map_err(|e| format!("remove installed bin: {e}"))?;
    let hit_out = run_provision(&tgz_lock, None, &[], "cargo-nextest 0.9.152 (test-fixture)")?;
    assert!(
        hit_out.status.success(),
        "verified cache hit failed: {}",
        String::from_utf8_lossy(&hit_out.stderr)
    );
    assert!(bin_dir.join(&bin_name).is_file());

    // 5. Simultaneous cached binary + `identity.json` tamper (attacker replaces both the cached
    //    binary AND `identity.json`'s `binary_sha256` with `evil_bin`) MUST fail closed BEFORE
    //    executing the tampered binary, and recover cleanly from the pinned archive.
    let cached_bin_path = cache_dir.join(&bin_name);
    let identity_path = cache_dir.join("identity.json");
    let orig_identity =
        fs::read_to_string(&identity_path).map_err(|e| format!("read identity.json: {e}"))?;
    let evil_bytes = fs::read(&evil_bin).map_err(|e| format!("read evil bin: {e}"))?;
    fs::write(&cached_bin_path, &evil_bytes).map_err(|e| format!("write evil cached bin: {e}"))?;
    let poisoned_identity = orig_identity.replace(&good_sha, &evil_sha);
    assert_ne!(poisoned_identity, orig_identity);
    fs::write(&identity_path, &poisoned_identity)
        .map_err(|e| format!("write poisoned identity.json: {e}"))?;
    let poison_verify = run_provision(
        &tgz_lock,
        None,
        &["--verify-only"],
        "cargo-nextest 0.9.152 (test-fixture)",
    )?;
    assert!(
        !poison_verify.status.success(),
        "simultaneous binary + identity.json tamper must fail --verify-only"
    );
    assert!(
        !evil_marker.exists(),
        "tampered cached binary was executed before lockfile digest verification"
    );
    let poison_recover = run_provision(
        &tgz_lock,
        Some(&tgz_archive),
        &[],
        "cargo-nextest 0.9.152 (test-fixture)",
    )?;
    assert!(
        poison_recover.status.success(),
        "recovery from poisoned cache failed: {}",
        String::from_utf8_lossy(&poison_recover.stderr)
    );
    assert!(
        !evil_marker.exists(),
        "tampered cached binary must never be executed during recovery"
    );
    let summary_text = fs::read_to_string(&summary_path)
        .map_err(|e| format!("read isolated step summary: {e}"))?;
    assert!(
        summary_text.contains("cache-integrity-mismatch: cargo-nextest@0.9.152"),
        "tampered cache recovery must append cache-integrity-mismatch to isolated GITHUB_STEP_SUMMARY: {summary_text}"
    );

    // 6. Tampered identity.json metadata (toolchain mismatch) and unexpected extra file fail closed.
    let fresh_identity =
        fs::read_to_string(&identity_path).map_err(|e| format!("read fresh identity: {e}"))?;
    let tampered_toolchain = fresh_identity.replace("1.100.1", "1.99.0");
    assert_ne!(tampered_toolchain, fresh_identity);
    fs::write(&identity_path, &tampered_toolchain)
        .map_err(|e| format!("write tampered toolchain identity: {e}"))?;
    assert!(
        !run_provision(
            &tgz_lock,
            None,
            &["--verify-only"],
            "cargo-nextest 0.9.152 (test-fixture)",
        )?
        .status
        .success(),
        "mismatched toolchain in identity.json must fail --verify-only"
    );
    fs::write(&identity_path, &fresh_identity).map_err(|e| format!("restore identity: {e}"))?;
    fs::write(cache_dir.join("unexpected.txt"), "poison")
        .map_err(|e| format!("write extra cache file: {e}"))?;
    assert!(
        !run_provision(
            &tgz_lock,
            None,
            &["--verify-only"],
            "cargo-nextest 0.9.152 (test-fixture)",
        )?
        .status
        .success(),
        "unexpected file in cache dir must fail --verify-only"
    );
    let recover_extra = run_provision(
        &tgz_lock,
        Some(&tgz_archive),
        &[],
        "cargo-nextest 0.9.152 (test-fixture)",
    )?;
    assert!(recover_extra.status.success());
    assert!(!cache_dir.join("unexpected.txt").exists());

    // 7. On Unix, symlinked identity.json is rejected and cleaned without modifying decoy target.
    #[cfg(unix)]
    {
        let decoy = work.0.join("decoy.json");
        fs::write(&decoy, &fresh_identity).map_err(|e| format!("write decoy: {e}"))?;
        fs::remove_file(&identity_path).map_err(|e| format!("remove identity: {e}"))?;
        std::os::unix::fs::symlink(&decoy, &identity_path)
            .map_err(|e| format!("symlink identity: {e}"))?;
        assert!(
            !run_provision(
                &tgz_lock,
                None,
                &["--verify-only"],
                "cargo-nextest 0.9.152 (test-fixture)",
            )?
            .status
            .success(),
            "symlinked identity.json must fail --verify-only"
        );
        let recover_symlink = run_provision(
            &tgz_lock,
            Some(&tgz_archive),
            &[],
            "cargo-nextest 0.9.152 (test-fixture)",
        )?;
        assert!(recover_symlink.status.success());
        assert!(
            decoy.is_file(),
            "decoy target must not be deleted or modified"
        );
    }

    // 8. Corrupted archive (`archive_sha256` mismatch) and lockfile `binary_sha256` mismatch both
    //    fail closed without caching or installing.
    fs::remove_dir_all(&cache_dir).map_err(|e| format!("clear cache dir: {e}"))?;
    let corrupt_archive = work.0.join("corrupt.tar.gz");
    let mut corrupt_bytes = fs::read(&tgz_archive).map_err(|e| format!("read tgz archive: {e}"))?;
    if let Some(last) = corrupt_bytes.last_mut() {
        *last ^= 0xff;
    }
    fs::write(&corrupt_archive, &corrupt_bytes)
        .map_err(|e| format!("write corrupt archive: {e}"))?;
    let corrupt_res = run_provision(
        &tgz_lock,
        Some(&corrupt_archive),
        &[],
        "cargo-nextest 0.9.152 (test-fixture)",
    )?;
    assert!(
        !corrupt_res.status.success(),
        "corrupted archive must fail archive_sha256 check"
    );
    assert!(!cache_dir.join("identity.json").exists());
    assert!(!bin_dir.join(&bin_name).exists());

    let bad_bin_res = run_provision(
        &bad_bin_digest_lock,
        Some(&tgz_archive),
        &[],
        "cargo-nextest 0.9.152 (test-fixture)",
    )?;
    assert!(
        !bad_bin_res.status.success(),
        "mismatched binary_sha256 must fail closed before execution"
    );
    assert!(!cache_dir.join("identity.json").exists());
    assert!(!bin_dir.join(&bin_name).exists());

    // 9. `.zip` archive extraction (nested member) succeeds cleanly end-to-end.
    let zip_res = run_provision(
        &zip_lock,
        Some(&zip_archive),
        &[],
        "cargo-nextest 0.9.152 (test-fixture)",
    )?;
    assert!(
        zip_res.status.success(),
        "pinned zip archive provisioning failed: {}",
        String::from_utf8_lossy(&zip_res.stderr)
    );
    assert!(cache_dir.join(&bin_name).is_file());
    assert!(bin_dir.join(&bin_name).is_file());

    // 10. Verified binary reporting wrong `--version` fails closed and refuses to cache/install.
    fs::remove_dir_all(&cache_dir).map_err(|e| format!("clear cache dir: {e}"))?;
    let wrong_ver = run_provision(
        &tgz_lock,
        Some(&tgz_archive),
        &[],
        "cargo-nextest 0.9.999 (wrong-version)",
    )?;
    assert!(
        !wrong_ver.status.success(),
        "wrong version from extracted binary must fail closed"
    );
    assert!(
        !cache_dir.join("identity.json").exists(),
        "failed post-extraction verification must not populate cache"
    );
    assert!(
        !bin_dir.join(&bin_name).exists(),
        "failed post-extraction verification must not install unverified binary"
    );

    // 11. `GITHUB_EVENT_NAME=schedule` enforces cold execution for standard tool archives:
    //     it fails closed on a populated cache root and provisions cleanly on an empty root.
    let schedule_cache_dir = work.0.join("schedule-tool-cache");
    let schedule_cold_ok = run_provision_with_event(
        &tgz_lock,
        &schedule_cache_dir,
        Some(&tgz_archive),
        &[],
        "cargo-nextest 0.9.152 (test-fixture)",
        "schedule",
    )?;
    assert!(
        schedule_cold_ok.status.success(),
        "schedule cold provisioning on empty cache failed: {}",
        String::from_utf8_lossy(&schedule_cold_ok.stderr)
    );
    let schedule_cold_stderr = String::from_utf8_lossy(&schedule_cold_ok.stderr);
    assert!(
        schedule_cold_stderr.contains("cold: true (GITHUB_EVENT_NAME=schedule)"),
        "schedule cold provisioning must log cold: true: {schedule_cold_stderr}"
    );
    let schedule_populated_fail = run_provision_with_event(
        &tgz_lock,
        &schedule_cache_dir,
        Some(&tgz_archive),
        &[],
        "cargo-nextest 0.9.152 (test-fixture)",
        "schedule",
    )?;
    assert!(
        !schedule_populated_fail.status.success(),
        "schedule event must fail closed when cache root is already populated"
    );
    let schedule_populated_stderr = String::from_utf8_lossy(&schedule_populated_fail.stderr);
    assert!(
        schedule_populated_stderr.contains("cache-dir-populated"),
        "schedule populated cache failure must report cache-dir-populated: {schedule_populated_stderr}"
    );
    let schedule_unreachable_cache_dir = work.0.join("schedule-unreachable-cache");
    let schedule_unreachable_fail = run_provision_with_event(
        &tgz_lock,
        &schedule_unreachable_cache_dir,
        None,
        &[],
        "cargo-nextest 0.9.152 (test-fixture)",
        "schedule",
    )?;
    assert!(
        !schedule_unreachable_fail.status.success(),
        "schedule event must fail closed when cold download is unreachable"
    );

    Ok(())
}

#[test]
fn policy_check_enforces_custody_seal_external_macro_provider_allowlist() -> Result<(), String> {
    let seed = make_temp_seed("custody-ext-macro-providers")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed
        .to_str()
        .ok_or_else(|| "non-utf8-temp-path".to_owned())?;

    // Baseline seed with real `ci/gates.toml` passes `policy-check`.
    run_policy_check_clean_env(seed_str)?;

    // Removing `allowed_external_macro_providers` from `[gates.custody_seal_gate]` fails closed.
    let gates_path = seed.join("ci/gates.toml");
    let orig_gates = fs::read_to_string(&gates_path).map_err(|e| format!("read gates: {e}"))?;
    let rewrite_ext_block = |replacement: Option<&str>| -> String {
        let mut out = String::new();
        let mut skipping_block = false;
        for line in orig_gates.lines() {
            if skipping_block {
                if line.trim() == "]" {
                    skipping_block = false;
                }
                continue;
            }
            if line
                .trim_start()
                .starts_with("allowed_external_macro_providers")
            {
                if let Some(repl) = replacement {
                    out.push_str(repl);
                    out.push('\n');
                }
                if !line.contains(']') {
                    skipping_block = true;
                }
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        out
    };
    let without_ext = rewrite_ext_block(None);
    assert_ne!(without_ext, orig_gates);
    fs::write(&gates_path, &without_ext).map_err(|e| format!("write gates: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("missing-custody-seal-external-macro-provider-policy".to_owned())
    );

    // Listing a workspace member in `allowed_external_macro_providers` fails closed.
    let ws_member_listed = rewrite_ext_block(Some(
        "allowed_external_macro_providers = [\"munio-kernel\"]",
    ));
    assert_ne!(ws_member_listed, orig_gates);
    fs::write(&gates_path, &ws_member_listed).map_err(|e| format!("write gates: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("invalid-custody-seal-external-macro-provider-allowlist".to_owned())
    );

    Ok(())
}

#[test]
fn policy_check_enforces_workflow_triggers_concurrency_permissions_contexts_and_tag_ruleset()
-> Result<(), String> {
    let seed = make_temp_seed("wf-rulesets-hardening")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed
        .to_str()
        .ok_or_else(|| "non-utf8-temp-path".to_owned())?;

    // Baseline seed passes `policy-check`.
    run_policy_check_clean_env(seed_str)?;

    let ci_path = seed.join(".github/workflows/ci.yml");
    let orig_ci = fs::read_to_string(&ci_path).map_err(|e| format!("read ci.yml: {e}"))?;

    // 1. Forbidden trigger (`pull_request_target`) on `ci.yml` fails closed.
    let bad_trigger_ci = orig_ci.replace("  push:\n", "  pull_request_target:\n  push:\n");
    fs::write(&ci_path, &bad_trigger_ci).map_err(|e| format!("write ci.yml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("forbidden-workflow-trigger".to_owned())
    );

    // 2. `workflow_dispatch` on a required-context workflow (`ci.yml`) fails closed.
    let dispatch_ci = orig_ci.replace("  push:\n", "  workflow_dispatch:\n  push:\n");
    fs::write(&ci_path, &dispatch_ci).map_err(|e| format!("write ci.yml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("required-context-workflow-trigger".to_owned())
    );

    // 3. Concurrency drift (`cancel-in-progress: true`) on `ci.yml` fails closed.
    let bad_conc_ci = orig_ci.replace(
        "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
        "cancel-in-progress: true",
    );
    assert_ne!(bad_conc_ci, orig_ci);
    fs::write(&ci_path, &bad_conc_ci).map_err(|e| format!("write ci.yml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("ci-concurrency-contract".to_owned())
    );

    // 4. Writable top-level permissions on `ci.yml` fail closed.
    let bad_perm_ci = orig_ci.replace(
        "permissions:\n  contents: read",
        "permissions:\n  contents: write",
    );
    assert_ne!(bad_perm_ci, orig_ci);
    fs::write(&ci_path, &bad_perm_ci).map_err(|e| format!("write ci.yml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("missing-readonly-permissions".to_owned())
    );

    // Restore `ci.yml`.
    fs::write(&ci_path, &orig_ci).map_err(|e| format!("restore ci.yml: {e}"))?;
    run_policy_check_clean_env(seed_str)?;

    // 5. Unadmitted extra workflow fails closed, and admitted `scheduled.yml` violating
    // permissions, cache-mode, forbidden job writes, or duplicating a required context fails closed.
    let extra_wf = seed.join(".github/workflows/extra-check.yml");
    fs::write(
        &extra_wf,
        "name: Extra\non:\n  schedule:\n    - cron: \"0 5 * * 1\"\npermissions:\n  contents: read\ncache-mode: none\njobs:\n  audit:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n",
    )
    .map_err(|e| format!("write extra workflow: {e}"))?;
    assert!(
        run_policy_check_clean_env(seed_str).is_err_and(|e| e.contains("unadmitted-workflow-file"))
    );
    fs::remove_file(&extra_wf).map_err(|e| format!("remove extra workflow: {e}"))?;
    run_policy_check_clean_env(seed_str)?;

    let sched_wf = seed.join(".github/workflows/scheduled.yml");
    let orig_sched =
        fs::read_to_string(&sched_wf).map_err(|e| format!("read scheduled.yml: {e}"))?;
    let sched_no_perms = orig_sched.replacen("permissions:\n  contents: read\n", "", 1);
    assert_ne!(sched_no_perms, orig_sched);
    fs::write(&sched_wf, &sched_no_perms).map_err(|e| format!("write scheduled workflow: {e}"))?;
    assert!(
        run_policy_check_clean_env(seed_str)
            .is_err_and(|e| e.contains("missing-readonly-permissions"))
    );

    let sched_bad_job_perm = orig_sched.replacen(
        "  scheduled-governance:\n",
        "  scheduled-governance:\n    permissions:\n      checks: write\n",
        1,
    );
    assert_ne!(sched_bad_job_perm, orig_sched);
    fs::write(&sched_wf, &sched_bad_job_perm)
        .map_err(|e| format!("write scheduled workflow: {e}"))?;
    assert!(
        run_policy_check_clean_env(seed_str).is_err_and(|e| e.contains("forbidden-job-permission"))
    );

    let spoof_job = "\n  spoof:\n    name: \"Supply-\\u0043hain Gates\"\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - uses: ./.github/actions/verify-cargo-config\n      - run: true\n";
    let sched_spoof_dispatch = format!("{orig_sched}{spoof_job}");
    fs::write(&sched_wf, &sched_spoof_dispatch)
        .map_err(|e| format!("write scheduled workflow: {e}"))?;
    assert!(
        run_policy_check_clean_env(seed_str)
            .is_err_and(|e| e.contains("required-context-workflow-trigger"))
    );

    let sched_no_dispatch = orig_sched.replacen("  workflow_dispatch:\n", "", 1);
    assert_ne!(sched_no_dispatch, orig_sched);
    let sched_spoof_dup = format!("{sched_no_dispatch}{spoof_job}");
    fs::write(&sched_wf, &sched_spoof_dup).map_err(|e| format!("write scheduled workflow: {e}"))?;
    assert!(
        run_policy_check_clean_env(seed_str)
            .is_err_and(|e| e.contains("required-context-name-duplicate"))
    );
    fs::write(&sched_wf, &orig_sched).map_err(|e| format!("restore scheduled workflow: {e}"))?;
    run_policy_check_clean_env(seed_str)?;

    // 5b. Malformed TOML escape in `[coverage.xtask_glue].paths` fails closed in both `hygiene` and `policy-check`.
    let rules_src = fs::read(repo_root()?.join("ci/hygiene-rules.toml"))
        .map_err(|e| format!("read hygiene-rules.toml: {e}"))?;
    fs::write(seed.join("ci/hygiene-rules.toml"), rules_src)
        .map_err(|e| format!("write hygiene-rules.toml: {e}"))?;
    let gates_path = seed.join("ci/gates.toml");
    let orig_gates =
        fs::read_to_string(&gates_path).map_err(|e| format!("read gates.toml: {e}"))?;
    let bad_glue_gates =
        orig_gates.replacen("\"xtask/src/quality.rs\"", "\"xtask/src/quality.rs\\q\"", 1);
    assert_ne!(bad_glue_gates, orig_gates);
    fs::write(&gates_path, &bad_glue_gates).map_err(|e| format!("write gates.toml: {e}"))?;
    assert_eq!(
        xtask::run(["hygiene", "--root", seed_str]).map_err(|e| e.reason().to_owned()),
        Err("invalid-xtask-glue-paths: invalid-toml-string-list".to_owned())
    );
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("invalid-coverage-paths: invalid-toml-string-list".to_owned())
    );
    let bad_glue_array = orig_gates.replacen(
        "paths = [\"xtask/src/quality.rs\"",
        "paths = \"not-an-array\" # [\"xtask/src/quality.rs\"",
        1,
    );
    assert_ne!(bad_glue_array, orig_gates);
    fs::write(&gates_path, &bad_glue_array).map_err(|e| format!("write gates.toml: {e}"))?;
    assert_eq!(
        xtask::run(["hygiene", "--root", seed_str]).map_err(|e| e.reason().to_owned()),
        Err("invalid-xtask-glue-paths: invalid-toml-array".to_owned())
    );
    fs::write(&gates_path, &orig_gates).map_err(|e| format!("restore gates.toml: {e}"))?;
    run_policy_check_clean_env(seed_str)?;

    // 5c. `cache-mode` enforcement on `ci.yml`, `pr-metadata.yml`, and `scheduled.yml`.
    let ci_top_cache_mode = orig_ci.replacen(
        "permissions:\n  contents: read\n",
        "permissions:\n  contents: read\ncache-mode: none\n",
        1,
    );
    assert_ne!(ci_top_cache_mode, orig_ci);
    fs::write(&ci_path, &ci_top_cache_mode).map_err(|e| format!("write ci cache-mode: {e}"))?;
    assert!(run_policy_check_clean_env(seed_str).is_err_and(|e| e.contains("cache-mode-contract")));

    let ci_missing_job_none = orig_ci.replacen(
        "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    cache-mode: none\n",
        "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n",
        1,
    );
    assert_ne!(ci_missing_job_none, orig_ci);
    fs::write(&ci_path, &ci_missing_job_none)
        .map_err(|e| format!("write ci missing job cache-mode: {e}"))?;
    assert!(run_policy_check_clean_env(seed_str).is_err_and(|e| e.contains("cache-mode-missing")));

    let ci_cache_job_none = orig_ci.replacen(
        "  coverage-check:\n    runs-on: ubuntu-24.04\n",
        "  coverage-check:\n    runs-on: ubuntu-24.04\n    cache-mode: none\n",
        1,
    );
    assert_ne!(ci_cache_job_none, orig_ci);
    fs::write(&ci_path, &ci_cache_job_none).map_err(|e| format!("write ci cache job none: {e}"))?;
    assert!(run_policy_check_clean_env(seed_str).is_err_and(|e| e.contains("cache-mode-contract")));
    fs::write(&ci_path, &orig_ci).map_err(|e| format!("restore ci.yml: {e}"))?;

    for non_ci in ["pr-metadata.yml", "scheduled.yml"] {
        let wf_path = seed.join(".github/workflows").join(non_ci);
        let orig = fs::read_to_string(&wf_path).map_err(|e| format!("read {non_ci}: {e}"))?;
        let without_mode = orig.replacen("cache-mode: none\n", "", 1);
        assert_ne!(without_mode, orig);
        fs::write(&wf_path, &without_mode).map_err(|e| format!("write {non_ci}: {e}"))?;
        assert!(
            run_policy_check_clean_env(seed_str).is_err_and(|e| e.contains("cache-mode-missing")),
            "expected cache-mode-missing for {non_ci}"
        );
        fs::write(&wf_path, &orig).map_err(|e| format!("restore {non_ci}: {e}"))?;
    }
    run_policy_check_clean_env(seed_str)?;

    // 6. `.github/rulesets/tags.json` drift fails closed via both `policy-check` and `ruleset-drift --target tag`.
    let tags_path = seed.join(".github/rulesets/tags.json");
    let orig_tags = fs::read_to_string(&tags_path).map_err(|e| format!("read tags.json: {e}"))?;
    let observed_tags_api = seed.join("observed-tags-api.json");
    let api_tags_json = orig_tags.replacen(
        "{",
        r#"{ "id": 77, "node_id": "RRS_tag", "source": "anattix/munio", "created_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-06T00:00:00Z", "current_user_can_bypass": "never", "_links": { "self": { "href": "https://api.github.com/repos/anattix/munio/rulesets/77" } },"#,
        1,
    );
    fs::write(&observed_tags_api, &api_tags_json)
        .map_err(|e| format!("write observed tags snapshot: {e}"))?;
    let tags_path_str = tags_path
        .to_str()
        .ok_or_else(|| "non-utf8 tags path".to_owned())?;
    let observed_tags_str = observed_tags_api
        .to_str()
        .ok_or_else(|| "non-utf8 observed tags path".to_owned())?;
    assert_eq!(
        xtask::run([
            "ruleset-drift",
            "--root",
            seed_str,
            "--target",
            "tag",
            "--expected",
            tags_path_str,
            "--observed",
            observed_tags_str,
        ]),
        Ok(())
    );
    let drifted_tags_name = orig_tags.replace(
        "munio-release-tag-protection",
        "tampered-release-tag-protection",
    );
    assert_ne!(drifted_tags_name, orig_tags);
    fs::write(&observed_tags_api, &drifted_tags_name)
        .map_err(|e| format!("write drifted tags snapshot: {e}"))?;
    assert_eq!(
        xtask::run([
            "ruleset-drift",
            "--root",
            seed_str,
            "--target",
            "tag",
            "--expected",
            tags_path_str,
            "--observed",
            observed_tags_str,
        ])
        .map_err(|e| e.to_string()),
        Err("ruleset-drift".to_owned())
    );
    fs::remove_file(&observed_tags_api)
        .map_err(|e| format!("remove observed tags snapshot: {e}"))?;

    let drifted_tags = orig_tags.replace(
        "\"bypass_actors\": []",
        "\"bypass_actors\": [{\"actor_id\": 1}]",
    );
    assert_ne!(drifted_tags, orig_tags);
    fs::write(&tags_path, &drifted_tags).map_err(|e| format!("write tags.json: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("tag-ruleset-drift".to_owned())
    );
    fs::write(&tags_path, &orig_tags).map_err(|e| format!("restore tags.json: {e}"))?;
    run_policy_check_clean_env(seed_str)?;

    Ok(())
}

#[test]
fn policy_check_enforces_canonical_apache_license_and_member_inheritance() -> Result<(), String> {
    let seed = make_temp_seed("canonical-apache-license")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;

    run_policy_check_clean_env(seed_str)?;

    // Modifying `LICENSE` fails closed with `license-text-drift`.
    let license_path = seed.join("LICENSE");
    let orig_license = fs::read(&license_path).map_err(|e| e.to_string())?;
    let mut tampered = orig_license.clone();
    tampered.push(b'\n');
    fs::write(&license_path, &tampered).map_err(|e| e.to_string())?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("license-text-drift".to_owned())
    );
    fs::write(&license_path, &orig_license).map_err(|e| e.to_string())?;

    // Removing the `LICENSE text eol=lf` attribute rule fails closed.
    let gitattr_path = seed.join(".gitattributes");
    let orig_gitattr = fs::read_to_string(&gitattr_path).map_err(|e| e.to_string())?;
    let without_license_lf = orig_gitattr.replace("LICENSE text eol=lf\n", "");
    assert_ne!(without_license_lf, orig_gitattr);
    fs::write(&gitattr_path, &without_license_lf).map_err(|e| e.to_string())?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("license-text-drift".to_owned())
    );
    fs::write(&gitattr_path, &orig_gitattr).map_err(|e| e.to_string())?;

    // Hardcoding `license = "Apache-2.0"` in a member manifest instead of `license.workspace = true`
    // fails closed.
    let kernel_manifest_path = seed.join("crates/munio-kernel/Cargo.toml");
    let orig_kernel = fs::read_to_string(&kernel_manifest_path).map_err(|e| e.to_string())?;
    let hardcoded = orig_kernel.replace("license.workspace = true", "license = \"Apache-2.0\"");
    assert_ne!(hardcoded, orig_kernel);
    fs::write(&kernel_manifest_path, &hardcoded).map_err(|e| e.to_string())?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("license-text-drift".to_owned())
    );
    fs::write(&kernel_manifest_path, &orig_kernel).map_err(|e| e.to_string())?;

    run_policy_check_clean_env(seed_str)?;
    Ok(())
}

#[test]
fn policy_check_and_xtask_notice_enforce_deterministic_notice_generation() -> Result<(), String> {
    let seed = make_temp_seed("deterministic-notice")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed.to_str().ok_or_else(|| "non-utf8-seed".to_owned())?;

    xtask::run(["notice", "--check", "--root", seed_str]).map_err(|e| e.to_string())?;
    run_policy_check_clean_env(seed_str)?;

    // Drift in `NOTICE` fails both `xtask notice --check` and `xtask policy-check`.
    let notice_path = seed.join("NOTICE");
    let orig_notice = fs::read(&notice_path).map_err(|e| e.to_string())?;
    fs::write(&notice_path, b"stale notice\n").map_err(|e| e.to_string())?;
    assert_eq!(
        xtask::run(["notice", "--check", "--root", seed_str])
            .err()
            .map(|e| e.reason().to_owned()),
        Some("notice-drift".to_owned())
    );
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("notice-drift".to_owned())
    );

    // `xtask notice --write` deterministically restores byte-exact `NOTICE`.
    xtask::run(["notice", "--write", "--root", seed_str]).map_err(|e| e.to_string())?;
    let regenerated = fs::read(&notice_path).map_err(|e| e.to_string())?;
    assert_eq!(regenerated, orig_notice);
    xtask::run(["notice", "--check", "--root", seed_str]).map_err(|e| e.to_string())?;

    // Removing `NOTICE text eol=lf` from `.gitattributes` fails closed.
    let gitattr_path = seed.join(".gitattributes");
    let orig_gitattr = fs::read_to_string(&gitattr_path).map_err(|e| e.to_string())?;
    let without_notice_lf = orig_gitattr.replace("NOTICE text eol=lf\n", "");
    assert_ne!(without_notice_lf, orig_gitattr);
    fs::write(&gitattr_path, &without_notice_lf).map_err(|e| e.to_string())?;
    assert_eq!(
        xtask::run(["notice", "--check", "--root", seed_str])
            .err()
            .map(|e| e.reason().to_owned()),
        Some("notice-drift".to_owned())
    );
    fs::write(&gitattr_path, &orig_gitattr).map_err(|e| e.to_string())?;

    // Removing a bundled fixture file referenced by `governance/legal-register.toml` fails closed.
    let fixture_path = seed.join("crates/munio-evidence/tests/fixtures/ocsf-1.10.0-schema.json");
    let fixture_bytes = fs::read(&fixture_path).map_err(|e| e.to_string())?;
    fs::remove_file(&fixture_path).map_err(|e| e.to_string())?;
    assert_eq!(
        xtask::run(["notice", "--check", "--root", seed_str])
            .err()
            .map(|e| e.reason().to_owned()),
        Some("notice-bundled-file-missing".to_owned())
    );
    fs::write(&fixture_path, &fixture_bytes).map_err(|e| e.to_string())?;

    run_policy_check_clean_env(seed_str)?;
    Ok(())
}

#[test]
fn policy_check_enforces_identity_separation_contract() -> Result<(), String> {
    let tmp = make_temp_seed("policy-identity-separation")?;
    let seed_str = tmp
        .to_str()
        .ok_or_else(|| "non-utf8-seed-path".to_owned())?;

    // Baseline repository seed passes `policy-check` with `[apps.metadata_publisher]`.
    assert_eq!(run_policy_check_clean_env(seed_str), Ok(()));

    let id_path = tmp.join("governance/identities.toml");
    let orig = fs::read_to_string(&id_path).map_err(|e| format!("read identities.toml: {e}"))?;
    let pub_block = "\
[apps.metadata_publisher]
slug = \"anattix-munio-metadata-publisher\"
provisioned = false
permissions = [\"metadata:read\", \"issues:write\", \"pull_requests:read\", \"contents:read\"]";
    assert!(
        orig.contains(pub_block),
        "governance/identities.toml must declare [apps.metadata_publisher]"
    );

    // Removing `[apps.metadata_publisher]` fails closed.
    let without_pub = orig.replace(pub_block, "");
    fs::write(&id_path, &without_pub).map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("missing-metadata-publisher-identity".to_owned())
    );

    // Granting `checks:write` or `statuses:write` fails closed with `publisher-check-permission`.
    for forbidden_perm in ["checks:write", "statuses:write"] {
        let mutated = orig.replace(
            "\"contents:read\"]",
            &format!("\"contents:read\", \"{forbidden_perm}\"]"),
        );
        fs::write(&id_path, &mutated).map_err(|e| format!("write identities.toml: {e}"))?;
        assert_eq!(
            run_policy_check_clean_env(seed_str),
            Err("publisher-check-permission".to_owned()),
            "expected publisher-check-permission for {forbidden_perm}"
        );
    }

    // Adding `required_check_context` to the publisher fails closed.
    let with_ctx = orig.replace(
        pub_block,
        &pub_block.replace(
            "provisioned = false",
            "provisioned = false\nrequired_check_context = \"munio/gatekeeper\"",
        ),
    );
    fs::write(&id_path, &with_ctx).map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("publisher-required-context".to_owned())
    );

    // Sharing the gatekeeper App slug fails closed in both unprovisioned and provisioned states.
    let shared_gk_slug_unprov = orig.replace(
        pub_block,
        &pub_block.replace(
            "slug = \"anattix-munio-metadata-publisher\"",
            "slug = \"anattix-munio-gatekeeper\"",
        ),
    );
    fs::write(&id_path, &shared_gk_slug_unprov)
        .map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("publisher-shares-gatekeeper-slug".to_owned())
    );

    let shared_gk_slug_prov = orig.replace(
        pub_block,
        &pub_block
            .replace(
                "slug = \"anattix-munio-metadata-publisher\"",
                "slug = \"anattix-munio-gatekeeper\"",
            )
            .replace(
                "provisioned = false",
                "provisioned = true\napp_id = 9123456",
            ),
    );
    fs::write(&id_path, &shared_gk_slug_prov).map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("publisher-shares-gatekeeper-slug".to_owned())
    );

    // Sharing another declared App's slug or App ID fails closed.
    let shared_observer_slug = orig.replace(
        pub_block,
        &pub_block.replace(
            "slug = \"anattix-munio-metadata-publisher\"",
            "slug = \"anattix-munio-observer\"",
        ),
    );
    fs::write(&id_path, &shared_observer_slug)
        .map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("publisher-shares-app-slug".to_owned())
    );

    let shared_observer_id = orig
        .replace(
            pub_block,
            &pub_block.replace(
                "provisioned = false",
                "provisioned = true\napp_id = 9123456",
            ),
        )
        .replace(
            "[apps.observer]\nslug = \"anattix-munio-observer\"\nprovisioned = false",
            "[apps.observer]\nslug = \"anattix-munio-observer\"\nprovisioned = true\napp_id = 9123456",
        );
    fs::write(&id_path, &shared_observer_id).map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("publisher-shares-app-id".to_owned())
    );

    // Repeated array-table declarations under `[apps.*]` cannot conceal an identity collision.
    let repeated_observer_array = orig.replace(
        "[apps.observer]\nslug = \"anattix-munio-observer\"\nprovisioned = false",
        "[[apps.observer]]\nslug = \"anattix-munio-metadata-publisher\"\nprovisioned = true\napp_id = 9123456\n\n[[apps.observer]]\nslug = \"anattix-munio-observer\"\nprovisioned = false",
    );
    fs::write(&id_path, &repeated_observer_array)
        .map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("malformed-identity-registry".to_owned())
    );

    // Sharing the gatekeeper App ID or the GitHub Actions integration ID fails closed with
    // distinct diagnostics.
    for (shared_id, expected_err) in [
        (5_978_459_u64, "publisher-shares-gatekeeper-id"),
        (15_368_u64, "publisher-shares-github-actions-id"),
    ] {
        let with_shared = orig.replace(
            pub_block,
            &pub_block.replace(
                "provisioned = false",
                &format!("provisioned = true\napp_id = {shared_id}"),
            ),
        );
        fs::write(&id_path, &with_shared).map_err(|e| format!("write identities.toml: {e}"))?;
        assert_eq!(
            run_policy_check_clean_env(seed_str),
            Err(expected_err.to_owned()),
            "expected {expected_err} for {shared_id}"
        );
    }

    // Setting `provisioned = false` while declaring an `app_id` fails closed.
    let unprov_with_id = orig.replace(
        pub_block,
        &pub_block.replace(
            "provisioned = false",
            "provisioned = false\napp_id = 9123456",
        ),
    );
    fs::write(&id_path, &unprov_with_id).map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("unprovisioned-metadata-publisher-app-id".to_owned())
    );

    // Setting `provisioned = true` without recording `app_id` fails closed.
    let prov_missing_id = orig.replace(
        pub_block,
        &pub_block.replace("provisioned = false", "provisioned = true"),
    );
    fs::write(&id_path, &prov_missing_id).map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("missing-metadata-publisher-app-id".to_owned())
    );

    // Granting disallowed write scopes like `contents:write` fails closed.
    let with_write = orig.replace(
        pub_block,
        &pub_block.replace("\"contents:read\"", "\"contents:write\""),
    );
    fs::write(&id_path, &with_write).map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("publisher-permission-not-allowed".to_owned())
    );

    // A provisioned publisher with a distinct App ID passes `policy-check`.
    let distinct_prov = orig.replace(
        pub_block,
        &pub_block.replace(
            "provisioned = false",
            "provisioned = true\napp_id = 9123456",
        ),
    );
    fs::write(&id_path, &distinct_prov).map_err(|e| format!("write identities.toml: {e}"))?;
    assert_eq!(run_policy_check_clean_env(seed_str), Ok(()));

    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[cfg(unix)]
#[test]
fn provision_cargo_tool_script_e2e_verifies_kani_cache_and_schedule_cold_mode() -> Result<(), String>
{
    let Some(python_bin) = find_python_311() else {
        return Err(
            "python >= 3.11 is required to test ci/scripts/provision-cargo-tool.py".to_owned(),
        );
    };
    let root = repo_root()?;
    let script_path = root.join("ci/scripts/provision-cargo-tool.py");
    let work = TempDirGuard(create_private_temp_dir("munio-provision-kani-e2e")?);

    let fake_bin_dir = work.0.join("fake-bin");
    fs::create_dir_all(&fake_bin_dir).map_err(|e| format!("create fake bin dir: {e}"))?;

    let driver_src = work.0.join("fake_kani_driver.rs");
    let cargo_src = work.0.join("fake_cargo_forbidden.rs");
    let rustup_src = work.0.join("fake_rustup.rs");
    let driver_bin = work.0.join("fake-kani-driver");
    let cargo_bin = fake_bin_dir.join("cargo");
    let rustup_bin = fake_bin_dir.join("rustup");

    fs::write(
        &driver_src,
        r#"
use std::env;
use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    if let Ok(marker) = env::var("MUNIO_KANI_EXEC_MARKER") {
        let _ = fs::write(marker, "KANI_DRIVER_EXECUTED\n");
    }
    let args: Vec<String> = env::args().skip(1).collect();
    if args.as_slice() == ["--version"] {
        println!("Kani Rust Verifier 0.68.0 (cargo plugin)");
        return ExitCode::SUCCESS;
    }
    eprintln!("unexpected kani-driver args: {args:?}");
    ExitCode::from(9)
}
"#,
    )
    .map_err(|e| format!("write fake kani-driver source: {e}"))?;

    // Regression guard: `cargo install kani-verifier` must never be invoked.
    fs::write(
        &cargo_src,
        r#"
use std::env;
use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    if let Ok(marker) = env::var("MUNIO_FORBIDDEN_CARGO_MARKER") {
        let _ = fs::write(marker, "CARGO_INVOKED\n");
    }
    eprintln!("forbidden cargo invocation");
    ExitCode::from(99)
}
"#,
    )
    .map_err(|e| format!("write fake cargo source: {e}"))?;

    fs::write(
        &rustup_src,
        r#"
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let state_dir = match env::var("MUNIO_FAKE_RUSTUP_STATE") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => return ExitCode::from(2),
    };
    let installed_marker = state_dir.join("installed-toolchain");
    let log_path = state_dir.join("invocations.log");
    let _ = fs::create_dir_all(&state_dir);
    let mut prev = fs::read_to_string(&log_path).unwrap_or_default();
    prev.push_str(&args.join(" "));
    prev.push('\n');
    let _ = fs::write(&log_path, prev);

    if args.len() >= 3 && args[0] == "toolchain" && args[1] == "install" {
        let tc = &args[2];
        let mut saw_minimal_profile = false;
        let mut saw_no_self_update = false;
        let mut components: Vec<String> = Vec::new();
        let mut idx = 3usize;
        while idx < args.len() {
            match args[idx].as_str() {
                "--profile" => {
                    if idx + 1 >= args.len() || args[idx + 1] != "minimal" {
                        eprintln!("unexpected --profile in rustup args: {args:?}");
                        return ExitCode::from(10);
                    }
                    saw_minimal_profile = true;
                    idx += 2;
                }
                "--component" => {
                    if idx + 1 >= args.len() {
                        eprintln!("missing --component value in rustup args: {args:?}");
                        return ExitCode::from(11);
                    }
                    components.push(args[idx + 1].clone());
                    idx += 2;
                }
                "--no-self-update" => {
                    saw_no_self_update = true;
                    idx += 1;
                }
                other => {
                    eprintln!("unexpected rustup install arg {other:?} in {args:?}");
                    return ExitCode::from(12);
                }
            }
        }
        if !saw_minimal_profile || !saw_no_self_update || components.is_empty() {
            eprintln!("rustup toolchain install missing required flags: {args:?}");
            return ExitCode::from(13);
        }
        if let Ok(rustup_home) = env::var("RUSTUP_HOME") {
            let rustlib_dir = PathBuf::from(rustup_home)
                .join("toolchains")
                .join(tc)
                .join("lib")
                .join("rustlib");
            if fs::create_dir_all(&rustlib_dir).is_err() {
                return ExitCode::from(3);
            }
            let omit = env::var("MUNIO_FAKE_RUSTUP_OMIT_COMPONENT").unwrap_or_default();
            let mut entries = vec![
                "rustc-x86_64-unknown-linux-gnu".to_owned(),
                "cargo-x86_64-unknown-linux-gnu".to_owned(),
                "rust-std-x86_64-unknown-linux-gnu".to_owned(),
            ];
            for comp in &components {
                let entry = match comp.as_str() {
                    "rust-src" => "rust-src".to_owned(),
                    "llvm-tools" => "llvm-tools-preview-x86_64-unknown-linux-gnu".to_owned(),
                    "rustfmt" => "rustfmt-preview-x86_64-unknown-linux-gnu".to_owned(),
                    other => format!("{other}-x86_64-unknown-linux-gnu"),
                };
                entries.push(entry);
            }
            if !omit.is_empty() {
                entries.retain(|entry| !entry.starts_with(&omit));
            }
            let body = format!("{}\n", entries.join("\n"));
            if fs::write(rustlib_dir.join("components"), body).is_err() {
                return ExitCode::from(4);
            }
        }
        if let Ok(tamper_path) = env::var("MUNIO_FAKE_RUSTUP_TAMPER_FILE")
            && !tamper_path.is_empty()
        {
            let _ = fs::write(&tamper_path, "tampered-during-toolchain-provisioning\n");
        }
        let _ = fs::write(&installed_marker, format!("{tc}\n"));
        return ExitCode::SUCCESS;
    }
    eprintln!("unexpected rustup args: {args:?}");
    ExitCode::from(9)
}
"#,
    )
    .map_err(|e| format!("write fake rustup source: {e}"))?;

    let rustc_bin = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    for (src, out_bin) in [
        (&driver_src, &driver_bin),
        (&cargo_src, &cargo_bin),
        (&rustup_src, &rustup_bin),
    ] {
        let out = Command::new(&rustc_bin)
            .args(["--edition", "2024"])
            .arg(src)
            .arg("-o")
            .arg(out_bin)
            .output()
            .map_err(|e| format!("spawn rustc for kani fixture: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "compile kani fixture failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }

    let kani_archive = work.0.join("kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz");
    let kani_lock = work.0.join("kani.lock.toml");
    let bad_tree_lock = work.0.join("kani-bad-tree.lock.toml");
    let prep_script = r#"
import hashlib, importlib.util, io, pathlib, sys, tarfile

script_path = pathlib.Path(sys.argv[1])
driver_path = pathlib.Path(sys.argv[2])
archive_path = pathlib.Path(sys.argv[3])
lock_path = pathlib.Path(sys.argv[4])
bad_tree_lock_path = pathlib.Path(sys.argv[5])

spec = importlib.util.spec_from_file_location("pct", script_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

driver_bytes = driver_path.read_bytes()
entries = [
    ("kani-0.68.0/bin/kani-driver", driver_bytes, 0o755),
    ("kani-0.68.0/lib/libkani.rlib", b"rlib-fixture\n", 0o644),
    ("kani-0.68.0/rust-toolchain-version", b"nightly-2026-04-01\n", 0o644),
]

with tarfile.open(archive_path, "w:gz") as tf:
    for rel, data, mode in entries:
        info = tarfile.TarInfo(name=rel)
        info.size = len(data)
        info.mode = mode
        tf.addfile(info, io.BytesIO(data))

archive_sha = hashlib.sha256(archive_path.read_bytes()).hexdigest()
manifest = {
    rel.split("/", 1)[1]: hashlib.sha256(data).hexdigest()
    for rel, data, _ in entries
}
bundle_tree_sha = mod.compute_bundle_tree_sha256(manifest)
cargo_kani_sha = hashlib.sha256(mod.render_kani_launcher("cargo-kani", "0.68.0")).hexdigest()
kani_sha = hashlib.sha256(mod.render_kani_launcher("kani", "0.68.0")).hexdigest()

def render_lock(tree_sha: str) -> str:
    return (
        'schema_version = 1\n\n'
        '[toolchain]\nchannel = "1.100.1"\n\n'
        '[tool_cache]\ninstall_format = "pinned-release-archive-v1"\n\n'
        '[tools.kani-verifier]\nversion = "0.68.0"\nactive = true\n\n'
        '[tools.kani-verifier.artifacts.x86_64-unknown-linux-gnu]\n'
        'url = "https://127.0.0.1:1/unreachable/kani-0.68.0.tar.gz"\n'
        f'archive_sha256 = "{archive_sha}"\n'
        f'bundle_tree_sha256 = "{tree_sha}"\n'
        f'cargo_kani_sha256 = "{cargo_kani_sha}"\n'
        f'kani_sha256 = "{kani_sha}"\n'
        'setup_toolchain = "nightly-2026-04-01"\n'
        'setup_toolchain_components = ["rustc-dev", "rust-src", "llvm-tools", "rustfmt"]\n'
    )

lock_path.write_text(render_lock(bundle_tree_sha), encoding="utf-8")
bad_tree_lock_path.write_text(render_lock("0" * 64), encoding="utf-8")
"#;
    let prep_out = Command::new(&python_bin)
        .args(["-B", "-c", prep_script])
        .arg(&script_path)
        .arg(&driver_bin)
        .arg(&kani_archive)
        .arg(&kani_lock)
        .arg(&bad_tree_lock)
        .output()
        .map_err(|e| format!("spawn kani archive generator: {e}"))?;
    if !prep_out.status.success() {
        return Err(format!(
            "kani archive generator failed: {}",
            String::from_utf8_lossy(&prep_out.stderr)
        ));
    }

    let kani_cache_dir = work.0.join("kani-cache");
    let kani_home_dir = work.0.join("kani-home");
    let rustup_home_dir = work.0.join("rustup-home");
    let cargo_bin_dir = work.0.join("cargo-bin");
    let rustup_state = work.0.join("rustup-state");
    let rustup_log = rustup_state.join("invocations.log");
    let summary_path = work.0.join("step-summary.md");
    let kani_exec_marker = work.0.join("kani-exec.marker");
    let forbidden_cargo_marker = work.0.join("forbidden-cargo.marker");

    let base_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![fake_bin_dir.clone()];
    path_entries.extend(std::env::split_paths(&base_path));
    let joined_path = std::env::join_paths(path_entries).map_err(|e| format!("join PATH: {e}"))?;

    let run_kani_with_opts = |lockfile: &Path,
                              cache_dir: &Path,
                              kani_home: &Path,
                              archive: Option<&Path>,
                              extra_args: &[&str],
                              event_name: &str,
                              tamper_file: Option<&Path>,
                              omit_component: Option<&str>|
     -> Result<std::process::Output, String> {
        let mut cmd = Command::new(&python_bin);
        cmd.arg("-B")
            .arg(&script_path)
            .args([
                "--tool",
                "kani-verifier",
                "--subcommand",
                "kani",
                "--version",
                "0.68.0",
                "--toolchain",
                "1.100.1",
                "--runner",
                "ubuntu-24.04",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--install-format",
                "pinned-release-archive-v1",
                "--lockfile",
            ])
            .arg(lockfile)
            .arg("--cache-dir")
            .arg(cache_dir)
            .arg("--kani-home")
            .arg(kani_home)
            .arg("--rustup-home")
            .arg(&rustup_home_dir)
            .arg("--bin-dir")
            .arg(&cargo_bin_dir);
        if let Some(path) = archive {
            cmd.arg("--archive-path").arg(path);
        }
        if let Some(tamper) = tamper_file {
            cmd.env("MUNIO_FAKE_RUSTUP_TAMPER_FILE", tamper);
        } else {
            cmd.env_remove("MUNIO_FAKE_RUSTUP_TAMPER_FILE");
        }
        if let Some(omit) = omit_component {
            cmd.env("MUNIO_FAKE_RUSTUP_OMIT_COMPONENT", omit);
        } else {
            cmd.env_remove("MUNIO_FAKE_RUSTUP_OMIT_COMPONENT");
        }
        cmd.args(extra_args)
            .env("PATH", &joined_path)
            .env("MUNIO_FAKE_RUSTUP_STATE", &rustup_state)
            .env("GITHUB_STEP_SUMMARY", &summary_path)
            .env("GITHUB_EVENT_NAME", event_name)
            .env("MUNIO_KANI_EXEC_MARKER", &kani_exec_marker)
            .env("MUNIO_FORBIDDEN_CARGO_MARKER", &forbidden_cargo_marker)
            .output()
            .map_err(|e| format!("spawn kani provision-cargo-tool.py: {e}"))
    };

    let run_kani_with_tamper = |lockfile: &Path,
                                cache_dir: &Path,
                                kani_home: &Path,
                                archive: Option<&Path>,
                                extra_args: &[&str],
                                event_name: &str,
                                tamper_file: Option<&Path>|
     -> Result<std::process::Output, String> {
        run_kani_with_opts(
            lockfile,
            cache_dir,
            kani_home,
            archive,
            extra_args,
            event_name,
            tamper_file,
            None,
        )
    };

    let run_kani = |lockfile: &Path,
                    cache_dir: &Path,
                    kani_home: &Path,
                    archive: Option<&Path>,
                    extra_args: &[&str],
                    event_name: &str|
     -> Result<std::process::Output, String> {
        run_kani_with_tamper(
            lockfile, cache_dir, kani_home, archive, extra_args, event_name, None,
        )
    };

    // 1. Cold provision extracts the pinned archive directly (never invokes `cargo`), verifies
    //    `bundle_tree_sha256` and deterministic launcher digests, installs the pinned setup
    //    toolchain via `rustup`, writes `identity.json`, and installs `cargo-kani` and `kani`
    //    into `--bin-dir`.
    let cold_out = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        Some(&kani_archive),
        &[],
        "push",
    )?;
    assert!(
        cold_out.status.success(),
        "cold kani provision failed: {}",
        String::from_utf8_lossy(&cold_out.stderr)
    );
    assert!(
        !forbidden_cargo_marker.exists(),
        "cargo install must never be invoked during Kani provisioning"
    );
    assert!(kani_cache_dir.join("identity.json").is_file());
    assert!(cargo_bin_dir.join("cargo-kani").is_file());
    assert!(cargo_bin_dir.join("kani").is_file());

    // 2. `--verify-only` succeeds on valid cached bundle without network access or `rustup`.
    let _ = fs::remove_file(&rustup_log);
    let verify_ok = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        None,
        &["--verify-only"],
        "pull_request",
    )?;
    assert!(
        verify_ok.status.success(),
        "--verify-only on valid kani cache failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    assert!(
        !rustup_log.exists(),
        "--verify-only must not invoke rustup when toolchain is present"
    );

    // 3. When the nightly setup toolchain is absent from `rustup_home`:
    //    - `--verify-only` MUST remain strictly side-effect free (fails without invoking `rustup`).
    //    - Normal cache hit authenticates launchers + bundle first, then invokes `rustup`.
    fs::remove_dir_all(rustup_home_dir.join("toolchains/nightly-2026-04-01"))
        .map_err(|e| format!("remove installed toolchain dir: {e}"))?;
    fs::remove_file(cargo_bin_dir.join("cargo-kani"))
        .map_err(|e| format!("remove installed cargo-kani: {e}"))?;
    let _ = fs::remove_file(&rustup_log);
    let verify_missing_tc = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        None,
        &["--verify-only"],
        "pull_request",
    )?;
    assert!(
        !verify_missing_tc.status.success(),
        "--verify-only must fail when pinned setup toolchain is absent"
    );
    assert!(
        !rustup_log.exists(),
        "--verify-only must never invoke rustup"
    );
    let hit_reinstall_tc = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        None,
        &[],
        "pull_request",
    )?;
    assert!(
        hit_reinstall_tc.status.success(),
        "kani cache hit failed to ensure nightly toolchain: {}",
        String::from_utf8_lossy(&hit_reinstall_tc.stderr)
    );
    assert!(rustup_state.join("installed-toolchain").is_file());
    assert!(
        rustup_home_dir
            .join("toolchains/nightly-2026-04-01/lib/rustlib/components")
            .is_file()
    );
    assert!(cargo_bin_dir.join("cargo-kani").is_file());
    let reinstall_log =
        fs::read_to_string(&rustup_log).map_err(|e| format!("read rustup invocations log: {e}"))?;
    assert!(
        reinstall_log.contains(
            "toolchain install nightly-2026-04-01 --profile minimal --component rustc-dev --component rust-src --component llvm-tools --component rustfmt --no-self-update"
        ),
        "expected minimal profile + pinned components in rustup invocation log, got: {reinstall_log}"
    );

    // 3b. An existing but empty or incomplete toolchain directory (missing `lib/rustlib/components`
    //     or missing a pinned component such as `rustc-dev`) MUST fail `--verify-only` without
    //     invoking `rustup`, and MUST be repaired on normal cache-hit provisioning.
    let tc_dir = rustup_home_dir.join("toolchains/nightly-2026-04-01");
    let components_file = tc_dir.join("lib/rustlib/components");
    fs::remove_dir_all(&tc_dir).map_err(|e| format!("remove toolchain for empty dir test: {e}"))?;
    fs::create_dir_all(&tc_dir).map_err(|e| format!("create empty toolchain dir: {e}"))?;
    let _ = fs::remove_file(&rustup_log);
    let verify_empty_tc = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        None,
        &["--verify-only"],
        "pull_request",
    )?;
    assert!(
        !verify_empty_tc.status.success(),
        "--verify-only must reject an empty toolchain directory"
    );
    assert!(
        !rustup_log.exists(),
        "--verify-only must not invoke rustup on an empty toolchain directory"
    );
    let repair_empty_tc = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        None,
        &[],
        "pull_request",
    )?;
    assert!(
        repair_empty_tc.status.success(),
        "normal cache-hit run must repair an empty toolchain directory: {}",
        String::from_utf8_lossy(&repair_empty_tc.stderr)
    );
    assert!(components_file.is_file());

    // Remove `rustc-dev` from `lib/rustlib/components` to simulate a minimal-only toolchain.
    fs::write(
        &components_file,
        "rustc-x86_64-unknown-linux-gnu\ncargo-x86_64-unknown-linux-gnu\nrust-std-x86_64-unknown-linux-gnu\nrust-src\nllvm-tools-preview-x86_64-unknown-linux-gnu\nrustfmt-preview-x86_64-unknown-linux-gnu\n",
    )
    .map_err(|e| format!("write incomplete components manifest: {e}"))?;
    let _ = fs::remove_file(&rustup_log);
    let verify_missing_comp = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        None,
        &["--verify-only"],
        "pull_request",
    )?;
    assert!(
        !verify_missing_comp.status.success(),
        "--verify-only must reject a toolchain missing pinned components"
    );
    let missing_comp_stderr = String::from_utf8_lossy(&verify_missing_comp.stderr);
    assert!(
        missing_comp_stderr.contains("kani-setup-toolchain-missing-components:rustc-dev"),
        "expected missing rustc-dev diagnostic, got: {missing_comp_stderr}"
    );
    assert!(
        !rustup_log.exists(),
        "--verify-only must not invoke rustup when components are missing"
    );

    // If `rustup` exits 0 without actually installing a required component, provisioning MUST
    // fail closed BEFORE executing `kani-driver`.
    let _ = fs::remove_file(&kani_exec_marker);
    let post_install_incomplete = run_kani_with_opts(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        None,
        &[],
        "pull_request",
        None,
        Some("rustc-dev"),
    )?;
    assert!(
        !post_install_incomplete.status.success(),
        "provisioning must fail closed when post-install toolchain still lacks a pinned component"
    );
    assert!(
        !kani_exec_marker.exists(),
        "incomplete post-install toolchain must not execute kani-driver"
    );
    let post_incomplete_stderr = String::from_utf8_lossy(&post_install_incomplete.stderr);
    assert!(
        post_incomplete_stderr.contains("kani-setup-toolchain-incomplete-after-install"),
        "expected post-install incomplete error, got: {post_incomplete_stderr}"
    );

    // Normal repair succeeds once `rustup` installs all pinned components.
    let repair_missing_comp = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        None,
        &[],
        "pull_request",
    )?;
    assert!(
        repair_missing_comp.status.success(),
        "normal cache-hit run must repair toolchain missing pinned components: {}",
        String::from_utf8_lossy(&repair_missing_comp.stderr)
    );

    // 4. `GITHUB_EVENT_NAME=schedule` fails closed if cache roots are pre-populated, and on clean
    //    roots forces cold provisioning from the pinned archive.
    let schedule_populated_fail = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        Some(&kani_archive),
        &[],
        "schedule",
    )?;
    assert!(
        !schedule_populated_fail.status.success(),
        "schedule event must fail closed when cache roots are already populated"
    );
    let cold_cache_dir = work.0.join("schedule-cache");
    let cold_kani_home = work.0.join("schedule-kani-home");
    let schedule_unreachable = run_kani(
        &kani_lock,
        &cold_cache_dir,
        &cold_kani_home,
        None,
        &[],
        "schedule",
    )?;
    assert!(
        !schedule_unreachable.status.success(),
        "schedule event must fail closed when cold download is unreachable"
    );
    let schedule_cold_ok = run_kani(
        &kani_lock,
        &cold_cache_dir,
        &cold_kani_home,
        Some(&kani_archive),
        &[],
        "schedule",
    )?;
    assert!(
        schedule_cold_ok.status.success(),
        "schedule event cold rebuild from pinned archive failed: {}",
        String::from_utf8_lossy(&schedule_cold_ok.stderr)
    );

    // 5. Self-consistent cache tamper of a Kani bundle file (`lib/libkani.rlib` + rewritten
    //    `identity.json` matching the tampered tree) MUST fail against `bundle_tree_sha256` from
    //    the lockfile BEFORE executing `kani-driver` or `rustup`, report
    //    `cache-integrity-mismatch`, and recover cleanly from the pinned archive.
    let _ = fs::remove_file(&kani_exec_marker);
    let _ = fs::remove_file(&summary_path);
    let _ = fs::remove_file(&rustup_log);
    fs::remove_dir_all(rustup_home_dir.join("toolchains/nightly-2026-04-01"))
        .map_err(|e| format!("remove toolchain before bundle tamper test: {e}"))?;
    fs::write(
        kani_home_dir.join("kani-0.68.0/lib/libkani.rlib"),
        "tampered\n",
    )
    .map_err(|e| format!("tamper cached kani lib: {e}"))?;
    let rewrite_bundle_meta = r#"
import hashlib, importlib.util, json, pathlib, sys
script_path, id_path, lib_path = map(pathlib.Path, sys.argv[1:4])
spec = importlib.util.spec_from_file_location("pct", script_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
doc = json.loads(id_path.read_text(encoding="utf-8"))
doc["kani_files"]["lib/libkani.rlib"] = hashlib.sha256(lib_path.read_bytes()).hexdigest()
doc["bundle_tree_sha256"] = mod.compute_bundle_tree_sha256(doc["kani_files"])
id_path.write_text(json.dumps(doc, sort_keys=True) + "\n", encoding="utf-8")
"#;
    let rw_bundle_out = Command::new(&python_bin)
        .args(["-B", "-c", rewrite_bundle_meta])
        .arg(&script_path)
        .arg(kani_cache_dir.join("identity.json"))
        .arg(kani_home_dir.join("kani-0.68.0/lib/libkani.rlib"))
        .output()
        .map_err(|e| format!("rewrite identity.json for bundle tamper: {e}"))?;
    assert!(rw_bundle_out.status.success());

    let tamper_bundle_verify = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        None,
        &["--verify-only"],
        "pull_request",
    )?;
    assert!(
        !tamper_bundle_verify.status.success(),
        "self-consistent tampered kani bundle must fail --verify-only"
    );
    assert!(
        !kani_exec_marker.exists(),
        "tampered kani bundle must not be executed before lockfile bundle_tree_sha256 verification"
    );
    assert!(
        !rustup_log.exists(),
        "tampered kani bundle must not invoke rustup before lockfile verification"
    );
    let summary_text =
        fs::read_to_string(&summary_path).map_err(|e| format!("read step summary: {e}"))?;
    assert!(
        summary_text.contains("cache-integrity-mismatch"),
        "expected cache-integrity-mismatch in step summary, got: {summary_text}"
    );
    let tamper_bundle_recover = run_kani(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        Some(&kani_archive),
        &[],
        "pull_request",
    )?;
    assert!(
        tamper_bundle_recover.status.success(),
        "recovery from self-consistent tampered kani bundle failed: {}",
        String::from_utf8_lossy(&tamper_bundle_recover.stderr)
    );

    // 6. Self-consistent cache tamper of cached launchers (`bin/cargo-kani` and `bin/kani` +
    //    rewritten `identity.json`) MUST fail against `cargo_kani_sha256` / `kani_sha256` from the
    //    lockfile BEFORE executing the tampered launcher or `rustup`, report
    //    `cache-integrity-mismatch`, and recover cleanly.
    for (launcher_name, digest_key) in
        [("cargo-kani", "cargo_kani_sha256"), ("kani", "kani_sha256")]
    {
        let _ = fs::remove_file(&kani_exec_marker);
        let _ = fs::remove_file(&summary_path);
        let _ = fs::remove_file(&rustup_log);
        let launcher_path = kani_cache_dir.join("bin").join(launcher_name);
        let tampered_launcher = format!(
            "#!/bin/sh\necho TAMPERED > \"{}\"\nexit 0\n",
            kani_exec_marker.display()
        );
        fs::write(&launcher_path, tampered_launcher)
            .map_err(|e| format!("tamper cached {launcher_name}: {e}"))?;
        let rewrite_launcher_meta = r#"
import hashlib, json, pathlib, sys
id_path = pathlib.Path(sys.argv[1])
launcher_path = pathlib.Path(sys.argv[2])
rel_key = sys.argv[3]
digest_key = sys.argv[4]
doc = json.loads(id_path.read_text(encoding="utf-8"))
new_sha = hashlib.sha256(launcher_path.read_bytes()).hexdigest()
doc["cache_files"][rel_key] = new_sha
doc[digest_key] = new_sha
id_path.write_text(json.dumps(doc, sort_keys=True) + "\n", encoding="utf-8")
"#;
        let rw_out = Command::new(&python_bin)
            .args(["-B", "-c", rewrite_launcher_meta])
            .arg(kani_cache_dir.join("identity.json"))
            .arg(&launcher_path)
            .arg(format!("bin/{launcher_name}"))
            .arg(digest_key)
            .output()
            .map_err(|e| format!("rewrite identity.json for {launcher_name} tamper: {e}"))?;
        assert!(rw_out.status.success());

        let tamper_launcher_verify = run_kani(
            &kani_lock,
            &kani_cache_dir,
            &kani_home_dir,
            None,
            &["--verify-only"],
            "pull_request",
        )?;
        assert!(
            !tamper_launcher_verify.status.success(),
            "self-consistent tampered {launcher_name} must fail --verify-only"
        );
        assert!(
            !kani_exec_marker.exists(),
            "tampered {launcher_name} must never be executed"
        );
        assert!(
            !rustup_log.exists(),
            "tampered {launcher_name} must never invoke rustup"
        );
        let summary_text =
            fs::read_to_string(&summary_path).map_err(|e| format!("read step summary: {e}"))?;
        assert!(
            summary_text.contains("cache-integrity-mismatch"),
            "expected cache-integrity-mismatch for {launcher_name}, got: {summary_text}"
        );
        let tamper_recover = run_kani(
            &kani_lock,
            &kani_cache_dir,
            &kani_home_dir,
            Some(&kani_archive),
            &[],
            "pull_request",
        )?;
        assert!(
            tamper_recover.status.success(),
            "recovery from tampered {launcher_name} failed: {}",
            String::from_utf8_lossy(&tamper_recover.stderr)
        );
    }

    // 7. Cold provision with an archive whose extracted `bundle_tree_sha256` mismatches the
    //    lockfile MUST fail closed BEFORE invoking `kani-driver`, invoking `rustup`, or writing
    //    `identity.json`.
    let bad_cache_dir = work.0.join("bad-tree-cache");
    let bad_kani_home = work.0.join("bad-tree-kani-home");
    let _ = fs::remove_file(&kani_exec_marker);
    let _ = fs::remove_file(&rustup_log);
    fs::remove_dir_all(rustup_home_dir.join("toolchains/nightly-2026-04-01"))
        .map_err(|e| format!("remove toolchain before bad-tree test: {e}"))?;
    let bad_tree_out = run_kani(
        &bad_tree_lock,
        &bad_cache_dir,
        &bad_kani_home,
        Some(&kani_archive),
        &[],
        "push",
    )?;
    assert!(
        !bad_tree_out.status.success(),
        "archive with mismatched bundle_tree_sha256 must fail closed"
    );
    assert!(
        !kani_exec_marker.exists(),
        "mismatched bundle_tree_sha256 must not execute kani-driver"
    );
    assert!(
        !rustup_log.exists(),
        "mismatched bundle_tree_sha256 must not invoke rustup"
    );
    assert!(
        !bad_cache_dir.join("identity.json").exists(),
        "mismatched bundle_tree_sha256 must not write identity.json"
    );

    // 8. Bundle modification occurring during `rustup` toolchain provisioning on the cache-hit
    //    path MUST be rejected BEFORE executing `kani-driver` and reported as
    //    `cache-integrity-mismatch`.
    let _ = fs::remove_file(&kani_exec_marker);
    let _ = fs::remove_file(&summary_path);
    let _ = fs::remove_file(&rustup_log);
    let _ = fs::remove_dir_all(rustup_home_dir.join("toolchains/nightly-2026-04-01"));
    let hit_tamper_target = kani_home_dir.join("kani-0.68.0/lib/libkani.rlib");
    let hit_post_tc_tamper = run_kani_with_tamper(
        &kani_lock,
        &kani_cache_dir,
        &kani_home_dir,
        None,
        &[],
        "pull_request",
        Some(&hit_tamper_target),
    )?;
    assert!(
        !hit_post_tc_tamper.status.success(),
        "cache-hit bundle tamper during toolchain provisioning must fail closed"
    );
    assert!(
        !kani_exec_marker.exists(),
        "cache-hit bundle tamper during toolchain provisioning must not execute kani-driver"
    );
    let hit_tamper_stderr = String::from_utf8_lossy(&hit_post_tc_tamper.stderr);
    assert!(
        hit_tamper_stderr.contains("cache-integrity-mismatch")
            && hit_tamper_stderr.contains("post-toolchain-kani-bundle-integrity"),
        "expected post-toolchain integrity mismatch on stderr, got: {hit_tamper_stderr}"
    );
    let hit_summary =
        fs::read_to_string(&summary_path).map_err(|e| format!("read hit tamper summary: {e}"))?;
    assert!(
        hit_summary.contains("cache-integrity-mismatch")
            && hit_summary.contains("post-toolchain-kani-bundle-integrity"),
        "expected post-toolchain integrity mismatch in step summary, got: {hit_summary}"
    );

    // 9. Bundle modification occurring during `rustup` toolchain provisioning on the cold path
    //    MUST likewise be rejected BEFORE executing `kani-driver` and reported as
    //    `cache-integrity-mismatch` without persisting `identity.json`.
    let cold_tamper_cache = work.0.join("cold-tamper-cache");
    let cold_tamper_kani = work.0.join("cold-tamper-kani-home");
    let cold_tamper_target = cold_tamper_kani.join("kani-0.68.0/lib/libkani.rlib");
    let _ = fs::remove_file(&kani_exec_marker);
    let _ = fs::remove_file(&summary_path);
    let _ = fs::remove_file(&rustup_log);
    let _ = fs::remove_dir_all(rustup_home_dir.join("toolchains/nightly-2026-04-01"));
    let cold_post_tc_tamper = run_kani_with_tamper(
        &kani_lock,
        &cold_tamper_cache,
        &cold_tamper_kani,
        Some(&kani_archive),
        &[],
        "push",
        Some(&cold_tamper_target),
    )?;
    assert!(
        !cold_post_tc_tamper.status.success(),
        "cold-path bundle tamper during toolchain provisioning must fail closed"
    );
    assert!(
        !kani_exec_marker.exists(),
        "cold-path bundle tamper during toolchain provisioning must not execute kani-driver"
    );
    assert!(
        !cold_tamper_cache.join("identity.json").exists(),
        "cold-path bundle tamper during toolchain provisioning must not write identity.json"
    );
    let cold_tamper_stderr = String::from_utf8_lossy(&cold_post_tc_tamper.stderr);
    assert!(
        cold_tamper_stderr.contains("cache-integrity-mismatch")
            && cold_tamper_stderr.contains("post-toolchain-kani-bundle-integrity"),
        "expected cold-path post-toolchain integrity mismatch on stderr, got: {cold_tamper_stderr}"
    );
    let cold_summary =
        fs::read_to_string(&summary_path).map_err(|e| format!("read cold tamper summary: {e}"))?;
    assert!(
        cold_summary.contains("cache-integrity-mismatch")
            && cold_summary.contains("post-toolchain-kani-bundle-integrity"),
        "expected cold-path post-toolchain integrity mismatch in step summary, got: {cold_summary}"
    );

    // 10. Cache rejection when `kani_home` contains an unrelated sibling installation MUST refuse
    //     provisioning fail-closed WITHOUT deleting the sibling directory or its files.
    let sibling_cache_dir = work.0.join("sibling-cache");
    let sibling_kani_home = work.0.join("sibling-kani-home");
    let sibling_install_dir = sibling_kani_home.join("kani-0.67.0");
    let sibling_marker = sibling_install_dir.join("marker.txt");
    let mut sibling_dir_builder = fs::DirBuilder::new();
    sibling_dir_builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        sibling_dir_builder.mode(0o755);
    }
    sibling_dir_builder
        .create(&sibling_install_dir)
        .map_err(|e| format!("create sibling kani dir: {e}"))?;
    fs::write(&sibling_marker, "preserve-me\n")
        .map_err(|e| format!("write sibling kani marker: {e}"))?;
    let sibling_out = run_kani(
        &kani_lock,
        &sibling_cache_dir,
        &sibling_kani_home,
        Some(&kani_archive),
        &[],
        "pull_request",
    )?;
    assert!(
        !sibling_out.status.success(),
        "provisioning into a kani_home with unrelated sibling entries must fail closed"
    );
    let sibling_stderr = String::from_utf8_lossy(&sibling_out.stderr);
    assert!(
        sibling_stderr.contains("unexpected-kani-home-entries"),
        "expected unexpected-kani-home-entries on stderr, got: {sibling_stderr}"
    );
    let preserved = fs::read_to_string(&sibling_marker)
        .map_err(|e| format!("sibling marker must remain intact after cache rejection: {e}"))?;
    assert_eq!(preserved, "preserve-me\n");

    Ok(())
}

#[test]
fn policy_check_enforces_anchor_witness_gate_across_custom_cargo_target_roots() -> Result<(), String>
{
    let seed = make_temp_seed("anchor-witness-custom-targets")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed
        .to_str()
        .ok_or_else(|| "non-utf8-temp-path".to_owned())?;

    // Baseline seed passes `policy-check`.
    run_policy_check_clean_env(seed_str)?;

    let pkg_dir = seed.join("crates/munio-execution");
    let manifest_path = pkg_dir.join("Cargo.toml");
    let lib_path = pkg_dir.join("src/lib.rs");
    let orig_manifest = fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let orig_lib = fs::read_to_string(&lib_path).map_err(|e| e.to_string())?;

    // 1. Control: unauthorized `asserted_verified` inside `src/lib.rs` fails closed.
    fs::write(
        &lib_path,
        format!("{orig_lib}\nfn forged_in_src() {{ let _ = munio_contracts::TrustAnchorWitness::asserted_verified; }}\n"),
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("firewall-unauthorized-anchor-witness-construction".to_owned())
    );
    fs::write(&lib_path, &orig_lib).map_err(|e| e.to_string())?;

    // 2. Out-of-`src/` `[lib] path = "alt/lib.rs"` containing `asserted_verified` fails closed.
    let alt_dir = pkg_dir.join("alt");
    fs::create_dir_all(&alt_dir).map_err(|e| e.to_string())?;
    let alt_lib = alt_dir.join("lib.rs");
    fs::write(
        &alt_lib,
        "pub fn forged_alt_lib() { let _ = munio_contracts::TrustAnchorWitness::asserted_verified; }\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        &manifest_path,
        format!("{orig_manifest}\n[lib]\npath = \"alt/lib.rs\"\n"),
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("firewall-unauthorized-anchor-witness-construction".to_owned())
    );
    fs::write(&manifest_path, &orig_manifest).map_err(|e| e.to_string())?;
    fs::remove_dir_all(&alt_dir).map_err(|e| e.to_string())?;

    // 3. Custom `package.build = "scripts/custom_build.rs"` containing `asserted_verified` fails closed.
    let scripts_dir = pkg_dir.join("scripts");
    fs::create_dir_all(&scripts_dir).map_err(|e| e.to_string())?;
    let custom_build = scripts_dir.join("custom_build.rs");
    fs::write(
        &custom_build,
        "fn main() { let _ = munio_contracts::TrustAnchorWitness::asserted_verified; }\n",
    )
    .map_err(|e| e.to_string())?;
    let with_custom_build = orig_manifest.replacen(
        "[package]\n",
        "[package]\nbuild = \"scripts/custom_build.rs\"\n",
        1,
    );
    assert_ne!(with_custom_build, orig_manifest);
    fs::write(&manifest_path, &with_custom_build).map_err(|e| e.to_string())?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("firewall-unauthorized-anchor-witness-construction".to_owned())
    );
    fs::write(&manifest_path, &orig_manifest).map_err(|e| e.to_string())?;
    fs::remove_dir_all(&scripts_dir).map_err(|e| e.to_string())?;

    // 4. Pure Cargo `tests/` integration test target using `asserted_verified` is allowed, while a
    //    production `[[example]]` target placed inside `tests/` fails closed.
    let tests_dir = pkg_dir.join("tests");
    fs::create_dir_all(&tests_dir).map_err(|e| e.to_string())?;
    let integ_test = tests_dir.join("integration_ok.rs");
    fs::write(
        &integ_test,
        "fn test_helper() { let _ = munio_contracts::TrustAnchorWitness::asserted_verified; }\n",
    )
    .map_err(|e| e.to_string())?;
    run_policy_check_clean_env(seed_str)?;

    let prod_example = tests_dir.join("prod_example.rs");
    fs::write(
        &prod_example,
        "fn main() { let _ = munio_contracts::TrustAnchorWitness::asserted_verified; }\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        &manifest_path,
        format!("{orig_manifest}\n[[example]]\nname = \"prod-example\"\npath = \"tests/prod_example.rs\"\n"),
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("firewall-unauthorized-anchor-witness-construction".to_owned())
    );
    fs::write(&manifest_path, &orig_manifest).map_err(|e| e.to_string())?;
    fs::remove_dir_all(&tests_dir).map_err(|e| e.to_string())?;

    run_policy_check_clean_env(seed_str)?;
    Ok(())
}

#[test]
fn policy_check_enforces_labels_contract_across_catalog_templates_and_optional_files()
-> Result<(), String> {
    let seed = make_temp_seed("labels-contract")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed
        .to_str()
        .ok_or_else(|| "non-utf8-temp-path".to_owned())?;

    // Baseline seed with tracked `.github/labels.json` and issue templates passes `policy-check`.
    run_policy_check_clean_env(seed_str)?;

    // Undeclared label in an issue template fails closed with file and label context.
    let bug_template = seed.join(".github/ISSUE_TEMPLATE/bug.yml");
    let orig_bug =
        fs::read_to_string(&bug_template).map_err(|e| format!("read bug template: {e}"))?;
    fs::write(
        &bug_template,
        "name: Bug report\nlabels: [\"kind/nonexistent\"]\n",
    )
    .map_err(|e| format!("write bad bug template: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected undeclared-yaml-label failure".to_owned())?;
    assert!(
        err.starts_with("undeclared-yaml-label: ")
            && err.contains(".github/ISSUE_TEMPLATE/bug.yml")
            && err.contains("kind/nonexistent"),
        "unexpected error: {err}"
    );

    // Alternate YAML key spellings (quoted key, whitespace before ':', tab separator, escapes)
    // are parsed and validated rather than silently skipped.
    fs::write(
        &bug_template,
        "name: Bug report\ndescription: |2\n  labels:\n    - kind/ignored-in-block\n\"labels\" :\t[\n  \"kind/\\u006e\\u006f\\u0074\\u0066\\u006f\\u0075\\u006e\\u0064\",\n]\n",
    )
    .map_err(|e| format!("write alternate bug template: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected undeclared-yaml-label failure on quoted key".to_owned())?;
    assert!(
        err.starts_with("undeclared-yaml-label: ") && err.contains("kind/notfound"),
        "unexpected error: {err}"
    );
    // Unsupported YAML constructs under `policy-check` fail closed:
    // block-scalar `labels:`, tagged keys (`!!str labels:`), document-start same-line mappings
    // (plain and quoted, declared and undeclared), multi-document streams, document-end markers,
    // and YAML directives.
    for bad_template in [
        "name: Bug report\nlabels: >\n  kind/nope\n",
        "name: Bug report\nlabels: |\n  kind/nope\n",
        "name: Bug report\n!!str labels: [\"kind/nope\"]\n",
        "--- labels: [kind/not-in-catalog]\n    name: Bug Report\n    description: Report a reproducible defect\n",
        "--- labels: [kind/bug]\n    name: Bug Report\n    description: Report a reproducible defect\n",
        "--- \"labels\": [kind/not-in-catalog]\n    name: Bug Report\n",
        "--- 'labels': [kind/bug]\n    name: Bug Report\n",
        "---\nname: Bug report\n---\nlabels: [kind/bug]\n",
        "name: Bug report\nlabels: [kind/bug]\n...\n",
        "%YAML 1.2\n---\nname: Bug report\nlabels: [kind/bug]\n",
        "%TAG !e! tag:example.com,2000:app/\nname: Bug report\nlabels: [kind/bug]\n",
    ] {
        fs::write(&bug_template, bad_template)
            .map_err(|e| format!("write unsupported bug template: {e}"))?;
        let err = run_policy_check_clean_env(seed_str)
            .err()
            .ok_or_else(|| format!("expected invalid-yaml-labels failure for {bad_template:?}"))?;
        assert!(
            err.starts_with("invalid-yaml-labels: ")
                && err.contains(".github/ISSUE_TEMPLATE/bug.yml"),
            "unexpected error for {bad_template:?}: {err}"
        );
    }
    // Standalone leading `---` on a single-document YAML template still validates declared vs
    // undeclared labels cleanly.
    fs::write(
        &bug_template,
        "---\nname: Bug report\nlabels: [\"kind/bug\"]\n",
    )
    .map_err(|e| format!("write standalone doc-start valid template: {e}"))?;
    run_policy_check_clean_env(seed_str)?;
    fs::write(
        &bug_template,
        "---\nname: Bug report\nlabels: [\"kind/docstart-missing\"]\n",
    )
    .map_err(|e| format!("write standalone doc-start invalid template: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected undeclared-yaml-label failure after standalone ---".to_owned())?;
    assert!(
        err.starts_with("undeclared-yaml-label: ") && err.contains("kind/docstart-missing"),
        "unexpected error: {err}"
    );
    // Leading BOM on YAML template cannot hide undeclared labels, and compact nested block
    // sequences fail closed under `policy-check`.
    fs::write(&bug_template, "\u{feff}labels: [\"kind/bom-missing\"]\n")
        .map_err(|e| format!("write bom bug template: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected undeclared-yaml-label failure on BOM template".to_owned())?;
    assert!(
        err.starts_with("undeclared-yaml-label: ") && err.contains("kind/bom-missing"),
        "unexpected error: {err}"
    );
    fs::write(&bug_template, "- - labels: [\"kind/nope\"]\n")
        .map_err(|e| format!("write compact nested seq template: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected invalid-yaml-labels failure on compact nested seq".to_owned())?;
    assert!(
        err.starts_with("invalid-yaml-labels: ") && err.contains(".github/ISSUE_TEMPLATE/bug.yml"),
        "unexpected error: {err}"
    );
    fs::write(&bug_template, &orig_bug).map_err(|e| format!("restore bug template: {e}"))?;

    // Markdown issue template front matter is validated under `policy-check`.
    let legacy_md = seed.join(".github/ISSUE_TEMPLATE/legacy.md");
    fs::write(
        &legacy_md,
        "---\nname: Legacy\nlabels: kind/md-missing\n---\nbody\n",
    )
    .map_err(|e| format!("write legacy.md: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected undeclared-yaml-label failure on legacy.md".to_owned())?;
    assert!(
        err.starts_with("undeclared-yaml-label: ")
            && err.contains(".github/ISSUE_TEMPLATE/legacy.md")
            && err.contains("kind/md-missing"),
        "unexpected error: {err}"
    );
    fs::remove_file(&legacy_md).map_err(|e| format!("remove legacy.md: {e}"))?;

    // Undeclared label, sequence-entry block-scalar sibling, or flow mapping in
    // `.github/dependabot.yml` fails closed.
    let dependabot_path = seed.join(".github/dependabot.yml");
    fs::write(
        &dependabot_path,
        "version: 2\nupdates:\n  - description: |\n      text\n    labels: [\"kind/after-block\"]\n",
    )
    .map_err(|e| format!("write block-scalar sibling dependabot: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected undeclared-yaml-label after seq block scalar".to_owned())?;
    assert!(
        err.starts_with("undeclared-yaml-label: ")
            && err.contains(".github/dependabot.yml")
            && err.contains("kind/after-block"),
        "unexpected error: {err}"
    );
    fs::write(
        &dependabot_path,
        "version: 2\nupdates:\n  - package-ecosystem: cargo\n    labels:\n      - \"kind/missing\"\n",
    )
    .map_err(|e| format!("write bad dependabot: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected undeclared-yaml-label failure on dependabot".to_owned())?;
    assert!(
        err.starts_with("undeclared-yaml-label: ")
            && err.contains(".github/dependabot.yml")
            && err.contains("kind/missing"),
        "unexpected error: {err}"
    );
    fs::write(
        &dependabot_path,
        "version: 2\nupdates:\n  - { package-ecosystem: cargo, labels: [\"kind/nope\"] }\n",
    )
    .map_err(|e| format!("write flow-mapping dependabot: {e}"))?;
    let err = run_policy_check_clean_env(seed_str).err().ok_or_else(|| {
        "expected invalid-yaml-labels failure on flow-mapping dependabot".to_owned()
    })?;
    assert!(
        err.starts_with("invalid-yaml-labels: ") && err.contains(".github/dependabot.yml"),
        "unexpected error: {err}"
    );
    fs::remove_file(&dependabot_path).map_err(|e| format!("remove dependabot: {e}"))?;

    // Undeclared area in `governance/crates.toml` fails closed.
    let crates_toml_path = seed.join("governance/crates.toml");
    let orig_crates_toml =
        fs::read_to_string(&crates_toml_path).map_err(|e| format!("read crates.toml: {e}"))?;
    let bad_crates_toml =
        orig_crates_toml.replacen("area = \"contracts\"", "area = \"not-declared\"", 1);
    assert_ne!(
        bad_crates_toml, orig_crates_toml,
        "expected governance/crates.toml to declare an area = \"contracts\" entry"
    );
    fs::write(&crates_toml_path, &bad_crates_toml)
        .map_err(|e| format!("write bad crates.toml: {e}"))?;
    let bad_area_err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected crate-registry-invalid on undeclared area".to_owned())?;
    assert!(
        bad_area_err.starts_with("crate-registry-invalid: ") && bad_area_err.contains("area"),
        "unexpected error: {bad_area_err}"
    );
    fs::write(&crates_toml_path, &orig_crates_toml)
        .map_err(|e| format!("restore crates.toml: {e}"))?;

    // Optional `.github/release.{yml,yaml}` validates declared labels (admitting `*` wildcard),
    // while failing closed on undeclared labels and non-regular paths.
    for rel in [".github/release.yml", ".github/release.yaml"] {
        let release_path = seed.join(rel);
        fs::write(
            &release_path,
            "changelog:\n  exclude:\n    labels:\n      - kind/docs\n  categories:\n    - title: Features\n      labels:\n        - kind/feature\n    - title: Other\n      labels:\n        - \"*\"\n",
        )
        .map_err(|e| format!("write valid {rel}: {e}"))?;
        run_policy_check_clean_env(seed_str)?;

        fs::write(
            &release_path,
            "changelog:\n  categories:\n    - title: Invalid\n      labels:\n        - kind/not-in-catalog\n",
        )
        .map_err(|e| format!("write bad {rel}: {e}"))?;
        let err = run_policy_check_clean_env(seed_str)
            .err()
            .ok_or_else(|| format!("expected undeclared-yaml-label failure on {rel}"))?;
        assert!(
            err.starts_with("undeclared-yaml-label: ")
                && err.contains(rel)
                && err.contains("kind/not-in-catalog"),
            "unexpected error: {err}"
        );
        fs::remove_file(&release_path).map_err(|e| format!("remove {rel}: {e}"))?;
    }

    // Dangling optional-file symlink fails closed with path context instead of being skipped.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let dangling_dep = seed.join(".github/dependabot.yml");
        symlink(seed.join("does-not-exist.yml"), &dangling_dep)
            .map_err(|e| format!("symlink dangling dependabot: {e}"))?;
        let err = run_policy_check_clean_env(seed_str).err().ok_or_else(|| {
            "expected unsupported-label-config-path on dangling symlink".to_owned()
        })?;
        assert!(
            err.starts_with("unsupported-label-config-path: ")
                && err.contains(".github/dependabot.yml"),
            "unexpected error: {err}"
        );
        fs::remove_file(&dangling_dep)
            .map_err(|e| format!("remove dangling dependabot symlink: {e}"))?;
    }

    // Standalone CR and Unicode line separators fail closed across YAML and Markdown issue
    // templates (including front-matter fence detection), while CRLF remains valid.
    let cr_yaml_path = seed.join(".github/ISSUE_TEMPLATE/cr-regression.yml");
    fs::write(&cr_yaml_path, "name: Bug\r\nlabels:\r\n  - kind/bug\r\n")
        .map_err(|e| format!("write crlf template: {e}"))?;
    run_policy_check_clean_env(seed_str)?;

    fs::write(&cr_yaml_path, "name: Bug\rlabels: [kind/undeclared]\n")
        .map_err(|e| format!("write standalone-cr template: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected invalid-yaml-labels on standalone CR".to_owned())?;
    assert!(
        err.starts_with("invalid-yaml-labels: ")
            && err.contains(".github/ISSUE_TEMPLATE/cr-regression.yml")
            && err.contains("standalone CR"),
        "unexpected error: {err}"
    );

    fs::write(
        &cr_yaml_path,
        "name: Bug\u{2028}labels: [kind/undeclared]\n",
    )
    .map_err(|e| format!("write unicode-sep template: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected invalid-yaml-labels on U+2028".to_owned())?;
    assert!(
        err.starts_with("invalid-yaml-labels: ")
            && err.contains(".github/ISSUE_TEMPLATE/cr-regression.yml")
            && err.contains("Unicode separator"),
        "unexpected error: {err}"
    );
    fs::remove_file(&cr_yaml_path).map_err(|e| format!("remove cr-regression.yml: {e}"))?;

    let cr_md_path = seed.join(".github/ISSUE_TEMPLATE/cr-frontmatter.md");
    fs::write(
        &cr_md_path,
        "---\r\nname: Legacy\r\nlabels: kind/bug\r\n---\r\nbody\r\n",
    )
    .map_err(|e| format!("write crlf md template: {e}"))?;
    run_policy_check_clean_env(seed_str)?;

    fs::write(&cr_md_path, "---\rlabels: [kind/undeclared]\r---\rbody")
        .map_err(|e| format!("write standalone-cr md template: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected invalid-markdown-front-matter on standalone CR".to_owned())?;
    assert!(
        err.starts_with("invalid-markdown-front-matter: ")
            && err.contains(".github/ISSUE_TEMPLATE/cr-frontmatter.md")
            && err.contains("standalone CR"),
        "unexpected error: {err}"
    );
    fs::remove_file(&cr_md_path).map_err(|e| format!("remove cr-frontmatter.md: {e}"))?;

    // Reserved color in `.github/labels.json` fails closed with file and color context.
    let labels_path = seed.join(".github/labels.json");
    let orig_labels =
        fs::read_to_string(&labels_path).map_err(|e| format!("read labels.json: {e}"))?;
    let reserved_labels = orig_labels.replace("\"d73a4a\"", "\"e4e669\"");
    assert_ne!(reserved_labels, orig_labels);
    fs::write(&labels_path, &reserved_labels)
        .map_err(|e| format!("write reserved labels.json: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected reserved-label-color failure".to_owned())?;
    assert!(
        err.starts_with("reserved-label-color: ")
            && err.contains(".github/labels.json")
            && err.contains("e4e669"),
        "unexpected error: {err}"
    );

    // Control characters in `.github/labels.json` description fail closed (Rust/Python parity).
    let ctrl_labels =
        orig_labels.replacen("\"description\": \"", "\"description\": \"bad\\u0007", 1);
    assert_ne!(ctrl_labels, orig_labels);
    fs::write(&labels_path, &ctrl_labels).map_err(|e| format!("write ctrl labels.json: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected invalid-label-description failure".to_owned())?;
    assert!(
        err.starts_with("invalid-label-description: ") && err.contains(".github/labels.json"),
        "unexpected error: {err}"
    );
    fs::write(&labels_path, &orig_labels).map_err(|e| format!("restore labels.json: {e}"))?;

    // Tampering with `ci/scripts/sync-labels.py` fails closed on digest verification.
    let sync_script_path = seed.join("ci/scripts/sync-labels.py");
    let orig_sync_script =
        fs::read_to_string(&sync_script_path).map_err(|e| format!("read sync-labels.py: {e}"))?;
    fs::write(&sync_script_path, format!("{orig_sync_script}# tampered\n"))
        .map_err(|e| format!("write tampered sync-labels.py: {e}"))?;
    let err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected sync-labels-script-digest-mismatch failure".to_owned())?;
    assert!(
        err.starts_with("sync-labels-script-digest-mismatch: ")
            && err.contains("ci/scripts/sync-labels.py"),
        "unexpected error: {err}"
    );

    Ok(())
}

#[test]
fn sync_labels_script_is_valid_dry_run_idempotent_and_never_deletes() -> Result<(), String> {
    let Some(python) = find_python_311() else {
        return Err("python >= 3.11 is required to test ci/scripts/sync-labels.py".to_owned());
    };
    let root = repo_root()?;
    let script_path = root.join("ci/scripts/sync-labels.py");
    let spec_path = root.join(".github/labels.json");
    let rust_labels_path = root.join("xtask/src/policy/labels.rs");

    let py_test = r#"
import importlib.util, io, json, os, re, subprocess, sys, tempfile
from contextlib import redirect_stdout
from pathlib import Path

script_path = Path(sys.argv[1])
spec_path = Path(sys.argv[2])
rust_labels_path = Path(sys.argv[3])
mod_spec = importlib.util.spec_from_file_location("sync_labels", script_path)
mod = importlib.util.module_from_spec(mod_spec)
mod_spec.loader.exec_module(mod)

# 0. Verify Rust/Python policy constant parity and script-relative default paths.
rust_src = rust_labels_path.read_text(encoding="utf-8")
def extract_rust_array(const_name):
    m = re.search(rf"const {const_name}: \[&str; \d+\] =\s*\[([^\]]+)\];", rust_src, re.S)
    assert m, f"missing Rust constant {const_name}"
    return tuple(re.findall(r'"([^"]+)"', m.group(1)))

assert mod.ALLOWED_PREFIXES == extract_rust_array("ALLOWED_LABEL_PREFIXES")
assert mod.COMMUNITY == extract_rust_array("COMMUNITY_LABELS")
assert mod.RESERVED == extract_rust_array("RESERVED_OR_DEFAULT_COLORS")
m_max = re.search(r"const MAX_LABEL_DESCRIPTION_CHARS: usize = (\d+);", rust_src)
assert m_max and mod.MAX_DESCRIPTION_CHARS == int(m_max.group(1))
assert mod.DEFAULT_SPEC == spec_path.resolve()

catalog = mod.load_json_strict(spec_path.read_text(encoding="utf-8"))
mod.validate(catalog)

# Invalid catalog checks: duplicate JSON keys, missing rename target, reserved color,
# control character in description, and ASCII folding parity with Rust (`ß` does not fold to `ss`).
def expect_exit(fn, needle=None):
    try:
        fn()
    except SystemExit as exc:
        msg = str(exc)
        if needle is not None:
            assert needle in msg, f"expected {needle!r} in SystemExit({msg!r})"
        return
    raise AssertionError("expected SystemExit")

assert mod.fold_ascii_label_name("KIND/BUG") == "kind/bug"
assert mod.fold_ascii_label_name("kind/ß") == "kind/ß"
dup_ascii = json.loads(json.dumps(catalog))
dup_ascii.append({"name": "KIND/BUG", "color": "112233", "description": "dup", "group": "kind"})
expect_exit(lambda: mod.validate(dup_ascii), "duplicate label names")
sharp_s = [
    {"name": "kind/ss", "color": "d73a4a", "description": "a", "group": "kind"},
    {"name": "kind/ß", "color": "1d76db", "description": "b", "group": "kind"},
]
expect_exit(lambda: mod.validate(sharp_s), "invalid label: kind/ß")

expect_exit(lambda: mod.load_json_strict('[{"name":"kind/bug","name":"kind/docs"}]'))
missing_target = [entry for entry in catalog if entry["name"] != "kind/bug"]
expect_exit(lambda: mod.validate(missing_target))
bad_color = json.loads(json.dumps(catalog))
bad_color[0]["color"] = "e4e669"
expect_exit(lambda: mod.validate(bad_color))
bad_ctrl = json.loads(json.dumps(catalog))
bad_ctrl[0]["description"] = "bad\x00desc"
expect_exit(lambda: mod.validate(bad_ctrl))

# 0b. Reject malformed `--repo` values and symlink/non-regular `--spec` paths BEFORE any `gh` call.
calls = []
def fail_if_called(*args):
    calls.append(list(args))
    raise AssertionError(f"gh must not be called on invalid input: {args}")
mod.gh = fail_if_called

for bad_repo in [
    "../..",
    "./.",
    "-x/y",
    "x-/y",
    "a--b/y",
    "a.b/c",
    "a_b/c",
    "owner/.",
    "owner/..",
    "owner/repo/extra",
    "a" * 40 + "/repo",
    "owner/" + "b" * 101,
]:
    expect_exit(lambda r=bad_repo: mod.main(["--repo", r, "--spec", str(spec_path)]))
assert not calls, f"unexpected gh calls for invalid repo: {calls}"

tmp_base_guard = os.environ.get("MUNIO_TEST_TMPDIR") or None
with tempfile.TemporaryDirectory(dir=tmp_base_guard) as guard_dir:
    guard_path = Path(guard_dir)
    # Directory passed as `--spec` must fail closed before calling `gh`.
    expect_exit(lambda: mod.main(["--repo", "anattix/munio", "--spec", str(guard_path)]))
    # Symlink (live and dangling) passed as `--spec` must fail closed before calling `gh`.
    if hasattr(os, "symlink"):
        try:
            live_link = guard_path / "live-labels.json"
            os.symlink(spec_path, live_link)
            expect_exit(lambda: mod.main(["--repo", "anattix/munio", "--spec", str(live_link)]))
            dangling_link = guard_path / "dangling-labels.json"
            os.symlink(guard_path / "missing.json", dangling_link)
            expect_exit(lambda: mod.main(["--repo", "anattix/munio", "--spec", str(dangling_link)]))
        except OSError:
            pass
    # FIFO (Unix) passed as `--spec` must fail closed before opening/blocking or calling `gh`.
    if hasattr(os, "mkfifo"):
        fifo_path = guard_path / "labels.fifo"
        os.mkfifo(fifo_path)
        expect_exit(lambda: mod.main(["--repo", "anattix/munio", "--spec", str(fifo_path)]))
assert not calls, f"unexpected gh calls for non-regular spec: {calls}"

# 0c. Initial live-label listing failures (subprocess error with stderr, missing `gh` OSError,
# invalid JSON, non-dict items, missing/non-string fields) fail cleanly with SystemExit rather
# than uncaught tracebacks.
def make_failing_gh(exc_or_raw):
    def _fn(*args):
        if isinstance(exc_or_raw, BaseException):
            raise exc_or_raw
        return exc_or_raw
    return _fn

mod.gh = make_failing_gh(
    subprocess.CalledProcessError(1, ["gh", "api"], stderr="gh auth required")
)
expect_exit(
    lambda: mod.main(["--repo", "anattix/munio", "--spec", str(spec_path)]),
    "gh auth required",
)
mod.gh = make_failing_gh(FileNotFoundError("gh binary not found"))
expect_exit(
    lambda: mod.main(["--repo", "anattix/munio", "--spec", str(spec_path)]),
    "gh binary not found",
)
for bad_payload, needle in [
    ("{not-json", "invalid GitHub labels API JSON"),
    ("null", "unexpected GitHub labels API response"),
    ('[["not-an-object"]]', "expected JSON object"),
    ('[[{"color": "d73a4a"}]]', "missing non-empty string 'name'"),
    ('[[{"name": 123, "color": "d73a4a"}]]', "missing non-empty string 'name'"),
    ('[[{"name": "kind/bug", "color": 42}]]', "non-string 'color'"),
    ('[[{"name": "kind/bug", "color": "d73a4a", "description": 99}]]', "non-string 'description'"),
]:
    mod.gh = make_failing_gh(bad_payload)
    expect_exit(
        lambda: mod.main(["--repo", "anattix/munio", "--spec", str(spec_path)]),
        needle,
    )

# Simulate multi-page paginated live labels with case-variant rename source ("Bug"),
# case-variant destination ("Kind/Docs"), and special quotes in an undeclared label.
state = {
    "Bug": {"name": "Bug", "color": "d73a4a", "description": "Something isn't working"},
    "enhancement": {"name": "enhancement", "color": "a2eeef", "description": "Old desc"},
    "Kind/Docs": {"name": "Kind/Docs", "color": "0075ca", "description": "Old docs desc"},
    "good first issue": {"name": "good first issue", "color": "7057ff", "description": "Old"},
    "duplicate": {"name": "duplicate", "color": "cfd3d7", "description": "Duplicate"},
    'needs "quote"\\review': {"name": 'needs "quote"\\review', "color": "aaaaaa", "description": None},
}
calls = []
fail_usage_for = set()
fail_edit_for = set()
fail_list_on_call = set()
list_call_count = 0

def fake_gh(*args):
    global list_call_count
    calls.append(list(args))
    if args[:3] == ("api", "--paginate", "--slurp"):
        list_call_count += 1
        if list_call_count in fail_list_on_call:
            raise subprocess.CalledProcessError(1, ["gh", *args], stderr="simulated refresh failure")
        vals = list(state.values())
        mid = max(1, len(vals) // 2)
        return json.dumps([vals[:mid], vals[mid:]])
    if args[:2] == ("label", "edit"):
        old = args[2]
        if old in fail_edit_for:
            raise subprocess.CalledProcessError(1, ["gh", *args], stderr=f"simulated failure for {old}")
        entry = state.pop(old)
        new_name = args[args.index("--name") + 1] if "--name" in args else old
        if "--color" in args:
            entry["color"] = args[args.index("--color") + 1]
        if "--description" in args:
            entry["description"] = args[args.index("--description") + 1]
        entry["name"] = new_name
        state[new_name] = entry
        return ""
    if args[:2] == ("label", "create"):
        name = args[2]
        color = args[args.index("--color") + 1]
        desc = args[args.index("--description") + 1]
        state[name] = {"name": name, "color": color, "description": desc}
        return ""
    if args[:3] == ("api", "-X", "GET"):
        q_arg = args[args.index("-f") + 1]
        for bad_name in fail_usage_for:
            if bad_name in q_arg:
                raise subprocess.CalledProcessError(1, ["gh", *args])
        return "3\n"
    raise AssertionError(f"unexpected gh call: {args}")

mod.gh = fake_gh

# 1. Dry-run by default from an unrelated working directory: resolves DEFAULT_SPEC relative
# to script, matches case variants ("Bug" -> "kind/bug", "Kind/Docs" -> "kind/docs"),
# does not report case variants as undeclared, escapes Search query, never mutates live state.
orig_cwd = os.getcwd()
tmp_base = os.environ.get("MUNIO_TEST_TMPDIR") or None
with tempfile.TemporaryDirectory(dir=tmp_base) as unrelated_cwd:
    os.chdir(unrelated_cwd)
    try:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mod.main(["--repo", "anattix/munio"])
    finally:
        os.chdir(orig_cwd)
assert rc == 0
dry_lines = [line for line in buf.getvalue().splitlines() if line.strip()]
assert any(line.startswith('DRY-RUN ["label", "edit", "Bug",') and '"--name", "kind/bug"' in line for line in dry_lines), dry_lines
assert any(line.startswith('DRY-RUN ["label", "edit", "Kind/Docs",') and '"--name", "kind/docs"' in line for line in dry_lines), dry_lines
assert not any(line.startswith("APPLY ") for line in dry_lines)
assert "Bug" in state and "kind/bug" not in state
dry_undeclared = [json.loads(line)["undeclared"] for line in dry_lines if line.startswith("{")]
assert "Bug" not in dry_undeclared and "Kind/Docs" not in dry_undeclared
search_queries = [c[c.index("-f") + 1] for c in calls if c[:3] == ["api", "-X", "GET"]]
assert any(r'label:"needs \"quote\"\\review"' in q for q in search_queries), search_queries
assert any(
    line.startswith("{") and json.loads(line) == {"undeclared": "duplicate", "issues_and_prs_all_states": 3}
    for line in dry_lines
)

# 2. Ambiguous rename conflict ("Bug" AND "Kind/Bug" both live) and case-colliding live labels
# ("Bug" AND "bug") both fail closed BEFORE any mutation.
saved_state = json.loads(json.dumps(state))
state["Kind/Bug"] = {"name": "Kind/Bug", "color": "d73a4a", "description": "Conflict"}
calls.clear()
expect_exit(lambda: mod.main(["--repo", "anattix/munio", "--spec", str(spec_path), "--apply"]))
assert not any(c[:2] in (["label", "edit"], ["label", "create"]) for c in calls)
state.clear()
state.update(json.loads(json.dumps(saved_state)))

state["bug"] = {"name": "bug", "color": "d73a4a", "description": "Case collision"}
calls.clear()
expect_exit(lambda: mod.main(["--repo", "anattix/munio", "--spec", str(spec_path), "--apply"]))
assert not any(c[:2] in (["label", "edit"], ["label", "create"]) for c in calls)
state.clear()
state.update(json.loads(json.dumps(saved_state)))

# 3. Apply-time CalledProcessError is caught per operation, re-fetches live labels so still-live
# unrenamed labels (e.g. "enhancement") appear in the undeclared inventory with usage counts,
# prints apply_summary, and exits non-zero.
calls.clear()
list_call_count = 0
fail_edit_for.add("enhancement")
buf = io.StringIO()
with redirect_stdout(buf):
    rc = mod.main(["--repo", "anattix/munio", "--spec", str(spec_path), "--apply"])
assert rc == 1
err_records = [json.loads(line) for line in buf.getvalue().splitlines() if line.startswith("{")]
summary_rec = next(r["apply_summary"] for r in err_records if "apply_summary" in r)
assert summary_rec["failed"] == 1
assert summary_rec["applied"] == summary_rec["planned"] - 1
assert "simulated failure for enhancement" in summary_rec["errors"][0]["stderr"]
undeclared_after_fail = {
    r["undeclared"]: r["issues_and_prs_all_states"]
    for r in err_records
    if "undeclared" in r
}
assert undeclared_after_fail.get("enhancement") == 3, undeclared_after_fail
assert "Bug" not in undeclared_after_fail, undeclared_after_fail
assert list_call_count == 2
fail_edit_for.clear()
state.clear()
state.update(json.loads(json.dumps(saved_state)))

# 3b. Post-apply live label refresh failure reports inventory as unavailable and exits non-zero.
calls.clear()
list_call_count = 0
fail_list_on_call.add(2)
buf = io.StringIO()
with redirect_stdout(buf):
    rc = mod.main(["--repo", "anattix/munio", "--spec", str(spec_path), "--apply"])
assert rc == 1
refresh_records = [json.loads(line) for line in buf.getvalue().splitlines() if line.startswith("{")]
assert any(
    r.get("undeclared_inventory") == "unavailable" and "error" in r
    for r in refresh_records
), refresh_records
refresh_summary = next(r["apply_summary"] for r in refresh_records if "apply_summary" in r)
assert "refresh_error" in refresh_summary
fail_list_on_call.clear()
state.clear()
state.update(json.loads(json.dumps(saved_state)))

# 4. Clean apply mode renames case variants in place, upserts catalog, never deletes undeclared
# labels, and reports failed usage lookups as "unknown" without crashing mid-report.
calls.clear()
fail_usage_for.add("duplicate")
buf = io.StringIO()
with redirect_stdout(buf):
    rc = mod.main(["--repo", "anattix/munio", "--spec", str(spec_path), "--apply"])
assert rc == 0
assert not any(c[:2] == ["label", "delete"] for c in calls)
assert "Bug" not in state and "kind/bug" in state
assert "Kind/Docs" not in state and "kind/docs" in state
assert "duplicate" in state
apply_records = [json.loads(line) for line in buf.getvalue().splitlines() if line.startswith("{")]
dup_rec = next(r for r in apply_records if r["undeclared"] == "duplicate")
assert dup_rec["issues_and_prs_all_states"] == "unknown"
assert "lookup_error" in dup_rec
quote_rec = next(r for r in apply_records if r["undeclared"] == 'needs "quote"\\review')
assert quote_rec["issues_and_prs_all_states"] == 3

# 5. Second run converges with zero mutating operations.
calls.clear()
fail_usage_for.clear()
buf = io.StringIO()
with redirect_stdout(buf):
    rc = mod.main(["--repo", "anattix/munio", "--spec", str(spec_path), "--apply"])
assert rc == 0
second_lines = [line for line in buf.getvalue().splitlines() if line.strip()]
assert not any(line.startswith("APPLY ") or line.startswith("DRY-RUN ") for line in second_lines)
assert [json.loads(line) for line in second_lines] == [
    {"undeclared": "duplicate", "issues_and_prs_all_states": 3},
    {"undeclared": 'needs "quote"\\review', "issues_and_prs_all_states": 3},
]

# 6. Non-ASCII live labels use the same ASCII-only folding policy as catalog validation:
# `Straße` and `STRASSE` do not spuriously collide, and U+212A KELVIN SIGN (`\u212aind/bug`)
# is never matched against ASCII `kind/bug` for rename.
state.clear()
state["Straße"] = {"name": "Straße", "color": "111111", "description": "non-ascii a"}
state["STRASSE"] = {"name": "STRASSE", "color": "222222", "description": "non-ascii b"}
state["\u212aind/bug"] = {"name": "\u212aind/bug", "color": "333333", "description": "kelvin"}
calls.clear()
buf = io.StringIO()
with redirect_stdout(buf):
    rc = mod.main(["--repo", "anattix/munio", "--spec", str(spec_path)])
assert rc == 0
non_ascii_lines = [line for line in buf.getvalue().splitlines() if line.strip()]
non_ascii_ops = [
    json.loads(line[len("DRY-RUN "):])
    for line in non_ascii_lines
    if line.startswith("DRY-RUN ")
]
assert any(op[:3] == ["label", "create", "kind/bug"] for op in non_ascii_ops), non_ascii_ops
assert not any(op[:3] == ["label", "edit", "\u212aind/bug"] for op in non_ascii_ops), non_ascii_ops
non_ascii_undeclared = [
    json.loads(line)["undeclared"]
    for line in non_ascii_lines
    if line.startswith("{")
]
assert non_ascii_undeclared == sorted(["STRASSE", "Straße", "\u212aind/bug"]), non_ascii_undeclared
"#;

    let out = Command::new(&python)
        .args(["-I", "-B", "-c", py_test])
        .arg(&script_path)
        .arg(&spec_path)
        .arg(&rust_labels_path)
        .output()
        .map_err(|e| format!("spawn {python} for sync-labels test: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "sync-labels.py test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn run_docs_status_clean_env(args: &[&str]) -> Result<(), String> {
    let neutral_cwd = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_xtask"));
    cmd.current_dir(&neutral_cwd)
        .env_clear()
        .arg("docs-status")
        .args(args);
    for key in [
        "PATH",
        "HOME",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "CARGO",
        "RUSTC",
        "TMPDIR",
        "TEMP",
        "TMP",
        "MUNIO_TEST_TMPDIR",
        "SystemRoot",
        "USERPROFILE",
        "PATHEXT",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    let out = cmd
        .output()
        .map_err(|e| format!("spawn xtask docs-status: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let trimmed = stderr.trim();
        let error_line = trimmed
            .lines()
            .find_map(|line| line.trim().strip_prefix("xtask error:").map(str::trim))
            .unwrap_or(trimmed);
        Err(error_line.to_owned())
    }
}

#[test]
fn docs_status_check_write_and_policy_check_enforce_all_contract_rules() -> Result<(), String> {
    let seed = make_temp_seed("docs-status")?;
    let _guard = TempDirGuard(seed.clone());
    let seed_str = seed
        .to_str()
        .ok_or_else(|| "non-utf8-seed-path".to_owned())?;

    // Baseline seed passes both `policy-check` and `docs-status --check`.
    run_policy_check_clean_env(seed_str)?;
    run_docs_status_clean_env(&["--root", seed_str, "--check"])?;

    // Stale generated block fails `--check`, is repaired by `--write`, and becomes idempotent.
    let readme_path = seed.join("README.md");
    let orig_readme = fs::read_to_string(&readme_path).map_err(|e| format!("read README: {e}"))?;
    let drifted = orig_readme.replace("No releases yet.", "Stale release note.");
    assert_ne!(drifted, orig_readme);
    fs::write(&readme_path, &drifted).map_err(|e| format!("write drifted README: {e}"))?;
    assert_eq!(
        run_docs_status_clean_env(&["--root", seed_str, "--check"]),
        Err("readme-generated-block-drift".to_owned())
    );
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("readme-generated-block-drift".to_owned())
    );
    run_docs_status_clean_env(&["--root", seed_str, "--write"])?;
    let rewritten = fs::read_to_string(&readme_path).map_err(|e| format!("read rewritten: {e}"))?;
    assert_eq!(rewritten, orig_readme);
    run_docs_status_clean_env(&["--root", seed_str, "--check"])?;

    // Workspace crate registry drift (missing member) fails closed.
    let crates_path = seed.join("governance/crates.toml");
    let orig_crates =
        fs::read_to_string(&crates_path).map_err(|e| format!("read crates.toml: {e}"))?;
    let truncated = orig_crates
        .split_once("\n[[crates]]\npackage = \"munio-execution\"")
        .map(|(head, _)| format!("{head}\n"))
        .ok_or_else(|| "missing munio-execution entry in seed".to_owned())?;
    fs::write(&crates_path, &truncated).map_err(|e| format!("write truncated crates: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("crate-registry-drift".to_owned())
    );
    fs::write(&crates_path, &orig_crates).map_err(|e| format!("restore crates.toml: {e}"))?;

    // Invalid crate registry field (summary containing product name) fails closed.
    let bad_summary = orig_crates.replace(
        "Canonical wire formats and domain identifiers",
        "Munio wire formats",
    );
    assert_ne!(bad_summary, orig_crates);
    fs::write(&crates_path, &bad_summary).map_err(|e| format!("write bad summary: {e}"))?;
    let bad_summary_err = run_policy_check_clean_env(seed_str)
        .err()
        .ok_or_else(|| "expected crate-registry-invalid on summary with product name".to_owned())?;
    assert!(
        bad_summary_err.starts_with("crate-registry-invalid: ")
            && bad_summary_err.contains("summary"),
        "unexpected error: {bad_summary_err}"
    );
    fs::write(&crates_path, &orig_crates).map_err(|e| format!("restore crates.toml: {e}"))?;

    // Maturity transition without matching `[Unreleased]` changelog bullet fails `--maturity-base`.
    let base_path = seed.join("base-crates.toml");
    let base_crates = orig_crates.replacen(
        "maturity = \"unassessed\"",
        "maturity = \"experimental\"",
        1,
    );
    fs::write(&base_path, &base_crates).map_err(|e| format!("write base crates: {e}"))?;
    let base_str = base_path
        .to_str()
        .ok_or_else(|| "non-utf8-base-path".to_owned())?;
    assert_eq!(
        run_docs_status_clean_env(&["--root", seed_str, "--check", "--maturity-base", base_str]),
        Err("invalid-maturity-base-path".to_owned())
    );
    assert_eq!(
        run_docs_status_clean_env(&[
            "--root",
            seed_str,
            "--check",
            "--maturity-base",
            "base-crates.toml",
        ]),
        Err("changelog-transition-missing".to_owned())
    );
    // Incidental prose mentioning the package and maturity tokens fails closed.
    let changelog_path = seed.join("CHANGELOG.md");
    let orig_changelog =
        fs::read_to_string(&changelog_path).map_err(|e| format!("read CHANGELOG: {e}"))?;
    let incidental_changelog = orig_changelog.replacen(
        "## [Unreleased]\n",
        "## [Unreleased]\n\n### Changed\n- Documented `munio-contracts` tests covering `experimental` vs `unassessed` labels.\n",
        1,
    );
    fs::write(&changelog_path, &incidental_changelog)
        .map_err(|e| format!("write incidental CHANGELOG: {e}"))?;
    assert_eq!(
        run_docs_status_clean_env(&[
            "--root",
            seed_str,
            "--check",
            "--maturity-base",
            "base-crates.toml",
        ]),
        Err("changelog-transition-missing".to_owned())
    );
    // Structured transition record satisfies `--maturity-base`.
    let noted_changelog = orig_changelog.replacen(
        "## [Unreleased]\n",
        "## [Unreleased]\n\n### Changed\n- `munio-contracts` maturity: `experimental` -> `unassessed` (reclassified before initial release)\n",
        1,
    );
    fs::write(&changelog_path, &noted_changelog)
        .map_err(|e| format!("write noted CHANGELOG: {e}"))?;
    run_docs_status_clean_env(&[
        "--root",
        seed_str,
        "--check",
        "--maturity-base",
        "base-crates.toml",
    ])?;
    fs::write(&changelog_path, &orig_changelog).map_err(|e| format!("restore CHANGELOG: {e}"))?;
    fs::remove_file(&base_path).map_err(|e| format!("remove base crates: {e}"))?;

    // Broken relative link in community docs fails closed.
    let broken_link = orig_readme.replace("CONTRIBUTING.md", "DOES_NOT_EXIST.md");
    assert_ne!(broken_link, orig_readme);
    fs::write(&readme_path, &broken_link).map_err(|e| format!("write broken link: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("doc-link-broken".to_owned())
    );
    fs::write(&readme_path, &orig_readme).map_err(|e| format!("restore README: {e}"))?;

    // Product name repeated in prose outside H1 and generated blocks fails closed.
    let leaky_prose = orig_readme.replace(
        "A Rust platform for policy-driven endpoint operations",
        "Munio is a Rust platform for policy-driven endpoint operations",
    );
    assert_ne!(leaky_prose, orig_readme);
    fs::write(&readme_path, &leaky_prose).map_err(|e| format!("write leaky prose: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("readme-name-isolation".to_owned())
    );
    fs::write(&readme_path, &orig_readme).map_err(|e| format!("restore README: {e}"))?;

    // Unlisted ADR file in `docs/decisions/` fails closed with `adr-inventory-drift`.
    let extra_adr = seed.join("docs/decisions/0099-extra.md");
    fs::write(&extra_adr, "# Extra ADR\n").map_err(|e| format!("write extra adr: {e}"))?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("adr-inventory-drift".to_owned())
    );
    fs::remove_file(&extra_adr).map_err(|e| format!("remove extra adr: {e}"))?;

    // Release heading without provenance workflow or published tag fails closed on both commands.
    let released_changelog = orig_changelog.replacen(
        "## [Unreleased]\n",
        "## [Unreleased]\n\n## [0.1.0] - 2026-12-27\n",
        1,
    );
    assert_ne!(released_changelog, orig_changelog);
    fs::write(&changelog_path, &released_changelog)
        .map_err(|e| format!("write released CHANGELOG: {e}"))?;
    assert_eq!(
        run_docs_status_clean_env(&["--root", seed_str, "--check"]),
        Err("release-evidence-missing".to_owned())
    );
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("release-evidence-missing".to_owned())
    );
    // Provenance workflow allows pre-tag release-prep `--write`/`--check` deterministically,
    // while `--check --require-release-evidence` still fails closed until the signed tag exists.
    let release_wf_path = seed.join(".github/workflows/release.yml");
    let release_wf = concat!(
        "name: Release\n",
        "on:\n",
        "  workflow_dispatch:\n",
        "permissions:\n",
        "  contents: read\n",
        "cache-mode: none\n",
        "jobs:\n",
        "  release:\n",
        "    runs-on: ubuntu-24.04\n",
        "    timeout-minutes: 20\n",
        "    permissions:\n",
        "      id-token: write\n",
        "      attestations: write\n",
        "    steps:\n",
        "      - uses: actions/attest-build-provenance@0123456789abcdef0123456789abcdef01234567\n",
    );
    fs::write(&release_wf_path, release_wf).map_err(|e| format!("write release.yml: {e}"))?;
    assert_eq!(
        run_docs_status_clean_env(&["--root", seed_str, "--check"]),
        Err("readme-generated-block-drift".to_owned())
    );
    assert_eq!(
        run_docs_status_clean_env(&["--root", seed_str, "--write", "--require-release-evidence"]),
        Err("require-release-evidence-requires-check".to_owned())
    );
    run_docs_status_clean_env(&["--root", seed_str, "--write"])?;
    run_docs_status_clean_env(&["--root", seed_str, "--check"])?;
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("release.yml: forbidden-job-permission".to_owned())
    );
    // Strict post-tag verification propagates verbatim git errors rather than masking them.
    assert_eq!(
        run_docs_status_clean_env(&["--root", seed_str, "--check", "--require-release-evidence"]),
        Err("git-repository-not-found".to_owned())
    );
    fs::write(&readme_path, &orig_readme).map_err(|e| format!("restore README: {e}"))?;
    fs::remove_file(&release_wf_path).map_err(|e| format!("remove release.yml: {e}"))?;
    fs::write(&changelog_path, &orig_changelog).map_err(|e| format!("restore CHANGELOG: {e}"))?;

    // Colliding Markdown heading anchors pass both `docs-status --check` and `policy-check`
    // for both `Item, Item-1, Item` -> `#item-2` and `Item, Item, Item-1` -> `#item-1-1`.
    let support_path = seed.join("SUPPORT.md");
    let slug_doc_a = concat!(
        "# Support\n\n",
        "## Item\n\n## Item-1\n\n## Item\n\n",
        "See [first](#item), [second](#item-1), and [third](#item-2).\n",
    );
    fs::write(&support_path, slug_doc_a).map_err(|e| format!("write SUPPORT.md (A): {e}"))?;
    run_docs_status_clean_env(&["--root", seed_str, "--check"])?;
    run_policy_check_clean_env(seed_str)?;

    let slug_doc_b = concat!(
        "# Support\n\n",
        "## Item\n\n## Item\n\n## Item-1\n\n",
        "See [first](#item), [second](#item-1), and [third](#item-1-1).\n",
    );
    fs::write(&support_path, slug_doc_b).map_err(|e| format!("write SUPPORT.md (B): {e}"))?;
    run_docs_status_clean_env(&["--root", seed_str, "--check"])?;
    run_policy_check_clean_env(seed_str)?;

    let bad_slug_doc = concat!(
        "# Support\n\n",
        "## Item\n\n## Item\n\n## Item-1\n\n",
        "See [invalid](#item-2).\n",
    );
    fs::write(&support_path, bad_slug_doc).map_err(|e| format!("write SUPPORT.md (bad): {e}"))?;
    assert_eq!(
        run_docs_status_clean_env(&["--root", seed_str, "--check"]),
        Err("doc-link-broken".to_owned())
    );
    assert_eq!(
        run_policy_check_clean_env(seed_str),
        Err("doc-link-broken".to_owned())
    );

    // Supported community-doc Markdown subset: literal UTF-8 headings, HTML comments (block &
    // inline ignored), and percent-encoded local paths/fragments pass both `docs-status --check`
    // and `policy-check`.
    let docs_dir = seed.join("docs");
    fs::create_dir_all(docs_dir.join("nested")).map_err(|e| format!("mkdir docs/nested: {e}"))?;
    let space_doc = docs_dir.join("my guide.md");
    let unicode_doc = docs_dir.join("café.md");
    let pct_doc = docs_dir.join("100%.md");
    let entity_doc = docs_dir.join("entity&note.md");
    fs::write(&space_doc, "# My Guide\n\n## Café\n")
        .map_err(|e| format!("write my guide.md: {e}"))?;
    fs::write(&unicode_doc, "# Café\n").map_err(|e| format!("write café.md: {e}"))?;
    fs::write(&pct_doc, "# Percent\n").map_err(|e| format!("write 100%.md: {e}"))?;
    fs::write(&entity_doc, "# Entity\n").map_err(|e| format!("write entity&note.md: {e}"))?;

    let supported_links_doc = concat!(
        "# Support\n\n",
        "<!--\n",
        "## Hidden Comment Heading\n",
        "[ignored](DOES_NOT_EXIST.md)\n",
        "-->\n\n",
        "## Install & Configure\n\n",
        "## Café\n\n",
        "## Café\n\n",
        "Inline <!-- [ignored](NOPE.md) --> comment.\n\n",
        "- [amp-lit](#install--configure)\n",
        "- [cafe-lit](#café)\n",
        "- [cafe-pct](#caf%C3%A9-1)\n",
        "- [space-pct](docs/my%20guide.md#caf%C3%A9)\n",
        "- [space-lit](<docs/my guide.md#café>)\n",
        "- [unicode-pct](docs/caf%C3%A9.md)\n",
        "- [unicode-lit](docs/café.md)\n",
        "- [pct-encoded](docs/100%25.md)\n",
        "- [entity-lit](docs/entity&note.md)\n",
        "- [parent-relative](docs/nested/../my%20guide.md)\n",
    );
    fs::write(&support_path, supported_links_doc)
        .map_err(|e| format!("write SUPPORT.md (supported): {e}"))?;
    run_docs_status_clean_env(&["--root", seed_str, "--check"])?;
    run_policy_check_clean_env(seed_str)?;

    // Unsupported Markdown constructs fail closed with explicit `doc-markdown-unsupported:` codes
    // across both `docs-status --check` and `policy-check`.
    for (snippet, expected_err) in [
        (
            "# Support\n\n## Install &amp; Configure\n",
            "doc-markdown-unsupported: html-char-ref",
        ),
        (
            "# Support\n\n[ref][ent]\n\n[ent]: docs/café.md\n",
            "doc-markdown-unsupported: reference-link-definition",
        ),
        (
            "# Support\n\nSetext Heading\n--------------\n",
            "doc-markdown-unsupported: setext-heading",
        ),
        (
            "# Support\n\n<a href=\"docs/café.md\">raw</a>\n",
            "doc-markdown-unsupported: raw-html",
        ),
        (
            "# Support\n\n<!-- unclosed comment\n",
            "doc-markdown-unsupported: unclosed-html-comment",
        ),
    ] {
        fs::write(&support_path, snippet)
            .map_err(|e| format!("write SUPPORT.md (unsupported): {e}"))?;
        assert_eq!(
            run_docs_status_clean_env(&["--root", seed_str, "--check"]),
            Err(expected_err.to_owned())
        );
        assert_eq!(
            run_policy_check_clean_env(seed_str),
            Err(expected_err.to_owned())
        );
    }

    // Bare unescaped `%`, malformed percent escape, and encoded traversal escape fail closed via CLI.
    fs::write(&support_path, "# Support\n\nSee [bare](docs/100%.md).\n")
        .map_err(|e| format!("write SUPPORT.md (bare pct): {e}"))?;
    assert_eq!(
        run_docs_status_clean_env(&["--root", seed_str, "--check"]),
        Err("doc-link-broken".to_owned())
    );
    fs::write(
        &support_path,
        "# Support\n\nSee [bad](docs/my%2guide.md).\n",
    )
    .map_err(|e| format!("write SUPPORT.md (bad pct): {e}"))?;
    assert_eq!(
        run_docs_status_clean_env(&["--root", seed_str, "--check"]),
        Err("doc-link-broken".to_owned())
    );
    fs::write(
        &support_path,
        "# Support\n\nSee [escape](docs/%2e%2e/%2e%2e/etc/passwd).\n",
    )
    .map_err(|e| format!("write SUPPORT.md (encoded escape): {e}"))?;
    assert_eq!(
        run_docs_status_clean_env(&["--root", seed_str, "--check"]),
        Err("doc-link-broken".to_owned())
    );

    fs::remove_file(&space_doc).map_err(|e| format!("remove my guide.md: {e}"))?;
    fs::remove_file(&unicode_doc).map_err(|e| format!("remove café.md: {e}"))?;
    fs::remove_file(&pct_doc).map_err(|e| format!("remove 100%.md: {e}"))?;
    fs::remove_file(&entity_doc).map_err(|e| format!("remove entity&note.md: {e}"))?;
    fs::remove_dir(docs_dir.join("nested")).map_err(|e| format!("rmdir docs/nested: {e}"))?;
    fs::remove_file(&support_path).map_err(|e| format!("remove SUPPORT.md: {e}"))?;

    run_policy_check_clean_env(seed_str)?;
    Ok(())
}

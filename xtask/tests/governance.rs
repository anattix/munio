//! Public-boundary governance integration tests for the Commit-1 seed.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "missing-repo-root".to_owned())
}

fn make_temp_seed(label: &str) -> Result<PathBuf, String> {
    let root = repo_root()?;
    let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!(
        "munio-xtask-test-{label}-{}-{id}",
        std::process::id()
    ));
    if tmp.exists() {
        fs::remove_dir_all(&tmp).map_err(|e| format!("cleanup-failed: {e}"))?;
    }
    copy_seed_files(&root, &tmp)?;
    Ok(tmp)
}

fn copy_seed_files(src_root: &Path, dst_root: &Path) -> Result<(), String> {
    let files = [
        "deny.toml",
        ".cargo/config.toml",
        "ci/gates.toml",
        "governance/identities.toml",
        "governance/gatekeeper.toml",
        "governance/ownership.toml",
        ".github/CODEOWNERS",
        "xtask/src/quality.rs",
        "docs/decisions/0001-topology.md",
        "docs/decisions/0002-gatekeeper.md",
        "docs/decisions/0003-compatibility.md",
        "docs/decisions/0004-rust.md",
        "docs/decisions/0005-supply-chain.md",
        "docs/decisions/0006-quality-proofs.md",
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
    let mut escaped = false;
    for ch in after_open.chars() {
        if escaped {
            match ch {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => out.push(other),
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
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
            fs::write(seed.join(".cargo/config.toml"), cfg)
                .map_err(|e| format!("write cargo config: {e}"))?;
        }
        if let Some(gates) = parse_json_string_field(case, "gates_toml") {
            fs::write(seed.join("ci/gates.toml"), gates)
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
        let result = xtask::run(["policy-check", "--root", seed_str]);
        let _ = fs::remove_dir_all(&seed);

        match (expected_exit, result) {
            (0, Ok(())) => {}
            (1, Err(err)) => {
                if let Some(reason) = expected_reason
                    && err.reason() != reason
                {
                    return Err(format!(
                        "case {id}: expected reason `{reason}`, got `{}`",
                        err.reason()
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
    xtask::run(["policy-check", "--root", root_str]).map_err(|e| e.to_string())?;
    xtask::run(["hygiene", "--root", root_str]).map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
fn evidence_check_and_ruleset_drift_cli_paths_work() -> Result<(), String> {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let other_sha = "fedcba9876543210fedcba9876543210fedcba98";
    let sig = "sig:v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let payload = format!(
        r#"{{"lane":"codex","verdict":"PASS","score":97,"commit_sha":"{sha}","issued_at_unix":1700000000,"expires_at_unix":1700001000,"signature":"{sig}"}}"#
    );

    // Default evidence-check fails closed until RFC-0002 provisions cryptographic signature verification.
    let unauthenticated = xtask::run([
        "evidence-check",
        "--expected-commit",
        sha,
        "--as-of-unix",
        "1700000500",
        "--payload",
        &payload,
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

    let root = repo_root()?;
    let branches = root.join(".github/rulesets/branches.json");
    let branches_str = branches
        .to_str()
        .ok_or_else(|| "non-utf8-branches-path".to_owned())?;
    xtask::run([
        "ruleset-drift",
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
    let out_dir = std::env::temp_dir().join(format!("munio-bad-fixtures-{}", std::process::id()));
    fs::create_dir_all(&out_dir).map_err(|e| format!("mkdir out_dir: {e}"))?;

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
    for (fixture, flags) in rustc_cases {
        let path = root.join("xtask/tests/fixtures").join(fixture);
        let output = Command::new("rustc")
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
#[test]
fn ci_full_tier_invokes_all_gates_and_fails_closed_on_subcommand_error() -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let root = repo_root()?;
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("munio-xtask-ci-{}-{uniq}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;

    let log_path = dir.join("cargo-invocations.log");
    let descendant_pid_path = dir.join("descendant.pid");
    let fake_cargo = dir.join("fake-cargo.sh");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ -n \"$SLEEP_ON_SUBCOMMAND\" ] && [ \"$1\" = \"$SLEEP_ON_SUBCOMMAND\" ]; then\n  sleep 30 &\n  printf '%s' \"$!\" > '{}'\n  wait\nfi\nif [ -n \"$FAIL_WITH_DESCENDANT_ON_SUBCOMMAND\" ] && [ \"$1\" = \"$FAIL_WITH_DESCENDANT_ON_SUBCOMMAND\" ]; then\n  sleep 30 &\n  printf '%s' \"$!\" > '{}'\n  exit 42\nfi\nif [ -n \"$FAIL_ON_SUBCOMMAND\" ] && [ \"$1\" = \"$FAIL_ON_SUBCOMMAND\" ]; then\n  exit 42\nfi\nif [ \"$1\" = \"llvm-cov\" ] && [ -n \"$FAKE_LLVM_COV_JSON\" ]; then\n  cat \"$FAKE_LLVM_COV_JSON\"\nfi\nexit 0\n",
        log_path.display(),
        descendant_pid_path.display(),
        descendant_pid_path.display()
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

    let all_core = [
        "xtask/src/policy.rs",
        "xtask/src/hygiene.rs",
        "xtask/src/evidence.rs",
        "crates/munio-contracts/src/ids.rs",
        "crates/munio-contracts/src/mcj1.rs",
        "crates/munio-contracts/src/plan.rs",
        "crates/munio-contracts/src/digest.rs",
        "crates/munio-crypto/src/digest.rs",
        "crates/munio-crypto/src/sha256.rs",
        "crates/munio-crypto/src/sha512.rs",
        "crates/munio-crypto/src/sha3.rs",
        "crates/munio-kernel/src/planner.rs",
        "crates/munio-kernel/src/quorum.rs",
        "crates/munio-kernel/src/trust.rs",
    ];
    let make_cov_json = |trust_covered: u64, cli_covered: u64| -> String {
        let mut items = Vec::new();
        for path in all_core {
            let (count, covered) = if path.ends_with("trust.rs") {
                (100u64, trust_covered)
            } else {
                (200u64, 200u64)
            };
            items.push(format!(
                r#"{{"filename":"{}/{path}","summary":{{"lines":{{"count":{count},"covered":{covered},"percent":0.0}}}}}}"#,
                root.display()
            ));
        }
        items.push(format!(
            r#"{{"filename":"{}/crates/munio-cli/src/lib.rs","summary":{{"lines":{{"count":100,"covered":{cli_covered},"percent":0.0}}}}}}"#,
            root.display()
        ));
        format!(r#"{{"data":[{{"files":[{}]}}]}}"#, items.join(","))
    };

    let passing_cov_path = dir.join("cov-pass.json");
    fs::write(&passing_cov_path, make_cov_json(96, 91))
        .map_err(|e| format!("write cov-pass: {e}"))?;
    let bad_core_cov_path = dir.join("cov-bad-core.json");
    fs::write(&bad_core_cov_path, make_cov_json(94, 100))
        .map_err(|e| format!("write cov-bad-core: {e}"))?;
    let bad_cli_cov_path = dir.join("cov-bad-cli.json");
    fs::write(&bad_cli_cov_path, make_cov_json(100, 89))
        .map_err(|e| format!("write cov-bad-cli: {e}"))?;

    let xtask_bin = env!("CARGO_BIN_EXE_xtask");
    let root_str = root
        .to_str()
        .ok_or_else(|| "non-utf8-repo-root".to_owned())?;

    // Full tier succeeds on Linux when every required tool and per-file coverage floor succeeds,
    // and fails closed on non-Linux hosts where the configured Kani memory ceiling cannot be enforced.
    let ok_out = Command::new(xtask_bin)
        .args(["ci", "--tier", "full", "--root", root_str])
        .env("CARGO", &fake_cargo)
        .env("FAKE_LLVM_COV_JSON", &passing_cov_path)
        .output()
        .map_err(|e| format!("spawn xtask ci full: {e}"))?;
    #[cfg(not(target_os = "linux"))]
    {
        if ok_out.status.success() {
            let _ = fs::remove_dir_all(&dir);
            return Err(
                "xtask ci full unexpectedly succeeded on non-Linux with Kani memory limit set"
                    .to_owned(),
            );
        }
        let stderr = String::from_utf8_lossy(&ok_out.stderr);
        if !stderr.contains("blocked:") || !stderr.contains("requires Linux") {
            let _ = fs::remove_dir_all(&dir);
            return Err(format!(
                "non-Linux xtask ci full did not fail closed with blocked memory-limit error: {stderr}"
            ));
        }
        let _ = fs::remove_dir_all(&dir);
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
        let logged = fs::read_to_string(&log_path).map_err(|e| format!("read log: {e}"))?;
        for expected in [
            "fmt --all -- --check",
            "clippy --workspace --all-targets --locked -- -D warnings",
            "nextest run --workspace --locked --profile ci",
            "test --workspace --doc --locked",
            "deny --locked --offline --all-features check",
            "vet --locked",
            "llvm-cov --workspace --locked --json --summary-only",
            "mutants --no-times --timeout 60 -o ",
            "kani -p munio-contracts --exact --harness digest::kani_proofs::digest_byte_hex_roundtrip --solver cadical",
            "kani -p munio-contracts --exact --harness digest::kani_proofs::digest_nibble_rejects_uppercase_and_non_hex --solver cadical",
            "kani -p munio-contracts --exact --harness ids::kani_proofs::principal_id_parse_admits_only_canonical_ascii --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_depth_bound_enforced --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_parse_enforces_depth_limit_one --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_parse_enforces_depth_limit_two --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_parse_hex4_accepts_only_valid_hex --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_parse_int_short_ascii_never_panics_and_roundtrips --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_parse_string_short_ascii_never_panics --solver cadical",
            "kani -p munio-contracts --exact --harness mcj1::kani_proofs::mcj1_safe_integer_bounds_and_roundtrip --solver cadical",
            "kani -p munio-kernel --exact --harness quorum::kani_proofs::quorum_rejects_zero_threshold_and_bounds_distinct_count --solver cadical",
            "kani -p munio-kernel --exact --harness trust::kani_proofs::trust_floor_is_strictly_monotonic_never_freezes_and_binds_anchor_digest --solver cadical",
        ] {
            if !logged.contains(expected) {
                return Err(format!(
                    "missing expected gate `{expected}` in log:\n{logged}"
                ));
            }
        }
        let mutants_line = logged
            .lines()
            .find(|line| line.starts_with("mutants --no-times --timeout 60"))
            .ok_or_else(|| format!("missing mutants invocation in log:\n{logged}"))?;
        for required_target in all_core {
            let selector = format!("-f {required_target}");
            if !mutants_line.contains(&selector) {
                return Err(format!(
                    "mutants invocation missing required selector `{selector}`:\n{mutants_line}"
                ));
            }
        }

        // Negative coverage fixtures: aggregate > 95% with one core file at 94%, and CLI at 89%.
        for (label, cov_path, expected_file) in [
            ("core-below-95", &bad_core_cov_path, "trust.rs"),
            ("cli-below-90", &bad_cli_cov_path, "munio-cli/src/lib.rs"),
        ] {
            let out = Command::new(xtask_bin)
                .args(["ci", "--tier", "full", "--root", root_str])
                .env("CARGO", &fake_cargo)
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

        // Fail-closed propagation: failure in deny, vet, llvm-cov, mutants, or kani must fail xtask.
        for failing_subcmd in ["deny", "vet", "llvm-cov", "mutants", "kani"] {
            let fail_out = Command::new(xtask_bin)
                .args(["ci", "--tier", "full", "--root", root_str])
                .env("CARGO", &fake_cargo)
                .env("FAKE_LLVM_COV_JSON", &passing_cov_path)
                .env("FAIL_ON_SUBCOMMAND", failing_subcmd)
                .output()
                .map_err(|e| format!("spawn xtask ci full ({failing_subcmd}): {e}"))?;
            if fail_out.status.success() {
                return Err(format!(
                    "xtask ci full did not fail closed when `{failing_subcmd}` returned non-zero"
                ));
            }
        }

        // Stalled Kani child must be killed promptly and reported as blocked.
        let started = std::time::Instant::now();
        let timeout_out = Command::new(xtask_bin)
            .args(["ci", "--tier", "full", "--root", root_str])
            .env("CARGO", &fake_cargo)
            .env("FAKE_LLVM_COV_JSON", &passing_cov_path)
            .env("SLEEP_ON_SUBCOMMAND", "kani")
            .env("MUNIO_XTASK_KANI_TIMEOUT_SECS", "1")
            .output()
            .map_err(|e| format!("spawn xtask ci full (kani-timeout): {e}"))?;
        let elapsed = started.elapsed();
        if timeout_out.status.success() {
            return Err("xtask ci full unexpectedly passed when kani timed out".to_owned());
        }
        let timeout_stderr = String::from_utf8_lossy(&timeout_out.stderr);
        if !timeout_stderr.contains("blocked:") || !timeout_stderr.contains("exceeded timeout") {
            return Err(format!(
                "kani timeout stderr did not report blocked timeout: {timeout_stderr}"
            ));
        }
        if elapsed >= std::time::Duration::from_secs(6) {
            return Err(format!(
                "kani timeout did not terminate stalled child promptly: {elapsed:?}"
            ));
        }
        let descendant_pid = fs::read_to_string(&descendant_pid_path)
            .map_err(|e| format!("read descendant pid: {e}"))?;
        let descendant_pid = descendant_pid.trim();
        if descendant_pid.is_empty() {
            return Err("timeout fixture did not record a descendant pid".to_owned());
        }
        // Sanity check: the current test process must be detected as alive.
        if !is_process_alive(&std::process::id().to_string())? {
            return Err("is_process_alive failed to detect current live process".to_owned());
        }
        // Give the kernel a brief moment to terminate the process-group descendant, then verify dead.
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
        let _ = fs::remove_file(&descendant_pid_path);
        let nonzero_out = Command::new(xtask_bin)
            .args(["ci", "--tier", "full", "--root", root_str])
            .env("CARGO", &fake_cargo)
            .env("FAKE_LLVM_COV_JSON", &passing_cov_path)
            .env("FAIL_WITH_DESCENDANT_ON_SUBCOMMAND", "kani")
            .output()
            .map_err(|e| format!("spawn xtask ci full (kani-nonzero-descendant): {e}"))?;
        if nonzero_out.status.success() {
            return Err("xtask ci full unexpectedly passed when kani exited 42".to_owned());
        }
        let nonzero_descendant = fs::read_to_string(&descendant_pid_path)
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

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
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

    // Discover every #[kani::proof] function under crates/*/src/*.rs.
    let mut discovered = BTreeSet::new();
    let crates_dir = root.join("crates");
    for entry in fs::read_dir(&crates_dir).map_err(|e| format!("read crates/: {e}"))? {
        let crate_dir = entry.map_err(|e| format!("crates entry: {e}"))?.path();
        if !crate_dir.is_dir() {
            continue;
        }
        let Some(crate_dir_name) = crate_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let crate_ident = crate_dir_name.replace('-', "_");
        let src_dir = crate_dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        for src_entry in fs::read_dir(&src_dir).map_err(|e| format!("read src/: {e}"))? {
            let file_path = src_entry.map_err(|e| format!("src entry: {e}"))?.path();
            if file_path.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            let Some(mod_name) = file_path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let content =
                fs::read_to_string(&file_path).map_err(|e| format!("read {file_path:?}: {e}"))?;
            let lines: Vec<&str> = content.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if line.trim() == "#[kani::proof]" {
                    // Find the next `fn <name>(` line (skipping additional #[kani::...] attributes).
                    let fn_name = lines[idx + 1..]
                        .iter()
                        .map(|l| l.trim())
                        .find(|l| l.starts_with("fn "))
                        .and_then(|l| l.strip_prefix("fn "))
                        .and_then(|l| l.split('(').next())
                        .map(str::trim)
                        .ok_or_else(|| {
                            format!(
                                "could not locate fn after #[kani::proof] in {}",
                                file_path.display()
                            )
                        })?;
                    discovered.insert(format!("{crate_ident}::{mod_name}::kani_proofs::{fn_name}"));
                }
            }
        }
    }

    if declared != discovered {
        return Err(format!(
            "ci/gates.toml [gates.kani_proofs].harnesses mismatch:\n  declared:   {declared:?}\n  discovered: {discovered:?}"
        ));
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

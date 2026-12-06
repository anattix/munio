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
        "deny.toml",
        ".cargo/config.toml",
        "ci/gates.toml",
        "governance/identities.toml",
        "governance/exceptions.toml",
        "governance/gatekeeper.toml",
        "governance/ownership.toml",
        ".github/CODEOWNERS",
        ".github/rulesets/branches.json",
        ".github/workflows/ci.yml",
        ".github/workflows/pr-metadata.yml",
        "xtask/src/quality.rs",
        "xtask/src/main.rs",
        "xtask/src/lib.rs",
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
            fs::write(seed.join(".cargo/config.toml"), cfg)
                .map_err(|e| format!("write cargo config: {e}"))?;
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
    let dir = create_private_temp_dir("munio-xtask-ci")?;
    let _dir_guard = TempDirGuard(dir.clone());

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
        "xtask/src/cli.rs",
        "xtask/src/policy.rs",
        "xtask/src/hygiene.rs",
        "xtask/src/evidence.rs",
        "xtask/src/mutants.rs",
        "xtask/src/supervisor.rs",
        "crates/munio-contracts/src/digest.rs",
        "crates/munio-contracts/src/envelope_frame.rs",
        "crates/munio-contracts/src/ids.rs",
        "crates/munio-contracts/src/mcj1.rs",
        "crates/munio-contracts/src/mnb1_header.rs",
        "crates/munio-contracts/src/plan.rs",
        "crates/munio-contracts/src/protection.rs",
        "crates/munio-crypto/src/digest.rs",
        "crates/munio-crypto/src/sha256.rs",
        "crates/munio-crypto/src/sha512.rs",
        "crates/munio-crypto/src/sha3.rs",
        "crates/munio-kernel/src/authz_gate.rs",
        "crates/munio-kernel/src/planner.rs",
        "crates/munio-kernel/src/protection.rs",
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

        // Build a lightweight valid repository fixture for the negative, fail-closed, and
        // timeout sub-invocations so the test does not re-scan the entire real repository
        // 9 extra times in debug mode (keeping `ok_out` above pinned to the real root).
        let fixture_root = dir.join("ci-fixture");
        for rel in [
            "deny.toml",
            ".cargo/config.toml",
            "ci/gates.toml",
            "ci/hygiene-rules.toml",
            "governance/identities.toml",
            "governance/gatekeeper.toml",
            "governance/exceptions.toml",
            "governance/ownership.toml",
            ".github/CODEOWNERS",
            ".github/rulesets/branches.json",
            ".github/workflows/ci.yml",
            ".github/workflows/pr-metadata.yml",
            "xtask/src/quality.rs",
            "xtask/src/main.rs",
            "xtask/src/lib.rs",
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
        for adr in [
            "docs/decisions/0001-topology.md",
            "docs/decisions/0002-gatekeeper.md",
            "docs/decisions/0003-compatibility.md",
            "docs/decisions/0004-rust.md",
            "docs/decisions/0005-supply-chain.md",
            "docs/decisions/0006-quality-proofs.md",
        ] {
            let dst = fixture_root.join(adr);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create fixture dir for {adr}: {e}"))?;
            }
            fs::write(&dst, "# ADR\n").map_err(|e| format!("write {adr} for fixture: {e}"))?;
        }
        for target in all_core
            .iter()
            .copied()
            .chain(std::iter::once("crates/munio-cli/src/lib.rs"))
        {
            let dst = fixture_root.join(target);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create fixture dir for {target}: {e}"))?;
            }
            if !dst.exists() {
                fs::write(&dst, "// fixture\n")
                    .map_err(|e| format!("write {target} for fixture: {e}"))?;
            }
        }
        let fixture_root_str = fixture_root
            .to_str()
            .ok_or_else(|| "non-utf8-fixture-root".to_owned())?;

        // Negative coverage fixtures: aggregate > 95% with one core file at 94%, and CLI at 89%.
        for (label, cov_path, expected_file) in [
            ("core-below-95", &bad_core_cov_path, "trust.rs"),
            ("cli-below-90", &bad_cli_cov_path, "munio-cli/src/lib.rs"),
        ] {
            let out = Command::new(xtask_bin)
                .args(["ci", "--tier", "full", "--root", fixture_root_str])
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
                .args(["ci", "--tier", "full", "--root", fixture_root_str])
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
            .args(["ci", "--tier", "full", "--root", fixture_root_str])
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
        if elapsed >= std::time::Duration::from_secs(12) {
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
            .args(["ci", "--tier", "full", "--root", fixture_root_str])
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

    // Fast-feedback public-baseline GitHub Actions workflows must carry zero secrets
    // and invoke `cargo xtask hygiene` directly against `ci/hygiene-rules.toml`.
    // Authoritative tamper-resistant enforcement is performed out-of-band by `munio/gatekeeper`.
    let root = repo_root()?;
    let ci_yml = fs::read_to_string(root.join(".github/workflows/ci.yml"))
        .map_err(|e| format!("read ci.yml: {e}"))?;
    assert!(
        ci_yml.contains("cargo xtask hygiene --rules-file ci/hygiene-rules.toml")
            && ci_yml.contains("--check-git-range")
            && !ci_yml.contains("secrets."),
        "ci.yml must run fast-feedback public-baseline hygiene with zero secrets"
    );
    assert!(
        !ci_yml.contains("--check-text"),
        "ci.yml must not duplicate PR title/body metadata checks handled by pr-metadata.yml"
    );
    let meta_yml = fs::read_to_string(root.join(".github/workflows/pr-metadata.yml"))
        .map_err(|e| format!("read pr-metadata.yml: {e}"))?;
    assert!(
        meta_yml
            .contains("cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin")
            && meta_yml.contains("PR_TITLE")
            && meta_yml.contains("PR_BODY")
            && !meta_yml.contains("secrets."),
        "pr-metadata.yml must pipe PR metadata into fast-feedback public-baseline hygiene with zero secrets"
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
        "{pinned_raw}\nterm_sha256 = {}\nlettered_prefix_sha256 = {}\nnumbered_prefix_sha256 = {}:1\nforbidden_domain = corp.example.invalid\nratio_denominator = 50\n",
        munio_crypto::digest::sha256(b"cobalt").to_hex(),
        munio_crypto::digest::sha256(b"channel").to_hex(),
        munio_crypto::digest::sha256(b"epoch").to_hex(),
    );
    fs::write(&rules_path, synthetic_extra).map_err(|e| e.to_string())?;
    let rules_str = rules_path
        .to_str()
        .ok_or_else(|| "non-utf8-regression-rules-path".to_owned())?;

    for (id, text, expected_exit, expected_reason) in &cases {
        let res = xtask::run(["hygiene", "--rules-file", rules_str, "--check-text", text]);
        if *expected_exit == 0 {
            assert_eq!(res, Ok(()), "expected benign fixture `{id}` to pass");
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

    // Without a `.git` repository, activated enforcement fails closed instead of silently skipping
    // Git commit identity collection.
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
        Err(err) => assert_eq!(err.reason(), "commit-identity-unavailable"),
        Ok(()) => return Err("expected commit-identity-unavailable without .git".to_owned()),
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
        match xtask::run(["policy-check", "--root", tmp_str]) {
            Err(err) => assert_eq!(
                err.reason(),
                expected_reason,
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
    match xtask::run(["policy-check", "--root", tmp_str]) {
        Err(err) => assert_eq!(err.reason(), "missing-required-ci-admission-status-check"),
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
        match xtask::run(["policy-check", "--root", tmp_str]) {
            Err(err) => assert_eq!(err.reason(), expected_reason),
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
                && full_json.contains(r#""0/12""#)
                && full_json.contains(r#""11/12""#),
            "unexpected full plan JSON: {full_json}"
        );
    }

    // Build an isolated repository fixture with declared targets and hermetic fake git/cargo
    // executables created directly with mode 0o755 (zero git init, zero chmod).
    let tmp = create_private_temp_dir("munio-xtask-mutants-plan")?;
    let _guard = TempDirGuard(tmp.clone());
    let repo_dir = tmp.join("repo");
    let bin_dir = tmp.join("bin");
    fs::create_dir_all(repo_dir.join("ci")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo_dir.join("xtask/src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo_dir.join("crates/sample/src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
    fs::write(
        repo_dir.join("ci/gates.toml"),
        "schema_version = 1\n\n[coverage.xtask_decisions]\npaths = [\"xtask/src/cli.rs\"]\nminimum_line_percent_per_file = 95\nmaximum_surviving_viable_non_equivalent_mutants_per_file = 0\n\n[coverage.core_decisions]\npaths = [\"crates/sample/src/a.rs\", \"crates/sample/src/b.rs\"]\nminimum_line_percent_per_file = 95\nmaximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
    )
    .map_err(|e| e.to_string())?;
    for rel in [
        "xtask/src/cli.rs",
        "crates/sample/src/a.rs",
        "crates/sample/src/b.rs",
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
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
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

    // 0. Hermetic full plan (no --diff-base) emits deterministic digest-bound 12-shard JSON.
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
            && hermetic_full_json.contains(r#""0/12""#)
            && hermetic_full_json.contains(r#""11/12""#),
        "unexpected hermetic full plan JSON: {hermetic_full_json}"
    );

    // 1. Clean PR touching one declared core target + inert file -> Scoped plan; worker runs
    //    full-file `-f crates/sample/src/a.rs` with zero `--in-diff`.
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
            && scoped_json.contains(r#""targets":["crates/sample/src/a.rs"]"#)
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
        logged.contains("mutants --no-times --timeout 60")
            && logged.contains("--shard 0/2 --sharding round-robin")
            && logged.contains("-f crates/sample/src/a.rs")
            && !logged.contains("crates/sample/src/b.rs")
            && !logged.contains("xtask/src/cli.rs")
            && !logged.contains("--in-diff"),
        "scoped worker must mutate full changed target file without --in-diff: {logged}"
    );

    // 2. Worker failure-injection tests (tampered plan, wrong digest, drifted HEAD, dirty tree,
    //    unscheduled shard): all must fail closed without invoking cargo mutants.
    let _ = fs::remove_file(&cargo_log);
    let tampered_file = tmp.join("tampered-plan.json");
    fs::write(
        &tampered_file,
        scoped_json.replacen("crates/sample/src/a.rs", "crates/sample/src/b.rs", 1),
    )
    .map_err(|e| e.to_string())?;
    let tampered_str = tampered_file
        .to_str()
        .ok_or_else(|| "non-utf8-tampered-file".to_owned())?;
    let wrong_digest = "0".repeat(64);
    for (label, pf, dig, shard, head, status, expected_err) in [
        (
            "tampered-json",
            tampered_str,
            scoped_digest.as_str(),
            "0/2",
            head_oid,
            "",
            "mutation-plan-digest-mismatch",
        ),
        (
            "wrong-digest",
            plan_file_str,
            wrong_digest.as_str(),
            "0/2",
            head_oid,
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
            "mutation-plan-head-mismatch",
        ),
        (
            "dirty-worker",
            plan_file_str,
            scoped_digest.as_str(),
            "0/2",
            head_oid,
            " M crates/sample/src/a.rs",
            "dirty-working-tree",
        ),
        (
            "unscheduled-shard",
            plan_file_str,
            scoped_digest.as_str(),
            "0/6",
            head_oid,
            "",
            "unscheduled-mutation-shard",
        ),
    ] {
        let out = Command::new(xtask_bin)
            .args([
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
            .env("FAKE_GIT_HEAD", head)
            .env("FAKE_GIT_STATUS", status)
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
        .env("FAKE_GIT_HEAD", head_oid)
        .output()
        .map_err(|e| format!("spawn skip worker: {e}"))?;
    assert!(!skip_worker.status.success());
    assert!(String::from_utf8_lossy(&skip_worker.stderr).contains("skip-plan-cannot-run-worker"));

    // 4. Non-inert file change, dirty tree, and Git diff failure all fail closed to Full mode.
    for (label, status, fail_cmd, diff_lines, expected_reason) in [
        (
            "non-inert-hygiene-rules",
            "",
            "",
            "ci/hygiene-rules.toml",
            "non-inert-path-changed",
        ),
        (
            "dirty-tree-plan",
            " M crates/sample/src/a.rs",
            "",
            "crates/sample/src/a.rs",
            "dirty-working-tree",
        ),
        (
            "diff-failure-plan",
            "",
            "diff",
            "crates/sample/src/a.rs",
            "diff-computation-failed",
        ),
    ] {
        let out = Command::new(xtask_bin)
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
            .env("FAKE_GIT_STATUS", status)
            .env("FAKE_GIT_FAIL", fail_cmd)
            .env("FAKE_GIT_DIFF_LINES", diff_lines)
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

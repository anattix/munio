//! Integration tests for `munio-cli`.

use std::io::Cursor;

use munio_authz::{AuthzInput, canonical_entities_json, canonical_policies_json};
use munio_cli::{
    CliIo, GatedCommandModule, MAX_AUTHZ_INPUT_BYTES, MAX_PLAN_INPUT_BYTES, run_with_args,
};
use munio_contracts::digest::{
    AUTHZ_INPUT_DIGEST_PROFILE, CAS_OBJECT_DIGEST_PROFILE, DOMAIN_CAS_OBJECT_SHA256,
    DOMAIN_PLAN_CANONICAL_SHA512, PLAN_CANONICAL_DIGEST_PROFILE,
};
use munio_contracts::ids::MunioExitCode;
use munio_contracts::mcj1::{JsonValue, Mcj1Error, parse};
use munio_crypto::digest::{
    digest_cas_object, digest_plan_canonical, sha256, sha512, try_digest_authz_entities_snapshot,
    try_digest_authz_policy_snapshot, try_digest_authz_schema_snapshot,
};

struct DummyModule;

impl GatedCommandModule for DummyModule {
    fn name(&self) -> &'static str {
        "dummy"
    }

    fn summary(&self) -> &'static str {
        "Dummy gated command module"
    }

    fn execute(&self, args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
        let _ = writeln!(io.stdout, "dummy:{}", args.join(","));
        MunioExitCode::Ok
    }
}

fn invoke(
    args: &[&str],
    stdin_bytes: &[u8],
    modules: &[&dyn GatedCommandModule],
) -> (MunioExitCode, String, String) {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let mut stdin = Cursor::new(stdin_bytes);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut io = CliIo {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let code = run_with_args(&owned, modules, &mut io);
    (
        code,
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

#[test]
fn version_text_and_json_succeed() -> Result<(), Mcj1Error> {
    let (code, out, err) = invoke(&["version"], b"", &[]);
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.starts_with("munio "));
    assert!(err.is_empty());

    let (code, out, err) = invoke(&["version", "--output", "json"], b"", &[]);
    assert_eq!(code, MunioExitCode::Ok);
    assert!(err.is_empty());
    let JsonValue::Object(map) = parse(out.trim())? else {
        assert_eq!(out.trim(), "expected JSON object");
        return Ok(());
    };
    assert_eq!(
        map.get("name"),
        Some(&JsonValue::String("munio".to_owned()))
    );
    assert_eq!(map.get("plan_schema_version"), Some(&JsonValue::Int(1)));
    Ok(())
}

#[test]
fn plan_inspect_and_validate_round_trip_with_domain_separated_digests() -> Result<(), Mcj1Error> {
    let plan = br#"{
        "schema_version": 1,
        "tenant_id": "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
        "plan_id": "plan-cli-001",
        "x_extra": {"preserved": true},
        "actions": [
            {"action_id": "b", "target": "pkg:z", "kind": "verify", "priority": 20},
            {"action_id": "a", "target": "pkg:a", "kind": "converge", "priority": 10}
        ]
    }"#;

    let (code, out, err) = invoke(&["self", "plan", "inspect", "-"], plan, &[]);
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    let JsonValue::Object(map) = parse(out.trim())? else {
        assert_eq!(out.trim(), "expected JSON object");
        return Ok(());
    };
    assert_eq!(map.get("action_count"), Some(&JsonValue::Int(2)));
    let canonical_json = match map.get("canonical_json") {
        Some(JsonValue::String(s)) => s.clone(),
        other => {
            assert!(other.is_some());
            String::new()
        }
    };
    let expected_sha512 = digest_plan_canonical(canonical_json.as_bytes()).to_hex();
    let expected_cas_sha256 = digest_cas_object(canonical_json.as_bytes()).to_hex();
    assert_eq!(
        map.get("digest_profile"),
        Some(&JsonValue::String(PLAN_CANONICAL_DIGEST_PROFILE.to_owned()))
    );
    assert_eq!(
        map.get("plan_canonical_sha512"),
        Some(&JsonValue::String(expected_sha512.clone()))
    );
    assert_eq!(
        map.get("cas_digest_profile"),
        Some(&JsonValue::String(CAS_OBJECT_DIGEST_PROFILE.to_owned()))
    );
    assert_eq!(
        map.get("cas_object_sha256"),
        Some(&JsonValue::String(expected_cas_sha256.clone()))
    );

    // Independent verifier reconstructing domain-separated inputs directly from emitted profile labels.
    let mut plan_preimage = Vec::new();
    plan_preimage.extend_from_slice(PLAN_CANONICAL_DIGEST_PROFILE.as_bytes());
    plan_preimage.push(0);
    assert_eq!(plan_preimage.as_slice(), DOMAIN_PLAN_CANONICAL_SHA512);
    plan_preimage.extend_from_slice(canonical_json.as_bytes());
    assert_eq!(sha512(&plan_preimage).to_hex(), expected_sha512);

    let mut cas_preimage = Vec::new();
    cas_preimage.extend_from_slice(CAS_OBJECT_DIGEST_PROFILE.as_bytes());
    cas_preimage.push(0);
    assert_eq!(cas_preimage.as_slice(), DOMAIN_CAS_OBJECT_SHA256);
    cas_preimage.extend_from_slice(canonical_json.as_bytes());
    assert_eq!(sha256(&cas_preimage).to_hex(), expected_cas_sha256);

    // Flag after path
    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "-",
            "--expected-sha512",
            &expected_sha512,
        ],
        plan,
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains(r#""status":"valid""#));
    assert!(out.contains(&expected_sha512));

    // Flag before path
    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--expected-sha512",
            &expected_sha512,
            "-",
        ],
        plan,
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains(r#""status":"valid""#));

    // End-of-options (`--`) marker allows dash-prefixed paths for both inspect and validate.
    let (code, out, err) = invoke(&["self", "plan", "inspect", "--", "-"], plan, &[]);
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains(&expected_sha512));

    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--expected-sha512",
            &expected_sha512,
            "--",
            "-",
        ],
        plan,
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains(&format!(
        r#""digest_profile":"{PLAN_CANONICAL_DIGEST_PROFILE}""#
    )));

    let (code, _out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--",
            "-nonexistent-dash-plan.json",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::NotFound, "stderr: {err}");

    let (code, _out, err) = invoke(
        &[
            "self",
            "plan",
            "inspect",
            "--",
            "-nonexistent-dash-plan.json",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::NotFound, "stderr: {err}");

    // Wrong digest returns ValidationError
    let wrong = "0".repeat(128);
    let (code, _out, err) = invoke(
        &["self", "plan", "validate", "-", "--expected-sha512", &wrong],
        plan,
        &[],
    );
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(err.contains("digest mismatch"));

    // Duplicate --expected-sha512 returns UsageError
    let (code, _out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "-",
            "--expected-sha512",
            &expected_sha512,
            "--expected-sha512",
            &expected_sha512,
        ],
        plan,
        &[],
    );
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("duplicate"));

    // Malformed --expected-sha512 returns UsageError (exit 2)
    let (code, _out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "-",
            "--expected-sha512",
            "not-hex",
        ],
        plan,
        &[],
    );
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("invalid --expected-sha512"));
    Ok(())
}

#[test]
fn bounded_input_and_non_regular_files_are_enforced() {
    let oversized_len = usize::try_from(MAX_PLAN_INPUT_BYTES + 1).unwrap_or(16 * 1024 * 1024 + 1);
    let oversized = vec![b' '; oversized_len];
    let (code, _out, err) = invoke(&["self", "plan", "inspect", "-"], &oversized, &[]);
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(err.contains("exceeds maximum size"));

    // Directory path is not a regular file -> ValidationError
    let (code, _out, err) = invoke(&["self", "plan", "inspect", "."], b"", &[]);
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(err.contains("regular file"));
}

#[test]
fn missing_file_invalid_plan_and_control_escaping_return_structured_exit_codes() {
    let (code, _out, err) = invoke(
        &[
            "self",
            "plan",
            "inspect",
            "/nonexistent/munio-missing-plan.json",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::NotFound);
    assert!(err.contains("not found"));

    let (code, _out, err) = invoke(&["self", "plan", "validate", "-"], b"{}", &[]);
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(err.contains("schema_version"));

    let (code, _out, err) = invoke(&["bad\x1b[31mcmd"], b"", &[]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(!err.contains('\x1b'));
}

#[test]
fn gated_command_module_dispatch_and_usage_errors_work() {
    let dummy = DummyModule;
    let modules: [&dyn GatedCommandModule; 1] = [&dummy];

    let (code, out, _err) = invoke(&["dummy", "one", "two"], b"", &modules);
    assert_eq!(code, MunioExitCode::Ok);
    assert_eq!(out.trim(), "dummy:one,two");

    let (code, out, _err) = invoke(&["--help"], b"", &modules);
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("Dummy gated command module"));

    let (code, _out, _err) = invoke(&[], b"", &modules);
    assert_eq!(code, MunioExitCode::UsageError);
}

struct NamedModule(&'static str);

impl GatedCommandModule for NamedModule {
    fn name(&self) -> &'static str {
        self.0
    }

    fn summary(&self) -> &'static str {
        "Test module"
    }

    fn execute(&self, _args: &[String], _io: &mut CliIo<'_>) -> MunioExitCode {
        MunioExitCode::Ok
    }
}

#[test]
fn module_registry_rejects_builtin_collisions_duplicates_and_invalid_names() {
    let builtin_conflict = NamedModule("version");
    let (code, _out, err) = invoke(&["version"], b"", &[&builtin_conflict]);
    assert_eq!(code, MunioExitCode::GeneralError);
    assert!(err.contains("collides with a built-in"));

    let dup_a = NamedModule("alpha");
    let dup_b = NamedModule("alpha");
    let (code, _out, err) = invoke(&["alpha"], b"", &[&dup_a, &dup_b]);
    assert_eq!(code, MunioExitCode::GeneralError);
    assert!(err.contains("duplicate gated module"));

    let bad_name = NamedModule("Bad Name");
    let (code, _out, err) = invoke(&["version"], b"", &[&bad_name]);
    assert_eq!(code, MunioExitCode::GeneralError);
    assert!(err.contains("invalid gated module"));
}

#[test]
fn regular_file_oversize_file_and_equals_flag_forms_behave_deterministically()
-> Result<(), Box<dyn std::error::Error>> {
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("munio-cli-test-{}-{uniq}", std::process::id()));
    std::fs::create_dir_all(&dir)?;

    let plan_path = dir.join("plan.json");
    let plan = br#"{
        "schema_version": 1,
        "tenant_id": "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
        "plan_id": "plan-file-001",
        "actions": [
            {"action_id": "a", "target": "pkg:a", "kind": "observe", "priority": 1}
        ]
    }"#;
    std::fs::write(&plan_path, plan)?;
    let path_str = plan_path.to_string_lossy().into_owned();

    let (code, out, err) = invoke(&["self", "plan", "inspect", &path_str], b"", &[]);
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    let JsonValue::Object(map) = parse(out.trim())? else {
        return Err("expected JSON object".into());
    };
    let Some(JsonValue::String(expected_sha512)) = map.get("plan_canonical_sha512") else {
        return Err("missing plan_canonical_sha512".into());
    };

    // Validate regular file with `--expected-sha512=<hex>` equals form.
    let eq_flag = format!("--expected-sha512={expected_sha512}");
    let (code, out, err) = invoke(&["self", "plan", "validate", &path_str, &eq_flag], b"", &[]);
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains(r#""status":"valid""#));

    // Duplicate via equals form.
    let (code, _out, err) = invoke(
        &["self", "plan", "validate", &path_str, &eq_flag, &eq_flag],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("duplicate"));

    // Oversize regular file (> 16 MiB) rejected before reading into memory.
    let big_path = dir.join("oversize.json");
    {
        let big_file = std::fs::File::create(&big_path)?;
        big_file.set_len(MAX_PLAN_INPUT_BYTES + 1)?;
    }
    let big_str = big_path.to_string_lossy().into_owned();
    let (code, _out, err) = invoke(&["self", "plan", "validate", &big_str], b"", &[]);
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(err.contains("exceeds maximum size"));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn version_and_self_plan_usage_errors_are_covered() {
    let (code, out, err) = invoke(&["version", "--output=text"], b"", &[]);
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.starts_with("munio "));

    let (code, out, err) = invoke(&["version", "--output=json"], b"", &[]);
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"version\""));

    // Duplicate --output / -o / --output= rejected with UsageError.
    for dup_args in [
        &["version", "--output", "text", "--output", "json"][..],
        &["version", "-o", "text", "-o", "json"][..],
        &["version", "--output=text", "--output=json"][..],
        &["version", "-o", "text", "--output=json"][..],
        &["version", "--output=text", "-o", "json"][..],
    ] {
        let (code, _out, err) = invoke(dup_args, b"", &[]);
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "expected UsageError for {dup_args:?}, stderr: {err}"
        );
        assert!(err.contains("duplicate"), "stderr: {err}");
    }
    assert!(out.contains(r#""name":"munio""#));

    for bad_args in [
        &["version", "--output"][..],
        &["version", "--output", "yaml"][..],
        &["version", "--output=yaml"][..],
        &["version", "--bogus"][..],
        &["self"][..],
        &["self", "bogus"][..],
        &["self", "plan"][..],
        &["self", "plan", "bogus"][..],
        &["self", "plan", "inspect"][..],
        &["self", "plan", "inspect", "-", "extra"][..],
        &["self", "plan", "validate"][..],
        &["self", "plan", "validate", "--expected-sha512"][..],
        &["self", "plan", "validate", "--bogus", "-"][..],
        &["self", "plan", "validate", "-", "extra"][..],
        &["self", "plan", "validate", "--expected-sha512=bad", "-"][..],
    ] {
        let (code, _out, err) = invoke(bad_args, b"", &[]);
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "args={bad_args:?} stderr={err}"
        );
        assert!(err.contains("error:"));
    }
}

#[cfg(unix)]
#[test]
fn fifo_input_is_rejected_immediately_without_blocking() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    use std::time::{Duration, Instant};

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("munio-fifo-test-{}-{uniq}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let fifo_path = dir.join("plan.fifo");
    let status = Command::new("mkfifo").arg(&fifo_path).status()?;
    assert!(status.success(), "mkfifo failed");

    let fifo_str = fifo_path.to_string_lossy().into_owned();
    let started = Instant::now();
    let (code, _out, err) = invoke(&["self", "plan", "validate", &fifo_str], b"", &[]);
    let elapsed = started.elapsed();

    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        elapsed < Duration::from_secs(2),
        "FIFO rejection took too long: {elapsed:?}"
    );
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(err.contains("regular file"), "stderr: {err}");
    Ok(())
}

struct FailingIo;

impl std::io::Read for FailingIo {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("injected read failure"))
    }
}

impl std::io::Write for FailingIo {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("injected write failure"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("injected flush failure"))
    }
}

#[test]
fn io_write_and_read_failures_return_general_error() {
    let mut stdin = FailingIo;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut io = CliIo {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let args: Vec<String> = ["self", "plan", "inspect", "-"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        run_with_args(&args, &[], &mut io),
        MunioExitCode::GeneralError
    );

    for cmd in [
        &["help"][..],
        &["version"][..],
        &["version", "--output=json"][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "server",
            "--profile",
            "SP-LNX-PKG-X64",
        ][..],
    ] {
        let mut ok_in = Cursor::new(b"".as_slice());
        let mut bad_out = FailingIo;
        let mut err_buf = Vec::new();
        let mut io = CliIo {
            stdin: &mut ok_in,
            stdout: &mut bad_out,
            stderr: &mut err_buf,
        };
        let owned: Vec<String> = cmd.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            run_with_args(&owned, &[], &mut io),
            MunioExitCode::GeneralError,
            "cmd={cmd:?}"
        );
    }
}

#[test]
fn inspect_and_validate_both_succeed_at_mcj1_string_escape_and_node_limits() {
    use munio_contracts::mcj1::MCJ1_MAX_STRING_BYTES;

    let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";

    // 1. Exact MCJ1_MAX_STRING_BYTES decoded string budget in a single valid plan.
    // Fixed string bytes: keys ("schema_version", "tenant_id", "plan_id", "actions", "action_id",
    // "kind", "target", "priority", "x_payload") + values (tenant, "exact-limit-plan", "a1",
    // "observe", "svc.a").
    let fixed_bytes = "schema_version".len()
        + "tenant_id".len()
        + tenant.len()
        + "plan_id".len()
        + "exact-limit-plan".len()
        + "actions".len()
        + "action_id".len()
        + "a1".len()
        + "kind".len()
        + "observe".len()
        + "target".len()
        + "svc.a".len()
        + "priority".len()
        + "x_payload".len();
    let exact_payload = "x".repeat(MCJ1_MAX_STRING_BYTES - fixed_bytes);
    let exact_plan = format!(
        r#"{{"schema_version":1,"tenant_id":"{tenant}","plan_id":"exact-limit-plan","x_payload":"{exact_payload}","actions":[{{"action_id":"a1","kind":"observe","target":"svc.a","priority":10}}]}}"#
    );
    let (v_code, v_out, v_err) = invoke(
        &["self", "plan", "validate", "-"],
        exact_plan.as_bytes(),
        &[],
    );
    assert_eq!(v_code, MunioExitCode::Ok, "validate stderr: {v_err}");
    assert!(v_out.contains("\"status\":\"valid\""));

    let (i_code, i_out, i_err) = invoke(
        &["self", "plan", "inspect", "-"],
        exact_plan.as_bytes(),
        &[],
    );
    assert_eq!(i_code, MunioExitCode::Ok, "inspect stderr: {i_err}");
    assert!(i_out.contains("\"canonical_json\":\"{"));
    assert!(i_out.contains("\"action_count\":1"));

    // 2. Heavily escaped strings (quotes + backslashes) near MCJ1_MAX_STRING_BYTES.
    let escaped_unit_len = 512 * 1024;
    let escaped_raw = "\\\"".repeat(escaped_unit_len / 2);
    let escaped_plan = format!(
        r#"{{"schema_version":1,"tenant_id":"{tenant}","plan_id":"escaped-limit-plan","x_payload":"{escaped_raw}","actions":[{{"action_id":"a1","kind":"observe","target":"svc.a","priority":10}}]}}"#
    );
    let (v_code, _, v_err) = invoke(
        &["self", "plan", "validate", "-"],
        escaped_plan.as_bytes(),
        &[],
    );
    assert_eq!(
        v_code,
        MunioExitCode::Ok,
        "validate escaped stderr: {v_err}"
    );
    let (i_code, i_out, i_err) = invoke(
        &["self", "plan", "inspect", "-"],
        escaped_plan.as_bytes(),
        &[],
    );
    assert_eq!(i_code, MunioExitCode::Ok, "inspect escaped stderr: {i_err}");
    assert!(i_out.contains("\"plan_id\":\"escaped-limit-plan\""));

    // 3. High-node-count plan (2,000 actions = 10,005 JSON nodes, well into multi-thousand scale).
    let mut actions = String::new();
    for idx in 0..2_000usize {
        if idx > 0 {
            actions.push(',');
        }
        actions.push_str(&format!(
            r#"{{"action_id":"a{idx:04}","kind":"observe","target":"t{idx:04}","priority":10}}"#
        ));
    }
    let high_node_plan = format!(
        r#"{{"schema_version":1,"tenant_id":"{tenant}","plan_id":"high-node-plan","actions":[{actions}]}}"#
    );
    let (v_code, _, v_err) = invoke(
        &["self", "plan", "validate", "-"],
        high_node_plan.as_bytes(),
        &[],
    );
    assert_eq!(
        v_code,
        MunioExitCode::Ok,
        "validate high-node stderr: {v_err}"
    );
    let (i_code, i_out, i_err) = invoke(
        &["self", "plan", "inspect", "-"],
        high_node_plan.as_bytes(),
        &[],
    );
    assert_eq!(
        i_code,
        MunioExitCode::Ok,
        "inspect high-node stderr: {i_err}"
    );
    assert!(i_out.contains("\"action_count\":2000"));
}

#[cfg(unix)]
#[test]
fn fifo_input_is_rejected_without_blocking() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    use std::time::{Duration, Instant};

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("munio-cli-fifo-{}-{uniq}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let fifo_path = dir.join("plan.fifo");

    let status = Command::new("mkfifo").arg(&fifo_path).status()?;
    assert!(status.success(), "mkfifo failed with {status}");

    let fifo_str = fifo_path.to_string_lossy().into_owned();
    let started = Instant::now();
    let (code, _out, err) = invoke(&["self", "plan", "inspect", &fifo_str], b"", &[]);
    let elapsed = started.elapsed();

    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(code, MunioExitCode::ValidationError, "stderr: {err}");
    assert!(err.contains("regular file"), "stderr: {err}");
    assert!(
        elapsed < Duration::from_secs(2),
        "FIFO open blocked for {elapsed:?}"
    );
    Ok(())
}

#[test]
fn self_evidence_verify_accepts_v02_and_legacy_01_and_rejects_invalid() {
    let dig1 = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let dig2 = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    let v02_compliance = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-cli-1","tenant_id":"tenant-1","authority":{{"source":"self","executed_via":"self-local","origin":"native"}},"critical_extensions":[],"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{dig1}"}},"subject":{{"kind":"asset","id":"asset-1"}},"profile":"compliance-assessment","observation":{{"method":"local","collected_at":"2026-12-01T00:00:00Z"}},"policy_revision_digest":"{dig2}","check":{{"check_id":"c1","pack_id":"p1","pack_version":"1.0"}},"mappings":[],"result":{{"status":"pass","status_id":1}}}}"#
    );
    // Default `self evidence verify` without `--schema-only` MUST fail closed with PolicyRefused
    // and empty stdout so callers never confuse structural validation with authentication.
    let (code, out, err) = invoke(
        &["self", "evidence", "verify", "-"],
        v02_compliance.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(out.is_empty(), "expected empty stdout, got: {out}");
    assert!(
        err.contains("signature_verification_unavailable"),
        "stderr: {err}"
    );
    assert!(err.contains("--schema-only"), "stderr: {err}");

    let (code, out, err) = invoke(
        &["self", "evidence", "verify", "--ocsf", "-"],
        v02_compliance.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(out.is_empty(), "expected empty stdout, got: {out}");
    assert!(
        err.contains("signature_verification_unavailable"),
        "stderr: {err}"
    );

    // Passing `--schema-only` after `--` treats it as a filename operand, not the opt-in flag.
    let (code, out, err) = invoke(
        &["self", "evidence", "verify", "--", "--schema-only"],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "stderr: {err}");
    assert!(out.is_empty(), "expected empty stdout, got: {out}");

    // Explicit `--schema-only` enables unauthenticated structural validation + optional OCSF projection.
    let (code, out, err) = invoke(
        &["self", "evidence", "verify", "--schema-only", "--ocsf", "-"],
        v02_compliance.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"status\":\"schema_valid_unauthenticated\""));
    assert!(out.contains("\"authenticated\":false"));
    assert!(out.contains("\"signature_verification\":\"unverified_schema_only\""));
    assert!(out.contains("\"branch\":\"0.2\""));
    assert!(out.contains("\"profile\":\"compliance-assessment\""));
    assert!(out.contains("\"ocsf_version\":\"1.10.0\""));
    assert!(out.contains("\"class_uid\":2003"));
    assert!(out.contains("\"unmapped_preserved_fields\":["));
    assert!(out.contains("\"munio_verification_state\":\"unverified_schema_only\""));

    // Non-device inventory emits consistent null ocsf_class_uid both top-level and under --ocsf.
    let v02_inv_service = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-cli-svc","tenant_id":"tenant-1","authority":{{"source":"self","executed_via":"self-local","origin":"native"}},"critical_extensions":[],"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{dig1}"}},"subject":{{"kind":"service","id":"svc-1"}},"profile":"inventory-observation","observation":{{"method":"local","collected_at":"2026-12-01T00:00:00Z"}},"inventory_schema_version":"0.2","snapshot_digest":"{dig2}","result":{{"status":"collected"}}}}"#
    );
    let (code, out, err) = invoke(
        &["self", "evidence", "verify", "--schema-only", "--ocsf", "-"],
        v02_inv_service.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"ocsf_class_uid\":null"));
    assert!(out.contains("\"class_uid\":null"));
    assert!(out.contains("\"native_only_reason\""));

    let v02_exec = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-cli-2","tenant_id":"tenant-1","authority":{{"source":"self","executed_via":"self-local","origin":"native"}},"critical_extensions":[],"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{dig1}"}},"subject":{{"kind":"asset","id":"asset-1"}},"profile":"execution-receipt","observation":{{"method":"local","collected_at":"2026-12-01T00:00:00Z"}},"plan_digest":"{dig2}","step_id":"s-1","recovery_class":"tested_reversal","outcome":"succeeded","result":{{"status":"succeeded"}}}}"#
    );
    let (code, out, err) = invoke(
        &[
            "self",
            "evidence",
            "verify",
            "--schema-only",
            "--ocsf",
            "--",
            "-",
        ],
        v02_exec.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"ocsf_class_uid\":null"));
    assert!(out.contains("\"native_only_reason\""));

    let legacy_01 = format!(
        r#"{{"tenant_id":"t1","asset":{{"asset_id":"a1","aliases":[]}},"policy_revision_digest":"{dig2}","check":{{"check_id":"c1","pack_id":"pk","pack_version":"0.1"}},"mappings":[],"observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z","value":"ok"}},"result":{{"ocsf_class_uid":2003,"status_id":1}},"signature":{{"signer":"s","algorithm":"ml-dsa-65","digest":"{dig1}"}}}}"#
    );
    let (code, out, err) = invoke(
        &["self", "evidence", "verify", "--schema-only", "-"],
        legacy_01.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"branch\":\"0.1\""));
    assert!(out.contains("\"raw_sha256\":\""));

    let unsupported = r#"{"schema_version":"0.3","record_id":"r"}"#;
    let (code, _out, err) = invoke(
        &["self", "evidence", "verify", "--schema-only", "-"],
        unsupported.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(err.contains("unsupported_version"), "stderr: {err}");

    // Evidence input diagnostics accurately label evidence files/stdin (never "plan").
    let (code, _out, err) = invoke(
        &[
            "self",
            "evidence",
            "verify",
            "--schema-only",
            "/nonexistent/munio-ev.json",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::NotFound);
    assert!(err.contains("evidence file not found"), "stderr: {err}");
    assert!(!err.contains("plan file"), "stderr: {err}");

    let tmp_dir = std::env::var_os("MUNIO_TEST_TMPDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir_arg = tmp_dir.to_string_lossy().into_owned();
    let (code, _out, err) = invoke(
        &["self", "evidence", "verify", "--schema-only", &dir_arg],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(err.contains("evidence input"), "stderr: {err}");
    assert!(err.contains("regular file"), "stderr: {err}");
    assert!(!err.contains("plan input"), "stderr: {err}");

    let oversize_len = usize::try_from(MAX_PLAN_INPUT_BYTES + 1).unwrap_or(16 * 1024 * 1024 + 1);
    let oversize = vec![b' '; oversize_len];
    let (code, _out, err) = invoke(
        &["self", "evidence", "verify", "--schema-only", "-"],
        &oversize,
        &[],
    );
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(
        err.contains("evidence input from stdin exceeds maximum size"),
        "stderr: {err}"
    );
    assert!(!err.contains("plan input"), "stderr: {err}");

    let (code, _out, _err) = invoke(&["self", "evidence"], b"", &[]);
    assert_eq!(code, MunioExitCode::UsageError);
    let (code, _out, _err) = invoke(&["self", "evidence", "bogus"], b"", &[]);
    assert_eq!(code, MunioExitCode::UsageError);
    let (code, _out, _err) = invoke(&["self", "evidence", "verify"], b"", &[]);
    assert_eq!(code, MunioExitCode::UsageError);
    let (code, _out, err) = invoke(
        &[
            "self",
            "evidence",
            "verify",
            "--schema-only",
            "--schema-only",
            "-",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("duplicate --schema-only"), "stderr: {err}");
    let (code, _out, err) = invoke(
        &["self", "evidence", "verify", "--ocsf", "--ocsf", "-"],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("duplicate --ocsf"), "stderr: {err}");
    let (code, _out, _err) = invoke(&["self", "evidence", "verify", "--bogus", "-"], b"", &[]);
    assert_eq!(code, MunioExitCode::UsageError);
    let (code, _out, _err) = invoke(&["self", "evidence", "verify", "-", "extra"], b"", &[]);
    assert_eq!(code, MunioExitCode::UsageError);

    // Depth-boundary evidence record at exact MCJ1_MAX_DEPTH succeeds with `--schema-only --ocsf` via headroom truncation.
    let mut deep_json = String::from("\"leaf\"");
    for _ in 0..62 {
        deep_json = format!("{{\"k\":{deep_json}}}");
    }
    let deep_evidence = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-deep-cli","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}},"subject":{{"kind":"device","id":"dev-deep","extra":{deep_json}}},"profile":"inventory-observation","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"inventory_schema_version":"0.2","snapshot_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","result":{{"status":"collected"}}}}"#
    );
    let (code, out, err) = invoke(
        &["self", "evidence", "verify", "--schema-only", "--ocsf", "-"],
        deep_evidence.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(
        out.contains("\"truncated_unmapped_fields\":[\"subject\"]"),
        "stdout: {out}"
    );
    assert!(
        out.contains("\"projected_and_preserved_fields\":[\"observation\",\"subject\"]"),
        "stdout: {out}"
    );
    assert!(out.contains("\"_munio_truncated\":true"), "stdout: {out}");
}

#[test]
fn self_capability_resolve_handles_profiles_targets_and_errors() {
    let (code, out, err) = invoke(
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"outcome\":\"supported\""));

    let (code, out, err) = invoke(
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "TEN-001",
            "--mode",
            "self",
            "--os-family",
            "linux",
            "--release",
            "ubuntu-24.04",
            "--edition",
            "pkg",
            "--arch",
            "x86_64",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"outcome\":\"partial\""));
    assert!(out.contains("\"limit_id\":\"LIM-L-P-TENANT\""));
    assert!(
        out.contains("\"profile\":\"SP-LNX-PKG-X64\""),
        "stdout: {out}"
    );

    // `--flag=value` syntax works identically across all flags.
    let (code, out, err) = invoke(
        &[
            "self",
            "capability",
            "resolve",
            "--capability=MOD-011",
            "--mode=self",
            "--profile=SP-LNX-PKG-X64",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"outcome\":\"supported\""));
    assert!(out.contains("\"profile\":\"SP-LNX-PKG-X64\""));

    // Unknown --profile now fails through typed TargetError::UnknownProfile on stderr (empty stdout).
    let (code, out, err) = invoke(
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--profile",
            "SP-IOS-ARM64",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::NotFound);
    assert!(
        out.is_empty(),
        "expected empty stdout on TargetError, got: {out}"
    );
    assert!(err.contains("unknown-profile"), "stderr: {err}");

    // Unknown --capability also returns NotFound (matching ADR-0008 lookup semantics).
    let (code, out, err) = invoke(
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "NOPE-999",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::NotFound);
    assert!(out.is_empty());
    assert!(err.contains("unknown-capability"), "stderr: {err}");

    // Unsupported target descriptors (family/release/edition/arch) return PolicyRefused.
    for (desc_args, expected_err) in [
        (
            [
                "--os-family",
                "ios",
                "--release",
                "ios-18",
                "--edition",
                "mobile",
                "--arch",
                "aarch64",
            ],
            "unknown-os-family",
        ),
        (
            [
                "--os-family",
                "linux",
                "--release",
                "sles-15",
                "--edition",
                "pkg",
                "--arch",
                "x86_64",
            ],
            "unknown-os-release",
        ),
        (
            [
                "--os-family",
                "linux",
                "--release",
                "ubuntu-24.04",
                "--edition",
                "appliance",
                "--arch",
                "x86_64",
            ],
            "unknown-edition",
        ),
        (
            [
                "--os-family",
                "pre-uefi",
                "--release",
                "uefi-secure-boot",
                "--edition",
                "bare-metal",
                "--arch",
                "aarch64",
            ],
            "unknown-architecture",
        ),
        (
            [
                "--os-family",
                "windows",
                "--release",
                "windows-11",
                "--edition",
                "client",
                "--arch",
                "i686",
            ],
            "unknown-architecture",
        ),
        (
            [
                "--os-family",
                "windows",
                "--release",
                "windows-10-32bit",
                "--edition",
                "client",
                "--arch",
                "x86_64",
            ],
            "unknown-architecture",
        ),
        (
            [
                "--os-family",
                "windows",
                "--release",
                "windows-10-32bit",
                "--edition",
                "client",
                "--arch",
                "aarch64",
            ],
            "unknown-architecture",
        ),
    ] {
        let mut full = vec![
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "server",
        ];
        full.extend_from_slice(&desc_args);
        let (c, o, e) = invoke(&full, b"", &[]);
        assert_eq!(c, MunioExitCode::PolicyRefused, "stderr: {e}");
        assert!(o.is_empty());
        assert!(e.contains(expected_err), "stderr: {e}");
    }

    // Valid Windows client release/arch pairings resolve to their exact support profiles.
    for (release, arch, expected_profile) in [
        ("windows-11", "x86_64", "SP-WIN-CL-X64"),
        ("windows-11", "aarch64", "SP-WIN-CL-ARM64"),
        ("windows-10-32bit", "i686", "SP-WIN-AGENT-I686"),
    ] {
        let (c, o, e) = invoke(
            &[
                "self",
                "capability",
                "resolve",
                "--capability",
                "MOD-011",
                "--mode",
                "server",
                "--os-family",
                "windows",
                "--release",
                release,
                "--edition",
                "client",
                "--arch",
                arch,
            ],
            b"",
            &[],
        );
        assert_eq!(c, MunioExitCode::Ok, "stderr: {e}");
        assert!(
            o.contains(&format!("\"profile\":\"{expected_profile}\"")),
            "stdout: {o}"
        );
    }

    // Trailing unknown flag reports `unexpected option`, not `missing value`.
    let (code, _out, err) = invoke(&["self", "capability", "resolve", "--bogus"], b"", &[]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("unexpected option"), "stderr: {err}");

    // Missing value or `--`-prefixed value reports identical `missing value` usage error
    // across both separated (`--flag --other`) and inline (`--flag=--other`) forms.
    for (flag, inline_args, separated_args) in [
        (
            "--capability",
            vec![
                "self",
                "capability",
                "resolve",
                "--capability=--mode",
                "--mode",
                "server",
                "--profile",
                "SP-LNX-PKG-X64",
            ],
            vec![
                "self",
                "capability",
                "resolve",
                "--capability",
                "--mode",
                "server",
                "--profile",
                "SP-LNX-PKG-X64",
            ],
        ),
        (
            "--mode",
            vec![
                "self",
                "capability",
                "resolve",
                "--capability",
                "MOD-011",
                "--mode=--x",
                "--profile",
                "SP-LNX-PKG-X64",
            ],
            vec![
                "self",
                "capability",
                "resolve",
                "--capability",
                "MOD-011",
                "--mode",
                "--x",
                "--profile",
                "SP-LNX-PKG-X64",
            ],
        ),
        (
            "--profile",
            vec![
                "self",
                "capability",
                "resolve",
                "--capability",
                "MOD-011",
                "--mode",
                "server",
                "--profile=--other",
            ],
            vec![
                "self",
                "capability",
                "resolve",
                "--capability",
                "MOD-011",
                "--mode",
                "server",
                "--profile",
                "--other",
            ],
        ),
    ] {
        let (code_inline, out_inline, err_inline) = invoke(&inline_args, b"", &[]);
        let (code_sep, out_sep, err_sep) = invoke(&separated_args, b"", &[]);
        assert_eq!(code_inline, MunioExitCode::UsageError);
        assert_eq!(code_sep, MunioExitCode::UsageError);
        assert!(out_inline.is_empty());
        assert!(out_sep.is_empty());
        assert_eq!(err_inline, err_sep);
        assert_eq!(err_inline, format!("error: missing value for `{flag}`\n"));
    }

    // Omitting --mdm-state for INT-007 in self mode on SP-MAC-ARM64 fails closed.
    let (code, _out, err) = invoke(
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "INT-007",
            "--mode",
            "self",
            "--profile",
            "SP-MAC-ARM64",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(err.contains("mdm-prerequisite-unknown"), "stderr: {err}");

    // Explicitly supplying --mdm-state available succeeds.
    let (code, out, err) = invoke(
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "INT-007",
            "--mode",
            "self",
            "--profile",
            "SP-MAC-ARM64",
            "--mdm-state",
            "available",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"outcome\":\"partial\""));

    let (code, _out, err) = invoke(
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "INT-007",
            "--mode",
            "self",
            "--profile",
            "SP-MAC-ARM64",
            "--mdm-state",
            "push-certificate-expired",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(
        err.contains("mdm-push-certificate-expired"),
        "stderr: {err}"
    );

    // Unknown OS family emits unknown-os-family distinct from unknown-os-release.
    let (code, _out, err) = invoke(
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--os-family",
            "freebsd",
            "--release",
            "freebsd-14",
            "--edition",
            "base",
            "--arch",
            "x86_64",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(err.contains("unknown-os-family"), "stderr: {err}");

    let (code, _out, err) = invoke(
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "NOPE-999",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::NotFound);
    assert!(err.contains("unknown-capability"), "stderr: {err}");

    for bad_args in [
        &["self", "capability"][..],
        &["self", "capability", "bogus"][..],
        &["self", "capability", "resolve", "--capability"][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "bad",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--mdm-state",
            "bad",
        ][..],
        &["self", "capability", "resolve", "--unknown", "x"][..],
        // Duplicate singleton flags rejected.
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--capability",
            "TEN-001",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--mode",
            "server",
            "--profile",
            "SP-LNX-PKG-X64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
            "--profile",
            "SP-MAC-ARM64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--os-family",
            "linux",
            "--os-family",
            "macos",
            "--release",
            "ubuntu-24.04",
            "--edition",
            "pkg",
            "--arch",
            "x86_64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--os-family",
            "linux",
            "--release",
            "ubuntu-24.04",
            "--release",
            "debian-12",
            "--edition",
            "pkg",
            "--arch",
            "x86_64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--os-family",
            "linux",
            "--release",
            "ubuntu-24.04",
            "--edition",
            "pkg",
            "--edition",
            "image",
            "--arch",
            "x86_64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--os-family",
            "linux",
            "--release",
            "ubuntu-24.04",
            "--edition",
            "pkg",
            "--arch",
            "x86_64",
            "--arch",
            "aarch64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "INT-007",
            "--mode",
            "self",
            "--profile",
            "SP-MAC-ARM64",
            "--mdm-state",
            "unknown",
            "--mdm-state",
            "available",
        ][..],
        // Mixing --profile with any target descriptor flag rejected.
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
            "--os-family",
            "linux",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
            "--release",
            "ubuntu-24.04",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
            "--edition",
            "pkg",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
            "--arch",
            "x86_64",
        ][..],
        // Partial target descriptor flags rejected.
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--os-family",
            "linux",
            "--release",
            "ubuntu-24.04",
        ][..],
        // --mdm-state is only valid with --mode self (rejected in server and remote modes).
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "INT-007",
            "--mode",
            "server",
            "--profile",
            "SP-MAC-ARM64",
            "--mdm-state",
            "available",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "INT-007",
            "--mode",
            "remote",
            "--profile",
            "SP-MAC-ARM64",
            "--mdm-state",
            "unavailable",
        ][..],
        // Empty inline or separate option values must fail with UsageError (exit 2), never reach resolver.
        &[
            "self",
            "capability",
            "resolve",
            "--capability=",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode=",
            "--profile",
            "SP-LNX-PKG-X64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--profile=",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "MOD-011",
            "--mode",
            "self",
            "--os-family=",
            "--release",
            "ubuntu-24.04",
            "--edition",
            "server",
            "--arch",
            "x86_64",
        ][..],
        &[
            "self",
            "capability",
            "resolve",
            "--capability",
            "INT-007",
            "--mode",
            "self",
            "--profile",
            "SP-MAC-ARM64",
            "--mdm-state=",
        ][..],
    ] {
        let (c, out, err) = invoke(bad_args, b"", &[]);
        assert_eq!(
            c,
            MunioExitCode::UsageError,
            "args: {bad_args:?} err: {err}"
        );
        assert!(
            out.is_empty(),
            "expected empty stdout for args: {bad_args:?}"
        );
    }

    // Usage output documents both `--schema-only` and `--mdm-state`.
    let (help_code, help_out, _help_err) = invoke(&["--help"], b"", &[]);
    assert_eq!(help_code, MunioExitCode::Ok);
    assert!(help_out.contains("--schema-only"), "help: {help_out}");
    assert!(help_out.contains("--mdm-state"), "help: {help_out}");
}

#[test]
fn self_evidence_verify_ocsf_respects_mcj1_node_and_string_byte_budgets() {
    let dig_a = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let dig_b = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    // 1. Valid input right below the 1 MiB cumulative string-byte limit whose OCSF projection
    //    (base CLI wrapper + OCSF event + unmapped copy) would exceed 1 MiB without budgeting.
    let big_str = "x".repeat(1_047_800);
    let near_str_limit = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-big-str","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{dig_a}"}},"subject":{{"kind":"device","id":"dev-01","blob":"{big_str}"}},"profile":"inventory-observation","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"inventory_schema_version":"0.2","snapshot_digest":"{dig_b}","result":{{"status":"collected"}}}}"#
    );
    let (code, out, err) = invoke(
        &["self", "evidence", "verify", "--schema-only", "--ocsf", "-"],
        near_str_limit.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    let parsed_str = munio_contracts::mcj1::parse(out.trim());
    assert!(parsed_str.is_ok(), "output must be valid MCJ-1: {err}");
    assert!(
        out.contains(r#""truncated_unmapped_fields":["subject"]"#),
        "expected subject truncation in manifest: {out}"
    );
    assert!(
        out.contains(r#""munio_verification_state":"unverified_schema_only""#),
        "expected verification state preserved: {out}"
    );

    // 2. Valid input right below the 65,536-node MCJ-1 limit whose unmapped copy + OCSF wrapper
    //    would exceed 65,536 nodes without budgeting.
    let mut nums = String::with_capacity(65_490 * 2);
    for i in 0..65_490usize {
        if i > 0 {
            nums.push(',');
        }
        nums.push('1');
    }
    let near_node_limit = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-big-nodes","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{dig_a}"}},"subject":{{"kind":"device","id":"dev-02","items":[{nums}]}},"profile":"inventory-observation","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"inventory_schema_version":"0.2","snapshot_digest":"{dig_b}","result":{{"status":"collected"}}}}"#
    );
    let (code, out, err) = invoke(
        &["self", "evidence", "verify", "--schema-only", "--ocsf", "-"],
        near_node_limit.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    let parsed_nodes = munio_contracts::mcj1::parse(out.trim());
    assert!(parsed_nodes.is_ok(), "output must be valid MCJ-1: {err}");
    assert!(
        out.contains(r#""truncated_unmapped_fields":["subject"]"#),
        "expected subject truncation in manifest: {out}"
    );

    // 3. Valid vulnerability record whose standard `vulnerabilities` array itself expands past
    //    65,536 nodes (each alias becomes 3 nodes in OCSF!) -> degrades cleanly to native_only.
    let mut aliases = String::with_capacity(23_000 * 16);
    for i in 0..23_000usize {
        if i > 0 {
            aliases.push(',');
        }
        use std::fmt::Write as _;
        let _ = write!(aliases, r#""CVE-2026-{i:05}""#);
    }
    let huge_vulns = format!(
        r#"{{"schema_version":"0.2","record_id":"rec-big-vuln","tenant_id":"tenant-1","authority":{{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null}},"critical_extensions":[],"signature":{{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"{dig_a}"}},"subject":{{"kind":"asset","id":"asset-01"}},"profile":"vulnerability-finding","observation":{{"method":"agent","collected_at":"2026-12-01T00:00:00Z"}},"vulnerability_aliases":[{aliases}],"advisory_source":{{"format":"csaf","document_id":"CSAF-1","revision":"1"}},"result":{{"status":"affected"}}}}"#
    );
    let (code, out, err) = invoke(
        &["self", "evidence", "verify", "--schema-only", "--ocsf", "-"],
        huge_vulns.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    let parsed_vuln = munio_contracts::mcj1::parse(out.trim());
    assert!(parsed_vuln.is_ok(), "output must be valid MCJ-1: {err}");
    assert!(
        out.contains(r#""event":null"#),
        "expected native_only fallback when event exceeds node budget: {out}"
    );
    assert!(
        out.contains(r#""native_only_reason":"OCSF projection exceeded MCJ-1 response budget; native evidence remains authoritative""#),
        "expected explicit budget degradation reason: {out}"
    );

    // 4. Legacy 0.1 record carrying unknown top-level keys whose total string bytes hit the
    //    exact MCJ-1 1 MiB ceiling: both plain `verify` and `verify --ocsf` compact
    //    `unmapped_legacy_fields` with explicit omission metadata and emit bounded MCJ-1 JSON.
    let base_legacy_prefix = concat!(
        r#"{"tenant_id":"a","asset":{"asset_id":"a","aliases":[]},"#,
        r#""policy_revision_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","#,
        r#""check":{"check_id":"a","pack_id":"a","pack_version":"1"},"#,
        r#""mappings":[],"observation":{"method":"a","collected_at":"2026-12-01T00:00:00Z","value":"a"},"#,
        r#""result":{"ocsf_class_uid":2003,"status_id":1},"#,
        r#""signature":{"signer":"a","algorithm":"a","digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222"},"#,
        r#""x_a":1,""#
    );
    let base_legacy_parsed = munio_contracts::mcj1::parse(&format!("{base_legacy_prefix}\":1}}"));
    assert!(
        base_legacy_parsed.is_ok(),
        "base legacy template must parse"
    );
    let base_legacy_bytes = base_legacy_parsed
        .map(|v| munio_evidence::ocsf::measure_json_budget(&v).string_bytes)
        .unwrap_or(0);

    // Exact MCJ1_MAX_STRING_BYTES (1_048_576 bytes): `x_a` fits, huge second key is omitted.
    let huge_key_len = munio_contracts::mcj1::MCJ1_MAX_STRING_BYTES - base_legacy_bytes;
    let huge_key = format!("x_{}", "k".repeat(huge_key_len - 2));
    let exact_limit_legacy = format!("{base_legacy_prefix}{huge_key}\":1}}");

    let (code_plain, out_plain, err_plain) = invoke(
        &["self", "evidence", "verify", "--schema-only", "-"],
        exact_limit_legacy.as_bytes(),
        &[],
    );
    assert_eq!(code_plain, MunioExitCode::Ok, "stderr: {err_plain}");
    assert!(
        munio_contracts::mcj1::parse(out_plain.trim()).is_ok(),
        "plain verify output must remain valid MCJ-1"
    );
    assert!(
        out_plain.contains(r#""unmapped_legacy_fields":["x_a"]"#),
        "expected fitting prefix preserved: {out_plain}"
    );
    assert!(
        out_plain.contains(r#""unmapped_legacy_fields_omitted":1"#),
        "expected omission count in plain output: {out_plain}"
    );

    let (code_ocsf, out_ocsf, err_ocsf) = invoke(
        &["self", "evidence", "verify", "--schema-only", "--ocsf", "-"],
        exact_limit_legacy.as_bytes(),
        &[],
    );
    assert_eq!(code_ocsf, MunioExitCode::Ok, "stderr: {err_ocsf}");
    assert!(
        munio_contracts::mcj1::parse(out_ocsf.trim()).is_ok(),
        "verify --ocsf output must remain valid MCJ-1"
    );
    assert!(
        out_ocsf.contains(r#""unmapped_legacy_fields":["x_a"]"#),
        "expected fitting prefix preserved with --ocsf: {out_ocsf}"
    );
    assert!(
        out_ocsf.contains(r#""unmapped_legacy_fields_omitted":1"#),
        "expected omission count with --ocsf: {out_ocsf}"
    );
    assert!(
        out_ocsf.contains(r#""unprojected_native_fields_truncated":true"#),
        "expected OCSF manifest truncation marker: {out_ocsf}"
    );
    assert!(
        out_ocsf.contains(r#""unprojected_native_fields_omitted":"#),
        "expected OCSF manifest omission count: {out_ocsf}"
    );

    // Control case: 1,024 bytes below the MCJ-1 ceiling fits intact without omitting
    // `unmapped_legacy_fields` in both plain and `--ocsf` modes.
    let safe_key_len = huge_key_len - 1_024;
    let safe_key = format!("x_{}", "s".repeat(safe_key_len - 2));
    let safe_legacy = format!("{base_legacy_prefix}{safe_key}\":1}}");

    for args in [
        &["self", "evidence", "verify", "--schema-only", "-"][..],
        &["self", "evidence", "verify", "--schema-only", "--ocsf", "-"][..],
    ] {
        let (code_safe, out_safe, err_safe) = invoke(args, safe_legacy.as_bytes(), &[]);
        assert_eq!(
            code_safe,
            MunioExitCode::Ok,
            "args={args:?}, stderr={err_safe}"
        );
        assert!(
            munio_contracts::mcj1::parse(out_safe.trim()).is_ok(),
            "control output must remain valid MCJ-1 for args={args:?}"
        );
        assert!(
            !out_safe.contains("unmapped_legacy_fields_omitted"),
            "control case must keep all unmapped_legacy_fields intact for args={args:?}"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive CLI authorization allow/deny/pinning/binding/error matrix"
)]
fn self_plan_validate_with_authz_input_allow_deny_tenant_mismatch_and_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let base_tmp = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = base_tmp.join(format!("munio-cli-authz-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir)?;

    let plan_tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
    let other_tenant = "0193a8b2-7c4d-7e01-8a9b-fedcba987654";
    let placeholder_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    let wrong_digest_hex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    let plan_json = format!(
        r#"{{"schema_version":1,"tenant_id":"{plan_tenant}","plan_id":"plan-authz-1","actions":[{{"action_id":"a1","target":"host-1","kind":"verify","priority":10}}]}}"#
    );
    let plan_path = dir.join("plan.json");
    std::fs::write(&plan_path, plan_json.as_bytes())?;
    let plan_path_str = plan_path.to_string_lossy().into_owned();

    let make_authz_json = |tenant: &str,
                           mfa: bool,
                           action_id: &str,
                           resource_type: &str,
                           resource_id: &str,
                           max_policies: usize|
     -> String {
        format!(
            r#"{{
                "schema": {{
                    "entity_types": {{
                        "User": {{"attrs": {{}}, "allowed_parent_types": []}},
                        "Plan": {{"attrs": {{}}, "allowed_parent_types": []}}
                    }},
                    "actions": {{
                        "{action_id}": {{
                            "principal_types": ["User"],
                            "resource_types": ["{resource_type}"],
                            "required_context": {{"mfa": {{"kind": "bool"}}}},
                            "optional_context": {{}}
                        }}
                    }}
                }},
                "entities": [
                    {{"uid": {{"type": "User", "id": "alice"}}, "tenant": "{tenant}", "parents": [], "attrs": {{}}}},
                    {{"uid": {{"type": "{resource_type}", "id": "{resource_id}"}}, "tenant": "{tenant}", "parents": [], "attrs": {{}}}}
                ],
                "policies": [
                    {{
                        "id": "permit-mfa",
                        "effect": "permit",
                        "principal": {{"op": "any"}},
                        "action": {{"op": "eq", "entity": {{"type": "Action", "id": "{action_id}"}}}},
                        "resource": {{"op": "any"}},
                        "condition": {{"op": "context_attr", "attr": "mfa"}}
                    }}
                ],
                "request": {{
                    "principal": {{"type": "User", "id": "alice"}},
                    "action": {{"type": "Action", "id": "{action_id}"}},
                    "resource": {{"type": "{resource_type}", "id": "{resource_id}"}},
                    "context": {{"mfa": {{"kind": "bool", "value": {mfa}}}}}
                }},
                "revisions": {{
                    "expected_policy_digest": "{placeholder_hex}",
                    "expected_schema_digest": "{placeholder_hex}",
                    "expected_entities_digest": "{placeholder_hex}"
                }},
                "budget": {{
                    "max_input_bytes": 262144,
                    "max_policies": {max_policies},
                    "max_entities": 512,
                    "max_ast_nodes": 2048,
                    "max_nesting_depth": 16
                }}
            }}"#
        )
    };

    let compute_snapshot_digests =
        |json_str: &str| -> Result<(String, String, String), Box<dyn std::error::Error>> {
            let parsed = AuthzInput::from_json_str(json_str)?;
            let policy_json = canonical_policies_json(&parsed.policies)?;
            let schema_json = parsed.schema.to_canonical_json()?;
            let entities_json = canonical_entities_json(&parsed.entities)?;
            let pol_hex = try_digest_authz_policy_snapshot(policy_json.as_bytes())?.to_hex();
            let sch_hex = try_digest_authz_schema_snapshot(schema_json.as_bytes())?.to_hex();
            let ent_hex = try_digest_authz_entities_snapshot(entities_json.as_bytes())?.to_hex();
            Ok((pol_hex, sch_hex, ent_hex))
        };

    let allow_json = make_authz_json(plan_tenant, true, "validate", "Plan", "plan-authz-1", 128);
    let (allow_pol_hex, allow_sch_hex, allow_ent_hex) = compute_snapshot_digests(&allow_json)?;
    let allow_path = dir.join("authz-allow.json");
    std::fs::write(&allow_path, allow_json.as_bytes())?;
    let allow_path_str = allow_path.to_string_lossy().into_owned();

    let deny_json = make_authz_json(plan_tenant, false, "validate", "Plan", "plan-authz-1", 128);
    let (deny_pol_hex, deny_sch_hex, deny_ent_hex) = compute_snapshot_digests(&deny_json)?;
    let deny_path = dir.join("authz-deny.json");
    std::fs::write(&deny_path, deny_json.as_bytes())?;
    let deny_path_str = deny_path.to_string_lossy().into_owned();

    let wrong_tenant_json =
        make_authz_json(other_tenant, true, "validate", "Plan", "plan-authz-1", 128);
    let (wt_pol_hex, wt_sch_hex, wt_ent_hex) = compute_snapshot_digests(&wrong_tenant_json)?;
    let wrong_tenant_path = dir.join("authz-other-tenant.json");
    std::fs::write(&wrong_tenant_path, wrong_tenant_json.as_bytes())?;
    let wrong_tenant_str = wrong_tenant_path.to_string_lossy().into_owned();

    // Cross-tenant input where principal matches plan tenant but resource belongs to another tenant.
    let split_tenant_json = allow_json.replacen(
        &format!(r#"{{"uid": {{"type": "Plan", "id": "plan-authz-1"}}, "tenant": "{plan_tenant}""#),
        &format!(
            r#"{{"uid": {{"type": "Plan", "id": "plan-authz-1"}}, "tenant": "{other_tenant}""#
        ),
        1,
    );
    let (st_pol_hex, st_sch_hex, st_ent_hex) = compute_snapshot_digests(&split_tenant_json)?;
    let split_tenant_path = dir.join("authz-split-tenant.json");
    std::fs::write(&split_tenant_path, split_tenant_json.as_bytes())?;
    let split_tenant_str = split_tenant_path.to_string_lossy().into_owned();

    let wrong_plan_id_json =
        make_authz_json(plan_tenant, true, "validate", "Plan", "plan-other-99", 128);
    let (wp_pol_hex, wp_sch_hex, wp_ent_hex) = compute_snapshot_digests(&wrong_plan_id_json)?;
    let wrong_plan_id_path = dir.join("authz-wrong-plan-id.json");
    std::fs::write(&wrong_plan_id_path, wrong_plan_id_json.as_bytes())?;
    let wrong_plan_id_str = wrong_plan_id_path.to_string_lossy().into_owned();

    let wrong_res_type_json =
        make_authz_json(plan_tenant, true, "validate", "User", "plan-authz-1", 128);
    let (wrt_pol_hex, wrt_sch_hex, wrt_ent_hex) = compute_snapshot_digests(&wrong_res_type_json)?;
    let wrong_res_type_path = dir.join("authz-wrong-res-type.json");
    std::fs::write(&wrong_res_type_path, wrong_res_type_json.as_bytes())?;
    let wrong_res_type_str = wrong_res_type_path.to_string_lossy().into_owned();

    let wrong_action_json =
        make_authz_json(plan_tenant, true, "apply", "Plan", "plan-authz-1", 128);
    let (wa_pol_hex, wa_sch_hex, wa_ent_hex) = compute_snapshot_digests(&wrong_action_json)?;
    let wrong_action_path = dir.join("authz-wrong-action.json");
    std::fs::write(&wrong_action_path, wrong_action_json.as_bytes())?;
    let wrong_action_str = wrong_action_path.to_string_lossy().into_owned();

    let widened_budget_json =
        make_authz_json(plan_tenant, true, "validate", "Plan", "plan-authz-1", 999);
    let widened_budget_path = dir.join("authz-widened-budget.json");
    std::fs::write(&widened_budget_path, widened_budget_json.as_bytes())?;
    let widened_budget_str = widened_budget_path.to_string_lossy().into_owned();

    let bad_utf8_path = dir.join("authz-bad-utf8.bin");
    std::fs::write(&bad_utf8_path, [0xFF, 0xFE, 0xFD])?;
    let bad_utf8_str = bad_utf8_path.to_string_lossy().into_owned();

    let bad_json_path = dir.join("authz-bad.json");
    let overlong_bad_key = format!(r#"bad\u001b\r{}"#, "z".repeat(160));
    std::fs::write(
        &bad_json_path,
        format!(r#"{{"{overlong_bad_key}":true}}"#).as_bytes(),
    )?;
    let bad_json_str = bad_json_path.to_string_lossy().into_owned();

    let oversize_authz_path = dir.join("authz-oversize.json");
    {
        let big_file = std::fs::File::create(&oversize_authz_path)?;
        big_file.set_len(MAX_AUTHZ_INPUT_BYTES + 1)?;
    }
    let oversize_authz_str = oversize_authz_path.to_string_lossy().into_owned();

    // 1. Allow via space-separated flags with plan from stdin.
    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            "-",
        ],
        plan_json.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(err.is_empty());
    assert!(out.contains(r#""status":"valid""#), "out: {out}");
    assert!(
        out.contains(r#""principal_authenticated_by_cli":false"#),
        "out: {out}"
    );
    assert!(out.contains(r#""plan_tenant_match":true"#), "out: {out}");
    assert!(out.contains(r#""plan_resource_match":true"#), "out: {out}");
    assert!(out.contains(r#""plan_action_match":true"#), "out: {out}");
    assert!(out.contains(r#""decision":"allow""#), "out: {out}");
    assert!(
        out.contains(&format!(
            r#""input_digest_profile":"{AUTHZ_INPUT_DIGEST_PROFILE}""#
        )),
        "out: {out}"
    );

    // 2. Allow via inline `--flag=value` forms (reading authz from stdin, plan from file).
    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input=-",
            &format!("--expected-policy-sha256={allow_pol_hex}"),
            &format!("--expected-schema-sha256={allow_sch_hex}"),
            &format!("--expected-entities-sha256={allow_ent_hex}"),
            &plan_path_str,
        ],
        allow_json.as_bytes(),
        &[],
    );
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains(r#""status":"valid""#), "out: {out}");

    // 3. Policy deny -> exit AuthDenied, status == "denied" (never "valid").
    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            &format!("--authz-input={deny_path_str}"),
            "--expected-policy-sha256",
            &deny_pol_hex,
            "--expected-schema-sha256",
            &deny_sch_hex,
            "--expected-entities-sha256",
            &deny_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::AuthDenied, "stderr: {err}");
    assert!(out.contains(r#""status":"denied""#), "out: {out}");
    assert!(!out.contains(r#""status":"valid""#), "out: {out}");
    assert!(
        out.contains(r#""deny_reason":"default_deny""#),
        "out: {out}"
    );
    assert!(
        err.contains("authorization denied (default_deny)"),
        "err: {err}"
    );

    // 4. Snapshot digest mismatch (wrong policy, schema, or entities digest) -> StaleSnapshot.
    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            wrong_digest_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::AuthDenied, "stderr: {err}");
    assert!(
        out.contains(r#""deny_reason":"stale_snapshot""#),
        "out: {out}"
    );
    assert!(
        err.contains("authorization denied (stale_snapshot)"),
        "err: {err}"
    );

    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            wrong_digest_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::AuthDenied, "stderr: {err}");
    assert!(
        out.contains(r#""deny_reason":"stale_snapshot""#),
        "out: {out}"
    );

    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            wrong_digest_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::AuthDenied, "stderr: {err}");
    assert!(
        out.contains(r#""deny_reason":"stale_snapshot""#),
        "out: {out}"
    );

    // 5. Authz allows within Tenant B, but plan belongs to Tenant A -> AuthDenied + plan_tenant_match false.
    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &wrong_tenant_str,
            "--expected-policy-sha256",
            &wt_pol_hex,
            "--expected-schema-sha256",
            &wt_sch_hex,
            "--expected-entities-sha256",
            &wt_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::AuthDenied, "stderr: {err}");
    assert!(out.contains(r#""status":"denied""#), "out: {out}");
    assert!(
        out.contains(r#""principal_authenticated_by_cli":false"#),
        "out: {out}"
    );
    assert!(out.contains(r#""plan_tenant_match":false"#), "out: {out}");
    assert!(
        err.contains("tenant mismatch with plan tenant"),
        "err: {err}"
    );

    // 5b. Principal matches plan tenant, resource belongs to another tenant -> plan_tenant_match false.
    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &split_tenant_str,
            "--expected-policy-sha256",
            &st_pol_hex,
            "--expected-schema-sha256",
            &st_sch_hex,
            "--expected-entities-sha256",
            &st_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::AuthDenied, "stderr: {err}");
    assert!(out.contains(r#""status":"denied""#), "out: {out}");
    assert!(
        out.contains(r#""principal_authenticated_by_cli":false"#),
        "out: {out}"
    );
    assert!(out.contains(r#""plan_tenant_match":false"#), "out: {out}");
    assert!(
        out.contains(r#""deny_reason":"tenant_mismatch""#),
        "out: {out}"
    );

    // 6. Authz allows for another Plan ID or non-Plan resource type -> AuthDenied + plan_resource_match false.
    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &wrong_plan_id_str,
            "--expected-policy-sha256",
            &wp_pol_hex,
            "--expected-schema-sha256",
            &wp_sch_hex,
            "--expected-entities-sha256",
            &wp_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::AuthDenied, "stderr: {err}");
    assert!(out.contains(r#""status":"denied""#), "out: {out}");
    assert!(out.contains(r#""plan_resource_match":false"#), "out: {out}");
    assert!(
        err.contains("resource mismatch with target plan"),
        "err: {err}"
    );

    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &wrong_res_type_str,
            "--expected-policy-sha256",
            &wrt_pol_hex,
            "--expected-schema-sha256",
            &wrt_sch_hex,
            "--expected-entities-sha256",
            &wrt_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::AuthDenied, "stderr: {err}");
    assert!(out.contains(r#""status":"denied""#), "out: {out}");
    assert!(out.contains(r#""plan_resource_match":false"#), "out: {out}");

    // 7. Authz allows for wrong action (`Action::apply` instead of `Action::validate`) -> AuthDenied.
    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &wrong_action_str,
            "--expected-policy-sha256",
            &wa_pol_hex,
            "--expected-schema-sha256",
            &wa_sch_hex,
            "--expected-entities-sha256",
            &wa_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::AuthDenied, "stderr: {err}");
    assert!(out.contains(r#""status":"denied""#), "out: {out}");
    assert!(out.contains(r#""plan_action_match":false"#), "out: {out}");
    assert!(err.contains("action mismatch"), "err: {err}");

    // 8. Widened budget in authz JSON -> ValidationError.
    let (code, _out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &widened_budget_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::ValidationError, "err: {err}");
    assert!(err.contains("invalid authorization input"), "err: {err}");

    // 8b. Oversized authz input (> MAX_AUTHZ_INPUT_BYTES) rejected before parsing (file and stdin).
    let (code, _out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &oversize_authz_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::ValidationError, "err: {err}");
    assert!(err.contains("exceeds maximum size"), "err: {err}");

    let oversize_authz_stdin =
        vec![b' '; usize::try_from(MAX_AUTHZ_INPUT_BYTES + 1).unwrap_or(512 * 1024 + 1)];
    let (code, _out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input=-",
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ],
        &oversize_authz_stdin,
        &[],
    );
    assert_eq!(code, MunioExitCode::ValidationError, "err: {err}");
    assert!(err.contains("exceeds maximum size"), "err: {err}");

    // 9. Bad UTF-8 / bad JSON (with escaped + bounded unknown field) / missing file.
    let (code, _out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &bad_utf8_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::ValidationError, "err: {err}");
    assert!(err.contains("not valid UTF-8"), "err: {err}");

    let (code, _out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &bad_json_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::ValidationError, "err: {err}");
    assert!(err.contains("invalid authorization input"), "err: {err}");
    assert!(!err.contains('\x1b'), "raw escape leaked: {err}");
    assert!(!err.contains('\r'), "raw CR leaked: {err}");
    assert!(err.contains("[truncated]"), "expected bounded key: {err}");

    let missing_str = dir
        .join("does-not-exist.json")
        .to_string_lossy()
        .into_owned();
    let (code, _out, _err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &missing_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::NotFound);

    // 10. Usage error matrix: missing/paired/duplicate/invalid expected digest flags, stdin collision.
    for bad_args in [
        &["self", "plan", "validate", "--authz-input"][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            "",
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input=",
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            &missing_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--expected-policy-sha256",
            &allow_pol_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--expected-schema-sha256",
            &allow_sch_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &["self", "plan", "validate", "--expected-policy-sha256"][..],
        &["self", "plan", "validate", "--expected-schema-sha256"][..],
        &["self", "plan", "validate", "--expected-entities-sha256"][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            "not-hex",
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256=not-hex",
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            "not-hex",
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256=not-hex",
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            "not-hex",
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256=not-hex",
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            "--authz-input",
            &allow_path_str,
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            &allow_path_str,
            &format!("--authz-input={allow_path_str}"),
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            &plan_path_str,
        ][..],
        &[
            "self",
            "plan",
            "validate",
            "--authz-input",
            "-",
            "--expected-policy-sha256",
            &allow_pol_hex,
            "--expected-schema-sha256",
            &allow_sch_hex,
            "--expected-entities-sha256",
            &allow_ent_hex,
            "-",
        ][..],
    ] {
        let (c, out, err) = invoke(bad_args, b"", &[]);
        assert_eq!(c, MunioExitCode::UsageError, "args={bad_args:?} err={err}");
        assert!(out.is_empty(), "expected empty stdout for {bad_args:?}");
    }

    // 11. Help text documents `--authz-input` and all three expected snapshot digest flags.
    let (help_code, help_out, _) = invoke(&["--help"], b"", &[]);
    assert_eq!(help_code, MunioExitCode::Ok);
    assert!(help_out.contains("--authz-input"), "help: {help_out}");
    assert!(
        help_out.contains("--expected-policy-sha256"),
        "help: {help_out}"
    );
    assert!(
        help_out.contains("--expected-schema-sha256"),
        "help: {help_out}"
    );
    assert!(
        help_out.contains("--expected-entities-sha256"),
        "help: {help_out}"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn self_crypto_unknown_registry_values_and_domain_allow_unavailable_exit_codes() {
    for args in [
        &["self", "crypto", "inspect", "--suite", "unknown-suite"][..],
        &["self", "crypto", "inspect", "--role", "unknown-role"][..],
        &[
            "self",
            "crypto",
            "inspect",
            "--artifact-profile",
            "unknown-artifact-profile",
        ][..],
        &[
            "self",
            "crypto",
            "validate",
            "--profile",
            "unknown-profile",
            "--suite",
            "cnsa2-mldsa87-01",
            "--domain",
            "delivery",
        ][..],
        &[
            "self",
            "crypto",
            "validate",
            "--profile",
            "cnsa-2.0",
            "--suite",
            "unknown-suite",
            "--domain",
            "delivery",
        ][..],
        &[
            "self",
            "crypto",
            "validate",
            "--profile",
            "cnsa-2.0",
            "--suite",
            "cnsa2-mlkem1024-aes256gcm-01",
            "--payload-class",
            "unknown-class",
        ][..],
        &[
            "self",
            "crypto",
            "validate",
            "--profile",
            "cnsa-2.0",
            "--suite",
            "cnsa2-mldsa87-01",
            "--domain",
            "unknown-domain",
        ][..],
        &[
            "self",
            "crypto",
            "validate",
            "--profile",
            "cnsa-2.0",
            "--suite",
            "cnsa2-mldsa87-01",
            "--domain",
            "delivery",
            "--assurance-label",
            "unknown-label",
        ][..],
        &[
            "self",
            "crypto",
            "negotiate",
            "--profile",
            "unknown-profile",
            "--category",
            "signature",
            "--local",
            "cnsa2-mldsa87-01",
            "--peer",
            "cnsa2-mldsa87-01",
        ][..],
        &[
            "self",
            "crypto",
            "negotiate",
            "--profile",
            "cnsa-2.0",
            "--category",
            "unknown-category",
            "--local",
            "cnsa2-mldsa87-01",
            "--peer",
            "cnsa2-mldsa87-01",
        ][..],
        &[
            "self",
            "crypto",
            "negotiate",
            "--profile",
            "cnsa-2.0",
            "--category",
            "signature",
            "--local",
            "unknown-suite",
            "--peer",
            "cnsa2-mldsa87-01",
        ][..],
        &[
            "self",
            "crypto",
            "negotiate",
            "--profile",
            "cnsa-2.0",
            "--category",
            "signature",
            "--local",
            "cnsa2-mldsa87-01",
            "--peer",
            "unknown-suite",
        ][..],
    ] {
        let (code, stdout, stderr) = invoke(args, b"", &[]);
        assert_eq!(
            code,
            MunioExitCode::NotFound,
            "unknown closed-registry value must exit NotFound for args={args:?}, stderr={stderr}"
        );
        assert!(stdout.is_empty(), "expected empty stdout for args={args:?}");
        assert!(
            stderr.contains("unknown"),
            "expected unknown-identifier diagnostic for args={args:?}, stderr={stderr}"
        );
    }

    let (code, stdout, stderr) = invoke(
        &[
            "self",
            "crypto",
            "validate",
            "--profile",
            "cnsa-2.0",
            "--suite",
            "cnsa2-mldsa87-01",
            "--domain",
            "delivery",
            "--allow-unavailable",
        ],
        b"",
        &[],
    );
    assert_eq!(code, MunioExitCode::UsageError, "stderr={stderr}");
    assert!(stdout.is_empty(), "expected empty stdout, got: {stdout}");
    assert!(
        stderr.contains("--allow-unavailable is only valid with --payload-class"),
        "expected explicit usage diagnostic, got: {stderr}"
    );

    // Production negotiation of [mne3, mne2] refuses silent fallback to reduced suite mne2.
    let (code, stdout, stderr) = invoke(
        &[
            "self",
            "crypto",
            "negotiate",
            "--profile",
            "hybrid-defense-in-depth",
            "--category",
            "envelope",
            "--local",
            "mne3-x25519-mlkem768-hqc3-r20261012-01,mne2-x25519-mlkem768-01",
            "--peer",
            "mne3-x25519-mlkem768-hqc3-r20261012-01,mne2-x25519-mlkem768-01",
        ],
        b"",
        &[],
    );
    assert_eq!(
        code,
        MunioExitCode::CryptoProfileUnavailable,
        "stderr={stderr}"
    );
    assert!(stdout.is_empty(), "expected empty stdout, got: {stdout}");
    assert!(
        stderr.contains("LIM-PROTECTED-CLASS-HQC"),
        "expected stop-gate refusal, got: {stderr}"
    );
}

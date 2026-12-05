//! Integration tests for `munio-cli`.

use std::io::Cursor;

use munio_cli::{CliIo, GatedCommandModule, MAX_PLAN_INPUT_BYTES, run_with_args};
use munio_contracts::ids::MunioExitCode;
use munio_contracts::mcj1::{JsonValue, Mcj1Error, parse};
use munio_crypto::digest::{digest_cas_object, digest_plan_canonical};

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
        map.get("plan_canonical_sha512"),
        Some(&JsonValue::String(expected_sha512.clone()))
    );
    assert_eq!(
        map.get("cas_object_sha256"),
        Some(&JsonValue::String(expected_cas_sha256))
    );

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

//! Integration tests for `munio-cli`.

use std::io::Cursor;

use munio_cli::{CliIo, GatedCommandModule, run_with_args};
use munio_contracts::ids::ExitCode;
use munio_contracts::mcj1::{JsonValue, parse};

struct DummyModule;

impl GatedCommandModule for DummyModule {
    fn name(&self) -> &'static str {
        "dummy"
    }

    fn summary(&self) -> &'static str {
        "Dummy gated command module"
    }

    fn execute(&self, args: &[String], io: &mut CliIo<'_>) -> ExitCode {
        let _ = writeln!(io.stdout, "dummy:{}", args.join(","));
        ExitCode::Ok
    }
}

fn invoke(
    args: &[&str],
    stdin_bytes: &[u8],
    modules: &[&dyn GatedCommandModule],
) -> (ExitCode, String, String) {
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
fn version_text_and_json_succeed() {
    let (code, out, err) = invoke(&["version"], b"", &[]);
    assert_eq!(code, ExitCode::Ok);
    assert!(out.starts_with("munio "));
    assert!(err.is_empty());

    let (code, out, err) = invoke(&["version", "--output", "json"], b"", &[]);
    assert_eq!(code, ExitCode::Ok);
    assert!(err.is_empty());
    let parsed = parse(out.trim());
    assert!(parsed.is_ok());
    if let Ok(JsonValue::Object(map)) = parsed {
        assert_eq!(
            map.get("name"),
            Some(&JsonValue::String("munio".to_owned()))
        );
        assert_eq!(map.get("plan_schema_version"), Some(&JsonValue::Int(1)));
    }
}

#[test]
fn plan_inspect_and_validate_round_trip_with_digest_verification() {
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
    assert_eq!(code, ExitCode::Ok, "stderr: {err}");
    let parsed = parse(out.trim());
    assert!(parsed.is_ok());
    let sha512 = if let Ok(JsonValue::Object(map)) = parsed {
        assert_eq!(map.get("action_count"), Some(&JsonValue::Int(2)));
        match map.get("canonical_sha512") {
            Some(JsonValue::String(s)) => s.clone(),
            _ => String::new(),
        }
    } else {
        String::new()
    };
    assert_eq!(sha512.len(), 128);

    let (code, out, err) = invoke(
        &[
            "self",
            "plan",
            "validate",
            "-",
            "--expected-sha512",
            &sha512,
        ],
        plan,
        &[],
    );
    assert_eq!(code, ExitCode::Ok, "stderr: {err}");
    assert!(out.contains(r#""status":"valid""#));

    let wrong = "0".repeat(128);
    let (code, _out, err) = invoke(
        &["self", "plan", "validate", "-", "--expected-sha512", &wrong],
        plan,
        &[],
    );
    assert_eq!(code, ExitCode::ValidationError);
    assert!(err.contains("digest mismatch"));
}

#[test]
fn missing_file_and_invalid_plan_return_structured_exit_codes() {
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
    assert_eq!(code, ExitCode::NotFound);
    assert!(err.contains("not found"));

    let (code, _out, err) = invoke(&["self", "plan", "validate", "-"], b"{}", &[]);
    assert_eq!(code, ExitCode::ValidationError);
    assert!(err.contains("schema_version"));
}

#[test]
fn gated_command_module_dispatch_and_usage_errors_work() {
    let dummy = DummyModule;
    let modules: [&dyn GatedCommandModule; 1] = [&dummy];

    let (code, out, _err) = invoke(&["dummy", "one", "two"], b"", &modules);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(out.trim(), "dummy:one,two");

    let (code, out, _err) = invoke(&["--help"], b"", &modules);
    assert_eq!(code, ExitCode::Ok);
    assert!(out.contains("Dummy gated command module"));

    let (code, _out, _err) = invoke(&[], b"", &modules);
    assert_eq!(code, ExitCode::UsageError);
}

//! Process-boundary integration tests for the `munio` binary.

#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn binary_version_json_exits_zero() {
    let out = Command::new(env!("CARGO_BIN_EXE_munio"))
        .args(["version", "--output", "json"])
        .output();
    assert!(out.is_ok());
    if let Ok(output) = out {
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("\"version\""));
        assert!(stdout.contains("\"munio\""));
    }
}

#[cfg(unix)]
#[test]
fn binary_rejects_non_utf8_argument_without_panicking() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let bad_arg = OsString::from_vec(vec![b'p', b'l', b'a', b'n', 0xff]);
    let out = Command::new(env!("CARGO_BIN_EXE_munio"))
        .arg("self")
        .arg("plan")
        .arg("inspect")
        .arg(bad_arg)
        .output();
    assert!(out.is_ok());
    if let Ok(output) = out {
        // MunioExitCode::UsageError is 2; must never panic with exit code 101.
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("not valid UTF-8"));
        assert!(!stderr.contains("panicked"));
    }
}

#[test]
fn binary_capability_resolve_exit_codes_match_documented_contract() {
    let cases: &[(&[&str], i32, Option<&str>)] = &[
        // Supported -> exit 0
        (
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
            0,
            Some(r#""outcome":"supported""#),
        ),
        // Partial -> exit 0
        (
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
            0,
            Some(r#""outcome":"partial""#),
        ),
        // UsageError -> exit 2
        (&["self", "capability", "resolve", "--capability"], 2, None),
        // UnknownCapability -> NotFound (exit 4)
        (
            &[
                "self",
                "capability",
                "resolve",
                "--capability",
                "NOPE-999",
                "--mode",
                "server",
                "--profile",
                "SP-LNX-PKG-X64",
            ],
            4,
            None,
        ),
        // UnknownProfile -> NotFound (exit 4)
        (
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
            4,
            None,
        ),
        // NotSupported (SP-LNX-IMG self-mode) -> PolicyRefused (exit 7)
        (
            &[
                "self",
                "capability",
                "resolve",
                "--capability",
                "DLV-005",
                "--mode",
                "self",
                "--profile",
                "SP-LNX-IMG",
            ],
            7,
            Some(r#""limit_id":"LIM-SP-NO-SELF-HOST""#),
        ),
        // NotSupported (SP-MAC-X64 remote-mode) -> PolicyRefused (exit 7)
        (
            &[
                "self",
                "capability",
                "resolve",
                "--capability",
                "DLV-005",
                "--mode",
                "remote",
                "--profile",
                "SP-MAC-X64",
            ],
            7,
            Some(r#""limit_id":"LIM-SP-MAC-X64-UNCLAIMED""#),
        ),
        // UnknownOsFamily -> PolicyRefused (exit 7)
        (
            &[
                "self",
                "capability",
                "resolve",
                "--capability",
                "MOD-011",
                "--mode",
                "self",
                "--os-family",
                "ios",
                "--release",
                "18",
                "--edition",
                "mobile",
                "--arch",
                "aarch64",
            ],
            7,
            None,
        ),
        // MissingIntegrationPrerequisite (default MDM state = unknown) -> PolicyRefused (exit 7)
        (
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
            7,
            None,
        ),
    ];

    for (args, expected_code, expected_stdout_substr) in cases {
        let out = Command::new(env!("CARGO_BIN_EXE_munio"))
            .args(*args)
            .output();
        assert!(out.is_ok(), "failed to spawn munio for {args:?}");
        if let Ok(output) = out {
            assert_eq!(
                output.status.code(),
                Some(*expected_code),
                "args={args:?} stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            if let Some(substr) = expected_stdout_substr {
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(
                    stdout.contains(substr),
                    "args={args:?} expected stdout containing {substr}, got: {stdout}"
                );
            } else {
                assert!(
                    output.stdout.is_empty(),
                    "args={args:?} expected empty stdout on error, got: {}",
                    String::from_utf8_lossy(&output.stdout)
                );
                assert!(
                    !output.stderr.is_empty(),
                    "args={args:?} expected diagnostic on stderr"
                );
            }
        }
    }
}

#[test]
fn binary_help_and_empty_option_values_match_contract() {
    let help = Command::new(env!("CARGO_BIN_EXE_munio"))
        .arg("--help")
        .output();
    assert!(help.is_ok());
    if let Ok(output) = help {
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("--schema-only"), "help: {stdout}");
        assert!(stdout.contains("--mdm-state"), "help: {stdout}");
    }

    let empty_cap = Command::new(env!("CARGO_BIN_EXE_munio"))
        .args([
            "self",
            "capability",
            "resolve",
            "--capability=",
            "--mode",
            "self",
            "--profile",
            "SP-LNX-PKG-X64",
        ])
        .output();
    assert!(empty_cap.is_ok());
    if let Ok(output) = empty_cap {
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("empty value"), "stderr: {stderr}");
    }
}

#[test]
fn binary_capability_resolve_double_dash_values_match_inline_and_separated_forms() {
    let pairs: &[(&str, &[&str], &[&str])] = &[
        (
            "--capability",
            &[
                "self",
                "capability",
                "resolve",
                "--capability=--mode",
                "--mode",
                "self",
                "--profile",
                "SP-LNX-PKG-X64",
            ],
            &[
                "self",
                "capability",
                "resolve",
                "--capability",
                "--mode",
                "self",
                "--profile",
                "SP-LNX-PKG-X64",
            ],
        ),
        (
            "--mode",
            &[
                "self",
                "capability",
                "resolve",
                "--capability",
                "MOD-011",
                "--mode=--x",
                "--profile",
                "SP-LNX-PKG-X64",
            ],
            &[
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
            "--capability",
            &["self", "capability", "resolve", "--capability=--mode"],
            &["self", "capability", "resolve", "--capability", "--mode"],
        ),
        (
            "--mode",
            &["self", "capability", "resolve", "--mode=--x"],
            &["self", "capability", "resolve", "--mode", "--x"],
        ),
    ];

    for (flag, inline_args, separated_args) in pairs {
        let inline_out = Command::new(env!("CARGO_BIN_EXE_munio"))
            .args(*inline_args)
            .output();
        let separated_out = Command::new(env!("CARGO_BIN_EXE_munio"))
            .args(*separated_args)
            .output();
        assert!(
            inline_out.is_ok(),
            "failed to spawn munio for {inline_args:?}"
        );
        assert!(
            separated_out.is_ok(),
            "failed to spawn munio for {separated_args:?}"
        );
        if let (Ok(inline), Ok(separated)) = (inline_out, separated_out) {
            let expected_stderr = format!("error: missing value for `{flag}`\n");
            assert_eq!(inline.status.code(), Some(2), "inline={inline_args:?}");
            assert_eq!(
                separated.status.code(),
                Some(2),
                "separated={separated_args:?}"
            );
            assert!(
                inline.stdout.is_empty(),
                "inline stdout must be empty: {}",
                String::from_utf8_lossy(&inline.stdout)
            );
            assert!(
                separated.stdout.is_empty(),
                "separated stdout must be empty: {}",
                String::from_utf8_lossy(&separated.stdout)
            );
            let inline_err = String::from_utf8_lossy(&inline.stderr);
            let separated_err = String::from_utf8_lossy(&separated.stderr);
            assert_eq!(inline_err, expected_stderr, "inline={inline_args:?}");
            assert_eq!(
                separated_err, expected_stderr,
                "separated={separated_args:?}"
            );
            assert_eq!(inline_err, separated_err);
        }
    }
}

#[test]
fn binary_evidence_verify_fails_closed_without_schema_only_opt_in()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::process::Stdio;

    fn write_stdin_allow_broken_pipe(
        stdin: &mut std::process::ChildStdin,
        data: &[u8],
    ) -> std::io::Result<()> {
        match stdin.write_all(data) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            Err(err) => Err(err),
        }
    }

    let sample = concat!(
        r#"{"schema_version":"0.2","record_id":"rec-proc-1","tenant_id":"tenant-1","#,
        r#""authority":{"source":"self","executed_via":"self-local","origin":"native"},"#,
        r#""critical_extensions":[],"signature":{"signer":"s","algorithm":"ml-dsa-65","#,
        r#""digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},"#,
        r#""subject":{"kind":"asset","id":"asset-1"},"profile":"compliance-assessment","#,
        r#""observation":{"method":"local","collected_at":"2026-12-01T00:00:00Z"},"#,
        r#""policy_revision_digest":"sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789","#,
        r#""check":{"check_id":"c1","pack_id":"p1","pack_version":"1.0"},"mappings":[],"#,
        r#""result":{"status":"pass","status_id":1}}"#
    );

    // Without --schema-only, `munio self evidence verify` MUST fail closed with exit 7 and empty stdout.
    // The child may exit immediately before reading stdin, so `BrokenPipe` on the parent write is expected.
    let mut refused_child = Command::new(env!("CARGO_BIN_EXE_munio"))
        .args(["self", "evidence", "verify", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = refused_child.stdin.take() {
        write_stdin_allow_broken_pipe(&mut stdin, sample.as_bytes())?;
    }
    let refused = refused_child.wait_with_output()?;
    assert_eq!(refused.status.code(), Some(7));
    assert!(refused.stdout.is_empty());
    let refused_err = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused_err.contains("signature_verification_unavailable"),
        "stderr: {refused_err}"
    );
    assert!(
        refused_err.contains("--schema-only"),
        "stderr: {refused_err}"
    );

    // With explicit --schema-only, structural validation succeeds and discloses unauthenticated state.
    let mut opt_in_child = Command::new(env!("CARGO_BIN_EXE_munio"))
        .args(["self", "evidence", "verify", "--schema-only", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = opt_in_child.stdin.take() {
        stdin.write_all(sample.as_bytes())?;
    }
    let opt_in = opt_in_child.wait_with_output()?;
    assert_eq!(opt_in.status.code(), Some(0));
    let opt_in_out = String::from_utf8_lossy(&opt_in.stdout);
    assert!(opt_in_out.contains(r#""status":"schema_valid_unauthenticated""#));
    assert!(opt_in_out.contains(r#""authenticated":false"#));

    Ok(())
}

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
            }
        }
    }
}

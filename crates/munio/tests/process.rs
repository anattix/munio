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

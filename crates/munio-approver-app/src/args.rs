//! OS-native CLI argument parsing and bounded numeric flag helpers.

use std::borrow::Cow;
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;

use munio_contracts::ids::{MunioExitCode, format_escaped_bounded};
use munio_trust_anchor::MAX_LOG_BYTES_CEILING;

use super::OutputFormat;
use super::output::emit_cli_error;
use super::principal::MAX_DISPLAY_BYTES;

pub(super) fn requested_output_format(args: &[OsString]) -> OutputFormat {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some(flag) = arg.to_str() {
            if flag == "-o" || flag == "--output" {
                return match iter.next().and_then(|v| v.to_str()) {
                    Some("json") => OutputFormat::Json,
                    _ => OutputFormat::Text,
                };
            }
            if let Some(val) = flag
                .strip_prefix("--output=")
                .or_else(|| flag.strip_prefix("-o="))
            {
                return if val == "json" {
                    OutputFormat::Json
                } else {
                    OutputFormat::Text
                };
            }
        }
    }
    OutputFormat::Text
}

#[cfg(any(windows, test))]
pub(super) fn split_wide_flag_units(units: &[u16]) -> Option<(Option<String>, &[u16])> {
    if units.first().copied() != Some(u16::from(b'-')) {
        return None;
    }
    let eq_idx = units.iter().position(|&u| u == u16::from(b'='))?;
    let flag = String::from_utf16(&units[..eq_idx]).ok();
    Some((flag, &units[eq_idx + 1..]))
}

pub(super) fn split_flag_arg<'a, Out: Write, ErrOut: Write>(
    raw_arg: &'a OsString,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<(Cow<'a, str>, Option<OsString>), MunioExitCode> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
        let bytes = raw_arg.as_bytes();
        if bytes.starts_with(b"-")
            && let Some(eq_idx) = bytes.iter().position(|&b| b == b'=')
        {
            let flag = std::str::from_utf8(&bytes[..eq_idx]).map_err(|_| {
                let lossy = raw_arg.to_string_lossy();
                let escaped = format_escaped_bounded(&lossy, MAX_DISPLAY_BYTES);
                emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("non-UTF-8 argument {escaped}"),
                )
            })?;
            let val = OsString::from_vec(bytes[eq_idx + 1..].to_vec());
            return Ok((Cow::Borrowed(flag), Some(val)));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
        let units: Vec<u16> = raw_arg.encode_wide().collect();
        if let Some((flag_opt, val_units)) = split_wide_flag_units(&units) {
            let flag = flag_opt.ok_or_else(|| {
                let lossy = raw_arg.to_string_lossy();
                let escaped = format_escaped_bounded(&lossy, MAX_DISPLAY_BYTES);
                emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("non-UTF-8 argument {escaped}"),
                )
            })?;
            let val = OsString::from_wide(val_units);
            return Ok((Cow::Owned(flag), Some(val)));
        }
    }
    let s = os_arg_to_str(raw_arg, "argument", error_format, stdout, stderr)?;
    #[cfg(not(any(unix, windows)))]
    if s.starts_with('-')
        && let Some((flag, val)) = s.split_once('=')
    {
        return Ok((Cow::Borrowed(flag), Some(OsString::from(val))));
    }
    Ok((Cow::Borrowed(s), None))
}

pub(super) fn reject_inline_flag_value<Out: Write, ErrOut: Write>(
    inline: Option<OsString>,
    flag: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<(), MunioExitCode> {
    if inline.is_some() {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("{flag} does not accept a value"),
        ));
    }
    Ok(())
}

pub(super) fn take_flag_str<Out: Write, ErrOut: Write>(
    inline: Option<OsString>,
    iter: &mut std::slice::Iter<'_, OsString>,
    flag: &str,
    label: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<String, MunioExitCode> {
    if let Some(val_os) = inline {
        let val = os_arg_to_str(&val_os, label, error_format, stdout, stderr)?;
        if val.is_empty() {
            return Err(emit_cli_error(
                error_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("missing value for {flag}"),
            ));
        }
        return Ok(val.to_owned());
    }
    next_flag_str(iter, flag, label, error_format, stdout, stderr).map(ToOwned::to_owned)
}

pub(super) fn take_flag_path<Out: Write, ErrOut: Write>(
    inline: Option<OsString>,
    iter: &mut std::slice::Iter<'_, OsString>,
    flag: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<PathBuf, MunioExitCode> {
    if let Some(val_os) = inline {
        if val_os.is_empty() {
            return Err(emit_cli_error(
                error_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("missing value for {flag}"),
            ));
        }
        return Ok(PathBuf::from(val_os));
    }
    next_flag_path(iter, flag, error_format, stdout, stderr)
}

pub(super) fn is_standalone_help(args: &[OsString]) -> bool {
    args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help" | "-h"))
}

pub(super) fn next_flag_str<'a, Out: Write, ErrOut: Write>(
    iter: &mut std::slice::Iter<'a, OsString>,
    flag: &str,
    label: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<&'a str, MunioExitCode> {
    let Some(val_os) = iter.next() else {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("missing value for {flag}"),
        ));
    };
    let val = os_arg_to_str(val_os, label, error_format, stdout, stderr)?;
    if val.is_empty() || val.starts_with('-') {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("missing value for {flag}"),
        ));
    }
    Ok(val)
}

pub(super) fn next_flag_path<Out: Write, ErrOut: Write>(
    iter: &mut std::slice::Iter<'_, OsString>,
    flag: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<PathBuf, MunioExitCode> {
    let Some(val) = iter.next() else {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("missing value for {flag}"),
        ));
    };
    if val.is_empty() || val.as_encoded_bytes().starts_with(b"-") {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("missing value for {flag}"),
        ));
    }
    Ok(PathBuf::from(val))
}

pub(super) fn ensure_flag_unset<T, Out: Write, ErrOut: Write>(
    slot: &Option<T>,
    flag: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<(), MunioExitCode> {
    if slot.is_some() {
        return Err(emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            &format!("duplicate {flag} flag"),
        ));
    }
    Ok(())
}

pub(super) fn os_arg_to_str<'a, Out: Write, ErrOut: Write>(
    arg: &'a OsString,
    label: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<&'a str, MunioExitCode> {
    match arg.to_str() {
        Some(s) => Ok(s),
        None => {
            let lossy = arg.to_string_lossy();
            let escaped = format_escaped_bounded(&lossy, MAX_DISPLAY_BYTES);
            Err(emit_cli_error(
                error_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("non-UTF-8 {label} {escaped}"),
            ))
        }
    }
}

pub(super) fn parse_max_log_bytes<Out: Write, ErrOut: Write>(
    raw: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<u64, MunioExitCode> {
    let valid_digits =
        !raw.is_empty() && !raw.starts_with('0') && raw.bytes().all(|b| b.is_ascii_digit());
    if valid_digits
        && let Ok(n) = raw.parse::<u64>()
        && n <= MAX_LOG_BYTES_CEILING
    {
        return Ok(n);
    }
    let escaped = format_escaped_bounded(raw, MAX_DISPLAY_BYTES);
    Err(emit_cli_error(
        error_format,
        stdout,
        stderr,
        MunioExitCode::UsageError,
        "usage_error",
        &format!(
            "invalid --max-log-bytes value {escaped} (expected positive integer <= {MAX_LOG_BYTES_CEILING})"
        ),
    ))
}

pub(super) fn parse_positive_sequence<Out: Write, ErrOut: Write>(
    raw: &str,
    flag: &str,
    error_format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<u64, MunioExitCode> {
    let canonical_digits =
        !raw.is_empty() && !raw.starts_with('0') && raw.bytes().all(|b| b.is_ascii_digit());
    if canonical_digits
        && let Ok(n) = raw.parse::<u64>()
        && n >= 1
    {
        return Ok(n);
    }
    let escaped = format_escaped_bounded(raw, MAX_DISPLAY_BYTES);
    Err(emit_cli_error(
        error_format,
        stdout,
        stderr,
        MunioExitCode::UsageError,
        "usage_error",
        &format!("invalid {flag} value {escaped} (expected positive canonical integer >= 1)"),
    ))
}

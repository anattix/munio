//! Command-line composition root for Munio.
//!
//! `munio-cli` wires `munio-contracts`, `munio-kernel`, and `munio-crypto` behind a stable
//! command tree and [`GatedCommandModule`] extension boundary so feature modules remain
//! decoupled from the thin `munio` binary root.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::ExitCode;
use munio_contracts::mcj1::JsonValue;
use munio_contracts::plan::PLAN_SCHEMA_VERSION;
use munio_crypto::digest::{digest_plan_canonical, sha256};
use munio_kernel::planner::validate_plan_bytes;

/// Borrowed IO streams passed into CLI command handlers for deterministic testing.
pub struct CliIo<'a> {
    /// Standard input stream.
    pub stdin: &'a mut dyn Read,
    /// Standard output stream.
    pub stdout: &'a mut dyn Write,
    /// Standard error stream.
    pub stderr: &'a mut dyn Write,
}

/// Extension trait for optional or feature-gated CLI command modules.
pub trait GatedCommandModule {
    /// Top-level command name routed to this module.
    fn name(&self) -> &'static str;

    /// One-line help summary displayed in top-level usage text.
    fn summary(&self) -> &'static str;

    /// Execute the module with remaining command arguments.
    fn execute(&self, args: &[String], io: &mut CliIo<'_>) -> ExitCode;
}

/// Execute the CLI against process arguments and standard OS streams.
#[must_use]
pub fn run(modules: &[&dyn GatedCommandModule]) -> ExitCode {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let mut streams = CliIo {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let mut args = Vec::new();
    for raw_arg in std::env::args_os().skip(1) {
        let Ok(arg) = raw_arg.into_string() else {
            let _ = writeln!(
                streams.stderr,
                "error: command-line argument is not valid UTF-8"
            );
            return ExitCode::UsageError;
        };
        args.push(arg);
    }
    run_with_args(&args, modules, &mut streams)
}

/// Execute the CLI with explicit arguments and injected IO streams.
#[must_use]
pub fn run_with_args(
    args: &[String],
    modules: &[&dyn GatedCommandModule],
    io: &mut CliIo<'_>,
) -> ExitCode {
    let Some((first, rest)) = args.split_first() else {
        let _ = write_usage(io.stderr, modules);
        return ExitCode::UsageError;
    };

    match first.as_str() {
        "-h" | "--help" | "help" => {
            if write_usage(io.stdout, modules).is_err() {
                return ExitCode::GeneralError;
            }
            ExitCode::Ok
        }
        "version" => handle_version(rest, io),
        "self" => handle_self(rest, io),
        other => {
            for module in modules {
                if module.name() == other {
                    return module.execute(rest, io);
                }
            }
            let _ = writeln!(io.stderr, "error: unknown command `{other}`");
            let _ = write_usage(io.stderr, modules);
            ExitCode::UsageError
        }
    }
}

fn write_usage(out: &mut dyn Write, modules: &[&dyn GatedCommandModule]) -> io::Result<()> {
    writeln!(out, "Usage: munio <command> [args...]")?;
    writeln!(out)?;
    writeln!(out, "Commands:")?;
    writeln!(
        out,
        "  version [--output text|json]                 Print Munio version metadata"
    )?;
    writeln!(
        out,
        "  self plan inspect <path|->                   Canonicalize and inspect a plan"
    )?;
    writeln!(
        out,
        "  self plan validate <path|-> [--expected-sha512 <hex>]  Validate a plan and optional digest"
    )?;
    for module in modules {
        writeln!(out, "  {:<44} {}", module.name(), module.summary())?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

fn handle_version(args: &[String], io: &mut CliIo<'_>) -> ExitCode {
    let mut format = OutputFormat::Text;
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--output" | "-o" => {
                let Some(val) = args.get(idx + 1) else {
                    let _ = writeln!(io.stderr, "error: missing value for --output");
                    return ExitCode::UsageError;
                };
                match parse_output_format(val) {
                    Some(parsed) => format = parsed,
                    None => {
                        let _ = writeln!(
                            io.stderr,
                            "error: unsupported output format `{val}` (expected `text` or `json`)"
                        );
                        return ExitCode::UsageError;
                    }
                }
                idx += 2;
            }
            arg if arg.starts_with("--output=") => {
                let val = &arg["--output=".len()..];
                match parse_output_format(val) {
                    Some(parsed) => format = parsed,
                    None => {
                        let _ = writeln!(
                            io.stderr,
                            "error: unsupported output format `{val}` (expected `text` or `json`)"
                        );
                        return ExitCode::UsageError;
                    }
                }
                idx += 1;
            }
            unknown => {
                let _ = writeln!(io.stderr, "error: unexpected argument `{unknown}`");
                return ExitCode::UsageError;
            }
        }
    }

    let version = env!("CARGO_PKG_VERSION");
    match format {
        OutputFormat::Text => {
            if writeln!(io.stdout, "munio {version}").is_err() {
                return ExitCode::GeneralError;
            }
            ExitCode::Ok
        }
        OutputFormat::Json => {
            let mut obj = BTreeMap::new();
            obj.insert("name".to_owned(), JsonValue::String("munio".to_owned()));
            obj.insert("version".to_owned(), JsonValue::String(version.to_owned()));
            obj.insert(
                "plan_schema_version".to_owned(),
                JsonValue::Int(PLAN_SCHEMA_VERSION),
            );
            write_json_line(io.stdout, &JsonValue::Object(obj))
        }
    }
}

fn parse_output_format(raw: &str) -> Option<OutputFormat> {
    match raw {
        "text" => Some(OutputFormat::Text),
        "json" => Some(OutputFormat::Json),
        _ => None,
    }
}

fn handle_self(args: &[String], io: &mut CliIo<'_>) -> ExitCode {
    let Some((sub, rest)) = args.split_first() else {
        let _ = writeln!(
            io.stderr,
            "error: expected subcommand after `self` (e.g. `plan`)"
        );
        return ExitCode::UsageError;
    };
    if sub != "plan" {
        let _ = writeln!(io.stderr, "error: unknown `self` subcommand `{sub}`");
        return ExitCode::UsageError;
    }

    let Some((action, action_args)) = rest.split_first() else {
        let _ = writeln!(
            io.stderr,
            "error: expected `inspect` or `validate` after `self plan`"
        );
        return ExitCode::UsageError;
    };

    match action.as_str() {
        "inspect" => handle_plan_inspect(action_args, io),
        "validate" => handle_plan_validate(action_args, io),
        other => {
            let _ = writeln!(io.stderr, "error: unknown `self plan` action `{other}`");
            ExitCode::UsageError
        }
    }
}

fn read_input_bytes(path_arg: &str, io: &mut CliIo<'_>) -> Result<Vec<u8>, ExitCode> {
    if path_arg == "-" {
        let mut buf = Vec::new();
        if let Err(err) = io.stdin.read_to_end(&mut buf) {
            let _ = writeln!(io.stderr, "error: failed to read stdin: {err}");
            return Err(ExitCode::GeneralError);
        }
        return Ok(buf);
    }
    match fs::read(path_arg) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let _ = writeln!(io.stderr, "error: plan file not found: `{path_arg}`");
            Err(ExitCode::NotFound)
        }
        Err(err) => {
            let _ = writeln!(io.stderr, "error: failed to read `{path_arg}`: {err}");
            Err(ExitCode::GeneralError)
        }
    }
}

fn handle_plan_inspect(args: &[String], io: &mut CliIo<'_>) -> ExitCode {
    if args.len() != 1 {
        let _ = writeln!(io.stderr, "error: usage: munio self plan inspect <path|->");
        return ExitCode::UsageError;
    }
    let raw = match read_input_bytes(&args[0], io) {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };

    let compiled = match validate_plan_bytes(&raw) {
        Ok(plan) => plan,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: {err}");
            return ExitCode::ValidationError;
        }
    };

    let canonical_sha512 = digest_plan_canonical(&compiled.canonical_bytes);
    let canonical_sha256 = sha256(&compiled.canonical_bytes);
    let canonical_str = match String::from_utf8(compiled.canonical_bytes) {
        Ok(s) => s,
        Err(_) => {
            let _ = writeln!(io.stderr, "error: canonical bytes were not valid UTF-8");
            return ExitCode::GeneralError;
        }
    };

    let mut obj = BTreeMap::new();
    obj.insert(
        "schema_version".to_owned(),
        JsonValue::Int(compiled.snapshot.schema_version),
    );
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(compiled.snapshot.tenant_id.as_str().to_owned()),
    );
    obj.insert(
        "plan_id".to_owned(),
        JsonValue::String(compiled.snapshot.plan_id),
    );
    let action_count = i64::try_from(compiled.snapshot.actions.len()).unwrap_or(i64::MAX);
    obj.insert("action_count".to_owned(), JsonValue::Int(action_count));
    obj.insert(
        "canonical_sha512".to_owned(),
        JsonValue::String(canonical_sha512.to_hex()),
    );
    obj.insert(
        "canonical_sha256".to_owned(),
        JsonValue::String(canonical_sha256.to_hex()),
    );
    obj.insert(
        "canonical_json".to_owned(),
        JsonValue::String(canonical_str),
    );

    write_json_line(io.stdout, &JsonValue::Object(obj))
}

fn handle_plan_validate(args: &[String], io: &mut CliIo<'_>) -> ExitCode {
    let Some((path_arg, rest)) = args.split_first() else {
        let _ = writeln!(
            io.stderr,
            "error: usage: munio self plan validate <path|-> [--expected-sha512 <hex>]"
        );
        return ExitCode::UsageError;
    };

    let mut expected_sha512: Option<Sha512Digest> = None;
    let mut idx = 0usize;
    while idx < rest.len() {
        match rest[idx].as_str() {
            "--expected-sha512" => {
                let Some(hex) = rest.get(idx + 1) else {
                    let _ = writeln!(io.stderr, "error: missing value for --expected-sha512");
                    return ExitCode::UsageError;
                };
                match Sha512Digest::from_hex(hex) {
                    Ok(digest) => expected_sha512 = Some(digest),
                    Err(err) => {
                        let _ = writeln!(io.stderr, "error: invalid --expected-sha512: {err}");
                        return ExitCode::ValidationError;
                    }
                }
                idx += 2;
            }
            unknown => {
                let _ = writeln!(io.stderr, "error: unexpected argument `{unknown}`");
                return ExitCode::UsageError;
            }
        }
    }

    let raw = match read_input_bytes(path_arg, io) {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };

    let compiled = match validate_plan_bytes(&raw) {
        Ok(plan) => plan,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: {err}");
            return ExitCode::ValidationError;
        }
    };

    let computed = digest_plan_canonical(&compiled.canonical_bytes);
    if let Some(expected) = expected_sha512
        && computed != expected
    {
        let _ = writeln!(
            io.stderr,
            "error: canonical SHA-512 digest mismatch (expected {}, got {})",
            expected.to_hex(),
            computed.to_hex()
        );
        return ExitCode::ValidationError;
    }

    let mut obj = BTreeMap::new();
    obj.insert("status".to_owned(), JsonValue::String("valid".to_owned()));
    obj.insert(
        "plan_id".to_owned(),
        JsonValue::String(compiled.snapshot.plan_id),
    );
    obj.insert(
        "canonical_sha512".to_owned(),
        JsonValue::String(computed.to_hex()),
    );
    write_json_line(io.stdout, &JsonValue::Object(obj))
}

fn write_json_line(out: &mut dyn Write, value: &JsonValue) -> ExitCode {
    match value.to_canonical_string() {
        Ok(rendered) => {
            if writeln!(out, "{rendered}").is_err() {
                return ExitCode::GeneralError;
            }
            ExitCode::Ok
        }
        Err(_) => ExitCode::GeneralError,
    }
}

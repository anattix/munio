//! Command-line composition root for Munio.
//!
//! `munio-cli` wires `munio-contracts`, `munio-kernel`, `munio-crypto`, `munio-evidence`,
//! `munio-authz`, and `munio-support-profiles` behind a stable command tree and
//! [`GatedCommandModule`] extension boundary so feature modules remain decoupled from the thin
//! `munio` binary root.
//!
//! # Security
//!
//! `munio self plan validate --authz-input ...` operates as a **caller-attested preflight gate**:
//! it enforces fail-closed cryptographic consistency between the supplied authorization snapshot,
//! the explicit `--expected-policy-sha256` / `--expected-schema-sha256` /
//! `--expected-entities-sha256` pins, and the target plan identity, action, and tenant. Callers
//! MUST source the expected digest pins from a trusted channel (such as signed policy metadata or
//! CI configuration) and authenticate the principal and environment at their own trust boundary.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

use munio_authz::{AuthzInput, EntityUid, SnapshotRevisions, evaluate as evaluate_authz};
use munio_contracts::authz::{AuthzDecision, AuthzDenyReason};
use munio_contracts::digest::{
    CAS_OBJECT_DIGEST_PROFILE, PLAN_CANONICAL_DIGEST_PROFILE, Sha256Digest, Sha512Digest,
};
use munio_contracts::ids::{MunioExitCode, format_escaped_bounded, is_canonical_identifier};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_NODES, MCJ1_MAX_SAFE_INT, MCJ1_MAX_STRING_BYTES};
use munio_contracts::plan::PLAN_SCHEMA_VERSION;
use munio_contracts::protection::PayloadClass;
use munio_crypto::digest::{digest_cas_object, digest_plan_canonical, try_sha256_domain};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, SignatureDomain, SuiteCategory, SuiteId, negotiate_suite,
    validate_envelope_policy, validate_signature_policy,
};
use munio_crypto::roles::{ArtifactCryptoProfile, CryptoRole};
use munio_evidence::ocsf::{JsonBudgetUsage, measure_object_budget, project_to_ocsf};
use munio_evidence::verifier::validate_evidence_schema_bytes;
use munio_kernel::authz_gate::decide_record;
use munio_kernel::planner::validate_plan_bytes;
use munio_support_profiles::register::{
    IntegrationContext, MdmPrerequisiteState, OperatingMode, TargetDescriptor, TargetError,
};
use munio_support_profiles::resolver::{
    ResolutionOutcome, resolve_capability_for_target_with_profile, resolve_capability_with_profile,
};

/// Maximum plan or evidence input size accepted from a file or stdin (16 MiB).
pub const MAX_PLAN_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum authorization input size accepted from a file or stdin (512 KiB, twice the hard
/// canonical MCJ-1 authorization input budget to accommodate whitespace and pretty-printed JSON).
pub const MAX_AUTHZ_INPUT_BYTES: u64 = (munio_authz::HARD_MAX_INPUT_BYTES as u64) * 2;

/// Required authorization action identifier for `self plan validate --authz-input`.
const PLAN_VALIDATE_AUTHZ_ACTION_ID: &str = "validate";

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
    fn execute(&self, args: &[String], io: &mut CliIo<'_>) -> MunioExitCode;
}

/// Execute the CLI against process arguments and standard OS streams.
#[must_use]
pub fn run(modules: &[&dyn GatedCommandModule]) -> MunioExitCode {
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
            return MunioExitCode::UsageError;
        };
        args.push(arg);
    }
    run_with_args(&args, modules, &mut streams)
}

/// Built-in top-level command names reserved by the CLI core.
const BUILTIN_COMMANDS: [&str; 5] = ["-h", "--help", "help", "version", "self"];

fn validate_module_registry(modules: &[&dyn GatedCommandModule]) -> Result<(), String> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for module in modules {
        let name = module.name();
        if !is_canonical_identifier(name) {
            let safe = format_escaped_bounded(name, 64);
            return Err(format!("invalid gated module command name `{safe}`"));
        }
        if BUILTIN_COMMANDS.contains(&name) {
            return Err(format!(
                "gated module command `{name}` collides with a built-in command"
            ));
        }
        if !seen.insert(name) {
            return Err(format!("duplicate gated module command `{name}`"));
        }
    }
    Ok(())
}

/// Execute the CLI with explicit arguments and injected IO streams.
#[must_use]
pub fn run_with_args(
    args: &[String],
    modules: &[&dyn GatedCommandModule],
    io: &mut CliIo<'_>,
) -> MunioExitCode {
    if let Err(err) = validate_module_registry(modules) {
        let _ = writeln!(io.stderr, "error: {err}");
        return MunioExitCode::GeneralError;
    }

    let Some((first, rest)) = args.split_first() else {
        let _ = write_usage(io.stderr, modules);
        return MunioExitCode::UsageError;
    };

    match first.as_str() {
        "-h" | "--help" | "help" => {
            if let Err(err) = write_usage(io.stdout, modules) {
                let _ = writeln!(io.stderr, "error: failed to write usage output: {err}");
                return MunioExitCode::GeneralError;
            }
            MunioExitCode::Ok
        }
        "version" => handle_version(rest, io),
        "self" => handle_self(rest, io),
        other => {
            for module in modules {
                if module.name() == other {
                    return module.execute(rest, io);
                }
            }
            let safe = format_escaped_bounded(other, 128);
            let _ = writeln!(io.stderr, "error: unknown command `{safe}`");
            let _ = write_usage(io.stderr, modules);
            MunioExitCode::UsageError
        }
    }
}

fn write_usage(out: &mut dyn Write, modules: &[&dyn GatedCommandModule]) -> io::Result<()> {
    writeln!(out, "Usage: munio <command> [args...]")?;
    writeln!(out)?;
    writeln!(out, "Commands:")?;
    writeln!(
        out,
        "  version [-o|--output text|json]              Print Munio version metadata"
    )?;
    writeln!(
        out,
        "  self plan inspect [--] <path|->              Canonicalize and inspect a plan"
    )?;
    writeln!(
        out,
        "  self plan validate [--expected-sha512 <hex>] [--authz-input <path|-> --expected-policy-sha256 <hex> --expected-schema-sha256 <hex> --expected-entities-sha256 <hex>] [--] <path|->  Validate a plan (domain-separated {PLAN_CANONICAL_DIGEST_PROFILE} SHA-512; --authz-input is a caller-attested preflight requiring trusted expected pins)"
    )?;
    writeln!(
        out,
        "  self evidence verify [--schema-only] [--ocsf] [--] <path|->  Verify evidence (fail-closed; --schema-only for unauthenticated validation)"
    )?;
    writeln!(
        out,
        "  self capability resolve --capability <id> --mode <m> (--profile <p> | --os-family <f> --release <r> --edition <e> --arch <a>) [--mdm-state <state>]  Resolve a capability"
    )?;
    writeln!(
        out,
        "  self crypto profiles                         List cryptographic profiles, suites, and stop-gate status"
    )?;
    writeln!(
        out,
        "  self crypto inspect (--suite <id> | --role <role> | --artifact-profile <p>)  Inspect a suite, role, or artifact profile"
    )?;
    writeln!(
        out,
        "  self crypto validate --profile <p> --suite <s> (--payload-class <c> | --domain <d>) [--profile-epoch <n>] [--assurance-label <l>] [--allow-unavailable]  Validate cryptographic policy (genesis-only offline; non-genesis or exception-scoped suites require signed governance verification)"
    )?;
    writeln!(
        out,
        "  self crypto negotiate --profile <p> --category <cat> --local <csv> --peer <csv> [--allow-unavailable]  Negotiate strongest common suite"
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

fn handle_version(args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
    let mut format: Option<OutputFormat> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--output" | "-o" => {
                if format.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --output option");
                    return MunioExitCode::UsageError;
                }
                let Some(val) = args.get(idx + 1) else {
                    let _ = writeln!(io.stderr, "error: missing value for --output");
                    return MunioExitCode::UsageError;
                };
                match parse_output_format(val) {
                    Some(parsed) => format = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(
                            io.stderr,
                            "error: unsupported output format `{safe}` (expected `text` or `json`)"
                        );
                        return MunioExitCode::UsageError;
                    }
                }
                idx += 2;
            }
            arg if arg.starts_with("--output=") => {
                if format.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --output option");
                    return MunioExitCode::UsageError;
                }
                let val = &arg["--output=".len()..];
                match parse_output_format(val) {
                    Some(parsed) => format = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(
                            io.stderr,
                            "error: unsupported output format `{safe}` (expected `text` or `json`)"
                        );
                        return MunioExitCode::UsageError;
                    }
                }
                idx += 1;
            }
            unknown => {
                let safe = format_escaped_bounded(unknown, 128);
                let _ = writeln!(io.stderr, "error: unexpected argument `{safe}`");
                return MunioExitCode::UsageError;
            }
        }
    }

    let format = format.unwrap_or(OutputFormat::Text);
    let version = env!("CARGO_PKG_VERSION");
    match format {
        OutputFormat::Text => {
            if let Err(err) = writeln!(io.stdout, "munio {version}") {
                let _ = writeln!(io.stderr, "error: failed to write version output: {err}");
                return MunioExitCode::GeneralError;
            }
            MunioExitCode::Ok
        }
        OutputFormat::Json => {
            let mut obj = BTreeMap::new();
            obj.insert("name".to_owned(), JsonValue::String("munio".to_owned()));
            obj.insert("version".to_owned(), JsonValue::String(version.to_owned()));
            obj.insert(
                "plan_schema_version".to_owned(),
                JsonValue::Int(PLAN_SCHEMA_VERSION),
            );
            write_json_line(io, &JsonValue::Object(obj))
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

fn handle_self(args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
    let Some((sub, rest)) = args.split_first() else {
        let _ = writeln!(
            io.stderr,
            "error: expected subcommand after `self` (`plan`, `evidence`, `capability`, or `crypto`)"
        );
        return MunioExitCode::UsageError;
    };
    match sub.as_str() {
        "plan" => {
            let Some((action, action_args)) = rest.split_first() else {
                let _ = writeln!(
                    io.stderr,
                    "error: expected `inspect` or `validate` after `self plan`"
                );
                return MunioExitCode::UsageError;
            };
            match action.as_str() {
                "inspect" => handle_plan_inspect(action_args, io),
                "validate" => handle_plan_validate(action_args, io),
                other => {
                    let safe = format_escaped_bounded(other, 128);
                    let _ = writeln!(io.stderr, "error: unknown `self plan` action `{safe}`");
                    MunioExitCode::UsageError
                }
            }
        }
        "evidence" => {
            let Some((action, action_args)) = rest.split_first() else {
                let _ = writeln!(io.stderr, "error: expected `verify` after `self evidence`");
                return MunioExitCode::UsageError;
            };
            match action.as_str() {
                "verify" => handle_evidence_verify(action_args, io),
                other => {
                    let safe = format_escaped_bounded(other, 128);
                    let _ = writeln!(io.stderr, "error: unknown `self evidence` action `{safe}`");
                    MunioExitCode::UsageError
                }
            }
        }
        "capability" => {
            let Some((action, action_args)) = rest.split_first() else {
                let _ = writeln!(
                    io.stderr,
                    "error: expected `resolve` after `self capability`"
                );
                return MunioExitCode::UsageError;
            };
            match action.as_str() {
                "resolve" => handle_capability_resolve(action_args, io),
                other => {
                    let safe = format_escaped_bounded(other, 128);
                    let _ = writeln!(
                        io.stderr,
                        "error: unknown `self capability` action `{safe}`"
                    );
                    MunioExitCode::UsageError
                }
            }
        }
        "crypto" => {
            let Some((action, action_args)) = rest.split_first() else {
                let _ = writeln!(
                    io.stderr,
                    "error: expected `profiles`, `inspect`, `validate`, or `negotiate` after `self crypto`"
                );
                return MunioExitCode::UsageError;
            };
            match action.as_str() {
                "profiles" => handle_crypto_profiles(action_args, io),
                "inspect" => handle_crypto_inspect(action_args, io),
                "validate" => handle_crypto_validate(action_args, io),
                "negotiate" => handle_crypto_negotiate(action_args, io),
                other => {
                    let safe = format_escaped_bounded(other, 128);
                    let _ = writeln!(io.stderr, "error: unknown `self crypto` action `{safe}`");
                    MunioExitCode::UsageError
                }
            }
        }
        other => {
            let safe = format_escaped_bounded(other, 128);
            let _ = writeln!(io.stderr, "error: unknown `self` subcommand `{safe}`");
            MunioExitCode::UsageError
        }
    }
}

/// Open `path` read-only with `O_NONBLOCK` so FIFOs/named pipes cannot stall the CLI before
/// metadata inspection.
///
/// Supported Unix targets (explicitly verified ABI values):
/// - Linux: `x86_64`, `x86`, `aarch64`, `arm`, `riscv64`, `s390x`, `powerpc64` (`0o4000`)
/// - Apple / BSD: `macos`, `ios`, `freebsd`, `openbsd`, `netbsd`, `dragonfly` (`0x0004`)
///
/// Unverified Unix targets fail closed at compile time (`compile_error!`). Listed non-host
/// targets require executing the timeout-bounded FIFO integration test before target activation
/// (per `ci/matrix.toml`).
#[cfg(unix)]
fn open_nonblocking_readonly(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "powerpc64"
        )
    ))]
    const O_NONBLOCK: i32 = 0o4000;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const O_NONBLOCK: i32 = 0x0004;
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "powerpc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    compile_error!("O_NONBLOCK constant is not verified for this Unix target");

    OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
}

#[cfg(not(unix))]
fn open_nonblocking_readonly(path: &Path) -> io::Result<File> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "input path must be a regular file",
        ));
    }
    OpenOptions::new().read(true).open(path)
}

fn read_input_bytes(
    path_arg: &str,
    input_kind: &str,
    max_bytes: u64,
    io: &mut CliIo<'_>,
) -> Result<Vec<u8>, MunioExitCode> {
    if path_arg == "-" {
        let mut buf = Vec::new();
        let mut limited = (&mut io.stdin).take(max_bytes.saturating_add(1));
        if let Err(err) = limited.read_to_end(&mut buf) {
            let _ = writeln!(io.stderr, "error: failed to read stdin: {err}");
            return Err(MunioExitCode::GeneralError);
        }
        if (buf.len() as u64) > max_bytes {
            let _ = writeln!(
                io.stderr,
                "error: {input_kind} input from stdin exceeds maximum size of {max_bytes} bytes"
            );
            return Err(MunioExitCode::ValidationError);
        }
        return Ok(buf);
    }

    let safe_path = format_escaped_bounded(path_arg, 128);
    let file = match open_nonblocking_readonly(Path::new(path_arg)) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let _ = writeln!(
                io.stderr,
                "error: {input_kind} file not found: `{safe_path}`"
            );
            return Err(MunioExitCode::NotFound);
        }
        Err(err) if err.kind() == ErrorKind::InvalidInput => {
            let _ = writeln!(
                io.stderr,
                "error: {input_kind} input `{safe_path}` must be a regular file"
            );
            return Err(MunioExitCode::ValidationError);
        }
        Err(err) => {
            let _ = writeln!(io.stderr, "error: failed to open `{safe_path}`: {err}");
            return Err(MunioExitCode::GeneralError);
        }
    };

    let metadata = match file.metadata() {
        Ok(meta) => meta,
        Err(err) => {
            let _ = writeln!(
                io.stderr,
                "error: failed to inspect `{safe_path}` metadata: {err}"
            );
            return Err(MunioExitCode::GeneralError);
        }
    };
    if !metadata.is_file() {
        let _ = writeln!(
            io.stderr,
            "error: {input_kind} input `{safe_path}` must be a regular file"
        );
        return Err(MunioExitCode::ValidationError);
    }
    if metadata.len() > max_bytes {
        let _ = writeln!(
            io.stderr,
            "error: {input_kind} file `{safe_path}` exceeds maximum size of {max_bytes} bytes"
        );
        return Err(MunioExitCode::ValidationError);
    }

    let mut buf = Vec::new();
    let mut limited = file.take(max_bytes.saturating_add(1));
    if let Err(err) = limited.read_to_end(&mut buf) {
        let _ = writeln!(io.stderr, "error: failed to read `{safe_path}`: {err}");
        return Err(MunioExitCode::GeneralError);
    }
    if (buf.len() as u64) > max_bytes {
        let _ = writeln!(
            io.stderr,
            "error: {input_kind} file `{safe_path}` exceeds maximum size of {max_bytes} bytes"
        );
        return Err(MunioExitCode::ValidationError);
    }
    Ok(buf)
}

fn handle_plan_inspect(args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
    let path_arg = match args {
        [single] if single == "-" || !single.starts_with('-') => single.as_str(),
        [sep, path] if sep == "--" => path.as_str(),
        _ => {
            let _ = writeln!(
                io.stderr,
                "error: usage: munio self plan inspect [--] <path|->"
            );
            return MunioExitCode::UsageError;
        }
    };
    let raw = match read_input_bytes(path_arg, "plan", MAX_PLAN_INPUT_BYTES, io) {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };

    let compiled = match validate_plan_bytes(&raw) {
        Ok(plan) => plan,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: {err}");
            return MunioExitCode::ValidationError;
        }
    };

    let Ok(action_count) = i64::try_from(compiled.snapshot().actions.len()) else {
        let _ = writeln!(io.stderr, "error: action count exceeds safe integer range");
        return MunioExitCode::ValidationError;
    };
    if action_count > MCJ1_MAX_SAFE_INT {
        let _ = writeln!(
            io.stderr,
            "error: action count exceeds MCJ-1 safe integer range"
        );
        return MunioExitCode::ValidationError;
    }

    let plan_canonical_sha512 = digest_plan_canonical(compiled.canonical_bytes());
    let cas_object_sha256 = digest_cas_object(compiled.canonical_bytes());
    let (snapshot, canonical_str) = compiled.into_parts();

    let envelope_max_string_bytes = MCJ1_MAX_STRING_BYTES
        .saturating_add(canonical_str.len())
        .saturating_add(4096);

    let mut obj = BTreeMap::new();
    obj.insert(
        "schema_version".to_owned(),
        JsonValue::Int(snapshot.schema_version),
    );
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(snapshot.tenant_id.as_str().to_owned()),
    );
    obj.insert("plan_id".to_owned(), JsonValue::String(snapshot.plan_id));
    obj.insert("action_count".to_owned(), JsonValue::Int(action_count));
    obj.insert(
        "digest_profile".to_owned(),
        JsonValue::String(PLAN_CANONICAL_DIGEST_PROFILE.to_owned()),
    );
    obj.insert(
        "plan_canonical_sha512".to_owned(),
        JsonValue::String(plan_canonical_sha512.to_hex()),
    );
    obj.insert(
        "cas_digest_profile".to_owned(),
        JsonValue::String(CAS_OBJECT_DIGEST_PROFILE.to_owned()),
    );
    obj.insert(
        "cas_object_sha256".to_owned(),
        JsonValue::String(cas_object_sha256.to_hex()),
    );
    obj.insert(
        "canonical_json".to_owned(),
        JsonValue::String(canonical_str),
    );

    write_json_line_with_max_string_bytes(io, &JsonValue::Object(obj), envelope_max_string_bytes)
}

fn parse_sha256_flag(
    flag_name: &str,
    hex: &str,
    slot: &mut Option<Sha256Digest>,
    stderr: &mut dyn Write,
) -> Result<(), MunioExitCode> {
    if slot.is_some() {
        let _ = writeln!(stderr, "error: duplicate {flag_name} flag");
        return Err(MunioExitCode::UsageError);
    }
    match Sha256Digest::from_hex(hex) {
        Ok(digest) => {
            *slot = Some(digest);
            Ok(())
        }
        Err(err) => {
            let _ = writeln!(stderr, "error: invalid {flag_name}: {err}");
            Err(MunioExitCode::UsageError)
        }
    }
}

fn handle_plan_validate(args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
    let mut path_arg: Option<&str> = None;
    let mut expected_sha512: Option<Sha512Digest> = None;
    let mut authz_input_arg: Option<&str> = None;
    let mut expected_policy_sha256: Option<Sha256Digest> = None;
    let mut expected_schema_sha256: Option<Sha256Digest> = None;
    let mut expected_entities_sha256: Option<Sha256Digest> = None;
    let mut end_of_options = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !end_of_options && arg == "--" {
            end_of_options = true;
            idx += 1;
        } else if !end_of_options && arg == "--expected-sha512" {
            if expected_sha512.is_some() {
                let _ = writeln!(io.stderr, "error: duplicate --expected-sha512 flag");
                return MunioExitCode::UsageError;
            }
            let Some(hex) = args.get(idx + 1) else {
                let _ = writeln!(io.stderr, "error: missing value for --expected-sha512");
                return MunioExitCode::UsageError;
            };
            match Sha512Digest::from_hex(hex) {
                Ok(digest) => expected_sha512 = Some(digest),
                Err(err) => {
                    let _ = writeln!(io.stderr, "error: invalid --expected-sha512: {err}");
                    return MunioExitCode::UsageError;
                }
            }
            idx += 2;
        } else if !end_of_options && let Some(hex) = arg.strip_prefix("--expected-sha512=") {
            if expected_sha512.is_some() {
                let _ = writeln!(io.stderr, "error: duplicate --expected-sha512 flag");
                return MunioExitCode::UsageError;
            }
            match Sha512Digest::from_hex(hex) {
                Ok(digest) => expected_sha512 = Some(digest),
                Err(err) => {
                    let _ = writeln!(io.stderr, "error: invalid --expected-sha512: {err}");
                    return MunioExitCode::UsageError;
                }
            }
            idx += 1;
        } else if !end_of_options && arg == "--authz-input" {
            if authz_input_arg.is_some() {
                let _ = writeln!(io.stderr, "error: duplicate --authz-input flag");
                return MunioExitCode::UsageError;
            }
            let Some(val) = args.get(idx + 1) else {
                let _ = writeln!(io.stderr, "error: missing value for --authz-input");
                return MunioExitCode::UsageError;
            };
            if val.is_empty() {
                let _ = writeln!(io.stderr, "error: empty value for --authz-input");
                return MunioExitCode::UsageError;
            }
            authz_input_arg = Some(val.as_str());
            idx += 2;
        } else if !end_of_options && let Some(val) = arg.strip_prefix("--authz-input=") {
            if authz_input_arg.is_some() {
                let _ = writeln!(io.stderr, "error: duplicate --authz-input flag");
                return MunioExitCode::UsageError;
            }
            if val.is_empty() {
                let _ = writeln!(io.stderr, "error: empty value for --authz-input");
                return MunioExitCode::UsageError;
            }
            authz_input_arg = Some(val);
            idx += 1;
        } else if !end_of_options && arg == "--expected-policy-sha256" {
            let Some(hex) = args.get(idx + 1) else {
                let _ = writeln!(
                    io.stderr,
                    "error: missing value for --expected-policy-sha256"
                );
                return MunioExitCode::UsageError;
            };
            if let Err(code) = parse_sha256_flag(
                "--expected-policy-sha256",
                hex,
                &mut expected_policy_sha256,
                io.stderr,
            ) {
                return code;
            }
            idx += 2;
        } else if !end_of_options && let Some(hex) = arg.strip_prefix("--expected-policy-sha256=") {
            if let Err(code) = parse_sha256_flag(
                "--expected-policy-sha256",
                hex,
                &mut expected_policy_sha256,
                io.stderr,
            ) {
                return code;
            }
            idx += 1;
        } else if !end_of_options && arg == "--expected-schema-sha256" {
            let Some(hex) = args.get(idx + 1) else {
                let _ = writeln!(
                    io.stderr,
                    "error: missing value for --expected-schema-sha256"
                );
                return MunioExitCode::UsageError;
            };
            if let Err(code) = parse_sha256_flag(
                "--expected-schema-sha256",
                hex,
                &mut expected_schema_sha256,
                io.stderr,
            ) {
                return code;
            }
            idx += 2;
        } else if !end_of_options && let Some(hex) = arg.strip_prefix("--expected-schema-sha256=") {
            if let Err(code) = parse_sha256_flag(
                "--expected-schema-sha256",
                hex,
                &mut expected_schema_sha256,
                io.stderr,
            ) {
                return code;
            }
            idx += 1;
        } else if !end_of_options && arg == "--expected-entities-sha256" {
            let Some(hex) = args.get(idx + 1) else {
                let _ = writeln!(
                    io.stderr,
                    "error: missing value for --expected-entities-sha256"
                );
                return MunioExitCode::UsageError;
            };
            if let Err(code) = parse_sha256_flag(
                "--expected-entities-sha256",
                hex,
                &mut expected_entities_sha256,
                io.stderr,
            ) {
                return code;
            }
            idx += 2;
        } else if !end_of_options && let Some(hex) = arg.strip_prefix("--expected-entities-sha256=")
        {
            if let Err(code) = parse_sha256_flag(
                "--expected-entities-sha256",
                hex,
                &mut expected_entities_sha256,
                io.stderr,
            ) {
                return code;
            }
            idx += 1;
        } else if !end_of_options && arg != "-" && arg.starts_with('-') {
            let safe = format_escaped_bounded(arg, 128);
            let _ = writeln!(io.stderr, "error: unexpected argument `{safe}`");
            return MunioExitCode::UsageError;
        } else {
            if path_arg.is_some() {
                let safe = format_escaped_bounded(arg, 128);
                let _ = writeln!(io.stderr, "error: unexpected positional argument `{safe}`");
                return MunioExitCode::UsageError;
            }
            path_arg = Some(arg);
            idx += 1;
        }
    }

    let Some(path_arg) = path_arg else {
        let _ = writeln!(
            io.stderr,
            "error: usage: munio self plan validate [--expected-sha512 <hex>] [--authz-input <path|-> --expected-policy-sha256 <hex> --expected-schema-sha256 <hex> --expected-entities-sha256 <hex>] [--] <path|->"
        );
        return MunioExitCode::UsageError;
    };

    let authz_gate = match (
        authz_input_arg,
        expected_policy_sha256,
        expected_schema_sha256,
        expected_entities_sha256,
    ) {
        (None, None, None, None) => None,
        (Some(path), Some(policy_digest), Some(schema_digest), Some(entities_digest)) => {
            Some((path, policy_digest, schema_digest, entities_digest))
        }
        (Some(_), _, _, _) => {
            let _ = writeln!(
                io.stderr,
                "error: --authz-input requires --expected-policy-sha256, --expected-schema-sha256, and --expected-entities-sha256"
            );
            return MunioExitCode::UsageError;
        }
        (None, _, _, _) => {
            let _ = writeln!(
                io.stderr,
                "error: --expected-policy-sha256, --expected-schema-sha256, and --expected-entities-sha256 require --authz-input"
            );
            return MunioExitCode::UsageError;
        }
    };

    if authz_input_arg == Some("-") && path_arg == "-" {
        let _ = writeln!(
            io.stderr,
            "error: --authz-input and plan path cannot both read from stdin ('-')"
        );
        return MunioExitCode::UsageError;
    }

    let raw = match read_input_bytes(path_arg, "plan", MAX_PLAN_INPUT_BYTES, io) {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };

    let compiled = match validate_plan_bytes(&raw) {
        Ok(plan) => plan,
        Err(err) => {
            let _ = writeln!(io.stderr, "error: {err}");
            return MunioExitCode::ValidationError;
        }
    };

    let computed = digest_plan_canonical(compiled.canonical_bytes());
    if let Some(expected) = expected_sha512
        && computed != expected
    {
        let _ = writeln!(
            io.stderr,
            "error: canonical SHA-512 digest mismatch (expected {}, got {})",
            expected.to_hex(),
            computed.to_hex()
        );
        return MunioExitCode::ValidationError;
    }

    let (snapshot, _) = compiled.into_parts();
    let plan_id = snapshot.plan_id.clone();
    let mut obj = BTreeMap::new();
    obj.insert("plan_id".to_owned(), JsonValue::String(snapshot.plan_id));
    obj.insert(
        "digest_profile".to_owned(),
        JsonValue::String(PLAN_CANONICAL_DIGEST_PROFILE.to_owned()),
    );
    obj.insert(
        "plan_canonical_sha512".to_owned(),
        JsonValue::String(computed.to_hex()),
    );

    if let Some((
        authz_path,
        expected_policy_digest,
        expected_schema_digest,
        expected_entities_digest,
    )) = authz_gate
    {
        let authz_bytes = match read_input_bytes(authz_path, "authz", MAX_AUTHZ_INPUT_BYTES, io) {
            Ok(bytes) => bytes,
            Err(code) => return code,
        };
        let Ok(authz_str) = std::str::from_utf8(&authz_bytes) else {
            let _ = writeln!(io.stderr, "error: authorization input is not valid UTF-8");
            return MunioExitCode::ValidationError;
        };
        let mut authz_input = match AuthzInput::from_json_str(authz_str) {
            Ok(parsed) => parsed,
            Err(err) => {
                let _ = writeln!(io.stderr, "error: invalid authorization input: {err}");
                return MunioExitCode::ValidationError;
            }
        };
        // Pin snapshot digests from explicit CLI expectations and clamp caller budgets to hard ceilings.
        authz_input.revisions = SnapshotRevisions {
            expected_policy_digest,
            expected_schema_digest,
            expected_entities_digest,
        };
        authz_input.budget = authz_input.budget.clamped();

        let record = evaluate_authz(&authz_input, try_sha256_domain);
        let gate_decision = decide_record(&record);
        let plan_tenant_matches = record.principal_tenant.as_ref() == Some(&snapshot.tenant_id)
            && record.resource_tenant.as_ref() == Some(&snapshot.tenant_id);
        let plan_resource_matches =
            authz_input.request.resource == EntityUid::new("Plan", &plan_id);
        let plan_action_matches =
            authz_input.request.action == EntityUid::new("Action", PLAN_VALIDATE_AUTHZ_ACTION_ID);
        let allowed = gate_decision == AuthzDecision::Allow
            && plan_tenant_matches
            && plan_resource_matches
            && plan_action_matches;

        obj.insert(
            "status".to_owned(),
            JsonValue::String(if allowed { "valid" } else { "denied" }.to_owned()),
        );
        obj.insert(
            "principal_authenticated_by_cli".to_owned(),
            JsonValue::Bool(false),
        );
        obj.insert(
            "plan_tenant_match".to_owned(),
            JsonValue::Bool(plan_tenant_matches),
        );
        obj.insert(
            "plan_resource_match".to_owned(),
            JsonValue::Bool(plan_resource_matches),
        );
        obj.insert(
            "plan_action_match".to_owned(),
            JsonValue::Bool(plan_action_matches),
        );
        obj.insert("authz_decision".to_owned(), record.to_json_value());

        let write_code = write_json_line(io, &JsonValue::Object(obj));
        if write_code != MunioExitCode::Ok {
            return write_code;
        }
        if !allowed {
            if gate_decision != AuthzDecision::Allow {
                let reason = record.deny_reason.map_or("denied", AuthzDenyReason::as_str);
                let _ = writeln!(io.stderr, "error: authorization denied ({reason})");
            } else if !plan_tenant_matches {
                let _ = writeln!(
                    io.stderr,
                    "error: authorization tenant mismatch with plan tenant"
                );
            } else if !plan_resource_matches {
                let _ = writeln!(
                    io.stderr,
                    "error: authorization resource mismatch with target plan"
                );
            } else {
                let _ = writeln!(
                    io.stderr,
                    "error: authorization action mismatch (expected Action::{PLAN_VALIDATE_AUTHZ_ACTION_ID})"
                );
            }
            return MunioExitCode::AuthDenied;
        }
        return MunioExitCode::Ok;
    }

    obj.insert("status".to_owned(), JsonValue::String("valid".to_owned()));
    write_json_line(io, &JsonValue::Object(obj))
}

fn handle_evidence_verify(args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
    let mut schema_only = false;
    let mut include_ocsf = false;
    let mut path_arg: Option<&str> = None;
    let mut end_of_options = false;
    for arg in args {
        if !end_of_options && arg == "--" {
            end_of_options = true;
            continue;
        }
        if !end_of_options && arg == "--schema-only" {
            if schema_only {
                let _ = writeln!(io.stderr, "error: duplicate --schema-only option");
                return MunioExitCode::UsageError;
            }
            schema_only = true;
            continue;
        }
        if !end_of_options && arg == "--ocsf" {
            if include_ocsf {
                let _ = writeln!(io.stderr, "error: duplicate --ocsf option");
                return MunioExitCode::UsageError;
            }
            include_ocsf = true;
            continue;
        }
        if !end_of_options && arg.starts_with('-') && arg != "-" {
            let safe = format_escaped_bounded(arg, 128);
            let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
            return MunioExitCode::UsageError;
        }
        if path_arg.is_some() {
            let _ = writeln!(
                io.stderr,
                "error: usage: munio self evidence verify [--schema-only] [--ocsf] [--] <path|->"
            );
            return MunioExitCode::UsageError;
        }
        path_arg = Some(arg.as_str());
    }

    let Some(path_arg) = path_arg else {
        let _ = writeln!(
            io.stderr,
            "error: usage: munio self evidence verify [--schema-only] [--ocsf] [--] <path|->"
        );
        return MunioExitCode::UsageError;
    };

    if !schema_only {
        let _ = writeln!(
            io.stderr,
            "error [signature_verification_unavailable]: cryptographic signature verification requires configured trust roots; pass --schema-only to perform unauthenticated structural validation"
        );
        return MunioExitCode::PolicyRefused;
    }

    let raw = match read_input_bytes(path_arg, "evidence", MAX_PLAN_INPUT_BYTES, io) {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };

    let verified = match validate_evidence_schema_bytes(&raw) {
        Ok(v) => v,
        Err(err) => {
            let _ = writeln!(io.stderr, "error [{}]: {err}", err.code());
            return MunioExitCode::ValidationError;
        }
    };

    let mut obj = BTreeMap::new();
    obj.insert(
        "status".to_owned(),
        JsonValue::String("schema_valid_unauthenticated".to_owned()),
    );
    obj.insert("authenticated".to_owned(), JsonValue::Bool(false));
    obj.insert(
        "signature_verification".to_owned(),
        JsonValue::String(verified.signature_verification().as_str().to_owned()),
    );
    obj.insert(
        "branch".to_owned(),
        JsonValue::String(verified.branch().as_str().to_owned()),
    );
    obj.insert(
        "schema_version".to_owned(),
        JsonValue::String(verified.schema_version().to_owned()),
    );
    obj.insert(
        "profile".to_owned(),
        JsonValue::String(verified.profile().as_str().to_owned()),
    );
    obj.insert(
        "record_id".to_owned(),
        JsonValue::String(verified.record_id().to_owned()),
    );
    if let Some(raw_sha256) = verified.raw_sha256() {
        obj.insert(
            "raw_sha256".to_owned(),
            JsonValue::String(raw_sha256.to_owned()),
        );
    }
    obj.insert(
        "tenant_id".to_owned(),
        JsonValue::String(verified.tenant_id().to_owned()),
    );
    obj.insert(
        "origin".to_owned(),
        JsonValue::String(verified.origin().as_str().to_owned()),
    );
    obj.insert(
        "ocsf_class_uid".to_owned(),
        match verified.ocsf_class_uid() {
            Some(uid) => JsonValue::Int(i64::from(uid)),
            None => JsonValue::Null,
        },
    );
    let ocsf_proj = include_ocsf.then(|| project_to_ocsf(&verified));
    let reserved_ocsf = ocsf_proj.as_ref().map_or(
        JsonBudgetUsage {
            nodes: 0,
            string_bytes: 0,
        },
        |proj| {
            let min = proj.minimal_native_only_budget();
            JsonBudgetUsage {
                nodes: min.nodes,
                string_bytes: min.string_bytes.saturating_add("ocsf_projection".len()),
            }
        },
    );
    let max_wrapper_nodes = MCJ1_MAX_NODES.saturating_sub(reserved_ocsf.nodes);
    let max_wrapper_bytes = MCJ1_MAX_STRING_BYTES.saturating_sub(reserved_ocsf.string_bytes);
    if !insert_bounded_unmapped_legacy_fields(
        &mut obj,
        verified.unmapped_legacy_fields(),
        max_wrapper_nodes,
        max_wrapper_bytes,
    ) {
        let _ = writeln!(
            io.stderr,
            "error: evidence verification response exceeds MCJ-1 budget"
        );
        return MunioExitCode::ValidationError;
    }

    if let Some(proj) = ocsf_proj
        && let Err(err) =
            attach_ocsf_projection(&mut obj, proj, MCJ1_MAX_NODES, MCJ1_MAX_STRING_BYTES)
    {
        let _ = writeln!(io.stderr, "error: {err}");
        return MunioExitCode::ValidationError;
    }
    write_json_line(io, &JsonValue::Object(obj))
}

fn attach_ocsf_projection(
    obj: &mut BTreeMap<String, JsonValue>,
    mut proj: munio_evidence::ocsf::OcsfProjection,
    max_nodes: usize,
    max_string_bytes: usize,
) -> Result<(), munio_evidence::ocsf::OcsfBudgetError> {
    let base_usage = measure_object_budget(obj);
    let rem_nodes = max_nodes.saturating_sub(base_usage.nodes);
    let rem_str = max_string_bytes.saturating_sub(
        base_usage
            .string_bytes
            .saturating_add("ocsf_projection".len()),
    );
    proj.fit_within_budget(rem_nodes, rem_str)?;
    // Re-sync top-level `ocsf_class_uid` with the fitted manifest so native-only budget
    // degradation sets both `ocsf_class_uid` and `ocsf_projection.class_uid` to `null`.
    // Replacing `Int` with `Null` (or vice versa) preserves node and string-byte budget identically.
    obj.insert(
        "ocsf_class_uid".to_owned(),
        match proj.manifest.class_uid {
            Some(uid) => JsonValue::Int(i64::from(uid)),
            None => JsonValue::Null,
        },
    );
    obj.insert("ocsf_projection".to_owned(), proj.to_json_object());
    Ok(())
}

fn insert_bounded_unmapped_legacy_fields(
    obj: &mut BTreeMap<String, JsonValue>,
    unmapped: &[String],
    max_nodes: usize,
    max_string_bytes: usize,
) -> bool {
    let base_usage = measure_object_budget(obj);
    let full_nodes = base_usage
        .nodes
        .saturating_add(1)
        .saturating_add(unmapped.len());
    let full_items_bytes: usize = unmapped
        .iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.len()));
    let full_bytes = base_usage
        .string_bytes
        .saturating_add("unmapped_legacy_fields".len())
        .saturating_add(full_items_bytes);

    if full_nodes <= max_nodes && full_bytes <= max_string_bytes {
        obj.insert(
            "unmapped_legacy_fields".to_owned(),
            JsonValue::Array(unmapped.iter().cloned().map(JsonValue::String).collect()),
        );
        return true;
    }

    let overhead_nodes = base_usage.nodes.saturating_add(2);
    let overhead_bytes = base_usage
        .string_bytes
        .saturating_add("unmapped_legacy_fields".len())
        .saturating_add("unmapped_legacy_fields_omitted".len());
    if overhead_nodes > max_nodes || overhead_bytes > max_string_bytes {
        return false;
    }

    let mut used_nodes = overhead_nodes;
    let mut used_bytes = overhead_bytes;
    let mut kept = Vec::new();
    for field in unmapped {
        let next_nodes = used_nodes.saturating_add(1);
        let next_bytes = used_bytes.saturating_add(field.len());
        if next_nodes <= max_nodes && next_bytes <= max_string_bytes {
            kept.push(JsonValue::String(field.clone()));
            used_nodes = next_nodes;
            used_bytes = next_bytes;
        } else {
            break;
        }
    }
    let omitted = unmapped.len().saturating_sub(kept.len());
    obj.insert("unmapped_legacy_fields".to_owned(), JsonValue::Array(kept));
    obj.insert(
        "unmapped_legacy_fields_omitted".to_owned(),
        JsonValue::Int(i64::try_from(omitted).unwrap_or(i64::MAX)),
    );
    true
}

#[derive(Clone, Copy)]
enum CapabilityResolveFlag {
    Capability,
    Mode,
    Profile,
    OsFamily,
    Release,
    Edition,
    Arch,
    MdmState,
}

impl CapabilityResolveFlag {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "--capability" => Some(Self::Capability),
            "--mode" => Some(Self::Mode),
            "--profile" => Some(Self::Profile),
            "--os-family" => Some(Self::OsFamily),
            "--release" => Some(Self::Release),
            "--edition" => Some(Self::Edition),
            "--arch" => Some(Self::Arch),
            "--mdm-state" => Some(Self::MdmState),
            _ => None,
        }
    }
}

/// Option values for `self capability resolve` must be non-empty and must not begin with `--`
/// in either separated (`--flag value`) or inline (`--flag=value`) form. Both forms apply the
/// exact same validation and emit identical `UsageError` diagnostics.
fn handle_capability_resolve(args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
    let mut capability: Option<&str> = None;
    let mut mode: Option<OperatingMode> = None;
    let mut profile: Option<&str> = None;
    let mut os_family: Option<&str> = None;
    let mut release: Option<&str> = None;
    let mut edition: Option<&str> = None;
    let mut arch: Option<&str> = None;
    let mut mdm_state: Option<MdmPrerequisiteState> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        let (flag, inline_val) = match raw_arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (raw_arg, None),
        };
        let Some(parsed_flag) = CapabilityResolveFlag::parse(flag) else {
            let safe = format_escaped_bounded(raw_arg, 64);
            let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
            return MunioExitCode::UsageError;
        };
        let (val, step) = if let Some(v) = inline_val {
            (v, 1usize)
        } else {
            let Some(v) = args.get(idx + 1).map(String::as_str) else {
                let safe = format_escaped_bounded(flag, 64);
                let _ = writeln!(io.stderr, "error: missing value for `{safe}`");
                return MunioExitCode::UsageError;
            };
            (v, 2usize)
        };
        if val.is_empty() {
            let safe = format_escaped_bounded(flag, 64);
            let _ = writeln!(io.stderr, "error: empty value for `{safe}`");
            return MunioExitCode::UsageError;
        }
        if val.starts_with("--") {
            let safe = format_escaped_bounded(flag, 64);
            let _ = writeln!(io.stderr, "error: missing value for `{safe}`");
            return MunioExitCode::UsageError;
        }
        match parsed_flag {
            CapabilityResolveFlag::Capability => {
                if capability.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --capability option");
                    return MunioExitCode::UsageError;
                }
                capability = Some(val);
            }
            CapabilityResolveFlag::Mode => {
                if mode.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --mode option");
                    return MunioExitCode::UsageError;
                }
                match OperatingMode::parse(val) {
                    Some(parsed) => mode = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(
                            io.stderr,
                            "error: unsupported mode `{safe}` (expected `server`, `remote`, or `self`)"
                        );
                        return MunioExitCode::UsageError;
                    }
                }
            }
            CapabilityResolveFlag::Profile => {
                if profile.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --profile option");
                    return MunioExitCode::UsageError;
                }
                profile = Some(val);
            }
            CapabilityResolveFlag::OsFamily => {
                if os_family.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --os-family option");
                    return MunioExitCode::UsageError;
                }
                os_family = Some(val);
            }
            CapabilityResolveFlag::Release => {
                if release.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --release option");
                    return MunioExitCode::UsageError;
                }
                release = Some(val);
            }
            CapabilityResolveFlag::Edition => {
                if edition.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --edition option");
                    return MunioExitCode::UsageError;
                }
                edition = Some(val);
            }
            CapabilityResolveFlag::Arch => {
                if arch.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --arch option");
                    return MunioExitCode::UsageError;
                }
                arch = Some(val);
            }
            CapabilityResolveFlag::MdmState => {
                if mdm_state.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --mdm-state option");
                    return MunioExitCode::UsageError;
                }
                match MdmPrerequisiteState::parse(val) {
                    Some(parsed) => mdm_state = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(io.stderr, "error: unsupported --mdm-state `{safe}`");
                        return MunioExitCode::UsageError;
                    }
                }
            }
        }
        idx += step;
    }

    let (Some(cap_id), Some(op_mode)) = (capability, mode) else {
        let _ = writeln!(
            io.stderr,
            "error: --capability and --mode are required for `self capability resolve`"
        );
        return MunioExitCode::UsageError;
    };

    let has_any_descriptor =
        os_family.is_some() || release.is_some() || edition.is_some() || arch.is_some();
    if profile.is_some() && has_any_descriptor {
        let _ = writeln!(
            io.stderr,
            "error: --profile cannot be combined with --os-family, --release, --edition, or --arch"
        );
        return MunioExitCode::UsageError;
    }

    if mdm_state.is_some() && op_mode != OperatingMode::SelfMode {
        let _ = writeln!(
            io.stderr,
            "error: --mdm-state is only valid with `--mode self`"
        );
        return MunioExitCode::UsageError;
    }

    let ctx = IntegrationContext {
        mdm: mdm_state.unwrap_or(MdmPrerequisiteState::Unknown),
    };
    let res = if let Some(prof_id) = profile {
        resolve_capability_with_profile(cap_id, op_mode, prof_id, ctx)
    } else if let (Some(f), Some(r), Some(e), Some(a)) = (os_family, release, edition, arch) {
        let target = TargetDescriptor {
            os_family: f.to_owned(),
            release: r.to_owned(),
            edition: e.to_owned(),
            arch: a.to_owned(),
        };
        resolve_capability_for_target_with_profile(cap_id, op_mode, &target, ctx)
    } else {
        let _ = writeln!(
            io.stderr,
            "error: supply either --profile <id> or all of --os-family, --release, --edition, and --arch"
        );
        return MunioExitCode::UsageError;
    };

    match res {
        Ok((resolved_profile, outcome)) => {
            let mut obj = match outcome.to_json() {
                JsonValue::Object(map) => map,
                _ => BTreeMap::new(),
            };
            obj.insert(
                "capability".to_owned(),
                JsonValue::String(cap_id.to_owned()),
            );
            obj.insert(
                "mode".to_owned(),
                JsonValue::String(op_mode.as_str().to_owned()),
            );
            obj.insert(
                "profile".to_owned(),
                JsonValue::String(resolved_profile.as_str().to_owned()),
            );
            let write_code = write_json_line(io, &JsonValue::Object(obj));
            if write_code != MunioExitCode::Ok {
                return write_code;
            }
            match outcome {
                ResolutionOutcome::Supported | ResolutionOutcome::Partial { .. } => {
                    MunioExitCode::Ok
                }
                ResolutionOutcome::NotSupported { .. } => MunioExitCode::PolicyRefused,
            }
        }
        Err(err) => {
            let _ = writeln!(io.stderr, "error [{}]: {err}", err.code());
            exit_code_for_target_error(&err)
        }
    }
}

fn suite_to_json_object(suite: SuiteId) -> JsonValue {
    let availability = suite.production_availability();
    let mut obj = BTreeMap::new();
    obj.insert(
        "suite".to_owned(),
        JsonValue::String(suite.as_str().to_owned()),
    );
    obj.insert(
        "profile".to_owned(),
        JsonValue::String(suite.profile().as_str().to_owned()),
    );
    obj.insert(
        "category".to_owned(),
        JsonValue::String(suite.category().as_str().to_owned()),
    );
    obj.insert(
        "components".to_owned(),
        JsonValue::Array(
            suite
                .component_algorithms()
                .iter()
                .map(|alg| JsonValue::String((*alg).to_owned()))
                .collect(),
        ),
    );
    obj.insert(
        "assurance_label".to_owned(),
        JsonValue::String(suite.assurance_label().as_str().to_owned()),
    );
    obj.insert(
        "requires_exception".to_owned(),
        JsonValue::Bool(suite.requires_exception()),
    );
    obj.insert(
        "available_in_production".to_owned(),
        JsonValue::Bool(availability.is_available()),
    );
    obj.insert(
        "stop_gate_limitation".to_owned(),
        match availability.limitation() {
            Some(lim) => JsonValue::String(lim.as_str().to_owned()),
            None => JsonValue::Null,
        },
    );
    JsonValue::Object(obj)
}

fn handle_crypto_profiles(args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
    if let Some(unexpected) = args.first() {
        let safe = format_escaped_bounded(unexpected, 64);
        let _ = writeln!(io.stderr, "error: unexpected argument `{safe}`");
        return MunioExitCode::UsageError;
    }

    let mut obj = BTreeMap::new();
    obj.insert(
        "profiles".to_owned(),
        JsonValue::Array(
            CryptoProfile::ALL
                .iter()
                .map(|p| JsonValue::String(p.as_str().to_owned()))
                .collect(),
        ),
    );
    obj.insert(
        "suites".to_owned(),
        JsonValue::Array(
            SuiteId::ALL
                .iter()
                .copied()
                .map(suite_to_json_object)
                .collect(),
        ),
    );
    obj.insert(
        "roles_count".to_owned(),
        JsonValue::Int(i64::try_from(CryptoRole::ALL.len()).unwrap_or(0)),
    );
    obj.insert(
        "artifact_profiles".to_owned(),
        JsonValue::Array(
            ArtifactCryptoProfile::ALL
                .iter()
                .map(|ap| JsonValue::String(ap.as_str().to_owned()))
                .collect(),
        ),
    );
    write_json_line(io, &JsonValue::Object(obj))
}

fn read_flag_value<'a>(
    args: &'a [String],
    idx: usize,
    flag: &str,
    inline_val: Option<&'a str>,
    io: &mut CliIo<'_>,
) -> Result<(&'a str, usize), MunioExitCode> {
    let (val, step) = if let Some(v) = inline_val {
        (v, 1usize)
    } else {
        let Some(v) = args.get(idx + 1).map(String::as_str) else {
            let safe = format_escaped_bounded(flag, 64);
            let _ = writeln!(io.stderr, "error: missing value for `{safe}`");
            return Err(MunioExitCode::UsageError);
        };
        (v, 2usize)
    };
    if val.is_empty() {
        let safe = format_escaped_bounded(flag, 64);
        let _ = writeln!(io.stderr, "error: empty value for `{safe}`");
        return Err(MunioExitCode::UsageError);
    }
    if val.starts_with("--") {
        let safe = format_escaped_bounded(flag, 64);
        let _ = writeln!(io.stderr, "error: missing value for `{safe}`");
        return Err(MunioExitCode::UsageError);
    }
    Ok((val, step))
}

fn handle_crypto_inspect(args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
    let mut suite_arg: Option<&str> = None;
    let mut role_arg: Option<&str> = None;
    let mut artifact_profile_arg: Option<&str> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        let (flag, inline_val) = match raw_arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (raw_arg, None),
        };
        let target = match flag {
            "--suite" => &mut suite_arg,
            "--role" => &mut role_arg,
            "--artifact-profile" => &mut artifact_profile_arg,
            _ => {
                let safe = format_escaped_bounded(raw_arg, 64);
                let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
                return MunioExitCode::UsageError;
            }
        };
        if target.is_some() {
            let _ = writeln!(io.stderr, "error: duplicate {flag} option");
            return MunioExitCode::UsageError;
        }
        let (val, step) = match read_flag_value(args, idx, flag, inline_val, io) {
            Ok(pair) => pair,
            Err(code) => return code,
        };
        *target = Some(val);
        idx += step;
    }

    let provided = usize::from(suite_arg.is_some())
        + usize::from(role_arg.is_some())
        + usize::from(artifact_profile_arg.is_some());
    if provided != 1 {
        let _ = writeln!(
            io.stderr,
            "error: supply exactly one of --suite, --role, or --artifact-profile"
        );
        return MunioExitCode::UsageError;
    }

    if let Some(raw_suite) = suite_arg {
        let Some(suite) = SuiteId::parse(raw_suite) else {
            let safe = format_escaped_bounded(raw_suite, 64);
            let _ = writeln!(io.stderr, "error: unknown cryptographic suite `{safe}`");
            return MunioExitCode::NotFound;
        };
        let mut obj = match suite_to_json_object(suite) {
            JsonValue::Object(map) => map,
            _ => BTreeMap::new(),
        };
        obj.insert("kind".to_owned(), JsonValue::String("suite".to_owned()));
        return write_json_line(io, &JsonValue::Object(obj));
    }

    if let Some(raw_role) = role_arg {
        let Some(role) = CryptoRole::parse(raw_role) else {
            let safe = format_escaped_bounded(raw_role, 64);
            let _ = writeln!(io.stderr, "error: unknown cryptographic role `{safe}`");
            return MunioExitCode::NotFound;
        };
        let mut obj = BTreeMap::new();
        obj.insert("kind".to_owned(), JsonValue::String("role".to_owned()));
        obj.insert(
            "role".to_owned(),
            JsonValue::String(role.as_str().to_owned()),
        );
        obj.insert(
            "owner_crate".to_owned(),
            JsonValue::String(role.owner().crate_name().to_owned()),
        );
        obj.insert(
            "custody_role".to_owned(),
            JsonValue::Bool(role.is_custody_role()),
        );
        return write_json_line(io, &JsonValue::Object(obj));
    }

    if let Some(raw_profile) = artifact_profile_arg {
        let Some(ap) = ArtifactCryptoProfile::parse(raw_profile) else {
            let safe = format_escaped_bounded(raw_profile, 64);
            let _ = writeln!(io.stderr, "error: unknown artifact crypto profile `{safe}`");
            return MunioExitCode::NotFound;
        };
        let mut obj = BTreeMap::new();
        obj.insert(
            "kind".to_owned(),
            JsonValue::String("artifact-profile".to_owned()),
        );
        obj.insert(
            "artifact_profile".to_owned(),
            JsonValue::String(ap.as_str().to_owned()),
        );
        obj.insert(
            "permits_custody".to_owned(),
            JsonValue::Bool(ap.permits_custody()),
        );
        obj.insert(
            "admitted_roles".to_owned(),
            JsonValue::Array(
                ap.admitted_roles()
                    .iter()
                    .map(|r| JsonValue::String(r.as_str().to_owned()))
                    .collect(),
            ),
        );
        return write_json_line(io, &JsonValue::Object(obj));
    }

    MunioExitCode::UsageError
}

fn handle_crypto_validate(args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
    let mut profile: Option<CryptoProfile> = None;
    let mut suite: Option<SuiteId> = None;
    let mut payload_class: Option<PayloadClass> = None;
    let mut domain: Option<SignatureDomain> = None;
    let mut profile_epoch: Option<u64> = None;
    let mut assurance_label: Option<AssuranceLabel> = None;
    let mut allow_unavailable = false;

    let mut idx = 0usize;
    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        if raw_arg == "--allow-unavailable" {
            if allow_unavailable {
                let _ = writeln!(io.stderr, "error: duplicate --allow-unavailable option");
                return MunioExitCode::UsageError;
            }
            allow_unavailable = true;
            idx += 1;
            continue;
        }
        let (flag, inline_val) = match raw_arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (raw_arg, None),
        };
        if !matches!(
            flag,
            "--profile"
                | "--suite"
                | "--payload-class"
                | "--domain"
                | "--profile-epoch"
                | "--assurance-label"
        ) {
            let safe = format_escaped_bounded(raw_arg, 64);
            let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
            return MunioExitCode::UsageError;
        }
        let (val, step) = match read_flag_value(args, idx, flag, inline_val, io) {
            Ok(pair) => pair,
            Err(code) => return code,
        };
        match flag {
            "--profile" => {
                if profile.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --profile option");
                    return MunioExitCode::UsageError;
                }
                match CryptoProfile::parse(val) {
                    Some(parsed) => profile = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(io.stderr, "error: unknown crypto profile `{safe}`");
                        return MunioExitCode::NotFound;
                    }
                }
            }
            "--suite" => {
                if suite.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --suite option");
                    return MunioExitCode::UsageError;
                }
                match SuiteId::parse(val) {
                    Some(parsed) => suite = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(io.stderr, "error: unknown cryptographic suite `{safe}`");
                        return MunioExitCode::NotFound;
                    }
                }
            }
            "--payload-class" => {
                if payload_class.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --payload-class option");
                    return MunioExitCode::UsageError;
                }
                match PayloadClass::parse(val) {
                    Some(parsed) => payload_class = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(io.stderr, "error: unknown payload class `{safe}`");
                        return MunioExitCode::NotFound;
                    }
                }
            }
            "--domain" => {
                if domain.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --domain option");
                    return MunioExitCode::UsageError;
                }
                match SignatureDomain::parse(val) {
                    Some(parsed) => domain = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(io.stderr, "error: unknown signature domain `{safe}`");
                        return MunioExitCode::NotFound;
                    }
                }
            }
            "--profile-epoch" => {
                if profile_epoch.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --profile-epoch option");
                    return MunioExitCode::UsageError;
                }
                match val.parse::<u64>() {
                    Ok(parsed) => profile_epoch = Some(parsed),
                    Err(_) => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(io.stderr, "error: invalid --profile-epoch `{safe}`");
                        return MunioExitCode::UsageError;
                    }
                }
            }
            "--assurance-label" => {
                if assurance_label.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --assurance-label option");
                    return MunioExitCode::UsageError;
                }
                match AssuranceLabel::parse(val) {
                    Some(parsed) => assurance_label = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(io.stderr, "error: unknown assurance label `{safe}`");
                        return MunioExitCode::NotFound;
                    }
                }
            }
            _ => return MunioExitCode::UsageError,
        }
        idx += step;
    }

    let (Some(profile), Some(suite)) = (profile, suite) else {
        let _ = writeln!(
            io.stderr,
            "error: --profile and --suite are required for `self crypto validate`"
        );
        return MunioExitCode::UsageError;
    };

    let epoch = profile_epoch.unwrap_or(0);
    let decision = match (payload_class, domain) {
        (Some(class), None) => {
            let Some(env_suite) = suite.as_envelope_suite() else {
                let _ = writeln!(
                    io.stderr,
                    "error: suite `{suite}` is not an application-envelope suite"
                );
                return MunioExitCode::UsageError;
            };
            validate_envelope_policy(
                profile,
                env_suite,
                class,
                epoch,
                None,
                None,
                None,
                assurance_label,
                !allow_unavailable,
            )
        }
        (None, Some(sig_domain)) => {
            if allow_unavailable {
                let _ = writeln!(
                    io.stderr,
                    "error: --allow-unavailable is only valid with --payload-class"
                );
                return MunioExitCode::UsageError;
            }
            let Some(sig_suite) = suite.as_signature_suite() else {
                let _ = writeln!(
                    io.stderr,
                    "error: suite `{suite}` is not a co-signature suite"
                );
                return MunioExitCode::UsageError;
            };
            validate_signature_policy(
                profile,
                sig_suite,
                sig_domain,
                epoch,
                None,
                None,
                None,
                assurance_label,
            )
        }
        _ => {
            let _ = writeln!(
                io.stderr,
                "error: supply exactly one of --payload-class or --domain"
            );
            return MunioExitCode::UsageError;
        }
    };

    match decision {
        Ok(admitted) => {
            let availability = admitted.suite.production_availability();
            let status = if availability.is_available() {
                "admitted"
            } else {
                "admitted-unavailable"
            };
            let warning = match (admitted.warning(), availability.limitation()) {
                (Some(w), Some(lim)) => {
                    Some(format!("{w}; suite is unavailable in production ({lim})"))
                }
                (Some(w), None) => Some(w.to_owned()),
                (None, Some(lim)) => Some(format!(
                    "suite is policy-admitted for offline inspection only and unavailable in production ({lim})"
                )),
                (None, None) => None,
            };

            let mut obj = BTreeMap::new();
            obj.insert("status".to_owned(), JsonValue::String(status.to_owned()));
            obj.insert(
                "profile".to_owned(),
                JsonValue::String(admitted.profile.as_str().to_owned()),
            );
            obj.insert(
                "suite".to_owned(),
                JsonValue::String(admitted.suite.as_str().to_owned()),
            );
            obj.insert(
                "assurance_label".to_owned(),
                JsonValue::String(admitted.assurance_label.as_str().to_owned()),
            );
            obj.insert(
                "crypto_reduced_family_diversity".to_owned(),
                JsonValue::Bool(admitted.crypto_reduced_family_diversity),
            );
            obj.insert(
                "available_in_production".to_owned(),
                JsonValue::Bool(availability.is_available()),
            );
            obj.insert(
                "stop_gate_limitation".to_owned(),
                match availability.limitation() {
                    Some(lim) => JsonValue::String(lim.as_str().to_owned()),
                    None => JsonValue::Null,
                },
            );
            obj.insert(
                "warning".to_owned(),
                match warning {
                    Some(w) => JsonValue::String(w),
                    None => JsonValue::Null,
                },
            );
            write_json_line(io, &JsonValue::Object(obj))
        }
        Err(err) => {
            let _ = writeln!(io.stderr, "error [{}]: {err}", err.code());
            err.exit_code()
        }
    }
}

fn parse_suite_csv(
    raw: &str,
    flag: &str,
    io: &mut CliIo<'_>,
) -> Result<Vec<SuiteId>, MunioExitCode> {
    let mut suites = Vec::new();
    for part in raw.split(',') {
        let Some(parsed) = SuiteId::parse(part) else {
            let safe = format_escaped_bounded(part, 64);
            let _ = writeln!(
                io.stderr,
                "error: unknown suite `{safe}` in {flag} suite list"
            );
            return Err(MunioExitCode::NotFound);
        };
        suites.push(parsed);
    }
    Ok(suites)
}

fn handle_crypto_negotiate(args: &[String], io: &mut CliIo<'_>) -> MunioExitCode {
    let mut profile: Option<CryptoProfile> = None;
    let mut category: Option<SuiteCategory> = None;
    let mut local_suites: Option<Vec<SuiteId>> = None;
    let mut peer_suites: Option<Vec<SuiteId>> = None;
    let mut allow_unavailable = false;

    let mut idx = 0usize;
    while idx < args.len() {
        let raw_arg = args[idx].as_str();
        if raw_arg == "--allow-unavailable" {
            if allow_unavailable {
                let _ = writeln!(io.stderr, "error: duplicate --allow-unavailable option");
                return MunioExitCode::UsageError;
            }
            allow_unavailable = true;
            idx += 1;
            continue;
        }
        let (flag, inline_val) = match raw_arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (raw_arg, None),
        };
        if !matches!(flag, "--profile" | "--category" | "--local" | "--peer") {
            let safe = format_escaped_bounded(raw_arg, 64);
            let _ = writeln!(io.stderr, "error: unexpected option `{safe}`");
            return MunioExitCode::UsageError;
        }
        let (val, step) = match read_flag_value(args, idx, flag, inline_val, io) {
            Ok(pair) => pair,
            Err(code) => return code,
        };
        match flag {
            "--profile" => {
                if profile.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --profile option");
                    return MunioExitCode::UsageError;
                }
                match CryptoProfile::parse(val) {
                    Some(parsed) => profile = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(io.stderr, "error: unknown crypto profile `{safe}`");
                        return MunioExitCode::NotFound;
                    }
                }
            }
            "--category" => {
                if category.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --category option");
                    return MunioExitCode::UsageError;
                }
                match SuiteCategory::parse(val) {
                    Some(parsed) => category = Some(parsed),
                    None => {
                        let safe = format_escaped_bounded(val, 64);
                        let _ = writeln!(io.stderr, "error: unknown suite category `{safe}`");
                        return MunioExitCode::NotFound;
                    }
                }
            }
            "--local" => {
                if local_suites.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --local option");
                    return MunioExitCode::UsageError;
                }
                match parse_suite_csv(val, "--local", io) {
                    Ok(parsed) => local_suites = Some(parsed),
                    Err(code) => return code,
                }
            }
            "--peer" => {
                if peer_suites.is_some() {
                    let _ = writeln!(io.stderr, "error: duplicate --peer option");
                    return MunioExitCode::UsageError;
                }
                match parse_suite_csv(val, "--peer", io) {
                    Ok(parsed) => peer_suites = Some(parsed),
                    Err(code) => return code,
                }
            }
            _ => return MunioExitCode::UsageError,
        }
        idx += step;
    }

    let (Some(profile), Some(category), Some(local), Some(peer)) =
        (profile, category, local_suites, peer_suites)
    else {
        let _ = writeln!(
            io.stderr,
            "error: --profile, --category, --local, and --peer are required for `self crypto negotiate`"
        );
        return MunioExitCode::UsageError;
    };

    match negotiate_suite(
        profile,
        category,
        &local,
        &peer,
        !allow_unavailable,
        None,
        None,
    ) {
        Ok(advisory) => {
            let mut obj = match suite_to_json_object(advisory.suite()) {
                JsonValue::Object(map) => map,
                _ => BTreeMap::new(),
            };
            obj.insert(
                "status".to_owned(),
                JsonValue::String("negotiated".to_owned()),
            );
            obj.insert("advisory".to_owned(), JsonValue::Bool(true));
            obj.insert(
                "policy_validation_required".to_owned(),
                JsonValue::Bool(true),
            );
            write_json_line(io, &JsonValue::Object(obj))
        }
        Err(err) => {
            let _ = writeln!(io.stderr, "error [{}]: {err}", err.code());
            err.exit_code()
        }
    }
}

fn exit_code_for_target_error(err: &TargetError) -> MunioExitCode {
    match err {
        TargetError::UnknownCapability { .. } | TargetError::UnknownProfile { .. } => {
            MunioExitCode::NotFound
        }
        TargetError::UnknownOsFamily { .. }
        | TargetError::UnknownOsRelease { .. }
        | TargetError::UnknownEdition { .. }
        | TargetError::UnknownArchitecture { .. }
        | TargetError::MissingIntegrationPrerequisite { .. } => MunioExitCode::PolicyRefused,
        // `TargetError` is `#[non_exhaustive]`; fail closed on any unclassified future variant.
        _ => MunioExitCode::GeneralError,
    }
}

fn write_json_line(io: &mut CliIo<'_>, value: &JsonValue) -> MunioExitCode {
    write_json_line_with_max_string_bytes(io, value, MCJ1_MAX_STRING_BYTES)
}

fn write_json_line_with_max_string_bytes(
    io: &mut CliIo<'_>,
    value: &JsonValue,
    max_string_bytes: usize,
) -> MunioExitCode {
    match value.to_canonical_string_with_max_string_bytes(max_string_bytes) {
        Ok(rendered) => {
            if let Err(err) = writeln!(io.stdout, "{rendered}") {
                let _ = writeln!(io.stderr, "error: failed to write JSON output: {err}");
                return MunioExitCode::GeneralError;
            }
            MunioExitCode::Ok
        }
        Err(err) => {
            let _ = writeln!(io.stderr, "error: failed to encode canonical JSON: {err}");
            MunioExitCode::GeneralError
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_bounded_unmapped_legacy_fields_enforces_exact_node_and_byte_bounds() {
        let long_gamma = "g".repeat(40);
        let fields = vec!["alpha".to_owned(), "beta".to_owned(), long_gamma.clone()];

        // Exact full fit emits array without omission field.
        let mut obj_exact = BTreeMap::new();
        let exact_nodes = 1 + 1 + fields.len();
        let exact_bytes = "unmapped_legacy_fields".len() + 5 + 4 + long_gamma.len();
        assert!(insert_bounded_unmapped_legacy_fields(
            &mut obj_exact,
            &fields,
            exact_nodes,
            exact_bytes,
        ));
        assert!(!obj_exact.contains_key("unmapped_legacy_fields_omitted"));
        assert_eq!(
            obj_exact.get("unmapped_legacy_fields"),
            Some(&JsonValue::Array(vec![
                JsonValue::String("alpha".to_owned()),
                JsonValue::String("beta".to_owned()),
                JsonValue::String(long_gamma),
            ]))
        );

        // 1 node below full fit triggers compaction; with exact space for 1 item + overhead,
        // keeps `["alpha"]` and reports `omitted = 2`.
        let overhead_nodes = 1 + 2;
        let overhead_bytes =
            "unmapped_legacy_fields".len() + "unmapped_legacy_fields_omitted".len();
        let mut obj_node_cap = BTreeMap::new();
        assert!(insert_bounded_unmapped_legacy_fields(
            &mut obj_node_cap,
            &fields,
            overhead_nodes + 1,
            overhead_bytes + 100,
        ));
        assert_eq!(
            obj_node_cap.get("unmapped_legacy_fields"),
            Some(&JsonValue::Array(vec![JsonValue::String(
                "alpha".to_owned()
            )]))
        );
        assert_eq!(
            obj_node_cap.get("unmapped_legacy_fields_omitted"),
            Some(&JsonValue::Int(2))
        );

        // Tight byte budget keeps only items fitting byte ceiling (`alpha` + `beta`, omits `gamma`).
        let mut obj_byte_cap = BTreeMap::new();
        assert!(insert_bounded_unmapped_legacy_fields(
            &mut obj_byte_cap,
            &fields,
            100,
            overhead_bytes + 5 + 4,
        ));
        assert_eq!(
            obj_byte_cap.get("unmapped_legacy_fields"),
            Some(&JsonValue::Array(vec![
                JsonValue::String("alpha".to_owned()),
                JsonValue::String("beta".to_owned()),
            ]))
        );
        assert_eq!(
            obj_byte_cap.get("unmapped_legacy_fields_omitted"),
            Some(&JsonValue::Int(1))
        );

        // Budgets smaller than overhead fail closed (`false`), for both nodes and bytes.
        let mut obj_fail_nodes = BTreeMap::new();
        assert!(!insert_bounded_unmapped_legacy_fields(
            &mut obj_fail_nodes,
            &fields,
            overhead_nodes - 1,
            overhead_bytes + 100,
        ));
        assert!(obj_fail_nodes.is_empty());

        let mut obj_fail_bytes = BTreeMap::new();
        assert!(!insert_bounded_unmapped_legacy_fields(
            &mut obj_fail_bytes,
            &fields,
            100,
            overhead_bytes - 1,
        ));
        assert!(obj_fail_bytes.is_empty());
    }

    #[test]
    fn exit_code_for_target_error_maps_all_variants_explicitly() {
        assert_eq!(
            exit_code_for_target_error(&TargetError::UnknownCapability {
                capability: "CAP-X".to_owned(),
            }),
            MunioExitCode::NotFound
        );
        assert_eq!(
            exit_code_for_target_error(&TargetError::UnknownProfile {
                profile: "SP-X".to_owned(),
            }),
            MunioExitCode::NotFound
        );
        for err in [
            TargetError::UnknownOsFamily {
                os_family: "ios".to_owned(),
            },
            TargetError::UnknownOsRelease {
                os_family: "linux".to_owned(),
                release: "suse-15".to_owned(),
            },
            TargetError::UnknownEdition {
                os_family: "windows".to_owned(),
                edition: "home".to_owned(),
            },
            TargetError::UnknownArchitecture {
                os_family: "windows".to_owned(),
                arch: "i686".to_owned(),
            },
            TargetError::MissingIntegrationPrerequisite {
                integration: "INT-007",
                code: "missing-mdm-channel",
            },
        ] {
            assert_eq!(
                exit_code_for_target_error(&err),
                MunioExitCode::PolicyRefused,
                "variant {err:?} must map to PolicyRefused (exit 7)"
            );
        }
    }

    #[test]
    fn attach_ocsf_projection_syncs_top_level_class_uid_on_native_only_degradation()
    -> Result<(), Box<dyn std::error::Error>> {
        let raw = br#"{"schema_version":"0.2","record_id":"rec-degrade-1","tenant_id":"tenant-1","authority":{"source":"self","executed_via":"self-local","origin":"native"},"critical_extensions":[],"signature":{"signer":"s","algorithm":"ml-dsa-65","digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},"subject":{"kind":"asset","id":"asset-1"},"profile":"compliance-assessment","observation":{"method":"local","collected_at":"2026-12-01T00:00:00Z"},"policy_revision_digest":"sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789","check":{"check_id":"c1","pack_id":"p1","pack_version":"1.0"},"mappings":[],"result":{"status":"pass","status_id":1}}"#;
        let verified = validate_evidence_schema_bytes(raw)?;
        assert_eq!(verified.ocsf_class_uid(), Some(2003));

        // 1. Generous budget retains `ocsf_class_uid == 2003` matching `ocsf_projection.class_uid`.
        let mut generous = BTreeMap::new();
        generous.insert("ocsf_class_uid".to_owned(), JsonValue::Int(2003));
        attach_ocsf_projection(
            &mut generous,
            project_to_ocsf(&verified),
            MCJ1_MAX_NODES,
            MCJ1_MAX_STRING_BYTES,
        )?;
        assert_eq!(generous.get("ocsf_class_uid"), Some(&JsonValue::Int(2003)));
        let Some(JsonValue::Object(proj_obj)) = generous.get("ocsf_projection") else {
            return Err("missing ocsf_projection object".into());
        };
        assert_eq!(proj_obj.get("class_uid"), Some(&JsonValue::Int(2003)));
        assert!(matches!(proj_obj.get("event"), Some(JsonValue::Object(_))));

        // 2. Tight budget forcing native-only degradation clears top-level `ocsf_class_uid` to `null`
        //    so it matches `ocsf_projection.class_uid == null` and still fits total budget.
        let proj = project_to_ocsf(&verified);
        let min = proj.minimal_native_only_budget();
        let mut tight = BTreeMap::new();
        tight.insert("ocsf_class_uid".to_owned(), JsonValue::Int(2003));
        let base = measure_object_budget(&tight);
        let max_nodes = base.nodes + min.nodes;
        let max_bytes = base.string_bytes + "ocsf_projection".len() + min.string_bytes;
        attach_ocsf_projection(&mut tight, proj, max_nodes, max_bytes)?;
        assert_eq!(tight.get("ocsf_class_uid"), Some(&JsonValue::Null));
        let Some(JsonValue::Object(degraded_obj)) = tight.get("ocsf_projection") else {
            return Err("missing degraded ocsf_projection object".into());
        };
        assert_eq!(degraded_obj.get("class_uid"), Some(&JsonValue::Null));
        assert_eq!(degraded_obj.get("event"), Some(&JsonValue::Null));
        assert!(matches!(
            degraded_obj.get("native_only_reason"),
            Some(JsonValue::String(_))
        ));
        let final_usage = measure_object_budget(&tight);
        assert!(final_usage.fits(max_nodes, max_bytes));

        // 3. Budget below minimal fails closed and leaves `ocsf_projection` absent.
        let mut too_small = BTreeMap::new();
        too_small.insert("ocsf_class_uid".to_owned(), JsonValue::Int(2003));
        assert!(
            attach_ocsf_projection(
                &mut too_small,
                project_to_ocsf(&verified),
                max_nodes,
                max_bytes - 1,
            )
            .is_err()
        );
        assert!(!too_small.contains_key("ocsf_projection"));
        Ok(())
    }

    #[test]
    fn read_input_bytes_enforces_exact_size_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(MAX_AUTHZ_INPUT_BYTES, 512 * 1024);

        // Exact boundary on stdin succeeds; +1 byte fails closed with ValidationError.
        let mut stdin_exact: &[u8] = b"1234";
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io_exact = CliIo {
            stdin: &mut stdin_exact,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        assert_eq!(
            read_input_bytes("-", "authz", 4, &mut io_exact),
            Ok(b"1234".to_vec())
        );

        let mut stdin_over: &[u8] = b"12345";
        let mut stdout2 = Vec::new();
        let mut stderr2 = Vec::new();
        let mut io_over = CliIo {
            stdin: &mut stdin_over,
            stdout: &mut stdout2,
            stderr: &mut stderr2,
        };
        assert_eq!(
            read_input_bytes("-", "authz", 4, &mut io_over),
            Err(MunioExitCode::ValidationError)
        );

        // Exact boundary on a regular file succeeds; +1 byte fails closed.
        let tmp_root = std::env::var_os("MUNIO_TEST_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let base_name = format!(
            "munio-cli-read-boundary-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let exact_path = tmp_root.join(format!("{base_name}-exact.json"));
        let over_path = tmp_root.join(format!("{base_name}-over.json"));
        std::fs::write(&exact_path, b"1234")?;
        std::fs::write(&over_path, b"12345")?;

        let exact_str = exact_path
            .to_str()
            .ok_or("non-utf8 temp path for exact file")?;
        let over_str = over_path
            .to_str()
            .ok_or("non-utf8 temp path for over file")?;
        let mut empty_stdin: &[u8] = b"";
        let mut stdout3 = Vec::new();
        let mut stderr3 = Vec::new();
        let mut io_file = CliIo {
            stdin: &mut empty_stdin,
            stdout: &mut stdout3,
            stderr: &mut stderr3,
        };
        let exact_res = read_input_bytes(exact_str, "authz", 4, &mut io_file);
        let over_res = read_input_bytes(over_str, "authz", 4, &mut io_file);
        let _ = std::fs::remove_file(&exact_path);
        let _ = std::fs::remove_file(&over_path);
        assert_eq!(exact_res, Ok(b"1234".to_vec()));
        assert_eq!(over_res, Err(MunioExitCode::ValidationError));
        Ok(())
    }

    fn run_cli_capture(args: &[&str]) -> (MunioExitCode, String, String) {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let mut stdin: &[u8] = b"";
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = CliIo {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let code = run_with_args(&owned, &[], &mut io);
        (
            code,
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        )
    }

    #[test]
    fn self_crypto_profiles_and_inspect_report_registry_and_stop_gates() {
        let (code, stdout, stderr) = run_cli_capture(&["self", "crypto", "profiles"]);
        assert_eq!(code, MunioExitCode::Ok, "stderr: {stderr}");
        assert!(stdout.contains("\"hybrid-defense-in-depth\""));
        assert!(stdout.contains("\"cnsa-2.0\""));
        assert!(stdout.contains("\"LIM-PROTECTED-CLASS-HQC\""));
        assert!(stdout.contains("\"roles_count\":19"));

        let (code, _, stderr) = run_cli_capture(&["self", "crypto", "profiles", "extra"]);
        assert_eq!(code, MunioExitCode::UsageError);
        assert!(stderr.contains("unexpected argument"));

        let (code, _, stderr) = run_cli_capture(&["self", "crypto"]);
        assert_eq!(code, MunioExitCode::UsageError);
        assert!(stderr.contains("expected `profiles`"));

        let (code, _, stderr) = run_cli_capture(&["self", "crypto", "bogus"]);
        assert_eq!(code, MunioExitCode::UsageError);
        assert!(stderr.contains("unknown `self crypto` action"));

        let (code, stdout, _) = run_cli_capture(&[
            "self",
            "crypto",
            "inspect",
            "--suite",
            "mne3-x25519-mlkem768-hqc3-r20261012-01",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(stdout.contains("\"assurance_label\":\"full-diversity\""));
        assert!(stdout.contains("\"requires_exception\":false"));
        assert!(stdout.contains("\"available_in_production\":false"));
        assert!(stdout.contains("\"LIM-PROTECTED-CLASS-HQC\""));

        let (code, stdout, _) = run_cli_capture(&[
            "self",
            "crypto",
            "inspect",
            "--suite",
            "mne2-x25519-mlkem768-01",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(stdout.contains("\"assurance_label\":\"reduced-diversity\""));
        assert!(stdout.contains("\"requires_exception\":true"));

        let (code, stdout, _) =
            run_cli_capture(&["self", "crypto", "inspect", "--role=app-kem-hqc"]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(stdout.contains("\"owner_crate\":\"munio-custody\""));
        assert!(stdout.contains("\"custody_role\":true"));

        let (code, stdout, _) =
            run_cli_capture(&["self", "crypto", "inspect", "--artifact-profile", "wasm"]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(stdout.contains("\"permits_custody\":false"));

        // Inspect error paths: unknown items, missing/multiple targets, duplicates, bad values.
        assert_eq!(
            run_cli_capture(&["self", "crypto", "inspect", "--suite", "unknown"]).0,
            MunioExitCode::NotFound
        );
        assert_eq!(
            run_cli_capture(&["self", "crypto", "inspect", "--role", "unknown"]).0,
            MunioExitCode::NotFound
        );
        assert_eq!(
            run_cli_capture(&["self", "crypto", "inspect", "--artifact-profile", "unknown"]).0,
            MunioExitCode::NotFound
        );
        assert_eq!(
            run_cli_capture(&["self", "crypto", "inspect"]).0,
            MunioExitCode::UsageError
        );
        assert_eq!(
            run_cli_capture(&[
                "self",
                "crypto",
                "inspect",
                "--suite",
                "cnsa2-mldsa87-01",
                "--role",
                "digest",
            ])
            .0,
            MunioExitCode::UsageError
        );
        assert_eq!(
            run_cli_capture(&[
                "self",
                "crypto",
                "inspect",
                "--suite",
                "cnsa2-mldsa87-01",
                "--suite",
                "cnsa2-mldsa87-01",
            ])
            .0,
            MunioExitCode::UsageError
        );
        assert_eq!(
            run_cli_capture(&["self", "crypto", "inspect", "--unknown", "x"]).0,
            MunioExitCode::UsageError
        );
        assert_eq!(
            run_cli_capture(&["self", "crypto", "inspect", "--suite"]).0,
            MunioExitCode::UsageError
        );
        assert_eq!(
            run_cli_capture(&["self", "crypto", "inspect", "--suite="]).0,
            MunioExitCode::UsageError
        );
        assert_eq!(
            run_cli_capture(&["self", "crypto", "inspect", "--suite", "--role"]).0,
            MunioExitCode::UsageError
        );
    }

    #[test]
    fn self_crypto_validate_and_negotiate_enforce_closed_policy_and_exit_8() {
        // Protected class under mne3 fails closed in production with exit 8 (LIM-PROTECTED-CLASS-HQC).
        let (code, _, stderr) = run_cli_capture(&[
            "self",
            "crypto",
            "validate",
            "--profile",
            "hybrid-defense-in-depth",
            "--suite",
            "mne3-x25519-mlkem768-hqc3-r20261012-01",
            "--payload-class",
            "escrow-secret",
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(stderr.contains("crypto_profile_unavailable"));
        assert!(stderr.contains("LIM-PROTECTED-CLASS-HQC"));

        // With --allow-unavailable, genesis hybrid policy validation succeeds for offline
        // inspection only while explicitly signaling production unavailability and stop-gate code.
        let (code, stdout, stderr) = run_cli_capture(&[
            "self",
            "crypto",
            "validate",
            "--profile=hybrid-defense-in-depth",
            "--suite=mne3-x25519-mlkem768-hqc3-r20261012-01",
            "--payload-class=escrow-secret",
            "--profile-epoch=0",
            "--assurance-label=full-diversity",
            "--allow-unavailable",
        ]);
        assert_eq!(code, MunioExitCode::Ok, "stderr: {stderr}");
        assert!(stdout.contains("\"status\":\"admitted-unavailable\""));
        assert!(stdout.contains("\"assurance_label\":\"full-diversity\""));
        assert!(stdout.contains("\"available_in_production\":false"));
        assert!(stdout.contains("\"stop_gate_limitation\":\"LIM-PROTECTED-CLASS-HQC\""));
        assert!(stdout.contains("\"warning\":\"suite is policy-admitted for offline inspection only and unavailable in production (LIM-PROTECTED-CLASS-HQC)\""));

        // Genesis hybrid mns3 signature succeeds offline with full-diversity and production availability.
        let (code, stdout, stderr) = run_cli_capture(&[
            "self",
            "crypto",
            "validate",
            "--profile",
            "hybrid-defense-in-depth",
            "--suite",
            "mns3-ed25519-mldsa65-slh192s-01",
            "--domain",
            "trust-root-update",
            "--assurance-label",
            "full-diversity",
        ]);
        assert_eq!(code, MunioExitCode::Ok, "stderr: {stderr}");
        assert!(stdout.contains("\"status\":\"admitted\""));
        assert!(stdout.contains("\"available_in_production\":true"));
        assert!(stdout.contains("\"stop_gate_limitation\":null"));
        assert!(stdout.contains("\"crypto_reduced_family_diversity\":false"));
        assert!(stdout.contains("\"warning\":null"));

        // Genesis hybrid signature validation also admits the dedicated execution-exception,
        // host-ipc-authorization, and independent-verifier-authorization signing domains.
        for domain in [
            "execution-exception",
            "host-ipc-authorization",
            "independent-verifier-authorization",
        ] {
            let (code, stdout, stderr) = run_cli_capture(&[
                "self",
                "crypto",
                "validate",
                "--profile",
                "hybrid-defense-in-depth",
                "--suite",
                "mns3-ed25519-mldsa65-slh192s-01",
                "--domain",
                domain,
                "--assurance-label",
                "full-diversity",
            ]);
            assert_eq!(code, MunioExitCode::Ok, "domain {domain} stderr: {stderr}");
            assert!(stdout.contains("\"status\":\"admitted\""));
            assert!(stdout.contains("\"available_in_production\":true"));
            assert!(stdout.contains("\"crypto_reduced_family_diversity\":false"));
        }

        // Exception-scoped mne2 without a cryptographically verified governance exception fails closed.
        let (code, stdout, stderr) = run_cli_capture(&[
            "self",
            "crypto",
            "validate",
            "--profile",
            "hybrid-defense-in-depth",
            "--suite",
            "mne2-x25519-mlkem768-01",
            "--payload-class",
            "unprotected",
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(stdout.is_empty());
        assert!(stderr.contains("crypto_profile_unavailable"));

        // Non-genesis profile epoch and cnsa-2.0 require a cryptographically verified selection envelope.
        let (code, stdout, stderr) = run_cli_capture(&[
            "self",
            "crypto",
            "validate",
            "--profile",
            "cnsa-2.0",
            "--suite",
            "cnsa2-mldsa87-slh256s-01",
            "--domain",
            "trust-root-update",
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(stdout.is_empty());
        assert!(stderr.contains("crypto_profile_unavailable"));

        let (code, stdout, stderr) = run_cli_capture(&[
            "self",
            "crypto",
            "validate",
            "--profile",
            "hybrid-defense-in-depth",
            "--suite",
            "mns3-ed25519-mldsa65-slh192s-01",
            "--domain",
            "delivery",
            "--profile-epoch",
            "1",
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(stdout.is_empty());
        assert!(stderr.contains("crypto_profile_unavailable"));

        // Unknown suite identifiers must return NotFound consistently across `validate` and `inspect`.
        let (code, stdout, stderr) = run_cli_capture(&[
            "self",
            "crypto",
            "validate",
            "--profile",
            "cnsa-2.0",
            "--suite",
            "bad",
            "--domain",
            "delivery",
        ]);
        assert_eq!(code, MunioExitCode::NotFound);
        assert!(stdout.is_empty());
        assert!(stderr.contains("unknown cryptographic suite"));

        // `--allow-unavailable` is only valid with `--payload-class` and must fail closed on `--domain`.
        let (code, stdout, stderr) = run_cli_capture(&[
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
        ]);
        assert_eq!(code, MunioExitCode::UsageError);
        assert!(stdout.is_empty());
        assert!(stderr.contains("--allow-unavailable is only valid with --payload-class"));

        // Unknown closed-registry identifiers in `validate` exit NotFound consistently across all
        // registry-backed flags (`--profile`, `--suite`, `--payload-class`, `--domain`,
        // `--assurance-label`).
        for not_found_args in [
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "bad",
                "--suite",
                "cnsa2-mldsa87-01",
                "--domain",
                "delivery",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "cnsa-2.0",
                "--suite",
                "bad",
                "--domain",
                "delivery",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "cnsa-2.0",
                "--suite",
                "cnsa2-mldsa87-01",
                "--payload-class",
                "bad",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "cnsa-2.0",
                "--suite",
                "cnsa2-mldsa87-01",
                "--domain",
                "bad",
            ],
            vec![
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
                "bad",
            ],
        ] {
            let (code, stdout, stderr) = run_cli_capture(&not_found_args);
            assert_eq!(
                code,
                MunioExitCode::NotFound,
                "expected NotFound for {not_found_args:?}, stderr={stderr}"
            );
            assert!(stdout.is_empty());
            assert!(stderr.contains("unknown"));
        }

        // Validate usage error paths (mismatched suite category, missing/duplicate/bad flags,
        // non-numeric epoch, and removed unverified raw-hex --selection-ref / --exception-ref flags).
        for bad_args in [
            vec!["self", "crypto", "validate"],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "cnsa-2.0",
                "--suite",
                "cnsa2-mldsa87-01",
                "--domain",
                "delivery",
                "--profile-epoch",
                "nope",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "cnsa-2.0",
                "--suite",
                "cnsa2-mldsa87-01",
                "--domain",
                "delivery",
                "--selection-ref",
                "11",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "hybrid-defense-in-depth",
                "--suite",
                "mne2-x25519-mlkem768-01",
                "--payload-class",
                "unprotected",
                "--exception-ref",
                "22",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "cnsa-2.0",
                "--suite",
                "cnsa2-mldsa87-01",
                "--payload-class",
                "unprotected",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "cnsa-2.0",
                "--suite",
                "cnsa2-mlkem1024-aes256gcm-01",
                "--domain",
                "delivery",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "cnsa-2.0",
                "--suite",
                "cnsa2-mldsa87-01",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--allow-unavailable",
                "--allow-unavailable",
            ],
            vec!["self", "crypto", "validate", "--bogus", "1"],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile",
                "cnsa-2.0",
                "--profile",
                "cnsa-2.0",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--suite",
                "cnsa2-mldsa87-01",
                "--suite",
                "cnsa2-mldsa87-01",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--payload-class",
                "backup",
                "--payload-class",
                "backup",
            ],
            vec![
                "self", "crypto", "validate", "--domain", "delivery", "--domain", "delivery",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--profile-epoch",
                "1",
                "--profile-epoch",
                "1",
            ],
            vec![
                "self",
                "crypto",
                "validate",
                "--assurance-label",
                "full-diversity",
                "--assurance-label",
                "full-diversity",
            ],
        ] {
            assert_eq!(
                run_cli_capture(&bad_args).0,
                MunioExitCode::UsageError,
                "expected UsageError for {bad_args:?}"
            );
        }

        // Negotiate strongest common suite & stop-gate refusal (zero silent fallback to mne2).
        let (code, stdout, stderr) = run_cli_capture(&[
            "self",
            "crypto",
            "negotiate",
            "--profile",
            "hybrid-defense-in-depth",
            "--category",
            "signature",
            "--local",
            "mns2-ed25519-mldsa65-01,mns3-ed25519-mldsa65-slh192s-01",
            "--peer",
            "mns3-ed25519-mldsa65-slh192s-01,mns2-ed25519-mldsa65-01",
        ]);
        assert_eq!(code, MunioExitCode::Ok, "stderr: {stderr}");
        assert!(stdout.contains("\"status\":\"negotiated\""));
        assert!(stdout.contains("\"mns3-ed25519-mldsa65-slh192s-01\""));
        assert!(stdout.contains("\"assurance_label\":\"full-diversity\""));
        assert!(stdout.contains("\"requires_exception\":false"));
        assert!(stdout.contains("\"advisory\":true"));
        assert!(stdout.contains("\"policy_validation_required\":true"));

        // Offering [mne3, mne2] in production MUST fail closed on LIM-PROTECTED-CLASS-HQC and
        // never silently downgrade to mne2.
        let (code, stdout, stderr) = run_cli_capture(&[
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
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(stdout.is_empty());
        assert!(stderr.contains("LIM-PROTECTED-CLASS-HQC"));

        // Offering only mne2 without a verified exception MUST fail closed.
        let (code, stdout, stderr) = run_cli_capture(&[
            "self",
            "crypto",
            "negotiate",
            "--profile",
            "hybrid-defense-in-depth",
            "--category",
            "envelope",
            "--local",
            "mne2-x25519-mlkem768-01",
            "--peer",
            "mne2-x25519-mlkem768-01",
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(stdout.is_empty());
        assert!(stderr.contains("crypto_profile_unavailable"));

        let (code, _, stderr) = run_cli_capture(&[
            "self",
            "crypto",
            "negotiate",
            "--profile",
            "cnsa-2.0",
            "--category",
            "tls",
            "--local",
            "cnsa2-tls-draft06",
            "--peer",
            "cnsa2-tls-draft06",
        ]);
        assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
        assert!(stderr.contains("LIM-CNSA2-TLS-DRAFT"));

        let (code, stdout, _) = run_cli_capture(&[
            "self",
            "crypto",
            "negotiate",
            "--profile=cnsa-2.0",
            "--category=tls",
            "--local=cnsa2-tls-draft06",
            "--peer=cnsa2-tls-draft06",
            "--allow-unavailable",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(stdout.contains("\"cnsa2-tls-draft06\""));

        for bad_args in [
            vec!["self", "crypto", "negotiate"],
            vec![
                "self",
                "crypto",
                "negotiate",
                "--allow-unavailable",
                "--allow-unavailable",
            ],
            vec!["self", "crypto", "negotiate", "--unknown", "x"],
            vec![
                "self",
                "crypto",
                "negotiate",
                "--profile",
                "cnsa-2.0",
                "--profile",
                "cnsa-2.0",
            ],
            vec![
                "self",
                "crypto",
                "negotiate",
                "--category",
                "tls",
                "--category",
                "tls",
            ],
            vec![
                "self",
                "crypto",
                "negotiate",
                "--local",
                "cnsa2-tls-draft06",
                "--local",
                "cnsa2-tls-draft06",
            ],
            vec![
                "self",
                "crypto",
                "negotiate",
                "--peer",
                "cnsa2-tls-draft06",
                "--peer",
                "cnsa2-tls-draft06",
            ],
        ] {
            assert_eq!(
                run_cli_capture(&bad_args).0,
                MunioExitCode::UsageError,
                "expected UsageError for {bad_args:?}"
            );
        }

        for not_found_args in [
            vec!["self", "crypto", "negotiate", "--profile", "bad"],
            vec!["self", "crypto", "negotiate", "--category", "bad"],
            vec!["self", "crypto", "negotiate", "--local", "bad-suite"],
            vec!["self", "crypto", "negotiate", "--peer", "bad-suite"],
        ] {
            let (code, stdout, stderr) = run_cli_capture(&not_found_args);
            assert_eq!(
                code,
                MunioExitCode::NotFound,
                "expected NotFound for {not_found_args:?}"
            );
            assert!(stdout.is_empty());
            assert!(stderr.contains("unknown"));
        }
    }
}

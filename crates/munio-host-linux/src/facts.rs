//! Bounded pure-Rust Linux host fact parsers and canonical MCJ-1 fact evidence projection.

use std::collections::BTreeMap;
use std::io::{self, Read};

use munio_contracts::mcj1::JsonValue;
use munio_host::{FactScope, HostStepExecutionContext};

use crate::error::LinuxHostError;
use crate::os_policy::{CHUNK_IO_BYTES, check_step_ctx};

/// Maximum byte length accepted when parsing standard Linux fact files (`/etc/os-release`,
/// `/proc/meminfo`, `/proc/uptime`, `/proc/sys/kernel/random/boot_id`).
pub const MAX_LINUX_FACT_FILE_BYTES: usize = 262_144;

/// Maximum line count processed when parsing standard Linux fact files.
pub const MAX_LINUX_FACT_LINES: usize = 4_096;

/// Dedicated maximum byte length accepted when parsing `/proc/cpuinfo` on high-core-count Linux
/// servers (8 MiB — accommodates 2,048+ logical CPUs while staying strictly bounded).
pub const MAX_LINUX_CPUINFO_BYTES: usize = 8_388_608;

/// Dedicated maximum line count processed when parsing `/proc/cpuinfo` on high-core-count hosts.
pub const MAX_LINUX_CPUINFO_LINES: usize = 131_072;

/// Maximum byte length permitted for any single `/proc/cpuinfo` line during streaming parsing.
pub const MAX_LINUX_CPUINFO_LINE_BYTES: usize = 16_384;

/// Maximum collection entries (packages, services, interfaces) admitted into a single fact
/// projection payload.
pub const MAX_LINUX_FACT_ENTRIES: usize = 512;

/// Maximum safe signed integer representable in canonical MCJ-1 JSON (`2^53 - 1`).
const MAX_MCJ1_SAFE_U64: u64 = 9_007_199_254_740_991;

/// Parsed Linux distribution metadata from `/etc/os-release`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxOsRelease {
    /// Distribution identifier (`ID`, for example `"ubuntu"`, `"debian"`, `"fedora"`).
    pub id: String,
    /// Distribution display name (`NAME`).
    pub name: String,
    /// Optional distribution version identifier (`VERSION_ID`).
    pub version_id: Option<String>,
    /// Optional human-readable description (`PRETTY_NAME`).
    pub pretty_name: Option<String>,
    /// Optional distribution build identifier (`BUILD_ID`).
    pub build_id: Option<String>,
}

/// Parsed Linux memory inventory from `/proc/meminfo` (values in KiB).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinuxMemoryFacts {
    /// Total physical RAM in KiB (`MemTotal`).
    pub mem_total_kib: u64,
    /// Available physical RAM in KiB (`MemAvailable`).
    pub mem_available_kib: u64,
    /// Total swap space in KiB (`SwapTotal`).
    pub swap_total_kib: u64,
    /// Free swap space in KiB (`SwapFree`).
    pub swap_free_kib: u64,
}

/// Parsed Linux CPU summary from `/proc/cpuinfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxCpuFacts {
    /// Number of logical CPU entries (`processor` stanzas).
    pub logical_cpus: u32,
    /// First sanitized CPU model/hardware descriptor if present.
    pub model_name: Option<String>,
}

/// Bounded summary of a single Linux network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxNetworkInterfaceFact {
    /// Interface name (for example `"eth0"` or `"lo"`).
    pub name: String,
    /// Operational state (for example `"up"`, `"down"`, `"unknown"`).
    pub operstate: String,
    /// Optional MTU value.
    pub mtu: Option<u32>,
}

/// Bounded Linux host security posture summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxSecurityPostureFacts {
    /// Active Linux Security Module name if detected (for example `"selinux"`, `"apparmor"`, `"none"`).
    pub lsm: Option<String>,
    /// Whether UEFI firmware (`/sys/firmware/efi`) is present.
    pub efi_boot: bool,
    /// Whether a hardware TPM device (`/sys/class/tpm/tpm0`) is present.
    pub tpm_present: bool,
    /// Whether kernel lockdown mode is active.
    pub kernel_lockdown: Option<String>,
}

/// Aggregated Linux host facts supplied by a concrete [`crate::backend::LinuxSystemOps`]
/// implementation for canonical MCJ-1 projection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxHostFactsInput {
    /// Kernel name (`uname().sysname`, typically `"Linux"`).
    pub kernel_sysname: String,
    /// Kernel release (`uname().release`).
    pub kernel_release: String,
    /// Hardware architecture (`uname().machine`, for example `"x86_64"` or `"aarch64"`).
    pub machine_arch: String,
    /// Hostname (`uname().nodename`).
    pub hostname: String,
    /// Optional parsed `/etc/os-release`.
    pub os_release: Option<LinuxOsRelease>,
    /// Optional parsed `/proc/meminfo`.
    pub memory: Option<LinuxMemoryFacts>,
    /// Optional parsed `/proc/cpuinfo`.
    pub cpu: Option<LinuxCpuFacts>,
    /// Optional system uptime in whole seconds (`/proc/uptime`).
    pub uptime_secs: Option<u64>,
    /// Optional canonical kernel boot UUID (`/proc/sys/kernel/random/boot_id`).
    pub boot_id: Option<String>,
    /// Optional installed packages map (`name -> version`). `None` indicates package inventory was
    /// not collected and fails closed when a package-bearing [`FactScope`] is requested.
    pub installed_packages: Option<BTreeMap<String, String>>,
    /// Optional services state map (`service_name -> state`). `None` indicates service inventory
    /// was not collected and fails closed when a service-bearing [`FactScope`] is requested.
    pub services: Option<BTreeMap<String, String>>,
    /// Optional network interface summaries. `None` indicates network inventory was not collected
    /// and fails closed when a network-bearing [`FactScope`] is requested.
    pub network_interfaces: Option<Vec<LinuxNetworkInterfaceFact>>,
    /// Optional host security posture summary. `None` indicates security posture was not collected
    /// and fails closed when a posture-bearing [`FactScope`] is requested.
    pub security_posture: Option<LinuxSecurityPostureFacts>,
}

fn check_fact_input_bounds(raw: &str) -> Result<(), LinuxHostError> {
    if raw.len() > MAX_LINUX_FACT_FILE_BYTES {
        return Err(LinuxHostError::InvalidFactPayload(
            "linux fact payload exceeds maximum byte limit",
        ));
    }
    if raw.bytes().any(|b| b == 0) {
        return Err(LinuxHostError::InvalidFactPayload(
            "linux fact payload contains NUL byte",
        ));
    }
    Ok(())
}

fn sanitize_single_line_text(raw: &str) -> Result<String, LinuxHostError> {
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(LinuxHostError::InvalidFactPayload(
            "linux fact text value contains ASCII control bytes",
        ));
    }
    Ok(trimmed.to_owned())
}

fn unquote_os_release_value(raw: &str) -> Result<String, LinuxHostError> {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix('"') {
        let mut out = String::with_capacity(after_open.len());
        let mut chars = after_open.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    let Some(next) = chars.next() else {
                        return Err(LinuxHostError::InvalidFactPayload(
                            "dangling escape sequence in /etc/os-release value",
                        ));
                    };
                    if matches!(next, '"' | '\\' | '$' | '`' | '\'') {
                        out.push(next);
                    } else {
                        return Err(LinuxHostError::InvalidFactPayload(
                            "unsupported backslash escape in /etc/os-release double-quoted value",
                        ));
                    }
                }
                '"' => {
                    closed = true;
                    break;
                }
                _ => out.push(ch),
            }
        }
        if !closed {
            return Err(LinuxHostError::InvalidFactPayload(
                "unterminated double-quoted /etc/os-release value",
            ));
        }
        if chars.next().is_some() {
            return Err(LinuxHostError::InvalidFactPayload(
                "unexpected trailing characters after closing double quote in /etc/os-release",
            ));
        }
        return sanitize_single_line_text(&out);
    }
    if let Some(after_open) = trimmed.strip_prefix('\'') {
        let mut out = String::with_capacity(after_open.len());
        let mut chars = after_open.chars();
        let mut closed = false;
        for ch in chars.by_ref() {
            if ch == '\'' {
                closed = true;
                break;
            }
            out.push(ch);
        }
        if !closed {
            return Err(LinuxHostError::InvalidFactPayload(
                "unterminated single-quoted /etc/os-release value",
            ));
        }
        if chars.next().is_some() {
            return Err(LinuxHostError::InvalidFactPayload(
                "unexpected trailing characters after closing single quote in /etc/os-release",
            ));
        }
        return sanitize_single_line_text(&out);
    }
    if trimmed
        .chars()
        .any(|c| c == '"' || c == '\'' || c.is_ascii_whitespace())
    {
        return Err(LinuxHostError::InvalidFactPayload(
            "unquoted /etc/os-release value contains disallowed quote or whitespace",
        ));
    }
    sanitize_single_line_text(trimmed)
}

/// Parse `/etc/os-release` contents under strict byte, line, and character hygiene bounds.
///
/// # Errors
///
/// Returns [`LinuxHostError::InvalidFactPayload`] if the input exceeds limits, contains NUL or
/// control characters, has malformed quote escapes, or omits required `ID`/`NAME` metadata.
pub fn parse_os_release(raw: &str) -> Result<LinuxOsRelease, LinuxHostError> {
    check_fact_input_bounds(raw)?;
    let mut parsed = LinuxOsRelease::default();
    let mut lines = 0usize;
    for line in raw.lines() {
        lines += 1;
        if lines > MAX_LINUX_FACT_LINES {
            return Err(LinuxHostError::InvalidFactPayload(
                "/etc/os-release exceeds maximum line count",
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            return Err(LinuxHostError::InvalidFactPayload(
                "malformed key=value line in /etc/os-release",
            ));
        };
        let key_trimmed = key.trim();
        let value = unquote_os_release_value(val)?;
        match key_trimmed {
            "ID" => parsed.id = value,
            "NAME" => parsed.name = value,
            "VERSION_ID" if !value.is_empty() => parsed.version_id = Some(value),
            "PRETTY_NAME" if !value.is_empty() => parsed.pretty_name = Some(value),
            "BUILD_ID" if !value.is_empty() => parsed.build_id = Some(value),
            _ => {}
        }
    }
    if parsed.id.is_empty() || parsed.name.is_empty() {
        return Err(LinuxHostError::InvalidFactPayload(
            "/etc/os-release missing required ID or NAME field",
        ));
    }
    Ok(parsed)
}

fn parse_meminfo_kib(value_part: &str) -> Result<u64, LinuxHostError> {
    let mut tokens = value_part.split_whitespace();
    let Some(num_tok) = tokens.next() else {
        return Err(LinuxHostError::InvalidFactPayload(
            "missing integer value in /proc/meminfo line",
        ));
    };
    let val = num_tok.parse::<u64>().map_err(|_| {
        LinuxHostError::InvalidFactPayload("invalid unsigned integer in /proc/meminfo")
    })?;
    if val > MAX_MCJ1_SAFE_U64 {
        return Err(LinuxHostError::InvalidFactPayload(
            "/proc/meminfo value exceeds safe MCJ-1 integer bound",
        ));
    }
    if let Some(unit) = tokens.next()
        && unit != "kB"
    {
        return Err(LinuxHostError::InvalidFactPayload(
            "unexpected unit in /proc/meminfo line",
        ));
    }
    Ok(val)
}

/// Parse `/proc/meminfo` contents into bounded KiB memory metrics.
///
/// # Errors
///
/// Returns [`LinuxHostError::InvalidFactPayload`] if bounds are exceeded, required `MemTotal` is
/// missing, or any tracked numeric line is malformed.
pub fn parse_meminfo(raw: &str) -> Result<LinuxMemoryFacts, LinuxHostError> {
    check_fact_input_bounds(raw)?;
    let mut facts = LinuxMemoryFacts::default();
    let mut saw_mem_total = false;
    let mut lines = 0usize;
    for line in raw.lines() {
        lines += 1;
        if lines > MAX_LINUX_FACT_LINES {
            return Err(LinuxHostError::InvalidFactPayload(
                "/proc/meminfo exceeds maximum line count",
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((key, rest)) = trimmed.split_once(':') else {
            continue;
        };
        match key.trim() {
            "MemTotal" => {
                facts.mem_total_kib = parse_meminfo_kib(rest)?;
                saw_mem_total = true;
            }
            "MemAvailable" => {
                facts.mem_available_kib = parse_meminfo_kib(rest)?;
            }
            "SwapTotal" => {
                facts.swap_total_kib = parse_meminfo_kib(rest)?;
            }
            "SwapFree" => {
                facts.swap_free_kib = parse_meminfo_kib(rest)?;
            }
            _ => {}
        }
    }
    if !saw_mem_total {
        return Err(LinuxHostError::InvalidFactPayload(
            "/proc/meminfo missing required MemTotal entry",
        ));
    }
    Ok(facts)
}

fn consume_cpuinfo_line(
    line: &str,
    logical_cpus: &mut u32,
    model_name: &mut Option<String>,
) -> Result<(), LinuxHostError> {
    let Some((key, rest)) = line.split_once(':') else {
        return Ok(());
    };
    match key.trim() {
        "processor" => {
            *logical_cpus =
                logical_cpus
                    .checked_add(1)
                    .ok_or(LinuxHostError::InvalidFactPayload(
                        "/proc/cpuinfo logical CPU count overflow",
                    ))?;
        }
        "model name" | "Hardware" if model_name.is_none() => {
            let cleaned = sanitize_single_line_text(rest)?;
            if !cleaned.is_empty() {
                *model_name = Some(cleaned);
            }
        }
        _ => {}
    }
    Ok(())
}

/// Parse `/proc/cpuinfo` contents into bounded logical CPU count and model summary using dedicated
/// large-host ceilings ([`MAX_LINUX_CPUINFO_BYTES`] and [`MAX_LINUX_CPUINFO_LINES`]).
///
/// # Errors
///
/// Returns [`LinuxHostError::InvalidFactPayload`] if bounds are exceeded, NUL/control bytes
/// appear, or zero logical `processor` entries are found.
pub fn parse_cpuinfo(raw: &str) -> Result<LinuxCpuFacts, LinuxHostError> {
    if raw.len() > MAX_LINUX_CPUINFO_BYTES {
        return Err(LinuxHostError::InvalidFactPayload(
            "/proc/cpuinfo exceeds maximum byte limit",
        ));
    }
    if raw.bytes().any(|b| b == 0) {
        return Err(LinuxHostError::InvalidFactPayload(
            "/proc/cpuinfo contains NUL byte",
        ));
    }
    let mut logical_cpus = 0u32;
    let mut model_name: Option<String> = None;
    let mut lines = 0usize;
    for line in raw.lines() {
        lines += 1;
        if lines > MAX_LINUX_CPUINFO_LINES {
            return Err(LinuxHostError::InvalidFactPayload(
                "/proc/cpuinfo exceeds maximum line count",
            ));
        }
        if line.len() > MAX_LINUX_CPUINFO_LINE_BYTES {
            return Err(LinuxHostError::InvalidFactPayload(
                "/proc/cpuinfo line exceeds maximum byte length",
            ));
        }
        consume_cpuinfo_line(line, &mut logical_cpus, &mut model_name)?;
    }
    if logical_cpus == 0 {
        return Err(LinuxHostError::InvalidFactPayload(
            "/proc/cpuinfo contains zero processor entries",
        ));
    }
    Ok(LinuxCpuFacts {
        logical_cpus,
        model_name,
    })
}

/// Stream-parse `/proc/cpuinfo` from a [`Read`] source in bounded [`CHUNK_IO_BYTES`] chunks
/// without buffering the entire file in memory, enforcing [`MAX_LINUX_CPUINFO_BYTES`],
/// [`MAX_LINUX_CPUINFO_LINES`], [`MAX_LINUX_CPUINFO_LINE_BYTES`], and cooperative `ctx`
/// cancellation/deadlines.
///
/// # Errors
///
/// Returns [`LinuxHostError::Cancelled`], [`LinuxHostError::DeadlineExceeded`],
/// [`LinuxHostError::InvalidFactPayload`], or [`LinuxHostError::SystemOperationFailed`].
pub fn parse_cpuinfo_reader<R: Read>(
    reader: &mut R,
    ctx: &HostStepExecutionContext<'_>,
) -> Result<LinuxCpuFacts, LinuxHostError> {
    let mut logical_cpus = 0u32;
    let mut model_name: Option<String> = None;
    let mut total_bytes = 0usize;
    let mut lines = 0usize;
    let mut line_buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; CHUNK_IO_BYTES];

    let process_line = |buf: &mut Vec<u8>,
                        lines: &mut usize,
                        logical_cpus: &mut u32,
                        model_name: &mut Option<String>|
     -> Result<(), LinuxHostError> {
        *lines += 1;
        if *lines > MAX_LINUX_CPUINFO_LINES {
            return Err(LinuxHostError::InvalidFactPayload(
                "/proc/cpuinfo exceeds maximum line count",
            ));
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        let line = std::str::from_utf8(buf).map_err(|_| {
            LinuxHostError::InvalidFactPayload("/proc/cpuinfo line is not valid UTF-8")
        })?;
        consume_cpuinfo_line(line, logical_cpus, model_name)?;
        buf.clear();
        Ok(())
    };

    loop {
        check_step_ctx(ctx)?;
        match reader.read(&mut chunk) {
            Ok(0) => {
                if !line_buf.is_empty() {
                    process_line(
                        &mut line_buf,
                        &mut lines,
                        &mut logical_cpus,
                        &mut model_name,
                    )?;
                }
                break;
            }
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n);
                if total_bytes > MAX_LINUX_CPUINFO_BYTES {
                    return Err(LinuxHostError::InvalidFactPayload(
                        "/proc/cpuinfo exceeds maximum byte limit",
                    ));
                }
                for &b in &chunk[..n] {
                    if b == 0 {
                        return Err(LinuxHostError::InvalidFactPayload(
                            "/proc/cpuinfo contains NUL byte",
                        ));
                    }
                    if b == b'\n' {
                        process_line(
                            &mut line_buf,
                            &mut lines,
                            &mut logical_cpus,
                            &mut model_name,
                        )?;
                    } else {
                        if line_buf.len() >= MAX_LINUX_CPUINFO_LINE_BYTES {
                            return Err(LinuxHostError::InvalidFactPayload(
                                "/proc/cpuinfo line exceeds maximum byte length",
                            ));
                        }
                        line_buf.push(b);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(LinuxHostError::SystemOperationFailed(
                    "failed to read /proc/cpuinfo",
                ));
            }
        }
    }

    if logical_cpus == 0 {
        return Err(LinuxHostError::InvalidFactPayload(
            "/proc/cpuinfo contains zero processor entries",
        ));
    }
    Ok(LinuxCpuFacts {
        logical_cpus,
        model_name,
    })
}

/// Parse whole uptime seconds from `/proc/uptime` without floating-point arithmetic.
///
/// # Errors
///
/// Returns [`LinuxHostError::InvalidFactPayload`] if input is malformed or exceeds safe bounds.
pub fn parse_uptime_secs(raw: &str) -> Result<u64, LinuxHostError> {
    check_fact_input_bounds(raw)?;
    let Some(first_tok) = raw.split_whitespace().next() else {
        return Err(LinuxHostError::InvalidFactPayload("/proc/uptime is empty"));
    };
    let (whole_part, frac_part) = match first_tok.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (first_tok, None),
    };
    if !whole_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LinuxHostError::InvalidFactPayload(
            "/proc/uptime contains non-numeric seconds",
        ));
    }
    if let Some(frac) = frac_part
        && (frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(LinuxHostError::InvalidFactPayload(
            "/proc/uptime contains invalid fractional seconds",
        ));
    }
    let secs = whole_part
        .parse::<u64>()
        .map_err(|_| LinuxHostError::InvalidFactPayload("/proc/uptime seconds overflow"))?;
    if secs > MAX_MCJ1_SAFE_U64 {
        return Err(LinuxHostError::InvalidFactPayload(
            "/proc/uptime seconds exceed safe MCJ-1 integer bound",
        ));
    }
    Ok(secs)
}

fn is_lower_ascii_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// Parse and validate a canonical lowercase UUID kernel boot ID from
/// `/proc/sys/kernel/random/boot_id`.
///
/// # Errors
///
/// Returns [`LinuxHostError::InvalidFactPayload`] if the trimmed value is not a canonical
/// non-nil lowercase `8-4-4-4-12` UUID.
pub fn parse_boot_id(raw: &str) -> Result<String, LinuxHostError> {
    check_fact_input_bounds(raw)?;
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 36 {
        return Err(LinuxHostError::InvalidFactPayload(
            "invalid canonical UUID in /proc/sys/kernel/random/boot_id",
        ));
    }
    let mut all_zero = true;
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return Err(LinuxHostError::InvalidFactPayload(
                    "invalid canonical UUID in /proc/sys/kernel/random/boot_id",
                ));
            }
        } else {
            if !is_lower_ascii_hex(b) {
                return Err(LinuxHostError::InvalidFactPayload(
                    "invalid canonical UUID in /proc/sys/kernel/random/boot_id",
                ));
            }
            if b != b'0' {
                all_zero = false;
            }
        }
    }
    if all_zero {
        return Err(LinuxHostError::InvalidFactPayload(
            "nil UUID is invalid for /proc/sys/kernel/random/boot_id",
        ));
    }
    Ok(trimmed.to_owned())
}

fn u64_to_mcj1_int(value: u64) -> Result<JsonValue, LinuxHostError> {
    if value > MAX_MCJ1_SAFE_U64 {
        return Err(LinuxHostError::InvalidFactPayload(
            "numeric Linux fact exceeds safe MCJ-1 integer bound",
        ));
    }
    let as_i64 = i64::try_from(value)
        .map_err(|_| LinuxHostError::InvalidFactPayload("numeric Linux fact overflows i64"))?;
    Ok(JsonValue::Int(as_i64))
}

fn require_non_empty_fact_text(raw: &str, msg: &'static str) -> Result<String, LinuxHostError> {
    let cleaned = sanitize_single_line_text(raw)?;
    if cleaned.is_empty() {
        return Err(LinuxHostError::InvalidFactPayload(msg));
    }
    Ok(cleaned)
}

fn insert_os_facts(
    facts: &mut BTreeMap<String, JsonValue>,
    input: &LinuxHostFactsInput,
) -> Result<(), LinuxHostError> {
    facts.insert(
        "kernel_sysname".to_owned(),
        JsonValue::String(require_non_empty_fact_text(
            &input.kernel_sysname,
            "missing kernel_sysname for requested OS fact scope",
        )?),
    );
    facts.insert(
        "kernel_release".to_owned(),
        JsonValue::String(require_non_empty_fact_text(
            &input.kernel_release,
            "missing kernel_release for requested OS fact scope",
        )?),
    );
    facts.insert(
        "machine_arch".to_owned(),
        JsonValue::String(require_non_empty_fact_text(
            &input.machine_arch,
            "missing machine_arch for requested OS fact scope",
        )?),
    );
    facts.insert(
        "hostname".to_owned(),
        JsonValue::String(require_non_empty_fact_text(
            &input.hostname,
            "missing hostname for requested OS fact scope",
        )?),
    );
    let os = input
        .os_release
        .as_ref()
        .ok_or(LinuxHostError::InvalidFactPayload(
            "missing os_release for requested OS fact scope",
        ))?;
    facts.insert("os_id".to_owned(), JsonValue::String(os.id.clone()));
    facts.insert("os_name".to_owned(), JsonValue::String(os.name.clone()));
    if let Some(ref version_id) = os.version_id {
        facts.insert(
            "os_version_id".to_owned(),
            JsonValue::String(version_id.clone()),
        );
    }
    if let Some(ref pretty_name) = os.pretty_name {
        facts.insert(
            "os_pretty_name".to_owned(),
            JsonValue::String(pretty_name.clone()),
        );
    }
    if let Some(ref build_id) = os.build_id {
        facts.insert(
            "os_build_id".to_owned(),
            JsonValue::String(build_id.clone()),
        );
    }
    let uptime = input.uptime_secs.ok_or(LinuxHostError::InvalidFactPayload(
        "missing uptime_secs for requested OS fact scope",
    ))?;
    facts.insert("uptime_secs".to_owned(), u64_to_mcj1_int(uptime)?);
    let boot_id = input
        .boot_id
        .as_ref()
        .ok_or(LinuxHostError::InvalidFactPayload(
            "missing boot_id for requested OS fact scope",
        ))?;
    facts.insert("boot_id".to_owned(), JsonValue::String(boot_id.clone()));
    Ok(())
}

fn insert_hardware_facts(
    facts: &mut BTreeMap<String, JsonValue>,
    input: &LinuxHostFactsInput,
) -> Result<(), LinuxHostError> {
    let cpu = input
        .cpu
        .as_ref()
        .ok_or(LinuxHostError::InvalidFactPayload(
            "missing cpu facts for requested hardware fact scope",
        ))?;
    facts.insert(
        "logical_cpus".to_owned(),
        JsonValue::Int(i64::from(cpu.logical_cpus)),
    );
    if let Some(ref model) = cpu.model_name {
        facts.insert("cpu_model".to_owned(), JsonValue::String(model.clone()));
    }
    let mem = input.memory.ok_or(LinuxHostError::InvalidFactPayload(
        "missing memory facts for requested hardware fact scope",
    ))?;
    facts.insert(
        "mem_total_kib".to_owned(),
        u64_to_mcj1_int(mem.mem_total_kib)?,
    );
    facts.insert(
        "mem_available_kib".to_owned(),
        u64_to_mcj1_int(mem.mem_available_kib)?,
    );
    facts.insert(
        "swap_total_kib".to_owned(),
        u64_to_mcj1_int(mem.swap_total_kib)?,
    );
    facts.insert(
        "swap_free_kib".to_owned(),
        u64_to_mcj1_int(mem.swap_free_kib)?,
    );
    Ok(())
}

fn insert_packages_facts(
    facts: &mut BTreeMap<String, JsonValue>,
    input: &LinuxHostFactsInput,
) -> Result<(), LinuxHostError> {
    let installed_packages =
        input
            .installed_packages
            .as_ref()
            .ok_or(LinuxHostError::InvalidFactPayload(
                "missing installed_packages for requested package fact scope",
            ))?;
    if installed_packages.len() > MAX_LINUX_FACT_ENTRIES {
        return Err(LinuxHostError::InvalidFactPayload(
            "installed_packages fact count exceeds maximum bound",
        ));
    }
    let mut pkg_map = BTreeMap::new();
    for (name, ver) in installed_packages {
        pkg_map.insert(
            sanitize_single_line_text(name)?,
            JsonValue::String(sanitize_single_line_text(ver)?),
        );
    }
    facts.insert("installed_packages".to_owned(), JsonValue::Object(pkg_map));
    Ok(())
}

fn insert_services_facts(
    facts: &mut BTreeMap<String, JsonValue>,
    input: &LinuxHostFactsInput,
) -> Result<(), LinuxHostError> {
    let services = input
        .services
        .as_ref()
        .ok_or(LinuxHostError::InvalidFactPayload(
            "missing services for requested service fact scope",
        ))?;
    if services.len() > MAX_LINUX_FACT_ENTRIES {
        return Err(LinuxHostError::InvalidFactPayload(
            "services fact count exceeds maximum bound",
        ));
    }
    let mut svc_map = BTreeMap::new();
    for (name, state) in services {
        svc_map.insert(
            sanitize_single_line_text(name)?,
            JsonValue::String(sanitize_single_line_text(state)?),
        );
    }
    facts.insert("services".to_owned(), JsonValue::Object(svc_map));
    Ok(())
}

fn insert_network_facts(
    facts: &mut BTreeMap<String, JsonValue>,
    input: &LinuxHostFactsInput,
) -> Result<(), LinuxHostError> {
    let network_interfaces =
        input
            .network_interfaces
            .as_ref()
            .ok_or(LinuxHostError::InvalidFactPayload(
                "missing network_interfaces for requested network fact scope",
            ))?;
    if network_interfaces.len() > MAX_LINUX_FACT_ENTRIES {
        return Err(LinuxHostError::InvalidFactPayload(
            "network_interfaces fact count exceeds maximum bound",
        ));
    }
    let mut sorted = network_interfaces.clone();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let mut arr = Vec::with_capacity(sorted.len());
    for iface in sorted {
        let mut obj = BTreeMap::new();
        obj.insert(
            "name".to_owned(),
            JsonValue::String(sanitize_single_line_text(&iface.name)?),
        );
        obj.insert(
            "operstate".to_owned(),
            JsonValue::String(sanitize_single_line_text(&iface.operstate)?),
        );
        if let Some(mtu) = iface.mtu {
            obj.insert("mtu".to_owned(), JsonValue::Int(i64::from(mtu)));
        }
        arr.push(JsonValue::Object(obj));
    }
    facts.insert("network_interfaces".to_owned(), JsonValue::Array(arr));
    Ok(())
}

fn insert_security_posture_facts(
    facts: &mut BTreeMap<String, JsonValue>,
    input: &LinuxHostFactsInput,
) -> Result<(), LinuxHostError> {
    let posture = input
        .security_posture
        .as_ref()
        .ok_or(LinuxHostError::InvalidFactPayload(
            "missing security_posture for requested security posture fact scope",
        ))?;
    facts.insert("efi_boot".to_owned(), JsonValue::Bool(posture.efi_boot));
    facts.insert(
        "tpm_present".to_owned(),
        JsonValue::Bool(posture.tpm_present),
    );
    if let Some(ref lsm) = posture.lsm {
        facts.insert(
            "lsm".to_owned(),
            JsonValue::String(sanitize_single_line_text(lsm)?),
        );
    }
    if let Some(ref lockdown) = posture.kernel_lockdown {
        facts.insert(
            "kernel_lockdown".to_owned(),
            JsonValue::String(sanitize_single_line_text(lockdown)?),
        );
    }
    Ok(())
}

/// Project collected Linux host facts for a requested [`FactScope`] and optional `include_keys`
/// allowlist into a deterministic canonical MCJ-1 [`JsonValue`].
///
/// # Errors
///
/// Returns [`LinuxHostError::InvalidFactPayload`] if any input string contains control bytes,
/// numeric values exceed MCJ-1 safe integer bounds, or collections exceed
/// [`MAX_LINUX_FACT_ENTRIES`].
pub fn build_facts_evidence_json(
    scope: FactScope,
    include_keys: &[String],
    input: &LinuxHostFactsInput,
) -> Result<JsonValue, LinuxHostError> {
    let mut facts = BTreeMap::new();
    match scope {
        FactScope::SystemSummary => {
            insert_os_facts(&mut facts, input)?;
            insert_hardware_facts(&mut facts, input)?;
        }
        FactScope::Hardware => {
            insert_hardware_facts(&mut facts, input)?;
        }
        FactScope::OperatingSystem => {
            insert_os_facts(&mut facts, input)?;
        }
        FactScope::InstalledPackages => {
            insert_packages_facts(&mut facts, input)?;
        }
        FactScope::Services => {
            insert_services_facts(&mut facts, input)?;
        }
        FactScope::NetworkInterfaces => {
            insert_network_facts(&mut facts, input)?;
        }
        FactScope::SecurityPosture => {
            insert_security_posture_facts(&mut facts, input)?;
        }
        FactScope::All => {
            insert_os_facts(&mut facts, input)?;
            insert_hardware_facts(&mut facts, input)?;
            insert_packages_facts(&mut facts, input)?;
            insert_services_facts(&mut facts, input)?;
            insert_network_facts(&mut facts, input)?;
            insert_security_posture_facts(&mut facts, input)?;
        }
    }

    if !include_keys.is_empty() {
        facts.retain(|k, _| include_keys.iter().any(|allowed| allowed == k));
    }

    let mut root = BTreeMap::new();
    root.insert("platform".to_owned(), JsonValue::String("linux".to_owned()));
    root.insert(
        "scope".to_owned(),
        JsonValue::String(scope.as_str().to_owned()),
    );
    root.insert("facts".to_owned(), JsonValue::Object(facts));
    Ok(JsonValue::Object(root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_os_release_handles_double_single_unquoted_and_rejects_malformed() {
        let sample = "\
# comment line\n\
\n\
NAME=\"Ubuntu\"\n\
ID=ubuntu\n\
VERSION_ID='24.04'\n\
PRETTY_NAME=\"Ubuntu \\\"24.04\\\" LTS\"\n\
BUILD_ID=20261201\n\
IGNORED_KEY=ignored\n";
        let parsed = parse_os_release(sample);
        assert_eq!(
            parsed,
            Ok(LinuxOsRelease {
                id: "ubuntu".to_owned(),
                name: "Ubuntu".to_owned(),
                version_id: Some("24.04".to_owned()),
                pretty_name: Some("Ubuntu \"24.04\" LTS".to_owned()),
                build_id: Some("20261201".to_owned()),
            })
        );

        assert!(parse_os_release("NAME=OnlyName\n").is_err());
        assert!(parse_os_release("ID=onlyid\n").is_err());
        assert!(parse_os_release("MALFORMED_LINE_WITHOUT_EQUALS\n").is_err());
        assert!(parse_os_release("ID=a\nNAME=\"trailing\\\"\n").is_err());
        assert!(parse_os_release("ID=a\nNAME=\"unterminated\n").is_err());
        assert!(parse_os_release("ID=a\nNAME=\"\n").is_err());
        assert!(parse_os_release("ID=a\nNAME='unterminated\n").is_err());
        assert!(parse_os_release("ID=a\nNAME='\n").is_err());
        assert!(parse_os_release("ID=a\nNAME=\"ok\\\\\"\n").is_ok());
        assert!(parse_os_release("ID=a\nNAME=\"bad\x07ctrl\"\n").is_err());
        assert!(parse_os_release("ID=a\0b\nNAME=x\n").is_err());

        // Strict freedesktop os-release quote and escape grammar:
        // - Double quotes accept only \", \\, \$, \`, and \' escapes; reject unescaped interior
        //   quotes, trailing garbage, and unknown escape sequences.
        // - Single quotes preserve backslashes literally and reject interior single quotes or
        //   trailing garbage.
        // - Unquoted values reject quotes and whitespace.
        let escaped = parse_os_release(
            "ID=custom\nNAME=\"Alpha \\\"Beta\\\" \\\\ \\$1 \\`cmd\\` \\'q\\'\"\nVERSION_ID='raw\\back\\slash'\n",
        );
        assert_eq!(
            escaped,
            Ok(LinuxOsRelease {
                id: "custom".to_owned(),
                name: "Alpha \"Beta\" \\ $1 `cmd` 'q'".to_owned(),
                version_id: Some("raw\\back\\slash".to_owned()),
                pretty_name: None,
                build_id: None,
            })
        );
        assert!(parse_os_release("ID=a\nNAME=\"Example\"suffix\"\n").is_err());
        assert!(parse_os_release("ID=a\nNAME=\"Example\"extra\n").is_err());
        assert!(parse_os_release("ID=a\nNAME=\"bad\\z\"\n").is_err());
        assert!(parse_os_release("ID=a\nNAME='Example'suffix'\n").is_err());
        assert!(parse_os_release("ID=a\nNAME='Example'extra\n").is_err());
        assert!(parse_os_release("ID=a\nNAME=unquoted\"quote\n").is_err());
        assert!(parse_os_release("ID=a\nNAME=unquoted'quote\n").is_err());
        assert!(parse_os_release("ID=a\nNAME=unquoted with space\n").is_err());

        // Empty optional fields must remain None rather than Some("").
        let empty_optionals = parse_os_release(
            "ID=alpine\nNAME=Alpine\nVERSION_ID=\"\"\nPRETTY_NAME=''\nBUILD_ID=\n",
        );
        assert_eq!(
            empty_optionals,
            Ok(LinuxOsRelease {
                id: "alpine".to_owned(),
                name: "Alpine".to_owned(),
                version_id: None,
                pretty_name: None,
                build_id: None,
            })
        );

        // Exact byte-limit boundary + oversized (+1 and +2) with otherwise valid content.
        let prefix = "ID=a\nNAME=b\n#";
        let exact_bytes = format!(
            "{prefix}{}",
            "x".repeat(MAX_LINUX_FACT_FILE_BYTES - prefix.len())
        );
        assert_eq!(exact_bytes.len(), MAX_LINUX_FACT_FILE_BYTES);
        assert!(parse_os_release(&exact_bytes).is_ok());
        let oversized_one = format!("{exact_bytes}x");
        assert!(parse_os_release(&oversized_one).is_err());
        let oversized_two = format!("{exact_bytes}xx");
        assert!(parse_os_release(&oversized_two).is_err());

        // Exact line-limit boundary + oversized (+1 and +2) with otherwise valid content.
        let os_exact_lines = format!("ID=a\nNAME=b\n{}", "#\n".repeat(MAX_LINUX_FACT_LINES - 2));
        assert!(parse_os_release(&os_exact_lines).is_ok());
        let os_too_many_one = format!("{os_exact_lines}#\n");
        assert!(parse_os_release(&os_too_many_one).is_err());
        let os_too_many_two = format!("{os_exact_lines}#\n#\n");
        assert!(parse_os_release(&os_too_many_two).is_err());
    }

    #[test]
    fn parse_meminfo_cpuinfo_uptime_and_boot_id_enforce_bounds() {
        let mem = parse_meminfo(
            "MemTotal:       16384000 kB\nMemAvailable:   12000000 kB\nSwapTotal:      2048000 kB\nSwapFree:       2048000 kB\nOther: 1 kB\nno_colon_line\n\n",
        );
        assert_eq!(
            mem,
            Ok(LinuxMemoryFacts {
                mem_total_kib: 16_384_000,
                mem_available_kib: 12_000_000,
                swap_total_kib: 2_048_000,
                swap_free_kib: 2_048_000,
            })
        );
        assert!(parse_meminfo("MemAvailable: 100 kB\n").is_err());
        assert!(parse_meminfo("MemTotal: \n").is_err());
        assert!(parse_meminfo("MemTotal: notanumber kB\n").is_err());
        assert!(parse_meminfo("MemTotal: 100 MB\n").is_err());
        assert_eq!(
            parse_meminfo(&format!("MemTotal: {MAX_MCJ1_SAFE_U64} kB\n")).map(|m| m.mem_total_kib),
            Ok(MAX_MCJ1_SAFE_U64)
        );
        assert!(parse_meminfo(&format!("MemTotal: {} kB\n", MAX_MCJ1_SAFE_U64 + 1)).is_err());
        let mem_exact_lines = format!(
            "MemTotal: 100 kB\n{}",
            "Other: 1 kB\n".repeat(MAX_LINUX_FACT_LINES - 1)
        );
        assert!(parse_meminfo(&mem_exact_lines).is_ok());
        let mem_too_many_one = format!("{mem_exact_lines}Other: 1 kB\n");
        assert!(parse_meminfo(&mem_too_many_one).is_err());
        let mem_too_many_two = format!("{mem_exact_lines}Other: 1 kB\nOther: 1 kB\n");
        assert!(parse_meminfo(&mem_too_many_two).is_err());

        let cpu = parse_cpuinfo(
            "processor\t: 0\nmodel name\t: AMD EPYC 9654\n\nprocessor\t: 1\nmodel name\t: Different Second Model\n",
        );
        assert_eq!(
            cpu,
            Ok(LinuxCpuFacts {
                logical_cpus: 2,
                model_name: Some("AMD EPYC 9654".to_owned()),
            })
        );
        assert!(parse_cpuinfo("Hardware : ARM\n").is_err());
        let cpu_hw = parse_cpuinfo("processor : 0\nHardware : Raspberry Pi\n");
        assert_eq!(
            cpu_hw,
            Ok(LinuxCpuFacts {
                logical_cpus: 1,
                model_name: Some("Raspberry Pi".to_owned()),
            })
        );

        // Representative 512-CPU host (/proc/cpuinfo exceeds generic 256 KiB / 4,096 line fact
        // limits) parses cleanly via both `parse_cpuinfo` and streaming `parse_cpuinfo_reader`.
        let mut large_cpuinfo = String::with_capacity(600_000);
        for cpu_idx in 0..512u32 {
            large_cpuinfo.push_str(&format!(
                "processor\t: {cpu_idx}\n\
                 vendor_id\t: AuthenticAMD\n\
                 cpu family\t: 25\n\
                 model\t\t: 17\n\
                 model name\t: AMD EPYC 9754 128-Core Processor\n\
                 stepping\t: 1\n\
                 cpu MHz\t\t: 2250.000\n\
                 cache size\t: 1024 KB\n\
                 flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good amd_lbr_v2 nopl nonstop_tsc cpuid extd_apicid aperfmperf rapl pni pclmulqdq monitor ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw ibs skinit wdt tce topoext perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpb cat_l3 cdp_l3 hw_pstate ssbd mba perfmon_v2 ibrs ibpb stibp ibrs_enhanced vmmcall fsgsbase bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves avx512_bf16 clzero irperf xsaveerptr rdpru wbnoinvd amd_ppin cppc arat npt lbrv svm_lock nrip_save tsc_scale vmcb_clean flushbyasid decodeassists pausefilter pfthreshold avic v_vmsave_vmload vgif x2avic v_spec_ctrl avx512vbmi umip pku ospke avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq la57 rdpid overflow_recov succor smca fsrm flush_l1d\n\n"
            ));
        }
        assert!(large_cpuinfo.len() > MAX_LINUX_FACT_FILE_BYTES);
        assert!(large_cpuinfo.lines().count() > MAX_LINUX_FACT_LINES);
        let expected_large = LinuxCpuFacts {
            logical_cpus: 512,
            model_name: Some("AMD EPYC 9754 128-Core Processor".to_owned()),
        };
        assert_eq!(parse_cpuinfo(&large_cpuinfo), Ok(expected_large.clone()));

        struct StaticClock(u64);
        impl munio_execution::host_ipc::HostIpcMonotonicClock for StaticClock {
            fn now_monotonic_micros(&self) -> u64 {
                self.0
            }
        }
        struct InterruptedThenData<'a> {
            interrupted_once: bool,
            cursor: io::Cursor<&'a [u8]>,
        }
        impl Read for InterruptedThenData<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.interrupted_once {
                    self.interrupted_once = true;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
                }
                self.cursor.read(buf)
            }
        }
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("io failure"))
            }
        }

        let clock = StaticClock(1_000);
        let cancel_off = std::sync::atomic::AtomicBool::new(false);
        let ctx = HostStepExecutionContext::new(
            &clock,
            100_000,
            std::time::Duration::from_secs(1),
            &cancel_off,
        );
        let mut eintr_reader = InterruptedThenData {
            interrupted_once: false,
            cursor: io::Cursor::new(large_cpuinfo.as_bytes()),
        };
        assert_eq!(
            parse_cpuinfo_reader(&mut eintr_reader, &ctx),
            Ok(expected_large)
        );
        // CRLF + missing trailing newline handling.
        let mut crlf_cursor = io::Cursor::new(b"processor : 0\r\nmodel name : Test CPU".as_slice());
        assert_eq!(
            parse_cpuinfo_reader(&mut crlf_cursor, &ctx),
            Ok(LinuxCpuFacts {
                logical_cpus: 1,
                model_name: Some("Test CPU".to_owned()),
            })
        );
        // Reader error paths: I/O error, NUL, non-UTF-8, oversized line, zero processors, cancelled.
        assert!(matches!(
            parse_cpuinfo_reader(&mut FailingReader, &ctx),
            Err(LinuxHostError::SystemOperationFailed(_))
        ));
        assert!(
            parse_cpuinfo_reader(&mut io::Cursor::new(b"processor : 0\0".as_slice()), &ctx)
                .is_err()
        );
        assert!(
            parse_cpuinfo_reader(&mut io::Cursor::new([0xffu8, 0xfe].as_slice()), &ctx).is_err()
        );
        assert!(
            parse_cpuinfo_reader(&mut io::Cursor::new(b"no_proc : 1\n".as_slice()), &ctx).is_err()
        );
        let exact_line = format!(
            "processor : 0\n{}\n",
            "a".repeat(MAX_LINUX_CPUINFO_LINE_BYTES)
        );
        assert!(parse_cpuinfo(&exact_line).is_ok());
        assert!(parse_cpuinfo_reader(&mut io::Cursor::new(exact_line.as_bytes()), &ctx).is_ok());
        let over_line = format!(
            "processor : 0\n{}\n",
            "a".repeat(MAX_LINUX_CPUINFO_LINE_BYTES + 1)
        );
        assert!(parse_cpuinfo(&over_line).is_err());
        assert!(parse_cpuinfo_reader(&mut io::Cursor::new(over_line.as_bytes()), &ctx).is_err());
        assert!(parse_cpuinfo("processor : 0\0").is_err());
        let cancel_on = std::sync::atomic::AtomicBool::new(true);
        let cancelled_ctx = HostStepExecutionContext::new(
            &clock,
            100_000,
            std::time::Duration::from_secs(1),
            &cancel_on,
        );
        assert_eq!(
            parse_cpuinfo_reader(
                &mut io::Cursor::new(b"processor : 0\n".as_slice()),
                &cancelled_ctx
            ),
            Err(LinuxHostError::Cancelled)
        );
        // Exact dedicated cpuinfo line and byte ceilings (+1 fails closed).
        let cpu_exact_lines = format!(
            "processor : 0\n{}",
            "x\n".repeat(MAX_LINUX_CPUINFO_LINES - 1)
        );
        assert!(parse_cpuinfo(&cpu_exact_lines).is_ok());
        assert!(
            parse_cpuinfo_reader(&mut io::Cursor::new(cpu_exact_lines.as_bytes()), &ctx).is_ok()
        );
        let cpu_too_many_one = format!("{cpu_exact_lines}x\n");
        assert!(parse_cpuinfo(&cpu_too_many_one).is_err());
        assert!(
            parse_cpuinfo_reader(&mut io::Cursor::new(cpu_too_many_one.as_bytes()), &ctx).is_err()
        );
        let cpu_header = "processor : 0\n";
        let cpu_line = format!("{}\n", "b".repeat(8_000));
        let remaining_bytes = MAX_LINUX_CPUINFO_BYTES - cpu_header.len();
        let full_lines = remaining_bytes / cpu_line.len();
        let tail_len = remaining_bytes % cpu_line.len();
        let mut cpu_exact_bytes = String::with_capacity(MAX_LINUX_CPUINFO_BYTES);
        cpu_exact_bytes.push_str(cpu_header);
        for _ in 0..full_lines {
            cpu_exact_bytes.push_str(&cpu_line);
        }
        if tail_len > 0 {
            cpu_exact_bytes.push_str(&"b".repeat(tail_len));
        }
        assert_eq!(cpu_exact_bytes.len(), MAX_LINUX_CPUINFO_BYTES);
        assert!(parse_cpuinfo(&cpu_exact_bytes).is_ok());
        assert!(
            parse_cpuinfo_reader(&mut io::Cursor::new(cpu_exact_bytes.as_bytes()), &ctx).is_ok()
        );
        let mut cpu_oversized_bytes = cpu_exact_bytes;
        cpu_oversized_bytes.push('b');
        assert_eq!(cpu_oversized_bytes.len(), MAX_LINUX_CPUINFO_BYTES + 1);
        assert!(parse_cpuinfo(&cpu_oversized_bytes).is_err());
        assert!(
            parse_cpuinfo_reader(&mut io::Cursor::new(cpu_oversized_bytes.as_bytes()), &ctx)
                .is_err()
        );

        assert_eq!(parse_uptime_secs("12345.67 45678.90\n"), Ok(12_345));
        assert_eq!(parse_uptime_secs("42 10\n"), Ok(42));
        assert_eq!(
            parse_uptime_secs(&format!("{MAX_MCJ1_SAFE_U64}.00 0")),
            Ok(MAX_MCJ1_SAFE_U64)
        );
        assert!(parse_uptime_secs("   ").is_err());
        assert!(parse_uptime_secs(".5 0").is_err());
        assert!(parse_uptime_secs("+12.34 0").is_err());
        assert!(parse_uptime_secs("abc.12 1.0").is_err());
        assert!(parse_uptime_secs("12. 1.0").is_err());
        assert!(parse_uptime_secs("12.ab 1.0").is_err());
        assert!(parse_uptime_secs("999999999999999999999999 0").is_err());
        assert!(parse_uptime_secs(&format!("{} 0", MAX_MCJ1_SAFE_U64 + 1)).is_err());

        assert_eq!(
            parse_boot_id("  11111111-2222-4333-8444-555555555555\n"),
            Ok("11111111-2222-4333-8444-555555555555".to_owned())
        );
        assert_eq!(
            parse_boot_id("00000000-0000-0000-0000-00000000000a"),
            Ok("00000000-0000-0000-0000-00000000000a".to_owned())
        );
        assert!(parse_boot_id("00000000-0000-0000-0000-000000000000").is_err());
        assert!(parse_boot_id("11111111-2222-4333-8444-55555555555A").is_err());
        assert!(parse_boot_id("11111111_2222-4333-8444-555555555555").is_err());
        assert!(parse_boot_id("11111111-2222-4333-8444-55555555555g").is_err());
        assert!(parse_boot_id("not-a-uuid").is_err());
    }

    #[test]
    fn build_facts_evidence_json_projects_all_scopes_and_filters_include_keys() {
        let mut packages = BTreeMap::new();
        packages.insert("openssl".to_owned(), "3.0.13".to_owned());
        let mut services = BTreeMap::new();
        services.insert("muniod.service".to_owned(), "active".to_owned());
        let input = LinuxHostFactsInput {
            kernel_sysname: "Linux".to_owned(),
            kernel_release: "6.12.0".to_owned(),
            machine_arch: "x86_64".to_owned(),
            hostname: "node-01".to_owned(),
            os_release: Some(LinuxOsRelease {
                id: "debian".to_owned(),
                name: "Debian GNU/Linux".to_owned(),
                version_id: Some("13".to_owned()),
                pretty_name: Some("Debian 13".to_owned()),
                build_id: Some("2026.12".to_owned()),
            }),
            memory: Some(LinuxMemoryFacts {
                mem_total_kib: 8_388_608,
                mem_available_kib: 4_194_304,
                swap_total_kib: 1_048_576,
                swap_free_kib: 1_048_576,
            }),
            cpu: Some(LinuxCpuFacts {
                logical_cpus: 8,
                model_name: Some("Ryzen".to_owned()),
            }),
            uptime_secs: Some(900),
            boot_id: Some("11111111-2222-4333-8444-555555555555".to_owned()),
            installed_packages: Some(packages),
            services: Some(services),
            network_interfaces: Some(vec![
                LinuxNetworkInterfaceFact {
                    name: "eth0".to_owned(),
                    operstate: "up".to_owned(),
                    mtu: Some(1500),
                },
                LinuxNetworkInterfaceFact {
                    name: "lo".to_owned(),
                    operstate: "unknown".to_owned(),
                    mtu: None,
                },
            ]),
            security_posture: Some(LinuxSecurityPostureFacts {
                lsm: Some("apparmor".to_owned()),
                efi_boot: true,
                tpm_present: true,
                kernel_lockdown: Some("integrity".to_owned()),
            }),
        };

        for scope in [
            FactScope::SystemSummary,
            FactScope::Hardware,
            FactScope::OperatingSystem,
            FactScope::InstalledPackages,
            FactScope::Services,
            FactScope::NetworkInterfaces,
            FactScope::SecurityPosture,
            FactScope::All,
        ] {
            let projected = build_facts_evidence_json(scope, &[], &input);
            assert!(projected.is_ok());
            if let Ok(JsonValue::Object(obj)) = projected {
                assert_eq!(
                    obj.get("platform"),
                    Some(&JsonValue::String("linux".to_owned()))
                );
                assert_eq!(
                    obj.get("scope"),
                    Some(&JsonValue::String(scope.as_str().to_owned()))
                );
                assert!(matches!(obj.get("facts"), Some(JsonValue::Object(m)) if !m.is_empty()));
            }
        }

        let filtered = build_facts_evidence_json(
            FactScope::All,
            &["hostname".to_owned(), "logical_cpus".to_owned()],
            &input,
        );
        assert!(filtered.is_ok());
        if let Ok(JsonValue::Object(obj)) = filtered
            && let Some(JsonValue::Object(facts)) = obj.get("facts")
        {
            assert_eq!(facts.len(), 2);
            assert_eq!(
                facts.get("hostname"),
                Some(&JsonValue::String("node-01".to_owned()))
            );
            assert_eq!(facts.get("logical_cpus"), Some(&JsonValue::Int(8)));
        }

        // Exact collection caps admitted, +1 rejected fail-closed.
        let mut exact_pkg = input.clone();
        let mut pkgs = BTreeMap::new();
        for idx in 0..MAX_LINUX_FACT_ENTRIES {
            pkgs.insert(format!("pkg-{idx}"), "1.0".to_owned());
        }
        exact_pkg.installed_packages = Some(pkgs);
        assert!(build_facts_evidence_json(FactScope::InstalledPackages, &[], &exact_pkg).is_ok());
        if let Some(ref mut map) = exact_pkg.installed_packages {
            map.insert("pkg-overflow".to_owned(), "1.0".to_owned());
        }
        assert!(build_facts_evidence_json(FactScope::InstalledPackages, &[], &exact_pkg).is_err());

        let mut exact_svc = input.clone();
        let mut svcs = BTreeMap::new();
        for idx in 0..MAX_LINUX_FACT_ENTRIES {
            svcs.insert(format!("svc-{idx}"), "active".to_owned());
        }
        exact_svc.services = Some(svcs);
        assert!(build_facts_evidence_json(FactScope::Services, &[], &exact_svc).is_ok());
        if let Some(ref mut map) = exact_svc.services {
            map.insert("svc-overflow".to_owned(), "active".to_owned());
        }
        assert!(build_facts_evidence_json(FactScope::Services, &[], &exact_svc).is_err());

        let mut exact_net = input.clone();
        let mut nets = Vec::with_capacity(MAX_LINUX_FACT_ENTRIES);
        for idx in 0..MAX_LINUX_FACT_ENTRIES {
            nets.push(LinuxNetworkInterfaceFact {
                name: format!("eth{idx}"),
                operstate: "up".to_owned(),
                mtu: Some(1500),
            });
        }
        exact_net.network_interfaces = Some(nets);
        assert!(build_facts_evidence_json(FactScope::NetworkInterfaces, &[], &exact_net).is_ok());
        if let Some(ref mut list) = exact_net.network_interfaces {
            list.push(LinuxNetworkInterfaceFact {
                name: "eth-overflow".to_owned(),
                operstate: "up".to_owned(),
                mtu: Some(1500),
            });
        }
        assert!(build_facts_evidence_json(FactScope::NetworkInterfaces, &[], &exact_net).is_err());

        // Missing required sections fail closed for their requested scopes.
        let empty = LinuxHostFactsInput::default();
        for scope in [
            FactScope::SystemSummary,
            FactScope::Hardware,
            FactScope::OperatingSystem,
            FactScope::InstalledPackages,
            FactScope::Services,
            FactScope::NetworkInterfaces,
            FactScope::SecurityPosture,
            FactScope::All,
        ] {
            assert!(
                build_facts_evidence_json(scope, &[], &empty).is_err(),
                "missing data must fail closed for scope {scope:?}"
            );
        }

        let mut missing_mem = input.clone();
        missing_mem.memory = None;
        assert!(build_facts_evidence_json(FactScope::Hardware, &[], &missing_mem).is_err());
        let mut missing_os = input.clone();
        missing_os.os_release = None;
        assert!(build_facts_evidence_json(FactScope::OperatingSystem, &[], &missing_os).is_err());
        let mut missing_boot = input.clone();
        missing_boot.boot_id = None;
        assert!(build_facts_evidence_json(FactScope::OperatingSystem, &[], &missing_boot).is_err());
        let mut missing_uptime = input.clone();
        missing_uptime.uptime_secs = None;
        assert!(
            build_facts_evidence_json(FactScope::OperatingSystem, &[], &missing_uptime).is_err()
        );

        // Safe integer exact bound admitted and +1 rejected in projection too.
        let mut exact_uptime = input.clone();
        exact_uptime.uptime_secs = Some(MAX_MCJ1_SAFE_U64);
        assert!(build_facts_evidence_json(FactScope::OperatingSystem, &[], &exact_uptime).is_ok());

        let mut bad_uptime = input;
        bad_uptime.uptime_secs = Some(MAX_MCJ1_SAFE_U64 + 1);
        assert!(build_facts_evidence_json(FactScope::OperatingSystem, &[], &bad_uptime).is_err());
    }
}

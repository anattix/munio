//! Pure-Rust PostgreSQL v3.0 wire protocol codec, TLS/Unix-socket transport abstraction,
//! SCRAM-SHA-256 / SCRAM-SHA-256-PLUS startup authentication, server version floor gate, and
//! connection-pooling probe.
//!
//! Uses zero third-party network or SQL crates and `#![forbid(unsafe_code)]`. Plaintext TCP
//! connections are unrepresentable: TCP connections must negotiate PostgreSQL `SSLRequest` and
//! upgrade through a caller-supplied [`PgTlsConnector`] before sending any startup parameters or
//! authentication payloads. All query arguments in [`PgConnection::query_params`] are transmitted
//! through PostgreSQL's extended query protocol (`Parse`/`Bind`/`Describe`/`Execute`/`Sync`) so
//! runtime values are never interpolated into SQL strings.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::Path;
use std::time::{Duration, Instant};

use crate::error::PgStoreError;
use crate::scram::{
    SASL_SCRAM_SHA_256, SASL_SCRAM_SHA_256_PLUS, ScramChannelBinding, ScramClient, ScramSecret,
};

/// PostgreSQL wire protocol version 3.0 (`(3 << 16) | 0`).
pub const PG_PROTOCOL_V3_0: u32 = 196_608;

/// PostgreSQL `SSLRequest` startup code (`(1234 << 16) | 5679`).
pub const PG_SSL_REQUEST_CODE: u32 = 80_877_103;

/// Hard maximum size in bytes for a single PostgreSQL wire frame (`4 MiB`).
pub const PG_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Hard cumulative response byte budget for a single query response (`16 MiB`).
pub const PG_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Hard maximum number of rows accepted in a single query response (`10_000`).
pub const PG_MAX_RESPONSE_ROWS: usize = 10_000;

/// Default read/write socket timeout for PostgreSQL stream connections.
pub const PG_DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Default total wall-clock timeout budget for PostgreSQL startup and authentication handshake.
pub const PG_DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard maximum number of backend wire frames accepted during startup before `ReadyForQuery`.
pub const PG_MAX_STARTUP_FRAMES: usize = 64;

/// Minimum supported PostgreSQL 15 minor release (`15.20`).
pub const MIN_PG_15_MINOR: u32 = 20;
/// Minimum supported PostgreSQL 16 minor release (`16.16`).
pub const MIN_PG_16_MINOR: u32 = 16;
/// Minimum supported PostgreSQL 17 minor release (`17.12`).
pub const MIN_PG_17_MINOR: u32 = 12;
/// Minimum supported PostgreSQL 18 minor release (`18.7`).
pub const MIN_PG_18_MINOR: u32 = 7;
/// Highest PostgreSQL major release line verified and admitted by this crate (`19`).
pub const MAX_SUPPORTED_PG_MAJOR: u32 = 19;

/// Parsed PostgreSQL server version (`major.minor`) and prerelease status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PgServerVersion {
    /// Major release line (for example `15`, `16`, `17`, `18`, `19`).
    pub major: u32,
    /// Minor patch release within `major`.
    pub minor: u32,
    /// Whether the server advertised a prerelease tag (`devel`, `alpha`, `beta`, `rc`).
    pub is_prerelease: bool,
}

impl PgServerVersion {
    /// Parse a PostgreSQL `server_version_num` integer string (PostgreSQL 10+ format
    /// `major * 10_000 + minor`, for example `"170012"` -> `17.12`).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::WireProtocol`] if `raw` is not a valid PostgreSQL 10+ version
    /// integer.
    pub fn parse_server_version_num(raw: &str) -> Result<Self, PgStoreError> {
        let trimmed = raw.trim();
        let num = trimmed.parse::<u32>().map_err(|err| {
            PgStoreError::WireProtocol(format!("invalid server_version_num `{trimmed}`: {err}"))
        })?;
        let major = num / 10_000;
        let minor = num % 10_000;
        if major < 10 {
            return Err(PgStoreError::WireProtocol(format!(
                "unsupported pre-10 server_version_num `{trimmed}`"
            )));
        }
        Ok(Self {
            major,
            minor,
            is_prerelease: false,
        })
    }

    /// Parse a PostgreSQL `server_version` display string (for example `"17.12"`,
    /// `"18.7 (Debian 18.7-1)"`, `"19beta1"`, `"19rc1"`, or `"19devel"`).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::WireProtocol`] if `raw` cannot be parsed as a PostgreSQL 10+
    /// release or prerelease version string.
    pub fn parse_server_version_string(raw: &str) -> Result<Self, PgStoreError> {
        let token = raw.split_whitespace().next().unwrap_or("");
        let major_end = token.bytes().take_while(u8::is_ascii_digit).count();
        if major_end == 0 {
            return Err(PgStoreError::WireProtocol(format!(
                "invalid server_version `{raw}`"
            )));
        }
        let major = token[..major_end].parse::<u32>().map_err(|err| {
            PgStoreError::WireProtocol(format!("invalid major in server_version `{raw}`: {err}"))
        })?;
        if major < 10 {
            return Err(PgStoreError::WireProtocol(format!(
                "unsupported pre-10 server_version `{raw}`"
            )));
        }
        let rest = &token[major_end..];
        if let Some(after_dot) = rest.strip_prefix('.') {
            let minor_end = after_dot.bytes().take_while(u8::is_ascii_digit).count();
            if minor_end == 0 {
                return Err(PgStoreError::WireProtocol(format!(
                    "missing minor version in server_version `{raw}`"
                )));
            }
            let minor = after_dot[..minor_end].parse::<u32>().map_err(|err| {
                PgStoreError::WireProtocol(format!(
                    "invalid minor in server_version `{raw}`: {err}"
                ))
            })?;
            let suffix = &after_dot[minor_end..];
            if suffix.is_empty() {
                return Ok(Self {
                    major,
                    minor,
                    is_prerelease: false,
                });
            }
            if is_prerelease_suffix(suffix) {
                return Ok(Self {
                    major,
                    minor,
                    is_prerelease: true,
                });
            }
            return Err(PgStoreError::WireProtocol(format!(
                "unrecognized version suffix `{suffix}` in server_version `{raw}`"
            )));
        }
        if !rest.is_empty() && is_prerelease_suffix(rest) {
            return Ok(Self {
                major,
                minor: 0,
                is_prerelease: true,
            });
        }
        Err(PgStoreError::WireProtocol(format!(
            "unrecognized server_version `{raw}`"
        )))
    }
}

fn is_prerelease_suffix(suffix: &str) -> bool {
    let lower = suffix.to_ascii_lowercase();
    for tag in ["devel", "alpha", "beta", "rc"] {
        if let Some(rem) = lower.strip_prefix(tag)
            && (rem.is_empty() || rem.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

/// Return `true` iff `version` satisfies the supported PostgreSQL release matrix and security
/// patch floor:
/// - Prerelease builds (`devel`, `alpha`, `beta`, `rc`): rejected unconditionally.
/// - PostgreSQL 15: `>= 15.20`
/// - PostgreSQL 16: `>= 16.16`
/// - PostgreSQL 17: `>= 17.12`
/// - PostgreSQL 18: `>= 18.7`
/// - PostgreSQL 19: `>= 19.0` (GA only)
/// - PostgreSQL `< 15` or `> 19`: rejected unconditionally.
#[must_use]
pub const fn is_postgres_version_supported(version: PgServerVersion) -> bool {
    if version.is_prerelease {
        return false;
    }
    match version.major {
        15 => version.minor >= MIN_PG_15_MINOR,
        16 => version.minor >= MIN_PG_16_MINOR,
        17 => version.minor >= MIN_PG_17_MINOR,
        18 => version.minor >= MIN_PG_18_MINOR,
        19 => true,
        _ => false,
    }
}

/// Enforce the supported PostgreSQL release matrix and minimum security patch floor.
///
/// # Errors
///
/// Returns [`PgStoreError::UnsupportedServerVersion`] whenever `version` is a prerelease, falls
/// below its release line's minimum security floor, or exceeds [`MAX_SUPPORTED_PG_MAJOR`].
pub const fn enforce_postgres_version_floor(version: PgServerVersion) -> Result<(), PgStoreError> {
    if is_postgres_version_supported(version) {
        return Ok(());
    }
    let minimum_floor = match version.major {
        16 => "16.16",
        17 => "17.12",
        18 => "18.7",
        19 => "19.0",
        20.. => "15.20..=19.x",
        _ => "15.20",
    };
    Err(PgStoreError::UnsupportedServerVersion {
        major: version.major,
        minor: version.minor,
        is_prerelease: version.is_prerelease,
        minimum_floor,
    })
}

/// Observed connection-pooling mode on a PostgreSQL connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgBouncerMode {
    /// Statements inside an explicit `BEGIN ... ROLLBACK` block stay pinned to one backend
    /// process and transaction identifier (direct PostgreSQL, session pooling, or transaction
    /// pooling).
    TransactionOrSession,
    /// Statements inside an explicit transaction drifted across backends or lost transaction
    /// identity (statement pooling), which breaks transaction-local `set_config(..., true)` RLS
    /// isolation and is always refused.
    StatementPooling,
}

/// Health state of a [`PgConnection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionHealth {
    /// Connection is clean and safe to use.
    Healthy,
    /// Connection encountered a security, baseline, or protocol violation and MUST be discarded.
    Poisoned,
}

/// Single row returned by a PostgreSQL query in text format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgRow {
    columns: Vec<Option<String>>,
}

impl PgRow {
    /// Construct a row from decoded nullable text columns.
    #[must_use]
    pub const fn new(columns: Vec<Option<String>>) -> Self {
        Self { columns }
    }

    /// Return the slice of nullable text columns.
    #[must_use]
    pub fn columns(&self) -> &[Option<String>] {
        &self.columns
    }

    /// Return column `index` as an optional string slice.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::WireProtocol`] if `index` is out of bounds.
    pub fn get_opt_str(&self, index: usize) -> Result<Option<&str>, PgStoreError> {
        self.columns
            .get(index)
            .map(Option::as_deref)
            .ok_or_else(|| {
                PgStoreError::WireProtocol(format!(
                    "row column index {index} out of bounds (len={})",
                    self.columns.len()
                ))
            })
    }

    /// Return non-null column `index` as a string slice.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::WireProtocol`] if `index` is out of bounds or `NULL`.
    pub fn get_str(&self, index: usize) -> Result<&str, PgStoreError> {
        self.get_opt_str(index)?
            .ok_or_else(|| PgStoreError::WireProtocol(format!("unexpected NULL in column {index}")))
    }

    /// Parse non-null column `index` as a `u64`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::WireProtocol`] if `index` is missing, `NULL`, or not a valid `u64`.
    pub fn get_u64(&self, index: usize) -> Result<u64, PgStoreError> {
        let raw = self.get_str(index)?;
        raw.parse::<u64>().map_err(|err| {
            PgStoreError::WireProtocol(format!("invalid u64 in column {index} (`{raw}`): {err}"))
        })
    }

    /// Parse non-null column `index` as a PostgreSQL text boolean (`t`/`true` or `f`/`false`).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::WireProtocol`] if `index` is missing, `NULL`, or not a valid
    /// PostgreSQL boolean text literal.
    pub fn get_bool(&self, index: usize) -> Result<bool, PgStoreError> {
        match self.get_str(index)? {
            "t" | "true" | "TRUE" => Ok(true),
            "f" | "false" | "FALSE" => Ok(false),
            other => Err(PgStoreError::WireProtocol(format!(
                "invalid boolean literal in column {index}: `{other}`"
            ))),
        }
    }
}

/// Complete result of executing one PostgreSQL query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryResult {
    /// Decoded data rows in server delivery order.
    pub rows: Vec<PgRow>,
    /// PostgreSQL `CommandComplete` tag (for example `"SELECT 1"` or `"INSERT 0 1"`).
    pub command_tag: String,
}

/// Decoded PostgreSQL `ErrorResponse` fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgErrorFields {
    /// SQLSTATE error code (`'C'` field, for example `"40001"` or `"MU001"`).
    pub sqlstate: String,
    /// Primary human-readable message (`'M'` field).
    pub message: String,
    /// Severity string (`'S'` or `'V'` field).
    pub severity: String,
    /// Optional detail field (`'D'` field).
    pub detail: String,
}

/// Encode the 8-byte PostgreSQL `SSLRequest` message (`length = 8`, code `80877103`).
#[must_use]
pub const fn encode_ssl_request() -> [u8; 8] {
    let len = 8_u32.to_be_bytes();
    let code = PG_SSL_REQUEST_CODE.to_be_bytes();
    [
        len[0], len[1], len[2], len[3], code[0], code[1], code[2], code[3],
    ]
}

/// Encode a PostgreSQL v3.0 `StartupMessage` for `(user, database, application_name)`.
///
/// # Errors
///
/// Returns [`PgStoreError::InvalidInput`] if any parameter is empty or contains an interior NUL
/// byte, or if the encoded frame exceeds [`PG_MAX_FRAME_BYTES`].
pub fn encode_startup_message(
    user: &str,
    database: &str,
    application_name: &str,
) -> Result<Vec<u8>, PgStoreError> {
    for (name, value) in [
        ("user", user),
        ("database", database),
        ("application_name", application_name),
    ] {
        if value.is_empty() || value.as_bytes().contains(&0) {
            return Err(PgStoreError::InvalidInput(format!(
                "startup parameter `{name}` must be non-empty without NUL bytes"
            )));
        }
    }
    let mut body = Vec::new();
    body.extend_from_slice(&PG_PROTOCOL_V3_0.to_be_bytes());
    for (k, v) in [
        ("user", user),
        ("database", database),
        ("application_name", application_name),
        ("client_encoding", "UTF8"),
    ] {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);

    let total_len = body
        .len()
        .checked_add(4)
        .filter(|&len| len <= PG_MAX_FRAME_BYTES)
        .ok_or_else(|| {
            PgStoreError::WireProtocol("startup message exceeds maximum frame size".to_owned())
        })?;
    let total_len_u32 = u32::try_from(total_len)
        .map_err(|_| PgStoreError::WireProtocol("startup message length overflow".to_owned()))?;
    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(&total_len_u32.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Encode a PostgreSQL `SASLInitialResponse` (`'p'`) frame.
///
/// # Errors
///
/// Returns [`PgStoreError::InvalidInput`] if `mechanism` is empty or contains a NUL byte, or
/// [`PgStoreError::WireProtocol`] if the frame exceeds [`PG_MAX_FRAME_BYTES`].
pub fn encode_sasl_initial_response(
    mechanism: &str,
    client_first: &[u8],
) -> Result<Vec<u8>, PgStoreError> {
    if mechanism.is_empty() || mechanism.as_bytes().contains(&0) {
        return Err(PgStoreError::InvalidInput(
            "SASL mechanism name must be non-empty without NUL bytes".to_owned(),
        ));
    }
    let client_len_i32 = i32::try_from(client_first.len()).map_err(|_| {
        PgStoreError::WireProtocol("SASL initial response payload overflow".to_owned())
    })?;
    let mut body = Vec::with_capacity(mechanism.len() + 1 + 4 + client_first.len());
    body.extend_from_slice(mechanism.as_bytes());
    body.push(0);
    body.extend_from_slice(&client_len_i32.to_be_bytes());
    body.extend_from_slice(client_first);
    encode_frontend_frame(b'p', &body)
}

/// Encode a PostgreSQL `SASLResponse` (`'p'`) frame.
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if the frame exceeds [`PG_MAX_FRAME_BYTES`].
pub fn encode_sasl_response(client_final: &[u8]) -> Result<Vec<u8>, PgStoreError> {
    encode_frontend_frame(b'p', client_final)
}

/// Parse the NUL-terminated mechanism list inside an `AuthenticationSASL` (`code = 10`) payload
/// (excluding the leading 4-byte auth code).
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if the mechanism list is malformed, non-UTF-8, or
/// missing its trailing empty terminator.
pub fn parse_sasl_mechanisms(payload: &[u8]) -> Result<Vec<String>, PgStoreError> {
    let mut mechanisms = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let Some(rel_nul) = rest.iter().position(|&b| b == 0) else {
            return Err(PgStoreError::WireProtocol(
                "unterminated mechanism name in AuthenticationSASL".to_owned(),
            ));
        };
        let (raw_name, tail) = rest.split_at(rel_nul);
        let next_rest = tail.get(1..).unwrap_or_default();
        if raw_name.is_empty() {
            if !next_rest.is_empty() {
                return Err(PgStoreError::WireProtocol(
                    "trailing bytes after AuthenticationSASL mechanism list terminator".to_owned(),
                ));
            }
            return Ok(mechanisms);
        }
        let name = core::str::from_utf8(raw_name).map_err(|err| {
            PgStoreError::WireProtocol(format!("invalid UTF-8 in SASL mechanism list: {err}"))
        })?;
        mechanisms.push(name.to_owned());
        rest = next_rest;
    }
    Err(PgStoreError::WireProtocol(
        "missing empty terminator in AuthenticationSASL mechanism list".to_owned(),
    ))
}

fn encode_frontend_frame(tag: u8, body: &[u8]) -> Result<Vec<u8>, PgStoreError> {
    let len_with_header = body
        .len()
        .checked_add(4)
        .filter(|&len| len <= PG_MAX_FRAME_BYTES)
        .ok_or_else(|| {
            PgStoreError::WireProtocol("frontend frame exceeds maximum frame size".to_owned())
        })?;
    let len_u32 = u32::try_from(len_with_header)
        .map_err(|_| PgStoreError::WireProtocol("frontend frame length overflow".to_owned()))?;
    let mut out = Vec::with_capacity(1 + len_with_header);
    out.push(tag);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Encode a PostgreSQL simple `Query` (`'Q'`) message.
///
/// # Errors
///
/// Returns [`PgStoreError::InvalidInput`] if `sql` contains an interior NUL byte, or
/// [`PgStoreError::WireProtocol`] if the frame exceeds [`PG_MAX_FRAME_BYTES`].
pub fn encode_simple_query(sql: &str) -> Result<Vec<u8>, PgStoreError> {
    if sql.as_bytes().contains(&0) {
        return Err(PgStoreError::InvalidInput(
            "SQL query must not contain NUL bytes".to_owned(),
        ));
    }
    let mut body = Vec::with_capacity(sql.len() + 1);
    body.extend_from_slice(sql.as_bytes());
    body.push(0);
    encode_frontend_frame(b'Q', &body)
}

/// Encode an unnamed extended query pipeline (`Parse` + `Bind` + `Describe` + `Execute` + `Sync`)
/// passing all `params` as text wire parameters (never interpolated into `sql`).
///
/// # Errors
///
/// Returns [`PgStoreError::InvalidInput`] if `sql` contains a NUL byte or too many parameters are
/// supplied, or [`PgStoreError::WireProtocol`] if any encoded frame exceeds [`PG_MAX_FRAME_BYTES`].
pub fn encode_extended_query(sql: &str, params: &[Option<&str>]) -> Result<Vec<u8>, PgStoreError> {
    if sql.as_bytes().contains(&0) {
        return Err(PgStoreError::InvalidInput(
            "SQL query must not contain NUL bytes".to_owned(),
        ));
    }
    let param_count = i16::try_from(params.len())
        .map_err(|_| PgStoreError::InvalidInput("too many query parameters".to_owned()))?;

    let mut parse_body = Vec::with_capacity(sql.len() + 4);
    parse_body.push(0);
    parse_body.extend_from_slice(sql.as_bytes());
    parse_body.push(0);
    parse_body.extend_from_slice(&0_i16.to_be_bytes());

    let mut bind_body = Vec::new();
    bind_body.push(0);
    bind_body.push(0);
    bind_body.extend_from_slice(&0_i16.to_be_bytes());
    bind_body.extend_from_slice(&param_count.to_be_bytes());
    for param in params {
        match param {
            None => bind_body.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(val) => {
                let bytes = val.as_bytes();
                let len_i32 = i32::try_from(bytes.len()).map_err(|_| {
                    PgStoreError::InvalidInput("query parameter length overflow".to_owned())
                })?;
                bind_body.extend_from_slice(&len_i32.to_be_bytes());
                bind_body.extend_from_slice(bytes);
            }
        }
    }
    bind_body.extend_from_slice(&0_i16.to_be_bytes());

    let describe_body = [b'P', 0];
    let execute_body = [0, 0, 0, 0, 0];

    let mut out = Vec::new();
    out.extend_from_slice(&encode_frontend_frame(b'P', &parse_body)?);
    out.extend_from_slice(&encode_frontend_frame(b'B', &bind_body)?);
    out.extend_from_slice(&encode_frontend_frame(b'D', &describe_body)?);
    out.extend_from_slice(&encode_frontend_frame(b'E', &execute_body)?);
    out.extend_from_slice(&encode_frontend_frame(b'S', &[])?);
    Ok(out)
}

/// Encode a PostgreSQL `Terminate` (`'X'`) message.
#[must_use]
pub const fn encode_terminate() -> [u8; 5] {
    [b'X', 0, 0, 0, 4]
}

/// Parse and validate a 5-byte PostgreSQL backend message header into `(tag, body_len)` without
/// heap allocation.
const fn parse_backend_frame_header(header: [u8; 5]) -> Result<(u8, usize), (u8, usize)> {
    let tag = header[0];
    let declared_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if declared_len < 4 || declared_len > PG_MAX_FRAME_BYTES {
        return Err((tag, declared_len));
    }
    Ok((tag, declared_len - 4))
}

/// Decode a 5-byte PostgreSQL backend message header into `(tag, body_len)`.
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if the declared length is `< 4` or exceeds
/// [`PG_MAX_FRAME_BYTES`].
pub fn decode_backend_frame_header(header: [u8; 5]) -> Result<(u8, usize), PgStoreError> {
    parse_backend_frame_header(header).map_err(|(tag, declared_len)| {
        PgStoreError::WireProtocol(format!(
            "invalid backend frame length {declared_len} for tag 0x{tag:02x}"
        ))
    })
}

/// Parsed `(field_code, raw_value, remaining_slice)` step from a PostgreSQL error/notice payload.
type ParsedErrorField<'a> = (u8, &'a [u8], &'a [u8]);

/// Parse the next `(field_code, raw_value_slice, remaining_slice)` tuple from a PostgreSQL
/// `ErrorResponse` / `NoticeResponse` payload slice, or `Ok(None)` when the terminating zero
/// field code is reached.
fn parse_error_field_step(rest: &[u8]) -> Result<Option<ParsedErrorField<'_>>, &'static str> {
    let Some((&code, after_code)) = rest.split_first() else {
        return Err("ErrorResponse missing final NUL terminator");
    };
    if code == 0 {
        return Ok(None);
    }
    let Some(rel_nul) = after_code.iter().position(|&b| b == 0) else {
        return Err("unterminated field in PostgreSQL ErrorResponse");
    };
    let (raw_value, tail) = after_code.split_at(rel_nul);
    let (_, next_rest) = tail
        .split_first()
        .ok_or("unterminated field in PostgreSQL ErrorResponse")?;
    Ok(Some((code, raw_value, next_rest)))
}

/// Decode a PostgreSQL `ErrorResponse` or `NoticeResponse` payload into [`PgErrorFields`].
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if the payload is truncated, missing its trailing NUL
/// terminator, or contains invalid UTF-8.
pub fn decode_error_fields(payload: &[u8]) -> Result<PgErrorFields, PgStoreError> {
    let mut fields = PgErrorFields::default();
    let mut rest = payload;
    while let Some((code, raw_value, next_rest)) =
        parse_error_field_step(rest).map_err(|msg| PgStoreError::WireProtocol(msg.to_owned()))?
    {
        let value = core::str::from_utf8(raw_value).map_err(|_| {
            PgStoreError::WireProtocol("invalid UTF-8 in ErrorResponse field".to_owned())
        })?;
        rest = next_rest;
        match code {
            b'C' => fields.sqlstate = value.to_owned(),
            b'M' => fields.message = value.to_owned(),
            b'S' | b'V' => {
                if fields.severity.is_empty() {
                    fields.severity = value.to_owned();
                }
            }
            b'D' => fields.detail = value.to_owned(),
            _ => {}
        }
    }
    Ok(fields)
}

/// Parse the header of a PostgreSQL `DataRow` payload into a validated column count that cannot
/// exceed the minimum 4-byte-per-column wire budget of `payload`.
fn parse_data_row_col_count(payload: &[u8]) -> Result<usize, &'static str> {
    if payload.len() < 2 {
        return Err("truncated DataRow column count");
    }
    let col_count_i16 = i16::from_be_bytes([payload[0], payload[1]]);
    let Ok(col_count) = usize::try_from(col_count_i16) else {
        return Err("negative DataRow column count");
    };
    if col_count > (payload.len() - 2) / 4 {
        return Err("truncated DataRow column count exceeds payload capacity");
    }
    Ok(col_count)
}

/// Parse a single column slice `(Option<raw_bytes>, next_pos)` from a PostgreSQL `DataRow`
/// payload starting at `pos`.
fn parse_data_row_cell(payload: &[u8], pos: usize) -> Result<(Option<&[u8]>, usize), &'static str> {
    if pos.checked_add(4).is_none_or(|end| end > payload.len()) {
        return Err("truncated DataRow column length");
    }
    let len_i32 = i32::from_be_bytes([
        payload[pos],
        payload[pos + 1],
        payload[pos + 2],
        payload[pos + 3],
    ]);
    let data_start = pos + 4;
    if len_i32 == -1 {
        return Ok((None, data_start));
    }
    let Ok(len) = usize::try_from(len_i32) else {
        return Err("invalid negative DataRow length");
    };
    let Some(end) = data_start.checked_add(len).filter(|&e| e <= payload.len()) else {
        return Err("truncated DataRow column value");
    };
    Ok((Some(&payload[data_start..end]), end))
}

/// Decode a PostgreSQL `DataRow` (`'D'`) payload into a [`PgRow`].
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if the column count, column length, UTF-8 encoding, or
/// remaining byte count is malformed.
pub fn decode_data_row(payload: &[u8]) -> Result<PgRow, PgStoreError> {
    let col_count = parse_data_row_col_count(payload)
        .map_err(|msg| PgStoreError::WireProtocol(msg.to_owned()))?;
    let mut columns = Vec::with_capacity(col_count);
    let mut pos = 2usize;
    for _ in 0..col_count {
        let (cell, next_pos) = parse_data_row_cell(payload, pos)
            .map_err(|msg| PgStoreError::WireProtocol(msg.to_owned()))?;
        match cell {
            None => columns.push(None),
            Some(raw) => {
                let val = core::str::from_utf8(raw).map_err(|_| {
                    PgStoreError::WireProtocol("invalid UTF-8 in DataRow column".to_owned())
                })?;
                columns.push(Some(val.to_owned()));
            }
        }
        pos = next_pos;
    }
    if pos != payload.len() {
        return Err(PgStoreError::WireProtocol(format!(
            "trailing bytes in DataRow payload ({} unread)",
            payload.len() - pos
        )));
    }
    Ok(PgRow::new(columns))
}

fn decode_cstr(payload: &[u8]) -> Result<String, PgStoreError> {
    let Some(nul_pos) = payload.iter().position(|&b| b == 0) else {
        return Err(PgStoreError::WireProtocol(
            "unterminated C-string in wire payload".to_owned(),
        ));
    };
    core::str::from_utf8(&payload[..nul_pos])
        .map(str::to_owned)
        .map_err(|err| PgStoreError::WireProtocol(format!("invalid UTF-8 in C-string: {err}")))
}

fn validate_ready_for_query(body: &[u8]) -> Result<(), PgStoreError> {
    if body.len() == 1 && matches!(body[0], b'I' | b'T' | b'E') {
        return Ok(());
    }
    Err(PgStoreError::WireProtocol(format!(
        "malformed ReadyForQuery payload (len={})",
        body.len()
    )))
}

/// Abstraction over a PostgreSQL client connection (live TLS/Unix-socket stream or deterministic
/// adversarial test backend).
pub trait PgConnection {
    /// Return the connection's current health state.
    fn health(&self) -> ConnectionHealth;

    /// Permanently mark this connection as poisoned so it can never be reused.
    fn mark_poisoned(&mut self);

    /// Execute a simple SQL statement with no runtime parameters.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if already poisoned, or a server/wire/I/O
    /// error.
    fn query_simple(&mut self, sql: &str) -> Result<QueryResult, PgStoreError>;

    /// Execute a parameterized SQL statement using PostgreSQL's extended query protocol.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if already poisoned, or a server/wire/I/O
    /// error.
    fn query_params(
        &mut self,
        sql: &str,
        params: &[Option<&str>],
    ) -> Result<QueryResult, PgStoreError>;

    /// Return the PostgreSQL backend process identifier (`pg_backend_pid`).
    fn backend_pid(&self) -> u32;

    /// Return the parsed server version reported during startup, if known.
    fn server_version(&self) -> Option<PgServerVersion>;
}

/// Verify on connection setup that the pooler or server does not operate in statement-pooling
/// mode by opening an explicit transaction and checking that two consecutive queries observe the
/// exact same `(pg_backend_pid(), virtualtransaction)` pair via `pg_catalog.pg_locks` before
/// rolling back (without consuming a permanent 32-bit PostgreSQL transaction ID).
///
/// On mismatch, poisons `conn` and returns [`PgStoreError::StatementPoolingRefused`].
///
/// # Errors
///
/// Returns [`PgStoreError::StatementPoolingRefused`] if statement pooling is detected, or a
/// transport/server error if the probe cannot complete.
pub fn probe_connection_pooling<C: PgConnection + ?Sized>(
    conn: &mut C,
) -> Result<PgBouncerMode, PgStoreError> {
    if conn.health() == ConnectionHealth::Poisoned {
        return Err(PgStoreError::ConnectionPoisoned);
    }
    const PROBE_SQL: &str = "SELECT pg_catalog.pg_backend_pid()::bigint, l.virtualtransaction::text FROM pg_catalog.pg_locks l WHERE l.pid = pg_catalog.pg_backend_pid() AND l.locktype = 'virtualxid' LIMIT 1";
    conn.query_simple("BEGIN")?;
    let first = conn.query_simple(PROBE_SQL);
    let second = conn.query_simple(PROBE_SQL);
    let rollback = if conn.health() == ConnectionHealth::Poisoned {
        Ok(QueryResult::default())
    } else {
        conn.query_simple("ROLLBACK")
    };

    let (first_res, second_res) = match (first, second) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(err), _) | (_, Err(err)) => {
            conn.mark_poisoned();
            return Err(err);
        }
    };
    if let Err(err) = rollback {
        conn.mark_poisoned();
        return Err(err);
    }

    let Some(row1) = first_res.rows.first() else {
        conn.mark_poisoned();
        return Err(PgStoreError::StatementPoolingRefused);
    };
    let Some(row2) = second_res.rows.first() else {
        conn.mark_poisoned();
        return Err(PgStoreError::StatementPoolingRefused);
    };
    let pid1 = row1.get_u64(0)?;
    let vxid1 = row1.get_str(1)?;
    let pid2 = row2.get_u64(0)?;
    let vxid2 = row2.get_str(1)?;

    if vxid1.is_empty() || pid1 != pid2 || vxid1 != vxid2 {
        conn.mark_poisoned();
        return Err(PgStoreError::StatementPoolingRefused);
    }
    Ok(PgBouncerMode::TransactionOrSession)
}

/// Caller-verified TLS session returned by a [`PgTlsConnector`] after upgrading a TCP connection
/// that accepted PostgreSQL `SSLRequest`.
#[derive(Debug)]
pub struct VerifiedTlsSession<S> {
    stream: S,
    tls_server_end_point: Option<Vec<u8>>,
}

impl<S> VerifiedTlsSession<S> {
    /// Construct a verified TLS session with optional RFC 5929 `tls-server-end-point` channel
    /// binding bytes (hash of the server's verified leaf certificate).
    #[must_use]
    pub const fn new(stream: S, tls_server_end_point: Option<Vec<u8>>) -> Self {
        Self {
            stream,
            tls_server_end_point,
        }
    }

    /// Consume the session and return `(stream, tls_server_end_point)`.
    #[must_use]
    pub fn into_parts(self) -> (S, Option<Vec<u8>>) {
        (self.stream, self.tls_server_end_point)
    }
}

/// TLS upgrade hook invoked immediately after PostgreSQL accepts `SSLRequest` (`'S'`).
pub trait PgTlsConnector {
    /// Authenticated TLS stream type.
    type Stream: Read + Write;

    /// Upgrade a raw `TcpStream` to verified TLS for `server_name`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::TlsRequired`] or [`PgStoreError::TransportIo`] if TLS negotiation
    /// or certificate verification fails.
    fn upgrade_tls(
        &self,
        stream: TcpStream,
        server_name: &str,
    ) -> Result<VerifiedTlsSession<Self::Stream>, PgStoreError>;
}

/// Authentication strategy required for a TLS-protected PostgreSQL TCP connection.
#[derive(Debug)]
pub enum PgTcpAuth {
    /// Authenticate via RFC 7677 `SCRAM-SHA-256` or `SCRAM-SHA-256-PLUS`.
    ///
    /// Prefer [`PgTcpAuth::scram_sha256`], which sets `require_channel_binding: true` so TLS
    /// connections fail closed unless `SCRAM-SHA-256-PLUS` with `tls-server-end-point` channel
    /// binding is negotiated.
    ScramSha256 {
        /// Scrubbed password secret.
        password: ScramSecret,
        /// When `true` (recommended default), refuse fallback to plain `SCRAM-SHA-256` and require
        /// `SCRAM-SHA-256-PLUS` with `tls-server-end-point` channel binding.
        require_channel_binding: bool,
    },
    /// Authenticate via verified mTLS client certificate (`AuthenticationOk` admitted only over a
    /// verified TLS session).
    VerifiedClientCertMtls,
}

impl PgTcpAuth {
    /// Construct the recommended fail-closed SCRAM-SHA-256 TCP authentication configuration with
    /// `require_channel_binding: true` (`SCRAM-SHA-256-PLUS` required).
    #[must_use]
    pub const fn scram_sha256(password: ScramSecret) -> Self {
        Self::ScramSha256 {
            password,
            require_channel_binding: true,
        }
    }
}

/// Authentication strategy required for a local Unix domain socket PostgreSQL connection.
#[cfg(unix)]
#[derive(Debug)]
pub enum PgUnixAuth {
    /// OS kernel `SO_PEERCRED` peer authentication over a local Unix domain socket.
    Peer,
    /// Explicit RFC 7677 `SCRAM-SHA-256` authentication over a local Unix domain socket.
    ScramSha256(ScramSecret),
}

enum StartupAuthMode {
    Scram {
        password: Option<ScramSecret>,
        tls_server_end_point: Option<Vec<u8>>,
        require_channel_binding: bool,
    },
    AllowAuthOk,
}

/// Pure-Rust PostgreSQL v3.0 connection over a verified TLS stream or local Unix domain socket.
///
/// Plaintext TCP connections are unrepresentable on this type.
#[derive(Debug)]
pub struct PgStreamConnection<S: Read + Write> {
    stream: S,
    health: ConnectionHealth,
    backend_pid: u32,
    server_version: Option<PgServerVersion>,
    negotiated_sasl_mechanism: Option<&'static str>,
}

const fn is_startup_budget_exhausted(elapsed: Duration, startup_timeout: Duration) -> bool {
    elapsed.as_nanos() >= startup_timeout.as_nanos()
}

impl<S: Read + Write> PgStreamConnection<S> {
    /// Connect to a PostgreSQL server over TCP, negotiate `SSLRequest`, upgrade to verified TLS
    /// via `tls_connector`, perform startup authentication (`auth`), and enforce
    /// [`enforce_postgres_version_floor`].
    ///
    /// Fails closed with [`PgStoreError::TlsRequired`] if the server refuses `SSLRequest` (`'N'`)
    /// or sends any byte other than `'S'`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::TlsRequired`], [`PgStoreError::AuthenticationFailed`],
    /// [`PgStoreError::UnsupportedServerVersion`], [`PgStoreError::TransportIo`],
    /// [`PgStoreError::WireProtocol`], or [`PgStoreError::ServerError`].
    pub fn connect_tls<T>(
        addr: &str,
        server_name: &str,
        tls_connector: &T,
        user: &str,
        database: &str,
        application_name: &str,
        auth: PgTcpAuth,
    ) -> Result<PgStreamConnection<T::Stream>, PgStoreError>
    where
        T: PgTlsConnector<Stream = S>,
    {
        if server_name.is_empty() {
            return Err(PgStoreError::InvalidInput(
                "TLS server_name must be non-empty".to_owned(),
            ));
        }
        let addrs: Vec<_> = addr
            .to_socket_addrs()
            .map_err(|err| PgStoreError::TransportIo(format!("resolve `{addr}` failed: {err}")))?
            .collect();
        if addrs.is_empty() {
            return Err(PgStoreError::TransportIo(format!(
                "resolve `{addr}` returned no socket addresses"
            )));
        }
        let mut last_err = None;
        let mut connected = None;
        for sock_addr in addrs {
            match TcpStream::connect_timeout(&sock_addr, PG_DEFAULT_IO_TIMEOUT) {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(err) => last_err = Some(err),
            }
        }
        let mut tcp = match connected {
            Some(stream) => stream,
            None => {
                let detail = last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no reachable address".to_owned());
                return Err(PgStoreError::TransportIo(format!(
                    "connect `{addr}` failed: {detail}"
                )));
            }
        };
        tcp.set_read_timeout(Some(PG_DEFAULT_IO_TIMEOUT))
            .map_err(|err| PgStoreError::TransportIo(format!("set_read_timeout failed: {err}")))?;
        tcp.set_write_timeout(Some(PG_DEFAULT_IO_TIMEOUT))
            .map_err(|err| PgStoreError::TransportIo(format!("set_write_timeout failed: {err}")))?;

        tcp.write_all(&encode_ssl_request())
            .map_err(|err| PgStoreError::TransportIo(format!("write SSLRequest failed: {err}")))?;
        let mut reply = [0u8; 1];
        tcp.read_exact(&mut reply).map_err(|err| {
            PgStoreError::TransportIo(format!("read SSLRequest reply failed: {err}"))
        })?;
        if reply[0] != b'S' {
            return Err(PgStoreError::TlsRequired(format!(
                "PostgreSQL server rejected TLS upgrade (reply byte 0x{:02x})",
                reply[0]
            )));
        }

        let session = tls_connector.upgrade_tls(tcp, server_name)?;
        PgStreamConnection::from_verified_tls_stream(
            session,
            user,
            database,
            application_name,
            auth,
        )
    }

    /// Perform the PostgreSQL v3.0 startup handshake, authentication, and version-floor check over
    /// an already-verified TLS session.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::AuthenticationFailed`], [`PgStoreError::UnsupportedServerVersion`],
    /// [`PgStoreError::TransportIo`], [`PgStoreError::WireProtocol`], or
    /// [`PgStoreError::ServerError`].
    pub fn from_verified_tls_stream(
        session: VerifiedTlsSession<S>,
        user: &str,
        database: &str,
        application_name: &str,
        auth: PgTcpAuth,
    ) -> Result<Self, PgStoreError> {
        let (stream, tls_server_end_point) = session.into_parts();
        let mode = match auth {
            PgTcpAuth::ScramSha256 {
                password,
                require_channel_binding,
            } => StartupAuthMode::Scram {
                password: Some(password),
                tls_server_end_point,
                require_channel_binding,
            },
            PgTcpAuth::VerifiedClientCertMtls => StartupAuthMode::AllowAuthOk,
        };
        Self::handshake(stream, user, database, application_name, mode)
    }

    /// Return the SASL mechanism authenticated during startup (`SCRAM-SHA-256` or
    /// `SCRAM-SHA-256-PLUS`), or `None` when peer/mTLS authentication was used.
    #[must_use]
    pub const fn negotiated_sasl_mechanism(&self) -> Option<&'static str> {
        self.negotiated_sasl_mechanism
    }

    fn handshake(
        stream: S,
        user: &str,
        database: &str,
        application_name: &str,
        auth_mode: StartupAuthMode,
    ) -> Result<Self, PgStoreError> {
        Self::handshake_with_limits(
            stream,
            user,
            database,
            application_name,
            auth_mode,
            PG_DEFAULT_STARTUP_TIMEOUT,
            PG_MAX_STARTUP_FRAMES,
        )
    }

    fn handshake_with_limits(
        stream: S,
        user: &str,
        database: &str,
        application_name: &str,
        auth_mode: StartupAuthMode,
        startup_timeout: Duration,
        max_startup_frames: usize,
    ) -> Result<Self, PgStoreError> {
        let mut conn = Self {
            stream,
            health: ConnectionHealth::Healthy,
            backend_pid: 0,
            server_version: None,
            negotiated_sasl_mechanism: None,
        };
        let startup = encode_startup_message(user, database, application_name)?;
        conn.write_all_checked(&startup)?;
        conn.consume_startup(user, auth_mode, startup_timeout, max_startup_frames)?;
        let Some(version) = conn.server_version else {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "PostgreSQL server omitted server_version during startup".to_owned(),
            ));
        };
        if let Err(err) = enforce_postgres_version_floor(version) {
            conn.mark_poisoned();
            return Err(err);
        }
        Ok(conn)
    }

    fn write_all_checked(&mut self, bytes: &[u8]) -> Result<(), PgStoreError> {
        if let Err(err) = self.stream.write_all(bytes) {
            self.health = ConnectionHealth::Poisoned;
            return Err(PgStoreError::TransportIo(format!("write failed: {err}")));
        }
        Ok(())
    }

    fn read_frame(&mut self) -> Result<(u8, Vec<u8>), PgStoreError> {
        let mut header = [0u8; 5];
        if let Err(err) = self.stream.read_exact(&mut header) {
            self.health = ConnectionHealth::Poisoned;
            return Err(PgStoreError::TransportIo(format!(
                "read frame header failed: {err}"
            )));
        }
        let (tag, body_len) = match decode_backend_frame_header(header) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.health = ConnectionHealth::Poisoned;
                return Err(err);
            }
        };
        let mut body = vec![0u8; body_len];
        if let Err(err) = self.stream.read_exact(&mut body) {
            self.health = ConnectionHealth::Poisoned;
            return Err(PgStoreError::TransportIo(format!(
                "read frame body failed: {err}"
            )));
        }
        Ok((tag, body))
    }

    fn consume_startup(
        &mut self,
        user: &str,
        mut auth_mode: StartupAuthMode,
        startup_timeout: Duration,
        max_startup_frames: usize,
    ) -> Result<(), PgStoreError> {
        let mut scram_client: Option<ScramClient> = None;
        let mut pending_sasl_mechanism: Option<&'static str> = None;
        let mut scram_final_verified = false;
        let mut auth_ok_received = false;
        let mut parsed_from_string: Option<PgServerVersion> = None;
        let mut parsed_from_num: Option<PgServerVersion> = None;
        let started_at = Instant::now();
        let mut frames_read = 0usize;

        loop {
            if is_startup_budget_exhausted(started_at.elapsed(), startup_timeout) {
                self.health = ConnectionHealth::Poisoned;
                return Err(PgStoreError::TransportIo(
                    "PostgreSQL startup handshake exceeded total timeout budget".to_owned(),
                ));
            }
            if frames_read >= max_startup_frames {
                self.health = ConnectionHealth::Poisoned;
                return Err(PgStoreError::WireProtocol(format!(
                    "PostgreSQL startup handshake exceeded {max_startup_frames}-frame safety cap"
                )));
            }
            let (tag, body) = self.read_frame()?;
            frames_read += 1;
            if is_startup_budget_exhausted(started_at.elapsed(), startup_timeout) {
                self.health = ConnectionHealth::Poisoned;
                return Err(PgStoreError::TransportIo(
                    "PostgreSQL startup handshake exceeded total timeout budget".to_owned(),
                ));
            }
            match tag {
                b'R' => {
                    if body.len() < 4 {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(PgStoreError::WireProtocol(
                            "truncated Authentication message".to_owned(),
                        ));
                    }
                    let auth_code = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    let auth_payload = &body[4..];
                    match auth_code {
                        0 => {
                            if !auth_payload.is_empty() {
                                self.health = ConnectionHealth::Poisoned;
                                return Err(PgStoreError::WireProtocol(
                                    "unexpected trailing bytes in AuthenticationOk".to_owned(),
                                ));
                            }
                            match auth_mode {
                                StartupAuthMode::AllowAuthOk => {
                                    auth_ok_received = true;
                                }
                                StartupAuthMode::Scram { .. } => {
                                    if !scram_final_verified {
                                        self.health = ConnectionHealth::Poisoned;
                                        return Err(PgStoreError::AuthenticationFailed(
                                            "server sent AuthenticationOk without completing required SCRAM-SHA-256 exchange".to_owned(),
                                        ));
                                    }
                                    auth_ok_received = true;
                                }
                            }
                        }
                        10 => {
                            if scram_client.is_some() || scram_final_verified {
                                self.health = ConnectionHealth::Poisoned;
                                return Err(PgStoreError::AuthenticationFailed(
                                    "unexpected duplicate AuthenticationSASL frame".to_owned(),
                                ));
                            }
                            let mechanisms = match parse_sasl_mechanisms(auth_payload) {
                                Ok(m) => m,
                                Err(err) => {
                                    self.health = ConnectionHealth::Poisoned;
                                    return Err(err);
                                }
                            };
                            let (password, tls_ep, require_cb) = match &mut auth_mode {
                                StartupAuthMode::Scram {
                                    password,
                                    tls_server_end_point,
                                    require_channel_binding,
                                } => {
                                    let Some(secret) = password.take() else {
                                        self.health = ConnectionHealth::Poisoned;
                                        return Err(PgStoreError::AuthenticationFailed(
                                            "SCRAM secret already consumed during startup"
                                                .to_owned(),
                                        ));
                                    };
                                    (
                                        secret,
                                        tls_server_end_point.as_deref(),
                                        *require_channel_binding,
                                    )
                                }
                                StartupAuthMode::AllowAuthOk => {
                                    self.health = ConnectionHealth::Poisoned;
                                    return Err(PgStoreError::AuthenticationFailed(
                                        "server requested SASL authentication on a non-SCRAM connection".to_owned(),
                                    ));
                                }
                            };
                            let offers_plus =
                                mechanisms.iter().any(|m| m == SASL_SCRAM_SHA_256_PLUS);
                            let offers_plain = mechanisms.iter().any(|m| m == SASL_SCRAM_SHA_256);
                            let (mech, cb) = if let Some(ep) = tls_ep {
                                if offers_plus {
                                    (
                                        SASL_SCRAM_SHA_256_PLUS,
                                        ScramChannelBinding::TlsServerEndPoint(ep.to_vec()),
                                    )
                                } else if require_cb {
                                    self.health = ConnectionHealth::Poisoned;
                                    return Err(PgStoreError::AuthenticationFailed(
                                        "server did not offer required SCRAM-SHA-256-PLUS"
                                            .to_owned(),
                                    ));
                                } else if offers_plain {
                                    (SASL_SCRAM_SHA_256, ScramChannelBinding::SupportedNotUsed)
                                } else {
                                    self.health = ConnectionHealth::Poisoned;
                                    return Err(PgStoreError::AuthenticationFailed(
                                        "server offered no supported SCRAM-SHA-256 mechanism"
                                            .to_owned(),
                                    ));
                                }
                            } else if require_cb {
                                self.health = ConnectionHealth::Poisoned;
                                return Err(PgStoreError::AuthenticationFailed(
                                    "SCRAM-SHA-256-PLUS channel binding required but TLS session provided no tls-server-end-point".to_owned(),
                                ));
                            } else if offers_plain {
                                (SASL_SCRAM_SHA_256, ScramChannelBinding::None)
                            } else {
                                self.health = ConnectionHealth::Poisoned;
                                return Err(PgStoreError::AuthenticationFailed(
                                    "server offered no supported SCRAM-SHA-256 mechanism"
                                        .to_owned(),
                                ));
                            };
                            let client = match ScramClient::new(user, password, cb) {
                                Ok(c) => c,
                                Err(err) => {
                                    self.health = ConnectionHealth::Poisoned;
                                    return Err(err);
                                }
                            };
                            let client_first = client.client_first_message();
                            let frame =
                                encode_sasl_initial_response(mech, client_first.as_bytes())?;
                            self.write_all_checked(&frame)?;
                            pending_sasl_mechanism = Some(mech);
                            scram_client = Some(client);
                        }
                        11 => {
                            let Some(client) = scram_client.as_mut() else {
                                self.health = ConnectionHealth::Poisoned;
                                return Err(PgStoreError::AuthenticationFailed(
                                    "unexpected AuthenticationSASLContinue before AuthenticationSASL".to_owned(),
                                ));
                            };
                            let server_first = match core::str::from_utf8(auth_payload) {
                                Ok(s) => s,
                                Err(_) => {
                                    self.health = ConnectionHealth::Poisoned;
                                    return Err(PgStoreError::AuthenticationFailed(
                                        "non-UTF-8 AuthenticationSASLContinue payload".to_owned(),
                                    ));
                                }
                            };
                            let client_final = match client.process_server_first(server_first) {
                                Ok(msg) => msg,
                                Err(err) => {
                                    self.health = ConnectionHealth::Poisoned;
                                    return Err(err);
                                }
                            };
                            let frame = encode_sasl_response(client_final.as_bytes())?;
                            self.write_all_checked(&frame)?;
                        }
                        12 => {
                            let Some(mut client) = scram_client.take() else {
                                self.health = ConnectionHealth::Poisoned;
                                return Err(PgStoreError::AuthenticationFailed(
                                    "unexpected AuthenticationSASLFinal without active SCRAM state"
                                        .to_owned(),
                                ));
                            };
                            let server_final = match core::str::from_utf8(auth_payload) {
                                Ok(s) => s,
                                Err(_) => {
                                    self.health = ConnectionHealth::Poisoned;
                                    return Err(PgStoreError::AuthenticationFailed(
                                        "non-UTF-8 AuthenticationSASLFinal payload".to_owned(),
                                    ));
                                }
                            };
                            if let Err(err) = client.verify_server_final(server_final) {
                                self.health = ConnectionHealth::Poisoned;
                                return Err(err);
                            }
                            self.negotiated_sasl_mechanism = pending_sasl_mechanism;
                            scram_final_verified = true;
                        }
                        other => {
                            self.health = ConnectionHealth::Poisoned;
                            return Err(PgStoreError::AuthenticationFailed(format!(
                                "refused unsupported PostgreSQL authentication method code {other}"
                            )));
                        }
                    }
                }
                b'S' => {
                    let Some(nul1) = body.iter().position(|&b| b == 0) else {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(PgStoreError::WireProtocol(
                            "malformed ParameterStatus frame".to_owned(),
                        ));
                    };
                    let name = match core::str::from_utf8(&body[..nul1]) {
                        Ok(n) => n,
                        Err(err) => {
                            self.health = ConnectionHealth::Poisoned;
                            return Err(PgStoreError::WireProtocol(format!(
                                "invalid UTF-8 in ParameterStatus name: {err}"
                            )));
                        }
                    };
                    let val = match decode_cstr(&body[nul1 + 1..]) {
                        Ok(v) => v,
                        Err(err) => {
                            self.health = ConnectionHealth::Poisoned;
                            return Err(err);
                        }
                    };
                    if name == "server_version" {
                        let parsed = match PgServerVersion::parse_server_version_string(&val) {
                            Ok(v) => v,
                            Err(err) => {
                                self.health = ConnectionHealth::Poisoned;
                                return Err(err);
                            }
                        };
                        parsed_from_string = Some(parsed);
                    } else if name == "server_version_num" {
                        let parsed = match PgServerVersion::parse_server_version_num(&val) {
                            Ok(v) => v,
                            Err(err) => {
                                self.health = ConnectionHealth::Poisoned;
                                return Err(err);
                            }
                        };
                        parsed_from_num = Some(parsed);
                    }
                }
                b'K' => {
                    if body.len() != 8 {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(PgStoreError::WireProtocol(format!(
                            "malformed BackendKeyData frame (len={})",
                            body.len()
                        )));
                    }
                    self.backend_pid = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                }
                b'Z' => {
                    if let Err(err) = validate_ready_for_query(&body) {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(err);
                    }
                    if !auth_ok_received {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(PgStoreError::AuthenticationFailed(
                            "server sent ReadyForQuery without AuthenticationOk".to_owned(),
                        ));
                    }
                    self.server_version = match (parsed_from_string, parsed_from_num) {
                        (Some(from_str), Some(from_num)) => {
                            if from_str.major != from_num.major || from_str.minor != from_num.minor
                            {
                                self.health = ConnectionHealth::Poisoned;
                                return Err(PgStoreError::WireProtocol(format!(
                                    "conflicting startup server_version ({}.{}) and server_version_num ({}.{})",
                                    from_str.major, from_str.minor, from_num.major, from_num.minor
                                )));
                            }
                            Some(from_str)
                        }
                        (Some(from_str), None) => Some(from_str),
                        (None, _) => None,
                    };
                    return Ok(());
                }
                b'E' => {
                    let fields = match decode_error_fields(&body) {
                        Ok(f) => f,
                        Err(err) => {
                            self.health = ConnectionHealth::Poisoned;
                            return Err(err);
                        }
                    };
                    self.health = ConnectionHealth::Poisoned;
                    return Err(PgStoreError::ServerError {
                        sqlstate: fields.sqlstate,
                        message: fields.message,
                    });
                }
                b'N' => {}
                other => {
                    self.health = ConnectionHealth::Poisoned;
                    return Err(PgStoreError::WireProtocol(format!(
                        "unexpected startup backend frame tag 0x{other:02x}"
                    )));
                }
            }
        }
    }

    fn read_query_response(&mut self) -> Result<QueryResult, PgStoreError> {
        let mut rows = Vec::new();
        let mut command_tag = String::new();
        let mut first_error: Option<PgStoreError> = None;
        let mut total_response_bytes = 0usize;

        loop {
            let (tag, body) = self.read_frame()?;
            total_response_bytes = total_response_bytes.saturating_add(body.len());
            if total_response_bytes > PG_MAX_RESPONSE_BYTES {
                self.health = ConnectionHealth::Poisoned;
                return Err(PgStoreError::WireProtocol(format!(
                    "PostgreSQL query response exceeded {PG_MAX_RESPONSE_BYTES}-byte safety cap"
                )));
            }
            match tag {
                b'D' => {
                    if rows.len() >= PG_MAX_RESPONSE_ROWS {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(PgStoreError::WireProtocol(format!(
                            "PostgreSQL query response exceeded {PG_MAX_RESPONSE_ROWS}-row safety cap"
                        )));
                    }
                    match decode_data_row(&body) {
                        Ok(row) => rows.push(row),
                        Err(err) => {
                            self.health = ConnectionHealth::Poisoned;
                            return Err(err);
                        }
                    }
                }
                b'C' => match decode_cstr(&body) {
                    Ok(tag_str) => command_tag = tag_str,
                    Err(err) => {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(err);
                    }
                },
                b'E' => match decode_error_fields(&body) {
                    Ok(fields) => {
                        if first_error.is_none() {
                            first_error = Some(PgStoreError::ServerError {
                                sqlstate: fields.sqlstate,
                                message: fields.message,
                            });
                        }
                    }
                    Err(err) => {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(err);
                    }
                },
                b'Z' => {
                    if let Err(err) = validate_ready_for_query(&body) {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(err);
                    }
                    if let Some(err) = first_error {
                        return Err(err);
                    }
                    return Ok(QueryResult { rows, command_tag });
                }
                // ParseComplete, BindComplete, RowDescription, NoData, EmptyQueryResponse,
                // ParameterStatus, NoticeResponse, PortalSuspended.
                b'1' | b'2' | b'T' | b'n' | b'I' | b'S' | b'N' | b's' => {}
                other => {
                    self.health = ConnectionHealth::Poisoned;
                    return Err(PgStoreError::WireProtocol(format!(
                        "unexpected query response backend frame tag 0x{other:02x}"
                    )));
                }
            }
        }
    }
}

#[cfg(unix)]
impl PgStreamConnection<UnixStream> {
    /// Connect to a local PostgreSQL server over a Unix domain socket (`socket_path`), perform
    /// startup authentication (`PgUnixAuth::Peer` or `PgUnixAuth::ScramSha256`), and enforce
    /// [`enforce_postgres_version_floor`].
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::TransportIo`], [`PgStoreError::AuthenticationFailed`],
    /// [`PgStoreError::UnsupportedServerVersion`], [`PgStoreError::WireProtocol`], or
    /// [`PgStoreError::ServerError`].
    pub fn connect_unix_socket(
        socket_path: &Path,
        user: &str,
        database: &str,
        application_name: &str,
        auth: PgUnixAuth,
    ) -> Result<Self, PgStoreError> {
        let stream = UnixStream::connect(socket_path).map_err(|err| {
            PgStoreError::TransportIo(format!(
                "connect unix socket `{}` failed: {err}",
                socket_path.display()
            ))
        })?;
        stream
            .set_read_timeout(Some(PG_DEFAULT_IO_TIMEOUT))
            .map_err(|err| PgStoreError::TransportIo(format!("set_read_timeout failed: {err}")))?;
        stream
            .set_write_timeout(Some(PG_DEFAULT_IO_TIMEOUT))
            .map_err(|err| PgStoreError::TransportIo(format!("set_write_timeout failed: {err}")))?;

        let mode = match auth {
            PgUnixAuth::Peer => StartupAuthMode::AllowAuthOk,
            PgUnixAuth::ScramSha256(password) => StartupAuthMode::Scram {
                password: Some(password),
                tls_server_end_point: None,
                require_channel_binding: false,
            },
        };
        Self::handshake(stream, user, database, application_name, mode)
    }
}

impl<S: Read + Write> PgConnection for PgStreamConnection<S> {
    fn health(&self) -> ConnectionHealth {
        self.health
    }

    fn mark_poisoned(&mut self) {
        self.health = ConnectionHealth::Poisoned;
    }

    fn query_simple(&mut self, sql: &str) -> Result<QueryResult, PgStoreError> {
        if self.health == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        let frame = encode_simple_query(sql)?;
        self.write_all_checked(&frame)?;
        self.read_query_response()
    }

    fn query_params(
        &mut self,
        sql: &str,
        params: &[Option<&str>],
    ) -> Result<QueryResult, PgStoreError> {
        if self.health == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        let frame = encode_extended_query(sql, params)?;
        self.write_all_checked(&frame)?;
        self.read_query_response()
    }

    fn backend_pid(&self) -> u32 {
        self.backend_pid
    }

    fn server_version(&self) -> Option<PgServerVersion> {
        self.server_version
    }
}

impl<S: Read + Write> Drop for PgStreamConnection<S> {
    fn drop(&mut self) {
        let _ = self.stream.write_all(&encode_terminate());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_postgres_version_floor_rejects_unpatched_and_prerelease() {
        let major: u32 = kani::any();
        let minor: u32 = kani::any();
        let is_prerelease: bool = kani::any();
        let version = PgServerVersion {
            major,
            minor,
            is_prerelease,
        };
        let allowed = is_postgres_version_supported(version);
        let expected_ok = !is_prerelease
            && ((major == 15 && minor >= MIN_PG_15_MINOR)
                || (major == 16 && minor >= MIN_PG_16_MINOR)
                || (major == 17 && minor >= MIN_PG_17_MINOR)
                || (major == 18 && minor >= MIN_PG_18_MINOR)
                || major == 19);
        assert_eq!(allowed, expected_ok);
        kani::cover!(allowed && major == 15);
        kani::cover!(allowed && major == 19);
        kani::cover!(!allowed && is_prerelease && major == 19);
        kani::cover!(!allowed && major == 20);
        kani::cover!(!allowed && major < 15);
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_decode_backend_frame_header_bounds() {
        let header: [u8; 5] = kani::any();
        let declared_len =
            u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        match parse_backend_frame_header(header) {
            Ok((tag, body_len)) => {
                assert_eq!(tag, header[0]);
                assert!(declared_len >= 4);
                assert!(declared_len <= PG_MAX_FRAME_BYTES);
                assert_eq!(body_len, declared_len - 4);
            }
            Err((tag, err_len)) => {
                assert_eq!(tag, header[0]);
                assert_eq!(err_len, declared_len);
                assert!(declared_len < 4 || declared_len > PG_MAX_FRAME_BYTES);
            }
        }
        kani::cover!(declared_len >= 4 && declared_len <= PG_MAX_FRAME_BYTES);
        kani::cover!(declared_len < 4);
        kani::cover!(declared_len > PG_MAX_FRAME_BYTES);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn kani_decode_data_row_bounded() {
        let buf: [u8; 10] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let payload = &buf[..len];
        let parsed = parse_data_row_col_count(payload).and_then(|col_count| {
            assert!(col_count <= 2);
            let mut pos = 2usize;
            for _ in 0..col_count {
                let (cell, next_pos) = parse_data_row_cell(payload, pos)?;
                assert!(next_pos >= pos + 4);
                assert!(next_pos <= len);
                if let Some(raw) = cell {
                    assert_eq!(next_pos, pos + 4 + raw.len());
                }
                pos = next_pos;
            }
            if pos == len {
                Ok(col_count)
            } else {
                Err("trailing bytes")
            }
        });
        kani::cover!(parsed.is_ok());
        kani::cover!(parsed.is_err());
    }

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn kani_decode_error_fields_bounded() {
        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let mut rest = &buf[..len];
        let mut field_count = 0usize;
        let mut ok = false;
        loop {
            match parse_error_field_step(rest) {
                Ok(None) => {
                    assert!(!rest.is_empty() && rest[0] == 0);
                    ok = true;
                    break;
                }
                Ok(Some((code, raw, next_rest))) => {
                    assert!(code != 0);
                    assert!(next_rest.len() + 2 <= rest.len());
                    assert_eq!(raw.len(), rest.len() - next_rest.len() - 2);
                    assert_eq!(rest[1 + raw.len()], 0);
                    rest = next_rest;
                    field_count += 1;
                    assert!(field_count <= len / 2);
                }
                Err(_) => break,
            }
        }
        kani::cover!(ok);
        kani::cover!(!ok);
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;
    use crate::scram::encode_base64 as base64_encode;
    use munio_crypto::kdf::{hmac_sha256_into, pbkdf2_hmac_sha256_into};

    struct LoopbackTlsConnector {
        end_point: Option<Vec<u8>>,
    }

    impl PgTlsConnector for LoopbackTlsConnector {
        type Stream = TcpStream;

        fn upgrade_tls(
            &self,
            stream: TcpStream,
            _server_name: &str,
        ) -> Result<VerifiedTlsSession<Self::Stream>, PgStoreError> {
            Ok(VerifiedTlsSession::new(stream, self.end_point.clone()))
        }
    }

    fn write_backend_frame(sock: &mut TcpStream, tag: u8, body: &[u8]) {
        let len = (body.len() + 4) as u32;
        let _ = sock.write_all(&[tag]);
        let _ = sock.write_all(&len.to_be_bytes());
        let _ = sock.write_all(body);
    }

    fn read_frontend_frame(sock: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        let _ = sock.read_exact(&mut hdr);
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len.saturating_sub(4)];
        let _ = sock.read_exact(&mut body);
        (hdr[0], body)
    }

    fn read_startup(sock: &mut TcpStream) {
        let mut len_buf = [0u8; 4];
        let _ = sock.read_exact(&mut len_buf);
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len.saturating_sub(4)];
        let _ = sock.read_exact(&mut body);
    }

    fn accept_ssl_request(sock: &mut TcpStream, reply: u8) {
        let mut req = [0u8; 8];
        let _ = sock.read_exact(&mut req);
        assert_eq!(req, encode_ssl_request());
        let _ = sock.write_all(&[reply]);
    }

    #[test]
    fn version_parser_and_security_floor_cover_all_release_lines() -> Result<(), PgStoreError> {
        assert_eq!(
            PgServerVersion::parse_server_version_num("100000")?,
            PgServerVersion {
                major: 10,
                minor: 0,
                is_prerelease: false,
            }
        );
        assert_eq!(
            PgServerVersion::parse_server_version_num("150020")?,
            PgServerVersion {
                major: 15,
                minor: 20,
                is_prerelease: false,
            }
        );
        assert_eq!(
            PgServerVersion::parse_server_version_num("190000")?,
            PgServerVersion {
                major: 19,
                minor: 0,
                is_prerelease: false,
            }
        );
        assert!(PgServerVersion::parse_server_version_num("90624").is_err());
        assert!(PgServerVersion::parse_server_version_num("not-a-num").is_err());

        assert_eq!(
            PgServerVersion::parse_server_version_string("17.12 (Debian 17.12-1.pgdg120+1)")?,
            PgServerVersion {
                major: 17,
                minor: 12,
                is_prerelease: false,
            }
        );
        assert_eq!(
            PgServerVersion::parse_server_version_string("19beta1")?,
            PgServerVersion {
                major: 19,
                minor: 0,
                is_prerelease: true,
            }
        );
        assert_eq!(
            PgServerVersion::parse_server_version_string("19rc2")?,
            PgServerVersion {
                major: 19,
                minor: 0,
                is_prerelease: true,
            }
        );
        assert_eq!(
            PgServerVersion::parse_server_version_string("19devel")?,
            PgServerVersion {
                major: 19,
                minor: 0,
                is_prerelease: true,
            }
        );
        assert_eq!(
            PgServerVersion::parse_server_version_string("18.7rc1")?,
            PgServerVersion {
                major: 18,
                minor: 7,
                is_prerelease: true,
            }
        );
        for bad in ["", "9.6", "17.", "17", "17.12xyz", "19foo", "abc"] {
            assert!(
                PgServerVersion::parse_server_version_string(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }

        for (major, minor, is_prerelease, expected_floor) in [
            (14, 99, false, Some("15.20")),
            (15, 19, false, Some("15.20")),
            (15, 20, false, None),
            (16, 15, false, Some("16.16")),
            (16, 16, false, None),
            (17, 11, false, Some("17.12")),
            (17, 12, false, None),
            (18, 6, false, Some("18.7")),
            (18, 7, false, None),
            (19, 0, false, None),
            (19, 0, true, Some("19.0")),
            (20, 0, false, Some("15.20..=19.x")),
        ] {
            let res = enforce_postgres_version_floor(PgServerVersion {
                major,
                minor,
                is_prerelease,
            });
            match expected_floor {
                None => assert_eq!(res, Ok(()), "version {major}.{minor} pre={is_prerelease}"),
                Some(floor) => assert_eq!(
                    res,
                    Err(PgStoreError::UnsupportedServerVersion {
                        major,
                        minor,
                        is_prerelease,
                        minimum_floor: floor,
                    }),
                    "version {major}.{minor} pre={is_prerelease}"
                ),
            }
        }
        Ok(())
    }

    #[test]
    fn wire_codecs_encode_and_decode_strictly() -> Result<(), PgStoreError> {
        assert_eq!(PG_MAX_FRAME_BYTES, 4_194_304);
        assert_eq!(encode_ssl_request(), [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F]);

        let startup = encode_startup_message("munio_app", "munio", "munio-server")?;
        let declared_len =
            u32::from_be_bytes([startup[0], startup[1], startup[2], startup[3]]) as usize;
        assert_eq!(declared_len, startup.len());
        assert!(encode_startup_message("", "db", "app").is_err());
        assert!(encode_startup_message("u\0", "db", "app").is_err());
        assert!(encode_startup_message("u", "", "app").is_err());
        assert!(encode_startup_message("u", "db\0", "app").is_err());
        assert!(encode_startup_message("u", "db", "").is_err());
        assert!(encode_startup_message("u", "db", "app\0").is_err());

        let sasl_init = encode_sasl_initial_response(SASL_SCRAM_SHA_256, b"n,,n=,r=abc")?;
        assert_eq!(sasl_init[0], b'p');
        assert!(encode_sasl_initial_response("", b"x").is_err());
        assert!(encode_sasl_initial_response("a\0b", b"x").is_err());
        let sasl_resp = encode_sasl_response(b"c=biws,r=abc,p=xyz")?;
        assert_eq!(sasl_resp[0], b'p');

        assert_eq!(
            parse_sasl_mechanisms(b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0")?,
            vec![
                SASL_SCRAM_SHA_256_PLUS.to_owned(),
                SASL_SCRAM_SHA_256.to_owned()
            ]
        );
        assert!(parse_sasl_mechanisms(b"SCRAM-SHA-256").is_err());
        assert!(parse_sasl_mechanisms(b"SCRAM-SHA-256\0").is_err());
        assert!(parse_sasl_mechanisms(b"SCRAM-SHA-256\0\0extra").is_err());
        assert!(parse_sasl_mechanisms(&[0xFF, 0, 0]).is_err());

        let simple = encode_simple_query("SELECT 1")?;
        assert_eq!(simple[0], b'Q');
        assert_eq!(simple.last().copied(), Some(0));
        assert!(encode_simple_query("SELECT \0").is_err());

        let ext = encode_extended_query("SELECT $1, $2", &[Some("hello"), None])?;
        assert_eq!(ext[0], b'P');
        assert_eq!(ext[ext.len() - 5..], [b'S', 0, 0, 0, 4]);
        assert!(ext.windows(4).any(|w| w == (-1_i32).to_be_bytes()));
        assert!(encode_extended_query("SELECT \0", &[]).is_err());

        assert_eq!(encode_terminate(), [b'X', 0, 0, 0, 4]);

        assert_eq!(decode_backend_frame_header([b'Z', 0, 0, 0, 5])?, (b'Z', 1));
        assert!(decode_backend_frame_header([b'Z', 0, 0, 0, 3]).is_err());
        assert!(decode_backend_frame_header([b'Z', 0xFF, 0, 0, 0]).is_err());

        assert!(validate_ready_for_query(b"I").is_ok());
        assert!(validate_ready_for_query(b"T").is_ok());
        assert!(validate_ready_for_query(b"E").is_ok());
        assert!(validate_ready_for_query(b"").is_err());
        assert!(validate_ready_for_query(b"X").is_err());
        assert!(validate_ready_for_query(b"II").is_err());

        // ErrorResponse decoding
        let err_payload = b"SERROR\0VFATAL\0CMU001\0Mguard mismatch\0Ddetail text\0Xignored\0\0";
        let fields = decode_error_fields(err_payload)?;
        assert_eq!(fields.severity, "ERROR");
        assert_eq!(fields.sqlstate, "MU001");
        assert_eq!(fields.message, "guard mismatch");
        assert_eq!(fields.detail, "detail text");
        assert!(decode_error_fields(b"SERROR").is_err());
        assert!(decode_error_fields(b"SERROR\0").is_err());
        assert!(decode_error_fields(&[b'M', 0xFF, 0, 0]).is_err());

        // DataRow decoding + typed column accessors
        let mut row_bytes = Vec::new();
        row_bytes.extend_from_slice(&4_i16.to_be_bytes());
        row_bytes.extend_from_slice(&2_i32.to_be_bytes());
        row_bytes.extend_from_slice(b"42");
        row_bytes.extend_from_slice(&(-1_i32).to_be_bytes());
        row_bytes.extend_from_slice(&1_i32.to_be_bytes());
        row_bytes.extend_from_slice(b"t");
        row_bytes.extend_from_slice(&5_i32.to_be_bytes());
        row_bytes.extend_from_slice(b"false");

        let row = decode_data_row(&row_bytes)?;
        assert_eq!(row.columns().len(), 4);
        assert_eq!(row.get_u64(0)?, 42);
        assert_eq!(row.get_opt_str(1)?, None);
        assert!(row.get_str(1).is_err());
        assert!(row.get_bool(2)?);
        assert!(!row.get_bool(3)?);
        assert!(row.get_opt_str(9).is_err());
        assert!(row.get_u64(2).is_err());
        assert!(row.get_bool(0).is_err());

        assert_eq!(decode_data_row(&[0, 0])?, PgRow::new(vec![]));
        assert_eq!(
            decode_data_row(&[0, 1, 0xFF, 0xFF, 0xFF, 0xFF])?,
            PgRow::new(vec![None])
        );

        assert!(decode_data_row(&[0]).is_err());
        assert!(decode_data_row(&(-1_i16).to_be_bytes()).is_err());
        assert!(decode_data_row(&[0, 1, 0, 0]).is_err());
        assert!(decode_data_row(&[0, 1, 0xFF, 0xFF, 0xFF, 0xFE]).is_err());
        assert!(decode_data_row(&[0, 1, 0, 0, 0, 5, b'a']).is_err());
        assert!(decode_data_row(&[0, 1, 0, 0, 0, 1, 0xFF]).is_err());
        assert!(decode_data_row(&[0, 0, 0]).is_err());
        Ok(())
    }

    struct MockProbeConn {
        health: ConnectionHealth,
        responses: Vec<Result<QueryResult, PgStoreError>>,
    }

    impl PgConnection for MockProbeConn {
        fn health(&self) -> ConnectionHealth {
            self.health
        }

        fn mark_poisoned(&mut self) {
            self.health = ConnectionHealth::Poisoned;
        }

        fn query_simple(&mut self, _sql: &str) -> Result<QueryResult, PgStoreError> {
            if self.health == ConnectionHealth::Poisoned {
                return Err(PgStoreError::ConnectionPoisoned);
            }
            if self.responses.is_empty() {
                return Err(PgStoreError::TransportIo("exhausted mock".to_owned()));
            }
            self.responses.remove(0)
        }

        fn query_params(
            &mut self,
            _sql: &str,
            _params: &[Option<&str>],
        ) -> Result<QueryResult, PgStoreError> {
            Err(PgStoreError::WireProtocol("unused".to_owned()))
        }

        fn backend_pid(&self) -> u32 {
            100
        }

        fn server_version(&self) -> Option<PgServerVersion> {
            Some(PgServerVersion {
                major: 17,
                minor: 12,
                is_prerelease: false,
            })
        }
    }

    fn ok_rows(rows: Vec<PgRow>) -> Result<QueryResult, PgStoreError> {
        Ok(QueryResult {
            rows,
            command_tag: "SELECT 1".to_owned(),
        })
    }

    #[test]
    fn probe_connection_pooling_accepts_pinned_tx_and_poisons_statement_pooling()
    -> Result<(), PgStoreError> {
        let mut good = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("4242".to_owned()),
                    Some("3/9001".to_owned()),
                ])]),
                ok_rows(vec![PgRow::new(vec![
                    Some("4242".to_owned()),
                    Some("3/9001".to_owned()),
                ])]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut good)?,
            PgBouncerMode::TransactionOrSession
        );
        assert_eq!(good.health(), ConnectionHealth::Healthy);
        assert_eq!(good.backend_pid(), 100);
        assert!(good.server_version().is_some());

        let mut drifted = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("4242".to_owned()),
                    Some("3/9001".to_owned()),
                ])]),
                ok_rows(vec![PgRow::new(vec![
                    Some("4243".to_owned()),
                    Some("4/9002".to_owned()),
                ])]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut drifted),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(drifted.health(), ConnectionHealth::Poisoned);
        assert_eq!(
            probe_connection_pooling(&mut drifted),
            Err(PgStoreError::ConnectionPoisoned)
        );

        let mut pid_only_drifted = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("4242".to_owned()),
                    Some("3/9001".to_owned()),
                ])]),
                ok_rows(vec![PgRow::new(vec![
                    Some("4243".to_owned()),
                    Some("3/9001".to_owned()),
                ])]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut pid_only_drifted),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(pid_only_drifted.health(), ConnectionHealth::Poisoned);

        let mut vxid_only_drifted = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("4242".to_owned()),
                    Some("3/9001".to_owned()),
                ])]),
                ok_rows(vec![PgRow::new(vec![
                    Some("4242".to_owned()),
                    Some("3/9002".to_owned()),
                ])]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut vxid_only_drifted),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(vxid_only_drifted.health(), ConnectionHealth::Poisoned);

        let mut empty_vxid = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("4242".to_owned()),
                    Some(String::new()),
                ])]),
                ok_rows(vec![PgRow::new(vec![
                    Some("4242".to_owned()),
                    Some(String::new()),
                ])]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut empty_vxid),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(empty_vxid.health(), ConnectionHealth::Poisoned);

        let mut query_err = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                Err(PgStoreError::TransportIo("probe fail".to_owned())),
                ok_rows(vec![]),
                ok_rows(vec![]),
            ],
        };
        assert!(matches!(
            probe_connection_pooling(&mut query_err),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(query_err.health(), ConnectionHealth::Poisoned);

        let mut rollback_err = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("1".to_owned()),
                    Some("2/1".to_owned()),
                ])]),
                ok_rows(vec![PgRow::new(vec![
                    Some("1".to_owned()),
                    Some("2/1".to_owned()),
                ])]),
                Err(PgStoreError::TransportIo("rollback fail".to_owned())),
            ],
        };
        assert!(matches!(
            probe_connection_pooling(&mut rollback_err),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(rollback_err.health(), ConnectionHealth::Poisoned);

        let mut empty_row1 = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("1".to_owned()),
                    Some("2/1".to_owned()),
                ])]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut empty_row1),
            Err(PgStoreError::StatementPoolingRefused)
        );

        let mut empty_row2 = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("1".to_owned()),
                    Some("2/1".to_owned()),
                ])]),
                ok_rows(vec![]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut empty_row2),
            Err(PgStoreError::StatementPoolingRefused)
        );
        Ok(())
    }

    fn runtime_test_bytes(len: usize) -> Vec<u8> {
        use std::collections::hash_map::RandomState;
        use std::hash::BuildHasher;

        let mut out = Vec::with_capacity(len);
        let mut counter = 0u64;
        while out.len() < len {
            let block = RandomState::new().hash_one(counter).to_le_bytes();
            let remaining = len.saturating_sub(out.len());
            out.extend(block.into_iter().take(remaining));
            counter = counter.wrapping_add(1);
        }
        out
    }

    fn runtime_test_ascii(len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        runtime_test_bytes(len)
            .into_iter()
            .map(|b| ALPHABET[usize::from(b) % ALPHABET.len()] as char)
            .collect()
    }

    #[test]
    fn tls_scram_plus_handshake_and_query_roundtrip_work_end_to_end() -> Result<(), PgStoreError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|e| PgStoreError::TransportIo(e.to_string()))?
            .to_string();
        let password = runtime_test_ascii(24);
        let server_password = password.clone();
        let ep_bytes = vec![0xABu8; 32];
        let ep_clone = ep_bytes.clone();

        let server = thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            accept_ssl_request(&mut sock, b'S');
            read_startup(&mut sock);

            // Offer SCRAM-SHA-256-PLUS + SCRAM-SHA-256
            let mut auth10 = 10_i32.to_be_bytes().to_vec();
            auth10.extend_from_slice(b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0");
            write_backend_frame(&mut sock, b'R', &auth10);

            let (tag, body) = read_frontend_frame(&mut sock);
            assert_eq!(tag, b'p');
            let mech_nul = body.iter().position(|&b| b == 0).unwrap_or(0);
            assert_eq!(&body[..mech_nul], b"SCRAM-SHA-256-PLUS");
            let cf_len = i32::from_be_bytes([
                body[mech_nul + 1],
                body[mech_nul + 2],
                body[mech_nul + 3],
                body[mech_nul + 4],
            ]) as usize;
            let client_first =
                core::str::from_utf8(&body[mech_nul + 5..mech_nul + 5 + cf_len]).unwrap_or("");
            let prefix = "p=tls-server-end-point,,";
            assert!(client_first.starts_with(prefix));
            let client_first_bare = &client_first[prefix.len()..];
            let client_nonce = client_first_bare
                .split(',')
                .find_map(|p| p.strip_prefix("r="))
                .unwrap_or("");

            let combined_nonce = format!("{client_nonce}{}", runtime_test_ascii(14));
            let salt = runtime_test_bytes(16);
            let salt_b64 = base64_encode(&salt);
            let server_first = format!("r={combined_nonce},s={salt_b64},i=4096");
            let mut auth11 = 11_i32.to_be_bytes().to_vec();
            auth11.extend_from_slice(server_first.as_bytes());
            write_backend_frame(&mut sock, b'R', &auth11);

            let (tag2, body2) = read_frontend_frame(&mut sock);
            assert_eq!(tag2, b'p');
            let client_final = core::str::from_utf8(&body2).unwrap_or("");
            let cf_without_proof = client_final
                .rsplit_once(",p=")
                .map(|(a, _)| a)
                .unwrap_or("");
            let mut gs2_with_cb = prefix.as_bytes().to_vec();
            gs2_with_cb.extend_from_slice(&ep_clone);
            assert!(cf_without_proof.starts_with(&format!(
                "c={},r={combined_nonce}",
                base64_encode(&gs2_with_cb)
            )));

            let mut salted = [0u8; 32];
            if pbkdf2_hmac_sha256_into(server_password.as_bytes(), &salt, 4096, &mut salted)
                .is_err()
            {
                return;
            }
            let mut server_key = [0u8; 32];
            if hmac_sha256_into(&salted, b"Server Key", &mut server_key).is_err() {
                return;
            }
            let auth_msg = format!("{client_first_bare},{server_first},{cf_without_proof}");
            let mut server_sig = [0u8; 32];
            if hmac_sha256_into(&server_key, auth_msg.as_bytes(), &mut server_sig).is_err() {
                return;
            }
            let server_final = format!("v={}", base64_encode(&server_sig));
            let mut auth12 = 12_i32.to_be_bytes().to_vec();
            auth12.extend_from_slice(server_final.as_bytes());
            write_backend_frame(&mut sock, b'R', &auth12);

            write_backend_frame(&mut sock, b'R', &0_i32.to_be_bytes());
            write_backend_frame(&mut sock, b'S', b"server_version\x0017.12 (Debian)\0");
            write_backend_frame(&mut sock, b'S', b"server_version_num\x00170012\0");
            write_backend_frame(&mut sock, b'K', &[0, 0, 0x04, 0xD2, 0, 0, 0, 1]);
            write_backend_frame(&mut sock, b'Z', b"I");

            // Handle 1 simple query
            let (qtag, _) = read_frontend_frame(&mut sock);
            assert_eq!(qtag, b'Q');
            let mut row = Vec::new();
            row.extend_from_slice(&1_i16.to_be_bytes());
            row.extend_from_slice(&2_i32.to_be_bytes());
            row.extend_from_slice(b"ok");
            write_backend_frame(&mut sock, b'D', &row);
            write_backend_frame(&mut sock, b'C', b"SELECT 1\0");
            write_backend_frame(&mut sock, b'Z', b"I");

            // Handle 1 extended query (P, B, D, E, S)
            for expected_tag in *b"PBDES" {
                let (t, _) = read_frontend_frame(&mut sock);
                assert_eq!(t, expected_tag);
            }
            write_backend_frame(&mut sock, b'1', &[]);
            write_backend_frame(&mut sock, b'2', &[]);
            write_backend_frame(&mut sock, b'E', b"SERROR\0CMU001\0Mguard mismatch\0\0");
            write_backend_frame(&mut sock, b'Z', b"E");
        });

        let tls = LoopbackTlsConnector {
            end_point: Some(ep_bytes),
        };
        let mut conn = PgStreamConnection::connect_tls(
            &addr,
            "pg.munio.example",
            &tls,
            "munio_app",
            "munio",
            "munio-test",
            PgTcpAuth::ScramSha256 {
                password: ScramSecret::new(&password)?,
                require_channel_binding: true,
            },
        )?;
        assert_eq!(conn.backend_pid(), 1234);
        assert_eq!(
            conn.negotiated_sasl_mechanism(),
            Some(SASL_SCRAM_SHA_256_PLUS)
        );
        assert_eq!(
            conn.server_version(),
            Some(PgServerVersion {
                major: 17,
                minor: 12,
                is_prerelease: false,
            })
        );
        let res = conn.query_simple("SELECT 'ok'")?;
        assert_eq!(res.command_tag, "SELECT 1");
        assert_eq!(res.rows[0].get_str(0)?, "ok");

        let err = conn.query_params("SELECT $1", &[Some("x")]);
        assert_eq!(
            err,
            Err(PgStoreError::ServerError {
                sqlstate: "MU001".to_owned(),
                message: "guard mismatch".to_owned(),
            })
        );
        drop(conn);
        let _ = server.join();
        Ok(())
    }

    #[test]
    fn tls_refusal_prerelease_auth_bypass_and_decode_poisoning_fail_closed()
    -> Result<(), PgStoreError> {
        let tls = LoopbackTlsConnector { end_point: None };

        // 1. Server refuses SSLRequest ('N') -> TlsRequired before any startup frame is sent.
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let addr = listener
                .local_addr()
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?
                .to_string();
            let srv = thread::spawn(move || {
                if let Ok((mut sock, _)) = listener.accept() {
                    accept_ssl_request(&mut sock, b'N');
                }
            });
            let res = PgStreamConnection::connect_tls(
                &addr,
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
            );
            assert!(matches!(res, Err(PgStoreError::TlsRequired(_))));
            let _ = srv.join();
        }

        // 2. Empty server_name and invalid socket address rejected.
        assert!(matches!(
            PgStreamConnection::connect_tls(
                "127.0.0.1:1",
                "",
                &tls,
                "u",
                "d",
                "a",
                PgTcpAuth::VerifiedClientCertMtls
            ),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            PgStreamConnection::connect_tls(
                "not-a-valid-socket-addr",
                "pg.munio.example",
                &tls,
                "u",
                "d",
                "a",
                PgTcpAuth::scram_sha256(ScramSecret::new(&runtime_test_ascii(8))?)
            ),
            Err(PgStoreError::TransportIo(_))
        ));

        // 3. Server sends AuthenticationOk when SCRAM-SHA-256 was required -> AuthenticationFailed.
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let addr = listener
                .local_addr()
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?
                .to_string();
            let srv = thread::spawn(move || {
                if let Ok((mut sock, _)) = listener.accept() {
                    accept_ssl_request(&mut sock, b'S');
                    read_startup(&mut sock);
                    write_backend_frame(&mut sock, b'R', &0_i32.to_be_bytes());
                }
            });
            let res = PgStreamConnection::connect_tls(
                &addr,
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::ScramSha256 {
                    password: ScramSecret::new(&runtime_test_ascii(8))?,
                    require_channel_binding: false,
                },
            );
            assert!(matches!(res, Err(PgStoreError::AuthenticationFailed(_))));
            let _ = srv.join();
        }

        // 4. Server sends MD5 auth (code 5) -> AuthenticationFailed.
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let addr = listener
                .local_addr()
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?
                .to_string();
            let srv = thread::spawn(move || {
                if let Ok((mut sock, _)) = listener.accept() {
                    accept_ssl_request(&mut sock, b'S');
                    read_startup(&mut sock);
                    write_backend_frame(&mut sock, b'R', &[0, 0, 0, 5, 1, 2, 3, 4]);
                }
            });
            let res = PgStreamConnection::connect_tls(
                &addr,
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
            );
            assert!(matches!(res, Err(PgStoreError::AuthenticationFailed(_))));
            let _ = srv.join();
        }

        // 5. Prerelease 19beta1 rejected even with mTLS.
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let addr = listener
                .local_addr()
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?
                .to_string();
            let srv = thread::spawn(move || {
                if let Ok((mut sock, _)) = listener.accept() {
                    accept_ssl_request(&mut sock, b'S');
                    read_startup(&mut sock);
                    write_backend_frame(&mut sock, b'R', &0_i32.to_be_bytes());
                    write_backend_frame(&mut sock, b'S', b"server_version\x0019beta1\0");
                    write_backend_frame(&mut sock, b'Z', b"I");
                }
            });
            let res = PgStreamConnection::connect_tls(
                &addr,
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
            );
            assert!(matches!(
                res,
                Err(PgStoreError::UnsupportedServerVersion {
                    major: 19,
                    minor: 0,
                    is_prerelease: true,
                    ..
                })
            ));
            let _ = srv.join();
        }

        // 6. Malformed DataRow / ReadyForQuery poisons connection permanently.
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let addr = listener
                .local_addr()
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?
                .to_string();
            let srv = thread::spawn(move || {
                if let Ok((mut sock, _)) = listener.accept() {
                    accept_ssl_request(&mut sock, b'S');
                    read_startup(&mut sock);
                    write_backend_frame(&mut sock, b'R', &0_i32.to_be_bytes());
                    write_backend_frame(&mut sock, b'S', b"server_version\x0017.12\0");
                    write_backend_frame(&mut sock, b'Z', b"I");
                    let _ = read_frontend_frame(&mut sock);
                    // Malformed DataRow (truncated column count)
                    write_backend_frame(&mut sock, b'D', &[0x00]);
                }
            });
            let mut conn = PgStreamConnection::connect_tls(
                &addr,
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
            )?;
            assert!(matches!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::WireProtocol(_))
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
            assert_eq!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::ConnectionPoisoned)
            );
            assert_eq!(
                conn.query_params("SELECT $1", &[Some("1")]),
                Err(PgStoreError::ConnectionPoisoned)
            );
            drop(conn);
            let _ = srv.join();
        }

        // 7. Malformed ReadyForQuery poisons connection permanently.
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let addr = listener
                .local_addr()
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?
                .to_string();
            let srv = thread::spawn(move || {
                if let Ok((mut sock, _)) = listener.accept() {
                    accept_ssl_request(&mut sock, b'S');
                    read_startup(&mut sock);
                    write_backend_frame(&mut sock, b'R', &0_i32.to_be_bytes());
                    write_backend_frame(&mut sock, b'S', b"server_version\x0017.12\0");
                    write_backend_frame(&mut sock, b'Z', b"I");
                    let _ = read_frontend_frame(&mut sock);
                    write_backend_frame(&mut sock, b'Z', b"BAD");
                }
            });
            let mut conn = PgStreamConnection::connect_tls(
                &addr,
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
            )?;
            assert!(matches!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::WireProtocol(_))
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
            drop(conn);
            let _ = srv.join();
        }
        Ok(())
    }

    struct MemStream {
        rx: std::io::Cursor<Vec<u8>>,
        tx: Vec<u8>,
        fail_write: bool,
    }

    impl MemStream {
        fn new(rx: Vec<u8>) -> Self {
            Self {
                rx: std::io::Cursor::new(rx),
                tx: Vec::new(),
                fail_write: false,
            }
        }
    }

    impl Read for MemStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.rx.read(buf)
        }
    }

    impl Write for MemStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.fail_write {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "simulated write error",
                ));
            }
            self.tx.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn push_backend_frame(buf: &mut Vec<u8>, tag: u8, body: &[u8]) {
        buf.push(tag);
        let len = (body.len() + 4) as u32;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(body);
    }

    fn open_mem_conn(
        rx: Vec<u8>,
        end_point: Option<Vec<u8>>,
        auth: PgTcpAuth,
    ) -> Result<PgStreamConnection<MemStream>, PgStoreError> {
        let session = VerifiedTlsSession::new(MemStream::new(rx), end_point);
        PgStreamConnection::from_verified_tls_stream(session, "munio_app", "munio", "test", auth)
    }

    #[test]
    fn startup_scram_edge_cases_and_query_response_caps_fail_closed() -> Result<(), PgStoreError> {
        // 1. Missing server_version during startup -> WireProtocol.
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut rx, b'N', b"SNOTICE\0Mhi\0\0");
            push_backend_frame(&mut rx, b'Z', b"I");
            assert!(matches!(
                open_mem_conn(rx, None, PgTcpAuth::VerifiedClientCertMtls),
                Err(PgStoreError::WireProtocol(_))
            ));
        }

        // 2. server_version_num alone fails closed (cannot bypass prerelease detection);
        //    conflicting server_version vs server_version_num also fails closed.
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut rx, b'S', b"server_version_num\x00170012\0");
            push_backend_frame(&mut rx, b'Z', b"I");
            assert!(matches!(
                open_mem_conn(rx, None, PgTcpAuth::VerifiedClientCertMtls),
                Err(PgStoreError::WireProtocol(_))
            ));
        }

        // 2b. PgStreamConnection::mark_poisoned transitions health and blocks subsequent queries,
        //     and Drop emits a PostgreSQL Terminate ('X') frame to the underlying stream.
        {
            struct SharedTxStream {
                rx: std::io::Cursor<Vec<u8>>,
                tx: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
            }
            impl Read for SharedTxStream {
                fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                    self.rx.read(buf)
                }
            }
            impl Write for SharedTxStream {
                fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                    if let Ok(mut guard) = self.tx.lock() {
                        guard.extend_from_slice(buf);
                    }
                    Ok(buf.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }

            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut rx, b'S', b"server_version\x0017.12\0");
            push_backend_frame(&mut rx, b'Z', b"I");
            let shared_tx = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let session = VerifiedTlsSession::new(
                SharedTxStream {
                    rx: std::io::Cursor::new(rx),
                    tx: std::sync::Arc::clone(&shared_tx),
                },
                None,
            );
            let mut conn = PgStreamConnection::from_verified_tls_stream(
                session,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
            )?;
            assert_eq!(conn.health(), ConnectionHealth::Healthy);
            conn.mark_poisoned();
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
            assert_eq!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::ConnectionPoisoned)
            );
            drop(conn);
            let tx_bytes = shared_tx
                .lock()
                .map_err(|_| PgStoreError::TransportIo("tx lock poisoned".to_owned()))?
                .clone();
            assert!(
                tx_bytes.ends_with(&encode_terminate()),
                "Drop must emit Terminate frame on wire"
            );
        }
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut rx, b'S', b"server_version\x0017.12\0");
            push_backend_frame(&mut rx, b'S', b"server_version_num\x00160016\0");
            push_backend_frame(&mut rx, b'Z', b"I");
            assert!(matches!(
                open_mem_conn(rx, None, PgTcpAuth::VerifiedClientCertMtls),
                Err(PgStoreError::WireProtocol(_))
            ));
        }

        // 3. Startup framing / auth protocol error matrix.
        let malformed_startup_cases: Vec<Vec<u8>> = vec![
            // Write/read header errors & invalid header length
            vec![b'Z', 0, 0, 0, 3],
            // Truncated frame body
            vec![b'Z', 0, 0, 0, 10, b'I'],
            // Truncated 'R' frame
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'R', &[0, 0]);
                rx
            },
            // Trailing bytes in AuthenticationOk
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'R', &[0, 0, 0, 0, 0x99]);
                rx
            },
            // Malformed ParameterStatus: missing NUL, invalid UTF-8 name, invalid value, bad version, bad version_num
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'S', b"no_nul_here");
                rx
            },
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'S', &[0xFF, 0, b'v', 0]);
                rx
            },
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'S', b"k\0no_nul");
                rx
            },
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'S', b"server_version\0bogus\0");
                rx
            },
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'S', b"server_version_num\0bogus\0");
                rx
            },
            // Malformed BackendKeyData (len != 8)
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'K', &[1, 2, 3]);
                rx
            },
            // Malformed ReadyForQuery in startup
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'Z', b"XX");
                rx
            },
            // ReadyForQuery without AuthenticationOk
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'Z', b"I");
                rx
            },
            // ErrorResponse during startup (valid and malformed)
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'E', b"SFATAL\0C28P01\0Mdenied\0\0");
                rx
            },
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'E', b"S");
                rx
            },
            // Unexpected startup tag
            {
                let mut rx = Vec::new();
                push_backend_frame(&mut rx, b'?', &[]);
                rx
            },
            // SASL requested on non-SCRAM mTLS connection
            {
                let mut rx = Vec::new();
                let mut b = 10_i32.to_be_bytes().to_vec();
                b.extend_from_slice(b"SCRAM-SHA-256\0\0");
                push_backend_frame(&mut rx, b'R', &b);
                rx
            },
        ];
        for rx in malformed_startup_cases {
            assert!(open_mem_conn(rx, None, PgTcpAuth::VerifiedClientCertMtls).is_err());
        }

        // Write failure on startup poisons and returns TransportIo.
        {
            let mut s = MemStream::new(Vec::new());
            s.fail_write = true;
            let session = VerifiedTlsSession::new(s, None);
            assert!(matches!(
                PgStreamConnection::from_verified_tls_stream(
                    session,
                    "munio_app",
                    "munio",
                    "test",
                    PgTcpAuth::VerifiedClientCertMtls
                ),
                Err(PgStoreError::TransportIo(_))
            ));
        }

        // 4. SCRAM-SHA-256 negotiation & state machine negative branches.
        let scram_auth = |require_cb: bool| -> Result<PgTcpAuth, PgStoreError> {
            Ok(PgTcpAuth::ScramSha256 {
                password: ScramSecret::new(&runtime_test_ascii(8))?,
                require_channel_binding: require_cb,
            })
        };
        let mut auth10_plain = 10_i32.to_be_bytes().to_vec();
        auth10_plain.extend_from_slice(b"SCRAM-SHA-256\0\0");
        let mut auth10_other = 10_i32.to_be_bytes().to_vec();
        auth10_other.extend_from_slice(b"EXTERNAL\0\0");
        let mut auth10_bad = 10_i32.to_be_bytes().to_vec();
        auth10_bad.extend_from_slice(b"SCRAM-SHA-256");

        // Duplicate 10
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            assert!(matches!(
                open_mem_conn(rx, None, scram_auth(false)?),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        // Malformed 10 mechanism list
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_bad);
            assert!(matches!(
                open_mem_conn(rx, None, scram_auth(false)?),
                Err(PgStoreError::WireProtocol(_))
            ));
        }
        // TLS end-point present, server omits PLUS: require_cb=true -> fail;
        // require_cb=false -> falls back to plain SCRAM-SHA-256 with RFC 5802 `y,,` header.
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            assert!(matches!(
                open_mem_conn(
                    rx,
                    Some(vec![1u8; 32]),
                    PgTcpAuth::scram_sha256(ScramSecret::new(&runtime_test_ascii(8))?)
                ),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        {
            struct CaptureTxStream {
                rx: std::io::Cursor<Vec<u8>>,
                tx: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
            }
            impl Read for CaptureTxStream {
                fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                    self.rx.read(buf)
                }
            }
            impl Write for CaptureTxStream {
                fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                    if let Ok(mut guard) = self.tx.lock() {
                        guard.extend_from_slice(buf);
                    }
                    Ok(buf.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }

            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            let mut auth11_bad = 11_i32.to_be_bytes().to_vec();
            auth11_bad.extend_from_slice(b"not-valid-scram");
            push_backend_frame(&mut rx, b'R', &auth11_bad);
            let tx = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let session = VerifiedTlsSession::new(
                CaptureTxStream {
                    rx: std::io::Cursor::new(rx),
                    tx: std::sync::Arc::clone(&tx),
                },
                Some(vec![1u8; 32]),
            );
            assert!(matches!(
                PgStreamConnection::from_verified_tls_stream(
                    session,
                    "munio_app",
                    "munio",
                    "test",
                    scram_auth(false)?
                ),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
            let sent = tx
                .lock()
                .map_err(|_| PgStoreError::TransportIo("tx lock poisoned".to_owned()))?
                .clone();
            assert!(
                sent.windows(5).any(|w| w == b"y,,n="),
                "TLS fallback without PLUS must advertise GS2 `y,,` per RFC 5802"
            );
        }
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_other);
            assert!(matches!(
                open_mem_conn(rx, Some(vec![1u8; 32]), scram_auth(false)?),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        // No TLS end-point: require_cb=true -> fail; unsupported mech -> fail
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            assert!(matches!(
                open_mem_conn(rx, None, scram_auth(true)?),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_other);
            assert!(matches!(
                open_mem_conn(rx, None, scram_auth(false)?),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        // Unexpected 11 / non-UTF-8 11 / unexpected 12 / non-UTF-8 12 / bad server_final 12
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &11_i32.to_be_bytes());
            assert!(matches!(
                open_mem_conn(rx, None, scram_auth(false)?),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            let mut auth11_utf8 = 11_i32.to_be_bytes().to_vec();
            auth11_utf8.extend_from_slice(&[0xFF, 0xFE]);
            push_backend_frame(&mut rx, b'R', &auth11_utf8);
            assert!(matches!(
                open_mem_conn(rx, None, scram_auth(false)?),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &12_i32.to_be_bytes());
            assert!(matches!(
                open_mem_conn(rx, None, scram_auth(false)?),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            let mut auth12_utf8 = 12_i32.to_be_bytes().to_vec();
            auth12_utf8.extend_from_slice(&[0xFF, 0xFE]);
            push_backend_frame(&mut rx, b'R', &auth12_utf8);
            assert!(matches!(
                open_mem_conn(rx, None, scram_auth(false)?),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            let mut auth12_bad = 12_i32.to_be_bytes().to_vec();
            auth12_bad.extend_from_slice(b"v=AAAA");
            push_backend_frame(&mut rx, b'R', &auth12_bad);
            assert!(matches!(
                open_mem_conn(rx, None, scram_auth(false)?),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        // Duplicate AuthenticationSASL frame while SCRAM client is already active must fail
        // immediately on the duplicate-frame guard (not fall through to secret-consumed).
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            assert!(matches!(
                open_mem_conn(rx, None, scram_auth(false)?),
                Err(PgStoreError::AuthenticationFailed(ref msg))
                    if msg.contains("unexpected duplicate AuthenticationSASL frame")
            ));
        }

        // 5. Query response malformed frames and row/byte safety caps.
        let make_ready_rx = |query_frames: &[u8]| -> Vec<u8> {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut rx, b'S', b"server_version\x0017.12\0");
            push_backend_frame(&mut rx, b'Z', b"I");
            rx.extend_from_slice(query_frames);
            rx
        };
        for bad_q in [
            {
                let mut q = Vec::new();
                push_backend_frame(&mut q, b'C', b"missing_nul");
                q
            },
            {
                let mut q = Vec::new();
                push_backend_frame(&mut q, b'E', b"S");
                q
            },
            {
                let mut q = Vec::new();
                push_backend_frame(&mut q, b'?', &[]);
                q
            },
        ] {
            let mut conn = open_mem_conn(
                make_ready_rx(&bad_q),
                None,
                PgTcpAuth::VerifiedClientCertMtls,
            )?;
            assert!(matches!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::WireProtocol(_))
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        }

        // Row cap (PG_MAX_RESPONSE_ROWS + 1 empty DataRow frames)
        {
            let mut q = Vec::new();
            for _ in 0..=PG_MAX_RESPONSE_ROWS {
                push_backend_frame(&mut q, b'D', &[0, 0]);
            }
            let mut conn =
                open_mem_conn(make_ready_rx(&q), None, PgTcpAuth::VerifiedClientCertMtls)?;
            assert!(matches!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::WireProtocol(_))
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        }

        // Byte cap: exact PG_MAX_RESPONSE_BYTES succeeds, exceeding fails closed.
        assert_eq!(PG_MAX_RESPONSE_BYTES, 16_777_216);
        {
            let mut q = Vec::new();
            let c_body = b"SELECT 0\0";
            let z_body = b"I";
            let remaining = PG_MAX_RESPONSE_BYTES - c_body.len() - z_body.len();
            let chunk_size = 4_000_000usize;
            let full_chunks = remaining / chunk_size;
            let tail_chunk = remaining % chunk_size;
            let chunk = vec![b'n'; chunk_size];
            for _ in 0..full_chunks {
                push_backend_frame(&mut q, b'N', &chunk);
            }
            if tail_chunk > 0 {
                push_backend_frame(&mut q, b'N', &vec![b'n'; tail_chunk]);
            }
            push_backend_frame(&mut q, b'C', c_body);
            push_backend_frame(&mut q, b'Z', z_body);
            let mut conn =
                open_mem_conn(make_ready_rx(&q), None, PgTcpAuth::VerifiedClientCertMtls)?;
            let res = conn.query_simple("SELECT 1")?;
            assert_eq!(res.command_tag, "SELECT 0");
            assert_eq!(conn.health(), ConnectionHealth::Healthy);
        }
        {
            let mut q = Vec::new();
            let chunk = vec![b'a'; PG_MAX_FRAME_BYTES - 16];
            for _ in 0..5 {
                push_backend_frame(&mut q, b'N', &chunk);
            }
            let mut conn =
                open_mem_conn(make_ready_rx(&q), None, PgTcpAuth::VerifiedClientCertMtls)?;
            assert!(matches!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::WireProtocol(_))
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        }

        // Exact boundary checks for wire parsers and startup version reconciliation.
        assert_eq!(
            PgServerVersion::parse_server_version_string("10.0")?,
            PgServerVersion {
                major: 10,
                minor: 0,
                is_prerelease: false,
            }
        );
        assert!(matches!(
            parse_sasl_mechanisms(b"SCRAM-SHA-256\0"),
            Err(PgStoreError::WireProtocol(ref msg)) if msg.contains("missing empty terminator")
        ));
        assert_eq!(
            decode_backend_frame_header([b'D', 0x00, 0x40, 0x00, 0x00])?,
            (b'D', PG_MAX_FRAME_BYTES - 4)
        );
        assert_eq!(parse_data_row_col_count(&[0, 1, 0, 0, 0, 0]), Ok(1));
        assert_eq!(
            parse_data_row_col_count(&[0, 2, 0, 0, 0, 0]),
            Err("truncated DataRow column count exceeds payload capacity")
        );
        assert_eq!(
            parse_data_row_cell(&[0, 0, 0x00, 0x01, 0x00, 0x00], 2),
            Err("truncated DataRow column value")
        );
        for (ver_str, ver_num) in [
            (
                &b"server_version\x0018.12\0"[..],
                &b"server_version_num\x00170012\0"[..],
            ),
            (
                &b"server_version\x0017.13\0"[..],
                &b"server_version_num\x00170012\0"[..],
            ),
        ] {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut rx, b'S', ver_str);
            push_backend_frame(&mut rx, b'S', ver_num);
            push_backend_frame(&mut rx, b'Z', b"I");
            assert!(matches!(
                open_mem_conn(rx, None, PgTcpAuth::VerifiedClientCertMtls),
                Err(PgStoreError::WireProtocol(_))
            ));
        }

        // 6. Unix domain socket peer + SCRAM auth tests.
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixListener;

            let base_dir = std::env::var_os("MUNIO_TEST_TMPDIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let sock_path = base_dir.join(format!(
                "munio-pg-wire-test-{}-{}.sock",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            let _ = std::fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path)
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let srv = thread::spawn(move || {
                // Connection 1: Peer auth
                if let Ok((mut s, _)) = listener.accept() {
                    let mut len_buf = [0u8; 4];
                    if s.read_exact(&mut len_buf).is_ok() {
                        let len = u32::from_be_bytes(len_buf) as usize;
                        let mut body = vec![0u8; len.saturating_sub(4)];
                        let _ = s.read_exact(&mut body);
                    }
                    let mut out = Vec::new();
                    push_backend_frame(&mut out, b'R', &0_i32.to_be_bytes());
                    push_backend_frame(&mut out, b'S', b"server_version\x0018.7\0");
                    push_backend_frame(&mut out, b'Z', b"I");
                    let _ = s.write_all(&out);
                }
                // Connection 2: ScramSha256 rejected on AuthenticationOk bypass
                if let Ok((mut s, _)) = listener.accept() {
                    let mut len_buf = [0u8; 4];
                    if s.read_exact(&mut len_buf).is_ok() {
                        let len = u32::from_be_bytes(len_buf) as usize;
                        let mut body = vec![0u8; len.saturating_sub(4)];
                        let _ = s.read_exact(&mut body);
                    }
                    let mut out = Vec::new();
                    push_backend_frame(&mut out, b'R', &0_i32.to_be_bytes());
                    let _ = s.write_all(&out);
                }
            });

            let conn = PgStreamConnection::connect_unix_socket(
                &sock_path,
                "munio_app",
                "munio",
                "test",
                PgUnixAuth::Peer,
            )?;
            assert_eq!(conn.negotiated_sasl_mechanism(), None);
            assert_eq!(
                conn.server_version().map(|v| (v.major, v.minor)),
                Some((18, 7))
            );
            drop(conn);

            let res2 = PgStreamConnection::connect_unix_socket(
                &sock_path,
                "munio_app",
                "munio",
                "test",
                PgUnixAuth::ScramSha256(ScramSecret::new(&runtime_test_ascii(8))?),
            );
            assert!(matches!(res2, Err(PgStoreError::AuthenticationFailed(_))));
            let _ = srv.join();
            let _ = std::fs::remove_file(&sock_path);

            let bad_sock = base_dir.join("munio-nonexistent-pg-socket.sock");
            assert!(matches!(
                PgStreamConnection::connect_unix_socket(
                    &bad_sock,
                    "munio_app",
                    "munio",
                    "test",
                    PgUnixAuth::Peer
                ),
                Err(PgStoreError::TransportIo(_))
            ));
        }

        // Additional wire protocol boundary error paths (version overflow, truncated DataRow cell,
        // invalid UTF-8 C-string, unterminated ErrorResponse, and TCP connect refusal).
        assert!(PgServerVersion::parse_server_version_string("99999999999999999999.1").is_err());
        assert!(PgServerVersion::parse_server_version_string("18.99999999999999999999").is_err());
        assert!(decode_error_fields(b"Mmissing_nul").is_err());
        assert!(decode_data_row(&[0, 2, 0, 0, 0, 5, b'a', b'b', b'c', b'd', b'e']).is_err());
        assert!(decode_cstr(&[0xFF, 0]).is_err());

        let dead_port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0")
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            probe
                .local_addr()
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?
                .port()
        };
        let refused = PgStreamConnection::connect_tls(
            &format!("127.0.0.1:{dead_port}"),
            "127.0.0.1",
            &LoopbackTlsConnector { end_point: None },
            "munio_app",
            "munio",
            "test",
            PgTcpAuth::ScramSha256 {
                password: ScramSecret::new(&runtime_test_ascii(8))?,
                require_channel_binding: false,
            },
        );
        assert!(matches!(refused, Err(PgStoreError::TransportIo(_))));

        // 7. Startup wall-clock timeout budget and frame-count safety cap.
        assert!(!is_startup_budget_exhausted(
            Duration::from_millis(9),
            Duration::from_millis(10)
        ));
        assert!(is_startup_budget_exhausted(
            Duration::from_millis(10),
            Duration::from_millis(10)
        ));
        assert!(is_startup_budget_exhausted(
            Duration::from_millis(11),
            Duration::from_millis(10)
        ));

        // 7a. Pre-read timeout budget rejects before attempting any read_frame().
        struct FailingReadStream;
        impl Read for FailingReadStream {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "unexpected read after zero startup timeout",
                ))
            }
        }
        impl Write for FailingReadStream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let pre_timeout_err = PgStreamConnection::handshake_with_limits(
            FailingReadStream,
            "munio_app",
            "munio",
            "test",
            StartupAuthMode::AllowAuthOk,
            Duration::ZERO,
            PG_MAX_STARTUP_FRAMES,
        );
        assert!(matches!(
            pre_timeout_err,
            Err(PgStoreError::TransportIo(ref msg)) if msg.contains("total timeout budget")
        ));

        // 7b. Post-read timeout budget rejects a single slow frame even when no second read occurs.
        struct SlowSingleFrameStream {
            data: std::io::Cursor<Vec<u8>>,
            delay: Duration,
            slept: bool,
        }
        impl Read for SlowSingleFrameStream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.slept {
                    self.slept = true;
                    thread::sleep(self.delay);
                }
                self.data.read(buf)
            }
        }
        impl Write for SlowSingleFrameStream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut single_ready = Vec::new();
        push_backend_frame(&mut single_ready, b'Z', b"I");
        let post_timeout_err = PgStreamConnection::handshake_with_limits(
            SlowSingleFrameStream {
                data: std::io::Cursor::new(single_ready),
                delay: Duration::from_millis(25),
                slept: false,
            },
            "munio_app",
            "munio",
            "test",
            StartupAuthMode::AllowAuthOk,
            Duration::from_millis(5),
            PG_MAX_STARTUP_FRAMES,
        );
        assert!(matches!(
            post_timeout_err,
            Err(PgStoreError::TransportIo(ref msg)) if msg.contains("total timeout budget")
        ));

        // 7c. Exact startup frame cap boundary: 3 frames allowed when max_startup_frames == 3,
        //     4 frames rejected with WireProtocol before reading frame 4.
        let mut three_frames = Vec::new();
        push_backend_frame(&mut three_frames, b'R', &0_i32.to_be_bytes());
        push_backend_frame(&mut three_frames, b'S', b"server_version\x0018.7\0");
        push_backend_frame(&mut three_frames, b'Z', b"I");
        let ok_exact = PgStreamConnection::handshake_with_limits(
            MemStream::new(three_frames),
            "munio_app",
            "munio",
            "test",
            StartupAuthMode::AllowAuthOk,
            PG_DEFAULT_STARTUP_TIMEOUT,
            3,
        )?;
        assert_eq!(ok_exact.negotiated_sasl_mechanism(), None);

        let mut four_frames = Vec::new();
        push_backend_frame(&mut four_frames, b'R', &0_i32.to_be_bytes());
        push_backend_frame(&mut four_frames, b'N', b"Mnotice\0\0");
        push_backend_frame(&mut four_frames, b'S', b"server_version\x0018.7\0");
        push_backend_frame(&mut four_frames, b'Z', b"I");
        let cap_err = PgStreamConnection::handshake_with_limits(
            MemStream::new(four_frames),
            "munio_app",
            "munio",
            "test",
            StartupAuthMode::AllowAuthOk,
            PG_DEFAULT_STARTUP_TIMEOUT,
            3,
        );
        assert!(matches!(
            cap_err,
            Err(PgStoreError::WireProtocol(ref msg)) if msg.contains("3-frame safety cap")
        ));

        Ok(())
    }
}

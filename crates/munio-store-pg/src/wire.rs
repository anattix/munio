//! Pure-Rust PostgreSQL v3.0 wire protocol codec, TLS/Unix-socket transport abstraction,
//! SCRAM-SHA-256 / SCRAM-SHA-256-PLUS startup authentication, server version floor gate, and
//! connection-pooling probe.
//!
//! Uses zero third-party network or SQL crates and `#![forbid(unsafe_code)]`. TCP connections
//! always negotiate PostgreSQL `SSLRequest` and delegate TLS 1.3 handshake, peer certificate /
//! hostname verification, and optional mTLS client-certificate authentication to a caller-supplied
//! [`PgTlsConnector`] whose trust obligations are documented on [`PgTlsConnector`] and
//! [`VerifiedTlsSession::from_connector_attestation`]. All query arguments in
//! [`PgConnection::query_params`] are transmitted through PostgreSQL's extended query protocol
//! (`Parse`/`Bind`/`Describe`/`Execute`/`Sync`) so runtime values are never interpolated into SQL
//! strings.

use std::cmp::Ordering;
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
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

/// Hard cumulative response byte budget (including 5-byte frame headers) for a single query
/// response (`16 MiB`).
pub const PG_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Hard cumulative decoded heap memory budget across all [`PgRow`] values accumulated in a single
/// query response (`16 MiB`), preventing wide-`NULL` amplification where 4-byte wire cells expand
/// into larger in-memory `Option<String>` slots.
pub const PG_MAX_DECODED_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Hard maximum number of backend wire frames accepted in a single query response (`25_000`).
pub const PG_MAX_RESPONSE_FRAMES: usize = 25_000;

/// Hard maximum number of rows accepted in a single query response (`10_000`).
pub const PG_MAX_RESPONSE_ROWS: usize = 10_000;

/// Default read/write socket timeout for PostgreSQL stream connections.
pub const PG_DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Default total wall-clock timeout budget for PostgreSQL startup and authentication handshake.
pub const PG_DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Default total wall-clock timeout budget for a single PostgreSQL query round-trip.
pub const PG_DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard maximum number of backend wire frames accepted during startup before `ReadyForQuery`.
pub const PG_MAX_STARTUP_FRAMES: usize = 64;

/// Hard maximum number of concurrent OS threads owned by the bounded startup DNS resolver pool.
pub const PG_DNS_MAX_WORKERS: usize = 4;

/// Hard maximum number of pending startup DNS resolution requests queued while all resolver
/// workers are busy; additional requests fail closed immediately without spawning extra threads.
pub const PG_DNS_MAX_QUEUED: usize = 16;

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
///
/// Ordering places prerelease builds strictly below the corresponding GA release
/// (for example `19.0-prerelease < 19.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PgServerVersion {
    /// Major release line (for example `15`, `16`, `17`, `18`, `19`).
    pub major: u32,
    /// Minor patch release within `major`.
    pub minor: u32,
    /// Whether the server advertised a prerelease tag (`devel`, `alpha`, `beta`, `rc`).
    pub is_prerelease: bool,
}

impl Ord for PgServerVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, !self.is_prerelease).cmp(&(
            other.major,
            other.minor,
            !other.is_prerelease,
        ))
    }
}

impl PartialOrd for PgServerVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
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

/// PostgreSQL backend transaction status reported in `ReadyForQuery` (`'Z'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgTransactionStatus {
    /// Idle (`'I'`): not inside a transaction block.
    Idle,
    /// InTransaction (`'T'`): inside an active transaction block.
    InTransaction,
    /// FailedTransaction (`'E'`): inside a failed transaction block (only `ROLLBACK` is valid).
    FailedTransaction,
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
    /// Error messages omit the raw column contents so data values are never leaked into logs.
    pub fn get_u64(&self, index: usize) -> Result<u64, PgStoreError> {
        let raw = self.get_str(index)?;
        raw.parse::<u64>()
            .map_err(|_| PgStoreError::WireProtocol(format!("invalid u64 in column {index}")))
    }

    /// Parse non-null column `index` as an `i64`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::WireProtocol`] if `index` is missing, `NULL`, or not a valid `i64`.
    /// Error messages omit the raw column contents so data values are never leaked into logs.
    pub fn get_i64(&self, index: usize) -> Result<i64, PgStoreError> {
        let raw = self.get_str(index)?;
        raw.parse::<i64>()
            .map_err(|_| PgStoreError::WireProtocol(format!("invalid i64 in column {index}")))
    }

    /// Parse non-null column `index` as a PostgreSQL text boolean (`t`/`true` or `f`/`false`).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::WireProtocol`] if `index` is missing, `NULL`, or not a valid
    /// PostgreSQL boolean text literal. Error messages omit the raw column contents so data values
    /// are never leaked into logs.
    pub fn get_bool(&self, index: usize) -> Result<bool, PgStoreError> {
        match self.get_str(index)? {
            "t" | "true" | "TRUE" => Ok(true),
            "f" | "false" | "FALSE" => Ok(false),
            _ => Err(PgStoreError::WireProtocol(format!(
                "invalid boolean literal in column {index}"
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
        if !after_code.is_empty() {
            return Err("trailing bytes after ErrorResponse terminator");
        }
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

/// Decode a PostgreSQL `DataRow` (`'D'`) payload while enforcing the expected column count from
/// the preceding `RowDescription` (`'T'`) and an upper bound on decoded heap bytes before
/// allocating row slots or column strings.
fn decode_data_row_with_budget(
    payload: &[u8],
    expected_columns: usize,
    remaining_decoded_bytes: usize,
) -> Result<(PgRow, usize), PgStoreError> {
    let col_count = parse_data_row_col_count(payload)
        .map_err(|msg| PgStoreError::WireProtocol(msg.to_owned()))?;
    if col_count != expected_columns {
        return Err(PgStoreError::WireProtocol(format!(
            "DataRow column count {col_count} does not match RowDescription field count {expected_columns}"
        )));
    }
    let slots_bytes = col_count
        .checked_mul(core::mem::size_of::<Option<String>>())
        .ok_or_else(|| PgStoreError::WireProtocol("DataRow decoded size overflow".to_owned()))?;
    let mut decoded_bytes = core::mem::size_of::<PgRow>()
        .checked_add(slots_bytes)
        .ok_or_else(|| PgStoreError::WireProtocol("DataRow decoded size overflow".to_owned()))?;
    if decoded_bytes > remaining_decoded_bytes {
        return Err(PgStoreError::WireProtocol(format!(
            "PostgreSQL query response exceeded {PG_MAX_DECODED_RESPONSE_BYTES}-byte decoded memory cap"
        )));
    }
    let mut columns = Vec::with_capacity(col_count);
    let mut pos = 2usize;
    for _ in 0..col_count {
        let (cell, next_pos) = parse_data_row_cell(payload, pos)
            .map_err(|msg| PgStoreError::WireProtocol(msg.to_owned()))?;
        match cell {
            None => columns.push(None),
            Some(raw) => {
                decoded_bytes = decoded_bytes.checked_add(raw.len()).ok_or_else(|| {
                    PgStoreError::WireProtocol("DataRow decoded size overflow".to_owned())
                })?;
                if decoded_bytes > remaining_decoded_bytes {
                    return Err(PgStoreError::WireProtocol(format!(
                        "PostgreSQL query response exceeded {PG_MAX_DECODED_RESPONSE_BYTES}-byte decoded memory cap"
                    )));
                }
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
    Ok((PgRow::new(columns), decoded_bytes))
}

fn decode_exact_cstr(payload: &[u8]) -> Result<String, PgStoreError> {
    let Some(nul_pos) = payload.iter().position(|&b| b == 0) else {
        return Err(PgStoreError::WireProtocol(
            "unterminated C-string in wire payload".to_owned(),
        ));
    };
    if nul_pos + 1 != payload.len() {
        return Err(PgStoreError::WireProtocol(
            "trailing bytes after NUL-terminated C-string in wire payload".to_owned(),
        ));
    }
    core::str::from_utf8(&payload[..nul_pos])
        .map(str::to_owned)
        .map_err(|err| PgStoreError::WireProtocol(format!("invalid UTF-8 in C-string: {err}")))
}

fn decode_parameter_status(payload: &[u8]) -> Result<(String, String), PgStoreError> {
    let Some(nul1) = payload.iter().position(|&b| b == 0) else {
        return Err(PgStoreError::WireProtocol(
            "malformed ParameterStatus frame".to_owned(),
        ));
    };
    let name = core::str::from_utf8(&payload[..nul1]).map_err(|err| {
        PgStoreError::WireProtocol(format!("invalid UTF-8 in ParameterStatus name: {err}"))
    })?;
    let val = decode_exact_cstr(&payload[nul1 + 1..])?;
    Ok((name.to_owned(), val))
}

fn validate_empty_frame(tag: u8, payload: &[u8]) -> Result<(), PgStoreError> {
    if payload.is_empty() {
        return Ok(());
    }
    Err(PgStoreError::WireProtocol(format!(
        "unexpected non-empty payload (len={}) for control frame tag 0x{tag:02x}",
        payload.len()
    )))
}

fn validate_row_description(payload: &[u8]) -> Result<usize, PgStoreError> {
    if payload.len() < 2 {
        return Err(PgStoreError::WireProtocol(
            "truncated RowDescription field count".to_owned(),
        ));
    }
    let field_count_i16 = i16::from_be_bytes([payload[0], payload[1]]);
    let Ok(field_count) = usize::try_from(field_count_i16) else {
        return Err(PgStoreError::WireProtocol(
            "negative RowDescription field count".to_owned(),
        ));
    };
    let mut rest = &payload[2..];
    for _ in 0..field_count {
        let Some(nul_pos) = rest.iter().position(|&b| b == 0) else {
            return Err(PgStoreError::WireProtocol(
                "unterminated column name in RowDescription".to_owned(),
            ));
        };
        if core::str::from_utf8(&rest[..nul_pos]).is_err() {
            return Err(PgStoreError::WireProtocol(
                "invalid UTF-8 column name in RowDescription".to_owned(),
            ));
        }
        // 1 NUL terminator + 18-byte fixed column metadata descriptor (table OID, attr num,
        // type OID, type len, type mod, format code).
        let after_field = nul_pos.checked_add(19);
        let Some(next) = after_field.and_then(|offset| rest.get(offset..)) else {
            return Err(PgStoreError::WireProtocol(
                "truncated column descriptor in RowDescription".to_owned(),
            ));
        };
        rest = next;
    }
    if !rest.is_empty() {
        return Err(PgStoreError::WireProtocol(format!(
            "trailing bytes in RowDescription payload ({} unread)",
            rest.len()
        )));
    }
    Ok(field_count)
}

fn validate_ready_for_query(body: &[u8]) -> Result<PgTransactionStatus, PgStoreError> {
    if body.len() == 1 {
        match body[0] {
            b'I' => return Ok(PgTransactionStatus::Idle),
            b'T' => return Ok(PgTransactionStatus::InTransaction),
            b'E' => return Ok(PgTransactionStatus::FailedTransaction),
            _ => {}
        }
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

    /// Return the last PostgreSQL transaction status reported by `ReadyForQuery` (`'Z'`).
    fn transaction_status(&self) -> PgTransactionStatus;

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
/// Requires `conn` to be healthy and [`PgTransactionStatus::Idle`] on entry and exit. On any
/// transport, protocol, decoding, transaction-state, or statement-pooling failure, permanently
/// poisons `conn` before returning the error.
///
/// # Errors
///
/// Returns [`PgStoreError::StatementPoolingRefused`] if statement pooling is detected, or a
/// transport/wire/server error if the probe cannot complete cleanly.
pub fn probe_connection_pooling<C: PgConnection + ?Sized>(
    conn: &mut C,
) -> Result<PgBouncerMode, PgStoreError> {
    if conn.health() == ConnectionHealth::Poisoned {
        return Err(PgStoreError::ConnectionPoisoned);
    }
    if conn.transaction_status() != PgTransactionStatus::Idle {
        conn.mark_poisoned();
        return Err(PgStoreError::WireProtocol(
            "connection must be idle before pooling probe".to_owned(),
        ));
    }
    const PROBE_SQL: &str = "SELECT pg_catalog.pg_backend_pid()::bigint, l.virtualtransaction::text FROM pg_catalog.pg_locks l WHERE l.pid = pg_catalog.pg_backend_pid() AND l.locktype = 'virtualxid' LIMIT 1";
    if let Err(err) = conn.query_simple("BEGIN") {
        conn.mark_poisoned();
        return Err(err);
    }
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
    if conn.transaction_status() != PgTransactionStatus::Idle {
        conn.mark_poisoned();
        return Err(PgStoreError::WireProtocol(
            "connection remained non-idle after pooling probe rollback".to_owned(),
        ));
    }

    let Some(row1) = first_res.rows.first() else {
        conn.mark_poisoned();
        return Err(PgStoreError::StatementPoolingRefused);
    };
    let Some(row2) = second_res.rows.first() else {
        conn.mark_poisoned();
        return Err(PgStoreError::StatementPoolingRefused);
    };
    let pid1 = match row1.get_u64(0) {
        Ok(v) => v,
        Err(err) => {
            conn.mark_poisoned();
            return Err(err);
        }
    };
    let vxid1 = match row1.get_str(1) {
        Ok(v) => v,
        Err(err) => {
            conn.mark_poisoned();
            return Err(err);
        }
    };
    let pid2 = match row2.get_u64(0) {
        Ok(v) => v,
        Err(err) => {
            conn.mark_poisoned();
            return Err(err);
        }
    };
    let vxid2 = match row2.get_str(1) {
        Ok(v) => v,
        Err(err) => {
            conn.mark_poisoned();
            return Err(err);
        }
    };

    if vxid1.is_empty() || pid1 != pid2 || vxid1 != vxid2 {
        conn.mark_poisoned();
        return Err(PgStoreError::StatementPoolingRefused);
    }
    Ok(PgBouncerMode::TransactionOrSession)
}

/// Blocking stream contract capable of enforcing per-operation read and write deadlines so stalled
/// PostgreSQL startup handshakes and queries are interrupted promptly within their total budget.
pub trait PgTimeoutStream: Read + Write {
    /// Configure the blocking read timeout for subsequent [`Read::read`] operations.
    ///
    /// # Errors
    ///
    /// Returns an [`std::io::Error`] if the underlying transport rejects the timeout.
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()>;

    /// Configure the blocking write timeout for subsequent [`Write::write`] operations.
    ///
    /// # Errors
    ///
    /// Returns an [`std::io::Error`] if the underlying transport rejects the timeout.
    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()>;
}

impl PgTimeoutStream for TcpStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }
}

/// Normalize a Unix `SO_RCVTIMEO` / `SO_SNDTIMEO` error when the remote peer has already closed
/// its end.
///
/// BSD/Darwin kernels return `EINVAL` from `setsockopt(SO_RCVTIMEO | SO_SNDTIMEO)` on `AF_UNIX`
/// sockets once the peer has closed its end, even while unread response frames (such as a server
/// `ErrorResponse`, `AuthenticationOk`, or `ReadyForQuery`) remain buffered or while `flush()` is
/// completing after writing the request. Because the peer is already disconnected, subsequent
/// `read()`/`write()`/`flush()` calls cannot block, so normalizing that specific `InvalidInput`
/// error to `Ok(())` is sound on every Unix target while preserving rejection of zero timeouts and
/// unrelated I/O errors.
#[cfg(unix)]
fn normalize_unix_timeout_result(
    result: std::io::Result<()>,
    timeout: Option<Duration>,
    peer_disconnected: bool,
) -> std::io::Result<()> {
    let Err(err) = result else {
        return Ok(());
    };
    let non_zero = match timeout {
        Some(d) => !d.is_zero(),
        None => true,
    };
    if non_zero && err.kind() == ErrorKind::InvalidInput && peer_disconnected {
        return Ok(());
    }
    Err(err)
}

#[cfg(unix)]
impl PgTimeoutStream for UnixStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        normalize_unix_timeout_result(
            UnixStream::set_read_timeout(self, timeout),
            timeout,
            self.peer_addr().is_err(),
        )
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        normalize_unix_timeout_result(
            UnixStream::set_write_timeout(self, timeout),
            timeout,
            self.peer_addr().is_err(),
        )
    }
}

/// Attested TLS session returned by a [`PgTlsConnector`] after upgrading a TCP connection that
/// accepted PostgreSQL `SSLRequest`.
///
/// # Trust Boundary
///
/// Because this crate uses zero third-party TLS libraries, Rust's type system alone cannot inspect
/// an external [`PgTlsConnector`] implementation. Every caller supplying a [`PgTlsConnector`] MUST
/// uphold the security obligations documented on [`Self::from_connector_attestation`] and
/// [`PgTlsConnector::upgrade_tls`]; channel binding does not substitute for TLS verification in
/// certificate-only (`VerifiedClientCertMtls`) mode.
#[derive(Debug)]
pub struct VerifiedTlsSession<S> {
    stream: S,
    server_name: String,
    client_cert_authenticated: bool,
    tls_server_end_point: Option<Vec<u8>>,
}

impl<S> VerifiedTlsSession<S> {
    /// Construct an attested TLS session returned by a [`PgTlsConnector`].
    ///
    /// # Connector Security Obligations
    ///
    /// Callers MUST only construct this value after:
    /// 1. Completing an authenticated TLS handshake (TLS 1.3 preferred; never wrapping plaintext
    ///    TCP).
    /// 2. Verifying the server's X.509 certificate chain against trusted roots and matching the
    ///    exact `server_name` (SAN DNS/IP).
    /// 3. Presenting a client certificate and completing mTLS client authentication whenever
    ///    `client_cert_authenticated` is set to `true`.
    /// 4. Computing `tls_server_end_point` strictly from the verified peer leaf certificate per
    ///    RFC 5929 §4.1 whenever `Some(...)` is supplied (`32..=64` non-zero digest bytes).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`] if `server_name` is empty or contains whitespace or
    /// NUL bytes, or if `tls_server_end_point` is `Some` with a length outside `32..=64` bytes or
    /// all-zero contents.
    pub fn from_connector_attestation(
        stream: S,
        server_name: impl Into<String>,
        client_cert_authenticated: bool,
        tls_server_end_point: Option<Vec<u8>>,
    ) -> Result<Self, PgStoreError> {
        let server_name = server_name.into();
        if server_name.is_empty()
            || server_name.as_bytes().contains(&0)
            || server_name.chars().any(char::is_whitespace)
        {
            return Err(PgStoreError::InvalidInput(
                "TLS session server_name must be non-empty without whitespace or NUL bytes"
                    .to_owned(),
            ));
        }
        if let Some(ref ep) = tls_server_end_point
            && (!(32..=64).contains(&ep.len()) || ep.iter().all(|&b| b == 0))
        {
            return Err(PgStoreError::InvalidInput(
                "tls_server_end_point must be 32..=64 non-zero digest bytes".to_owned(),
            ));
        }
        Ok(Self {
            stream,
            server_name,
            client_cert_authenticated,
            tls_server_end_point,
        })
    }

    /// Return the server identity (`SNI`/SAN hostname) attested by the TLS connector.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Return whether the TLS connector attested mutual TLS client-certificate authentication.
    #[must_use]
    pub const fn client_cert_authenticated(&self) -> bool {
        self.client_cert_authenticated
    }

    /// Consume the session and return
    /// `(stream, server_name, client_cert_authenticated, tls_server_end_point)`.
    #[must_use]
    pub fn into_parts(self) -> (S, String, bool, Option<Vec<u8>>) {
        (
            self.stream,
            self.server_name,
            self.client_cert_authenticated,
            self.tls_server_end_point,
        )
    }
}

/// TLS upgrade hook invoked immediately after PostgreSQL accepts `SSLRequest` (`'S'`).
///
/// # Trust Obligations
///
/// Implementations MUST perform a real TLS handshake over `stream` bounded by `deadline`,
/// validate the server certificate chain against trusted roots for `server_name`, enforce
/// read/write deadlines via [`PgTimeoutStream`], and set `client_cert_authenticated = true` on
/// [`VerifiedTlsSession`] ONLY when mTLS client-certificate authentication actually succeeded.
pub trait PgTlsConnector {
    /// Authenticated TLS stream type enforcing blocking read/write deadlines.
    type Stream: PgTimeoutStream;

    /// Upgrade a raw `TcpStream` to verified TLS for `server_name` without exceeding `deadline`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::TlsRequired`] or [`PgStoreError::TransportIo`] if TLS negotiation,
    /// deadline enforcement, or certificate verification fails.
    fn upgrade_tls(
        &self,
        stream: TcpStream,
        server_name: &str,
        deadline: Instant,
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
    /// Authenticate via verified mTLS client certificate (`AuthenticationOk` admitted only when the
    /// [`VerifiedTlsSession`] attests `client_cert_authenticated == true`).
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

/// Pure-Rust PostgreSQL v3.0 connection over an attested TLS stream or local Unix domain socket.
#[derive(Debug)]
pub struct PgStreamConnection<S: PgTimeoutStream> {
    stream: S,
    health: ConnectionHealth,
    transaction_status: PgTransactionStatus,
    backend_pid: u32,
    server_version: Option<PgServerVersion>,
    negotiated_sasl_mechanism: Option<&'static str>,
    query_timeout: Duration,
}

fn checked_deadline(timeout: Duration, field: &'static str) -> Result<Instant, PgStoreError> {
    if timeout.is_zero() {
        return Err(PgStoreError::InvalidInput(format!(
            "{field} must be non-zero"
        )));
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| PgStoreError::InvalidInput(format!("{field} overflows monotonic clock")))
}

fn validate_tls_server_name(server_name: &str) -> Result<(), PgStoreError> {
    if server_name.is_empty()
        || server_name.as_bytes().contains(&0)
        || server_name.chars().any(char::is_whitespace)
    {
        return Err(PgStoreError::InvalidInput(
            "TLS server_name must be non-empty without whitespace or NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

type DnsResolverFn = Box<dyn FnOnce(String) -> std::io::Result<Vec<SocketAddr>> + Send + 'static>;

struct DnsTask {
    addr: String,
    deadline: Instant,
    resolver: DnsResolverFn,
    reply_tx: mpsc::SyncSender<std::io::Result<Vec<SocketAddr>>>,
}

struct DnsPoolState {
    queue: VecDeque<DnsTask>,
    busy_workers: usize,
    closed: bool,
}

struct BusyWorkerGuard<'a> {
    shared: &'a (Mutex<DnsPoolState>, Condvar),
}

impl Drop for BusyWorkerGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.shared.0.lock() {
            guard.busy_workers = guard.busy_workers.saturating_sub(1);
            self.shared.1.notify_all();
        }
    }
}

struct BoundedDnsResolverPool {
    max_workers: usize,
    max_queued: usize,
    shared: Arc<(Mutex<DnsPoolState>, Condvar)>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl BoundedDnsResolverPool {
    fn new(max_workers: usize, max_queued: usize) -> Result<Self, PgStoreError> {
        if max_workers == 0 {
            return Err(PgStoreError::InvalidInput(
                "DNS resolver pool max_workers must be >= 1".to_owned(),
            ));
        }
        let shared = Arc::new((
            Mutex::new(DnsPoolState {
                queue: VecDeque::with_capacity(max_queued),
                busy_workers: 0,
                closed: false,
            }),
            Condvar::new(),
        ));
        let mut workers = Vec::with_capacity(max_workers);
        for idx in 0..max_workers {
            let shared_clone = Arc::clone(&shared);
            match std::thread::Builder::new()
                .name(format!("munio-pg-dns-{idx}"))
                .spawn(move || run_dns_worker(shared_clone))
            {
                Ok(handle) => workers.push(handle),
                Err(err) => {
                    if let Ok(mut guard) = shared.0.lock() {
                        guard.closed = true;
                        guard.queue.clear();
                        shared.1.notify_all();
                    }
                    for handle in workers {
                        let _ = handle.join();
                    }
                    return Err(PgStoreError::TransportIo(format!(
                        "spawn bounded DNS resolver worker failed: {err}"
                    )));
                }
            }
        }
        Ok(Self {
            max_workers,
            max_queued,
            shared,
            workers,
        })
    }

    fn dns_task_within_deadline(now: Instant, deadline: Instant) -> bool {
        now < deadline
    }

    fn classify_dns_disconnect(now: Instant, deadline: Instant, addr: &str) -> PgStoreError {
        if !Self::dns_task_within_deadline(now, deadline) {
            PgStoreError::TransportIo(
                "PostgreSQL startup DNS resolution exceeded total timeout budget".to_owned(),
            )
        } else {
            PgStoreError::TransportIo(format!("resolve `{addr}` worker terminated unexpectedly"))
        }
    }

    fn resolve<F>(
        &self,
        addr: &str,
        deadline: Instant,
        resolver: F,
    ) -> Result<Vec<SocketAddr>, PgStoreError>
    where
        F: FnOnce(String) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
    {
        let rem = remaining_budget(deadline, "startup DNS resolution")?;
        if let Ok(sock) = addr.parse::<SocketAddr>() {
            return Ok(vec![sock]);
        }
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut guard = self.shared.0.lock().map_err(|_| {
                PgStoreError::TransportIo("PostgreSQL DNS resolver pool lock poisoned".to_owned())
            })?;
            let now = Instant::now();
            guard
                .queue
                .retain(|t| Self::dns_task_within_deadline(now, t.deadline));
            if guard.closed {
                return Err(PgStoreError::TransportIo(
                    "PostgreSQL DNS resolver pool is closed".to_owned(),
                ));
            }
            let in_flight = guard.busy_workers.saturating_add(guard.queue.len());
            let max_in_flight = self.max_workers.saturating_add(self.max_queued);
            if in_flight >= max_in_flight {
                return Err(PgStoreError::TransportIo(format!(
                    "PostgreSQL startup DNS resolver pool saturated (busy={}, queued={})",
                    guard.busy_workers,
                    guard.queue.len()
                )));
            }
            guard.queue.push_back(DnsTask {
                addr: addr.to_owned(),
                deadline,
                resolver: Box::new(resolver),
                reply_tx: tx,
            });
            self.shared.1.notify_one();
        }
        match rx.recv_timeout(rem) {
            Ok(Ok(addrs)) => {
                if addrs.is_empty() {
                    return Err(PgStoreError::TransportIo(format!(
                        "resolve `{addr}` returned no socket addresses"
                    )));
                }
                Ok(addrs)
            }
            Ok(Err(err)) => Err(PgStoreError::TransportIo(format!(
                "resolve `{addr}` failed: {err}"
            ))),
            Err(RecvTimeoutError::Timeout) => Err(PgStoreError::TransportIo(
                "PostgreSQL startup DNS resolution exceeded total timeout budget".to_owned(),
            )),
            Err(RecvTimeoutError::Disconnected) => Err(Self::classify_dns_disconnect(
                Instant::now(),
                deadline,
                addr,
            )),
        }
    }
}

impl Drop for BoundedDnsResolverPool {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.shared.0.lock() {
            guard.closed = true;
            guard.queue.clear();
            self.shared.1.notify_all();
        }
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

fn run_dns_worker(shared: Arc<(Mutex<DnsPoolState>, Condvar)>) {
    loop {
        let maybe_task = {
            let Ok(mut guard) = shared.0.lock() else {
                return;
            };
            loop {
                if let Some(task) = guard.queue.pop_front() {
                    if Instant::now() >= task.deadline {
                        continue;
                    }
                    guard.busy_workers = guard.busy_workers.saturating_add(1);
                    break Some(task);
                }
                if guard.closed {
                    break None;
                }
                let Ok(next_guard) = shared.1.wait(guard) else {
                    return;
                };
                guard = next_guard;
            }
        };
        let Some(task) = maybe_task else {
            return;
        };
        let _busy = BusyWorkerGuard { shared: &shared };
        let outcome = (task.resolver)(task.addr);
        let _ = task.reply_tx.send(outcome);
    }
}

fn global_dns_resolver_pool() -> Result<&'static BoundedDnsResolverPool, PgStoreError> {
    static POOL: OnceLock<BoundedDnsResolverPool> = OnceLock::new();
    if let Some(pool) = POOL.get() {
        return Ok(pool);
    }
    let created = BoundedDnsResolverPool::new(PG_DNS_MAX_WORKERS, PG_DNS_MAX_QUEUED)?;
    let _ = POOL.set(created);
    POOL.get().ok_or_else(|| {
        PgStoreError::TransportIo("PostgreSQL DNS resolver pool unavailable".to_owned())
    })
}

fn resolve_addrs_with_deadline<F>(
    addr: &str,
    deadline: Instant,
    resolver: F,
) -> Result<Vec<SocketAddr>, PgStoreError>
where
    F: FnOnce(String) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
{
    global_dns_resolver_pool()?.resolve(addr, deadline, resolver)
}

fn remaining_budget(deadline: Instant, phase: &'static str) -> Result<Duration, PgStoreError> {
    let now = Instant::now();
    deadline
        .checked_duration_since(now)
        .filter(|rem| !rem.is_zero())
        .ok_or_else(|| {
            PgStoreError::TransportIo(format!("PostgreSQL {phase} exceeded total timeout budget"))
        })
}

fn write_all_stream_with_deadline<S: PgTimeoutStream>(
    stream: &mut S,
    mut bytes: &[u8],
    deadline: Instant,
    phase: &'static str,
) -> Result<(), PgStoreError> {
    while !bytes.is_empty() {
        let rem = remaining_budget(deadline, phase)?;
        stream
            .set_write_timeout(Some(rem))
            .map_err(|err| PgStoreError::TransportIo(format!("set_write_timeout failed: {err}")))?;
        match stream.write(bytes) {
            Ok(0) => {
                return Err(PgStoreError::TransportIo(
                    "write failed: write zero".to_owned(),
                ));
            }
            Ok(n) => {
                bytes = &bytes[n..];
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(PgStoreError::TransportIo(format!(
                    "PostgreSQL {phase} exceeded total timeout budget: {err}"
                )));
            }
            Err(err) => {
                return Err(PgStoreError::TransportIo(format!("write failed: {err}")));
            }
        }
    }
    loop {
        let rem = remaining_budget(deadline, phase)?;
        stream
            .set_write_timeout(Some(rem))
            .map_err(|err| PgStoreError::TransportIo(format!("set_write_timeout failed: {err}")))?;
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(PgStoreError::TransportIo(format!(
                    "PostgreSQL {phase} exceeded total timeout budget: {err}"
                )));
            }
            Err(err) => {
                return Err(PgStoreError::TransportIo(format!("flush failed: {err}")));
            }
        }
    }
}

fn read_exact_stream_with_deadline<S: PgTimeoutStream>(
    stream: &mut S,
    mut buf: &mut [u8],
    deadline: Instant,
    phase: &'static str,
    context: &'static str,
) -> Result<(), PgStoreError> {
    while !buf.is_empty() {
        let rem = remaining_budget(deadline, phase)?;
        stream
            .set_read_timeout(Some(rem))
            .map_err(|err| PgStoreError::TransportIo(format!("set_read_timeout failed: {err}")))?;
        match stream.read(buf) {
            Ok(0) => {
                return Err(PgStoreError::TransportIo(format!(
                    "{context} failed: unexpected EOF"
                )));
            }
            Ok(n) => {
                buf = &mut buf[n..];
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(PgStoreError::TransportIo(format!(
                    "PostgreSQL {phase} exceeded total timeout budget: {err}"
                )));
            }
            Err(err) => {
                return Err(PgStoreError::TransportIo(format!(
                    "{context} failed: {err}"
                )));
            }
        }
    }
    Ok(())
}

impl<S: PgTimeoutStream> PgStreamConnection<S> {
    /// Connect to a PostgreSQL server over TCP, negotiate `SSLRequest`, upgrade to verified TLS
    /// via `tls_connector`, perform startup authentication (`auth`), and enforce
    /// [`enforce_postgres_version_floor`].
    ///
    /// Fails closed with [`PgStoreError::TlsRequired`] if the server refuses `SSLRequest` (`'N'`),
    /// sends any byte other than `'S'`, or if `tls_connector` returns a session whose attested
    /// `server_name` does not match `server_name`.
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
        Self::connect_tls_with_timeout(
            addr,
            server_name,
            tls_connector,
            user,
            database,
            application_name,
            auth,
            PG_DEFAULT_STARTUP_TIMEOUT,
        )
    }

    /// Connect to a PostgreSQL server over TCP with an explicit wall-clock startup timeout budget,
    /// resolve `addr` within that deadline, negotiate `SSLRequest`, upgrade to verified TLS via
    /// `tls_connector`, perform startup authentication (`auth`), and enforce
    /// [`enforce_postgres_version_floor`].
    ///
    /// Callers that already hold pre-resolved [`SocketAddr`] targets should prefer
    /// [`Self::connect_tls_addrs_with_timeout`] to avoid DNS resolution altogether.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`] if `startup_timeout` is zero or overflows the
    /// monotonic clock, or if `server_name` is invalid, or the same errors as [`Self::connect_tls`].
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit connection parameters preserve typed startup timeout without bundling secrets into mutable structs"
    )]
    pub fn connect_tls_with_timeout<T>(
        addr: &str,
        server_name: &str,
        tls_connector: &T,
        user: &str,
        database: &str,
        application_name: &str,
        auth: PgTcpAuth,
        startup_timeout: Duration,
    ) -> Result<PgStreamConnection<T::Stream>, PgStoreError>
    where
        T: PgTlsConnector<Stream = S>,
    {
        let deadline = checked_deadline(startup_timeout, "startup_timeout")?;
        validate_tls_server_name(server_name)?;
        let addrs = resolve_addrs_with_deadline(addr, deadline, |target| {
            target
                .to_socket_addrs()
                .map(std::iter::Iterator::collect::<Vec<_>>)
        })?;
        Self::connect_tls_addrs_with_deadline(
            &addrs,
            addr,
            server_name,
            tls_connector,
            user,
            database,
            application_name,
            auth,
            deadline,
        )
    }

    /// Connect to a PostgreSQL server over pre-resolved TCP [`SocketAddr`] endpoints with an
    /// explicit wall-clock startup timeout budget, avoiding DNS resolution on the critical path.
    ///
    /// Negotiates `SSLRequest`, upgrades to verified TLS via `tls_connector` (passing the shared
    /// `deadline`), performs startup authentication (`auth`), and enforces
    /// [`enforce_postgres_version_floor`].
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`] if `addrs` is empty, `startup_timeout` is zero or
    /// overflows the monotonic clock, or `server_name` is invalid, or the same errors as
    /// [`Self::connect_tls`].
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit connection parameters preserve typed startup timeout without bundling secrets into mutable structs"
    )]
    pub fn connect_tls_addrs_with_timeout<T>(
        addrs: &[SocketAddr],
        server_name: &str,
        tls_connector: &T,
        user: &str,
        database: &str,
        application_name: &str,
        auth: PgTcpAuth,
        startup_timeout: Duration,
    ) -> Result<PgStreamConnection<T::Stream>, PgStoreError>
    where
        T: PgTlsConnector<Stream = S>,
    {
        if addrs.is_empty() {
            return Err(PgStoreError::InvalidInput(
                "addrs must contain at least one SocketAddr".to_owned(),
            ));
        }
        let deadline = checked_deadline(startup_timeout, "startup_timeout")?;
        validate_tls_server_name(server_name)?;
        Self::connect_tls_addrs_with_deadline(
            addrs,
            server_name,
            server_name,
            tls_connector,
            user,
            database,
            application_name,
            auth,
            deadline,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Internal TCP+TLS+startup orchestrator sharing deadline across connect, SSLRequest, TLS upgrade, and startup handshake"
    )]
    fn connect_tls_addrs_with_deadline<T>(
        addrs: &[SocketAddr],
        target_label: &str,
        server_name: &str,
        tls_connector: &T,
        user: &str,
        database: &str,
        application_name: &str,
        auth: PgTcpAuth,
        deadline: Instant,
    ) -> Result<PgStreamConnection<T::Stream>, PgStoreError>
    where
        T: PgTlsConnector<Stream = S>,
    {
        let mut last_err = None;
        let mut connected = None;
        for &sock_addr in addrs {
            let rem = remaining_budget(deadline, "startup handshake")?;
            match TcpStream::connect_timeout(&sock_addr, rem) {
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
                    "connect `{target_label}` failed: {detail}"
                )));
            }
        };

        write_all_stream_with_deadline(
            &mut tcp,
            &encode_ssl_request(),
            deadline,
            "startup handshake",
        )?;
        let mut reply = [0u8; 1];
        read_exact_stream_with_deadline(
            &mut tcp,
            &mut reply,
            deadline,
            "startup handshake",
            "read SSLRequest reply",
        )?;
        if reply[0] != b'S' {
            return Err(PgStoreError::TlsRequired(format!(
                "PostgreSQL server rejected TLS upgrade (reply byte 0x{:02x})",
                reply[0]
            )));
        }

        let _ = remaining_budget(deadline, "startup handshake")?;
        let session = tls_connector.upgrade_tls(tcp, server_name, deadline)?;
        let _ = remaining_budget(deadline, "startup handshake")?;
        if session.server_name() != server_name {
            return Err(PgStoreError::TlsRequired(format!(
                "TLS session server_name `{}` does not match requested `{server_name}`",
                session.server_name()
            )));
        }
        PgStreamConnection::from_verified_tls_stream_with_deadline(
            session,
            user,
            database,
            application_name,
            auth,
            deadline,
        )
    }

    /// Perform the PostgreSQL v3.0 startup handshake, authentication, and version-floor check over
    /// an attested TLS session.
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
        let deadline = checked_deadline(PG_DEFAULT_STARTUP_TIMEOUT, "startup_timeout")?;
        Self::from_verified_tls_stream_with_deadline(
            session,
            user,
            database,
            application_name,
            auth,
            deadline,
        )
    }

    fn from_verified_tls_stream_with_deadline(
        session: VerifiedTlsSession<S>,
        user: &str,
        database: &str,
        application_name: &str,
        auth: PgTcpAuth,
        deadline: Instant,
    ) -> Result<Self, PgStoreError> {
        let (stream, _server_name, client_cert_authenticated, tls_server_end_point) =
            session.into_parts();
        let mode = match auth {
            PgTcpAuth::ScramSha256 {
                password,
                require_channel_binding,
            } => StartupAuthMode::Scram {
                password: Some(password),
                tls_server_end_point,
                require_channel_binding,
            },
            PgTcpAuth::VerifiedClientCertMtls => {
                if !client_cert_authenticated {
                    return Err(PgStoreError::AuthenticationFailed(
                        "VerifiedClientCertMtls requires a TLS session with client_cert_authenticated=true".to_owned(),
                    ));
                }
                StartupAuthMode::AllowAuthOk
            }
        };
        Self::handshake_with_deadline(
            stream,
            user,
            database,
            application_name,
            mode,
            deadline,
            PG_MAX_STARTUP_FRAMES,
        )
    }

    /// Return the SASL mechanism authenticated during startup (`SCRAM-SHA-256` or
    /// `SCRAM-SHA-256-PLUS`), or `None` when peer/mTLS authentication was used.
    #[must_use]
    pub const fn negotiated_sasl_mechanism(&self) -> Option<&'static str> {
        self.negotiated_sasl_mechanism
    }

    /// Return the per-query wall-clock timeout budget enforced across every query write and read.
    #[must_use]
    pub const fn query_timeout(&self) -> Duration {
        self.query_timeout
    }

    /// Configure the per-query wall-clock timeout budget enforced across every query write and
    /// response frame read.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`] if `timeout` is zero or overflows the monotonic
    /// clock.
    pub fn set_query_timeout(&mut self, timeout: Duration) -> Result<(), PgStoreError> {
        let _ = checked_deadline(timeout, "query_timeout")?;
        self.query_timeout = timeout;
        Ok(())
    }

    fn handshake_with_deadline(
        stream: S,
        user: &str,
        database: &str,
        application_name: &str,
        auth_mode: StartupAuthMode,
        deadline: Instant,
        max_startup_frames: usize,
    ) -> Result<Self, PgStoreError> {
        let mut conn = Self {
            stream,
            health: ConnectionHealth::Healthy,
            transaction_status: PgTransactionStatus::Idle,
            backend_pid: 0,
            server_version: None,
            negotiated_sasl_mechanism: None,
            query_timeout: PG_DEFAULT_QUERY_TIMEOUT,
        };
        let startup = encode_startup_message(user, database, application_name)?;
        conn.write_all_with_deadline(&startup, deadline, "startup handshake")?;
        conn.consume_startup(user, auth_mode, deadline, max_startup_frames)?;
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

    fn write_all_with_deadline(
        &mut self,
        bytes: &[u8],
        deadline: Instant,
        phase: &'static str,
    ) -> Result<(), PgStoreError> {
        if let Err(err) = write_all_stream_with_deadline(&mut self.stream, bytes, deadline, phase) {
            self.health = ConnectionHealth::Poisoned;
            return Err(err);
        }
        Ok(())
    }

    fn read_frame_with_deadline(
        &mut self,
        deadline: Instant,
        phase: &'static str,
    ) -> Result<(u8, Vec<u8>), PgStoreError> {
        let mut header = [0u8; 5];
        if let Err(err) = read_exact_stream_with_deadline(
            &mut self.stream,
            &mut header,
            deadline,
            phase,
            "read frame header",
        ) {
            self.health = ConnectionHealth::Poisoned;
            return Err(err);
        }
        let (tag, body_len) = match decode_backend_frame_header(header) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.health = ConnectionHealth::Poisoned;
                return Err(err);
            }
        };
        let mut body = vec![0u8; body_len];
        if let Err(err) = read_exact_stream_with_deadline(
            &mut self.stream,
            &mut body,
            deadline,
            phase,
            "read frame body",
        ) {
            self.health = ConnectionHealth::Poisoned;
            return Err(err);
        }
        Ok((tag, body))
    }

    fn consume_startup(
        &mut self,
        user: &str,
        mut auth_mode: StartupAuthMode,
        deadline: Instant,
        max_startup_frames: usize,
    ) -> Result<(), PgStoreError> {
        let mut scram_client: Option<ScramClient> = None;
        let mut pending_sasl_mechanism: Option<&'static str> = None;
        let mut scram_final_verified = false;
        let mut auth_ok_received = false;
        let mut parsed_from_string: Option<PgServerVersion> = None;
        let mut parsed_from_num: Option<PgServerVersion> = None;
        let mut frames_read = 0usize;

        loop {
            if let Err(err) = remaining_budget(deadline, "startup handshake") {
                self.health = ConnectionHealth::Poisoned;
                return Err(err);
            }
            if frames_read >= max_startup_frames {
                self.health = ConnectionHealth::Poisoned;
                return Err(PgStoreError::WireProtocol(format!(
                    "PostgreSQL startup handshake exceeded {max_startup_frames}-frame safety cap"
                )));
            }
            let (tag, body) = self.read_frame_with_deadline(deadline, "startup handshake")?;
            frames_read += 1;
            if let Err(err) = remaining_budget(deadline, "startup handshake") {
                self.health = ConnectionHealth::Poisoned;
                return Err(err);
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
                            self.write_all_with_deadline(&frame, deadline, "startup handshake")?;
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
                            self.write_all_with_deadline(&frame, deadline, "startup handshake")?;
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
                    let (name, val) = match decode_parameter_status(&body) {
                        Ok(parsed) => parsed,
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
                    let tx_status = match validate_ready_for_query(&body) {
                        Ok(st) => st,
                        Err(err) => {
                            self.health = ConnectionHealth::Poisoned;
                            return Err(err);
                        }
                    };
                    self.transaction_status = tx_status;
                    if tx_status != PgTransactionStatus::Idle {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(PgStoreError::WireProtocol(
                            "PostgreSQL server ended startup in non-idle transaction state"
                                .to_owned(),
                        ));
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
                b'N' => {
                    if let Err(err) = decode_error_fields(&body) {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(err);
                    }
                }
                other => {
                    self.health = ConnectionHealth::Poisoned;
                    return Err(PgStoreError::WireProtocol(format!(
                        "unexpected startup backend frame tag 0x{other:02x}"
                    )));
                }
            }
        }
    }

    fn read_query_response_with_limits(
        &mut self,
        deadline: Instant,
        max_frames: usize,
    ) -> Result<QueryResult, PgStoreError> {
        let mut rows = Vec::new();
        let mut command_tag = String::new();
        let mut first_error: Option<PgStoreError> = None;
        let mut total_response_bytes = 0usize;
        let mut decoded_response_bytes = 0usize;
        let mut expected_row_columns: Option<usize> = None;
        let mut frames_read = 0usize;

        loop {
            if let Err(err) = remaining_budget(deadline, "query") {
                self.health = ConnectionHealth::Poisoned;
                return Err(err);
            }
            if frames_read >= max_frames {
                self.health = ConnectionHealth::Poisoned;
                return Err(PgStoreError::WireProtocol(format!(
                    "PostgreSQL query response exceeded {max_frames}-frame safety cap"
                )));
            }
            let (tag, body) = self.read_frame_with_deadline(deadline, "query")?;
            frames_read += 1;
            total_response_bytes =
                total_response_bytes.saturating_add(5usize.saturating_add(body.len()));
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
                    let Some(expected_cols) = expected_row_columns else {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(PgStoreError::WireProtocol(
                            "received DataRow without preceding RowDescription".to_owned(),
                        ));
                    };
                    let remaining_decoded =
                        PG_MAX_DECODED_RESPONSE_BYTES.saturating_sub(decoded_response_bytes);
                    match decode_data_row_with_budget(&body, expected_cols, remaining_decoded) {
                        Ok((row, row_bytes)) => {
                            decoded_response_bytes =
                                decoded_response_bytes.saturating_add(row_bytes);
                            rows.push(row);
                        }
                        Err(err) => {
                            self.health = ConnectionHealth::Poisoned;
                            return Err(err);
                        }
                    }
                }
                b'C' => match decode_exact_cstr(&body) {
                    Ok(tag_str) => {
                        expected_row_columns = None;
                        command_tag = tag_str;
                    }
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
                    let tx_status = match validate_ready_for_query(&body) {
                        Ok(st) => st,
                        Err(err) => {
                            self.health = ConnectionHealth::Poisoned;
                            return Err(err);
                        }
                    };
                    self.transaction_status = tx_status;
                    if let Some(err) = first_error {
                        return Err(err);
                    }
                    return Ok(QueryResult { rows, command_tag });
                }
                // ParseComplete, BindComplete, NoData, EmptyQueryResponse, PortalSuspended must
                // carry empty payloads. `NoData` and `EmptyQueryResponse` also clear any active
                // `RowDescription` column expectation.
                b'1' | b'2' | b'n' | b'I' | b's' => {
                    if let Err(err) = validate_empty_frame(tag, &body) {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(err);
                    }
                    if matches!(tag, b'n' | b'I') {
                        expected_row_columns = None;
                    }
                }
                b'T' => match validate_row_description(&body) {
                    Ok(field_count) => {
                        expected_row_columns = Some(field_count);
                    }
                    Err(err) => {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(err);
                    }
                },
                b'S' => {
                    if let Err(err) = decode_parameter_status(&body) {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(err);
                    }
                }
                b'N' => {
                    if let Err(err) = decode_error_fields(&body) {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(err);
                    }
                }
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
fn validate_unix_dir_posture(
    uid: u32,
    mode: u32,
    expected_server_uid: u32,
) -> Result<(), &'static str> {
    if uid != 0 && uid != expected_server_uid {
        return Err("directory owner is neither root nor expected_server_uid");
    }
    let group_or_other_writable = (mode & 0o022) != 0;
    if group_or_other_writable {
        let root_sticky = uid == 0 && (mode & 0o1000) != 0;
        if !root_sticky {
            return Err("directory is group- or world-writable without root sticky bit");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn unix_socket_identity_unchanged(
    is_symlink: bool,
    is_socket: bool,
    dev: u64,
    ino: u64,
    expected_dev: u64,
    expected_ino: u64,
) -> bool {
    !is_symlink && is_socket && dev == expected_dev && ino == expected_ino
}

#[cfg(unix)]
fn verify_peer_uid(
    actual_uid: u32,
    expected_uid: u32,
    label: &'static str,
) -> Result<(), PgStoreError> {
    if actual_uid != expected_uid {
        return Err(PgStoreError::AuthenticationFailed(format!(
            "{label} UID mismatch: expected {expected_uid}, observed {actual_uid}"
        )));
    }
    Ok(())
}

#[cfg(unix)]
impl PgStreamConnection<UnixStream> {
    /// Connect to a local PostgreSQL server over a Unix domain socket (`socket_path`), verify
    /// server custody against `expected_server_uid`, perform startup authentication
    /// (`PgUnixAuth::Peer` or `PgUnixAuth::ScramSha256`), and enforce
    /// [`enforce_postgres_version_floor`].
    ///
    /// Before transmitting any startup or authentication bytes, this method validates that:
    /// 1. `socket_path` is absolute, is not a symlink, is a Unix domain socket, and is owned by
    ///    `expected_server_uid`;
    /// 2. every ancestor directory of the canonicalized parent directory is owned by `root`
    ///    (`uid == 0`) or `expected_server_uid` and is not group- or world-writable (except
    ///    `root`-owned sticky directories such as `/tmp`);
    /// 3. on Linux, kernel `SO_PEERCRED` (`rustix::net::sockopt::socket_peercred`) confirms the
    ///    listening server process UID equals `expected_server_uid`; and
    /// 4. post-connect `lstat` confirms the canonical socket path still resolves to the exact
    ///    same `(dev, ino)` socket owned by `expected_server_uid`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`], [`PgStoreError::TransportIo`],
    /// [`PgStoreError::AuthenticationFailed`], [`PgStoreError::UnsupportedServerVersion`],
    /// [`PgStoreError::WireProtocol`], or [`PgStoreError::ServerError`].
    pub fn connect_unix_socket(
        socket_path: &Path,
        expected_server_uid: u32,
        user: &str,
        database: &str,
        application_name: &str,
        auth: PgUnixAuth,
    ) -> Result<Self, PgStoreError> {
        if !socket_path.is_absolute() {
            return Err(PgStoreError::InvalidInput(format!(
                "unix socket path `{}` must be absolute",
                socket_path.display()
            )));
        }
        let parent = socket_path.parent().ok_or_else(|| {
            PgStoreError::InvalidInput(format!(
                "unix socket path `{}` has no parent directory",
                socket_path.display()
            ))
        })?;
        let file_name = socket_path.file_name().ok_or_else(|| {
            PgStoreError::InvalidInput(format!(
                "unix socket path `{}` has no socket file name",
                socket_path.display()
            ))
        })?;

        let pre_meta = std::fs::symlink_metadata(socket_path).map_err(|err| {
            PgStoreError::TransportIo(format!(
                "stat unix socket `{}` failed: {err}",
                socket_path.display()
            ))
        })?;
        if pre_meta.file_type().is_symlink() {
            return Err(PgStoreError::AuthenticationFailed(format!(
                "unix socket path `{}` must not be a symlink",
                socket_path.display()
            )));
        }
        if !pre_meta.file_type().is_socket() {
            return Err(PgStoreError::AuthenticationFailed(format!(
                "unix socket path `{}` is not a Unix domain socket",
                socket_path.display()
            )));
        }
        verify_peer_uid(pre_meta.uid(), expected_server_uid, "unix socket owner")?;

        let canon_parent = std::fs::canonicalize(parent).map_err(|err| {
            PgStoreError::TransportIo(format!(
                "canonicalize unix socket parent `{}` failed: {err}",
                parent.display()
            ))
        })?;
        for anc in canon_parent.ancestors() {
            let meta = std::fs::symlink_metadata(anc).map_err(|err| {
                PgStoreError::TransportIo(format!(
                    "stat unix socket ancestor `{}` failed: {err}",
                    anc.display()
                ))
            })?;
            if !meta.file_type().is_dir() {
                return Err(PgStoreError::AuthenticationFailed(format!(
                    "unix socket ancestor `{}` is not a directory",
                    anc.display()
                )));
            }
            validate_unix_dir_posture(meta.uid(), meta.mode(), expected_server_uid).map_err(
                |reason| {
                    PgStoreError::AuthenticationFailed(format!(
                        "untrusted unix socket ancestor `{}`: {reason}",
                        anc.display()
                    ))
                },
            )?;
        }

        let canon_sock = canon_parent.join(file_name);
        let pre_canon_meta = std::fs::symlink_metadata(&canon_sock).map_err(|err| {
            PgStoreError::TransportIo(format!(
                "stat canonical unix socket `{}` failed: {err}",
                canon_sock.display()
            ))
        })?;
        if !unix_socket_identity_unchanged(
            pre_canon_meta.file_type().is_symlink(),
            pre_canon_meta.file_type().is_socket(),
            pre_canon_meta.dev(),
            pre_canon_meta.ino(),
            pre_meta.dev(),
            pre_meta.ino(),
        ) {
            return Err(PgStoreError::AuthenticationFailed(format!(
                "unix socket `{}` changed identity during path verification",
                canon_sock.display()
            )));
        }
        verify_peer_uid(
            pre_canon_meta.uid(),
            expected_server_uid,
            "canonical unix socket owner",
        )?;

        let mut stream = UnixStream::connect(&canon_sock).map_err(|err| {
            PgStoreError::TransportIo(format!(
                "connect unix socket `{}` failed: {err}",
                canon_sock.display()
            ))
        })?;

        #[cfg(target_os = "linux")]
        {
            let ucred = rustix::net::sockopt::socket_peercred(&stream).map_err(|err| {
                PgStoreError::TransportIo(format!(
                    "query SO_PEERCRED on unix socket `{}` failed: {err}",
                    canon_sock.display()
                ))
            })?;
            verify_peer_uid(ucred.uid.as_raw(), expected_server_uid, "SO_PEERCRED peer")?;
        }

        let post_meta = std::fs::symlink_metadata(&canon_sock).map_err(|err| {
            PgStoreError::TransportIo(format!(
                "re-stat unix socket `{}` after connect failed: {err}",
                canon_sock.display()
            ))
        })?;
        if !unix_socket_identity_unchanged(
            post_meta.file_type().is_symlink(),
            post_meta.file_type().is_socket(),
            post_meta.dev(),
            post_meta.ino(),
            pre_meta.dev(),
            pre_meta.ino(),
        ) {
            return Err(PgStoreError::AuthenticationFailed(format!(
                "unix socket `{}` changed identity after connect",
                canon_sock.display()
            )));
        }
        verify_peer_uid(
            post_meta.uid(),
            expected_server_uid,
            "post-connect unix socket owner",
        )?;

        PgTimeoutStream::set_read_timeout(&mut stream, Some(PG_DEFAULT_IO_TIMEOUT))
            .map_err(|err| PgStoreError::TransportIo(format!("set_read_timeout failed: {err}")))?;
        PgTimeoutStream::set_write_timeout(&mut stream, Some(PG_DEFAULT_IO_TIMEOUT))
            .map_err(|err| PgStoreError::TransportIo(format!("set_write_timeout failed: {err}")))?;

        let mode = match auth {
            PgUnixAuth::Peer => StartupAuthMode::AllowAuthOk,
            PgUnixAuth::ScramSha256(password) => StartupAuthMode::Scram {
                password: Some(password),
                tls_server_end_point: None,
                require_channel_binding: false,
            },
        };
        let deadline = checked_deadline(PG_DEFAULT_STARTUP_TIMEOUT, "startup_timeout")?;
        Self::handshake_with_deadline(
            stream,
            user,
            database,
            application_name,
            mode,
            deadline,
            PG_MAX_STARTUP_FRAMES,
        )
    }
}

impl<S: PgTimeoutStream> PgConnection for PgStreamConnection<S> {
    fn health(&self) -> ConnectionHealth {
        self.health
    }

    fn transaction_status(&self) -> PgTransactionStatus {
        self.transaction_status
    }

    fn mark_poisoned(&mut self) {
        self.health = ConnectionHealth::Poisoned;
    }

    fn query_simple(&mut self, sql: &str) -> Result<QueryResult, PgStoreError> {
        if self.health == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        let frame = encode_simple_query(sql)?;
        let deadline = checked_deadline(self.query_timeout, "query_timeout")?;
        self.write_all_with_deadline(&frame, deadline, "query")?;
        self.read_query_response_with_limits(deadline, PG_MAX_RESPONSE_FRAMES)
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
        let deadline = checked_deadline(self.query_timeout, "query_timeout")?;
        self.write_all_with_deadline(&frame, deadline, "query")?;
        self.read_query_response_with_limits(deadline, PG_MAX_RESPONSE_FRAMES)
    }

    fn backend_pid(&self) -> u32 {
        self.backend_pid
    }

    fn server_version(&self) -> Option<PgServerVersion> {
        self.server_version
    }
}

impl<S: PgTimeoutStream> Drop for PgStreamConnection<S> {
    fn drop(&mut self) {
        let _ = self
            .stream
            .set_write_timeout(Some(Duration::from_millis(250)));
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
                    assert_eq!(rest.len(), 1);
                    assert_eq!(rest[0], 0);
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
        client_cert_authenticated: bool,
        override_server_name: Option<String>,
    }

    impl LoopbackTlsConnector {
        fn new(end_point: Option<Vec<u8>>, client_cert_authenticated: bool) -> Self {
            Self {
                end_point,
                client_cert_authenticated,
                override_server_name: None,
            }
        }
    }

    impl PgTlsConnector for LoopbackTlsConnector {
        type Stream = TcpStream;

        fn upgrade_tls(
            &self,
            stream: TcpStream,
            server_name: &str,
            deadline: Instant,
        ) -> Result<VerifiedTlsSession<Self::Stream>, PgStoreError> {
            let _ = remaining_budget(deadline, "startup handshake")?;
            let attested = self.override_server_name.as_deref().unwrap_or(server_name);
            VerifiedTlsSession::from_connector_attestation(
                stream,
                attested,
                self.client_cert_authenticated,
                self.end_point.clone(),
            )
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

        assert_eq!(validate_ready_for_query(b"I")?, PgTransactionStatus::Idle);
        assert_eq!(
            validate_ready_for_query(b"T")?,
            PgTransactionStatus::InTransaction
        );
        assert_eq!(
            validate_ready_for_query(b"E")?,
            PgTransactionStatus::FailedTransaction
        );
        assert!(validate_ready_for_query(b"").is_err());
        assert!(validate_ready_for_query(b"X").is_err());
        assert!(validate_ready_for_query(b"II").is_err());

        // Version ordering places prereleases strictly below GA for the same major/minor.
        let v18_7 = PgServerVersion {
            major: 18,
            minor: 7,
            is_prerelease: false,
        };
        let v19_pre = PgServerVersion {
            major: 19,
            minor: 0,
            is_prerelease: true,
        };
        let v19_ga = PgServerVersion {
            major: 19,
            minor: 0,
            is_prerelease: false,
        };
        assert!(v18_7 < v19_pre);
        assert!(v19_pre < v19_ga);
        assert!(v19_ga > v19_pre);
        assert_eq!(v19_ga.cmp(&v19_ga), Ordering::Equal);

        // ErrorResponse decoding (trailing bytes after terminator rejected).
        let err_payload = b"SERROR\0VFATAL\0CMU001\0Mguard mismatch\0Ddetail text\0Xignored\0\0";
        let fields = decode_error_fields(err_payload)?;
        assert_eq!(fields.severity, "ERROR");
        assert_eq!(fields.sqlstate, "MU001");
        assert_eq!(fields.message, "guard mismatch");
        assert_eq!(fields.detail, "detail text");
        assert!(decode_error_fields(b"SERROR").is_err());
        assert!(decode_error_fields(b"SERROR\0").is_err());
        assert!(decode_error_fields(b"SERROR\0\0extra").is_err());
        assert!(decode_error_fields(&[b'M', 0xFF, 0, 0]).is_err());

        // Control frame validators.
        assert_eq!(decode_exact_cstr(b"SELECT 1\0")?, "SELECT 1");
        assert!(decode_exact_cstr(b"SELECT 1\0extra").is_err());
        assert_eq!(
            decode_parameter_status(b"client_encoding\0UTF8\0")?,
            ("client_encoding".to_owned(), "UTF8".to_owned())
        );
        assert!(decode_parameter_status(b"client_encoding\0UTF8\0extra").is_err());
        assert!(validate_empty_frame(b'1', &[]).is_ok());
        assert!(validate_empty_frame(b'1', &[0]).is_err());
        let mut valid_row_desc = Vec::new();
        valid_row_desc.extend_from_slice(&1_i16.to_be_bytes());
        valid_row_desc.extend_from_slice(b"col1\0");
        valid_row_desc.extend_from_slice(&[0u8; 18]);
        assert!(validate_row_description(&valid_row_desc).is_ok());
        assert!(validate_row_description(&[0]).is_err());
        assert!(validate_row_description(&(-1_i16).to_be_bytes()).is_err());
        assert!(validate_row_description(&[0, 1, b'a', b'b']).is_err());
        assert!(
            validate_row_description(&[
                0, 1, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_err()
        );
        assert!(validate_row_description(&[0, 1, b'a', 0, 0, 0]).is_err());
        let mut trailing_row_desc = valid_row_desc.clone();
        trailing_row_desc.push(0x99);
        assert!(validate_row_description(&trailing_row_desc).is_err());

        // DataRow decoding + typed column accessors (errors must never echo raw column values).
        let mut row_bytes = Vec::new();
        row_bytes.extend_from_slice(&5_i16.to_be_bytes());
        row_bytes.extend_from_slice(&2_i32.to_be_bytes());
        row_bytes.extend_from_slice(b"42");
        row_bytes.extend_from_slice(&(-1_i32).to_be_bytes());
        row_bytes.extend_from_slice(&1_i32.to_be_bytes());
        row_bytes.extend_from_slice(b"t");
        row_bytes.extend_from_slice(&5_i32.to_be_bytes());
        row_bytes.extend_from_slice(b"false");
        row_bytes.extend_from_slice(&13_i32.to_be_bytes());
        row_bytes.extend_from_slice(b"secret-val-99");

        let row = decode_data_row(&row_bytes)?;
        assert_eq!(row.columns().len(), 5);
        assert_eq!(row.get_u64(0)?, 42);
        assert_eq!(row.get_i64(0)?, 42);
        assert_eq!(row.get_opt_str(1)?, None);
        assert!(row.get_str(1).is_err());
        assert!(row.get_bool(2)?);
        assert!(!row.get_bool(3)?);
        assert!(row.get_opt_str(9).is_err());
        assert!(matches!(
            row.get_u64(4),
            Err(ref err) if !err.to_string().contains("secret-val-99")
                && err.to_string().contains("column 4")
        ));
        assert!(matches!(
            row.get_i64(4),
            Err(ref err) if !err.to_string().contains("secret-val-99")
                && err.to_string().contains("column 4")
        ));
        assert!(matches!(
            row.get_bool(4),
            Err(ref err) if !err.to_string().contains("secret-val-99")
                && err.to_string().contains("column 4")
        ));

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
        transaction_status: PgTransactionStatus,
        post_rollback_status: PgTransactionStatus,
        responses: Vec<Result<QueryResult, PgStoreError>>,
    }

    impl MockProbeConn {
        fn new(responses: Vec<Result<QueryResult, PgStoreError>>) -> Self {
            Self {
                health: ConnectionHealth::Healthy,
                transaction_status: PgTransactionStatus::Idle,
                post_rollback_status: PgTransactionStatus::Idle,
                responses,
            }
        }
    }

    impl PgConnection for MockProbeConn {
        fn health(&self) -> ConnectionHealth {
            self.health
        }

        fn transaction_status(&self) -> PgTransactionStatus {
            self.transaction_status
        }

        fn mark_poisoned(&mut self) {
            self.health = ConnectionHealth::Poisoned;
        }

        fn query_simple(&mut self, sql: &str) -> Result<QueryResult, PgStoreError> {
            if self.health == ConnectionHealth::Poisoned {
                return Err(PgStoreError::ConnectionPoisoned);
            }
            if self.responses.is_empty() {
                return Err(PgStoreError::TransportIo("exhausted mock".to_owned()));
            }
            let res = self.responses.remove(0);
            if res.is_ok() {
                if sql == "BEGIN" {
                    self.transaction_status = PgTransactionStatus::InTransaction;
                } else if sql == "ROLLBACK" {
                    self.transaction_status = self.post_rollback_status;
                }
            }
            res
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
        let mut good = MockProbeConn::new(vec![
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
        ]);
        assert_eq!(
            probe_connection_pooling(&mut good)?,
            PgBouncerMode::TransactionOrSession
        );
        assert_eq!(good.health(), ConnectionHealth::Healthy);
        assert_eq!(good.transaction_status(), PgTransactionStatus::Idle);
        assert_eq!(good.backend_pid(), 100);
        assert!(good.server_version().is_some());

        // Non-idle entry must fail closed and poison immediately.
        let mut non_idle_entry = MockProbeConn::new(vec![]);
        non_idle_entry.transaction_status = PgTransactionStatus::InTransaction;
        assert!(matches!(
            probe_connection_pooling(&mut non_idle_entry),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert_eq!(non_idle_entry.health(), ConnectionHealth::Poisoned);

        // BEGIN failure must poison the connection.
        let mut begin_err = MockProbeConn::new(vec![Err(PgStoreError::ServerError {
            sqlstate: "25001".to_owned(),
            message: "begin failed".to_owned(),
        })]);
        assert!(matches!(
            probe_connection_pooling(&mut begin_err),
            Err(PgStoreError::ServerError { .. })
        ));
        assert_eq!(begin_err.health(), ConnectionHealth::Poisoned);

        // Row decoding failure must poison the connection.
        for bad_rows in [
            (
                vec![Some("not-a-pid".to_owned()), Some("3/9001".to_owned())],
                vec![Some("4242".to_owned()), Some("3/9001".to_owned())],
            ),
            (
                vec![Some("4242".to_owned()), None],
                vec![Some("4242".to_owned()), Some("3/9001".to_owned())],
            ),
            (
                vec![Some("4242".to_owned()), Some("3/9001".to_owned())],
                vec![Some("bad-pid-2".to_owned()), Some("3/9001".to_owned())],
            ),
            (
                vec![Some("4242".to_owned()), Some("3/9001".to_owned())],
                vec![Some("4242".to_owned()), None],
            ),
        ] {
            let mut bad_decode = MockProbeConn::new(vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(bad_rows.0)]),
                ok_rows(vec![PgRow::new(bad_rows.1)]),
                ok_rows(vec![]),
            ]);
            assert!(matches!(
                probe_connection_pooling(&mut bad_decode),
                Err(PgStoreError::WireProtocol(_))
            ));
            assert_eq!(bad_decode.health(), ConnectionHealth::Poisoned);
        }

        // Remaining non-idle after ROLLBACK must poison the connection.
        let mut non_idle_exit = MockProbeConn::new(vec![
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
        ]);
        non_idle_exit.post_rollback_status = PgTransactionStatus::FailedTransaction;
        assert!(matches!(
            probe_connection_pooling(&mut non_idle_exit),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert_eq!(non_idle_exit.health(), ConnectionHealth::Poisoned);

        let mut drifted = MockProbeConn::new(vec![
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
        ]);
        assert_eq!(
            probe_connection_pooling(&mut drifted),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(drifted.health(), ConnectionHealth::Poisoned);
        assert_eq!(
            probe_connection_pooling(&mut drifted),
            Err(PgStoreError::ConnectionPoisoned)
        );

        let mut pid_only_drifted = MockProbeConn::new(vec![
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
        ]);
        assert_eq!(
            probe_connection_pooling(&mut pid_only_drifted),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(pid_only_drifted.health(), ConnectionHealth::Poisoned);

        let mut vxid_only_drifted = MockProbeConn::new(vec![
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
        ]);
        assert_eq!(
            probe_connection_pooling(&mut vxid_only_drifted),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(vxid_only_drifted.health(), ConnectionHealth::Poisoned);

        let mut empty_vxid = MockProbeConn::new(vec![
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
        ]);
        assert_eq!(
            probe_connection_pooling(&mut empty_vxid),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(empty_vxid.health(), ConnectionHealth::Poisoned);

        let mut query_err = MockProbeConn::new(vec![
            ok_rows(vec![]),
            Err(PgStoreError::TransportIo("probe fail".to_owned())),
            ok_rows(vec![]),
            ok_rows(vec![]),
        ]);
        assert!(matches!(
            probe_connection_pooling(&mut query_err),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(query_err.health(), ConnectionHealth::Poisoned);

        let mut rollback_err = MockProbeConn::new(vec![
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
        ]);
        assert!(matches!(
            probe_connection_pooling(&mut rollback_err),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(rollback_err.health(), ConnectionHealth::Poisoned);

        let mut empty_row1 = MockProbeConn::new(vec![
            ok_rows(vec![]),
            ok_rows(vec![]),
            ok_rows(vec![PgRow::new(vec![
                Some("1".to_owned()),
                Some("2/1".to_owned()),
            ])]),
            ok_rows(vec![]),
        ]);
        assert_eq!(
            probe_connection_pooling(&mut empty_row1),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(empty_row1.health(), ConnectionHealth::Poisoned);

        let mut empty_row2 = MockProbeConn::new(vec![
            ok_rows(vec![]),
            ok_rows(vec![PgRow::new(vec![
                Some("1".to_owned()),
                Some("2/1".to_owned()),
            ])]),
            ok_rows(vec![]),
            ok_rows(vec![]),
        ]);
        assert_eq!(
            probe_connection_pooling(&mut empty_row2),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(empty_row2.health(), ConnectionHealth::Poisoned);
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

    struct BoundedLoopbackServer {
        addr: std::net::SocketAddr,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl BoundedLoopbackServer {
        fn spawn<F>(handler: F) -> Result<Self, PgStoreError>
        where
            F: FnOnce(TcpStream) + Send + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let addr = listener
                .local_addr()
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let handle = thread::spawn(move || {
                if let Ok((sock, _)) = listener.accept() {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
                    handler(sock);
                }
            });
            Ok(Self {
                addr,
                handle: Some(handle),
            })
        }

        fn addr_string(&self) -> String {
            self.addr.to_string()
        }
    }

    impl Drop for BoundedLoopbackServer {
        fn drop(&mut self) {
            // Wake any blocked listener.accept() immediately if the client failed before connecting.
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn tls_scram_plus_handshake_and_query_roundtrip_work_end_to_end() -> Result<(), PgStoreError> {
        let password = runtime_test_ascii(24);
        let server_password = password.clone();
        let ep_bytes = vec![0xABu8; 32];
        let ep_clone = ep_bytes.clone();

        let server = BoundedLoopbackServer::spawn(move |mut sock| {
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
            let mut row_desc = vec![0, 1, b'c', 0];
            row_desc.extend_from_slice(&[0u8; 18]);
            write_backend_frame(&mut sock, b'T', &row_desc);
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
        })?;

        let tls = LoopbackTlsConnector::new(Some(ep_bytes), false);
        let addr = server.addr_string();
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
        assert_eq!(conn.transaction_status(), PgTransactionStatus::Idle);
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
        assert_eq!(conn.transaction_status(), PgTransactionStatus::Idle);

        let err = conn.query_params("SELECT $1", &[Some("x")]);
        assert_eq!(
            err,
            Err(PgStoreError::ServerError {
                sqlstate: "MU001".to_owned(),
                message: "guard mismatch".to_owned(),
            })
        );
        assert_eq!(
            conn.transaction_status(),
            PgTransactionStatus::FailedTransaction
        );
        drop(conn);
        drop(server);
        Ok(())
    }

    #[test]
    fn tls_refusal_prerelease_auth_bypass_and_decode_poisoning_fail_closed()
    -> Result<(), PgStoreError> {
        let tls = LoopbackTlsConnector::new(None, true);
        let short_timeout = Duration::from_secs(2);

        // 1. Server refuses SSLRequest ('N') -> TlsRequired before any startup frame is sent.
        {
            let srv = BoundedLoopbackServer::spawn(move |mut sock| {
                accept_ssl_request(&mut sock, b'N');
            })?;
            let res = PgStreamConnection::connect_tls_with_timeout(
                &srv.addr_string(),
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                short_timeout,
            );
            assert!(matches!(res, Err(PgStoreError::TlsRequired(_))));
        }

        // 2. Empty, NUL-bearing, or whitespace server_name and invalid socket address rejected.
        for bad_name in ["", "pg\0.munio.example", "pg .munio.example"] {
            assert!(matches!(
                PgStreamConnection::connect_tls_with_timeout(
                    "127.0.0.1:1",
                    bad_name,
                    &tls,
                    "u",
                    "d",
                    "a",
                    PgTcpAuth::VerifiedClientCertMtls,
                    short_timeout,
                ),
                Err(PgStoreError::InvalidInput(_))
            ));
        }
        assert!(matches!(
            PgStreamConnection::connect_tls_with_timeout(
                "not-a-valid-socket-addr",
                "pg.munio.example",
                &tls,
                "u",
                "d",
                "a",
                PgTcpAuth::scram_sha256(ScramSecret::new(&runtime_test_ascii(8))?),
                short_timeout,
            ),
            Err(PgStoreError::TransportIo(_))
        ));

        // 3. Server sends AuthenticationOk when SCRAM-SHA-256 was required -> AuthenticationFailed.
        {
            let srv = BoundedLoopbackServer::spawn(move |mut sock| {
                accept_ssl_request(&mut sock, b'S');
                read_startup(&mut sock);
                write_backend_frame(&mut sock, b'R', &0_i32.to_be_bytes());
            })?;
            let res = PgStreamConnection::connect_tls_with_timeout(
                &srv.addr_string(),
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::ScramSha256 {
                    password: ScramSecret::new(&runtime_test_ascii(8))?,
                    require_channel_binding: false,
                },
                short_timeout,
            );
            assert!(matches!(res, Err(PgStoreError::AuthenticationFailed(_))));
        }

        // 4. Server sends MD5 auth (code 5) -> AuthenticationFailed.
        {
            let srv = BoundedLoopbackServer::spawn(move |mut sock| {
                accept_ssl_request(&mut sock, b'S');
                read_startup(&mut sock);
                write_backend_frame(&mut sock, b'R', &[0, 0, 0, 5, 1, 2, 3, 4]);
            })?;
            let res = PgStreamConnection::connect_tls_with_timeout(
                &srv.addr_string(),
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                short_timeout,
            );
            assert!(matches!(res, Err(PgStoreError::AuthenticationFailed(_))));
        }

        // 5. Prerelease 19beta1 rejected even with mTLS.
        {
            let srv = BoundedLoopbackServer::spawn(move |mut sock| {
                accept_ssl_request(&mut sock, b'S');
                read_startup(&mut sock);
                write_backend_frame(&mut sock, b'R', &0_i32.to_be_bytes());
                write_backend_frame(&mut sock, b'S', b"server_version\x0019beta1\0");
                write_backend_frame(&mut sock, b'Z', b"I");
            })?;
            let res = PgStreamConnection::connect_tls_with_timeout(
                &srv.addr_string(),
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                short_timeout,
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
        }

        // 6. Malformed DataRow / ReadyForQuery poisons connection permanently.
        {
            let srv = BoundedLoopbackServer::spawn(move |mut sock| {
                accept_ssl_request(&mut sock, b'S');
                read_startup(&mut sock);
                write_backend_frame(&mut sock, b'R', &0_i32.to_be_bytes());
                write_backend_frame(&mut sock, b'S', b"server_version\x0017.12\0");
                write_backend_frame(&mut sock, b'Z', b"I");
                let _ = read_frontend_frame(&mut sock);
                // Malformed DataRow (truncated column count) after valid RowDescription
                let mut row_desc = vec![0, 1, b'c', 0];
                row_desc.extend_from_slice(&[0u8; 18]);
                write_backend_frame(&mut sock, b'T', &row_desc);
                write_backend_frame(&mut sock, b'D', &[0x00]);
            })?;
            let mut conn = PgStreamConnection::connect_tls_with_timeout(
                &srv.addr_string(),
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                short_timeout,
            )?;
            conn.set_query_timeout(short_timeout)?;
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
        }

        // 7. Malformed ReadyForQuery poisons connection permanently.
        {
            let srv = BoundedLoopbackServer::spawn(move |mut sock| {
                accept_ssl_request(&mut sock, b'S');
                read_startup(&mut sock);
                write_backend_frame(&mut sock, b'R', &0_i32.to_be_bytes());
                write_backend_frame(&mut sock, b'S', b"server_version\x0017.12\0");
                write_backend_frame(&mut sock, b'Z', b"I");
                let _ = read_frontend_frame(&mut sock);
                write_backend_frame(&mut sock, b'Z', b"BAD");
            })?;
            let mut conn = PgStreamConnection::connect_tls_with_timeout(
                &srv.addr_string(),
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                short_timeout,
            )?;
            conn.set_query_timeout(short_timeout)?;
            assert!(matches!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::WireProtocol(_))
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
            drop(conn);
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

    impl PgTimeoutStream for MemStream {
        fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }

        fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn push_backend_frame(buf: &mut Vec<u8>, tag: u8, body: &[u8]) {
        buf.push(tag);
        let len = (body.len() + 4) as u32;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(body);
    }

    fn make_notice_body(total_body_len: usize) -> Vec<u8> {
        let mut body = Vec::with_capacity(total_body_len);
        body.push(b'M');
        body.resize(total_body_len.saturating_sub(2), b'n');
        body.push(0);
        body.push(0);
        body
    }

    fn open_mem_conn(
        rx: Vec<u8>,
        end_point: Option<Vec<u8>>,
        auth: PgTcpAuth,
    ) -> Result<PgStreamConnection<MemStream>, PgStoreError> {
        let mtls = matches!(auth, PgTcpAuth::VerifiedClientCertMtls);
        let session = VerifiedTlsSession::from_connector_attestation(
            MemStream::new(rx),
            "pg.munio.example",
            mtls,
            end_point,
        )?;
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

            impl PgTimeoutStream for SharedTxStream {
                fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                    Ok(())
                }
                fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                    Ok(())
                }
            }

            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut rx, b'S', b"server_version\x0017.12\0");
            push_backend_frame(&mut rx, b'Z', b"I");
            let shared_tx = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let session = VerifiedTlsSession::from_connector_attestation(
                SharedTxStream {
                    rx: std::io::Cursor::new(rx),
                    tx: std::sync::Arc::clone(&shared_tx),
                },
                "pg.munio.example",
                true,
                None,
            )?;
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
            let session =
                VerifiedTlsSession::from_connector_attestation(s, "pg.munio.example", true, None)?;
            let Err(PgStoreError::TransportIo(msg)) =
                PgStreamConnection::from_verified_tls_stream_with_deadline(
                    session,
                    "munio_app",
                    "munio",
                    "test",
                    PgTcpAuth::VerifiedClientCertMtls,
                    Instant::now() + Duration::from_millis(80),
                )
            else {
                return Err(PgStoreError::WireProtocol(
                    "expected TransportIo on write failure".to_owned(),
                ));
            };
            assert!(
                msg.contains("write failed:"),
                "expected immediate write failure, got `{msg}`"
            );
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

            impl PgTimeoutStream for CaptureTxStream {
                fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                    Ok(())
                }
                fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                    Ok(())
                }
            }

            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &auth10_plain);
            let mut auth11_bad = 11_i32.to_be_bytes().to_vec();
            auth11_bad.extend_from_slice(b"not-valid-scram");
            push_backend_frame(&mut rx, b'R', &auth11_bad);
            let tx = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let session = VerifiedTlsSession::from_connector_attestation(
                CaptureTxStream {
                    rx: std::io::Cursor::new(rx),
                    tx: std::sync::Arc::clone(&tx),
                },
                "pg.munio.example",
                false,
                Some(vec![1u8; 32]),
            )?;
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
            push_backend_frame(&mut q, b'T', &[0, 0]);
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

        // Byte cap: exact PG_MAX_RESPONSE_BYTES succeeds (accounting for 5-byte frame headers),
        // exceeding fails closed.
        assert_eq!(PG_MAX_RESPONSE_BYTES, 16_777_216);
        {
            let mut q = Vec::new();
            let c_body = b"SELECT 0\0";
            let z_body = b"I";
            let remaining = PG_MAX_RESPONSE_BYTES - (5 + c_body.len()) - (5 + z_body.len());
            let chunk_frame_bytes = 3_000_000usize;
            let full_chunks = remaining / chunk_frame_bytes;
            let tail_frame_bytes = remaining % chunk_frame_bytes;
            let chunk_body = make_notice_body(chunk_frame_bytes - 5);
            for _ in 0..full_chunks {
                push_backend_frame(&mut q, b'N', &chunk_body);
            }
            if tail_frame_bytes > 0 {
                push_backend_frame(&mut q, b'N', &make_notice_body(tail_frame_bytes - 5));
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
            let chunk = make_notice_body(PG_MAX_FRAME_BYTES - 16);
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

        // 6. Unix domain socket peer + SCRAM auth + server custody verification tests.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt, symlink};
            use std::os::unix::net::UnixListener;

            // Pure directory posture and peer UID predicate matrix.
            assert!(validate_unix_dir_posture(0, 0o755, 999).is_ok());
            assert!(validate_unix_dir_posture(999, 0o755, 999).is_ok());
            assert!(validate_unix_dir_posture(999, 0o700, 999).is_ok());
            assert!(validate_unix_dir_posture(0, 0o1777, 999).is_ok());
            assert!(validate_unix_dir_posture(1000, 0o755, 999).is_err());
            assert!(validate_unix_dir_posture(999, 0o775, 999).is_err());
            assert!(validate_unix_dir_posture(999, 0o757, 999).is_err());
            assert!(validate_unix_dir_posture(999, 0o1777, 999).is_err());
            assert!(validate_unix_dir_posture(0, 0o777, 999).is_err());
            assert!(validate_unix_dir_posture(0, 0o775, 999).is_err());
            assert!(validate_unix_dir_posture(0, 0o757, 999).is_err());
            assert!(verify_peer_uid(999, 999, "peer").is_ok());
            assert!(matches!(
                verify_peer_uid(1000, 999, "peer"),
                Err(PgStoreError::AuthenticationFailed(ref m))
                    if m.contains("expected 999, observed 1000")
            ));

            let base_dir = std::env::var_os("MUNIO_TEST_TMPDIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let test_dir = base_dir.join(format!(
                "mpw-{}-{:08x}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| u32::try_from(d.as_nanos() & 0xFFFF_FFFF)
                        .unwrap_or(0))
            ));
            let _ = std::fs::remove_dir_all(&test_dir);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&test_dir)
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let sock_path = test_dir.join("pg.sock");
            let listener = UnixListener::bind(&sock_path)
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let expected_uid = std::fs::symlink_metadata(&sock_path)
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?
                .uid();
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

            // Relative path rejected before touching filesystem.
            assert!(matches!(
                PgStreamConnection::connect_unix_socket(
                    Path::new("relative.sock"),
                    expected_uid,
                    "munio_app",
                    "munio",
                    "test",
                    PgUnixAuth::Peer,
                ),
                Err(PgStoreError::InvalidInput(_))
            ));

            // Mismatched expected_server_uid rejected before connecting.
            assert!(matches!(
                PgStreamConnection::connect_unix_socket(
                    &sock_path,
                    expected_uid.wrapping_add(1),
                    "munio_app",
                    "munio",
                    "test",
                    PgUnixAuth::Peer,
                ),
                Err(PgStoreError::AuthenticationFailed(ref m)) if m.contains("UID mismatch")
            ));

            // Symlink to socket rejected before connecting.
            let link_path = test_dir.join("pg-link.sock");
            symlink(&sock_path, &link_path)
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            assert!(matches!(
                PgStreamConnection::connect_unix_socket(
                    &link_path,
                    expected_uid,
                    "munio_app",
                    "munio",
                    "test",
                    PgUnixAuth::Peer,
                ),
                Err(PgStoreError::AuthenticationFailed(ref m)) if m.contains("symlink")
            ));

            // Regular file (non-socket) rejected before connecting.
            let regular_path = test_dir.join("not-a-socket");
            std::fs::write(&regular_path, b"not a socket")
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            assert!(matches!(
                PgStreamConnection::connect_unix_socket(
                    &regular_path,
                    expected_uid,
                    "munio_app",
                    "munio",
                    "test",
                    PgUnixAuth::Peer,
                ),
                Err(PgStoreError::AuthenticationFailed(ref m)) if m.contains("not a Unix domain socket")
            ));

            let conn = PgStreamConnection::connect_unix_socket(
                &sock_path,
                expected_uid,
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
                expected_uid,
                "munio_app",
                "munio",
                "test",
                PgUnixAuth::ScramSha256(ScramSecret::new(&runtime_test_ascii(8))?),
            );
            assert!(matches!(res2, Err(PgStoreError::AuthenticationFailed(_))));
            let _ = srv.join();
            let _ = std::fs::remove_dir_all(&test_dir);

            let bad_sock = base_dir.join("munio-nonexistent-pg-socket.sock");
            assert!(matches!(
                PgStreamConnection::connect_unix_socket(
                    &bad_sock,
                    expected_uid,
                    "munio_app",
                    "munio",
                    "test",
                    PgUnixAuth::Peer
                ),
                Err(PgStoreError::TransportIo(_))
            ));

            // UnixStream timeout contract: zero timeouts are rejected on both open and peer-closed
            // sockets, while buffered bytes on a peer-closed Unix socket remain drainable on BSD/macOS.
            let (mut client_pair, mut server_pair) =
                UnixStream::pair().map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            assert!(
                PgTimeoutStream::set_read_timeout(&mut client_pair, Some(Duration::ZERO)).is_err()
            );
            assert!(
                PgTimeoutStream::set_write_timeout(&mut client_pair, Some(Duration::ZERO)).is_err()
            );
            PgTimeoutStream::set_read_timeout(&mut client_pair, Some(Duration::from_secs(1)))
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            PgTimeoutStream::set_write_timeout(&mut client_pair, Some(Duration::from_secs(1)))
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            server_pair
                .write_all(b"Z")
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            drop(server_pair);
            assert!(
                PgTimeoutStream::set_read_timeout(&mut client_pair, Some(Duration::ZERO)).is_err()
            );
            assert!(
                PgTimeoutStream::set_write_timeout(&mut client_pair, Some(Duration::ZERO)).is_err()
            );
            PgTimeoutStream::set_read_timeout(&mut client_pair, Some(Duration::from_secs(1)))
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            PgTimeoutStream::set_write_timeout(&mut client_pair, Some(Duration::from_secs(1)))
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            let mut drained = [0u8; 1];
            client_pair
                .read_exact(&mut drained)
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?;
            assert_eq!(&drained, b"Z");
        }

        // Additional wire protocol boundary error paths (version overflow, truncated DataRow cell,
        // invalid UTF-8 C-string, unterminated ErrorResponse, and TCP connect refusal).
        assert!(PgServerVersion::parse_server_version_string("99999999999999999999.1").is_err());
        assert!(PgServerVersion::parse_server_version_string("18.99999999999999999999").is_err());
        assert!(decode_error_fields(b"Mmissing_nul").is_err());
        assert!(decode_data_row(&[0, 2, 0, 0, 0, 5, b'a', b'b', b'c', b'd', b'e']).is_err());
        assert!(decode_exact_cstr(&[0xFF, 0]).is_err());
        assert!(decode_exact_cstr(b"ok\0trailing").is_err());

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
            &LoopbackTlsConnector::new(None, false),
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
        assert!(remaining_budget(Instant::now() + Duration::from_secs(1), "startup").is_ok());
        assert!(matches!(
            remaining_budget(Instant::now(), "startup"),
            Err(PgStoreError::TransportIo(ref msg)) if msg.contains("timeout budget")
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
        impl PgTimeoutStream for FailingReadStream {
            fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                Ok(())
            }
            fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                Ok(())
            }
        }
        let pre_timeout_err = PgStreamConnection::handshake_with_deadline(
            FailingReadStream,
            "munio_app",
            "munio",
            "test",
            StartupAuthMode::AllowAuthOk,
            Instant::now(),
            PG_MAX_STARTUP_FRAMES,
        );
        assert!(matches!(
            pre_timeout_err,
            Err(PgStoreError::TransportIo(ref msg)) if msg.contains("timeout budget")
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
        impl PgTimeoutStream for SlowSingleFrameStream {
            fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                Ok(())
            }
            fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut single_ready = Vec::new();
        push_backend_frame(&mut single_ready, b'Z', b"I");
        let post_timeout_err = PgStreamConnection::handshake_with_deadline(
            SlowSingleFrameStream {
                data: std::io::Cursor::new(single_ready),
                delay: Duration::from_millis(25),
                slept: false,
            },
            "munio_app",
            "munio",
            "test",
            StartupAuthMode::AllowAuthOk,
            Instant::now() + Duration::from_millis(5),
            PG_MAX_STARTUP_FRAMES,
        );
        assert!(matches!(
            post_timeout_err,
            Err(PgStoreError::TransportIo(ref msg)) if msg.contains("timeout budget")
        ));

        // 7c. Exact startup frame cap boundary: 3 frames allowed when max_startup_frames == 3,
        //     4 frames rejected with WireProtocol before reading frame 4.
        let mut three_frames = Vec::new();
        push_backend_frame(&mut three_frames, b'R', &0_i32.to_be_bytes());
        push_backend_frame(&mut three_frames, b'S', b"server_version\x0018.7\0");
        push_backend_frame(&mut three_frames, b'Z', b"I");
        let ok_exact = PgStreamConnection::handshake_with_deadline(
            MemStream::new(three_frames),
            "munio_app",
            "munio",
            "test",
            StartupAuthMode::AllowAuthOk,
            Instant::now() + PG_DEFAULT_STARTUP_TIMEOUT,
            3,
        )?;
        assert_eq!(ok_exact.negotiated_sasl_mechanism(), None);

        let mut four_frames = Vec::new();
        push_backend_frame(&mut four_frames, b'R', &0_i32.to_be_bytes());
        push_backend_frame(&mut four_frames, b'N', b"Mnotice\0\0");
        push_backend_frame(&mut four_frames, b'S', b"server_version\x0018.7\0");
        push_backend_frame(&mut four_frames, b'Z', b"I");
        let cap_err = PgStreamConnection::handshake_with_deadline(
            MemStream::new(four_frames),
            "munio_app",
            "munio",
            "test",
            StartupAuthMode::AllowAuthOk,
            Instant::now() + PG_DEFAULT_STARTUP_TIMEOUT,
            3,
        );
        assert!(matches!(
            cap_err,
            Err(PgStoreError::WireProtocol(ref msg)) if msg.contains("3-frame safety cap")
        ));

        // 8. Strict frame validation and frame-count safety cap during query responses.
        for (label, bad_frame_tag, bad_body) in [
            ("non-empty ParseComplete", b'1', &b"x"[..]),
            ("non-empty BindComplete", b'2', &b"x"[..]),
            ("non-empty NoData", b'n', &b"x"[..]),
            ("non-empty EmptyQueryResponse", b'I', &b"x"[..]),
            ("non-empty PortalSuspended", b's', &b"x"[..]),
            ("truncated RowDescription", b'T', &[0u8, 1u8, b'c', 0u8][..]),
            (
                "invalid UTF-8 RowDescription",
                b'T',
                &[
                    0u8, 1u8, 0xFF, 0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ][..],
            ),
            ("trailing RowDescription bytes", b'T', &[0u8, 0u8, 0x99][..]),
            (
                "malformed ParameterStatus in query",
                b'S',
                &b"missing_nul"[..],
            ),
            (
                "malformed NoticeResponse in query",
                b'N',
                &b"Mmissing_nul"[..],
            ),
            (
                "trailing bytes in CommandComplete",
                b'C',
                &b"SELECT 0\0extra"[..],
            ),
            ("invalid ReadyForQuery status byte", b'Z', &b"X"[..]),
        ] {
            let mut q = Vec::new();
            push_backend_frame(&mut q, bad_frame_tag, bad_body);
            let mut conn =
                open_mem_conn(make_ready_rx(&q), None, PgTcpAuth::VerifiedClientCertMtls)?;
            assert!(
                matches!(
                    conn.query_simple("SELECT 1"),
                    Err(PgStoreError::WireProtocol(_))
                ),
                "expected WireProtocol for malformed query frame `{label}`"
            );
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        }

        // Exact query frame cap boundary (3 allowed, 4 rejected).
        {
            let mut q_ok = Vec::new();
            push_backend_frame(&mut q_ok, b'N', b"Mhi\0\0");
            push_backend_frame(&mut q_ok, b'C', b"SELECT 0\0");
            push_backend_frame(&mut q_ok, b'Z', b"T");
            let mut conn = open_mem_conn(
                make_ready_rx(&q_ok),
                None,
                PgTcpAuth::VerifiedClientCertMtls,
            )?;
            let res =
                conn.read_query_response_with_limits(Instant::now() + PG_DEFAULT_QUERY_TIMEOUT, 3)?;
            assert_eq!(res.command_tag, "SELECT 0");
            assert_eq!(
                conn.transaction_status(),
                PgTransactionStatus::InTransaction
            );
        }
        {
            let mut q_over = Vec::new();
            push_backend_frame(&mut q_over, b'N', b"M1\0\0");
            push_backend_frame(&mut q_over, b'N', b"M2\0\0");
            push_backend_frame(&mut q_over, b'C', b"SELECT 0\0");
            push_backend_frame(&mut q_over, b'Z', b"I");
            let mut conn = open_mem_conn(
                make_ready_rx(&q_over),
                None,
                PgTcpAuth::VerifiedClientCertMtls,
            )?;
            assert!(matches!(
                conn.read_query_response_with_limits(
                    Instant::now() + PG_DEFAULT_QUERY_TIMEOUT,
                    3,
                ),
                Err(PgStoreError::WireProtocol(ref msg)) if msg.contains("3-frame safety cap")
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        }

        // Non-Idle ReadyForQuery during startup is rejected fail-closed.
        for bad_startup_status in [&b"T"[..], &b"E"[..]] {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut rx, b'S', b"server_version\x0018.7\0");
            push_backend_frame(&mut rx, b'Z', bad_startup_status);
            assert!(matches!(
                open_mem_conn(rx, None, PgTcpAuth::VerifiedClientCertMtls),
                Err(PgStoreError::WireProtocol(ref msg)) if msg.contains("non-idle")
            ));
        }

        // 9. TLS attestation validation and mTLS enforcement.
        assert!(matches!(
            VerifiedTlsSession::from_connector_attestation(
                MemStream::new(Vec::new()),
                "",
                false,
                None,
            ),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            VerifiedTlsSession::from_connector_attestation(
                MemStream::new(Vec::new()),
                "bad host",
                false,
                None,
            ),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            VerifiedTlsSession::from_connector_attestation(
                MemStream::new(Vec::new()),
                "pg.munio.example",
                false,
                Some(vec![1u8; 8]),
            ),
            Err(PgStoreError::InvalidInput(_))
        ));
        {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut rx, b'S', b"server_version\x0018.7\0");
            push_backend_frame(&mut rx, b'Z', b"I");
            let no_mtls_session = VerifiedTlsSession::from_connector_attestation(
                MemStream::new(rx),
                "pg.munio.example",
                false,
                None,
            )?;
            assert!(matches!(
                PgStreamConnection::from_verified_tls_stream(
                    no_mtls_session,
                    "munio_app",
                    "munio",
                    "test",
                    PgTcpAuth::VerifiedClientCertMtls,
                ),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }

        // 10. Real socket-level blocking I/O deadlines for startup and query phases.
        {
            let stall_srv = BoundedLoopbackServer::spawn(move |_sock| {
                thread::sleep(Duration::from_millis(250));
            })?;
            let started = Instant::now();
            let err = PgStreamConnection::connect_tls_with_timeout(
                &stall_srv.addr_string(),
                "127.0.0.1",
                &LoopbackTlsConnector::new(None, true),
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                Duration::from_millis(40),
            );
            assert!(matches!(err, Err(PgStoreError::TransportIo(_))));
            assert!(started.elapsed() < Duration::from_secs(2));
        }
        {
            let query_srv = BoundedLoopbackServer::spawn(move |mut sock| {
                let mut ssl_req = [0u8; 8];
                if sock.read_exact(&mut ssl_req).is_ok() {
                    let _ = sock.write_all(b"S");
                }
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).is_ok() {
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut body = vec![0u8; len.saturating_sub(4)];
                    let _ = sock.read_exact(&mut body);
                }
                let mut out = Vec::new();
                push_backend_frame(&mut out, b'R', &0_i32.to_be_bytes());
                push_backend_frame(&mut out, b'S', b"server_version\x0018.7\0");
                push_backend_frame(&mut out, b'Z', b"I");
                let _ = sock.write_all(&out);
                // Hold connection open without replying to the subsequent query.
                thread::sleep(Duration::from_millis(250));
            })?;
            let mut conn = PgStreamConnection::connect_tls_with_timeout(
                &query_srv.addr_string(),
                "127.0.0.1",
                &LoopbackTlsConnector::new(None, true),
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                Duration::from_secs(2),
            )?;
            assert!(matches!(
                conn.set_query_timeout(Duration::ZERO),
                Err(PgStoreError::InvalidInput(_))
            ));
            conn.set_query_timeout(Duration::from_millis(40))?;
            assert_eq!(conn.query_timeout(), Duration::from_millis(40));
            let started = Instant::now();
            let err = conn.query_simple("SELECT 1");
            assert!(matches!(err, Err(PgStoreError::TransportIo(_))));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
            assert!(started.elapsed() < Duration::from_secs(2));
        }

        // 11. Exact RowDescription boundary, client_cert_authenticated accessor, and deadline I/O branches.
        assert!(validate_row_description(&[0, 0]).is_ok());
        assert!(validate_row_description(&[0]).is_err());

        let mtls_yes = VerifiedTlsSession::from_connector_attestation(
            MemStream::new(Vec::new()),
            "pg.example",
            true,
            None,
        )?;
        assert!(mtls_yes.client_cert_authenticated());
        let mtls_no = VerifiedTlsSession::from_connector_attestation(
            MemStream::new(Vec::new()),
            "pg.example",
            false,
            None,
        )?;
        assert!(!mtls_no.client_cert_authenticated());

        struct ScriptedIoStream {
            writes: std::collections::VecDeque<std::io::Result<usize>>,
            flushes: std::collections::VecDeque<std::io::Result<()>>,
            reads: std::collections::VecDeque<std::io::Result<Vec<u8>>>,
            written: Vec<u8>,
        }
        impl Read for ScriptedIoStream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.reads.pop_front() {
                    Some(Ok(chunk)) => {
                        let n = chunk.len().min(buf.len());
                        buf[..n].copy_from_slice(&chunk[..n]);
                        Ok(n)
                    }
                    Some(Err(err)) => Err(err),
                    None => Ok(0),
                }
            }
        }
        impl Write for ScriptedIoStream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                match self.writes.pop_front() {
                    Some(Ok(n)) => {
                        let take = n.min(buf.len());
                        self.written.extend_from_slice(&buf[..take]);
                        Ok(take)
                    }
                    Some(Err(err)) => Err(err),
                    None => {
                        self.written.extend_from_slice(buf);
                        Ok(buf.len())
                    }
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.flushes.pop_front().unwrap_or(Ok(()))
            }
        }
        impl PgTimeoutStream for ScriptedIoStream {
            fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                Ok(())
            }
            fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                Ok(())
            }
        }

        // Write happy path with Interrupted retry + partial write + flush Interrupted retry.
        {
            let mut s = ScriptedIoStream {
                writes: [
                    Err(std::io::Error::new(ErrorKind::Interrupted, "eintr")),
                    Ok(2),
                    Ok(3),
                ]
                .into_iter()
                .collect(),
                flushes: [
                    Err(std::io::Error::new(ErrorKind::Interrupted, "eintr")),
                    Ok(()),
                ]
                .into_iter()
                .collect(),
                reads: std::collections::VecDeque::new(),
                written: Vec::new(),
            };
            write_all_stream_with_deadline(
                &mut s,
                b"hello",
                Instant::now() + Duration::from_millis(80),
                "test phase",
            )?;
            assert_eq!(s.written, b"hello");
        }
        // Write TimedOut, WouldBlock, and non-timeout BrokenPipe error classification.
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let mut s = ScriptedIoStream {
                writes: [Err(std::io::Error::new(kind, "slow"))]
                    .into_iter()
                    .collect(),
                flushes: std::collections::VecDeque::new(),
                reads: std::collections::VecDeque::new(),
                written: Vec::new(),
            };
            let err = write_all_stream_with_deadline(
                &mut s,
                b"x",
                Instant::now() + Duration::from_millis(80),
                "write phase",
            );
            assert!(
                matches!(err, Err(PgStoreError::TransportIo(ref m)) if m.contains("exceeded total timeout budget"))
            );
        }
        {
            let mut s = ScriptedIoStream {
                writes: [Err(std::io::Error::new(ErrorKind::BrokenPipe, "pipe"))]
                    .into_iter()
                    .collect(),
                flushes: std::collections::VecDeque::new(),
                reads: std::collections::VecDeque::new(),
                written: Vec::new(),
            };
            let err = write_all_stream_with_deadline(
                &mut s,
                b"x",
                Instant::now() + Duration::from_millis(80),
                "write phase",
            );
            assert!(
                matches!(err, Err(PgStoreError::TransportIo(ref m)) if m.contains("write failed:") && !m.contains("exceeded total timeout budget"))
            );
        }
        // Flush TimedOut, WouldBlock, and BrokenPipe classification.
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let mut s = ScriptedIoStream {
                writes: [Ok(1)].into_iter().collect(),
                flushes: [Err(std::io::Error::new(kind, "slow"))]
                    .into_iter()
                    .collect(),
                reads: std::collections::VecDeque::new(),
                written: Vec::new(),
            };
            let err = write_all_stream_with_deadline(
                &mut s,
                b"x",
                Instant::now() + Duration::from_millis(80),
                "flush phase",
            );
            assert!(
                matches!(err, Err(PgStoreError::TransportIo(ref m)) if m.contains("exceeded total timeout budget"))
            );
        }
        {
            let mut s = ScriptedIoStream {
                writes: [Ok(1)].into_iter().collect(),
                flushes: [Err(std::io::Error::new(ErrorKind::BrokenPipe, "pipe"))]
                    .into_iter()
                    .collect(),
                reads: std::collections::VecDeque::new(),
                written: Vec::new(),
            };
            let err = write_all_stream_with_deadline(
                &mut s,
                b"x",
                Instant::now() + Duration::from_millis(80),
                "flush phase",
            );
            assert!(
                matches!(err, Err(PgStoreError::TransportIo(ref m)) if m.contains("flush failed:") && !m.contains("exceeded total timeout budget"))
            );
        }
        // Read Interrupted retry + partial read + TimedOut / WouldBlock / BrokenPipe classification.
        {
            let mut s = ScriptedIoStream {
                writes: std::collections::VecDeque::new(),
                flushes: std::collections::VecDeque::new(),
                reads: [
                    Err(std::io::Error::new(ErrorKind::Interrupted, "eintr")),
                    Ok(b"ab".to_vec()),
                    Ok(b"cd".to_vec()),
                ]
                .into_iter()
                .collect(),
                written: Vec::new(),
            };
            let mut out = [0u8; 4];
            read_exact_stream_with_deadline(
                &mut s,
                &mut out,
                Instant::now() + Duration::from_millis(80),
                "read phase",
                "read ctx",
            )?;
            assert_eq!(&out, b"abcd");
        }
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let mut s = ScriptedIoStream {
                writes: std::collections::VecDeque::new(),
                flushes: std::collections::VecDeque::new(),
                reads: [Err(std::io::Error::new(kind, "slow"))]
                    .into_iter()
                    .collect(),
                written: Vec::new(),
            };
            let mut out = [0u8; 2];
            let err = read_exact_stream_with_deadline(
                &mut s,
                &mut out,
                Instant::now() + Duration::from_millis(80),
                "read phase",
                "read ctx",
            );
            assert!(
                matches!(err, Err(PgStoreError::TransportIo(ref m)) if m.contains("exceeded total timeout budget"))
            );
        }
        {
            let mut s = ScriptedIoStream {
                writes: std::collections::VecDeque::new(),
                flushes: std::collections::VecDeque::new(),
                reads: [Err(std::io::Error::new(ErrorKind::BrokenPipe, "pipe"))]
                    .into_iter()
                    .collect(),
                written: Vec::new(),
            };
            let mut out = [0u8; 2];
            let err = read_exact_stream_with_deadline(
                &mut s,
                &mut out,
                Instant::now() + Duration::from_millis(80),
                "read phase",
                "read ctx",
            );
            assert!(
                matches!(err, Err(PgStoreError::TransportIo(ref m)) if m.contains("read ctx failed:") && !m.contains("exceeded total timeout budget"))
            );
        }

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_timeout_normalization_enforces_all_guards() -> Result<(), Box<dyn std::error::Error>> {
        let non_zero = Some(Duration::from_millis(25));
        let zero = Some(Duration::ZERO);
        let einval = || std::io::Error::new(ErrorKind::InvalidInput, "einval");
        let other = || std::io::Error::new(ErrorKind::PermissionDenied, "eperm");

        // Ok passes through regardless of peer state or timeout value.
        assert!(normalize_unix_timeout_result(Ok(()), non_zero, false).is_ok());
        assert!(normalize_unix_timeout_result(Ok(()), zero, true).is_ok());

        // Non-zero or None timeout + InvalidInput + disconnected peer normalizes to Ok(()).
        assert!(normalize_unix_timeout_result(Err(einval()), non_zero, true).is_ok());
        assert!(normalize_unix_timeout_result(Err(einval()), None, true).is_ok());

        // Zero timeout is always rejected, even when the peer has disconnected.
        assert_eq!(
            normalize_unix_timeout_result(Err(einval()), zero, true)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidInput)
        );
        // Connected peer + InvalidInput stays an error.
        assert_eq!(
            normalize_unix_timeout_result(Err(einval()), non_zero, false)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidInput)
        );
        // Unrelated error kinds stay errors even when peer is disconnected.
        assert_eq!(
            normalize_unix_timeout_result(Err(other()), non_zero, true)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::PermissionDenied)
        );

        // Live UnixStream trait path rejects zero timeouts and accepts non-zero / None timeouts
        // for both read and write deadlines, including after peer disconnect on BSD/Darwin.
        let (mut client, server) = UnixStream::pair()?;
        assert!(PgTimeoutStream::set_read_timeout(&mut client, non_zero).is_ok());
        assert!(PgTimeoutStream::set_read_timeout(&mut client, None).is_ok());
        assert!(PgTimeoutStream::set_write_timeout(&mut client, non_zero).is_ok());
        assert!(PgTimeoutStream::set_write_timeout(&mut client, None).is_ok());
        assert_eq!(
            PgTimeoutStream::set_read_timeout(&mut client, zero)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidInput)
        );
        assert_eq!(
            PgTimeoutStream::set_write_timeout(&mut client, zero)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidInput)
        );
        drop(server);
        assert!(PgTimeoutStream::set_read_timeout(&mut client, non_zero).is_ok());
        assert!(PgTimeoutStream::set_write_timeout(&mut client, non_zero).is_ok());
        assert_eq!(
            PgTimeoutStream::set_read_timeout(&mut client, zero)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidInput)
        );
        assert_eq!(
            PgTimeoutStream::set_write_timeout(&mut client, zero)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidInput)
        );
        Ok(())
    }

    #[test]
    fn startup_deadline_dns_pre_resolved_addrs_and_clock_overflow_are_bounded()
    -> Result<(), Box<dyn std::error::Error>> {
        // Overflowing startup or query timeouts must fail closed with InvalidInput rather than
        // panicking on Instant arithmetic.
        assert!(matches!(
            checked_deadline(Duration::ZERO, "startup_timeout"),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            checked_deadline(Duration::MAX, "startup_timeout"),
            Err(PgStoreError::InvalidInput(_))
        ));

        let tls = LoopbackTlsConnector::new(None, true);
        assert!(matches!(
            PgStreamConnection::connect_tls_with_timeout(
                "127.0.0.1:1",
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                Duration::MAX,
            ),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            PgStreamConnection::connect_tls_addrs_with_timeout(
                &[],
                "pg.munio.example",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                Duration::from_secs(1),
            ),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            PgStreamConnection::connect_tls_addrs_with_timeout(
                &[SocketAddr::from(([127, 0, 0, 1], 1))],
                "bad host",
                &tls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                Duration::from_secs(1),
            ),
            Err(PgStoreError::InvalidInput(_))
        ));

        // Slow DNS resolver exceeding deadline fails closed with TransportIo.
        let short_deadline = checked_deadline(Duration::from_millis(60), "dns")?;
        let slow_dns =
            resolve_addrs_with_deadline("slow.munio.example:5432", short_deadline, |_| {
                std::thread::sleep(Duration::from_millis(250));
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], 5432))])
            });
        assert!(matches!(
            slow_dns,
            Err(PgStoreError::TransportIo(ref m)) if m.contains("startup DNS resolution exceeded total timeout budget")
        ));

        // Empty DNS result and resolver error fail closed.
        let ok_deadline = checked_deadline(Duration::from_secs(1), "dns")?;
        assert!(matches!(
            resolve_addrs_with_deadline("empty.munio.example:5432", ok_deadline, |_| Ok(Vec::new())),
            Err(PgStoreError::TransportIo(ref m)) if m.contains("returned no socket addresses")
        ));
        assert!(matches!(
            resolve_addrs_with_deadline("err.munio.example:5432", ok_deadline, |_| Err(
                std::io::Error::new(ErrorKind::NotFound, "nxdomain")
            )),
            Err(PgStoreError::TransportIo(ref m)) if m.contains("nxdomain")
        ));
        // SocketAddr literal fast path succeeds without invoking resolver.
        let literal = resolve_addrs_with_deadline("127.0.0.1:5432", ok_deadline, |_| {
            Err(std::io::Error::other("must not run resolver for literal"))
        })?;
        assert_eq!(literal, vec![SocketAddr::from(([127, 0, 0, 1], 5432))]);

        // Pre-resolved SocketAddr connect succeeds and passes shared deadline to PgTlsConnector.
        let srv = BoundedLoopbackServer::spawn(move |mut sock| {
            accept_ssl_request(&mut sock, b'S');
            read_startup(&mut sock);
            write_backend_frame(&mut sock, b'R', &0_i32.to_be_bytes());
            write_backend_frame(&mut sock, b'S', b"server_version\x0017.12\0");
            write_backend_frame(&mut sock, b'Z', b"I");
        })?;
        let sock_addr: SocketAddr = srv.addr_string().parse()?;
        let mut conn = PgStreamConnection::connect_tls_addrs_with_timeout(
            &[sock_addr],
            "pg.munio.example",
            &tls,
            "munio_app",
            "munio",
            "test",
            PgTcpAuth::VerifiedClientCertMtls,
            Duration::from_secs(2),
        )?;
        assert!(matches!(
            conn.set_query_timeout(Duration::MAX),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert_eq!(conn.health(), ConnectionHealth::Healthy);

        // TLS upgrade exceeding deadline fails closed even if connector returns a session.
        struct SlowTlsConnector;
        impl PgTlsConnector for SlowTlsConnector {
            type Stream = TcpStream;

            fn upgrade_tls(
                &self,
                stream: TcpStream,
                server_name: &str,
                _deadline: Instant,
            ) -> Result<VerifiedTlsSession<Self::Stream>, PgStoreError> {
                std::thread::sleep(Duration::from_millis(60));
                VerifiedTlsSession::from_connector_attestation(stream, server_name, true, None)
            }
        }
        let srv2 = BoundedLoopbackServer::spawn(move |mut sock| {
            accept_ssl_request(&mut sock, b'S');
        })?;
        let sock_addr2: SocketAddr = srv2.addr_string().parse()?;
        let slow_tls_res = PgStreamConnection::connect_tls_addrs_with_timeout(
            &[sock_addr2],
            "pg.munio.example",
            &SlowTlsConnector,
            "munio_app",
            "munio",
            "test",
            PgTcpAuth::VerifiedClientCertMtls,
            Duration::from_millis(30),
        );
        assert!(matches!(
            slow_tls_res,
            Err(PgStoreError::TransportIo(ref m)) if m.contains("exceeded total timeout budget")
        ));

        // Bounded DNS resolver pool enforces fixed worker ceiling, retains busy slot after
        // caller timeout, fails closed immediately when saturated, and drops expired queued
        // requests without invoking their resolver.
        assert!(matches!(
            BoundedDnsResolverPool::new(0, 1),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert_eq!(PG_DNS_MAX_WORKERS, 4);
        assert_eq!(PG_DNS_MAX_QUEUED, 16);

        let pool = Arc::new(BoundedDnsResolverPool::new(1, 1)?);
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        struct ReleaseGate(Arc<(Mutex<(bool, bool)>, Condvar)>);
        impl Drop for ReleaseGate {
            fn drop(&mut self) {
                if let Ok(mut g) = self.0.0.lock() {
                    g.1 = true;
                    self.0.1.notify_all();
                }
            }
        }
        let release_guard = ReleaseGate(Arc::clone(&gate));

        // Request 1 occupies the single worker and times out on the caller side while the
        // worker remains busy holding its slot until released.
        let gate_worker = Arc::clone(&gate);
        let r1_deadline = checked_deadline(Duration::from_millis(25), "dns")?;
        let r1_res = pool.resolve("blocked.munio.example:5432", r1_deadline, move |_| {
            if let Ok(mut g) = gate_worker.0.lock() {
                g.0 = true;
                gate_worker.1.notify_all();
                let wait_deadline = Instant::now() + Duration::from_secs(2);
                while !g.1 {
                    let Some(rem) = wait_deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    let Ok((next, _)) = gate_worker.1.wait_timeout(g, rem) else {
                        break;
                    };
                    g = next;
                }
            }
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], 5432))])
        });
        assert!(matches!(
            r1_res,
            Err(PgStoreError::TransportIo(ref m)) if m.contains("exceeded total timeout budget")
        ));

        // Wait until worker 1 has definitely started executing.
        {
            let Ok(mut g) = gate.0.lock() else {
                return Err(Box::new(PgStoreError::TransportIo(
                    "gate mutex poisoned".to_owned(),
                )));
            };
            let wait_deadline = Instant::now() + Duration::from_secs(2);
            while !g.0 {
                let Some(rem) = wait_deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                let Ok((next, _)) = gate.1.wait_timeout(g, rem) else {
                    return Err(Box::new(PgStoreError::TransportIo(
                        "gate condvar poisoned".to_owned(),
                    )));
                };
                g = next;
            }
            assert!(g.0, "bounded DNS worker should have started request 1");
        }

        // Request 2 fills the single queued slot while worker 1 is still busy; it will expire
        // before worker 1 is released and its resolver must never execute.
        let queued_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let queued_ran_bg = Arc::clone(&queued_ran);
        let pool_q2 = Arc::clone(&pool);
        let q2_handle = std::thread::spawn(move || {
            let Ok(dl) = checked_deadline(Duration::from_millis(80), "dns") else {
                return Err(PgStoreError::InvalidInput("deadline".to_owned()));
            };
            pool_q2.resolve("queued.munio.example:5432", dl, move |_| {
                queued_ran_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], 5432))])
            })
        });

        // Wait until request 2 is parked in the bounded queue (busy=1, queued=1).
        let q2_wait_dl = Instant::now() + Duration::from_secs(2);
        loop {
            let queued_len = pool
                .shared
                .0
                .lock()
                .map(|g| g.queue.len())
                .unwrap_or_default();
            if queued_len == 1 || Instant::now() >= q2_wait_dl {
                break;
            }
            std::thread::yield_now();
        }

        // Request 3 hits saturation (busy=1 + queued=1 == max_workers + max_queued) and fails
        // closed immediately without waiting or spawning a thread.
        let r3_deadline = checked_deadline(Duration::from_secs(1), "dns")?;
        let r3_res = pool.resolve("saturated.munio.example:5432", r3_deadline, |_| {
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], 5432))])
        });
        assert!(matches!(
            r3_res,
            Err(PgStoreError::TransportIo(ref m)) if m.contains("saturated")
        ));

        // Wait for request 2 to time out, then release worker 1 and confirm request 2's expired
        // resolver was skipped cleanly.
        let q2_res = q2_handle
            .join()
            .map_err(|_| PgStoreError::TransportIo("queued DNS test thread panicked".to_owned()))?;
        assert!(matches!(
            q2_res,
            Err(PgStoreError::TransportIo(ref m)) if m.contains("exceeded total timeout budget")
        ));
        drop(release_guard);

        // Once worker 1 finishes, the pool is healthy again and serves a fresh request.
        let r4_deadline = checked_deadline(Duration::from_secs(2), "dns")?;
        let r4_addrs = pool.resolve("recovered.munio.example:5432", r4_deadline, |_| {
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], 5432))])
        })?;
        assert_eq!(r4_addrs, vec![SocketAddr::from(([127, 0, 0, 1], 5432))]);
        assert!(
            !queued_ran.load(std::sync::atomic::Ordering::SeqCst),
            "expired queued DNS task must be dropped without invoking its resolver"
        );
        Ok(())
    }

    #[test]
    fn row_description_column_width_and_decoded_memory_budget_fail_closed()
    -> Result<(), PgStoreError> {
        let make_ready_rx = |query_frames: &[u8]| -> Vec<u8> {
            let mut rx = Vec::new();
            push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut rx, b'S', b"server_version\x0017.12\0");
            push_backend_frame(&mut rx, b'Z', b"I");
            rx.extend_from_slice(query_frames);
            rx
        };
        let make_row_desc = |cols: usize| -> Vec<u8> {
            let mut body = Vec::with_capacity(2 + cols * 20);
            body.extend_from_slice(&(cols as i16).to_be_bytes());
            for _ in 0..cols {
                body.push(b'c');
                body.push(0);
                body.extend_from_slice(&[0u8; 18]);
            }
            body
        };

        // 1. DataRow without preceding RowDescription fails closed and poisons connection.
        {
            let mut q = Vec::new();
            push_backend_frame(&mut q, b'D', &[0, 0]);
            let mut conn =
                open_mem_conn(make_ready_rx(&q), None, PgTcpAuth::VerifiedClientCertMtls)?;
            assert!(matches!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::WireProtocol(ref m)) if m.contains("without preceding RowDescription")
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        }

        // 2. DataRow whose column count differs from RowDescription fails closed.
        {
            let mut q = Vec::new();
            push_backend_frame(&mut q, b'T', &make_row_desc(2));
            push_backend_frame(&mut q, b'D', &[0, 1, 0xFF, 0xFF, 0xFF, 0xFF]);
            let mut conn =
                open_mem_conn(make_ready_rx(&q), None, PgTcpAuth::VerifiedClientCertMtls)?;
            assert!(matches!(
                conn.query_simple("SELECT 1, 2"),
                Err(PgStoreError::WireProtocol(ref m)) if m.contains("does not match RowDescription")
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        }

        // 3. CommandComplete / NoData / EmptyQueryResponse clear active RowDescription.
        for reset_frame in [
            (b'C', b"SELECT 0\0".as_slice()),
            (b'n', b"".as_slice()),
            (b'I', b"".as_slice()),
        ] {
            let mut q = Vec::new();
            push_backend_frame(&mut q, b'T', &make_row_desc(0));
            push_backend_frame(&mut q, reset_frame.0, reset_frame.1);
            push_backend_frame(&mut q, b'D', &[0, 0]);
            let mut conn =
                open_mem_conn(make_ready_rx(&q), None, PgTcpAuth::VerifiedClientCertMtls)?;
            assert!(matches!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::WireProtocol(ref m)) if m.contains("without preceding RowDescription")
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        }

        // 4. Wide-NULL DataRow amplification trips PG_MAX_DECODED_RESPONSE_BYTES well below
        //    PG_MAX_RESPONSE_BYTES and PG_MAX_RESPONSE_ROWS.
        {
            let cols = 1_000usize;
            let mut null_row = Vec::with_capacity(2 + cols * 4);
            null_row.extend_from_slice(&(cols as i16).to_be_bytes());
            for _ in 0..cols {
                null_row.extend_from_slice(&(-1_i32).to_be_bytes());
            }
            let row_decoded_bytes =
                core::mem::size_of::<PgRow>() + cols * core::mem::size_of::<Option<String>>();
            let rows_to_exceed = (PG_MAX_DECODED_RESPONSE_BYTES / row_decoded_bytes) + 1;
            assert!(rows_to_exceed < PG_MAX_RESPONSE_ROWS);
            let mut q = Vec::new();
            push_backend_frame(&mut q, b'T', &make_row_desc(cols));
            for _ in 0..rows_to_exceed {
                push_backend_frame(&mut q, b'D', &null_row);
            }
            assert!(q.len() < PG_MAX_RESPONSE_BYTES);
            let mut conn =
                open_mem_conn(make_ready_rx(&q), None, PgTcpAuth::VerifiedClientCertMtls)?;
            assert!(matches!(
                conn.query_simple("SELECT 1"),
                Err(PgStoreError::WireProtocol(ref m)) if m.contains("decoded memory cap")
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        }

        // 5. Exact decoded budget boundary for empty-column and non-NULL cells.
        {
            assert_eq!(PG_MAX_DECODED_RESPONSE_BYTES, 16_777_216);
            let empty_row = 0_i16.to_be_bytes();
            let row_base = core::mem::size_of::<PgRow>();
            assert!(decode_data_row_with_budget(&empty_row, 0, row_base).is_ok());
            assert!(matches!(
                decode_data_row_with_budget(&empty_row, 0, row_base - 1),
                Err(PgStoreError::WireProtocol(ref m)) if m.contains("decoded memory cap")
            ));

            let mut cell_row = Vec::new();
            cell_row.extend_from_slice(&1_i16.to_be_bytes());
            cell_row.extend_from_slice(&8_i32.to_be_bytes());
            cell_row.extend_from_slice(b"12345678");
            let base = core::mem::size_of::<PgRow>() + core::mem::size_of::<Option<String>>();
            assert!(decode_data_row_with_budget(&cell_row, 1, base + 8).is_ok());
            assert!(matches!(
                decode_data_row_with_budget(&cell_row, 1, base + 7),
                Err(PgStoreError::WireProtocol(ref m)) if m.contains("decoded memory cap")
            ));
        }

        Ok(())
    }

    #[test]
    fn wire_error_and_unix_socket_edge_paths_fail_closed() -> Result<(), PgStoreError> {
        // 1. Oversized frontend frames and extended-query parameter ceiling.
        let oversized_app = "a".repeat(PG_MAX_FRAME_BYTES);
        assert!(matches!(
            encode_startup_message("u", "db", &oversized_app),
            Err(PgStoreError::WireProtocol(ref m)) if m.contains("maximum frame size")
        ));
        let oversized_sasl = vec![b'x'; PG_MAX_FRAME_BYTES];
        assert!(matches!(
            encode_sasl_response(&oversized_sasl),
            Err(PgStoreError::WireProtocol(ref m)) if m.contains("maximum frame size")
        ));
        let too_many_params = vec![None; usize::from(i16::MAX as u16) + 1];
        assert!(matches!(
            encode_extended_query("SELECT 1", &too_many_params),
            Err(PgStoreError::InvalidInput(ref m)) if m.contains("too many query parameters")
        ));

        // 2. DataRow cell truncation, invalid UTF-8 cell, and trailing payload bytes.
        assert!(matches!(
            decode_data_row_with_budget(&[0, 1, 0, 0, 0, 4, b'a', b'b'], 1, 4096),
            Err(PgStoreError::WireProtocol(ref m)) if m.contains("truncated")
        ));
        assert!(matches!(
            decode_data_row_with_budget(&[0, 1, 0, 0, 0, 2, 0xFF, 0xFE], 1, 4096),
            Err(PgStoreError::WireProtocol(ref m)) if m.contains("UTF-8")
        ));
        assert!(matches!(
            decode_data_row_with_budget(&[0, 1, 0, 0, 0, 1, b'a', 0, 0], 1, 4096),
            Err(PgStoreError::WireProtocol(ref m)) if m.contains("trailing bytes")
        ));

        // 3. probe_connection_pooling skips ROLLBACK when the first probe poisons the connection.
        {
            let mut q = Vec::new();
            push_backend_frame(&mut q, b'C', b"BEGIN\0");
            push_backend_frame(&mut q, b'Z', b"T");
            push_backend_frame(&mut q, b'D', &[0, 0]);
            let mut conn = open_mem_conn(
                {
                    let mut rx = Vec::new();
                    push_backend_frame(&mut rx, b'R', &0_i32.to_be_bytes());
                    push_backend_frame(&mut rx, b'S', b"server_version\x0018.7\0");
                    push_backend_frame(&mut rx, b'Z', b"I");
                    rx.extend_from_slice(&q);
                    rx
                },
                None,
                PgTcpAuth::VerifiedClientCertMtls,
            )?;
            assert!(matches!(
                probe_connection_pooling(&mut conn),
                Err(PgStoreError::WireProtocol(_))
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        }

        // 4. BoundedDnsResolverPool closed, worker-terminated, and poisoned-lock paths.
        {
            let pool = BoundedDnsResolverPool::new(1, 1)?;
            if let Ok(mut guard) = pool.shared.0.lock() {
                guard.closed = true;
            }
            assert!(matches!(
                pool.resolve(
                    "pg.munio.example:5432",
                    Instant::now() + Duration::from_secs(1),
                    |_| Ok(Vec::new()),
                ),
                Err(PgStoreError::TransportIo(ref m)) if m.contains("pool is closed")
            ));
        }
        {
            let pool = BoundedDnsResolverPool::new(1, 1)?;
            assert!(matches!(
                pool.resolve(
                    "pg.munio.example:5432",
                    Instant::now() + Duration::from_secs(2),
                    |_| std::panic::resume_unwind(Box::new("dns-worker-exit")),
                ),
                Err(PgStoreError::TransportIo(ref m)) if m.contains("worker terminated unexpectedly")
            ));
        }
        {
            let pool = BoundedDnsResolverPool::new(1, 1)?;
            let shared = Arc::clone(&pool.shared);
            let poisoner = thread::spawn(move || {
                let _guard = shared.0.lock();
                std::panic::resume_unwind(Box::new("poison-dns-pool"));
            });
            let _ = poisoner.join();
            pool.shared.1.notify_all();
            assert!(matches!(
                pool.resolve(
                    "pg.munio.example:5432",
                    Instant::now() + Duration::from_secs(1),
                    |_| Ok(Vec::new()),
                ),
                Err(PgStoreError::TransportIo(ref m)) if m.contains("lock poisoned")
            ));
        }

        // 5. Stream timeout-setter errors and zero-byte write failure.
        {
            struct FaultyTimeoutStream {
                fail_write_timeout_on: Option<usize>,
                write_timeout_calls: usize,
                write_zero: bool,
                fail_read_timeout: bool,
            }
            impl Read for FaultyTimeoutStream {
                fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                    Ok(0)
                }
            }
            impl Write for FaultyTimeoutStream {
                fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                    if self.write_zero {
                        Ok(0)
                    } else {
                        Ok(buf.len())
                    }
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            impl PgTimeoutStream for FaultyTimeoutStream {
                fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                    if self.fail_read_timeout {
                        Err(std::io::Error::other("read-timeout-denied"))
                    } else {
                        Ok(())
                    }
                }
                fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                    self.write_timeout_calls += 1;
                    if self.fail_write_timeout_on == Some(self.write_timeout_calls) {
                        Err(std::io::Error::other("write-timeout-denied"))
                    } else {
                        Ok(())
                    }
                }
            }

            let future = Instant::now() + Duration::from_secs(2);
            let mut s1 = FaultyTimeoutStream {
                fail_write_timeout_on: Some(1),
                write_timeout_calls: 0,
                write_zero: false,
                fail_read_timeout: false,
            };
            assert!(matches!(
                write_all_stream_with_deadline(&mut s1, b"hi", future, "query"),
                Err(PgStoreError::TransportIo(ref m)) if m.contains("set_write_timeout failed")
            ));

            let mut s2 = FaultyTimeoutStream {
                fail_write_timeout_on: None,
                write_timeout_calls: 0,
                write_zero: true,
                fail_read_timeout: false,
            };
            assert!(matches!(
                write_all_stream_with_deadline(&mut s2, b"hi", future, "query"),
                Err(PgStoreError::TransportIo(ref m)) if m.contains("write zero")
            ));

            let mut s3 = FaultyTimeoutStream {
                fail_write_timeout_on: Some(2),
                write_timeout_calls: 0,
                write_zero: false,
                fail_read_timeout: false,
            };
            assert!(matches!(
                write_all_stream_with_deadline(&mut s3, b"hi", future, "query"),
                Err(PgStoreError::TransportIo(ref m)) if m.contains("set_write_timeout failed")
            ));

            let mut s4 = FaultyTimeoutStream {
                fail_write_timeout_on: None,
                write_timeout_calls: 0,
                write_zero: false,
                fail_read_timeout: true,
            };
            let mut buf = [0u8; 4];
            assert!(matches!(
                read_exact_stream_with_deadline(&mut s4, &mut buf, future, "query", "read frame"),
                Err(PgStoreError::TransportIo(ref m)) if m.contains("set_read_timeout failed")
            ));
        }

        // 6. TLS connector returning a mismatched attested server_name fails closed.
        {
            struct MismatchedServerNameTls;
            impl PgTlsConnector for MismatchedServerNameTls {
                type Stream = TcpStream;
                fn upgrade_tls(
                    &self,
                    stream: TcpStream,
                    _server_name: &str,
                    _deadline: Instant,
                ) -> Result<VerifiedTlsSession<Self::Stream>, PgStoreError> {
                    VerifiedTlsSession::from_connector_attestation(
                        stream,
                        "other.munio.example",
                        true,
                        None,
                    )
                }
            }
            let srv = BoundedLoopbackServer::spawn(move |mut sock| {
                let mut ssl_req = [0u8; 8];
                if sock.read_exact(&mut ssl_req).is_ok() {
                    let _ = sock.write_all(b"S");
                }
            })?;
            let err = PgStreamConnection::connect_tls_addrs_with_timeout(
                &[srv.addr],
                "pg.munio.example",
                &MismatchedServerNameTls,
                "munio_app",
                "munio",
                "test",
                PgTcpAuth::VerifiedClientCertMtls,
                Duration::from_secs(2),
            );
            assert!(matches!(
                err,
                Err(PgStoreError::TlsRequired(ref m)) if m.contains("TLS session server_name")
            ));
        }

        // 7. Startup deadline checks, malformed NoticeResponse, and expired query-read budget.
        {
            struct SlowStepStream {
                rx: std::io::Cursor<Vec<u8>>,
                sleep_on_flush: Duration,
                sleep_on_read_second: Duration,
                read_calls: usize,
            }
            impl Read for SlowStepStream {
                fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                    self.read_calls += 1;
                    let n = self.rx.read(buf)?;
                    if self.read_calls == 2 && !self.sleep_on_read_second.is_zero() {
                        thread::sleep(self.sleep_on_read_second);
                    }
                    Ok(n)
                }
            }
            impl Write for SlowStepStream {
                fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                    Ok(buf.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    if !self.sleep_on_flush.is_zero() {
                        thread::sleep(self.sleep_on_flush);
                    }
                    Ok(())
                }
            }
            impl PgTimeoutStream for SlowStepStream {
                fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                    Ok(())
                }
                fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
                    Ok(())
                }
            }

            let slow_flush_stream = SlowStepStream {
                rx: std::io::Cursor::new(Vec::new()),
                sleep_on_flush: Duration::from_millis(30),
                sleep_on_read_second: Duration::ZERO,
                read_calls: 0,
            };
            assert!(matches!(
                PgStreamConnection::handshake_with_deadline(
                    slow_flush_stream,
                    "munio_app",
                    "munio",
                    "test",
                    StartupAuthMode::AllowAuthOk,
                    Instant::now() + Duration::from_millis(15),
                    8,
                ),
                Err(PgStoreError::TransportIo(ref m)) if m.contains("timeout budget")
            ));

            let mut notice_rx = Vec::new();
            push_backend_frame(&mut notice_rx, b'N', b"SNOTICE\0Mhi\0\0");
            let slow_read_stream = SlowStepStream {
                rx: std::io::Cursor::new(notice_rx),
                sleep_on_flush: Duration::ZERO,
                sleep_on_read_second: Duration::from_millis(30),
                read_calls: 0,
            };
            assert!(matches!(
                PgStreamConnection::handshake_with_deadline(
                    slow_read_stream,
                    "munio_app",
                    "munio",
                    "test",
                    StartupAuthMode::AllowAuthOk,
                    Instant::now() + Duration::from_millis(15),
                    8,
                ),
                Err(PgStoreError::TransportIo(ref m)) if m.contains("timeout budget")
            ));

            let mut bad_notice = Vec::new();
            push_backend_frame(&mut bad_notice, b'N', b"SNO");
            assert!(matches!(
                open_mem_conn(bad_notice, None, PgTcpAuth::VerifiedClientCertMtls),
                Err(PgStoreError::WireProtocol(_))
            ));

            let mut ok_rx = Vec::new();
            push_backend_frame(&mut ok_rx, b'R', &0_i32.to_be_bytes());
            push_backend_frame(&mut ok_rx, b'S', b"server_version\x0018.7\0");
            push_backend_frame(&mut ok_rx, b'Z', b"I");
            let mut conn = open_mem_conn(ok_rx, None, PgTcpAuth::VerifiedClientCertMtls)?;
            let past = Instant::now()
                .checked_sub(Duration::from_millis(1))
                .unwrap_or_else(Instant::now);
            assert!(matches!(
                conn.read_query_response_with_limits(past, 4),
                Err(PgStoreError::TransportIo(ref m)) if m.contains("timeout budget")
            ));
            assert_eq!(conn.health(), ConnectionHealth::Poisoned);

            let t0 = Instant::now();
            assert!(!BoundedDnsResolverPool::dns_task_within_deadline(t0, t0));
            assert!(BoundedDnsResolverPool::dns_task_within_deadline(
                t0,
                t0 + Duration::from_nanos(1)
            ));
            assert!(!BoundedDnsResolverPool::dns_task_within_deadline(
                t0 + Duration::from_nanos(1),
                t0
            ));
            assert!(matches!(
                BoundedDnsResolverPool::classify_dns_disconnect(t0, t0, "pg.munio.example:5432"),
                PgStoreError::TransportIo(ref m)
                    if m.contains("startup DNS resolution exceeded total timeout budget")
            ));
            assert!(matches!(
                BoundedDnsResolverPool::classify_dns_disconnect(
                    t0 + Duration::from_nanos(1),
                    t0,
                    "pg.munio.example:5432",
                ),
                PgStoreError::TransportIo(ref m)
                    if m.contains("startup DNS resolution exceeded total timeout budget")
            ));
            assert!(matches!(
                BoundedDnsResolverPool::classify_dns_disconnect(
                    t0,
                    t0 + Duration::from_nanos(1),
                    "pg.munio.example:5432",
                ),
                PgStoreError::TransportIo(ref m)
                    if m.contains("resolve `pg.munio.example:5432` worker terminated unexpectedly")
            ));
        }

        // 8. Unix socket path validation, identity guard, and stale-socket connect error.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
            use std::os::unix::net::UnixListener;

            assert!(unix_socket_identity_unchanged(false, true, 7, 42, 7, 42));
            assert!(!unix_socket_identity_unchanged(true, true, 7, 42, 7, 42));
            assert!(!unix_socket_identity_unchanged(false, false, 7, 42, 7, 42));
            assert!(!unix_socket_identity_unchanged(false, true, 8, 42, 7, 42));
            assert!(!unix_socket_identity_unchanged(false, true, 7, 43, 7, 42));

            assert!(matches!(
                PgStreamConnection::connect_unix_socket(
                    Path::new("/"),
                    0,
                    "munio_app",
                    "munio",
                    "test",
                    PgUnixAuth::Peer,
                ),
                Err(PgStoreError::InvalidInput(ref m)) if m.contains("has no parent directory")
            ));
            assert!(matches!(
                PgStreamConnection::connect_unix_socket(
                    Path::new("/tmp/.."),
                    0,
                    "munio_app",
                    "munio",
                    "test",
                    PgUnixAuth::Peer,
                ),
                Err(PgStoreError::InvalidInput(ref m)) if m.contains("has no socket file name")
            ));

            let tmp_root = std::env::var_os("MUNIO_TEST_TMPDIR")
                .filter(|v| !v.is_empty())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let sock_dir = tmp_root.join(format!("mpw-e-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&sock_dir);
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            if builder.create(&sock_dir).is_ok() {
                let sock_path = sock_dir.join("s.sock");
                if let Ok(listener) = UnixListener::bind(&sock_path) {
                    drop(listener);
                    if let Ok(meta) = std::fs::symlink_metadata(&sock_path) {
                        let err = PgStreamConnection::connect_unix_socket(
                            &sock_path,
                            meta.uid(),
                            "munio_app",
                            "munio",
                            "test",
                            PgUnixAuth::Peer,
                        );
                        assert!(matches!(
                            err,
                            Err(PgStoreError::TransportIo(ref m)) if m.contains("connect unix socket")
                        ));
                    }
                }
                let _ = std::fs::remove_dir_all(&sock_dir);
            }
        }

        Ok(())
    }
}

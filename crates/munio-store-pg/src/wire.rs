//! Pure-Rust PostgreSQL v3.0 wire protocol codec, server version floor gate, connection-pooling
//! probe, and connection trait/transport abstraction.
//!
//! Uses zero third-party network or SQL crates and `#![forbid(unsafe_code)]`. All query arguments
//! in [`PgConnection::query_params`] are transmitted through PostgreSQL's extended query protocol
//! (`Parse`/`Bind`/`Describe`/`Execute`/`Sync`) so runtime values are never interpolated into SQL
//! strings.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::error::PgStoreError;

/// PostgreSQL wire protocol version 3.0 (`(3 << 16) | 0`).
pub const PG_PROTOCOL_V3_0: u32 = 196_608;

/// Hard maximum size in bytes for a single PostgreSQL wire frame (`4 MiB`).
pub const PG_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Default read/write socket timeout for [`TcpPgConnection`].
pub const PG_DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Minimum supported PostgreSQL 15 minor release (`15.20`).
pub const MIN_PG_15_MINOR: u32 = 20;
/// Minimum supported PostgreSQL 16 minor release (`16.16`).
pub const MIN_PG_16_MINOR: u32 = 16;
/// Minimum supported PostgreSQL 17 minor release (`17.12`).
pub const MIN_PG_17_MINOR: u32 = 12;
/// Minimum supported PostgreSQL 18 minor release (`18.7`).
pub const MIN_PG_18_MINOR: u32 = 7;

/// Parsed PostgreSQL server version (`major.minor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PgServerVersion {
    /// Major release line (for example `15`, `16`, `17`, `18`, `19`).
    pub major: u32,
    /// Minor patch release within `major`.
    pub minor: u32,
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
        Ok(Self { major, minor })
    }
}

/// Return `true` iff `version` satisfies the minimum supported PostgreSQL security patch floor:
/// - PostgreSQL 15: `>= 15.20`
/// - PostgreSQL 16: `>= 16.16`
/// - PostgreSQL 17: `>= 17.12`
/// - PostgreSQL 18: `>= 18.7`
/// - PostgreSQL 19+: `>= 19.0`
/// - PostgreSQL `< 15`: rejected unconditionally.
#[must_use]
pub const fn is_postgres_version_supported(version: PgServerVersion) -> bool {
    match version.major {
        15 => version.minor >= MIN_PG_15_MINOR,
        16 => version.minor >= MIN_PG_16_MINOR,
        17 => version.minor >= MIN_PG_17_MINOR,
        18 => version.minor >= MIN_PG_18_MINOR,
        19.. => true,
        _ => false,
    }
}

/// Enforce the minimum supported PostgreSQL security patch floor:
/// - PostgreSQL 15: `>= 15.20`
/// - PostgreSQL 16: `>= 16.16`
/// - PostgreSQL 17: `>= 17.12`
/// - PostgreSQL 18: `>= 18.7`
/// - PostgreSQL 19+: `>= 19.0`
/// - PostgreSQL `< 15`: rejected unconditionally.
///
/// # Errors
///
/// Returns [`PgStoreError::UnsupportedServerVersion`] whenever `version` falls below its release
/// line's minimum security floor.
pub const fn enforce_postgres_version_floor(version: PgServerVersion) -> Result<(), PgStoreError> {
    if is_postgres_version_supported(version) {
        return Ok(());
    }
    let minimum_floor = match version.major {
        16 => "16.16",
        17 => "17.12",
        18 => "18.7",
        _ => "15.20",
    };
    Err(PgStoreError::UnsupportedServerVersion {
        major: version.major,
        minor: version.minor,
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
        let raw = self.get_str(index)?;
        match raw {
            "t" | "true" => Ok(true),
            "f" | "false" => Ok(false),
            _ => Err(PgStoreError::WireProtocol(format!(
                "invalid boolean in column {index} (`{raw}`)"
            ))),
        }
    }
}

/// Result of executing a PostgreSQL query.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryResult {
    /// Decoded rows returned by the query.
    pub rows: Vec<PgRow>,
    /// Server `CommandComplete` tag (for example `"SELECT 1"` or `"INSERT 0 1"`).
    pub command_tag: String,
}

/// Decoded PostgreSQL `ErrorResponse` fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgErrorFields {
    /// Severity (`ERROR`, `FATAL`, `PANIC`).
    pub severity: String,
    /// Five-character SQLSTATE code (`code`).
    pub sqlstate: String,
    /// Primary human-readable error message.
    pub message: String,
    /// Optional detail field.
    pub detail: String,
}

fn checked_frame_len(body_len: usize, overhead: usize, label: &str) -> Result<u32, PgStoreError> {
    let payload_len = body_len
        .checked_add(overhead)
        .filter(|&n| n <= PG_MAX_FRAME_BYTES)
        .ok_or_else(|| PgStoreError::WireProtocol(format!("{label} exceeds frame limit")))?;
    u32::try_from(payload_len)
        .map_err(|_| PgStoreError::WireProtocol(format!("{label} length overflow")))
}

/// Encode a PostgreSQL v3.0 `StartupMessage` setting `user`, `database`, `client_encoding=UTF8`,
/// and `application_name`.
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if any parameter is empty, contains an embedded NUL
/// byte, or overflows frame bounds.
pub fn encode_startup_message(
    user: &str,
    database: &str,
    application_name: &str,
) -> Result<Vec<u8>, PgStoreError> {
    if user.is_empty() || user.as_bytes().contains(&0) {
        return Err(PgStoreError::WireProtocol(
            "invalid PostgreSQL startup user".to_owned(),
        ));
    }
    if database.is_empty() || database.as_bytes().contains(&0) {
        return Err(PgStoreError::WireProtocol(
            "invalid PostgreSQL startup database".to_owned(),
        ));
    }
    if application_name.is_empty() || application_name.as_bytes().contains(&0) {
        return Err(PgStoreError::WireProtocol(
            "invalid PostgreSQL startup application_name".to_owned(),
        ));
    }

    let mut body = Vec::new();
    body.extend_from_slice(&PG_PROTOCOL_V3_0.to_be_bytes());
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0");
    body.extend_from_slice(database.as_bytes());
    body.push(0);
    body.extend_from_slice(b"application_name\0");
    body.extend_from_slice(application_name.as_bytes());
    body.push(0);
    body.extend_from_slice(b"client_encoding\0UTF8\0");
    body.push(0);

    let wire_len = checked_frame_len(body.len(), 4, "startup message")?;
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&wire_len.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Encode a PostgreSQL simple `Query` (`'Q'`) message.
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if `sql` contains a NUL byte or exceeds
/// [`PG_MAX_FRAME_BYTES`].
pub fn encode_simple_query(sql: &str) -> Result<Vec<u8>, PgStoreError> {
    if sql.as_bytes().contains(&0) {
        return Err(PgStoreError::WireProtocol(
            "SQL statement contains embedded NUL byte".to_owned(),
        ));
    }
    let wire_len = checked_frame_len(sql.len(), 5, "SQL query")?;
    let mut frame = Vec::with_capacity(sql.len() + 6);
    frame.push(b'Q');
    frame.extend_from_slice(&wire_len.to_be_bytes());
    frame.extend_from_slice(sql.as_bytes());
    frame.push(0);
    Ok(frame)
}

fn push_framed_message(out: &mut Vec<u8>, tag: u8, body: &[u8]) -> Result<(), PgStoreError> {
    let wire_len = checked_frame_len(body.len(), 4, "wire message")?;
    out.push(tag);
    out.extend_from_slice(&wire_len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

/// Encode a pipelined PostgreSQL extended-query sequence (`Parse`, `Bind`, `Describe`, `Execute`,
/// `Sync`) using the unnamed statement and portal with UTF-8 text parameters.
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if `sql` contains an embedded NUL byte, `params`
/// exceeds `i16::MAX` parameters, or any encoded message exceeds [`PG_MAX_FRAME_BYTES`].
pub fn encode_extended_query(sql: &str, params: &[Option<&str>]) -> Result<Vec<u8>, PgStoreError> {
    if sql.as_bytes().contains(&0) {
        return Err(PgStoreError::WireProtocol(
            "SQL statement contains embedded NUL byte".to_owned(),
        ));
    }
    let param_count = i16::try_from(params.len()).map_err(|_| {
        PgStoreError::WireProtocol("extended query parameter count exceeds i16::MAX".to_owned())
    })?;

    let mut out = Vec::new();

    // Parse ('P'): statement_name ""\0, query\0, num_param_types = 0 (let PG infer OIDs).
    let mut parse_body = Vec::with_capacity(sql.len() + 4);
    parse_body.push(0);
    parse_body.extend_from_slice(sql.as_bytes());
    parse_body.push(0);
    parse_body.extend_from_slice(&0_i16.to_be_bytes());
    push_framed_message(&mut out, b'P', &parse_body)?;

    // Bind ('B'): portal ""\0, statement ""\0, 0 param format codes (all text), param_count,
    // values, 0 result format codes (all text).
    let mut bind_body = Vec::new();
    bind_body.push(0);
    bind_body.push(0);
    bind_body.extend_from_slice(&0_i16.to_be_bytes());
    bind_body.extend_from_slice(&param_count.to_be_bytes());
    for param in params {
        match param {
            None => bind_body.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(value) => {
                let len = i32::try_from(value.len()).map_err(|_| {
                    PgStoreError::WireProtocol("bind parameter exceeds i32::MAX bytes".to_owned())
                })?;
                bind_body.extend_from_slice(&len.to_be_bytes());
                bind_body.extend_from_slice(value.as_bytes());
            }
        }
    }
    bind_body.extend_from_slice(&0_i16.to_be_bytes());
    push_framed_message(&mut out, b'B', &bind_body)?;

    // Describe ('D'): portal 'P', name ""\0.
    push_framed_message(&mut out, b'D', &[b'P', 0])?;

    // Execute ('E'): portal ""\0, max_rows = 0 (unlimited).
    push_framed_message(&mut out, b'E', &[0, 0, 0, 0, 0])?;

    // Sync ('S'): empty body.
    push_framed_message(&mut out, b'S', &[])?;

    Ok(out)
}

/// Encode a PostgreSQL `Terminate` (`'X'`) message.
#[must_use]
pub const fn encode_terminate() -> [u8; 5] {
    [b'X', 0, 0, 0, 4]
}

/// Decode a 5-byte backend message header `(tag, body_len)` validating frame bounds.
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if the encoded length is `< 4` or exceeds
/// [`PG_MAX_FRAME_BYTES`].
pub fn decode_backend_frame_header(header: [u8; 5]) -> Result<(u8, usize), PgStoreError> {
    let tag = header[0];
    let raw_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let frame_len = usize::try_from(raw_len)
        .map_err(|_| PgStoreError::WireProtocol("frame length overflow".to_owned()))?;
    if !(4..=PG_MAX_FRAME_BYTES).contains(&frame_len) {
        return Err(PgStoreError::WireProtocol(format!(
            "invalid backend frame length {frame_len}"
        )));
    }
    Ok((tag, frame_len - 4))
}

/// Decode a PostgreSQL `ErrorResponse` (`'E'`) payload into [`PgErrorFields`].
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if a field is unterminated or not valid UTF-8.
pub fn decode_error_fields(payload: &[u8]) -> Result<PgErrorFields, PgStoreError> {
    let mut severity = String::new();
    let mut sqlstate = String::new();
    let mut message = String::new();
    let mut detail = String::new();

    let mut rest = payload;
    while let Some((&tag, tail)) = rest.split_first() {
        if tag == 0 {
            return Ok(PgErrorFields {
                severity,
                sqlstate,
                message,
                detail,
            });
        }
        let Some(nul_pos) = tail.iter().position(|&b| b == 0) else {
            return Err(PgStoreError::WireProtocol(
                "unterminated PostgreSQL error response field".to_owned(),
            ));
        };
        let value = core::str::from_utf8(&tail[..nul_pos]).map_err(|err| {
            PgStoreError::WireProtocol(format!("invalid UTF-8 in error field: {err}"))
        })?;
        match tag {
            b'V' | b'S' if severity.is_empty() => severity = value.to_owned(),
            b'C' => sqlstate = value.to_owned(),
            b'M' => message = value.to_owned(),
            b'D' => detail = value.to_owned(),
            _ => {}
        }
        rest = &tail[nul_pos + 1..];
    }

    Err(PgStoreError::WireProtocol(
        "PostgreSQL error response missing NUL terminator".to_owned(),
    ))
}

/// Decode a PostgreSQL `DataRow` (`'D'`) payload into a [`PgRow`].
///
/// # Errors
///
/// Returns [`PgStoreError::WireProtocol`] if the payload is truncated, has negative column count,
/// invalid column length, or non-UTF-8 text data.
pub fn decode_data_row(payload: &[u8]) -> Result<PgRow, PgStoreError> {
    if payload.len() < 2 {
        return Err(PgStoreError::WireProtocol(
            "truncated DataRow column count".to_owned(),
        ));
    }
    let col_count = i16::from_be_bytes([payload[0], payload[1]]);
    let col_count = usize::try_from(col_count).map_err(|_| {
        PgStoreError::WireProtocol(format!("negative DataRow column count {col_count}"))
    })?;

    let mut columns = Vec::with_capacity(col_count);
    let mut rest = &payload[2..];
    for _ in 0..col_count {
        if rest.len() < 4 {
            return Err(PgStoreError::WireProtocol(
                "truncated DataRow column length".to_owned(),
            ));
        }
        let col_len = i32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
        rest = &rest[4..];
        if col_len == -1 {
            columns.push(None);
            continue;
        }
        let byte_len = usize::try_from(col_len).map_err(|_| {
            PgStoreError::WireProtocol(format!("invalid negative DataRow column length {col_len}"))
        })?;
        if rest.len() < byte_len {
            return Err(PgStoreError::WireProtocol(
                "truncated DataRow column payload".to_owned(),
            ));
        }
        let text = core::str::from_utf8(&rest[..byte_len]).map_err(|err| {
            PgStoreError::WireProtocol(format!("non-UTF-8 DataRow text value: {err}"))
        })?;
        columns.push(Some(text.to_owned()));
        rest = &rest[byte_len..];
    }
    if !rest.is_empty() {
        return Err(PgStoreError::WireProtocol(
            "trailing unread bytes in DataRow payload".to_owned(),
        ));
    }
    Ok(PgRow::new(columns))
}

/// Decode a NUL-terminated UTF-8 C-string from a wire payload (for example `CommandComplete`).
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

/// Abstraction over a PostgreSQL client connection (live TCP or deterministic adversarial test
/// backend).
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
/// exact same `(pg_backend_pid(), txid_current())` pair before rolling back.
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
    conn.query_simple("BEGIN")?;
    let first = conn.query_simple("SELECT pg_backend_pid()::bigint, txid_current()::bigint");
    let second = conn.query_simple("SELECT pg_backend_pid()::bigint, txid_current()::bigint");
    let rollback = conn.query_simple("ROLLBACK");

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
    let txid1 = row1.get_u64(1)?;
    let pid2 = row2.get_u64(0)?;
    let txid2 = row2.get_u64(1)?;

    if pid1 != pid2 || txid1 != txid2 {
        conn.mark_poisoned();
        return Err(PgStoreError::StatementPoolingRefused);
    }
    Ok(PgBouncerMode::TransactionOrSession)
}

/// Pure-Rust PostgreSQL v3.0 TCP connection implementing [`PgConnection`].
#[derive(Debug)]
pub struct TcpPgConnection {
    stream: TcpStream,
    health: ConnectionHealth,
    backend_pid: u32,
    server_version: Option<PgServerVersion>,
}

impl TcpPgConnection {
    /// Connect to a PostgreSQL v3.0 server at `addr`, perform startup handshake, and enforce
    /// [`enforce_postgres_version_floor`] on the reported `server_version_num`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::TransportIo`], [`PgStoreError::WireProtocol`],
    /// [`PgStoreError::ServerError`], or [`PgStoreError::UnsupportedServerVersion`].
    pub fn connect(
        addr: &str,
        user: &str,
        database: &str,
        application_name: &str,
    ) -> Result<Self, PgStoreError> {
        let stream = TcpStream::connect(addr)
            .map_err(|err| PgStoreError::TransportIo(format!("connect `{addr}` failed: {err}")))?;
        stream
            .set_read_timeout(Some(PG_DEFAULT_IO_TIMEOUT))
            .map_err(|err| PgStoreError::TransportIo(format!("set_read_timeout failed: {err}")))?;
        stream
            .set_write_timeout(Some(PG_DEFAULT_IO_TIMEOUT))
            .map_err(|err| PgStoreError::TransportIo(format!("set_write_timeout failed: {err}")))?;

        let mut conn = Self {
            stream,
            health: ConnectionHealth::Healthy,
            backend_pid: 0,
            server_version: None,
        };
        let startup = encode_startup_message(user, database, application_name)?;
        conn.write_all_checked(&startup)?;
        conn.consume_startup()?;
        let Some(version) = conn.server_version else {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "PostgreSQL server omitted server_version_num during startup".to_owned(),
            ));
        };
        enforce_postgres_version_floor(version)?;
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

    fn consume_startup(&mut self) -> Result<(), PgStoreError> {
        loop {
            let (tag, body) = self.read_frame()?;
            match tag {
                b'R' => {
                    if body.len() < 4 {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(PgStoreError::WireProtocol(
                            "truncated Authentication message".to_owned(),
                        ));
                    }
                    let auth_code = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    if auth_code != 0 {
                        self.health = ConnectionHealth::Poisoned;
                        return Err(PgStoreError::WireProtocol(format!(
                            "unsupported PostgreSQL authentication method code {auth_code}"
                        )));
                    }
                }
                b'S' => {
                    if let Some(nul1) = body.iter().position(|&b| b == 0) {
                        let name = core::str::from_utf8(&body[..nul1]).unwrap_or("");
                        let rest = &body[nul1 + 1..];
                        if name == "server_version_num"
                            && let Ok(val) = decode_cstr(rest)
                        {
                            self.server_version =
                                Some(PgServerVersion::parse_server_version_num(&val)?);
                        }
                    }
                }
                b'K' => {
                    if body.len() >= 4 {
                        self.backend_pid = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    }
                }
                b'Z' => return Ok(()),
                b'E' => {
                    let fields = decode_error_fields(&body)?;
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

        loop {
            let (tag, body) = self.read_frame()?;
            match tag {
                b'D' => rows.push(decode_data_row(&body)?),
                b'C' => command_tag = decode_cstr(&body)?,
                b'E' => {
                    let fields = decode_error_fields(&body)?;
                    if first_error.is_none() {
                        first_error = Some(PgStoreError::ServerError {
                            sqlstate: fields.sqlstate,
                            message: fields.message,
                        });
                    }
                }
                b'Z' => {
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

impl PgConnection for TcpPgConnection {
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

impl Drop for TcpPgConnection {
    fn drop(&mut self) {
        let _ = self.stream.write_all(&encode_terminate());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_postgres_version_floor_rejects_unpatched_lines() {
        let major: u32 = kani::any();
        let minor: u32 = kani::any();
        let version = PgServerVersion { major, minor };
        let allowed = is_postgres_version_supported(version);
        let expected_ok = (major == 15 && minor >= MIN_PG_15_MINOR)
            || (major == 16 && minor >= MIN_PG_16_MINOR)
            || (major == 17 && minor >= MIN_PG_17_MINOR)
            || (major == 18 && minor >= MIN_PG_18_MINOR)
            || major >= 19;
        assert_eq!(allowed, expected_ok);
        kani::cover!(allowed && major == 15);
        kani::cover!(allowed && major == 19);
        kani::cover!(!allowed && major == 15);
        kani::cover!(!allowed && major < 15);
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn version_parser_and_security_floor_cover_all_release_lines() -> Result<(), PgStoreError> {
        assert_eq!(
            PgServerVersion::parse_server_version_num("100000")?,
            PgServerVersion {
                major: 10,
                minor: 0
            }
        );
        assert_eq!(
            PgServerVersion::parse_server_version_num("150020")?,
            PgServerVersion {
                major: 15,
                minor: 20
            }
        );
        assert_eq!(
            PgServerVersion::parse_server_version_num("190000")?,
            PgServerVersion {
                major: 19,
                minor: 0
            }
        );
        assert!(PgServerVersion::parse_server_version_num("90624").is_err());
        assert!(PgServerVersion::parse_server_version_num("not-a-num").is_err());

        for (major, minor, expected_floor) in [
            (14, 99, Some("15.20")),
            (15, 19, Some("15.20")),
            (15, 20, None),
            (16, 15, Some("16.16")),
            (16, 16, None),
            (17, 11, Some("17.12")),
            (17, 12, None),
            (18, 6, Some("18.7")),
            (18, 7, None),
            (19, 0, None),
            (20, 1, None),
        ] {
            let res = enforce_postgres_version_floor(PgServerVersion { major, minor });
            match expected_floor {
                None => assert_eq!(res, Ok(()), "version {major}.{minor}"),
                Some(floor) => assert_eq!(
                    res,
                    Err(PgStoreError::UnsupportedServerVersion {
                        major,
                        minor,
                        minimum_floor: floor,
                    }),
                    "version {major}.{minor}"
                ),
            }
        }
        Ok(())
    }

    #[test]
    fn wire_codecs_encode_and_decode_strictly() -> Result<(), PgStoreError> {
        assert_eq!(PG_MAX_FRAME_BYTES, 4_194_304);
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
        // col 0: "42"
        row_bytes.extend_from_slice(&2_i32.to_be_bytes());
        row_bytes.extend_from_slice(b"42");
        // col 1: NULL
        row_bytes.extend_from_slice(&(-1_i32).to_be_bytes());
        // col 2: "t"
        row_bytes.extend_from_slice(&1_i32.to_be_bytes());
        row_bytes.extend_from_slice(b"t");
        // col 3: "false"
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

        // Zero-column and single-NULL-column boundary DataRows.
        assert_eq!(decode_data_row(&[0, 0])?, PgRow::new(vec![]));
        assert_eq!(
            decode_data_row(&[0, 1, 0xFF, 0xFF, 0xFF, 0xFF])?,
            PgRow::new(vec![None])
        );

        // Malformed DataRow rejection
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
    fn pooling_probe_admits_pinned_transaction_and_refuses_statement_pooling()
    -> Result<(), PgStoreError> {
        let mut healthy = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("101".to_owned()),
                    Some("9001".to_owned()),
                ])]),
                ok_rows(vec![PgRow::new(vec![
                    Some("101".to_owned()),
                    Some("9001".to_owned()),
                ])]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut healthy)?,
            PgBouncerMode::TransactionOrSession
        );
        assert_eq!(healthy.health(), ConnectionHealth::Healthy);

        // Backend PID drift -> StatementPoolingRefused + poisoned.
        let mut drifted_pid = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("101".to_owned()),
                    Some("9001".to_owned()),
                ])]),
                ok_rows(vec![PgRow::new(vec![
                    Some("102".to_owned()),
                    Some("9001".to_owned()),
                ])]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut drifted_pid),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(drifted_pid.health(), ConnectionHealth::Poisoned);
        assert_eq!(
            probe_connection_pooling(&mut drifted_pid),
            Err(PgStoreError::ConnectionPoisoned)
        );

        // Txid drift -> StatementPoolingRefused + poisoned.
        let mut drifted_txid = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("101".to_owned()),
                    Some("9001".to_owned()),
                ])]),
                ok_rows(vec![PgRow::new(vec![
                    Some("101".to_owned()),
                    Some("9002".to_owned()),
                ])]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut drifted_txid),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(drifted_txid.health(), ConnectionHealth::Poisoned);
        Ok(())
    }

    fn push_server_frame(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
        out.push(tag);
        let len = u32::try_from(body.len() + 4).unwrap_or(4);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(body);
    }

    #[test]
    fn tcp_pg_connection_roundtrips_handshake_simple_and_extended_queries()
    -> Result<(), PgStoreError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|err| PgStoreError::TransportIo(err.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|err| PgStoreError::TransportIo(err.to_string()))?;

        let server = thread::spawn(move || -> Option<[u8; 5]> {
            let Ok((mut sock, _)) = listener.accept() else {
                return None;
            };
            // Read StartupMessage header + body.
            let mut len_buf = [0u8; 4];
            if sock.read_exact(&mut len_buf).is_err() {
                return None;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut startup_body = vec![0u8; len.saturating_sub(4)];
            if sock.read_exact(&mut startup_body).is_err() {
                return None;
            }
            // Send AuthenticationOk, ParameterStatus(server_version_num=170012), BackendKeyData, ReadyForQuery.
            let mut reply = Vec::new();
            push_server_frame(&mut reply, b'R', &0_i32.to_be_bytes());
            push_server_frame(&mut reply, b'S', b"server_version_num\x00170012\0");
            let mut key_data = Vec::new();
            key_data.extend_from_slice(&777_u32.to_be_bytes());
            key_data.extend_from_slice(&999_u32.to_be_bytes());
            push_server_frame(&mut reply, b'K', &key_data);
            push_server_frame(&mut reply, b'Z', b"I");
            if sock.write_all(&reply).is_err() {
                return None;
            }

            // Read simple query frame.
            let mut hdr = [0u8; 5];
            if sock.read_exact(&mut hdr).is_err() {
                return None;
            }
            let qlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut qbody = vec![0u8; qlen.saturating_sub(4)];
            if sock.read_exact(&mut qbody).is_err() {
                return None;
            }
            let mut qreply = Vec::new();
            let mut row = Vec::new();
            row.extend_from_slice(&1_i16.to_be_bytes());
            row.extend_from_slice(&2_i32.to_be_bytes());
            row.extend_from_slice(b"ok");
            push_server_frame(&mut qreply, b'D', &row);
            push_server_frame(&mut qreply, b'C', b"SELECT 1\0");
            push_server_frame(&mut qreply, b'Z', b"I");
            if sock.write_all(&qreply).is_err() {
                return None;
            }

            // Read 5 extended frames (P, B, D, E, S) and return ErrorResponse(MU001) + ReadyForQuery.
            for _ in 0..5 {
                if sock.read_exact(&mut hdr).is_err() {
                    return None;
                }
                let flen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                let mut fbody = vec![0u8; flen.saturating_sub(4)];
                if sock.read_exact(&mut fbody).is_err() {
                    return None;
                }
            }
            let mut ereply = Vec::new();
            push_server_frame(&mut ereply, b'1', &[]);
            push_server_frame(&mut ereply, b'2', &[]);
            push_server_frame(&mut ereply, b'E', b"SERROR\0CMU001\0Mmismatch\0\0");
            push_server_frame(&mut ereply, b'Z', b"E");
            if sock.write_all(&ereply).is_err() {
                return None;
            }

            // Expect Terminate frame sent by Drop.
            let mut term = [0u8; 5];
            sock.read_exact(&mut term).ok().map(|()| term)
        });

        let mut conn =
            TcpPgConnection::connect(&addr.to_string(), "munio_app", "munio", "munio-test")?;
        assert_eq!(conn.backend_pid(), 777);
        assert_eq!(
            conn.server_version(),
            Some(PgServerVersion {
                major: 17,
                minor: 12
            })
        );
        let simple_res = conn.query_simple("SELECT 'ok'")?;
        assert_eq!(simple_res.command_tag, "SELECT 1");
        assert_eq!(simple_res.rows[0].get_str(0)?, "ok");

        let ext_err = conn.query_params("SELECT $1", &[Some("v")]);
        assert!(matches!(
            ext_err,
            Err(PgStoreError::ServerError { ref sqlstate, .. }) if sqlstate == "MU001"
        ));

        conn.mark_poisoned();
        assert_eq!(
            conn.query_simple("SELECT 1"),
            Err(PgStoreError::ConnectionPoisoned)
        );
        assert_eq!(
            conn.query_params("SELECT $1", &[Some("x")]),
            Err(PgStoreError::ConnectionPoisoned)
        );
        drop(conn);
        let term = server.join().ok().flatten();
        assert_eq!(term, Some(encode_terminate()));
        Ok(())
    }

    #[test]
    fn wire_decode_cstr_and_pooling_probe_cover_all_error_paths() -> Result<(), PgStoreError> {
        assert!(matches!(
            decode_cstr(b"unterminated"),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert!(matches!(
            decode_cstr(&[0xFF, 0]),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert!(matches!(
            checked_frame_len(PG_MAX_FRAME_BYTES, 4, "frame"),
            Err(PgStoreError::WireProtocol(_))
        ));

        // First query fails -> poisoned + error propagated.
        let mut first_err = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                Err(PgStoreError::TransportIo("first failed".to_owned())),
                ok_rows(vec![]),
                ok_rows(vec![]),
            ],
        };
        assert!(matches!(
            probe_connection_pooling(&mut first_err),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(first_err.health(), ConnectionHealth::Poisoned);

        // Second query fails -> poisoned + error propagated.
        let mut second_err = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("101".to_owned()),
                    Some("9001".to_owned()),
                ])]),
                Err(PgStoreError::TransportIo("second failed".to_owned())),
                ok_rows(vec![]),
            ],
        };
        assert!(matches!(
            probe_connection_pooling(&mut second_err),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(second_err.health(), ConnectionHealth::Poisoned);

        // Rollback fails -> poisoned + error propagated.
        let mut rb_err = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("101".to_owned()),
                    Some("9001".to_owned()),
                ])]),
                ok_rows(vec![PgRow::new(vec![
                    Some("101".to_owned()),
                    Some("9001".to_owned()),
                ])]),
                Err(PgStoreError::TransportIo("rollback failed".to_owned())),
            ],
        };
        assert!(matches!(
            probe_connection_pooling(&mut rb_err),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(rb_err.health(), ConnectionHealth::Poisoned);

        // Empty row1 or row2 -> StatementPoolingRefused + poisoned.
        let mut empty_row1 = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("101".to_owned()),
                    Some("9001".to_owned()),
                ])]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut empty_row1),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(empty_row1.health(), ConnectionHealth::Poisoned);

        let mut empty_row2 = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![
                ok_rows(vec![]),
                ok_rows(vec![PgRow::new(vec![
                    Some("101".to_owned()),
                    Some("9001".to_owned()),
                ])]),
                ok_rows(vec![]),
                ok_rows(vec![]),
            ],
        };
        assert_eq!(
            probe_connection_pooling(&mut empty_row2),
            Err(PgStoreError::StatementPoolingRefused)
        );
        assert_eq!(empty_row2.health(), ConnectionHealth::Poisoned);

        // Exercise remaining MockProbeConn trait methods so test code has no dead lines.
        assert_eq!(empty_row2.backend_pid(), 100);
        assert!(empty_row2.server_version().is_some());
        assert!(empty_row2.query_params("SELECT 1", &[]).is_err());
        let mut exhausted = MockProbeConn {
            health: ConnectionHealth::Healthy,
            responses: vec![],
        };
        assert!(matches!(
            exhausted.query_simple("SELECT 1"),
            Err(PgStoreError::TransportIo(_))
        ));
        Ok(())
    }

    fn run_one_shot_tcp_server(
        raw_reply: Vec<u8>,
    ) -> Result<(String, thread::JoinHandle<()>), PgStoreError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|err| PgStoreError::TransportIo(err.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|err| PgStoreError::TransportIo(err.to_string()))?
            .to_string();
        let handle = thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).is_ok() {
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut startup_body = vec![0u8; len.saturating_sub(4)];
                    let _ = sock.read_exact(&mut startup_body);
                }
                let _ = sock.write_all(&raw_reply);
            }
        });
        Ok((addr, handle))
    }

    #[test]
    fn tcp_pg_connection_rejects_malformed_and_unsupported_startup_and_query_frames()
    -> Result<(), PgStoreError> {
        // 1. Immediate EOF -> TransportIo
        let (addr, h) = run_one_shot_tcp_server(Vec::new())?;
        assert!(matches!(
            TcpPgConnection::connect(&addr, "munio_app", "munio", "app"),
            Err(PgStoreError::TransportIo(_))
        ));
        let _ = h.join();

        // 2. Truncated Authentication frame -> WireProtocol
        let mut reply = Vec::new();
        push_server_frame(&mut reply, b'R', &[0, 0]);
        let (addr, h) = run_one_shot_tcp_server(reply)?;
        assert!(matches!(
            TcpPgConnection::connect(&addr, "munio_app", "munio", "app"),
            Err(PgStoreError::WireProtocol(_))
        ));
        let _ = h.join();

        // 3. Unsupported non-zero auth method (e.g. MD5 = 5) -> WireProtocol
        let mut reply = Vec::new();
        push_server_frame(&mut reply, b'R', &5_i32.to_be_bytes());
        let (addr, h) = run_one_shot_tcp_server(reply)?;
        assert!(matches!(
            TcpPgConnection::connect(&addr, "munio_app", "munio", "app"),
            Err(PgStoreError::WireProtocol(_))
        ));
        let _ = h.join();

        // 4. ErrorResponse during startup -> ServerError
        let mut reply = Vec::new();
        push_server_frame(&mut reply, b'E', b"SFATAL\0C28P01\0Mauth failed\0\0");
        let (addr, h) = run_one_shot_tcp_server(reply)?;
        assert!(matches!(
            TcpPgConnection::connect(&addr, "munio_app", "munio", "app"),
            Err(PgStoreError::ServerError { ref sqlstate, .. }) if sqlstate == "28P01"
        ));
        let _ = h.join();

        // 5. Unexpected startup tag (after benign Notice 'N') -> WireProtocol
        let mut reply = Vec::new();
        push_server_frame(&mut reply, b'N', b"Mnotice\0\0");
        push_server_frame(&mut reply, b'!', &[]);
        let (addr, h) = run_one_shot_tcp_server(reply)?;
        assert!(matches!(
            TcpPgConnection::connect(&addr, "munio_app", "munio", "app"),
            Err(PgStoreError::WireProtocol(_))
        ));
        let _ = h.join();

        // 6. Missing server_version_num -> WireProtocol
        let mut reply = Vec::new();
        push_server_frame(&mut reply, b'R', &0_i32.to_be_bytes());
        push_server_frame(&mut reply, b'Z', b"I");
        let (addr, h) = run_one_shot_tcp_server(reply)?;
        assert!(matches!(
            TcpPgConnection::connect(&addr, "munio_app", "munio", "app"),
            Err(PgStoreError::WireProtocol(_))
        ));
        let _ = h.join();

        // 7. Unpatched PostgreSQL 15.19 -> UnsupportedServerVersion
        let mut reply = Vec::new();
        push_server_frame(&mut reply, b'R', &0_i32.to_be_bytes());
        push_server_frame(&mut reply, b'S', b"server_version_num\x00150019\0");
        push_server_frame(&mut reply, b'Z', b"I");
        let (addr, h) = run_one_shot_tcp_server(reply)?;
        assert!(matches!(
            TcpPgConnection::connect(&addr, "munio_app", "munio", "app"),
            Err(PgStoreError::UnsupportedServerVersion {
                major: 15,
                minor: 19,
                minimum_floor: "15.20",
            })
        ));
        let _ = h.join();

        // 8. Invalid backend header length (< 4) -> WireProtocol
        let (addr, h) = run_one_shot_tcp_server(vec![b'Z', 0, 0, 0, 2])?;
        assert!(matches!(
            TcpPgConnection::connect(&addr, "munio_app", "munio", "app"),
            Err(PgStoreError::WireProtocol(_))
        ));
        let _ = h.join();

        // 9. Truncated frame body -> TransportIo
        let (addr, h) = run_one_shot_tcp_server(vec![b'R', 0, 0, 0, 12, 0, 0])?;
        assert!(matches!(
            TcpPgConnection::connect(&addr, "munio_app", "munio", "app"),
            Err(PgStoreError::TransportIo(_))
        ));
        let _ = h.join();

        // 10. Unexpected query response tag after successful startup -> WireProtocol + poisoned
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|err| PgStoreError::TransportIo(err.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|err| PgStoreError::TransportIo(err.to_string()))?
            .to_string();
        let h = thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).is_ok() {
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut body = vec![0u8; len.saturating_sub(4)];
                    let _ = sock.read_exact(&mut body);
                }
                let mut ok_startup = Vec::new();
                push_server_frame(&mut ok_startup, b'R', &0_i32.to_be_bytes());
                push_server_frame(&mut ok_startup, b'S', b"server_version_num\x00170012\0");
                push_server_frame(&mut ok_startup, b'Z', b"I");
                let _ = sock.write_all(&ok_startup);

                let mut hdr = [0u8; 5];
                if sock.read_exact(&mut hdr).is_ok() {
                    let qlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    let mut qbody = vec![0u8; qlen.saturating_sub(4)];
                    let _ = sock.read_exact(&mut qbody);
                }
                let mut bad_q = Vec::new();
                push_server_frame(&mut bad_q, b'!', &[]);
                let _ = sock.write_all(&bad_q);
            }
        });
        let mut conn = TcpPgConnection::connect(&addr, "munio_app", "munio", "app")?;
        assert!(matches!(
            conn.query_simple("SELECT 1"),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        let _ = h.join();
        Ok(())
    }
}

#![forbid(unsafe_code)]
//! Live PostgreSQL 15/16/17/18/19 row-level security (RLS) conformance harness and offline
//! wire-codec tests for [`munio_contracts::tenancy`] DDL bundles and posture queries.
//!
//! Offline environments run the PostgreSQL v3.0 wire-codec and fail-closed configuration gate
//! unit tests with zero network sockets, while [`live_postgres_rls_conformance`] is explicitly
//! marked `#[ignore]` so ordinary `cargo test` runs report it as ignored rather than passing
//! vacuously. When invoked with `-- --ignored` against a dedicated disposable PostgreSQL instance
//! (`MUNIO_TEST_PG_ADDR`, a `munio_rls_test*` database name, and explicit
//! `MUNIO_ALLOW_DESTRUCTIVE_PG_TEST=1` opt-in; with `MUNIO_REQUIRE_LIVE_PG=1` in CI),
//! [`live_postgres_rls_conformance`] connects to a real PostgreSQL server, resets cluster-wide
//! and database configuration defaults (`ALTER DATABASE ... RESET ALL`, `ALTER ROLE ALL RESET ALL`,
//! `ALTER SYSTEM RESET ALL`, and `pg_reload_conf()`), drops and recreates the test schema and
//! roles, executes every generated [`TenantRlsDdl`] and [`ResolverRlsDdl`] script, asserts
//! byte-for-byte `pg_catalog.pg_get_expr` equality against all four `*_PG_NORMALIZED` constants,
//! validates live runtime row isolation under `SET LOCAL ROLE`, and verifies fail-closed rejection
//! across all required negative posture mutations.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::time::Duration;

use munio_contracts::tenancy::{
    ContextGucStatement, RLS_RESOLVER_DELEGATION_PREDICATE_PG_NORMALIZED,
    RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE_PG_NORMALIZED,
    RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED,
    RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED, ResolverContextGucStatement,
    ResolverLookupScope, ResolverRlsDdl, TenantRlsDdl, validate_table_policy_uniqueness,
};

type TestResult<T = ()> = Result<T, String>;

const PG_PROTOCOL_V3_0: u32 = 196_608;
const PG_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const PG_IO_TIMEOUT: Duration = Duration::from_secs(30);

const TENANT_A: &str = "0193a8b2-7c4d-7e01-8a9b-0123456789aa";
const TENANT_B: &str = "0193a8b2-7c4d-7e01-8a9b-0123456789bb";
const DEVICE_A: &str = "0193a8b2-7c4d-7e01-8a9b-012345678901";
const DEVICE_B: &str = "0193a8b2-7c4d-7e01-8a9b-012345678902";
const DEVICE_CROSS: &str = "0193a8b2-7c4d-7e01-8a9b-012345678903";

const PG_TEST_DATABASE_PREFIX: &str = "munio_rls_test";

#[derive(Debug, Clone, PartialEq, Eq)]
struct LivePgConfig {
    addr: String,
    user: String,
    database: String,
}

fn is_truthy_flag(raw: Option<&str>) -> bool {
    matches!(raw.map(str::trim), Some("1" | "true" | "TRUE"))
}

fn is_safe_test_database_name(database: &str) -> bool {
    database.starts_with(PG_TEST_DATABASE_PREFIX)
        && database
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_expected_pg_major(
    explicit: Option<String>,
    matrix_version: Option<String>,
) -> Result<Option<u32>, String> {
    let raw = explicit
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            matrix_version
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        });
    let Some(raw) = raw else {
        return Ok(None);
    };
    let mut parts = raw.split('.');
    let major_str = parts.next().unwrap_or("");
    let parsed = major_str
        .parse::<u32>()
        .map_err(|err| format!("invalid expected PostgreSQL major version `{raw}`: {err}"))?;
    if parsed == 0 {
        return Err("expected PostgreSQL major version must be non-zero".to_owned());
    }
    for minor_part in parts {
        if minor_part.is_empty() || minor_part.parse::<u32>().is_err() {
            return Err(format!(
                "invalid expected PostgreSQL version component in `{raw}`"
            ));
        }
    }
    Ok(Some(parsed))
}

fn verify_server_version_major(server_version_num: &str, expected_major: u32) -> TestResult {
    let parsed = server_version_num.trim().parse::<u32>().map_err(|err| {
        format!("invalid PostgreSQL server_version_num `{server_version_num}`: {err}")
    })?;
    let actual_major = parsed / 10_000;
    if actual_major != expected_major {
        return Err(format!(
            "PostgreSQL major version mismatch: server_version_num={parsed} (major {actual_major}), expected major {expected_major}"
        ));
    }
    Ok(())
}

fn resolve_live_pg_config(
    addr: Option<String>,
    user: Option<String>,
    database: Option<String>,
    require_live: Option<String>,
    allow_destructive: Option<String>,
) -> Result<Option<LivePgConfig>, String> {
    let required = is_truthy_flag(require_live.as_deref());
    let normalized_addr = addr.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    let Some(addr) = normalized_addr else {
        if required {
            return Err(
                "MUNIO_REQUIRE_LIVE_PG is enabled but MUNIO_TEST_PG_ADDR is unset or empty"
                    .to_owned(),
            );
        }
        return Ok(None);
    };
    let user = user
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "postgres".to_owned());
    let database = database
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| PG_TEST_DATABASE_PREFIX.to_owned());
    if !is_safe_test_database_name(&database) {
        return Err(format!(
            "refusing destructive PostgreSQL RLS conformance setup on database `{database}`: \
             database name must start with `{PG_TEST_DATABASE_PREFIX}` and contain only ASCII \
             alphanumeric, `_`, or `-` characters"
        ));
    }
    if !is_truthy_flag(allow_destructive.as_deref()) {
        return Err(
            "refusing destructive PostgreSQL RLS conformance setup (instance-wide \
             ALTER DATABASE/ALTER ROLE ALL/ALTER SYSTEM RESET ALL + pg_reload_conf(), plus \
             DROP SCHEMA/ROLE) without explicit MUNIO_ALLOW_DESTRUCTIVE_PG_TEST=1 confirming a \
             dedicated disposable PostgreSQL instance"
                .to_owned(),
        );
    }
    Ok(Some(LivePgConfig {
        addr,
        user,
        database,
    }))
}

fn encode_startup_message(user: &str, database: &str) -> Result<Vec<u8>, String> {
    if user.is_empty() || user.as_bytes().contains(&0) {
        return Err("invalid PostgreSQL startup user".to_owned());
    }
    if database.is_empty() || database.as_bytes().contains(&0) {
        return Err("invalid PostgreSQL startup database".to_owned());
    }
    let mut body = Vec::new();
    body.extend_from_slice(&PG_PROTOCOL_V3_0.to_be_bytes());
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0");
    body.extend_from_slice(database.as_bytes());
    body.push(0);
    body.extend_from_slice(b"client_encoding\0UTF8\0");
    body.push(0);

    let total_len = u32::try_from(body.len().saturating_add(4))
        .map_err(|_| "startup message length overflow".to_owned())?;
    let mut frame = Vec::with_capacity(body.len().saturating_add(4));
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

fn encode_simple_query(sql: &str) -> Result<Vec<u8>, String> {
    if sql.as_bytes().contains(&0) {
        return Err("SQL statement contains embedded NUL byte".to_owned());
    }
    let payload_len = sql
        .len()
        .checked_add(5)
        .ok_or_else(|| "SQL statement length overflow".to_owned())?;
    let wire_len =
        u32::try_from(payload_len).map_err(|_| "SQL statement exceeds u32 length".to_owned())?;
    let mut frame = Vec::with_capacity(sql.len().saturating_add(6));
    frame.push(b'Q');
    frame.extend_from_slice(&wire_len.to_be_bytes());
    frame.extend_from_slice(sql.as_bytes());
    frame.push(0);
    Ok(frame)
}

const fn encode_terminate() -> [u8; 5] {
    [b'X', 0, 0, 0, 4]
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PgErrorFields {
    severity: String,
    code: String,
    message: String,
    detail: String,
}

impl PgErrorFields {
    fn format_diagnostic(&self) -> String {
        if self.detail.is_empty() {
            format!("{} [{}]: {}", self.severity, self.code, self.message)
        } else {
            format!(
                "{} [{}]: {} (detail: {})",
                self.severity, self.code, self.message, self.detail
            )
        }
    }
}

fn decode_error_fields(payload: &[u8]) -> Result<PgErrorFields, String> {
    let mut severity = String::new();
    let mut code = String::new();
    let mut message = String::new();
    let mut detail = String::new();

    let mut idx = 0usize;
    while idx < payload.len() {
        let tag = payload[idx];
        idx = idx.saturating_add(1);
        if tag == 0 {
            return Ok(PgErrorFields {
                severity,
                code,
                message,
                detail,
            });
        }
        let Some(rel_nul) = payload[idx..].iter().position(|&b| b == 0) else {
            return Err("unterminated PostgreSQL error response field".to_owned());
        };
        let end = idx.saturating_add(rel_nul);
        let value = std::str::from_utf8(&payload[idx..end])
            .map_err(|err| format!("invalid UTF-8 in PostgreSQL error field: {err}"))?;
        match tag {
            b'S' | b'V' if severity.is_empty() => severity = value.to_owned(),
            b'C' => code = value.to_owned(),
            b'M' => message = value.to_owned(),
            b'D' => detail = value.to_owned(),
            _ => {}
        }
        idx = end.saturating_add(1);
    }

    Err("missing NUL terminator in PostgreSQL error response".to_owned())
}

fn decode_data_row(payload: &[u8]) -> Result<Vec<Option<String>>, String> {
    if payload.len() < 2 {
        return Err("truncated PostgreSQL DataRow header".to_owned());
    }
    let col_count = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    let mut cols = Vec::with_capacity(col_count);
    let mut idx = 2usize;

    for _ in 0..col_count {
        let len_end = idx
            .checked_add(4)
            .ok_or_else(|| "DataRow offset overflow".to_owned())?;
        if len_end > payload.len() {
            return Err("truncated PostgreSQL DataRow column length".to_owned());
        }
        let raw_len = i32::from_be_bytes([
            payload[idx],
            payload[idx + 1],
            payload[idx + 2],
            payload[idx + 3],
        ]);
        idx = len_end;

        if raw_len == -1 {
            cols.push(None);
            continue;
        }
        let byte_len = usize::try_from(raw_len)
            .map_err(|_| format!("invalid negative PostgreSQL DataRow length: {raw_len}"))?;
        let val_end = idx
            .checked_add(byte_len)
            .ok_or_else(|| "DataRow value offset overflow".to_owned())?;
        if val_end > payload.len() {
            return Err("truncated PostgreSQL DataRow column payload".to_owned());
        }
        let text = std::str::from_utf8(&payload[idx..val_end])
            .map_err(|err| format!("invalid UTF-8 in PostgreSQL DataRow column: {err}"))?;
        cols.push(Some(text.to_owned()));
        idx = val_end;
    }

    if idx != payload.len() {
        return Err(format!(
            "trailing bytes in PostgreSQL DataRow: {} unread",
            payload.len().saturating_sub(idx)
        ));
    }

    Ok(cols)
}

#[derive(Debug)]
enum PgQueryError {
    Sql(PgErrorFields),
    Transport(String),
}

impl PgQueryError {
    fn into_string(self) -> String {
        match self {
            Self::Sql(err) => err.format_diagnostic(),
            Self::Transport(msg) => msg,
        }
    }
}

struct PgConn {
    stream: TcpStream,
}

impl PgConn {
    fn connect(cfg: &LivePgConfig) -> Result<Self, String> {
        let stream = TcpStream::connect(&cfg.addr)
            .map_err(|err| format!("failed to connect to PostgreSQL at {}: {err}", cfg.addr))?;
        stream
            .set_read_timeout(Some(PG_IO_TIMEOUT))
            .map_err(|err| format!("failed to set read timeout: {err}"))?;
        stream
            .set_write_timeout(Some(PG_IO_TIMEOUT))
            .map_err(|err| format!("failed to set write timeout: {err}"))?;

        let mut conn = Self { stream };
        let startup = encode_startup_message(&cfg.user, &cfg.database)?;
        conn.stream
            .write_all(&startup)
            .map_err(|err| format!("failed to send PostgreSQL startup frame: {err}"))?;

        loop {
            let (tag, payload) = conn.read_frame()?;
            match tag {
                b'R' => {
                    if payload.len() < 4 {
                        return Err("truncated PostgreSQL Authentication frame".to_owned());
                    }
                    let auth_code =
                        i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if auth_code != 0 {
                        return Err(format!(
                            "unsupported PostgreSQL authentication code {auth_code}; expected trust auth (0)"
                        ));
                    }
                }
                b'S' | b'K' | b'N' => {}
                b'Z' => return Ok(conn),
                b'E' => {
                    let err = decode_error_fields(&payload)?;
                    return Err(format!(
                        "PostgreSQL rejected startup: {}",
                        err.format_diagnostic()
                    ));
                }
                other => {
                    return Err(format!(
                        "unexpected PostgreSQL startup message tag 0x{other:02x}"
                    ));
                }
            }
        }
    }

    fn read_frame(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut header = [0u8; 5];
        self.stream
            .read_exact(&mut header)
            .map_err(|err| format!("failed to read PostgreSQL message header: {err}"))?;
        let tag = header[0];
        let raw_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        if raw_len < 4 {
            return Err(format!("invalid PostgreSQL message length {raw_len}"));
        }
        let payload_len = usize::try_from(raw_len - 4)
            .map_err(|_| "PostgreSQL message length conversion overflow".to_owned())?;
        if payload_len > PG_MAX_FRAME_BYTES {
            return Err(format!(
                "PostgreSQL frame length {payload_len} exceeds cap {PG_MAX_FRAME_BYTES}"
            ));
        }
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            self.stream
                .read_exact(&mut payload)
                .map_err(|err| format!("failed to read PostgreSQL message body: {err}"))?;
        }
        Ok((tag, payload))
    }

    fn query(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>, PgQueryError> {
        let frame = encode_simple_query(sql).map_err(PgQueryError::Transport)?;
        self.stream
            .write_all(&frame)
            .map_err(|err| PgQueryError::Transport(format!("failed to send SQL query: {err}")))?;

        let mut rows = Vec::new();
        let mut first_sql_err: Option<PgErrorFields> = None;

        loop {
            let (tag, payload) = self.read_frame().map_err(PgQueryError::Transport)?;
            match tag {
                b'D' => {
                    let row = decode_data_row(&payload).map_err(PgQueryError::Transport)?;
                    rows.push(row);
                }
                b'E' => {
                    let parsed = decode_error_fields(&payload).map_err(PgQueryError::Transport)?;
                    if first_sql_err.is_none() {
                        first_sql_err = Some(parsed);
                    }
                }
                b'T' | b'C' | b'I' | b'N' | b'S' | b'A' => {}
                b'Z' => {
                    if let Some(err) = first_sql_err {
                        return Err(PgQueryError::Sql(err));
                    }
                    return Ok(rows);
                }
                other => {
                    return Err(PgQueryError::Transport(format!(
                        "unexpected PostgreSQL query response tag 0x{other:02x}"
                    )));
                }
            }
        }
    }

    fn exec(&mut self, sql: &str) -> TestResult {
        self.query(sql)
            .map(|_| ())
            .map_err(|err| format!("SQL failed: {}\nQuery: {sql}", err.into_string()))
    }

    fn query_scalar(&mut self, sql: &str) -> Result<String, String> {
        let rows = self
            .query(sql)
            .map_err(|err| format!("scalar query failed: {}\nQuery: {sql}", err.into_string()))?;
        if rows.len() != 1 || rows[0].len() != 1 {
            return Err(format!(
                "expected 1x1 result, got {} rows (first row cols: {}) for query: {sql}",
                rows.len(),
                rows.first().map_or(0, Vec::len)
            ));
        }
        rows[0][0]
            .clone()
            .ok_or_else(|| format!("expected non-NULL scalar for query: {sql}"))
    }

    fn query_bool(&mut self, sql: &str) -> Result<bool, String> {
        let val = self.query_scalar(sql)?;
        match val.as_str() {
            "t" => Ok(true),
            "f" => Ok(false),
            other => Err(format!(
                "unexpected PostgreSQL boolean literal `{other}` for query: {sql}"
            )),
        }
    }

    fn query_optional_scalar(&mut self, sql: &str) -> Result<Option<String>, String> {
        let rows = self
            .query(sql)
            .map_err(|err| format!("scalar query failed: {}\nQuery: {sql}", err.into_string()))?;
        if rows.len() != 1 || rows[0].len() != 1 {
            return Err(format!(
                "expected 1x1 result, got {} rows (first row cols: {}) for query: {sql}",
                rows.len(),
                rows.first().map_or(0, Vec::len)
            ));
        }
        Ok(rows[0][0].clone())
    }
}

impl Drop for PgConn {
    fn drop(&mut self) {
        let _ = self.stream.write_all(&encode_terminate());
    }
}

fn assert_pg_expr_exact(
    conn: &mut PgConn,
    schema: &str,
    table: &str,
    policy_name: &str,
    expected_using: &str,
    expected_with_check: Option<&str>,
) -> TestResult {
    let sql = format!(
        "SELECT pg_catalog.pg_get_expr(pol.polqual, pol.polrelid), \
         COALESCE(pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid), '') \
         FROM pg_catalog.pg_policy pol \
         JOIN pg_catalog.pg_class c ON c.oid = pol.polrelid \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = '{schema}' AND c.relname = '{table}' AND pol.polname = '{policy_name}';"
    );
    let rows = conn
        .query(&sql)
        .map_err(|err| format!("pg_get_expr lookup failed: {}", err.into_string()))?;
    if rows.len() != 1 || rows[0].len() != 2 {
        return Err(format!(
            "expected exactly 1 pg_policy row for {schema}.{table}.{policy_name}, got {}",
            rows.len()
        ));
    }
    let actual_using = rows[0][0]
        .as_deref()
        .ok_or_else(|| format!("polqual is NULL for {schema}.{table}.{policy_name}"))?;
    if actual_using != expected_using {
        return Err(format!(
            "pg_get_expr(polqual) mismatch for {schema}.{table}.{policy_name}:\n  actual:   {actual_using}\n  expected: {expected_using}"
        ));
    }
    let actual_check = rows[0][1].as_deref().unwrap_or("");
    match expected_with_check {
        Some(expected) if actual_check != expected => {
            return Err(format!(
                "pg_get_expr(polwithcheck) mismatch for {schema}.{table}.{policy_name}:\n  actual:   {actual_check}\n  expected: {expected}"
            ));
        }
        None if !actual_check.is_empty() => {
            return Err(format!(
                "expected NULL polwithcheck for {schema}.{table}.{policy_name}, got: {actual_check}"
            ));
        }
        _ => {}
    }
    Ok(())
}

fn assert_posture(conn: &mut PgConn, label: &str, sql: &str, expected: bool) -> TestResult {
    let actual = conn.query_bool(sql)?;
    if actual != expected {
        return Err(format!(
            "posture check `{label}` returned {actual}, expected {expected}"
        ));
    }
    Ok(())
}

fn assert_mutation_fails_posture(
    conn: &mut PgConn,
    label: &str,
    mutation_sql: &str,
    checks: &[(&str, &str)],
) -> TestResult {
    conn.exec("BEGIN;")?;
    let outcome = (|| -> TestResult {
        conn.exec(mutation_sql)?;
        for &(check_name, check_sql) in checks {
            assert_posture(conn, &format!("{label} -> {check_name}"), check_sql, false)?;
        }
        Ok(())
    })();
    let rollback_res = conn.exec("ROLLBACK;");
    outcome?;
    rollback_res
}

fn assert_sql_rejected(
    conn: &mut PgConn,
    label: &str,
    setup_sql: &str,
    failing_sql: &str,
    expected_sqlstate: &str,
) -> TestResult {
    conn.exec("BEGIN;")?;
    let outcome = (|| -> TestResult {
        if !setup_sql.is_empty() {
            conn.exec(setup_sql)?;
        }
        match conn.query(failing_sql) {
            Ok(_) => Err(format!(
                "`{label}` unexpectedly succeeded (expected SQLSTATE {expected_sqlstate})"
            )),
            Err(PgQueryError::Sql(err)) => {
                if err.code != expected_sqlstate {
                    Err(format!(
                        "`{label}` failed with unexpected SQLSTATE {} (expected {expected_sqlstate}): {}",
                        err.code,
                        err.format_diagnostic()
                    ))
                } else {
                    Ok(())
                }
            }
            Err(PgQueryError::Transport(msg)) => {
                Err(format!("`{label}` failed with transport error: {msg}"))
            }
        }
    })();
    let rollback_res = conn.exec("ROLLBACK;");
    outcome?;
    rollback_res
}

fn verify_runtime_isolation(conn: &mut PgConn) -> TestResult {
    // Seed rows as superuser/owner before exercising non-owner RLS roles.
    conn.exec(&format!(
        "INSERT INTO munio.tenants (tenant_id, slug, display_name) VALUES \
         ('{TENANT_A}', 'alpha', 'Alpha Hospital'), \
         ('{TENANT_B}', 'beta', 'Beta Clinic'); \
         INSERT INTO munio.devices (device_id, tenant_id, hostname) VALUES \
         ('{DEVICE_A}', '{TENANT_A}', 'ws-alpha-01'), \
         ('{DEVICE_B}', '{TENANT_B}', 'ws-beta-01'); \
         INSERT INTO munio.principal_bindings (tenant_id, principal_id, issuer, subject) VALUES \
         ('{TENANT_A}', 'alice@alpha.invalid', 'oidc.alpha.invalid', 'alice'), \
         ('{TENANT_B}', 'bob@beta.invalid', 'oidc.beta.invalid', 'bob'); \
         INSERT INTO munio.delegations (grantor_tenant_id, delegation_id, grantee_tenant_id) VALUES \
         ('{TENANT_A}', 'del-001', '{TENANT_B}'), \
         ('{TENANT_B}', 'del-002', '{TENANT_A}');"
    ))?;

    // 1. Application role with unset / empty tenant GUC fails closed to zero rows.
    conn.exec("BEGIN; SET LOCAL ROLE munio_app;")?;
    let unset_count = conn.query_scalar("SELECT count(*)::text FROM munio.devices;")?;
    assert_eq!(unset_count, "0", "unset tenant_id must return 0 rows");
    conn.exec("SELECT set_config('munio.tenant_id', '', true);")?;
    let empty_count = conn.query_scalar("SELECT count(*)::text FROM munio.devices;")?;
    assert_eq!(empty_count, "0", "empty tenant_id must fail closed cleanly");
    conn.exec(&format!(
        "SELECT set_config('munio.tenant_id', '{TENANT_A}', true);"
    ))?;
    let alpha_host = conn.query_scalar("SELECT hostname FROM munio.devices;")?;
    assert_eq!(alpha_host, "ws-alpha-01");
    conn.exec("ROLLBACK;")?;

    // 2. Application role cross-tenant INSERT rejected by WITH CHECK (42501).
    assert_sql_rejected(
        conn,
        "app_role cross-tenant INSERT",
        &format!(
            "SET LOCAL ROLE munio_app; SELECT set_config('munio.tenant_id', '{TENANT_A}', true);"
        ),
        &format!(
            "INSERT INTO munio.devices (device_id, tenant_id, hostname) \
             VALUES ('{DEVICE_CROSS}', '{TENANT_B}', 'cross-tenant');"
        ),
        "42501",
    )?;

    // 3. Application role TRUNCATE rejected by privilege boundary (42501).
    assert_sql_rejected(
        conn,
        "app_role TRUNCATE",
        "SET LOCAL ROLE munio_app;",
        "TRUNCATE TABLE munio.devices;",
        "42501",
    )?;

    // 4. Resolver role tenant discovery (unset, UUID mode, stale-GUC fail-closed, slug mode).
    conn.exec("BEGIN; SET LOCAL ROLE munio_resolver;")?;
    let res_unset = conn.query_scalar("SELECT count(*)::text FROM munio.tenants;")?;
    assert_eq!(res_unset, "0", "unset resolver GUCs must return 0 rows");

    conn.exec(&format!(
        "SELECT set_config('munio.resolver_lookup_mode', 'tenant_by_id', true); \
         SELECT set_config('munio.resolver_tenant_id', '{TENANT_A}', true); \
         SELECT set_config('munio.resolver_tenant_slug', '', true);"
    ))?;
    let by_id_slug = conn.query_scalar("SELECT slug FROM munio.tenants;")?;
    assert_eq!(by_id_slug, "alpha");

    // Stale inactive GUC must fail closed to 0 rows.
    conn.exec("SELECT set_config('munio.resolver_tenant_slug', 'beta', true);")?;
    let stale_guc_count = conn.query_scalar("SELECT count(*)::text FROM munio.tenants;")?;
    assert_eq!(
        stale_guc_count, "0",
        "simultaneous id and slug GUCs must fail closed"
    );

    conn.exec(
        "SELECT set_config('munio.resolver_lookup_mode', 'tenant_by_slug', true); \
         SELECT set_config('munio.resolver_tenant_id', '', true); \
         SELECT set_config('munio.resolver_tenant_slug', 'beta', true);",
    )?;
    let by_slug_id = conn.query_scalar("SELECT tenant_id::text FROM munio.tenants;")?;
    assert_eq!(by_slug_id, TENANT_B);

    // Principal binding lookup by exact 4-tuple.
    conn.exec(&format!(
        "SELECT set_config('munio.resolver_tenant_id', '{TENANT_A}', true); \
         SELECT set_config('munio.resolver_principal_id', 'alice@alpha.invalid', true); \
         SELECT set_config('munio.resolver_principal_issuer', 'oidc.alpha.invalid', true); \
         SELECT set_config('munio.resolver_principal_subject', 'alice', true);"
    ))?;
    let pb_count = conn.query_scalar("SELECT count(*)::text FROM munio.principal_bindings;")?;
    assert_eq!(pb_count, "1");
    conn.exec("SELECT set_config('munio.resolver_principal_issuer', 'oidc.other.invalid', true);")?;
    let pb_wrong_issuer =
        conn.query_scalar("SELECT count(*)::text FROM munio.principal_bindings;")?;
    assert_eq!(pb_wrong_issuer, "0");

    // Delegation lookup by exact (grantor_tenant_id, delegation_id).
    conn.exec(&format!(
        "SELECT set_config('munio.resolver_tenant_id', '{TENANT_A}', true); \
         SELECT set_config('munio.resolver_delegation_id', 'del-001', true);"
    ))?;
    let del_grantee =
        conn.query_scalar("SELECT grantee_tenant_id::text FROM munio.delegations;")?;
    assert_eq!(del_grantee, TENANT_B);
    conn.exec("SELECT set_config('munio.resolver_delegation_id', 'del-002', true);")?;
    let del_mismatch = conn.query_scalar("SELECT count(*)::text FROM munio.delegations;")?;
    assert_eq!(del_mismatch, "0");
    conn.exec("ROLLBACK;")?;

    // 5. Resolver role write operations rejected by read-only table grants (42501).
    assert_sql_rejected(
        conn,
        "resolver_role INSERT",
        "SET LOCAL ROLE munio_resolver;",
        &format!(
            "INSERT INTO munio.tenants (tenant_id, slug, display_name) \
             VALUES ('{DEVICE_CROSS}', 'gamma', 'Gamma');"
        ),
        "42501",
    )?;
    assert_sql_rejected(
        conn,
        "resolver_role DELETE",
        "SET LOCAL ROLE munio_resolver;",
        "DELETE FROM munio.tenants;",
        "42501",
    )?;

    Ok(())
}

fn verify_negative_posture_mutations(
    conn: &mut PgConn,
    devices_tenant_ddl: &TenantRlsDdl,
    tenants_resolver_ddl: &ResolverRlsDdl,
) -> TestResult {
    let app_posture = devices_tenant_ddl.rls_posture_check_sql();
    let res_posture = tenants_resolver_ddl.rls_posture_check_sql();
    let disjoint = tenants_resolver_ddl.role_disjointness_check_sql();

    // 1. BYPASSRLS (direct + inherited on both app_role and resolver_role).
    assert_mutation_fails_posture(
        conn,
        "direct BYPASSRLS on munio_app",
        "ALTER ROLE munio_app BYPASSRLS;",
        &[
            ("app_posture", &app_posture),
            ("role_disjointness", &disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "direct BYPASSRLS on munio_resolver",
        "ALTER ROLE munio_resolver BYPASSRLS;",
        &[
            ("role_disjointness", &disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "inherited BYPASSRLS on munio_app",
        "CREATE ROLE test_bypass_parent NOLOGIN NOSUPERUSER BYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; \
         GRANT test_bypass_parent TO munio_app;",
        &[
            ("app_posture", &app_posture),
            ("role_disjointness", &disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "inherited BYPASSRLS on munio_resolver",
        "CREATE ROLE test_bypass_res NOLOGIN NOSUPERUSER BYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; \
         GRANT test_bypass_res TO munio_resolver;",
        &[
            ("role_disjointness", &disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;

    // 1b. CREATEROLE, REPLICATION, and CREATEDB (direct + MEMBER-reachable parent on both
    // runtime roles).
    for (attr, parent_prefix) in [
        ("CREATEROLE", "test_createrole"),
        ("REPLICATION", "test_replication"),
        ("CREATEDB", "test_createdb"),
    ] {
        assert_mutation_fails_posture(
            conn,
            &format!("direct {attr} on munio_app"),
            &format!("ALTER ROLE munio_app {attr};"),
            &[
                ("app_posture", &app_posture),
                ("role_disjointness", &disjoint),
                ("resolver_posture", &res_posture),
            ],
        )?;
        assert_mutation_fails_posture(
            conn,
            &format!("direct {attr} on munio_resolver"),
            &format!("ALTER ROLE munio_resolver {attr};"),
            &[
                ("role_disjointness", &disjoint),
                ("resolver_posture", &res_posture),
            ],
        )?;
        assert_mutation_fails_posture(
            conn,
            &format!("inherited {attr} on munio_app"),
            &format!(
                "CREATE ROLE {parent_prefix}_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; \
                 ALTER ROLE {parent_prefix}_app {attr}; \
                 GRANT {parent_prefix}_app TO munio_app;"
            ),
            &[
                ("app_posture", &app_posture),
                ("role_disjointness", &disjoint),
                ("resolver_posture", &res_posture),
            ],
        )?;
        assert_mutation_fails_posture(
            conn,
            &format!("inherited {attr} on munio_resolver"),
            &format!(
                "CREATE ROLE {parent_prefix}_res NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; \
                 ALTER ROLE {parent_prefix}_res {attr}; \
                 GRANT {parent_prefix}_res TO munio_resolver;"
            ),
            &[
                ("role_disjointness", &disjoint),
                ("resolver_posture", &res_posture),
            ],
        )?;
    }

    // 2. Owner-role membership (direct ownership + inherited membership in schema owner).
    assert_mutation_fails_posture(
        conn,
        "direct table ownership by munio_app",
        "ALTER TABLE munio.devices OWNER TO munio_app;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "inherited owner membership for munio_app",
        "GRANT munio_schema_owner TO munio_app;",
        &[
            ("app_posture", &app_posture),
            ("role_disjointness", &disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "inherited owner membership for munio_resolver",
        "GRANT munio_schema_owner TO munio_resolver;",
        &[
            ("role_disjointness", &disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;

    // 3. PUBLIC grants (table-level and column-level).
    assert_mutation_fails_posture(
        conn,
        "PUBLIC table SELECT grant on devices",
        "GRANT SELECT ON TABLE munio.devices TO PUBLIC;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "PUBLIC column SELECT grant on devices",
        "GRANT SELECT (hostname) ON TABLE munio.devices TO PUBLIC;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "PUBLIC table SELECT grant on tenants",
        "GRANT SELECT ON TABLE munio.tenants TO PUBLIC;",
        &[("resolver_posture", &res_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "PUBLIC column INSERT grant on tenants",
        "GRANT INSERT (slug) ON TABLE munio.tenants TO PUBLIC;",
        &[("resolver_posture", &res_posture)],
    )?;

    // 4. Member-role grants (SET ROLE escape via alternate member role + cross-role membership).
    assert_mutation_fails_posture(
        conn,
        "member-role table grant for munio_app",
        "CREATE ROLE test_shadow_app NOLOGIN NOSUPERUSER NOBYPASSRLS; \
         GRANT test_shadow_app TO munio_app; \
         GRANT SELECT ON TABLE munio.devices TO test_shadow_app;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "member-role column grant for munio_app",
        "CREATE ROLE test_shadow_app_col NOLOGIN NOSUPERUSER NOBYPASSRLS; \
         GRANT test_shadow_app_col TO munio_app; \
         GRANT SELECT (hostname) ON TABLE munio.devices TO test_shadow_app_col;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "member-role table grant for munio_resolver",
        "CREATE ROLE test_shadow_res NOLOGIN NOSUPERUSER NOBYPASSRLS; \
         GRANT test_shadow_res TO munio_resolver; \
         GRANT SELECT ON TABLE munio.tenants TO test_shadow_res;",
        &[("resolver_posture", &res_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "role overlap GRANT munio_app TO munio_resolver",
        "GRANT munio_app TO munio_resolver;",
        &[
            ("role_disjointness", &disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;

    // 5. Extra unexpected policies (app role, resolver role, PUBLIC).
    assert_mutation_fails_posture(
        conn,
        "extra policy on devices for munio_app",
        "CREATE POLICY extra_app_pol ON munio.devices AS PERMISSIVE FOR SELECT TO munio_app USING (true);",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "extra policy on devices for PUBLIC",
        "CREATE POLICY extra_pub_pol ON munio.devices AS PERMISSIVE FOR SELECT TO PUBLIC USING (true);",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "extra policy on tenants for munio_resolver",
        "CREATE POLICY extra_res_pol ON munio.tenants AS PERMISSIVE FOR SELECT TO munio_resolver USING (true);",
        &[("resolver_posture", &res_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "extra policy on tenants for PUBLIC",
        "CREATE POLICY extra_res_pub_pol ON munio.tenants AS PERMISSIVE FOR SELECT TO PUBLIC USING (true);",
        &[("resolver_posture", &res_posture)],
    )?;

    // 6. Partitioned tables: parent (relkind = 'p') AND child partition (relispartition = true).
    let parent_app_ddl = TenantRlsDdl::new(
        "munio",
        "events_part",
        "munio_app",
        "events_parent_restrictive",
        "events_parent_permissive",
    )
    .map_err(|err| format!("parent TenantRlsDdl failed: {err}"))?;
    let child_app_ddl = TenantRlsDdl::new(
        "munio",
        "events_part_0",
        "munio_app",
        "events_child_restrictive",
        "events_child_permissive",
    )
    .map_err(|err| format!("child TenantRlsDdl failed: {err}"))?;
    let parent_res_ddl = ResolverRlsDdl::new(
        "munio",
        "events_part",
        "munio_resolver",
        "munio_app",
        "events_parent_res_restrictive",
        "events_parent_res_permissive",
        ResolverLookupScope::TenantDiscovery,
    )
    .map_err(|err| format!("parent ResolverRlsDdl failed: {err}"))?;
    let child_res_ddl = ResolverRlsDdl::new(
        "munio",
        "events_part_0",
        "munio_resolver",
        "munio_app",
        "events_child_res_restrictive",
        "events_child_res_permissive",
        ResolverLookupScope::TenantDiscovery,
    )
    .map_err(|err| format!("child ResolverRlsDdl failed: {err}"))?;

    let part_setup = format!(
        "CREATE TABLE munio.events_part (tenant_id uuid NOT NULL, slug text NOT NULL) \
         PARTITION BY HASH (tenant_id); \
         ALTER TABLE munio.events_part OWNER TO munio_schema_owner; \
         CREATE TABLE munio.events_part_0 PARTITION OF munio.events_part \
         FOR VALUES WITH (MODULUS 1, REMAINDER 0); \
         ALTER TABLE munio.events_part_0 OWNER TO munio_schema_owner; \
         REVOKE ALL ON TABLE munio.events_part, munio.events_part_0 FROM PUBLIC; \
         GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE munio.events_part, munio.events_part_0 TO munio_app; \
         {}\n{}\n{}\n{}",
        parent_app_ddl.to_sql_script(),
        child_app_ddl.to_sql_script(),
        parent_res_ddl.to_sql_script(),
        child_res_ddl.to_sql_script(),
    );
    let p_app_posture = parent_app_ddl.rls_posture_check_sql();
    let c_app_posture = child_app_ddl.rls_posture_check_sql();
    let p_res_disjoint = parent_res_ddl.role_disjointness_check_sql();
    let c_res_disjoint = child_res_ddl.role_disjointness_check_sql();
    let p_res_posture = parent_res_ddl.rls_posture_check_sql();
    let c_res_posture = child_res_ddl.rls_posture_check_sql();
    assert_mutation_fails_posture(
        conn,
        "partitioned parent and child tables rejected fail-closed",
        &part_setup,
        &[
            ("parent_app_posture", &p_app_posture),
            ("child_app_posture", &c_app_posture),
            ("parent_res_disjointness", &p_res_disjoint),
            ("child_res_disjointness", &c_res_disjoint),
            ("parent_res_posture", &p_res_posture),
            ("child_res_posture", &c_res_posture),
        ],
    )?;

    // 7. Missing FORCE ROW LEVEL SECURITY / DISABLE ROW LEVEL SECURITY.
    assert_mutation_fails_posture(
        conn,
        "NO FORCE ROW LEVEL SECURITY on devices",
        "ALTER TABLE munio.devices NO FORCE ROW LEVEL SECURITY;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "DISABLE ROW LEVEL SECURITY on devices",
        "ALTER TABLE munio.devices DISABLE ROW LEVEL SECURITY;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "NO FORCE ROW LEVEL SECURITY on tenants",
        "ALTER TABLE munio.tenants NO FORCE ROW LEVEL SECURITY;",
        &[("resolver_posture", &res_posture)],
    )?;

    // 8. RLS-exempt privileges on app_role and write privileges on resolver_role.
    assert_mutation_fails_posture(
        conn,
        "TRUNCATE granted to munio_app",
        "GRANT TRUNCATE ON TABLE munio.devices TO munio_app;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "REFERENCES granted to munio_app",
        "GRANT REFERENCES ON TABLE munio.devices TO munio_app;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "TRIGGER granted to munio_app",
        "GRANT TRIGGER ON TABLE munio.devices TO munio_app;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "column REFERENCES granted to munio_app",
        "GRANT REFERENCES (tenant_id) ON TABLE munio.devices TO munio_app;",
        &[("app_posture", &app_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "table INSERT granted to munio_resolver",
        "GRANT INSERT ON TABLE munio.tenants TO munio_resolver;",
        &[("resolver_posture", &res_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "column UPDATE granted to munio_resolver",
        "GRANT UPDATE (slug) ON TABLE munio.tenants TO munio_resolver;",
        &[("resolver_posture", &res_posture)],
    )?;

    // 9. Schema ownership and schema CREATE privilege escalations (direct, PUBLIC, inherited, and
    //    NOINHERIT SET ROLE reachability).
    assert_mutation_fails_posture(
        conn,
        "direct schema ownership by munio_app",
        "ALTER SCHEMA munio OWNER TO munio_app;",
        &[
            ("app_posture", &app_posture),
            ("resolver_disjointness", &c_res_disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "direct schema ownership by munio_resolver",
        "ALTER SCHEMA munio OWNER TO munio_resolver;",
        &[
            ("resolver_disjointness", &c_res_disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "indirect schema ownership via member role for munio_app",
        "CREATE ROLE test_schema_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; \
         ALTER SCHEMA munio OWNER TO test_schema_owner; \
         GRANT test_schema_owner TO munio_app;",
        &[
            ("app_posture", &app_posture),
            ("resolver_disjointness", &c_res_disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "indirect schema ownership via member role for munio_resolver",
        "CREATE ROLE test_schema_owner_res NOLOGIN NOSUPERUSER NOBYPASSRLS; \
         ALTER SCHEMA munio OWNER TO test_schema_owner_res; \
         GRANT test_schema_owner_res TO munio_resolver;",
        &[
            ("resolver_disjointness", &c_res_disjoint),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "direct schema CREATE granted to munio_app",
        "GRANT CREATE ON SCHEMA munio TO munio_app;",
        &[
            ("app_posture", &app_posture),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "direct schema CREATE granted to munio_resolver",
        "GRANT CREATE ON SCHEMA munio TO munio_resolver;",
        &[("resolver_posture", &res_posture)],
    )?;
    assert_mutation_fails_posture(
        conn,
        "PUBLIC schema CREATE granted on munio schema",
        "GRANT CREATE ON SCHEMA munio TO PUBLIC;",
        &[
            ("app_posture", &app_posture),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "inherited and NOINHERIT member schema CREATE for munio_app",
        "ALTER ROLE munio_app NOINHERIT; \
         CREATE ROLE test_schema_creator_app NOLOGIN NOSUPERUSER NOBYPASSRLS; \
         GRANT CREATE ON SCHEMA munio TO test_schema_creator_app; \
         GRANT test_schema_creator_app TO munio_app;",
        &[
            ("app_posture", &app_posture),
            ("resolver_posture", &res_posture),
        ],
    )?;
    assert_mutation_fails_posture(
        conn,
        "inherited and NOINHERIT member schema CREATE for munio_resolver",
        "ALTER ROLE munio_resolver NOINHERIT; \
         CREATE ROLE test_schema_creator_res NOLOGIN NOSUPERUSER NOBYPASSRLS; \
         GRANT CREATE ON SCHEMA munio TO test_schema_creator_res; \
         GRANT test_schema_creator_res TO munio_resolver;",
        &[("resolver_posture", &res_posture)],
    )?;

    Ok(())
}

fn connect_as_role(cfg: &LivePgConfig, role: &str) -> Result<PgConn, String> {
    PgConn::connect(&LivePgConfig {
        addr: cfg.addr.clone(),
        user: role.to_owned(),
        database: cfg.database.clone(),
    })
}

fn panic_payload_summary(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_owned()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

fn run_with_cleanup_value<T, F, C>(state: &mut T, body: F, cleanup: C) -> TestResult
where
    F: FnOnce(&mut T) -> TestResult,
    C: FnOnce(&mut T) -> TestResult,
{
    match catch_unwind(AssertUnwindSafe(|| body(state))) {
        Ok(outcome) => {
            let cleanup_res = cleanup(state);
            match (outcome, cleanup_res) {
                (Ok(()), Ok(())) => Ok(()),
                (Err(body_err), Ok(())) => Err(body_err),
                (Ok(()), Err(cleanup_err)) => Err(cleanup_err),
                (Err(body_err), Err(cleanup_err)) => {
                    Err(format!("{body_err}; cleanup also failed: {cleanup_err}"))
                }
            }
        }
        Err(panic_payload) => {
            let cleanup_res = cleanup(state);
            if let Err(cleanup_err) = cleanup_res {
                let original = panic_payload_summary(panic_payload.as_ref());
                resume_unwind(Box::new(format!(
                    "body panicked (`{original}`) and cleanup also failed: {cleanup_err}"
                )));
            }
            resume_unwind(panic_payload);
        }
    }
}

fn run_with_cleanup<F, C>(conn: &mut PgConn, body: F, cleanup: C) -> TestResult
where
    F: FnOnce(&mut PgConn) -> TestResult,
    C: FnOnce(&mut PgConn) -> TestResult,
{
    run_with_cleanup_value(conn, body, cleanup)
}

fn assert_all_canonical_gucs_unset(conn: &mut PgConn, label: &str) -> TestResult {
    for guc in ContextGucStatement::ALL
        .iter()
        .map(|stmt| stmt.guc_name())
        .chain(
            ResolverContextGucStatement::ALL
                .iter()
                .map(|stmt| stmt.guc_name()),
        )
    {
        let observed = conn.query_scalar(&format!(
            "SELECT COALESCE(current_setting('{guc}', true), '');"
        ))?;
        if !observed.is_empty() {
            return Err(format!(
                "{label}: expected canonical GUC `{guc}` to be unset/empty, observed `{observed}`"
            ));
        }
    }
    Ok(())
}

fn wait_for_setting_on_conn(
    conn: &mut PgConn,
    label: &str,
    guc: &str,
    expected: Option<&str>,
) -> TestResult {
    let query = format!("SELECT COALESCE(current_setting('{guc}', true), '');");
    let target = expected.unwrap_or("");
    let mut last_observed = String::new();
    for _ in 0..40 {
        let observed = conn.query_scalar(&query)?;
        if observed == target {
            return Ok(());
        }
        last_observed = observed;
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "timed out waiting for `{label}` `{guc}` to equal `{target}` (last observed: `{last_observed}`)"
    ))
}

fn wait_for_fresh_setting(
    cfg: &LivePgConfig,
    role: &str,
    guc: &str,
    expected: Option<&str>,
) -> TestResult {
    let query = format!("SELECT COALESCE(current_setting('{guc}', true), '');");
    let target = expected.unwrap_or("");
    let mut last_observed = String::new();
    for _ in 0..40 {
        let mut fresh = connect_as_role(cfg, role)?;
        let observed = fresh.query_scalar(&query)?;
        if observed == target {
            return Ok(());
        }
        last_observed = observed;
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "timed out waiting for fresh `{role}` session `{guc}` to equal `{target}` (last observed: `{last_observed}`)"
    ))
}

fn verify_fresh_session_defaults_and_reset(
    conn: &mut PgConn,
    cfg: &LivePgConfig,
    devices_tenant_ddl: &TenantRlsDdl,
    tenants_resolver_ddl: &ResolverRlsDdl,
) -> TestResult {
    let app_posture = devices_tenant_ddl.rls_posture_check_sql();
    let res_posture = tenants_resolver_ddl.rls_posture_check_sql();
    let disjoint = tenants_resolver_ddl.role_disjointness_check_sql();
    let db = &cfg.database;

    // 1. Default-free fresh runtime sessions (`munio_app` and `munio_resolver`):
    //    - start with zero `munio.*` defaults and zero visible rows,
    //    - execute posture checks directly under their least-privilege role without extra grants,
    //    - observe bound rows strictly inside explicit transactions, and
    //    - revert automatically on COMMIT, ROLLBACK, RESET ALL, and DISCARD ALL.
    {
        let mut app_conn = connect_as_role(cfg, "munio_app")?;
        let initial_tenant = app_conn.query_optional_scalar(
            "SELECT NULLIF(current_setting('munio.tenant_id', true), '');",
        )?;
        assert_eq!(
            initial_tenant, None,
            "fresh munio_app session must start with unset munio.tenant_id"
        );
        assert_eq!(
            app_conn.query_scalar("SELECT count(*)::text FROM munio.devices;")?,
            "0"
        );
        assert_posture(
            &mut app_conn,
            "fresh munio_app self-executed app_posture",
            &app_posture,
            true,
        )?;

        app_conn.exec(&format!(
            "BEGIN; \
             SELECT set_config('munio.tenant_id', '{TENANT_A}', true); \
             SELECT set_config('munio.principal_id', 'alice@alpha.invalid', true); \
             SELECT set_config('munio.delegation_id', '', true);"
        ))?;
        assert_eq!(
            app_conn.query_scalar("SELECT hostname FROM munio.devices;")?,
            "ws-alpha-01"
        );
        app_conn.exec("COMMIT;")?;
        assert_eq!(
            app_conn.query_scalar("SELECT count(*)::text FROM munio.devices;")?,
            "0",
            "transaction-local tenant binding must reset after COMMIT"
        );

        app_conn.exec(&format!(
            "BEGIN; SELECT set_config('munio.tenant_id', '{TENANT_B}', true);"
        ))?;
        assert_eq!(
            app_conn.query_scalar("SELECT hostname FROM munio.devices;")?,
            "ws-beta-01"
        );
        app_conn.exec("ROLLBACK;")?;
        assert_eq!(
            app_conn.query_scalar("SELECT count(*)::text FROM munio.devices;")?,
            "0",
            "transaction-local tenant binding must reset after ROLLBACK"
        );

        app_conn.exec("RESET ALL;")?;
        assert_all_canonical_gucs_unset(&mut app_conn, "post-RESET munio_app")?;
        assert_eq!(
            app_conn.query_scalar("SELECT count(*)::text FROM munio.devices;")?,
            "0"
        );
        assert_posture(
            &mut app_conn,
            "post-RESET munio_app app_posture",
            &app_posture,
            true,
        )?;

        app_conn.exec(&format!(
            "BEGIN; SELECT set_config('munio.tenant_id', '{TENANT_A}', true);"
        ))?;
        assert_eq!(
            app_conn.query_scalar("SELECT hostname FROM munio.devices;")?,
            "ws-alpha-01"
        );
        app_conn.exec("COMMIT;")?;
        app_conn.exec("DISCARD ALL;")?;
        assert_all_canonical_gucs_unset(&mut app_conn, "post-DISCARD munio_app")?;
        assert_eq!(
            app_conn.query_scalar("SELECT count(*)::text FROM munio.devices;")?,
            "0"
        );
        assert_posture(
            &mut app_conn,
            "post-DISCARD munio_app app_posture",
            &app_posture,
            true,
        )?;
    }

    {
        let mut res_conn = connect_as_role(cfg, "munio_resolver")?;
        assert_eq!(
            res_conn.query_scalar("SELECT count(*)::text FROM munio.tenants;")?,
            "0"
        );
        assert_posture(
            &mut res_conn,
            "fresh munio_resolver self-executed disjoint",
            &disjoint,
            true,
        )?;
        assert_posture(
            &mut res_conn,
            "fresh munio_resolver self-executed res_posture",
            &res_posture,
            true,
        )?;

        res_conn.exec(&format!(
            "BEGIN; \
             SELECT set_config('munio.resolver_lookup_mode', 'tenant_by_id', true); \
             SELECT set_config('munio.resolver_tenant_id', '{TENANT_A}', true); \
             SELECT set_config('munio.resolver_tenant_slug', '', true);"
        ))?;
        assert_eq!(
            res_conn.query_scalar("SELECT slug FROM munio.tenants;")?,
            "alpha"
        );
        res_conn.exec("COMMIT;")?;
        assert_eq!(
            res_conn.query_scalar("SELECT count(*)::text FROM munio.tenants;")?,
            "0",
            "transaction-local resolver binding must reset after COMMIT"
        );
        res_conn.exec("DISCARD ALL;")?;
        assert_posture(
            &mut res_conn,
            "post-DISCARD munio_resolver res_posture",
            &res_posture,
            true,
        )?;
    }

    // 2. Positive control: unrelated non-`munio.*` database/role/cluster defaults (including
    //    `setrole = 0` entries) must NOT trigger false positives or OID-0 lookup errors.
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec(&format!(
                "ALTER DATABASE \"{db}\" SET statement_timeout = '30s';"
            ))?;
            conn.exec("ALTER ROLE munio_app SET work_mem = '8MB';")?;
            conn.exec("ALTER ROLE ALL SET lock_timeout = '10s';")?;

            assert_posture(
                conn,
                "non-munio defaults admin app_posture",
                &app_posture,
                true,
            )?;
            assert_posture(conn, "non-munio defaults admin disjoint", &disjoint, true)?;
            assert_posture(
                conn,
                "non-munio defaults admin res_posture",
                &res_posture,
                true,
            )?;

            let mut fresh_app = connect_as_role(cfg, "munio_app")?;
            assert_eq!(
                fresh_app.query_scalar("SELECT count(*)::text FROM munio.devices;")?,
                "0"
            );
            assert_posture(
                &mut fresh_app,
                "non-munio defaults fresh app_posture",
                &app_posture,
                true,
            )?;
            Ok(())
        },
        |conn| {
            conn.exec(&format!("ALTER DATABASE \"{db}\" RESET statement_timeout;"))?;
            conn.exec("ALTER ROLE munio_app RESET work_mem;")?;
            conn.exec("ALTER ROLE ALL RESET lock_timeout;")
        },
    )?;

    // 3. Negative case: `ALTER ROLE munio_app SET munio.tenant_id`.
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec(&format!(
                "ALTER ROLE munio_app SET munio.tenant_id = '{TENANT_A}';"
            ))?;
            assert_posture(
                conn,
                "role default tenant_id admin app_posture",
                &app_posture,
                false,
            )?;
            assert_posture(
                conn,
                "role default tenant_id admin disjoint",
                &disjoint,
                false,
            )?;
            assert_posture(
                conn,
                "role default tenant_id admin res_posture",
                &res_posture,
                false,
            )?;

            let mut fresh_app = connect_as_role(cfg, "munio_app")?;
            assert_eq!(
                fresh_app.query_scalar("SELECT hostname FROM munio.devices;")?,
                "ws-alpha-01",
                "fresh munio_app session demonstrates pre-populated default hazard"
            );
            assert_posture(
                &mut fresh_app,
                "role default tenant_id fresh app_posture",
                &app_posture,
                false,
            )?;
            Ok(())
        },
        |conn| conn.exec("ALTER ROLE munio_app RESET munio.tenant_id;"),
    )?;
    {
        let mut fresh_app = connect_as_role(cfg, "munio_app")?;
        assert_eq!(
            fresh_app.query_scalar("SELECT count(*)::text FROM munio.devices;")?,
            "0"
        );
        assert_posture(
            &mut fresh_app,
            "post-reset role tenant_id app_posture",
            &app_posture,
            true,
        )?;
    }

    // 4. Negative case: `ALTER ROLE munio_app IN DATABASE <db> SET munio.principal_id`.
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec(&format!(
                "ALTER ROLE munio_app IN DATABASE \"{db}\" SET munio.principal_id = 'alice@alpha.invalid';"
            ))?;
            assert_posture(
                conn,
                "role+db default principal_id app_posture",
                &app_posture,
                false,
            )?;
            assert_posture(
                conn,
                "role+db default principal_id disjoint",
                &disjoint,
                false,
            )?;
            assert_posture(
                conn,
                "role+db default principal_id res_posture",
                &res_posture,
                false,
            )?;

            let mut fresh_app = connect_as_role(cfg, "munio_app")?;
            assert_eq!(
                fresh_app.query_scalar("SELECT current_setting('munio.principal_id', true);")?,
                "alice@alpha.invalid"
            );
            assert_posture(
                &mut fresh_app,
                "role+db default principal_id fresh app_posture",
                &app_posture,
                false,
            )?;
            Ok(())
        },
        |conn| {
            conn.exec(&format!(
                "ALTER ROLE munio_app IN DATABASE \"{db}\" RESET munio.principal_id;"
            ))
        },
    )?;

    // 5. Negative case: empty-string `munio.*` default is also forbidden.
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec("ALTER ROLE munio_app SET munio.delegation_id = '';")?;
            assert_posture(
                conn,
                "empty-string munio default app_posture",
                &app_posture,
                false,
            )?;
            assert_posture(
                conn,
                "empty-string munio default disjoint",
                &disjoint,
                false,
            )?;
            assert_posture(
                conn,
                "empty-string munio default res_posture",
                &res_posture,
                false,
            )?;
            Ok(())
        },
        |conn| conn.exec("ALTER ROLE munio_app RESET munio.delegation_id;"),
    )?;

    // 6. Negative case: `ALTER DATABASE <db> SET munio.tenant_id`.
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec(&format!(
                "ALTER DATABASE \"{db}\" SET munio.tenant_id = '{TENANT_A}';"
            ))?;
            assert_posture(
                conn,
                "database default tenant_id admin app_posture",
                &app_posture,
                false,
            )?;
            assert_posture(
                conn,
                "database default tenant_id admin disjoint",
                &disjoint,
                false,
            )?;
            assert_posture(
                conn,
                "database default tenant_id admin res_posture",
                &res_posture,
                false,
            )?;

            let mut fresh_app = connect_as_role(cfg, "munio_app")?;
            assert_eq!(
                fresh_app.query_scalar("SELECT hostname FROM munio.devices;")?,
                "ws-alpha-01"
            );
            assert_posture(
                &mut fresh_app,
                "database default tenant_id fresh app_posture",
                &app_posture,
                false,
            )?;
            Ok(())
        },
        |conn| conn.exec(&format!("ALTER DATABASE \"{db}\" RESET munio.tenant_id;")),
    )?;

    // 7. Negative case: `ALTER ROLE ALL SET munio.delegation_id` (`setdatabase = 0, setrole = 0`).
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec("ALTER ROLE ALL SET munio.delegation_id = 'del-001';")?;
            assert_posture(
                conn,
                "all-roles default delegation_id app_posture",
                &app_posture,
                false,
            )?;
            assert_posture(
                conn,
                "all-roles default delegation_id disjoint",
                &disjoint,
                false,
            )?;
            assert_posture(
                conn,
                "all-roles default delegation_id res_posture",
                &res_posture,
                false,
            )?;

            let mut fresh_res = connect_as_role(cfg, "munio_resolver")?;
            assert_eq!(
                fresh_res.query_scalar("SELECT current_setting('munio.delegation_id', true);")?,
                "del-001"
            );
            assert_posture(
                &mut fresh_res,
                "all-roles default delegation_id fresh res_posture",
                &res_posture,
                false,
            )?;
            Ok(())
        },
        |conn| conn.exec("ALTER ROLE ALL RESET munio.delegation_id;"),
    )?;

    // 8. Negative case: `ALTER ROLE munio_resolver SET munio.resolver_lookup_mode` and
    //    `ALTER ROLE munio_resolver IN DATABASE <db> SET munio.resolver_tenant_id`.
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec(
                "ALTER ROLE munio_resolver SET munio.resolver_lookup_mode = 'tenant_by_id';",
            )?;
            assert_posture(
                conn,
                "resolver role default mode disjoint",
                &disjoint,
                false,
            )?;
            assert_posture(
                conn,
                "resolver role default mode res_posture",
                &res_posture,
                false,
            )?;

            let mut fresh_res = connect_as_role(cfg, "munio_resolver")?;
            assert_eq!(
                fresh_res
                    .query_scalar("SELECT current_setting('munio.resolver_lookup_mode', true);")?,
                "tenant_by_id"
            );
            assert_posture(
                &mut fresh_res,
                "resolver role default mode fresh res_posture",
                &res_posture,
                false,
            )?;
            Ok(())
        },
        |conn| conn.exec("ALTER ROLE munio_resolver RESET munio.resolver_lookup_mode;"),
    )?;
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec(&format!(
                "ALTER ROLE munio_resolver IN DATABASE \"{db}\" SET munio.resolver_tenant_id = '{TENANT_A}';"
            ))?;
            assert_posture(
                conn,
                "resolver role+db default tenant_id disjoint",
                &disjoint,
                false,
            )?;
            assert_posture(
                conn,
                "resolver role+db default tenant_id res_posture",
                &res_posture,
                false,
            )?;
            Ok(())
        },
        |conn| {
            conn.exec(&format!(
                "ALTER ROLE munio_resolver IN DATABASE \"{db}\" RESET munio.resolver_tenant_id;"
            ))
        },
    )?;

    // 9. Negative case: MEMBER-reachable parent and login-member role defaults (both directions).
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec(
                "CREATE ROLE test_default_parent NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; \
                 GRANT test_default_parent TO munio_app;",
            )?;
            conn.exec(&format!(
                "ALTER ROLE test_default_parent SET munio.tenant_id = '{TENANT_A}';"
            ))?;
            assert_posture(conn, "parent role default app_posture", &app_posture, false)?;
            assert_posture(conn, "parent role default disjoint", &disjoint, false)?;
            assert_posture(conn, "parent role default res_posture", &res_posture, false)?;
            Ok(())
        },
        |conn| {
            conn.exec("REVOKE test_default_parent FROM munio_app;")?;
            conn.exec("DROP ROLE IF EXISTS test_default_parent;")
        },
    )?;
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec(
                "CREATE ROLE test_default_login LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; \
                 GRANT munio_app TO test_default_login;",
            )?;
            conn.exec(&format!(
                "ALTER ROLE test_default_login SET munio.tenant_id = '{TENANT_A}';"
            ))?;
            assert_posture(
                conn,
                "login-member role default app_posture",
                &app_posture,
                false,
            )?;
            assert_posture(conn, "login-member role default disjoint", &disjoint, false)?;
            assert_posture(
                conn,
                "login-member role default res_posture",
                &res_posture,
                false,
            )?;

            let mut fresh_login = connect_as_role(cfg, "test_default_login")?;
            assert_eq!(
                fresh_login.query_scalar("SELECT hostname FROM munio.devices;")?,
                "ws-alpha-01"
            );
            assert_posture(
                &mut fresh_login,
                "login-member role default fresh app_posture",
                &app_posture,
                false,
            )?;
            Ok(())
        },
        |conn| {
            conn.exec("REVOKE munio_app FROM test_default_login;")?;
            conn.exec("DROP ROLE IF EXISTS test_default_login;")
        },
    )?;
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec(
                "CREATE ROLE test_default_res_parent NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; \
                 GRANT test_default_res_parent TO munio_resolver;",
            )?;
            conn.exec(&format!(
                "ALTER ROLE test_default_res_parent SET munio.resolver_tenant_id = '{TENANT_A}';"
            ))?;
            assert_posture(
                conn,
                "resolver parent role default disjoint",
                &disjoint,
                false,
            )?;
            assert_posture(
                conn,
                "resolver parent role default res_posture",
                &res_posture,
                false,
            )?;
            Ok(())
        },
        |conn| {
            conn.exec("REVOKE test_default_res_parent FROM munio_resolver;")?;
            conn.exec("DROP ROLE IF EXISTS test_default_res_parent;")
        },
    )?;

    // 10. Negative case: leaked session-scoped (non-local) `SET munio.*` on reused application
    //     and resolver connections is caught via executing-session `current_setting(..., true)`
    //     (despite PostgreSQL's `GUC_NO_SHOW_ALL` hiding of unregistered custom placeholder
    //     variables from `pg_settings`) and cleared independently by `RESET ALL` alone and by
    //     `DISCARD ALL` alone on separately dirtied sessions.
    for (reset_label, reset_sql) in [("RESET ALL", "RESET ALL;"), ("DISCARD ALL", "DISCARD ALL;")] {
        let mut dirty_app = connect_as_role(cfg, "munio_app")?;
        dirty_app.exec(&format!(
            "SET munio.tenant_id = '{TENANT_A}'; SET munio.principal_id = 'alice@alpha.invalid';"
        ))?;
        assert_eq!(
            dirty_app.query_scalar("SELECT hostname FROM munio.devices;")?,
            "ws-alpha-01"
        );
        assert_posture(
            &mut dirty_app,
            &format!("leaked session SET ({reset_label}) app_posture"),
            &app_posture,
            false,
        )?;
        assert_posture(
            &mut dirty_app,
            &format!("leaked session SET ({reset_label}) disjoint"),
            &disjoint,
            false,
        )?;
        assert_posture(
            &mut dirty_app,
            &format!("leaked session SET ({reset_label}) res_posture"),
            &res_posture,
            false,
        )?;
        dirty_app.exec(reset_sql)?;
        assert_all_canonical_gucs_unset(
            &mut dirty_app,
            &format!("post-{reset_label} leaked app session"),
        )?;
        assert_eq!(
            dirty_app.query_scalar("SELECT count(*)::text FROM munio.devices;")?,
            "0"
        );
        assert_posture(
            &mut dirty_app,
            &format!("post-{reset_label} leaked session app_posture"),
            &app_posture,
            true,
        )?;
    }
    for (reset_label, reset_sql) in [("RESET ALL", "RESET ALL;"), ("DISCARD ALL", "DISCARD ALL;")] {
        let mut dirty_res = connect_as_role(cfg, "munio_resolver")?;
        dirty_res.exec(&format!(
            "SET munio.resolver_lookup_mode = 'tenant_by_id'; SET munio.resolver_tenant_id = '{TENANT_A}';"
        ))?;
        assert_eq!(
            dirty_res.query_scalar("SELECT slug FROM munio.tenants;")?,
            "alpha"
        );
        assert_posture(
            &mut dirty_res,
            &format!("leaked resolver session SET ({reset_label}) disjoint"),
            &disjoint,
            false,
        )?;
        assert_posture(
            &mut dirty_res,
            &format!("leaked resolver session SET ({reset_label}) res_posture"),
            &res_posture,
            false,
        )?;
        assert_posture(
            &mut dirty_res,
            &format!("leaked resolver session SET ({reset_label}) app_posture"),
            &app_posture,
            false,
        )?;
        dirty_res.exec(reset_sql)?;
        assert_all_canonical_gucs_unset(
            &mut dirty_res,
            &format!("post-{reset_label} leaked resolver session"),
        )?;
        assert_eq!(
            dirty_res.query_scalar("SELECT count(*)::text FROM munio.tenants;")?,
            "0"
        );
        assert_posture(
            &mut dirty_res,
            &format!("post-{reset_label} leaked resolver session disjoint"),
            &disjoint,
            true,
        )?;
        assert_posture(
            &mut dirty_res,
            &format!("post-{reset_label} leaked resolver session res_posture"),
            &res_posture,
            true,
        )?;
    }

    // 11. Negative case: cluster-wide `ALTER SYSTEM SET munio.tenant_id` + reload (each sent as
    //     a separate autocommitted simple query because ALTER SYSTEM cannot run in a tx block).
    run_with_cleanup(
        conn,
        |conn| {
            conn.exec(&format!("ALTER SYSTEM SET munio.tenant_id = '{TENANT_A}';"))?;
            conn.exec("SELECT pg_reload_conf();")?;
            wait_for_fresh_setting(cfg, "munio_app", "munio.tenant_id", Some(TENANT_A))?;

            let mut fresh_app = connect_as_role(cfg, "munio_app")?;
            assert_eq!(
                fresh_app.query_scalar("SELECT hostname FROM munio.devices;")?,
                "ws-alpha-01"
            );
            assert_posture(
                &mut fresh_app,
                "ALTER SYSTEM default fresh app_posture",
                &app_posture,
                false,
            )?;
            assert_posture(
                &mut fresh_app,
                "ALTER SYSTEM default fresh disjoint",
                &disjoint,
                false,
            )?;
            assert_posture(
                &mut fresh_app,
                "ALTER SYSTEM default fresh res_posture",
                &res_posture,
                false,
            )?;
            Ok(())
        },
        |conn| {
            conn.exec("ALTER SYSTEM RESET munio.tenant_id;")?;
            conn.exec("SELECT pg_reload_conf();")?;
            wait_for_fresh_setting(cfg, "munio_app", "munio.tenant_id", None)?;
            wait_for_setting_on_conn(conn, "admin conn", "munio.tenant_id", None)
        },
    )?;

    // Final positive verification on clean fresh runtime connections.
    {
        let mut fresh_app = connect_as_role(cfg, "munio_app")?;
        assert_eq!(
            fresh_app.query_scalar("SELECT count(*)::text FROM munio.devices;")?,
            "0"
        );
        assert_posture(
            &mut fresh_app,
            "final clean fresh app_posture",
            &app_posture,
            true,
        )?;
        let mut fresh_res = connect_as_role(cfg, "munio_resolver")?;
        assert_eq!(
            fresh_res.query_scalar("SELECT count(*)::text FROM munio.tenants;")?,
            "0"
        );
        assert_posture(
            &mut fresh_res,
            "final clean fresh disjoint",
            &disjoint,
            true,
        )?;
        assert_posture(
            &mut fresh_res,
            "final clean fresh res_posture",
            &res_posture,
            true,
        )?;
    }

    Ok(())
}

#[test]
fn pg_wire_startup_and_query_encoding_roundtrip() -> TestResult {
    let startup = encode_startup_message("postgres", "munio_rls_test")?;
    assert!(startup.len() > 8);
    let len = u32::from_be_bytes([startup[0], startup[1], startup[2], startup[3]]);
    assert_eq!(
        usize::try_from(len).map_err(|e| e.to_string())?,
        startup.len()
    );
    let proto = u32::from_be_bytes([startup[4], startup[5], startup[6], startup[7]]);
    assert_eq!(proto, PG_PROTOCOL_V3_0);
    assert!(startup.ends_with(b"client_encoding\0UTF8\0\0"));

    assert!(encode_startup_message("", "db").is_err());
    assert!(encode_startup_message("pg\0bad", "db").is_err());
    assert!(encode_startup_message("pg", "").is_err());
    assert!(encode_startup_message("pg", "db\0bad").is_err());

    let query = encode_simple_query("SELECT 1;")?;
    assert_eq!(query[0], b'Q');
    let qlen = u32::from_be_bytes([query[1], query[2], query[3], query[4]]);
    assert_eq!(
        usize::try_from(qlen).map_err(|e| e.to_string())?,
        query.len() - 1
    );
    assert_eq!(&query[5..], b"SELECT 1;\0");
    assert!(encode_simple_query("SELECT \0;").is_err());

    assert_eq!(encode_terminate(), [b'X', 0, 0, 0, 4]);
    Ok(())
}

#[test]
fn pg_wire_data_row_and_error_response_decoding() -> TestResult {
    let mut row_bytes = Vec::new();
    row_bytes.extend_from_slice(&3u16.to_be_bytes());
    row_bytes.extend_from_slice(&1i32.to_be_bytes());
    row_bytes.extend_from_slice(b"t");
    row_bytes.extend_from_slice(&(-1i32).to_be_bytes());
    row_bytes.extend_from_slice(&0i32.to_be_bytes());

    let decoded = decode_data_row(&row_bytes)?;
    assert_eq!(
        decoded,
        vec![Some("t".to_owned()), None, Some(String::new())]
    );

    assert!(decode_data_row(&[0]).is_err());
    assert!(decode_data_row(&[0, 1, 0, 0]).is_err());
    assert!(decode_data_row(&[0, 1, 0xFF, 0xFF, 0xFF, 0xFE]).is_err());
    assert!(decode_data_row(&[0, 1, 0, 0, 0, 5, b'a']).is_err());
    assert!(decode_data_row(&[0, 0, b'x']).is_err());

    let err_payload = b"SERROR\0C42501\0Mpermission denied\0Drole lacks privilege\0\0";
    let parsed = decode_error_fields(err_payload)?;
    assert_eq!(parsed.severity, "ERROR");
    assert_eq!(parsed.code, "42501");
    assert_eq!(parsed.message, "permission denied");
    assert_eq!(parsed.detail, "role lacks privilege");
    assert!(parsed.format_diagnostic().contains("42501"));

    assert!(decode_error_fields(b"SERROR").is_err());
    assert!(decode_error_fields(b"SERROR\0").is_err());
    Ok(())
}

#[test]
fn pg_conformance_env_gate_fails_closed_when_required_without_addr() -> TestResult {
    assert_eq!(resolve_live_pg_config(None, None, None, None, None)?, None);
    assert_eq!(
        resolve_live_pg_config(
            Some("  ".to_owned()),
            None,
            None,
            Some("0".to_owned()),
            None,
        )?,
        None
    );
    assert!(resolve_live_pg_config(None, None, None, Some("1".to_owned()), None).is_err());
    assert!(
        resolve_live_pg_config(
            Some(String::new()),
            None,
            None,
            Some("true".to_owned()),
            None,
        )
        .is_err()
    );

    // Destructive setup guard: reject missing/false opt-in even when addr and test DB are valid.
    assert!(
        resolve_live_pg_config(
            Some("127.0.0.1:5432".to_owned()),
            None,
            Some("munio_rls_test".to_owned()),
            Some("1".to_owned()),
            None,
        )
        .is_err()
    );
    assert!(
        resolve_live_pg_config(
            Some("127.0.0.1:5432".to_owned()),
            None,
            Some("munio_rls_test".to_owned()),
            Some("1".to_owned()),
            Some("0".to_owned()),
        )
        .is_err()
    );

    // Destructive setup guard: reject non-test database names even when opt-in is enabled.
    for bad_db in [
        "postgres",
        "munio",
        "munio_prod",
        "munio_rls_test;DROP",
        "other_munio_rls_test",
    ] {
        assert!(
            resolve_live_pg_config(
                Some("127.0.0.1:5432".to_owned()),
                None,
                Some(bad_db.to_owned()),
                Some("1".to_owned()),
                Some("1".to_owned()),
            )
            .is_err(),
            "non-test database `{bad_db}` must be rejected"
        );
    }

    let cfg = resolve_live_pg_config(
        Some("127.0.0.1:5432".to_owned()),
        None,
        None,
        Some("1".to_owned()),
        Some("1".to_owned()),
    )?
    .ok_or_else(|| "expected Some(LivePgConfig)".to_owned())?;
    assert_eq!(cfg.addr, "127.0.0.1:5432");
    assert_eq!(cfg.user, "postgres");
    assert_eq!(cfg.database, "munio_rls_test");

    let suffixed = resolve_live_pg_config(
        Some("127.0.0.1:5432".to_owned()),
        Some("pgtest".to_owned()),
        Some("munio_rls_test_17".to_owned()),
        None,
        Some("true".to_owned()),
    )?
    .ok_or_else(|| "expected Some(LivePgConfig) for prefixed test db".to_owned())?;
    assert_eq!(suffixed.user, "pgtest");
    assert_eq!(suffixed.database, "munio_rls_test_17");

    assert_eq!(parse_expected_pg_major(None, None)?, None);
    assert_eq!(
        parse_expected_pg_major(Some("  ".to_owned()), Some("18".to_owned()))?,
        Some(18)
    );
    assert_eq!(
        parse_expected_pg_major(None, Some("17.2".to_owned()))?,
        Some(17)
    );
    assert_eq!(
        parse_expected_pg_major(Some("  ".to_owned()), Some("15.20".to_owned()))?,
        Some(15)
    );
    assert_eq!(
        parse_expected_pg_major(Some("19".to_owned()), Some("15".to_owned()))?,
        Some(19)
    );
    for bad_ver in ["0", "0.1", "17.", ".17", "17..2", "17.abc", "not-a-number"] {
        assert!(
            parse_expected_pg_major(Some(bad_ver.to_owned()), None).is_err(),
            "malformed version `{bad_ver}` must be rejected"
        );
    }
    verify_server_version_major("150020", 15)?;
    verify_server_version_major("190000", 19)?;
    assert!(verify_server_version_major("180007", 19).is_err());
    assert!(verify_server_version_major("invalid", 17).is_err());

    // Verify `run_with_cleanup_value` executes cleanup on Ok, Err, and panic while preserving
    // both primary and cleanup diagnostics.
    let mut cleaned = false;
    run_with_cleanup_value(
        &mut cleaned,
        |_| Ok(()),
        |flag| {
            *flag = true;
            Ok(())
        },
    )?;
    assert!(cleaned);

    let mut cleaned_on_err = false;
    let Err(combined_err) = run_with_cleanup_value(
        &mut cleaned_on_err,
        |_| Err("body failure".to_owned()),
        |flag| {
            *flag = true;
            Err("cleanup failure".to_owned())
        },
    ) else {
        return Err("body + cleanup errors must both surface".to_owned());
    };
    assert!(cleaned_on_err);
    assert!(combined_err.contains("body failure"));
    assert!(combined_err.contains("cleanup failure"));

    let mut cleaned_on_panic = false;
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let _ = run_with_cleanup_value(
            &mut cleaned_on_panic,
            |_| resume_unwind(Box::new("simulated assertion failure")),
            |flag| {
                *flag = true;
                Ok(())
            },
        );
    }));
    assert!(panic_res.is_err());
    assert!(cleaned_on_panic);

    let mut cleaned_on_panic_and_err = false;
    let both_res = catch_unwind(AssertUnwindSafe(|| {
        let _ = run_with_cleanup_value(
            &mut cleaned_on_panic_and_err,
            |_| resume_unwind(Box::new("primary panic")),
            |flag| {
                *flag = true;
                Err("secondary cleanup error".to_owned())
            },
        );
    }));
    assert!(cleaned_on_panic_and_err);
    let Err(both_payload) = both_res else {
        return Err("panic + cleanup failure must still unwind".to_owned());
    };
    let both_msg = panic_payload_summary(both_payload.as_ref());
    assert!(both_msg.contains("primary panic"));
    assert!(both_msg.contains("secondary cleanup error"));
    Ok(())
}

#[test]
#[ignore = "requires dedicated disposable PostgreSQL instance (runs ALTER DATABASE/ROLE ALL/SYSTEM RESET ALL and DROP SCHEMA/ROLE; requires MUNIO_TEST_PG_ADDR and MUNIO_ALLOW_DESTRUCTIVE_PG_TEST=1)"]
fn live_postgres_rls_conformance() -> TestResult {
    let cfg = resolve_live_pg_config(
        std::env::var("MUNIO_TEST_PG_ADDR").ok(),
        std::env::var("MUNIO_TEST_PG_USER").ok(),
        std::env::var("MUNIO_TEST_PG_DB").ok(),
        std::env::var("MUNIO_REQUIRE_LIVE_PG").ok(),
        std::env::var("MUNIO_ALLOW_DESTRUCTIVE_PG_TEST").ok(),
    )?
    .ok_or_else(|| {
        "MUNIO_TEST_PG_ADDR must be set when running ignored live PostgreSQL conformance tests"
            .to_owned()
    })?;

    let mut conn = PgConn::connect(&cfg)?;
    let version = conn.query_scalar("SELECT version();")?;
    assert!(
        version.contains("PostgreSQL"),
        "unexpected PostgreSQL banner: {version}"
    );
    if let Some(expected_major) = parse_expected_pg_major(
        std::env::var("MUNIO_TEST_PG_EXPECTED_MAJOR").ok(),
        std::env::var("PG_VERSION").ok(),
    )? {
        let version_num = conn.query_scalar("SELECT current_setting('server_version_num');")?;
        verify_server_version_major(&version_num, expected_major)?;
    }

    // Reset any leftover cluster/database/role defaults before setting up clean baseline.
    conn.exec(&format!("ALTER DATABASE \"{}\" RESET ALL;", cfg.database))?;
    conn.exec("ALTER ROLE ALL RESET ALL;")?;
    conn.exec("ALTER SYSTEM RESET ALL;")?;
    conn.exec("SELECT pg_reload_conf();")?;

    // Clean baseline setup (idempotent across repeated runs on the same database).
    conn.exec(
        "DROP SCHEMA IF EXISTS munio CASCADE; \
         DROP ROLE IF EXISTS test_default_parent; \
         DROP ROLE IF EXISTS test_default_login; \
         DROP ROLE IF EXISTS test_default_res_parent; \
         DROP ROLE IF EXISTS munio_app; \
         DROP ROLE IF EXISTS munio_resolver; \
         DROP ROLE IF EXISTS munio_schema_owner; \
         CREATE ROLE munio_schema_owner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; \
         CREATE ROLE munio_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; \
         CREATE ROLE munio_resolver LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; \
         CREATE SCHEMA munio AUTHORIZATION munio_schema_owner; \
         REVOKE ALL ON SCHEMA munio FROM PUBLIC; \
         GRANT USAGE ON SCHEMA munio TO munio_app, munio_resolver; \
         CREATE TABLE munio.tenants ( \
             tenant_id uuid PRIMARY KEY, \
             slug text NOT NULL UNIQUE, \
             display_name text NOT NULL \
         ); \
         CREATE TABLE munio.principal_bindings ( \
             tenant_id uuid NOT NULL, \
             principal_id text NOT NULL, \
             issuer text NOT NULL, \
             subject text NOT NULL, \
             PRIMARY KEY (tenant_id, principal_id, issuer, subject) \
         ); \
         CREATE TABLE munio.delegations ( \
             grantor_tenant_id uuid NOT NULL, \
             delegation_id text NOT NULL, \
             grantee_tenant_id uuid NOT NULL, \
             PRIMARY KEY (grantor_tenant_id, delegation_id) \
         ); \
         CREATE TABLE munio.devices ( \
             device_id uuid PRIMARY KEY, \
             tenant_id uuid NOT NULL, \
             hostname text NOT NULL \
         ); \
         ALTER TABLE munio.tenants OWNER TO munio_schema_owner; \
         ALTER TABLE munio.principal_bindings OWNER TO munio_schema_owner; \
         ALTER TABLE munio.delegations OWNER TO munio_schema_owner; \
         ALTER TABLE munio.devices OWNER TO munio_schema_owner; \
         REVOKE ALL ON TABLE munio.tenants, munio.principal_bindings, munio.delegations, munio.devices FROM PUBLIC; \
         GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE munio.tenants, munio.principal_bindings, munio.devices TO munio_app;",
    )?;

    let devices_tenant_ddl = TenantRlsDdl::new(
        "munio",
        "devices",
        "munio_app",
        "devices_tenant_restrictive",
        "devices_tenant_permissive",
    )
    .map_err(|err| format!("devices TenantRlsDdl error: {err}"))?;
    let tenants_tenant_ddl = TenantRlsDdl::new(
        "munio",
        "tenants",
        "munio_app",
        "tenants_tenant_restrictive",
        "tenants_tenant_permissive",
    )
    .map_err(|err| format!("tenants TenantRlsDdl error: {err}"))?;
    let tenants_resolver_ddl = ResolverRlsDdl::new(
        "munio",
        "tenants",
        "munio_resolver",
        "munio_app",
        "tenants_resolver_restrictive",
        "tenants_resolver_permissive",
        ResolverLookupScope::TenantDiscovery,
    )
    .map_err(|err| format!("tenants ResolverRlsDdl error: {err}"))?;
    let bindings_resolver_ddl = ResolverRlsDdl::new(
        "munio",
        "principal_bindings",
        "munio_resolver",
        "munio_app",
        "bindings_resolver_restrictive",
        "bindings_resolver_permissive",
        ResolverLookupScope::PrincipalBinding,
    )
    .map_err(|err| format!("bindings ResolverRlsDdl error: {err}"))?;
    let delegations_resolver_ddl = ResolverRlsDdl::new(
        "munio",
        "delegations",
        "munio_resolver",
        "munio_app",
        "delegations_resolver_restrictive",
        "delegations_resolver_permissive",
        ResolverLookupScope::DelegationByGrantorAndId,
    )
    .map_err(|err| format!("delegations ResolverRlsDdl error: {err}"))?;

    validate_table_policy_uniqueness(
        &[&devices_tenant_ddl, &tenants_tenant_ddl],
        &[
            &tenants_resolver_ddl,
            &bindings_resolver_ddl,
            &delegations_resolver_ddl,
        ],
    )
    .map_err(|err| format!("policy uniqueness check failed: {err}"))?;

    for script in [
        devices_tenant_ddl.to_sql_script(),
        tenants_tenant_ddl.to_sql_script(),
        tenants_resolver_ddl.to_sql_script(),
        bindings_resolver_ddl.to_sql_script(),
        delegations_resolver_ddl.to_sql_script(),
    ] {
        conn.exec(&script)?;
    }

    // Verify all four *_PG_NORMALIZED constants byte-for-byte against live pg_get_expr.
    for policy in [
        devices_tenant_ddl.restrictive_policy_name(),
        devices_tenant_ddl.permissive_policy_name(),
    ] {
        assert_pg_expr_exact(
            &mut conn,
            "munio",
            "devices",
            policy,
            RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED,
            Some(RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED),
        )?;
    }
    for policy in [
        tenants_resolver_ddl.restrictive_policy_name(),
        tenants_resolver_ddl.permissive_policy_name(),
    ] {
        assert_pg_expr_exact(
            &mut conn,
            "munio",
            "tenants",
            policy,
            RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED,
            None,
        )?;
    }
    for policy in [
        bindings_resolver_ddl.restrictive_policy_name(),
        bindings_resolver_ddl.permissive_policy_name(),
    ] {
        assert_pg_expr_exact(
            &mut conn,
            "munio",
            "principal_bindings",
            policy,
            RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE_PG_NORMALIZED,
            None,
        )?;
    }
    for policy in [
        delegations_resolver_ddl.restrictive_policy_name(),
        delegations_resolver_ddl.permissive_policy_name(),
    ] {
        assert_pg_expr_exact(
            &mut conn,
            "munio",
            "delegations",
            policy,
            RLS_RESOLVER_DELEGATION_PREDICATE_PG_NORMALIZED,
            None,
        )?;
    }

    // Positive controls on valid deployment (including coexisting disjoint policies on munio.tenants).
    assert_posture(
        &mut conn,
        "devices_tenant_ddl posture",
        &devices_tenant_ddl.rls_posture_check_sql(),
        true,
    )?;
    assert_posture(
        &mut conn,
        "tenants_tenant_ddl posture",
        &tenants_tenant_ddl.rls_posture_check_sql(),
        true,
    )?;
    for (name, ddl) in [
        ("tenants_resolver_ddl", &tenants_resolver_ddl),
        ("bindings_resolver_ddl", &bindings_resolver_ddl),
        ("delegations_resolver_ddl", &delegations_resolver_ddl),
    ] {
        assert_posture(
            &mut conn,
            &format!("{name} role_disjointness"),
            &ddl.role_disjointness_check_sql(),
            true,
        )?;
        assert_posture(
            &mut conn,
            &format!("{name} rls_posture"),
            &ddl.rls_posture_check_sql(),
            true,
        )?;
    }

    // Runtime row-isolation & privilege enforcement under SET LOCAL ROLE.
    verify_runtime_isolation(&mut conn)?;

    // Exhaustive negative posture mutations (transactional rollbacks).
    verify_negative_posture_mutations(&mut conn, &devices_tenant_ddl, &tenants_resolver_ddl)?;

    // Fresh-session connection-start, transaction-local reset, and session-default rejection
    // conformance across role, database, cluster-wide, member-role, and ALTER SYSTEM settings.
    verify_fresh_session_defaults_and_reset(
        &mut conn,
        &cfg,
        &devices_tenant_ddl,
        &tenants_resolver_ddl,
    )?;

    // Re-verify positive posture after all rollbacks and resets.
    assert_posture(
        &mut conn,
        "post-rollback devices_tenant_ddl posture",
        &devices_tenant_ddl.rls_posture_check_sql(),
        true,
    )?;
    assert_posture(
        &mut conn,
        "post-rollback tenants_resolver_ddl posture",
        &tenants_resolver_ddl.rls_posture_check_sql(),
        true,
    )?;

    Ok(())
}

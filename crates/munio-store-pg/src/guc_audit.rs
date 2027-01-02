//! Out-of-band GUC rebind alerts, `pg_stat_statements` shape allowlist auditing, and
//! per-statement guard journal reconciliation.
//!
//! Together with `munio_guc_guard` and pre-commit GUC verification in [`crate::tenant_tx`], this
//! module closes every blind spot in transaction-local RLS context integrity:
//! - Structured alerts on detected GUC rebinds (`security.rls.guc_rebind_detected`).
//! - Continuous auditing of `pg_stat_statements` against normalized allowlisted `queryid`s plus
//!   `pg_stat_statements_info.dealloc` coverage-loss alerts (`security.rls.guc_audit_coverage_lost`).
//! - 1-to-1 reconciliation between the application's per-statement guard journal and PostgreSQL's
//!   server log stream so same-shape wrong-value rebinds, rebind-and-restore sequences, and
//!   read-then-rollback tampering are deterministically detected.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use crate::error::PgStoreError;
use crate::schema::{SqlToken, lex_sql_script};

/// Maximum accepted byte length of a single PostgreSQL server log line parsed by
/// [`classify_guard_log_line`] / [`parse_guard_log_line`] (`64 KiB`).
pub const MAX_GUARD_LOG_LINE_BYTES: usize = 64 * 1024;

/// Structured security alert event name emitted when a GUC rebind is detected.
pub const EVENT_GUC_REBIND_DETECTED: &str = "security.rls.guc_rebind_detected";

/// Structured security alert event name emitted when `pg_stat_statements` audit coverage degrades.
pub const EVENT_GUC_AUDIT_COVERAGE_LOST: &str = "security.rls.guc_audit_coverage_lost";

/// Structured security alert produced when transaction GUCs diverge from the bound context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GucRebindAlert {
    backend_pid: u32,
    virtual_xid: String,
    mismatched_gucs: Vec<&'static str>,
}

impl GucRebindAlert {
    /// Construct a structured GUC rebind alert without logging raw tenant identifiers or secrets.
    #[must_use]
    pub const fn new(
        backend_pid: u32,
        virtual_xid: String,
        mismatched_gucs: Vec<&'static str>,
    ) -> Self {
        Self {
            backend_pid,
            virtual_xid,
            mismatched_gucs,
        }
    }

    /// Canonical structured alert event name (`security.rls.guc_rebind_detected`).
    #[must_use]
    pub const fn event_name(&self) -> &'static str {
        EVENT_GUC_REBIND_DETECTED
    }

    /// PostgreSQL backend PID where the divergence occurred.
    #[must_use]
    pub const fn backend_pid(&self) -> u32 {
        self.backend_pid
    }

    /// Transaction correlation token (`tx_nonce` or `pg_locks.virtualtransaction`).
    #[must_use]
    pub fn virtual_xid(&self) -> &str {
        &self.virtual_xid
    }

    /// Canonical names of the `munio.*` GUCs that diverged from their bound values.
    #[must_use]
    pub fn mismatched_gucs(&self) -> &[&'static str] {
        &self.mismatched_gucs
    }
}

/// Reason why `pg_stat_statements` audit coverage was lost or degraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageLossReason {
    /// `pg_stat_statements_info.dealloc` incremented, meaning query shapes were evicted before
    /// audit inspection (possible cache-flooding evasion).
    DeallocIncremented,
    /// `pg_stat_statements_info.stats_reset` changed unexpectedly between audit intervals.
    StatsResetDetected,
    /// `dealloc` counter regressed relative to the previous snapshot.
    SnapshotCounterRegressed,
}

/// Structured alert emitted when `pg_stat_statements` audit coverage degrades.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GucAuditCoverageAlert {
    /// Specific coverage-loss trigger.
    pub reason: CoverageLossReason,
    /// Observed eviction count delta (or absolute count on initial snapshot).
    pub dealloc_delta: u64,
    /// Whether `stats_reset` changed between snapshots.
    pub observed_stats_reset: bool,
}

impl GucAuditCoverageAlert {
    /// Canonical structured alert event name (`security.rls.guc_audit_coverage_lost`).
    #[must_use]
    pub const fn event_name(&self) -> &'static str {
        EVENT_GUC_AUDIT_COVERAGE_LOST
    }
}

/// Snapshot of `pg_stat_statements_info` counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgStatStatementsInfo {
    /// Cumulative number of evicted entries (`dealloc`).
    pub dealloc: u64,
    /// Unix timestamp in seconds of the last `stats_reset`, if reported.
    pub stats_reset_epoch_secs: Option<i64>,
}

/// Single normalized statement row from `pg_stat_statements`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgStatStatementEntry {
    /// PostgreSQL normalized query hash (`queryid`).
    pub queryid: i64,
    /// Normalized SQL text reported by `pg_stat_statements.query`.
    pub query_template: String,
    /// Execution count.
    pub calls: u64,
}

/// Unadmitted GUC-mutating statement shape detected in `pg_stat_statements`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgStatAuditFinding {
    /// Offending `queryid`.
    pub queryid: i64,
    /// Normalized query template.
    pub query_template: String,
    /// Execution count.
    pub calls: u64,
    /// Human-readable reason explaining why this statement shape is unadmitted.
    pub reason: &'static str,
}

/// Result of auditing a `pg_stat_statements` snapshot against the allowlisted `set_config`
/// `queryid` set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgStatAuditReport {
    /// Coverage-loss alerts triggered by `dealloc` eviction or unexpected `stats_reset`.
    pub coverage_alerts: Vec<GucAuditCoverageAlert>,
    /// Unadmitted GUC-mutating statement shapes found outside the allowlist.
    pub findings: Vec<PgStatAuditFinding>,
}

impl PgStatAuditReport {
    /// Returns `true` when zero coverage alerts and zero unadmitted statement shapes were found.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.coverage_alerts.is_empty() && self.findings.is_empty()
    }
}

fn token_ident_lower(tok: &SqlToken) -> Option<String> {
    match tok {
        SqlToken::Word(w) | SqlToken::QuotedIdent(w) => Some(w.to_ascii_lowercase()),
        SqlToken::StringLit(_) | SqlToken::DollarString(_) | SqlToken::Punct(_) => None,
    }
}

fn tokens_target_pg_settings_write(tokens: &[SqlToken]) -> bool {
    for (idx, tok) in tokens.iter().enumerate() {
        let Some(head) = token_ident_lower(tok) else {
            continue;
        };
        if !matches!(head.as_str(), "update" | "insert" | "delete" | "merge") {
            continue;
        }
        let mut rest = &tokens[idx + 1..];
        while let Some((next_tok, tail)) = rest.split_first() {
            if let Some(kw) = token_ident_lower(next_tok)
                && matches!(kw.as_str(), "only" | "into" | "from")
            {
                rest = tail;
                continue;
            }
            break;
        }
        let Some(first) = rest.first().and_then(token_ident_lower) else {
            continue;
        };
        if first == "pg_settings" {
            return true;
        }
        if first == "pg_catalog"
            && matches!(rest.get(1), Some(SqlToken::Punct('.')))
            && rest.get(2).and_then(token_ident_lower).as_deref() == Some("pg_settings")
        {
            return true;
        }
    }
    false
}

/// Return a diagnostic reason when `sql` attempts to mutate GUC settings or falls outside the
/// closed DML/transaction statement allowlist (`SELECT`, `WITH`, `INSERT`, `UPDATE`, `DELETE`,
/// `VALUES`, `TABLE`, `MERGE`, `BEGIN`, `START`, `COMMIT`, `END`, `ROLLBACK`, `ABORT`,
/// `SAVEPOINT`, `RELEASE`, `SHOW`, `FETCH`, `MOVE`, `CLOSE`, `DEALLOCATE`).
///
/// Uses the PostgreSQL SQL lexer (`lex_sql_script`) so comments, quoted identifiers,
/// `U&"..."` Unicode-escaped identifiers, spaced `pg_catalog . set_config`, CTEs, `DO`, `CALL`,
/// `PREPARE`, `EXECUTE`, `ALTER`, and `pg_settings` writes cannot evade detection, while benign
/// string literals containing keywords do not trigger false positives.
#[must_use]
pub fn classify_guc_mutation_template(sql: &str) -> Option<&'static str> {
    let Ok(statements) = lex_sql_script(sql) else {
        return Some("unlexable SQL statement shape");
    };
    for stmt in &statements {
        let Some(head) = stmt.first().and_then(token_ident_lower) else {
            return Some("unadmitted non-identifier statement shape");
        };
        if head == "set" {
            let next = stmt.get(1).and_then(token_ident_lower);
            if next.as_deref() == Some("session") {
                return Some("forbidden SET SESSION statement shape");
            }
            if next.as_deref() == Some("local") {
                return Some("unadmitted SET LOCAL statement shape");
            }
            return Some("unadmitted SET statement shape");
        }
        if head == "reset" {
            return Some("unadmitted RESET statement shape");
        }
        if !matches!(
            head.as_str(),
            "select"
                | "with"
                | "insert"
                | "update"
                | "delete"
                | "values"
                | "table"
                | "merge"
                | "begin"
                | "start"
                | "commit"
                | "end"
                | "rollback"
                | "abort"
                | "savepoint"
                | "release"
                | "show"
                | "fetch"
                | "move"
                | "close"
                | "deallocate"
        ) {
            return Some("unadmitted non-DML statement shape");
        }
        for tok in stmt {
            if token_ident_lower(tok).as_deref() == Some("set_config") {
                return Some("unadmitted set_config() statement shape");
            }
        }
        if tokens_target_pg_settings_write(stmt) {
            return Some("unadmitted pg_settings mutation statement shape");
        }
    }
    None
}

/// Audit a `pg_stat_statements` snapshot against the allowlisted `queryid` set for the fixed
/// `ContextGucStatement::ALL` bindings and verify `pg_stat_statements_info.dealloc` coverage.
#[must_use]
pub fn audit_pg_stat_statements(
    previous_info: Option<&PgStatStatementsInfo>,
    current_info: &PgStatStatementsInfo,
    allowed_set_config_queryids: &BTreeSet<i64>,
    entries: &[PgStatStatementEntry],
) -> PgStatAuditReport {
    let mut coverage_alerts = Vec::new();

    match previous_info {
        None => {
            if current_info.dealloc > 0 {
                coverage_alerts.push(GucAuditCoverageAlert {
                    reason: CoverageLossReason::DeallocIncremented,
                    dealloc_delta: current_info.dealloc,
                    observed_stats_reset: false,
                });
            }
        }
        Some(prev) => {
            if current_info.stats_reset_epoch_secs != prev.stats_reset_epoch_secs {
                coverage_alerts.push(GucAuditCoverageAlert {
                    reason: CoverageLossReason::StatsResetDetected,
                    dealloc_delta: current_info.dealloc.saturating_sub(prev.dealloc),
                    observed_stats_reset: true,
                });
            }
            if current_info.dealloc > prev.dealloc {
                coverage_alerts.push(GucAuditCoverageAlert {
                    reason: CoverageLossReason::DeallocIncremented,
                    dealloc_delta: current_info.dealloc - prev.dealloc,
                    observed_stats_reset: false,
                });
            } else if current_info.dealloc < prev.dealloc {
                coverage_alerts.push(GucAuditCoverageAlert {
                    reason: CoverageLossReason::SnapshotCounterRegressed,
                    dealloc_delta: 0,
                    observed_stats_reset: false,
                });
            }
        }
    }

    let mut findings = Vec::new();
    for entry in entries {
        if let Some(reason) = classify_guc_mutation_template(&entry.query_template)
            && !allowed_set_config_queryids.contains(&entry.queryid)
        {
            findings.push(PgStatAuditFinding {
                queryid: entry.queryid,
                query_template: entry.query_template.clone(),
                calls: entry.calls,
                reason,
            });
        }
    }

    PgStatAuditReport {
        coverage_alerts,
        findings,
    }
}

/// Application-side journal record emitted by `TenantTx` on every guarded statement execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardJournalEntry {
    /// PostgreSQL backend PID.
    pub backend_pid: u32,
    /// Transaction identifier string (`txid` or `virtualxid`).
    pub virtual_xid: String,
    /// Strictly increasing per-transaction statement sequence number (`1, 2, 3, ...`).
    pub sequence: u64,
    /// Salted SHA-256 hex digest of the bound 8-GUC context tuple.
    pub context_digest_hex: String,
    /// Salted SHA-256 hex digest of the statement's canonical bind arguments.
    pub arg_digest_hex: String,
}

/// PostgreSQL server log record emitted by `munio_guc_guard` (`RAISE LOG`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardLogRecord {
    /// PostgreSQL backend PID.
    pub backend_pid: u32,
    /// Transaction identifier string.
    pub virtual_xid: String,
    /// Observed statement sequence number.
    pub sequence: u64,
    /// Salted SHA-256 hex digest computed inside PostgreSQL from effective `current_setting` values.
    pub context_digest_hex: String,
    /// Salted SHA-256 hex digest passed to `munio_guc_guard` for statement arguments.
    pub arg_digest_hex: String,
}

/// Default maximum number of buffered [`GuardJournalEntry`] records retained by a
/// [`GuardAuditSink`] before subsequent guarded statements fail closed with
/// [`PgStoreError::AuditSinkOverflow`].
pub const DEFAULT_MAX_GUARD_AUDIT_ENTRIES: usize = 65_536;

#[derive(Debug)]
struct GuardAuditSinkState {
    entries: Vec<GuardJournalEntry>,
    overflow_count: u64,
}

/// Shared bounded durable in-memory audit sink collecting every [`GuardJournalEntry`] emitted
/// across committed, rolled-back, failed (`MU001`/`40001`/`23505`), and dropped transactions.
///
/// Capacity is bounded to prevent unbounded memory growth when callers fail to drain the sink;
/// overflow and mutex poisoning both fail closed uniformly across every method.
#[derive(Debug, Clone)]
pub struct GuardAuditSink {
    max_entries: usize,
    state: Arc<Mutex<GuardAuditSinkState>>,
}

impl Default for GuardAuditSink {
    fn default() -> Self {
        Self::new()
    }
}

impl GuardAuditSink {
    /// Create a new empty [`GuardAuditSink`] with [`DEFAULT_MAX_GUARD_AUDIT_ENTRIES`] capacity.
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_entries: DEFAULT_MAX_GUARD_AUDIT_ENTRIES,
            state: Arc::new(Mutex::new(GuardAuditSinkState {
                entries: Vec::new(),
                overflow_count: 0,
            })),
        }
    }

    /// Create a new empty [`GuardAuditSink`] with an explicit non-zero maximum entry capacity.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`] if `max_entries == 0` or exceeds
    /// [`DEFAULT_MAX_GUARD_AUDIT_ENTRIES`].
    pub fn with_capacity_limit(max_entries: usize) -> Result<Self, PgStoreError> {
        if max_entries == 0 || max_entries > DEFAULT_MAX_GUARD_AUDIT_ENTRIES {
            return Err(PgStoreError::InvalidInput(format!(
                "guard audit sink capacity must be in 1..={DEFAULT_MAX_GUARD_AUDIT_ENTRIES}"
            )));
        }
        Ok(Self {
            max_entries,
            state: Arc::new(Mutex::new(GuardAuditSinkState {
                entries: Vec::new(),
                overflow_count: 0,
            })),
        })
    }

    /// Return the configured maximum buffered entry capacity of this sink.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Return the cumulative number of overflow refusals recorded by this sink.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal mutex was poisoned.
    pub fn overflow_count(&self) -> Result<u64, PgStoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        Ok(guard.overflow_count)
    }

    /// Verify that the sink is healthy (unpoisoned) and has room for at least one additional
    /// [`GuardJournalEntry`] before executing a guarded SQL statement.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal mutex was poisoned, or
    /// [`PgStoreError::AuditSinkOverflow`] if the sink is already at capacity.
    pub(crate) fn check_available(&self) -> Result<(), PgStoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        if guard.entries.len() >= self.max_entries {
            guard.overflow_count = guard.overflow_count.saturating_add(1);
            return Err(PgStoreError::AuditSinkOverflow {
                capacity: self.max_entries,
                overflow_count: guard.overflow_count,
            });
        }
        Ok(())
    }

    /// Append a single [`GuardJournalEntry`] to the sink (retaining entries across errors and
    /// `Drop`), failing closed if the sink is at capacity or its lock was poisoned.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal mutex was poisoned, or
    /// [`PgStoreError::AuditSinkOverflow`] if the configured capacity would be exceeded.
    pub fn push(&self, entry: GuardJournalEntry) -> Result<(), PgStoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        if guard.entries.len() >= self.max_entries {
            guard.overflow_count = guard.overflow_count.saturating_add(1);
            return Err(PgStoreError::AuditSinkOverflow {
                capacity: self.max_entries,
                overflow_count: guard.overflow_count,
            });
        }
        guard.entries.push(entry);
        Ok(())
    }

    /// Atomically extend the sink with multiple [`GuardJournalEntry`] items, failing closed
    /// without partial insertion if capacity would be exceeded or the lock was poisoned.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal mutex was poisoned, or
    /// [`PgStoreError::AuditSinkOverflow`] if adding all entries would exceed capacity.
    pub fn extend<I: IntoIterator<Item = GuardJournalEntry>>(
        &self,
        entries: I,
    ) -> Result<(), PgStoreError> {
        let batch: Vec<GuardJournalEntry> = entries.into_iter().collect();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        let total = guard.entries.len().saturating_add(batch.len());
        if total > self.max_entries {
            let excess = u64::try_from(total - self.max_entries).unwrap_or(u64::MAX);
            guard.overflow_count = guard.overflow_count.saturating_add(excess);
            return Err(PgStoreError::AuditSinkOverflow {
                capacity: self.max_entries,
                overflow_count: guard.overflow_count,
            });
        }
        guard.entries.extend(batch);
        Ok(())
    }

    /// Drain and return all currently recorded [`GuardJournalEntry`] items.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal mutex was poisoned.
    pub fn drain(&self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        Ok(core::mem::take(&mut guard.entries))
    }

    /// Clone a point-in-time snapshot of all recorded [`GuardJournalEntry`] items without
    /// draining them.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal mutex was poisoned.
    pub fn snapshot(&self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        Ok(guard.entries.clone())
    }
}

fn is_lower_hex_exact(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse the exact 5-field `munio_guc_guard pid=<u32> xid=<32hex> seq=<u64>=1.. ctx=<64hex> arg=<64hex>`
/// message payload emitted by `RAISE LOG`. Rejects missing, duplicate, unknown, non-canonical, or
/// trailing fields.
fn parse_guard_message_payload(message: &str) -> Result<GuardLogRecord, String> {
    let Some(rest) = message.strip_prefix("munio_guc_guard ") else {
        return Err("guard message missing `munio_guc_guard ` prefix".to_owned());
    };

    let mut pid: Option<u32> = None;
    let mut xid: Option<String> = None;
    let mut seq: Option<u64> = None;
    let mut ctx: Option<String> = None;
    let mut arg: Option<String> = None;
    let mut count = 0usize;

    for token in rest.split_whitespace() {
        count += 1;
        if count > 5 {
            return Err("guard message contains extra fields".to_owned());
        }
        let Some((key, val)) = token.split_once('=') else {
            return Err("guard message token missing `=` separator".to_owned());
        };
        if val.is_empty() {
            return Err(format!("guard message field `{key}` is empty"));
        }
        match key {
            "pid" => {
                let parsed = val
                    .parse::<u32>()
                    .map_err(|_| "guard message `pid` is not a valid u32".to_owned())?;
                if parsed == 0 {
                    return Err("guard message `pid` must be >= 1".to_owned());
                }
                if pid.replace(parsed).is_some() {
                    return Err("duplicate `pid` field in guard message".to_owned());
                }
            }
            "xid" => {
                if !is_lower_hex_exact(val, 32) {
                    return Err(
                        "guard message `xid` must be 32 lowercase ASCII hex characters".to_owned(),
                    );
                }
                if xid.replace(val.to_owned()).is_some() {
                    return Err("duplicate `xid` field in guard message".to_owned());
                }
            }
            "seq" => {
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| "guard message `seq` is not a valid u64".to_owned())?;
                if parsed == 0 {
                    return Err("guard message `seq` must be >= 1".to_owned());
                }
                if seq.replace(parsed).is_some() {
                    return Err("duplicate `seq` field in guard message".to_owned());
                }
            }
            "ctx" => {
                if !is_lower_hex_exact(val, 64) {
                    return Err(
                        "guard message `ctx` must be 64 lowercase ASCII hex characters".to_owned(),
                    );
                }
                if ctx.replace(val.to_owned()).is_some() {
                    return Err("duplicate `ctx` field in guard message".to_owned());
                }
            }
            "arg" => {
                if !is_lower_hex_exact(val, 64) {
                    return Err(
                        "guard message `arg` must be 64 lowercase ASCII hex characters".to_owned(),
                    );
                }
                if arg.replace(val.to_owned()).is_some() {
                    return Err("duplicate `arg` field in guard message".to_owned());
                }
            }
            _ => return Err(format!("unknown field `{key}` in guard message")),
        }
    }

    if count != 5 {
        return Err("guard message missing required fields".to_owned());
    }

    Ok(GuardLogRecord {
        backend_pid: pid.ok_or_else(|| "missing `pid` field".to_owned())?,
        virtual_xid: xid.ok_or_else(|| "missing `xid` field".to_owned())?,
        sequence: seq.ok_or_else(|| "missing `seq` field".to_owned())?,
        context_digest_hex: ctx.ok_or_else(|| "missing `ctx` field".to_owned())?,
        arg_digest_hex: arg.ok_or_else(|| "missing `arg` field".to_owned())?,
    })
}

fn skip_json_ws(s: &str, pos: usize) -> usize {
    let ws_len = s
        .as_bytes()
        .get(pos..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    pos.saturating_add(ws_len)
}

fn parse_json_hex4(s: &str) -> Option<u16> {
    let slice = s.get(..4)?;
    u16::from_str_radix(slice, 16).ok()
}

fn scan_ascii_digits(bytes: &[u8], start: usize) -> Option<usize> {
    let digit_len = bytes
        .get(start..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&b| b.is_ascii_digit())
        .count();
    if digit_len == 0 {
        None
    } else {
        start.checked_add(digit_len)
    }
}

/// Linear-time (`O(n)`) RFC 8259 JSON string parser over valid UTF-8 `&str` slices.
fn parse_json_string(s: &str, start: usize) -> Option<(String, usize)> {
    let mut rest = s.get(start..)?.strip_prefix('"')?;
    let mut out = String::new();
    while !rest.is_empty() {
        let bytes = rest.as_bytes();
        // Fast-path linear scan across unescaped non-control bytes.
        let mut plain_len = bytes.len();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'"' || b == b'\\' {
                plain_len = idx;
                break;
            }
            if b < 0x20 {
                return None;
            }
        }
        out.push_str(&rest[..plain_len]);
        rest = &rest[plain_len..];
        let next_b = *rest.as_bytes().first()?;
        if next_b == b'"' {
            let tail = &rest[1..];
            let consumed = s.len() - tail.len();
            return Some((out, consumed));
        }
        // Must be '\\'.
        rest = &rest[1..];
        let esc = *rest.as_bytes().first()?;
        rest = &rest[1..];
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let unit = parse_json_hex4(rest)?;
                rest = rest.get(4..)?;
                if (0xD800..=0xDBFF).contains(&unit) {
                    rest = rest.strip_prefix("\\u")?;
                    let low = parse_json_hex4(rest)?;
                    rest = rest.get(4..)?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return None;
                    }
                    let cp =
                        0x10000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                    out.push(char::from_u32(cp)?);
                } else if (0xDC00..=0xDFFF).contains(&unit) {
                    return None;
                } else {
                    out.push(char::from_u32(u32::from(unit))?);
                }
            }
            _ => return None,
        }
    }
    None
}

enum JsonFieldValue {
    String(String),
    UnsignedInt(u32),
    Other,
}

fn skip_json_value(s: &str, start: usize, depth: usize) -> Option<(JsonFieldValue, usize)> {
    if depth > 16 {
        return None;
    }
    let bytes = s.as_bytes();
    let pos = skip_json_ws(s, start);
    let first = *bytes.get(pos)?;
    match first {
        b'"' => {
            let (val, next) = parse_json_string(s, pos)?;
            Some((JsonFieldValue::String(val), next))
        }
        b'{' => {
            let mut cur = skip_json_ws(s, pos + 1);
            if bytes.get(cur).copied() == Some(b'}') {
                return Some((JsonFieldValue::Other, cur + 1));
            }
            loop {
                let (_, after_key) = parse_json_string(s, cur)?;
                cur = skip_json_ws(s, after_key);
                if bytes.get(cur).copied() != Some(b':') {
                    return None;
                }
                let (_, after_val) = skip_json_value(s, cur + 1, depth + 1)?;
                cur = skip_json_ws(s, after_val);
                match bytes.get(cur).copied()? {
                    b',' => cur = skip_json_ws(s, cur.checked_add(1)?),
                    b'}' => return Some((JsonFieldValue::Other, cur.checked_add(1)?)),
                    _ => return None,
                }
            }
        }
        b'[' => {
            let mut cur = skip_json_ws(s, pos.checked_add(1)?);
            if bytes.get(cur).copied() == Some(b']') {
                return Some((JsonFieldValue::Other, cur.checked_add(1)?));
            }
            loop {
                let (_, after_elem) = skip_json_value(s, cur, depth + 1)?;
                cur = skip_json_ws(s, after_elem);
                match bytes.get(cur).copied()? {
                    b',' => cur = skip_json_ws(s, cur.checked_add(1)?),
                    b']' => return Some((JsonFieldValue::Other, cur.checked_add(1)?)),
                    _ => return None,
                }
            }
        }
        b't' if bytes.get(pos..pos.checked_add(4)?) == Some(b"true") => {
            Some((JsonFieldValue::Other, pos.checked_add(4)?))
        }
        b'f' if bytes.get(pos..pos.checked_add(5)?) == Some(b"false") => {
            Some((JsonFieldValue::Other, pos.checked_add(5)?))
        }
        b'n' if bytes.get(pos..pos.checked_add(4)?) == Some(b"null") => {
            Some((JsonFieldValue::Other, pos.checked_add(4)?))
        }
        b'-' | b'0'..=b'9' => {
            let mut end = pos;
            if bytes[end] == b'-' {
                end = end.checked_add(1)?;
            }
            end = scan_ascii_digits(bytes, end)?;
            let mut is_plain_uint = bytes[pos] != b'-';
            if bytes.get(end).copied() == Some(b'.') {
                is_plain_uint = false;
                end = scan_ascii_digits(bytes, end.checked_add(1)?)?;
            }
            if matches!(bytes.get(end).copied(), Some(b'e' | b'E')) {
                is_plain_uint = false;
                end = end.checked_add(1)?;
                if matches!(bytes.get(end).copied(), Some(b'+' | b'-')) {
                    end = end.checked_add(1)?;
                }
                end = scan_ascii_digits(bytes, end)?;
            }
            let raw = s.get(pos..end)?;
            let val = if is_plain_uint {
                raw.parse::<u32>()
                    .map_or(JsonFieldValue::Other, JsonFieldValue::UnsignedInt)
            } else {
                JsonFieldValue::Other
            };
            Some((val, end))
        }
        _ => None,
    }
}

/// Classification outcome for a single PostgreSQL server log line during guard log ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardLogParseOutcome {
    /// Validated `munio_guc_guard` record extracted from a structured `jsonlog`/`csvlog` line.
    GuardRecord(GuardLogRecord),
    /// Well-formed non-guard server log line (empty line, non-`LOG` severity, or non-guard `LOG`).
    Ignored,
    /// Malformed, truncated, oversized, unstructured, or PID-mismatched log line (fail-closed).
    Malformed(String),
}

/// Classify a structured PostgreSQL `jsonlog` line (`log_destination = 'jsonlog'`).
fn classify_jsonlog_guard_line(line: &str) -> GuardLogParseOutcome {
    let bytes = line.as_bytes();
    let mut pos = skip_json_ws(line, 0);
    if bytes.get(pos).copied() != Some(b'{') {
        return GuardLogParseOutcome::Malformed("expected JSON object opening `{`".to_owned());
    }
    pos = skip_json_ws(line, pos + 1);
    if bytes.get(pos).copied() == Some(b'}') {
        return GuardLogParseOutcome::Malformed("empty JSON log object".to_owned());
    }

    let mut error_severity: Option<String> = None;
    let mut message: Option<String> = None;
    let mut outer_pid: Option<u32> = None;

    loop {
        let Some((key, after_key)) = parse_json_string(line, pos) else {
            return GuardLogParseOutcome::Malformed("malformed JSON object key".to_owned());
        };
        pos = skip_json_ws(line, after_key);
        if bytes.get(pos).copied() != Some(b':') {
            return GuardLogParseOutcome::Malformed("missing `:` after JSON object key".to_owned());
        }
        let Some((val, after_val)) = skip_json_value(line, pos + 1, 0) else {
            return GuardLogParseOutcome::Malformed("malformed JSON field value".to_owned());
        };
        match (key.as_str(), val) {
            ("error_severity", JsonFieldValue::String(s)) => error_severity = Some(s),
            ("message", JsonFieldValue::String(s)) => message = Some(s),
            ("pid", JsonFieldValue::UnsignedInt(p)) => outer_pid = Some(p),
            _ => {}
        }
        pos = skip_json_ws(line, after_val);
        match bytes.get(pos).copied() {
            Some(b',') => pos = skip_json_ws(line, pos + 1),
            Some(b'}') => {
                pos = skip_json_ws(line, pos + 1);
                break;
            }
            _ => {
                return GuardLogParseOutcome::Malformed(
                    "expected `,` or `}` in JSON log object".to_owned(),
                );
            }
        }
    }

    if pos != bytes.len() {
        return GuardLogParseOutcome::Malformed("trailing bytes after JSON log object".to_owned());
    }
    if error_severity.as_deref() != Some("LOG") {
        return GuardLogParseOutcome::Ignored;
    }
    let Some(msg) = message.as_deref() else {
        return GuardLogParseOutcome::Ignored;
    };
    if !msg.starts_with("munio_guc_guard") {
        return GuardLogParseOutcome::Ignored;
    }
    let rec = match parse_guard_message_payload(msg) {
        Ok(rec) => rec,
        Err(reason) => return GuardLogParseOutcome::Malformed(reason),
    };
    if let Some(envelope_pid) = outer_pid
        && envelope_pid != rec.backend_pid
    {
        return GuardLogParseOutcome::Malformed(
            "jsonlog envelope `pid` does not match guard payload `pid`".to_owned(),
        );
    }
    GuardLogParseOutcome::GuardRecord(rec)
}

/// Classify a structured PostgreSQL `csvlog` line (`log_destination = 'csvlog'`).
fn classify_csvlog_guard_line(line: &str) -> GuardLogParseOutcome {
    let mut rest = line;
    let mut fields: Vec<String> = Vec::with_capacity(24);

    loop {
        if let Some(mut after_open) = rest.strip_prefix('"') {
            let mut field = String::new();
            let mut closed = false;
            while let Some(ch) = after_open.chars().next() {
                let tail = &after_open[ch.len_utf8()..];
                if ch == '"' {
                    if let Some(escaped_tail) = tail.strip_prefix('"') {
                        field.push('"');
                        after_open = escaped_tail;
                    } else {
                        rest = tail;
                        closed = true;
                        break;
                    }
                } else {
                    field.push(ch);
                    after_open = tail;
                }
            }
            if !closed {
                return GuardLogParseOutcome::Malformed("unclosed quoted csvlog field".to_owned());
            }
            fields.push(field);
            if let Some(next) = rest.strip_prefix(',') {
                rest = next;
            } else if rest.is_empty() {
                break;
            } else {
                return GuardLogParseOutcome::Malformed(
                    "unexpected trailing character after quoted csvlog field".to_owned(),
                );
            }
        } else {
            let (raw, next_opt) = match rest.split_once(',') {
                Some((chunk, tail)) => (chunk, Some(tail)),
                None => (rest, None),
            };
            if raw.contains('"') {
                return GuardLogParseOutcome::Malformed(
                    "unescaped quote inside unquoted csvlog field".to_owned(),
                );
            }
            fields.push(raw.to_owned());
            match next_opt {
                Some(next) => rest = next,
                None => break,
            }
        }
    }

    // PostgreSQL csvlog schema: col 3 = process_id, col 11 = error_severity, col 13 = message.
    if fields.len() < 14 {
        return GuardLogParseOutcome::Malformed(
            "unstructured or truncated csvlog line (< 14 columns)".to_owned(),
        );
    }
    if fields[11] != "LOG" {
        return GuardLogParseOutcome::Ignored;
    }
    if !fields[13].starts_with("munio_guc_guard") {
        return GuardLogParseOutcome::Ignored;
    }
    let rec = match parse_guard_message_payload(&fields[13]) {
        Ok(rec) => rec,
        Err(reason) => return GuardLogParseOutcome::Malformed(reason),
    };
    if !fields[3].is_empty() {
        let Ok(envelope_pid) = fields[3].parse::<u32>() else {
            return GuardLogParseOutcome::Malformed(
                "csvlog envelope `process_id` is not a valid u32".to_owned(),
            );
        };
        if envelope_pid != rec.backend_pid {
            return GuardLogParseOutcome::Malformed(
                "csvlog envelope `process_id` does not match guard payload `pid`".to_owned(),
            );
        }
    }
    GuardLogParseOutcome::GuardRecord(rec)
}

/// Classify a PostgreSQL `jsonlog` or `csvlog` server log line so callers can distinguish
/// validated guard records, benign non-guard log lines, and malformed/corrupted/oversized lines
/// that MUST surface as reconciliation alerts rather than being silently skipped.
#[must_use]
pub fn classify_guard_log_line(line: &str) -> GuardLogParseOutcome {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return GuardLogParseOutcome::Ignored;
    }
    if trimmed.len() > MAX_GUARD_LOG_LINE_BYTES {
        return GuardLogParseOutcome::Malformed(format!(
            "log line exceeds maximum length ({MAX_GUARD_LOG_LINE_BYTES} bytes)"
        ));
    }
    if trimmed.starts_with('{') {
        classify_jsonlog_guard_line(trimmed)
    } else {
        classify_csvlog_guard_line(trimmed)
    }
}

/// Parse a structured PostgreSQL `jsonlog` or `csvlog` server log line containing a
/// `munio_guc_guard` entry emitted by `RAISE LOG 'munio_guc_guard pid=% xid=% seq=% ctx=% arg=%'`.
///
/// Enforces fail-closed structured field validation:
/// - Maximum line length is bounded to [`MAX_GUARD_LOG_LINE_BYTES`] (`64 KiB`) and parsed in
///   linear `O(n)` time.
/// - Only structured `jsonlog` (JSON object) or `csvlog` (RFC 4180 CSV with >= 14 columns) records
///   are accepted; raw unstructured stderr lines are rejected.
/// - `error_severity` MUST equal `"LOG"` (`ERROR`, `DETAIL`, `STATEMENT`, `NOTICE`, etc. are
///   rejected so user-supplied values or logged SQL text cannot forge guard records).
/// - The structured `message` field MUST start with `"munio_guc_guard "` followed by exact 5
///   canonical `key=value` fields (`pid >= 1`, `xid` = 32 lowercase hex, `seq >= 1`, `ctx` = 64
///   lowercase hex, `arg` = 64 lowercase hex) with no trailing tokens.
/// - When the structured envelope includes a backend `pid` / `process_id`, it must match the
///   guard payload `pid`.
///
/// Prefer [`parse_and_reconcile_guard_logs`] or [`classify_guard_log_line`] when ingesting live
/// log streams so malformed/truncated lines surface explicitly instead of collapsing into `None`.
#[must_use]
pub fn parse_guard_log_line(line: &str) -> Option<GuardLogRecord> {
    match classify_guard_log_line(line) {
        GuardLogParseOutcome::GuardRecord(rec) => Some(rec),
        GuardLogParseOutcome::Ignored | GuardLogParseOutcome::Malformed(_) => None,
    }
}

/// Violation discovered while reconciling the application guard journal against PostgreSQL logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardReconciliationViolation {
    /// Application journal recorded duplicate `(backend_pid, virtual_xid, sequence)`.
    DuplicateJournalSequence {
        /// Backend PID.
        backend_pid: u32,
        /// Transaction identifier.
        virtual_xid: String,
        /// Duplicated sequence number.
        sequence: u64,
    },
    /// PostgreSQL log stream contained duplicate `(backend_pid, virtual_xid, sequence)`.
    DuplicateServerLogSequence {
        /// Backend PID.
        backend_pid: u32,
        /// Transaction identifier.
        virtual_xid: String,
        /// Duplicated sequence number.
        sequence: u64,
    },
    /// Sequence numbers for a transaction did not form a contiguous `1..=N` run.
    SequenceGap {
        /// Backend PID.
        backend_pid: u32,
        /// Transaction identifier.
        virtual_xid: String,
        /// Expected sequence number.
        expected: u64,
        /// Observed sequence number.
        observed: u64,
    },
    /// Application journal contained a statement missing from PostgreSQL server logs (possible
    /// log suppression or unguarded bypass).
    MissingServerLogEntry {
        /// Backend PID.
        backend_pid: u32,
        /// Transaction identifier.
        virtual_xid: String,
        /// Missing sequence number.
        sequence: u64,
    },
    /// PostgreSQL server logs contained a guard record absent from the application journal
    /// (possible stealth query or read-then-rollback replay).
    UnexpectedServerLogEntry {
        /// Backend PID.
        backend_pid: u32,
        /// Transaction identifier.
        virtual_xid: String,
        /// Unexpected sequence number.
        sequence: u64,
    },
    /// Effective PostgreSQL context digest diverged from the journaled bound context digest.
    ContextDigestMismatch {
        /// Backend PID.
        backend_pid: u32,
        /// Transaction identifier.
        virtual_xid: String,
        /// Divergent sequence number.
        sequence: u64,
    },
    /// Argument digest logged by PostgreSQL diverged from the journaled argument digest.
    ArgDigestMismatch {
        /// Backend PID.
        backend_pid: u32,
        /// Transaction identifier.
        virtual_xid: String,
        /// Divergent sequence number.
        sequence: u64,
    },
    /// A PostgreSQL server log line was malformed, truncated, oversized, unstructured, or carried
    /// a non-canonical or PID-mismatched `munio_guc_guard` payload.
    MalformedGuardLogLine {
        /// 1-indexed line number in the ingested log batch.
        line_number: usize,
        /// Diagnostic failure reason (never embeds raw tenant secrets).
        reason: String,
    },
}

/// Classify raw PostgreSQL server log lines and reconcile all validated guard records against
/// `journal`, surfacing any malformed/truncated/oversized/unstructured log lines explicitly as
/// [`GuardReconciliationViolation::MalformedGuardLogLine`] rather than silently dropping them.
#[must_use]
pub fn parse_and_reconcile_guard_logs(
    journal: &[GuardJournalEntry],
    log_lines: &[&str],
) -> Vec<GuardReconciliationViolation> {
    let mut violations = Vec::new();
    let mut records = Vec::new();
    for (idx, line) in log_lines.iter().enumerate() {
        match classify_guard_log_line(line) {
            GuardLogParseOutcome::GuardRecord(rec) => records.push(rec),
            GuardLogParseOutcome::Ignored => {}
            GuardLogParseOutcome::Malformed(reason) => {
                violations.push(GuardReconciliationViolation::MalformedGuardLogLine {
                    line_number: idx + 1,
                    reason,
                });
            }
        }
    }
    violations.extend(reconcile_guard_journal(journal, &records));
    violations
}

/// Reconcile application-side [`GuardJournalEntry`] records 1-to-1 against PostgreSQL
/// [`GuardLogRecord`] entries keyed by `(backend_pid, virtual_xid, sequence)`.
///
/// Returns an empty vector if and only if every transaction forms a contiguous `1..=N` sequence
/// with identical `context_digest_hex` and `arg_digest_hex` across both streams.
#[must_use]
pub fn reconcile_guard_journal(
    journal: &[GuardJournalEntry],
    server_logs: &[GuardLogRecord],
) -> Vec<GuardReconciliationViolation> {
    let mut violations = Vec::new();
    let mut journal_map: BTreeMap<(u32, String, u64), &GuardJournalEntry> = BTreeMap::new();
    let mut tx_sequences: BTreeMap<(u32, String), Vec<u64>> = BTreeMap::new();

    for entry in journal {
        let key = (entry.backend_pid, entry.virtual_xid.clone(), entry.sequence);
        if journal_map.insert(key, entry).is_some() {
            violations.push(GuardReconciliationViolation::DuplicateJournalSequence {
                backend_pid: entry.backend_pid,
                virtual_xid: entry.virtual_xid.clone(),
                sequence: entry.sequence,
            });
        } else {
            tx_sequences
                .entry((entry.backend_pid, entry.virtual_xid.clone()))
                .or_default()
                .push(entry.sequence);
        }
    }

    for ((backend_pid, virtual_xid), mut seqs) in tx_sequences {
        seqs.sort_unstable();
        for (idx, observed) in seqs.into_iter().enumerate() {
            let expected = u64::try_from(idx + 1).unwrap_or(u64::MAX);
            if observed != expected {
                violations.push(GuardReconciliationViolation::SequenceGap {
                    backend_pid,
                    virtual_xid: virtual_xid.clone(),
                    expected,
                    observed,
                });
                break;
            }
        }
    }

    let mut log_map: BTreeMap<(u32, String, u64), &GuardLogRecord> = BTreeMap::new();
    for rec in server_logs {
        let key = (rec.backend_pid, rec.virtual_xid.clone(), rec.sequence);
        if log_map.insert(key, rec).is_some() {
            violations.push(GuardReconciliationViolation::DuplicateServerLogSequence {
                backend_pid: rec.backend_pid,
                virtual_xid: rec.virtual_xid.clone(),
                sequence: rec.sequence,
            });
        }
    }

    for ((backend_pid, virtual_xid, sequence), j) in &journal_map {
        let key = (*backend_pid, virtual_xid.clone(), *sequence);
        match log_map.get(&key) {
            None => violations.push(GuardReconciliationViolation::MissingServerLogEntry {
                backend_pid: *backend_pid,
                virtual_xid: virtual_xid.clone(),
                sequence: *sequence,
            }),
            Some(l) => {
                if j.context_digest_hex != l.context_digest_hex {
                    violations.push(GuardReconciliationViolation::ContextDigestMismatch {
                        backend_pid: *backend_pid,
                        virtual_xid: virtual_xid.clone(),
                        sequence: *sequence,
                    });
                }
                if j.arg_digest_hex != l.arg_digest_hex {
                    violations.push(GuardReconciliationViolation::ArgDigestMismatch {
                        backend_pid: *backend_pid,
                        virtual_xid: virtual_xid.clone(),
                        sequence: *sequence,
                    });
                }
            }
        }
    }

    for (backend_pid, virtual_xid, sequence) in log_map.keys() {
        let key = (*backend_pid, virtual_xid.clone(), *sequence);
        if !journal_map.contains_key(&key) {
            violations.push(GuardReconciliationViolation::UnexpectedServerLogEntry {
                backend_pid: *backend_pid,
                virtual_xid: virtual_xid.clone(),
                sequence: *sequence,
            });
        }
    }

    violations
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebind_and_coverage_alerts_expose_canonical_event_names() {
        let rebind = GucRebindAlert::new(501, "4/99".to_owned(), vec!["munio.tenant_id"]);
        assert_eq!(rebind.event_name(), EVENT_GUC_REBIND_DETECTED);
        assert_eq!(rebind.backend_pid(), 501);
        assert_eq!(rebind.virtual_xid(), "4/99");
        assert_eq!(rebind.mismatched_gucs(), &["munio.tenant_id"]);

        let cov = GucAuditCoverageAlert {
            reason: CoverageLossReason::DeallocIncremented,
            dealloc_delta: 3,
            observed_stats_reset: false,
        };
        assert_eq!(cov.event_name(), EVENT_GUC_AUDIT_COVERAGE_LOST);
    }

    #[test]
    fn pg_stat_statements_audit_catches_unadmitted_shapes_and_coverage_loss() {
        let allowed = BTreeSet::from([1001_i64, 1002_i64]);
        let entries = vec![
            PgStatStatementEntry {
                queryid: 1001,
                query_template: "SELECT set_config('munio.tenant_id', $1, true)".to_owned(),
                calls: 50,
            },
            PgStatStatementEntry {
                queryid: 2001,
                query_template: "SELECT pg_catalog.set_config($1, $2, true)".to_owned(),
                calls: 1,
            },
            PgStatStatementEntry {
                queryid: 2002,
                query_template: "SET LOCAL munio.tenant_id = $1".to_owned(),
                calls: 1,
            },
            PgStatStatementEntry {
                queryid: 2003,
                query_template: "SET SESSION work_mem = '4MB'".to_owned(),
                calls: 1,
            },
            PgStatStatementEntry {
                queryid: 2004,
                query_template: "SET munio.policy_revision = '0'".to_owned(),
                calls: 1,
            },
            PgStatStatementEntry {
                queryid: 2005,
                query_template: "RESET munio.tenant_id".to_owned(),
                calls: 1,
            },
            PgStatStatementEntry {
                queryid: 2006,
                query_template: "RESET ALL".to_owned(),
                calls: 1,
            },
            PgStatStatementEntry {
                queryid: 3001,
                query_template: "SELECT tenant_id FROM munio.tenants WHERE tenant_id = $1"
                    .to_owned(),
                calls: 100,
            },
        ];

        // Clean baseline when only allowlisted and ordinary SELECT entries exist.
        let clean = audit_pg_stat_statements(
            None,
            &PgStatStatementsInfo {
                dealloc: 0,
                stats_reset_epoch_secs: Some(1_700_000_000),
            },
            &allowed,
            &[entries[0].clone(), entries[7].clone()],
        );
        assert!(clean.is_clean());

        // Initial snapshot with dealloc > 0 alerts coverage loss + catches all 6 unadmitted shapes.
        let dirty = audit_pg_stat_statements(
            None,
            &PgStatStatementsInfo {
                dealloc: 5,
                stats_reset_epoch_secs: Some(1_700_000_000),
            },
            &allowed,
            &entries,
        );
        assert!(!dirty.is_clean());
        assert_eq!(dirty.coverage_alerts.len(), 1);
        assert_eq!(
            dirty.coverage_alerts[0].reason,
            CoverageLossReason::DeallocIncremented
        );
        assert_eq!(dirty.coverage_alerts[0].dealloc_delta, 5);
        assert_eq!(dirty.findings.len(), 6);

        // Only unadmitted findings (zero coverage alerts) -> not clean.
        let findings_only = audit_pg_stat_statements(
            None,
            &PgStatStatementsInfo {
                dealloc: 0,
                stats_reset_epoch_secs: Some(1_700_000_000),
            },
            &allowed,
            &[entries[1].clone()],
        );
        assert!(findings_only.coverage_alerts.is_empty());
        assert_eq!(findings_only.findings.len(), 1);
        assert!(!findings_only.is_clean());

        // Delta dealloc + stats_reset change between intervals (coverage alerts only -> not clean).
        let prev = PgStatStatementsInfo {
            dealloc: 5,
            stats_reset_epoch_secs: Some(1_700_000_000),
        };
        let next = PgStatStatementsInfo {
            dealloc: 9,
            stats_reset_epoch_secs: Some(1_700_001_000),
        };
        let delta_report = audit_pg_stat_statements(Some(&prev), &next, &allowed, &[]);
        assert!(!delta_report.is_clean());
        assert_eq!(delta_report.coverage_alerts.len(), 2);
        assert_eq!(
            delta_report.coverage_alerts[0].reason,
            CoverageLossReason::StatsResetDetected
        );
        assert_eq!(
            delta_report.coverage_alerts[1].reason,
            CoverageLossReason::DeallocIncremented
        );
        assert_eq!(delta_report.coverage_alerts[1].dealloc_delta, 4);

        // Steady-state interval with equal dealloc > 0 and unchanged stats_reset -> clean.
        let steady = audit_pg_stat_statements(Some(&prev), &prev, &allowed, &[]);
        assert!(steady.is_clean());

        // Additional obfuscation / statement-head / pg_settings / benign-literal tests.
        for flagged in [
            "SELECT \"set_config\"('munio.tenant_id', $1, true)",
            "SELECT pg_catalog . set_config('munio.tenant_id', $1, true)",
            "SELECT U&\"s\\0065t_config\"('munio.tenant_id', $1, true)",
            "WITH x AS (SELECT pg_catalog.set_config('munio.tenant_id', $1, true)) SELECT 1 FROM x",
            "UPDATE pg_settings SET setting = 'x' WHERE name = 'munio.tenant_id'",
            "UPDATE pg_catalog . pg_settings SET setting = 'x'",
            "DO $$ BEGIN PERFORM set_config('munio.tenant_id', 'x', true); END; $$",
            "CALL munio.my_proc()",
            "PREPARE p AS SELECT 1",
            "EXECUTE p",
            "ALTER SYSTEM SET munio.tenant_id = 'x'",
            "EXPLAIN ANALYZE SELECT 1",
            "SELECT 'unterminated",
        ] {
            assert!(
                classify_guc_mutation_template(flagged).is_some(),
                "expected classify_guc_mutation_template to flag `{flagged}`"
            );
        }
        for benign in [
            "SELECT 'set_config' AS label",
            "SELECT $$SET LOCAL munio.tenant_id = 'x'$$",
            "UPDATE \"munio\".\"tenants\" SET lifecycle_state = $1 WHERE tenant_id = $2",
            "BEGIN ISOLATION LEVEL SERIALIZABLE",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT sp1",
            "RELEASE SAVEPOINT sp1",
            "SHOW transaction_isolation",
        ] {
            assert_eq!(
                classify_guc_mutation_template(benign),
                None,
                "expected benign statement `{benign}` to pass"
            );
        }

        // Regressed dealloc counter.
        let regressed = audit_pg_stat_statements(
            Some(&next),
            &PgStatStatementsInfo {
                dealloc: 2,
                stats_reset_epoch_secs: Some(1_700_001_000),
            },
            &allowed,
            &[],
        );
        assert_eq!(regressed.coverage_alerts.len(), 1);
        assert_eq!(
            regressed.coverage_alerts[0].reason,
            CoverageLossReason::SnapshotCounterRegressed
        );
    }

    #[test]
    fn guard_journal_reconciliation_enforces_bijection_contiguity_and_digests() {
        let j1 = GuardJournalEntry {
            backend_pid: 10,
            virtual_xid: "tx-1".to_owned(),
            sequence: 1,
            context_digest_hex: "aaa".to_owned(),
            arg_digest_hex: "111".to_owned(),
        };
        let j2 = GuardJournalEntry {
            backend_pid: 10,
            virtual_xid: "tx-1".to_owned(),
            sequence: 2,
            context_digest_hex: "aaa".to_owned(),
            arg_digest_hex: "222".to_owned(),
        };
        let l1 = GuardLogRecord {
            backend_pid: 10,
            virtual_xid: "tx-1".to_owned(),
            sequence: 1,
            context_digest_hex: "aaa".to_owned(),
            arg_digest_hex: "111".to_owned(),
        };
        let l2 = GuardLogRecord {
            backend_pid: 10,
            virtual_xid: "tx-1".to_owned(),
            sequence: 2,
            context_digest_hex: "aaa".to_owned(),
            arg_digest_hex: "222".to_owned(),
        };

        assert!(
            reconcile_guard_journal(&[j1.clone(), j2.clone()], &[l1.clone(), l2.clone()])
                .is_empty()
        );

        // Context digest mismatch (rebind-and-restore or same-shape wrong-value rebind).
        let mut l2_bad_ctx = l2.clone();
        l2_bad_ctx.context_digest_hex = "bbb".to_owned();
        assert_eq!(
            reconcile_guard_journal(&[j1.clone(), j2.clone()], &[l1.clone(), l2_bad_ctx]),
            vec![GuardReconciliationViolation::ContextDigestMismatch {
                backend_pid: 10,
                virtual_xid: "tx-1".to_owned(),
                sequence: 2,
            }]
        );

        // Arg digest mismatch.
        let mut l2_bad_arg = l2.clone();
        l2_bad_arg.arg_digest_hex = "999".to_owned();
        assert_eq!(
            reconcile_guard_journal(&[j1.clone(), j2.clone()], &[l1.clone(), l2_bad_arg]),
            vec![GuardReconciliationViolation::ArgDigestMismatch {
                backend_pid: 10,
                virtual_xid: "tx-1".to_owned(),
                sequence: 2,
            }]
        );

        // Missing server log entry (silenced log / unguarded bypass).
        assert_eq!(
            reconcile_guard_journal(&[j1.clone(), j2.clone()], std::slice::from_ref(&l1)),
            vec![GuardReconciliationViolation::MissingServerLogEntry {
                backend_pid: 10,
                virtual_xid: "tx-1".to_owned(),
                sequence: 2,
            }]
        );

        // Unexpected server log entry (read-then-rollback / unjournaled query).
        assert_eq!(
            reconcile_guard_journal(std::slice::from_ref(&j1), &[l1.clone(), l2.clone()]),
            vec![GuardReconciliationViolation::UnexpectedServerLogEntry {
                backend_pid: 10,
                virtual_xid: "tx-1".to_owned(),
                sequence: 2,
            }]
        );

        // Sequence gap + duplicate journal + duplicate server log.
        let j_gap = GuardJournalEntry {
            sequence: 3,
            ..j1.clone()
        };
        let l_gap = GuardLogRecord {
            sequence: 3,
            ..l1.clone()
        };
        let gap_v = reconcile_guard_journal(&[j1.clone(), j_gap], &[l1.clone(), l_gap]);
        assert!(matches!(
            gap_v.as_slice(),
            [GuardReconciliationViolation::SequenceGap {
                expected: 2,
                observed: 3,
                ..
            }]
        ));

        let dup_v = reconcile_guard_journal(&[j1.clone(), j1], &[l1.clone(), l1]);
        assert_eq!(dup_v.len(), 2);
        assert!(matches!(
            dup_v[0],
            GuardReconciliationViolation::DuplicateJournalSequence { .. }
        ));
        assert!(matches!(
            dup_v[1],
            GuardReconciliationViolation::DuplicateServerLogSequence { .. }
        ));
    }

    #[test]
    fn guard_audit_sink_and_server_log_parser_roundtrip() -> Result<(), PgStoreError> {
        let xid = "0123456789abcdef0123456789abcdef";
        let ctx = "a".repeat(64);
        let arg = "b".repeat(64);
        let sink = GuardAuditSink::new();
        let entry = GuardJournalEntry {
            backend_pid: 4242,
            virtual_xid: xid.to_owned(),
            sequence: 1,
            context_digest_hex: ctx.clone(),
            arg_digest_hex: arg.clone(),
        };
        sink.push(entry.clone())?;
        sink.extend([GuardJournalEntry {
            sequence: 2,
            ..entry.clone()
        }])?;
        assert_eq!(sink.snapshot()?.len(), 2);
        let drained = sink.drain()?;
        assert_eq!(drained.len(), 2);
        assert!(sink.snapshot()?.is_empty());

        let json_line = format!(
            r#"{{"timestamp":"2026-12-29 06:00:00.000 UTC","pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
        );
        let expected_record = GuardLogRecord {
            backend_pid: 4242,
            virtual_xid: xid.to_owned(),
            sequence: 1,
            context_digest_hex: ctx.clone(),
            arg_digest_hex: arg.clone(),
        };
        assert_eq!(
            parse_guard_log_line(&json_line),
            Some(expected_record.clone())
        );

        let csv_line = format!(
            r#"2026-12-29 06:00:00.000 UTC,"munio_app","munio",4242,"[local]",6770,1,"SELECT",2026-12-29 05:59:59 UTC,3/1,0,LOG,00000,"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}",,,,,,,,,"munio-test","client backend",,0"#
        );
        assert_eq!(parse_guard_log_line(&csv_line), Some(expected_record));

        // parse_and_reconcile_guard_logs reconciles clean streams and surfaces malformed lines
        // explicitly rather than silently skipping them.
        assert!(
            parse_and_reconcile_guard_logs(
                std::slice::from_ref(&entry),
                &[
                    "",
                    r#"{"pid":4242,"error_severity":"LOG","message":"checkpoint starting"}"#,
                    json_line.as_str(),
                ],
            )
            .is_empty()
        );
        let oversized = format!(
            r#"{{"pad":"{}","pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#,
            "x".repeat(MAX_GUARD_LOG_LINE_BYTES)
        );
        assert!(matches!(
            classify_guard_log_line(&oversized),
            GuardLogParseOutcome::Malformed(_)
        ));
        let malformed_reconcile = parse_and_reconcile_guard_logs(
            std::slice::from_ref(&entry),
            &[json_line.as_str(), "corrupted truncated line"],
        );
        assert!(matches!(
            malformed_reconcile.as_slice(),
            [GuardReconciliationViolation::MalformedGuardLogLine { line_number: 2, .. }]
        ));

        // Unstructured stderr, non-LOG severities, mid-message injections, PID mismatch,
        // non-canonical hex/zero pid/seq, and malformed / trailing payloads must all fail closed.
        let non_canonical_cases = vec![
            String::new(),
            format!(
                "2026-12-29 06:00:00.000 UTC [4242] LOG:  munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"ERROR","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"DETAIL","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"STATEMENT","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"ordinary message containing munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":9999,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=0 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=0 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid=short seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={} seq=1 ctx={ctx} arg={arg}"}}"#,
                xid.to_ascii_uppercase()
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx=aa11 arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg=bb22"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg} extra=1"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=bad xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid= seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard foo=1 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 pid=4242 seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"2026-12-29 06:00:00 UTC,"munio_app","munio",4242,"[local]",6770,1,"SELECT",2026-12-29,3/1,0,ERROR,23505,"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}""#
            ),
            format!(
                r#"2026-12-29 06:00:00 UTC,"munio_app","munio",9999,"[local]",6770,1,"SELECT",2026-12-29,3/1,0,LOG,00000,"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}""#
            ),
            format!(
                r#"2026-12-29 06:00:00 UTC,"munio_app","munio",4242,"[local]",6770,1,"SELECT",2026-12-29,3/1,0,LOG,00000,"prefix munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}""#
            ),
            format!(
                r#"{{"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}} trailing"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} xid={xid} ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 seq=1 seq=2 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} ctx={ctx} ctx={ctx}"}}"#
            ),
            format!(
                r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 arg={arg} arg={arg}"}}"#
            ),
            r"{}".to_owned(),
            r#"{"pid" 4242}"#.to_owned(),
            r#"{"pid":4242;"error_severity":"LOG"}"#.to_owned(),
            r#"{"pid":@}"#.to_owned(),
            r#"{"pid":-}"#.to_owned(),
            r#"{"pid":1.}"#.to_owned(),
            r#"{"pid":1e}"#.to_owned(),
            r#"{"pid":1e+}"#.to_owned(),
            r#"{"nested":{"a" 1}}"#.to_owned(),
            r#"{"nested":{"a":1;}}"#.to_owned(),
            r#"{"arr":[1;]}"#.to_owned(),
            format!(
                r#"{{"bad":truX,"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"bad":falsX,"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            format!(
                r#"{{"bad":nulX,"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#
            ),
            "{\"msg\":\"unterminated".to_owned(),
            "{\"msg\":\"raw\x01ctrl\"}".to_owned(),
            r#"{"msg":"bad\qescape"}"#.to_owned(),
            r#"{"msg":"short\u12"}"#.to_owned(),
            r#"{"msg":"badhex\uZZZZ"}"#.to_owned(),
            r#"{"msg":"lonehigh\uD83D"}"#.to_owned(),
            r#"{"msg":"badlow\uD83D\u0041"}"#.to_owned(),
            r#"{"msg":"lonelow\uDC00"}"#.to_owned(),
            r#"2026-12-29,"only","three""#.to_owned(),
            r#"2026-12-29,"unclosed"#.to_owned(),
            r#"2026-12-29,"bad"tail,4242"#.to_owned(),
            r#"2026-12-29,bad"quote,4242"#.to_owned(),
        ];
        for rejected in &non_canonical_cases {
            assert!(
                parse_guard_log_line(rejected).is_none(),
                "expected guard log rejection for `{rejected}`"
            );
        }

        // Structured jsonlog with escapes (\n, \r, \t, \b, \f, \/, \\, \", \uXXXX, surrogate
        // pair), nested objects/arrays at exact depth 16 (accepted) and 17 (rejected), whitespace,
        // booleans, null, signed/float/exponent/huge numbers, linear-time long UTF-8 strings, and
        // csvlog with escaped double quotes must parse cleanly.
        assert_eq!(
            parse_json_string(r#""\uD83D\uDE80""#, 0),
            Some(("\u{1F680}".to_owned(), 14))
        );
        let long_utf8 = format!("\"{}\"", "é".repeat(12_000));
        assert_eq!(
            parse_json_string(&long_utf8, 0).map(|(s, _)| s.chars().count()),
            Some(12_000)
        );
        let depth_16_arr_json = format!(
            r#" {{ "deep" : {}1{} , "pid" : 4242 , "error_severity" : "LOG" , "message" : "munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}" }} "#,
            "[".repeat(16),
            "]".repeat(16)
        );
        let depth_16_obj_json = format!(
            r#"{{"deep":{}1{},"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#,
            "{\"a\":".repeat(16),
            "}".repeat(16)
        );
        let depth_17_arr_json = format!(
            r#"{{"deep":{}1{},"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#,
            "[".repeat(17),
            "]".repeat(17)
        );
        let depth_17_obj_json = format!(
            r#"{{"deep":{}1{},"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}"}}"#,
            "{\"a\":".repeat(17),
            "}".repeat(17)
        );
        for over_depth in [&depth_17_arr_json, &depth_17_obj_json] {
            assert!(
                parse_guard_log_line(over_depth).is_none(),
                "expected guard log rejection at depth 17 for `{over_depth}`"
            );
        }
        let ctx_escaped = format!("\\u0061{}", &ctx[1..]);
        let rich_json = format!(
            r#"{{"ok":true,"fail":false,"nil":null,"neg":-42,"flt":3.14,"exp":1e+2,"big":99999999999999999999,"empty_obj":{{}},"nested":{{"k":"a\"b\\c\/d\be\ff\ng\rh\ti\u0041\uD83D\uDE80","arr":[1,2,[]]}},"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx_escaped} arg={arg}"}}"#
        );
        for valid_json in [
            depth_16_arr_json.as_str(),
            depth_16_obj_json.as_str(),
            rich_json.as_str(),
        ] {
            assert_eq!(
                parse_guard_log_line(valid_json),
                Some(GuardLogRecord {
                    backend_pid: 4242,
                    virtual_xid: xid.to_owned(),
                    sequence: 1,
                    context_digest_hex: ctx.clone(),
                    arg_digest_hex: arg.clone(),
                }),
                "expected valid jsonlog acceptance for `{valid_json}`"
            );
        }
        let rich_csv = format!(
            r#"2026-12-29 06:00:00.000 UTC,"munio""app","munio",4242,"[local]",6770,1,"SELECT",2026-12-29 05:59:59 UTC,3/1,0,LOG,00000,"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx} arg={arg}""#
        );
        assert_eq!(
            parse_guard_log_line(&rich_csv),
            Some(GuardLogRecord {
                backend_pid: 4242,
                virtual_xid: xid.to_owned(),
                sequence: 1,
                context_digest_hex: ctx,
                arg_digest_hex: arg,
            })
        );

        // Bounded capacity enforcement and atomic overflow handling on GuardAuditSink.
        assert!(matches!(
            GuardAuditSink::with_capacity_limit(0),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            GuardAuditSink::with_capacity_limit(DEFAULT_MAX_GUARD_AUDIT_ENTRIES + 1),
            Err(PgStoreError::InvalidInput(_))
        ));
        let max_bounded = GuardAuditSink::with_capacity_limit(DEFAULT_MAX_GUARD_AUDIT_ENTRIES)?;
        assert_eq!(max_bounded.max_entries(), DEFAULT_MAX_GUARD_AUDIT_ENTRIES);
        let default_sink = GuardAuditSink::default();
        assert_eq!(default_sink.max_entries(), DEFAULT_MAX_GUARD_AUDIT_ENTRIES);
        assert_eq!(default_sink.overflow_count()?, 0);

        let bounded = GuardAuditSink::with_capacity_limit(2)?;
        assert_eq!(bounded.max_entries(), 2);
        bounded.check_available()?;
        bounded.push(entry.clone())?;
        assert_eq!(bounded.snapshot()?.len(), 1);
        // Atomic extend exceeding remaining capacity refuses without partial insertion and
        // reports the exact excess count (total 5 - capacity 2 = 3, distinguishing `-` from `/`).
        assert!(matches!(
            bounded.extend([entry.clone(), entry.clone(), entry.clone(), entry.clone()]),
            Err(PgStoreError::AuditSinkOverflow {
                capacity: 2,
                overflow_count: 3,
            })
        ));
        assert_eq!(bounded.snapshot()?.len(), 1);
        assert_eq!(bounded.overflow_count()?, 3);
        // Exact remaining capacity succeeds.
        bounded.extend([entry.clone()])?;
        assert_eq!(bounded.snapshot()?.len(), 2);
        // Subsequent check_available and push fail closed with AuditSinkOverflow.
        assert!(matches!(
            bounded.check_available(),
            Err(PgStoreError::AuditSinkOverflow {
                capacity: 2,
                overflow_count: 4,
            })
        ));
        assert!(matches!(
            bounded.push(entry.clone()),
            Err(PgStoreError::AuditSinkOverflow {
                capacity: 2,
                overflow_count: 5,
            })
        ));
        assert_eq!(bounded.overflow_count()?, 5);
        // Draining frees capacity while retaining monotonic overflow_count visibility.
        assert_eq!(bounded.drain()?.len(), 2);
        bounded.check_available()?;
        bounded.push(entry.clone())?;
        assert_eq!(bounded.overflow_count()?, 5);

        // Uniform fail-closed ConnectionPoisoned across push, extend, check_available, drain,
        // snapshot, and overflow_count when the internal mutex is poisoned.
        let poisoned_sink = std::sync::Arc::new(GuardAuditSink::new());
        let poisoner = std::sync::Arc::clone(&poisoned_sink);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.state.lock();
            std::panic::resume_unwind(Box::new("intentional mutex poison for audit sink test"));
        })
        .join();
        assert!(matches!(
            poisoned_sink.check_available(),
            Err(PgStoreError::ConnectionPoisoned)
        ));
        assert!(matches!(
            poisoned_sink.push(entry.clone()),
            Err(PgStoreError::ConnectionPoisoned)
        ));
        assert!(matches!(
            poisoned_sink.extend([entry]),
            Err(PgStoreError::ConnectionPoisoned)
        ));
        assert!(matches!(
            poisoned_sink.drain(),
            Err(PgStoreError::ConnectionPoisoned)
        ));
        assert!(matches!(
            poisoned_sink.snapshot(),
            Err(PgStoreError::ConnectionPoisoned)
        ));
        assert!(matches!(
            poisoned_sink.overflow_count(),
            Err(PgStoreError::ConnectionPoisoned)
        ));

        // Exact boundary checks for MAX_GUARD_LOG_LINE_BYTES and GUC template classification.
        assert_eq!(MAX_GUARD_LOG_LINE_BYTES, 65_536);
        let exact_prefix = format!(
            r#"{{"pid":4242,"error_severity":"LOG","message":"munio_guc_guard pid=4242 xid={xid} seq=1 ctx={ctx_exact} arg={arg_exact}","pad":""#,
            ctx_exact = "a".repeat(64),
            arg_exact = "b".repeat(64),
        );
        let exact_suffix = r#""}"#;
        let pad_len = MAX_GUARD_LOG_LINE_BYTES - exact_prefix.len() - exact_suffix.len();
        let exact_line = format!("{exact_prefix}{}{exact_suffix}", "x".repeat(pad_len));
        assert_eq!(exact_line.len(), MAX_GUARD_LOG_LINE_BYTES);
        assert!(matches!(
            classify_guard_log_line(&exact_line),
            GuardLogParseOutcome::GuardRecord(_)
        ));
        let over_by_one = format!("{exact_prefix}{}{exact_suffix}", "x".repeat(pad_len + 1));
        assert_eq!(over_by_one.len(), MAX_GUARD_LOG_LINE_BYTES + 1);
        assert!(matches!(
            classify_guard_log_line(&over_by_one),
            GuardLogParseOutcome::Malformed(_)
        ));

        assert_eq!(
            classify_guc_mutation_template("SET SESSION work_mem = '1MB'"),
            Some("forbidden SET SESSION statement shape")
        );
        assert_eq!(
            classify_guc_mutation_template("SET LOCAL work_mem = '1MB'"),
            Some("unadmitted SET LOCAL statement shape")
        );
        assert_eq!(
            classify_guc_mutation_template("SET work_mem = '1MB'"),
            Some("unadmitted SET statement shape")
        );
        assert!(
            classify_guc_mutation_template("UPDATE ONLY pg_settings SET setting = '1'").is_some()
        );
        assert!(classify_guc_mutation_template("DELETE FROM ONLY pg_settings").is_some());
        assert!(
            classify_guc_mutation_template("UPDATE pg_catalog.pg_settings SET setting = '1'")
                .is_some()
        );
        assert_eq!(
            classify_guc_mutation_template("UPDATE pg_catalog.other_table SET col = '1'"),
            None
        );
        assert_eq!(
            classify_guc_mutation_template("UPDATE my_schema.pg_settings SET col = '1'"),
            None
        );
        Ok(())
    }
}

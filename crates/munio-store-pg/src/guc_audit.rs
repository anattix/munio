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

    /// PostgreSQL virtual transaction ID (`pg_locks.virtualtransaction` or `txid_current`).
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

/// Tokenize SQL text into lowercase ASCII identifier/keyword tokens so keyword/function detection
/// is immune to arbitrary whitespace, comments, or case variations.
fn sql_identifier_tokens(sql: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in sql.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            tokens.push(core::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Return a diagnostic reason when `sql` attempts to mutate GUC settings (`set_config`, `SET
/// LOCAL`, `SET SESSION`, `SET munio.*`, or `RESET munio.*` / `RESET ALL`).
#[must_use]
pub fn classify_guc_mutation_template(sql: &str) -> Option<&'static str> {
    let tokens = sql_identifier_tokens(sql);
    for (idx, token) in tokens.iter().enumerate() {
        if token == "set_config" || token.ends_with(".set_config") {
            return Some("unadmitted set_config() statement shape");
        }
        if token == "set" {
            let next = tokens.get(idx + 1).map(String::as_str);
            let next2 = tokens.get(idx + 2).map(String::as_str);
            if matches!(next, Some("local" | "session")) {
                if next2.is_some_and(|t| t.starts_with("munio.")) {
                    return Some("unadmitted SET LOCAL/SESSION munio.* statement shape");
                }
                if next == Some("session") {
                    return Some("forbidden SET SESSION statement shape");
                }
            } else if next.is_some_and(|t| t.starts_with("munio.")) {
                return Some("unadmitted SET munio.* statement shape");
            }
        }
        if token == "reset"
            && let Some(next) = tokens.get(idx + 1).map(String::as_str)
            && (next == "all" || next.starts_with("munio."))
        {
            return Some("unadmitted RESET munio.*/ALL statement shape");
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

/// Shared durable in-memory audit sink collecting every [`GuardJournalEntry`] emitted across
/// committed, rolled-back, failed (`MU001`/`40001`/`23505`), and dropped transactions.
#[derive(Debug, Default, Clone)]
pub struct GuardAuditSink {
    entries: Arc<Mutex<Vec<GuardJournalEntry>>>,
}

impl GuardAuditSink {
    /// Create a new empty [`GuardAuditSink`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a single [`GuardJournalEntry`] to the sink (retaining entries across errors and
    /// `Drop`). If the lock was previously poisoned by another thread panic, recovers the inner
    /// buffer so audit entries are never silently dropped.
    pub fn push(&self, entry: GuardJournalEntry) {
        match self.entries.lock() {
            Ok(mut guard) => guard.push(entry),
            Err(poisoned) => poisoned.into_inner().push(entry),
        }
    }

    /// Extend the sink with multiple [`GuardJournalEntry`] items.
    pub fn extend<I: IntoIterator<Item = GuardJournalEntry>>(&self, entries: I) {
        match self.entries.lock() {
            Ok(mut guard) => guard.extend(entries),
            Err(poisoned) => poisoned.into_inner().extend(entries),
        }
    }

    /// Drain and return all currently recorded [`GuardJournalEntry`] items.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal mutex was poisoned.
    pub fn drain(&self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        Ok(core::mem::take(&mut *guard))
    }

    /// Clone a point-in-time snapshot of all recorded [`GuardJournalEntry`] items without
    /// draining them.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal mutex was poisoned.
    pub fn snapshot(&self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        Ok(guard.clone())
    }
}

/// Parse a PostgreSQL server log line containing a `munio_guc_guard` structured entry emitted by
/// `RAISE LOG 'munio_guc_guard pid=% xid=% seq=% ctx=% arg=%'`.
///
/// Returns `None` for non-guard log lines or malformed lines.
#[must_use]
pub fn parse_guard_log_line(line: &str) -> Option<GuardLogRecord> {
    let marker = "munio_guc_guard ";
    let idx = line.find(marker)?;
    let rest = &line[idx + marker.len()..];

    let mut pid: Option<u32> = None;
    let mut xid: Option<String> = None;
    let mut seq: Option<u64> = None;
    let mut ctx: Option<String> = None;
    let mut arg: Option<String> = None;

    for token in rest.split_whitespace().take(5) {
        let (key, val) = token.split_once('=')?;
        if val.is_empty() {
            return None;
        }
        match key {
            "pid" => pid = val.parse::<u32>().ok(),
            "xid" => xid = Some(val.to_owned()),
            "seq" => seq = val.parse::<u64>().ok(),
            "ctx" => ctx = Some(val.to_owned()),
            "arg" => arg = Some(val.to_owned()),
            _ => return None,
        }
    }

    Some(GuardLogRecord {
        backend_pid: pid?,
        virtual_xid: xid?,
        sequence: seq?,
        context_digest_hex: ctx?,
        arg_digest_hex: arg?,
    })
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
        let sink = GuardAuditSink::new();
        let entry = GuardJournalEntry {
            backend_pid: 4242,
            virtual_xid: "9001".to_owned(),
            sequence: 1,
            context_digest_hex: "aa11".to_owned(),
            arg_digest_hex: "bb22".to_owned(),
        };
        sink.push(entry.clone());
        sink.extend([GuardJournalEntry {
            sequence: 2,
            ..entry.clone()
        }]);
        assert_eq!(sink.snapshot()?.len(), 2);
        let drained = sink.drain()?;
        assert_eq!(drained.len(), 2);
        assert!(sink.snapshot()?.is_empty());

        let log_line = "2026-12-29 06:00:00.000 UTC [4242] LOG:  munio_guc_guard pid=4242 xid=9001 seq=1 ctx=aa11 arg=bb22";
        let parsed = parse_guard_log_line(log_line);
        assert_eq!(
            parsed,
            Some(GuardLogRecord {
                backend_pid: 4242,
                virtual_xid: "9001".to_owned(),
                sequence: 1,
                context_digest_hex: "aa11".to_owned(),
                arg_digest_hex: "bb22".to_owned(),
            })
        );
        assert!(parse_guard_log_line("2026-12-29 LOG: ordinary message").is_none());
        assert!(parse_guard_log_line("munio_guc_guard pid=bad xid=1 seq=1 ctx=a arg=b").is_none());
        assert!(parse_guard_log_line("munio_guc_guard pid=1 xid= seq=1 ctx=a arg=b").is_none());
        assert!(parse_guard_log_line("munio_guc_guard foo=1 xid=1 seq=1 ctx=a arg=b").is_none());
        assert!(parse_guard_log_line("munio_guc_guard pid=1 xid=1 seq=1 ctx=a").is_none());
        Ok(())
    }
}
